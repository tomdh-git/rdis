//! Runs a Rattle program inside a Windows process.
//!
//! Rattle only makes x86-64 Linux executables. Such a program is one static file that relocates itself, and all that it asks of
//! Linux is a handful of system calls. So this maps the file, turns each `syscall` into a jump out of the program, and answers
//! the call in Rust. The program has a stack of its own and runs as a coroutine: `Program::call` gives it a request on its
//! standard input, and returns what it wrote to its standard output by the time it asks for more.
//!
//! No proof covers this file. Rattle's theorem says what the program does if Linux answers as it should, and that is the part
//! that is played here. A call that isn't known fails with `ENOSYS`, and a program that faults ends with an error.
#![cfg(all(windows, target_arch = "x86_64"))]

use iced_x86::{Decoder, DecoderOptions, Mnemonic};
use std::arch::naked_asm;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::fmt;
use std::mem::offset_of;
use std::sync::Once;

const PAGE: usize = 4096;
const STACK: usize = 8 << 20;
/// Room under the program's stack for Windows to describe a fault, which it does on the stack in use.
const UNDER_STACK: usize = 1 << 16;
const THUNK: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The file isn't one that this can run.
    Unsupported(String),
    OutOfMemory,
    /// The program ended, with this status.
    Exited(i32),
    /// Rattle's code for a panic (`ud2`).
    Panicked,
    /// Rattle's code for a stack or heap overflow (`int3`).
    Overflowed,
    /// Any other fault: Windows' code, and the offset in the file of the instruction.
    Crashed(u32, usize),
    /// It would have waited for another thread, and there are none.
    Deadlocked,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Error::Unsupported(why) => write!(f, "can't load the Rattle program: {why}"),
            Error::OutOfMemory => write!(f, "no memory for the Rattle program"),
            Error::Exited(status) => write!(f, "the Rattle program ended with status {status}"),
            Error::Panicked => write!(f, "the Rattle program panicked"),
            Error::Overflowed => write!(f, "the Rattle program ran out of stack or heap"),
            Error::Crashed(code, at) => write!(f, "the Rattle program crashed ({code:#x} at {at:#x})"),
            Error::Deadlocked => write!(f, "the Rattle program waits for a thread that can't exist"),
        }
    }
}
impl std::error::Error for Error {}

// ---- Windows

unsafe extern "system" {
    fn VirtualAlloc(at: *mut u8, size: usize, kind: u32, protection: u32) -> *mut u8;
    fn VirtualFree(at: *mut u8, size: usize, kind: u32) -> i32;
    fn VirtualProtect(at: *mut u8, size: usize, protection: u32, old: *mut u32) -> i32;
    fn FlushInstructionCache(process: isize, at: *const u8, size: usize) -> i32;
    fn AddVectoredExceptionHandler(first: u32, handler: unsafe extern "system" fn(*mut Pointers) -> i32) -> *mut u8;
}
const COMMIT: u32 = 0x1000;
const RESERVE: u32 = 0x2000;
const DECOMMIT: u32 = 0x4000;
const RELEASE: u32 = 0x8000;
const READ: u32 = 2;
const READ_WRITE: u32 = 4;
const READ_EXECUTE: u32 = 0x20;

#[repr(C)]
struct Pointers { record: *const Record, context: *mut u8 }
#[repr(C)]
struct Record { code: u32, flags: u32, next: *const Record, address: usize, count: u32, information: [usize; 15] }

/// Pages from `VirtualAlloc`, given back when dropped.
struct Pages { at: *mut u8, size: usize }
impl Pages {
    fn new(size: usize, kind: u32) -> Result<Pages, Error> {
        let at = unsafe { VirtualAlloc(std::ptr::null_mut(), size, kind, READ_WRITE) };
        if at.is_null() { Err(Error::OutOfMemory) } else { Ok(Pages { at, size }) }
    }
}
impl Drop for Pages {
    fn drop(&mut self) { unsafe { VirtualFree(self.at, 0, RELEASE); } }
}

// ---- Changing between the program and its host

/// The registers of whichever of the two isn't running. The assembly below knows this layout by its offsets.
#[repr(C)]
struct Switch {
    host_rsp: usize,
    host_xmm: [[u64; 2]; 10], // xmm6 to xmm15, which Windows code expects to find again
    regs: [u64; 16],          // the program's, by their numbers: rax rcx rdx rbx rsp rbp rsi rdi r8 to r15
    rip: u64,
    ymm: [[u64; 4]; 16],      // Linux keeps these through a system call, so this has to
    leave: unsafe extern "C" fn(),
    fault: u32,               // 0 after a system call
    fault_at: usize,
    lazy: (usize, usize),     // memory of the program that gets its pages when they are first touched
}
const RAX: usize = 0;
const RDX: usize = 2;
const RSP: usize = 4;
const RSI: usize = 6;
const RDI: usize = 7;
const R10: usize = 10;

macro_rules! restore_host { () => { concat!(
    "vzeroupper\n mov rsp, [r11 + {host_rsp}]\n",
    "movups xmm6, [r11 + {hx}]\n movups xmm7, [r11 + {hx} + 16]\n movups xmm8, [r11 + {hx} + 32]\n movups xmm9, [r11 + {hx} + 48]\n movups xmm10, [r11 + {hx} + 64]\n",
    "movups xmm11, [r11 + {hx} + 80]\n movups xmm12, [r11 + {hx} + 96]\n movups xmm13, [r11 + {hx} + 112]\n movups xmm14, [r11 + {hx} + 128]\n movups xmm15, [r11 + {hx} + 144]\n",
    "pop r15\n pop r14\n pop r13\n pop r12\n pop rsi\n pop rdi\n pop rbp\n pop rbx\n ret",
) } }

/// Goes on with the program, until its next system call or fault.
#[unsafe(naked)]
unsafe extern "win64" fn enter(switch: *mut Switch) {
    naked_asm!(
        "push rbx", "push rbp", "push rdi", "push rsi", "push r12", "push r13", "push r14", "push r15",
        "mov r11, rcx", "mov [r11 + {host_rsp}], rsp",
        "movups [r11 + {hx}], xmm6", "movups [r11 + {hx} + 16], xmm7", "movups [r11 + {hx} + 32], xmm8", "movups [r11 + {hx} + 48], xmm9", "movups [r11 + {hx} + 64], xmm10",
        "movups [r11 + {hx} + 80], xmm11", "movups [r11 + {hx} + 96], xmm12", "movups [r11 + {hx} + 112], xmm13", "movups [r11 + {hx} + 128], xmm14", "movups [r11 + {hx} + 144], xmm15",
        "vmovups ymm0, [r11 + {y}]", "vmovups ymm1, [r11 + {y} + 32]", "vmovups ymm2, [r11 + {y} + 64]", "vmovups ymm3, [r11 + {y} + 96]",
        "vmovups ymm4, [r11 + {y} + 128]", "vmovups ymm5, [r11 + {y} + 160]", "vmovups ymm6, [r11 + {y} + 192]", "vmovups ymm7, [r11 + {y} + 224]",
        "vmovups ymm8, [r11 + {y} + 256]", "vmovups ymm9, [r11 + {y} + 288]", "vmovups ymm10, [r11 + {y} + 320]", "vmovups ymm11, [r11 + {y} + 352]",
        "vmovups ymm12, [r11 + {y} + 384]", "vmovups ymm13, [r11 + {y} + 416]", "vmovups ymm14, [r11 + {y} + 448]", "vmovups ymm15, [r11 + {y} + 480]",
        "mov rax, [r11 + {r}]", "mov rdx, [r11 + {r} + 16]", "mov rbx, [r11 + {r} + 24]", "mov rsp, [r11 + {r} + 32]", "mov rbp, [r11 + {r} + 40]",
        "mov rsi, [r11 + {r} + 48]", "mov rdi, [r11 + {r} + 56]", "mov r8, [r11 + {r} + 64]", "mov r9, [r11 + {r} + 72]", "mov r10, [r11 + {r} + 80]",
        "mov r12, [r11 + {r} + 96]", "mov r13, [r11 + {r} + 104]", "mov r14, [r11 + {r} + 112]", "mov r15, [r11 + {r} + 120]",
        "jmp qword ptr [r11 + {rip}]", // a system call may change rcx and r11, so the program doesn't miss them
        host_rsp = const offset_of!(Switch, host_rsp), hx = const offset_of!(Switch, host_xmm), y = const offset_of!(Switch, ymm), r = const offset_of!(Switch, regs), rip = const offset_of!(Switch, rip),
    )
}

/// Where a system call goes: r11 has the `Switch`, and rcx where the program goes on. It leaves the stack alone, since Rattle keeps values below rsp.
#[unsafe(naked)]
unsafe extern "C" fn leave() {
    naked_asm!(
        "mov [r11 + {rip}], rcx",
        "mov [r11 + {r}], rax", "mov [r11 + {r} + 16], rdx", "mov [r11 + {r} + 24], rbx", "mov [r11 + {r} + 32], rsp", "mov [r11 + {r} + 40], rbp",
        "mov [r11 + {r} + 48], rsi", "mov [r11 + {r} + 56], rdi", "mov [r11 + {r} + 64], r8", "mov [r11 + {r} + 72], r9", "mov [r11 + {r} + 80], r10",
        "mov [r11 + {r} + 96], r12", "mov [r11 + {r} + 104], r13", "mov [r11 + {r} + 112], r14", "mov [r11 + {r} + 120], r15",
        "vmovups [r11 + {y}], ymm0", "vmovups [r11 + {y} + 32], ymm1", "vmovups [r11 + {y} + 64], ymm2", "vmovups [r11 + {y} + 96], ymm3",
        "vmovups [r11 + {y} + 128], ymm4", "vmovups [r11 + {y} + 160], ymm5", "vmovups [r11 + {y} + 192], ymm6", "vmovups [r11 + {y} + 224], ymm7",
        "vmovups [r11 + {y} + 256], ymm8", "vmovups [r11 + {y} + 288], ymm9", "vmovups [r11 + {y} + 320], ymm10", "vmovups [r11 + {y} + 352], ymm11",
        "vmovups [r11 + {y} + 384], ymm12", "vmovups [r11 + {y} + 416], ymm13", "vmovups [r11 + {y} + 448], ymm14", "vmovups [r11 + {y} + 480], ymm15",
        restore_host!(),
        host_rsp = const offset_of!(Switch, host_rsp), hx = const offset_of!(Switch, host_xmm), y = const offset_of!(Switch, ymm), r = const offset_of!(Switch, regs), rip = const offset_of!(Switch, rip),
    )
}

/// Where a fault goes, with the `Switch` in r11. The program never goes on.
#[unsafe(naked)]
unsafe extern "C" fn abandon() {
    naked_asm!(restore_host!(), host_rsp = const offset_of!(Switch, host_rsp), hx = const offset_of!(Switch, host_xmm))
}

thread_local! { static RUNNING: Cell<*mut Switch> = const { Cell::new(std::ptr::null_mut()) }; }

/// Windows calls this first for every fault in the process. Those outside a Rattle program are left to whoever else wants them.
unsafe extern "system" fn on_fault(it: *mut Pointers) -> i32 { unsafe {
    const GO_ON: i32 = -1;
    const NOT_MINE: i32 = 0;
    const ACCESS: u32 = 0xC000_0005;
    let switch = RUNNING.try_with(|r| r.get()).unwrap_or(std::ptr::null_mut());
    if switch.is_null() { return NOT_MINE; }
    let (record, switch) = (&*(*it).record, &mut *switch);
    if record.code == ACCESS && record.count >= 2 {
        let at = record.information[1];
        let (low, high) = switch.lazy;
        if (low..high).contains(&at) {
            let start = (at & !0xFFFF).max(low);
            if !VirtualAlloc(start as *mut u8, ((at & !0xFFFF) + 0x10000).min(high) - start, COMMIT, READ_WRITE).is_null() { return GO_ON; }
        }
    }
    switch.fault = record.code;
    switch.fault_at = record.address;
    let context = (*it).context;
    *(context.add(0xD0) as *mut usize) = switch as *mut Switch as usize; // r11
    *(context.add(0xF8) as *mut usize) = abandon as *const () as usize; // rip
    GO_ON
} }

// ---- The program's file

struct Segment { flags: u32, at: usize, file: usize, file_size: usize, size: usize }

fn unsupported<T>(why: impl Into<String>) -> Result<T, Error> { Err(Error::Unsupported(why.into())) }

fn segments(file: &[u8]) -> Result<(usize, Vec<Segment>), Error> {
    let word = |at: usize, size: usize| -> Result<usize, Error> {
        let Some(bytes) = at.checked_add(size).and_then(|end| file.get(at..end)) else { return unsupported("the file is cut off") };
        let mut all = [0; 8];
        all[..size].copy_from_slice(bytes);
        Ok(u64::from_le_bytes(all) as usize)
    };
    if file.get(..6) != Some(b"\x7fELF\x02\x01") || word(18, 2)? != 62 { return unsupported("not an x86-64 ELF file"); }
    if word(16, 2)? != 3 { return unsupported("not position-independent"); }
    let (entry, headers, count) = (word(24, 8)?, word(32, 8)?, word(56, 2)?);
    if word(54, 2)? != 56 { return unsupported("odd program headers"); }
    let mut found: Vec<Segment> = vec![];
    for i in 0..count {
        let Some(h) = headers.checked_add(i * 56) else { return unsupported("odd program headers") };
        match word(h, 4)? {
            1 => {
                let s = Segment { flags: word(h + 4, 4)? as u32, file: word(h + 8, 8)?, at: word(h + 16, 8)?, file_size: word(h + 32, 8)?, size: word(h + 40, 8)? };
                let fits = s.file.checked_add(s.file_size).is_some_and(|end| end <= file.len()) && s.file_size <= s.size && s.size <= 1 << 40 && s.at <= 1 << 40;
                if !fits || s.at % PAGE != 0 || found.last().is_some_and(|l| s.at < l.at + l.size) { return unsupported("odd segments"); }
                found.push(s);
            }
            3 => return unsupported("it needs a dynamic linker"),
            7 => return unsupported("it uses fs for thread locals"),
            _ => {}
        }
    }
    if !found.iter().any(|s| s.flags & 1 != 0 && (s.at..s.at + s.file_size).contains(&entry)) { return unsupported("its entry is not code"); }
    Ok((entry, found))
}

/// The offsets in `code` of `mov eax, NUMBER; syscall`, which is how Rattle's backend writes every system call.
fn system_calls(code: &[u8]) -> Result<Vec<usize>, Error> {
    let mut found = vec![];
    let mut decoder = Decoder::with_ip(64, code, 0, DecoderOptions::NONE);
    let mut last = 0;
    while decoder.can_decode() {
        let it = decoder.decode();
        let at = it.ip() as usize;
        match it.mnemonic() {
            Mnemonic::INVALID => return unsupported(format!("no instruction at {at:#x} of its code")),
            Mnemonic::Syscall if at == last + 5 && code[last] == 0xB8 => found.push(last),
            Mnemonic::Syscall | Mnemonic::Sysenter | Mnemonic::Int => return unsupported(format!("a system call of another form at {at:#x}")),
            _ => {}
        }
        last = at;
    }
    Ok(found)
}

// ---- The program

pub struct Program {
    switch: Box<Switch>,
    image: Pages,
    image_size: usize,
    stack: Pages,
    maps: BTreeMap<usize, Pages>,
    input: Vec<u8>,
    taken: usize,
    ended: bool,
    output: Vec<u8>,
    dead: Option<Error>,
    start: std::time::Instant,
}
// A program is run by one thread at a time, and none of its state belongs to a thread.
unsafe impl Send for Program {}

impl Program {
    pub fn new(file: &[u8]) -> Result<Program, Error> {
        static HANDLER: Once = Once::new();
        if !std::is_x86_feature_detected!("avx2") { return unsupported("Rattle needs a processor with AVX2"); }
        HANDLER.call_once(|| unsafe { AddVectoredExceptionHandler(1, on_fault); });

        let (entry, segments) = segments(file)?;
        let up = |n: usize| (n + PAGE - 1) & !(PAGE - 1);
        let image_size = up(segments.iter().map(|s| s.at + s.size).max().unwrap_or(0));
        let mut calls = vec![];
        for s in segments.iter().filter(|s| s.flags & 1 != 0) {
            if s.flags & 2 != 0 { return unsupported("code that can be written"); }
            calls.extend(system_calls(&file[s.file..s.file + s.file_size])?.into_iter().map(|c| s.at + c));
        }
        let thunks = up(calls.len() * THUNK).max(PAGE);
        let total = image_size + thunks;
        if total > i32::MAX as usize { return unsupported("it is too large"); }
        let image = Pages::new(total, RESERVE)?;
        let base = image.at as usize;
        let mut lazy = (0, 0);
        let mut switch = Box::new(Switch { host_rsp: 0, host_xmm: [[0; 2]; 10], regs: [0; 16], rip: (base + entry) as u64, ymm: [[0; 4]; 16], leave, fault: 0, fault_at: 0, lazy });
        unsafe {
            for s in &segments {
                // Rattle reserves a lot of zeros for tables, so those pages wait until they are used.
                let present = if s.flags & 2 != 0 { up(s.file_size) } else { up(s.size) };
                if present > 0 && VirtualAlloc(image.at.add(s.at), present, COMMIT, READ_WRITE).is_null() { return Err(Error::OutOfMemory); }
                if present < up(s.size) {
                    if lazy.1 != 0 { return unsupported("two segments of zeros"); }
                    lazy = (base + s.at + present, base + s.at + up(s.size));
                }
                std::ptr::copy_nonoverlapping(file[s.file..].as_ptr(), image.at.add(s.at), s.file_size);
            }
            if VirtualAlloc(image.at.add(image_size), thunks, COMMIT, READ_WRITE).is_null() { return Err(Error::OutOfMemory); }
            for (i, &call) in calls.iter().enumerate() {
                let (site, thunk) = (image.at.add(call), image_size + i * THUNK);
                let mut code = Vec::with_capacity(THUNK);
                code.extend(std::slice::from_raw_parts(site, 5)); // mov eax, NUMBER
                code.extend([0x48, 0xB9]); // mov rcx, where it goes on
                code.extend((base + call + 7).to_le_bytes());
                code.extend([0x49, 0xBB]); // mov r11, the switch
                code.extend((&mut *switch as *mut Switch as usize).to_le_bytes());
                code.extend([0x41, 0xFF, 0xA3]); // jmp [r11 + leave]
                code.extend((offset_of!(Switch, leave) as u32).to_le_bytes());
                std::ptr::copy_nonoverlapping(code.as_ptr(), image.at.add(thunk), code.len());
                site.write(0xE9);
                (site.add(1) as *mut i32).write_unaligned((thunk as i64 - (call as i64 + 5)) as i32);
                site.add(5).write(0x0F); // ud2, which nothing reaches
                site.add(6).write(0x0B);
            }
            let mut old = 0;
            for s in &segments {
                let protection = match s.flags & 7 { 4 => READ, 5 | 1 => READ_EXECUTE, 6 => continue, f => return unsupported(format!("a segment with flags {f}")) };
                if s.size > 0 && VirtualProtect(image.at.add(s.at), up(s.size), protection, &mut old) == 0 { return Err(Error::OutOfMemory); }
            }
            VirtualProtect(image.at.add(image_size), thunks, READ_EXECUTE, &mut old);
            FlushInstructionCache(-1, image.at, total);
        }
        switch.lazy = lazy;

        // The stack as Linux leaves it: the count of arguments, their addresses and a null, the environment's null, an empty
        // auxiliary vector, and above that the strings. The program's path comes last, and Rattle looks for it.
        let stack = Pages::new(UNDER_STACK + STACK + 4 * PAGE, RESERVE | COMMIT)?;
        let top = stack.at as usize + UNDER_STACK + STACK;
        unsafe {
            let words: [usize; 6] = [1, top, 0, 0, 0, 0];
            std::ptr::copy_nonoverlapping(b"rattle\0rattle\0".as_ptr(), top as *mut u8, 14);
            std::ptr::copy_nonoverlapping(words.as_ptr(), (top - 64) as *mut usize, 6);
        }
        switch.regs[RSP] = top as u64 - 64;
        Ok(Program { switch, image, image_size, stack, maps: BTreeMap::new(), input: vec![], taken: 0, ended: false, output: vec![], dead: None, start: std::time::Instant::now() })
    }

    /// Gives the program these bytes to read, and returns what it writes until it has read them all and asks for more.
    /// After an error it is dead, and each later call gives that error again.
    pub fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, Error> {
        self.input.clear();
        self.input.extend_from_slice(request);
        self.taken = 0;
        self.output.clear();
        self.run().map(|()| std::mem::take(&mut self.output))
    }

    /// Ends the input. Returns the exit status, and what the program wrote after its last answer.
    pub fn finish(mut self) -> Result<(i32, Vec<u8>), Error> {
        self.ended = true;
        self.output.clear();
        match self.run() {
            Err(Error::Exited(status)) => Ok((status, std::mem::take(&mut self.output))),
            Err(error) => Err(error),
            Ok(()) => Err(Error::Deadlocked),
        }
    }

    /// Bytes of memory that the program has mapped, besides its image and stack.
    pub fn mapped(&self) -> usize { self.maps.values().map(|m| m.size).sum() }

    fn run(&mut self) -> Result<(), Error> {
        if let Some(error) = &self.dead { return Err(error.clone()); }
        loop {
            // A call that was put off, such as a read, is answered first.
            if self.switch.rip as usize != 0 && self.switch.fault == 0 && self.switch.host_rsp != 0 {
                match self.answer() {
                    Ok(Some(result)) => self.switch.regs[RAX] = result as u64,
                    Ok(None) => return Ok(()),
                    Err(error) => { self.dead = Some(error.clone()); return Err(error); }
                }
            }
            let switch: *mut Switch = &mut *self.switch;
            RUNNING.with(|r| r.set(switch));
            unsafe { enter(switch) };
            RUNNING.with(|r| r.set(std::ptr::null_mut()));
            if self.switch.fault != 0 {
                let error = match self.switch.fault {
                    0xC000_001D => Error::Panicked,
                    0x8000_0003 => Error::Overflowed,
                    code => Error::Crashed(code, self.switch.fault_at.wrapping_sub(self.image.at as usize)),
                };
                self.dead = Some(error.clone());
                return Err(error);
            }
        }
    }

    /// Is all of this the program's own memory? If so, its pages are made present.
    fn owns(&self, at: usize, size: usize) -> bool {
        let Some(end) = at.checked_add(size) else { return false };
        let within = |start: usize, length: usize| at >= start && end <= start + length;
        if within(self.image.at as usize, self.image_size) {
            let (low, high) = (at.max(self.switch.lazy.0), end.min(self.switch.lazy.1));
            return low >= high || unsafe { !VirtualAlloc(low as *mut u8, high - low, COMMIT, READ_WRITE).is_null() };
        }
        within(self.stack.at as usize, self.stack.size) || self.maps.range(..=at).next_back().is_some_and(|(start, m)| within(*start, m.size))
    }

    /// Linux's part: the result of the system call that the program is at, or `None` if it has to wait for input.
    fn answer(&mut self) -> Result<Option<i64>, Error> {
        const EBADF: i64 = -9;
        const ENOMEM: i64 = -12;
        const EFAULT: i64 = -14;
        const EINVAL: i64 = -22;
        const ENOSYS: i64 = -38;
        let regs = self.switch.regs;
        let (a, b, c) = (regs[RDI] as usize, regs[RSI] as usize, regs[RDX] as usize);
        Ok(Some(match regs[RAX] as u32 {
            // read(file, buffer, size)
            0 => {
                if a as u32 != 0 { return Ok(Some(EBADF)); }
                let count = c.min(self.input.len() - self.taken);
                if count == 0 && c != 0 && !self.ended { return Ok(None); }
                if !self.owns(b, count) { return Ok(Some(EFAULT)); }
                unsafe { std::ptr::copy_nonoverlapping(self.input[self.taken..].as_ptr(), b as *mut u8, count) };
                self.taken += count;
                count as i64
            }
            // write(file, bytes, size)
            1 => self.write(a as u32, b, c).unwrap_or_else(|error| error),
            // mmap(at, size, protection, flags, file, offset): only fresh memory, anywhere
            9 => {
                if a != 0 || c != 3 || regs[R10] & 0x22 != 0x22 || b == 0 { return Ok(Some(EINVAL)); }
                match self.map(b) { Some(at) => at as i64, None => ENOMEM }
            }
            11 => self.unmap(a, b),
            // rt_sigaction: no signal ever comes
            13 => 0,
            // rt_sigprocmask(how, set, old, size): Rattle asks with a bad `how`, to see whether it can read `set`
            14 => if b != 0 && !self.owns(b, 8) { EFAULT } else if a as u32 > 2 && b != 0 { EINVAL } else { 0 },
            24 => 0,
            // mremap(at, size, new size, flags)
            25 => {
                if !self.maps.get(&a).is_some_and(|m| b <= m.size) || c < b { return Ok(Some(EFAULT)); }
                if c <= self.maps[&a].size { return Ok(Some(a as i64)); }
                match self.map(c) {
                    Some(at) => { unsafe { std::ptr::copy_nonoverlapping(a as *const u8, at as *mut u8, b) }; self.maps.remove(&a); at as i64 }
                    None => ENOMEM,
                }
            }
            // madvise: 4 makes the pages zero again, and the rest is only advice
            28 => {
                if c as u32 == 4 {
                    let size = b.div_ceil(PAGE) * PAGE;
                    if a % PAGE != 0 || !self.owns(a, size) { return Ok(Some(ENOMEM)); }
                    unsafe {
                        VirtualFree(a as *mut u8, size, DECOMMIT);
                        if VirtualAlloc(a as *mut u8, size, COMMIT, READ_WRITE).is_null() { return Err(Error::OutOfMemory); }
                    }
                }
                0
            }
            60 | 231 => return Err(Error::Exited(a as u8 as i32)),
            // getrlimit(resource, answer): the stack goes from its page above the strings down to its end
            97 => {
                if !self.owns(b, 16) { return Ok(Some(EFAULT)); }
                let low = self.stack.at as usize + UNDER_STACK;
                let top = (low + STACK + 14 + 9216) & !(PAGE - 1);
                let limit = if a as u32 == 3 { (top - low) as u64 } else { u64::MAX };
                unsafe { (b as *mut [u64; 2]).write_unaligned([limit, limit]) };
                0
            }
            // sysinfo(answer): sizes count in bytes
            99 => {
                if !self.owns(a, 112) { return Ok(Some(EFAULT)); }
                let mut words = [0u64; 14];
                words[4] = 16 << 30; // total memory, which only bounds the stack
                words[5] = 8 << 30;
                words[13] = 1;
                unsafe { (a as *mut [u64; 14]).write_unaligned(words) };
                0
            }
            // futex: there are no other threads to wake, or to be woken by
            202 => if b as u32 & 0x7F == 1 || b as u32 & 0x7F == 10 { 0 } else { return Err(Error::Deadlocked) },
            // clock_gettime(clock, answer)
            228 => {
                if !self.owns(b, 16) { return Ok(Some(EFAULT)); }
                let now = match a as u32 {
                    0 | 5 => std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default(),
                    1 | 4 | 6 | 7 => self.start.elapsed(),
                    _ => return Ok(Some(EINVAL)),
                };
                unsafe { (b as *mut [u64; 2]).write_unaligned([now.as_secs(), now.subsec_nanos() as u64]) };
                0
            }
            // pwritev2(file, buffers, count, ..), with which Rattle reports to standard error
            328 => {
                if c > 1024 || !self.owns(b, c * 16) { return Ok(Some(EFAULT)); }
                let mut sum = 0;
                for i in 0..c {
                    let [at, size] = unsafe { (b as *const [usize; 2]).add(i).read_unaligned() };
                    match self.write(a as u32, at, size) { Ok(n) => sum += n, Err(error) => return Ok(Some(if sum > 0 { sum } else { error })) }
                }
                sum
            }
            _ => ENOSYS,
        }))
    }

    fn write(&mut self, file: u32, at: usize, size: usize) -> Result<i64, i64> {
        if file != 1 && file != 2 { return Err(-9); }
        if !self.owns(at, size) { return Err(-14); }
        let bytes = if size == 0 { &[][..] } else { unsafe { std::slice::from_raw_parts(at as *const u8, size) } };
        if file == 1 { self.output.extend_from_slice(bytes) } else { let _ = std::io::Write::write_all(&mut std::io::stderr(), bytes); }
        Ok(size as i64)
    }

    fn map(&mut self, size: usize) -> Option<usize> {
        let pages = Pages::new(size.checked_add(PAGE - 1)? & !(PAGE - 1), RESERVE | COMMIT).ok()?;
        let at = pages.at as usize;
        self.maps.insert(at, pages);
        Some(at)
    }

    fn unmap(&mut self, at: usize, size: usize) -> i64 {
        const EINVAL: i64 = -22;
        if size == 0 || at % PAGE != 0 { return EINVAL; }
        let size = size.div_ceil(PAGE) * PAGE;
        if self.maps.get(&at).is_some_and(|m| m.size == size) { self.maps.remove(&at); return 0; }
        // Windows only gives back a whole mapping. Of a part, this frees the memory but keeps the addresses.
        let inside = self.maps.range(..=at).next_back().is_some_and(|(start, m)| at + size <= start + m.size);
        if inside { unsafe { VirtualFree(at as *mut u8, size, DECOMMIT) }; 0 } else { EINVAL }
    }
}
