//! Runs small Linux programs that are assembled here. They start as Rattle's do: `launch.rt` and `thread.rt` of its runtime,
//! instruction by instruction, but for the clock. With RATTLE_ELF set, `a_real_program` runs a program that Rattle made.
#![cfg(all(windows, target_arch = "x86_64"))]
use iced_x86::code_asm::*;
use rattle_windows::{Error, Program};

const TEXT: u64 = 0x1000;
const DATA: u64 = 0x10000;
const ZEROS: u64 = 256 << 20;
const BUFFER: u64 = DATA + 0x2000;
const TABLES: u64 = DATA + 0x100000;
const SETTINGS: u64 = DATA + 0x400;
const RESERVE: i32 = 256;

thread_local! { static START: std::cell::Cell<Option<CodeLabel>> = const { std::cell::Cell::new(None) }; }

/// Puts the address of a place in the file in a register, wherever the file was loaded.
fn at(a: &mut CodeAssembler, to: AsmRegister64, place: u64) -> Result<(), IcedError> {
    a.lea(to, ptr(START.get().unwrap()))?;
    a.lea(to, to + (place as i64 - TEXT as i64) as i32)
}

fn call(a: &mut CodeAssembler, number: u32) { a.mov(eax, number).unwrap(); a.syscall().unwrap(); }

/// Finds the top of the stack, asks for its limit, and claims it.
fn launch(a: &mut CodeAssembler) -> Result<(), IcedError> {
    fn keep_highest(a: &mut CodeAssembler) -> Result<(), IcedError> {
        let mut next = a.create_label();
        a.set_label(&mut next)?; a.mov(rax, qword_ptr(rdi))?; a.add(rdi, 8)?; a.cmp(rax, rsi)?; a.cmova(rsi, rax)?; a.cmp(rax, 0)?; a.jne(next)
    }
    fn skip_string(a: &mut CodeAssembler) -> Result<(), IcedError> {
        let mut next = a.create_label();
        a.set_label(&mut next)?; a.movzx(eax, byte_ptr(rsi))?; a.add(rsi, 1)?; a.cmp(rax, 0)?; a.jne(next)
    }
    a.mov(rbx, rsp)?;
    a.lea(rdi, rbx + 8)?; a.mov(esi, 0)?;
    keep_highest(a)?; a.mov(r8, rsi)?; skip_string(a)?;
    a.mov(rsi, r8)?; keep_highest(a)?; skip_string(a)?; skip_string(a)?;
    a.add(rsi, 9216)?; a.shr(rsi, 12)?; a.shl(rsi, 12)?; a.mov(rbp, rsi)?;
    at(a, rdi, SETTINGS)?; call(a, 99);
    a.mov(r13, 8u64 << 20)?; a.mov(r14, qword_ptr(rdi + 32))?; a.mov(rax, qword_ptr(rdi + 64))?; a.add(r14, rax)?; a.cmp(r14, r13)?; a.cmovb(r14, r13)?;
    a.mov(edi, 3)?; at(a, rsi, SETTINGS)?; call(a, 97);
    a.mov(r12, qword_ptr(rsi))?; a.cmp(rax, 0)?; a.cmovl(r12, r13)?; a.cmp(r12, r14)?; a.cmova(r12, r14)?; a.mov(r14, r12)?; a.cmova(r14, r13)?;
    let (mut again, mut claimed, mut room) = (a.create_label(), a.create_label(), a.create_label());
    a.set_label(&mut again)?;
    a.mov(rsi, r12)?; a.shr(rsi, 12)?; a.shl(rsi, 12)?; a.mov(rbx, rbp)?; a.sub(rbx, rsi)?; a.mov(rsi, rbx)?; a.add(rbx, 4096)?;
    a.lea(rcx, rbx + RESERVE)?; a.add(rcx, 16)?; a.cmp(rcx, rsp)?; a.jbe(room)?; a.int3()?;
    a.set_label(&mut room)?;
    a.mov(edi, 3)?; a.mov(edx, 0)?; a.mov(r10d, 8)?; call(a, 14);
    a.cmp(rax, -22)?; a.je(claimed)?; a.shr(r12, 1)?; a.jmp(again)?;
    a.set_label(&mut claimed)?;
    a.lea(r15, rbx + RESERVE)?; a.mov(ebp, 0)?; a.mov(r14d, 0)?;
    a.mov(edi, 13)?; at(a, rsi, SETTINGS)?; a.mov(edx, 0)?; a.mov(r10d, 8)?; call(a, 13);
    Ok(())
}

fn elf(body: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).unwrap();
    let mut start = a.create_label();
    a.set_label(&mut start).unwrap();
    START.set(Some(start));
    launch(&mut a).unwrap();
    body(&mut a).unwrap();
    wrap(&a.assemble(TEXT).unwrap())
}

fn wrap(code: &[u8]) -> Vec<u8> {
    assert!(code.len() < (DATA - TEXT) as usize);
    let mut f = b"\x7fELF\x02\x01\x01".to_vec();
    f.resize(16, 0);
    for (v, n) in [(3u64, 2), (62, 2), (1, 4), (TEXT, 8), (64, 8), (0, 8), (0, 4), (64, 2), (56, 2), (3, 2), (0, 2), (0, 2), (0, 2)] { f.extend(&v.to_le_bytes()[..n]); }
    for (flags, at, size, memory) in [(4u64, 0, 64 + 3 * 56, 64 + 3 * 56), (5, TEXT, code.len() as u64, code.len() as u64), (6, DATA, 16, ZEROS)] {
        for (v, n) in [(1u64, 4), (flags, 4), (at, 8), (at, 8), (at, 8), (size, 8), (memory, 8), (4096, 8)] { f.extend(&v.to_le_bytes()[..n]); }
    }
    f.resize(TEXT as usize, 0);
    f.extend(code);
    f.resize(DATA as usize, 0);
    f.extend(*b"data of 16 bytes");
    f
}

fn exit(a: &mut CodeAssembler, status: u32) -> Result<(), IcedError> { a.mov(edi, status)?; call(a, 231); a.ud2() }

/// Answers each request with its bytes, each changed. Before each call it fills the registers and the bytes below rsp, and then
/// checks that they are still there. It exits with 0 when its input ends.
fn changer() -> Vec<u8> {
    elf(|a| {
        let (mut next, mut bad, mut done, mut each) = (a.create_label(), a.create_label(), a.create_label(), a.create_label());
        a.mov(rbx, 0x1111_2222_3333_4444u64)?; a.mov(r12, 0x5555_6666_7777_8888u64)?;
        a.vmovq(xmm0, rbx)?; a.vpbroadcastq(ymm7, xmm0)?; a.vmovq(xmm1, r12)?; a.vpbroadcastq(ymm15, xmm1)?;
        a.set_label(&mut next)?;
        a.mov(qword_ptr(rsp - 8), rbx)?; a.mov(qword_ptr(rsp - 120), r12)?; a.mov(r8, rbx)?; a.mov(r9, r12)?;
        a.mov(edi, 0)?; at(a, rsi, BUFFER)?; a.mov(edx, 65536)?; call(a, 0);
        a.cmp(rax, 0)?; a.je(done)?; a.jl(bad)?;
        a.cmp(qword_ptr(rsp - 8), rbx)?; a.jne(bad)?; a.cmp(qword_ptr(rsp - 120), r12)?; a.jne(bad)?; a.cmp(r8, rbx)?; a.jne(bad)?; a.cmp(r9, r12)?; a.jne(bad)?;
        a.cmp(edx, 65536)?; a.jne(bad)?; a.cmp(edi, 0)?; a.jne(bad)?;
        for (y, x, want) in [(ymm7, xmm7, rbx), (ymm15, xmm15, r12)] {
            a.vextracti128(xmm2, y, 1)?; a.vpextrq(rcx, xmm2, 1)?; a.cmp(rcx, want)?; a.jne(bad)?; a.vmovq(rcx, x)?; a.cmp(rcx, want)?; a.jne(bad)?;
        }
        a.mov(rcx, rax)?;
        a.set_label(&mut each)?; a.xor(byte_ptr(rsi + rcx - 1), 0x5A)?; a.dec(rcx)?; a.jne(each)?;
        a.mov(rdx, rax)?; a.mov(edi, 1)?; call(a, 1);
        a.cmp(rax, rdx)?; a.je(next)?;
        a.set_label(&mut bad)?; exit(a, 99)?;
        a.set_label(&mut done)?; exit(a, 0)
    })
}

fn changed(bytes: &[u8]) -> Vec<u8> { bytes.iter().map(|b| b ^ 0x5A).collect() }

#[test]
fn answers_requests_and_keeps_registers() {
    let mut p = Program::new(&changer()).unwrap();
    assert_eq!(p.call(b"").unwrap(), b"");
    for n in [1usize, 2, 4095, 4096, 65535, 65536, 65537, 300_000] {
        let request: Vec<u8> = (0..n).map(|i| (i * 7 + n) as u8).collect();
        assert_eq!(p.call(&request).unwrap(), changed(&request));
    }
    assert_eq!(p.finish().unwrap(), (0, vec![]));
}

#[test]
fn the_host_keeps_its_own_registers() {
    let mut p = Program::new(&changer()).unwrap();
    let mut sums = [1.5f64, 2.5, 3.5, 4.5, 5.5, 6.5, 7.5, 8.5, 9.5, 10.5];
    for i in 0..2000u32 {
        let answer = p.call(&i.to_le_bytes()).unwrap();
        for (k, s) in sums.iter_mut().enumerate() { *s += answer[k % 4] as f64 - (i.to_le_bytes()[k % 4] ^ 0x5A) as f64; }
    }
    assert_eq!(sums, [1.5, 2.5, 3.5, 4.5, 5.5, 6.5, 7.5, 8.5, 9.5, 10.5]);
}

#[test]
fn many_threads_with_a_program_each() {
    let file = changer();
    std::thread::scope(|s| for t in 0..4u8 {
        let file = &file;
        s.spawn(move || {
            let mut p = Program::new(file).unwrap();
            for i in 0..5000u32 { let r = [t, i as u8, (i >> 8) as u8]; assert_eq!(p.call(&r).unwrap(), changed(&r)); }
        });
    });
    // and one that moves between threads
    let mut p = Program::new(&file).unwrap();
    p.call(b"here").unwrap();
    std::thread::spawn(move || assert_eq!(p.call(b"there").unwrap(), changed(b"there"))).join().unwrap();
}

#[test]
fn faults_become_errors_and_harm_nothing_else() {
    for (body, want) in [
        ((|a: &mut CodeAssembler| a.ud2()) as fn(&mut CodeAssembler) -> Result<(), IcedError>, Error::Panicked),
        (|a| a.int3(), Error::Overflowed),
        (|a| exit(a, 7), Error::Exited(7)),
        (|a| { a.mov(edi, 0)?; a.mov(esi, 0)?; call(a, 202); a.ud2() }, Error::Deadlocked),
    ] {
        let mut p = Program::new(&elf(body)).unwrap();
        assert_eq!(p.call(b"x").unwrap_err(), want);
        assert_eq!(p.call(b"x").unwrap_err(), want);
    }
    for body in [
        (|a: &mut CodeAssembler| { a.mov(eax, 0)?; a.mov(rax, qword_ptr(rax)) }) as fn(&mut CodeAssembler) -> Result<(), IcedError>,
        |a| { a.mov(ecx, 0)?; a.div(ecx) },
        |a| { at(a, rax, TEXT)?; a.mov(byte_ptr(rax), 1) }, // its code can't be written
        |a| { at(a, rax, DATA)?; a.jmp(rax) },              // nor its data run
    ] {
        let got = Program::new(&elf(body)).unwrap().call(b"").unwrap_err();
        assert!(matches!(got, Error::Crashed(..)), "{got:?}");
    }
    // A fault with rsp at the lowest address that Rattle allows: Windows needs room of its own below that.
    assert_eq!(Program::new(&elf(|a| { a.mov(rsp, r15)?; a.int3() })).unwrap().call(b"").unwrap_err(), Error::Overflowed);
    // The process's other faults still reach Rust.
    assert!(std::panic::catch_unwind(|| { let v: Vec<u8> = vec![]; v[std::hint::black_box(3)] }).is_err());
    let mut p = Program::new(&changer()).unwrap();
    assert_eq!(p.call(b"still").unwrap(), changed(b"still"));
}

#[test]
fn memory_calls() {
    let file = elf(|a| {
        let mut bad = a.create_label();
        // far into the zeros, which have no pages yet, both from the program and through a read
        at(a, rbx, TABLES + (200 << 20))?; a.cmp(qword_ptr(rbx), 0)?; a.jne(bad)?; a.mov(qword_ptr(rbx), 5)?; a.cmp(qword_ptr(rbx), 5)?; a.jne(bad)?;
        a.mov(edi, 0)?; at(a, rsi, TABLES + (100 << 20) + 4090)?; a.mov(edx, 12)?; call(a, 0); a.cmp(rax, 12)?; a.jne(bad)?;
        a.mov(edi, 1)?; call(a, 1);
        // map, use, grow, and find the bytes again
        a.mov(edi, 0)?; a.mov(esi, 300000)?; a.mov(edx, 3)?; a.mov(r10d, 0x22)?; a.mov(r8, -1i64)?; a.mov(r9d, 0)?; call(a, 9);
        a.cmp(rax, 0)?; a.jle(bad)?; a.mov(rbx, rax)?; a.mov(qword_ptr(rbx + 299992), 77)?;
        a.mov(rdi, rbx)?; a.mov(esi, 300000)?; a.mov(edx, 3 << 20)?; a.mov(r10d, 1)?; call(a, 25);
        a.cmp(rax, 0)?; a.jle(bad)?; a.mov(rbx, rax)?; a.cmp(qword_ptr(rbx + 299992), 77)?; a.jne(bad)?; a.mov(qword_ptr(rbx + (2 << 20)), 1)?;
        // discarding makes zeros
        a.mov(rdi, rbx)?; a.mov(esi, 3 << 20)?; a.mov(edx, 4)?; call(a, 28); a.cmp(rax, 0)?; a.jne(bad)?; a.cmp(qword_ptr(rbx + 299992), 0)?; a.jne(bad)?;
        a.mov(rdi, rbx)?; a.mov(esi, 3 << 20)?; call(a, 11); a.cmp(rax, 0)?; a.jne(bad)?;
        // refusals: a size that can't be, a thread, an unknown call, another's address
        a.mov(edi, 0)?; a.mov(rsi, 1u64 << 46)?; a.mov(edx, 3)?; a.mov(r10d, 0x22)?; call(a, 9); a.cmp(rax, -12)?; a.jne(bad)?;
        call(a, 56); a.cmp(rax, -38)?; a.jne(bad)?;
        call(a, 257); a.cmp(rax, -38)?; a.jne(bad)?;
        a.mov(edi, 1)?; a.mov(esi, 4096)?; a.mov(edx, 8)?; call(a, 1); a.cmp(rax, -14)?; a.jne(bad)?;
        a.mov(edi, 1)?; at(a, rsi, SETTINGS)?; call(a, 228); a.cmp(rax, 0)?; a.jne(bad)?;
        exit(a, 0)?;
        a.set_label(&mut bad)?; exit(a, 99)
    });
    let mut p = Program::new(&file).unwrap();
    assert_eq!(p.call(b"").unwrap(), b"");
    assert_eq!(p.call(b"twelve bytes").unwrap_err(), Error::Exited(0));
    assert_eq!(p.mapped(), 0);
}

#[test]
fn refuses_what_it_cannot_run() {
    let good = changer();
    for n in [0, 3, 17, 63, 100, 230, 5000] { assert!(matches!(Program::new(&good[..n]), Err(Error::Unsupported(_))), "{n}"); }
    let mut other = good.clone(); other[18] = 3; assert!(matches!(Program::new(&other), Err(Error::Unsupported(_))));
    // a system call whose number is not set just before it could not be replaced
    assert!(matches!(Program::new(&elf(|a| { a.mov(eax, 1)?; a.nop()?; a.syscall() })), Err(Error::Unsupported(_))));
    // any one byte of the headers changed: an error or a program, but never a crash of the host
    for at in 0..64 + 3 * 56 { for v in [0u8, 1, 0x7F, 0xFF] { let mut f = good.clone(); f[at] = v; let _ = Program::new(&f); } }
}

#[test]
fn a_real_program() {
    let Ok(path) = std::env::var("RATTLE_ELF") else { eprintln!("RATTLE_ELF is not set, so no program of Rattle's was run"); return };
    let mut p = Program::new(&std::fs::read(path).unwrap()).unwrap();
    for text in ["hello\n".to_string(), "x".repeat(100_000)] { assert_eq!(p.call(text.as_bytes()).unwrap(), text.as_bytes()); }
    assert_eq!(p.finish().unwrap(), (0, vec![]));
}

/// `cargo test --release -- --ignored --nocapture speed`
#[test]
#[ignore]
fn speed() {
    let file = changer();
    let t = std::time::Instant::now();
    for _ in 0..200 { Program::new(&file).unwrap().call(b"x").unwrap(); }
    println!("load, start and one answer: {:.1} us", t.elapsed().as_secs_f64() * 1e6 / 200.0);
    let mut p = Program::new(&file).unwrap();
    for n in [16usize, 4096, 65536] {
        let r = vec![1u8; n]; let k = 2_000_000 / (n + 200);
        let t = std::time::Instant::now();
        for _ in 0..k { std::hint::black_box(p.call(&r).unwrap()); }
        println!("round trip with {n} bytes: {:.2} us", t.elapsed().as_secs_f64() * 1e6 / k as f64);
    }
}
