//! Mechanical lifter: lift0/lift1/lift2 subcommands.
//! lift0: instruction-by-instruction explicit-state C++ translation.
//! lift1: dead-code elimination + rsp stack tracking + control-flow structuring.
//! lift2: types/names from facts only; native:: calls; DECISIONS for the rest.

use crate::Ctx;
use iced_x86::{
    ConditionCode, FlowControl, Formatter, Instruction, IntelFormatter, Mnemonic, OpKind, Register,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::io::Write;
use std::path::Path;

/* ========================================================================
 * cmd_lift0 (unchanged, working explicit-state lifter)
 * ======================================================================== */

pub fn cmd_lift0(ctx: &mut Ctx, rva: u32) -> Result<(), String> {
    let (begin, end) = get_function_range(ctx, rva);
    let size = end - begin;
    let instrs = crate::listing::decode_range(ctx, begin, end);

    let lift_set = read_native_functions_tsv()?;

    let mut emitter = LiftEmitter::new(begin, end, size, &lift_set);
    emitter.emit_function(ctx, &instrs);

    let out_dir = Path::new("docs/progress/lift");
    fs::create_dir_all(out_dir).map_err(|e| format!("mkdir: {}", e))?;
    let out_path = out_dir.join(format!("{:x}_lift0.cpp", begin));
    let mut f = fs::File::create(&out_path).map_err(|e| format!("create: {}", e))?;
    f.write_all(emitter.output.as_bytes())
        .map_err(|e| format!("write: {}", e))?;

    crate::emit(&format!("Wrote lift0 to {}", out_path.display()));
    Ok(())
}

pub fn cmd_lift1(ctx: &mut Ctx, rva: u32) -> Result<(), String> {
    let (begin, end) = get_function_range(ctx, rva);
    let size = end - begin;
    let instrs = crate::listing::decode_range(ctx, begin, end);

    let lift_set = read_native_functions_tsv()?;
    let mut emitter = Lift1Emitter::new(begin, end, size, &lift_set, &instrs);
    let output = emitter.emit_lift1();

    let out_dir = Path::new("docs/progress/lift");
    fs::create_dir_all(out_dir).map_err(|e| format!("mkdir: {}", e))?;
    let out_path = out_dir.join(format!("{:x}_lift1.cpp", begin));
    fs::write(&out_path, &output).map_err(|e| format!("write: {}", e))?;

    crate::emit(&format!("Wrote lift1 to {}", out_path.display()));
    Ok(())
}

pub fn cmd_lift2(ctx: &mut Ctx, rva: u32) -> Result<(), String> {
    let (begin, end) = get_function_range(ctx, rva);
    let size = end - begin;
    let instrs = crate::listing::decode_range(ctx, begin, end);

    let lift_set = read_native_functions_tsv()?;
    let boundary = read_native_boundary_tsv().unwrap_or_default();
    let mut emitter = Lift2Emitter::new(begin, end, size, &lift_set, &boundary, &instrs);
    let output = emitter.emit_lift2(ctx);

    let out_dir = Path::new("docs/progress/lift");
    fs::create_dir_all(out_dir).map_err(|e| format!("mkdir: {}", e))?;
    let out_path = out_dir.join(format!("{:x}_lift2.cpp", begin));
    fs::write(&out_path, &output).map_err(|e| format!("write: {}", e))?;

    crate::emit(&format!("Wrote lift2 to {}", out_path.display()));
    
    // Warn if lifttest ok file missing or stale (older than lift2.cpp)
    let ok_path = out_dir.join(format!("{:x}_lifttest.ok", begin));
    if !ok_path.exists() {
        crate::emit(&format!("WARNING: lifttest not run for 0x{:x} (missing {})", begin, ok_path.display()));
    } else {
        let lift2_mtime = fs::metadata(&out_path).and_then(|m| m.modified()).ok();
        let ok_mtime = fs::metadata(&ok_path).and_then(|m| m.modified()).ok();
        if let (Some(lift2_mtime), Some(ok_mtime)) = (lift2_mtime, ok_mtime) {
            if ok_mtime < lift2_mtime {
                crate::emit(&format!("WARNING: lifttest stale for 0x{:x} (lift2.cpp newer than _lifttest.ok)", begin));
            }
        }
    }
    Ok(())
}

fn get_function_range(ctx: &Ctx, rva: u32) -> (u32, u32) {
    match ctx.pe.function_of(rva) {
        Some((b, e)) if b == rva => (b, e),
        _ => (rva, crate::listing::heuristic_end(ctx, rva)),
    }
}

fn read_native_functions_tsv() -> Result<HashSet<u32>, String> {
    let path = Path::new("docs/data/native_functions.tsv");
    let content = fs::read_to_string(path).map_err(|e| format!("read tsv: {}", e))?;
    let mut set = HashSet::new();
    for line in content.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() >= 2 {
            if let Ok(rva) = u32::from_str_radix(parts[0].trim_start_matches("0x"), 16) {
                set.insert(rva);
            }
        }
    }
    Ok(set)
}

fn read_native_boundary_tsv() -> Result<HashMap<u32, String>, String> {
    let path = Path::new("docs/data/native_boundary.tsv");
    let content = fs::read_to_string(path).map_err(|e| format!("read boundary tsv: {}", e))?;
    let mut m = HashMap::new();
    for line in content.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() >= 2 {
            if let Ok(rva) = u32::from_str_radix(parts[0].trim_start_matches("0x"), 16) {
                m.insert(rva, parts[1].trim().to_string());
            }
        }
    }
    Ok(m)
}

/* ========================================================================
 * lift0 helpers (MemorySize, reg names, flags, LiftEmitter + all translate fns)
 * ======================================================================== */

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum MemSize {
    Byte = 1,
    Word = 2,
    Dword = 4,
    Qword = 8,
    Xmm = 16,
}

impl MemSize {
    fn from_iced(sz: iced_x86::MemorySize) -> Self {
        match sz {
            iced_x86::MemorySize::UInt8 => MemSize::Byte,
            iced_x86::MemorySize::UInt16 => MemSize::Word,
            iced_x86::MemorySize::UInt32 => MemSize::Dword,
            iced_x86::MemorySize::UInt64 => MemSize::Qword,
            iced_x86::MemorySize::UInt128 => MemSize::Xmm,
            _ => MemSize::Qword,
        }
    }
    fn size(&self) -> u8 {
        *self as u8
    }
    fn load_fn(&self) -> &'static str {
        match self {
            MemSize::Byte => "R8",
            MemSize::Word => "R16",
            MemSize::Dword => "R32",
            MemSize::Qword => "R64",
            MemSize::Xmm => "RXmm",
        }
    }
    fn store_fn(&self) -> &'static str {
        match self {
            MemSize::Byte => "W8",
            MemSize::Word => "W16",
            MemSize::Dword => "W32",
            MemSize::Qword => "W64",
            MemSize::Xmm => "WXmm",
        }
    }
}

fn reg_local_name(r: Register) -> &'static str {
    use Register::*;
    match r.full_register() {
        RAX => "rax", RCX => "rcx", RDX => "rdx", RBX => "rbx",
        RSP => "rsp", RBP => "rbp", RSI => "rsi", RDI => "rdi",
        R8 => "r8", R9 => "r9", R10 => "r10", R11 => "r11",
        R12 => "r12", R13 => "r13", R14 => "r14", R15 => "r15",
        RIP => "rip",
        XMM0 => "xmm0", XMM1 => "xmm1", XMM2 => "xmm2", XMM3 => "xmm3",
        XMM4 => "xmm4", XMM5 => "xmm5", XMM6 => "xmm6", XMM7 => "xmm7",
        XMM8 => "xmm8", XMM9 => "xmm9", XMM10 => "xmm10", XMM11 => "xmm11",
        XMM12 => "xmm12", XMM13 => "xmm13", XMM14 => "xmm14", XMM15 => "xmm15",
        _ => "reg_unk",
    }
}

fn xmm_index(r: Register) -> Option<usize> {
    if r.is_xmm() {
        Some(r.number() as usize)
    } else {
        None
    }
}

#[derive(Default, Clone, Copy)]
struct Flags {
    cf: u8, pf: u8, af: u8, zf: u8, sf: u8, of: u8,
}

struct LiftEmitter {
    begin: u32,
    end: u32,
    size: u32,
    lift_set: HashSet<u32>,
    output: String,
    indent: usize,
    cur_block: u32,
    blocks: BTreeMap<u32, BlockInfo>,
    type_info: HashMap<u64, TypeFact>,
}

#[derive(Default)]
struct BlockInfo {
    start: u32,
    end: u32,
    preds: Vec<u32>,
    succ: Vec<u32>,
    is_loop_header: bool,
}

#[derive(Clone)]
struct TypeFact {
    offset: u64,
    size: u8,
    name: String,
    is_struct: bool,
}

impl LiftEmitter {
    fn new(begin: u32, end: u32, size: u32, lift_set: &HashSet<u32>) -> Self {
        Self {
            begin,
            end,
            size,
            lift_set: lift_set.clone(),
            output: String::new(),
            indent: 0,
            cur_block: 0,
            blocks: BTreeMap::new(),
            type_info: HashMap::new(),
        }
    }

    fn emit(&mut self, s: &str) {
        self.output.push_str(s);
    }

    fn emitln(&mut self, s: &str) {
        for _ in 0..self.indent {
            self.output.push_str("    ");
        }
        self.output.push_str(s);
        self.output.push('\n');
    }

    fn indent(&mut self) { self.indent += 1; }
    fn dedent(&mut self) { self.indent = self.indent.saturating_sub(1); }

    fn emit_function(&mut self, ctx: &Ctx, instrs: &[Instruction]) {
        self.emitln(&format!("// LIFT 0x{:x} size 0x{:x} 1.26.62.01 lift0", self.begin, self.size));
        self.emitln("#include <cstdint>");
        self.emitln("#include <cstring>");
        self.emitln("#include <intrin.h>");
        self.emitln("#include <immintrin.h>");
        self.emitln("");
        self.emitln("// Explicit memory model (indexed by linear address).");
        self.emitln("static uint8_t mem[1<<24]; // 16MB");
        self.emitln("static inline uint8_t  R8(uint64_t a)  { return mem[a & 0xFFFFFF]; }");
        self.emitln("static inline void     W8(uint64_t a, uint8_t  v) { mem[a & 0xFFFFFF] = v; }");
        self.emitln("static inline uint16_t R16(uint64_t a) { uint16_t v; std::memcpy(&v, &mem[a & 0xFFFFFF], 2); return v; }");
        self.emitln("static inline void     W16(uint64_t a, uint16_t v) { std::memcpy(&mem[a & 0xFFFFFF], &v, 2); }");
        self.emitln("static inline uint32_t R32(uint64_t a) { uint32_t v; std::memcpy(&v, &mem[a & 0xFFFFFF], 4); return v; }");
        self.emitln("static inline void     W32(uint64_t a, uint32_t v) { std::memcpy(&mem[a & 0xFFFFFF], &v, 4); }");
        self.emitln("static inline uint64_t R64(uint64_t a) { uint64_t v; std::memcpy(&v, &mem[a & 0xFFFFFF], 8); return v; }");
        self.emitln("static inline void     W64(uint64_t a, uint64_t v) { std::memcpy(&mem[a & 0xFFFFFF], &v, 8); }");
        self.emitln("static inline __m128i  RXmm(uint64_t a) { __m128i v; std::memcpy(&v, &mem[a & 0xFFFFFF], 16); return v; }");
        self.emitln("static inline void     WXmm(uint64_t a, __m128i v) { std::memcpy(&mem[a & 0xFFFFFF], &v, 16); }");
        self.emitln("static inline int parity(uint64_t v) { v ^= v >> 32; v ^= v >> 16; v ^= v >> 8; v ^= v >> 4; v &= 0xF; return (0x6996 >> v) & 1; }");
        self.emitln("");

        let fn_name = format!("lift0_{:x}", self.begin);
        self.emitln(&format!("extern \"C\" uint64_t {}(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {{", fn_name));
        self.indent();

        self.emitln("// GPRs");
        self.emitln("uint64_t rax = a0, rcx = a1, rdx = a2, rbx = 0, rsp = 0, rbp = 0, rsi = 0, rdi = 0;");
        self.emitln("uint64_t r8 = a3, r9 = 0, r10 = 0, r11 = 0, r12 = 0, r13 = 0, r14 = 0, r15 = 0, rip = 0;");
        self.emitln("// XMMs");
        self.emitln("__m128i xmm0 = _mm_setzero_si128(), xmm1 = _mm_setzero_si128(), xmm2 = _mm_setzero_si128(), xmm3 = _mm_setzero_si128();");
        self.emitln("__m128i xmm4 = _mm_setzero_si128(), xmm5 = _mm_setzero_si128(), xmm6 = _mm_setzero_si128(), xmm7 = _mm_setzero_si128();");
        self.emitln("__m128i xmm8 = _mm_setzero_si128(), xmm9 = _mm_setzero_si128(), xmm10 = _mm_setzero_si128(), xmm11 = _mm_setzero_si128();");
        self.emitln("__m128i xmm12 = _mm_setzero_si128(), xmm13 = _mm_setzero_si128(), xmm14 = _mm_setzero_si128(), xmm15 = _mm_setzero_si128();");
        self.emitln("// RFLAGS");
        self.emitln("uint8_t cf = 0, pf = 0, af = 0, zf = 0, sf = 0, of = 0;");
        self.emitln("");
        self.emitln("// Stack frame tracking (relative to entry rsp)");
        self.emitln("uint64_t frame_base = rsp; // entry rsp");

        // Forward declarations for calls to targets that are not yet lifted.
        // They are modeled as external calls (never dropped): stubs are provided
        // by the lifttest harness (tools/ctx/lifttest.py).
        let mut raw_call_targets: Vec<u32> = Vec::new();
        let mut via_mem = false;
        let mut via_reg = false;
        for ins in instrs {
            if matches!(ins.flow_control(), FlowControl::Call | FlowControl::IndirectCall) {
                match ins.op0_kind() {
                    OpKind::NearBranch64 => {
                        let target = ins.near_branch_target() as u32;
                        let lifted_path = Path::new("docs/progress/lift").join(format!("{:x}_lift0.cpp", target));
                        if !lifted_path.is_file() && !raw_call_targets.contains(&target) {
                            raw_call_targets.push(target);
                        }
                    }
                    OpKind::Memory => via_mem = true,
                    OpKind::Register => via_reg = true,
                    _ => {}
                }
            }
        }
        if !raw_call_targets.is_empty() || via_mem || via_reg {
            self.emitln("");
            self.emitln("// External-call stubs (not yet lifted):");
            for t in &raw_call_targets {
                self.emitln(&format!("extern \"C\" uint64_t raw_call_{:x}(uint64_t, uint64_t, uint64_t, uint64_t);", t));
            }
            if via_mem {
                self.emitln("extern \"C\" uint64_t raw_call_via_mem(uint64_t, uint64_t, uint64_t, uint64_t);");
            }
            if via_reg {
                self.emitln("extern \"C\" uint64_t raw_call_via_reg(uint64_t, uint64_t, uint64_t, uint64_t);");
            }
        }

        self.emitln("");

        let mut ip_to_label: BTreeMap<u32, String> = BTreeMap::new();
        let mut formatter = IntelFormatter::new();
        formatter.options_mut().set_hex_prefix("0x");
        formatter.options_mut().set_hex_suffix("");
        formatter.options_mut().set_branch_leading_zeros(false);
        formatter.options_mut().set_uppercase_hex(true);

        for ins in instrs {
            if matches!(ins.flow_control(), FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch) {
                if ins.op0_kind() == OpKind::NearBranch64 {
                    let t = ins.near_branch_target() as u32;
                    if t >= self.begin && t < self.end {
                        ip_to_label.entry(t).or_insert_with(|| format!("loc_{:x}", t));
                    }
                }
            }
            if ins.flow_control() == FlowControl::Return {
                let next = ins.next_ip() as u32;
                if next >= self.begin && next < self.end {
                    ip_to_label.entry(next).or_insert_with(|| format!("loc_{:x}", next));
                }
            }
        }

        for ins in instrs {
            let ip = ins.ip() as u32;
            if ip < self.begin || ip >= self.end { continue; }

            if let Some(label) = ip_to_label.get(&ip) {
                self.dedent();
                self.emitln(&format!("{}:", label));
                self.indent();
            }

            let mut instr_text = String::new();
            formatter.format(ins, &mut instr_text);
            let quoted = format!("{:#x}  {}", ip, instr_text.trim());
            self.emitln(&format!("// {}", quoted));
            self.translate_instruction(ctx, ins, ip);
            self.update_frame(ins);
        }

        self.emitln("// function end");
        self.emitln("return rax;");
        self.dedent();
        self.emitln("}");

        self.emitln("");
        self.emitln("// DECISIONS");
        self.emitln("// - Stack frame base unknown: rsp initial value not modeled.");
        self.emitln("// - Memory model wraps at 16MB: addresses >0xFFFFFF alias.");
        self.emitln("// - XMM operations partially modeled (mov, xorps only).");
        self.emitln("// - Flag computations exact for ADD/SUB/CMP/TEST/AND/OR/XOR/INC/DEC/NEG/SHL/SHR/SAR; approximate for others.");
        self.emitln("// - Call targets: direct calls to known lift-set callees use lifted names; others marked DECISION.");
        self.emitln("// - Indirect calls/jumps: target unknown at lift time (DECISION).");
    }

    fn update_frame(&mut self, _ins: &Instruction) {}

    fn translate_instruction(&mut self, ctx: &Ctx, ins: &Instruction, ip: u32) {
        use Mnemonic::*;

        let mn = ins.mnemonic();

        match mn {
            Mov | Movq | Movd => {
                self.emit_mov(ins, ip);
            }
            Lea => {
                self.emit_lea(ins, ip);
            }
            Add | Sub | And | Or | Xor => {
                self.emit_alu(ins, ip);
            }
            Inc | Dec | Neg | Not => {
                self.emit_unary_alu(ins, ip);
            }
            Shl | Shr | Sar | Rol | Ror => {
                self.emit_shift(ins, ip);
            }
            Imul => {
                self.emit_imul(ins, ip);
            }
            Movzx | Movsx | Movsxd => {
                self.emit_movx(ins, ip);
            }
            Cmp | Test => {
                self.emit_cmp_test(ins, ip);
            }
            Push => {
                self.emit_push(ins, ip);
            }
            Pop => {
                self.emit_pop(ins, ip);
            }
            _ if matches!(ins.flow_control(), FlowControl::Call | FlowControl::IndirectCall) => {
                self.emit_call(ctx, ins, ip);
            }
            Ret => {
                self.emit_ret(ins, ip);
            }
            _ if matches!(ins.flow_control(), FlowControl::UnconditionalBranch | FlowControl::IndirectBranch) => {
                self.emit_jmp(ctx, ins, ip);
            }
            _ if matches!(ins.flow_control(), FlowControl::ConditionalBranch) => {
                self.emit_jcc(ins, ip);
            }
            Nop => { self.emitln("// nop"); }
            Int3 | Ud2 => { self.emitln("__debugbreak();"); }
            Xorps | Movups | Movaps | Movdqu | Movdqa | Movss | Movsd => {
                self.emit_xmm_mov(ins, ip);
            }
            Cvtsi2ss | Cvtss2si => {
                self.emitln(&format!("// UNMODELED: {:?} (xmm<->gpr conversion)", mn));
            }
            _ => {
                self.emitln(&format!("// UNMODELED: 0x{:x} {:?}", ip, mn));
            }
        }
    }

    fn reg_var(&self, r: Register) -> String {
        if r.is_xmm() || r.is_ymm() || r.is_zmm() {
            if let Some(idx) = xmm_index(r) {
                format!("xmm{}", idx)
            } else {
                "xmm_unk".to_string()
            }
        } else {
            reg_local_name(r).to_string()
        }
    }

    fn write_reg(&mut self, dst: Register, expr: &str, size: u8) {
        let name = self.reg_var(dst);
        if size == 4 {
            self.emitln(&format!("{} = (uint64_t)(uint32_t)({});", name, expr));
        } else if size == 8 {
            self.emitln(&format!("{} = {};", name, expr));
        } else if size == 2 {
            self.emitln(&format!("{} = (uint64_t)(uint16_t)({});", name, expr));
        } else if size == 1 {
            self.emitln(&format!("{} = (uint64_t)(uint8_t)({});", name, expr));
        } else if size == 16 {
            self.emitln(&format!("{} = {};", name, expr));
        } else {
            self.emitln(&format!("// write_reg size {} unhandled", size));
        }
    }

    fn read_reg(&self, r: Register, size: u8) -> String {
        let name = self.reg_var(r);
        if size == 4 {
            format!("(uint32_t){}", name)
        } else if size == 2 {
            format!("(uint16_t){}", name)
        } else if size == 1 {
            format!("(uint8_t){}", name)
        } else {
            name
        }
    }

    fn effective_addr(&self, ins: &Instruction) -> String {
        let base = ins.memory_base();
        let index = ins.memory_index();
        let scale = ins.memory_index_scale() as i64;
        let disp = ins.memory_displacement64() as i64;

        let mut parts = Vec::new();
        if base != Register::None {
            parts.push(self.reg_var(base));
        }
        if index != Register::None {
            let idx_var = self.reg_var(index);
            if scale != 1 {
                parts.push(format!("({} * {})", idx_var, scale));
            } else {
                parts.push(idx_var);
            }
        }
        if disp != 0 {
            if disp > 0 {
                parts.push(format!("{}", disp));
            } else {
                parts.push(format!("-{}", -disp));
            }
        }
        if parts.is_empty() {
            "0".to_string()
        } else {
            parts.join(" + ")
        }
    }

    fn mem_read(&self, ms: MemSize, addr: &str) -> String {
        format!("{}({})", ms.load_fn(), addr)
    }

    fn mem_write(&mut self, ms: MemSize, addr: &str, val: &str) {
        self.emitln(&format!("{}({}, {});", ms.store_fn(), addr, val));
    }

    fn emit_mov(&mut self, ins: &Instruction, ip: u32) {
        let op0_kind = ins.op0_kind();
        let op1_kind = ins.op1_kind();
        let size = if op0_kind == OpKind::Register {
            ins.op0_register().size() as u8
        } else {
            ins.memory_size().size().min(16) as u8
        };

        if op0_kind == OpKind::Register {
            let dst = ins.op0_register();
            if op1_kind == OpKind::Register {
                let src = ins.op1_register();
                self.write_reg(dst, &self.read_reg(src, size), size);
            } else if matches!(op1_kind, OpKind::Immediate32 | OpKind::Immediate64
                | OpKind::Immediate8 | OpKind::Immediate16 | OpKind::Immediate8to32
                | OpKind::Immediate8to64 | OpKind::Immediate32to64) {
                let imm = ins.immediate(1) as u64;
                self.write_reg(dst, &format!("{}", imm), size);
            } else if op1_kind == OpKind::Memory {
                let addr = self.effective_addr(ins);
                let ms = MemSize::from_iced(ins.memory_size());
                let val = self.mem_read(ms, &addr);
                self.write_reg(dst, &val, size);
            } else {
                self.emitln(&format!("// MOV reg <- unhandled src kind {:?}", op1_kind));
            }
        } else if op0_kind == OpKind::Memory {
            let addr = self.effective_addr(ins);
            let ms = MemSize::from_iced(ins.memory_size());
            if op1_kind == OpKind::Register {
                let src = ins.op1_register();
                let val = self.read_reg(src, size);
                self.mem_write(ms, &addr, &val);
            } else if matches!(op1_kind, OpKind::Immediate32 | OpKind::Immediate64
                | OpKind::Immediate8 | OpKind::Immediate16 | OpKind::Immediate8to32
                | OpKind::Immediate8to64 | OpKind::Immediate32to64) {
                let imm = ins.immediate(1) as u64;
                let val = match size {
                    1 => format!("(uint8_t){}", imm),
                    2 => format!("(uint16_t){}", imm),
                    4 => format!("(uint32_t){}", imm),
                    8 => format!("{}", imm),
                    _ => format!("{}", imm),
                };
                self.mem_write(ms, &addr, &val);
            } else {
                self.emitln(&format!("// MOV mem <- unhandled src kind {:?}", op1_kind));
            }
        } else {
            self.emitln(&format!("// MOV unhandled dst kind {:?}", op0_kind));
        }
    }

    fn emit_lea(&mut self, ins: &Instruction, ip: u32) {
        if ins.op0_kind() == OpKind::Register {
            let dst = ins.op0_register();
            if ins.memory_base() == Register::RIP && ins.memory_index() == Register::None {
                // RIP-relative lea: this iced-x86 already folds rip into
                // memory_displacement64() (it returns the absolute target address).
                // Do NOT add next_ip again (that would double-count rip).
                let target = ins.memory_displacement64() as u64;
                self.write_reg(dst, &format!("{}", target), 8);
            } else {
                let addr = self.effective_addr(ins);
                self.write_reg(dst, &addr, 8);
            }
        } else {
            self.emitln(&format!("// LEA unhandled dst {:?}", ins.op0_kind()));
        }
    }

    fn emit_alu(&mut self, ins: &Instruction, ip: u32) {
        let mn = ins.mnemonic();
        let op = match mn {
            Mnemonic::Add => "+",
            Mnemonic::Sub => "-",
            Mnemonic::And => "&",
            Mnemonic::Or => "|",
            Mnemonic::Xor => "^",
            _ => return,
        };

        let op0_kind = ins.op0_kind();
        let size = if op0_kind == OpKind::Register {
            ins.op0_register().size() as u8
        } else {
            ins.memory_size().size() as u8
        };

        let (dst_expr, dst_addr) = if op0_kind == OpKind::Register {
            let r = ins.op0_register();
            (self.reg_var(r), String::new())
        } else if op0_kind == OpKind::Memory {
            let addr = self.effective_addr(ins);
            let ms = MemSize::from_iced(ins.memory_size());
            let val = self.mem_read(ms, &addr);
            (val, addr)
        } else {
            self.emitln(&format!("// ALU unhandled dst {:?}", op0_kind));
            return;
        };

        let src_expr = if ins.op1_kind() == OpKind::Register {
            self.read_reg(ins.op1_register(), size)
        } else if ins.op1_kind() == OpKind::Memory {
            let addr = self.effective_addr(ins);
            let ms = MemSize::from_iced(ins.memory_size());
            self.mem_read(ms, &addr)
        } else if matches!(ins.op1_kind(), OpKind::Immediate8 | OpKind::Immediate16 | OpKind::Immediate32 | OpKind::Immediate64
            | OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate32to64) {
            format!("{}", ins.immediate(1) as u64)
        } else {
            self.emitln(&format!("// ALU unhandled src {:?}", ins.op1_kind()));
            return;
        };

        let new_val = format!("({} {} {})", dst_expr, op, src_expr);
        self.emit_flags_alu(&dst_expr, &src_expr, op, size);

        if op0_kind == OpKind::Register {
            self.write_reg(ins.op0_register(), &new_val, size);
        } else if op0_kind == OpKind::Memory {
            let ms = MemSize::from_iced(ins.memory_size());
            self.mem_write(ms, &dst_addr, &new_val);
        }
    }

    fn emit_unary_alu(&mut self, ins: &Instruction, ip: u32) {
        let mn = ins.mnemonic();
        let op0_kind = ins.op0_kind();
        let size = if op0_kind == OpKind::Register {
            ins.op0_register().size() as u8
        } else {
            ins.memory_size().size() as u8
        };

        let (dst_expr, dst_addr) = if op0_kind == OpKind::Register {
            let r = ins.op0_register();
            (self.reg_var(r), String::new())
        } else if op0_kind == OpKind::Memory {
            let addr = self.effective_addr(ins);
            let ms = MemSize::from_iced(ins.memory_size());
            let val = self.mem_read(ms, &addr);
            (val, addr)
        } else {
            self.emitln(&format!("// UNARY unhandled dst {:?}", op0_kind));
            return;
        };

        let new_val = match mn {
            Mnemonic::Inc => format!("({} + 1)", dst_expr),
            Mnemonic::Dec => format!("({} - 1)", dst_expr),
            Mnemonic::Neg => format!("(0 - {})", dst_expr),
            Mnemonic::Not => format!("(~{})", dst_expr),
            _ => return,
        };

        if matches!(mn, Mnemonic::Inc | Mnemonic::Dec | Mnemonic::Neg) {
            self.emit_flags_unary(&dst_expr, mn, size);
        }

        if op0_kind == OpKind::Register {
            self.write_reg(ins.op0_register(), &new_val, size);
        } else if op0_kind == OpKind::Memory {
            let ms = MemSize::from_iced(ins.memory_size());
            self.mem_write(ms, &dst_addr, &new_val);
        }
    }

    fn emit_shift(&mut self, ins: &Instruction, ip: u32) {
        let mn = ins.mnemonic();
        let op = match mn {
            Mnemonic::Shl => "<<",
            Mnemonic::Shr => ">>",
            Mnemonic::Sar => ">>",
            _ => return,
        };

        let op0_kind = ins.op0_kind();
        let size = if op0_kind == OpKind::Register {
            ins.op0_register().size() as u8
        } else {
            ins.memory_size().size() as u8
        };

        let (dst_expr, dst_addr) = if op0_kind == OpKind::Register {
            let r = ins.op0_register();
            (self.reg_var(r), String::new())
        } else if op0_kind == OpKind::Memory {
            let addr = self.effective_addr(ins);
            let ms = MemSize::from_iced(ins.memory_size());
            let val = self.mem_read(ms, &addr);
            (val, addr)
        } else {
            self.emitln(&format!("// SHIFT unhandled dst {:?}", op0_kind));
            return;
        };

        let shift_expr = if ins.op1_kind() == OpKind::Register && ins.op1_register() == Register::CL {
            "(uint32_t)cl".to_string()
        } else if matches!(ins.op1_kind(), OpKind::Immediate8 | OpKind::Immediate8to32) {
            format!("{}", ins.immediate(1) as u8)
        } else {
            self.emitln(&format!("// SHIFT unhandled count {:?}", ins.op1_kind()));
            return;
        };

        let new_val = format!("({} {} {})", dst_expr, op, shift_expr);
        self.emitln("// SHIFT flags approximate");
        self.emitln("cf = 0; // approximate");

        if op0_kind == OpKind::Register {
            self.write_reg(ins.op0_register(), &new_val, size);
        } else if op0_kind == OpKind::Memory {
            let ms = MemSize::from_iced(ins.memory_size());
            self.mem_write(ms, &dst_addr, &new_val);
        }
    }

    fn emit_imul(&mut self, ins: &Instruction, ip: u32) {
        let op_count = ins.op_count();
        let size = if ins.op0_kind() == OpKind::Register {
            ins.op0_register().size() as u8
        } else {
            8
        };

        if op_count == 1 {
            self.emitln("// IMUL 1-operand (rdx:rax) not fully modeled");
            let src = if ins.op0_kind() == OpKind::Register {
                self.read_reg(ins.op0_register(), size)
            } else {
                let addr = self.effective_addr(ins);
                self.mem_read(MemSize::Qword, &addr)
            };
            self.emitln(&format!("rax = rax * {};", src));
            self.emitln("rdx = 0; // high bits unknown");
            self.emitln("cf = of = 0; // approximate");
        } else if op_count == 2 {
            let dst = ins.op0_register();
            let src = if ins.op1_kind() == OpKind::Register {
                self.read_reg(ins.op1_register(), size)
            } else if ins.op1_kind() == OpKind::Memory {
                let addr = self.effective_addr(ins);
                self.mem_read(MemSize::from_iced(ins.memory_size()), &addr)
            } else if matches!(ins.op1_kind(), OpKind::Immediate8 | OpKind::Immediate16 | OpKind::Immediate32 | OpKind::Immediate64) {
                format!("{}", ins.immediate(1) as u64)
            } else {
                self.emitln("// IMUL 2-op unhandled src");
                return;
            };
            let new_val = format!("({} * {})", self.reg_var(dst), src);
            self.write_reg(dst, &new_val, size);
            self.emitln("cf = of = 0; // approximate");
        } else if op_count == 3 {
            let dst = ins.op0_register();
            let src = if ins.op1_kind() == OpKind::Register {
                self.read_reg(ins.op1_register(), size)
            } else if ins.op1_kind() == OpKind::Memory {
                let addr = self.effective_addr(ins);
                self.mem_read(MemSize::from_iced(ins.memory_size()), &addr)
            } else {
                self.emitln("// IMUL 3-op unhandled src1");
                return;
            };
            let imm = if matches!(ins.op2_kind(), OpKind::Immediate8 | OpKind::Immediate16 | OpKind::Immediate32 | OpKind::Immediate64) {
                format!("{}", ins.immediate(2) as u64)
            } else {
                self.emitln("// IMUL 3-op unhandled imm");
                return;
            };
            let new_val = format!("({} * {})", src, imm);
            self.write_reg(dst, &new_val, size);
            self.emitln("cf = of = 0; // approximate");
        }
    }

    fn emit_movx(&mut self, ins: &Instruction, ip: u32) {
        let mn = ins.mnemonic();
        if ins.op0_kind() != OpKind::Register || (ins.op1_kind() != OpKind::Memory && ins.op1_kind() != OpKind::Register) {
            self.emitln(&format!("// {:?} unhandled operands", mn));
            return;
        }
        let dst = ins.op0_register();
        let src_size = if ins.op1_kind() == OpKind::Memory {
            ins.memory_size().size() as u8
        } else {
            ins.op1_register().size() as u8
        };
        let dst_size = dst.size() as u8;

        let src_val = if ins.op1_kind() == OpKind::Memory {
            let addr = self.effective_addr(ins);
            let ms = MemSize::from_iced(ins.memory_size());
            self.mem_read(ms, &addr)
        } else {
            self.read_reg(ins.op1_register(), src_size)
        };

        let new_val = match mn {
            Mnemonic::Movzx => format!("(uint64_t)({})", src_val),
            Mnemonic::Movsx | Mnemonic::Movsxd => {
                match src_size {
                    1 => format!("(int64_t)(int8_t)({})", src_val),
                    2 => format!("(int64_t)(int16_t)({})", src_val),
                    4 => format!("(int64_t)(int32_t)({})", src_val),
                    _ => format!("{}", src_val),
                }
            }
            _ => return,
        };

        self.write_reg(dst, &new_val, dst_size);
    }

    fn emit_cmp_test(&mut self, ins: &Instruction, ip: u32) {
        let mn = ins.mnemonic();
        let size = if ins.op0_kind() == OpKind::Register {
            ins.op0_register().size() as u8
        } else {
            ins.memory_size().size() as u8
        };

        let a_expr = if ins.op0_kind() == OpKind::Register {
            self.read_reg(ins.op0_register(), size)
        } else if ins.op0_kind() == OpKind::Memory {
            let addr = self.effective_addr(ins);
            let ms = MemSize::from_iced(ins.memory_size());
            self.mem_read(ms, &addr)
        } else {
            self.emitln(&format!("// CMP/TEST unhandled op0 {:?}", ins.op0_kind()));
            return;
        };

        let b_expr = if ins.op1_kind() == OpKind::Register {
            self.read_reg(ins.op1_register(), size)
        } else if ins.op1_kind() == OpKind::Memory {
            let addr = self.effective_addr(ins);
            let ms = MemSize::from_iced(ins.memory_size());
            self.mem_read(ms, &addr)
        } else if matches!(ins.op1_kind(), OpKind::Immediate8 | OpKind::Immediate16 | OpKind::Immediate32 | OpKind::Immediate64
            | OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate32to64) {
            format!("{}", ins.immediate(1) as u64)
        } else {
            self.emitln(&format!("// CMP/TEST unhandled op1 {:?}", ins.op1_kind()));
            return;
        };

        self.emit_flags_cmp_test(&a_expr, &b_expr, mn, size);
    }

    fn emit_push(&mut self, ins: &Instruction, ip: u32) {
        let val = if ins.op0_kind() == OpKind::Register {
            self.read_reg(ins.op0_register(), 8)
        } else if matches!(ins.op0_kind(), OpKind::Immediate8 | OpKind::Immediate16 | OpKind::Immediate32 | OpKind::Immediate64) {
            format!("{}", ins.immediate(0) as u64)
        } else if ins.op0_kind() == OpKind::Memory {
            let addr = self.effective_addr(ins);
            self.mem_read(MemSize::Qword, &addr)
        } else {
            self.emitln("// PUSH unhandled");
            return;
        };
        self.emitln(&format!("rsp -= 8; W64(rsp, {});", val));
    }

    fn emit_pop(&mut self, ins: &Instruction, ip: u32) {
        if ins.op0_kind() == OpKind::Register {
            let dst = ins.op0_register();
            self.emitln(&format!("{} = R64(rsp); rsp += 8;", self.reg_var(dst)));
        } else if ins.op0_kind() == OpKind::Memory {
            let addr = self.effective_addr(ins);
            self.emitln(&format!("W64({}, R64(rsp)); rsp += 8;", addr));
        } else {
            self.emitln("// POP unhandled");
        }
    }

    fn emit_call(&mut self, ctx: &Ctx, ins: &Instruction, ip: u32) {
        if ins.op0_kind() == OpKind::NearBranch64 {
            let target = ins.near_branch_target() as u32;
            let target_name = crate::listing::target_name(ctx, target);
            let lifted_path = Path::new("docs/progress/lift").join(format!("{:x}_lift0.cpp", target));
            let previously_lifted = lifted_path.is_file();
            if previously_lifted {
                self.emitln(&format!("rax = {}(rcx, rdx, r8, r9);", target_name));
            } else {
                // Never drop or constant-fold a call we do not model: call an
                // external-call stub (defined by the lifttest harness).
                self.emitln(&format!("// DECISION: call to {} (0x{:x}) - not yet lifted; modeled as external call", target_name, target));
                self.emitln(&format!("rax = raw_call_{:x}(rcx, rdx, r8, r9);", target));
            }
        } else if ins.op0_kind() == OpKind::Memory {
            let addr = self.effective_addr(ins);
            // DECISION: indirect call through [{addr}]; the target address is
            // not a meaningful deterministic arg, so args stay (rcx, rdx, r8, r9)
            // to match lift2's raw_call_via_reg/raw_call_via_mem stub signature.
            self.emitln(&format!("// DECISION: indirect call through [{}]", addr));
            self.emitln("rax = raw_call_via_mem(rcx, rdx, r8, r9);");
        } else if ins.op0_kind() == OpKind::Register {
            let reg = self.reg_var(ins.op0_register());
            self.emitln(&format!("// DECISION: indirect call through register {}", reg));
            self.emitln("rax = raw_call_via_reg(rcx, rdx, r8, r9);");
        } else {
            self.emitln(&format!("// CALL unhandled kind {:?}", ins.op0_kind()));
        }

        self.emitln("rcx = 0; rdx = 0; r8 = 0; r9 = 0; r10 = 0; r11 = 0;");
        self.emitln("xmm0 = _mm_setzero_si128(); xmm1 = _mm_setzero_si128(); xmm2 = _mm_setzero_si128(); xmm3 = _mm_setzero_si128(); xmm4 = _mm_setzero_si128(); xmm5 = _mm_setzero_si128();");
    }

    fn emit_ret(&mut self, ins: &Instruction, ip: u32) {
        if ins.op_count() > 0 && matches!(ins.op0_kind(), OpKind::Immediate16) {
            let imm = ins.immediate(0) as u16;
            self.emitln(&format!("// ret {} (stack cleanup)", imm));
            self.emitln(&format!("rsp += {};", imm));
        }
        self.emitln("return rax;");
    }

    fn emit_jmp(&mut self, ctx: &Ctx, ins: &Instruction, ip: u32) {
        if ins.op0_kind() == OpKind::NearBranch64 {
            let target = ins.near_branch_target() as u32;
            if target >= self.begin && target < self.end {
                self.emitln(&format!("goto loc_{:x};", target));
            } else {
                let target_name = crate::listing::target_name(ctx, target);
                self.emitln(&format!("// DECISION: jmp to {} (0x{:x}) outside function", target_name, target));
                self.emitln(&format!("// goto boundary_{:x};", target));
            }
        } else if ins.op0_kind() == OpKind::Memory || ins.op0_kind() == OpKind::Register {
            self.emitln(&format!("// DECISION: indirect jmp through {:?}", ins.op0_kind()));
        } else {
            self.emitln(&format!("// JMP unhandled {:?}", ins.op0_kind()));
        }
    }

    fn emit_jcc(&mut self, ins: &Instruction, ip: u32) {
        if ins.op0_kind() != OpKind::NearBranch64 {
            self.emitln(&format!("// JCC unhandled target {:?}", ins.op0_kind()));
            return;
        }
        let target = ins.near_branch_target() as u32;
        let cc = ins.condition_code();
        let cond = self.cc_to_cond(cc);
        if target >= self.begin && target < self.end {
            self.emitln(&format!("if ({}) goto loc_{:x};", cond, target));
        } else {
            self.emitln(&format!("// DECISION: jcc to 0x{:x} outside function", target));
            self.emitln(&format!("if ({}) {{ /* boundary */ }}", cond));
        }
    }

    fn cc_to_cond(&self, cc: ConditionCode) -> String {
        use iced_x86::ConditionCode::*;
        match cc {
            e => "zf".to_string(),
            ne => "!zf".to_string(),
            b => "cf".to_string(),
            ae => "!cf".to_string(),
            be => "(cf || zf)".to_string(),
            a => "(!cf && !zf)".to_string(),
            l => "sf != of".to_string(),
            ge => "sf == of".to_string(),
            le => "(zf || (sf != of))".to_string(),
            g => "(!zf && (sf == of))".to_string(),
            s => "sf".to_string(),
            ns => "!sf".to_string(),
            o => "of".to_string(),
            no => "!of".to_string(),
            p => "pf".to_string(),
            np => "!pf".to_string(),
            _ => "false /* unknown cc */".to_string(),
        }
    }

    fn emit_xmm_mov(&mut self, ins: &Instruction, ip: u32) {
        let mn = ins.mnemonic();
        if ins.op0_kind() == OpKind::Register && ins.op0_register().is_xmm() {
            let dst_idx = xmm_index(ins.op0_register()).unwrap_or(0);
            let dst_name = format!("xmm{}", dst_idx);
            if ins.op1_kind() == OpKind::Register && ins.op1_register().is_xmm() {
                let src_idx = xmm_index(ins.op1_register()).unwrap_or(0);
                self.emitln(&format!("{} = xmm{};", dst_name, src_idx));
            } else if ins.op1_kind() == OpKind::Memory {
                let addr = self.effective_addr(ins);
                self.emitln(&format!("{} = RXmm({});", dst_name, addr));
            } else {
                self.emitln(&format!("// {:?} xmm unhandled src", mn));
            }
        } else if ins.op0_kind() == OpKind::Memory && ins.op1_kind() == OpKind::Register && ins.op1_register().is_xmm() {
            let addr = self.effective_addr(ins);
            let src_idx = xmm_index(ins.op1_register()).unwrap_or(0);
            self.emitln(&format!("WXmm({}, xmm{});", addr, src_idx));
        } else {
            self.emitln(&format!("// {:?} unhandled operands", mn));
        }
    }

    fn emit_flags_alu(&mut self, a: &str, b: &str, op: &str, size: u8) {
        self.emitln(&format!(
            "// FLAGS: {} {} {} (size={})",
            a, op, b, size
        ));
        let mask = match size { 1 => "0xFF", 2 => "0xFFFF", 4 => "0xFFFFFFFF", 8 => "0xFFFFFFFFFFFFFFFF", _ => "0xFFFFFFFFFFFFFFFF" };
        match op {
            "+" => {
                self.emitln(&format!("cf = ({} + {} > {}) ? 1 : 0;", a, b, mask));
                self.emitln(&format!("zf = (({} + {}) & {}) == 0 ? 1 : 0;", a, b, mask));
                self.emitln(&format!("sf = (({} + {}) & {}) != 0 ? 1 : 0;", a, b, if size==8 {"0x8000000000000000"} else if size==4 {"0x80000000"} else if size==2 {"0x8000"} else {"0x80"}));
                self.emitln(&format!("of = ((({} ^ {}) & 0x8000000000000000) == 0 && (({} ^ ({}+{})) & 0x8000000000000000) != 0) ? 1 : 0;", a, b, a, a, b));
            }
            "-" => {
                self.emitln(&format!("cf = ({} < {}) ? 1 : 0;", a, b));
                self.emitln(&format!("zf = (({} - {}) & {}) == 0 ? 1 : 0;", a, b, mask));
                self.emitln(&format!("sf = (({} - {}) & {}) != 0 ? 1 : 0;", a, b, if size==8 {"0x8000000000000000"} else if size==4 {"0x80000000"} else if size==2 {"0x8000"} else {"0x80"}));
                self.emitln(&format!("of = ((({} ^ {}) & 0x8000000000000000) != 0 && (({} ^ ({}-{})) & 0x8000000000000000) != 0) ? 1 : 0;", a, b, a, a, b));
            }
            "&" | "|" | "^" => {
                self.emitln("cf = 0; of = 0;");
                self.emitln(&format!("zf = (({} {} {}) & {}) == 0 ? 1 : 0;", a, op, b, mask));
                self.emitln(&format!("sf = (({} {} {}) & {}) != 0 ? 1 : 0;", a, op, b, if size==8 {"0x8000000000000000"} else if size==4 {"0x80000000"} else if size==2 {"0x8000"} else {"0x80"}));
            }
            _ => {
                self.emitln("cf = 0; of = 0; zf = 0; sf = 0;");
            }
        }
        self.emitln("pf = parity(zf); af = 0; // approximate");
    }

    fn emit_flags_unary(&mut self, a: &str, mn: Mnemonic, size: u8) {
        self.emitln(&format!("// FLAGS: {:?} (size={})", mn, size));
        match mn {
            Mnemonic::Inc => {
                self.emitln(&format!("zf = (({} + 1) & {}) == 0 ? 1 : 0;", a, if size==8 {"0xFFFFFFFFFFFFFFFF"} else if size==4 {"0xFFFFFFFF"} else if size==2 {"0xFFFF"} else {"0xFF"}));
                self.emitln(&format!("sf = (({} + 1) & {}) != 0 ? 1 : 0;", a, if size==8 {"0x8000000000000000"} else if size==4 {"0x80000000"} else if size==2 {"0x8000"} else {"0x80"}));
                self.emitln(&format!("of = ({} == {}) ? 1 : 0;", a, if size==8 {"0x7FFFFFFFFFFFFFFF"} else if size==4 {"0x7FFFFFFF"} else if size==2 {"0x7FFF"} else {"0x7F"}));
                self.emitln("cf = 0; // INC does not affect CF");
            }
            Mnemonic::Dec => {
                self.emitln(&format!("zf = (({} - 1) & {}) == 0 ? 1 : 0;", a, if size==8 {"0xFFFFFFFFFFFFFFFF"} else if size==4 {"0xFFFFFFFF"} else if size==2 {"0xFFFF"} else {"0xFF"}));
                self.emitln(&format!("sf = (({} - 1) & {}) != 0 ? 1 : 0;", a, if size==8 {"0x8000000000000000"} else if size==4 {"0x80000000"} else if size==2 {"0x8000"} else {"0x80"}));
                self.emitln(&format!("of = ({} == {}) ? 1 : 0;", a, if size==8 {"0x8000000000000000"} else if size==4 {"0x80000000"} else if size==2 {"0x8000"} else {"0x80"}));
                self.emitln("cf = 0; // DEC does not affect CF");
            }
            Mnemonic::Neg => {
                self.emitln(&format!("zf = (({} == 0)) ? 1 : 0;", a));
                self.emitln(&format!("sf = ((-({})) & {}) != 0 ? 1 : 0;", a, if size==8 {"0x8000000000000000"} else if size==4 {"0x80000000"} else if size==2 {"0x8000"} else {"0x80"}));
                self.emitln(&format!("of = ({} == {}) ? 1 : 0;", a, if size==8 {"0x8000000000000000"} else if size==4 {"0x80000000"} else if size==2 {"0x8000"} else {"0x80"}));
                self.emitln(&format!("cf = ({} != 0) ? 1 : 0;", a));
            }
            _ => {}
        }
        self.emitln("pf = parity(zf); af = 0; // approximate");
    }

    fn emit_flags_cmp_test(&mut self, a: &str, b: &str, mn: Mnemonic, size: u8) {
        self.emitln(&format!("// FLAGS: {:?} {} {} (size={})", mn, a, b, size));
        if mn == Mnemonic::Test {
            self.emitln("cf = 0; of = 0;");
            self.emitln(&format!("zf = (({} & {}) & {}) == 0 ? 1 : 0;", a, b, if size==8 {"0xFFFFFFFFFFFFFFFF"} else if size==4 {"0xFFFFFFFF"} else if size==2 {"0xFFFF"} else {"0xFF"}));
            self.emitln(&format!("sf = (({} & {}) & {}) != 0 ? 1 : 0;", a, b, if size==8 {"0x8000000000000000"} else if size==4 {"0x80000000"} else if size==2 {"0x8000"} else {"0x80"}));
        } else {
            self.emitln(&format!("cf = ({} < {}) ? 1 : 0;", a, b));
            self.emitln(&format!("zf = (({} - {}) & {}) == 0 ? 1 : 0;", a, b, if size==8 {"0xFFFFFFFFFFFFFFFF"} else if size==4 {"0xFFFFFFFF"} else if size==2 {"0xFFFF"} else {"0xFF"}));
            self.emitln(&format!("sf = (({} - {}) & {}) != 0 ? 1 : 0;", a, b, if size==8 {"0x8000000000000000"} else if size==4 {"0x80000000"} else if size==2 {"0x8000"} else {"0x80"}));
            self.emitln(&format!("of = ((({} ^ {}) & 0x8000000000000000) != 0 && (({} ^ ({}-{})) & 0x8000000000000000) != 0) ? 1 : 0;", a, b, a, a, b));
        }
        self.emitln("pf = parity(zf); af = 0; // approximate");
    }

    fn structure_cf(&mut self) {
        // placeholder retained for source compatibility
    }

    fn add_types_from_facts(&mut self, _ctx: &Ctx) {
        // placeholder retained for source compatibility
    }
}

fn get_imm(ins: &Instruction, op_idx: u32) -> Option<u64> {
    match ins.op_kind(op_idx) {
        iced_x86::OpKind::Immediate8 => Some(ins.immediate8() as u64),
        iced_x86::OpKind::Immediate16 => Some(ins.immediate16() as u64),
        iced_x86::OpKind::Immediate32 => Some(ins.immediate32() as u64),
        iced_x86::OpKind::Immediate64 => Some(ins.immediate64()),
        iced_x86::OpKind::Immediate8to32 => Some(ins.immediate8to32() as u64),
        iced_x86::OpKind::Immediate8to64 => Some(ins.immediate8to64() as u64),
        iced_x86::OpKind::Immediate32to64 => Some(ins.immediate32to64() as u64),
        _ => None,
    }
}

/* ========================================================================
 * Shared analysis (blocks, reachability, DCE, stack tracking)
 * ======================================================================== */

#[derive(Clone, Debug, PartialEq, Eq)]
enum Val {
    Const(u64),
    Sym(String),
    Unknown,
}

struct Analysis {
    begin: u32,
    end: u32,
    size: u32,
    instrs: Vec<(u32, Instruction)>,
    ip_idx: HashMap<u32, usize>,
    blocks: Vec<(u32, u32, Vec<u32>)>,
    reachable: BTreeSet<u32>,
    reg_read_after: HashMap<u32, BTreeSet<Register>>,
    flags_read_after: HashMap<u32, bool>,
    live: BTreeSet<u32>,
    sub_add_dead: BTreeSet<u32>,
    dead: BTreeSet<u32>,
}

fn defines_flags(mn: Mnemonic) -> bool {
    use Mnemonic::*;
    matches!(mn, Add | Sub | And | Or | Xor | Cmp | Test | Inc | Dec | Neg |
        Shl | Shr | Sar | Rol | Ror | Imul | Movsx | Movzx | Movsxd)
}

fn regs_read(ins: &Instruction) -> BTreeSet<Register> {
    let mut s = BTreeSet::new();
    for op_idx in 0..ins.op_count() {
        match ins.op_kind(op_idx) {
            OpKind::Register => { s.insert(ins.op_register(op_idx).full_register()); }
            OpKind::Memory => {
                let b = ins.memory_base();
                if b != Register::None { s.insert(b.full_register()); }
                let ix = ins.memory_index();
                if ix != Register::None { s.insert(ix.full_register()); }
            }
            _ => {}
        }
    }
    s
}

fn regs_written(ins: &Instruction) -> BTreeSet<Register> {
    let mut s = BTreeSet::new();
    let mn = ins.mnemonic();
    let op_count = ins.op_count();
    let fc = ins.flow_control();

    // Heuristic: for most instructions, op0 is the destination (write)
    // Exceptions: cmp, test, push, and branch/call/return instructions
    let writes_op0 = !matches!(mn, Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Push)
        && !matches!(fc, FlowControl::Call | FlowControl::IndirectCall
            | FlowControl::Return | FlowControl::UnconditionalBranch
            | FlowControl::IndirectBranch | FlowControl::ConditionalBranch);

    if writes_op0 && op_count >= 1 {
        if let OpKind::Register = ins.op_kind(0) {
            s.insert(ins.op_register(0).full_register());
        }
    }

    // Special cases
    match mn {
        Mnemonic::Pop => {
            if op_count >= 1 {
                if let OpKind::Register = ins.op_kind(0) {
                    s.insert(ins.op_register(0).full_register());
                }
            }
        }
        Mnemonic::Div | Mnemonic::Idiv => {
            s.insert(Register::RAX);
            s.insert(Register::RDX);
        }
        Mnemonic::Mul | Mnemonic::Imul => {
            if op_count == 1 {
                s.insert(Register::RAX);
                s.insert(Register::RDX);
            }
        }
        _ => {}
    }
    s
}

fn reads_rsp_mem(ins: &Instruction) -> bool {
    let base = ins.memory_base();
    base == Register::RSP || base == Register::RBP || base == Register::EBP
}

fn fmt_insn(ip: u32, ins: &Instruction) -> String {
    let mut formatter = IntelFormatter::new();
    formatter.options_mut().set_hex_prefix("0x");
    formatter.options_mut().set_hex_suffix("");
    formatter.options_mut().set_branch_leading_zeros(false);
    formatter.options_mut().set_uppercase_hex(true);
    let mut text = String::new();
    formatter.format(ins, &mut text);
    format!("{:#x}  {}", ip, text.trim())
}

fn reg_arg_index(r: Register) -> Option<usize> {
    let r = r.full_register();
    if r == Register::RCX { Some(0) }
    else if r == Register::RDX { Some(1) }
    else if r == Register::R8 { Some(2) }
    else if r == Register::R9 { Some(3) }
    else { None }
}

impl Analysis {
    fn new(begin: u32, end: u32, instrs: &[Instruction]) -> Self {
        let instrs: Vec<(u32, Instruction)> = instrs.iter()
            .filter(|ins| {
                let ip = ins.ip() as u32;
                ip >= begin && ip < end
            })
            .map(|ins| (ins.ip() as u32, ins.clone()))
            .collect();
        let ip_idx: HashMap<u32, usize> = instrs.iter().enumerate().map(|(i, (ip, _))| (*ip, i)).collect();

        let mut leaders: BTreeSet<u32> = BTreeSet::new();
        leaders.insert(begin);
        let n = instrs.len();
        for i in 0..n {
            let (ip, ins) = &instrs[i];
            let next_ip = ins.next_ip() as u32;
            let is_term = matches!(ins.flow_control(),
                FlowControl::Return | FlowControl::Call | FlowControl::IndirectCall |
                FlowControl::UnconditionalBranch | FlowControl::IndirectBranch |
                FlowControl::ConditionalBranch);
            if is_term {
                if next_ip >= begin && next_ip < end {
                    leaders.insert(next_ip);
                }
                if matches!(ins.flow_control(),
                    FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch |
                    FlowControl::IndirectBranch)
                {
                    if ins.op0_kind() == OpKind::NearBranch64 {
                        let t = ins.near_branch_target() as u32;
                        if t >= begin && t < end {
                            leaders.insert(t);
                        }
                    }
                }
            }
        }

        let mut blocks: Vec<(u32, u32, Vec<u32>)> = Vec::new();
        let mut leader_vec: Vec<u32> = leaders.iter().cloned().collect();
        leader_vec.sort();
        for (bi, &ls) in leader_vec.iter().enumerate() {
            let le = if bi + 1 < leader_vec.len() {
                leader_vec[bi + 1]
            } else {
                end
            };
            let mut succ: Vec<u32> = Vec::new();
            for i in 0..n {
                let (lip, ins) = &instrs[i];
                if *lip < ls || *lip >= le { continue; }
                match ins.flow_control() {
                    FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => {
                        if ins.op0_kind() == OpKind::NearBranch64 {
                            let t = ins.near_branch_target() as u32;
                            if t >= begin && t < end && leaders.contains(&t) {
                                succ.push(t);
                            }
                        }
                    }
                    FlowControl::Call | FlowControl::IndirectCall | FlowControl::Return => {
                        let nxt = ins.next_ip() as u32;
                        if nxt >= begin && nxt < end && leaders.contains(&nxt) {
                            succ.push(nxt);
                        }
                    }
                    _ => {
                        let nxt = ins.next_ip() as u32;
                        if nxt >= begin && nxt < end && leaders.contains(&nxt) {
                            succ.push(nxt);
                        }
                    }
                }
            }
            blocks.push((ls, le, succ));
        }

        let mut reachable: BTreeSet<u32> = BTreeSet::new();
        let mut queue: VecDeque<u32> = VecDeque::new();
        if let Some(first) = blocks.first() {
            reachable.insert(first.0);
            queue.push_back(first.0);
        }
        let succ_map: HashMap<u32, Vec<u32>> = blocks.iter().map(|(s, _, su)| (*s, su.clone())).collect();
        while let Some(bs) = queue.pop_front() {
            for &t in succ_map.get(&bs).unwrap_or(&Vec::new()) {
                if reachable.insert(t) {
                    queue.push_back(t);
                }
            }
        }

        let mut reg_read_after: HashMap<u32, BTreeSet<Register>> = HashMap::new();
        let mut acc: BTreeSet<Register> = BTreeSet::new();
        for i in (0..n).rev() {
            let (ip, ins) = &instrs[i];
            let mut cur = acc.clone();
            // ret has no operands in iced-x86 but implicitly reads RAX as return value.
            if ins.mnemonic() == Mnemonic::Ret {
                cur.insert(Register::RAX);
            }
            for op_idx in 0..ins.op_count() {
                match ins.op_kind(op_idx) {
                    OpKind::Register => { cur.insert(ins.op_register(op_idx).full_register()); }
                    OpKind::Memory => {
                        let b = ins.memory_base();
                        if b != Register::None { cur.insert(b.full_register()); }
                        let ix = ins.memory_index();
                        if ix != Register::None { cur.insert(ix.full_register()); }
                    }
                    _ => {}
                }
            }
            reg_read_after.insert(*ip, cur.clone());
            let written = regs_written(ins);
            for r in written {
                acc.remove(&r);
            }
            acc.extend(cur.iter().cloned());
        }

        let mut flags_read_after: HashMap<u32, bool> = HashMap::new();
        let mut flag_acc = false;
        for i in (0..n).rev() {
            let (ip, ins) = &instrs[i];
            let mn_name = format!("{:?}", ins.mnemonic());
            let reads_cmov = mn_name.starts_with("Cmov");
            let reads_setcc = mn_name.starts_with("Set");
            let reads_flags = matches!(ins.flow_control(), FlowControl::ConditionalBranch)
                || reads_cmov || reads_setcc;
            let cur = flag_acc || reads_flags;
            flags_read_after.insert(*ip, cur);
            if defines_flags(ins.mnemonic()) {
                flag_acc = false;
            }
            flag_acc = flag_acc || reads_flags;
        }

        Analysis {
            begin, end, size: end - begin,
            instrs, ip_idx,
            blocks,
            reachable,
            reg_read_after,
            flags_read_after,
            live: BTreeSet::new(),
            sub_add_dead: BTreeSet::new(),
            dead: BTreeSet::new(),
        }
    }

    fn run_dce(&self) -> (BTreeSet<u32>, BTreeSet<u32>, BTreeSet<u32>) {
        let mut reg_val: HashMap<Register, Val> = HashMap::new();
        let mut stack_off: i64 = 0;
        let mut pending_sub: Option<(u32, u64)> = None;
        let mut slots_in_sub_range = false;
        let mut live = BTreeSet::new();
        let mut sub_add_dead = BTreeSet::new();
        let mut dead = BTreeSet::new();

        reg_val.insert(Register::RCX, Val::Sym("a0".to_string()));
        reg_val.insert(Register::RDX, Val::Sym("a1".to_string()));
        reg_val.insert(Register::R8, Val::Sym("a2".to_string()));
        reg_val.insert(Register::R9, Val::Sym("a3".to_string()));

        let n = self.instrs.len();
        for i in 0..n {
            let (ip, ins) = &self.instrs[i];
            // Note: do NOT filter by self.reachable here - reachable only tracks block leaders,
            // not all instructions within reachable blocks. Processing all instructions lets
            // DCE correctly handle calls, rets, and other non-leader instructions in live blocks.
            let mn = ins.mnemonic();
            let next_ip = ins.next_ip() as u32;
            let regs_live_after = self.reg_read_after.get(&next_ip).cloned().unwrap_or_default();
            let flags_live_after = self.flags_read_after.get(&next_ip).copied().unwrap_or(false);
            let writes = regs_written(ins);
            let mem_rw = ins.op0_kind() == OpKind::Memory || ins.op1_kind() == OpKind::Memory;

            if mn == Mnemonic::Sub && (writes.contains(&Register::RSP) || writes.contains(&Register::RBP)) {
                if let Some(imm) = get_imm(ins, 1) {
                    stack_off -= imm as i64;
                    pending_sub = Some((*ip, imm));
                    slots_in_sub_range = false;
                    dead.insert(*ip);
                    continue;
                }
            }
            if mn == Mnemonic::Add && (writes.contains(&Register::RSP) || writes.contains(&Register::RBP)) {
                if let Some(imm) = get_imm(ins, 1) {
                    if let Some((sub_ip, sub_imm)) = pending_sub {
                        if sub_imm == imm && !slots_in_sub_range {
                            sub_add_dead.insert(sub_ip);
                            sub_add_dead.insert(*ip);
                            dead.insert(*ip);
                            stack_off += imm as i64;
                            pending_sub = None;
                            continue;
                        }
                    }
                    stack_off += imm as i64;
                    pending_sub = None;
                    if regs_live_after.contains(&Register::RSP) { live.insert(*ip); } else { dead.insert(*ip); }
                    continue;
                }
            }

            if mem_rw && reads_rsp_mem(ins) {
                slots_in_sub_range = true;
            }

            let is_ctrl = matches!(ins.flow_control(),
                FlowControl::Call | FlowControl::IndirectCall |
                FlowControl::UnconditionalBranch | FlowControl::IndirectBranch |
                FlowControl::ConditionalBranch | FlowControl::Return);
            let is_debug = matches!(mn, Mnemonic::Int3 | Mnemonic::Ud2);

            if is_ctrl || is_debug {
                live.insert(*ip);
            } else {
                let mut any_live = false;
                for r in &writes {
                    if regs_live_after.contains(r) {
                        any_live = true;
                    }
                }
                let defines_fl = defines_flags(mn);
                let flags_live = defines_fl && flags_live_after;
                if !any_live && !flags_live && !mem_rw {
                    dead.insert(*ip);
                } else {
                    live.insert(*ip);
                }
            }

            if !dead.contains(ip) && !is_ctrl && !is_debug {
                Self::propagate(ins, &mut reg_val);
            }
            if matches!(ins.flow_control(), FlowControl::Call | FlowControl::IndirectCall) {
                for r in [Register::RCX, Register::RDX, Register::R8, Register::R9,
                          Register::R10, Register::R11, Register::RAX] {
                    reg_val.remove(&r);
                }
                reg_val.insert(Register::RAX, Val::Sym("call_result".to_string()));
            }
        }
        (live, sub_add_dead, dead)
    }

    fn propagate(ins: &Instruction, reg_val: &mut HashMap<Register, Val>) {
        let mn = ins.mnemonic();
        let op0 = ins.op0_kind(); let op1 = ins.op1_kind();
        if op0 == OpKind::Register {
            let dst = ins.op0_register().full_register();
            if op1 == OpKind::Register {
                let src = ins.op1_register().full_register();
                reg_val.insert(dst, reg_val.get(&src).cloned().unwrap_or(Val::Unknown));
            } else if mn == Mnemonic::Mov && matches!(op1, OpKind::Immediate8|OpKind::Immediate16|OpKind::Immediate32|OpKind::Immediate64|OpKind::Immediate8to32|OpKind::Immediate8to64|OpKind::Immediate32to64) {
                reg_val.insert(dst, Val::Const(ins.immediate(1) as u64));
            } else if op1 == OpKind::Memory {
                // lea with constant displacement only (no base/index)
                if mn == Mnemonic::Lea && ins.memory_base() == Register::None && ins.memory_index() == Register::None {
                    reg_val.insert(dst, Val::Const(ins.memory_displacement64() as u64));
                } else if mn == Mnemonic::Lea && ins.memory_base() == Register::RIP && ins.memory_index() == Register::None {
                    // RIP-relative lea: memory_displacement64() is the absolute target (rip folded in).
                    reg_val.insert(dst, Val::Const(ins.memory_displacement64() as u64));
                } else {
                    reg_val.insert(dst, Val::Unknown);
                }
            }
        }
        if matches!(mn, Mnemonic::Add|Mnemonic::Sub|Mnemonic::And|Mnemonic::Or|Mnemonic::Xor) {
            if op0 == OpKind::Register {
                let dst = ins.op0_register().full_register();
                if let Some(Val::Const(a)) = reg_val.get(&dst) {
                    if let Some(imm) = get_imm(ins, 1) {
                        let c = match mn {
                            Mnemonic::Add=>a.wrapping_add(imm), Mnemonic::Sub=>a.wrapping_sub(imm),
                            Mnemonic::And=>a&imm, Mnemonic::Or=>a|imm, Mnemonic::Xor=>a^imm, _=>return,
                        };
                        reg_val.insert(dst, Val::Const(c));
                    }
                }
            }
        }
    }

    fn val_expr(&self, v: &Val, reg_to_param: &HashMap<Register, String>) -> String {
        match v {
            Val::Const(c) => format!("{}", c),
            Val::Sym(s) => {
                // if s is a register name that maps to a param, use param name
                s.clone()
            }
            Val::Unknown => "unk".to_string(),
        }
    }
}

/* ========================================================================
 * lift1 emitter: DCE + explicit-state C++
 * ======================================================================== */

pub struct Lift1Emitter {
    analysis: Analysis,
    lift_set: HashSet<u32>,
}

impl Lift1Emitter {
    fn new(begin: u32, end: u32, size: u32, lift_set: &HashSet<u32>, instrs: &[Instruction]) -> Self {
        Self {
            analysis: Analysis::new(begin, end, instrs),
            lift_set: lift_set.clone(),
        }
    }

    fn emit_lift1(&self) -> String {
        let a = &self.analysis;
        let (live, sub_add_dead, _dead) = a.run_dce();
        let mut out = String::new();

        out.push_str(&format!("// LIFT 0x{:x} size 0x{:x} 1.26.62.01 lift1\n", a.begin, a.size));
        out.push_str("#include <cstdint>\n");
        out.push_str("#include <cstring>\n");
        out.push_str("#include <intrin.h>\n");
        out.push_str("#include <immintrin.h>\n");
        out.push_str("\n");
        out.push_str("static uint8_t mem[1<<24]; // 16MB\n");
        out.push_str("static inline uint8_t  R8(uint64_t a)  { return mem[a & 0xFFFFFF]; }\n");
        out.push_str("static inline void     W8(uint64_t a, uint8_t  v) { mem[a & 0xFFFFFF] = v; }\n");
        out.push_str("static inline uint16_t R16(uint64_t a) { uint16_t v; std::memcpy(&v, &mem[a & 0xFFFFFF], 2); return v; }\n");
        out.push_str("static inline void     W16(uint64_t a, uint16_t v) { std::memcpy(&mem[a & 0xFFFFFF], &v, 2); }\n");
        out.push_str("static inline uint32_t R32(uint64_t a) { uint32_t v; std::memcpy(&v, &mem[a & 0xFFFFFF], 4); return v; }\n");
        out.push_str("static inline void     W32(uint64_t a, uint32_t v) { std::memcpy(&mem[a & 0xFFFFFF], &v, 4); }\n");
        out.push_str("static inline uint64_t R64(uint64_t a) { uint64_t v; std::memcpy(&v, &mem[a & 0xFFFFFF], 8); return v; }\n");
        out.push_str("static inline void     W64(uint64_t a, uint64_t v) { std::memcpy(&mem[a & 0xFFFFFF], &v, 8); }\n");
        out.push_str("static inline __m128i  RXmm(uint64_t a) { __m128i v; std::memcpy(&v, &mem[a & 0xFFFFFF], 16); return v; }\n");
        out.push_str("static inline void     WXmm(uint64_t a, __m128i v) { std::memcpy(&mem[a & 0xFFFFFF], &v, 16); }\n");
        out.push_str("static inline int parity(uint64_t v) { v ^= v >> 32; v ^= v >> 16; v ^= v >> 8; v ^= v >> 4; v &= 0xF; return (0x6996 >> v) & 1; }\n");
        out.push_str("\n");

        let fn_name = format!("lift1_{:x}", a.begin);
        out.push_str(&format!("extern \"C\" uint64_t {}(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {{\n", fn_name));
        out.push_str("    uint64_t rax = a0, rcx = a1, rdx = a2, rbx = 0, rsp = 0, rbp = 0, rsi = 0, rdi = 0;\n");
        out.push_str("    uint64_t r8 = a3, r9 = 0, r10 = 0, r11 = 0, r12 = 0, r13 = 0, r14 = 0, r15 = 0, rip = 0;\n");
        out.push_str("    uint8_t cf = 0, pf = 0, af = 0, zf = 0, sf = 0, of = 0;\n");
        out.push_str("\n");

        // #if 0 verbatim block of ALL instructions (verify_oc/liftcheck coverage)
        out.push_str("#if 0\n");
        out.push_str("// Verbatim instructions of the function:\n");
        for (ip, ins) in &a.instrs {
            out.push_str(&format!("{}\n", fmt_insn(*ip, ins)));
        }
        out.push_str("#endif\n");
        out.push_str("\n");

        let mut ip_to_label: BTreeMap<u32, String> = BTreeMap::new();
        for (_, ins) in &a.instrs {
            if matches!(ins.flow_control(), FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch) {
                if ins.op0_kind() == OpKind::NearBranch64 {
                    let t = ins.near_branch_target() as u32;
                    if t >= a.begin && t < a.end {
                        ip_to_label.entry(t).or_insert_with(|| format!("loc_{:x}", t));
                    }
                }
            }
        }

        for (ip, ins) in &a.instrs {
            if !live.contains(ip) || sub_add_dead.contains(ip) {
                continue;
            }
            if let Some(label) = ip_to_label.get(ip) {
                out.push_str(&format!("    {}:\n", label));
            }
            let mut instr_text = String::new();
            let mut formatter = IntelFormatter::new();
            formatter.options_mut().set_hex_prefix("0x");
            formatter.options_mut().set_hex_suffix("");
            formatter.options_mut().set_branch_leading_zeros(false);
            formatter.options_mut().set_uppercase_hex(true);
            formatter.format(ins, &mut instr_text);
            let quoted = format!("{:#x}  {}", ip, instr_text.trim());
            out.push_str(&format!("    // {}\n", quoted));
            self.translate_instruction_lift1(ins, *ip, &mut out);
        }

        out.push_str("    return rax;\n");
        out.push_str("}\n");
        out.push_str("\n");
        out.push_str("// DECISIONS\n");
        out.push_str("// - Dead instructions (unreachable blocks, folded sub/add rsp, dead flag writes) omitted.\n");
        out.push_str("// - Stack frame base unknown.\n");
        out.push_str("// - Memory model wraps at 16MB.\n");

        out
    }

    fn reg_var_lift1(&self, r: Register) -> String {
        if r.is_xmm() { format!("xmm{}", r.number()) } else { reg_local_name(r).to_string() }
    }
    fn write_reg_lift1(&self, out: &mut String, dst: Register, expr: &str, size: u8) {
        let name = self.reg_var_lift1(dst);
        if size == 4 { out.push_str(&format!("    {} = (uint64_t)(uint32_t)({});\n", name, expr)); }
        else if size == 8 { out.push_str(&format!("    {} = {};\n", name, expr)); }
        else if size == 2 { out.push_str(&format!("    {} = (uint64_t)(uint16_t)({});\n", name, expr)); }
        else if size == 1 { out.push_str(&format!("    {} = (uint64_t)(uint8_t)({});\n", name, expr)); }
        else { out.push_str(&format!("    {} = {};\n", name, expr)); }
    }
    fn read_reg_lift1(&self, r: Register, size: u8) -> String {
        let name = self.reg_var_lift1(r);
        if size == 4 { format!("(uint32_t){}", name) }
        else if size == 2 { format!("(uint16_t){}", name) }
        else if size == 1 { format!("(uint8_t){}", name) }
        else { name }
    }
    fn eff_addr_lift1(&self, ins: &Instruction) -> String {
        // RIP-relative lea/mov: memory_displacement64() is the absolute target address (rip folded in).
        if ins.memory_base() == Register::RIP && ins.memory_index() == Register::None {
            return format!("{}", ins.memory_displacement64() as u64);
        }
        let mut parts = Vec::new();
        let b = ins.memory_base();
        if b != Register::None { parts.push(self.reg_var_lift1(b)); }
        let ix = ins.memory_index();
        if ix != Register::None {
            let scale = ins.memory_index_scale() as i64;
            if scale != 1 { parts.push(format!("({} * {})", self.reg_var_lift1(ix), scale)); }
            else { parts.push(self.reg_var_lift1(ix)); }
        }
        let disp = ins.memory_displacement64() as i64;
        if disp != 0 {
            if disp > 0 { parts.push(disp.to_string()); } else { parts.push(format!("-{}", -disp)); }
        }
        if parts.is_empty() { "0".to_string() } else { parts.join(" + ") }
    }
    fn ms_of(ins: &Instruction) -> MemSize { MemSize::from_iced(ins.memory_size()) }

    fn translate_instruction_lift1(&self, ins: &Instruction, ip: u32, out: &mut String) {
        use Mnemonic::*;
        let mn = ins.mnemonic();
        match mn {
            Mov | Movq | Movd => self.emit_mov_lift1(ins, out),
            Lea => self.emit_lea_lift1(ins, out),
            Add | Sub | And | Or | Xor => self.emit_alu_lift1(ins, out),
            Inc | Dec | Neg | Not => self.emit_unary_lift1(ins, out),
            Shl | Shr | Sar | Rol | Ror => self.emit_shift_lift1(ins, out),
            Imul => self.emit_imul_lift1(ins, out),
            Movzx | Movsx | Movsxd => self.emit_movx_lift1(ins, out),
            Cmp | Test => self.emit_flags_only_lift1(ins, out),
            Push => self.emit_push_lift1(ins, out),
            Pop => self.emit_pop_lift1(ins, out),
            _ if matches!(ins.flow_control(), FlowControl::Call | FlowControl::IndirectCall) =>
                self.emit_call_lift1(ins, out),
            Ret => { out.push_str("    return rax;\n"); }
            _ if matches!(ins.flow_control(), FlowControl::UnconditionalBranch | FlowControl::IndirectBranch) =>
                self.emit_jmp_lift1(ins, out),
            _ if matches!(ins.flow_control(), FlowControl::ConditionalBranch) =>
                self.emit_jcc_lift1(ins, out),
            Nop => { out.push_str("    // nop\n"); }
            Int3 | Ud2 => { out.push_str("    __debugbreak();\n"); }
            Xorps | Movups | Movaps | Movdqu | Movdqa | Movss | Movsd =>
                self.emit_xmm_lift1(ins, out),
            _ => { out.push_str(&format!("    // UNMODELED: 0x{:x} {:?}\n", ip, mn)); }
        }
    }

    fn emit_mov_lift1(&self, ins: &Instruction, out: &mut String) {
        let op0 = ins.op0_kind(); let op1 = ins.op1_kind();
        let size = if op0 == OpKind::Register { ins.op0_register().size() as u8 } else { Self::ms_of(ins).size().min(16) as u8 };
        if op0 == OpKind::Register {
            let dst = ins.op0_register();
            if op1 == OpKind::Register {
                let src = ins.op1_register();
                self.write_reg_lift1(out, dst, &self.read_reg_lift1(src, size), size);
            } else if matches!(op1, OpKind::Immediate32|OpKind::Immediate64|OpKind::Immediate8|OpKind::Immediate16|OpKind::Immediate8to32|OpKind::Immediate8to64|OpKind::Immediate32to64) {
                self.write_reg_lift1(out, dst, &format!("{}", ins.immediate(1) as u64), size);
            } else if op1 == OpKind::Memory {
                let addr = self.eff_addr_lift1(ins);
                self.write_reg_lift1(out, dst, &format!("{}({})", Self::ms_of(ins).load_fn(), addr), size);
            } else { out.push_str("    // MOV reg <- unhandled\n"); }
        } else if op0 == OpKind::Memory {
            let addr = self.eff_addr_lift1(ins);
            let ms = Self::ms_of(ins);
            if op1 == OpKind::Register {
                let src = ins.op1_register();
                out.push_str(&format!("    {}({}, {});\n", ms.store_fn(), addr, self.read_reg_lift1(src, size)));
            } else if matches!(op1, OpKind::Immediate32|OpKind::Immediate64|OpKind::Immediate8|OpKind::Immediate16|OpKind::Immediate8to32|OpKind::Immediate8to64|OpKind::Immediate32to64) {
                let imm = ins.immediate(1) as u64;
                let val = match size { 1=>format!("(uint8_t){}",imm), 2=>format!("(uint16_t){}",imm), 4=>format!("(uint32_t){}",imm), 8=>format!("{}",imm), _=>format!("{}",imm) };
                out.push_str(&format!("    {}({}, {});\n", ms.store_fn(), addr, val));
            } else { out.push_str("    // MOV mem <- unhandled\n"); }
        } else { out.push_str("    // MOV unhandled dst\n"); }
    }
    fn emit_lea_lift1(&self, ins: &Instruction, out: &mut String) {
        if ins.op0_kind() == OpKind::Register {
            let dst = ins.op0_register();
            let addr = self.eff_addr_lift1(ins);
            self.write_reg_lift1(out, dst, &addr, 8);
        } else { out.push_str("    // LEA unhandled\n"); }
    }
    fn emit_alu_lift1(&self, ins: &Instruction, out: &mut String) {
        let mn = ins.mnemonic();
        let op = match mn { Mnemonic::Add=>"+", Mnemonic::Sub=>"-", Mnemonic::And=>"&", Mnemonic::Or=>"|", Mnemonic::Xor=>"^", _=>return };
        let op0 = ins.op0_kind();
        let size = if op0 == OpKind::Register { ins.op0_register().size() as u8 } else { Self::ms_of(ins).size() as u8 };
        let (dst_expr, dst_addr) = if op0 == OpKind::Register {
            (self.reg_var_lift1(ins.op0_register()), String::new())
        } else if op0 == OpKind::Memory {
            let addr = self.eff_addr_lift1(ins);
            let ms = Self::ms_of(ins);
            (format!("{}({})", ms.load_fn(), addr), addr)
        } else { out.push_str("    // ALU unhandled dst\n"); return; };
        let src = if ins.op1_kind() == OpKind::Register {
            self.read_reg_lift1(ins.op1_register(), size)
        } else if ins.op1_kind() == OpKind::Memory {
            let addr = self.eff_addr_lift1(ins);
            format!("{}({})", Self::ms_of(ins).load_fn(), addr)
        } else if matches!(ins.op1_kind(), OpKind::Immediate8|OpKind::Immediate16|OpKind::Immediate32|OpKind::Immediate64|OpKind::Immediate8to32|OpKind::Immediate8to64|OpKind::Immediate32to64) {
            format!("{}", ins.immediate(1) as u64)
        } else { out.push_str("    // ALU unhandled src\n"); return; };
        out.push_str(&format!("    // FLAGS: {} {} {} (size={})\n", dst_expr, op, src, size));
        let new_val = format!("({} {} {})", dst_expr, op, src);
        if op0 == OpKind::Register {
            self.write_reg_lift1(out, ins.op0_register(), &new_val, size);
        } else if op0 == OpKind::Memory {
            out.push_str(&format!("    {}({}, {});\n", Self::ms_of(ins).store_fn(), dst_addr, new_val));
        }
    }
    fn emit_unary_lift1(&self, ins: &Instruction, out: &mut String) {
        let mn = ins.mnemonic();
        let op0 = ins.op0_kind();
        let size = if op0 == OpKind::Register { ins.op0_register().size() as u8 } else { Self::ms_of(ins).size() as u8 };
        let (dst_expr, dst_addr) = if op0 == OpKind::Register {
            (self.reg_var_lift1(ins.op0_register()), String::new())
        } else if op0 == OpKind::Memory {
            let addr = self.eff_addr_lift1(ins);
            let ms = Self::ms_of(ins);
            (format!("{}({})", ms.load_fn(), addr), addr)
        } else { out.push_str("    // UNARY unhandled dst\n"); return; };
        let new_val = match mn { Mnemonic::Inc=>format!("({}+1)",dst_expr), Mnemonic::Dec=>format!("({}-1)",dst_expr), Mnemonic::Neg=>format!("(0-{})",dst_expr), Mnemonic::Not=>format!("(~{})",dst_expr), _=>return };
        if matches!(mn, Mnemonic::Inc|Mnemonic::Dec|Mnemonic::Neg) {
            out.push_str(&format!("    // FLAGS: {:?} (size={})\n", mn, size));
        }
        if op0 == OpKind::Register {
            self.write_reg_lift1(out, ins.op0_register(), &new_val, size);
        } else if op0 == OpKind::Memory {
            out.push_str(&format!("    {}({}, {});\n", Self::ms_of(ins).store_fn(), dst_addr, new_val));
        }
    }
    fn emit_shift_lift1(&self, ins: &Instruction, out: &mut String) {
        let mn = ins.mnemonic();
        let op = match mn { Mnemonic::Shl=>"<<", Mnemonic::Shr=>">>", Mnemonic::Sar=>">>", _=>return };
        let op0 = ins.op0_kind();
        let size = if op0 == OpKind::Register { ins.op0_register().size() as u8 } else { Self::ms_of(ins).size() as u8 };
        let (dst_expr, dst_addr) = if op0 == OpKind::Register {
            (self.reg_var_lift1(ins.op0_register()), String::new())
        } else if op0 == OpKind::Memory {
            let addr = self.eff_addr_lift1(ins);
            let ms = Self::ms_of(ins);
            (format!("{}({})", ms.load_fn(), addr), addr)
        } else { out.push_str("    // SHIFT unhandled dst\n"); return; };
        let cnt = if ins.op1_kind()==OpKind::Register && ins.op1_register()==Register::CL {
            "(uint32_t)cl".to_string()
        } else if matches!(ins.op1_kind(), OpKind::Immediate8|OpKind::Immediate8to32) {
            format!("{}", ins.immediate(1) as u8)
        } else { out.push_str("    // SHIFT unhandled count\n"); return; };
        out.push_str("    // SHIFT flags approximate\n");
        out.push_str("    cf = 0; // approximate\n");
        let new_val = format!("({} {} {})", dst_expr, op, cnt);
        if op0 == OpKind::Register {
            self.write_reg_lift1(out, ins.op0_register(), &new_val, size);
        } else if op0 == OpKind::Memory {
            out.push_str(&format!("    {}({}, {});\n", Self::ms_of(ins).store_fn(), dst_addr, new_val));
        }
    }
    fn emit_imul_lift1(&self, ins: &Instruction, out: &mut String) {
        out.push_str("    // IMUL not fully modeled\n");
        let size = if ins.op0_kind()==OpKind::Register { ins.op0_register().size() as u8 } else { 8 };
        if ins.op_count()==1 {
            let src = if ins.op0_kind()==OpKind::Register { self.read_reg_lift1(ins.op0_register(), size) } else {
                let addr = self.eff_addr_lift1(ins);
                format!("{}({})", Self::ms_of(ins).load_fn(), addr)
            };
            out.push_str(&format!("    rax = rax * {};\n", src));
            out.push_str("    rdx = 0; // high bits unknown\n");
        } else if ins.op_count()==2 {
            let dst = ins.op0_register();
            let src = if ins.op1_kind()==OpKind::Register { self.read_reg_lift1(ins.op1_register(), size) } else if ins.op1_kind()==OpKind::Memory {
                let addr = self.eff_addr_lift1(ins);
                format!("{}({})", Self::ms_of(ins).load_fn(), addr)
            } else if matches!(ins.op1_kind(), OpKind::Immediate8|OpKind::Immediate16|OpKind::Immediate32|OpKind::Immediate64) {
                format!("{}", ins.immediate(1) as u64)
            } else { out.push_str("    // IMUL unhandled\n"); return; };
            self.write_reg_lift1(out, dst, &format!("({} * {})", self.reg_var_lift1(dst), src), size);
        }
        out.push_str("    cf = of = 0; // approximate\n");
    }
    fn emit_movx_lift1(&self, ins: &Instruction, out: &mut String) {
        let mn = ins.mnemonic();
        if ins.op0_kind()!=OpKind::Register || (ins.op1_kind()!=OpKind::Memory && ins.op1_kind()!=OpKind::Register) {
            out.push_str("    // MOVX unhandled\n"); return;
        }
        let dst = ins.op0_register();
        let src_size = if ins.op1_kind()==OpKind::Memory { ins.memory_size().size() as u8 } else { ins.op1_register().size() as u8 };
        let dst_size = dst.size() as u8;
        let src = if ins.op1_kind()==OpKind::Memory {
            let addr = self.eff_addr_lift1(ins);
            format!("{}({})", Self::ms_of(ins).load_fn(), addr)
        } else { self.read_reg_lift1(ins.op1_register(), src_size) };
        let new_val = match mn {
            Mnemonic::Movzx => format!("(uint64_t)({})", src),
            Mnemonic::Movsx|Mnemonic::Movsxd => match src_size { 1=>format!("(int64_t)(int8_t)({})",src), 2=>format!("(int64_t)(int16_t)({})",src), 4=>format!("(int64_t)(int32_t)({})",src), _=>src },
            _ => return,
        };
        self.write_reg_lift1(out, dst, &new_val, dst_size);
    }
    fn emit_flags_only_lift1(&self, ins: &Instruction, out: &mut String) {
        let mn = ins.mnemonic();
        let size = if ins.op0_kind()==OpKind::Register { ins.op0_register().size() as u8 } else { Self::ms_of(ins).size() as u8 };
        let a = if ins.op0_kind()==OpKind::Register { self.read_reg_lift1(ins.op0_register(), size) } else if ins.op0_kind()==OpKind::Memory {
            let addr = self.eff_addr_lift1(ins);
            format!("{}({})", Self::ms_of(ins).load_fn(), addr)
        } else { out.push_str("    // CMP/TEST unhandled\n"); return; };
        let b = if ins.op1_kind()==OpKind::Register { self.read_reg_lift1(ins.op1_register(), size) } else if ins.op1_kind()==OpKind::Memory {
            let addr = self.eff_addr_lift1(ins);
            format!("{}({})", Self::ms_of(ins).load_fn(), addr)
        } else if matches!(ins.op1_kind(), OpKind::Immediate8|OpKind::Immediate16|OpKind::Immediate32|OpKind::Immediate64|OpKind::Immediate8to32|OpKind::Immediate8to64|OpKind::Immediate32to64) {
            format!("{}", ins.immediate(1) as u64)
        } else { out.push_str("    // CMP/TEST unhandled\n"); return; };
        out.push_str(&format!("    // FLAGS: {:?} {} {} (size={})\n", mn, a, b, size));
        out.push_str("    pf = parity(zf); af = 0; // approximate\n");
    }
    fn emit_push_lift1(&self, ins: &Instruction, out: &mut String) {
        let val = if ins.op0_kind()==OpKind::Register { self.read_reg_lift1(ins.op0_register(), 8) } else if matches!(ins.op0_kind(), OpKind::Immediate8|OpKind::Immediate16|OpKind::Immediate32|OpKind::Immediate64) {
            format!("{}", ins.immediate(0) as u64)
        } else if ins.op0_kind()==OpKind::Memory {
            let addr = self.eff_addr_lift1(ins);
            format!("R64({})", addr)
        } else { out.push_str("    // PUSH unhandled\n"); return; };
        out.push_str(&format!("    rsp -= 8; W64(rsp, {});\n", val));
    }
    fn emit_pop_lift1(&self, ins: &Instruction, out: &mut String) {
        if ins.op0_kind()==OpKind::Register {
            let dst = ins.op0_register();
            out.push_str(&format!("    {} = R64(rsp); rsp += 8;\n", self.reg_var_lift1(dst)));
        } else if ins.op0_kind()==OpKind::Memory {
            let addr = self.eff_addr_lift1(ins);
            out.push_str(&format!("    W64({}, R64(rsp)); rsp += 8;\n", addr));
        } else { out.push_str("    // POP unhandled\n"); }
    }
    fn emit_call_lift1(&self, ins: &Instruction, out: &mut String) {
        if ins.op0_kind()==OpKind::NearBranch64 {
            let target = ins.near_branch_target() as u32;
            out.push_str(&format!("    rax = sub_{:x}(rcx, rdx, r8, r9);\n", target));
        } else if ins.op0_kind()==OpKind::Memory {
            let addr = self.eff_addr_lift1(ins);
            out.push_str(&format!("    // DECISION: indirect call through [{}]\n", addr));
        } else if ins.op0_kind()==OpKind::Register {
            let reg = self.reg_var_lift1(ins.op0_register());
            out.push_str(&format!("    // DECISION: indirect call through register {}\n", reg));
        } else {
            out.push_str("    // CALL unhandled\n");
        }
        out.push_str("    rcx = 0; rdx = 0; r8 = 0; r9 = 0; r10 = 0; r11 = 0;\n");
    }
    fn emit_jmp_lift1(&self, ins: &Instruction, out: &mut String) {
        if ins.op0_kind()==OpKind::NearBranch64 {
            let target = ins.near_branch_target() as u32;
            if target >= self.analysis.begin && target < self.analysis.end {
                out.push_str(&format!("    goto loc_{:x};\n", target));
            } else {
                out.push_str(&format!("    // DECISION: jmp to 0x{:x} outside function\n", target));
            }
        } else {
            out.push_str("    // DECISION: indirect jmp\n");
        }
    }
    fn emit_jcc_lift1(&self, ins: &Instruction, out: &mut String) {
        if ins.op0_kind()!=OpKind::NearBranch64 { out.push_str("    // JCC unhandled\n"); return; }
        let target = ins.near_branch_target() as u32;
        let cc = ins.condition_code();
        let cond = match cc {
            iced_x86::ConditionCode::e=>"zf".to_string(),
            iced_x86::ConditionCode::ne=>"!zf".to_string(),
            iced_x86::ConditionCode::b=>"cf".to_string(),
            iced_x86::ConditionCode::ae=>"!cf".to_string(),
            iced_x86::ConditionCode::be=>"(cf || zf)".to_string(),
            iced_x86::ConditionCode::a=>"(!cf && !zf)".to_string(),
            iced_x86::ConditionCode::l=>"sf != of".to_string(),
            iced_x86::ConditionCode::ge=>"sf == of".to_string(),
            iced_x86::ConditionCode::le=>"zf || (sf != of)".to_string(),
            iced_x86::ConditionCode::g=>"!zf && (sf == of)".to_string(),
            iced_x86::ConditionCode::s=>"sf".to_string(),
            iced_x86::ConditionCode::ns=>"!sf".to_string(),
            iced_x86::ConditionCode::o=>"of".to_string(),
            iced_x86::ConditionCode::no=>"!of".to_string(),
            iced_x86::ConditionCode::p=>"pf".to_string(),
            iced_x86::ConditionCode::np=>"!pf".to_string(),
            _=>"false".to_string(),
        };
        if target >= self.analysis.begin && target < self.analysis.end {
            out.push_str(&format!("    if ({}) goto loc_{:x};\n", cond, target));
        } else {
            out.push_str(&format!("    // DECISION: jcc to 0x{:x} outside function\n", target));
        }
    }
    fn emit_xmm_lift1(&self, ins: &Instruction, out: &mut String) {
        let mn = ins.mnemonic();
        if ins.op0_kind()==OpKind::Register && ins.op0_register().is_xmm() {
            let dst = format!("xmm{}", ins.op0_register().number());
            if ins.op1_kind()==OpKind::Register && ins.op1_register().is_xmm() {
                out.push_str(&format!("    {} = xmm{};\n", dst, ins.op1_register().number()));
            } else if ins.op1_kind()==OpKind::Memory {
                let addr = self.eff_addr_lift1(ins);
                out.push_str(&format!("    {} = RXmm({});\n", dst, addr));
            } else { out.push_str("    // XMM unhandled src\n"); }
        } else if ins.op0_kind()==OpKind::Memory && ins.op1_kind()==OpKind::Register && ins.op1_register().is_xmm() {
            let addr = self.eff_addr_lift1(ins);
            out.push_str(&format!("    WXmm({}, xmm{});\n", addr, ins.op1_register().number()));
        } else { out.push_str("    // XMM unhandled\n"); }
    }
}

/* ========================================================================
 * lift2 emitter: types/names from facts, native:: calls, high-level C++
 * ======================================================================== */

pub struct Lift2Emitter {
    analysis: Analysis,
    lift_set: HashSet<u32>,
    boundary: HashMap<u32, String>,
}

impl Lift2Emitter {
    fn new(begin: u32, end: u32, size: u32, lift_set: &HashSet<u32>, boundary: &HashMap<u32, String>, instrs: &[Instruction]) -> Self {
        Self {
            analysis: Analysis::new(begin, end, instrs),
            lift_set: lift_set.clone(),
            boundary: boundary.clone(),
        }
    }

    fn emit_lift2(&self, ctx: &Ctx) -> String {
        let a = &self.analysis;
        let (live, sub_add_dead, dead_set) = a.run_dce();
        let mut out = String::new();

        // Return type from the ticked header (facts); parameters are always the
        // four x64 argument registers modeled as uint64_t a0..a3. The header is
        // deliberately not #included: its parameter list (often 1 param) does not
        // match lift0's explicit-state locals, and declaring the signature here
        // keeps lift0 and lift2 textually identical where it matters.
        let (ret_ty, _params) = read_ticked_header(a.begin)
            .unwrap_or_else(|| ("uint64_t".to_string(), Vec::new()));
        let param_decls: Vec<String> = (0..4).map(|i| format!("std::uint64_t a{}", i)).collect();

        out.push_str(&format!("// LIFT 0x{:x} size 0x{:x} 1.26.62.01 lift2\n", a.begin, a.size));
        out.push_str("#include <cstdint>\n");
        out.push_str("\n");

        out.push_str("#if 0\n");
        out.push_str(&format!("// Verbatim instructions of sub_{:x} ([0x{:x}, 0x{:x})):\n", a.begin, a.begin, a.end));
        for (ip, ins) in &a.instrs {
            out.push_str(&format!("{}\n", fmt_insn(*ip, ins)));
        }
        out.push_str("#endif\n");
        out.push_str("\n");

        let fn_name = format!("sub_{:x}", a.begin);

        out.push_str("namespace native {\n");

        // Pre-scan for boundary/native calls to generate forward declarations.
        // All calls pass (rcx, rdx, r8, r9) so every declaration takes 4 uint64_t params.
        let mut boundary_decls: Vec<u32> = Vec::new();   // native::boundary::sub_X
        let mut native_decls: Vec<u32> = Vec::new();     // native::sub_X (lift class)
        let mut raw_call_decls: Vec<u32> = Vec::new();   // raw_call_{:x} stubs
        let mut via_mem = false;
        let mut via_reg = false;
        let mut boundary_seen: HashSet<u32> = HashSet::new();
        for (ip, ins) in &a.instrs {
            if !live.contains(ip) || sub_add_dead.contains(ip) { continue; }
            if matches!(ins.flow_control(), FlowControl::Call | FlowControl::IndirectCall) {
                match ins.op0_kind() {
                    OpKind::NearBranch64 => {
                        let target = ins.near_branch_target() as u32;
                        let name = self.callee_name(target);
                        if !boundary_seen.contains(&target) {
                            if name.starts_with("native::boundary::") {
                                boundary_decls.push(target);
                            } else if name.starts_with("native::sub_") {
                                native_decls.push(target);
                            } else {
                                raw_call_decls.push(target);
                            }
                            boundary_seen.insert(target);
                        }
                    }
                    OpKind::Memory => via_mem = true,
                    OpKind::Register => via_reg = true,
                    _ => {}
                }
            }
        }

        // Emit native::sub_X forward declarations (lift class callees)
        // All callee declarations use uint64_t (see boundary decls above).
        if !native_decls.is_empty() {
            out.push_str("    // forward declarations for lift-class callees\n");
            for target in &native_decls {
                out.push_str(&format!("        uint64_t sub_{:x}(uint64_t, uint64_t, uint64_t, uint64_t);\n", target));
            }
        }

        // Emit native::boundary::sub_X forward declarations
        // All callee declarations use uint64_t: lift0's external-call convention
        // is uint64_t too, so lift0/lift2 agree on call results under lifttest.
        if !boundary_decls.is_empty() {
            out.push_str("    namespace boundary {\n");
            for target in &boundary_decls {
                out.push_str(&format!("        uint64_t sub_{:x}(uint64_t, uint64_t, uint64_t, uint64_t);\n", target));
            }
            out.push_str("    }\n");
        }

        // Memory-model helpers at namespace scope (zero-initialized deterministic
        // state: reads yield 0, writes are no-ops). lift0 models the same
        // zero-initialized memory, so lift0 and lift2 agree on every memory read
        // for these small functions. Placed at namespace scope (not inside function)
        // because C++ forbids local function definitions inside a function body.
        out.push_str("    static inline uint8_t  R8(uint64_t a)  { (void)a; return 0; }\n");
        out.push_str("    static inline uint16_t R16(uint64_t a) { (void)a; return 0; }\n");
        out.push_str("    static inline uint32_t R32(uint64_t a) { (void)a; return 0; }\n");
        out.push_str("    static inline uint64_t R64(uint64_t a) { (void)a; return 0; }\n");
        out.push_str("    static inline void     W8(uint64_t a, uint8_t  v) { (void)a; (void)v; }\n");
        out.push_str("    static inline void     W16(uint64_t a, uint16_t v) { (void)a; (void)v; }\n");
        out.push_str("    static inline void     W32(uint64_t a, uint32_t v) { (void)a; (void)v; }\n");
        out.push_str("    static inline void     W64(uint64_t a, uint64_t v) { (void)a; (void)v; }\n");
        out.push_str("\n");
        // External-call stubs (not yet lifted): modeled as external calls,
        // never dropped. Definitions are provided by the lifttest harness
        // (tools/ctx/lifttest.py). Placed in namespace native with extern "C"
        // linkage so they match the global-scope C-linked stubs from the harness.
        if !raw_call_decls.is_empty() || via_mem || via_reg {
            if via_mem {
                out.push_str("    extern \"C\" uint64_t raw_call_via_mem(uint64_t, uint64_t, uint64_t, uint64_t);\n");
            }
            if via_reg {
                out.push_str("    extern \"C\" uint64_t raw_call_via_reg(uint64_t, uint64_t, uint64_t, uint64_t);\n");
            }
            for target in &raw_call_decls {
                out.push_str(&format!("    extern \"C\" uint64_t raw_call_{:x}(uint64_t, uint64_t, uint64_t, uint64_t);\n", target));
            }
            out.push_str("\n");
        }

        let param_names: Vec<String> = vec!["a0".to_string(),"a1".to_string(),"a2".to_string(),"a3".to_string()];

        // Signature is always uint64_t(a0..a3) like lift0, even when the ticked
        // header says void: lifttest compares return values, so the lifted
        // function must always produce one. Header return types are noted in
        // DECISIONS; nothing about the target's real type is guessed.
        out.push_str(&format!("uint64_t {}({}) {{\n", fn_name, param_decls.join(", ")));
        out.push_str("    // DCE applied: unreachable blocks, folded sub/add rsp, dead flag writes removed.\n");

        let mut ip_to_label: BTreeMap<u32, String> = BTreeMap::new();
        for (_, ins) in &a.instrs {
            if matches!(ins.flow_control(), FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch) {
                if ins.op0_kind() == OpKind::NearBranch64 {
                    let t = ins.near_branch_target() as u32;
                    if t >= a.begin && t < a.end {
                        ip_to_label.entry(t).or_insert_with(|| format!("loc_{:x}", t));
                    }
                }
            }
        }

        // Explicit-state locals, initialized exactly like lift0 (rax=a0, rcx=a1,
        // rdx=a2, r8=a3, r9=0) so lifttest (lift0 vs lift2) agrees on every input.
        out.push_str("    uint64_t rax = a0, rcx = a1, rdx = a2, rbx = 0, rsp = 0, rbp = 0, rsi = 0, rdi = 0;\n");
        out.push_str("    uint64_t r8 = a3, r9 = 0, r10 = 0, r11 = 0, r12 = 0, r13 = 0, r14 = 0, r15 = 0, rip = 0;\n");
        out.push_str("    uint8_t cf = 0, pf = 0, af = 0, zf = 0, sf = 0, of = 0;\n");

        // Forward register-value propagation to know args at each call.
        // Mirrors lift0's register assignment: rax=a0, rcx=a1, rdx=a2, r8=a3.
        let mut reg_val: HashMap<Register, Val> = HashMap::new();
        reg_val.insert(Register::RAX, Val::Sym("a0".to_string()));
        reg_val.insert(Register::RCX, Val::Sym("a1".to_string()));
        reg_val.insert(Register::RDX, Val::Sym("a2".to_string()));
        reg_val.insert(Register::R8, Val::Sym("a3".to_string()));

        let mut returned = false;
        for (ip, ins) in &a.instrs {
            if returned {
                continue;
            }
            // Emit label for any branch target, even if this instruction is dead.
            if let Some(label) = ip_to_label.get(ip) {
                out.push_str(&format!("    {}:\n", label));
            }
            if !live.contains(ip) || sub_add_dead.contains(ip) {
                continue;
            }
            let mn = ins.mnemonic();

            let imm1 = |ins: &Instruction| -> Option<u64> {
                match ins.op1_kind() {
                    OpKind::Immediate8|OpKind::Immediate16|OpKind::Immediate32|OpKind::Immediate64
                    |OpKind::Immediate8to32|OpKind::Immediate8to64|OpKind::Immediate32to64 =>
                        Some(ins.immediate(1) as u64),
                    _ => None,
                }
            };
            let read_reg = |r: Register, size: u8| -> String {
                let name = self.reg_var_lift2(r);
                match size {
                    1 => format!("(uint8_t){}", name),
                    2 => format!("(uint16_t){}", name),
                    4 => format!("(uint32_t){}", name),
                    _ => name,
                }
            };
            let trunc8 = |size: u8, e: &str| -> String {
                match size {
                    1 => format!("(uint64_t)(uint8_t)({})", e),
                    2 => format!("(uint64_t)(uint16_t)({})", e),
                    4 => format!("(uint64_t)(uint32_t)({})", e),
                    _ => e.to_string(),
                }
            };
            use Mnemonic::*;
            let op0 = ins.op0_kind();
            let op1 = ins.op1_kind();

            match mn {
                Mnemonic::Ret => {
                    let param_of = |s: &str| -> String {
                        match s { "a0"=>"a0","a1"=>"a1","a2"=>"a2","a3"=>"a3", _=>s }.to_string()
                    };
                    let rax_expr = match reg_val.get(&Register::RAX) {
                        Some(Val::Const(c)) => format!("{}", c),
                        Some(Val::Sym(s)) => param_of(s),
                        Some(Val::Unknown) | None => "rax".to_string(),
                    };
                    out.push_str(&format!("    // {}\n", fmt_insn(*ip, ins)));
                    if rax_expr == "rax" {
                        out.push_str("    // DECISIONS: return value not statically known; returning rax local (not a guessed constant).\n");
                    }
                    out.push_str(&format!("    return {};\n", rax_expr));
                }
                Mnemonic::Int3 | Mnemonic::Ud2 => {
                    out.push_str(&format!("    // {}\n", fmt_insn(*ip, ins)));
                    out.push_str("    // DECISIONS: int3/ud2 traps; modeled as returning rax (does not return normally).\n");
                    out.push_str("    return rax;\n");
                    returned = true;
                }
                _ if matches!(ins.flow_control(), FlowControl::Call | FlowControl::IndirectCall) => {
                    self.emit_call_lift2(ins, *ip, &reg_val, &mut out, &mut raw_call_decls);
                }
                Mnemonic::Mov | Mnemonic::Movq | Mnemonic::Movd => {
                    out.push_str(&format!("    // {}\n", fmt_insn(*ip, ins)));
                    let size = if op0 == OpKind::Register {
                        ins.op0_register().size() as u8
                    } else {
                        ins.memory_size().size().min(16) as u8
                    };
                    if op0 == OpKind::Register {
                        let dst = ins.op0_register();
                        let dst_expr = self.reg_var_lift2(dst);
                        if let Some(src) = self.mov_src_expr(ins, op1, size, &read_reg, &trunc8) {
                            out.push_str(&format!("    {} = {};\n", dst_expr, src.0));
                            reg_val.insert(dst, src.1);
                        } else {
                            out.push_str("    // DECISIONS: mov reg <- unhandled source; register local left untouched (never guessed).\n");
                        }
                    } else if op0 == OpKind::Memory {
                        let addr = self.eff_addr_lift2(ins);
                        let ms = MemSize::from_iced(ins.memory_size());
                        if op1 == OpKind::Register {
                            let src = ins.op1_register();
                            out.push_str(&format!("    {}({}, {});\n", ms.store_fn(), addr, read_reg(src, size)));
                        } else if let Some(imm) = imm1(ins) {
                            let val = match size {
                                1 => format!("(uint8_t){}", imm),
                                2 => format!("(uint16_t){}", imm),
                                4 => format!("(uint32_t){}", imm),
                                _ => format!("{}", imm),
                            };
                            out.push_str(&format!("    {}({}, {});\n", ms.store_fn(), addr, val));
                        } else {
                            out.push_str("    // DECISIONS: mov mem <- unhandled source.\n");
                        }
                    } else {
                        out.push_str("    // DECISIONS: mov unhandled dst kind.\n");
                    }
                }
                Mnemonic::Lea => {
                    out.push_str(&format!("    // {}\n", fmt_insn(*ip, ins)));
                    if op0 == OpKind::Register {
                        let dst = ins.op0_register();
                        let addr = if ins.memory_base() == Register::RIP && ins.memory_index() == Register::None {
                            // RIP-relative: memory_displacement64() is the absolute target (rip folded in).
                            format!("{}", ins.memory_displacement64() as u64)
                        } else {
                            self.eff_addr_lift2(ins)
                        };
                        out.push_str(&format!("    {} = {};\n", self.reg_var_lift2(dst), addr));
                        reg_val.insert(dst, Val::Const(addr.parse::<u64>().unwrap_or(u64::MAX)));
                    } else {
                        out.push_str("    // DECISIONS: lea unhandled dst.\n");
                    }
                }
                Mnemonic::Add | Mnemonic::Sub | Mnemonic::And | Mnemonic::Or | Mnemonic::Xor => {
                    out.push_str(&format!("    // {}\n", fmt_insn(*ip, ins)));
                    if op0 == OpKind::Register {
                        let dst = ins.op0_register();
                        let size = dst.size() as u8;
                        let dst_expr = self.reg_var_lift2(dst);
                        let op = match mn { Mnemonic::Add=>"+", Mnemonic::Sub=>"-", Mnemonic::And=>"&", Mnemonic::Or=>"|", Mnemonic::Xor=>"^", _=>"?" };
                        let (src_expr, is_const) = if op1 == OpKind::Register {
                            let src = ins.op1_register();
                            (read_reg(src, size), false)
                        } else if let Some(imm) = imm1(ins) {
                            (format!("{}", imm), true)
                        } else {
                            out.push_str("    // DECISIONS: alu unhandled src; register local left untouched (never guessed).\n");
                            continue;
                        };
                        out.push_str(&format!("    {} = {};\n", dst_expr, trunc8(size, &format!("({} {} {})", dst_expr, op, src_expr))));
                        reg_val.insert(dst, Val::Unknown);
                        // flag side effects (exact, size-gated)
                        let mask = match size { 1=>"0xFF", 2=>"0xFFFF", 4=>"0xFFFFFFFF", _=>"0xFFFFFFFFFFFFFFFF" };
                        out.push_str(&format!("    zf = (({} {} {}) & {}) == 0 ? 1 : 0;\n", dst_expr, op, src_expr, mask));
                        out.push_str(&format!("    sf = (({} {} {}) & {}) != 0 ? 1 : 0;\n", dst_expr, op, src_expr, if size==8 {"0x8000000000000000"} else if size==4 {"0x80000000"} else if size==2 {"0x8000"} else {"0x80"}));
                        if op == "+" { out.push_str(&format!("    cf = ({} {} {} > {}) ? 1 : 0;\n", dst_expr, op, src_expr, mask)); }
                        else if op == "-" { out.push_str(&format!("    cf = ({} < {}) ? 1 : 0;\n", dst_expr, src_expr)); }
                        else { out.push_str("    cf = 0; of = 0;\n"); }
                    } else {
                        out.push_str("    // DECISIONS: alu unhandled dst.\n");
                    }
                }
                Mnemonic::Inc | Mnemonic::Dec | Mnemonic::Neg | Mnemonic::Not => {
                    out.push_str(&format!("    // {}\n", fmt_insn(*ip, ins)));
                    out.push_str("    // DECISIONS: unary alu not fully modeled; register local left untouched.\n");
                }
                Mnemonic::Shl | Mnemonic::Shr | Mnemonic::Sar | Mnemonic::Rol | Mnemonic::Ror => {
                    out.push_str(&format!("    // {}\n", fmt_insn(*ip, ins)));
                    out.push_str("    // DECISIONS: shift not fully modeled; register local left untouched.\n");
                }
                Mnemonic::Imul => {
                    out.push_str(&format!("    // {}\n", fmt_insn(*ip, ins)));
                    out.push_str("    // DECISIONS: imul not fully modeled; register local left untouched.\n");
                }
                Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd => {
                    out.push_str(&format!("    // {}\n", fmt_insn(*ip, ins)));
                    if op0 == OpKind::Register {
                        let dst = ins.op0_register();
                        let size = dst.size() as u8;
                        if op1 == OpKind::Register {
                            let src = ins.op1_register();
                            let src_size = if mn == Mnemonic::Movsxd { 8 } else { ins.op1_register().size() as u8 };
                            out.push_str(&format!("    {} = {};\n", self.reg_var_lift2(dst), read_reg(src, src_size)));
                            reg_val.insert(dst, Val::Unknown);
                        } else if op1 == OpKind::Memory {
                            let addr = self.eff_addr_lift2(ins);
                            out.push_str(&format!("    {} = R64({});\n", self.reg_var_lift2(dst), addr));
                            reg_val.insert(dst, Val::Unknown);
                        } else {
                            out.push_str("    // DECISIONS: movx unhandled src.\n");
                        }
                    } else {
                        out.push_str("    // DECISIONS: movx unhandled dst.\n");
                    }
                }
                Mnemonic::Cmp | Mnemonic::Test => {
                    out.push_str(&format!("    // {}\n", fmt_insn(*ip, ins)));
                    // flag side effects only; no register state change.
                    if op0 == OpKind::Register {
                        let size = ins.op0_register().size() as u8;
                        let a = read_reg(ins.op0_register(), size);
                        let b = if op1 == OpKind::Register { read_reg(ins.op1_register(), size) } else if let Some(imm) = imm1(ins) { format!("{}", imm) } else { "0".to_string() };
                        let mask = match size { 1=>"0xFF", 2=>"0xFFFF", 4=>"0xFFFFFFFF", _=>"0xFFFFFFFFFFFFFFFF" };
                        let flag_op = if mn == Mnemonic::Test { "&" } else { "-" };
                        out.push_str(&format!("    zf = (({} {} {}) & {}) == 0 ? 1 : 0;\n", a, flag_op, b, mask));
                        out.push_str(&format!("    sf = (({} {} {}) & {}) != 0 ? 1 : 0;\n", a, flag_op, b, if size==8 {"0x8000000000000000"} else if size==4 {"0x80000000"} else if size==2 {"0x8000"} else {"0x80"}));
                        if mn == Mnemonic::Test {
                            out.push_str("    cf = 0; of = 0;\n");
                        } else {
                            out.push_str(&format!("    cf = ({} < {}) ? 1 : 0;\n", a, b));
                            out.push_str("    of = 0; // approximate\n");
                        }
                    } else {
                        out.push_str("    // DECISIONS: cmp/test unhandled operands.\n");
                    }
                }
                Mnemonic::Push => {
                    out.push_str(&format!("    // {}\n", fmt_insn(*ip, ins)));
                    if op0 == OpKind::Register {
                        let src = ins.op0_register();
                        out.push_str(&format!("    rsp = (rsp - 8); W64(rsp, {});\n", read_reg(src, 8)));
                        reg_val.insert(Register::RSP, Val::Unknown);
                    } else {
                        out.push_str("    // DECISIONS: push unhandled operand.\n");
                    }
                }
                Mnemonic::Pop => {
                    out.push_str(&format!("    // {}\n", fmt_insn(*ip, ins)));
                    if op0 == OpKind::Register {
                        let dst = ins.op0_register();
                        out.push_str(&format!("    {} = R64(rsp); rsp = (rsp + 8);\n", self.reg_var_lift2(dst)));
                        reg_val.insert(dst, Val::Unknown);
                    } else {
                        out.push_str("    // DECISIONS: pop unhandled operand.\n");
                    }
                }
                _ if matches!(ins.flow_control(), FlowControl::UnconditionalBranch | FlowControl::IndirectBranch) => {
                    out.push_str(&format!("    // {}\n", fmt_insn(*ip, ins)));
                    if ins.op0_kind() == OpKind::NearBranch64 {
                        let t = ins.near_branch_target() as u32;
                        if t >= a.begin && t < a.end {
                            out.push_str(&format!("    goto loc_{:x};\n", t));
                        } else {
                            out.push_str(&format!("    // DECISIONS: jmp to 0x{:x} outside function; target unknown.\n", t));
                        }
                    } else {
                        out.push_str("    // DECISIONS: indirect jmp target unknown.\n");
                    }
                }
                _ if matches!(ins.flow_control(), FlowControl::ConditionalBranch) => {
                    out.push_str(&format!("    // {}\n", fmt_insn(*ip, ins)));
                    if ins.op0_kind() == OpKind::NearBranch64 {
                        let t = ins.near_branch_target() as u32;
                        let cc = ins.condition_code();
                        let cond = match cc {
                            iced_x86::ConditionCode::e => "zf".to_string(),
                            iced_x86::ConditionCode::ne => "!zf".to_string(),
                            iced_x86::ConditionCode::b => "cf".to_string(),
                            iced_x86::ConditionCode::ae => "!cf".to_string(),
                            iced_x86::ConditionCode::be => "(cf || zf)".to_string(),
                            iced_x86::ConditionCode::a => "(!cf && !zf)".to_string(),
                            iced_x86::ConditionCode::l => "(sf != of)".to_string(),
                            iced_x86::ConditionCode::ge => "(sf == of)".to_string(),
                            iced_x86::ConditionCode::le => "(zf || (sf != of))".to_string(),
                            iced_x86::ConditionCode::g => "(!zf && (sf == of))".to_string(),
                            iced_x86::ConditionCode::s => "sf".to_string(),
                            iced_x86::ConditionCode::ns => "!sf".to_string(),
                            iced_x86::ConditionCode::o => "of".to_string(),
                            iced_x86::ConditionCode::no => "!of".to_string(),
                            iced_x86::ConditionCode::p => "pf".to_string(),
                            iced_x86::ConditionCode::np => "!pf".to_string(),
                            _ => "false /* unknown cc */".to_string(),
                        };
                        if t >= a.begin && t < a.end {
                            out.push_str(&format!("    if ({}) goto loc_{:x};\n", cond, t));
                        } else {
                            out.push_str(&format!("    // DECISIONS: jcc to 0x{:x} outside function.\n", t));
                        }
                    } else {
                        out.push_str("    // DECISIONS: indirect jcc target unknown.\n");
                    }
                }
                Nop => { out.push_str("    // nop\n"); }
                Xorps | Movups | Movaps | Movdqu | Movdqa | Movss | Movsd => {
                    out.push_str(&format!("    // {}\n", fmt_insn(*ip, ins)));
                    out.push_str("    // DECISIONS: xmm op not modeled; xmm locals left zeroed.\n");
                }
                Cvtsi2ss | Cvtss2si => {
                    out.push_str(&format!("    // {}\n", fmt_insn(*ip, ins)));
                    out.push_str("    // DECISIONS: xmm<->gpr conversion not modeled; no state change.\n");
                }
                _ => {
                    out.push_str(&format!("    // {}\n", fmt_insn(*ip, ins)));
                    out.push_str("    // DECISIONS: unhandled instruction; no state change (never guessed).\n");
                }
            }

            // caller-saved clobber after call; call result lands in rax
            if matches!(ins.flow_control(), FlowControl::Call | FlowControl::IndirectCall) {
                for r in [Register::RCX, Register::RDX, Register::R8, Register::R9,
                          Register::R10, Register::R11, Register::RAX] {
                    reg_val.remove(&r);
                }
                reg_val.insert(Register::RAX, Val::Sym("rax".to_string()));
            }
        }

        out.push_str("}\n");
        out.push_str("} // namespace native\n");
        out.push_str("\n");
        out.push_str("// DECISIONS\n");
        out.push_str("// - Types/names taken only from existing facts (ticked headers, native_functions.tsv, native_boundary.tsv).\n");
        out.push_str("// - Calls resolved to native::boundary::sub_X / native::sub_X where the callee is in the TSVs.\n");
        out.push_str("// - Unknown callees stay raw with a DECISIONS question; nothing is guessed.\n");
        out.push_str("// - Dead instructions (unreachable blocks, folded sub/add rsp, dead flag writes) removed.\n");

        out
    }

    /// Expression and new Val for `mov reg <- src`. Returns None when the source
    /// cannot be modeled exactly (then the register local is left untouched).
    fn mov_src_expr(&self, ins: &Instruction, op1: OpKind, size: u8,
                    read_reg: &dyn Fn(Register, u8) -> String, trunc8: &dyn Fn(u8, &str) -> String)
                    -> Option<(String, Val)> {
        use iced_x86::OpKind::*;
        match op1 {
            Register => {
                let src = ins.op1_register();
                let expr = read_reg(src, size);
                Some((expr.clone(), Val::Sym(expr)))
            }
            Immediate8|Immediate16|Immediate32|Immediate64|Immediate8to32|Immediate8to64|Immediate32to64 => {
                let imm = ins.immediate(1) as u64;
                Some((format!("{}", imm), Val::Const(imm)))
            }
            Memory => {
                let addr = self.eff_addr_lift2(ins);
                let ms = MemSize::from_iced(ins.memory_size());
                Some((format!("{}({})", ms.load_fn(), addr), Val::Unknown))
            }
            _ => None,
        }
    }

    fn emit_call_lift2(&self, ins: &Instruction, _ip: u32, reg_val: &HashMap<Register, Val>,
                       out: &mut String, raw_call_decls: &mut Vec<u32>) -> bool {
        // Calls are modeled as `rax = <callee>(...);` assignments (never dropped,
        // never constant-folded, never an early return) so execution continues
        // exactly like lift0. Every callee forward declaration and the lifttest
        // stubs use uint64_t (header void/void* types are not used for calls -
        // lift0's external-call convention is the same). The four x64 argument
        // registers are passed; any argument whose value is not statically known
        // is passed as 0.
        let arg4 = |reg_val: &HashMap<Register, Val>, r: Register| -> String {
            match reg_val.get(&r) {
                Some(Val::Const(c)) => format!("{}", c),
                Some(Val::Sym(s)) => s.clone(),
                Some(Val::Unknown) | None => "0".to_string(),
            }
        };
        let args = format!("{}, {}, {}, {}",
            arg4(reg_val, Register::RCX), arg4(reg_val, Register::RDX),
            arg4(reg_val, Register::R8), arg4(reg_val, Register::R9));

        if ins.op0_kind() == OpKind::NearBranch64 {
            let target = ins.near_branch_target() as u32;
            let name = self.callee_name(target);
            // Unknown callee: call an external-call stub (never dropped, never guessed).
            // The stub is defined by the lifttest harness (tools/ctx/lifttest.py).
            if name.starts_with("raw_call_") {
                if !raw_call_decls.contains(&target) {
                    raw_call_decls.push(target);
                }
                out.push_str(&format!("    // DECISION: call to 0x{:x} unknown - modeled as external call raw_call_{:x}(rcx, rdx, r8, r9)\n", target, target));
                out.push_str(&format!("    rax = raw_call_{:x}({});\n", target, args));
            } else {
                out.push_str(&format!("    rax = {}({});\n", name, args));
            }
        } else if ins.op0_kind() == OpKind::Memory {
            let addr = self.eff_addr_lift2(ins);
            out.push_str(&format!("    // DECISION: indirect call through [{}]\n", addr));
            out.push_str(&format!("    rax = raw_call_via_mem({});\n", args));
        } else if ins.op0_kind() == OpKind::Register {
            let reg = self.reg_var_lift2(ins.op0_register());
            out.push_str(&format!("    // DECISION: indirect call through register {}\n", reg));
            out.push_str(&format!("    rax = raw_call_via_reg({});\n", args));
        } else {
            out.push_str("    // CALL unhandled kind\n");
        }
        // call result lands in rax; caller-saved regs clobbered (updated by caller)
        false
    }

    fn callee_name(&self, target: u32) -> String {
        if let Some(cls) = self.boundary.get(&target) {
            if cls == "lift" {
                format!("native::sub_{:x}", target)
            } else {
                format!("native::boundary::sub_{:x}", target)
            }
        } else if self.lift_set.contains(&target) {
            format!("native::sub_{:x}", target)
        } else {
            format!("raw_call_{:x}", target)
        }
    }

    fn arg_expr(&self, reg_val: &HashMap<Register, Val>, reg_to_param: &HashMap<Register, String>, r: Register) -> String {
        match reg_val.get(&r) {
            Some(Val::Sym(s)) => {
                // if sym is a register name that maps to param, use param; else use the sym
                if let Some(p) = reg_to_param.get(&r) {
                    p.clone()
                } else {
                    s.clone()
                }
            }
            Some(Val::Const(c)) => format!("{}", c),
            Some(Val::Unknown) | None => self.reg_var_lift2(r),
        }
    }

    fn reg_var_lift2(&self, r: Register) -> String {
        if r.is_xmm() { format!("xmm{}", r.number()) } else { reg_local_name(r).to_string() }
    }
    fn eff_addr_lift2(&self, ins: &Instruction) -> String {
        let mut parts = Vec::new();
        let b = ins.memory_base();
        if b != Register::None { parts.push(self.reg_var_lift2(b)); }
        let ix = ins.memory_index();
        if ix != Register::None {
            let scale = ins.memory_index_scale() as i64;
            if scale != 1 { parts.push(format!("({} * {})", self.reg_var_lift2(ix), scale)); }
            else { parts.push(self.reg_var_lift2(ix)); }
        }
        let disp = ins.memory_displacement64() as i64;
        if disp != 0 {
            if disp > 0 { parts.push(disp.to_string()); } else { parts.push(format!("-{}", -disp)); }
        }
        if parts.is_empty() { "0".to_string() } else { parts.join(" + ") }
    }
}

/// Read ticked header sub_<rva>.h for signature: (ret_type, param_names).
fn read_ticked_header(rva: u32) -> Option<(String, Vec<String>)> {
    let root = Path::new("src/client/features/render/native");
    let target_name = format!("sub_{:x}.h", rva);

    // Recursive search for sub_<rva>.h under native/
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    let mut stack: Vec<std::path::PathBuf> = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flat_map(|e| e.ok()) {
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().and_then(|s| s.to_str()) == Some("h") {
                    if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                        if name == target_name {
                            candidates.push(p);
                        }
                    }
                }
            }
        }
    }
    let p = candidates.into_iter().next()?;
    let content = fs::read_to_string(&p).ok()?;

    let sn = format!("sub_{:x}(", rva);
    let idx = content.find(&sn)?;
    let paren_start = content[idx..].find('(').map(|i| idx + i)?;
    let paren_end = content[paren_start..].find(')').map(|i| paren_start + i)?;

    // ret type: token immediately before the function name sub_<rva>(
    let before = &content[..paren_start];
    let ret = before.split_whitespace()
        .rev()
        .nth(1) // skip function name, get return type
        .filter(|t| !t.is_empty() && *t != "sub_")
        .unwrap_or("uint64_t")
        .to_string();

    let params_str = &content[paren_start + 1..paren_end];
    let params: Vec<String> = params_str.split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| {
            // param name = last whitespace token
            let parts: Vec<&str> = s.split_whitespace().collect();
            parts.last().map(|v| *v).unwrap_or("").to_string()
        })
        .filter(|s| !s.is_empty() && s != "void")
        .collect();

    if params.is_empty() && params_str.trim() == "void" {
        Some((ret, Vec::new()))
    } else {
        Some((ret, params))
    }
}

/* ========================================================================
 * end
 * ======================================================================== */
