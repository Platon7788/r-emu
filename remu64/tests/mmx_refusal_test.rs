//! Every encoding with an `MM` operand answers as its family does, measured by
//! executing all of them: an MMX encoding computes, and a 3DNow! one (with
//! `FEMMS`) halts with `UnsupportedInstruction`. The file kept its name so the
//! census's binary count does not move (task MMX 3.5).
//!
//! # Why `isa_surface.expected` is not the gate for this
//!
//! By its own definition `Class::Executes` means "a handler ran", and a handler
//! that ran and then refused the `MM` operand is indistinguishable there from
//! one that ran and computed. This file asserts the outcome per family, over
//! every MM-operand encoding iced can build, in **both** operand shapes: every
//! `mm_or_mem` / `xmm_or_mem` / `r32_or_mem` / `r64_or_mem` / `mem` operand is
//! built twice, once each way, and the memory shape points into mapped scratch
//! so a refusal cannot be an unmapped-memory error wearing a disguise, nor a
//! computation an unmapped-memory error.
//!
//! # The SSE twins
//!
//! What the sweep cannot say is whether the computed values are right. The
//! differential oracle says that against the silicon on the reference host
//! (`tests/differential/mmx.rs`); the `twins` module below says it against the
//! engine's own SSE forms, which the oracle already holds, on any host.

use iced_x86::{
    Code, Decoder, DecoderError, DecoderOptions, Encoder, EncodingKind, Instruction,
    OpCodeOperandKind as K, OpKind, Register as IcedReg,
};
use remu64::{EmulatorError, Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

const CODE_BASE: u64 = 0x1000;
const SCRATCH: u64 = 0x2_0000;
const SCRATCH_LEN: usize = 0x1_0000;
const SCRATCH_MID: u64 = SCRATCH + 0x8000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Bits {
    B32,
    B64,
}

impl Bits {
    fn bitness(self) -> u32 {
        match self {
            Bits::B32 => 32,
            Bits::B64 => 64,
        }
    }
    fn mode(self) -> EngineMode {
        match self {
            Bits::B32 => EngineMode::Mode32,
            Bits::B64 => EngineMode::Mode64,
        }
    }
    fn legal(self, code: Code) -> bool {
        match self {
            Bits::B32 => code.op_code().mode32(),
            Bits::B64 => code.op_code().mode64(),
        }
    }
}

/// Which of the two shapes an `..._or_mem` operand is built as.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Shape {
    Register,
    Memory,
}

/// Does this `Code` name an `MM` register in any operand slot?
fn has_mm_operand(code: Code) -> bool {
    let op = code.op_code();
    op.is_instruction()
        && op
            .op_kinds()
            .iter()
            .any(|k| matches!(k, K::mm_reg | K::mm_rm | K::mm_or_mem))
}

/// Does this `Code` have a slot whose shape the `Shape::Memory` pass changes?
fn has_either_shape_operand(code: Code) -> bool {
    code.op_code().op_kinds().iter().any(|k| {
        matches!(
            k,
            K::mm_or_mem | K::xmm_or_mem | K::r32_or_mem | K::r64_or_mem
        )
    })
}

/// Build one shape of `code`, or `None` if this file cannot express an operand
/// kind — which `no_mm_encoding_is_silently_skipped` turns into a failure.
fn build(code: Code, bits: Bits, shape: Shape) -> Option<Instruction> {
    let op = code.op_code();
    let mut inst = Instruction::default();
    inst.set_code(code);
    let bits64 = bits == Bits::B64;
    let mem_base = if bits64 { IcedReg::RAX } else { IcedReg::EAX };

    let mut immediates = 0u32;
    for (index, &kind) in op.op_kinds().iter().enumerate() {
        let i = index as u32;
        let mut reg = |r: IcedReg| {
            inst.set_op_kind(i, OpKind::Register);
            inst.set_op_register(i, r);
        };
        let set_mem = |inst: &mut Instruction| {
            inst.set_op_kind(i, OpKind::Memory);
            inst.set_memory_base(mem_base);
            inst.set_memory_index(IcedReg::None);
            inst.set_memory_index_scale(1);
            inst.set_memory_displ_size(0);
            inst.set_memory_displacement64(0);
        };
        match kind {
            K::None => {}
            K::mm_reg => reg(IcedReg::MM0),
            K::mm_rm => reg(IcedReg::MM1),
            K::xmm_reg => reg(IcedReg::XMM0),
            K::xmm_rm => reg(IcedReg::XMM1),
            K::r32_reg => reg(IcedReg::EAX),
            K::r64_reg => reg(IcedReg::RAX),
            K::mm_or_mem if shape == Shape::Register => reg(IcedReg::MM1),
            K::xmm_or_mem if shape == Shape::Register => reg(IcedReg::XMM1),
            K::r32_or_mem if shape == Shape::Register => reg(IcedReg::ECX),
            K::r64_or_mem if shape == Shape::Register => reg(IcedReg::RCX),
            K::mm_or_mem | K::xmm_or_mem | K::r32_or_mem | K::r64_or_mem | K::mem => {
                set_mem(&mut inst)
            }
            K::seg_rDI => inst.set_op_kind(
                i,
                if bits64 {
                    OpKind::MemoryESRDI
                } else {
                    OpKind::MemoryESEDI
                },
            ),
            K::imm8 if immediates > 0 => {
                inst.set_op_kind(i, OpKind::Immediate8_2nd);
                inst.set_immediate8_2nd(0);
            }
            K::imm8 => {
                inst.set_op_kind(i, OpKind::Immediate8);
                inst.set_immediate8(0);
            }
            _ => return None,
        }
        if matches!(kind, K::imm8) {
            immediates += 1;
        }
    }
    Some(inst)
}

/// Encode, round-trip through the *engine's own* decoder configuration, and
/// return the bytes. `Err` carries why this shape was not measurable.
fn assemble(code: Code, bits: Bits, shape: Shape) -> Result<Vec<u8>, &'static str> {
    let inst = build(code, bits, shape).ok_or("unbuildable operand kind")?;
    let mut encoder = Encoder::new(bits.bitness());
    if encoder.encode(&inst, CODE_BASE).is_err() {
        return Err("encode");
    }
    let bytes = encoder.take_buffer();
    if bytes.is_empty() || bytes.len() > 0x20 {
        return Err("encode");
    }
    // Without the round trip a mis-built operand probes a different instruction
    // than the line claims.
    let mut decoder = Decoder::with_ip(bits.bitness(), &bytes, CODE_BASE, DecoderOptions::NONE);
    let decoded = decoder.decode();
    if decoder.last_error() != DecoderError::None {
        return Err("decode");
    }
    if decoded.len() != bytes.len() {
        return Err("multiple instructions");
    }
    if decoded.code() != code {
        return Err("round trip");
    }
    Ok(bytes)
}

struct Probe {
    engine: Engine<remu64::OwnedMemory>,
}

impl Probe {
    fn new(bits: Bits) -> Self {
        let mut engine = Engine::new(bits.mode());
        engine
            .memory
            .map(CODE_BASE, 0x1000, Permission::ALL)
            .unwrap();
        engine
            .memory
            .map(SCRATCH, SCRATCH_LEN, Permission::READ | Permission::WRITE)
            .unwrap();
        Self { engine }
    }

    /// Execute one instruction and hand back what the engine said.
    fn run(&mut self, bytes: &[u8]) -> remu64::Result<()> {
        self.engine.memory.write(CODE_BASE, bytes).unwrap();
        for reg in [
            Register::RAX,
            Register::RBX,
            Register::RCX,
            Register::RDX,
            Register::RSI,
            Register::RDI,
            Register::RBP,
        ] {
            self.engine.reg_write(reg, SCRATCH_MID);
        }
        self.engine
            .reg_write(Register::RSP, SCRATCH + SCRATCH_LEN as u64 - 0x100);
        self.engine.emu_start(CODE_BASE, 0, 0, 1)
    }
}

/// The count of (`Code`, shape) pairs actually executed per bitness.
///
/// Pinned so the sweep cannot quietly shrink to nothing — a builder that
/// started returning `None`, or an iced whose encoder stopped producing these,
/// would otherwise leave a green test measuring an empty set. Bump these when
/// iced's tables change, and say in the commit which rows moved.
const MEASURED_64: usize = 235;
const MEASURED_32: usize = 227;

fn sweep(bits: Bits) -> usize {
    let mut probe = Probe::new(bits);
    let mut measured = 0usize;
    let mut wrong: Vec<String> = Vec::new();

    for code in Code::values() {
        if !has_mm_operand(code) || !bits.legal(code) {
            continue;
        }
        for shape in [Shape::Register, Shape::Memory] {
            // A `Code` with no `..._or_mem` slot builds identically both ways,
            // so measuring it twice would only inflate the count.
            if shape == Shape::Memory && !has_either_shape_operand(code) {
                continue;
            }
            let Ok(bytes) = assemble(code, bits, shape) else {
                continue;
            };
            measured += 1;
            let result = probe.run(&bytes);
            match (is_refused_family(code), &result) {
                (true, Err(EmulatorError::UnsupportedInstruction(_))) | (false, Ok(())) => {}
                _ => wrong.push(format!("{code:?} ({shape:?}) -> {result:?}")),
            }
        }
    }

    assert!(
        wrong.is_empty(),
        "{} of {measured} MM-operand encodings at {} bits did not answer as their family does (MMX computes, 3DNow! halts with UnsupportedInstruction):
  {}",
        wrong.len(),
        bits.bitness(),
        wrong.join("\n  ")
    );
    measured
}

/// Every MMX encoding legal in 64-bit mode computes, in both operand shapes,
/// and every 3DNow! one halts with `UnsupportedInstruction`.
#[test]
fn every_mm_operand_encoding_answers_by_family_at_64_bits() {
    assert_eq!(
        sweep(Bits::B64),
        MEASURED_64,
        "the 64-bit MM sweep changed size; see MEASURED_64"
    );
}

/// The same at 32 bits, where the MMX-bearing binaries in
/// `docs/research/2026-09-02-real-binary-coverage.md` actually live.
#[test]
fn every_mm_operand_encoding_answers_by_family_at_32_bits() {
    assert_eq!(
        sweep(Bits::B32),
        MEASURED_32,
        "the 32-bit MM sweep changed size; see MEASURED_32"
    );
}

/// `EMMS` has no `MM` operand to name, so the sweep above cannot see it: it
/// computes. `FEMMS`, AMD's 3DNow! twin, stays refused.
#[test]
fn emms_computes_and_femms_is_refused() {
    for bits in [Bits::B32, Bits::B64] {
        let bytes = assemble(Code::Emms, bits, Shape::Register)
            .unwrap_or_else(|why| panic!("EMMS at {} bits: {why}", bits.bitness()));
        let result = Probe::new(bits).run(&bytes);
        assert!(
            result.is_ok(),
            "EMMS at {} bits -> {result:?}",
            bits.bitness()
        );
        let bytes = assemble(Code::Femms, bits, Shape::Register)
            .unwrap_or_else(|why| panic!("FEMMS at {} bits: {why}", bits.bitness()));
        match Probe::new(bits).run(&bytes) {
            Err(EmulatorError::UnsupportedInstruction(_)) => {}
            other => panic!("FEMMS at {} bits -> {other:?}", bits.bitness()),
        }
    }
}

/// 3DNow! (and FEMMS) is AMD's, not MMX: it stays refused by name.
fn is_refused_family(code: Code) -> bool {
    code.encoding() == EncodingKind::D3NOW || code == Code::Femms
}

/// The builder must not silently drop rows. Anything with an `MM` operand that
/// this file cannot express is a hole in the claim, not a row to skip quietly.
#[test]
fn no_mm_encoding_is_silently_skipped() {
    let mut unbuildable = Vec::new();
    for code in Code::values() {
        if !has_mm_operand(code) {
            continue;
        }
        for bits in [Bits::B32, Bits::B64] {
            if !bits.legal(code) {
                continue;
            }
            if build(code, bits, Shape::Register).is_none() {
                unbuildable.push(format!("{code:?} @{}", bits.bitness()));
            }
        }
    }
    assert!(
        unbuildable.is_empty(),
        "operand kinds this file cannot express, so these MM encodings went unmeasured: {unbuildable:?}"
    );
}

/// The sweep covers the 3DNow! rows too, because they carry `MM` operands and
/// the sentence in `lib.rs` is about the operand, not the feature. Recorded so
/// a reader knows the measured set is wider than "MMX".
#[test]
fn the_sweep_includes_the_3dnow_rows() {
    let d3now = Code::values()
        .filter(|&c| has_mm_operand(c) && c.encoding() == EncodingKind::D3NOW)
        .count();
    assert!(
        d3now > 0,
        "no 3DNow! MM rows found; the sweep's scope changed"
    );
}

// ---------------------------------------------------------------------------
// MMX against its SSE twin.
//
// The SSE forms are held to the hardware by the differential oracle. Where an
// MMX instruction is the same lane operation over 64 bits, its result is the
// low quadword of the SSE form's over the same quadword zero-extended. So
// every such pair is run through the engine on the same draws and compared:
// a cross-check of the MMX lane code against code the oracle already holds.
// It runs on any host; the oracle's own MMX cases (`differential/mmx.rs`) are
// what hold MMX to the silicon.
// ---------------------------------------------------------------------------

mod twins {
    use iced_x86::code_asm::*;
    use remu64::memory::MemoryTrait as _;
    use remu64::{Engine, EngineMode, Permission, Register};

    type Emit = fn(&mut CodeAssembler) -> Result<(), IcedError>;

    fn run(op: Emit, mm: bool, a: u64, b: u64) -> u64 {
        let mut asm = CodeAssembler::new(64).unwrap();
        if mm {
            asm.movq(mm0, rax).unwrap();
            asm.movq(mm1, rbx).unwrap();
        } else {
            asm.movq(xmm0, rax).unwrap();
            asm.movq(xmm1, rbx).unwrap();
        }
        op(&mut asm).unwrap();
        if mm {
            asm.movq(rcx, mm0).unwrap();
        } else {
            asm.movq(rcx, xmm0).unwrap();
        }
        let code = asm.assemble(0x1000).unwrap();
        let mut engine: Engine<remu64::OwnedMemory> = Engine::new(EngineMode::Mode64);
        engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
        remu64::memory::MemoryTrait::write(&mut engine.memory, 0x1000, &code).unwrap();
        engine.reg_write(Register::RAX, a);
        engine.reg_write(Register::RBX, b);
        engine
            .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
            .unwrap();
        engine.reg_read(Register::RCX)
    }

    /// Edge lanes (0, 1, the signed and unsigned bounds) mixed with noise.
    fn draws() -> Vec<u64> {
        let edges: [u64; 8] = [0, 1, 0x7F, 0x80, 0xFF, 0x7FFF, 0x8000, 0xFFFF];
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut out = vec![0, u64::MAX, 0x8000_0000_8000_0000, 0x7FFF_FFFF_7FFF_FFFF];
        for _ in 0..400 {
            let mut v = next();
            for lane in 0..8 {
                if next() % 3 == 0 {
                    let edge = edges[(next() % 8) as usize] & 0xFF;
                    v = (v & !(0xFF << (lane * 8))) | (edge << (lane * 8));
                }
            }
            out.push(v);
        }
        out
    }

    macro_rules! pair {
        ($name:literal, $m:ident) => {
            (
                $name,
                (|a: &mut CodeAssembler| a.$m(mm0, mm1)) as Emit,
                (|a: &mut CodeAssembler| a.$m(xmm0, xmm1)) as Emit,
            )
        };
        ($name:literal, $m:ident, $imm:literal) => {
            (
                $name,
                (|a: &mut CodeAssembler| a.$m(mm0, $imm)) as Emit,
                (|a: &mut CodeAssembler| a.$m(xmm0, $imm)) as Emit,
            )
        };
    }

    #[test]
    fn every_lane_wise_mmx_op_is_its_sse_twin_on_the_low_quadword() {
        let pairs: Vec<(&str, Emit, Emit)> = vec![
            pair!("paddb", paddb),
            pair!("paddw", paddw),
            pair!("paddd", paddd),
            pair!("paddq", paddq),
            pair!("psubb", psubb),
            pair!("psubw", psubw),
            pair!("psubd", psubd),
            pair!("psubq", psubq),
            pair!("paddsb", paddsb),
            pair!("paddsw", paddsw),
            pair!("paddusb", paddusb),
            pair!("paddusw", paddusw),
            pair!("psubsb", psubsb),
            pair!("psubsw", psubsw),
            pair!("psubusb", psubusb),
            pair!("psubusw", psubusw),
            pair!("pand", pand),
            pair!("pandn", pandn),
            pair!("por", por),
            pair!("pxor", pxor),
            pair!("pcmpeqb", pcmpeqb),
            pair!("pcmpeqw", pcmpeqw),
            pair!("pcmpeqd", pcmpeqd),
            pair!("pcmpgtb", pcmpgtb),
            pair!("pcmpgtw", pcmpgtw),
            pair!("pcmpgtd", pcmpgtd),
            pair!("pmullw", pmullw),
            pair!("pmulhw", pmulhw),
            pair!("pmulhuw", pmulhuw),
            pair!("pmulhrsw", pmulhrsw),
            pair!("pmuludq", pmuludq),
            pair!("pmaddwd", pmaddwd),
            pair!("pmaddubsw", pmaddubsw),
            pair!("pavgb", pavgb),
            pair!("pavgw", pavgw),
            pair!("pmaxsw", pmaxsw),
            pair!("pminsw", pminsw),
            pair!("pmaxub", pmaxub),
            pair!("pminub", pminub),
            pair!("psadbw", psadbw),
            pair!("pabsb", pabsb),
            pair!("pabsw", pabsw),
            pair!("pabsd", pabsd),
            pair!("psignb", psignb),
            pair!("psignw", psignw),
            pair!("psignd", psignd),
            pair!("punpcklbw", punpcklbw),
            pair!("punpcklwd", punpcklwd),
            pair!("punpckldq", punpckldq),
            pair!("psllw", psllw),
            pair!("pslld", pslld),
            pair!("psllq", psllq),
            pair!("psrlw", psrlw),
            pair!("psrld", psrld),
            pair!("psrlq", psrlq),
            pair!("psraw", psraw),
            pair!("psrad", psrad),
            pair!("psllw imm", psllw, 3),
            pair!("pslld imm", pslld, 17),
            pair!("psllq imm", psllq, 40),
            pair!("psrlw imm", psrlw, 15),
            pair!("psrld imm", psrld, 31),
            pair!("psrlq imm", psrlq, 63),
            pair!("psraw imm", psraw, 9),
            pair!("psrad imm", psrad, 200),
            pair!("psllw imm over", psllw, 16),
            pair!("psrlq imm over", psrlq, 64),
        ];
        let draws = draws();
        let mut wrong = Vec::new();
        for (name, mmx, sse) in &pairs {
            for (i, &a) in draws.iter().enumerate() {
                // Shift counts: the second operand is mostly small, as a count
                // drawn from noise is almost always past every lane.
                let b = if name.starts_with("ps") && name.len() <= 5 {
                    draws[(i * 7) % draws.len()] % 70
                } else {
                    draws[(i * 7 + 3) % draws.len()]
                };
                let (got, want) = (run(*mmx, true, a, b), run(*sse, false, a, b));
                if got != want {
                    wrong.push(format!(
                        "{name}({a:#018x}, {b:#018x}): mmx {got:#018x}, sse {want:#018x}"
                    ));
                    break;
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// PSHUFW against PSHUFLW, which shuffles the same four words the same
    /// way; PMOVMSKB and PEXTRW against their XMM forms over a zero high half.
    #[test]
    fn the_word_shuffles_and_extracts_match_their_xmm_forms() {
        for (i, &v) in draws().iter().enumerate() {
            let imm = (i * 37) as u32 & 0xFF;
            let pick = (i as u32) & 3;
            let mut cases: Vec<(String, u64, u64)> = Vec::new();
            for (mm, name) in [(true, "mm"), (false, "xmm")] {
                let mut asm = CodeAssembler::new(64).unwrap();
                if mm {
                    asm.movq(mm1, rax).unwrap();
                    asm.pshufw(mm0, mm1, imm).unwrap();
                    asm.movq(rcx, mm0).unwrap();
                    asm.pmovmskb(edx, mm1).unwrap();
                    asm.pextrw(esi, mm1, pick).unwrap();
                } else {
                    asm.movq(xmm1, rax).unwrap();
                    asm.pshuflw(xmm0, xmm1, imm).unwrap();
                    asm.movq(rcx, xmm0).unwrap();
                    asm.pmovmskb(edx, xmm1).unwrap();
                    asm.pextrw(esi, xmm1, pick).unwrap();
                }
                let code = asm.assemble(0x1000).unwrap();
                let mut engine: Engine<remu64::OwnedMemory> = Engine::new(EngineMode::Mode64);
                engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
                remu64::memory::MemoryTrait::write(&mut engine.memory, 0x1000, &code).unwrap();
                engine.reg_write(Register::RAX, v);
                engine
                    .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
                    .unwrap();
                cases.push((
                    name.to_string(),
                    engine.reg_read(Register::RCX),
                    engine.reg_read(Register::RDX) | (engine.reg_read(Register::RSI) << 32),
                ));
            }
            assert_eq!(
                (cases[0].1, cases[0].2),
                (cases[1].1, cases[1].2),
                "{v:#x} imm {imm:#x} pick {pick}"
            );
        }
    }
}
