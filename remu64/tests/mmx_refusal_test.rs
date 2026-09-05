//! Every encoding with an `MM` operand is refused, measured by executing all of
//! them.
//!
//! `lib.rs`'s "What this emulator does not model" tells a caller that "every
//! encoding with an `MM` operand that reaches a handler is refused with
//! `EmulatorError::UnsupportedInstruction`". That sentence is the crate's
//! promise about MMX, and it is the half of the MMX story that `CPUID` cannot
//! make: `cpuid_honesty_test.rs` proves the feature bit is clear, and this file
//! proves the engine acts like it.
//!
//! # Why `isa_surface.expected` is not the gate for this
//!
//! It looks like it should be — it has a line per MM `Code` — but by its own
//! definition `Class::Executes` means "a handler ran", and a handler that ran
//! and then refused the `MM` operand is indistinguishable there from a handler
//! that ran and computed. Alias the `MM` registers onto `XMM0` in
//! `Engine::convert_register` and every MMX instruction silently computes into
//! `XMM0` instead of halting: `isa_surface` stays green, `cpuid_honesty_test`
//! stays green (its MMX probes are the MMX-*exclusive* mnemonics, which have no
//! dispatch arm either way), and the only thing that went red in the whole
//! workspace was one incidental `palignr mm1, mm1, 4` assertion in
//! `user_mode_fault_test.rs`. One encoding of a hundred-odd, caught by accident.
//!
//! This file asserts the property the sentence actually claims — the *error*,
//! not the fact that dispatch happened — over every MM-operand encoding iced
//! can build, in **both** operand shapes.
//!
//! # Both shapes, on purpose
//!
//! `isa_surface` resolves every `..._or_mem` operand kind to a register, one
//! shape per `Code`, and says so. For MMX that is exactly the wrong half to
//! leave unmeasured: a hypothetical MM path that handled only the register form
//! would slip through a register-only sweep. So every `mm_or_mem` /
//! `xmm_or_mem` / `r32_or_mem` / `r64_or_mem` / `mem` operand is built twice,
//! once each way, and the memory shape points into mapped scratch so a refusal
//! cannot be an unmapped-memory error wearing a disguise.
//!
//! # What "refused" means here
//!
//! `EmulatorError::UnsupportedInstruction`, from either of the two places it
//! can come from, and this file does not care which:
//!
//! * the single fall-through arm of `execute_instruction`'s `Mnemonic` match,
//!   for a mnemonic that is MMX-only (`EMMS`, `PSHUFW`, the 3DNow! rows); or
//! * `Engine::convert_register`'s "Unsupported register: MM*n*", for a mnemonic
//!   that MMX shares with SSE (`PADDB`, `PSUBUSW`, `MOVQ`, …) and whose SSE
//!   handler therefore runs and then rejects the operand.
//!
//! Both are a halt a caller can see, which is the property `lib.rs` sells. What
//! this file forbids is `Ok(())` and every other error variant.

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
            match probe.run(&bytes) {
                Err(EmulatorError::UnsupportedInstruction(_)) => {}
                other => wrong.push(format!("{code:?} ({shape:?}) -> {other:?}")),
            }
        }
    }

    assert!(
        wrong.is_empty(),
        "{} of {measured} MM-operand encodings at {} bits did not halt with \
         UnsupportedInstruction, which `lib.rs` promises they all do:\n  {}",
        wrong.len(),
        bits.bitness(),
        wrong.join("\n  ")
    );
    measured
}

/// Every MM-operand encoding legal in 64-bit mode halts with
/// `UnsupportedInstruction`, in both operand shapes.
#[test]
fn every_mm_operand_encoding_is_refused_at_64_bits() {
    assert_eq!(
        sweep(Bits::B64),
        MEASURED_64,
        "the 64-bit MM sweep changed size; see MEASURED_64"
    );
}

/// The same at 32 bits, where the MMX-bearing binaries in
/// `docs/research/2026-09-02-real-binary-coverage.md` actually live.
#[test]
fn every_mm_operand_encoding_is_refused_at_32_bits() {
    assert_eq!(
        sweep(Bits::B32),
        MEASURED_32,
        "the 32-bit MM sweep changed size; see MEASURED_32"
    );
}

/// `EMMS` has no `MM` operand to name, so the sweep above cannot see it — and
/// it is the one instruction whose whole subject is the register file this
/// crate does not have. It falls through the dispatch match.
#[test]
fn emms_is_refused() {
    for bits in [Bits::B32, Bits::B64] {
        let bytes = assemble(Code::Emms, bits, Shape::Register)
            .unwrap_or_else(|why| panic!("EMMS at {} bits: {why}", bits.bitness()));
        match Probe::new(bits).run(&bytes) {
            Err(EmulatorError::UnsupportedInstruction(_)) => {}
            other => panic!("EMMS at {} bits -> {other:?}", bits.bitness()),
        }
    }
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
