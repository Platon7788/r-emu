//! The other operand shape must compute the same answer, not merely reach a
//! handler.
//!
//! # The hole this closes, measured before it was built
//!
//! `tests/isa_surface.rs`'s SHAPE section established that **3,009 of the 3,787
//! claimed `CODE64` encodings have a second operand shape** — an operand kind in
//! iced's `*_or_mem` block, resolvable to either a register or memory — and that
//! the canonical build resolves every one of them to a *register*. It then
//! executed both shapes of all of them and recorded the encodings where the two
//! **dispatch** differently. That found two live defect families (`PEXTRW m16`
//! historically, twenty EVEX shift-by-immediate encodings and three
//! `zmm/m512 -> ymm` down-converts on this branch) and closed the dispatch half
//! of the question for good.
//!
//! It could not close the other half, and said so:
//!
//! > `Runs -> Runs` means both shapes reached a handler that did not refuse, not
//! > that either computed the right thing.
//!
//! The differential oracle is what checks answers, and it runs **both** shapes
//! of about 120 of those 3,009 — because `code_asm`, which six waves of roster
//! work reached for, emits the register form. So for roughly 1,600 encodings the
//! sentence "remu64 has hardware coverage for this" is a statement about one
//! operand shape.
//!
//! # The instrument: remu64 against itself, one shape against the other
//!
//! Writing 1,600 oracle rows is not the only way to attack that, and it is not
//! the cheapest. For an encoding whose `r/m` slot is a pure **source**, the
//! shapes are required by the architecture to compute the same thing:
//!
//! ```text
//! ADD  RAX, RCX          with RCX = V     ==   ADD  RAX, [r15]   with [r15] = V
//! ADDPS XMM0, XMM1       with XMM1 = V    ==   ADDPS XMM0, [r15] with [r15] = V
//! ```
//!
//! so remu64 can be its own reference. Four shapes per encoding — the register
//! one and the three memory spellings [`Shape`] lists — are each handed
//! **byte-identical** starting state: the same sixteen GPRs, the same
//! thirty-two YMM registers, the same mask registers, the same RFLAGS, the same
//! MXCSR and the same scratch region, with `V` sitting in the source register
//! *and* at the memory operand's address in every one of them. The entire
//! resulting state bar RIP is then compared. Any difference is a defect in one
//! of the arms, because nothing else about the runs differs.
//!
//! **What it catches.** Exactly the failure modes the memory arm of a handler
//! has: reading the wrong width from memory, computing the address wrong,
//! forgetting a zero-extension, dropping the upper 128 bits, taking a different
//! code path that computes something else. That is the class the
//! `VCVTPD2PS ymm, m512` bug turned out to be — a half-width conversion out of
//! the one module that exists to prevent half-width conversions — and it was
//! reachable only through the shape nothing ran.
//!
//! **What it cannot catch, stated plainly.** A bug both shapes share. If
//! `ADDPS` adds wrongly, it adds wrongly through a register and through memory
//! alike and this file is silent. That is the differential oracle's job and this
//! file does not replace it; it is a *second* instrument aimed at the axis the
//! oracle is thinnest on. Nor does it decide which shape is right when they
//! disagree — it says they disagree, and names the encoding.
//!
//! # The three rules that keep it from manufacturing findings
//!
//! 1. **The dual slot must not be operand 0.** `r/m` at index 0 is the
//!    destination for almost everything that has one — `ADD [r15], rcx` writes
//!    memory where `ADD rcx, rax` writes a register, and comparing those is
//!    comparing two different requirements, not two shapes of one. That single
//!    rule removes every store, every read-modify-write, every `PUSH`/`POP`,
//!    `CALL`/`JMP r/m`, `DIV`, `NOT`, `NEG` and `SETcc`. What is left is the
//!    `reg <- r/m` direction, which is a pure load, plus every vector source.
//! 2. **Only operand kinds this file can express.** Anything naming x87, MMX,
//!    ZMM, a segment or control register, a VSIB index, an implicit string
//!    pointer, a `moffs` or a branch target is skipped and **counted**, so the
//!    population cannot shrink in silence. [`SKIPPED_KIND_CEILING`] is the
//!    ratchet on that.
//! 3. **A legitimate difference is written down, with the sentence of the SDM
//!    that makes it legitimate.** [`SHAPE_DIFFERS_BY_DESIGN`] is that list, and
//!    it is short on purpose: an entry there is an assertion that the
//!    architecture requires the two shapes to differ, not a way to quiet a
//!    failing row.
//!
//! # Which registers hold the address, and why it is those two
//!
//! The shapes must differ in the instruction and in nothing else, so a memory
//! shape may not consume a register the register shape uses as an operand.
//! [`build`] assigns operands from `AL`/`AX`/`EAX`/`RAX` (the `reg` slot),
//! `CL`/`CX`/`ECX`/`RCX` (`rm`), the `BX` family (`vvvv`) and the `DX` family
//! (`opcode`), and no encoding in the population names `R15` or `R14`
//! implicitly, so both are free at 64 bits. They hold the operand's address and
//! the index value in **every** shape, including the register one where they are
//! inert — which is the point: seeding them only for the memory shapes would be
//! the one asymmetry this whole comparison is built to avoid. At 32 bits there
//! is no `R15`, so it is `ESI`/`EDI`; the only encodings that name those
//! implicitly are the string instructions, whose operand kinds this file does
//! not express.
//!
//! # Both modes, in one file
//!
//! `CODE32` has 2,799 dual-shaped rows of its own and the same argument applies
//! to every one of them — more sharply, in fact: the oracle covers 345 `CODE32`
//! rows against 2,281 `CODE64` ones, and 2,605 of the 32-bit dual rows have no
//! comparison in *either* shape. So both modes are swept, with **separate**
//! floors rather than a sum, because one mode's loss must not be payable out of
//! the other's gain.

use iced_x86::{
    Code, Decoder, DecoderOptions, Encoder, Instruction, OpCodeOperandKind as K, OpKind,
    Register as IcedReg,
};
use remu64::memory::MemoryTrait as _;
use remu64::{Engine, EngineMode, Flags, Permission};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// Where the single instruction under test is written and executed from.
const CODE_BASE: u64 = 0x1_0000;
/// The scratch region every shape is handed, identical byte for byte.
const SCRATCH_BASE: u64 = 0x2_0000;
const SCRATCH_LEN: usize = 0x2000;
/// Where the `r/m` slot points in the memory shape. Far enough into the region
/// that a 64-byte access stays inside it, and 64-byte aligned so the `A` forms
/// (`MOVAPS`, `MOVDQA`, `MOVNTDQA`) do not `#GP` on an alignment rule that is a
/// different question from this one.
const OPERAND_OFF: u64 = 0x400;
/// Where `RSP` points, well above the operand slot and well inside the region,
/// so an encoding that touches the stack touches memory every shape has.
const STACK_OFF: u64 = 0x1800;

/// How many drawn states each encoding is compared under.
///
/// More than one because a single draw can agree by accident — a handler that
/// read four bytes of an eight-byte memory operand agrees with the register
/// shape on any value whose high half is zero. Each draw is derived from the
/// encoding's own name, so a failure is reproducible from the report alone and
/// two encodings never share a stream.
const DRAWS: usize = 16;

/// Which mode is being swept.
///
/// Both, in one file, for `tests/isa_surface.rs`'s reason: a 32-bit change that
/// also moves a 64-bit row shows up in the same place, and the claimed set is a
/// per-mode read of one file. The two differ in four things and nothing else —
/// the bitness the encoder and decoder are told, the [`EngineMode`], which
/// registers are free to address with, and how a memory operand with no base
/// register is spelled.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Sweep {
    Bits64,
    Bits32,
}

impl Sweep {
    /// The tag its rows carry in `isa_surface.expected`.
    fn tag(self) -> &'static str {
        match self {
            Sweep::Bits64 => "CODE64",
            Sweep::Bits32 => "CODE32",
        }
    }

    fn bitness(self) -> u32 {
        match self {
            Sweep::Bits64 => 64,
            Sweep::Bits32 => 32,
        }
    }

    fn engine_mode(self) -> EngineMode {
        match self {
            Sweep::Bits64 => EngineMode::Mode64,
            Sweep::Bits32 => EngineMode::Mode32,
        }
    }

    /// The base register the memory shapes address through, and the index
    /// register the SIB shape scales.
    ///
    /// Neither may be a register [`build`] hands to an operand, or the two
    /// shapes would differ in their starting state as well as in the
    /// instruction — see the module docs. At 64 bits `R15`/`R14` are free
    /// because `build` never reaches past the `A`-`D` register names. At 32
    /// bits there is no `R15`, so it is `ESI`/`EDI`, which are free for the same
    /// reason: the only encodings that name them implicitly are the string
    /// instructions, whose operand kinds this file does not express at all.
    ///
    /// The two `usize`s are the **`cpu.regs` indices** of those registers, and
    /// that array is in x86 *encoding* order — `0 RAX, 1 RCX, 2 RDX, 3 RBX,
    /// 4 RSP, 5 RBP, 6 RSI, 7 RDI, 8..15 R8..R15` — which is **not** the
    /// declaration order of `remu64::Register` (`RAX, RBX, RCX, RDX, RSI, RDI,
    /// RBP, RSP, …`). Reading the index off the enum instead of off
    /// `CpuState::try_read_reg` gives `ESI = 4` and `EDI = 5`, which are `RSP`
    /// and `RBP`. It fails loudly rather than quietly — the memory shapes would
    /// address the wrong place and every row would diverge — but it is an easy
    /// half-hour, so it is written down.
    fn base_index(self) -> (IcedReg, IcedReg, usize, usize) {
        match self {
            Sweep::Bits64 => (IcedReg::R15, IcedReg::R14, 15, 14),
            Sweep::Bits32 => (IcedReg::ESI, IcedReg::EDI, 6, 7),
        }
    }
}

// ---------------------------------------------------------------------------
// The population
// ---------------------------------------------------------------------------

/// `tests/isa_surface.expected`, the authority on which encodings remu64 claims.
fn expected_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("isa_surface.expected")
}

/// Every `Code` whose line in that file carries `sweep`'s tag and reads
/// `Executes`.
///
/// Read out of the file rather than recomputed, for the reason
/// `differential/evex_forms.rs` reads it: the file is the record of what the
/// engine does, and a predicate here would be a second opinion that can drift
/// from it silently.
fn claimed_executing_codes(sweep: Sweep) -> Vec<Code> {
    let text = std::fs::read_to_string(expected_path()).expect("reading isa_surface.expected");
    let by_name: BTreeMap<String, Code> = Code::values().map(|c| (format!("{c:?}"), c)).collect();
    let mut out = Vec::new();
    for line in text.lines() {
        let mut f = line.split_whitespace();
        let (Some(tag), Some(name), Some("Executes")) = (f.next(), f.next(), f.next()) else {
            continue;
        };
        if tag != sweep.tag() {
            continue;
        }
        out.push(
            *by_name
                .get(name)
                .unwrap_or_else(|| panic!("{name} is in isa_surface.expected but not in iced")),
        );
    }
    assert!(
        out.len() > 1500,
        "only {} {} Executes rows were parsed out of isa_surface.expected, \
         which cannot be right — the parse is broken, not the engine",
        out.len(),
        sweep.tag()
    );
    out
}

/// The twelve `*_or_mem` operand kinds — iced's own dual-shaped block.
///
/// Copied from `tests/isa_surface.rs`'s `dual_shaped`, which derives it from the
/// enum rather than from `Code` names, and asserted against it by
/// [`the_dual_kinds_match_the_surface_files_definition`].
fn dual_shaped(kind: K) -> bool {
    matches!(
        kind,
        K::r8_or_mem
            | K::r16_or_mem
            | K::r32_or_mem
            | K::r32_or_mem_mpx
            | K::r64_or_mem
            | K::r64_or_mem_mpx
            | K::mm_or_mem
            | K::xmm_or_mem
            | K::ymm_or_mem
            | K::zmm_or_mem
            | K::bnd_or_mem_mpx
            | K::k_or_mem
    )
}

/// Why an encoding is not compared. Every one of these is counted and the counts
/// are asserted, so the population cannot shrink without a diff.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Skip {
    /// No `*_or_mem` slot: there is no second shape to compare.
    SingleShaped,
    /// The dual slot is operand 0 — a destination, see rule 1 in the module
    /// docs.
    DualSlotIsOperandZero,
    /// An operand kind this file cannot express: x87, MMX, ZMM, VSIB, segment
    /// and control registers, `moffs`, branch targets, implicit string
    /// pointers.
    UnsupportedKind,
    /// Built, but the encoder or the decoder would not round-trip it — the same
    /// thirteen `Unbuildable [round trip]` rows `isa_surface.expected` records,
    /// plus anything the shape change makes unencodable.
    NoRoundTrip,
    /// The register shape itself does not run, so there is no answer to compare
    /// the memory shape against. `Executes` includes "a handler ran and refused
    /// this operand", which is exactly this.
    RegisterShapeRefuses,
    /// The architecture requires the two shapes to differ. See
    /// [`SHAPE_DIFFERS_BY_DESIGN`].
    DiffersByDesign,
}

// ---------------------------------------------------------------------------
// Building one shape of one encoding
// ---------------------------------------------------------------------------

/// Which shape to build.
///
/// Three memory forms rather than one, because "the `r/m` slot as memory" is not
/// one encoding. `tests/isa_surface.rs`'s SHAPE section says so explicitly and
/// settles for `[rax]` on the grounds that a *dispatch* question does not need
/// more:
///
/// > An `r/m` slot has more forms than `[rax]` — RIP-relative, SIB with an
/// > index, a displacement — and a handler that reads the operand through the
/// > engine's shared address computation cannot tell them apart.
///
/// "Cannot tell them apart" is exactly the claim worth checking rather than
/// assuming, and it costs one more instruction build per row here. All three
/// name the **same address**, so all three must produce the same answer as the
/// register shape and as each other; the difference is entirely in how that
/// address is spelled — a plain base, a scaled index with a negative
/// displacement, and no base register at all.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Shape {
    /// `XMM1`/`RCX`/… — the shape every roster in this tree reaches for.
    Reg,
    /// `[base]`.
    MemBase,
    /// `[base + index*2 - 16]`, with the index register holding 8: the same
    /// address through the SIB byte, a scale and a signed displacement.
    MemIndexed,
    /// No base register: `[rip + disp32]` at 64 bits — a displacement the
    /// encoder computes from the address of the *next* instruction, so an
    /// off-by-one in that computation lands on the wrong bytes — and the plain
    /// absolute `disp32` at 32 bits, which is that mode's version of the same
    /// "no register in the address at all" spelling.
    MemNoBase,
}

impl Shape {
    fn is_mem(self) -> bool {
        self != Shape::Reg
    }

    fn label(self, sweep: Sweep) -> &'static str {
        match (self, sweep) {
            (Shape::Reg, _) => "a register source",
            (Shape::MemBase, Sweep::Bits64) => "[r15]",
            (Shape::MemBase, Sweep::Bits32) => "[esi]",
            (Shape::MemIndexed, Sweep::Bits64) => "[r15+r14*2-16]",
            (Shape::MemIndexed, Sweep::Bits32) => "[esi+edi*2-16]",
            (Shape::MemNoBase, Sweep::Bits64) => "[rip+disp32]",
            (Shape::MemNoBase, Sweep::Bits32) => "[disp32]",
        }
    }
}

/// The three memory spellings, in report order.
const MEM_SHAPES: [Shape; 3] = [Shape::MemBase, Shape::MemIndexed, Shape::MemNoBase];

/// What the index register holds, so that `[base + index*2 - 16]` is `[base]`.
const INDEX_VALUE: u64 = 8;

/// The immediate every `imm8` slot gets.
///
/// `0x1B` rather than `0`, because zero is the identity for half of the
/// immediates in this population — `VPSHUFD 0` selects element zero for every
/// lane, `VPALIGNR 0` is a copy, `PEXTRW 0` reads lane zero — and an immediate
/// that makes the instruction read only the first element of its source is an
/// immediate under which a handler that read the wrong bytes of memory still
/// agrees with the register shape. `0x1B` is `[3,2,1,0]` as a two-bit selector
/// (every element moves), a valid `VCMPPS` predicate, a valid `ROUNDPS` control,
/// a saturating count for a word shift and an in-range one for a dword shift,
/// and — this one matters — has bits 7:6 clear, so `VINSERTPS`'s `count_s` is
/// zero and its register and memory forms agree by construction rather than by
/// exemption.
const IMM8: u8 = 0x1B;

/// Build one shape of `code`, or say why not.
///
/// The register assignment is `tests/isa_surface.rs`'s, deliberately: `reg`
/// takes register 0, `rm`/`or_mem` takes 1, `vvvv` takes 2, `is4` takes 3, so no
/// two slots collide — which matters because iced's *decoder* answers
/// `InvalidInstruction` for the encodings that require a unique destination
/// register number.
fn build(code: Code, sweep: Sweep, shape: Shape) -> Result<Instruction, Skip> {
    let op = code.op_code();
    let kinds = op.op_kinds();
    let (base, index_reg, _, _) = sweep.base_index();

    let Some(dual) = kinds.iter().position(|&k| dual_shaped(k)) else {
        return Err(Skip::SingleShaped);
    };
    if dual == 0 {
        return Err(Skip::DualSlotIsOperandZero);
    }

    let mut inst = Instruction::default();
    inst.set_code(code);
    let mut immediates = 0u32;

    for (index, &kind) in kinds.iter().enumerate() {
        let i = index as u32;
        if shape.is_mem() && index == dual {
            inst.set_op_kind(i, OpKind::Memory);
            match shape {
                Shape::MemBase => {
                    inst.set_memory_base(base);
                    inst.set_memory_index(IcedReg::None);
                    inst.set_memory_index_scale(1);
                    inst.set_memory_displ_size(0);
                    inst.set_memory_displacement64(0);
                }
                Shape::MemIndexed => {
                    inst.set_memory_base(base);
                    inst.set_memory_index(index_reg);
                    inst.set_memory_index_scale(2);
                    inst.set_memory_displ_size(1);
                    inst.set_memory_displacement64(-16i64 as u64);
                }
                Shape::MemNoBase => {
                    inst.set_memory_index(IcedReg::None);
                    inst.set_memory_index_scale(1);
                    match sweep {
                        Sweep::Bits64 => {
                            inst.set_memory_base(IcedReg::RIP);
                            inst.set_memory_displ_size(8);
                        }
                        Sweep::Bits32 => {
                            inst.set_memory_base(IcedReg::None);
                            inst.set_memory_displ_size(4);
                        }
                    }
                    inst.set_memory_displacement64(SCRATCH_BASE + OPERAND_OFF);
                }
                Shape::Reg => unreachable!("is_mem() is false for Reg"),
            }
            continue;
        }
        let mut reg = |r: IcedReg| {
            inst.set_op_kind(i, OpKind::Register);
            inst.set_op_register(i, r);
        };
        match kind {
            K::None => {}

            K::r8_reg => reg(IcedReg::AL),
            K::r8_or_mem | K::r8_opcode => reg(IcedReg::CL),
            K::r16_reg | K::r16_reg_mem => reg(IcedReg::AX),
            K::r16_or_mem | K::r16_rm => reg(IcedReg::CX),
            K::r16_opcode => reg(IcedReg::DX),
            K::r32_reg | K::r32_reg_mem => reg(IcedReg::EAX),
            K::r32_or_mem | K::r32_rm => reg(IcedReg::ECX),
            K::r32_opcode => reg(IcedReg::EDX),
            K::r32_vvvv => reg(IcedReg::EBX),
            K::r64_reg | K::r64_reg_mem => reg(IcedReg::RAX),
            K::r64_or_mem | K::r64_rm => reg(IcedReg::RCX),
            K::r64_opcode => reg(IcedReg::RDX),
            K::r64_vvvv => reg(IcedReg::RBX),
            K::xmm_reg => reg(IcedReg::XMM0),
            K::xmm_rm | K::xmm_or_mem => reg(IcedReg::XMM1),
            K::xmm_vvvv => reg(IcedReg::XMM2),
            K::xmm_is4 | K::xmm_is5 => reg(IcedReg::XMM3),
            K::ymm_reg => reg(IcedReg::YMM0),
            K::ymm_rm | K::ymm_or_mem => reg(IcedReg::YMM1),
            K::ymm_vvvv => reg(IcedReg::YMM2),
            K::ymm_is4 | K::ymm_is5 => reg(IcedReg::YMM3),
            K::k_reg => reg(IcedReg::K2),
            K::k_rm | K::k_or_mem => reg(IcedReg::K3),
            K::k_vvvv => reg(IcedReg::K4),
            K::al => reg(IcedReg::AL),
            K::cl => reg(IcedReg::CL),
            K::ax => reg(IcedReg::AX),
            K::dx => reg(IcedReg::DX),
            K::eax => reg(IcedReg::EAX),
            K::rax => reg(IcedReg::RAX),

            K::imm8 if immediates > 0 => {
                inst.set_op_kind(i, OpKind::Immediate8_2nd);
                inst.set_immediate8_2nd(IMM8);
            }
            K::imm8 => {
                inst.set_op_kind(i, OpKind::Immediate8);
                inst.set_immediate8(IMM8);
            }
            K::imm8_const_1 => {
                inst.set_op_kind(i, OpKind::Immediate8);
                inst.set_immediate8(1);
            }
            K::imm8sex16 => {
                inst.set_op_kind(i, OpKind::Immediate8to16);
                inst.set_immediate8to16(IMM8 as i16);
            }
            K::imm8sex32 => {
                inst.set_op_kind(i, OpKind::Immediate8to32);
                inst.set_immediate8to32(IMM8 as i32);
            }
            K::imm8sex64 => {
                inst.set_op_kind(i, OpKind::Immediate8to64);
                inst.set_immediate8to64(IMM8 as i64);
            }
            K::imm16 => {
                inst.set_op_kind(i, OpKind::Immediate16);
                inst.set_immediate16(IMM8 as u16);
            }
            K::imm32 => {
                inst.set_op_kind(i, OpKind::Immediate32);
                inst.set_immediate32(IMM8 as u32);
            }
            K::imm32sex64 => {
                inst.set_op_kind(i, OpKind::Immediate32to64);
                inst.set_immediate32to64(IMM8 as i64);
            }
            K::imm64 => {
                inst.set_op_kind(i, OpKind::Immediate64);
                inst.set_immediate64(IMM8 as u64);
            }

            _ => return Err(Skip::UnsupportedKind),
        }
        if matches!(
            kind,
            K::imm8
                | K::imm8_const_1
                | K::imm8sex16
                | K::imm8sex32
                | K::imm8sex64
                | K::imm16
                | K::imm32
                | K::imm32sex64
                | K::imm64
        ) {
            immediates += 1;
        }
    }

    Ok(inst)
}

/// Encode one shape and check the bytes decode back to the `Code` they claim.
///
/// The round trip is not ceremony: `tests/isa_surface.rs` records thirteen
/// encodings whose memory form is a *different* `Code` entirely, and comparing
/// one instruction against a different instruction would be a finding about
/// nothing.
fn encoded(code: Code, sweep: Sweep, shape: Shape) -> Result<Vec<u8>, Skip> {
    let inst = build(code, sweep, shape)?;
    let mut encoder = Encoder::new(sweep.bitness());
    if encoder.encode(&inst, CODE_BASE).is_err() {
        return Err(Skip::NoRoundTrip);
    }
    let bytes = encoder.take_buffer();
    let mut decoder = Decoder::with_ip(sweep.bitness(), &bytes, CODE_BASE, DecoderOptions::NONE);
    let back = decoder.decode();
    if back.code() != code || back.len() != bytes.len() {
        return Err(Skip::NoRoundTrip);
    }
    if shape.is_mem() {
        // A memory shape that came back with no memory operand is the register
        // shape under another name, and every comparison against it would be
        // trivially true. And a memory shape that came back naming a *different*
        // address than the one the scratch value was planted at would compare
        // the drawn noise beside it, which is a comparison that can only be
        // luck.
        let Some(i) = (0..back.op_count()).find(|&i| back.op_kind(i) == OpKind::Memory) else {
            return Err(Skip::NoRoundTrip);
        };
        let (base, index_reg, _, _) = sweep.base_index();
        let addr = back.virtual_address(i, 0, |reg, _element, _size| {
            Some(if reg == base {
                SCRATCH_BASE + OPERAND_OFF
            } else if reg == index_reg {
                INDEX_VALUE
            } else {
                0
            })
        });
        assert_eq!(
            addr,
            Some(SCRATCH_BASE + OPERAND_OFF),
            "{code:?} {shape:?} addresses {addr:x?} and not the slot the source \
             value is planted at — every comparison against it would be reading \
             the drawn noise beside the operand"
        );
    }
    Ok(bytes)
}

// ---------------------------------------------------------------------------
// The state every shape is handed
// ---------------------------------------------------------------------------

/// SplitMix64, so a draw is reproducible from the seed printed in a failure.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// One drawn starting state, identical for every shape of one encoding.
struct Draw {
    gpr: [u64; 16],
    ymm: [[u128; 2]; 16],
    k: [u64; 8],
    flags: u64,
    scratch: Vec<u8>,
}

/// Draw one, from a stream keyed by the encoding's own name and the draw index.
///
/// Keyed by name rather than by a shared counter for `differential/main.rs`'s
/// `seed_for` reason: a per-encoding stream means a failure reproduces from the
/// report alone, and adding an encoding does not shift every other encoding's
/// inputs.
fn draw(code: Code, iteration: usize) -> Draw {
    let name = format!("{code:?}");
    let mut seed = 0xC0FF_EE00_5EED_0000u64 ^ (iteration as u64).wrapping_mul(0x0001_0000_0001);
    for b in name.bytes() {
        seed = seed.rotate_left(7) ^ u64::from(b).wrapping_mul(0x100_0000_01B3);
    }
    let mut rng = Rng(seed);

    let mut gpr = [0u64; 16];
    for g in gpr.iter_mut() {
        // Every fourth value is an edge case rather than a uniform draw: zero,
        // all ones, only the sign bit, only the low byte. A uniform u64 makes
        // "the handler read four bytes instead of eight" visible, but it makes
        // "the handler sign-extended where it should have zero-extended"
        // invisible about half the time.
        *g = match rng.next() % 8 {
            0 => 0,
            1 => u64::MAX,
            2 => 0x8000_0000_0000_0000,
            3 => rng.next() & 0xFF,
            _ => rng.next(),
        };
    }
    let mut ymm = [[0u128; 2]; 16];
    for y in ymm.iter_mut() {
        for half in y.iter_mut() {
            *half = match rng.next() % 8 {
                0 => 0,
                1 => u128::MAX,
                2 => (u128::from(rng.next()) << 64) | u128::from(u64::MAX),
                _ => (u128::from(rng.next()) << 64) | u128::from(rng.next()),
            };
        }
    }
    let mut k = [0u64; 8];
    for v in k.iter_mut() {
        *v = rng.next();
    }
    let mut scratch = vec![0u8; SCRATCH_LEN];
    for chunk in scratch.chunks_mut(8) {
        let n = rng.next().to_le_bytes();
        chunk.copy_from_slice(&n[..chunk.len()]);
    }

    Draw {
        gpr,
        ymm,
        k,
        // The arithmetic flags only. The system bits (IF, IOPL, the reserved
        // ones) are not this file's subject and a drawn TF would single-step.
        flags: rng.next() & 0x8D5,
        scratch,
    }
}

/// The 32 bytes the source register holds, little-endian, for whichever register
/// class the dual slot names.
///
/// This is what gets planted at the memory operand's address, so that the two
/// shapes read the *same value* out of two different places. Only as many bytes
/// as the memory operand actually reads are planted; the rest of the scratch
/// page keeps its drawn noise, in every shape alike.
fn source_bytes(kind: K, d: &Draw) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    match kind {
        K::r8_or_mem | K::r16_or_mem | K::r32_or_mem | K::r64_or_mem => {
            // `rm` is register 1 in every width: CL, CX, ECX, RCX.
            out[..8].copy_from_slice(&d.gpr[1].to_le_bytes());
        }
        K::xmm_or_mem => out[..16].copy_from_slice(&d.ymm[1][0].to_le_bytes()),
        K::ymm_or_mem => {
            out[..16].copy_from_slice(&d.ymm[1][0].to_le_bytes());
            out[16..].copy_from_slice(&d.ymm[1][1].to_le_bytes());
        }
        K::k_or_mem => out[..8].copy_from_slice(&d.k[3].to_le_bytes()),
        _ => return None,
    }
    Some(out)
}

/// Run one shape and return everything that is not RIP.
///
/// RIP is the one part of the final state the shapes are *expected* to differ
/// in — every memory form is longer than the register form, and the three are
/// three different lengths — so it is excluded here rather than exempted per
/// encoding. Everything else is compared: all sixteen GPRs,
/// all thirty-two YMM registers, the mask registers, RFLAGS, MXCSR and the
/// entire scratch region.
type Outcome = (
    Result<(), String>,
    [u64; 16],
    [[u128; 2]; 32],
    [u64; 8],
    u64,
    u32,
    Vec<u8>,
);

fn run(code_bytes: &[u8], sweep: Sweep, d: &Draw, planted: Option<(&[u8], usize)>) -> Outcome {
    let mut engine = Engine::new(sweep.engine_mode());
    engine
        .memory
        .map(CODE_BASE, 0x1000, Permission::ALL)
        .unwrap();
    engine
        .memory
        .map(SCRATCH_BASE, SCRATCH_LEN, Permission::ALL)
        .unwrap();

    let mut scratch = d.scratch.clone();
    if let Some((bytes, len)) = planted {
        let at = OPERAND_OFF as usize;
        scratch[at..at + len].copy_from_slice(&bytes[..len]);
    }
    engine.memory.write(SCRATCH_BASE, &scratch).unwrap();
    engine.memory.write_code(CODE_BASE, code_bytes).unwrap();

    for (i, &v) in d.gpr.iter().enumerate() {
        engine.cpu.regs[i] = v;
    }
    for (i, &v) in d.ymm.iter().enumerate() {
        engine.cpu.ymm_regs[i] = v;
    }
    engine.cpu.k_regs = d.k;
    engine.cpu.rflags = Flags::from_bits_truncate(d.flags);
    // The base and index registers address the operand in *every* shape,
    // including the register one where they are inert, and RSP points somewhere
    // every shape has mapped. See `Sweep::base_index` for why these two
    // registers in particular.
    let (_, _, base_n, index_n) = sweep.base_index();
    engine.cpu.regs[base_n] = SCRATCH_BASE + OPERAND_OFF;
    engine.cpu.regs[index_n] = INDEX_VALUE;
    engine.cpu.regs[4] = SCRATCH_BASE + STACK_OFF;

    let r = engine
        .emu_start(CODE_BASE, CODE_BASE + code_bytes.len() as u64, 0, 0)
        .map_err(|e| e.to_string());

    let mut after = vec![0u8; SCRATCH_LEN];
    engine.memory.read(SCRATCH_BASE, &mut after).unwrap();
    (
        r,
        engine.cpu.regs,
        engine.cpu.ymm_regs,
        engine.cpu.k_regs,
        engine.cpu.rflags.bits(),
        engine.cpu.mxcsr,
        after,
    )
}

// ---------------------------------------------------------------------------
// The encodings whose two shapes are *required* to differ
// ---------------------------------------------------------------------------

/// The architecture says these two shapes compute different things.
///
/// **An entry here is a claim about the SDM, not a way to quiet a red row.**
/// Each one names the sentence that makes it legitimate. The list is short, and
/// [`the_by_design_list_is_all_reachable`] fails if an entry stops being in the
/// population — an exemption for a row nothing runs is an exemption that can
/// only hide something later.
const SHAPE_DIFFERS_BY_DESIGN: &[(&str, &str)] = &[
    (
        "Movss_xmm_xmmm32",
        "SDM MOVSS: `MOVSS xmm1, xmm2` merges — bits 127:32 of the destination \
         are preserved — while `MOVSS xmm1, m32` zeroes them. The two shapes of \
         this one Code are two different data movements.",
    ),
    (
        "Movsd_xmm_xmmm64",
        "SDM MOVSD: same split as MOVSS one lane wider — the register form \
         merges into bits 127:64, the memory form zeroes them.",
    ),
];

// ---------------------------------------------------------------------------
// The sweep
// ---------------------------------------------------------------------------

/// One encoding's verdict.
struct Verdict {
    code: Code,
    /// `None` if it was compared; otherwise why it was not.
    skipped: Option<Skip>,
    /// The disagreements found, if it was compared.
    failures: Vec<String>,
}

fn by_design() -> BTreeSet<&'static str> {
    SHAPE_DIFFERS_BY_DESIGN.iter().map(|(n, _)| *n).collect()
}

/// Compare every shape of one encoding under [`DRAWS`] drawn states.
fn compare(code: Code, sweep: Sweep) -> Verdict {
    let mut v = Verdict {
        code,
        skipped: None,
        failures: Vec::new(),
    };
    if by_design().contains(format!("{code:?}").as_str()) {
        v.skipped = Some(Skip::DiffersByDesign);
        return v;
    }
    let reg_bytes = match encoded(code, sweep, Shape::Reg) {
        Ok(b) => b,
        Err(why) => {
            v.skipped = Some(why);
            return v;
        }
    };
    let mut mem_bytes = Vec::new();
    for shape in MEM_SHAPES {
        match encoded(code, sweep, shape) {
            Ok(b) => mem_bytes.push((shape, b)),
            Err(why) => {
                v.skipped = Some(why);
                return v;
            }
        }
    }

    // How many bytes a memory shape reads, and which register the register shape
    // reads them out of. Read off the plain form; all three spell the same
    // address and therefore the same width.
    let kinds = code.op_code().op_kinds();
    let dual_kind = kinds[kinds.iter().position(|&k| dual_shaped(k)).unwrap()];
    let mut decoder = Decoder::with_ip(
        sweep.bitness(),
        &mem_bytes[0].1,
        CODE_BASE,
        DecoderOptions::NONE,
    );
    let mem_inst = decoder.decode();
    let width = mem_inst.memory_size().size();
    if width == 0 || width > 32 {
        v.skipped = Some(Skip::UnsupportedKind);
        return v;
    }

    for iteration in 0..DRAWS {
        let d = draw(code, iteration);
        let Some(src) = source_bytes(dual_kind, &d) else {
            v.skipped = Some(Skip::UnsupportedKind);
            return v;
        };
        let planted = Some((&src[..], width));

        let a = run(&reg_bytes, sweep, &d, planted);
        if a.0.is_err() {
            v.skipped = Some(Skip::RegisterShapeRefuses);
            return v;
        }
        for (shape, bytes) in &mem_bytes {
            let how = shape.label(sweep);
            let b = run(bytes, sweep, &d, planted);

            if let Err(e) = &b.0 {
                v.failures.push(format!(
                    "draw {iteration}: the register shape ran and {how} refused: {e}"
                ));
                continue;
            }
            for i in 0..16 {
                if a.1[i] != b.1[i] {
                    v.failures.push(format!(
                        "draw {iteration}: GPR {i} is {:#018x} with a register \
                         source and {:#018x} with {how}",
                        a.1[i], b.1[i]
                    ));
                }
            }
            for i in 0..32 {
                if a.2[i] != b.2[i] {
                    v.failures.push(format!(
                        "draw {iteration}: YMM{i} is {:#034x?} with a register \
                         source and {:#034x?} with {how}",
                        a.2[i], b.2[i]
                    ));
                }
            }
            if a.3 != b.3 {
                v.failures.push(format!(
                    "draw {iteration}: the mask registers are {:?} with a \
                     register source and {:?} with {how}",
                    a.3, b.3
                ));
            }
            if a.4 != b.4 {
                v.failures.push(format!(
                    "draw {iteration}: RFLAGS is {:#x} with a register source \
                     and {:#x} with {how} (differing bits {:#x})",
                    a.4,
                    b.4,
                    a.4 ^ b.4
                ));
            }
            if a.5 != b.5 {
                v.failures.push(format!(
                    "draw {iteration}: MXCSR is {:#x} with a register source \
                     and {:#x} with {how}",
                    a.5, b.5
                ));
            }
            if a.6 != b.6 {
                let at =
                    a.6.iter()
                        .zip(b.6.iter())
                        .position(|(x, y)| x != y)
                        .unwrap();
                v.failures.push(format!(
                    "draw {iteration}: the scratch region differs from byte \
                     {at:#x} (offset {:#x} from the operand): {:#04x} with a \
                     register source, {:#04x} with {how}",
                    at as i64 - OPERAND_OFF as i64,
                    a.6[at],
                    b.6[at]
                ));
            }
        }
        if !v.failures.is_empty() {
            // One draw's worth of detail is enough to debug from, and sixteen
            // copies of the same divergence is sixteen times the noise.
            break;
        }
    }
    v
}

/// Every claimed `Executes` encoding of one mode, swept once.
fn sweep(sweep: Sweep) -> Vec<Verdict> {
    claimed_executing_codes(sweep)
        .into_iter()
        .map(|c| compare(c, sweep))
        .collect()
}

// ---------------------------------------------------------------------------
// The floors
// ---------------------------------------------------------------------------

/// The floor on encodings whose **operand shapes are actually all compared**.
///
/// Raise it — never lower it. This is the number the whole file exists to make
/// true, and it is a floor rather than a pin for `differential/census.rs`'s
/// reason: a pin gets updated reflexively in the same commit that breaks it,
/// where a floor fails only when coverage goes *down* and so has to be argued
/// with.
///
/// It moves up when a handler gains a memory arm, when an operand kind is added
/// to [`build`], or when an encoding is added to the claimed set. It moves down
/// only when something stops working, which is what it is for.
///
/// **1,365 as this lands**, out of 2,409 claimed `CODE64 Executes` rows: 579 are
/// single-shaped, 384 have their dual slot at operand 0, 79 name an operand kind
/// this file cannot express and 2 are exempt by design. Against the number the
/// wave that measured this hole reported — 1,642 `CODE64` rows with more than
/// one shape and only one covered — these 1,365 are the part that now has a
/// second instrument on the memory shape. That is not the same as hardware
/// coverage of it, and the module docs say so in as many words.
const COMPARED_FLOOR: usize = 1365;

/// The same floor for `CODE32`.
///
/// A separate number rather than a sum, because the two modes fail for
/// different reasons and a single total would let one mode's loss be paid for by
/// the other's gain. The wave that measured this hole put `CODE32`'s at-risk
/// intersection at 192 rows — dual-shaped, one shape covered — out of 1,652
/// dual-shaped `CODE32 Executes` rows, of which 2,605 dual rows have no oracle
/// comparison in *either* shape. This floor is the count that now has one
/// instrument on both.
///
/// **1,274 as this lands**, out of 2,261 claimed `CODE32 Executes` rows: 609
/// single-shaped, 300 with the dual slot at operand 0, 76 unexpressible, 2
/// exempt.
const COMPARED_FLOOR_32: usize = 1274;

/// The ceiling on encodings skipped for an operand kind [`build`] cannot
/// express.
///
/// The floor's dual, and the reason rule 2 in the module docs is a rule. A
/// coverage floor cannot notice an encoding sliding from "compared" to
/// "skipped, silently" — the compared count would fall, but so would it if the
/// claimed set shrank, and the two look identical in a number. This says how
/// many rows are allowed to be outside this file's expressive range, and it may
/// only go **down**.
///
/// **79 as this lands, and they are all one family plus three strays**: 76 MMX
/// encodings (`mm_or_mem`) and `MOV Sreg, r/m16` at three widths — enumerated,
/// not estimated. Supporting MMX here would buy nothing: remu64 refuses the
/// whole family deliberately (`tests/mmx_refusal_test.rs`), so every shape would
/// come back `RegisterShapeRefuses`. That is why the ceiling is where it is
/// rather than being an item of work. The three `MOV Sreg` rows would need the
/// segment file in the comparison, which is a different measurement.
const SKIPPED_KIND_CEILING: usize = 79;

/// The same ceiling for `CODE32`: **76**, being 74 MMX rows and `MOV Sreg` at
/// two widths.
///
/// Three fewer than the 64-bit set, and the three are named rather than
/// hand-waved: `Movq_mm_rm64`, `Pinsrw_mm_r64m16_imm8` and `Mov_Sreg_r64m16`
/// have no 32-bit encoding at all.
const SKIPPED_KIND_CEILING_32: usize = 76;

// ---------------------------------------------------------------------------
// The tests
// ---------------------------------------------------------------------------

/// The failing rows of one sweep, as lines.
fn disagreements(verdicts: &[Verdict]) -> Vec<String> {
    let mut bad = Vec::new();
    for v in verdicts {
        for f in &v.failures {
            bad.push(format!("  {:?}\n    {f}", v.code));
        }
    }
    bad
}

fn assert_agrees(verdicts: &[Verdict], sweep: Sweep) {
    let bad = disagreements(verdicts);
    assert!(
        bad.is_empty(),
        "\n{} {} encoding(s) compute something different through memory than \
         through a register:\n{}\n\nEach one is either a defect in the memory \
         arm of its handler or a difference the SDM requires, in which case it \
         belongs in SHAPE_DIFFERS_BY_DESIGN with the sentence that makes it \
         legitimate.\n",
        bad.len(),
        sweep.tag(),
        bad.join("\n")
    );
}

/// The register and the memory shapes of every dual-shaped `CODE64` encoding
/// must agree.
#[test]
fn both_operand_shapes_compute_the_same_answer() {
    assert_agrees(&sweep(Sweep::Bits64), Sweep::Bits64);
}

/// The same in 32-bit mode, where the oracle's coverage is thinnest of all.
#[test]
fn both_operand_shapes_agree_in_mode32() {
    assert_agrees(&sweep(Sweep::Bits32), Sweep::Bits32);
}

/// Count the verdicts of one sweep, print them, and hold them to their floor.
fn assert_population(sweep_kind: Sweep, floor: usize, ceiling: usize) {
    let verdicts = sweep(sweep_kind);
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut compared = 0usize;
    for v in &verdicts {
        match v.skipped {
            None => compared += 1,
            Some(s) => *counts.entry(format!("{s:?}")).or_default() += 1,
        }
    }
    let claimed = verdicts.len();
    let unsupported = counts.get("UnsupportedKind").copied().unwrap_or(0);
    let tag = sweep_kind.tag();

    let mut report = format!(
        "\nshape equivalence over {claimed} claimed {tag} `Executes` rows:\n  \
         compared in every shape: {compared} (floor {floor})\n"
    );
    for (why, n) in &counts {
        report.push_str(&format!("  skipped, {why}: {n}\n"));
    }
    eprintln!("{report}");

    assert!(
        compared >= floor,
        "{report}\nthe compared {tag} population fell to {compared}, below the \
         floor of {floor}. Something that used to have every shape compared no \
         longer does."
    );
    assert!(
        unsupported <= ceiling,
        "{report}\n{unsupported} {tag} rows were skipped for an operand kind \
         this file cannot express, above the ceiling of {ceiling}. A row moving \
         from `compared` to `skipped` is coverage lost, and a floor alone cannot \
         tell that apart from the claimed set shrinking."
    );
    if compared > floor || unsupported < ceiling {
        eprintln!(
            "  note: the {tag} floor is {floor} and the ceiling {ceiling}; the \
             measurement is {compared} / {unsupported}. Move them in the commit \
             that earned it."
        );
    }
}

/// The population is as large as it was, and the unexpressible part no larger.
///
/// Printed unconditionally, because the counts are the thing a reader of this
/// file wants and `cargo test` swallows a passing test's output only until
/// somebody passes `--nocapture`.
#[test]
fn the_compared_population_does_not_shrink() {
    assert_population(Sweep::Bits64, COMPARED_FLOOR, SKIPPED_KIND_CEILING);
}

#[test]
fn the_compared_mode32_population_does_not_shrink() {
    assert_population(Sweep::Bits32, COMPARED_FLOOR_32, SKIPPED_KIND_CEILING_32);
}

/// The dual-kind predicate is the one `tests/isa_surface.rs` uses.
///
/// Two copies of a definition drift, and this one decides the whole population:
/// a kind dropped from the list here would remove every encoding that uses it
/// from the sweep while the compared count barely moved. Checked by counting the
/// dual-shaped rows and comparing against the number `isa_surface.expected` pins
/// in its own `SHAPECOUNT` lines, which is the same predicate applied to the
/// same claimed set — in both modes, because a kind that matters in only one of
/// them would otherwise be checked in only one of them.
#[test]
fn the_dual_kinds_match_the_surface_files_definition() {
    let text = std::fs::read_to_string(expected_path()).expect("reading isa_surface.expected");
    let by_name: BTreeMap<String, Code> = Code::values().map(|c| (format!("{c:?}"), c)).collect();

    for (sweep, marker) in [
        (Sweep::Bits64, "SHAPECOUNT64 dual-shaped "),
        (Sweep::Bits32, "SHAPECOUNT32 dual-shaped "),
    ] {
        let pinned: usize = text
            .lines()
            .find_map(|l| l.strip_prefix(marker))
            .unwrap_or_else(|| panic!("isa_surface.expected has no `{marker}` line"))
            .trim()
            .parse()
            .expect("the SHAPECOUNT line is not a number");

        let mut dual = 0usize;
        for line in text.lines() {
            let mut f = line.split_whitespace();
            let (Some(tag), Some(name)) = (f.next(), f.next()) else {
                continue;
            };
            if tag != sweep.tag() {
                continue;
            }
            let Some(&code) = by_name.get(name) else {
                continue;
            };
            if code.op_code().op_kinds().iter().copied().any(dual_shaped) {
                dual += 1;
            }
        }
        assert_eq!(
            dual,
            pinned,
            "this file counts {dual} dual-shaped {} rows and \
             isa_surface.expected pins {pinned}; the two `dual_shaped` \
             predicates have drifted apart",
            sweep.tag()
        );
    }
}

/// Every by-design exemption names an encoding the sweep would otherwise reach.
///
/// An exemption for a row that is skipped anyway, or that no longer exists, is
/// an exemption that hides nothing today and could hide a real divergence
/// tomorrow. Both halves are checked: the name is a real `Code`, and without the
/// exemption it would have been compared.
#[test]
fn the_by_design_list_is_all_reachable() {
    let by_name: BTreeMap<String, Code> = Code::values().map(|c| (format!("{c:?}"), c)).collect();
    let claimed: BTreeSet<Code> = claimed_executing_codes(Sweep::Bits64).into_iter().collect();
    for (name, why) in SHAPE_DIFFERS_BY_DESIGN {
        assert!(!why.is_empty(), "{name} is exempted with no reason");
        let code = *by_name
            .get(*name)
            .unwrap_or_else(|| panic!("{name} is not an iced Code"));
        assert!(
            claimed.contains(&code),
            "{name} is exempted but is not a claimed CODE64 `Executes` row, so \
             the exemption covers nothing"
        );
        assert!(
            encoded(code, Sweep::Bits64, Shape::Reg).is_ok()
                && encoded(code, Sweep::Bits64, Shape::MemBase).is_ok(),
            "{name} is exempted but this file could not build both of its \
             shapes anyway, so the exemption is doing no work"
        );
    }
}

/// The memory shapes really are memory shapes, and really are three of them.
///
/// The failure mode this guards is the one that makes a sweep like this worse
/// than useless: if `build` quietly produced the register form for the other
/// arms, every comparison above would be trivially equal and the file would
/// report thirteen hundred green rows having tested nothing at all. The
/// distinctness check is the same argument one level along — three memory
/// spellings that assembled to the same bytes would be one spelling run three
/// times.
#[test]
fn every_compared_row_really_addresses_memory() {
    for (sweep_kind, floor) in [
        (Sweep::Bits64, COMPARED_FLOOR),
        (Sweep::Bits32, COMPARED_FLOOR_32),
    ] {
        let bits = sweep_kind.bitness();
        let mut checked = 0usize;
        for v in sweep(sweep_kind) {
            if v.skipped.is_some() {
                continue;
            }
            let reg =
                encoded(v.code, sweep_kind, Shape::Reg).expect("it was compared, so it builds");
            let mut seen: BTreeSet<Vec<u8>> = BTreeSet::new();
            seen.insert(reg.clone());
            for shape in MEM_SHAPES {
                let mem =
                    encoded(v.code, sweep_kind, shape).expect("it was compared, so it builds");
                assert!(
                    seen.insert(mem.clone()),
                    "{:?}: {} assembles to bytes another shape already used",
                    v.code,
                    shape.label(sweep_kind)
                );
                let mut decoder = Decoder::with_ip(bits, &mem, CODE_BASE, DecoderOptions::NONE);
                let inst = decoder.decode();
                assert!(
                    (0..inst.op_count()).any(|i| inst.op_kind(i) == OpKind::Memory),
                    "{:?}: {} names no memory operand",
                    v.code,
                    shape.label(sweep_kind)
                );
            }
            let mut decoder = Decoder::with_ip(bits, &reg, CODE_BASE, DecoderOptions::NONE);
            let inst = decoder.decode();
            assert!(
                !(0..inst.op_count()).any(|i| inst.op_kind(i) == OpKind::Memory),
                "{:?}: the register shape names a memory operand",
                v.code
            );
            checked += 1;
        }
        assert!(checked >= floor);
    }
}
