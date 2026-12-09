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
//! # Two halves, two comparisons
//!
//! The comparison above works because both shapes can be handed the same input
//! and are required to produce the same output. That is true only while the
//! `r/m` slot is **read**. When it is *written* — `ADD [r15], rcx` against
//! `ADD rcx, rax` — the two shapes put their answers in different places, and
//! "compare the resulting state" compares a register against memory and is
//! trivially different.
//!
//! So the file has two sweeps over one surface, split on whether the dual slot
//! is operand 0:
//!
//! * **The source half** — [`Role::Source`], everything above — 1,365 `CODE64`
//!   and 1,274 `CODE32` rows, four shapes each, whole-state comparison.
//! * **The destination half** — [`Role::Destination`], the section at the
//!   bottom — 364 `CODE64` and 284 `CODE32` rows, five shapes each, comparing
//!   *the answer wherever it landed* plus the extent it was written over. That
//!   is the block the wave that built the source half named and could not
//!   reach: "384 `CODE64` and 300 `CODE32` rows whose `r/m` slot is a
//!   destination have no instrument at all."
//!
//! [`the_two_sweeps_partition_the_dual_shaped_surface`] is what keeps them from
//! overlapping, and therefore what keeps the second set of numbers from being
//! the first set counted twice.
//!
//! # The three rules that keep it from manufacturing findings
//!
//! 1. **A row is in exactly one of the two sweeps**, by whether its dual slot is
//!    operand 0 — and each sweep's comparison is the one its half is entitled
//!    to. The source half gets whole-state equality; the destination half gets
//!    the four assertions the section at the bottom of this file sets out. What
//!    neither gets is the other's comparison, because that would be comparing
//!    two different requirements rather than two shapes of one.
//! 2. **Only operand kinds this file can express.** Anything naming x87, MMX,
//!    ZMM, a segment or control register, a VSIB index, an implicit string
//!    pointer, a `moffs` or a branch target is skipped and **counted**, so the
//!    population cannot shrink in silence. [`SKIPPED_KIND_CEILING`] is the
//!    ratchet on that.
//! 3. **A legitimate difference is written down, with the sentence of the SDM
//!    that makes it legitimate.** [`SHAPE_DIFFERS_BY_DESIGN`] and
//!    [`DEST_SHAPE_DIFFERS_BY_DESIGN`] are those lists, and both are short on
//!    purpose: an entry there is an assertion that the architecture requires
//!    the two shapes to differ, not a way to quiet a failing row. Between them
//!    they hold fourteen rows — two `MOVSS`/`MOVSD` loads and the twelve
//!    `BT`-family register-offset forms — and each names the paragraph that
//!    makes it true.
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
    Code, Decoder, DecoderOptions, Encoder, Instruction, Mnemonic, OpCodeOperandKind as K, OpKind,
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
/// The *second* place a destination operand is put: one byte below the page
/// boundary in the middle of the scratch region, so that any write wider than
/// a byte **straddles two pages** and is unaligned to every natural boundary.
///
/// The whole point of it is that remu64's write path splits at page edges, and
/// nothing else in this tree drives a store across one across the surface. It
/// is only used by the destination sweep — see [`Shape::MemCrossing`] — and the
/// value under test is planted at both offsets in every shape, so the four
/// shapes still start byte-identical.
///
/// It is *not* an alignment test. remu64 does not implement the `#GP` that
/// hardware raises for `MOVAPS`/`MOVDQA` at an unaligned address — the comment
/// in `tests/movapd_test.rs` says so in as many words, and this file inherits
/// that. So for the `A` forms this spelling exercises an address real silicon
/// would refuse: a *disagreement* there is still a real inconsistency in
/// remu64's own write path, but an agreement is no evidence about hardware.
const CROSS_OFF: u64 = 0xFFF;
/// Where `RSP` points, well above the operand slot and well inside the region,
/// so an encoding that touches the stack touches memory every shape has. Above
/// [`CROSS_OFF`] plus the widest operand, so a push and a store never overlap.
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
    /// docs. Not compared by the *source* sweep; the destination sweep at the
    /// bottom of this file is what reaches these.
    DualSlotIsOperandZero,
    /// The dual slot is **not** operand 0 — the destination sweep's mirror of
    /// the rule above, and the reason the two populations cannot overlap.
    DualSlotIsNotOperandZero,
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
///
/// The destination half adds a fourth ([`Shape::MemCrossing`]) that names a
/// *different* address on purpose: unaligned, and across the boundary between
/// two mapped regions. That one is not about how the address is spelled but
/// about where it lands, and it is the only thing in this tree that drives a
/// store across a region edge.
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
    /// `[base + 0xbff]` — the same base register, displaced to [`CROSS_OFF`],
    /// where every operand wider than a byte straddles a page boundary and is
    /// aligned to nothing.
    ///
    /// Only the destination sweep uses it ([`DEST_MEM_SHAPES`]). The source
    /// sweep's population and floors are task 50's and are left exactly as they
    /// were measured; adding a shape to them would move a gated number for a
    /// reason unrelated to what it counts.
    MemCrossing,
}

impl Shape {
    fn is_mem(self) -> bool {
        self != Shape::Reg
    }

    /// Which offset into the scratch region this shape's `r/m` slot names.
    ///
    /// [`run`] plants the operand's value at **both** offsets in every shape,
    /// so the four shapes are still handed byte-identical memory and the one
    /// that differs is the instruction.
    fn operand_off(self) -> u64 {
        match self {
            Shape::MemCrossing => CROSS_OFF,
            _ => OPERAND_OFF,
        }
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
            (Shape::MemCrossing, Sweep::Bits64) => "[r15+0xbff], across a page boundary",
            (Shape::MemCrossing, Sweep::Bits32) => "[esi+0xbff], across a page boundary",
        }
    }
}

/// The three memory spellings, in report order.
const MEM_SHAPES: [Shape; 3] = [Shape::MemBase, Shape::MemIndexed, Shape::MemNoBase];

/// The destination sweep's four: the three above plus the page-crossing one.
const DEST_MEM_SHAPES: [Shape; 4] = [
    Shape::MemBase,
    Shape::MemIndexed,
    Shape::MemNoBase,
    Shape::MemCrossing,
];

/// Which half of the surface a build belongs to.
///
/// The two are disjoint by construction and each is the other's complement:
/// [`Role::Source`] takes the rows whose dual slot is **not** operand 0 and
/// [`Role::Destination`] takes the rows where it is. Every claimed dual-shaped
/// row is therefore in exactly one of the two sweeps, and the two skip reasons
/// ([`Skip::DualSlotIsOperandZero`] and [`Skip::DualSlotIsNotOperandZero`]) are
/// each other's population count.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Role {
    /// The `r/m` slot is read. Both shapes are handed the same value and must
    /// leave the same state — the comparison the top of this file describes.
    Source,
    /// The `r/m` slot is written. The shapes write to *different places*, so
    /// the comparison is the one at the bottom of this file.
    Destination,
}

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
fn build(code: Code, sweep: Sweep, shape: Shape, role: Role, imm: u8) -> Result<Instruction, Skip> {
    let op = code.op_code();
    let kinds = op.op_kinds();
    let (base, index_reg, _, _) = sweep.base_index();

    let Some(dual) = kinds.iter().position(|&k| dual_shaped(k)) else {
        return Err(Skip::SingleShaped);
    };
    match role {
        Role::Source if dual == 0 => return Err(Skip::DualSlotIsOperandZero),
        Role::Destination if dual != 0 => return Err(Skip::DualSlotIsNotOperandZero),
        _ => {}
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
                Shape::MemCrossing => {
                    inst.set_memory_base(base);
                    inst.set_memory_index(IcedReg::None);
                    inst.set_memory_index_scale(1);
                    // iced's `displ_size` is the width the displacement is
                    // *sign-extended to*, not the width it is encoded in, so a
                    // `disp32` off a 64-bit base is 8 and off a 32-bit base is
                    // 4. Getting it wrong is not silent — the encoder answers
                    // `Invalid memory_displ_size() value` — but it is answered
                    // as `NoRoundTrip`, which reads as "this encoding has no
                    // memory form" rather than "the harness built it wrong".
                    inst.set_memory_displ_size(match sweep {
                        Sweep::Bits64 => 8,
                        Sweep::Bits32 => 4,
                    });
                    inst.set_memory_displacement64(CROSS_OFF - OPERAND_OFF);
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
            K::mm_reg => reg(IcedReg::MM0),
            K::mm_rm | K::mm_or_mem => reg(IcedReg::MM1),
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
                inst.set_immediate8_2nd(imm);
            }
            K::imm8 => {
                inst.set_op_kind(i, OpKind::Immediate8);
                inst.set_immediate8(imm);
            }
            K::imm8_const_1 => {
                inst.set_op_kind(i, OpKind::Immediate8);
                inst.set_immediate8(1);
            }
            K::imm8sex16 => {
                inst.set_op_kind(i, OpKind::Immediate8to16);
                inst.set_immediate8to16(imm as i16);
            }
            K::imm8sex32 => {
                inst.set_op_kind(i, OpKind::Immediate8to32);
                inst.set_immediate8to32(imm as i32);
            }
            K::imm8sex64 => {
                inst.set_op_kind(i, OpKind::Immediate8to64);
                inst.set_immediate8to64(imm as i64);
            }
            K::imm16 => {
                inst.set_op_kind(i, OpKind::Immediate16);
                inst.set_immediate16(imm as u16);
            }
            K::imm32 => {
                inst.set_op_kind(i, OpKind::Immediate32);
                inst.set_immediate32(imm as u32);
            }
            K::imm32sex64 => {
                inst.set_op_kind(i, OpKind::Immediate32to64);
                inst.set_immediate32to64(imm as i64);
            }
            K::imm64 => {
                inst.set_op_kind(i, OpKind::Immediate64);
                inst.set_immediate64(imm as u64);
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
fn encoded(code: Code, sweep: Sweep, shape: Shape, role: Role, imm: u8) -> Result<Vec<u8>, Skip> {
    let inst = build(code, sweep, shape, role, imm)?;
    let mut encoder = Encoder::new(sweep.bitness());
    if let Err(e) = encoder.encode(&inst, CODE_BASE) {
        if std::env::var_os("REMU64_RT_DEBUG").is_some() {
            eprintln!("RT {code:?} {shape:?} encode failed: {e}");
        }
        return Err(Skip::NoRoundTrip);
    }
    let bytes = encoder.take_buffer();
    let mut decoder = Decoder::with_ip(sweep.bitness(), &bytes, CODE_BASE, DecoderOptions::NONE);
    let back = decoder.decode();
    if back.code() != code || back.len() != bytes.len() {
        if std::env::var_os("REMU64_RT_DEBUG").is_some() {
            eprintln!(
                "RT {code:?} {shape:?} decoded as {:?} len {} of {}",
                back.code(),
                back.len(),
                bytes.len()
            );
        }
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
            Some(SCRATCH_BASE + shape.operand_off()),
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
    /// `MM0`-`MM7`, written only for an encoding that names an `MM` operand
    /// (see [`names_mm`]); every other row runs on the reset x87 state, as it
    /// always has.
    mm: [u64; 8],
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

    // The one post-draw constraint, and the one place this file shapes a draw
    // by what the encoding *is*. See [`scalar_count_width`] for the measurement
    // that put it here: without it, no draw of a scalar-count shift row ever
    // carries a count inside the lane width, and a handler reading the wrong
    // half of the count operand agrees with one reading the right half on
    // every draw. Every other draw, so the saturating and zero counts the
    // arms above produce stay in the stream at half their old frequency; the
    // high quadword keeps its draw, so a wrong-half read still gets a
    // saturating count against this in-range one. Placed after every field
    // but `flags`, and it consumes one draw only on the rows it applies to:
    // every other row's stream is byte-identical to what it was before this
    // existed, and on those forty rows the flags draw shifts by one on odd
    // iterations — harmless, because both shapes are handed the same flags,
    // and the printed counts below did not move.
    if let Some(width) = scalar_count_width(code)
        && iteration % 2 == 1
    {
        let count = 1 + rng.next() % u64::from(width - 1);
        ymm[1][0] = (ymm[1][0] & !u128::from(u64::MAX)) | u128::from(count);
    }

    // The arithmetic flags only. The system bits (IF, IOPL, the reserved
    // ones) are not this file's subject and a drawn TF would single-step.
    let flags = rng.next() & 0x8D5;
    // Drawn last, so every stream above is byte-identical to what it was
    // before `MM` operands were expressible here.
    let mut mm = [0u64; 8];
    for v in mm.iter_mut() {
        *v = match rng.next() % 8 {
            0 => 0,
            1 => u64::MAX,
            2 => 0x8000_0000_0000_0000,
            _ => rng.next(),
        };
    }
    Draw {
        gpr,
        ymm,
        k,
        flags,
        scratch,
        mm,
    }
}

/// The lane width of a **scalar-count** packed shift whose count is
/// `xmm/m128`, or `None` for anything else.
///
/// The rows this names — the eight legacy `P{SLL,SRL,SRA}{W,D,Q} xmm, xmm/m128`,
/// their sixteen VEX forms at xmm and ymm, and the EVEX forms including
/// `VPSRAQ` — read their count from the **low 64 bits** of the dual-slot
/// operand and zero (or sign-fill) the destination when it is at or past the
/// lane width. That makes them the one family whose memory arm this file could
/// not check, and the measurement is the reason this function exists: with
/// `read_vex_shift_count`'s memory arm changed to return the *high* quadword
/// of the `m128`, every test in this file stayed green and all sixteen VEX
/// rows reported `failures=0` — because the arms of [`draw`]'s vector draw
/// give a low quadword of `0`, `u64::MAX` or a uniform `u64`, none of which is
/// a count between 1 and 63, and the two halves are then equal or both
/// saturating. The register shape and the memory shape agreed under the
/// injection because both had read a count that zeroed the register.
///
/// So [`draw`] gives these rows an in-range count on every odd draw, and
/// [`compare`] tallies whether one was actually seen ([`Verdict::count_reach`]),
/// which [`assert_agrees`] then requires of every compared row and
/// [`assert_population`] floors by count — so the predicate here cannot
/// quietly shrink to nothing and leave the requirement vacuously met.
///
/// The imm8 forms are excluded by their immediate: there the dual slot is the
/// *source*, and the count is in the encoding. The MMX `mm/m64` forms are
/// excluded by their kind: this names `xmm/m128` counts only. The EVEX
/// **zmm** forms are *not* excluded here — their count is `xmm/m128` too, so
/// this returns a width for them — and they still count for nothing, because
/// [`compare`] skips them as `UnsupportedKind` before the tally is reached.
/// That is an over-approximation that leans on a skip: if this file ever
/// learns to express `zmm`, those rows join the forty and the floors move.
fn scalar_count_width(code: Code) -> Option<u32> {
    let width = match code.mnemonic() {
        Mnemonic::Psllw
        | Mnemonic::Psrlw
        | Mnemonic::Psraw
        | Mnemonic::Vpsllw
        | Mnemonic::Vpsrlw
        | Mnemonic::Vpsraw => 16,
        Mnemonic::Pslld
        | Mnemonic::Psrld
        | Mnemonic::Psrad
        | Mnemonic::Vpslld
        | Mnemonic::Vpsrld
        | Mnemonic::Vpsrad => 32,
        Mnemonic::Psllq
        | Mnemonic::Psrlq
        | Mnemonic::Vpsllq
        | Mnemonic::Vpsrlq
        | Mnemonic::Vpsraq => 64,
        _ => return None,
    };
    let kinds = code.op_code().op_kinds();
    if kinds.contains(&K::imm8) {
        return None;
    }
    kinds.contains(&K::xmm_or_mem).then_some(width)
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
        K::mm_or_mem => out[..8].copy_from_slice(&d.mm[1].to_le_bytes()),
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
    X87,
);

/// The x87 state an MMX instruction reads and writes: the eight `MM` values
/// (the registers' significands), the tag word and TOP. Every MMX instruction
/// but `EMMS` sets TOP to 0 and the tags from the contents, so a shape that
/// skipped that transition, or made it twice, shows here.
type X87 = ([u64; 8], u16, u8);

/// Whether `code` names an `MM` operand, and so whether its draw's `MM`
/// values are written into the engine before it runs.
fn names_mm(code: Code) -> bool {
    code.op_code()
        .op_kinds()
        .iter()
        .any(|k| matches!(k, K::mm_reg | K::mm_rm | K::mm_or_mem))
}

fn run(code_bytes: &[u8], sweep: Sweep, d: &Draw, planted: &[(u64, &[u8])]) -> Outcome {
    let mut engine = Engine::new(sweep.engine_mode());
    let mut decoder =
        Decoder::with_ip(sweep.bitness(), code_bytes, CODE_BASE, DecoderOptions::NONE);
    if names_mm(decoder.decode().code()) {
        for (i, &v) in d.mm.iter().enumerate() {
            engine.cpu.fpu.mm_write(i as u8, v);
        }
        // A state the transition visibly changes: TOP 6 and only the two
        // registers under it in use, as `FNINIT; FLD1; FLDZ` leaves them. From
        // the state eight MM writes leave (TOP 0, every tag in use) a shape
        // that skipped the transition would look exactly like one that made it.
        engine.cpu.fpu.top = 6;
        engine.cpu.fpu.tag_word = 0x0FFF;
    }
    engine
        .memory
        .map(CODE_BASE, 0x1000, Permission::ALL)
        .unwrap();
    // Two adjacent mappings rather than one, so that the region boundary falls
    // exactly where [`CROSS_OFF`] straddles it. `OwnedMemory::write` and
    // `::read` walk regions in a loop and copy `min(available, remaining)` out
    // of each; with one 0x2000 region that loop runs once for every access this
    // file makes and its second iteration is dead code. With two, the
    // page-crossing destination shape is the thing that drives it. The
    // permissions and contents are identical either way, so every other shape
    // is unaffected.
    engine
        .memory
        .map(SCRATCH_BASE, SCRATCH_LEN / 2, Permission::ALL)
        .unwrap();
    engine
        .memory
        .map(
            SCRATCH_BASE + SCRATCH_LEN as u64 / 2,
            SCRATCH_LEN / 2,
            Permission::ALL,
        )
        .unwrap();

    let mut scratch = d.scratch.clone();
    for (off, bytes) in planted {
        let at = *off as usize;
        scratch[at..at + bytes.len()].copy_from_slice(bytes);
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
        (
            std::array::from_fn(|i| engine.cpu.fpu.mm_read(i as u8)),
            engine.cpu.fpu.tag_word,
            engine.cpu.fpu.top,
        ),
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
    (
        "Cvtpi2ps_xmm_mmm64",
        "SDM CVTPI2PS: with an MMX register source the x87-to-MMX transition occurs; with a memory source it does not. The register shape leaves TOP 0 and every tag in use, the memory shape leaves the x87 state as it was. Measured on the host, and held there by `differential/mmx.rs`'s `mmx_transition_is_visible`.",
    ),
    (
        "Cvtpi2pd_xmm_mmm64",
        "SDM CVTPI2PD: the same split as CVTPI2PS -- a transition from an MMX register source, none from memory.",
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
    /// Whether any draw actually **executed**, as opposed to every shape
    /// refusing in agreement.
    ///
    /// The destination sweep needs this and the source sweep does not, because
    /// the two treat a refusing register shape differently: the source sweep
    /// gives up on the row ([`Skip::RegisterShapeRefuses`]), while the
    /// destination sweep keeps it and requires the *memory* shapes to refuse
    /// the same way — see [`compare_destination`]. A row held only by that
    /// weaker check is a row where nothing computed anything, and reporting it
    /// in the same number as a row that ran would overstate what is covered.
    ran: bool,
    /// How many `(draw, immediate)` pairs refused [`Shape::MemCrossing`] for
    /// **alignment**, which is the correct answer rather than a divergence.
    ///
    /// A page is 4096 bytes and 4096 is a multiple of both 16 and 32, so an
    /// access aligned to either cannot straddle a page boundary — the crossing
    /// spelling is unreachable for an encoding that requires one, by
    /// arithmetic. Counted rather than silently skipped, and floored below, so
    /// the bucket cannot grow to swallow a real divergence.
    crossing_needs_alignment: usize,
    /// How many of [`DRAWS`] draws this row was **actually compared under**.
    ///
    /// Counted rather than assumed to be `DRAWS`: a row can leave the loop
    /// early — on [`Skip::UnsupportedKind`] from `source_bytes`, on
    /// [`Skip::RegisterShapeRefuses`], or on the `break` after the first
    /// disagreement — so `rows x DRAWS` is a budget and this is the spend.
    /// Summed over the sweep and floored by [`DRAWS_COMPARED_FLOOR`].
    ///
    /// Set by **both** sweeps, and the second of them corrects a claim this
    /// comment used to make. It said the destination sweep needed no count
    /// because its budget was visible to [`DEST_COMPARED_FLOOR`] through the
    /// four immediates it rotates over `DRAWS`. That is true only at the very
    /// bottom of the range: measured, `DRAWS = 1` does drop `executed` below
    /// its floor, and `DRAWS = 8` leaves every destination number identical.
    /// So half this sweep's budget could be deleted in silence, which is the
    /// same hole the source sweep had, one file-section further down.
    draws_run: usize,
    /// For a scalar-count shift row ([`scalar_count_width`]): whether some
    /// compared draw carried a count strictly inside the lane width. `None`
    /// for every other row. A compared row still at `Some(false)` when the
    /// sweep ends is a row whose memory arm was compared only at counts that
    /// zero the register, and [`assert_agrees`] refuses it.
    count_reach: Option<bool>,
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
        ran: false,
        crossing_needs_alignment: 0,
        draws_run: 0,
        count_reach: scalar_count_width(code).map(|_| false),
    };
    if by_design().contains(format!("{code:?}").as_str()) {
        v.skipped = Some(Skip::DiffersByDesign);
        return v;
    }
    let reg_bytes = match encoded(code, sweep, Shape::Reg, Role::Source, IMM8) {
        Ok(b) => b,
        Err(why) => {
            v.skipped = Some(why);
            return v;
        }
    };
    let mut mem_bytes = Vec::new();
    for shape in MEM_SHAPES {
        match encoded(code, sweep, shape, Role::Source, IMM8) {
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
        let planted = [(OPERAND_OFF, &src[..width])];

        let a = run(&reg_bytes, sweep, &d, &planted);
        if a.0.is_err() {
            v.skipped = Some(Skip::RegisterShapeRefuses);
            return v;
        }
        v.ran = true;
        // Read off the planted bytes rather than off the draw, so the tally
        // says what the *memory shape* was handed and not what `draw` meant
        // to hand it.
        if let Some(lane_width) = scalar_count_width(code) {
            let count = u64::from_le_bytes(src[..8].try_into().unwrap());
            if count >= 1 && count < u64::from(lane_width) {
                v.count_reach = Some(true);
            }
        }
        // Counted here, where the register shape has run and the memory shapes
        // are about to: past every early return, so this is draws spent and not
        // draws intended. See [`Verdict::draws_run`].
        v.draws_run += 1;
        for (shape, bytes) in &mem_bytes {
            let how = shape.label(sweep);
            let b = run(bytes, sweep, &d, &planted);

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
            if a.7 != b.7 {
                v.failures.push(format!(
                    "draw {iteration}: the x87 state (MM0-MM7, tag word, TOP) is {:x?} with a register source and {:x?} with {how}",
                    a.7, b.7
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
///
/// **1,461 since task MMX**, which taught [`build`] the `MM` operand kinds:
/// of the 83 `mm/m64` rows that sat under the ceiling below, 81 are compared in
/// every shape, the x87 state they write (the `MM` values, the tag word and
/// TOP) included, and the two `CVTPI2P*` rows differ by design.
const COMPARED_FLOOR: usize = 1461;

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
///
/// **1,368 since task MMX**, for the same reason as [`COMPARED_FLOOR`].
const COMPARED_FLOOR_32: usize = 1368;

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
/// **3 since task MMX**: `MOV Sreg, r/m16` at three widths, which would need
/// the segment file in the comparison, a different measurement. It was 79
/// while remu64 refused MMX, 76 of them `mm_or_mem` rows; once MMX computed,
/// [`build`] learned the `MM` kinds and those rows moved to compared.
const SKIPPED_KIND_CEILING: usize = 3;

/// The same ceiling for `CODE32`: **2**, `MOV Sreg` at two widths
/// (`Mov_Sreg_r64m16` has no 32-bit encoding). 76 until task MMX.
const SKIPPED_KIND_CEILING_32: usize = 2;

/// The floor on **drawn states actually compared** by the `CODE64` source
/// sweep — [`Verdict::draws_run`] summed over the sweep.
///
/// **Why this exists.** Every other ratchet in this file counts *rows*. Task 91
/// halved [`DRAWS`] from 16 to 8 and this file stayed green with every number
/// identical; at `DRAWS = 1` it goes red, but only through
/// [`DEST_COMPARED_FLOOR`] and [`DEST_COMPARED_FLOOR_32`], because the
/// destination sweep rotates four immediates over `DRAWS` and one draw starves
/// it. [`COMPARED_FLOOR`] itself does not move even at one draw. So half of this
/// file's comparison budget could be deleted — to make a slow suite faster, say
/// — with nothing in the source sweep able to see the loss, and the whole reason
/// there is more than one draw is in the doc comment on [`DRAWS`]: a single draw
/// can agree by accident.
///
/// Counted rather than computed as `compared * DRAWS`: a number computed from
/// [`DRAWS`] would move with [`DRAWS`] in lockstep and could never fail when it
/// fell, which is precisely the defect. `rows x DRAWS` is the budget; this is
/// the spend, and the two differ whenever a row leaves the loop early.
///
/// **21,840 as this lands**, which is 1,365 rows times 16 draws exactly. That
/// it comes out level with the full budget is a property of a *green* tree and
/// not of the arithmetic: the only ways to spend fewer are an unsupported source
/// kind or a refusing register shape mid-loop (neither happens in this
/// population today) and the `break` after a first disagreement, which cannot
/// happen in a run that passes, because the disagreement fails the run. On a red
/// tree the two numbers part company, which is why this is taken from the
/// counter and not from a multiplication. A floor rather than a pin, for
/// [`COMPARED_FLOOR`]'s reason. **23,376 since task MMX**: 1,461 x 16.
const DRAWS_COMPARED_FLOOR: usize = 23376;

/// The same for `CODE32`, separate for [`COMPARED_FLOOR_32`]'s reason.
///
/// **20,384 as this lands**: 1,274 rows times 16 draws; **21,888 since task
/// MMX**: 1,368 x 16.
const DRAWS_COMPARED_FLOOR_32: usize = 21888;

/// The floor on scalar-count shift rows ([`scalar_count_width`]) that were
/// compared in every shape **and** saw an in-range count on some draw.
///
/// Not a coverage number in the sense the two above are — every one of these
/// rows was already in `compared` — but the thing that makes their comparison
/// worth counting. Before [`draw`] planted a count, all of them were compared
/// at counts that zero the register, where the memory arm reading either half
/// of the operand agrees with the register shape, measured by injecting
/// exactly that and watching every test stay green. A per-row requirement
/// (`assert_agrees`) says each compared row saw one; this says how many rows
/// that requirement was asked of, so the predicate cannot shrink to nothing.
///
/// **40 as this lands**, listed by running the predicate over the claimed set
/// rather than by arithmetic: the eight legacy `P{SLL,SRL,SRA}{W,D,Q}
/// xmm, xmm/m128`, their sixteen VEX forms at xmm and ymm, and the sixteen
/// EVEX `k1z` forms at xmm and ymm. Not the EVEX zmm forms, whose kind this
/// file cannot express, and not `VPSRAQ`, which is not a claimed `Executes`
/// row. The same 40 in both modes: none of these names a register that only
/// 64-bit mode has.
const COUNT_ROWS_FLOOR: usize = 40;

/// The same for `CODE32`, separate for [`COMPARED_FLOOR_32`]'s reason.
///
/// **40 as this lands**, the same forty rows.
const COUNT_ROWS_FLOOR_32: usize = 40;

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

fn assert_agrees(verdicts: &[Verdict], sweep: Sweep, role: Role) {
    let bad = disagreements(verdicts);
    let (what, list) = match role {
        Role::Source => (
            "compute something different through memory than through a register",
            "SHAPE_DIFFERS_BY_DESIGN",
        ),
        Role::Destination => (
            "leave a different answer in a memory destination than in a register one",
            "DEST_SHAPE_DIFFERS_BY_DESIGN",
        ),
    };
    assert!(
        bad.is_empty(),
        "\n{} {} encoding(s) {what}:\n{}\n\nEach one is either a defect in the \
         memory arm of its handler or a difference the SDM requires, in which \
         case it belongs in {list} with the sentence that makes it legitimate.\n",
        bad.len(),
        sweep.tag(),
        bad.join("\n")
    );
    // Agreement on a scalar-count shift row is evidence only if some draw
    // carried a count the shift could act on. See [`scalar_count_width`].
    let starved: Vec<String> = verdicts
        .iter()
        .filter(|v| v.skipped.is_none() && v.count_reach == Some(false))
        .map(|v| format!("  {:?}", v.code))
        .collect();
    assert!(
        starved.is_empty(),
        "\n{} {} scalar-count shift row(s) were compared in every shape without a single draw carrying a count inside the lane width:\n{}\n\nEvery count those rows saw zeroed the register, so a memory arm reading the wrong half of the count operand would have agreed with the register shape on every draw. `draw` is supposed to plant one on every odd iteration.\n",
        starved.len(),
        sweep.tag(),
        starved.join("\n")
    );
}

/// The register and the memory shapes of every dual-shaped `CODE64` encoding
/// must agree.
#[test]
fn both_operand_shapes_compute_the_same_answer() {
    assert_agrees(&sweep(Sweep::Bits64), Sweep::Bits64, Role::Source);
}

/// The same in 32-bit mode, where the oracle's coverage is thinnest of all.
#[test]
fn both_operand_shapes_agree_in_mode32() {
    assert_agrees(&sweep(Sweep::Bits32), Sweep::Bits32, Role::Source);
}

/// Count the verdicts of one sweep, print them, and hold them to their floor.
fn assert_population(
    sweep_kind: Sweep,
    floor: usize,
    ceiling: usize,
    draws_floor: usize,
    count_floor: usize,
) {
    let verdicts = sweep(sweep_kind);
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut compared = 0usize;
    let mut draws_run = 0usize;
    let mut count_rows = 0usize;
    for v in &verdicts {
        draws_run += v.draws_run;
        match v.skipped {
            None => compared += 1,
            Some(s) => *counts.entry(format!("{s:?}")).or_default() += 1,
        }
        if v.skipped.is_none() && v.count_reach == Some(true) {
            count_rows += 1;
        }
    }
    let claimed = verdicts.len();
    let unsupported = counts.get("UnsupportedKind").copied().unwrap_or(0);
    let tag = sweep_kind.tag();

    let mut report = format!(
        "\nshape equivalence over {claimed} claimed {tag} `Executes` rows:\n  \
         compared in every shape: {compared} (floor {floor})\n  \
         drawn states actually compared: {draws_run} (floor {draws_floor}), out \
         of a {DRAWS}-draw budget per row\n  \
         scalar-count shift rows compared with an in-range count drawn: \
         {count_rows} (floor {count_floor})\n"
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
    // **How many states each row was compared under, not only how many rows.**
    //
    // `compared` counts rows and moves for none of the ways the *depth* of this
    // sweep can be lost. Measured: `DRAWS` halved from 16 to 8 leaves every
    // other number in this file identical and every test green, and even at
    // `DRAWS = 1` the two floors above do not move — only the *destination*
    // floors do, and only because that sweep rotates four immediates over
    // `DRAWS` and one draw starves it. Half this file's comparison budget could
    // be deleted in silence. This is the number that says otherwise.
    assert!(
        draws_run >= draws_floor,
        "{report}\nthe {tag} source sweep compared only {draws_run} drawn \
         states, below the floor of {draws_floor}, while {compared} rows were \
         still compared (floor {floor}). The same rows were compared under \
         fewer states, which a row count cannot see. DRAWS is the first thing \
         to look at; a row leaving the loop early — an unsupported source kind, \
         a refusing register shape, or the `break` after a first disagreement — \
         is the other, and that one moves a skip count or a failure list too."
    );
    assert!(
        unsupported <= ceiling,
        "{report}\n{unsupported} {tag} rows were skipped for an operand kind \
         this file cannot express, above the ceiling of {ceiling}. A row moving \
         from `compared` to `skipped` is coverage lost, and a floor alone cannot \
         tell that apart from the claimed set shrinking."
    );
    // The reach requirement in `assert_agrees` is per row, and a per-row
    // requirement over an empty set is met. This is what keeps
    // `scalar_count_width` from being narrowed until it names nothing: the
    // rows it names, compared, each with a count seen, is a number with a floor.
    assert!(
        count_rows >= count_floor,
        "{report}\nonly {count_rows} {tag} scalar-count shift rows were compared \
         with an in-range count drawn, below the floor of {count_floor}. Either \
         `scalar_count_width` names fewer rows than it did, or `draw` stopped \
         planting the count, or rows left the compared set — and the first of \
         those is the one nothing else in this file would notice."
    );
    if compared > floor || unsupported < ceiling || count_rows > count_floor {
        eprintln!(
            "  note: the {tag} floor is {floor}, the ceiling {ceiling} and the \
             count-row floor {count_floor}; the measurement is {compared} / \
             {unsupported} / {count_rows}. Move them in the commit that earned it."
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
    assert_population(
        Sweep::Bits64,
        COMPARED_FLOOR,
        SKIPPED_KIND_CEILING,
        DRAWS_COMPARED_FLOOR,
        COUNT_ROWS_FLOOR,
    );
}

#[test]
fn the_compared_mode32_population_does_not_shrink() {
    assert_population(
        Sweep::Bits32,
        COMPARED_FLOOR_32,
        SKIPPED_KIND_CEILING_32,
        DRAWS_COMPARED_FLOOR_32,
        COUNT_ROWS_FLOOR_32,
    );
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
            encoded(code, Sweep::Bits64, Shape::Reg, Role::Source, IMM8).is_ok()
                && encoded(code, Sweep::Bits64, Shape::MemBase, Role::Source, IMM8).is_ok(),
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
            let reg = encoded(v.code, sweep_kind, Shape::Reg, Role::Source, IMM8)
                .expect("it was compared, so it builds");
            let mut seen: BTreeSet<Vec<u8>> = BTreeSet::new();
            seen.insert(reg.clone());
            for shape in MEM_SHAPES {
                let mem = encoded(v.code, sweep_kind, shape, Role::Source, IMM8)
                    .expect("it was compared, so it builds");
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

// ---------------------------------------------------------------------------
// The other direction: the `r/m` slot as a destination
// ---------------------------------------------------------------------------
//
// Everything above compares rows whose `r/m` slot is *read*. The first version
// of this file compared only those, and set the rows where the slot is
// *written* aside — 384 `CODE64` and 300 `CODE32` of them — on the honest
// grounds that "compare the resulting state" compares a register against memory
// and is trivially different. That left the single largest block of the surface
// with no instrument on its second shape at all: every store, every
// read-modify-write, `POP r/m`, `DIV`, `NOT`, `NEG`, `SETcc`, `XCHG`,
// `CMPXCHG`, `VMOVAPS m128, xmm`.
//
// The comparison that works for them is not "the states are equal", it is
// **"the answer is the same, wherever it landed"**:
//
// ```text
//   run  NOT RCX      with RCX  = V    -> read RCX
//   run  NOT [r15]    with [r15] = V   -> read the 8 bytes at [r15]
//   require them equal
// ```
//
// with the same byte-identical starting state the source sweep uses, and `V`
// planted in **both** places in **every** shape, so a read-modify-write reads
// the same value through either spelling. Four properties are asserted per
// draw, per memory spelling — and there are four of those here rather than the
// source half's three, because [`Shape::MemCrossing`] is a destination
// question: it puts the write across a mapped-region boundary. Each property is
// a distinct real failure mode:
//
// 1. **The answer.** The destination register after the register shape equals
//    the operand's bytes after the memory shape. This is the check that a
//    memory destination is written *at all*, and written with the right thing.
// 2. **The extent.** The two runs' scratch regions must be byte-identical
//    *outside* the operand — so a handler that writes 32 bytes where 16 were
//    asked for is caught. That is the `VCVTPD2PS ymm, m512` defect arriving
//    through the other door: the previous wave found it reading too much, and
//    this finds it writing too much. Compared against the *register* shape's
//    scratch rather than against the input, because some of this population
//    legitimately writes elsewhere too — `PUSH r/m` and `POP r/m` move the
//    stack — and both shapes must move it identically.
// 3. **Neither shape writes the other's place.** The register shape must leave
//    the operand's bytes exactly as planted, and the memory shape must leave
//    the register the register shape used as its destination exactly as drawn.
//    A handler with a stale write-back writes both, and checks 1 and 2 alone
//    would pass it.
// 4. **The upper lane.** A VEX/EVEX 128-bit *register* destination zeroes bits
//    255:128; a 128-bit *memory* destination has no upper lane and must not
//    touch YMM at all. Those are opposite requirements out of what is often one
//    code path, so both halves are pinned explicitly rather than left to fall
//    out of the state comparison — which cannot see them, because the
//    destination register is exactly what it has to exclude.
//
// **Refusals are compared, not discarded.** The source sweep drops a row whose
// register shape refuses, because there is then no answer to compare against.
// Here that would throw away `DIV`, `IDIV` and `JMP r/m` — where a drawn
// divisor overflows or a drawn target is unmapped on essentially every draw —
// and those are rows worth holding: if the register shape raises #DE and the
// memory shape *runs*, or faults at a different address, that is a finding and
// not a skip. So a refusing register shape requires the memory shapes to refuse
// with the identical error, and the row is reported separately from the rows
// that executed, because a row held only by that check has computed nothing.
//
// **Four immediates, not one.** [`DEST_IMMEDIATES`] rotates through
// `0x00`/`0x01`/`0x1B`/`0xFF` by draw, because a destination's immediate is
// usually the lane selector for what it *writes* and two arms that mask that
// selector differently agree on any single value.
//
// **What this still is not.** The same sentence as the top of the file, with
// the same force: this is remu64 against remu64, not against silicon. A store
// that writes the same *wrong* answer through both shapes is invisible here.
// The report beside [`DEST_COMPARED_FLOOR`] says which of these rows most
// deserve a differential case instead.

/// Which register the `r/m` slot names when it is a *register* destination —
/// the place the answer lands in the register shape.
///
/// It is always operand slot 1's register in [`build`]'s assignment: `CL`/`CX`/
/// `ECX`/`RCX` for the integer kinds, `XMM1`/`YMM1` for the vector ones and
/// `K3` for a mask. Held as an enum rather than a `Register` because the three
/// live in three different arrays of [`Outcome`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum DestSlot {
    /// `cpu.regs[1]` — the `RCX` family.
    Gpr,
    /// `cpu.ymm_regs[1]` — `XMM1` / `YMM1`.
    Vector,
    /// `cpu.k_regs[3]` — `K3`.
    Mask,
    /// `MM1`, the significand of physical x87 register 1.
    Mm,
}

fn dest_slot(kind: K) -> Option<DestSlot> {
    Some(match kind {
        K::r8_or_mem | K::r16_or_mem | K::r32_or_mem | K::r64_or_mem => DestSlot::Gpr,
        K::xmm_or_mem | K::ymm_or_mem => DestSlot::Vector,
        K::k_or_mem => DestSlot::Mask,
        K::mm_or_mem => DestSlot::Mm,
        _ => return None,
    })
}

/// The first `width` bytes of the destination register, little-endian.
///
/// Only `width` of them, because that is what the memory shape wrote and the
/// only part the two shapes are required to agree on. `SLDT r32/m16` is the
/// reason it is stated rather than assumed: its register form writes 32 bits
/// and its memory form 16, and the SDM says so — comparing the whole register
/// would report that as a defect.
fn dest_bytes(slot: DestSlot, o: &Outcome, width: usize) -> Vec<u8> {
    let mut buf = [0u8; 32];
    match slot {
        DestSlot::Gpr => buf[..8].copy_from_slice(&o.1[1].to_le_bytes()),
        DestSlot::Vector => {
            buf[..16].copy_from_slice(&o.2[1][0].to_le_bytes());
            buf[16..].copy_from_slice(&o.2[1][1].to_le_bytes());
        }
        DestSlot::Mask => buf[..8].copy_from_slice(&o.3[3].to_le_bytes()),
        DestSlot::Mm => buf[..8].copy_from_slice(&o.7.0[1].to_le_bytes()),
    }
    buf[..width.min(32)].to_vec()
}

/// The destination register's whole value, for the "the memory shape left it
/// alone" half of check 3.
fn dest_register_state(slot: DestSlot, o: &Outcome) -> [u128; 2] {
    match slot {
        DestSlot::Gpr => [u128::from(o.1[1]), 0],
        DestSlot::Vector => o.2[1],
        DestSlot::Mask => [u128::from(o.3[3]), 0],
        DestSlot::Mm => [u128::from(o.7.0[1]), 0],
    }
}

/// The same, read out of the drawn state rather than out of a run.
fn drawn_register_state(slot: DestSlot, d: &Draw) -> [u128; 2] {
    match slot {
        DestSlot::Gpr => [u128::from(d.gpr[1]), 0],
        DestSlot::Vector => d.ymm[1],
        DestSlot::Mask => [u128::from(d.k[3]), 0],
        DestSlot::Mm => [u128::from(d.mm[1]), 0],
    }
}

/// The immediates a destination row is compared under, one per draw in
/// rotation.
///
/// The source sweep can get away with the single [`IMM8`] because its immediate
/// selects out of the operand it is *reading*. A destination's immediate is
/// usually the lane selector for what it *writes* — `PEXTRB m8, xmm, imm8`
/// picks one of sixteen bytes, `PEXTRW` one of eight words, `EXTRACTPS` one of
/// four dwords, `VEXTRACTF128 m128, ymm, imm8` one of two halves — and a
/// register arm that masks the selector with `& 15` beside a memory arm that
/// masks it with `& 7` agrees on every value below eight. Four values rather
/// than one, chosen so that no two of them are congruent under any of those
/// masks:
///
/// * `0x00` — lane zero, the identity, and a shift count of nothing.
/// * `0x01` — the low bit only: separates `VEXTRACTF128`'s two halves from
///   `0x00`, and is the smallest count a rotate can be given.
/// * `0x1B` — `[3,2,1,0]` as a two-bit selector, a valid `VCMPPS` predicate and
///   a valid `ROUNDPS` control, and `IMM8`'s reason for being what it is.
/// * `0xFF` — every bit set, so a selector masked one bit too wide reads a lane
///   that does not exist and a count masked one bit too wide shifts by twice
///   what was asked.
const DEST_IMMEDIATES: [u8; 4] = [0x00, 0x01, IMM8, 0xFF];

/// The architecture requires these two shapes to write different things.
///
/// The same contract as [`SHAPE_DIFFERS_BY_DESIGN`]: an entry is a claim about
/// the SDM with the sentence that makes it true, not a way to quiet a red row,
/// and [`the_destination_by_design_list_is_all_reachable`] fails if one stops
/// being reachable.
///
/// All twelve entries are one family and one sentence. SDM Vol. 2, `BT`,
/// "Operation": when the bit base is a **register**, the bit offset is taken
/// modulo the operand size; when it is **memory**, it is not — the processor
/// addresses the byte at `effective address + (BitOffset DIV 8)`, with
/// `BitOffset` read as a signed value in the range −2^31 … 2^31−1. So
/// `BTS RCX, RAX` and `BTS [r15], RAX` with the same `RAX` are required to
/// touch different bits, and with a drawn `RAX` they are usually required to
/// touch a different *page*. That is not a shape difference this file can
/// compare, and it is not a defect: `tests/bt_family_memory_test.rs` is the
/// instrument that holds the memory form to the SDM's addressing rule, and
/// `differential/*` holds the register form to silicon.
///
/// Note what is **not** here: the `_imm8` forms of the same four mnemonics.
/// Those mask the offset modulo the operand size in *both* shapes, so they are
/// compared like everything else — and they are, in all four immediates.
const DEST_SHAPE_DIFFERS_BY_DESIGN: &[(&str, &str)] = &[
    ("Bt_rm16_r16", BT_MEMORY_BIT_BASE),
    ("Bt_rm32_r32", BT_MEMORY_BIT_BASE),
    ("Bt_rm64_r64", BT_MEMORY_BIT_BASE),
    ("Bts_rm16_r16", BT_MEMORY_BIT_BASE),
    ("Bts_rm32_r32", BT_MEMORY_BIT_BASE),
    ("Bts_rm64_r64", BT_MEMORY_BIT_BASE),
    ("Btr_rm16_r16", BT_MEMORY_BIT_BASE),
    ("Btr_rm32_r32", BT_MEMORY_BIT_BASE),
    ("Btr_rm64_r64", BT_MEMORY_BIT_BASE),
    ("Btc_rm16_r16", BT_MEMORY_BIT_BASE),
    ("Btc_rm32_r32", BT_MEMORY_BIT_BASE),
    ("Btc_rm64_r64", BT_MEMORY_BIT_BASE),
];

const BT_MEMORY_BIT_BASE: &str = "SDM Vol. 2, BT/BTS/BTR/BTC: a register bit base masks the offset modulo \
     the operand size; a memory bit base does not, and addresses the byte at \
     `effective address + (BitOffset DIV 8)`. The two shapes are required to \
     touch different bits. Held instead by tests/bt_family_memory_test.rs.";

/// One immediate's worth of built shapes for one encoding.
struct Built {
    imm: u8,
    reg_bytes: Vec<u8>,
    mem_bytes: Vec<(Shape, Vec<u8>)>,
}

/// Compare the register and the memory *destination* of one encoding.
fn compare_destination(code: Code, sweep: Sweep) -> Verdict {
    let mut v = Verdict {
        code,
        skipped: None,
        failures: Vec::new(),
        ran: false,
        crossing_needs_alignment: 0,
        draws_run: 0,
        // The count of a scalar-count shift is never its destination.
        count_reach: None,
    };
    let name = format!("{code:?}");
    if DEST_SHAPE_DIFFERS_BY_DESIGN.iter().any(|(n, _)| *n == name) {
        v.skipped = Some(Skip::DiffersByDesign);
        return v;
    }

    // One build per immediate, because a destination's immediate is usually
    // the *lane selector* — `PEXTRB m8, xmm, imm8` says which byte reaches
    // memory, `VEXTRACTF128 m128, ymm, imm8` which half — and a register arm
    // and a memory arm that mask that selector differently agree on any single
    // value. See [`DEST_IMMEDIATES`].
    let mut builds: Vec<Built> = Vec::new();
    for imm in DEST_IMMEDIATES {
        let reg_bytes = match encoded(code, sweep, Shape::Reg, Role::Destination, imm) {
            Ok(b) => b,
            Err(why) => {
                v.skipped = Some(why);
                return v;
            }
        };
        let mut mem_bytes = Vec::new();
        for shape in DEST_MEM_SHAPES {
            match encoded(code, sweep, shape, Role::Destination, imm) {
                Ok(b) => mem_bytes.push((shape, b)),
                Err(why) => {
                    v.skipped = Some(why);
                    return v;
                }
            }
        }
        builds.push(Built {
            imm,
            reg_bytes,
            mem_bytes,
        });
    }

    let dual_kind = code.op_code().op_kinds()[0];
    let Some(slot) = dest_slot(dual_kind) else {
        v.skipped = Some(Skip::UnsupportedKind);
        return v;
    };
    let mut decoder = Decoder::with_ip(
        sweep.bitness(),
        &builds[0].mem_bytes[0].1,
        CODE_BASE,
        DecoderOptions::NONE,
    );
    let mem_inst = decoder.decode();
    let width = mem_inst.memory_size().size();
    if width == 0 || width > 32 {
        v.skipped = Some(Skip::UnsupportedKind);
        return v;
    }
    // Each memory spelling has its own extent, because the page-crossing one
    // names a different address.
    let extent_of = |shape: Shape| {
        let at = shape.operand_off() as usize;
        at..at + width
    };
    // A VEX/EVEX 128-bit destination zeroes the upper lane of a register and
    // has no upper lane at all in memory. Only asserted where the architecture
    // says it: a legacy SSE store (`MOVAPS xmm1, xmm2`) preserves YMM's high
    // half, and asserting it there would be a manufactured finding.
    let vex_zeroes_upper = slot == DestSlot::Vector
        && width <= 16
        && matches!(
            code.op_code().encoding(),
            iced_x86::EncodingKind::VEX | iced_x86::EncodingKind::EVEX
        );

    for iteration in 0..DRAWS {
        let d = draw(code, iteration);
        let Some(src) = source_bytes(dual_kind, &d) else {
            v.skipped = Some(Skip::UnsupportedKind);
            return v;
        };
        // The value is planted at *both* candidate offsets in every shape, so
        // the four still start byte-identical and the page-crossing spelling
        // reads the same value a read-modify-write would read anywhere else.
        let planted = [(OPERAND_OFF, &src[..width]), (CROSS_OFF, &src[..width])];
        let Built {
            imm,
            reg_bytes,
            mem_bytes,
        } = &builds[iteration % builds.len()];
        let imm = *imm;

        let a = run(reg_bytes, sweep, &d, &planted);
        // Counted here rather than on the `Ok` arm below, because a refusing
        // register destination is not a skip in this sweep the way it is in
        // [`compare`] — it costs a full comparison against every memory shape,
        // and a draw whose work was the refusal agreement is a draw spent.
        v.draws_run += 1;
        match &a.0 {
            Err(e) => {
                // The register shape refused. Every memory shape must refuse
                // identically — see the section header for why this is kept
                // rather than skipped.
                for (shape, bytes) in mem_bytes {
                    let how = shape.label(sweep);
                    let b = run(bytes, sweep, &d, &planted);
                    match &b.0 {
                        Ok(()) => v.failures.push(format!(
                            "draw {iteration} (imm {imm:#04x}): a register destination refused with \
                             `{e}` and {how} ran"
                        )),
                        Err(e2) if e2 != e => v.failures.push(format!(
                            "draw {iteration} (imm {imm:#04x}): a register destination refused with \
                             `{e}` and {how} refused with `{e2}`"
                        )),
                        Err(_) => {}
                    }
                }
                if !v.failures.is_empty() {
                    break;
                }
                continue;
            }
            Ok(()) => v.ran = true,
        }

        // Check 3, first half: the register shape must not have written the
        // operand's bytes — at either offset a memory shape could have named.
        for at in [OPERAND_OFF as usize, CROSS_OFF as usize] {
            if a.6[at..at + width] != src[..width] {
                v.failures.push(format!(
                    "draw {iteration} (imm {imm:#04x}): a register destination wrote the \
                     operand's memory as well — {:02x?} was planted at {at:#x} and \
                     {:02x?} is there after",
                    &src[..width],
                    &a.6[at..at + width]
                ));
            }
        }
        // Check 4, first half: the register shape's upper lane.
        if vex_zeroes_upper && a.2[1][1] != 0 {
            v.failures.push(format!(
                "draw {iteration} (imm {imm:#04x}): a VEX/EVEX 128-bit register destination left \
                 YMM1[255:128] = {:#034x} instead of zeroing it",
                a.2[1][1]
            ));
        }
        let want = dest_bytes(slot, &a, width);
        let drawn_reg = drawn_register_state(slot, &d);

        for (shape, bytes) in mem_bytes {
            let how = shape.label(sweep);
            let extent = extent_of(*shape);
            let b = run(bytes, sweep, &d, &planted);

            if let Err(e) = &b.0 {
                // An encoding that requires an aligned operand cannot be
                // reached by [`Shape::MemCrossing`] **at all**, and that is
                // arithmetic rather than a limitation: a page is 4096 bytes,
                // 4096 is a multiple of both 16 and 32, so an access aligned to
                // either can never straddle a page boundary. The crossing
                // spelling deliberately lands at `0x…fff`, so for `MOVAPS`,
                // `MOVDQA`, `MOVNT*` and their VEX/EVEX forms the memory shape
                // is *right* to refuse where the register shape ran.
                //
                // This is recognised by the refusal itself rather than by a
                // list of mnemonics, so an encoding that gains an alignment
                // requirement later lands here on its own instead of being
                // reported as a disagreement. It is counted, and the count is
                // floored below, so the bucket cannot quietly swallow a real
                // divergence.
                let alignment_refusal =
                    *shape == Shape::MemCrossing && e.to_string().contains("raises #GP(0)");
                if alignment_refusal {
                    v.crossing_needs_alignment += 1;
                    continue;
                }
                v.failures.push(format!(
                    "draw {iteration} (imm {imm:#04x}): a register destination ran and {how} refused: {e}"
                ));
                continue;
            }
            // Check 1: the answer, wherever it landed.
            let got = &b.6[extent.clone()];
            if got != want.as_slice() {
                v.failures.push(format!(
                    "draw {iteration} (imm {imm:#04x}): the answer is {:02x?} in the destination \
                     register and {:02x?} in the {width} destination bytes at {how}",
                    want, got
                ));
            }
            // Check 2: the extent. Everything outside the operand must match
            // the register shape's memory byte for byte.
            if let Some(at) = (0..SCRATCH_LEN).find(|i| !extent.contains(i) && a.6[*i] != b.6[*i]) {
                v.failures.push(format!(
                    "draw {iteration} (imm {imm:#04x}): {how} wrote outside the operand's {width} \
                     bytes — scratch byte {at:#x} (offset {:#x} from the operand) \
                     is {:#04x} with a register destination and {:#04x} with {how}",
                    at as i64 - shape.operand_off() as i64,
                    a.6[at],
                    b.6[at]
                ));
            }
            // Check 3's second half, and check 4's with it: the memory shape
            // must not touch the register the other shape wrote — neither its
            // low bits nor its upper lane.
            let after = dest_register_state(slot, &b);
            if after != drawn_reg {
                v.failures.push(format!(
                    "draw {iteration} (imm {imm:#04x}): {how} wrote the destination *register* too \
                     — it was drawn {drawn_reg:#034x?} and is {after:#034x?} after"
                ));
            }
            // Everything else: the whole state bar the destination register and
            // the operand's own bytes.
            for i in 0..16 {
                if slot == DestSlot::Gpr && i == 1 {
                    continue;
                }
                if a.1[i] != b.1[i] {
                    v.failures.push(format!(
                        "draw {iteration} (imm {imm:#04x}): GPR {i} is {:#018x} with a register \
                         destination and {:#018x} with {how}",
                        a.1[i], b.1[i]
                    ));
                }
            }
            for i in 0..32 {
                if slot == DestSlot::Vector && i == 1 {
                    continue;
                }
                if a.2[i] != b.2[i] {
                    v.failures.push(format!(
                        "draw {iteration} (imm {imm:#04x}): YMM{i} is {:#034x?} with a register \
                         destination and {:#034x?} with {how}",
                        a.2[i], b.2[i]
                    ));
                }
            }
            for i in 0..8 {
                if slot == DestSlot::Mask && i == 3 {
                    continue;
                }
                if a.3[i] != b.3[i] {
                    v.failures.push(format!(
                        "draw {iteration} (imm {imm:#04x}): K{i} is {:#x} with a register \
                         destination and {:#x} with {how}",
                        a.3[i], b.3[i]
                    ));
                }
            }
            if a.4 != b.4 {
                v.failures.push(format!(
                    "draw {iteration} (imm {imm:#04x}): RFLAGS is {:#x} with a register \
                     destination and {:#x} with {how} (differing bits {:#x})",
                    a.4,
                    b.4,
                    a.4 ^ b.4
                ));
            }
            if a.5 != b.5 {
                v.failures.push(format!(
                    "draw {iteration} (imm {imm:#04x}): MXCSR is {:#x} with a register \
                     destination and {:#x} with {how}",
                    a.5, b.5
                ));
            }
            for i in 0..8 {
                if slot == DestSlot::Mm && i == 1 {
                    continue;
                }
                if a.7.0[i] != b.7.0[i] {
                    v.failures.push(format!(
                        "draw {iteration} (imm {imm:#04x}): MM{i} is {:#x} with a register destination and {:#x} with {how}",
                        a.7.0[i], b.7.0[i]
                    ));
                }
            }
            if (a.7.1, a.7.2) != (b.7.1, b.7.2) {
                v.failures.push(format!(
                    "draw {iteration} (imm {imm:#04x}): the x87 tag word and TOP are {:#x}/{} with a register destination and {:#x}/{} with {how}",
                    a.7.1, a.7.2, b.7.1, b.7.2
                ));
            }
        }
        if !v.failures.is_empty() {
            break;
        }
    }
    v
}

/// Every claimed `Executes` encoding of one mode, swept in the destination
/// direction.
fn sweep_destinations(sweep_kind: Sweep) -> Vec<Verdict> {
    claimed_executing_codes(sweep_kind)
        .into_iter()
        .map(|c| compare_destination(c, sweep_kind))
        .collect()
}

/// The floor on rows whose destination shapes are compared **and executed**.
///
/// A floor rather than a pin, for [`COMPARED_FLOOR`]'s reason. It counts only
/// the rows where the register shape actually ran on at least one draw; rows
/// held solely by refusal agreement are reported beside it under their own
/// number and are deliberately *not* in this one, because a row that refuses in
/// all four shapes has had no answer compared.
///
/// **364 as this lands**, out of the 384 `CODE64` rows whose `r/m` slot is
/// operand 0 — the block the wave before this one measured and could not
/// reach. The remaining twenty are enumerated, not estimated: **12** are the
/// `BT`/`BTS`/`BTR`/`BTC` register-offset forms, which the SDM *requires* to
/// address different bytes in the two shapes
/// ([`DEST_SHAPE_DIFFERS_BY_DESIGN`]); **6** name an operand kind [`build`]
/// cannot express (`MOV r/m16, Sreg` at three widths and three MMX moves);
/// and **2** are `CALL r/m64` and `JMP r/m64`, which are held by refusal
/// agreement rather than by an answer, because a drawn branch target is
/// unmapped on every draw.
///
/// This is **not** hardware coverage of those 364 memory destinations, for the
/// same reason the source half is not: it is remu64 against remu64. See the
/// section header above for which rows most deserve a differential case.
/// **369 since task MMX**: the MMX stores (`MOVD`/`MOVQ` to `r/m`) are compared.
const DEST_COMPARED_FLOOR: usize = 369;

/// The same for `CODE32`, separate for [`COMPARED_FLOOR_32`]'s reason.
///
/// **284 as this lands**, out of 300: 8 `BT`-family rows (`rm64` has no 32-bit
/// encoding), 4 unexpressible (`MOV r/m16, Sreg` at two widths, two MMX moves),
/// and 4 held by refusal agreement (`CALL`/`JMP r/m` at both widths). **288
/// since task MMX**: the MMX stores are compared.
const DEST_COMPARED_FLOOR_32: usize = 288;

/// Drawn states the **destination** sweep actually compared, floored.
///
/// Measured on this host rather than multiplied out: see [`Verdict::draws_run`]
/// for why `rows x DRAWS` is a budget and this is the spend. Raise it in the
/// commit that earns it.
const DEST_DRAWS_COMPARED_FLOOR: usize = 5936;
/// The `Mode32` twin of [`DEST_DRAWS_COMPARED_FLOOR`].
const DEST_DRAWS_COMPARED_FLOOR_32: usize = 4672;

/// The ceiling on destination rows skipped for an operand kind [`build`] cannot
/// express — [`SKIPPED_KIND_CEILING`]'s counterpart for this half, and it may
/// only go **down**.
///
/// **3**, enumerated: `Mov_rm16_Sreg`, `Mov_r32m16_Sreg`, `Mov_r64m16_Sreg`,
/// which would need the segment file in the comparison. It was 6 until task
/// MMX, when [`build`] learned the `MM` kinds and `Movd_rm32_mm`,
/// `Movq_rm64_mm` and `Movq_mmm64_mm` moved to compared.
const DEST_SKIPPED_KIND_CEILING: usize = 3;

/// The same for `CODE32`: **2** — `Mov_rm16_Sreg`, `Mov_r32m16_Sreg`
/// (`Mov_r64m16_Sreg` has no 32-bit encoding). 4 until task MMX.
const DEST_SKIPPED_KIND_CEILING_32: usize = 2;

/// The register and the memory *destination* of every `CODE64` row whose `r/m`
/// slot is operand 0 must receive the same answer.
#[test]
fn both_destination_shapes_receive_the_same_answer() {
    assert_agrees(
        &sweep_destinations(Sweep::Bits64),
        Sweep::Bits64,
        Role::Destination,
    );
}

#[test]
fn both_destination_shapes_agree_in_mode32() {
    assert_agrees(
        &sweep_destinations(Sweep::Bits32),
        Sweep::Bits32,
        Role::Destination,
    );
}

/// Count the destination verdicts, print them, and hold them to their floor.
fn assert_destination_population(
    sweep_kind: Sweep,
    floor: usize,
    ceiling: usize,
    draws_floor: usize,
) {
    let verdicts = sweep_destinations(sweep_kind);
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut executed = 0usize;
    let mut refusal_only = 0usize;
    let mut draws_run = 0usize;
    for v in &verdicts {
        draws_run += v.draws_run;
        match v.skipped {
            None if v.ran => executed += 1,
            None => refusal_only += 1,
            Some(s) => *counts.entry(format!("{s:?}")).or_default() += 1,
        }
    }
    let claimed = verdicts.len();
    let unsupported = counts.get("UnsupportedKind").copied().unwrap_or(0);
    let tag = sweep_kind.tag();

    let mut report = format!(
        "\ndestination shape equivalence over {claimed} claimed {tag} \
         `Executes` rows:\n  compared and executed: {executed} (floor {floor})\n  \
         compared by refusal agreement only: {refusal_only}\n  \
         drawn states actually compared: {draws_run} (floor {draws_floor})\n"
    );
    for (why, n) in &counts {
        report.push_str(&format!("  skipped, {why}: {n}\n"));
    }
    eprintln!("{report}");
    if std::env::var_os("REMU64_DEST_DUMP").is_some() {
        for v in &verdicts {
            match v.skipped {
                Some(Skip::SingleShaped) | Some(Skip::DualSlotIsNotOperandZero) => {}
                Some(s) => eprintln!("DUMP {tag} {:?} skipped {s:?}", v.code),
                None if v.ran => eprintln!("DUMP {tag} {:?} executed", v.code),
                None => eprintln!("DUMP {tag} {:?} refusal-only", v.code),
            }
        }
    }

    assert!(
        executed >= floor,
        "{report}\nthe executed {tag} destination population fell to {executed}, \
         below the floor of {floor}."
    );
    assert!(
        unsupported <= ceiling,
        "{report}\n{unsupported} {tag} destination rows were skipped for an \
         operand kind this file cannot express, above the ceiling of {ceiling}."
    );
    // The same ratchet the source sweep carries, for the same reason and
    // against the same blind spot: `executed` counts rows, so it cannot tell
    // the same rows compared under fewer states from fewer rows compared.
    assert!(
        draws_run >= draws_floor,
        "{report}\nthe {tag} destination sweep compared only {draws_run} drawn \
         states, below the floor of {draws_floor}, while {executed} rows were \
         still executed (floor {floor}). The same rows were compared under \
         fewer states. DRAWS is the first thing to look at, and it was \
         measured to be invisible here at 8 of 16 before this floor existed; \
         a row leaving the loop early is the other, and that one moves a skip \
         count or a failure list too."
    );
    // Every row in this population builds in all five shapes, so a
    // `NoRoundTrip` here is the harness failing to construct an instruction,
    // not an encoding without a memory form. It is pinned at zero because it
    // has already happened once: `MemCrossing` was written with iced's
    // `displ_size` set to 4 in both modes, the 64-bit encoder answered
    // `Invalid memory_displ_size() value`, `encoded` turned that into
    // `NoRoundTrip`, and the whole 364-row `CODE64` population vanished into a
    // skip class while every test stayed green. A floor alone did not catch it
    // because the floor was still being written.
    let no_round_trip = counts.get("NoRoundTrip").copied().unwrap_or(0);
    assert_eq!(
        no_round_trip, 0,
        "{report}\n{no_round_trip} {tag} destination rows would not round-trip. \
         Every row in this population has a memory form by construction, so \
         this is the harness building an instruction it cannot encode — run \
         with REMU64_RT_DEBUG=1 to see which and why."
    );
}

#[test]
fn the_compared_destination_population_does_not_shrink() {
    assert_destination_population(
        Sweep::Bits64,
        DEST_COMPARED_FLOOR,
        DEST_SKIPPED_KIND_CEILING,
        DEST_DRAWS_COMPARED_FLOOR,
    );
}

#[test]
fn the_compared_destination_population_does_not_shrink_in_mode32() {
    assert_destination_population(
        Sweep::Bits32,
        DEST_COMPARED_FLOOR_32,
        DEST_SKIPPED_KIND_CEILING_32,
        DEST_DRAWS_COMPARED_FLOOR_32,
    );
}

/// The rows whose crossing spelling is unreachable **by arithmetic**, and the
/// count is a ratchet rather than a note.
///
/// A page is 4096 bytes; 4096 is a multiple of both 16 and 32; so an access
/// aligned to either can never straddle a page boundary. [`Shape::MemCrossing`]
/// deliberately lands at `0x...fff`, so for every encoding that requires an
/// aligned operand -- `MOVAPS`, `MOVAPD`, `MOVDQA`, `MOVNT*` and their VEX and
/// EVEX forms -- the memory shape is **right** to refuse where the register
/// shape ran.
///
/// It is recognised by the refusal itself and not by a list of mnemonics, so an
/// encoding that gains an alignment requirement later lands here on its own.
/// That is convenient and it is also the risk: a bucket keyed on an error
/// string could quietly grow to swallow a real divergence. Hence a floor **and**
/// a ceiling — the population is known and is not supposed to move without
/// somebody saying why.
///
/// Thirteen encodings at each bitness, times [`DRAWS`] draws times the four
/// immediates the destination sweep rotates.
#[test]
fn the_crossing_spelling_is_refused_only_where_alignment_makes_it_unreachable() {
    for (sweep, want_rows) in [(Sweep::Bits64, 13usize), (Sweep::Bits32, 13usize)] {
        let rows: Vec<_> = sweep_destinations(sweep)
            .into_iter()
            .filter(|v| v.crossing_needs_alignment > 0)
            .collect();
        assert_eq!(
            rows.len(),
            want_rows,
            "{}: {} encodings refuse the crossing spelling for alignment, not {want_rows}. If an encoding gained or lost an alignment requirement, say which and move this number; if it is something else refusing with a #GP(0), it does not belong here.
{}",
            sweep.tag(),
            rows.len(),
            rows.iter()
                .map(|v| format!("  {:?} x{}", v.code, v.crossing_needs_alignment))
                .collect::<Vec<_>>()
                .join("
"),
        );
        for v in &rows {
            assert!(
                v.failures.is_empty(),
                "{:?} refuses the crossing spelling for alignment *and* disagrees elsewhere",
                v.code
            );
        }
    }
}

/// Every destination exemption names a row the destination sweep would reach.
#[test]
fn the_destination_by_design_list_is_all_reachable() {
    let by_name: BTreeMap<String, Code> = Code::values().map(|c| (format!("{c:?}"), c)).collect();
    let claimed: BTreeSet<Code> = claimed_executing_codes(Sweep::Bits64).into_iter().collect();
    for (name, why) in DEST_SHAPE_DIFFERS_BY_DESIGN {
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
            encoded(
                code,
                Sweep::Bits64,
                Shape::Reg,
                Role::Destination,
                DEST_IMMEDIATES[0]
            )
            .is_ok()
                && encoded(
                    code,
                    Sweep::Bits64,
                    Shape::MemBase,
                    Role::Destination,
                    DEST_IMMEDIATES[0]
                )
                .is_ok(),
            "{name} is exempted but this file could not build both of its \
             shapes anyway, so the exemption is doing no work"
        );
    }
}

/// The two sweeps partition the dual-shaped surface and do not overlap.
///
/// The guard against the failure that would make the destination floor a lie:
/// if [`Role::Destination`] quietly built the instructions the source sweep
/// builds, the new numbers would be the old rows counted twice. Every claimed
/// row is required to be in exactly one of the two populations, or in neither
/// for the one reason both roles agree on.
#[test]
fn the_two_sweeps_partition_the_dual_shaped_surface() {
    for sweep_kind in [Sweep::Bits64, Sweep::Bits32] {
        let mut source_rows = 0usize;
        let mut destination_rows = 0usize;
        for code in claimed_executing_codes(sweep_kind) {
            let s = build(code, sweep_kind, Shape::Reg, Role::Source, IMM8);
            let d = build(code, sweep_kind, Shape::Reg, Role::Destination, IMM8);
            match (
                matches!(s, Err(Skip::DualSlotIsOperandZero)),
                matches!(d, Err(Skip::DualSlotIsNotOperandZero)),
            ) {
                (false, true) => source_rows += 1,
                (true, false) => destination_rows += 1,
                (true, true) => panic!("{code:?} is refused by both sweeps for the other's reason"),
                (false, false) => assert!(
                    matches!(s, Err(Skip::SingleShaped)) && matches!(d, Err(Skip::SingleShaped)),
                    "{code:?} is claimed by both sweeps"
                ),
            }
        }
        assert!(
            source_rows > 1000 && destination_rows > 100,
            "{}: the split is {source_rows} source rows and {destination_rows} \
             destination rows, which is not the shape of this surface",
            sweep_kind.tag()
        );
    }
}

/// The destination memory shapes really address memory, and the register shape
/// really does not.
///
/// [`every_compared_row_really_addresses_memory`]'s argument for the other
/// half: a destination sweep whose "memory" arms were secretly the register arm
/// would compare a register against itself and report every row green.
#[test]
fn every_compared_destination_row_really_addresses_memory() {
    for sweep_kind in [Sweep::Bits64, Sweep::Bits32] {
        let bits = sweep_kind.bitness();
        let mut checked = 0usize;
        for v in sweep_destinations(sweep_kind) {
            if v.skipped.is_some() {
                continue;
            }
            let reg = encoded(
                v.code,
                sweep_kind,
                Shape::Reg,
                Role::Destination,
                DEST_IMMEDIATES[0],
            )
            .expect("it was compared, so it builds");
            let mut seen: BTreeSet<Vec<u8>> = BTreeSet::new();
            seen.insert(reg.clone());
            for shape in DEST_MEM_SHAPES {
                let mem = encoded(
                    v.code,
                    sweep_kind,
                    shape,
                    Role::Destination,
                    DEST_IMMEDIATES[0],
                )
                .expect("it was compared, so it builds");
                assert!(
                    seen.insert(mem.clone()),
                    "{:?}: {} assembles to bytes another shape already used",
                    v.code,
                    shape.label(sweep_kind)
                );
                let mut decoder = Decoder::with_ip(bits, &mem, CODE_BASE, DecoderOptions::NONE);
                let inst = decoder.decode();
                assert_eq!(
                    inst.op_kind(0),
                    OpKind::Memory,
                    "{:?}: {}'s operand 0 is not memory",
                    v.code,
                    shape.label(sweep_kind)
                );
            }
            let mut decoder = Decoder::with_ip(bits, &reg, CODE_BASE, DecoderOptions::NONE);
            let inst = decoder.decode();
            assert!(
                !(0..inst.op_count()).any(|i| inst.op_kind(i) == OpKind::Memory),
                "{:?}: the register destination shape names a memory operand",
                v.code
            );
            checked += 1;
        }
        assert!(checked > 0);
    }
}
