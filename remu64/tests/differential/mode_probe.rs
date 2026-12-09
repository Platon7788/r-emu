//! The mode-equivalence probe: does remu64 execute *these bytes* the same way
//! in `EngineMode::Mode32` as it does in `EngineMode::Mode64`?
//!
//! # Why this exists
//!
//! `census.rs` partitions `isa_surface.expected`'s `Executes` rows into
//! covered / uncovered / exempt at each bitness. The `CODE64` gap list is
//! empty. The `CODE32` one is not, and taking its row count literally would be
//! a mistake: most of those rows reach a handler that is mode-independent and
//! whose `CODE64` twin is already hardware-verified by a case, so writing a
//! second case would draw different bytes to run identical code.
//!
//! X9's rule makes that argument **checkable**:
//!
//! > A `CODE32` `Executes` row is **twin-covered** when the *identical `Code`
//! > variant* is `Executes` at `CODE64` and is oracle-covered **as a case's own
//! > subject**, and remu64's execution of that encoding is demonstrated
//! > mode-independent by a **mode-equivalence probe**: the same bytes, run by
//! > remu64 at `Mode32` and at `Mode64` from identical CPU and memory state,
//! > produce identical resulting state.
//!
//! Two properties are what keep the classification from quietly meaning
//! "assumed", which is exactly what the deleted EVEX exemption meant and which
//! hid 500 rows and two engine bugs:
//!
//! * **The twin is named, and the name is the same string.** The census records
//!   the *bytes* of every case whose whole blob is one instruction
//!   ([`census::SOLO_MARKER`](crate::census)); those bytes are the twin. A row
//!   whose `CODE64` twin stops being a case's own subject has no bytes recorded
//!   and cannot be twin-covered on the next run — no table says otherwise,
//!   because there is no table.
//! * **Mode-independence is executed, never asserted.** This module runs the
//!   encoding twice and compares. It is a measurement of the handler, not a
//!   claim about it. The composition is what gives the row its strength: the
//!   `CODE64` twin is hardware-verified by its case, the probe shows `Mode32`
//!   does the same thing, so `Mode32` is verified transitively — and a handler
//!   that is wrong *only* in `Mode32` diverges here and the row falls back into
//!   the gap list the same run.
//!
//! # What "identical state" has to mean, given that the modes differ on purpose
//!
//! `EngineMode` is consulted in exactly three places in the engine: the
//! decoder's bitness, `Engine::stack_width`, and the address-size mask in
//! `Engine::effective_address`. The probe is built so that each of the three is
//! *exercised* rather than routed around.
//!
//! * **The decoder's bitness** is exercised by construction: the same bytes are
//!   decoded at 32 and at 64. If they do not decode to the same `Code` — the
//!   `Inc_r16`/`Dec_r16` case, where 64-bit mode reads the opcode as a REX
//!   prefix — the probe reports [`Verdict::NotSameEncoding`] and the row is not
//!   twin-covered.
//! * **`stack_width`** is exercised by seeding `RSP` into the mapped window in
//!   both engines, so a push that moved the pointer by four on one side and by
//!   eight on the other would show up in the memory comparison. **It does not,
//!   and that is a finding rather than an omission.** The X9 design note
//!   expected `stack_width` to eject ten sixteen-bit stack rows; measured, it
//!   ejects none of them, because an encoding whose `Code` is the same at both
//!   bitnesses and whose operand size is 16 moves the stack pointer by two in
//!   *both* modes — the four-versus-eight slot never enters into it. The rows
//!   where the slot does differ (`PUSH r32` against `PUSH r64`) are a
//!   *different* `Code` at the two bitnesses and are refused one check earlier.
//!   `the_sixteen_bit_stack_forms_do_not_diverge` below is what stops that
//!   measurement being re-asserted as its opposite.
//! * **The address-size mask** is exercised by [`Regime::Boundary`], and this is
//!   the part that needed thought — twice. Both modes mask nothing when every
//!   address is already below 4 GiB, so a probe run only at low addresses would
//!   *route around* the mask and then declare the address-size axis covered,
//!   which is the trap this item exists to avoid. But the obvious repair —
//!   putting a value above 4 GiB in the base register — is worse than useless:
//!   **no register holds such a value in real 32-bit mode**, so the probe would
//!   be judging the engine on a state the mode cannot reach, and every memory
//!   encoding would "diverge" for a reason that is not a defect. The first
//!   version did exactly that and reported `PUSH word [rax]` as mode-dependent.
//!
//!   What the mask is actually for is the case the engine's own comment names:
//!   a 32-bit `[esp + edx*1 + disp32]` whose *sum* crosses `0xFFFFFFFF` while
//!   every register in it stays below it. So `Boundary` keeps every register
//!   inside 32 bits and steers **the sum** to `LOW + 2^32`. The two operand
//!   windows are cross-seeded — what `Mode32` finds at `LOW` is what `Mode64`
//!   finds at `LOW + 2^32` — so correct masking agrees and deleting the mask
//!   makes `Mode32` read and write the other window.
//!
//!   Steering the sum needs an index register at least four bytes wide, and
//!   **measured, not one `CODE64` case's blob has one**: the rosters address
//!   memory as `[rsp+disp]` or `[rcx]`. So restricted to the cases' own bytes
//!   this regime reaches *zero* rows, and the axis would be exactly what X9 was
//!   written to prevent — a true statement standing in for a measurement.
//!   [`boundary_bytes`] therefore re-encodes the same `Code` with an index
//!   added, which is the one place the probe runs bytes no case ran; the
//!   argument for that, and what it costs, is on that function. `census.rs`
//!   reports how many rows the regime reaches under its own floor, so it cannot
//!   quietly go back to reaching none.
//!
//! # What it deliberately does not claim
//!
//! A verdict of [`Verdict::Equivalent`] says remu64 does the same thing in both
//! modes *for these bytes at these inputs*. It says nothing about whether the
//! thing it does is right — that is the `CODE64` case's job, against silicon —
//! and nothing about hardware that might itself differ between the modes while
//! remu64 is uniform. That residual set is precisely the rows the rule excludes
//! structurally: no twin, a scaffolding-only twin, a different encoding, or a
//! measured divergence. The exclusions are generated here, not listed anywhere.

#![cfg(test)]

use iced_x86::Register as IcedReg;
use iced_x86::{Code, Decoder, DecoderOptions, Encoder, FlowControl, Instruction, OpKind};
use remu64::memory::MemoryTrait as _;
use remu64::{Engine, EngineMode, OwnedMemory, Permission, Register};

use crate::state::{GPR_REGS, MXCSR_DEFAULT, Rng};

/// Where the probe writes the bytes under test. Low, page-aligned, and far
/// from both data windows.
const CODE_BASE: u64 = 0x0002_0000;

/// The low operand window: where a correctly masked `Mode32` effective address
/// lands in [`Regime::Boundary`], and where the operand sits in
/// [`Regime::InRange`].
const LOW_BASE: u64 = 0x0010_0000;

/// The high operand window, exactly 4 GiB above the low one. That offset is the
/// whole mechanism of [`Regime::Boundary`]: an effective address whose sum
/// crosses `0xFFFFFFFF` lands here when it is *not* masked and at the same
/// offset in the low window when it is.
const HIGH_BASE: u64 = LOW_BASE + (1u64 << 32);

/// The window every *implicit* pointer lives in — `RSP`, `RBP`, and the string
/// and `XLAT` registers — held apart from the operand windows and never
/// aliased.
///
/// Separating it is not tidiness, it is what makes [`Regime::Boundary`]'s
/// aliased comparison mean anything: `PUSH word [rax]` reads through the
/// operand pointer and writes through the stack pointer, and comparing both
/// halves the same way round reported that instruction as mode-dependent when
/// the only thing that differed was which window the probe was looking at.
const MISC_BASE: u64 = 0x0030_0000;

/// Size of each window. Small on purpose — the probe builds two engines per
/// draw and a large window is a memset the whole census pays for — but large
/// enough that a 64-byte operand aimed at [`CENTRE`] cannot reach the edge.
const WINDOW: u64 = 0x4000;

/// Offset within a window that a memory operand is aimed at.
const CENTRE: u64 = 0x2000;

/// Offset within [`MISC_BASE`] that `RSP` starts at, with room below it for a
/// `PUSHA`'s worth of pushes and above it for a `POPA`'s worth of pops.
const STACK_OFF: u64 = 0x2000;

/// The effective address [`Regime::Boundary`] steers the operand to. Above
/// 4 GiB by construction, so masking it is the only thing that can bring it
/// back to `LOW_BASE + CENTRE`.
const BOUNDARY_TARGET: u64 = HIGH_BASE + CENTRE;

/// Draws per regime. The probe is asking whether two runs of the same engine
/// agree, not how well an instruction is covered, so a handful of independent
/// input states is the whole budget it needs — and the census pays for this
/// count times every gap row.
const DRAWS: usize = 3;

/// Step ceiling. The probe only ever runs straight-line single instructions
/// (see [`Verdict::NotStraightLine`]), so anything above one means the engine
/// did not stop where it was told to.
const MAX_STEPS: usize = 4;

/// What the probe found. Everything but [`Verdict::Equivalent`] leaves the row
/// in the gap list, and the census counts each reason separately so the residue
/// is a breakdown it generated rather than a list somebody wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Every regime, every draw: identical state. The row is twin-covered.
    Equivalent,
    /// The bytes do not decode to one complete instruction of the same `Code`
    /// at both bitnesses, so they are not the same encoding in the two modes
    /// and there is nothing for the rule to compose. `Inc_r16` lives here.
    NotSameEncoding,
    /// The bytes decode to the same `Code` but name a different address in the
    /// two modes — a `RIP`-relative operand at 64 bits is an absolute `[disp32]`
    /// at 32 — so no seeding can put the two engines in the same state.
    AddressingDiffers,
    /// The operand is addressed through a vector index (VSIB — a gather or a
    /// scatter) that the probe could not aim at a window. Counted rather than
    /// guessed at.
    ///
    /// Not the same thing as "the probe cannot do gathers": it can, by zeroing
    /// the index register so every element addresses the base. This verdict is
    /// what is left when even that is out of reach.
    VectorIndex,
    /// Not a straight-line instruction. The probe stops at one past the blob,
    /// which is not where a taken branch goes.
    NotStraightLine,
    /// Both engines refused the instruction, so nothing was compared. Counted,
    /// never treated as agreement: two engines that both did nothing have not
    /// demonstrated they do the same thing.
    Inconclusive(String),
    /// The probe ran and the two modes disagree. This row genuinely differs and
    /// needs a `Mode32` case of its own.
    Diverged(String),
}

impl Verdict {
    /// The short label the census tallies and prints beside a residue row.
    pub(crate) fn label(&self) -> &'static str {
        match self {
            Verdict::Equivalent => "twin-covered",
            Verdict::NotSameEncoding => "not-the-same-encoding",
            Verdict::AddressingDiffers => "addressing-differs",
            Verdict::VectorIndex => "vector-index",
            Verdict::NotStraightLine => "not-straight-line",
            Verdict::Inconclusive(_) => "probe-inconclusive",
            Verdict::Diverged(_) => "probe-rejected",
        }
    }

    /// The detail, for the generated gap list. Empty when the label says it all.
    pub(crate) fn detail(&self) -> &str {
        match self {
            Verdict::Inconclusive(why) | Verdict::Diverged(why) => why,
            _ => "",
        }
    }
}

/// The two input regimes, both of which must agree before a row is
/// twin-covered.
///
/// They are separate because they measure different things and one cannot
/// measure the other's subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Regime {
    /// Every address below 4 GiB and identical in the two modes, so the
    /// address-size mask is inert and what is being measured is the handler.
    /// `stack_width` is measured here too — it is not an address computation,
    /// so nothing about this regime hides it.
    InRange,
    /// Every *register* still below 4 GiB — the only values 32-bit mode can
    /// hold — but the operand's `base + index*scale + disp` steered so the
    /// **sum** lands at [`BOUNDARY_TARGET`], above 4 GiB. Masking is then the
    /// only thing between the two modes' effective addresses, and the operand
    /// windows are cross-seeded so that correct masking agrees.
    ///
    /// Skipped, with the row still eligible on [`Regime::InRange`] alone, when
    /// the encoding cannot reach such a sum: without an index register at least
    /// four bytes wide there is no way to add 4 GiB to a 32-bit base, so the
    /// wrap is unreachable in the mode and there is nothing to probe. The
    /// census counts how many rows that is.
    Boundary,
}

/// The pointer registers a regime seeds, and where.
///
/// `base` and `index` are the explicit memory operand's, with values solved so
/// that the effective address lands where the regime wants it — the probe does
/// not choose the encoding, so the displacement and scale are given and only
/// the register values are free. `implicit` are the string and `MASKMOVDQU`
/// pointers, which iced reports as operand *kinds* rather than as a base
/// register; they always point into [`MISC_BASE`], because their address size
/// cannot be steered across the 4 GiB boundary either.
struct Pointers {
    base: Option<(Register, u64)>,
    index: Option<(Register, u64)>,
    implicit: Vec<(Register, u64)>,
    /// A VSIB index register to zero, so that every element of a gather
    /// addresses the base and the operand stays inside the window. Zeroing it
    /// is not a way of avoiding the gather — the gather still runs, on both
    /// engines, from identical state — it is the only value that keeps a
    /// drawn 256-bit index from scattering the accesses across the address
    /// space.
    vector_index: Option<usize>,
}

/// The 64-bit register an iced register name belongs to, or `None` for anything
/// that is not a general-purpose register (`XMM3`, `K1`, `RIP`, `None`).
///
/// Needed because the same ModRM byte reports `RAX` when decoded at 64 bits and
/// `EAX` at 32, and the probe has to see those as one register to seed it.
fn gpr_of(reg: IcedReg) -> Option<Register> {
    let full = reg.full_register();
    Some(match full {
        IcedReg::RAX => Register::RAX,
        IcedReg::RBX => Register::RBX,
        IcedReg::RCX => Register::RCX,
        IcedReg::RDX => Register::RDX,
        IcedReg::RSI => Register::RSI,
        IcedReg::RDI => Register::RDI,
        IcedReg::RBP => Register::RBP,
        IcedReg::RSP => Register::RSP,
        IcedReg::R8 => Register::R8,
        IcedReg::R9 => Register::R9,
        IcedReg::R10 => Register::R10,
        IcedReg::R11 => Register::R11,
        IcedReg::R12 => Register::R12,
        IcedReg::R13 => Register::R13,
        IcedReg::R14 => Register::R14,
        IcedReg::R15 => Register::R15,
        _ => return None,
    })
}

/// The `ymm_regs` slot of a VSIB index register, if the operand uses one.
///
/// `XMM0`..`ZMM31` map onto the same file, so one index does for all three
/// widths, and the whole 512 bits are zeroed — a `vm32y` index whose upper
/// half was left drawn would scatter half the gather's elements out of the
/// window.
fn vector_index_slot(inst: &Instruction) -> Option<usize> {
    let index = inst.memory_index();
    if index == IcedReg::None || gpr_of(index).is_some() {
        return None;
    }
    index
        .is_vector_register()
        .then(|| index.number())
        .filter(|n| *n < 32)
}

/// The decoder bitness an `EngineMode` runs at — the engine's own mapping,
/// restated here because the probe has to decode the bytes before it hands them
/// to an engine.
fn bitness_of(mode: EngineMode) -> u32 {
    match mode {
        EngineMode::Mode16 => 16,
        EngineMode::Mode32 => 32,
        EngineMode::Mode64 => 64,
    }
}

/// Decode `bytes` as exactly one complete instruction at `bitness`.
fn decode_one(bytes: &[u8], bitness: u32) -> Option<Instruction> {
    let mut decoder = Decoder::with_ip(bitness, bytes, CODE_BASE, DecoderOptions::NONE);
    if !decoder.can_decode() {
        return None;
    }
    let inst = decoder.decode();
    if inst.code() == Code::INVALID || inst.len() != bytes.len() {
        return None;
    }
    Some(inst)
}

/// The index of the first explicit `OpKind::Memory` operand, if any.
fn memory_operand(inst: &Instruction) -> Option<u32> {
    (0..inst.op_count()).find(|&i| inst.op_kind(i) == OpKind::Memory)
}

/// Whether any operand is one of the implicit string / `MASKMOVDQU` pointers,
/// and which register file entry it names. iced reports these as operand kinds
/// (`MemorySegRSI`, `MemoryESRDI`, …) whose width follows the bitness, which is
/// exactly the mode dependence [`Regime::Boundary`] wants to aim at.
fn implicit_pointers(inst: &Instruction) -> Vec<Register> {
    let mut out = Vec::new();
    for i in 0..inst.op_count() {
        match inst.op_kind(i) {
            OpKind::MemorySegSI | OpKind::MemorySegESI | OpKind::MemorySegRSI => {
                out.push(Register::RSI)
            }
            OpKind::MemorySegDI
            | OpKind::MemorySegEDI
            | OpKind::MemorySegRDI
            | OpKind::MemoryESDI
            | OpKind::MemoryESEDI
            | OpKind::MemoryESRDI => out.push(Register::RDI),
            _ => {}
        }
    }
    out.sort_by_key(|r| format!("{r:?}"));
    out.dedup();
    out
}

/// Do the two decodes name the same address computation?
///
/// Compared on the *64-bit register* each operand register belongs to, on the
/// scale, and on the displacement's low 32 bits — because `[rax]` at 64 bits
/// and `[eax]` at 32 are the same ModRM byte naming the same register file
/// entry, and a `disp8` of `-8` is `0xFFFF_FFFF_FFFF_FFF8` at one bitness and
/// `0xFFFF_FFF8` at the other. `RIP`-relativeness is compared as itself: a
/// 64-bit `[rip+d]` is a 32-bit `[d]`, which is a different address and no
/// seeding can reconcile it.
fn addressing_matches(a: &Instruction, b: &Instruction) -> bool {
    let (Some(ia), Some(ib)) = (memory_operand(a), memory_operand(b)) else {
        return memory_operand(a).is_none() && memory_operand(b).is_none();
    };
    if ia != ib {
        return false;
    }
    a.is_ip_rel_memory_operand() == b.is_ip_rel_memory_operand()
        && !a.is_ip_rel_memory_operand()
        && gpr_of(a.memory_base()) == gpr_of(b.memory_base())
        && (a.memory_base() == IcedReg::None) == (b.memory_base() == IcedReg::None)
        && gpr_of(a.memory_index()) == gpr_of(b.memory_index())
        && vector_index_slot(a) == vector_index_slot(b)
        && (a.memory_index() == IcedReg::None) == (b.memory_index() == IcedReg::None)
        && a.memory_index_scale() == b.memory_index_scale()
        && a.memory_displacement64() as u32 == b.memory_displacement64() as u32
        && a.memory_segment() == b.memory_segment()
}

/// Where each pointer register has to point for the effective address to land
/// at `window + CENTRE`.
///
/// The base value is solved rather than assumed, because the probe does not
/// choose the encoding: the bytes come from whatever the `CODE64` case ran, so
/// the displacement and the scale are given and only the register values are
/// free. When the index register *is* the base register (`[eax+eax*2]`), the
/// single free value is divided out instead; the effective address then misses
/// the centre by less than the scale, which the window has room for.
fn pointers_for(inst: &Instruction, regime: Regime) -> Option<Pointers> {
    let target = match regime {
        Regime::InRange => LOW_BASE + CENTRE,
        Regime::Boundary => BOUNDARY_TARGET,
    };
    let mut out = Pointers {
        base: None,
        index: None,
        implicit: Vec::new(),
        vector_index: vector_index_slot(inst),
    };
    if memory_operand(inst).is_some() {
        let disp = inst.memory_displacement64();
        let scale = inst.memory_index_scale() as u64;
        let base = gpr_of(inst.memory_base()).filter(|_| inst.memory_base() != IcedReg::None);
        // A VSIB index is zeroed rather than aimed, so as far as the address
        // arithmetic below is concerned it contributes nothing.
        let index = gpr_of(inst.memory_index()).filter(|_| inst.memory_index() != IcedReg::None);
        // How wide the register file entry the *engine* will read is. iced
        // reports `AL` as the index of an `XLAT` and `EAX`/`RAX` as the index
        // of an ordinary SIB, and a byte-wide index cannot carry the value
        // `Boundary` needs.
        let index_bytes = inst.memory_index().size();
        let want = target.wrapping_sub(disp);
        match (base, index) {
            (Some(b), Some(i)) if b == i => {
                // One free value, used twice. The truncation leaves the
                // effective address short of the target by less than the
                // scale, which the window has room for.
                let value = want / (1 + scale);
                if regime == Regime::Boundary && (value >> 32 != 0 || index_bytes < 4) {
                    return None;
                }
                out.base = Some((b, value));
            }
            (Some(b), Some(i)) => {
                // `InRange` holds the index small so a scale cannot throw the
                // address out of the window. `Boundary` does the opposite: the
                // index is what carries the sum past 4 GiB while both registers
                // stay inside 32 bits, which is the only way 32-bit mode can
                // reach the wrap at all.
                let (base_value, index_value) = match regime {
                    Regime::InRange => {
                        let index_value = 0x10u64;
                        (
                            want.wrapping_sub(index_value.wrapping_mul(scale)),
                            index_value,
                        )
                    }
                    Regime::Boundary => {
                        if index_bytes < 4 {
                            return None;
                        }
                        // Split the sum so that neither half needs a 33rd bit.
                        let base_value = 0x4000_0000u64;
                        let index_value = want.wrapping_sub(base_value) / scale.max(1);
                        if index_value >> 32 != 0 {
                            return None;
                        }
                        (base_value, index_value)
                    }
                };
                out.index = Some((i, index_value));
                out.base = Some((b, base_value));
            }
            (Some(b), None) => {
                // No index: the only way past 4 GiB is a displacement bigger
                // than the target, and the encoding's displacement is given.
                if regime == Regime::Boundary && want >> 32 != 0 {
                    return None;
                }
                out.base = Some((b, want));
            }
            (None, Some(i)) => {
                if regime == Regime::Boundary
                    && (index_bytes < 4 || (want / scale.max(1)) >> 32 != 0)
                {
                    return None;
                }
                out.index = Some((i, want / scale.max(1)));
            }
            // A pure-displacement operand names the same absolute address in
            // both modes and no register can move it.
            (None, None) => {
                if regime == Regime::Boundary {
                    return None;
                }
            }
        }
    }
    // Implicit pointers never move between regimes: their address size cannot
    // be steered across the boundary either, and holding them in the unaliased
    // window is what lets an instruction read through the operand pointer and
    // write through the stack in the same run.
    for (n, reg) in implicit_pointers(inst).into_iter().enumerate() {
        out.implicit
            .push((reg, MISC_BASE + CENTRE + 0x400 * n as u64));
    }
    if regime == Regime::Boundary && out.base.is_none() && out.index.is_none() {
        return None;
    }
    Some(out)
}

/// One engine's whole architectural answer, as a string.
///
/// Debug-formatted rather than field-compared so that a field added to
/// `CpuState` joins the comparison by existing, which is the same argument
/// `census.rs` makes for taking its record from the bytes rather than from a
/// registry. `rip` is excluded because it is checked separately against the end
/// address, and `segments` because the probe seeds neither engine's.
fn digest(engine: &Engine<OwnedMemory>) -> String {
    let cpu = &engine.cpu;
    format!(
        "{:?}|{:?}|{:?}|{:08x}|{:?}|{:?}",
        cpu.regs, cpu.ymm_regs, cpu.k_regs, cpu.mxcsr, cpu.rflags, cpu.fpu
    )
}

/// Build one engine with the probe's two windows mapped and seeded.
///
/// `low` and `high` are the window contents *as this engine will address them*.
/// In [`Regime::Boundary`] the caller hands the two engines swapped blocks,
/// which is the aliasing the whole regime rests on.
fn engine_for(
    mode: EngineMode,
    insn: &[u8],
    low: &[u8],
    high: &[u8],
    misc: &[u8],
) -> remu64::Result<Engine<OwnedMemory>> {
    let mut engine: Engine<OwnedMemory> = Engine::new(mode);
    engine.memory.map(CODE_BASE, 0x1000, Permission::ALL)?;
    for (base, block) in [(LOW_BASE, low), (HIGH_BASE, high), (MISC_BASE, misc)] {
        engine
            .memory
            .map(base, WINDOW as usize, Permission::READ | Permission::WRITE)?;
        engine.memory.write(base, block)?;
    }
    engine.memory.write(CODE_BASE, insn)?;
    Ok(engine)
}

/// Seed the sixteen GPRs, the sixteen YMMs, RFLAGS and MXCSR — identically in
/// both engines — and then put the pointer registers where `regime` wants them.
fn seed(engine: &mut Engine<OwnedMemory>, rng_seed: u64, pointers: &Pointers) {
    let mut rng = Rng::new(rng_seed);
    for reg in GPR_REGS {
        engine.reg_write(reg, rng.next_u64());
    }
    for i in 0..16u32 {
        let lo = ((rng.next_u64() as u128) << 64) | rng.next_u64() as u128;
        let hi = ((rng.next_u64() as u128) << 64) | rng.next_u64() as u128;
        engine.cpu.ymm_regs[i as usize] = [lo, hi];
    }
    for k in engine.cpu.k_regs.iter_mut() {
        *k = rng.next_u64();
    }
    // The x87 file, drawn after everything above so no earlier draw moves:
    // eight `MM` values, a TOP that is not 0 and a mix of empty and in-use
    // tags, so an MMX instruction reads real operands and its transition
    // (TOP 0, tags from the contents) changes what the digest holds.
    for i in 0..8u8 {
        engine.cpu.fpu.mm_write(i, rng.next_u64());
    }
    engine.cpu.fpu.top = 5;
    engine.cpu.fpu.tag_word = 0xC3F0;
    // Every implicit pointer this instruction does not use still has to be
    // somewhere legal, because a random 64-bit value in RSP turns every stack
    // encoding into a memory fault on both sides — which the probe would have
    // to report as inconclusive rather than as the `stack_width` divergence it
    // is there to find.
    engine.reg_write(Register::RSP, MISC_BASE + STACK_OFF);
    engine.reg_write(Register::RBP, MISC_BASE + STACK_OFF);
    engine.reg_write(Register::RSI, MISC_BASE + CENTRE + 0x400);
    engine.reg_write(Register::RDI, MISC_BASE + CENTRE + 0x800);
    engine.reg_write(Register::RBX, MISC_BASE + CENTRE);
    for (reg, value) in &pointers.implicit {
        engine.reg_write(*reg, *value);
    }
    if let Some((reg, value)) = pointers.index {
        engine.reg_write(reg, value);
    }
    if let Some((reg, value)) = pointers.base {
        engine.reg_write(reg, value);
    }
    if let Some(slot) = pointers.vector_index {
        engine.cpu.ymm_regs[slot] = [0, 0];
    }
    engine.reg_write(Register::RFLAGS, 0x202);
    engine.cpu.mxcsr = MXCSR_DEFAULT;
}

/// Run `bytes` at both modes from identical state and say whether remu64 did
/// the same thing.
///
/// `bytes` are the exact bytes a `CODE64` case handed both engines — see
/// `census.rs`'s bytes marker — so a passing verdict composes with that case's
/// hardware comparison rather than standing on its own. The one exception is
/// [`Regime::Boundary`], which may run a re-encoding of the same `Code`; see
/// [`boundary_bytes`] for why that is necessary and what it does not weaken.
pub(crate) fn probe(bytes: &[u8]) -> Verdict {
    probe_modes(bytes, EngineMode::Mode32, EngineMode::Mode64)
}

/// The bytes [`Regime::Boundary`] runs, which are **not always the case's own**
/// — and this is the one place in the probe where they are not, so here is the
/// whole argument for it.
///
/// The wrap the address-size mask exists for needs `base + index*scale` to
/// cross 4 GiB while both registers stay inside 32 bits. Measured on this tree,
/// **not one `CODE64` case's blob has a scaled-index memory operand**: the
/// rosters address memory as `[rsp+disp]` or `[rcx]`, because that is all their
/// subjects need. So a `Boundary` regime restricted to the case's own bytes
/// reaches zero rows, and the address-size axis would be exactly what X9 was
/// written to prevent — a true statement ("the mask is one implementation")
/// standing in for a measurement nobody took.
///
/// So for an encoding whose operand has a base register and no usable index,
/// this re-encodes the *same `Code`* with an index register added at scale 1
/// and probes that. What that costs and what it does not:
///
/// * It does **not** weaken the semantic half of the rule. The `InRange`
///   regime, which is what compares the handler's arithmetic, still runs the
///   case's own hardware-verified bytes. `Boundary` compares one thing only —
///   whether the two modes compute the same effective address — and for that
///   question the index register is the subject, not a contaminant.
/// * It does mean a row can be ejected on bytes no case ran. That is the right
///   direction to be wrong in: ejecting puts the row back in the residue where
///   somebody writes it a Mode32 case, and the alternative is a rule that says
///   nothing about the mask at all.
///
/// Returns `None` when no variant is legal: a pure-displacement operand (no
/// register can move it), a `RIP`-relative one, a VSIB index, a byte-wide index
/// like `XLAT`'s `AL`, or a re-encoding that does not decode back to the same
/// `Code` and the same addressing at both bitnesses.
fn boundary_bytes(bytes: &[u8], at64: &Instruction) -> Option<(Vec<u8>, Instruction)> {
    memory_operand(at64)?;
    if at64.is_ip_rel_memory_operand() {
        return None;
    }
    let base = at64.memory_base();
    gpr_of(base)?;
    // An instruction that also uses `RSP` implicitly cannot have its operand
    // aimed through `RSP`: moving the base four gigabytes moves the stack with
    // it, and the push lands somewhere nothing is mapped. Measured, not
    // guessed — `PUSH word [rsp+0x40]` was the row that produced
    // `both refused: UnmappedMemory { address: 0x3ffffffe }` and taught this
    // check its shape.
    if at64.stack_pointer_increment() != 0 && base.full_register() == IcedReg::RSP {
        return None;
    }

    let existing = at64.memory_index();
    if existing != IcedReg::None {
        // The case's own bytes already carry an index. Use them if it can hold
        // the value the regime needs, and give up rather than rewriting an
        // encoding whose index is a vector or a byte.
        return (gpr_of(existing).is_some() && existing.size() >= 4)
            .then(|| (bytes.to_vec(), *at64));
    }

    let mut inst = *at64;
    // Any low register that is not the base. It is only ever *read* as an index
    // — both engines are seeded with the same value for it — so which one it is
    // does not change what the instruction computes.
    let index = [
        IcedReg::RDI,
        IcedReg::RSI,
        IcedReg::RBP,
        IcedReg::RDX,
        IcedReg::RCX,
        IcedReg::RBX,
        IcedReg::RAX,
    ]
    .into_iter()
    .find(|r| *r != base.full_register())?;
    inst.set_memory_index(index);
    inst.set_memory_index_scale(1);

    let mut encoder = Encoder::new(64);
    encoder.encode(&inst, CODE_BASE).ok()?;
    let out = encoder.take_buffer();
    let (at_64, at_32) = (decode_one(&out, 64)?, decode_one(&out, 32)?);
    (at_64.code() == at64.code()
        && at_32.code() == at64.code()
        && at_64.memory_index() != IcedReg::None
        && addressing_matches(&at_64, &at_32))
    .then_some((out, at_64))
}

/// Whether [`probe`] can run its [`Regime::Boundary`] on these bytes — that is,
/// whether the address-size mask was *exercised* for this encoding rather than
/// merely not contradicted.
///
/// Reported by the census as its own number, because "the probe passed" and
/// "the probe reached the mask" are different claims and a reader is entitled
/// to both. Most encodings cannot reach it: without an index register at least
/// four bytes wide there is no way for a 32-bit base and a small displacement
/// to sum past 4 GiB, so for those rows the mask has nothing to do and the
/// probe's silence about it is honest rather than convenient.
pub(crate) fn reaches_the_boundary(bytes: &[u8]) -> bool {
    decode_one(bytes, 64)
        .filter(|at64| at64.flow_control() == FlowControl::Next)
        .and_then(|at64| boundary_bytes(bytes, &at64).map(|(_, at)| at))
        .and_then(|at| pointers_for(&at, Regime::Boundary))
        .is_some()
}

/// [`probe`] with the pair of modes as an argument.
///
/// The seam exists for one reason and it is not generality: nothing but the
/// unit test below ever passes anything other than `(Mode32, Mode64)`. Without
/// it, no test in this directory exercises the part of the probe that compares
/// two *executions* — the four tests above all stop at a pre-check — and a
/// probe rewritten to answer `Equivalent` unconditionally would raise every
/// count in `census.rs` with nothing red. `a_mode_dependent_execution_is_caught`
/// runs a pair of modes that genuinely differ and requires the comparison to
/// say so, which is the guard the floors cannot be.
fn probe_modes(bytes: &[u8], mode_a: EngineMode, mode_b: EngineMode) -> Verdict {
    let bits_a = bitness_of(mode_a);
    let (Some(at64), Some(at32)) = (decode_one(bytes, 64), decode_one(bytes, bits_a)) else {
        return Verdict::NotSameEncoding;
    };
    if at64.code() != at32.code() {
        return Verdict::NotSameEncoding;
    }
    if at64.flow_control() != FlowControl::Next || at32.flow_control() != FlowControl::Next {
        return Verdict::NotStraightLine;
    }
    if !addressing_matches(&at64, &at32) {
        return Verdict::AddressingDiffers;
    }

    // A gather's index is a vector register. The probe aims it by zeroing it,
    // which `pointers_for` arranges; what it cannot do is aim an index that is
    // neither a GPR nor a vector register, and that is named rather than left
    // to fail later as "both engines refused".
    if memory_operand(&at64).is_some()
        && at64.memory_index() != IcedReg::None
        && gpr_of(at64.memory_index()).is_none()
        && vector_index_slot(&at64).is_none()
    {
        return Verdict::VectorIndex;
    }

    for regime in [Regime::InRange, Regime::Boundary] {
        // `InRange` runs the case's own bytes. `Boundary` runs the same `Code`
        // with an index register that can carry the sum past 4 GiB, which for
        // most encodings means re-encoding — see `boundary_bytes` for why, and
        // for what that does and does not cost.
        let (bytes, at64) = match regime {
            Regime::InRange => (bytes.to_vec(), at64),
            Regime::Boundary => match boundary_bytes(bytes, &at64) {
                Some(pair) => pair,
                None => continue,
            },
        };
        let bytes = bytes.as_slice();
        // `None` means the wrap this regime is about is unreachable for this
        // encoding — see `pointers_for`. The row stays eligible on `InRange`
        // alone; what it does not do is silently claim `Boundary` ran.
        let Some(pointers) = pointers_for(&at64, regime) else {
            continue;
        };
        for draw in 0..DRAWS {
            let seed_value = bytes
                .iter()
                .fold(0x9E37_79B9_7F4A_7C15u64, |acc, b| {
                    acc.rotate_left(7) ^ (*b as u64).wrapping_mul(0x100_0000_01B3)
                })
                .wrapping_add(draw as u64)
                .wrapping_add(if regime == Regime::Boundary {
                    1 << 40
                } else {
                    0
                });

            let mut rng = Rng::new(seed_value ^ 0xA5A5_5A5A_C3C3_3C3C);
            let block_a: Vec<u8> = (0..WINDOW).map(|_| rng.next_u64() as u8).collect();
            let block_b: Vec<u8> = (0..WINDOW).map(|_| rng.next_u64() as u8).collect();
            let block_m: Vec<u8> = (0..WINDOW).map(|_| rng.next_u64() as u8).collect();

            // The aliasing. In `InRange` both engines address the same window
            // and hold the same bytes in it. In `Boundary` the masked Mode32
            // address lands in the low window where the unmasked Mode64 one
            // lands in the high, so Mode32's low window is given what Mode64's
            // high window holds — and the comparison below reads them back the
            // same way round. The misc window is never aliased.
            let (lo32, hi32, lo64, hi64) = match regime {
                Regime::InRange => (&block_a, &block_b, &block_a, &block_b),
                Regime::Boundary => (&block_a, &block_b, &block_b, &block_a),
            };

            let mut e32 = match engine_for(mode_a, bytes, lo32, hi32, &block_m) {
                Ok(e) => e,
                Err(e) => return Verdict::Inconclusive(format!("{mode_a:?} setup: {e:?}")),
            };
            let mut e64 = match engine_for(mode_b, bytes, lo64, hi64, &block_m) {
                Ok(e) => e,
                Err(e) => return Verdict::Inconclusive(format!("{mode_b:?} setup: {e:?}")),
            };
            seed(&mut e32, seed_value, &pointers);
            seed(&mut e64, seed_value, &pointers);

            let end = CODE_BASE + bytes.len() as u64;
            let r32 = e32.emu_start(CODE_BASE, end, 0, MAX_STEPS);
            let r64 = e64.emu_start(CODE_BASE, end, 0, MAX_STEPS);
            match (&r32, &r64) {
                // Both refused. Nothing ran, so nothing was demonstrated —
                // counted as inconclusive rather than folded into agreement.
                (Err(a), Err(b)) => {
                    return Verdict::Inconclusive(format!("both refused: {a:?} / {b:?}"));
                }
                (Err(a), Ok(())) => {
                    return Verdict::Diverged(format!("Mode32 refused ({a:?}), Mode64 did not"));
                }
                (Ok(()), Err(b)) => {
                    return Verdict::Diverged(format!("Mode64 refused ({b:?}), Mode32 did not"));
                }
                (Ok(()), Ok(())) => {}
            }

            if e32.reg_read(Register::RIP) != end || e64.reg_read(Register::RIP) != end {
                return Verdict::Diverged(format!(
                    "stopped at {:#x} / {:#x}, not {end:#x}",
                    e32.reg_read(Register::RIP),
                    e64.reg_read(Register::RIP)
                ));
            }

            let (d32, d64) = (digest(&e32), digest(&e64));
            if d32 != d64 {
                return Verdict::Diverged(format!("{regime:?}: CPU state differs"));
            }

            let read_back = |e: &Engine<OwnedMemory>| -> Option<[Vec<u8>; 3]> {
                let mut out = [
                    vec![0u8; WINDOW as usize],
                    vec![0u8; WINDOW as usize],
                    vec![0u8; WINDOW as usize],
                ];
                for (slot, base) in out.iter_mut().zip([LOW_BASE, HIGH_BASE, MISC_BASE]) {
                    e.memory.read(base, slot).ok()?;
                }
                Some(out)
            };
            let (Some(w32), Some(w64)) = (read_back(&e32), read_back(&e64)) else {
                return Verdict::Inconclusive("reading a window back".to_string());
            };
            // Read the operand windows back the same way round they were
            // seeded; the misc window is compared straight.
            let (mode64_low, mode64_high) = match regime {
                Regime::InRange => (&w64[0], &w64[1]),
                Regime::Boundary => (&w64[1], &w64[0]),
            };
            if &w32[0] != mode64_low || &w32[1] != mode64_high || w32[2] != w64[2] {
                return Verdict::Diverged(format!("{regime:?}: memory differs"));
            }
        }
    }
    Verdict::Equivalent
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_x86::code_asm::*;

    fn asm64(build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
        let mut a = CodeAssembler::new(64).unwrap();
        build(&mut a).unwrap();
        a.assemble(CODE_BASE).unwrap()
    }

    // Both MASKMOVDQU encodings use DS:(E)DI, not the fixed ES destination
    // of STOS. An incidental legal value in seed() is not an operand plan.
    #[test]
    fn masked_store_routes_its_implicit_pointer_without_claiming_a_boundary() {
        for bytes in [&[0x66, 0x0f, 0xf7, 0xc1][..], &[0xc5, 0xf9, 0xf7, 0xc1]] {
            let verdict = probe(bytes);
            let boundary = reaches_the_boundary(bytes);
            assert_eq!(verdict, Verdict::Equivalent);
            assert!(!boundary);
            for (bits, prefixed, kind) in [
                (64, false, OpKind::MemorySegRDI),
                (32, false, OpKind::MemorySegEDI),
                (64, true, OpKind::MemorySegEDI),
                (32, true, OpKind::MemorySegDI),
            ] {
                let mut encoded = Vec::new();
                if prefixed {
                    encoded.push(0x67);
                }
                encoded.extend_from_slice(bytes);
                let inst = decode_one(&encoded, bits).unwrap();
                assert_eq!(inst.op_kind(0), kind);
                let plan = pointers_for(&inst, Regime::InRange).unwrap();
                assert_eq!(
                    plan.implicit,
                    [(Register::RDI, MISC_BASE + CENTRE)],
                    "{bits}: {kind:?}, {verdict:?}, boundary={boundary}"
                );
            }
        }
    }

    /// An MMX form reads the drawn x87 file, so its operands are real and its
    /// transition changes the digest.
    #[test]
    fn an_mmx_form_starts_from_drawn_operands_and_a_state_its_transition_changes() {
        let pointers = Pointers {
            base: None,
            index: None,
            implicit: Vec::new(),
            vector_index: None,
        };
        let mut engine = engine_for(
            EngineMode::Mode64,
            &[0x0f, 0xfc, 0xc1],
            &[0; WINDOW as usize],
            &[0; WINDOW as usize],
            &[0; WINDOW as usize],
        )
        .unwrap();
        seed(&mut engine, 7, &pointers);
        let (zero, one) = (engine.cpu.fpu.mm_read(0), engine.cpu.fpu.mm_read(1));
        assert!(zero != 0 && one != 0 && zero != one);
        assert_ne!(engine.cpu.fpu.top, 0);
        assert_ne!(engine.cpu.fpu.tag_word, 0);
        assert_eq!(probe(&[0x0f, 0xfc, 0xc1]), Verdict::Equivalent);
    }

    /// The ordinary case, and the one the rule rests on: an ALU encoding whose
    /// bytes mean the same thing in both modes.
    #[test]
    fn a_mode_independent_encoding_is_equivalent() {
        assert_eq!(probe(&asm64(|a| a.add(ecx, edx))), Verdict::Equivalent);
        assert_eq!(probe(&asm64(|a| a.xor(cl, dl))), Verdict::Equivalent);
    }

    /// A memory form, which is where both regimes do work: the operand is
    /// aimed at the window's centre in `InRange` and 4 GiB higher in
    /// `Boundary`, and the address-size mask is what makes the two agree.
    #[test]
    fn a_memory_form_is_equivalent_through_both_regimes() {
        assert_eq!(
            probe(&asm64(|a| a.add(dword_ptr(rax + 8), ecx))),
            Verdict::Equivalent
        );
        assert_eq!(
            probe(&asm64(|a| a.mov(edx, dword_ptr(rax + rbx * 4 + 0x20)))),
            Verdict::Equivalent
        );
    }

    /// `Inc_r16`'s reason for existing: `66 40` is `inc ax` in 32-bit mode and
    /// a REX prefix in 64-bit mode, so the bytes are not one encoding.
    #[test]
    fn an_opcode_that_is_a_rex_prefix_at_64_bits_is_not_the_same_encoding() {
        assert_eq!(probe(&[0x66, 0x40]), Verdict::NotSameEncoding);
    }

    /// A taken-or-not branch does not stop where the probe stops it.
    #[test]
    fn a_branch_is_not_straight_line() {
        // `UD2`, whose `Code` is the same at both bitnesses — a `Jcc` is not,
        // so it is caught one check earlier and would not exercise this one.
        assert_eq!(probe(&[0x0f, 0x0b]), Verdict::NotStraightLine);
    }

    /// `[rip+d]` at 64 bits is `[d]` at 32 bits — the same `Code`, a different
    /// address, and nothing the probe can seed around.
    #[test]
    fn a_rip_relative_operand_addresses_differently() {
        // `8b 0d disp32` — `mov ecx, [rip+0x40]` at 64 bits, `mov ecx, [0x40]`
        // at 32. Written as bytes rather than assembled, because the point is
        // the ModRM byte the two decoders read differently.
        let bytes = [0x8b, 0x0d, 0x40, 0x00, 0x00, 0x00];
        assert_eq!(
            decode_one(&bytes, 64).unwrap().code(),
            decode_one(&bytes, 32).unwrap().code()
        );
        assert_eq!(probe(&bytes), Verdict::AddressingDiffers);
    }

    /// The mutation this whole module exists to catch, injected into the probe's
    /// own input instead of into the engine: an encoding whose two decodes are
    /// the same `Code` but whose *addresses* are 4 GiB apart is rejected. It is
    /// the `Boundary` regime that does it — `InRange` cannot, because there the
    /// mask has nothing to mask.
    #[test]
    fn the_boundary_regime_keeps_every_register_inside_32_bits() {
        // The property that makes `Boundary` a measurement of the engine
        // rather than of an impossible state: the *sum* crosses 4 GiB, and no
        // register does. A base-plus-index form is the only shape that can.
        let bytes = asm64(|a| a.mov(dword_ptr(rax + rbx * 4 + 0x20), ecx));
        let at64 = decode_one(&bytes, 64).unwrap();
        let p = pointers_for(&at64, Regime::Boundary).expect("a wrap to be reachable");
        let (_, base) = p.base.expect("a base register to aim");
        let (_, index) = p.index.expect("an index register to carry the wrap");
        assert!(
            base >> 32 == 0 && index >> 32 == 0,
            "32-bit mode cannot hold either of {base:#x} / {index:#x}"
        );
        assert_eq!(
            base + index * 4 + 0x20,
            BOUNDARY_TARGET,
            "the sum must be the thing that crosses 4 GiB"
        );
        assert_eq!(probe(&bytes), Verdict::Equivalent);
    }

    /// A base-only form's *own bytes* cannot reach the wrap — a 32-bit register
    /// plus a small displacement is below 4 GiB by arithmetic — so `Boundary`
    /// re-encodes the same `Code` with an index register, and that is what it
    /// runs. See [`boundary_bytes`] for why, and for what it costs.
    #[test]
    fn a_base_only_form_reaches_the_boundary_through_a_re_encoding() {
        let bytes = asm64(|a| a.mov(dword_ptr(rax), ecx));
        let at64 = decode_one(&bytes, 64).unwrap();
        assert!(
            pointers_for(&at64, Regime::Boundary).is_none(),
            "the case's own bytes have no index, so nothing can carry the wrap"
        );
        assert!(pointers_for(&at64, Regime::InRange).is_some());

        let (variant, at) = boundary_bytes(&bytes, &at64).expect("a re-encoding with an index");
        assert_eq!(at.code(), at64.code(), "the same Code, or it is not a twin");
        assert_ne!(variant, bytes, "the variant must actually carry an index");
        assert!(pointers_for(&at, Regime::Boundary).is_some());
        assert!(reaches_the_boundary(&bytes));
    }

    /// A register-only encoding has no address, so no re-encoding can give it
    /// one and `Boundary` is skipped rather than faked.
    #[test]
    fn a_register_only_encoding_reaches_no_boundary() {
        let bytes = asm64(|a| a.add(ecx, edx));
        assert!(!reaches_the_boundary(&bytes));
    }

    /// An instruction that reaches memory through `RSP` *and* pushes cannot
    /// have its operand aimed past 4 GiB — the push follows the base — so it is
    /// refused rather than reported as two engines that both faulted.
    #[test]
    fn a_stack_relative_push_is_not_given_a_boundary_regime() {
        // `66 FF 74 24 40` — `push word [rsp+0x40]`.
        let bytes = [0x66, 0xff, 0x74, 0x24, 0x40];
        assert_eq!(probe(&bytes), Verdict::Equivalent);
        assert!(!reaches_the_boundary(&bytes));
    }

    /// **The one that proves the probe compares executions and not only
    /// decodes.** Every other rejection test above stops at a pre-check, so a
    /// `probe` rewritten to answer `Equivalent` after them would pass all four
    /// — and would silently raise every count in `census.rs`, because a floor
    /// cannot see a number go up.
    ///
    /// `A4` is `Movsb_m8_m8` at every bitness — one `Code`, so the pre-checks
    /// all pass — and its pointer is `SI` at 16 bits where it is `RSI` at 64.
    /// From the identical seeded state that is a mapped address on one side and
    /// an unmapped one on the other, so the two executions genuinely differ and
    /// the probe has to be the thing that notices. Real engines, real
    /// comparison; only the pair of modes is unusual.
    #[test]
    fn a_mode_dependent_execution_is_caught() {
        assert_eq!(probe(&[0xa4]), Verdict::Equivalent);
        assert!(
            matches!(
                probe_modes(&[0xa4], EngineMode::Mode16, EngineMode::Mode64),
                Verdict::Diverged(_)
            ),
            "the probe compared two executions that genuinely differ and did \
             not say so, which means it is not comparing them"
        );
    }

    /// The other half of the same guard, at the comparison itself: a state that
    /// differs must produce a digest that differs. Without this, `digest` could
    /// be narrowed to a constant and everything above would still pass.
    #[test]
    fn the_digest_separates_states_that_differ() {
        let block = vec![0u8; WINDOW as usize];
        let build =
            || engine_for(EngineMode::Mode64, &[0x90], &block, &block, &block).expect("an engine");
        let base = build();
        for mutate in [
            (|e: &mut Engine<OwnedMemory>| e.reg_write(Register::RCX, 1)) as fn(&mut _),
            |e| e.cpu.ymm_regs[3][1] = 1,
            |e| e.cpu.k_regs[2] = 1,
            |e| e.cpu.mxcsr ^= 1 << 13,
            |e| e.reg_write(Register::RFLAGS, 0x203),
            |e| e.cpu.fpu.st_regs[0] = remu64::F80::ONE,
        ] {
            let mut other = build();
            mutate(&mut other);
            assert_ne!(digest(&base), digest(&other));
        }
    }

    /// The sixteen-bit stack forms, measured rather than assumed. The X9 design
    /// note expected `stack_width` to eject all ten of them; it does not, and
    /// the reason is architectural: `PUSH r16` moves the stack pointer by two
    /// in *both* modes, so the four-versus-eight slot never enters into it.
    /// Every encoding whose `Code` is the same at both bitnesses and whose
    /// operand size is 16 has that property. This test is what stops that
    /// finding from being re-asserted as its opposite.
    #[test]
    fn the_sixteen_bit_stack_forms_do_not_diverge() {
        for (what, bytes) in [
            ("push cx", vec![0x66u8, 0x51]),
            ("pop cx", vec![0x66, 0x59]),
            ("leavew", vec![0x66, 0xc9]),
            ("pushw imm8", vec![0x66, 0x6a, 0x05]),
            ("push word [rax]", vec![0x66, 0xff, 0x30]),
        ] {
            assert_eq!(probe(&bytes), Verdict::Equivalent, "{what}");
        }
    }
}
