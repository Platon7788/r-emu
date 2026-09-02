//! REP-prefixed string operations, and the buffers they walk.
//!
//! Every other case in this harness is a fixed amount of work: one instruction,
//! or a short sequence with two possible paths. A string operation is not. Its
//! whole point is to iterate a number of times nobody wrote down in the
//! encoding — the count comes out of RCX, the direction out of DF, and for
//! REPE/REPNE the *actual* number of iterations is decided by the data. So the
//! generated input has to include the count, the direction and the memory the
//! operation reads, and the comparison has to include the memory it wrote.
//!
//! The buffer comparison is the part that is easy to leave out and expensive to
//! leave out. A `rep movsd` that copies one element too few leaves RSI, RDI and
//! RCX at values that are perfectly plausible on their own — RCX is zero, the
//! pointers advanced by *something* — while the destination quietly holds one
//! stale element. Registers alone would not see it. The harness already compares
//! the whole scratch page byte for byte, so placing the buffers inside that page
//! is all it takes to make an off-by-one iteration a reported failure.
//!
//! ## Layout
//!
//! Two 512-byte windows inside the compared page, disjoint from each other and
//! from the scratch stack:
//!
//! ```text
//!   0x400 .. 0x600   source window, RSI starts at 0x500
//!   0x600 .. 0x800   destination window, RDI starts at 0x700
//!   0xC00            RSP
//! ```
//!
//! Each pointer starts in the middle of its window, so a run of up to
//! [`MAX_COUNT`] elements stays inside it going up *or* down and the direction
//! flag needs no separate placement. Nothing here can reach the stack, and a
//! run that walked off the end of its window would land in the other one and be
//! caught by the byte comparison rather than by a fault.
//!
//! The two windows do not overlap, deliberately. The SDM's fast-string
//! operation (Vol. 1, §7.3.9.3) reorders the individual accesses of a REP MOVS,
//! and only guarantees the element-at-a-time result when source and destination
//! do not overlap; an overlapping copy is a case where the hardware is entitled
//! to disagree with a correct element-at-a-time emulator, so it is not a case
//! this oracle can adjudicate.
//!
//! ## What the generator has to reach
//!
//! - **A count of zero.** "If the count is zero, do nothing" is a rule in its
//!   own right, and the one an implementation written as a do-while gets wrong.
//! - **A count above one**, or a per-iteration mistake has nowhere to show.
//! - **Both directions**, since DF picks between `+width` and `-width` in code
//!   that is written once per mnemonic and therefore wrong once per mnemonic.
//! - **For REPE/REPNE, both a run that stopped early and a run that went the
//!   whole way.** A REPNE SCAS whose data never matches is indistinguishable
//!   from an unconditional REP, so the early-exit condition — the thing that
//!   separates the four conditional forms from the three unconditional ones —
//!   would not be tested at all. Random buffer bytes do not produce a match at
//!   dword or qword width in any realistic number of draws, so matches are
//!   planted rather than hoped for.
//!
//! `main.rs` checks each of those was reached rather than assuming it.

use super::state::{DF, Rng, X86State};
use crate::{Case, Harness, asm};
use iced_x86::code_asm::*;
use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind};

/// Offsets of the two windows within the data page, and where each pointer
/// starts inside its window.
pub const SRC_LO: u64 = 0x400;
pub const SRC_START: u64 = 0x500;
pub const SRC_HI: u64 = 0x600;
pub const DST_LO: u64 = 0x600;
pub const DST_START: u64 = 0x700;
pub const DST_HI: u64 = 0x800;

/// Largest generated count. At the widest element this walks
/// `24 * 8 = 192` bytes, which fits in the 256 bytes a pointer has on either
/// side of its start.
pub const MAX_COUNT: u64 = 24;

const _: () = {
    assert!(SRC_START - MAX_COUNT * 8 >= SRC_LO);
    assert!(SRC_START + MAX_COUNT * 8 <= SRC_HI);
    assert!(DST_START - MAX_COUNT * 8 >= DST_LO);
    assert!(DST_START + MAX_COUNT * 8 <= DST_HI);
};

/// The repeat prefix a case carries, and what it means for termination.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Repeat {
    /// No prefix. One element, and RCX is not read or written.
    Once,
    /// F3 on MOVS/STOS/LODS, where there is no condition to test: exactly RCX
    /// iterations, ending with RCX at zero.
    Always,
    /// F3 on SCAS/CMPS. Repeats while ZF is set, so it can stop with RCX above
    /// zero.
    WhileEqual,
    /// F2 on SCAS/CMPS. Repeats while ZF is clear.
    WhileNotEqual,
}

impl Repeat {
    fn prefix(self) -> Option<u8> {
        match self {
            Repeat::Once => None,
            Repeat::Always | Repeat::WhileEqual => Some(0xF3),
            Repeat::WhileNotEqual => Some(0xF2),
        }
    }

    /// Can this form stop before the count runs out?
    pub fn conditional(self) -> bool {
        matches!(self, Repeat::WhileEqual | Repeat::WhileNotEqual)
    }
}

/// Which windows an instruction touches, which is what decides where its
/// pointers are aimed and what the generator has to shape.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Ports {
    /// Reads [RSI] only: LODS.
    Load,
    /// Writes [RDI] only: STOS.
    Store,
    /// Reads [RSI], writes [RDI]: MOVS.
    Copy,
    /// Reads [RDI], compares against the accumulator: SCAS.
    Scan,
    /// Reads both: CMPS.
    Compare,
}

impl Ports {
    fn uses_src(self) -> bool {
        matches!(self, Ports::Load | Ports::Copy | Ports::Compare)
    }

    fn uses_dst(self) -> bool {
        !matches!(self, Ports::Load)
    }

    /// Does this instruction write memory? Used to check that a case which is
    /// supposed to modify the destination window was seen doing so, and that one
    /// which is not was seen leaving it alone.
    pub fn writes(self) -> bool {
        matches!(self, Ports::Store | Ports::Copy)
    }
}

/// Everything the generator needs to build an input for one string case.
#[derive(Clone, Copy)]
pub struct StringPlan {
    /// Element width in bytes: 1, 2, 4 or 8.
    pub elem: u64,
    pub ports: Ports,
    pub repeat: Repeat,
    /// Address-size attribute in bits: 64, or 32 under a `0x67` prefix. This is
    /// which slice of RCX counts and which slice of RSI/RDI addresses.
    pub addr_bits: u32,
}

impl StringPlan {
    /// Mask of the slice of RCX/RSI/RDI this address size actually uses.
    pub fn addr_mask(&self) -> u64 {
        if self.addr_bits == 64 {
            u64::MAX
        } else {
            (1u64 << self.addr_bits) - 1
        }
    }

    fn elem_mask(&self) -> u64 {
        if self.elem == 8 {
            u64::MAX
        } else {
            (1u64 << (self.elem * 8)) - 1
        }
    }

    /// The count this instruction will act on, given an input state.
    pub fn count_of(&self, state: &X86State) -> u64 {
        match self.repeat {
            Repeat::Once => 1,
            _ => state.gpr[1] & self.addr_mask(),
        }
    }
}

/// Encode one string instruction. Prefixes go `rep`, address size, operand
/// size, REX — REX must be the byte immediately before the opcode, the rest are
/// order-independent.
fn encode(op: u8, elem: u64, plan_repeat: Repeat, addr_bits: u32) -> Vec<u8> {
    let mut bytes = Vec::new();
    if let Some(p) = plan_repeat.prefix() {
        bytes.push(p);
    }
    if addr_bits == 32 {
        bytes.push(0x67);
    }
    if elem == 2 {
        bytes.push(0x66);
    }
    if elem == 8 {
        bytes.push(0x48);
    }
    bytes.push(op);
    bytes
}

/// Check that the bytes we assembled really are the instruction the case claims.
///
/// A string case's encoding is written out by hand — there is no assembler
/// mnemonic that takes "REPNE, address size 32, qword" as arguments — so a
/// transposed prefix would produce a *valid* instruction that quietly tests
/// something else and agrees with the hardware while doing it. Decoding the
/// bytes back and checking the four things that distinguish the case costs
/// nothing and removes that whole class of silent miscoverage.
fn verify(bytes: &[u8], name: &str, mnemonic: Mnemonic, plan: &StringPlan) {
    let mut decoder = Decoder::with_ip(64, bytes, 0, DecoderOptions::NONE);
    let insn = decoder.decode();
    assert_eq!(
        insn.len(),
        bytes.len(),
        "{name}: encoded {} bytes but only {} decode as one instruction",
        bytes.len(),
        insn.len()
    );
    assert_eq!(insn.mnemonic(), mnemonic, "{name}: wrong mnemonic");
    assert_eq!(
        insn.memory_size().size() as u64,
        plan.elem,
        "{name}: wrong element width"
    );
    assert_eq!(
        insn.has_rep_prefix(),
        matches!(plan.repeat, Repeat::Always | Repeat::WhileEqual),
        "{name}: wrong F3 prefix"
    );
    assert_eq!(
        insn.has_repne_prefix(),
        plan.repeat == Repeat::WhileNotEqual,
        "{name}: wrong F2 prefix"
    );

    let addr_bits = (0..insn.op_count())
        .find_map(|i| match insn.op_kind(i) {
            OpKind::MemorySegSI | OpKind::MemoryESDI => Some(16),
            OpKind::MemorySegESI | OpKind::MemoryESEDI => Some(32),
            OpKind::MemorySegRSI | OpKind::MemoryESRDI => Some(64),
            _ => None,
        })
        .unwrap_or_else(|| panic!("{name}: decoded with no string memory operand"));
    assert_eq!(addr_bits, plan.addr_bits, "{name}: wrong address size");
}

/// One entry of the roster: a mnemonic, its opcode at byte width, and which
/// windows it touches.
struct Family {
    stem: &'static str,
    op_byte: u8,
    op_wide: u8,
    ports: Ports,
    /// iced's mnemonic at each of the four element widths, for the encoding
    /// check. They are separate mnemonics, not one with a size attribute.
    mnemonics: [Mnemonic; 4],
}

const FAMILIES: [Family; 5] = [
    Family {
        stem: "movs",
        op_byte: 0xA4,
        op_wide: 0xA5,
        ports: Ports::Copy,
        mnemonics: [
            Mnemonic::Movsb,
            Mnemonic::Movsw,
            Mnemonic::Movsd,
            Mnemonic::Movsq,
        ],
    },
    Family {
        stem: "stos",
        op_byte: 0xAA,
        op_wide: 0xAB,
        ports: Ports::Store,
        mnemonics: [
            Mnemonic::Stosb,
            Mnemonic::Stosw,
            Mnemonic::Stosd,
            Mnemonic::Stosq,
        ],
    },
    Family {
        stem: "lods",
        op_byte: 0xAC,
        op_wide: 0xAD,
        ports: Ports::Load,
        mnemonics: [
            Mnemonic::Lodsb,
            Mnemonic::Lodsw,
            Mnemonic::Lodsd,
            Mnemonic::Lodsq,
        ],
    },
    Family {
        stem: "scas",
        op_byte: 0xAE,
        op_wide: 0xAF,
        ports: Ports::Scan,
        mnemonics: [
            Mnemonic::Scasb,
            Mnemonic::Scasw,
            Mnemonic::Scasd,
            Mnemonic::Scasq,
        ],
    },
    Family {
        stem: "cmps",
        op_byte: 0xA6,
        op_wide: 0xA7,
        ports: Ports::Compare,
        mnemonics: [
            Mnemonic::Cmpsb,
            Mnemonic::Cmpsw,
            Mnemonic::Cmpsd,
            Mnemonic::Cmpsq,
        ],
    },
];

const WIDTHS: [(u64, &str, usize); 4] = [(1, "b", 0), (2, "w", 1), (4, "d", 2), (8, "q", 3)];

/// Build every (family, width) pair for one repeat prefix and address size,
/// keeping only the families for which that prefix is meaningful.
pub fn roster(repeat: Repeat, addr_bits: u32) -> Vec<(String, Vec<u8>, StringPlan)> {
    let mut out = Vec::new();
    for family in &FAMILIES {
        let conditional_family = matches!(family.ports, Ports::Scan | Ports::Compare);
        // F3 on SCAS/CMPS is REPE, which is a different instruction from F3 on
        // MOVS; and F2 is only defined for the two that have a condition to
        // test. Pairing them the other way round is what `Repeat` exists to keep
        // straight.
        let applicable = match repeat {
            Repeat::Once => true,
            Repeat::Always => !conditional_family,
            Repeat::WhileEqual | Repeat::WhileNotEqual => conditional_family,
        };
        if !applicable {
            continue;
        }
        for (elem, suffix, index) in WIDTHS {
            let op = if elem == 1 {
                family.op_byte
            } else {
                family.op_wide
            };
            let plan = StringPlan {
                elem,
                ports: family.ports,
                repeat,
                addr_bits,
            };
            let bytes = encode(op, elem, repeat, addr_bits);
            let prefix = match repeat {
                Repeat::Once => "",
                Repeat::Always => "rep ",
                Repeat::WhileEqual => "repe ",
                Repeat::WhileNotEqual => "repne ",
            };
            let addr = if addr_bits == 32 { " a32" } else { "" };
            let name = format!("{prefix}{}{suffix}{addr}", family.stem);
            verify(&bytes, &name, family.mnemonics[index], &plan);
            out.push((name, bytes, plan));
        }
    }
    out
}

/// How the walked elements are arranged relative to whatever the instruction
/// compares them against.
#[derive(Clone, Copy)]
enum Content {
    /// Every walked element compares equal. REPE runs the count out; REPNE stops
    /// on the first element.
    AllMatch,
    /// Every walked element compares equal except one, at a drawn index. REPE
    /// stops there.
    MatchExceptOne,
    /// No walked element compares equal. REPNE runs the count out; REPE stops on
    /// the first.
    NoMatch,
    /// No walked element compares equal except one, at a drawn index. REPNE
    /// stops there.
    NoMatchExceptOne,
    /// Leave the harness's random fill alone. At byte width this still produces
    /// the occasional match; at dword and qword it never will, which is the
    /// point — an unconditional run over unstructured data is a case too, and
    /// it is the only one the other four do not cover.
    Unstructured,
}

fn read_elem(stack: &[u8], stack_lo: u64, offset: u64, elem: u64) -> u64 {
    let at = (offset - stack_lo) as usize;
    let mut buf = [0u8; 8];
    buf[..elem as usize].copy_from_slice(&stack[at..at + elem as usize]);
    u64::from_le_bytes(buf)
}

fn write_elem(stack: &mut [u8], stack_lo: u64, offset: u64, elem: u64, value: u64) {
    let at = (offset - stack_lo) as usize;
    stack[at..at + elem as usize].copy_from_slice(&value.to_le_bytes()[..elem as usize]);
}

/// Aim the pointers, pick a count, and shape the buffers so the case can
/// actually terminate the way it is supposed to be able to.
///
/// `stack` is the harness's scratch window, already filled with fresh random
/// bytes, and covers `[stack_lo, stack_hi)` of the data page. It is handed to
/// both engines unchanged after this returns, so anything written here is part
/// of the shared input.
pub fn prepare(
    plan: &StringPlan,
    rng: &mut Rng,
    data_base: u64,
    stack_lo: u64,
    state: &mut X86State,
    stack: &mut [u8],
) {
    // The upper half of each address-size-32 register is filled with noise on
    // purpose: under a 0x67 prefix the architecture uses ECX/ESI/EDI and
    // zero-extends what it writes back, so an implementation that reads or
    // writes the full 64-bit register diverges here and nowhere else. The
    // pointers still resolve inside the window because the data page is pinned
    // below 4 GiB.
    let noise = |rng: &mut Rng| {
        if plan.addr_bits == 32 {
            rng.next_u64() << 32
        } else {
            0
        }
    };

    let count = match plan.repeat {
        Repeat::Once => 0,
        // Zero and one are drawn far more often than uniform sampling over the
        // range would: they are the two counts whose handling is written
        // separately from the loop body, and the only two an off-by-one on the
        // termination test can hide behind.
        _ => match rng.below(8) {
            0 | 1 => 0,
            2 | 3 => 1,
            4 => 2,
            _ => 3 + rng.below(MAX_COUNT - 2),
        },
    };
    if plan.repeat != Repeat::Once {
        state.gpr[1] = noise(rng) | count;
    }

    if plan.ports.uses_src() {
        state.gpr[6] = noise(rng) | (data_base + SRC_START);
    }
    if plan.ports.uses_dst() {
        state.gpr[7] = noise(rng) | (data_base + DST_START);
    }

    let step: i64 = if state.rflags & DF != 0 {
        -(plan.elem as i64)
    } else {
        plan.elem as i64
    };

    // Only the conditional forms have data-dependent termination, so only they
    // need the buffers shaped. For the rest the random fill is the input.
    let content = match plan.repeat {
        Repeat::WhileEqual | Repeat::WhileNotEqual => match rng.below(9) {
            0 | 1 => Content::AllMatch,
            2 | 3 => Content::MatchExceptOne,
            4 | 5 => Content::NoMatch,
            6 | 7 => Content::NoMatchExceptOne,
            _ => Content::Unstructured,
        },
        _ => Content::Unstructured,
    };
    if matches!(content, Content::Unstructured) || count == 0 {
        return;
    }

    let odd_one = rng.below(count);
    let mask = plan.elem_mask();
    for i in 0..count {
        let dst = (data_base + DST_START).wrapping_add((step * i as i64) as u64) - data_base;
        let src = (data_base + SRC_START).wrapping_add((step * i as i64) as u64) - data_base;

        // What the instruction will compare this element against: the
        // accumulator for SCAS, the corresponding source element for CMPS.
        let against = match plan.ports {
            Ports::Scan => state.gpr[0] & mask,
            Ports::Compare => read_elem(stack, stack_lo, src, plan.elem),
            _ => unreachable!("only SCAS and CMPS have a condition to shape for"),
        };

        let want_match = match content {
            Content::AllMatch => true,
            Content::MatchExceptOne => i != odd_one,
            Content::NoMatch => false,
            Content::NoMatchExceptOne => i == odd_one,
            Content::Unstructured => unreachable!(),
        };

        let value = if want_match {
            against
        } else {
            // Any nonzero difference will do, but varying *which* bits differ
            // keeps the flags the comparison sets varying with it — a SCAS that
            // terminates correctly can still report the wrong CF or SF.
            let mut delta = rng.next_u64() & mask;
            if delta == 0 {
                delta = 1;
            }
            against ^ delta
        };
        write_elem(stack, stack_lo, dst, plan.elem, value);
    }
}

fn run(repeat: Repeat, addr_bits: u32) {
    let cases: Vec<Case> = roster(repeat, addr_bits)
        .into_iter()
        .map(|(name, bytes, plan)| Case::string(name, bytes, plan))
        .collect();
    assert!(!cases.is_empty(), "empty string roster");
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// Address size 64: the default in long mode, where RCX counts and RSI/RDI
// address.
// ---------------------------------------------------------------------------

/// The un-prefixed forms. One element, no count, and a different branch of the
/// implementation from the repeated ones — the count is a literal 1 there, and
/// RCX is neither read nor written.
#[test]
fn string_single() {
    run(Repeat::Once, 64);
}

/// F3 on MOVS/STOS/LODS: repeat exactly RCX times, no condition.
#[test]
fn string_rep() {
    run(Repeat::Always, 64);
}

/// F3 on SCAS/CMPS: repeat while the comparison says equal.
#[test]
fn string_repe() {
    run(Repeat::WhileEqual, 64);
}

/// F2 on SCAS/CMPS: repeat while it says not equal.
#[test]
fn string_repne() {
    run(Repeat::WhileNotEqual, 64);
}

// ---------------------------------------------------------------------------
// Address size 32, reached through the 0x67 prefix.
//
// The count comes out of ECX and the pointers out of ESI/EDI, and every
// write-back zero-extends into the full register. Each generated input puts
// noise in the upper half of all three, so an implementation that counts with
// the whole of RCX, or that leaves the upper half of RDI alone when it advances
// it, diverges here and only here. This is the same masking the hand-audit in
// `f421740` was about, reached independently.
//
// What this does *not* reach is `EngineMode::Mode32` itself. remu64 derives the
// address size from the decoded operand kinds first and falls back to the engine
// mode only when there is no prefix to read, so these cases exercise the
// masking but not the fallback that selects it. The oracle cannot close that
// gap: it executes its stub inside this 64-bit process, and the same bytes
// decoded as 32-bit code would not mean the same instruction — a bare `A5` is
// address-size 32 in Mode32 but address-size 64 here, and `67 A5` is
// address-size 16 there. Comparing Mode32 against hardware therefore needs the
// stub to *be* 32-bit code — which the compatibility-mode excursion described
// in `main.rs`'s "Not covered" entry makes possible in this same process. The
// claim this comment used to make, that it needs an out-of-process i686
// helper, was disproved by measurement.
// ---------------------------------------------------------------------------

#[test]
fn string_single_addr32() {
    run(Repeat::Once, 32);
}

#[test]
fn string_rep_addr32() {
    run(Repeat::Always, 32);
}

#[test]
fn string_repe_addr32() {
    run(Repeat::WhileEqual, 32);
}

#[test]
fn string_repne_addr32() {
    run(Repeat::WhileNotEqual, 32);
}

// ---------------------------------------------------------------------------
// PCMPISTRI: SSE4.2's "packed compare implicit-length strings, return index".
// Unlike the REP-prefixed operations above, it does not walk memory — it is a
// single instruction over two fixed 16-byte XMM registers — so it needs none
// of `StringPlan`'s buffer/pointer machinery. It lives here anyway because it
// is the other member of this file's "implicit length" family: both kinds of
// case treat a null element as the end of the meaningful data inside a
// fixed-size container.
//
// SSE4.2 reached effectively every x86-64 host by ~2010, but this still gates
// on it exactly as `avx.rs` gates on AVX, since an unsupported encoding raises
// #UD inside the oracle's stub and takes the test process down rather than
// failing a test.
//
// # Coverage, and what is deliberately lighter here
//
// This runs `Case::new` (not `Case::packed`, whose lane-result assertions
// assume the instruction *writes* XMM0 — PCMPISTRI reads XMM0/XMM1 and writes
// only ECX and the flags) across all four aggregation modes crossed with both
// polarity extremes, at the default unsigned-byte format and LSB index
// selection. `gen_state`'s relations between XMM0 and XMM1 — equality,
// bitwise complement, a one-lane perturbation — give this a real chance of
// hitting the interesting cases (an exact substring match, a near-miss byte)
// on top of the fully independent draws.
//
// What this does *not* do is guarantee an embedded null byte in either
// operand on every run: `gen_state` fills XMM0/XMM1 with unstructured random
// bytes, which contain a zero anywhere in a 16-byte draw only about 6% of the
// time. Reaching the implicit-length logic (`La`/`Lb` short of the full
// window, and with it ZF/SF and the `imm8[5:4]=11` masked-polarity case) on
// every run would need this suite's generator to understand "a null-
// terminated string" as its own operand shape, the way `strings.rs`'s own
// `prepare` understands "a buffer with a count" — plumbing this file does not
// have and this change does not add. That gap is why the hand-verified cases
// in `tests/pcmpistri_test.rs` exist: every one of them pins an exact,
// hand-computed IntRes1/IntRes2/flag outcome for inputs chosen specifically to
// contain nulls at chosen offsets, including the swapped-ZF/SF regression this
// file's random draws would only catch by chance.
static SSE42_SKIPPED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Whether this host can run SSE4.2 instructions (PCMPISTRI, CRC32, ...) at
/// all. See `host_has_avx` in `avx.rs`, whose reasoning this mirrors
/// exactly. `pub(crate)` because `cases.rs` also gates its CRC32 cases on
/// it.
pub(crate) fn host_has_sse42() -> bool {
    sse42_check(
        std::arch::is_x86_feature_detected!("sse4.2"),
        std::env::var("REMU64_REQUIRE_SSE42").as_deref() == Ok("1"),
    )
}

/// The decision behind `host_has_sse42`, taking both inputs as arguments so
/// the strict-mode panic path can be exercised by a unit test on a host that
/// does have SSE4.2. See `avx_check` in `avx.rs`.
fn sse42_check(sse42_present: bool, strict: bool) -> bool {
    if sse42_present {
        return true;
    }
    SSE42_SKIPPED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if strict {
        panic!(
            "REMU64_REQUIRE_SSE42=1 but this host reports no SSE4.2 support: the \
             PCMPISTRI comparisons in this test did not run, so it verified nothing"
        );
    }
    eprintln!("skipping: this host has no SSE4.2, so the PCMPISTRI cases cannot run");
    false
}

#[cfg(test)]
mod sse42_check_tests {
    use super::*;

    /// The path a non-SSE4.2 host would take with the opt-in set — the one
    /// thing this file cannot otherwise prove on a machine that has SSE4.2.
    #[test]
    fn strict_mode_panics_on_skip() {
        let before = SSE42_SKIPPED.load(std::sync::atomic::Ordering::Relaxed);
        let result = std::panic::catch_unwind(|| sse42_check(false, true));
        assert!(result.is_err(), "strict mode must panic on a skip");
        assert_eq!(
            SSE42_SKIPPED.load(std::sync::atomic::Ordering::Relaxed),
            before + 1,
            "a strict-mode skip must still be counted before it panics"
        );
    }

    /// The unchanged default: no SSE4.2, no opt-in, a quiet `false`.
    #[test]
    fn lenient_mode_skips_quietly() {
        assert!(!sse42_check(false, false));
    }

    /// The opt-in must never fire when SSE4.2 is actually present, whatever
    /// `run()` or `host_has_sse42()` end up doing with the env var.
    #[test]
    fn sse42_present_short_circuits_before_the_strict_check() {
        assert!(sse42_check(true, true));
    }
}

/// All four aggregation modes (imm8[3:2]) crossed with both polarity extremes
/// (imm8[5:4] = positive/no-op and negate-all), at unsigned-byte format and
/// LSB index selection. `Case::new`'s default flag mask is `ARITH_FLAGS`, the
/// full CF/PF/AF/ZF/SF/OF set — exactly what the SDM defines for this
/// instruction (AF and PF architecturally cleared, the rest computed), so no
/// `.defined(..)` override is needed.
#[test]
fn pcmpistri_aggregation_and_polarity() {
    if !host_has_sse42() {
        return;
    }
    let imm8s: [(&str, u32); 8] = [
        ("equal any, positive", 0x00),
        ("equal any, negative", 0x10),
        ("ranges, positive", 0x04),
        ("ranges, negative", 0x14),
        ("equal each, positive", 0x08),
        ("equal each, negative", 0x18),
        ("equal ordered, positive", 0x0C),
        ("equal ordered, negative", 0x1C),
    ];
    let cases: Vec<Case> = imm8s
        .into_iter()
        .map(|(name, imm)| {
            Case::new(
                format!("pcmpistri {name}"),
                asm(|a| a.pcmpistri(xmm0, xmm1, imm)),
            )
        })
        .collect();

    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}
