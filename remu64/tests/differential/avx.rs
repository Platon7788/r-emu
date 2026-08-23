//! AVX at 256 bits, against the hardware.
//!
//! # What had to change to reach this
//!
//! The oracle's note on YMM said what was needed: "switching the transfer to
//! VMOVUPS on YMM (and saving the host's YMM upper halves, which the ABI does
//! *not* preserve across a call the way it does XMM6-15) first". That is what
//! `NativeOracle::compile`'s `wide` mode now does, and it is opt-in per case
//! rather than global: a case that does not ask for 256 bits runs through
//! byte-for-byte the same MOVAPS-based stub it always did, so nothing already
//! covered changes behaviour to make room for this.
//!
//! The generator fills the upper half the same way it fills the lower one, and
//! applies the *same operand relations* to it — equality, sign inversion, a
//! one-lane perturbation. That matters more than it looks: without it the upper
//! half would hold two unrelated draws, which for a compare is the input where
//! every lane answers the same way and for arithmetic is the input that never
//! reaches an invalid operation. The upper half would then be along for the ride
//! rather than tested.
//!
//! # Coverage, precisely
//!
//! Covered at 256 bits, with the upper half seeded and compared: `VADDPS`,
//! `VSUBPS`, `VMULPS`, `VDIVPS` and their double-precision forms; `VMAXPS`,
//! `VMINPS`, `VMAXPD`, `VMINPD`; `VSQRTPS`, `VSQRTPD`; `VANDPS`, `VORPS`,
//! `VXORPS` and their double forms; `VCMPPS` and `VCMPPD` at all eight
//! predicates; `VSHUFPS`, `VSHUFPD`; the moves `VMOVAPS`, `VMOVUPS`,
//! `VMOVDQA`, `VMOVDQU`; `VINSERTF128`, which is the one instruction here whose
//! whole purpose is the boundary between the halves; and `VZEROUPPER`, whose
//! whole purpose is to clear the half this file exists to compare.
//!
//! Not covered, and why:
//!
//! - **AVX2 integer at 256 bits** — `VPADDD`, `VPCMPEQB` and the rest of the
//!   packed-integer family on YMM. remu64 dispatches `Vpxor`, `Vpcmpeqb`,
//!   `Vpcmpeqw` and `Vpmovmskb`, but only the 128-bit paths; the roster stops
//!   well short of a useful AVX2 integer set, so there is little here to
//!   compare and the gap is in the emulator rather than in the tests.
//! - **AVX-512 and ZMM.** No `EVEX` support to compare against.
//! - **The mixed-width transition penalty**, and the "dirty upper state" a
//!   legacy SSE instruction leaves. That is microarchitecture, not
//!   architecture — it changes how fast the two halves run, not what they hold.
//! - **A host without AVX.** Every case here checks at run time and skips
//!   rather than executing a VEX encoding into a #UD that would take the test
//!   process down.
//!
//! # A near miss worth recording
//!
//! The upper-half comparison was left out of `compare` on the first attempt,
//! and every case in this file passed anyway — it was comparing zero against
//! zero, and `wide_zeroupper` in particular passed by doing nothing at all.
//! What caught it was the injection discipline: making VADDPS take its second
//! source from the low half for both halves changed nothing, which is
//! impossible for a working comparison. A category of cases that all pass on
//! the first run is a claim to check, not a result to accept.

#![cfg(test)]

use iced_x86::code_asm::*;

use crate::oracle::{NativeOracle, STACK_HI, STACK_LO};
use crate::state::{LaneKind, Rng, gen_state};
use crate::{Case, Harness, LaneShape, asm};

/// How many of this binary's tests have skipped for lack of AVX. Nothing
/// downstream reads this at runtime — it exists so a skip is countable rather
/// than only a line of `eprintln!` that `cargo test` swallows for a passing
/// test. See `REMU64_REQUIRE_AVX` on `avx_check` for the loud alternative.
static AVX_SKIPPED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Whether this machine can run the encodings below at all.
///
/// A VEX.256 instruction on a pre-AVX host raises #UD inside the stub, which
/// takes the process down rather than failing a test — the same hazard as a
/// faulting DIV. Checking is cheap and makes the suite portable to a machine
/// that has none.
pub(crate) fn host_has_avx() -> bool {
    avx_check(
        std::arch::is_x86_feature_detected!("avx"),
        std::env::var("REMU64_REQUIRE_AVX").as_deref() == Ok("1"),
    )
}

/// The decision behind `host_has_avx`, taking both inputs as arguments so the
/// strict-mode panic path can be exercised by a unit test on a host that has
/// AVX — there is otherwise no way to prove that path works without a machine
/// that genuinely lacks it.
///
/// The default (`strict = false`) is a silent, harmless skip: a contributor
/// on a machine without AVX should see clean `ok`s, not spurious red. But a
/// skip and a real pass produce the identical `ok` in `cargo test`'s default
/// output, which stops being harmless the moment something depends on these
/// comparisons having actually run — for instance, a future fix to the
/// emulator's AVX write path can only be trusted by this file's cases if the
/// cases ran. `REMU64_REQUIRE_AVX=1` is the opt-in for whoever needs that
/// proof: it turns a skip into a panic naming the test that skipped, instead
/// of a bare `ok`.
fn avx_check(avx_present: bool, strict: bool) -> bool {
    if avx_present {
        return true;
    }
    AVX_SKIPPED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if strict {
        panic!(
            "REMU64_REQUIRE_AVX=1 but this host reports no AVX support: the \
             256-bit comparisons in this test did not run, so it verified nothing"
        );
    }
    eprintln!("skipping: this host has no AVX, so the 256-bit cases cannot run");
    false
}

#[cfg(test)]
mod avx_check_tests {
    use super::*;

    /// This is the path a non-AVX host would take with the opt-in set — the
    /// one thing this file cannot otherwise prove on a machine that has AVX.
    ///
    /// `AVX_SKIPPED` is a process-global counter, and `cargo test` runs this
    /// binary's tests in parallel by default — `lenient_mode_skips_quietly`
    /// below increments the same counter, so an exact `before + 1` is a race
    /// with whichever sibling test happens to land in between the two reads.
    /// `>=` is the invariant this call actually owns: its own skip is counted
    /// before the panic, regardless of how many others land alongside it.
    #[test]
    fn strict_mode_panics_on_skip() {
        let before = AVX_SKIPPED.load(std::sync::atomic::Ordering::Relaxed);
        let result = std::panic::catch_unwind(|| avx_check(false, true));
        assert!(result.is_err(), "strict mode must panic on a skip");
        assert!(
            AVX_SKIPPED.load(std::sync::atomic::Ordering::Relaxed) > before,
            "a strict-mode skip must still be counted before it panics"
        );
    }

    /// The unchanged default: no AVX, no opt-in, a quiet `false`.
    #[test]
    fn lenient_mode_skips_quietly() {
        assert!(!avx_check(false, false));
    }

    /// The opt-in must never fire when AVX is actually present, whatever
    /// `run()` or `host_has_avx()` end up doing with the env var.
    #[test]
    fn avx_present_short_circuits_before_the_strict_check() {
        assert!(avx_check(true, true));
    }
}

/// Run a batch of 256-bit cases, or skip the whole test on a host without AVX.
///
/// Public within the crate because `legacy_sse_wide.rs` reuses it verbatim: a
/// `.wide()` case's AVX requirement comes from the stub's VMOVUPS/YMM state
/// transfer, not from whatever `insn` is under test, so the gate belongs here
/// rather than being duplicated for a suite that happens to fuzz legacy
/// encodings through the same wide stub.
pub(crate) fn run(cases: Vec<Case>) {
    if !host_has_avx() {
        return;
    }
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// A 256-bit floating-point case over lanes of `lanes` bits.
fn wide_float(name: impl Into<String>, lanes: u32, insn: Vec<u8>) -> Case {
    Case::float(name, lanes, insn).wide()
}

/// The eight predicates, as `floats.rs` enumerates them.
const PREDICATES: [(&str, u32); 8] = [
    ("eq", 0),
    ("lt", 1),
    ("le", 2),
    ("unord", 3),
    ("neq", 4),
    ("nlt", 5),
    ("nle", 6),
    ("ord", 7),
];

// ---------------------------------------------------------------------------
// Arithmetic. remu64 implements the 256-bit forms as an explicit loop over the
// two 128-bit halves, which is the shape that gets the halves the wrong way
// round or applies the operand relation to only one of them — so an upper half
// that is *related* to the lower one, rather than independent of it, is what
// makes these cases say anything.
// ---------------------------------------------------------------------------

#[test]
fn wide_arithmetic() {
    run(vec![
        wide_float("vaddps ymm", 32, asm(|a| a.vaddps(ymm0, ymm0, ymm1))),
        wide_float("vsubps ymm", 32, asm(|a| a.vsubps(ymm0, ymm0, ymm1))),
        wide_float("vmulps ymm", 32, asm(|a| a.vmulps(ymm0, ymm0, ymm1))),
        wide_float("vdivps ymm", 32, asm(|a| a.vdivps(ymm0, ymm0, ymm1))),
        wide_float("vaddpd ymm", 64, asm(|a| a.vaddpd(ymm0, ymm0, ymm1))),
        wide_float("vsubpd ymm", 64, asm(|a| a.vsubpd(ymm0, ymm0, ymm1))),
        wide_float("vmulpd ymm", 64, asm(|a| a.vmulpd(ymm0, ymm0, ymm1))),
        wide_float("vdivpd ymm", 64, asm(|a| a.vdivpd(ymm0, ymm0, ymm1))),
    ]);
}

/// MIN and MAX, whose NaN rule is the reverse of the arithmetic family's — the
/// *second* source wins — and whose signed-zero rule is the same. See
/// `floats.rs`.
#[test]
fn wide_min_max() {
    run(vec![
        wide_float("vmaxps ymm", 32, asm(|a| a.vmaxps(ymm0, ymm0, ymm1))),
        wide_float("vminps ymm", 32, asm(|a| a.vminps(ymm0, ymm0, ymm1))),
        wide_float("vmaxpd ymm", 64, asm(|a| a.vmaxpd(ymm0, ymm0, ymm1))),
        wide_float("vminpd ymm", 64, asm(|a| a.vminpd(ymm0, ymm0, ymm1))),
    ]);
}

#[test]
fn wide_sqrt_and_logic() {
    run(vec![
        wide_float("vsqrtps ymm", 32, asm(|a| a.vsqrtps(ymm0, ymm1))),
        wide_float("vsqrtpd ymm", 64, asm(|a| a.vsqrtpd(ymm0, ymm1))),
        wide_float("vandps ymm", 32, asm(|a| a.vandps(ymm0, ymm0, ymm1))),
        wide_float("vorps ymm", 32, asm(|a| a.vorps(ymm0, ymm0, ymm1))),
        wide_float("vxorps ymm", 32, asm(|a| a.vxorps(ymm0, ymm0, ymm1))),
        wide_float("vandpd ymm", 64, asm(|a| a.vandpd(ymm0, ymm0, ymm1))),
        wide_float("vorpd ymm", 64, asm(|a| a.vorpd(ymm0, ymm0, ymm1))),
        wide_float("vxorpd ymm", 64, asm(|a| a.vxorpd(ymm0, ymm0, ymm1))),
        wide_float("vxorps ymm self", 32, asm(|a| a.vxorps(ymm0, ymm0, ymm0)))
            .shaped(LaneShape::Pinned),
    ]);
}

#[test]
fn wide_compare() {
    let mut cases: Vec<Case> = PREDICATES
        .iter()
        .map(|(name, imm)| {
            wide_float(
                format!("vcmpps ymm {name}"),
                32,
                asm(|a| a.vcmpps(ymm0, ymm0, ymm1, *imm)),
            )
        })
        .collect();
    cases.extend(PREDICATES.iter().map(|(name, imm)| {
        wide_float(
            format!("vcmppd ymm {name}"),
            64,
            asm(|a| a.vcmppd(ymm0, ymm0, ymm1, *imm)),
        )
    }));
    run(cases);
}

// ---------------------------------------------------------------------------
// Lane movement, and the two instructions that are *about* the boundary between
// the halves. VSHUFPS at 256 bits shuffles within each half independently
// rather than across the whole register, which is the single most commonly
// mis-implemented thing about AVX; VINSERTF128 replaces one half wholesale; and
// VZEROUPPER clears the upper half of all sixteen registers, so it is the one
// case here whose entire effect is invisible to a 128-bit comparison.
// ---------------------------------------------------------------------------

#[test]
fn wide_lane_movement() {
    run(vec![
        wide_float(
            "vshufps ymm 0x1b",
            32,
            asm(|a| a.vshufps(ymm0, ymm0, ymm1, 0x1Bu32)),
        ),
        wide_float(
            "vshufpd ymm 0x05",
            64,
            asm(|a| a.vshufpd(ymm0, ymm0, ymm1, 0x05u32)),
        ),
        wide_float("vmovaps ymm", 32, asm(|a| a.vmovaps(ymm0, ymm1))),
        wide_float("vmovups ymm", 32, asm(|a| a.vmovups(ymm0, ymm1))),
        wide_float("vmovdqa ymm", 32, asm(|a| a.vmovdqa(ymm0, ymm1))).integer_sources(),
        wide_float("vmovdqu ymm", 32, asm(|a| a.vmovdqu(ymm0, ymm1))).integer_sources(),
        // Replace the upper half of YMM0 with the whole of XMM2, leaving the
        // lower half alone. The one instruction whose answer is entirely about
        // which half is which.
        wide_float(
            "vinsertf128 ymm, xmm, 1",
            32,
            asm(|a| a.vinsertf128(ymm0, ymm0, xmm2, 1u32)),
        ),
        // And selector 0, which replaces the *lower* half instead — the same
        // encoding with the opposite meaning, so an implementation that ignored
        // the immediate would pass one and fail the other.
        wide_float(
            "vinsertf128 ymm, xmm, 0",
            32,
            asm(|a| a.vinsertf128(ymm0, ymm0, xmm2, 0u32)),
        ),
    ]);
}

/// VZEROUPPER clears bits 128-255 of every vector register and leaves the low
/// halves alone. Its entire effect lives in the half that was invisible until
/// now, so this case could not have existed before this change.
///
/// It is not a packed case: those checks read the *low* half of XMM0, which is
/// exactly the part this instruction must not touch, so demanding that it vary
/// would be asking the wrong register a question it cannot answer. What the
/// comparison pins is that both engines cleared all sixteen upper halves and
/// changed nothing else.
#[test]
fn wide_zeroupper() {
    run(vec![
        Case::new("vzeroupper", asm(|a| a.vzeroupper())).wide(),
    ]);
}

/// The wide transfer needs its own scaffolding test for the same reason the
/// 128-bit one does: if the stub loaded the upper halves but captured nothing,
/// or captured the host's rather than the run's, every 256-bit case above would
/// agree with the hardware while comparing zero against zero — and
/// `wide_zeroupper` in particular would pass by doing nothing at all.
///
/// A NOP must give back all 256 bits of all sixteen registers exactly.
#[test]
fn wide_stub_round_trips_the_upper_halves_through_a_nop() {
    if !host_has_avx() {
        return;
    }
    let mut oracle = NativeOracle::new();
    oracle.compile(&[0x90], true).unwrap();

    let stack_pointer = oracle.stack_pointer();
    let mut rng = Rng::new(0x5EED_A5A5);
    let stack = vec![0u8; STACK_HI - STACK_LO];

    let mut saw_nonzero_upper = false;
    for _ in 0..64 {
        let input = gen_state(&mut rng, stack_pointer, 32, LaneKind::Int, true);
        let (out, _) = oracle.run(&input, &stack);
        for i in 0..16 {
            assert_eq!(out.xmm[i], input.xmm[i], "nop must not change xmm{i}");
            assert_eq!(
                out.ymm_hi[i], input.ymm_hi[i],
                "nop must not change the upper half of ymm{i}"
            );
        }
        saw_nonzero_upper |= input.ymm_hi.iter().any(|&v| v != 0);
    }
    assert!(
        saw_nonzero_upper,
        "every generated upper half was zero, so the round trip proved nothing"
    );
}
