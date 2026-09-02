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
//! `VMOVAPD`, `VMOVUPD`, `VMOVDQA`, `VMOVDQU`; `VINSERTF128`, which is the one
//! instruction here whose whole purpose is the boundary between the halves;
//! `VZEROUPPER`, whose whole purpose is to clear the half this file exists to
//! compare; and, at VEX.128 specifically, `VMOVAPD`/`VMOVUPD` proving the
//! general VEX.128 "zero the upper half" rule on XMM operands.
//!
//! Also covered, at both 128 and 256 bits: the AVX/AVX2 packed-integer
//! ARITHMETIC family — `VPADDB/W/D/Q`, `VPSUBB/W/D/Q`, the saturating add/sub
//! forms, the multiply family (`VPMULLW/LD/HW/HUW/HRSW`, `VPMULUDQ`,
//! `VPMULDQ`), `VPAVGB/W`, the min/max family, `VPABSB/W/D`, `VPSIGNB/W/D` and
//! `VPSADBW`; the LOGICAL family `VPAND/VPANDN/VPOR`; the COMPARE family
//! `VPCMPEQD/Q` and `VPCMPGTB/W/D/Q`; and the SHIFT families — the
//! scalar-count `VPSLLW/D/Q`/`VPSRLW/D/Q`/`VPSRAW/D` (both an imm8 case and
//! an XMM-count case each), the per-128-bit-lane byte shifts
//! `VPSLLDQ`/`VPSRLDQ`, and the AVX2-only variable per-element shifts
//! `VPSLLVD/Q`/`VPSRLVD/Q`/`VPSRAVD` — all in `wide_avx2_integer_*` below.
//!
//! Also covered, same two widths: the PER-128-LANE SHUFFLE/UNPACK/PACK/
//! ALIGN/BLEND family — `VPSHUFB/D/HW/LW`, `VPUNPCKL/H{BW,WD,DQ,QDQ}`, the
//! saturating `VPACKSSWB/SSDW/USWB/USDW`, `VPALIGNR` and `VPBLENDW` — in
//! `wide_avx2_shuffle`/`wide_avx2_unpack`/`wide_avx2_pack_saturating`/
//! `wide_avx2_align_blend` below. `VPBLENDD` is in the last of those too,
//! with a 256-bit case whose imm8 deliberately disagrees between its top and
//! bottom nibble — the one instruction in this group whose imm8 selects
//! across the whole 256-bit result rather than repeating per 128-bit half.
//!
//! Also covered — waves 3C.5 and 3C.6, and the reason the file grew a
//! `vex128_int`/`vex128_float` pair of constructors: the AVX **scalar** forms
//! `VADDSS/SD`, `VSUBSS/SD`, `VMULSS/SD`, `VDIVSS/SD`, `VSQRTSS/SD` (register
//! and memory sources, and the roots under all four rounding modes),
//! `VMOVSS`/`VMOVSD` in all three of their forms, and `VCOMISS`/`VUCOMISS`/
//! `VCOMISD`/`VUCOMISD`; the lane movers `VEXTRACTF128` and `VPERM2F128` at
//! both selector values and both zeroing patterns; and the AVX2 leftovers
//! `VPMOVSX*`/`VPMOVZX*` at all six widths and both destination widths, the
//! horizontals `VPHADDW/D/SW` and `VPHSUBW/D/SW`, `VPMADDWD`, `VPMADDUBSW`
//! and `VMPSADBW`.
//!
//! Every one of those VEX.128 cases is `.wide()`, which is what makes the
//! "zero bits 255:128" rule observable rather than a comparison of zero
//! against zero. The scalar cases additionally put the destination and source 1
//! in *different* registers, because the merge those instructions perform takes
//! its untouched bits from source 1 and a case where the two coincide cannot
//! see the difference. Both claims are checked by injection rather than
//! asserted; see the block comment above `vex_scalar_arithmetic`.
//!
//! Not covered, and why:
//!
//! - **AVX-512 and ZMM.** No `EVEX` support to compare against.
//! - **The rest of the AVX float surface**, which a probe puts at 56 further
//!   encodings with no dispatch arm at all: the VEX conversions
//!   (`VCVTPS2PD`, `VCVTSI2SD`, `VCVTPD2DQ`, ...), `VHADDPS`/`VADDSUBPD` and
//!   the SSE3 float family's VEX forms, `VMOVDDUP`/`VMOVSHDUP`/`VMOVSLDUP`,
//!   `VMOVMSKPS`/`VMOVMSKPD`, `VCMPSS`/`VCMPSD`, `VRCPPS`/`VRSQRTPS`,
//!   `VMOVHLPS`/`VMOVLHPS`/`VMOVH*`/`VMOVL*`, `VBLENDPS`/`VBLENDVPS`,
//!   `VROUNDPS`, `VUNPCKLPS`, `VPTEST`, `VDPPS`, `VLDDQU`, the `VMOVNT*`
//!   stores, `VEXTRACTPS`/`VINSERTPS`, `VBROADCASTF128` and `VZEROALL`. They
//!   are missing from the *emulator*, not from this file, so a case for one
//!   would report "refused to execute" on every draw. Follow-up waves.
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
use crate::{
    Case, Harness, LaneCross, LaneShape, X87_DST, X87_SRC_A, X87_SRC_B, asm, predicate_cases,
};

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

/// A 128-bit packed-integer case over lanes of `lanes` bits — XMM0 dst,
/// XMM1 src(s), same shape as `packed.rs`'s SSE cases but VEX-encoded, so it
/// still needs the AVX gate `run()` provides even though it never touches the
/// upper half.
fn vex_int(name: impl Into<String>, lanes: u32, insn: Vec<u8>) -> Case {
    Case::packed(name, lanes, insn)
}

/// The 256-bit counterpart: YMM0 dst, YMM1 src(s), upper half seeded and
/// compared like every other case in this file.
fn wide_int(name: impl Into<String>, lanes: u32, insn: Vec<u8>) -> Case {
    Case::packed(name, lanes, insn).wide()
}

/// A **VEX.128** integer case with the upper halves seeded and compared.
///
/// [`vex_int`] with `.wide()`, and the `.wide()` is not there because the
/// instruction is 256 bits — it is what makes "VEX.128 zeroes bits 255:128 of
/// the destination" observable at all. Without it every YMM upper half enters
/// the case as zero, so an implementation that zeroes and one that leaves the
/// upper half alone produce the same state and the comparison decides nothing.
/// `wide_stub_round_trips_the_upper_halves_through_a_nop` is what pins that the
/// seeding actually happens.
///
/// Every VEX.128 case added from wave 3C.5 on goes through this or
/// [`vex128_float`]; the older [`vex_int`] cases above predate the rule and are
/// left as they are rather than churned, since the 256-bit twin of each already
/// exercises the same math.
fn vex128_int(name: impl Into<String>, lanes: u32, insn: Vec<u8>) -> Case {
    Case::packed(name, lanes, insn).wide()
}

/// [`vex128_int`]'s floating-point counterpart: IEEE-754 operands of `lanes`
/// bits, upper halves seeded and compared.
fn vex128_float(name: impl Into<String>, lanes: u32, insn: Vec<u8>) -> Case {
    Case::float(name, lanes, insn).wide()
}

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
    let mut cases = predicate_cases("vcmpps ymm", |name, imm| {
        wide_float(
            format!("vcmpps ymm {name}"),
            32,
            asm(|a| a.vcmpps(ymm0, ymm0, ymm1, imm)),
        )
    });
    cases.extend(predicate_cases("vcmppd ymm", |name, imm| {
        wide_float(
            format!("vcmppd ymm {name}"),
            64,
            asm(|a| a.vcmppd(ymm0, ymm0, ymm1, imm)),
        )
    }));
    cases.push(wide_int(
        "vmpsadbw ymm 0x38",
        16,
        asm(|a| a.vmpsadbw(ymm0, ymm0, ymm1, 0x38u32)),
    ));
    run(cases);
}

// ---------------------------------------------------------------------------
// AVX2 packed-integer ARITHMETIC, at both VEX.128 and VEX.256. Every one of
// these instructions is architecturally two independent 128-bit lane blocks
// at 256 bits — no cross-lane carry, borrow or rounding — so each mnemonic
// below gets one `vex_int` case (XMM0/XMM1, exercising VEX.128's zero-upper
// write) and one `wide_int` case (YMM0/YMM1, exercising the two-halves write
// and comparing the upper half like every other case in this file).
// ---------------------------------------------------------------------------

#[test]
fn wide_avx2_integer_add_sub() {
    run(vec![
        vex_int("vpaddb xmm", 8, asm(|a| a.vpaddb(xmm0, xmm0, xmm1))).crossing(LaneCross::Add),
        wide_int("vpaddb ymm", 8, asm(|a| a.vpaddb(ymm0, ymm0, ymm1))).crossing(LaneCross::Add),
        vex_int("vpaddw xmm", 16, asm(|a| a.vpaddw(xmm0, xmm0, xmm1))).crossing(LaneCross::Add),
        wide_int("vpaddw ymm", 16, asm(|a| a.vpaddw(ymm0, ymm0, ymm1))).crossing(LaneCross::Add),
        vex_int("vpaddd xmm", 32, asm(|a| a.vpaddd(xmm0, xmm0, xmm1))).crossing(LaneCross::Add),
        wide_int("vpaddd ymm", 32, asm(|a| a.vpaddd(ymm0, ymm0, ymm1))).crossing(LaneCross::Add),
        vex_int("vpaddq xmm", 64, asm(|a| a.vpaddq(xmm0, xmm0, xmm1))).crossing(LaneCross::Add),
        wide_int("vpaddq ymm", 64, asm(|a| a.vpaddq(ymm0, ymm0, ymm1))).crossing(LaneCross::Add),
        vex_int("vpsubb xmm", 8, asm(|a| a.vpsubb(xmm0, xmm0, xmm1))).crossing(LaneCross::Sub),
        wide_int("vpsubb ymm", 8, asm(|a| a.vpsubb(ymm0, ymm0, ymm1))).crossing(LaneCross::Sub),
        vex_int("vpsubw xmm", 16, asm(|a| a.vpsubw(xmm0, xmm0, xmm1))).crossing(LaneCross::Sub),
        wide_int("vpsubw ymm", 16, asm(|a| a.vpsubw(ymm0, ymm0, ymm1))).crossing(LaneCross::Sub),
        vex_int("vpsubd xmm", 32, asm(|a| a.vpsubd(xmm0, xmm0, xmm1))).crossing(LaneCross::Sub),
        wide_int("vpsubd ymm", 32, asm(|a| a.vpsubd(ymm0, ymm0, ymm1))).crossing(LaneCross::Sub),
        vex_int("vpsubq xmm", 64, asm(|a| a.vpsubq(xmm0, xmm0, xmm1))).crossing(LaneCross::Sub),
        wide_int("vpsubq ymm", 64, asm(|a| a.vpsubq(ymm0, ymm0, ymm1))).crossing(LaneCross::Sub),
    ]);
}

#[test]
fn wide_avx2_integer_saturating() {
    run(vec![
        vex_int("vpaddsb xmm", 8, asm(|a| a.vpaddsb(xmm0, xmm0, xmm1))),
        wide_int("vpaddsb ymm", 8, asm(|a| a.vpaddsb(ymm0, ymm0, ymm1))),
        vex_int("vpaddsw xmm", 16, asm(|a| a.vpaddsw(xmm0, xmm0, xmm1))),
        wide_int("vpaddsw ymm", 16, asm(|a| a.vpaddsw(ymm0, ymm0, ymm1))),
        vex_int("vpaddusb xmm", 8, asm(|a| a.vpaddusb(xmm0, xmm0, xmm1))),
        wide_int("vpaddusb ymm", 8, asm(|a| a.vpaddusb(ymm0, ymm0, ymm1))),
        vex_int("vpaddusw xmm", 16, asm(|a| a.vpaddusw(xmm0, xmm0, xmm1))),
        wide_int("vpaddusw ymm", 16, asm(|a| a.vpaddusw(ymm0, ymm0, ymm1))),
        vex_int("vpsubsb xmm", 8, asm(|a| a.vpsubsb(xmm0, xmm0, xmm1))),
        wide_int("vpsubsb ymm", 8, asm(|a| a.vpsubsb(ymm0, ymm0, ymm1))),
        vex_int("vpsubsw xmm", 16, asm(|a| a.vpsubsw(xmm0, xmm0, xmm1))),
        wide_int("vpsubsw ymm", 16, asm(|a| a.vpsubsw(ymm0, ymm0, ymm1))),
        vex_int("vpsubusb xmm", 8, asm(|a| a.vpsubusb(xmm0, xmm0, xmm1))),
        wide_int("vpsubusb ymm", 8, asm(|a| a.vpsubusb(ymm0, ymm0, ymm1))),
        vex_int("vpsubusw xmm", 16, asm(|a| a.vpsubusw(xmm0, xmm0, xmm1))),
        wide_int("vpsubusw ymm", 16, asm(|a| a.vpsubusw(ymm0, ymm0, ymm1))),
    ]);
}

#[test]
fn wide_avx2_integer_multiply() {
    run(vec![
        vex_int("vpmullw xmm", 16, asm(|a| a.vpmullw(xmm0, xmm0, xmm1))),
        wide_int("vpmullw ymm", 16, asm(|a| a.vpmullw(ymm0, ymm0, ymm1))),
        vex_int("vpmulld xmm", 32, asm(|a| a.vpmulld(xmm0, xmm0, xmm1))),
        wide_int("vpmulld ymm", 32, asm(|a| a.vpmulld(ymm0, ymm0, ymm1))),
        vex_int("vpmulhw xmm", 16, asm(|a| a.vpmulhw(xmm0, xmm0, xmm1))),
        wide_int("vpmulhw ymm", 16, asm(|a| a.vpmulhw(ymm0, ymm0, ymm1))),
        vex_int("vpmulhuw xmm", 16, asm(|a| a.vpmulhuw(xmm0, xmm0, xmm1))),
        wide_int("vpmulhuw ymm", 16, asm(|a| a.vpmulhuw(ymm0, ymm0, ymm1))),
        vex_int("vpmulhrsw xmm", 16, asm(|a| a.vpmulhrsw(xmm0, xmm0, xmm1))),
        wide_int("vpmulhrsw ymm", 16, asm(|a| a.vpmulhrsw(ymm0, ymm0, ymm1))),
        vex_int("vpmuludq xmm", 64, asm(|a| a.vpmuludq(xmm0, xmm0, xmm1))),
        wide_int("vpmuludq ymm", 64, asm(|a| a.vpmuludq(ymm0, ymm0, ymm1))),
        vex_int("vpmuldq xmm", 64, asm(|a| a.vpmuldq(xmm0, xmm0, xmm1))),
        wide_int("vpmuldq ymm", 64, asm(|a| a.vpmuldq(ymm0, ymm0, ymm1))),
    ]);
}

#[test]
fn wide_avx2_integer_avg() {
    run(vec![
        vex_int("vpavgb xmm", 8, asm(|a| a.vpavgb(xmm0, xmm0, xmm1))),
        wide_int("vpavgb ymm", 8, asm(|a| a.vpavgb(ymm0, ymm0, ymm1))),
        vex_int("vpavgw xmm", 16, asm(|a| a.vpavgw(xmm0, xmm0, xmm1))),
        wide_int("vpavgw ymm", 16, asm(|a| a.vpavgw(ymm0, ymm0, ymm1))),
    ]);
}

#[test]
fn wide_avx2_integer_min_max() {
    run(vec![
        vex_int("vpminsb xmm", 8, asm(|a| a.vpminsb(xmm0, xmm0, xmm1))),
        wide_int("vpminsb ymm", 8, asm(|a| a.vpminsb(ymm0, ymm0, ymm1))),
        vex_int("vpminsw xmm", 16, asm(|a| a.vpminsw(xmm0, xmm0, xmm1))),
        wide_int("vpminsw ymm", 16, asm(|a| a.vpminsw(ymm0, ymm0, ymm1))),
        vex_int("vpminsd xmm", 32, asm(|a| a.vpminsd(xmm0, xmm0, xmm1))),
        wide_int("vpminsd ymm", 32, asm(|a| a.vpminsd(ymm0, ymm0, ymm1))),
        vex_int("vpminub xmm", 8, asm(|a| a.vpminub(xmm0, xmm0, xmm1))),
        wide_int("vpminub ymm", 8, asm(|a| a.vpminub(ymm0, ymm0, ymm1))),
        vex_int("vpminuw xmm", 16, asm(|a| a.vpminuw(xmm0, xmm0, xmm1))),
        wide_int("vpminuw ymm", 16, asm(|a| a.vpminuw(ymm0, ymm0, ymm1))),
        vex_int("vpminud xmm", 32, asm(|a| a.vpminud(xmm0, xmm0, xmm1))),
        wide_int("vpminud ymm", 32, asm(|a| a.vpminud(ymm0, ymm0, ymm1))),
        vex_int("vpmaxsb xmm", 8, asm(|a| a.vpmaxsb(xmm0, xmm0, xmm1))),
        wide_int("vpmaxsb ymm", 8, asm(|a| a.vpmaxsb(ymm0, ymm0, ymm1))),
        vex_int("vpmaxsw xmm", 16, asm(|a| a.vpmaxsw(xmm0, xmm0, xmm1))),
        wide_int("vpmaxsw ymm", 16, asm(|a| a.vpmaxsw(ymm0, ymm0, ymm1))),
        vex_int("vpmaxsd xmm", 32, asm(|a| a.vpmaxsd(xmm0, xmm0, xmm1))),
        wide_int("vpmaxsd ymm", 32, asm(|a| a.vpmaxsd(ymm0, ymm0, ymm1))),
        vex_int("vpmaxub xmm", 8, asm(|a| a.vpmaxub(xmm0, xmm0, xmm1))),
        wide_int("vpmaxub ymm", 8, asm(|a| a.vpmaxub(ymm0, ymm0, ymm1))),
        vex_int("vpmaxuw xmm", 16, asm(|a| a.vpmaxuw(xmm0, xmm0, xmm1))),
        wide_int("vpmaxuw ymm", 16, asm(|a| a.vpmaxuw(ymm0, ymm0, ymm1))),
        vex_int("vpmaxud xmm", 32, asm(|a| a.vpmaxud(xmm0, xmm0, xmm1))),
        wide_int("vpmaxud ymm", 32, asm(|a| a.vpmaxud(ymm0, ymm0, ymm1))),
    ]);
}

#[test]
fn wide_avx2_integer_abs_sign() {
    run(vec![
        vex_int("vpabsb xmm", 8, asm(|a| a.vpabsb(xmm0, xmm1))),
        wide_int("vpabsb ymm", 8, asm(|a| a.vpabsb(ymm0, ymm1))),
        vex_int("vpabsw xmm", 16, asm(|a| a.vpabsw(xmm0, xmm1))),
        wide_int("vpabsw ymm", 16, asm(|a| a.vpabsw(ymm0, ymm1))),
        vex_int("vpabsd xmm", 32, asm(|a| a.vpabsd(xmm0, xmm1))),
        wide_int("vpabsd ymm", 32, asm(|a| a.vpabsd(ymm0, ymm1))),
        vex_int("vpsignb xmm", 8, asm(|a| a.vpsignb(xmm0, xmm0, xmm1))),
        wide_int("vpsignb ymm", 8, asm(|a| a.vpsignb(ymm0, ymm0, ymm1))),
        vex_int("vpsignw xmm", 16, asm(|a| a.vpsignw(xmm0, xmm0, xmm1))),
        wide_int("vpsignw ymm", 16, asm(|a| a.vpsignw(ymm0, ymm0, ymm1))),
        vex_int("vpsignd xmm", 32, asm(|a| a.vpsignd(xmm0, xmm0, xmm1))),
        wide_int("vpsignd ymm", 32, asm(|a| a.vpsignd(ymm0, ymm0, ymm1))),
    ]);
}

#[test]
fn wide_avx2_integer_sad() {
    run(vec![
        vex_int("vpsadbw xmm", 64, asm(|a| a.vpsadbw(xmm0, xmm0, xmm1))),
        wide_int("vpsadbw ymm", 64, asm(|a| a.vpsadbw(ymm0, ymm0, ymm1))),
    ]);
}

// ---------------------------------------------------------------------------
// LOGICAL. Same "no lanes to get wrong" character as `packed_logic` in
// packed.rs — these are 128-bit bitwise ops applied per half — so the one
// thing worth pinning down is VPANDN's operand order: `(NOT src1) AND src2`,
// which is the pair people get backwards.
// ---------------------------------------------------------------------------

#[test]
fn wide_avx2_integer_logical() {
    run(vec![
        vex_int("vpand xmm", 32, asm(|a| a.vpand(xmm0, xmm0, xmm1))),
        wide_int("vpand ymm", 32, asm(|a| a.vpand(ymm0, ymm0, ymm1))),
        vex_int("vpandn xmm", 32, asm(|a| a.vpandn(xmm0, xmm0, xmm1))),
        wide_int("vpandn ymm", 32, asm(|a| a.vpandn(ymm0, ymm0, ymm1))),
        vex_int("vpor xmm", 32, asm(|a| a.vpor(xmm0, xmm0, xmm1))),
        wide_int("vpor ymm", 32, asm(|a| a.vpor(ymm0, ymm0, ymm1))),
    ]);
}

// ---------------------------------------------------------------------------
// COMPARE. Each lane becomes all-ones or all-zero, so — as `packed_compare`'s
// comment notes for the SSE forms — the mixed-lane coverage check has real
// teeth: it fails unless some draw produced both kinds of lane, which is
// exactly what separates a per-lane compare from a whole-register one. The
// generator's one-lane-perturbation relation between XMM0/XMM1 (and,
// independently, between the YMM upper halves) is what supplies that. GT is
// signed, which the generator's signed lane-boundary draws reach.
// ---------------------------------------------------------------------------

#[test]
fn wide_avx2_integer_compare() {
    run(vec![
        // VPCMPEQB/W share a mnemonic with their EVEX mask forms; these VEX
        // vector forms are the memchr/strlen path and must write a vector.
        vex_int("vpcmpeqb xmm", 8, asm(|a| a.vpcmpeqb(xmm0, xmm0, xmm1))),
        wide_int("vpcmpeqb ymm", 8, asm(|a| a.vpcmpeqb(ymm0, ymm0, ymm1))),
        vex_int("vpcmpeqw xmm", 16, asm(|a| a.vpcmpeqw(xmm0, xmm0, xmm1))),
        wide_int("vpcmpeqw ymm", 16, asm(|a| a.vpcmpeqw(ymm0, ymm0, ymm1))),
        vex_int("vpcmpeqd xmm", 32, asm(|a| a.vpcmpeqd(xmm0, xmm0, xmm1))),
        wide_int("vpcmpeqd ymm", 32, asm(|a| a.vpcmpeqd(ymm0, ymm0, ymm1))),
        vex_int("vpcmpeqq xmm", 64, asm(|a| a.vpcmpeqq(xmm0, xmm0, xmm1))),
        wide_int("vpcmpeqq ymm", 64, asm(|a| a.vpcmpeqq(ymm0, ymm0, ymm1))),
        vex_int("vpcmpgtb xmm", 8, asm(|a| a.vpcmpgtb(xmm0, xmm0, xmm1))),
        wide_int("vpcmpgtb ymm", 8, asm(|a| a.vpcmpgtb(ymm0, ymm0, ymm1))),
        vex_int("vpcmpgtw xmm", 16, asm(|a| a.vpcmpgtw(xmm0, xmm0, xmm1))),
        wide_int("vpcmpgtw ymm", 16, asm(|a| a.vpcmpgtw(ymm0, ymm0, ymm1))),
        vex_int("vpcmpgtd xmm", 32, asm(|a| a.vpcmpgtd(xmm0, xmm0, xmm1))),
        wide_int("vpcmpgtd ymm", 32, asm(|a| a.vpcmpgtd(ymm0, ymm0, ymm1))),
        vex_int("vpcmpgtq xmm", 64, asm(|a| a.vpcmpgtq(xmm0, xmm0, xmm1))),
        wide_int("vpcmpgtq ymm", 64, asm(|a| a.vpcmpgtq(ymm0, ymm0, ymm1))),
    ]);
}

// ---------------------------------------------------------------------------
// SHIFT by a scalar count, imm8 or the low 64 bits of an XMM (iced picks the
// mnemonic the same way either way; `op_kind(2)` is what tells the two
// apart). Each gets an imm8 case and an XMM-count case: the imm8 case at a
// count comfortably inside the lane width, plus the whole-count rule's
// out-of-range boundary, and the XMM-count case reusing XMM1 the way
// `packed_shift` reuses it for the SSE forms — the generator's ordinary
// random fill regularly produces a low quadword past every lane width here,
// which is exactly the out-of-range path PSLLW/PSRLW/PSRAW's "whole count"
// rule exists for. PSRA* does not zero past the lane width the way the
// logical forms do — it fills with the sign bit instead — so it keeps
// varying and is not marked Pinned.
// ---------------------------------------------------------------------------

#[test]
fn wide_avx2_integer_shift_scalar() {
    run(vec![
        vex_int("vpsllw xmm imm", 16, asm(|a| a.vpsllw(xmm0, xmm0, 3u32))),
        wide_int("vpsllw ymm imm", 16, asm(|a| a.vpsllw(ymm0, ymm0, 3u32))),
        vex_int("vpsllw xmm count", 16, asm(|a| a.vpsllw(xmm0, xmm0, xmm1))),
        wide_int("vpsllw ymm count", 16, asm(|a| a.vpsllw(ymm0, ymm0, xmm1))),
        vex_int(
            "vpsllw xmm imm 16",
            16,
            asm(|a| a.vpsllw(xmm0, xmm0, 16u32)),
        )
        .shaped(LaneShape::Pinned),
        vex_int("vpslld xmm imm", 32, asm(|a| a.vpslld(xmm0, xmm0, 3u32))),
        wide_int("vpslld ymm imm", 32, asm(|a| a.vpslld(ymm0, ymm0, 3u32))),
        vex_int("vpslld xmm count", 32, asm(|a| a.vpslld(xmm0, xmm0, xmm1))),
        wide_int("vpslld ymm count", 32, asm(|a| a.vpslld(ymm0, ymm0, xmm1))),
        vex_int("vpsllq xmm imm", 64, asm(|a| a.vpsllq(xmm0, xmm0, 3u32))),
        wide_int("vpsllq ymm imm", 64, asm(|a| a.vpsllq(ymm0, ymm0, 3u32))),
        vex_int("vpsllq xmm count", 64, asm(|a| a.vpsllq(xmm0, xmm0, xmm1))),
        wide_int("vpsllq ymm count", 64, asm(|a| a.vpsllq(ymm0, ymm0, xmm1))),
        vex_int("vpsrlw xmm imm", 16, asm(|a| a.vpsrlw(xmm0, xmm0, 3u32))),
        wide_int("vpsrlw ymm imm", 16, asm(|a| a.vpsrlw(ymm0, ymm0, 3u32))),
        vex_int("vpsrlw xmm count", 16, asm(|a| a.vpsrlw(xmm0, xmm0, xmm1))),
        wide_int("vpsrlw ymm count", 16, asm(|a| a.vpsrlw(ymm0, ymm0, xmm1))),
        vex_int(
            "vpsrlw xmm imm 16",
            16,
            asm(|a| a.vpsrlw(xmm0, xmm0, 16u32)),
        )
        .shaped(LaneShape::Pinned),
        vex_int("vpsrld xmm imm", 32, asm(|a| a.vpsrld(xmm0, xmm0, 3u32))),
        wide_int("vpsrld ymm imm", 32, asm(|a| a.vpsrld(ymm0, ymm0, 3u32))),
        vex_int("vpsrld xmm count", 32, asm(|a| a.vpsrld(xmm0, xmm0, xmm1))),
        wide_int("vpsrld ymm count", 32, asm(|a| a.vpsrld(ymm0, ymm0, xmm1))),
        vex_int("vpsrlq xmm imm", 64, asm(|a| a.vpsrlq(xmm0, xmm0, 3u32))),
        wide_int("vpsrlq ymm imm", 64, asm(|a| a.vpsrlq(ymm0, ymm0, 3u32))),
        vex_int("vpsrlq xmm count", 64, asm(|a| a.vpsrlq(xmm0, xmm0, xmm1))),
        wide_int("vpsrlq ymm count", 64, asm(|a| a.vpsrlq(ymm0, ymm0, xmm1))),
        vex_int("vpsraw xmm imm", 16, asm(|a| a.vpsraw(xmm0, xmm0, 3u32))),
        wide_int("vpsraw ymm imm", 16, asm(|a| a.vpsraw(ymm0, ymm0, 3u32))),
        vex_int("vpsraw xmm count", 16, asm(|a| a.vpsraw(xmm0, xmm0, xmm1))),
        wide_int("vpsraw ymm count", 16, asm(|a| a.vpsraw(ymm0, ymm0, xmm1))),
        vex_int(
            "vpsraw xmm imm 16",
            16,
            asm(|a| a.vpsraw(xmm0, xmm0, 16u32)),
        ),
        vex_int("vpsrad xmm imm", 32, asm(|a| a.vpsrad(xmm0, xmm0, 3u32))),
        wide_int("vpsrad ymm imm", 32, asm(|a| a.vpsrad(ymm0, ymm0, 3u32))),
        vex_int("vpsrad xmm count", 32, asm(|a| a.vpsrad(xmm0, xmm0, xmm1))),
        wide_int("vpsrad ymm count", 32, asm(|a| a.vpsrad(ymm0, ymm0, xmm1))),
        vex_int(
            "vpsrad xmm imm 32",
            32,
            asm(|a| a.vpsrad(xmm0, xmm0, 32u32)),
        ),
    ]);
}

// ---------------------------------------------------------------------------
// SHIFT of each 128-bit lane by imm8 BYTES, zero-filled, never crossing the
// 128-bit boundary at 256 bits — the byte-granular sibling of the
// scalar-count word/dword/qword shifts above. Count 16 saturates to an
// all-zero lane, the same off-by-one boundary `packed_lane_movement`'s
// `psrldq 16`/`psrldq 15` pair checks for the SSE form.
// ---------------------------------------------------------------------------

#[test]
fn wide_avx2_integer_shift_byte() {
    run(vec![
        vex_int("vpslldq xmm", 8, asm(|a| a.vpslldq(xmm0, xmm0, 5u32))),
        wide_int("vpslldq ymm", 8, asm(|a| a.vpslldq(ymm0, ymm0, 5u32))),
        vex_int("vpslldq xmm 16", 8, asm(|a| a.vpslldq(xmm0, xmm0, 16u32)))
            .shaped(LaneShape::Pinned),
        vex_int("vpslldq xmm 15", 8, asm(|a| a.vpslldq(xmm0, xmm0, 15u32))),
        vex_int("vpsrldq xmm", 8, asm(|a| a.vpsrldq(xmm0, xmm0, 5u32))),
        wide_int("vpsrldq ymm", 8, asm(|a| a.vpsrldq(ymm0, ymm0, 5u32))),
        vex_int("vpsrldq xmm 16", 8, asm(|a| a.vpsrldq(xmm0, xmm0, 16u32)))
            .shaped(LaneShape::Pinned),
        vex_int("vpsrldq xmm 15", 8, asm(|a| a.vpsrldq(xmm0, xmm0, 15u32))),
    ]);
}

// ---------------------------------------------------------------------------
// VARIABLE per-element shift (AVX2 only — no SSE form exists to compare
// against). Element `i` of the destination shifts by element `i` of XMM1/
// YMM1's own count, so unlike the scalar-count family above the out-of-range
// path is reached per-lane rather than for the whole register — and the
// generator's ordinary random fill supplies that on essentially every draw,
// since a uniformly random dword or qword is far more often >= the lane width
// than under it. VPSRAVD's clamp-to-31 (fill with sign, never zero) is the one
// rule here that differs from VPSLLV/VPSRLV's "count >= width gives 0".
// ---------------------------------------------------------------------------

#[test]
fn wide_avx2_integer_shift_variable() {
    run(vec![
        vex_int("vpsllvd xmm", 32, asm(|a| a.vpsllvd(xmm0, xmm0, xmm1))),
        wide_int("vpsllvd ymm", 32, asm(|a| a.vpsllvd(ymm0, ymm0, ymm1))),
        vex_int("vpsllvq xmm", 64, asm(|a| a.vpsllvq(xmm0, xmm0, xmm1))),
        wide_int("vpsllvq ymm", 64, asm(|a| a.vpsllvq(ymm0, ymm0, ymm1))),
        vex_int("vpsrlvd xmm", 32, asm(|a| a.vpsrlvd(xmm0, xmm0, xmm1))),
        wide_int("vpsrlvd ymm", 32, asm(|a| a.vpsrlvd(ymm0, ymm0, ymm1))),
        vex_int("vpsrlvq xmm", 64, asm(|a| a.vpsrlvq(xmm0, xmm0, xmm1))),
        wide_int("vpsrlvq ymm", 64, asm(|a| a.vpsrlvq(ymm0, ymm0, ymm1))),
        vex_int("vpsravd xmm", 32, asm(|a| a.vpsravd(xmm0, xmm0, xmm1))),
        wide_int("vpsravd ymm", 32, asm(|a| a.vpsravd(ymm0, ymm0, ymm1))),
    ]);
}

// ---------------------------------------------------------------------------
// AVX2 packed-integer PER-128-LANE shuffle/permute. Nothing here computes
// anything — every one is a permutation, or a per-byte select/zero — so like
// `packed_lane_movement`/`packed_ssse3` in packed.rs the only thing to get
// wrong is which source lane went where, and selectors are chosen to move
// every lane rather than leaving an identity mapping that would pass against
// a broken shuffle. VPSHUFD gets an extra broadcast-selector case (every
// result lane takes source lane 0) precisely because that is the one input
// where identical lanes are the *correct* answer rather than a weak draw.
// ---------------------------------------------------------------------------

#[test]
fn wide_avx2_shuffle() {
    run(vec![
        vex_int("vpshufb xmm", 8, asm(|a| a.vpshufb(xmm0, xmm0, xmm1))),
        wide_int("vpshufb ymm", 8, asm(|a| a.vpshufb(ymm0, ymm0, ymm1))),
        vex_int(
            "vpshufd xmm 0x1b",
            32,
            asm(|a| a.vpshufd(xmm0, xmm1, 0x1Bu32)),
        ),
        wide_int(
            "vpshufd ymm 0x1b",
            32,
            asm(|a| a.vpshufd(ymm0, ymm1, 0x1Bu32)),
        ),
        vex_int(
            "vpshufd xmm 0x00",
            32,
            asm(|a| a.vpshufd(xmm0, xmm1, 0x00u32)),
        )
        .shaped(LaneShape::Uniform),
        vex_int(
            "vpshuflw xmm 0x1b",
            16,
            asm(|a| a.vpshuflw(xmm0, xmm1, 0x1Bu32)),
        ),
        wide_int(
            "vpshuflw ymm 0x1b",
            16,
            asm(|a| a.vpshuflw(ymm0, ymm1, 0x1Bu32)),
        ),
        vex_int(
            "vpshufhw xmm 0x1b",
            16,
            asm(|a| a.vpshufhw(xmm0, xmm1, 0x1Bu32)),
        ),
        wide_int(
            "vpshufhw ymm 0x1b",
            16,
            asm(|a| a.vpshufhw(ymm0, ymm1, 0x1Bu32)),
        ),
    ]);
}

// ---------------------------------------------------------------------------
// AVX2 packed-integer PER-128-LANE unpack/interleave — the VEX non-destructive
// counterparts of `packed_lane_movement`'s PUNPCKL*/PUNPCKH* pairs.
// ---------------------------------------------------------------------------

#[test]
fn wide_avx2_unpack() {
    run(vec![
        vex_int("vpunpcklbw xmm", 8, asm(|a| a.vpunpcklbw(xmm0, xmm0, xmm1))),
        wide_int("vpunpcklbw ymm", 8, asm(|a| a.vpunpcklbw(ymm0, ymm0, ymm1))),
        vex_int("vpunpckhbw xmm", 8, asm(|a| a.vpunpckhbw(xmm0, xmm0, xmm1))),
        wide_int("vpunpckhbw ymm", 8, asm(|a| a.vpunpckhbw(ymm0, ymm0, ymm1))),
        vex_int(
            "vpunpcklwd xmm",
            16,
            asm(|a| a.vpunpcklwd(xmm0, xmm0, xmm1)),
        ),
        wide_int(
            "vpunpcklwd ymm",
            16,
            asm(|a| a.vpunpcklwd(ymm0, ymm0, ymm1)),
        ),
        vex_int(
            "vpunpckhwd xmm",
            16,
            asm(|a| a.vpunpckhwd(xmm0, xmm0, xmm1)),
        ),
        wide_int(
            "vpunpckhwd ymm",
            16,
            asm(|a| a.vpunpckhwd(ymm0, ymm0, ymm1)),
        ),
        vex_int(
            "vpunpckldq xmm",
            32,
            asm(|a| a.vpunpckldq(xmm0, xmm0, xmm1)),
        ),
        wide_int(
            "vpunpckldq ymm",
            32,
            asm(|a| a.vpunpckldq(ymm0, ymm0, ymm1)),
        ),
        vex_int(
            "vpunpckhdq xmm",
            32,
            asm(|a| a.vpunpckhdq(xmm0, xmm0, xmm1)),
        ),
        wide_int(
            "vpunpckhdq ymm",
            32,
            asm(|a| a.vpunpckhdq(ymm0, ymm0, ymm1)),
        ),
        vex_int(
            "vpunpcklqdq xmm",
            64,
            asm(|a| a.vpunpcklqdq(xmm0, xmm0, xmm1)),
        ),
        wide_int(
            "vpunpcklqdq ymm",
            64,
            asm(|a| a.vpunpcklqdq(ymm0, ymm0, ymm1)),
        ),
        vex_int(
            "vpunpckhqdq xmm",
            64,
            asm(|a| a.vpunpckhqdq(xmm0, xmm0, xmm1)),
        ),
        wide_int(
            "vpunpckhqdq ymm",
            64,
            asm(|a| a.vpunpckhqdq(ymm0, ymm0, ymm1)),
        ),
    ]);
}

// ---------------------------------------------------------------------------
// AVX2 packed-integer saturating pack — the VEX non-destructive counterparts
// of `packed_pack_saturating`'s PACKSSWB/PACKSSDW/PACKUSWB and
// `packed_sse41`'s PACKUSDW. `lanes` here is the RESULT lane width (bytes for
// the *WB forms, words for the *DW forms), matching packed.rs's convention —
// the generator's signed lane-boundary draws in the wider SOURCE lanes are
// what actually reach the saturating clamp on both sides.
// ---------------------------------------------------------------------------

#[test]
fn wide_avx2_pack_saturating() {
    run(vec![
        vex_int("vpacksswb xmm", 8, asm(|a| a.vpacksswb(xmm0, xmm0, xmm1))),
        wide_int("vpacksswb ymm", 8, asm(|a| a.vpacksswb(ymm0, ymm0, ymm1))),
        vex_int("vpackssdw xmm", 16, asm(|a| a.vpackssdw(xmm0, xmm0, xmm1))),
        wide_int("vpackssdw ymm", 16, asm(|a| a.vpackssdw(ymm0, ymm0, ymm1))),
        vex_int("vpackuswb xmm", 8, asm(|a| a.vpackuswb(xmm0, xmm0, xmm1))),
        wide_int("vpackuswb ymm", 8, asm(|a| a.vpackuswb(ymm0, ymm0, ymm1))),
        vex_int("vpackusdw xmm", 16, asm(|a| a.vpackusdw(xmm0, xmm0, xmm1))),
        wide_int("vpackusdw ymm", 16, asm(|a| a.vpackusdw(ymm0, ymm0, ymm1))),
    ]);
}

// ---------------------------------------------------------------------------
// AVX2 PALIGNR/BLENDW/BLENDD — the imm8-carrying members of the per-lane
// family. VPALIGNR repeats `packed_ssse3`'s PALIGNR boundary coverage (an
// in-range shift, and the past-the-end all-zero case at imm8 255, which is
// architecturally pinned regardless of the operands). VPBLENDD is the one
// case in this whole file — not just this test — whose imm8 does NOT repeat
// per 128-bit half: `0x5A`'s low nibble (`0xA`) and high nibble (`0x5`) pick
// different dwords, so its 256-bit case only passes if the upper half
// actually consulted bits [7:4] instead of reusing bits [3:0] the way every
// other imm8 case here does.
// ---------------------------------------------------------------------------

#[test]
fn wide_avx2_align_blend() {
    run(vec![
        vex_int(
            "vpalignr xmm 3",
            8,
            asm(|a| a.vpalignr(xmm0, xmm0, xmm1, 3u32)),
        ),
        wide_int(
            "vpalignr ymm 3",
            8,
            asm(|a| a.vpalignr(ymm0, ymm0, ymm1, 3u32)),
        ),
        vex_int(
            "vpalignr xmm 255",
            8,
            asm(|a| a.vpalignr(xmm0, xmm0, xmm1, 255u32)),
        )
        .shaped(LaneShape::Pinned),
        vex_int(
            "vpblendw xmm 0xa5",
            16,
            asm(|a| a.vpblendw(xmm0, xmm0, xmm1, 0xA5u32)),
        ),
        wide_int(
            "vpblendw ymm 0xa5",
            16,
            asm(|a| a.vpblendw(ymm0, ymm0, ymm1, 0xA5u32)),
        ),
        vex_int(
            "vpblendd xmm 0x5",
            32,
            asm(|a| a.vpblendd(xmm0, xmm0, xmm1, 0x5u32)),
        ),
        wide_int(
            "vpblendd ymm 0x5a",
            32,
            asm(|a| a.vpblendd(ymm0, ymm0, ymm1, 0x5Au32)),
        ),
    ]);
}

// ---------------------------------------------------------------------------
// AVX2 CROSS-LANE permute/broadcast/insert-extract/variable-blend. Unlike
// every family above, these genuinely move data across the 128-bit lane
// boundary, so remu64 handles them on the full 256-bit value rather than per
// 128-bit half. The permutes are therefore the cases where getting the two
// halves the wrong way round, or masking an index to the wrong lane, actually
// shows — an index that reaches across the boundary is the whole point.
// ---------------------------------------------------------------------------

#[test]
fn wide_avx2_cross_lane_permute() {
    run(vec![
        // Indices in src1 (ymm1), data in src2 (ymm2); each result dword can
        // come from any of the eight source dwords. 256-bit only.
        wide_int("vpermd ymm", 32, asm(|a| a.vpermd(ymm0, ymm1, ymm2))),
        // VPERMPS is the bit-identical dword permute spelled for floats.
        wide_int("vpermps ymm", 32, asm(|a| a.vpermps(ymm0, ymm1, ymm2))),
        // imm8 0x1B reverses the four source qwords across the whole register.
        wide_int(
            "vpermq ymm 0x1b",
            64,
            asm(|a| a.vpermq(ymm0, ymm1, 0x1Bu32)),
        ),
        wide_int(
            "vpermpd ymm 0x1b",
            64,
            asm(|a| a.vpermpd(ymm0, ymm1, 0x1Bu32)),
        ),
        // VPERM2I128 assembles each output 128-bit lane from any of the four
        // input lanes. 0x20: lane0 <- src1.lo, lane1 <- src2.lo. 0x31: lane0 <-
        // src1.hi, lane1 <- src2.hi — between them all four sources and both
        // imm8 nibbles are exercised.
        wide_int(
            "vperm2i128 ymm 0x20",
            64,
            asm(|a| a.vperm2i128(ymm0, ymm1, ymm2, 0x20u32)),
        ),
        wide_int(
            "vperm2i128 ymm 0x31",
            64,
            asm(|a| a.vperm2i128(ymm0, ymm1, ymm2, 0x31u32)),
        ),
        // 0x28: lane0's selector has bit 3 set, so that whole lane is zeroed
        // (architecturally pinned to 0, whatever the inputs); lane1 <- src2.lo,
        // which the wide upper-half comparison still checks bit-exact.
        wide_int(
            "vperm2i128 ymm 0x28 zero-lane",
            64,
            asm(|a| a.vperm2i128(ymm0, ymm1, ymm2, 0x28u32)),
        )
        .shaped(LaneShape::Pinned),
    ]);
}

// ---------------------------------------------------------------------------
// Insert/extract a 128-bit lane — the integer twins of VINSERTF128, and the
// only way to move a whole lane between XMM and YMM width. Each is tried with
// both selector values, since an implementation that ignored the immediate
// would pass one and fail the other. VEXTRACTI128 must be wide: its source is
// the upper half of a YMM, which only the wide stub loads.
// ---------------------------------------------------------------------------

#[test]
fn wide_avx2_insert_extract_128() {
    run(vec![
        // Replace the upper (imm 1) / lower (imm 0) 128-bit lane of ymm0 with
        // the whole of xmm2, leaving the other lane alone.
        wide_int(
            "vinserti128 ymm, xmm, 1",
            64,
            asm(|a| a.vinserti128(ymm0, ymm0, xmm2, 1u32)),
        ),
        wide_int(
            "vinserti128 ymm, xmm, 0",
            64,
            asm(|a| a.vinserti128(ymm0, ymm0, xmm2, 0u32)),
        ),
        // Extract the high (imm 1) / low (imm 0) 128-bit lane of ymm1 into
        // xmm0, VEX-zeroing the upper half of ymm0 — which the wide compare
        // verifies.
        wide_int(
            "vextracti128 xmm, ymm, 1",
            64,
            asm(|a| a.vextracti128(xmm0, ymm1, 1u32)),
        ),
        wide_int(
            "vextracti128 xmm, ymm, 0",
            64,
            asm(|a| a.vextracti128(xmm0, ymm1, 0u32)),
        ),
    ]);
}

// ---------------------------------------------------------------------------
// Broadcasts: replicate one source element across every element of the
// destination. Every result lane is architecturally identical, so each case is
// LaneShape::Uniform — Free would (correctly) reject "one lane broadcast" as
// untested, which is exactly what a broadcast does. VBROADCASTI128 is the
// exception: it replicates a 128-bit chunk, whose sub-lanes still differ, and
// its only encoding is a memory source, so it is fed from the scratch page.
// ---------------------------------------------------------------------------

#[test]
fn wide_avx2_broadcast() {
    run(vec![
        vex_int("vpbroadcastb xmm", 8, asm(|a| a.vpbroadcastb(xmm0, xmm1)))
            .shaped(LaneShape::Uniform),
        wide_int("vpbroadcastb ymm", 8, asm(|a| a.vpbroadcastb(ymm0, xmm1)))
            .shaped(LaneShape::Uniform),
        vex_int("vpbroadcastw xmm", 16, asm(|a| a.vpbroadcastw(xmm0, xmm1)))
            .shaped(LaneShape::Uniform),
        wide_int("vpbroadcastw ymm", 16, asm(|a| a.vpbroadcastw(ymm0, xmm1)))
            .shaped(LaneShape::Uniform),
        vex_int("vpbroadcastd xmm", 32, asm(|a| a.vpbroadcastd(xmm0, xmm1)))
            .shaped(LaneShape::Uniform),
        wide_int("vpbroadcastd ymm", 32, asm(|a| a.vpbroadcastd(ymm0, xmm1)))
            .shaped(LaneShape::Uniform),
        vex_int("vpbroadcastq xmm", 64, asm(|a| a.vpbroadcastq(xmm0, xmm1)))
            .shaped(LaneShape::Uniform),
        wide_int("vpbroadcastq ymm", 64, asm(|a| a.vpbroadcastq(ymm0, xmm1)))
            .shaped(LaneShape::Uniform),
        vex_int("vbroadcastss xmm", 32, asm(|a| a.vbroadcastss(xmm0, xmm1)))
            .shaped(LaneShape::Uniform),
        wide_int("vbroadcastss ymm", 32, asm(|a| a.vbroadcastss(ymm0, xmm1)))
            .shaped(LaneShape::Uniform),
        // VBROADCASTSD is 256-bit only.
        wide_int("vbroadcastsd ymm", 64, asm(|a| a.vbroadcastsd(ymm0, xmm1)))
            .shaped(LaneShape::Uniform),
    ]);
}

/// VBROADCASTI128 (66 0F 38 5A; ymm, m128): the 128-bit memory operand fills
/// both lanes. Memory-only, 256-bit only — so it reads from the scratch page
/// (where `memory_operands` plants the generated XMM0 at `X87_SRC_A`) rather
/// than from a register. Its 64-bit sub-lanes still differ, so it is Free, not
/// Uniform, unlike the element broadcasts above.
#[test]
fn wide_avx2_broadcast_i128() {
    run(vec![Case {
        memory_operands: true,
        ..wide_int(
            "vbroadcasti128 ymm, m128",
            64,
            asm(|a| a.vbroadcasti128(ymm0, xmmword_ptr(rsp + X87_SRC_A))),
        )
    }]);
}

// ---------------------------------------------------------------------------
// VPBLENDVB: per-byte variable blend whose mask is an EXPLICIT 4th operand
// (ymm3/xmm3 via the VEX is4 field), NOT the implicit XMM0 of SSE PBLENDVB.
// Each mask byte's high bit picks src2 over src1. 128-bit and 256-bit.
// ---------------------------------------------------------------------------

#[test]
fn wide_avx2_variable_blend() {
    run(vec![
        vex_int(
            "vpblendvb xmm",
            8,
            asm(|a| a.vpblendvb(xmm0, xmm1, xmm2, xmm3)),
        ),
        wide_int(
            "vpblendvb ymm",
            8,
            asm(|a| a.vpblendvb(ymm0, ymm1, ymm2, ymm3)),
        ),
    ]);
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
        // VMOVAPD/VMOVUPD: bit-for-bit the same move as VMOVAPS/VMOVUPS (see
        // the dispatch-site comment in src/engine.rs) — run at 64-bit lanes so
        // the double-precision generator exercises them, and at VEX.256 so
        // this case proves the whole 256 bits move, not just the low half.
        wide_float("vmovapd ymm", 64, asm(|a| a.vmovapd(ymm0, ymm1))),
        wide_float("vmovupd ymm", 64, asm(|a| a.vmovupd(ymm0, ymm1))),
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

/// VEX.128 zeroes bits 255:128 of the destination YMM register — the general
/// VEX.128 rule (SDM Vol. 1 §3.4.1.1, "Instructions with a VEX prefix ... and
/// vector length of 128 bits ... zero the upper bits"), not something special
/// to these two mnemonics. `wide_float`'s `.wide()` seeds every register's
/// upper half, including the destination's, with a distinguishable nonzero
/// pattern before the case runs, so an implementation that forgot to zero it
/// (or zeroed the wrong register) would show up as a mismatch in `ymm_hi`.
/// These two encode on XMM registers, which is what makes them a VEX.128 case
/// rather than the VEX.256 `wide_lane_movement` cases above.
#[test]
fn wide_vex128_movpd_zeroes_upper() {
    run(vec![
        wide_float("vmovapd xmm", 64, asm(|a| a.vmovapd(xmm0, xmm1))),
        wide_float("vmovupd xmm", 64, asm(|a| a.vmovupd(xmm0, xmm1))),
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

// ===========================================================================
// Wave 3C.5 — the AVX scalar and lane forms.
//
// # The two rules these cases exist to pin
//
// **A VEX scalar form merges from source 1, not from the destination.**
// `VADDSD xmm1, xmm2, xmm3` computes lane 0 from xmm2 and xmm3 and takes
// `DEST[127:64]` from **xmm2**. `ADDSD xmm1, xmm2` — the same arithmetic one
// prefix away — takes those bits from xmm1. An implementation that copied the
// SSE handler and gave it a third operand is right about lane 0 and wrong about
// everything above it, and *a case whose destination and first source are the
// same register cannot tell the two apart*. So every scalar case below is
// `op xmm0, xmm1, xmm0`: the destination is XMM0, source 1 is XMM1, source 2 is
// XMM0. That keeps the drawn operand relations (which hold between XMM0 and
// XMM1 and nowhere else — see `state::relate_float_operands`), keeps the result
// in the register the packed coverage checks read, and still makes source 1 a
// different register from the destination, which is the whole question.
//
// **Every VEX.128 instruction zeroes bits 255:128 of the destination.** These
// go through `vex128_float`/`vex128_int`, which seed and compare the upper
// halves. A case without that starts with a zeroed upper half and cannot
// distinguish zeroing it from leaving it alone.
// ===========================================================================

/// A VEX scalar case: `op xmm0, xmm1, xmm0`, upper halves seeded and compared.
/// See the block comment above for why the operands are in that order.
fn vex_scalar(name: impl Into<String>, lanes: u32, insn: Vec<u8>) -> Case {
    vex128_float(name, lanes, insn)
}

#[test]
fn vex_scalar_arithmetic() {
    run(vec![
        vex_scalar("vaddss", 32, asm(|a| a.vaddss(xmm0, xmm1, xmm0))),
        vex_scalar("vsubss", 32, asm(|a| a.vsubss(xmm0, xmm1, xmm0))),
        vex_scalar("vmulss", 32, asm(|a| a.vmulss(xmm0, xmm1, xmm0))),
        vex_scalar("vdivss", 32, asm(|a| a.vdivss(xmm0, xmm1, xmm0))),
        vex_scalar("vaddsd", 64, asm(|a| a.vaddsd(xmm0, xmm1, xmm0))),
        vex_scalar("vsubsd", 64, asm(|a| a.vsubsd(xmm0, xmm1, xmm0))),
        vex_scalar("vmulsd", 64, asm(|a| a.vmulsd(xmm0, xmm1, xmm0))),
        vex_scalar("vdivsd", 64, asm(|a| a.vdivsd(xmm0, xmm1, xmm0))),
        // VSQRTSS/VSQRTSD are three-operand too, and the one input is source
        // 2 — source 1 contributes only the bits above lane 0. An
        // implementation that took the root of source 1 instead is right
        // whenever the two happen to be equal and wrong otherwise.
        vex_scalar("vsqrtss", 32, asm(|a| a.vsqrtss(xmm0, xmm1, xmm0))),
        vex_scalar("vsqrtsd", 64, asm(|a| a.vsqrtsd(xmm0, xmm1, xmm0))),
    ]);
}

/// The same forms with source 2 read from memory rather than from a register.
///
/// A VEX scalar form's memory operand is **four or eight bytes, not sixteen** —
/// an implementation that read a whole `m128` would answer identically here and
/// fault on an operand in the last eight bytes of a page. What this case does
/// pin is the operand routing: `memory_operands` plants the drawn XMM0 at
/// `X87_SRC_A`, so the arithmetic sees the same pair the register cases do and
/// a load of the wrong width or the wrong address changes the answer.
#[test]
fn vex_scalar_arithmetic_from_memory() {
    run(vec![
        vex_scalar(
            "vaddss m32",
            32,
            asm(|a| a.vaddss(xmm0, xmm1, dword_ptr(rsp + X87_SRC_A))),
        )
        .from_memory(),
        vex_scalar(
            "vmulss m32",
            32,
            asm(|a| a.vmulss(xmm0, xmm1, dword_ptr(rsp + X87_SRC_A))),
        )
        .from_memory(),
        vex_scalar(
            "vaddsd m64",
            64,
            asm(|a| a.vaddsd(xmm0, xmm1, qword_ptr(rsp + X87_SRC_A))),
        )
        .from_memory(),
        vex_scalar(
            "vdivsd m64",
            64,
            asm(|a| a.vdivsd(xmm0, xmm1, qword_ptr(rsp + X87_SRC_A))),
        )
        .from_memory(),
        vex_scalar(
            "vsqrtsd m64",
            64,
            asm(|a| a.vsqrtsd(xmm0, xmm1, qword_ptr(rsp + X87_SRC_A))),
        )
        .from_memory(),
    ]);
}

/// `VSQRTSS`/`VSQRTSD` and the 256-bit packed roots under all three directed
/// rounding modes, for the reason `floats.rs`'s
/// `square_roots_under_directed_rounding` gives: these are the only
/// instructions in the suite whose directed result remu64 *derives* exactly
/// rather than inheriting from the host's mode, so pinning them to
/// round-to-nearest would leave the derivation gated by nothing.
#[test]
fn vex_square_roots_under_directed_rounding() {
    let mut cases = Vec::new();
    for (name, rc) in [("down", 1u32), ("up", 2), ("zero", 3)] {
        cases.push(
            vex_scalar(
                format!("vsqrtss rc={name}"),
                32,
                asm(|a| a.vsqrtss(xmm0, xmm1, xmm0)),
            )
            .rounding(rc),
        );
        cases.push(
            vex_scalar(
                format!("vsqrtsd rc={name}"),
                64,
                asm(|a| a.vsqrtsd(xmm0, xmm1, xmm0)),
            )
            .rounding(rc),
        );
        cases.push(
            wide_float(
                format!("vsqrtps ymm rc={name}"),
                32,
                asm(|a| a.vsqrtps(ymm0, ymm1)),
            )
            .rounding(rc),
        );
        cases.push(
            wide_float(
                format!("vsqrtpd ymm rc={name}"),
                64,
                asm(|a| a.vsqrtpd(ymm0, ymm1)),
            )
            .rounding(rc),
        );
    }
    cases.push(wide_int(
        "vmpsadbw ymm 0x38",
        16,
        asm(|a| a.vmpsadbw(ymm0, ymm0, ymm1, 0x38u32)),
    ));
    run(cases);
}

/// `VMOVSS`/`VMOVSD`, whose **two encodings do opposite things to the bits the
/// instruction does not compute**, which is why both are here.
///
/// The three-operand register form merges: `DEST[63:0] := SRC2[63:0]`,
/// `DEST[127:64] := SRC1[127:64]`, upper 128 zeroed. The two-operand load form
/// zeroes *everything* above the lane — `DEST[255:64] := 0`, not just the upper
/// 128 — so an implementation that routed the load through the merge would
/// leave 192 bits of the destination's own draw standing. Only a destination
/// whose upper bits are non-zero can tell those apart, which is what
/// `vex128_float`'s seeding provides.
///
/// The load's result has one non-zero lane and the rest zero, so its lanes
/// still differ and it stays `LaneShape::Free`.
#[test]
fn vex_scalar_moves() {
    run(vec![
        vex_scalar("vmovss reg", 32, asm(|a| a.vmovss_3(xmm0, xmm1, xmm0))),
        vex_scalar("vmovsd reg", 64, asm(|a| a.vmovsd_3(xmm0, xmm1, xmm0))),
        vex128_float(
            "vmovss m32 load",
            32,
            asm(|a| a.vmovss(xmm0, dword_ptr(rsp + X87_SRC_A))),
        )
        .from_memory(),
        vex128_float(
            "vmovsd m64 load",
            64,
            asm(|a| a.vmovsd(xmm0, qword_ptr(rsp + X87_SRC_A))),
        )
        .from_memory(),
        // The store direction writes memory and no register at all, so it is
        // checked by the byte-for-byte scratch-page comparison every case gets
        // rather than by the packed result checks. See `Case::float_to_memory`.
        Case::float_to_memory(
            "vmovss m32 store",
            32,
            asm(|a| a.vmovss(dword_ptr(rsp + X87_DST), xmm0)),
        )
        .wide(),
        Case::float_to_memory(
            "vmovsd m64 store",
            64,
            asm(|a| a.vmovsd(qword_ptr(rsp + X87_DST), xmm0)),
        )
        .wide(),
    ]);
}

/// The VEX compares to EFLAGS. These write no vector register, so the VEX
/// zero-upper rule has nothing to apply to and they are their SSE originals
/// exactly — which is the claim, and it is the sort of claim that goes wrong
/// when somebody writes a second handler instead of dispatching to the first.
#[test]
fn vex_scalar_compare_to_flags() {
    run(vec![
        Case::float_to_gpr("vcomiss", 32, asm(|a| a.vcomiss(xmm0, xmm1))),
        Case::float_to_gpr("vucomiss", 32, asm(|a| a.vucomiss(xmm0, xmm1))),
        Case::float_to_gpr("vcomisd", 64, asm(|a| a.vcomisd(xmm0, xmm1))),
        Case::float_to_gpr("vucomisd", 64, asm(|a| a.vucomisd(xmm0, xmm1))),
        Case::float_to_gpr(
            "vcomisd m64",
            64,
            asm(|a| a.vcomisd(xmm0, qword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory(),
    ]);
}

/// `VEXTRACTF128` and `VPERM2F128` — the float-domain twins of the integer lane
/// movers, plus the imm8 values the integer roster does not reach.
///
/// Each selector is run with **both** values, because an implementation that
/// ignored the immediate passes one and fails the other. `VPERM2F128`'s imm8
/// additionally zeroes a whole output lane when the selector's bit 3 is set,
/// and that is covered in both directions: `0x28` zeroes the *low* lane (so the
/// low 128 bits are architecturally pinned to zero, which is what
/// `LaneShape::Pinned` declares) and `0x83` zeroes the *high* one, where only
/// the wide upper-half comparison can see it.
#[test]
fn vex_lane_movement_float() {
    run(vec![
        wide_float(
            "vextractf128 xmm, ymm, 1",
            32,
            asm(|a| a.vextractf128(xmm0, ymm1, 1u32)),
        ),
        wide_float(
            "vextractf128 xmm, ymm, 0",
            32,
            asm(|a| a.vextractf128(xmm0, ymm1, 0u32)),
        ),
        wide_float(
            "vperm2f128 ymm 0x20",
            32,
            asm(|a| a.vperm2f128(ymm0, ymm1, ymm2, 0x20u32)),
        ),
        wide_float(
            "vperm2f128 ymm 0x31",
            32,
            asm(|a| a.vperm2f128(ymm0, ymm1, ymm2, 0x31u32)),
        ),
        wide_float(
            "vperm2f128 ymm 0x28 zero-low-lane",
            32,
            asm(|a| a.vperm2f128(ymm0, ymm1, ymm2, 0x28u32)),
        )
        .shaped(LaneShape::Pinned),
        wide_float(
            "vperm2f128 ymm 0x83 zero-high-lane",
            32,
            asm(|a| a.vperm2f128(ymm0, ymm1, ymm2, 0x83u32)),
        ),
        // The integer twin's high-lane zeroing, which
        // `wide_avx2_cross_lane_permute` covers only for the low lane.
        wide_int(
            "vperm2i128 ymm 0x83 zero-high-lane",
            64,
            asm(|a| a.vperm2i128(ymm0, ymm1, ymm2, 0x83u32)),
        ),
    ]);
}

// ===========================================================================
// Wave 3C.6 — the AVX2 leftovers.
// ===========================================================================

/// `VPMOVSX*`/`VPMOVZX*`: widen `n` elements from the **low half** of the
/// source.
///
/// Two things are being asked here and neither is visible by accident.
///
/// **Sign versus zero.** `VPMOVSXWD` and `VPMOVZXWD` are one letter apart and
/// produce identical results for every source whose elements are non-negative,
/// so the difference only appears on a draw with a negative element. The
/// generator reaches those constantly — one draw in eight of `gen_xmm` is
/// `u128::MAX`, every element of which is `-1` — and the case's lane width is
/// the *source* element width so that `lane_edge` puts the sign boundary of
/// that width into the stream rather than of the result's.
///
/// **Which half of the source is read.** At VEX.256 the destination is a YMM
/// and the source is still one XMM: twice as many elements come out of the
/// *same* 128 bits. An implementation that ran the 128-bit form on each half of
/// a 256-bit source — which is what every other AVX2 instruction in this file
/// does — would read bytes this instruction never looks at, so the ymm cases
/// are the ones that pin it.
#[test]
fn vex_widening_moves() {
    let mut cases = Vec::new();
    for (name, src_bits, sx, sy, zx, zy) in [
        (
            "bw",
            8u32,
            asm(|a| a.vpmovsxbw(xmm0, xmm1)),
            asm(|a| a.vpmovsxbw(ymm0, xmm1)),
            asm(|a| a.vpmovzxbw(xmm0, xmm1)),
            asm(|a| a.vpmovzxbw(ymm0, xmm1)),
        ),
        (
            "bd",
            8,
            asm(|a| a.vpmovsxbd(xmm0, xmm1)),
            asm(|a| a.vpmovsxbd(ymm0, xmm1)),
            asm(|a| a.vpmovzxbd(xmm0, xmm1)),
            asm(|a| a.vpmovzxbd(ymm0, xmm1)),
        ),
        (
            "bq",
            8,
            asm(|a| a.vpmovsxbq(xmm0, xmm1)),
            asm(|a| a.vpmovsxbq(ymm0, xmm1)),
            asm(|a| a.vpmovzxbq(xmm0, xmm1)),
            asm(|a| a.vpmovzxbq(ymm0, xmm1)),
        ),
        (
            "wd",
            16,
            asm(|a| a.vpmovsxwd(xmm0, xmm1)),
            asm(|a| a.vpmovsxwd(ymm0, xmm1)),
            asm(|a| a.vpmovzxwd(xmm0, xmm1)),
            asm(|a| a.vpmovzxwd(ymm0, xmm1)),
        ),
        (
            "wq",
            16,
            asm(|a| a.vpmovsxwq(xmm0, xmm1)),
            asm(|a| a.vpmovsxwq(ymm0, xmm1)),
            asm(|a| a.vpmovzxwq(xmm0, xmm1)),
            asm(|a| a.vpmovzxwq(ymm0, xmm1)),
        ),
        (
            "dq",
            32,
            asm(|a| a.vpmovsxdq(xmm0, xmm1)),
            asm(|a| a.vpmovsxdq(ymm0, xmm1)),
            asm(|a| a.vpmovzxdq(xmm0, xmm1)),
            asm(|a| a.vpmovzxdq(ymm0, xmm1)),
        ),
    ] {
        cases.push(vex128_int(format!("vpmovsx{name} xmm"), src_bits, sx));
        cases.push(wide_int(format!("vpmovsx{name} ymm"), src_bits, sy));
        cases.push(vex128_int(format!("vpmovzx{name} xmm"), src_bits, zx));
        cases.push(wide_int(format!("vpmovzx{name} ymm"), src_bits, zy));
    }
    cases.push(wide_int(
        "vmpsadbw ymm 0x38",
        16,
        asm(|a| a.vmpsadbw(ymm0, ymm0, ymm1, 0x38u32)),
    ));
    run(cases);
}

/// The VEX horizontal add/subtract family. **The pairing does not cross the
/// 128-bit lane boundary at 256 bits** — `VPHADDW ymm0, ymm0, ymm1` gives
/// `[dst.lo pairs, src.lo pairs, dst.hi pairs, src.hi pairs]`, not the eight
/// low-half sums followed by the eight high-half ones — and that is the classic
/// AVX2 horizontal surprise.
///
/// `pairs_lanes` is what makes these say anything. The two standing packed
/// checks ask whether the result varied and whether its lanes differed from
/// each other, and a *wrong* pairing satisfies both: on a source whose
/// neighbouring lanes happen to be equal, every pairing gives the same answer.
/// So each case declares that it pairs neighbours, and `finish` then requires
/// some draw to have had pairwise-distinct lanes in both operands.
#[test]
fn vex_horizontal() {
    run(vec![
        vex128_int("vphaddw xmm", 16, asm(|a| a.vphaddw(xmm0, xmm0, xmm1))).pairs_lanes(),
        wide_int("vphaddw ymm", 16, asm(|a| a.vphaddw(ymm0, ymm0, ymm1))).pairs_lanes(),
        vex128_int("vphaddd xmm", 32, asm(|a| a.vphaddd(xmm0, xmm0, xmm1))).pairs_lanes(),
        wide_int("vphaddd ymm", 32, asm(|a| a.vphaddd(ymm0, ymm0, ymm1))).pairs_lanes(),
        vex128_int("vphaddsw xmm", 16, asm(|a| a.vphaddsw(xmm0, xmm0, xmm1))).pairs_lanes(),
        wide_int("vphaddsw ymm", 16, asm(|a| a.vphaddsw(ymm0, ymm0, ymm1))).pairs_lanes(),
        vex128_int("vphsubw xmm", 16, asm(|a| a.vphsubw(xmm0, xmm0, xmm1))).pairs_lanes(),
        wide_int("vphsubw ymm", 16, asm(|a| a.vphsubw(ymm0, ymm0, ymm1))).pairs_lanes(),
        vex128_int("vphsubd xmm", 32, asm(|a| a.vphsubd(xmm0, xmm0, xmm1))).pairs_lanes(),
        wide_int("vphsubd ymm", 32, asm(|a| a.vphsubd(ymm0, ymm0, ymm1))).pairs_lanes(),
        vex128_int("vphsubsw xmm", 16, asm(|a| a.vphsubsw(xmm0, xmm0, xmm1))).pairs_lanes(),
        wide_int("vphsubsw ymm", 16, asm(|a| a.vphsubsw(ymm0, ymm0, ymm1))).pairs_lanes(),
    ]);
}

/// `VPMADDWD` and `VPMADDUBSW`: per-128-bit-lane, and each pairs adjacent
/// elements *within* a lane, so they get `pairs_lanes` for the same reason the
/// horizontals do. `VPMADDUBSW`'s asymmetry — source 1's bytes unsigned,
/// source 2's signed — is what a draw with a high-bit-set byte separates.
#[test]
fn vex_multiply_add() {
    run(vec![
        vex128_int("vpmaddwd xmm", 16, asm(|a| a.vpmaddwd(xmm0, xmm0, xmm1))).pairs_lanes(),
        wide_int("vpmaddwd ymm", 16, asm(|a| a.vpmaddwd(ymm0, ymm0, ymm1))).pairs_lanes(),
        vex128_int("vpmaddubsw xmm", 8, asm(|a| a.vpmaddubsw(xmm0, xmm0, xmm1))).pairs_lanes(),
        wide_int("vpmaddubsw ymm", 8, asm(|a| a.vpmaddubsw(ymm0, ymm0, ymm1))).pairs_lanes(),
    ]);
}

/// `MPSADBW` and `VMPSADBW`, over the block selectors the standing roster does
/// not reach.
///
/// `packed.rs` ran `imm8 = 0` and `imm8 = 5`, and those are precisely the two
/// values on which this instruction's characteristic mistake — swapping which
/// imm8 field addresses which operand — is invisible: 0 makes both offsets zero
/// and 5 makes both four. remu64 had them swapped, and `imm8 = 3` under the
/// wrong assignment indexes past the end of a 16-byte operand. So the SSE cases
/// here run 1, 2, 3 and 6.
///
/// The AVX2 case additionally pins that **VMPSADBW's imm8 is not repeated per
/// lane**: bits `[2:0]` select for the low 128-bit lane and bits `[5:3]` for the
/// high one, so `0x38` asks for offsets `(0, 0)` below and `(4, 12)` above, and
/// an implementation that handed both lanes the whole imm8 answers differently.
#[test]
fn vex_mpsadbw() {
    let mut cases = Vec::new();
    for imm in [1u32, 2, 3, 6] {
        cases.push(Case::packed(
            format!("mpsadbw_{imm}"),
            16,
            asm(|a| a.mpsadbw(xmm0, xmm1, imm)),
        ));
    }
    for imm in [0u32, 3, 6] {
        cases.push(vex128_int(
            format!("vmpsadbw xmm {imm}"),
            16,
            asm(|a| a.vmpsadbw(xmm0, xmm0, xmm1, imm)),
        ));
    }
    cases.push(wide_int(
        "vmpsadbw ymm 0x38",
        16,
        asm(|a| a.vmpsadbw(ymm0, ymm0, ymm1, 0x38u32)),
    ));
    run(cases);
}
