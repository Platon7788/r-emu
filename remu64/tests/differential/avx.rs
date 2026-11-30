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
//! `VXORPS`, `VANDNPS` and their double forms; `VCMPPS` and `VCMPPD` at all
//! eight predicates; `VSHUFPS`, `VSHUFPD`; the moves `VMOVAPS`, `VMOVUPS`,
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
//! Also covered: the VEX **lane insert/extract** family — `VPINSRB/W/D/Q` and
//! `VPEXTRB/W/D/Q`, in their register, 64-bit-register and memory forms, and at
//! `imm8` indices both below and above the lane count — in
//! `vex_lane_insert_extract` below.
//!
//! Covered in a file of its own, `clmul.rs`, because its cases are gated on two
//! host feature bits nothing else here needs: the whole of `PCLMULQDQ` and
//! `VPCLMULQDQ` — the legacy encoding, the VEX.128 form and the 256-bit form,
//! each in its register and memory shape, at six `imm8` values.
//!
//! Covered in a file of its own, `aes.rs`, for exactly that reason and with
//! exactly that shape: `AES` gates the legacy and VEX.128 encodings and the
//! separate `VAES` the 256-bit rounds. All six primitives, legacy, VEX.128 and
//! — for the four that have one — VEX.256, each in its register and memory
//! form, with `AESKEYGENASSIST` at six `imm8` values.
//!
//! Covered in a file of its own, `fma.rs`, because its cases need a third
//! source register and a rounding-mode roster this one has no other use for:
//! the whole **FMA** family, all 96 encodings, under all four MXCSR rounding
//! modes.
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
//! - **The VEX encodings that still have no dispatch arm.** Measured, not
//!   listed: the P1.5 probe enumerated every `Code` variant `iced_x86` has,
//!   built each one from its own `OpCodeInfo` operand kinds, executed it, and
//!   looked for the dispatch table's single fall-through arm the way
//!   `cpuid_honesty_test.rs` does. Over the VEX surface remu64 claims — AVX,
//!   AVX2, F16C, FMA, and the VEX forms of AES and PCLMULQDQ — **669 encodings
//!   were probed, 548 dispatched and 121 did not** (`BMI1`/`BMI2` are VEX too,
//!   but they are general-purpose and are counted with them in `main.rs`; both
//!   are complete). AVX2 is complete as well: 172 of 172.
//!
//!   **P1.10 closed 96 of the 121** — the whole FMA family, which used to head
//!   this list as "the single largest gap in the tree and the one a modern
//!   compiler is likeliest to hit", `-march=haswell` contracting every `a*b+c`
//!   in a float loop into one of them. It is covered in `fma.rs`, and the
//!   authority for that is `tests/isa_surface.expected`, not this paragraph:
//!   644 of the 669 dispatched then.
//!
//!   **P1.8 has since closed the whole crypto bullet** — first `VPCLMULQDQ`
//!   and then the six VEX AES forms — so 651 of the 669 dispatch and 18 do
//!   not. That bullet counted seven mnemonics as seven encodings, and the
//!   mnemonics have more VEX forms than that between them: `VPCLMULQDQ` has
//!   two, the four AES rounds have two each and `VAESIMC`/`VAESKEYGENASSIST`
//!   one each. Whichever of them the probe's feature filter admitted, **all**
//!   of them dispatch now and all are compared against the hardware — the
//!   carry-less multiply in `clmul.rs`, AES in `aes.rs` — and that much is
//!   re-takeable in one line:
//!   `grep -cE '^CODE64 VEX_Vaes.* Executes' remu64/tests/isa_surface.expected`
//!   answers 10. Each family's 256-bit form needed a CPUID bit of its own —
//!   `CPUID.(07H,0):ECX` bit 10 for `VPCLMULQDQ` and bit 9 for `VAES`,
//!   separate from `CPUID.(01H):ECX` bits 1 and 25 because the hardware
//!   distinction is real — and each got it in the same change. The
//!   remaining 18 at that revision, of which the VTEST, VPERMIL and VPHMINPOSUW forms have since landed:
//!
//!   * **AVX.** The last store on this list, `VMASKMOVDQU`, now dispatches;
//!     its masked writes and fixed native witness live in `tests/vmaskmovdqu_test.rs`. The insert/extract lanes
//!     `VPEXTRB`/`VPEXTRD`/`VPEXTRQ`/`VPEXTRW` and
//!     `VPINSRB`/`VPINSRD`/`VPINSRQ`/`VPINSRW` were the other 14 of this
//!     family's 28 and are closed — see `vex_lane_insert_extract` below.
//!   * The four F16C conversions now execute at both widths; see `f16c_conversions`.
//!
//!   The VEX crypto forms used to be the third bullet here, six encodings
//!   deep — `VAESENC`, `VAESENCLAST`, `VAESDEC`, `VAESDECLAST`, `VAESIMC` and
//!   `VAESKEYGENASSIST`, with `VPCLMULQDQ` as a seventh. All of it is closed.
//!   Both families have a file of its own for the same reason — two host
//!   feature bits nothing else here needs — `clmul.rs` and `aes.rs`.
//!
//!   They are missing from the *emulator*, not from this file, so a case for
//!   one would report "refused to execute" on every draw. Follow-up waves.
//!
//!   **Every hand-written version of this list has been an undercount.** It
//!   said 56 when the truth was 130; then it said seventeen, naming a set that
//!   left out `VANDNPS`/`VANDNPD`, `VMASKMOVDQU`, `VPCMPESTRM`/`VPCMPISTRM` and
//!   the `d`/`q`/`w` widths of `VPEXTR`/`VPINSR` entirely. Both times the
//!   missing instructions had their packed or legacy siblings dispatching
//!   happily next to them, which is exactly the shape a reader cannot see. Only
//!   the probe is the authority.
//! - **The VEX string compares.** `VPCMPESTRI`/`VPCMPESTRI64`/`VPCMPESTRM`/
//!   `VPCMPESTRM64`/`VPCMPISTRI`/`VPCMPISTRM` dispatch as of P1.7b, but their
//!   cases are in `strings.rs` beside the legacy forms they mirror — through
//!   this file's `run()`, since a `.wide()` case needs the AVX-gated stub
//!   wherever it lives.
//! - **`VDPPS`/`VDPPD`**, which dispatch but are gated by
//!   `tests/dpps_test.rs` rather than from here, for the reason `floats.rs`
//!   gives for `DPPS`: on a NaN operand the result is implementation-defined —
//!   real silicon does not push the add tree's Temp4 through its NaN network
//!   the way the SDM pseudocode says — so no portable implementation matches a
//!   given host bit for bit, and this file's generator is built to produce
//!   NaNs. On finite inputs the operation is exact, which is what those tests
//!   pin, including the two things that make the VEX forms different
//!   instructions: the per-128-bit-lane imm8 at 256 bits, and the upper-half
//!   zeroing at 128.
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
    Approx, Case, Harness, LaneCross, LaneShape, X87_DST, X87_SRC_A, X87_SRC_B, asm,
    predicate_cases,
};

/// How many of this binary's tests have skipped for lack of AVX. Nothing
/// downstream reads this at runtime — it exists so a skip is countable rather
/// than only a line of `eprintln!` that `cargo test` swallows for a passing
/// test. See `REMU64_REQUIRE_AVX` on `avx_check` for the loud alternative.
static AVX_SKIPPED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Whether this machine can run the encodings below at all.
///
/// A VEX.256 instruction on a pre-AVX host raises #UD inside the stub.
/// Checking is cheap and makes the suite portable to a machine that has none.
///
/// This used to say the #UD *takes the process down*, and since `veh.rs` it
/// does not: the fault net catches it and the case fails by name. The gate is
/// still right, and for a better reason than the crash — a row whose encoding
/// the host cannot execute has no hardware answer to compare against, so
/// running it would turn a missing feature into a manufactured divergence.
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
/// XMM1 src(s), same shape as `packed.rs`'s SSE cases but VEX-encoded.
///
/// `.wide()`, and this is the one line in this file that task 101 changed. It
/// used to say the case "still needs the AVX gate `run()` provides even though
/// it never touches the upper half" — of a VEX.128 instruction, which touches
/// the upper half on *every* execution, because zeroing bits 255:128 is what
/// VEX.128 is. Without `.wide()` the upper half went into both engines as zero,
/// came out of remu64 unread, and was compared against nothing: all 113 cases
/// built through this helper would have passed with `try_write_xmm` replaced by
/// `try_write_xmm_legacy`, which is the ~135-call-site bug `legacy_sse_wide.rs`
/// exists for, running in the other direction. With `.wide()` the upper halves
/// are seeded with a distinguishable pattern and the zeroing is compared
/// against the silicon like any other output. See `upper_half.rs`, which
/// refuses a VEX.128 case that does not.
///
/// It costs nothing that was not already being paid. Every case here is a VEX
/// encoding behind `run()`'s AVX gate; the wide stub's own `VMOVUPS`/YMM
/// transfer needs exactly the same feature the instruction under test does.
fn vex_int(name: impl Into<String>, lanes: u32, insn: Vec<u8>) -> Case {
    Case::packed(name, lanes, insn).wide()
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
        // VANDNPS/VANDNPD, added in P1.7b beside the three siblings above that
        // dispatched all along. It is the one member of the family whose
        // operands are **not** interchangeable — `(NOT SRC1) AND SRC2` — and
        // therefore the only one these cases can say anything new about: an
        // implementation with the order reversed computes `SRC1 AND NOT SRC2`,
        // which is an equally plausible AND of two masks and keeps precisely
        // the bits the program asked to drop.
        //
        // The order is what makes these able to fail, and it is the generator
        // that supplies it: `~a & b` and `a & ~b` agree exactly when `a == b`,
        // and `gen_state` puts XMM0 and XMM1 in general position on most draws
        // (it relates them on 6 of 8, and only one of those relations is
        // equality). A roster of symmetric operands would prove nothing here,
        // which is rule 4 in one line.
        //
        // The VEX.128 pair are `.wide()` for the other half of the claim: these
        // zero YMM bits 255:128 where legacy `ANDNPS` preserves them, and a
        // destination whose upper half starts at zero cannot tell those apart.
        wide_float("vandnps ymm", 32, asm(|a| a.vandnps(ymm0, ymm0, ymm1))),
        wide_float("vandnpd ymm", 64, asm(|a| a.vandnpd(ymm0, ymm0, ymm1))),
        vex128_float("vandnps xmm", 32, asm(|a| a.vandnps(xmm0, xmm0, xmm1))),
        vex128_float("vandnpd xmm", 64, asm(|a| a.vandnpd(xmm0, xmm0, xmm1))),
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
        "vmpsadbw ymm 0x38 (avx2 roster)",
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

/// `VMOVD`/`VMOVQ` — the scalar-vector boundary.
///
/// Nine cases over the six `Code` variants `code_asm` can build: both operand
/// shapes of `VEX_Vmovd_xmm_rm32`, `VEX_Vmovd_rm32_xmm` and
/// `VEX_Vmovq_xmm_xmmm64`, plus `VEX_Vmovq_xmm_rm64`, `VEX_Vmovq_rm64_xmm` and
/// `VEX_Vmovq_xmmm64_xmm`. The seventh variant, `VEX_Vmovq_xmmm64_xmm` with a
/// **register** destination — `66.0F.D6` at `mod=11` — has no case here because
/// `code_asm` assembles `vmovq xmm0, xmm1` as `VEX_Vmovq_xmm_xmmm64` instead,
/// and it reaches the same handler branch as that one does. `isa_surface` is
/// what pins it, since its encodings come from iced's operand tables rather
/// than from an assembler's choice.
///
/// These are **not** `MOVD`/`MOVQ` with a `V`. The legacy pair are SSE
/// encodings and leave YMM bits 255:128 alone; the VEX pair zero everything
/// above the datum — `DEST[255:32] := 0` for `VMOVD xmm1, r32`,
/// `DEST[255:64] := 0` for `VMOVQ xmm1, r64` and `VMOVQ xmm1, xmm2/m64`. An
/// implementation that reached for the existing `execute_movd` would be right
/// about the 32 or 64 bits it moved and wrong about the other 128, which is a
/// wrong answer rather than a halt and so exactly the defect this harness is
/// for.
///
/// **Every case here is `.wide()`, and that is what makes them able to fail.**
/// `gen_state` then draws a non-zero upper half into every YMM register before
/// the instruction runs, so `vmovd xmm, r32` and `vmovq xmm, r64` start with
/// XMM0's bits 255:128 holding a random value that the architecture requires be
/// gone afterwards. Without the seeding both behaviours leave zero there and
/// the comparison decides nothing — the same argument [`vex128_int`] carries,
/// and the reason `wide_zeroupper`'s first version passed by doing nothing.
///
/// The four store directions are `.wide()` for the mirror-image claim: a VEX
/// instruction whose destination is a GPR or memory writes **no** vector state,
/// so all 256 bits of every YMM register must come out exactly as they went in.
///
/// The `r32` store additionally pins x86-64's own rule that a 32-bit register
/// destination zero-extends to 64 — the harness compares whole 64-bit GPRs, so
/// a handler that merged into the low half instead would diverge on the first
/// draw whose RAX had anything in its upper half, which is almost all of them.
#[test]
fn vex_gpr_moves() {
    run(vec![
        vex128_int("vmovd xmm, r32", 32, asm(|a| a.vmovd(xmm0, eax))),
        vex128_int("vmovq xmm, r64", 64, asm(|a| a.vmovq(xmm0, rax))),
        vex128_int("vmovq xmm, xmm", 64, asm(|a| a.vmovq(xmm0, xmm1))),
        vex128_int(
            "vmovd xmm, m32",
            32,
            asm(|a| a.vmovd(xmm0, dword_ptr(rsp + X87_SRC_A))),
        )
        .from_memory(),
        vex128_int(
            "vmovq xmm, m64",
            64,
            asm(|a| a.vmovq(xmm0, qword_ptr(rsp + X87_SRC_A))),
        )
        .from_memory(),
        // The store directions write a GPR or memory and no vector register, so
        // they are held by the whole-state comparison every case gets rather
        // than by the packed result checks, which read XMM0. See
        // `Case::float_to_gpr` and `Case::float_to_memory`.
        Case::float_to_gpr("vmovd r32, xmm", 32, asm(|a| a.vmovd(eax, xmm0)))
            .integer_sources()
            .wide(),
        Case::float_to_gpr("vmovq r64, xmm", 64, asm(|a| a.vmovq(rax, xmm0)))
            .integer_sources()
            .wide(),
        Case::float_to_memory(
            "vmovd m32, xmm",
            32,
            asm(|a| a.vmovd(dword_ptr(rsp + X87_DST), xmm0)),
        )
        .integer_sources()
        .wide(),
        Case::float_to_memory(
            "vmovq m64, xmm",
            64,
            asm(|a| a.vmovq(qword_ptr(rsp + X87_DST), xmm0)),
        )
        .integer_sources()
        .wide(),
    ]);
}

/// The VEX lane insert/extract family: `VPINSRB/W/D/Q` and `VPEXTRB/W/D/Q`.
///
/// The same scalar-vector boundary as [`vex_gpr_moves`], and the same trap.
/// Three claims have to be separable here, and each is separable only because
/// of a specific choice in the roster below:
///
/// 1. **`VPINSR*` zeroes `DEST[255:128]`; `PINSR*` leaves it alone.** Every
///    insert case is `vex128_int`, which is `.wide()`, so `gen_state` draws a
///    non-zero upper half into XMM0 before the instruction runs. Route one of
///    these into `execute_pinsr` and the datum is right and 128 bits are wrong;
///    without the seeding both behaviours leave zero up there and the
///    comparison decides nothing.
/// 2. **`VPINSR*` merges from a separate source 1.** The destination is XMM0
///    and source 1 is XMM1, which `gen_state` relates to XMM0 rather than
///    copying it — equal on one draw in eight, and differing on the rest. A
///    handler that merged into the destination it writes, the way the legacy
///    three-operand form does, is right only on that one draw in eight.
/// 3. **The `imm8` index is masked to the lane count**, `[3:0]`/`[2:0]`/
///    `[1:0]`/`[0]`, with the bits above it ignored. Half the cases pass an
///    index **above** the lane count for exactly that reason: `MPSADBW`'s
///    roster ran precisely the two `imm8` values on which its bug was
///    invisible, and the other values panicked in debug builds and shipped.
///
/// The extract half writes a GPR or memory and so has no upper lane to zero —
/// it is its legacy sibling's computation, which is the claim, and the sort of
/// claim that goes wrong when somebody writes a second handler instead of
/// reusing the first. Two other rules take its place:
///
/// * a **32-bit GPR destination zero-extends to 64**, which the harness's
///   whole-64-bit GPR comparison decides on the first draw whose RAX had
///   anything in its upper half — so the `r32` and `r64` forms are both here;
/// * a **memory destination writes exactly 1, 2, 4 or 8 bytes and no more**,
///   which the byte-for-byte scratch-page comparison decides against a page
///   refilled with fresh noise every iteration.
///
/// `VPEXTRW` appears in three shapes below because it is three encodings:
/// `r32` (VEX.0F.C5, register only), `r64` of the same, and `r32/m16`
/// (VEX.0F3A.15). Closing one is not closing the others.
///
/// **Not covered, and why:** `VEX_/EVEX_Vpextrw_r64m16_xmm_imm8`. It has an
/// `isa_surface` line and no case here, because `code_asm` will not emit a
/// REX.W memory-destination `VPEXTRW` — `vpextrw(word_ptr(..), ..)` assembles
/// the `r32m16` encoding instead. The handler path it would take *is*
/// exercised: `execute_pextr`'s memory branch never consults REX.W — it
/// branches on `OpKind::Memory` and writes `mem_size` bytes — so `r64m16`
/// reaches byte-identical code to the `r32m16` cases below, and the SDM gives
/// REX.W no defined effect on this mnemonic's memory form, only on its
/// register-destination width. A gap in the roster, not in the semantics.
#[test]
fn vex_lane_insert_extract() {
    run(vec![
        // --- The inserts. XMM0 destination, XMM1 source 1, GPR or memory
        // source 2, and every case `.wide()` so the upper lane it must zero
        // starts out holding something.
        vex128_int(
            "vpinsrb xmm,xmm,r32 idx 5",
            8,
            asm(|a| a.vpinsrb(xmm0, xmm1, eax, 5u32)),
        ),
        vex128_int(
            "vpinsrb xmm,xmm,r64 idx 12",
            8,
            asm(|a| a.vpinsrb(xmm0, xmm1, rax, 12u32)),
        ),
        // imm8 = 0x1F, five bits, of which only the low four select the lane.
        vex128_int(
            "vpinsrb xmm,xmm,r32 idx 0x1F",
            8,
            asm(|a| a.vpinsrb(xmm0, xmm1, eax, 0x1Fu32)),
        ),
        vex128_int(
            "vpinsrb xmm,xmm,m8 idx 9",
            8,
            asm(|a| a.vpinsrb(xmm0, xmm1, byte_ptr(rsp + X87_SRC_A), 9u32)),
        )
        .from_memory(),
        vex128_int(
            "vpinsrw xmm,xmm,r32 idx 3",
            16,
            asm(|a| a.vpinsrw(xmm0, xmm1, eax, 3u32)),
        ),
        vex128_int(
            "vpinsrw xmm,xmm,r64 idx 6",
            16,
            asm(|a| a.vpinsrw(xmm0, xmm1, rax, 6u32)),
        ),
        // 0x0F & 7 = 7: the top lane, reached through a bit the mask drops.
        vex128_int(
            "vpinsrw xmm,xmm,r32 idx 0x0F",
            16,
            asm(|a| a.vpinsrw(xmm0, xmm1, eax, 0x0Fu32)),
        ),
        vex128_int(
            "vpinsrw xmm,xmm,m16 idx 7",
            16,
            asm(|a| a.vpinsrw(xmm0, xmm1, word_ptr(rsp + X87_SRC_A), 7u32)),
        )
        .from_memory(),
        vex128_int(
            "vpinsrd xmm,xmm,r32 idx 1",
            32,
            asm(|a| a.vpinsrd(xmm0, xmm1, eax, 1u32)),
        ),
        // 0xFE & 3 = 2.
        vex128_int(
            "vpinsrd xmm,xmm,r32 idx 0xFE",
            32,
            asm(|a| a.vpinsrd(xmm0, xmm1, eax, 0xFEu32)),
        ),
        vex128_int(
            "vpinsrd xmm,xmm,m32 idx 3",
            32,
            asm(|a| a.vpinsrd(xmm0, xmm1, dword_ptr(rsp + X87_SRC_A), 3u32)),
        )
        .from_memory(),
        vex128_int(
            "vpinsrq xmm,xmm,r64 idx 0",
            64,
            asm(|a| a.vpinsrq(xmm0, xmm1, rax, 0u32)),
        ),
        // 0x07 & 1 = 1.
        vex128_int(
            "vpinsrq xmm,xmm,r64 idx 0x07",
            64,
            asm(|a| a.vpinsrq(xmm0, xmm1, rax, 0x07u32)),
        ),
        vex128_int(
            "vpinsrq xmm,xmm,m64 idx 1",
            64,
            asm(|a| a.vpinsrq(xmm0, xmm1, qword_ptr(rsp + X87_SRC_A), 1u32)),
        )
        .from_memory(),
        // --- The extracts. A GPR or memory destination and no vector write at
        // all, so these are `.wide()` for the mirror claim: all 256 bits of
        // every YMM register must come out exactly as they went in, and the
        // source's own upper lane must not be where the datum came from.
        Case::float_to_gpr("vpextrb r32 idx 3", 8, asm(|a| a.vpextrb(eax, xmm1, 3u32)))
            .integer_sources()
            .wide(),
        Case::float_to_gpr("vpextrb r64 idx 7", 8, asm(|a| a.vpextrb(rax, xmm1, 7u32)))
            .integer_sources()
            .wide(),
        // 0x1D & 0x0F = 13.
        Case::float_to_gpr(
            "vpextrb r32 idx 0x1D",
            8,
            asm(|a| a.vpextrb(eax, xmm1, 0x1Du32)),
        )
        .integer_sources()
        .wide(),
        Case::float_to_memory(
            "vpextrb m8 idx 11",
            8,
            asm(|a| a.vpextrb(byte_ptr(rsp + X87_DST), xmm1, 11u32)),
        )
        .integer_sources()
        .wide(),
        Case::float_to_gpr("vpextrw r32 idx 5", 16, asm(|a| a.vpextrw(eax, xmm1, 5u32)))
            .integer_sources()
            .wide(),
        Case::float_to_gpr("vpextrw r64 idx 2", 16, asm(|a| a.vpextrw(rax, xmm1, 2u32)))
            .integer_sources()
            .wide(),
        // 0x3D & 7 = 5, through the C5 register-only encoding.
        Case::float_to_gpr(
            "vpextrw r32 idx 0x3D",
            16,
            asm(|a| a.vpextrw(eax, xmm1, 0x3Du32)),
        )
        .integer_sources()
        .wide(),
        // And the 3A.15 encoding, which is a different instruction with the
        // same mnemonic — two bytes of memory and not four.
        Case::float_to_memory(
            "vpextrw m16 idx 6",
            16,
            asm(|a| a.vpextrw(word_ptr(rsp + X87_DST), xmm1, 6u32)),
        )
        .integer_sources()
        .wide(),
        // 0xAF & 7 = 7.
        Case::float_to_memory(
            "vpextrw m16 idx 0xAF",
            16,
            asm(|a| a.vpextrw(word_ptr(rsp + X87_DST), xmm1, 0xAFu32)),
        )
        .integer_sources()
        .wide(),
        Case::float_to_gpr("vpextrd r32 idx 2", 32, asm(|a| a.vpextrd(eax, xmm1, 2u32)))
            .integer_sources()
            .wide(),
        // 0xF7 & 3 = 3.
        Case::float_to_gpr(
            "vpextrd r32 idx 0xF7",
            32,
            asm(|a| a.vpextrd(eax, xmm1, 0xF7u32)),
        )
        .integer_sources()
        .wide(),
        Case::float_to_memory(
            "vpextrd m32 idx 3",
            32,
            asm(|a| a.vpextrd(dword_ptr(rsp + X87_DST), xmm1, 3u32)),
        )
        .integer_sources()
        .wide(),
        Case::float_to_gpr("vpextrq r64 idx 1", 64, asm(|a| a.vpextrq(rax, xmm1, 1u32)))
            .integer_sources()
            .wide(),
        // 0xFE & 1 = 0.
        Case::float_to_gpr(
            "vpextrq r64 idx 0xFE",
            64,
            asm(|a| a.vpextrq(rax, xmm1, 0xFEu32)),
        )
        .integer_sources()
        .wide(),
        Case::float_to_memory(
            "vpextrq m64 idx 0",
            64,
            asm(|a| a.vpextrq(qword_ptr(rsp + X87_DST), xmm1, 0u32)),
        )
        .integer_sources()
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

/// Fixed VEX masked store to the harness's mapped scratch page. Compare all
/// vector registers (including upper halves) as inputs, not destinations.
#[test]
fn vex_masked_byte_store_to_scratch() {
    run(vec![
        Case::new("vmaskmovdqu", asm(|a| a.vmaskmovdqu(xmm0, xmm1)))
            .pointing(crate::state::RDI_INDEX, X87_DST)
            .wide(),
    ]);
}

/// The VEX encoding of the unsigned horizontal minimum preserves flags and
/// clears the upper half. Compare all 256 destination bits with the host.
#[test]
fn vex_unsigned_word_minimum_position() {
    run(vec![
        vex_int(
            "vphminposuw xmm0, xmm1",
            16,
            asm(|a| a.vphminposuw(xmm0, xmm1)),
        ),
        vex_int(
            "vphminposuw xmm0, xmm0",
            16,
            asm(|a| a.vphminposuw(xmm0, xmm0)),
        ),
        vex_int(
            "vphminposuw xmm0, m128",
            16,
            asm(|a| a.vphminposuw(xmm0, xmmword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory(),
    ]);
}

/// VEX.128 and VEX.256 lane-local permutations, both control encodings.
#[test]
fn vex_permil() {
    run(vec![
        wide_float(
            "vpermilps xmm 0x1bu32",
            32,
            asm(|a| a.vpermilps(xmm0, xmm1, 0x1bu32)),
        ),
        wide_float(
            "vpermilps xmm xmm2",
            32,
            asm(|a| a.vpermilps(xmm0, xmm1, xmm2)),
        ),
        wide_float(
            "vpermilps ymm 0x1bu32",
            32,
            asm(|a| a.vpermilps(ymm0, ymm1, 0x1bu32)),
        ),
        wide_float(
            "vpermilps ymm ymm2",
            32,
            asm(|a| a.vpermilps(ymm0, ymm1, ymm2)),
        ),
        wide_float(
            "vpermilpd xmm 0x09u32",
            64,
            asm(|a| a.vpermilpd(xmm0, xmm1, 0x09u32)),
        ),
        wide_float(
            "vpermilpd xmm xmm2",
            64,
            asm(|a| a.vpermilpd(xmm0, xmm1, xmm2)),
        ),
        wide_float(
            "vpermilpd ymm 0x09u32",
            64,
            asm(|a| a.vpermilpd(ymm0, ymm1, 0x09u32)),
        ),
        wide_float(
            "vpermilpd ymm ymm2",
            64,
            asm(|a| a.vpermilpd(ymm0, ymm1, ymm2)),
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
        "vmpsadbw ymm 0x38 (gather roster)",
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
        "vmpsadbw ymm 0x38 (wide roster)",
        16,
        asm(|a| a.vmpsadbw(ymm0, ymm0, ymm1, 0x38u32)),
    ));
    run(cases);
}

// ===========================================================================
// Wave 3C.7 — the VEX float surface.
//
// A probe of 164 VEX encodings found 130 with no dispatch arm at all, against
// a "not covered" list that named 56. The families below are what closed, and
// every one of them turns on the same two rules the wave-3C.5 block comment
// above states — VEX.128 zeroes bits 255:128, and a VEX scalar form merges
// from source 1 — plus three more that are particular to this surface:
//
// * **`VBLENDVPS`/`VBLENDVPD` take their mask in an explicit fourth register
//   operand and select on its sign bit**, not on the implicit XMM0 of the SSE
//   forms and not on the whole lane being non-zero.
// * **`VROUND*`'s `imm8[2]` chooses between MXCSR.RC and `imm8[1:0]`.** An
//   implementation that read only one of the two agrees with the hardware
//   wherever the two happen to coincide, so the cases run each against a
//   *disagreeing* setting of the other.
// * **`VZEROALL` is not `VZEROUPPER`.** It clears the XMM halves too.
// ===========================================================================

/// A VEX case whose sources are integers even though its result is a float, or
/// vice versa — the conversions that have no NaN to be fed.
fn vex128_int_src(name: impl Into<String>, lanes: u32, insn: Vec<u8>) -> Case {
    vex128_float(name, lanes, insn).integer_sources()
}

/// The packed conversions, at both vector lengths and through every operand
/// shape the family has.
///
/// `lanes` is the **source** element width throughout, matching `floats.rs`'s
/// convention for the legacy forms: it is what the generator shapes its draws
/// around, and the sign and exponent boundaries that matter are the source's.
///
/// Two things are asked here that the legacy cases cannot ask.
///
/// **The element count is not the register's.** `VCVTPS2PD ymm, xmm/m128`
/// reads sixteen bytes and writes thirty-two; `VCVTPD2DQ xmm, ymm/m256` reads
/// thirty-two and writes sixteen, with the upper sixteen of the destination
/// **zero**. An implementation that derived the count from the destination
/// alone, or that read a whole register where the operand names half of one,
/// is right in lane 0 and wrong above it — and the memory forms are where a
/// too-wide load would also fault on a page boundary.
///
/// **The upper 128 bits.** Every VEX.128 case here goes through
/// `vex128_float`, whose `.wide()` seeds the destination's upper half with a
/// distinguishable non-zero pattern; without it, zeroing and leaving alone
/// produce the same state and the comparison decides nothing.
#[test]
fn vex_conversions_packed() {
    run(vec![
        // Widening: single to double.
        vex128_float("vcvtps2pd xmm", 32, asm(|a| a.vcvtps2pd(xmm0, xmm1))),
        wide_float("vcvtps2pd ymm", 32, asm(|a| a.vcvtps2pd(ymm0, xmm1))),
        vex128_float(
            "vcvtps2pd xmm, m64",
            32,
            asm(|a| a.vcvtps2pd(xmm0, qword_ptr(rsp + X87_SRC_A))),
        )
        .from_memory(),
        // Narrowing: double to single. The high half of the 128-bit form's
        // destination is architecturally zero, which only a seeded upper half
        // and a non-zero draw can tell from "left alone".
        vex128_float("vcvtpd2ps xmm", 64, asm(|a| a.vcvtpd2ps(xmm0, xmm1))),
        wide_float("vcvtpd2ps xmm, ymm", 64, asm(|a| a.vcvtpd2ps(xmm0, ymm1))),
        vex128_float(
            "vcvtpd2ps xmm, m128",
            64,
            asm(|a| a.vcvtpd2ps(xmm0, xmmword_ptr(rsp + X87_SRC_A))),
        )
        .from_memory(),
        // Integer to double. The 128-bit form's source is a *quadword*.
        vex128_int_src("vcvtdq2pd xmm", 32, asm(|a| a.vcvtdq2pd(xmm0, xmm1))),
        wide_int("vcvtdq2pd ymm", 32, asm(|a| a.vcvtdq2pd(ymm0, xmm1))),
        vex128_int_src(
            "vcvtdq2pd xmm, m64",
            32,
            asm(|a| a.vcvtdq2pd(xmm0, qword_ptr(rsp + X87_SRC_A))),
        )
        .from_memory(),
        // Integer to single — the one conversion in the family that can round.
        vex128_int_src("vcvtdq2ps xmm", 32, asm(|a| a.vcvtdq2ps(xmm0, xmm1))),
        wide_int("vcvtdq2ps ymm", 32, asm(|a| a.vcvtdq2ps(ymm0, ymm1))),
        // Single to integer, rounding and truncating.
        vex128_float("vcvtps2dq xmm", 32, asm(|a| a.vcvtps2dq(xmm0, xmm1))),
        wide_float("vcvtps2dq ymm", 32, asm(|a| a.vcvtps2dq(ymm0, ymm1))),
        vex128_float("vcvttps2dq xmm", 32, asm(|a| a.vcvttps2dq(xmm0, xmm1))),
        wide_float("vcvttps2dq ymm", 32, asm(|a| a.vcvttps2dq(ymm0, ymm1))),
        // Double to integer: two in, one 64-bit half out, the other zeroed.
        vex128_float("vcvtpd2dq xmm", 64, asm(|a| a.vcvtpd2dq(xmm0, xmm1))),
        wide_float("vcvtpd2dq xmm, ymm", 64, asm(|a| a.vcvtpd2dq(xmm0, ymm1))),
        vex128_float("vcvttpd2dq xmm", 64, asm(|a| a.vcvttpd2dq(xmm0, xmm1))),
        wide_float("vcvttpd2dq xmm, ymm", 64, asm(|a| a.vcvttpd2dq(xmm0, ymm1))),
    ]);
}

/// The float-to-integer conversions under all three directed rounding modes.
///
/// These belong in the same company as the square roots — `float_to_int`
/// *derives* the directed result from the emulated MXCSR rather than inheriting
/// the host process's mode, so pinning the cases to round-to-nearest would
/// leave three quarters of that derivation gated by nothing. The truncating
/// forms are run under the same modes for the opposite reason: they must ignore
/// MXCSR.RC entirely, and a case that only ever ran at RC = 00 could not tell
/// "ignores it" from "happens to agree with it".
#[test]
fn vex_conversions_under_directed_rounding() {
    let mut cases = Vec::new();
    for (name, rc) in [("down", 1u32), ("up", 2), ("zero", 3)] {
        cases.push(
            vex128_float(
                format!("vcvtps2dq rc={name}"),
                32,
                asm(|a| a.vcvtps2dq(xmm0, xmm1)),
            )
            .rounding(rc),
        );
        cases.push(
            vex128_float(
                format!("vcvttps2dq rc={name}"),
                32,
                asm(|a| a.vcvttps2dq(xmm0, xmm1)),
            )
            .rounding(rc),
        );
        cases.push(
            vex128_float(
                format!("vcvtpd2dq rc={name}"),
                64,
                asm(|a| a.vcvtpd2dq(xmm0, xmm1)),
            )
            .rounding(rc),
        );
        cases.push(
            vex128_float(
                format!("vcvttpd2dq rc={name}"),
                64,
                asm(|a| a.vcvttpd2dq(xmm0, xmm1)),
            )
            .rounding(rc),
        );
        cases.push(
            Case::float_to_gpr(
                format!("vcvtsd2si r64 rc={name}"),
                64,
                asm(|a| a.vcvtsd2si(rax, xmm1)),
            )
            .rounding(rc),
        );
        cases.push(
            Case::float_to_gpr(
                format!("vcvttsd2si r64 rc={name}"),
                64,
                asm(|a| a.vcvttsd2si(rax, xmm1)),
            )
            .rounding(rc),
        );
    }
    run(cases);
}

/// The scalar conversions, whose bits above lane 0 come from **source 1**.
///
/// Every case is `op xmm0, xmm1, xmm0` for the reason the wave-3C.5 block
/// comment gives: a case whose destination and source 1 are the same register
/// cannot tell a merge from source 1 apart from a merge from the destination,
/// which is the characteristic bug of the whole VEX scalar surface.
///
/// The width of the merge is the **destination lane's**, not the source's, and
/// that is what makes these different from the arithmetic scalars: `VCVTSS2SD`
/// reads 32 bits and keeps `DEST[127:64]`, `VCVTSD2SS` reads 64 and keeps
/// `DEST[127:32]`. An implementation that used one width for both is right
/// about one of the two mnemonics.
#[test]
fn vex_conversions_scalar() {
    run(vec![
        vex_scalar("vcvtss2sd", 32, asm(|a| a.vcvtss2sd(xmm0, xmm1, xmm0))),
        vex_scalar("vcvtsd2ss", 64, asm(|a| a.vcvtsd2ss(xmm0, xmm1, xmm0))),
        vex_scalar(
            "vcvtss2sd m32",
            32,
            asm(|a| a.vcvtss2sd(xmm0, xmm1, dword_ptr(rsp + X87_SRC_A))),
        )
        .from_memory(),
        vex_scalar(
            "vcvtsd2ss m64",
            64,
            asm(|a| a.vcvtsd2ss(xmm0, xmm1, qword_ptr(rsp + X87_SRC_A))),
        )
        .from_memory(),
        // Integer sources. The width the GPR is read at is the encoding's, and
        // sign extension from it is what separates `eax` from `rax` on every
        // negative draw.
        vex_scalar("vcvtsi2ss r32", 32, asm(|a| a.vcvtsi2ss(xmm0, xmm1, eax))).integer_sources(),
        vex_scalar("vcvtsi2ss r64", 32, asm(|a| a.vcvtsi2ss(xmm0, xmm1, rax))).integer_sources(),
        vex_scalar("vcvtsi2sd r32", 64, asm(|a| a.vcvtsi2sd(xmm0, xmm1, eax))).integer_sources(),
        vex_scalar("vcvtsi2sd r64", 64, asm(|a| a.vcvtsi2sd(xmm0, xmm1, rax))).integer_sources(),
        vex_scalar(
            "vcvtsi2sd m32",
            64,
            asm(|a| a.vcvtsi2sd(xmm0, xmm1, dword_ptr(rsp + X87_SRC_A))),
        )
        .integer_sources()
        .from_memory(),
    ]);
}

/// The VEX narrowing and int-to-float conversions under the three *directed*
/// rounding modes.
///
/// `floats.rs`'s `conversions_under_directed_rounding` states the argument;
/// this is the same roster over the encodings that reach it through
/// `write_scalar_lane` and `write_packed_result` rather than through the legacy
/// writers. Two things are asked here that the legacy cases cannot ask.
///
/// **The 256-bit forms round every lane.** `VCVTPD2PS xmm, ymm` narrows four
/// doubles and `VCVTDQ2PS ymm, ymm` converts eight doublewords, all under the
/// one MXCSR. An implementation that read the mode once and applied it to the
/// low half — or that let a per-lane closure capture a stale mode — is right in
/// lane 0 and wrong above it, and only a case whose upper half is *seeded* and
/// compared can see that.
///
/// **A VEX scalar conversion merges from source 1.** Every scalar case is
/// `op xmm0, xmm1, ...`, so the rounded lane 0 and the merged bits 127:32 come
/// from different registers: rounding into the wrong lane, or letting the
/// directed result overwrite the merge, shows up as a whole-register
/// divergence rather than as a value one ulp out.
///
/// The exact VEX conversions run under the same modes for the mirror claim —
/// widening cannot round, so all four modes must agree.
#[test]
fn vex_conversions_under_directed_float_rounding() {
    let mut cases = Vec::new();
    for (name, rc) in [("down", 1u32), ("up", 2), ("zero", 3)] {
        // Narrowing double to single, at both vector lengths.
        cases.push(
            vex128_float(
                format!("vcvtpd2ps xmm rc={name}"),
                64,
                asm(|a| a.vcvtpd2ps(xmm0, xmm1)),
            )
            .rounding(rc),
        );
        cases.push(
            wide_float(
                format!("vcvtpd2ps xmm, ymm rc={name}"),
                64,
                asm(|a| a.vcvtpd2ps(xmm0, ymm1)),
            )
            .rounding(rc),
        );
        cases.push(
            vex_scalar(
                format!("vcvtsd2ss rc={name}"),
                64,
                asm(|a| a.vcvtsd2ss(xmm0, xmm1, xmm0)),
            )
            .rounding(rc),
        );
        // Integer to single, at both vector lengths, plus the scalars.
        cases.push(
            vex128_int_src(
                format!("vcvtdq2ps xmm rc={name}"),
                32,
                asm(|a| a.vcvtdq2ps(xmm0, xmm1)),
            )
            .rounding(rc),
        );
        cases.push(
            wide_int(
                format!("vcvtdq2ps ymm rc={name}"),
                32,
                asm(|a| a.vcvtdq2ps(ymm0, ymm1)),
            )
            .rounding(rc),
        );
        cases.push(
            vex_scalar(
                format!("vcvtsi2ss r32 rc={name}"),
                32,
                asm(|a| a.vcvtsi2ss(xmm0, xmm1, eax)),
            )
            .integer_sources()
            .rounding(rc),
        );
        cases.push(
            vex_scalar(
                format!("vcvtsi2ss r64 rc={name}"),
                32,
                asm(|a| a.vcvtsi2ss(xmm0, xmm1, rax)),
            )
            .integer_sources()
            .rounding(rc),
        );
        cases.push(
            vex_scalar(
                format!("vcvtsi2sd r64 rc={name}"),
                64,
                asm(|a| a.vcvtsi2sd(xmm0, xmm1, rax)),
            )
            .integer_sources()
            .rounding(rc),
        );
        // The exact ones: the mode must change nothing.
        cases.push(
            vex_scalar(
                format!("vcvtsi2sd r32 rc={name}"),
                64,
                asm(|a| a.vcvtsi2sd(xmm0, xmm1, eax)),
            )
            .integer_sources()
            .rounding(rc),
        );
        cases.push(
            wide_float(
                format!("vcvtps2pd ymm rc={name}"),
                32,
                asm(|a| a.vcvtps2pd(ymm0, xmm1)),
            )
            .rounding(rc),
        );
        cases.push(
            vex_scalar(
                format!("vcvtss2sd rc={name}"),
                32,
                asm(|a| a.vcvtss2sd(xmm0, xmm1, xmm0)),
            )
            .rounding(rc),
        );
        cases.push(
            wide_int(
                format!("vcvtdq2pd ymm rc={name}"),
                32,
                asm(|a| a.vcvtdq2pd(ymm0, xmm1)),
            )
            .rounding(rc),
        );
    }
    run(cases);
}

/// The conversions whose destination is a general-purpose register, and the
/// two sign-mask instructions, which are the same shape.
///
/// These are the one part of this wave that needed no new handler: a GPR
/// destination has no upper 128 bits to zero and no source 1 to merge from, so
/// the VEX encodings dispatch to the very functions their legacy twins do. The
/// cases exist to check that claim rather than to assume it — the sort of claim
/// that goes wrong when somebody writes a second handler instead.
///
/// The `ymm` mask cases must be `.wide()`, and not as a formality: without a
/// seeded upper half every source lane above 127 is zero, so the top four bits
/// of `VMOVMSKPS`'s answer are zero whatever the implementation does.
#[test]
fn vex_to_gpr() {
    run(vec![
        Case::float_to_gpr("vcvtss2si r32", 32, asm(|a| a.vcvtss2si(eax, xmm1))),
        Case::float_to_gpr("vcvtss2si r64", 32, asm(|a| a.vcvtss2si(rax, xmm1))),
        Case::float_to_gpr("vcvttss2si r32", 32, asm(|a| a.vcvttss2si(eax, xmm1))),
        Case::float_to_gpr("vcvttss2si r64", 32, asm(|a| a.vcvttss2si(rax, xmm1))),
        Case::float_to_gpr("vcvtsd2si r32", 64, asm(|a| a.vcvtsd2si(eax, xmm1))),
        Case::float_to_gpr("vcvtsd2si r64", 64, asm(|a| a.vcvtsd2si(rax, xmm1))),
        Case::float_to_gpr("vcvttsd2si r32", 64, asm(|a| a.vcvttsd2si(eax, xmm1))),
        Case::float_to_gpr("vcvttsd2si r64", 64, asm(|a| a.vcvttsd2si(rax, xmm1))),
        Case::float_to_gpr(
            "vcvtss2si r32, m32",
            32,
            asm(|a| a.vcvtss2si(eax, dword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory(),
        // MOVMSK: one bit per lane, from that lane's sign bit, into a GPR whose
        // bits above the lane count must come back zero.
        Case::float_to_gpr("vmovmskps xmm", 32, asm(|a| a.vmovmskps(eax, xmm1))).wide(),
        Case::float_to_gpr("vmovmskps ymm", 32, asm(|a| a.vmovmskps(eax, ymm1))).wide(),
        Case::float_to_gpr("vmovmskpd xmm", 64, asm(|a| a.vmovmskpd(eax, xmm1))).wide(),
        Case::float_to_gpr("vmovmskpd ymm", 64, asm(|a| a.vmovmskpd(eax, ymm1))).wide(),
        Case::float_to_gpr("vpmovmskb xmm", 8, asm(|a| a.vpmovmskb(eax, xmm1)))
            .wide()
            .integer_sources(),
        Case::float_to_gpr("vpmovmskb ymm", 8, asm(|a| a.vpmovmskb(eax, ymm1)))
            .wide()
            .integer_sources(),
        // EXTRACTPS is the same shape: a dword lane into a GPR, selected by
        // imm8[1:0], with both selectors run because an implementation that
        // ignored the immediate passes one and fails the others.
        Case::float_to_gpr(
            "vextractps r32 0",
            32,
            asm(|a| a.vextractps(eax, xmm1, 0u32)),
        ),
        Case::float_to_gpr(
            "vextractps r32 2",
            32,
            asm(|a| a.vextractps(eax, xmm1, 2u32)),
        ),
        Case::float_to_gpr(
            "vextractps r32 3",
            32,
            asm(|a| a.vextractps(eax, xmm1, 3u32)),
        ),
        // PTEST writes only flags, and all six of them: ZF and CF from the
        // test, OF/AF/PF/SF cleared. The 256-bit form is the one that pins
        // "the whole operand" — with a seeded upper half, an implementation
        // that tested only the low 128 bits reports the wrong ZF.
        Case::float_to_gpr("vptest xmm", 32, asm(|a| a.vptest(xmm0, xmm1))),
        Case::float_to_gpr("vptest ymm", 32, asm(|a| a.vptest(ymm0, ymm1))).wide(),
        Case::float_to_gpr("vtestps xmm", 32, asm(|a| a.vtestps(xmm0, xmm1))),
        Case::float_to_gpr("vtestps ymm", 32, asm(|a| a.vtestps(ymm0, ymm1))).wide(),
        Case::float_to_gpr("vtestpd xmm", 64, asm(|a| a.vtestpd(xmm0, xmm1))),
        Case::float_to_gpr("vtestpd ymm", 64, asm(|a| a.vtestpd(ymm0, ymm1))).wide(),
    ]);
}

/// The scalar compares, over all eight of the predicates the SSE-compatible
/// `imm8[2:0]` reaches.
///
/// Through [`predicate_cases`] rather than a hand-written list, so `finish`
/// refuses a run in which any of the eight never got assembled — which is the
/// failure mode a compare roster has, and one no number of iterations reveals.
#[test]
fn vex_scalar_compare() {
    let mut cases = predicate_cases("vcmpss", |name, imm| {
        vex_scalar(
            format!("vcmpss {name}"),
            32,
            asm(|a| a.vcmpss(xmm0, xmm1, xmm0, imm)),
        )
    });
    cases.extend(predicate_cases("vcmpsd", |name, imm| {
        vex_scalar(
            format!("vcmpsd {name}"),
            64,
            asm(|a| a.vcmpsd(xmm0, xmm1, xmm0, imm)),
        )
    }));
    cases.extend(predicate_cases("vcmpps xmm", |name, imm| {
        vex128_float(
            format!("vcmpps xmm {name}"),
            32,
            asm(|a| a.vcmpps(xmm0, xmm0, xmm1, imm)),
        )
    }));
    cases.extend(predicate_cases("vcmppd xmm", |name, imm| {
        vex128_float(
            format!("vcmppd xmm {name}"),
            64,
            asm(|a| a.vcmppd(xmm0, xmm0, xmm1, imm)),
        )
    }));
    run(cases);
}

/// **All thirty-two `VCMP*` predicates**, which is where the wave's compare bug
/// was.
///
/// The eight-value roster above and its `wide_compare` sibling enumerate
/// `imm8[2:0]`. The VEX encodings carry five bits, and the sixteen values above
/// 15 were therefore never assembled by anything — so nothing noticed that
/// `EQ_US` (`imm8 = 0x18`) answered `a == b`, which is *false* on an unordered
/// pair where the SDM's table gives True. It was wrong in two places at once,
/// the `f32` table and the `f64` one, and is now one table
/// (`compare_predicate`) reached by both.
///
/// Enumerating the range in a loop is deliberately not a `predicate_cases`
/// roster: absence is impossible by construction here, which is the property
/// the declaration mechanism exists to give the eight-value families.
///
/// Four values are architecturally constant — `FALSE_OQ`/`FALSE_OS` and
/// `TRUE_UQ`/`TRUE_US` — and declare `LaneShape::Pinned`, which is checked in
/// both directions: a case that declared itself pinned and then varied fails.
#[test]
fn vex_compare_full_predicate_range() {
    let mut cases = Vec::new();
    for imm in 0u32..32 {
        // 0x0B/0x0F and their signalling twins 0x1B/0x1F are FALSE and TRUE.
        let shape = match imm & 0x0F {
            0x0B | 0x0F => LaneShape::Pinned,
            _ => LaneShape::Free,
        };
        cases.push(
            vex128_float(
                format!("vcmpps xmm imm{imm:#04x}"),
                32,
                asm(|a| a.vcmpps(xmm0, xmm0, xmm1, imm)),
            )
            .shaped(shape),
        );
        cases.push(
            vex128_float(
                format!("vcmppd xmm imm{imm:#04x}"),
                64,
                asm(|a| a.vcmppd(xmm0, xmm0, xmm1, imm)),
            )
            .shaped(shape),
        );
        // The scalar forms keep lanes 1..3 from source 1, so their result
        // varies and has unequal lanes even where lane 0 is architecturally
        // constant — they need no shape declaration.
        cases.push(vex_scalar(
            format!("vcmpss imm{imm:#04x}"),
            32,
            asm(|a| a.vcmpss(xmm0, xmm1, xmm0, imm)),
        ));
        cases.push(vex_scalar(
            format!("vcmpsd imm{imm:#04x}"),
            64,
            asm(|a| a.vcmpsd(xmm0, xmm1, xmm0, imm)),
        ));
    }
    run(cases);
}

/// The half-moves, in the VEX three-operand shape.
///
/// `VMOVHPS xmm1, xmm2, m64` is not `MOVHPS xmm1, m64` with a spare operand:
/// the half it does *not* load comes from **xmm2**, and bits 255:128 are
/// zeroed. So the merge question and the zeroing question are both live, and
/// both are invisible to a case whose destination and source 1 coincide.
///
/// `VMOVHLPS`/`VMOVLHPS` are the register-source encodings of those same two
/// opcodes and move the *other* half, which is the family's characteristic
/// mistake: every wrong answer is a well-formed 128-bit value, and a
/// hand-written expectation produced by the same misreading agrees with it.
/// The store direction writes memory and no register at all, so it is checked
/// by the byte-for-byte scratch-page comparison every case gets.
#[test]
fn vex_half_moves() {
    run(vec![
        // dst = xmm0, src1 = xmm1, src2 = xmm0: low half from xmm0's high,
        // high half from xmm1's high.
        vex_scalar("vmovhlps", 64, asm(|a| a.vmovhlps(xmm0, xmm1, xmm0))),
        vex_scalar("vmovlhps", 64, asm(|a| a.vmovlhps(xmm0, xmm1, xmm0))),
        vex128_float(
            "vmovhps load",
            64,
            asm(|a| a.vmovhps_3(xmm0, xmm1, qword_ptr(rsp + X87_SRC_A))),
        )
        .from_memory(),
        vex128_float(
            "vmovlps load",
            64,
            asm(|a| a.vmovlps_3(xmm0, xmm1, qword_ptr(rsp + X87_SRC_A))),
        )
        .from_memory(),
        vex128_float(
            "vmovhpd load",
            64,
            asm(|a| a.vmovhpd_3(xmm0, xmm1, qword_ptr(rsp + X87_SRC_A))),
        )
        .from_memory(),
        vex128_float(
            "vmovlpd load",
            64,
            asm(|a| a.vmovlpd_3(xmm0, xmm1, qword_ptr(rsp + X87_SRC_A))),
        )
        .from_memory(),
        Case::float_to_memory(
            "vmovhps store",
            64,
            asm(|a| a.vmovhps(qword_ptr(rsp + X87_DST), xmm0)),
        )
        .wide(),
        Case::float_to_memory(
            "vmovlps store",
            64,
            asm(|a| a.vmovlps(qword_ptr(rsp + X87_DST), xmm0)),
        )
        .wide(),
        Case::float_to_memory(
            "vmovhpd store",
            64,
            asm(|a| a.vmovhpd(qword_ptr(rsp + X87_DST), xmm0)),
        )
        .wide(),
        Case::float_to_memory(
            "vmovlpd store",
            64,
            asm(|a| a.vmovlpd(qword_ptr(rsp + X87_DST), xmm0)),
        )
        .wide(),
    ]);
}

/// The blends.
///
/// **The immediate blends' `imm8` is not repeated per 128-bit lane.**
/// `VBLENDPS ymm` reads `imm8[3:0]` for the low lane and `imm8[7:4]` for the
/// high one; `VBLENDPD ymm` reads `imm8[1:0]` and `imm8[3:2]`. So the 256-bit
/// cases use values whose halves *disagree* — `0x5A` and `0x0E` — because an
/// implementation that handed both lanes the whole immediate is right on every
/// value whose halves agree, and `0x00`, `0xFF` and `0x55` are all such values.
///
/// **The variable blends select on the mask lane's sign bit.** An
/// implementation that tested the whole lane against zero agrees on every mask
/// built out of a compare — which is what compilers feed these — and disagrees
/// on essentially every random draw, since a uniformly random 32-bit lane is
/// non-zero with probability 1 − 2^−32 and negative with probability 1/2.
///
/// And their mask is an **explicit fourth register operand** through the VEX
/// `is4` field, not the implicit XMM0 of `BLENDVPS`. XMM3 carries it here, so
/// an implementation that reached for XMM0 diverges immediately.
#[test]
fn vex_blends() {
    run(vec![
        vex128_float(
            "vblendps xmm 0x5",
            32,
            asm(|a| a.vblendps(xmm0, xmm0, xmm1, 0x5u32)),
        ),
        wide_float(
            "vblendps ymm 0x5a",
            32,
            asm(|a| a.vblendps(ymm0, ymm0, ymm1, 0x5Au32)),
        ),
        vex128_float(
            "vblendpd xmm 0x2",
            64,
            asm(|a| a.vblendpd(xmm0, xmm0, xmm1, 0x2u32)),
        ),
        wide_float(
            "vblendpd ymm 0x0e",
            64,
            asm(|a| a.vblendpd(ymm0, ymm0, ymm1, 0x0Eu32)),
        ),
        vex128_float(
            "vblendvps xmm",
            32,
            asm(|a| a.vblendvps(xmm0, xmm1, xmm2, xmm3)),
        ),
        wide_float(
            "vblendvps ymm",
            32,
            asm(|a| a.vblendvps(ymm0, ymm1, ymm2, ymm3)),
        ),
        vex128_float(
            "vblendvpd xmm",
            64,
            asm(|a| a.vblendvpd(xmm0, xmm1, xmm2, xmm3)),
        ),
        wide_float(
            "vblendvpd ymm",
            64,
            asm(|a| a.vblendvpd(ymm0, ymm1, ymm2, ymm3)),
        ),
        // INSERTPS: one dword out of source 2 into a chosen dword of source 1,
        // then a zeroing pass that runs AFTER the insert. `0x2A` puts source
        // dword 0 into destination dword 2 and then zeroes dwords 1 and 3;
        // `0x69` puts dword 1 into dword 2 and zeroes dwords 0 and 3 —
        // between them the zmask both spares and clears the inserted lane.
        vex128_float(
            "vinsertps 0x2a",
            32,
            asm(|a| a.vinsertps(xmm0, xmm1, xmm0, 0x2Au32)),
        ),
        vex128_float(
            "vinsertps 0x69",
            32,
            asm(|a| a.vinsertps(xmm0, xmm1, xmm0, 0x69u32)),
        ),
        // zmask covering count_d: `0x12` inserts into dword 1 and then zeroes
        // dword 1, so the just-inserted lane must come back **zero**. This is
        // the only value in the roster that separates "zero after the insert"
        // from "zero before it" — verified by reversing the two, which passes
        // every other immediate here and fails this one.
        vex128_float(
            "vinsertps 0x12 zmask wins",
            32,
            asm(|a| a.vinsertps(xmm0, xmm1, xmm0, 0x12u32)),
        ),
        vex128_float(
            "vinsertps m32",
            32,
            asm(|a| a.vinsertps(xmm0, xmm1, dword_ptr(rsp + X87_SRC_A), 0x20u32)),
        )
        .from_memory(),
    ]);
}

/// `VROUNDPS`/`VROUNDPD`/`VROUNDSS`/`VROUNDSD`, over both halves of the
/// `imm8[2]` selector and all four rounding modes.
///
/// **`imm8[2]` chooses the source of the mode**: set, it comes from MXCSR.RC
/// and `imm8[1:0]` is ignored; clear, `imm8[1:0]` names it and MXCSR is
/// ignored. An implementation that consulted only one of the two agrees with
/// the hardware on every input where the two happen to coincide — and with
/// MXCSR left at its default that is every `imm8` whose low bits are `00`,
/// which is exactly the value a roster reaches for first.
///
/// So the two halves are run *against* each other. The `imm8`-selected cases
/// carry a mode in `imm8[1:0]` while MXCSR is set to a **different** one, so
/// reading MXCSR gives the wrong answer; the MXCSR-selected cases set
/// `imm8[2]` and leave `imm8[1:0]` naming a different mode again, so reading
/// the immediate gives the wrong answer. Every combination that could hide the
/// mistake is excluded by construction rather than by luck.
///
/// These are safe to run under a directed MXCSR for the reason
/// `Case::rounding` sets out: `RoundingMode::round` derives the answer from the
/// emulated mode exactly — `round_ties_even`, `floor`, `ceil`, `trunc` — rather
/// than inheriting the host process's, and every rounded value here is an
/// integer small enough to be exact in its own format, so nothing downstream
/// re-rounds.
#[test]
fn vex_rounding() {
    /// The MXCSR RC that disagrees with the mode `imm8[1:0]` names.
    fn disagreeing(imm_mode: u32) -> u32 {
        (imm_mode + 1) % 4
    }

    let mut cases = Vec::new();
    for mode in 0u32..4 {
        // imm8[2] clear: the mode is imm8[1:0], and MXCSR says something else.
        let rc = disagreeing(mode);
        cases.push(
            vex128_float(
                format!("vroundps imm{mode} vs mxcsr{rc}"),
                32,
                asm(|a| a.vroundps(xmm0, xmm1, mode)),
            )
            .rounding(rc),
        );
        cases.push(
            wide_float(
                format!("vroundps ymm imm{mode} vs mxcsr{rc}"),
                32,
                asm(|a| a.vroundps(ymm0, ymm1, mode)),
            )
            .rounding(rc),
        );
        cases.push(
            vex128_float(
                format!("vroundpd imm{mode} vs mxcsr{rc}"),
                64,
                asm(|a| a.vroundpd(xmm0, xmm1, mode)),
            )
            .rounding(rc),
        );
        cases.push(
            wide_float(
                format!("vroundpd ymm imm{mode} vs mxcsr{rc}"),
                64,
                asm(|a| a.vroundpd(ymm0, ymm1, mode)),
            )
            .rounding(rc),
        );
        cases.push(
            vex_scalar(
                format!("vroundss imm{mode} vs mxcsr{rc}"),
                32,
                asm(|a| a.vroundss(xmm0, xmm1, xmm0, mode)),
            )
            .rounding(rc),
        );
        cases.push(
            vex_scalar(
                format!("vroundsd imm{mode} vs mxcsr{rc}"),
                64,
                asm(|a| a.vroundsd(xmm0, xmm1, xmm0, mode)),
            )
            .rounding(rc),
        );

        // imm8[2] set: the mode is MXCSR.RC, and imm8[1:0] says something else.
        let imm = 0x04 | disagreeing(mode);
        cases.push(
            vex128_float(
                format!("vroundps mxcsr{mode} vs imm{imm:#04x}"),
                32,
                asm(|a| a.vroundps(xmm0, xmm1, imm)),
            )
            .rounding(mode),
        );
        cases.push(
            vex128_float(
                format!("vroundpd mxcsr{mode} vs imm{imm:#04x}"),
                64,
                asm(|a| a.vroundpd(xmm0, xmm1, imm)),
            )
            .rounding(mode),
        );
        cases.push(
            vex_scalar(
                format!("vroundss mxcsr{mode} vs imm{imm:#04x}"),
                32,
                asm(|a| a.vroundss(xmm0, xmm1, xmm0, imm)),
            )
            .rounding(mode),
        );
        cases.push(
            vex_scalar(
                format!("vroundsd mxcsr{mode} vs imm{imm:#04x}"),
                64,
                asm(|a| a.vroundsd(xmm0, xmm1, xmm0, imm)),
            )
            .rounding(mode),
        );
    }
    // The legacy forms under the same discipline: `floats.rs` runs ROUND* at
    // imm8 0..3 under the default MXCSR, which cannot separate the two sources
    // of the mode for the same reason.
    for mode in 0u32..4 {
        let rc = disagreeing(mode);
        cases.push(
            Case::float(
                format!("roundps imm{mode} vs mxcsr{rc}"),
                32,
                asm(|a| a.roundps(xmm0, xmm1, mode)),
            )
            .rounding(rc),
        );
        cases.push(
            Case::float(
                format!("roundsd mxcsr{mode} vs imm"),
                64,
                asm(|a| a.roundsd(xmm0, xmm1, 0x04 | disagreeing(mode))),
            )
            .rounding(mode),
        );
    }
    run(cases);
}

/// SSE3's float family under a VEX prefix.
///
/// **The pairing does not cross the 128-bit lane boundary at 256 bits.**
/// `VHADDPS ymm0, ymm1, ymm2` gives each lane its own `[src1 pairs, src2
/// pairs]`, not the four low-half sums followed by the four high-half ones —
/// the same surprise `vex_horizontal` pins for the integer forms.
///
/// `pairs_lanes` is what makes these say anything at all. The two standing
/// packed checks ask whether the result varied and whether its lanes differed
/// from each other, and a *wrong* pairing satisfies both: `HADDPS` on
/// `[a,a,a,a]` gives `[2a,2a,…]` whichever neighbour it added. `VMOVSHDUP` and
/// `VMOVSLDUP` are worse — on a source whose lanes come in equal pairs they are
/// literally the same instruction, and the mnemonics differ by one letter. So
/// each case declares that it pairs neighbours, and `finish` then requires some
/// draw to have had pairwise-distinct lanes in both operands.
#[test]
fn vex_sse3_float() {
    run(vec![
        vex128_float("vhaddps xmm", 32, asm(|a| a.vhaddps(xmm0, xmm0, xmm1))).pairs_lanes(),
        wide_float("vhaddps ymm", 32, asm(|a| a.vhaddps(ymm0, ymm0, ymm1))).pairs_lanes(),
        vex128_float("vhaddpd xmm", 64, asm(|a| a.vhaddpd(xmm0, xmm0, xmm1))).pairs_lanes(),
        wide_float("vhaddpd ymm", 64, asm(|a| a.vhaddpd(ymm0, ymm0, ymm1))).pairs_lanes(),
        vex128_float("vhsubps xmm", 32, asm(|a| a.vhsubps(xmm0, xmm0, xmm1))).pairs_lanes(),
        wide_float("vhsubps ymm", 32, asm(|a| a.vhsubps(ymm0, ymm0, ymm1))).pairs_lanes(),
        vex128_float("vhsubpd xmm", 64, asm(|a| a.vhsubpd(xmm0, xmm0, xmm1))).pairs_lanes(),
        wide_float("vhsubpd ymm", 64, asm(|a| a.vhsubpd(ymm0, ymm0, ymm1))).pairs_lanes(),
        // ADDSUB gives adjacent lanes different operations — the even lanes
        // subtract and the odd ones add, lane 0 being even. Inverting that
        // parity is elementwise plausible everywhere.
        vex128_float("vaddsubps xmm", 32, asm(|a| a.vaddsubps(xmm0, xmm0, xmm1))).pairs_lanes(),
        wide_float("vaddsubps ymm", 32, asm(|a| a.vaddsubps(ymm0, ymm0, ymm1))).pairs_lanes(),
        vex128_float("vaddsubpd xmm", 64, asm(|a| a.vaddsubpd(xmm0, xmm0, xmm1))).pairs_lanes(),
        wide_float("vaddsubpd ymm", 64, asm(|a| a.vaddsubpd(ymm0, ymm0, ymm1))).pairs_lanes(),
        // The duplicating moves. VMOVDDUP's 128-bit memory form reads *eight*
        // bytes while its 256-bit form reads thirty-two and duplicates within
        // each lane, so the two cannot share a load width.
        vex128_float("vmovshdup xmm", 32, asm(|a| a.vmovshdup(xmm0, xmm1))).pairs_lanes(),
        wide_float("vmovshdup ymm", 32, asm(|a| a.vmovshdup(ymm0, ymm1))).pairs_lanes(),
        vex128_float("vmovsldup xmm", 32, asm(|a| a.vmovsldup(xmm0, xmm1))).pairs_lanes(),
        wide_float("vmovsldup ymm", 32, asm(|a| a.vmovsldup(ymm0, ymm1))).pairs_lanes(),
        vex128_float("vmovddup xmm", 64, asm(|a| a.vmovddup(xmm0, xmm1)))
            .pairs_lanes()
            .shaped(LaneShape::Uniform),
        // Each 128-bit lane's two quadwords are architecturally identical —
        // that is what the instruction does — and the packed checks read XMM0,
        // so the 256-bit form is Uniform for exactly the reason the 128-bit one
        // is. The upper half, which the wide comparison checks bit for bit, is
        // where a 256-bit implementation that duplicated the *wrong* lane's low
        // quadword shows up.
        wide_float("vmovddup ymm", 64, asm(|a| a.vmovddup(ymm0, ymm1)))
            .pairs_lanes()
            .shaped(LaneShape::Uniform),
        vex128_float(
            "vmovddup xmm, m64",
            64,
            asm(|a| a.vmovddup(xmm0, qword_ptr(rsp + X87_SRC_A))),
        )
        .from_memory()
        .shaped(LaneShape::Uniform),
    ]);
}

/// The VEX moves that had no dispatch arm, and the two float unpacks.
///
/// `VLDDQU` is architecturally `VMOVDQU` and the four `VMOVNT*` forms are
/// ordinary loads and stores carrying a cache hint this engine has nothing to
/// apply it to — but "architecturally the same move" is a claim about 256 bits,
/// not 128, and the VEX.128 forms zero the upper half where their legacy twins
/// preserve it. That is what the `.wide()` on every case here checks.
#[test]
fn vex_moves_and_unpacks() {
    run(vec![
        vex128_int(
            "vlddqu xmm, m128",
            32,
            asm(|a| a.vlddqu(xmm0, xmmword_ptr(rsp + X87_SRC_A))),
        )
        .from_memory(),
        wide_int(
            "vlddqu ymm, m256",
            32,
            asm(|a| a.vlddqu(ymm0, ymmword_ptr(rsp + X87_SRC_A))),
        )
        .from_memory(),
        vex128_int(
            "vmovntdqa xmm, m128",
            32,
            asm(|a| a.vmovntdqa(xmm0, xmmword_ptr(rsp + X87_SRC_A))),
        )
        .from_memory(),
        wide_int(
            "vmovntdqa ymm, m256",
            32,
            asm(|a| a.vmovntdqa(ymm0, ymmword_ptr(rsp + X87_SRC_A))),
        )
        .from_memory(),
        // The stores write memory and no register, so the byte-for-byte
        // scratch-page comparison is what decides them — against a page
        // refilled with fresh noise each iteration, so a store of the wrong
        // width or to the wrong address lands there.
        Case::float_to_memory(
            "vmovntps m128",
            32,
            asm(|a| a.vmovntps(xmmword_ptr(rsp + X87_DST), xmm0)),
        )
        .wide(),
        Case::float_to_memory(
            "vmovntps m256",
            32,
            asm(|a| a.vmovntps(ymmword_ptr(rsp + X87_DST), ymm0)),
        )
        .wide(),
        Case::float_to_memory(
            "vmovntpd m128",
            64,
            asm(|a| a.vmovntpd(xmmword_ptr(rsp + X87_DST), xmm0)),
        )
        .wide(),
        Case::float_to_memory(
            "vmovntpd m256",
            64,
            asm(|a| a.vmovntpd(ymmword_ptr(rsp + X87_DST), ymm0)),
        )
        .wide(),
        Case::float_to_memory(
            "vmovntdq m128",
            32,
            asm(|a| a.vmovntdq(xmmword_ptr(rsp + X87_DST), xmm0)),
        )
        .wide(),
        Case::float_to_memory(
            "vmovntdq m256",
            32,
            asm(|a| a.vmovntdq(ymmword_ptr(rsp + X87_DST), ymm0)),
        )
        .wide(),
        // VBROADCASTF128 is bit for bit VBROADCASTI128: a 128-bit memory
        // operand into both lanes. Its sub-lanes still differ, so it is Free.
        wide_float(
            "vbroadcastf128 ymm, m128",
            64,
            asm(|a| a.vbroadcastf128(ymm0, xmmword_ptr(rsp + X87_SRC_A))),
        )
        .from_memory(),
        // The float unpacks, which the probe found missing while every integer
        // sibling dispatched. Per 128-bit lane at 256 bits, like the integer
        // ones — the interleave does not cross the boundary.
        vex128_float("vunpcklps xmm", 32, asm(|a| a.vunpcklps(xmm0, xmm0, xmm1))),
        wide_float("vunpcklps ymm", 32, asm(|a| a.vunpcklps(ymm0, ymm0, ymm1))),
        vex128_float("vunpckhps xmm", 32, asm(|a| a.vunpckhps(xmm0, xmm0, xmm1))),
        wide_float("vunpckhps ymm", 32, asm(|a| a.vunpckhps(ymm0, ymm0, ymm1))),
        vex128_float("vunpcklpd xmm", 64, asm(|a| a.vunpcklpd(xmm0, xmm0, xmm1))),
        wide_float("vunpcklpd ymm", 64, asm(|a| a.vunpcklpd(ymm0, ymm0, ymm1))),
        vex128_float("vunpckhpd xmm", 64, asm(|a| a.vunpckhpd(xmm0, xmm0, xmm1))),
        wide_float("vunpckhpd ymm", 64, asm(|a| a.vunpckhpd(ymm0, ymm0, ymm1))),
        // The scalar MIN/MAX, likewise missing while their packed siblings
        // dispatched. Their NaN rule is the reverse of the arithmetic family's
        // — the *second* source wins, unquieted — and their signed-zero rule
        // the same; see `sse_max`.
        vex_scalar("vmaxss", 32, asm(|a| a.vmaxss(xmm0, xmm1, xmm0))),
        vex_scalar("vminss", 32, asm(|a| a.vminss(xmm0, xmm1, xmm0))),
        vex_scalar("vmaxsd", 64, asm(|a| a.vmaxsd(xmm0, xmm1, xmm0))),
        vex_scalar("vminsd", 64, asm(|a| a.vminsd(xmm0, xmm1, xmm0))),
    ]);
}

/// The reciprocal approximations, whose value the architecture bounds rather
/// than specifies.
///
/// See [`Approx`] in `main.rs`: NaN, infinity and zero results are compared bit
/// for bit — those are the SDM's own result table and are pinned exactly — and
/// finite non-zero results only within `|Relative Error| <= 1.5 * 2^-12`. A
/// wrong lane, a wrong operand, a missed special value, and a scalar form that
/// clobbered the bits it must copy all still fail.
#[test]
fn vex_reciprocal_approximations() {
    run(vec![
        vex128_float("vrcpps xmm", 32, asm(|a| a.vrcpps(xmm0, xmm1))).approximate(Approx::AllLanes),
        wide_float("vrcpps ymm", 32, asm(|a| a.vrcpps(ymm0, ymm1))).approximate(Approx::AllLanes),
        vex128_float("vrsqrtps xmm", 32, asm(|a| a.vrsqrtps(xmm0, xmm1)))
            .approximate(Approx::AllLanes),
        wide_float("vrsqrtps ymm", 32, asm(|a| a.vrsqrtps(ymm0, ymm1)))
            .approximate(Approx::AllLanes),
        vex_scalar("vrcpss", 32, asm(|a| a.vrcpss(xmm0, xmm1, xmm0)))
            .approximate(Approx::LowLaneOnly),
        vex_scalar("vrsqrtss", 32, asm(|a| a.vrsqrtss(xmm0, xmm1, xmm0)))
            .approximate(Approx::LowLaneOnly),
    ]);
}

/// `VZEROALL` — and the whole of what this case exists to say is that it is
/// **not** `VZEROUPPER`.
///
/// `VZEROUPPER` clears bits 255:128 of every vector register and leaves each
/// XMM half exactly as it was; `VZEROALL` clears the XMM halves too. An
/// implementation that shared a handler between them is right about the upper
/// half of all sixteen registers and wrong about the lower half of all sixteen,
/// and a case whose registers happened to hold zero below bit 128 cannot tell
/// the two apart. `.wide()` seeds both halves of every register with
/// distinguishable non-zero patterns, so both halves of the answer are
/// compared and both are non-trivially wrong under the confusion.
///
/// It is not a packed case, for `wide_zeroupper`'s reason turned around: the
/// packed checks demand that XMM0's result *varied* across draws, and this
/// instruction's result is architecturally zero on every input.
#[test]
fn wide_zeroall() {
    run(vec![Case::new("vzeroall", asm(|a| a.vzeroall())).wide()]);
}

/// The three-operand forms whose **destination is also the second source**, and
/// the one whose three operands are all the same register.
///
/// `execute_vex_binop` in `avx2_integer.rs` is the plumbing under every packed
/// VEX binary operation in the engine — the whole AVX2 integer family, and
/// `avx_arithmetic.rs`'s packed floats, which call into it. It reads `src1`,
/// reads `src2`, computes, and writes the destination last. That order is what
/// makes an aliased destination correct, and nothing in this suite depended on
/// it: of the twenty-four rows that name their destination again as the second
/// source, every one is **scalar** — `vaddss xmm0, xmm1, xmm0` and its
/// siblings, which go through a different path with its own merge. The packed
/// path had no aliased row at all, at either width.
///
/// Measured rather than assumed: moving the write of `src1` into the
/// destination to *before* the read of `src2` — the shape `b26880b`'s XADD bug
/// had, where one operand is written before the other is read — leaves the
/// whole suite green without these rows, and fails four of them with.
///
/// The all-three-same row is a different check and has its own measurement.
/// `vsubps xmm0, xmm0, xmm0` is the compiler's idiom for zeroing a lane whose
/// value is not known to be finite, and it is `Free`-shaped rather than
/// `Pinned` for the reason the SDM gives — `inf - inf` is a NaN and
/// `NaN - NaN` is a NaN, so the result is not the same value on every input the
/// way `xorps xmm0, xmm0`'s is. What it separates is an implementation that
/// shortcuts `op(x, x)`: giving `execute_vex_binop`'s 128-bit arm an identity
/// return when the two source registers are the same fails this row and
/// **nothing else in the 502-test suite** — `vxorps ymm self` is the only other
/// all-same VEX row and it is 256 bits wide, so it takes the other arm.
#[test]
fn vex_binop_with_the_destination_aliasing_a_source() {
    run(vec![
        vex_int(
            "vpsubw xmm dst=src2",
            16,
            asm(|a| a.vpsubw(xmm0, xmm1, xmm0)),
        ),
        wide_int(
            "vpsubw ymm dst=src2",
            16,
            asm(|a| a.vpsubw(ymm0, ymm1, ymm0)),
        ),
        wide_float(
            "vsubps xmm dst=src2",
            32,
            asm(|a| a.vsubps(xmm0, xmm1, xmm0)),
        ),
        wide_float(
            "vsubpd ymm dst=src2",
            64,
            asm(|a| a.vsubpd(ymm0, ymm1, ymm0)),
        ),
        wide_float(
            "vsubps xmm all-same",
            32,
            asm(|a| a.vsubps(xmm0, xmm0, xmm0)),
        ),
    ]);
}

/// The exemption this roster owns: **none**, and the deletion is the point.
///
/// This file used to carry an EVEX exemption that removed five hundred CODE64
/// rows from the census's gap list. Every clause of its stated reason was true
/// of a *different* set of rows than the ones it removed, and the review that
/// caught it re-measured this tree:
///
/// ```text
/// $ grep -E '^CODE64 EVEX_' tests/isa_surface.expected | awk '{print $3}' | sed 's/\[.*//' | sort | uniq -c
///     500 Executes
///     565 NoArm
///     668 RefusedByGuard
/// $ grep -E '^CODE64 EVEX_.* Executes$' tests/isa_surface.expected | grep -c zmm
/// 0
/// ```
///
/// The reason said the rows "dispatch onto a VEX handler that models neither
/// the mask register nor the broadcast nor the upper 256 bits", and that
/// "remu64 has no ZMM state for a case to transfer". Those sentences describe
/// the 668 `RefusedByGuard` rows — P1.6's guard in `engine/evex.rs` refuses
/// every masked, broadcast, embedded-rounding and ZMM-width encoding — and
/// those rows were never in the gap list at all, because the census partitions
/// the `Executes` set only. The exemption's own worked example,
/// `EVEX_Vaddps_zmm_k1z_zmm_zmmm512b32_er`, is one of them:
/// `isa_surface.expected` classifies it `RefusedByGuard [a 512-bit ZMM
/// operand]`. Not one of the 500 rows the predicate actually removed names a
/// ZMM operand.
///
/// What the 500 are is the exact complement: the plain, unmasked, unbroadcast
/// EVEX.128 and EVEX.256 forms that `engine/evex.rs`'s "Plain EVEX runs"
/// section argues at length are **bit-for-bit the VEX computation** over the
/// state remu64 has, and that remu64 therefore executes on purpose. A
/// differential case for one of them would be expected to *pass*, not to
/// "diverge on every draw and prove nothing".
///
/// They are also writable. An EVEX.128/256 stub needs `avx512vl` (plus
/// `avx512bw`/`avx512dq` for some rosters) on the host, which is a
/// host-capability gate of exactly the shape `REMU64_REQUIRE_AVX512F` and
/// `tests/vpxorq_test.rs` already use, and which this file's `wide_*`
/// constructors already build for AVX. "Nobody has written the gate yet" is a
/// statement about this suite, not about the encodings, and it is not a reason
/// this tree subtracts a row from a gap list.
///
/// So the exemption is gone and the 500 rows are in the gap list, where the
/// engine's own argument puts them: visible as work rather than excused. That
/// moves the headline number — this deletion alone takes the CODE64 gap list
/// from 541 rows to 1041 and drops the CODE64 exempt ceiling by 500, and the
/// CODE32 gap list from 1618 to 2100 — and that movement is the correction, not
/// a regression. (The measured totals after this commit are 1049 and 2106; the
/// remaining eight and six rows are DIV/IDIV, which the same review moved out
/// of `oracle.rs`'s faults exemption for a related reason.)
///
/// **Do not restore a blanket EVEX exemption.** If some subset really cannot be
/// compared, name that subset with a predicate that matches it exactly and say
/// what makes those rows different; "hard to write" is not a reason this tree
/// accepts. The `CODE64_EXEMPT_CEILING` of 101 now refuses the blanket
/// predicate outright — restoring it reports 601 captured rows and fails.
///
/// The list is left here, empty, rather than unhooked from `census.rs`'s
/// `exemptions()`, because this comment is where the next reader of the EVEX
/// rows will look.
pub(crate) const ORACLE_EXEMPTIONS: &[crate::census::Exemption] = &[];

// Use the existing native wide-state harness: all vector bytes, memory,
// RFLAGS and sticky MXCSR bits participate, including for a memory store.
#[test]
fn f16c_conversions() {
    if !std::arch::is_x86_feature_detected!("f16c") {
        assert_ne!(
            std::env::var("REMU64_REQUIRE_F16C").as_deref(),
            Ok("1"),
            "required F16C hardware differential unavailable"
        );
        eprintln!("F16C hardware differential skipped: host lacks F16C");
        return;
    }
    let mut cases = vec![
        wide_int("vcvtph2ps xmm0,xmm1", 16, asm(|a| a.vcvtph2ps(xmm0, xmm1))),
        wide_int("vcvtph2ps ymm0,xmm1", 16, asm(|a| a.vcvtph2ps(ymm0, xmm1))),
        wide_int(
            "vcvtph2ps xmm0,m64",
            16,
            asm(|a| a.vcvtph2ps(xmm0, qword_ptr(rsp + X87_SRC_A))),
        )
        .from_memory(),
        wide_int(
            "vcvtph2ps ymm0,m128",
            16,
            asm(|a| a.vcvtph2ps(ymm0, xmmword_ptr(rsp + X87_SRC_A))),
        )
        .from_memory(),
    ];
    for imm in [0u32, 1, 2, 3, 4, 255] {
        for rc in 0..4 {
            let xs = [
                wide_float(
                    format!("vcvtps2ph xmm0,xmm1,{imm} rc{rc}"),
                    32,
                    asm(|a| a.vcvtps2ph(xmm0, xmm1, imm)),
                ),
                wide_float(
                    format!("vcvtps2ph xmm0,ymm1,{imm} rc{rc}"),
                    32,
                    asm(|a| a.vcvtps2ph(xmm0, ymm1, imm)),
                ),
                Case::float_to_memory(
                    format!("vcvtps2ph m64,xmm1,{imm} rc{rc}"),
                    32,
                    asm(|a| a.vcvtps2ph(qword_ptr(rsp + X87_DST), xmm1, imm)),
                )
                .wide(),
                Case::float_to_memory(
                    format!("vcvtps2ph m128,ymm1,{imm} rc{rc}"),
                    32,
                    asm(|a| a.vcvtps2ph(xmmword_ptr(rsp + X87_DST), ymm1, imm)),
                )
                .wide(),
            ];
            cases.extend(xs.map(|case| case.rounding(rc)));
        }
    }
    run(cases);
}
