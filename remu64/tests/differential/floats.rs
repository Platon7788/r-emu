//! Packed and scalar floating point, against the hardware.
//!
//! # Why this was left out before, and what changed
//!
//! `packed.rs` excluded this family with two reasons: MXCSR, which the harness
//! did not transfer, and NaN payloads, which it called not architecturally
//! pinned. The first is now solved and the second was wrong.
//!
//! **MXCSR** is transferred — see `MXCSR_DEFAULT` in `state.rs` — and pinned to
//! round-to-nearest-even with denormals intact for every case but one family.
//! Pinned rather than varied because remu64's ordinary floating point is Rust
//! `f32`/`f64` arithmetic, which on this target compiles to the very SSE
//! instructions under test and therefore inherits whatever mode the *host
//! process* is in rather than the emulated MXCSR. Varying the mode for those
//! would report a divergence on every draw and teach the reader to ignore this
//! file. What transferring it buys is the opposite of exotic: it stops the
//! results depending on whatever else in the process last touched MXCSR, and
//! `compare` checks per run that the mode came back as installed.
//!
//! The exception is the square roots, which derive their directed result from
//! the nearest one arithmetically and so genuinely honour the emulated MXCSR.
//! Those run under all four rounding modes; see `square_roots_under_directed_
//! rounding` and `Case::rounding`, which sets out why the exception is a
//! property of those four instructions rather than a hole in the rule.
//!
//! **NaN payloads are pinned**, and precisely. SDM Vol. 1 §4.8.3.5 gives the
//! rules for SSE, and they are not "some NaN":
//!
//! - one source NaN — the result is that NaN, quieted (significand MSB set);
//! - both sources NaN — the result is the *first* source's NaN, quieted;
//! - no source NaN but the operation is invalid (`inf - inf`, `0 * inf`,
//!   `0 / 0`, `inf / inf`, a negative square root) — the result is the default
//!   quiet NaN, `0xFFC00000` at single precision, sign bit set.
//!
//! Every one of those is a bit pattern, so every one of them is compared bit
//! for bit like any other result, and the generator reaches all three
//! deliberately: `float_lane` draws quiet NaNs with payloads and signalling
//! NaNs, and `relate_float_operands` builds the operand pairs — equal,
//! sign-inverted, one side zero — that make the invalid operations happen.
//! Nothing here is scoped around. The one thing that genuinely is not pinned is
//! the *sticky exception flags* MXCSR accumulates, and those are excluded by
//! name rather than by silence.
//!
//! # Coverage, precisely
//!
//! Covered at 128 bits: `ADDPS`/`SUBPS`/`MULPS`/`DIVPS` and the packed-double
//! `ADDPD`/`SUBPD`/`MULPD`/`DIVPD`; `ANDPS`/`ORPS`/`XORPS`;
//! `CMPPS` at all eight predicates; `SHUFPS`/`SHUFPD`, the four `UNPCK` forms,
//! `MOVAPS`/`MOVUPS`/`MOVAPD`/`MOVUPD`/`MOVLHPS`; the scalar `ADDSS`/`SUBSS`/`MULSS`/`DIVSS` and
//! their double forms, `CMPSS`/`CMPSD`; `COMISS`/`UCOMISS`, whose result is the flags;
//! all eight `MAX`/`MIN` forms; the four square roots, under every one of
//! MXCSR's rounding modes; the four `RCP`/`RSQRT` approximations, under the
//! comparison `Approx` describes; and the conversions `CVTPS2PD`, `CVTPD2PS`,
//! `CVTSS2SD`, `CVTSD2SS`,
//! `CVTDQ2PS`, `CVTSI2SS`, `CVTSI2SD`, `CVTPS2DQ`, `CVTTPS2DQ` and the
//! float-to-GPR `CVTSS2SI`, `CVTTSS2SI`, `CVTSD2SI`, `CVTTSD2SI`. And the
//! VEX.128 arithmetic, min/max, square root, logic and compare forms, which are
//! separate code paths in remu64 from their SSE namesakes.
//!
//! Not here, and why:
//!
//! - **`ANDNPS`, `COMISD`/`UCOMISD`.** Not a scoping decision: remu64 does not
//!   implement them. That list used to be much longer — it named the whole
//!   packed-double arithmetic family, MIN/MAX and the square roots, all of
//!   which the VEX forms implemented and the SSE forms did not. Closing that
//!   asymmetry is what the cases below are.
//! - **YMM widths.** The stub transfers 128 bits per vector register; the
//!   VEX.128 cases below are comparable because their result *is* 128 bits.
//!   See `avx.rs`.
//! - **Unmasked SSE exceptions.** An unmasked invalid operation raises #XM
//!   inside the stub, which takes the test process down rather than producing a
//!   comparison — the same reason DIV is excluded.

#![cfg(test)]

use iced_x86::code_asm::*;

use crate::{Approx, Case, Harness, LaneShape, asm};

/// The eight predicates the two-operand `CMPPS`/`CMPSS` immediate encodes.
///
/// Four of the eight are about NaN and nothing else: UNORD and ORD ask only
/// whether an operand is one, and NLT/NLE are *not* the negations of LT/LE on
/// unordered inputs — they answer true where LT and LE answer false, which is
/// the point of having them. An implementation that built them by negating is
/// wrong exactly on the draws this generator is built to produce.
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
// The four arithmetic operations, packed single. Each is a place where an
// invalid operation has a defined answer that is not a propagated operand:
// SUBPS on equal infinities, MULPS on zero and infinity, DIVPS on zero over
// zero. The operand relations reach all three.
// ---------------------------------------------------------------------------

#[test]
fn packed_single_arithmetic() {
    let cases = vec![
        Case::float("addps", 32, asm(|a| a.addps(xmm0, xmm1))),
        Case::float("subps", 32, asm(|a| a.subps(xmm0, xmm1))),
        Case::float("mulps", 32, asm(|a| a.mulps(xmm0, xmm1))),
        Case::float("divps", 32, asm(|a| a.divps(xmm0, xmm1))),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// The same four, packed double. These are the instructions the SSE/SSE2 probe
// found missing while their `ps` siblings dispatched, and CPUID advertised SSE2
// throughout — so what this roster does is not add coverage for a new feature,
// it retires a claim the engine was already making and could not keep.
// ---------------------------------------------------------------------------

#[test]
fn packed_double_arithmetic() {
    let cases = vec![
        Case::float("addpd", 64, asm(|a| a.addpd(xmm0, xmm1))),
        Case::float("subpd", 64, asm(|a| a.subpd(xmm0, xmm1))),
        Case::float("mulpd", 64, asm(|a| a.mulpd(xmm0, xmm1))),
        Case::float("divpd", 64, asm(|a| a.divpd(xmm0, xmm1))),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// MIN and MAX, in all eight forms. The SDM defines these *asymmetrically* and
// the asymmetry is the entire content of the test: `MAXPD(a, b)` returns the
// second operand whenever either operand is a NaN — of either kind, and
// unquieted — and whenever the two are zeros of opposite sign. Neither is what
// `f64::max` does. Rust's documentation for it says it propagates the non-NaN
// operand and that for inputs which compare equal, which is exactly the two
// zeros, "either input may be returned non-deterministically".
//
// The generator reaches both conditions on purpose rather than by luck:
// `float_lane` draws quiet and signalling NaNs and both zeros, and
// `relate_float_operands`'s sign-inverting relation is what turns a drawn `+0`
// in one operand into a `-0` in the other at the same lane.
//
// The scalar forms are here for the second bug this family has: a scalar
// operation implemented as its packed sibling is right in lane 0 and wrong
// everywhere else, which nothing that reads only the low lane can see.
// ---------------------------------------------------------------------------

#[test]
fn packed_and_scalar_min_max() {
    let cases = vec![
        Case::float("maxps", 32, asm(|a| a.maxps(xmm0, xmm1))),
        Case::float("minps", 32, asm(|a| a.minps(xmm0, xmm1))),
        Case::float("maxpd", 64, asm(|a| a.maxpd(xmm0, xmm1))),
        Case::float("minpd", 64, asm(|a| a.minpd(xmm0, xmm1))),
        Case::float("maxss", 32, asm(|a| a.maxss(xmm0, xmm1))),
        Case::float("minss", 32, asm(|a| a.minss(xmm0, xmm1))),
        Case::float("maxsd", 64, asm(|a| a.maxsd(xmm0, xmm1))),
        Case::float("minsd", 64, asm(|a| a.minsd(xmm0, xmm1))),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// The square roots. Three rules here a plain `sqrt` call does not carry: a
// negative source is an invalid operation and gives the QNaN indefinite rather
// than whichever NaN the host's own square root happens to produce, `SQRT(-0)`
// is `-0` rather than a NaN or `+0`, and a NaN source comes back quieted with
// its payload intact.
//
// And a fourth that is not about special values at all: these are the only
// instructions in this file whose *ordinary* result the emulated MXCSR reaches,
// so they are the only ones that can be run under a rounding mode other than
// the one the module header pins. `Case::rounding` says why that is a property
// of these four rather than a gap in the harness.
// ---------------------------------------------------------------------------

#[test]
fn square_roots() {
    let cases = vec![
        Case::float("sqrtps", 32, asm(|a| a.sqrtps(xmm0, xmm1))),
        Case::float("sqrtpd", 64, asm(|a| a.sqrtpd(xmm0, xmm1))),
        Case::float("sqrtss", 32, asm(|a| a.sqrtss(xmm0, xmm1))),
        Case::float("sqrtsd", 64, asm(|a| a.sqrtsd(xmm0, xmm1))),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// The same four under each of MXCSR's three *directed* rounding modes — down,
/// up, and toward zero — which the round-to-nearest cases above cannot reach.
///
/// This is where the interesting half of `RoundingMode::sqrt_f64` is: deciding
/// which side of the exact root the nearest answer fell on, which needs the
/// exact sign of `c² - x` and cannot be had from a comparison in the working
/// precision. Round-to-nearest exercises none of it — it returns the host's
/// `sqrt` unchanged — so without these twelve cases the fused-multiply-add
/// residual, the subnormal rescaling and the choice between the two bracketing
/// neighbours would be gated by nothing but their author's reading of them.
///
/// Round-to-zero is not redundant with round-down: the two agree here only
/// because a square root is never negative, and that is an argument about the
/// instruction rather than about the modes, so it is worth having the hardware
/// confirm it rather than assuming it.
#[test]
fn square_roots_under_directed_rounding() {
    let mut cases = Vec::new();
    for (name, rc) in [("down", 1u32), ("up", 2), ("zero", 3)] {
        cases.push(
            Case::float(
                format!("sqrtps rc={name}"),
                32,
                asm(|a| a.sqrtps(xmm0, xmm1)),
            )
            .rounding(rc),
        );
        cases.push(
            Case::float(
                format!("sqrtpd rc={name}"),
                64,
                asm(|a| a.sqrtpd(xmm0, xmm1)),
            )
            .rounding(rc),
        );
        cases.push(
            Case::float(
                format!("sqrtss rc={name}"),
                32,
                asm(|a| a.sqrtss(xmm0, xmm1)),
            )
            .rounding(rc),
        );
        cases.push(
            Case::float(
                format!("sqrtsd rc={name}"),
                64,
                asm(|a| a.sqrtsd(xmm0, xmm1)),
            )
            .rounding(rc),
        );
    }
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// The four reciprocal approximations. These are the only cases in this file
/// whose destination is *not* compared bit for bit, because they are the only
/// instructions here whose result the architecture declines to name: it gives a
/// relative-error bound and leaves the value to the implementation.
///
/// [`Approx`] sets out in full what is compared instead and why that is the
/// honest gate rather than a weakened one. In short: the special values are
/// pinned by the SDM's result table and are still compared exactly, the finite
/// results have to agree to within the SDM's bound, and the scalar forms' upper
/// lanes have to be the destination's own bits untouched.
#[test]
fn reciprocal_approximations() {
    let cases = vec![
        Case::float("rcpps", 32, asm(|a| a.rcpps(xmm0, xmm1))).approximate(Approx::AllLanes),
        Case::float("rsqrtps", 32, asm(|a| a.rsqrtps(xmm0, xmm1))).approximate(Approx::AllLanes),
        Case::float("rcpss", 32, asm(|a| a.rcpss(xmm0, xmm1))).approximate(Approx::LowLaneOnly),
        Case::float("rsqrtss", 32, asm(|a| a.rsqrtss(xmm0, xmm1))).approximate(Approx::LowLaneOnly),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// Bitwise on floating-point registers. No rounding and no NaN rule — the
// interesting property is the one that makes them useful: they are exact on
// every bit pattern, including the sign bit, which is how a compiler negates a
// float and takes its absolute value.
// ---------------------------------------------------------------------------

#[test]
fn packed_single_logic() {
    let cases = vec![
        Case::float("andps", 32, asm(|a| a.andps(xmm0, xmm1))),
        Case::float("orps", 32, asm(|a| a.orps(xmm0, xmm1))),
        Case::float("xorps", 32, asm(|a| a.xorps(xmm0, xmm1))),
        Case::float("xorps self", 32, asm(|a| a.xorps(xmm0, xmm0))).shaped(LaneShape::Pinned),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// Compares. The result is a per-lane all-ones or all-zero mask, so the
// mixed-lane coverage check bites here as it does for the integer compares —
// and the operands include NaNs, which is what makes the unordered predicates
// mean anything.
// ---------------------------------------------------------------------------

#[test]
fn packed_single_compare() {
    let cases: Vec<Case> = PREDICATES
        .iter()
        .map(|(name, imm)| {
            Case::float(
                format!("cmpps {name}"),
                32,
                asm(|a| a.cmpps(xmm0, xmm1, *imm)),
            )
        })
        .collect();
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

#[test]
fn scalar_single_compare() {
    let cases: Vec<Case> = PREDICATES
        .iter()
        .map(|(name, imm)| {
            Case::float(
                format!("cmpss {name}"),
                32,
                asm(|a| a.cmpss(xmm0, xmm1, *imm)),
            )
        })
        .collect();
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// The lane-movement family. No arithmetic at all, which is why they belong
// here: a shuffle that is wrong about which lane goes where produces a
// perfectly ordinary float, and only a generator that put distinguishable
// values in every lane can tell.
// ---------------------------------------------------------------------------

#[test]
fn packed_single_lane_movement() {
    let cases = vec![
        Case::float("shufps 0x1b", 32, asm(|a| a.shufps(xmm0, xmm1, 0x1Bu32))),
        Case::float("shufps 0xe4", 32, asm(|a| a.shufps(xmm0, xmm1, 0xE4u32))),
        // Broadcast — but of two lanes, not one: SHUFPS takes the low half of
        // its result from the destination and the high half from the source, so
        // an all-zero selector still yields `[dst0, dst0, src0, src0]` and the
        // halves can differ. Nothing here is architecturally uniform.
        Case::float("shufps 0x00", 32, asm(|a| a.shufps(xmm0, xmm1, 0x00u32))),
        Case::float("shufpd 0x01", 64, asm(|a| a.shufpd(xmm0, xmm1, 0x01u32))),
        Case::float("unpcklps", 32, asm(|a| a.unpcklps(xmm0, xmm1))),
        Case::float("unpckhps", 32, asm(|a| a.unpckhps(xmm0, xmm1))),
        Case::float("unpcklpd", 64, asm(|a| a.unpcklpd(xmm0, xmm1))),
        Case::float("unpckhpd", 64, asm(|a| a.unpckhpd(xmm0, xmm1))),
        Case::float("movaps", 32, asm(|a| a.movaps(xmm0, xmm1))),
        Case::float("movups", 32, asm(|a| a.movups(xmm0, xmm1))),
        // MOVAPD/MOVUPD: bit-for-bit the same move as MOVAPS/MOVUPS (see the
        // dispatch-site comment in src/engine.rs), run at 64-bit lanes so the
        // generator's double-precision NaN/value draws exercise the bit
        // patterns these mnemonics actually appear with in compiled code.
        Case::float("movapd", 64, asm(|a| a.movapd(xmm0, xmm1))),
        Case::float("movupd", 64, asm(|a| a.movupd(xmm0, xmm1))),
        Case::float("movlhps", 32, asm(|a| a.movlhps(xmm0, xmm1))),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// Scalar arithmetic. The whole question is the three lanes the instruction must
// *not* touch: a scalar operation implemented as its packed sibling gives the
// right answer in lane 0 and silently overwrites the rest, which is invisible
// to any test that only reads lane 0.
// ---------------------------------------------------------------------------

#[test]
fn scalar_arithmetic() {
    let cases = vec![
        Case::float("addss", 32, asm(|a| a.addss(xmm0, xmm1))),
        Case::float("subss", 32, asm(|a| a.subss(xmm0, xmm1))),
        Case::float("mulss", 32, asm(|a| a.mulss(xmm0, xmm1))),
        Case::float("divss", 32, asm(|a| a.divss(xmm0, xmm1))),
        Case::float("addsd", 64, asm(|a| a.addsd(xmm0, xmm1))),
        Case::float("subsd", 64, asm(|a| a.subsd(xmm0, xmm1))),
        Case::float("mulsd", 64, asm(|a| a.mulsd(xmm0, xmm1))),
        Case::float("divsd", 64, asm(|a| a.divsd(xmm0, xmm1))),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// The compares whose result is the flags. These are how a compiler turns a
// float comparison into a branch, so they sit directly under every conditional
// this suite already tests — and they are the only floating-point instructions
// whose answer to "is one of these a NaN" is visible as PF rather than as a
// mask. COMISS raises invalid on a quiet NaN and UCOMISS does not, but both are
// masked here, so what separates them is not observable in the flags; both are
// run because they are separate code paths.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Conversions. This is where a floating-point emulator written in a
// memory-safe language is most likely to diverge, because the safe language has
// made a *different* choice for the same undefined situation: Rust's float-to
// integer cast saturates, and x86's produces the integer indefinite value.
// ---------------------------------------------------------------------------

/// Between the two float widths. Both directions are exact in one direction and
/// rounding in the other, and both have to preserve a NaN's payload across the
/// change of significand width — widening shifts it up, narrowing shifts it
/// down and must keep the quiet bit.
#[test]
fn conversions_between_float_widths() {
    let cases = vec![
        Case::float("cvtps2pd", 32, asm(|a| a.cvtps2pd(xmm0, xmm1))),
        Case::float("cvtpd2ps", 64, asm(|a| a.cvtpd2ps(xmm0, xmm1))),
        Case::float("cvtss2sd", 32, asm(|a| a.cvtss2sd(xmm0, xmm1))),
        Case::float("cvtsd2ss", 64, asm(|a| a.cvtsd2ss(xmm0, xmm1))),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// The VEX.128 forms. Comparable at this width because their result *is* 128
// bits, and worth running separately because remu64 implements them in their
// own module rather than routing them into the SSE handlers — so agreement
// between the two is a thing to establish, not to assume. This is also the only
// place MIN/MAX and square root can be reached at all, since remu64 has no SSE
// MAXPS or SQRTPS.
//
// A three-operand VEX form takes its destination from neither source, so XMM2
// is the destination here and XMM0/XMM1 stay the related operand pair. The
// packed coverage checks read XMM0, so these declare their result register by
// writing it there instead: `vaddps xmm0, xmm0, xmm1` keeps the pair *and* the
// destination the checks watch.
// ---------------------------------------------------------------------------

#[test]
fn vex128_arithmetic() {
    let cases = vec![
        Case::float("vaddps", 32, asm(|a| a.vaddps(xmm0, xmm0, xmm1))),
        Case::float("vsubps", 32, asm(|a| a.vsubps(xmm0, xmm0, xmm1))),
        Case::float("vmulps", 32, asm(|a| a.vmulps(xmm0, xmm0, xmm1))),
        Case::float("vdivps", 32, asm(|a| a.vdivps(xmm0, xmm0, xmm1))),
        Case::float("vaddpd", 64, asm(|a| a.vaddpd(xmm0, xmm0, xmm1))),
        Case::float("vsubpd", 64, asm(|a| a.vsubpd(xmm0, xmm0, xmm1))),
        Case::float("vmulpd", 64, asm(|a| a.vmulpd(xmm0, xmm0, xmm1))),
        Case::float("vdivpd", 64, asm(|a| a.vdivpd(xmm0, xmm0, xmm1))),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// MIN and MAX are the two whose SDM definition is deliberately *not*
/// symmetric: `MAXPS(a, b)` returns the second operand whenever either is a
/// NaN, and whenever both are zeros of opposite sign. That is not IEEE-754's
/// `maxNum`, and it is not what a language's `max` does — which makes it the
/// most likely place for an emulator to be quietly wrong, and the reason these
/// have a test of their own.
#[test]
fn vex128_min_max() {
    let cases = vec![
        Case::float("vmaxps", 32, asm(|a| a.vmaxps(xmm0, xmm0, xmm1))),
        Case::float("vminps", 32, asm(|a| a.vminps(xmm0, xmm0, xmm1))),
        Case::float("vmaxpd", 64, asm(|a| a.vmaxpd(xmm0, xmm0, xmm1))),
        Case::float("vminpd", 64, asm(|a| a.vminpd(xmm0, xmm0, xmm1))),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

#[test]
fn vex128_sqrt_logic_and_compare() {
    let mut cases = vec![
        Case::float("vsqrtps", 32, asm(|a| a.vsqrtps(xmm0, xmm1))),
        Case::float("vsqrtpd", 64, asm(|a| a.vsqrtpd(xmm0, xmm1))),
        Case::float("vandps", 32, asm(|a| a.vandps(xmm0, xmm0, xmm1))),
        Case::float("vorps", 32, asm(|a| a.vorps(xmm0, xmm0, xmm1))),
        Case::float("vxorps", 32, asm(|a| a.vxorps(xmm0, xmm0, xmm1))),
        Case::float("vandpd", 64, asm(|a| a.vandpd(xmm0, xmm0, xmm1))),
        Case::float("vorpd", 64, asm(|a| a.vorpd(xmm0, xmm0, xmm1))),
        Case::float("vxorpd", 64, asm(|a| a.vxorpd(xmm0, xmm0, xmm1))),
        Case::float(
            "vshufps 0x1b",
            32,
            asm(|a| a.vshufps(xmm0, xmm0, xmm1, 0x1Bu32)),
        ),
        Case::float(
            "vshufpd 0x01",
            64,
            asm(|a| a.vshufpd(xmm0, xmm0, xmm1, 0x01u32)),
        ),
    ];
    cases.extend(PREDICATES.iter().map(|(name, imm)| {
        Case::float(
            format!("vcmpps {name}"),
            32,
            asm(|a| a.vcmpps(xmm0, xmm0, xmm1, *imm)),
        )
    }));
    cases.extend(PREDICATES.iter().map(|(name, imm)| {
        Case::float(
            format!("vcmppd {name}"),
            64,
            asm(|a| a.vcmppd(xmm0, xmm0, xmm1, *imm)),
        )
    }));
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

#[test]
fn scalar_compare_to_flags() {
    let cases = vec![
        Case::float_to_gpr("comiss", 32, asm(|a| a.comiss(xmm0, xmm1))),
        Case::float_to_gpr("ucomiss", 32, asm(|a| a.ucomiss(xmm0, xmm1))),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// The scalar double compare has a mnemonic collision behind it: iced reports
/// `CMPSD xmm1, xmm2/m64, imm8` and the `CMPSD` *string* instruction under the
/// same `Mnemonic::Cmpsd`, so a dispatch that switches on the mnemonic alone
/// runs one as the other.
#[test]
fn scalar_double_compare() {
    let cases: Vec<Case> = PREDICATES
        .iter()
        .map(|(name, imm)| {
            Case::float(
                format!("cmpsd {name}"),
                64,
                asm(|a| a.cmpsd_3(xmm0, xmm1, *imm)),
            )
        })
        .collect();
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// Integer to float. There is no NaN to feed these, so the generator draws
/// integer operands; the interesting inputs are the magnitudes the destination
/// format cannot represent exactly, and — for the forms whose source is a
/// 32-bit register — the values whose sign depends on being read at the right
/// width.
#[test]
fn conversions_from_integer() {
    let cases = vec![
        Case::float("cvtdq2ps", 32, asm(|a| a.cvtdq2ps(xmm0, xmm1))).integer_sources(),
        Case::float("cvtsi2ss r64", 32, asm(|a| a.cvtsi2ss(xmm0, rax))).integer_sources(),
        Case::float("cvtsi2sd r64", 64, asm(|a| a.cvtsi2sd(xmm0, rax))).integer_sources(),
        Case::float("cvtsi2ss r32", 32, asm(|a| a.cvtsi2ss(xmm0, eax))).integer_sources(),
        Case::float("cvtsi2sd r32", 64, asm(|a| a.cvtsi2sd(xmm0, eax))).integer_sources(),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// ROUND* — round each float lane to an *integral float* under the mode the
/// imm8 names. The result is exactly representable, so the interesting rules are
/// the ones a naive round drops: which way a halfway value goes (round-nearest
/// is ties-to-even, not ties-away), that each explicit mode (nearest/down/up/
/// zero) is decoded from imm8[1:0] rather than guessed, and that a NaN comes
/// back quieted while an infinity and a denormal survive. The scalar forms round
/// only the low lane and must copy the destination's high bits unchanged, which
/// the packed coverage check on XMM0 (its high lanes are the untouched
/// destination) exercises for free.
#[test]
fn packed_sse41_round() {
    let mut cases = Vec::new();
    for imm in 0..4u32 {
        cases.push(Case::float(
            format!("roundps imm{imm}"),
            32,
            asm(|a| a.roundps(xmm0, xmm1, imm)),
        ));
        cases.push(Case::float(
            format!("roundpd imm{imm}"),
            64,
            asm(|a| a.roundpd(xmm0, xmm1, imm)),
        ));
        cases.push(Case::float(
            format!("roundss imm{imm}"),
            32,
            asm(|a| a.roundss(xmm0, xmm1, imm)),
        ));
        cases.push(Case::float(
            format!("roundsd imm{imm}"),
            64,
            asm(|a| a.roundsd(xmm0, xmm1, imm)),
        ));
    }
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// DPPS/DPPD are deliberately NOT in the differential oracle. Their result on a
// NaN operand is implementation-defined — real Intel silicon does not broadcast
// the add tree's Temp4 through its NaN network the way the SDM pseudocode says,
// so no portable implementation matches a given host bit-for-bit on NaN payloads
// (the same reason the suite excludes x87 transcendentals and MXCSR rounding).
// The clean SDM implementation is exercised on finite inputs by
// tests/dpps_test.rs instead, where the dot product is exact and unambiguous.

/// PTEST is an *integer* instruction, but its only result is the flags, so it
/// belongs with the flag-writing float compares rather than the packed-integer
/// cases (which read a result out of XMM0 that PTEST never writes). The float
/// operand generator earns its keep here for a different reason than usual: its
/// `equal` relation makes `NOT dst AND src` vanish, driving CF to 1, and its
/// `one operand zero` relation makes `dst AND src` vanish, driving ZF to 1 —
/// the two flag transitions independent operands practically never reach. The
/// comparison holds all six ARITH_FLAGS, so a wrong ZF/CF *or* a failure to
/// clear OF/AF/PF/SF both show up.
#[test]
fn ptest_sets_flags() {
    let cases = vec![Case::float_to_gpr(
        "ptest",
        32,
        asm(|a| a.ptest(xmm0, xmm1)),
    )];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// Float to integer — the direction with two rules a memory-safe language gets
/// differently: what happens outside the representable range, and which way a
/// halfway value rounds. Both destination widths are run for every scalar form,
/// because the indefinite value differs between them and a 32-bit destination
/// is the one where a 64-bit indefinite silently truncates to zero.
#[test]
fn conversions_to_integer() {
    let cases = vec![
        Case::float("cvtps2dq", 32, asm(|a| a.cvtps2dq(xmm0, xmm1))),
        Case::float("cvttps2dq", 32, asm(|a| a.cvttps2dq(xmm0, xmm1))),
        Case::float_to_gpr("cvtss2si r32", 32, asm(|a| a.cvtss2si(eax, xmm1))),
        Case::float_to_gpr("cvtss2si r64", 32, asm(|a| a.cvtss2si(rax, xmm1))),
        Case::float_to_gpr("cvttss2si r32", 32, asm(|a| a.cvttss2si(eax, xmm1))),
        Case::float_to_gpr("cvttss2si r64", 32, asm(|a| a.cvttss2si(rax, xmm1))),
        Case::float_to_gpr("cvtsd2si r32", 64, asm(|a| a.cvtsd2si(eax, xmm1))),
        Case::float_to_gpr("cvtsd2si r64", 64, asm(|a| a.cvtsd2si(rax, xmm1))),
        Case::float_to_gpr("cvttsd2si r32", 64, asm(|a| a.cvttsd2si(eax, xmm1))),
        Case::float_to_gpr("cvttsd2si r64", 64, asm(|a| a.cvttsd2si(rax, xmm1))),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}
