//! Packed and scalar floating point, against the hardware.
//!
//! # Why this was left out before, and what changed
//!
//! `packed.rs` excluded this family with two reasons: MXCSR, which the harness
//! did not transfer, and NaN payloads, which it called not architecturally
//! pinned. The first is now solved and the second was wrong.
//!
//! **MXCSR** is transferred — see `MXCSR_DEFAULT` in `state.rs` — and pinned to
//! round-to-nearest-even with denormals intact unless the operation models RC.
//! The base arithmetic cases run at the default setting. Separate cases
//! install each directed mode for finite add, subtract, multiply, divide
//! and square root. The emulator reads guest MXCSR; the hardware runner
//! installs the same control word for the reference instruction. Compare
//! destination bits and sticky flags, not just the control word read back.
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
//! The oracle also compares the six sticky MXCSR flags unless a case has an
//! explicit exemption in the sticky-flag ledger (see `mxcsr_sticky.rs`).
//!
//! # Coverage, precisely
//!
//! Covered at 128 bits: `ADDPS`/`SUBPS`/`MULPS`/`DIVPS` and the packed-double
//! `ADDPD`/`SUBPD`/`MULPD`/`DIVPD`; the whole bitwise family at both widths —
//! `ANDPS`/`ORPS`/`XORPS`/`ANDNPS` and `ANDPD`/`ORPD`/`XORPD`/`ANDNPD`;
//! `CMPPS` *and* `CMPPD` at all eight predicates; `SHUFPS`/`SHUFPD`, the four `UNPCK` forms,
//! `MOVAPS`/`MOVUPS`/`MOVAPD`/`MOVUPD`/`MOVLHPS`; the scalar `ADDSS`/`SUBSS`/`MULSS`/`DIVSS` and
//! their double forms, `CMPSS`/`CMPSD`; `COMISS`/`UCOMISS`/`COMISD`/`UCOMISD` and
//! `MOVMSKPS`/`MOVMSKPD`, whose result is the flags and a GPR rather than a vector;
//! all eight `MAX`/`MIN` forms; the whole of SSE3's floating point —
//! `HADDPS`/`HADDPD`/`HSUBPS`/`HSUBPD`, `ADDSUBPS`/`ADDSUBPD` and
//! `MOVDDUP`/`MOVSHDUP`/`MOVSLDUP`, each in both its register and its
//! memory-operand form; the four square roots, under every one of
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
//! - Nothing in the SSE/SSE2 logic, compare and mask families any more. That
//!   list used to name `ANDNPS`, `COMISD` and `UCOMISD`, and before them the
//!   whole packed-double arithmetic family, MIN/MAX and the square roots — all
//!   instructions the VEX forms implemented and the SSE forms did not, and none
//!   of which were a scoping decision. Closing that asymmetry is what the cases
//!   below are.
//! - **YMM widths.** The stub transfers 128 bits per vector register; the
//!   VEX.128 cases below are comparable because their result *is* 128 bits.
//!   See `avx.rs`.
//! - **Unmasked SSE exceptions.** An unmasked invalid operation raises #XM
//!   inside the stub, which takes the test process down rather than producing a
//!   comparison — the same reason DIV is excluded.

#![cfg(test)]

use iced_x86::code_asm::*;

use crate::{
    Approx, Case, Harness, LaneShape, X87_DST, X87_SRC_A, X87_SRC_B, asm, predicate_cases,
};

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

/// The packed-double half of the same family, and the two `ANDN` forms that had
/// no sibling at either width.
///
/// **`ANDNPS`/`ANDNPD` are `(NOT DEST) AND SRC`.** The destination is the
/// operand that gets inverted, and an implementation with that backwards is not
/// obviously broken — it computes an AND of two masks, produces plausible
/// floats, and keeps exactly the bits the instruction exists to clear. It also
/// passes any hand-written test whose author read the pseudocode the same wrong
/// way, which is the shared blind spot this whole harness exists to remove: the
/// hardware is asked instead, and it does not share the reading.
///
/// The generator earns its keep here for a specific reason. Independent draws
/// make `NOT a AND b` and `a AND NOT b` differ on almost every bit, so a
/// reversed implementation fails on the first draw — but `relate_float_operands`
/// also produces the pairs where the two orders *agree*: equal operands, where
/// both are zero, and either operand zero, where one order is zero and the other
/// is the whole of the non-zero side. A roster that only ever saw those would
/// prove nothing, and the `finish` checks on varied and mixed lanes are what
/// stop that from passing quietly.
#[test]
fn packed_double_and_andnot_logic() {
    let cases = vec![
        Case::float("andpd", 64, asm(|a| a.andpd(xmm0, xmm1))),
        Case::float("orpd", 64, asm(|a| a.orpd(xmm0, xmm1))),
        Case::float("xorpd", 64, asm(|a| a.xorpd(xmm0, xmm1))),
        Case::float("xorpd self", 64, asm(|a| a.xorpd(xmm0, xmm0))).shaped(LaneShape::Pinned),
        Case::float("andnps", 32, asm(|a| a.andnps(xmm0, xmm1))),
        Case::float("andnpd", 64, asm(|a| a.andnpd(xmm0, xmm1))),
        // `andnps xmm0, xmm0` is architecturally zero — `NOT a AND a` — and is
        // here as the one case that pins the operand order from the other side:
        // it is zero whichever way round the operands are read, so it says
        // nothing on its own, and declaring it `Pinned` is checked against the
        // hardware in both directions. A result that varied would mean the
        // instruction is not the identity it is claimed to be.
        Case::float("andnps self", 32, asm(|a| a.andnps(xmm0, xmm0))).shaped(LaneShape::Pinned),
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
    let cases = predicate_cases("cmpps", |name, imm| {
        Case::float(
            format!("cmpps {name}"),
            32,
            asm(|a| a.cmpps(xmm0, xmm1, imm)),
        )
    });
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// `CMPPD` — the same eight predicates over two 64-bit lanes.
///
/// All eight, and `finish` is what says so: [`predicate_cases`] attaches the
/// predicate each case selects and the harness refuses a family that reached
/// only some of them. A roster running EQ alone would pass every comparison it
/// made while leaving the seven predicates the imm8 exists to select entirely
/// unexercised — and four of those seven are defined by what they answer on a
/// NaN, while NLT and NLE are the two an implementation gets wrong by negating
/// LT and LE.
///
/// The mixed-lane check in `finish` is doing real work here too: with two lanes
/// and an all-ones-or-all-zeros result per lane, it demands a draw where the
/// predicate answered differently in the two lanes, which is precisely the input
/// that separates a per-lane compare from one that compares the whole register.
#[test]
fn packed_double_compare() {
    let cases = predicate_cases("cmppd", |name, imm| {
        Case::float(
            format!("cmppd {name}"),
            64,
            asm(|a| a.cmppd(xmm0, xmm1, imm)),
        )
    });
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

#[test]
fn scalar_single_compare() {
    let cases = predicate_cases("cmpss", |name, imm| {
        Case::float(
            format!("cmpss {name}"),
            32,
            asm(|a| a.cmpss(xmm0, xmm1, imm)),
        )
    });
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
// The half-moves: MOVHPS, MOVLPS, MOVHPD, MOVLPD, MOVHLPS, MOVLHPS.
//
// This family is *about* which half, and it has two properties that make a
// hand-written test nearly worthless for it.
//
// The first is that a swapped half produces a perfectly ordinary 128-bit value.
// Nothing about the result looks wrong; only a comparison against something
// that knows the right answer independently can tell, and an expectation table
// written by the same person who wrote the shift is not independent.
//
// The second is that "the other half is left alone" is only observable when the
// other half holds something. A case whose destination starts as zeros cannot
// distinguish "untouched" from "overwritten with zero" — so the destination
// here is the drawn XMM0, whose halves are the generator's float lanes, and the
// packed coverage check requires those to have differed from each other on some
// draw.
//
// The memory forms have to be reached through memory, because at these opcodes
// a register second operand is a *different instruction*: `0F 12 /r` is MOVLPS
// with a memory operand and MOVHLPS with a register one. So the loads read the
// drawn XMM1 out of the scratch page (`from_memory`), and the stores write into
// it, where the byte-for-byte page comparison covers both what was written and
// what was not.
// ---------------------------------------------------------------------------

#[test]
fn half_moves_load() {
    let cases = vec![
        Case::float(
            "movhps xmm, m64",
            32,
            asm(|a| a.movhps(xmm0, qword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory(),
        Case::float(
            "movlps xmm, m64",
            32,
            asm(|a| a.movlps(xmm0, qword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory(),
        // MOVHPD/MOVLPD move the same eight bytes to the same half; run at
        // 64-bit lanes so the generator's double-precision draws are what
        // crosses them, which is the shape they appear with in compiled code.
        Case::float(
            "movhpd xmm, m64",
            64,
            asm(|a| a.movhpd(xmm0, qword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory(),
        Case::float(
            "movlpd xmm, m64",
            64,
            asm(|a| a.movlpd(xmm0, qword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory(),
        // The register-source forms of those same two opcodes, which are the
        // mirror pair rather than the load: MOVHLPS takes the source's high
        // half into the destination's low one, MOVLHPS the reverse.
        Case::float("movhlps", 32, asm(|a| a.movhlps(xmm0, xmm1))),
        Case::float("movlhps (mirror)", 32, asm(|a| a.movlhps(xmm0, xmm1))),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// The store direction. Eight bytes out of the named half go to memory and the
/// other eight bytes of the destination window must be **left as they were** —
/// which the harness's fresh random fill of the scratch page each iteration is
/// what makes visible: a store that wrote sixteen bytes overwrites noise the
/// hardware left in place, and the page comparison names the first byte that
/// differs.
#[test]
fn half_moves_store() {
    let cases = vec![
        Case::float_to_memory(
            "movhps m64, xmm",
            32,
            asm(|a| a.movhps(qword_ptr(rsp + X87_DST), xmm0)),
        ),
        Case::float_to_memory(
            "movlps m64, xmm",
            32,
            asm(|a| a.movlps(qword_ptr(rsp + X87_DST), xmm0)),
        ),
        Case::float_to_memory(
            "movhpd m64, xmm",
            64,
            asm(|a| a.movhpd(qword_ptr(rsp + X87_DST), xmm0)),
        ),
        Case::float_to_memory(
            "movlpd m64, xmm",
            64,
            asm(|a| a.movlpd(qword_ptr(rsp + X87_DST), xmm0)),
        ),
        // The full-width non-temporal stores, whose only difference from
        // MOVAPS/MOVAPD is a cache hint this emulator has no cache to apply.
        // Here to establish that they store the sixteen bytes they name and
        // nothing beyond them.
        Case::float_to_memory(
            "movntps m128, xmm",
            32,
            asm(|a| a.movntps(xmmword_ptr(rsp + X87_DST), xmm0)),
        ),
        Case::float_to_memory(
            "movntpd m128, xmm",
            64,
            asm(|a| a.movntpd(xmmword_ptr(rsp + X87_DST), xmm0)),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// SSE3, the horizontal half: HADDPS, HADDPD, HSUBPS, HSUBPD, ADDSUBPS,
// ADDSUBPD.
//
// These are the first instructions in this file that combine a lane with its
// *neighbour inside the same operand*, and that is where their bugs live. Three
// of them, each of which produces a completely well-formed 128-bit result:
//
// - **the halves.** `HADDPS xmm0, xmm1` is `[x0+x1, x2+x3, y0+y1, y2+y3]` — the
//   destination's two sums in the low half and the source's in the high half,
//   not interleaved. Writing them the other way round is the single most likely
//   misreading of the SDM's four assignment lines.
// - **the direction.** `HSUB*` is even minus odd — `x0-x1`, never `x1-x0`. A
//   subtraction reversed is not a rounding difference, it is a sign, and it
//   still passes any test whose expectations came from the same reading.
// - **the parity.** `ADDSUB*` subtracts in the even lanes and adds in the odd
//   ones. Inverted, every lane still holds a plausible number.
//
// The standing packed checks — the result varied, and its lanes differed from
// each other — do not reach the first two. `HADDPS` on two operands whose lanes
// are equal within each operand gives `[2a,2a,2b,2b]`, which varies and has
// unequal lanes whichever neighbour it paired. So the horizontal cases declare
// `pairs_lanes`, which requires a draw with pairwise-distinct lanes in both
// operands and the two operands differing; on such a draw every wrong pairing
// moves a result lane and the bit-for-bit comparison decides it.
//
// ADDSUB does not need that declaration and does not carry it: its parity shows
// on any draw whose source lanes are not all zero, since inverting it turns
// `d-s` into `d+s`, and the existing "the result varied" check already fails a
// run that only ever saw zero sources.
//
// The memory forms are separate encodings taking a separate path through
// remu64 — `sse_source_128` reads the operand rather than a register — so each
// of the six is run once more against the drawn XMM1 planted in the scratch
// page. Their 128-bit operands are 16-byte aligned there, which these
// instructions require and the harness's `X87_SRC_B` slot provides.
// ---------------------------------------------------------------------------

#[test]
fn sse3_horizontal_and_addsub() {
    let cases = vec![
        Case::float("haddps", 32, asm(|a| a.haddps(xmm0, xmm1))).pairs_lanes(),
        Case::float("haddpd", 64, asm(|a| a.haddpd(xmm0, xmm1))).pairs_lanes(),
        Case::float("hsubps", 32, asm(|a| a.hsubps(xmm0, xmm1))).pairs_lanes(),
        Case::float("hsubpd", 64, asm(|a| a.hsubpd(xmm0, xmm1))).pairs_lanes(),
        Case::float("addsubps", 32, asm(|a| a.addsubps(xmm0, xmm1))),
        Case::float("addsubpd", 64, asm(|a| a.addsubpd(xmm0, xmm1))),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

#[test]
fn sse3_horizontal_and_addsub_from_memory() {
    let cases = vec![
        Case::float(
            "haddps xmm, m128",
            32,
            asm(|a| a.haddps(xmm0, xmmword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory()
        .pairs_lanes(),
        Case::float(
            "haddpd xmm, m128",
            64,
            asm(|a| a.haddpd(xmm0, xmmword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory()
        .pairs_lanes(),
        Case::float(
            "hsubps xmm, m128",
            32,
            asm(|a| a.hsubps(xmm0, xmmword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory()
        .pairs_lanes(),
        Case::float(
            "hsubpd xmm, m128",
            64,
            asm(|a| a.hsubpd(xmm0, xmmword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory()
        .pairs_lanes(),
        Case::float(
            "addsubps xmm, m128",
            32,
            asm(|a| a.addsubps(xmm0, xmmword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory(),
        Case::float(
            "addsubpd xmm, m128",
            64,
            asm(|a| a.addsubpd(xmm0, xmmword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory(),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// SSE3, the duplicating half: MOVSLDUP, MOVSHDUP, MOVDDUP.
//
// `MOVSLDUP` takes the **even** element of each doubleword pair and `MOVSHDUP`
// the **odd** one; `MOVDDUP` broadcasts the low quadword into both halves. The
// two `S*DUP` mnemonics differ by one letter, and on a source whose lanes come
// in equal pairs they are the same instruction — which is exactly the draw the
// `pairs_lanes` declaration rules out having been the only kind. `MOVDDUP`
// carries it for the same reason in the other direction: a broadcast of the
// *high* quadword is only distinguishable when the two halves differ.
//
// `MOVDDUP`'s result is architecturally two identical quadwords, so it declares
// `LaneShape::Uniform` — and that declaration is checked in both directions, so
// an implementation that left the halves different would fail it rather than
// slip past a weakened check.
//
// The memory forms differ from each other in width, which is the thing about
// them that can be wrong: `MOVSLDUP`/`MOVSHDUP` read sixteen bytes and
// `MOVDDUP` reads **eight**. A `MOVDDUP` implemented as a 128-bit load would
// agree with the hardware on every draw here — the extra eight bytes are
// discarded — but it would fault differently at a page edge, which is why the
// width is stated in the source and read out of `sse_source_64` rather than
// masked off a wider load.
// ---------------------------------------------------------------------------

#[test]
fn sse3_duplicating_moves() {
    let cases = vec![
        Case::float("movsldup", 32, asm(|a| a.movsldup(xmm0, xmm1))).pairs_lanes(),
        Case::float("movshdup", 32, asm(|a| a.movshdup(xmm0, xmm1))).pairs_lanes(),
        Case::float("movddup", 64, asm(|a| a.movddup(xmm0, xmm1)))
            .shaped(LaneShape::Uniform)
            .pairs_lanes(),
        Case::float(
            "movsldup xmm, m128",
            32,
            asm(|a| a.movsldup(xmm0, xmmword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory()
        .pairs_lanes(),
        Case::float(
            "movshdup xmm, m128",
            32,
            asm(|a| a.movshdup(xmm0, xmmword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory()
        .pairs_lanes(),
        Case::float(
            "movddup xmm, m64",
            64,
            asm(|a| a.movddup(xmm0, qword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory()
        .shaped(LaneShape::Uniform)
        .pairs_lanes(),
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
// The stickiness itself. `MXCSR[5:0]` is set and never cleared until something
// writes MXCSR, and every other case in this file runs exactly one
// flag-raising instruction and therefore cannot tell "OR into" from "assign".
//
// That gap was found by injecting the difference: changing `raise_mxcsr` from
// `|=` to an assignment left the entire 506-test suite green. These two cases
// are what closes it, and each takes the rule from a different direction.
// ---------------------------------------------------------------------------

/// Two arithmetic instructions under one MXCSR, and one instruction after a
/// MXCSR loaded with exception flags already in it.
///
/// The first case works because the two divisions raise *different* flags on
/// most draws — a divide by zero here, an inexact quotient there — so the
/// union and the second instruction's own answer differ, which is exactly the
/// difference between accumulating and assigning. Independent operands are what
/// make that likely rather than lucky: `gen_state` relates XMM1 to XMM0 but
/// draws XMM2 and XMM3 on their own.
///
/// The second case is the same rule stated backwards. `0x1FB5` is a legal MXCSR
/// image whose low six bits are `IE|ZE|UE|PE` and whose mode bits are the
/// default ones `compare` requires back — the same image `final_forms.rs` uses
/// for its `LDMXCSR` round trip — so the `ADDSD` after it must leave four flags
/// it did not raise exactly where they were. An engine that assigned rather
/// than OR-ed would wipe them, and an engine that raised nothing at all would
/// pass this case and fail the one above.
#[test]
fn the_exception_flags_are_sticky() {
    let cases = vec![
        Case::float(
            "divsd then addsd",
            64,
            asm(|a| {
                a.divsd(xmm0, xmm1)?;
                a.addsd(xmm2, xmm3)
            }),
        ),
        Case::float(
            "addsd after a seeded mxcsr",
            64,
            asm(|a| {
                a.mov(dword_ptr(rsp + X87_DST), SEEDED_MXCSR)?;
                a.ldmxcsr(dword_ptr(rsp + X87_DST))?;
                a.addsd(xmm0, xmm1)
            }),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// A legal MXCSR image with four of the six sticky flags already set:
/// `IE|ZE|UE|PE` in the low six bits, every exception still masked, and the
/// rounding-control, `FTZ` and `DAZ` fields at the values the harness installs,
/// so `compare`'s `MXCSR_MODE` check still passes.
const SEEDED_MXCSR: i32 = 0x1FB5;

/// `MOVSS` and `MOVSD`, the legacy SSE scalar moves, whose **register-to-
/// register form merges and whose load form zeroes** — the same split
/// `VMOVSS`/`VMOVSD` have, one prefix away.
///
/// `MOVSD xmm1, xmm2` is `DEST[63:0] := SRC[63:0]` with `DEST[127:64]`
/// *unmodified*; `MOVSD xmm1, m64` is the same low move with
/// `DEST[127:64] := 0`. An implementation that used the load's rule for both is
/// right about lane 0 and wrong about the other half, and nothing in this suite
/// asked before this wave: neither mnemonic had a case at all, in either form,
/// which is why the register forms are the first two below.
///
/// The load's result is `[value, 0]`, so its lanes still differ and it stays
/// `LaneShape::Free`. The store direction writes memory and no register, so it
/// goes through `Case::float_to_memory` and is checked by the scratch-page
/// comparison.
#[test]
fn scalar_moves() {
    let cases = vec![
        Case::float("movss xmm, xmm", 32, asm(|a| a.movss(xmm0, xmm1))),
        Case::float("movsd xmm, xmm", 64, asm(|a| a.movsd_2(xmm0, xmm1))),
        Case::float(
            "movss xmm, m32",
            32,
            asm(|a| a.movss(xmm0, dword_ptr(rsp + X87_SRC_A))),
        )
        .from_memory(),
        Case::float(
            "movsd xmm, m64",
            64,
            asm(|a| a.movsd_2(xmm0, qword_ptr(rsp + X87_SRC_A))),
        )
        .from_memory(),
        Case::float_to_memory(
            "movss m32, xmm",
            32,
            asm(|a| a.movss(dword_ptr(rsp + X87_DST), xmm0)),
        ),
        Case::float_to_memory(
            "movsd m64, xmm",
            64,
            asm(|a| a.movsd_2(qword_ptr(rsp + X87_DST), xmm0)),
        ),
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
//
// All four are compared over the full arithmetic flag set, which is the half of
// this a hand-written test tends to miss: the SDM has these *clear* OF, SF and
// AF rather than preserve them, so an implementation that writes only ZF, PF and
// CF leaves whatever the last arithmetic instruction put in the other three, and
// the next JS or JO reads it.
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

/// A 128-bit **VEX**-encoded floating-point case, `.wide()`.
///
/// Wide, and run through `avx::run`, for the reason `upper_half.rs` gives: a
/// VEX.128 write zeroes bits 255:128 of its destination, and a case that is not
/// `.wide()` seeds that half with zero on both sides and never reads remu64's
/// back — so it cannot tell the zeroing from the legacy preserve, which is the
/// one-identifier difference that was already wrong across ~135 call sites once.
/// These twenty-two rows were the last VEX.128 cases in the suite that compared
/// only the low half.
///
/// `avx::run` rather than a bare `Harness`, because `.wide()`'s state transfer
/// is a `VMOVUPS` on YMM and needs AVX. That gate is a second thing these rows
/// were missing: a VEX encoding on a pre-AVX host raises #UD, and before this
/// they would have run it rather than skipping.
fn vex128(name: impl Into<String>, lanes: u32, insn: Vec<u8>) -> Case {
    Case::float(name, lanes, insn).wide()
}

#[test]
fn vex128_arithmetic() {
    let cases = vec![
        vex128("vaddps", 32, asm(|a| a.vaddps(xmm0, xmm0, xmm1))),
        vex128("vsubps", 32, asm(|a| a.vsubps(xmm0, xmm0, xmm1))),
        vex128("vmulps", 32, asm(|a| a.vmulps(xmm0, xmm0, xmm1))),
        vex128("vdivps", 32, asm(|a| a.vdivps(xmm0, xmm0, xmm1))),
        vex128("vaddpd", 64, asm(|a| a.vaddpd(xmm0, xmm0, xmm1))),
        vex128("vsubpd", 64, asm(|a| a.vsubpd(xmm0, xmm0, xmm1))),
        vex128("vmulpd", 64, asm(|a| a.vmulpd(xmm0, xmm0, xmm1))),
        vex128("vdivpd", 64, asm(|a| a.vdivpd(xmm0, xmm0, xmm1))),
    ];
    crate::avx::run(cases);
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
        vex128("vmaxps", 32, asm(|a| a.vmaxps(xmm0, xmm0, xmm1))),
        vex128("vminps", 32, asm(|a| a.vminps(xmm0, xmm0, xmm1))),
        vex128("vmaxpd", 64, asm(|a| a.vmaxpd(xmm0, xmm0, xmm1))),
        vex128("vminpd", 64, asm(|a| a.vminpd(xmm0, xmm0, xmm1))),
    ];
    crate::avx::run(cases);
}

#[test]
fn vex128_sqrt_logic_and_compare() {
    let mut cases = vec![
        vex128("vsqrtps", 32, asm(|a| a.vsqrtps(xmm0, xmm1))),
        vex128("vsqrtpd", 64, asm(|a| a.vsqrtpd(xmm0, xmm1))),
        vex128("vandps", 32, asm(|a| a.vandps(xmm0, xmm0, xmm1))),
        vex128("vorps", 32, asm(|a| a.vorps(xmm0, xmm0, xmm1))),
        vex128("vxorps", 32, asm(|a| a.vxorps(xmm0, xmm0, xmm1))),
        vex128("vandpd", 64, asm(|a| a.vandpd(xmm0, xmm0, xmm1))),
        vex128("vorpd", 64, asm(|a| a.vorpd(xmm0, xmm0, xmm1))),
        vex128("vxorpd", 64, asm(|a| a.vxorpd(xmm0, xmm0, xmm1))),
        vex128(
            "vshufps 0x1b",
            32,
            asm(|a| a.vshufps(xmm0, xmm0, xmm1, 0x1Bu32)),
        ),
        vex128(
            "vshufpd 0x01",
            64,
            asm(|a| a.vshufpd(xmm0, xmm0, xmm1, 0x01u32)),
        ),
    ];
    cases.extend(predicate_cases("vcmpps", |name, imm| {
        vex128(
            format!("vcmpps {name}"),
            32,
            asm(|a| a.vcmpps(xmm0, xmm0, xmm1, imm)),
        )
    }));
    cases.extend(predicate_cases("vcmppd", |name, imm| {
        vex128(
            format!("vcmppd {name}"),
            64,
            asm(|a| a.vcmppd(xmm0, xmm0, xmm1, imm)),
        )
    }));
    crate::avx::run(cases);
}

#[test]
fn scalar_compare_to_flags() {
    let cases = vec![
        Case::float_to_gpr("comiss", 32, asm(|a| a.comiss(xmm0, xmm1))),
        Case::float_to_gpr("ucomiss", 32, asm(|a| a.ucomiss(xmm0, xmm1))),
        Case::float_to_gpr("comisd", 64, asm(|a| a.comisd(xmm0, xmm1))),
        Case::float_to_gpr("ucomisd", 64, asm(|a| a.ucomisd(xmm0, xmm1))),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// `MOVMSKPS`/`MOVMSKPD` — the sign bit of every lane, gathered into a GPR.
///
/// These appear in essentially every vectorised loop, because they are how
/// branchy code asks whether any lane matched, and they are the only
/// instructions in this file whose destination is a general-purpose register.
/// That is where the bug lives: in 64-bit mode a write to a 32-bit register
/// zero-extends into the whole 64, and the mask is at most four bits wide, so an
/// implementation that merged the mask into the low half would leave the drawn
/// noise sitting above it. The harness compares the entire register, so the r32
/// forms below are the check on that, and the r64 forms are the check that the
/// wide encoding writes the same small number rather than sign-extending it.
///
/// The float generator earns its keep here for one reason, and it is not the
/// arithmetic: it draws both zeros, so `-0.0` — whose sign bit is set while its
/// value is zero — reaches the mask. An implementation that asked whether a lane
/// was negative rather than reading its top bit is wrong on exactly that input.
#[test]
fn sign_bit_masks_to_gpr() {
    let cases = vec![
        Case::float_to_gpr("movmskps r32", 32, asm(|a| a.movmskps(eax, xmm1))),
        Case::float_to_gpr("movmskpd r32", 64, asm(|a| a.movmskpd(eax, xmm1))),
        Case::float_to_gpr("movmskps r64", 32, asm(|a| a.movmskps(rax, xmm1))),
        Case::float_to_gpr("movmskpd r64", 64, asm(|a| a.movmskpd(rax, xmm1))),
        // PMOVMSKB is the integer member of the same family and shares the
        // implementation, so it is gated here rather than left to the
        // hand-written test that masks the result to 16 bits and therefore
        // cannot see the zero-extension at all. Integer lanes: it reads the top
        // bit of a byte, which is nothing to do with IEEE-754.
        Case::float_to_gpr("pmovmskb r32", 8, asm(|a| a.pmovmskb(eax, xmm1))).integer_sources(),
        Case::float_to_gpr("pmovmskb r64", 8, asm(|a| a.pmovmskb(rax, xmm1))).integer_sources(),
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
    let cases = predicate_cases("cmpsd", |name, imm| {
        Case::float(
            format!("cmpsd {name}"),
            64,
            asm(|a| a.cmpsd_3(xmm0, xmm1, imm)),
        )
    });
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

/// The narrowing and int-to-float conversions under each of MXCSR's three
/// *directed* rounding modes, and the exact conversions under the same three
/// for the opposite reason.
///
/// These belong in the same company as the square roots, and for the same
/// reason `Case::rounding` sets out: remu64 does not get the directed answer
/// from the host's mode — `narrow_f64_to_f32` and `round_i64_to_f32`/`f64`
/// take the round-to-nearest result Rust's `as` cast gives, establish which of
/// the destination format's two neighbours the exact value lies between, and
/// *choose*. That choice is the whole of the code, and round-to-nearest
/// exercises none of it: at RC = 00 all three functions return on their first
/// branch. Without the twelve rounding cases below, everything after that
/// branch — the two-neighbour bracket, the overflow edge where the nearest
/// answer is an infinity but a directed one must be the finite `f32::MAX`, and
/// the sign asymmetry that separates round-toward-zero from round-toward-`-inf`
/// — would be gated by nothing but its author's reading of the SDM.
///
/// **Round-toward-zero is not redundant with round-down here**, which is what
/// makes this roster different from the square roots'. A square root is never
/// negative, so the two modes coincide for it; these conversions take negative
/// inputs freely, and toward-zero is round-*up* for every one of them. A
/// bracket that implemented `Zero` as `Down` — the obvious shortcut, and the
/// one that passes every non-negative test — is wrong on exactly half the
/// draws, and only the negative half of the generator's output can say so.
///
/// The exact conversions run under the same modes to make the other half of
/// the claim: `CVTPS2PD`, `CVTSS2SD` and `CVTDQ2PD` widen, and 32-bit
/// `CVTSI2SD` converts 32 significant bits into 53, so none of them can round
/// and all four modes must agree. A case that only ever ran at RC = 00 could
/// not tell "cannot round" from "happens to agree with round-to-nearest", and
/// consulting MXCSR where the architecture does not is a bug in the same family
/// as ignoring it where the architecture does.
#[test]
fn conversions_under_directed_rounding() {
    let mut cases = Vec::new();
    for (name, rc) in [("down", 1u32), ("up", 2), ("zero", 3)] {
        // Narrowing double to single: the only float-to-float direction that
        // can round at all.
        cases.push(
            Case::float(
                format!("cvtpd2ps rc={name}"),
                64,
                asm(|a| a.cvtpd2ps(xmm0, xmm1)),
            )
            .rounding(rc),
        );
        cases.push(
            Case::float(
                format!("cvtsd2ss rc={name}"),
                64,
                asm(|a| a.cvtsd2ss(xmm0, xmm1)),
            )
            .rounding(rc),
        );
        // Integer to float, where the source has more significant bits than the
        // destination's significand: every i32 above 2^24 for the single forms,
        // every i64 above 2^53 for the double one.
        cases.push(
            Case::float(
                format!("cvtdq2ps rc={name}"),
                32,
                asm(|a| a.cvtdq2ps(xmm0, xmm1)),
            )
            .integer_sources()
            .rounding(rc),
        );
        cases.push(
            Case::float(
                format!("cvtsi2ss r64 rc={name}"),
                32,
                asm(|a| a.cvtsi2ss(xmm0, rax)),
            )
            .integer_sources()
            .rounding(rc),
        );
        cases.push(
            Case::float(
                format!("cvtsi2ss r32 rc={name}"),
                32,
                asm(|a| a.cvtsi2ss(xmm0, eax)),
            )
            .integer_sources()
            .rounding(rc),
        );
        cases.push(
            Case::float(
                format!("cvtsi2sd r64 rc={name}"),
                64,
                asm(|a| a.cvtsi2sd(xmm0, rax)),
            )
            .integer_sources()
            .rounding(rc),
        );
        // The exact ones: the mode must change nothing.
        cases.push(
            Case::float(
                format!("cvtsi2sd r32 rc={name}"),
                64,
                asm(|a| a.cvtsi2sd(xmm0, eax)),
            )
            .integer_sources()
            .rounding(rc),
        );
        cases.push(
            Case::float(
                format!("cvtps2pd rc={name}"),
                32,
                asm(|a| a.cvtps2pd(xmm0, xmm1)),
            )
            .rounding(rc),
        );
        cases.push(
            Case::float(
                format!("cvtss2sd rc={name}"),
                32,
                asm(|a| a.cvtss2sd(xmm0, xmm1)),
            )
            .rounding(rc),
        );
        cases.push(
            Case::float(
                format!("cvtdq2pd rc={name}"),
                32,
                asm(|a| a.cvtdq2pd(xmm0, xmm1)),
            )
            .integer_sources()
            .rounding(rc),
        );
    }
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
///
/// **The high half of the loop is `imm8[3]`, and it is not decoration.** That
/// bit suppresses the precision exception and changes nothing else — not the
/// result, not the mode, not a single bit of the destination — so for as long
/// as this suite compared only registers it was unreachable, and the roster
/// stopped at `imm8 = 3`. Task 104 started comparing `MXCSR[5:0]`, and an
/// injected `round_flags` that ignored the suppress bit entirely passed all 507
/// tests: nothing ran a `ROUND` with it set. It is the same shape as task 102's
/// third injection, and the same lesson — a flag is only compared where a case
/// reaches it.
#[test]
fn packed_sse41_round() {
    let mut cases = Vec::new();
    for imm in (0..4u32).chain(8..12u32) {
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

/// The packed-double conversions, both directions.
///
/// `CVTPD2DQ` and `CVTTPD2DQ` narrow **two** doubles into two doublewords in
/// the destination's low half and **zero the high half** — a rule with no
/// packed-single analogue, and the one an implementation forgets, because
/// leaving the destination's own bits there produces a plausible value in the
/// lanes anyone looks at. `CVTDQ2PD` is the way back, and reads only the low 64
/// bits of its source; an implementation that converted all four doublewords is
/// right in lane 0 and wrong above it.
///
/// The pair differ in exactly one thing and this roster is built around it:
/// `CVTPD2DQ` rounds under MXCSR.RC and `CVTTPD2DQ` ignores MXCSR entirely. So
/// `CVTPD2DQ` runs under all four modes — `Case::rounding` is honest for it for
/// the same reason it is for the square roots, since the rounding here is a
/// choice `float_to_int` makes arithmetically rather than one the host's mode
/// makes for it — and `CVTTPD2DQ` runs under two *directed* modes as well,
/// where its whole claim is that the mode changed nothing.
///
/// The out-of-range answer is the other half of this. Every draw that produces
/// a NaN, an infinity or a double past `i32`'s range must come back as the
/// integer indefinite `0x80000000`, which is not what a Rust `as` cast gives —
/// it saturates — and the float generator supplies all three classes by
/// construction.
#[test]
fn conversions_packed_double_and_integer() {
    let mut cases = vec![
        Case::float("cvtpd2dq", 64, asm(|a| a.cvtpd2dq(xmm0, xmm1))),
        Case::float("cvttpd2dq", 64, asm(|a| a.cvttpd2dq(xmm0, xmm1))),
        Case::float("cvtdq2pd", 32, asm(|a| a.cvtdq2pd(xmm0, xmm1))).integer_sources(),
        // The memory forms, which reach the destination through a different
        // operand reader — 128 bits for the narrowing pair, 64 for CVTDQ2PD,
        // whose source is a quadword and not a full register.
        Case::float(
            "cvtpd2dq xmm, m128",
            64,
            asm(|a| a.cvtpd2dq(xmm0, xmmword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory(),
        Case::float(
            "cvtdq2pd xmm, m64",
            32,
            asm(|a| a.cvtdq2pd(xmm0, qword_ptr(rsp + X87_SRC_B))),
        )
        .integer_sources()
        .from_memory(),
    ];
    for (name, rc) in [("down", 1u32), ("up", 2), ("zero", 3)] {
        cases.push(
            Case::float(
                format!("cvtpd2dq rc={name}"),
                64,
                asm(|a| a.cvtpd2dq(xmm0, xmm1)),
            )
            .rounding(rc),
        );
    }
    // CVTTPD2DQ under a directed mode: the answer must be the same one
    // round-to-nearest gave, because the truncating conversions do not read
    // MXCSR.RC at all. Both directions, since honouring RC by mistake shows up
    // as a ceiling under `up` and a floor under `down` and a case that ran only
    // one of them would miss half of that.
    for (name, rc) in [("down", 1u32), ("up", 2)] {
        cases.push(
            Case::float(
                format!("cvttpd2dq rc={name}"),
                64,
                asm(|a| a.cvttpd2dq(xmm0, xmm1)),
            )
            .rounding(rc),
        );
    }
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

/// Compare result bits and sticky flags with the host instruction, with RC set
/// only for the reference execution. The emulated control comes from guest state.
#[test]
fn additions_and_subtractions_under_directed_rounding() {
    let mut cases = Vec::new();
    for (rc_name, rc) in [("down", 1), ("up", 2), ("zero", 3)] {
        for (name, lanes, bytes) in [
            ("addss", 32, asm(|a| a.addss(xmm0, xmm1))),
            ("subsd", 64, asm(|a| a.subsd(xmm0, xmm1))),
            ("addpd", 64, asm(|a| a.addpd(xmm0, xmm1))),
            ("hsubps", 32, asm(|a| a.hsubps(xmm0, xmm1))),
            ("addsubpd", 64, asm(|a| a.addsubpd(xmm0, xmm1))),
        ] {
            cases.push(Case::float(format!("{name} rc={rc_name}"), lanes, bytes).rounding(rc));
        }
    }
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

#[test]
fn vex_additions_and_subtractions_under_directed_rounding() {
    let mut cases = Vec::new();
    for (rc_name, rc) in [("down", 1), ("up", 2), ("zero", 3)] {
        for (name, lanes, bytes) in [
            ("vsubss", 32, asm(|a| a.vsubss(xmm0, xmm1, xmm2))),
            ("vaddsd", 64, asm(|a| a.vaddsd(xmm0, xmm1, xmm2))),
            ("vaddps", 32, asm(|a| a.vaddps(ymm0, ymm1, ymm2))),
            ("vhaddpd", 64, asm(|a| a.vhaddpd(ymm0, ymm1, ymm2))),
            ("vaddsubps", 32, asm(|a| a.vaddsubps(ymm0, ymm1, ymm2))),
        ] {
            cases.push(
                Case::float(format!("{name} rc={rc_name}"), lanes, bytes)
                    .wide()
                    .rounding(rc),
            );
        }
    }
    crate::avx::run(cases);
}

#[test]
fn products_under_directed_rounding() {
    let mut cases = Vec::new();
    for (name, rc) in [("down", 1), ("up", 2), ("zero", 3)] {
        for (label, lanes, bytes) in [
            ("mulss", 32, asm(|a| a.mulss(xmm0, xmm1))),
            ("mulsd", 64, asm(|a| a.mulsd(xmm0, xmm1))),
            ("mulps", 32, asm(|a| a.mulps(xmm0, xmm1))),
            ("mulpd", 64, asm(|a| a.mulpd(xmm0, xmm1))),
        ] {
            cases.push(Case::float(format!("{label} rc={name}"), lanes, bytes).rounding(rc));
        }
        // Random FP patterns almost never land just below MIN_NORMAL. Two
        // products can round to the same output yet have different UE bits.
        // Keep the draw's sign and lowest significand bit, so both the
        // operands and the result vary while staying on that boundary.
        for rhs in [0x3fef_ffff_ffff_ffffu64, 0x3fef_ffff_ffff_fffe] {
            let bytes = asm(|a| {
                a.mov(rax, 0x8000_0000_0000_0001u64)?;
                a.movq(xmm1, rax)?;
                a.andpd(xmm0, xmm1)?;
                a.mov(rax, 0x0010_0000_0000_0000u64)?;
                a.movq(xmm1, rax)?;
                a.orpd(xmm0, xmm1)?;
                a.mov(rax, rhs)?;
                a.movq(xmm1, rax)?;
                a.mulsd(xmm0, xmm1)
            });
            cases.push(
                Case::float(format!("mulsd min-normal rhs={rhs:x} rc={name}"), 64, bytes)
                    .rounding(rc),
            );
        }
    }
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

#[test]
fn vex_products_under_directed_rounding() {
    let mut cases = Vec::new();
    for (name, rc) in [("down", 1), ("up", 2), ("zero", 3)] {
        for (label, lanes, bytes) in [
            ("vmulss", 32, asm(|a| a.vmulss(xmm0, xmm1, xmm2))),
            ("vmulsd", 64, asm(|a| a.vmulsd(xmm0, xmm1, xmm2))),
            ("vmulps", 32, asm(|a| a.vmulps(ymm0, ymm1, ymm2))),
            ("vmulpd", 64, asm(|a| a.vmulpd(ymm0, ymm1, ymm2))),
        ] {
            cases.push(
                Case::float(format!("{label} rc={name}"), lanes, bytes)
                    .wide()
                    .rounding(rc),
            );
        }
    }
    crate::avx::run(cases);
}

#[test]
fn quotients_under_directed_rounding() {
    let mut cases = Vec::new();
    for (name, rc) in [("down", 1), ("up", 2), ("zero", 3)] {
        for (label, lanes, bytes) in [
            ("divss", 32, asm(|a| a.divss(xmm0, xmm1))),
            ("divsd", 64, asm(|a| a.divsd(xmm0, xmm1))),
            ("divps", 32, asm(|a| a.divps(xmm0, xmm1))),
            ("divpd", 64, asm(|a| a.divpd(xmm0, xmm1))),
        ] {
            cases.push(Case::float(format!("{label} rc={name}"), lanes, bytes).rounding(rc));
        }
        // Keep a random sign and two fraction bits around twice MIN_NORMAL.
        // Enforce divisors 2 (exact and half-subnormal steps) and 3 (sticky remainder).
        for divisor in [0x4000_0000_0000_0000u64, 0x4008_0000_0000_0000] {
            let bytes = asm(|a| {
                a.mov(rax, 0x8000_0000_0000_0003u64)?;
                a.movq(xmm1, rax)?;
                a.andpd(xmm0, xmm1)?;
                a.mov(rax, 0x001f_ffff_ffff_fffcu64)?;
                a.movq(xmm1, rax)?;
                a.orpd(xmm0, xmm1)?;
                a.mov(rax, divisor)?;
                a.movq(xmm1, rax)?;
                a.divsd(xmm0, xmm1)
            });
            cases.push(
                Case::float(format!("divsd tiny rhs={divisor:x} rc={name}"), 64, bytes)
                    .rounding(rc),
            );
        }
    }
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

#[test]
fn vex_quotients_under_directed_rounding() {
    let mut cases = Vec::new();
    for (name, rc) in [("down", 1), ("up", 2), ("zero", 3)] {
        for (label, lanes, bytes) in [
            ("vdivss", 32, asm(|a| a.vdivss(xmm0, xmm1, xmm2))),
            ("vdivsd", 64, asm(|a| a.vdivsd(xmm0, xmm1, xmm2))),
            ("vdivps", 32, asm(|a| a.vdivps(ymm0, ymm1, ymm2))),
            ("vdivpd", 64, asm(|a| a.vdivpd(ymm0, ymm1, ymm2))),
        ] {
            cases.push(
                Case::float(format!("{label} rc={name}"), lanes, bytes)
                    .wide()
                    .rounding(rc),
            );
        }
    }
    crate::avx::run(cases);
}

// Concentrate the hardware draws where the exponent after rounding can
// differ between modes. Keep each input lane's sign and lowest bit random;
// one lane is at/just above f32::MAX and the other just below MIN_POSITIVE.
fn narrowing_boundary_cases(vex: bool) -> Vec<Case> {
    let mut cases = Vec::new();
    let max = f64::from(f32::MAX).to_bits();
    let small = f64::from(f32::MIN_POSITIVE).to_bits() - 2;
    for (rc_name, rc) in [("nearest", 0), ("down", 1), ("up", 2), ("zero", 3)] {
        for (boundary, lo, hi) in [("max", max, small), ("min", small, max)] {
            for packed in [false, true] {
                let bytes = asm(|a| {
                    a.mov(rax, 0x8000_0000_0000_0001u64)?;
                    a.movq(xmm2, rax)?;
                    a.punpcklqdq(xmm2, xmm2)?;
                    a.andpd(xmm1, xmm2)?;
                    a.mov(rax, lo)?;
                    a.movq(xmm2, rax)?;
                    a.mov(rax, hi)?;
                    a.movq(xmm3, rax)?;
                    a.punpcklqdq(xmm2, xmm3)?;
                    a.orpd(xmm1, xmm2)?;
                    match (vex, packed) {
                        (false, false) => a.cvtsd2ss(xmm0, xmm1),
                        (false, true) => a.cvtpd2ps(xmm0, xmm1),
                        (true, false) => a.vcvtsd2ss(xmm0, xmm0, xmm1),
                        (true, true) => a.vcvtpd2ps(xmm0, ymm1),
                    }
                });
                let label = format!(
                    "{}{} {boundary} rc={rc_name}",
                    if vex { "v" } else { "" },
                    if packed { "cvtpd2ps" } else { "cvtsd2ss" }
                );
                let case = Case::float(label, 64, bytes).rounding(rc);
                cases.push(if vex { case.wide() } else { case });
            }
        }
    }
    cases
}

#[test]
fn narrowing_value_and_flags_at_the_range_boundaries() {
    let mut h = Harness::new();
    h.run_all(narrowing_boundary_cases(false));
    h.finish();
}

#[test]
fn vex_narrowing_value_and_flags_at_the_range_boundaries() {
    crate::avx::run(narrowing_boundary_cases(true));
}

// Pin the discontinuities instead of waiting for the random float generator
// to hit a neighbour of a perfect square or the last subnormal. The reference
// executes exactly the bytes given to the emulator and captures all MXCSR bits.
fn compare_unary_boundaries(
    bytes: &[u8],
    width: u32,
    wide: bool,
    extra: &[u64],
    ftz: bool,
) -> usize {
    use crate::oracle::{NativeOracle, STACK_HI, STACK_LO};
    use crate::state::{RAX_INDEX, RSP_INDEX, X86State};

    let (normal, four, max, snan) = if width == 32 {
        (0x0080_0000u64, 0x4080_0000, 0x7f7f_ffff, 0x7f80_0042)
    } else {
        (
            0x0010_0000_0000_0000,
            0x4010_0000_0000_0000,
            0x7fef_ffff_ffff_ffff,
            0x7ff0_0000_0000_0042,
        )
    };
    let sign = 1 << (width - 1);
    let mut oracle = NativeOracle::new();
    oracle.compile(bytes, wide).unwrap();
    let stack = vec![0; STACK_HI - STACK_LO];
    let mut input = X86State::zeroed();
    input.gpr[RSP_INDEX] = oracle.stack_pointer();
    input.gpr[RAX_INDEX] = 0xfedc_ba98_7654_3210; // observe zero-extension of r32 writes
    input.xmm[0] = 0x0123_4567_89ab_cdef_1020_3040_5060_7080;
    input.ymm_hi[0] = !input.xmm[0];
    input.xmm[1] = !input.xmm[0]; // distinct merge source for VEX scalar
    // Each uniform row isolates the flags of one operand. The mixed row
    // distinguishes packed flag accumulation from scalar low-lane execution.
    let pack = |lanes: [u64; 4]| {
        (0..128 / width).fold(0u128, |v, i| {
            v | (u128::from(lanes[i as usize]) << (i * width))
        })
    };
    const DAZ: u32 = 1 << 6;
    let has_daz = crate::mxcsr_mask::host_mxcsr_mask() & DAZ != 0;
    assert!(
        has_daz || std::env::var("REMU64_REQUIRE_AVX").as_deref() != Ok("1"),
        "strict unary FP oracle requires host DAZ"
    );
    const FTZ: u32 = 1 << 15;
    let controls: &[u32] = match (has_daz, ftz) {
        (true, false) => &[0, 4, DAZ, DAZ | 4],
        (false, false) => &[0, 4],
        (true, true) => &[FTZ, FTZ | 0x34, FTZ | DAZ, FTZ | DAZ | 0x34],
        (false, true) => &[FTZ, FTZ | 0x34],
    };
    let mut comparisons = 0;
    let uniform = [
        0,
        sign,
        1,
        2,
        3,
        normal - 1,
        normal,
        normal + 1,
        four - 1,
        four,
        four + 1,
        max,
        max + 1,
        sign | 1,
        sign | (normal - 1),
        sign | normal,
        snan,
        snan | (normal >> 1), // quiet NaN
        sign | (max + 1),     // negative infinity
    ];
    for (lo, hi) in uniform
        .into_iter()
        .chain(extra.iter().copied())
        .map(|v| ([v; 4], [v; 4]))
        .chain([([four, snan, 1, sign | 1], [3, normal - 1, max, sign])])
    {
        input.xmm[2] = pack(lo);
        input.ymm_hi[2] = pack(hi);
        for rc in 0..4 {
            for &control in controls {
                input.mxcsr = 0x1f80 | (rc << 13) | control;
                let (hw, _) = oracle.run(&input, &stack);
                assert!(oracle.last_fault().is_none());
                let (cpu, _, end) =
                    crate::remu::run(bytes, &input, oracle.data_base(), &stack, wide).unwrap();
                assert_eq!(end, crate::remu::CODE_BASE + bytes.len() as u64);
                assert_eq!(
                    (
                        cpu.gpr[RAX_INDEX],
                        cpu.xmm[0],
                        wide.then_some(cpu.ymm_hi[0]),
                        cpu.mxcsr
                    ),
                    (
                        hw.gpr[RAX_INDEX],
                        hw.xmm[0],
                        wide.then_some(hw.ymm_hi[0]),
                        hw.mxcsr
                    ),
                    "unary {bytes:02x?} bits={width} lo={lo:x?} hi={hi:x?} mxcsr={:x}",
                    input.mxcsr
                );
                comparisons += 1;
            }
        }
    }
    assert_eq!(
        comparisons,
        (uniform.len() + extra.len() + 1) * 4 * controls.len()
    );
    println!("unary {bytes:02x?}: {comparisons} hardware comparisons");
    comparisons
}

#[test]
fn sqrt_boundary_sse_against_hardware() {
    for (width, bytes) in [
        (32, asm(|a| a.sqrtss(xmm0, xmm2))),
        (64, asm(|a| a.sqrtsd(xmm0, xmm2))),
        (32, asm(|a| a.sqrtps(xmm0, xmm2))),
        (64, asm(|a| a.sqrtpd(xmm0, xmm2))),
    ] {
        compare_unary_boundaries(&bytes, width, false, &[], false);
    }
}

#[test]
fn sqrt_boundary_vex_against_hardware() {
    if !crate::avx::host_has_avx() {
        return;
    }
    for (width, bytes) in [
        (32, asm(|a| a.vsqrtss(xmm0, xmm1, xmm2))),
        (64, asm(|a| a.vsqrtsd(xmm0, xmm1, xmm2))),
        (32, asm(|a| a.vsqrtps(xmm0, xmm2))),
        (64, asm(|a| a.vsqrtpd(xmm0, xmm2))),
        (32, asm(|a| a.vsqrtps(ymm0, ymm2))),
        (64, asm(|a| a.vsqrtpd(ymm0, ymm2))),
    ] {
        compare_unary_boundaries(&bytes, width, true, &[], false);
    }
}

#[test]
fn float_width_daz_against_hardware() {
    compare_float_width(false);
}

#[test]
fn float_width_masked_ftz_against_hardware() {
    let has_ftz = crate::mxcsr_mask::host_mxcsr_mask() & (1 << 15) != 0;
    if has_ftz {
        compare_float_width(true);
    } else {
        assert_ne!(
            std::env::var("REMU64_REQUIRE_AVX").as_deref(),
            Ok("1"),
            "strict width oracle requires FTZ"
        );
    }
}

fn compare_float_width(ftz: bool) {
    let avx = crate::avx::host_has_avx();
    let mut forms = vec![
        (32, asm(|a| a.cvtss2sd(xmm0, xmm2))),
        (32, asm(|a| a.cvtps2pd(xmm0, xmm2))),
        (64, asm(|a| a.cvtsd2ss(xmm0, xmm2))),
        (64, asm(|a| a.cvtpd2ps(xmm0, xmm2))),
    ];
    if avx {
        forms.extend([
            (32, asm(|a| a.vcvtss2sd(xmm0, xmm1, xmm2))),
            (32, asm(|a| a.vcvtps2pd(xmm0, xmm2))),
            (32, asm(|a| a.vcvtps2pd(ymm0, xmm2))),
            (64, asm(|a| a.vcvtsd2ss(xmm0, xmm1, xmm2))),
            (64, asm(|a| a.vcvtpd2ps(xmm0, xmm2))),
            (64, asm(|a| a.vcvtpd2ps(xmm0, ymm2))),
        ]);
    }
    // All these f64 inputs are normal. DAZ must not alter them even when
    // the delivered f32 is an exact subnormal or rounds to zero or infinity.
    let tiny = f64::from(f32::from_bits(1));
    let max = f64::from(f32::MAX).to_bits();
    // On opposite sides of the halfway point both rounding and tininess
    // matter; include both signs and the exact minimum normal as controls.
    let n = f64::from(f32::MIN_POSITIVE);
    let mid = (n - 0.5 * tiny).to_bits();
    let f64_edges = [
        tiny.to_bits(),
        (-tiny).to_bits(),
        (0.5 * tiny).to_bits(),
        (-0.5 * tiny).to_bits(),
        f64::from(f32::MIN_POSITIVE).to_bits() - 1,
        f64::from(f32::MIN_POSITIVE).to_bits() + 1,
        mid - 1,
        mid,
        mid + 1,
        (1 << 63) | (mid - 1),
        (1 << 63) | mid,
        (1 << 63) | (mid + 1),
        n.to_bits(),
        (-n).to_bits(),
        max - 1,
        max + 1,
    ];
    let mut count = 0;
    let form_count = forms.len();
    for (width, bytes) in forms {
        let extra: &[u64] = if width == 64 { &f64_edges } else { &[] };
        count += compare_unary_boundaries(&bytes, width, avx, extra, ftz);
    }
    println!("float-width DAZ (FTZ={ftz}): {count} hardware comparisons across {form_count} forms");
}

#[test]
fn scalar_compare_daz_against_hardware() {
    use crate::oracle::{NativeOracle, STACK_HI, STACK_LO};
    use crate::state::{RSP_INDEX, STATE_FLAGS, X86State};

    const DAZ: u32 = 1 << 6;
    if crate::mxcsr_mask::host_mxcsr_mask() & DAZ == 0 {
        assert_ne!(
            std::env::var("REMU64_REQUIRE_AVX").as_deref(),
            Ok("1"),
            "strict comparison requires host DAZ"
        );
        return;
    }
    let avx = crate::avx::host_has_avx();
    let stack = vec![0; STACK_HI - STACK_LO];
    let mut comparisons = 0;
    for (width, vex, bytes) in [
        (64, false, asm(|a| a.comisd(xmm0, xmm1))),
        (64, false, asm(|a| a.ucomisd(xmm0, xmm1))),
        (32, false, asm(|a| a.comiss(xmm0, xmm1))),
        (32, false, asm(|a| a.ucomiss(xmm0, xmm1))),
        (64, true, asm(|a| a.vcomisd(xmm0, xmm1))),
        (64, true, asm(|a| a.vucomisd(xmm0, xmm1))),
        (32, true, asm(|a| a.vcomiss(xmm0, xmm1))),
        (32, true, asm(|a| a.vucomiss(xmm0, xmm1))),
    ] {
        if vex && !avx {
            continue;
        }
        let mut oracle = NativeOracle::new();
        oracle.compile(&bytes, vex).unwrap();
        let mut input = X86State::zeroed();
        input.gpr[RSP_INDEX] = oracle.stack_pointer();
        input.rflags = STATE_FLAGS;
        let normal = if width == 32 { 1u64 << 23 } else { 1 << 52 };
        let sign = 1u64 << (width - 1);
        let snan = (sign - normal) | 7;
        let qnan = snan | (normal >> 1);
        // Poison inactive lanes: a scalar comparison must neither consume nor write them.
        let high = u128::MAX << width;
        for (x, y) in [
            (sign | 1, 0),
            (1, sign),
            (normal - 1, normal),
            (sign | normal, sign | 1),
            (normal - 1, sign | 1),
            (qnan, 1),
            (snan, sign | 1),
            (qnan, snan),
            (0, sign),
            (normal, sign | normal),
        ] {
            for (a, b) in [(x, y), (y, x)] {
                input.xmm[0] = high | u128::from(a);
                input.xmm[1] = high | u128::from(b);
                for mode in [0, DAZ] {
                    for prior in [0, 0x21] {
                        input.mxcsr = 0x1f80 | mode | prior;
                        let (hw, _) = oracle.run(&input, &stack);
                        assert!(oracle.last_fault().is_none());
                        let (cpu, _, end) =
                            crate::remu::run(&bytes, &input, oracle.data_base(), &stack, vex)
                                .unwrap();
                        assert_eq!(end, crate::remu::CODE_BASE + bytes.len() as u64);
                        assert_eq!(
                            (cpu.rflags & STATE_FLAGS, cpu.mxcsr, &cpu.xmm[..2]),
                            (hw.rflags & STATE_FLAGS, hw.mxcsr, &hw.xmm[..2]),
                            "COMIS {bytes:02x?} a={a:#x} b={b:#x} mxcsr={:#x}",
                            input.mxcsr
                        );
                        comparisons += 1;
                    }
                }
            }
        }
    }
    assert_eq!(comparisons, if avx { 640 } else { 320 });
    println!("COMIS/UCOMIS DAZ: {comparisons} hardware comparisons");
}

// Exercise each legal predicate on raw lane bits. Always run legacy SSE;
// capture the upper half for legacy as well when the host supports AVX.
#[test]
fn compare_mask_daz_against_hardware() {
    use crate::oracle::{NativeOracle, STACK_HI, STACK_LO};
    use crate::state::{RSP_INDEX, X86State};

    const DAZ: u32 = 1 << 6;
    if crate::mxcsr_mask::host_mxcsr_mask() & DAZ == 0 {
        assert_ne!(
            std::env::var("REMU64_REQUIRE_AVX").as_deref(),
            Ok("1"),
            "strict comparison requires host DAZ"
        );
        return;
    }
    let avx = crate::avx::host_has_avx();
    let stack = vec![0; STACK_HI - STACK_LO];
    let mut comparisons = 0;
    for imm in 0..32u32 {
        let mut forms = Vec::new();
        if imm < 8 {
            forms.extend([
                (32, false, asm(|a| a.cmpss(xmm0, xmm2, imm))),
                (64, false, asm(|a| a.cmpsd_3(xmm0, xmm2, imm))),
                (32, false, asm(|a| a.cmpps(xmm0, xmm2, imm))),
                (64, false, asm(|a| a.cmppd(xmm0, xmm2, imm))),
            ]);
        }
        if avx {
            forms.extend([
                (32, true, asm(|a| a.vcmpss(xmm0, xmm1, xmm2, imm))),
                (64, true, asm(|a| a.vcmpsd(xmm0, xmm1, xmm2, imm))),
                (32, true, asm(|a| a.vcmpps(xmm0, xmm1, xmm2, imm))),
                (64, true, asm(|a| a.vcmppd(xmm0, xmm1, xmm2, imm))),
                (32, true, asm(|a| a.vcmpps(ymm0, ymm1, ymm2, imm))),
                (64, true, asm(|a| a.vcmppd(ymm0, ymm1, ymm2, imm))),
            ]);
        }
        for (bits, vex, bytes) in forms {
            let mut oracle = NativeOracle::new();
            oracle.compile(&bytes, avx).unwrap();
            let mut input = X86State::zeroed();
            input.gpr[RSP_INDEX] = oracle.stack_pointer();
            let sign = 1u64 << (bits - 1);
            let normal = if bits == 32 { 1u64 << 23 } else { 1 << 52 };
            let snan = (sign - normal) | 7;
            let qnan = snan | (normal >> 1);
            let pack = |lanes: [u64; 4]| {
                (0..128 / bits).fold(0u128, |v, i| {
                    v | (u128::from(lanes[i as usize]) << (bits * i))
                })
            };
            // Both orders in lane zero, plus NaN controls. Packed rows put
            // other relations in the same vector and in its upper half.
            for (a, b) in [(sign | 1, 0), (0, sign | 1), (qnan, 1), (1, snan)] {
                let src = usize::from(vex);
                input.xmm[0] = 0x1234;
                input.ymm_hi[0] = 0x5678;
                input.xmm[src] = pack([a, normal, 1, sign]);
                input.ymm_hi[src] = pack([normal - 1, sign | normal, qnan, sign | 1]);
                input.xmm[2] = pack([b, normal - 1, sign, 1]);
                input.ymm_hi[2] = pack([0, sign | 1, 1, snan]);
                for mode in [0, DAZ] {
                    for prior in [0, 0x24] {
                        input.mxcsr = 0x1f80 | mode | prior;
                        let (hw, _) = oracle.run(&input, &stack);
                        assert!(oracle.last_fault().is_none());
                        let (cpu, _, end) =
                            crate::remu::run(&bytes, &input, oracle.data_base(), &stack, avx)
                                .unwrap();
                        assert_eq!(end, crate::remu::CODE_BASE + bytes.len() as u64);
                        assert_eq!(
                            (cpu.xmm[0], avx.then_some(cpu.ymm_hi[0]), cpu.mxcsr),
                            (hw.xmm[0], avx.then_some(hw.ymm_hi[0]), hw.mxcsr),
                            "CMP mask {bytes:02x?} predicate={imm} a={a:#x} b={b:#x} mxcsr={:#x}",
                            input.mxcsr
                        );
                        comparisons += 1;
                    }
                }
            }
        }
    }
    assert_eq!(comparisons, if avx { 3584 } else { 512 });
    println!("CMP DAZ: {comparisons} hardware comparisons");
}

#[derive(Clone, Copy, Debug)]
enum BinaryFpCases {
    AddSub,
    AddSubFtz,
    MulDiv,
    MulDivFtz,
}

#[test]
fn add_sub_daz_against_hardware() {
    binary_fp_against_hardware(BinaryFpCases::AddSub);
}

#[test]
fn mul_div_daz_against_hardware() {
    binary_fp_against_hardware(BinaryFpCases::MulDiv);
}

#[test]
fn add_sub_masked_ftz_against_hardware() {
    binary_fp_against_hardware(BinaryFpCases::AddSubFtz);
}

#[test]
fn mul_div_masked_ftz_against_hardware() {
    binary_fp_against_hardware(BinaryFpCases::MulDivFtz);
}

fn binary_fp_against_hardware(family: BinaryFpCases) {
    use crate::oracle::{NativeOracle, STACK_HI, STACK_LO};
    use crate::state::{RSP_INDEX, X86State};
    const DAZ: u32 = 1 << 6;
    const FTZ: u32 = 1 << 15;
    let check_ftz = matches!(family, BinaryFpCases::AddSubFtz | BinaryFpCases::MulDivFtz);
    let needed = if check_ftz { DAZ | FTZ } else { DAZ };
    if crate::mxcsr_mask::host_mxcsr_mask() & needed != needed {
        assert_ne!(
            std::env::var("REMU64_REQUIRE_AVX").as_deref(),
            Ok("1"),
            "strict binary arithmetic oracle lacks required MXCSR controls"
        );
        return;
    }
    let avx = crate::avx::host_has_avx();
    let sse3 = std::is_x86_feature_detected!("sse3");
    assert!(
        sse3 || std::env::var("REMU64_REQUIRE_SSE3").as_deref() != Ok("1"),
        "required SSE3 binary arithmetic differential unavailable"
    );
    let mut forms = Vec::new();
    macro_rules! form {
        ($bits:literal, $sse:ident, $vex:ident) => {{
            forms.push(($bits, false, asm(|a| a.$sse(xmm0, xmm2))));
            if avx {
                forms.push(($bits, true, asm(|a| a.$vex(xmm0, xmm1, xmm2))));
            }
        }};
        ($bits:literal, $sse:ident, $vex:ident, packed) => {{
            form!($bits, $sse, $vex);
            if avx {
                forms.push(($bits, true, asm(|a| a.$vex(ymm0, ymm1, ymm2))));
            }
        }};
    }
    match family {
        BinaryFpCases::AddSub | BinaryFpCases::AddSubFtz => {
            form!(32, addss, vaddss);
            form!(64, addsd, vaddsd);
            form!(32, subss, vsubss);
            form!(64, subsd, vsubsd);
            form!(32, addps, vaddps, packed);
            form!(64, addpd, vaddpd, packed);
            form!(32, subps, vsubps, packed);
            form!(64, subpd, vsubpd, packed);
            if sse3 {
                form!(32, haddps, vhaddps, packed);
                form!(64, haddpd, vhaddpd, packed);
                form!(32, hsubps, vhsubps, packed);
                form!(64, hsubpd, vhsubpd, packed);
                form!(32, addsubps, vaddsubps, packed);
                form!(64, addsubpd, vaddsubpd, packed);
            }
        }
        BinaryFpCases::MulDiv | BinaryFpCases::MulDivFtz => {
            form!(32, mulss, vmulss);
            form!(64, mulsd, vmulsd);
            form!(32, divss, vdivss);
            form!(64, divsd, vdivsd);
            form!(32, mulps, vmulps, packed);
            form!(64, mulpd, vmulpd, packed);
            form!(32, divps, vdivps, packed);
            form!(64, divpd, vdivpd, packed);
        }
    }
    let stack = vec![0; STACK_HI - STACK_LO];
    let mut comparisons = 0;
    let form_count = forms.len();
    let controls: &[u32] = if check_ftz {
        &[
            0,
            0x34,
            DAZ,
            DAZ | 0x34,
            FTZ,
            FTZ | 0x34,
            FTZ | DAZ,
            FTZ | DAZ | 0x34,
        ]
    } else {
        &[0, 4, DAZ, DAZ | 4]
    };
    for (bits, vex, bytes) in forms {
        let mut oracle = NativeOracle::new();
        oracle.compile(&bytes, avx).unwrap();
        let mut input = X86State::zeroed();
        input.gpr[RSP_INDEX] = oracle.stack_pointer();
        let sign = 1u64 << (bits - 1);
        let normal = if bits == 32 { 1u64 << 23 } else { 1 << 52 };
        let snan = (sign - normal) | 7;
        let qnan = snan | (normal >> 1);
        let pack = |lanes: [u64; 4]| {
            (0..128 / bits).fold(0u128, |v, i| {
                v | (u128::from(lanes[i as usize]) << (i * bits))
            })
        };
        // Uniform vectors expose a single lane's sticky flags; the mixed row
        // exercises adjacent-pair selection and the two independent YMM halves.
        let inf = sign - normal;
        let one = if bits == 32 {
            0x3f80_0000
        } else {
            0x3ff0_0000_0000_0000
        };
        let pairs: &[(u64, u64)] = match family {
            BinaryFpCases::AddSub => &[
                (sign | 1, 0),
                (0, sign | 1),
                (1, sign | 1),
                (sign | 1, sign | 1),
                (normal + 1, normal),
                (normal + 1, sign | normal),
                (qnan, 1),
                (1, snan),
            ],
            // Tiny sums/differences of equal-width floats are exact on the
            // subnormal grid. Include exact zero and the first normal on it.
            BinaryFpCases::AddSubFtz => &[
                (normal, normal + 1),
                (normal + 1, normal),
                (normal, sign | (normal + 1)),
                (normal + 1, sign | normal),
                (normal, normal),
                (normal, sign | normal),
                (normal, 0),
                (sign | normal, 0),
                (normal - 1, 1),
                (normal - 1, sign | 1),
                (1, 0),
                (sign | 1, 0),
                (0, sign),
                (sign, sign),
                (snan, 1),
                (1, qnan),
            ],
            // Adjacent inputs around the normal/subnormal boundary probe both
            // signs and both rounding grids. Exactly zero is not underflow.
            BinaryFpCases::MulDivFtz => &[
                (sign | normal, one - normal),
                (normal, one + normal),
                (normal, one - 1),
                (sign | normal, one - 1),
                (normal + 1, one - 2),
                (sign | (normal + 1), one - 2),
                (normal, one + 1),
                (sign | normal, one + 1),
                (normal + 1, one + 2),
                (sign | (normal + 1), one + 2),
                (normal, one),
                (sign | normal, one),
                (normal, normal),
                (sign | normal, inf - 1),
                (1, one),
                (sign | (normal - 1), one),
                (0, one),
                (sign, one),
                (normal, 0),
                (snan, 1),
            ],
            BinaryFpCases::MulDiv => &[
                (sign | 1, inf),
                (inf, sign | 1),
                (normal, sign | 1),
                (1, 1),
                (sign | 1, 0),
                (0, sign | 1),
                (one, 1),
                (1, one),
                (sign | (normal - 1), one),
                (one, sign),
                (normal, one - normal),
                (normal, one + normal), // 1/2 and 2
                (qnan, 1),
                (1, snan),
                (sign | 1, sign | 1),
                (0, inf),
            ],
        };
        for (lo1, lo2, hi1, hi2) in pairs
            .iter()
            .copied()
            .map(|(a, b)| ([a; 4], [b; 4], [a; 4], [b; 4]))
            .chain([(
                [1, sign | 1, sign, 0],
                [normal + 1, normal, 1, sign | 1],
                [normal, sign | normal, qnan, 0],
                [1, sign, sign | 1, snan],
            )])
        {
            let src = usize::from(vex);
            input.xmm[0] = 0x1234;
            input.ymm_hi[0] = 0x5678;
            input.xmm[src] = pack(lo1);
            input.ymm_hi[src] = pack(hi1);
            input.xmm[2] = pack(lo2);
            input.ymm_hi[2] = pack(hi2);
            for rc in 0..4 {
                for &control in controls {
                    input.mxcsr = 0x1f80 | (rc << 13) | control;
                    let (hw, _) = oracle.run(&input, &stack);
                    assert!(oracle.last_fault().is_none());
                    let (cpu, _, end) =
                        crate::remu::run(&bytes, &input, oracle.data_base(), &stack, avx).unwrap();
                    assert_eq!(end, crate::remu::CODE_BASE + bytes.len() as u64);
                    assert_eq!(
                        (cpu.xmm[0], avx.then_some(cpu.ymm_hi[0]), cpu.mxcsr),
                        (hw.xmm[0], avx.then_some(hw.ymm_hi[0]), hw.mxcsr),
                        "{family:?} {bytes:02x?} lhs={lo1:x?} rhs={lo2:x?} mxcsr={:#x}",
                        input.mxcsr
                    );
                    comparisons += 1;
                }
            }
        }
    }
    let rows = match family {
        BinaryFpCases::AddSub => 9,
        BinaryFpCases::AddSubFtz => 17,
        BinaryFpCases::MulDiv => 17,
        BinaryFpCases::MulDivFtz => 21,
    };
    assert_eq!(comparisons, form_count * rows * 4 * controls.len());
    println!("{family:?}: {comparisons} hardware comparisons across {form_count} forms");
}

#[test]
fn float_to_int_daz_against_hardware() {
    let avx = crate::avx::host_has_avx();
    let mut forms = Vec::new();
    macro_rules! scalar {
        ($bits:literal, $sse:ident, $vex:ident) => {{
            forms.extend([
                ($bits, asm(|a| a.$sse(eax, xmm2))),
                ($bits, asm(|a| a.$sse(rax, xmm2))),
            ]);
            if avx {
                forms.extend([
                    ($bits, asm(|a| a.$vex(eax, xmm2))),
                    ($bits, asm(|a| a.$vex(rax, xmm2))),
                ]);
            }
        }};
    }
    macro_rules! packed {
        ($bits:literal, $sse:ident, $vex:ident, $wide_dst:ident) => {{
            forms.push(($bits, asm(|a| a.$sse(xmm0, xmm2))));
            if avx {
                forms.extend([
                    ($bits, asm(|a| a.$vex(xmm0, xmm2))),
                    ($bits, asm(|a| a.$vex($wide_dst, ymm2))),
                ]);
            }
        }};
    }
    scalar!(32, cvtss2si, vcvtss2si);
    scalar!(32, cvttss2si, vcvttss2si);
    scalar!(64, cvtsd2si, vcvtsd2si);
    scalar!(64, cvttsd2si, vcvttsd2si);
    packed!(32, cvtps2dq, vcvtps2dq, ymm0);
    packed!(32, cvttps2dq, vcvttps2dq, ymm0);
    packed!(64, cvtpd2dq, vcvtpd2dq, xmm0);
    packed!(64, cvttpd2dq, vcvttpd2dq, xmm0);
    let mut count = 0;
    let form_count = forms.len();
    for (width, bytes) in forms {
        let raw = |x: f64| {
            if width == 32 {
                u64::from((x as f32).to_bits())
            } else {
                x.to_bits()
            }
        };
        let sign = 1u64 << (width - 1);
        let p31 = raw(2147483648.0);
        let p63 = raw(9223372036854775808.0);
        // +/- limits, including a fractional overflow where IE suppresses PE.
        let extra = [
            raw(0.5),
            raw(-0.5),
            raw(1.5),
            raw(-1.5),
            p31 - 1,
            p31,
            sign | p31,
            sign | (p31 + 1),
            p63 - 1,
            p63,
            sign | p63,
            sign | (p63 + 1),
            raw(2147483647.5),
            raw(-2147483648.5),
        ];
        count += compare_unary_boundaries(&bytes, width, avx, &extra, false);
    }
    println!("float-to-int DAZ: {count} hardware comparisons across {form_count} forms");
}

// Finite products (and a single invalid product) avoid comparing the
// implementation-dependent choice between multiple horizontal NaN payloads.
#[test]
fn dot_product_mxcsr_against_hardware() {
    use crate::oracle::{NativeOracle, STACK_HI, STACK_LO};
    use crate::state::{RSP_INDEX, X86State};
    let avx = crate::avx::host_has_avx();
    let sse41 = std::is_x86_feature_detected!("sse4.1");
    assert!(
        sse41 || std::env::var("REMU64_REQUIRE_SSE41").as_deref() != Ok("1"),
        "required SSE4.1 dot-product differential unavailable"
    );
    if !sse41 || crate::mxcsr_mask::host_mxcsr_mask() & 0x8040 != 0x8040 {
        assert_ne!(
            std::env::var("REMU64_REQUIRE_AVX").as_deref(),
            Ok("1"),
            "strict dot-product oracle requires SSE4.1, DAZ and FTZ"
        );
        return;
    }
    let stack = vec![0; STACK_HI - STACK_LO];
    let mut count = 0;
    for mask in [
        0x00u32, 0x0f, 0x10, 0x11, 0x23, 0x35, 0x41, 0x82, 0xf0, 0xff,
    ] {
        let mut forms = vec![
            (32, false, asm(|a| a.dpps(xmm0, xmm2, mask))),
            (64, false, asm(|a| a.dppd(xmm0, xmm2, mask))),
        ];
        if avx {
            forms.extend([
                (32, true, asm(|a| a.vdpps(xmm0, xmm1, xmm2, mask))),
                (32, true, asm(|a| a.vdpps(ymm0, ymm1, ymm2, mask))),
                (64, true, asm(|a| a.vdppd(xmm0, xmm1, xmm2, mask))),
            ]);
        }
        for (width, vex, bytes) in forms {
            let mut oracle = NativeOracle::new();
            oracle.compile(&bytes, avx).unwrap();
            let mut input = X86State::zeroed();
            input.gpr[RSP_INDEX] = oracle.stack_pointer();
            let sign = 1u64 << (width - 1);
            let (one, n) = if width == 32 {
                (0x3f80_0000u64, 1 << 23)
            } else {
                (0x3ff0_0000_0000_0000, 1 << 52)
            };
            let half = one - n;
            let inf = sign - n;
            let pack = |v: [u64; 4], offset: usize| {
                (0..128 / width).fold(0u128, |p, i| {
                    p | (u128::from(v[(i as usize + offset) % 4]) << (width * i))
                })
            };
            for (lhs, rhs) in [
                ([n, n, n, n], [half, half, half, half]),
                ([sign | n, n, 0, sign], [half, one, one, one]),
                ([n + 1, sign | n, sign | 1, 1], [one; 4]),
                ([1, sign | 1, n - 1, sign | (n - 1)], [one + n; 4]),
                (
                    [one + 1, sign | one, one, sign | one],
                    [one - 1, one, one, one],
                ),
                ([inf - 1, n, one, sign], [one + n, half, one, one]),
                ([0, one, 1, sign | one], [inf, one, one, one]),
                ([sign, sign, 0, 0], [one; 4]),
            ] {
                let src = usize::from(vex);
                input.xmm[0] = 0x1234;
                input.ymm_hi[0] = !0;
                input.xmm[src] = pack(lhs, 0);
                input.xmm[2] = pack(rhs, 0);
                input.ymm_hi[src] = pack(lhs, 2);
                input.ymm_hi[2] = pack(rhs, 2);
                for rc in 0..4 {
                    for control in [0, 0x14, 0x40, 0x54, 0x8000, 0x8014, 0x8040, 0x8054] {
                        input.mxcsr = 0x1f80 | (rc << 13) | control;
                        let (hw, _) = oracle.run(&input, &stack);
                        assert!(oracle.last_fault().is_none());
                        let (cpu, _, end) =
                            crate::remu::run(&bytes, &input, oracle.data_base(), &stack, avx)
                                .unwrap();
                        assert_eq!(end, crate::remu::CODE_BASE + bytes.len() as u64);
                        assert_eq!(
                            (cpu.xmm[0], avx.then_some(cpu.ymm_hi[0]), cpu.mxcsr),
                            (hw.xmm[0], avx.then_some(hw.ymm_hi[0]), hw.mxcsr),
                            "dot {bytes:02x?} lhs={lhs:x?} rhs={rhs:x?} mxcsr={:#x}",
                            input.mxcsr
                        );
                        count += 1;
                    }
                }
            }
        }
    }
    assert_eq!(count, if avx { 12800 } else { 5120 });
    println!("dot: {count} hardware comparisons");
}

// Unlike the numerical approximation oracle, status has an exact reference:
// every incoming sticky bit must survive. Check each side against the input
// independently, so two implementations clearing the same bits cannot agree
// their way through this test.
#[test]
fn reciprocal_status_preserves_every_sticky_mask() {
    use crate::oracle::{NativeOracle, STACK_HI, STACK_LO};
    use crate::state::{RSP_INDEX, X86State};

    let avx = crate::avx::host_has_avx();
    let mut forms = vec![
        ("rcpps", false, asm(|a| a.rcpps(xmm0, xmm1))),
        ("rsqrtps", false, asm(|a| a.rsqrtps(xmm0, xmm1))),
        ("rcpss", false, asm(|a| a.rcpss(xmm0, xmm1))),
        ("rsqrtss", false, asm(|a| a.rsqrtss(xmm0, xmm1))),
    ];
    if avx {
        forms.extend([
            ("vrcpps xmm", false, asm(|a| a.vrcpps(xmm0, xmm1))),
            ("vrcpps ymm", true, asm(|a| a.vrcpps(ymm0, ymm1))),
            ("vrsqrtps xmm", false, asm(|a| a.vrsqrtps(xmm0, xmm1))),
            ("vrsqrtps ymm", true, asm(|a| a.vrsqrtps(ymm0, ymm1))),
            ("vrcpss", false, asm(|a| a.vrcpss(xmm0, xmm0, xmm1))),
            ("vrsqrtss", false, asm(|a| a.vrsqrtss(xmm0, xmm0, xmm1))),
        ]);
    }
    let stack = vec![0; STACK_HI - STACK_LO];
    // Rotate through the low lane as well: each scalar form sees the same
    // zero, subnormal, NaN, infinity and finite inputs as the packed forms.
    let lanes = [
        0u32,
        0x8000_0000,
        1,
        0x7f80_0001,
        0x7f80_0000,
        0xbf80_0000,
        0x3f80_0000,
        0x7f7f_ffff,
    ];
    let mut count = 0;
    for (name, wide, bytes) in forms {
        let mut oracle = NativeOracle::new();
        oracle.compile(&bytes, wide).unwrap();
        let mut input = X86State::zeroed();
        input.gpr[RSP_INDEX] = oracle.stack_pointer();
        let clean = input.mxcsr & !0x3f;
        for offset in 0..lanes.len() {
            let four = |start: usize| {
                (0..4).fold(0u128, |v, i| {
                    v | (u128::from(lanes[(start + i) % lanes.len()]) << (32 * i))
                })
            };
            input.xmm[1] = four(offset);
            if wide {
                input.ymm_hi[1] = four(offset + 4);
            }
            for sticky in 0..64 {
                input.mxcsr = clean | sticky;
                let (host, _) = oracle.run(&input, &stack);
                assert!(oracle.last_fault().is_none(), "{name} native fault");
                let (guest, _, end) =
                    crate::remu::run(&bytes, &input, oracle.data_base(), &stack, wide).unwrap();
                assert_eq!(end, crate::remu::CODE_BASE + bytes.len() as u64);
                assert_eq!(
                    host.mxcsr, input.mxcsr,
                    "{name} host seed={sticky:#x} offset={offset}"
                );
                assert_eq!(
                    guest.mxcsr, input.mxcsr,
                    "{name} guest seed={sticky:#x} offset={offset}"
                );
                count += 1;
            }
        }
    }
    assert_eq!(count, if avx { 5120 } else { 2048 });
    println!("reciprocal status: {count} exact host/guest input-mask comparisons");
}
