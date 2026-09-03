//! x87, against the hardware.
//!
//! # How this works without transferring FPU state
//!
//! The oracle's stub transfers GPRs, XMM, MXCSR and RFLAGS, and no FPU state at
//! all. Adding an FPU transfer would mean saving and restoring the host's 80-bit
//! stack, its control, status and tag words and its instruction pointer, and
//! then deciding what to do about the fact that remu64 holds its stack as `f64`
//! rather than as the 80-bit extended format the hardware uses — so a
//! transferred register would not survive the round trip in the first place.
//!
//! Instead every case here is a *sequence* that builds the stack it needs from
//! nothing, exactly as `branches.rs` builds the flags it needs. All the two
//! engines have to agree on is where they start, and they do: the stub issues
//! `FNINIT` in its prologue, which establishes an empty stack with TOP zero,
//! control word `0x037F`, status word zero and every tag empty — bit for bit
//! what remu64's `FpuState::default()` describes.
//!
//! The operands come in through memory, which is where x87 takes them anyway:
//! the harness plants the generated XMM pair at [`X87_SRC_A`] and [`X87_SRC_B`]
//! in the scratch page, so an x87 case is fuzzed on the same edge-biased
//! floating-point values as `floats.rs` and is held to the same requirement
//! that NaNs, infinities and denormals actually reached it.
//!
//! Results come back out through memory too, and through EFLAGS and RAX for
//! `FNSTSW`. Both are already compared byte for byte, so nothing new is needed
//! on that side.
//!
//! # Coverage, precisely
//!
//! Covered: `FLD m32fp`/`m64fp`, `FST`/`FSTP m32fp`/`m64fp` including the
//! narrowing and widening stores, `FLD ST(i)`, `FST`/`FSTP ST(i)`, `FLD1`,
//! `FLDZ`, `FNSTSW AX` and `FNSTSW m2byte` — which is how the TOP field and the
//! condition codes become observable — `FNSTCW`, `FLDCW`, and `FNSTENV
//! m28byte`, including the `fldz; fnstenv; pop` GetEIP idiom that packers use
//! to find their own address. And the integer conversions `FILD m16/m32/m64int`
//! and `FIST`/`FISTP` — and `FISTTP` at all three widths, under all four
//! rounding-control settings, because truncating regardless of RC is the whole
//! of what it is — and the compares — `FCOM`/`FCOMP`/`FCOMPP` and the
//! unordered `FUCOM` forms through the status word, `FCOMI`/`FCOMIP` and
//! `FUCOMI`/`FUCOMIP` through EFLAGS. And the arithmetic — `FADD`, `FSUB`,
//! `FSUBR`, `FMUL`, `FDIV`, `FDIVR` against memory at both widths, against
//! `ST(i)` in both directions, and the popping forms. And the exact/algebraic
//! unary and stack-control instructions — `FABS`, `FCHS`, `FSQRT`,
//! `FRNDINT`, `FSCALE`, `FXCH` — and the five constant loads (`FLDPI`,
//! `FLDL2E`, `FLDL2T`, `FLDLG2`, `FLDLN2`).
//!
//! And the integer-operand family at both operand widths — `FIADD`, `FIMUL`,
//! `FISUB`, `FISUBR`, `FIDIV`, `FIDIVR` and the comparisons `FICOM`/`FICOMP` —
//! and the three unary status-word instructions `FTST`, `FXAM` and `FXTRACT`,
//! `FXAM` including the `empty` class that only `FFREE` can reach.
//!
//! And all eight `FCMOVcc`, each paired with the `Jcc` on the same condition so
//! the harness can refuse a case whose condition never varied — see
//! `conditional_moves`. And `FPREM`/`FPREM1`, driven to completion through the
//! SDM's own `fprem; fnstsw ax; sahf; jp` loop, which is what makes them
//! comparable at all; `partial_remainders` sets that out, and it is also where
//! C2 is argued for.
//!
//! And the transcendentals — `F2XM1`, `FYL2X`, `FYL2XP1`, `FPATAN`, `FSIN`,
//! `FCOS`, `FSINCOS`, `FPTAN` — under the split `TRANSCENDENTAL_BOUND`
//! documents: every NaN, infinity and zero bit for bit, the finite values of
//! the four non-trigonometric ones under a declared relative bound, and the
//! trigonometric ones' finite values not at all, because x87's 66-bit-pi
//! argument reduction makes the host no reference for those. The roster's own
//! header carries the whole argument.
//!
//! Not covered, and why:
//!
//! - **`FLD m80fp` and `FSTP m80fp`.** remu64 holds the FPU stack as `f64`
//!   (`FpuState::st_regs`), so an 80-bit value does not survive being loaded and
//!   stored: 11 bits of significand and most of the exponent range are gone. The
//!   round trip is therefore *known* to diverge, and by design rather than by
//!   mistake — it is the documented tradeoff in `cpu.rs`. An oracle case for it
//!   would report the same divergence on every draw and be silenced by whoever
//!   hit it next, which is the RDTSC argument again. Closing it properly means
//!   holding the stack in the extended format, which is a change to the emulator
//!   rather than to its tests. `x87_test.rs` covers the two conversions
//!   hand-written, to the precision remu64 actually keeps.
//! - **The status word after arithmetic.** The precision, overflow, underflow
//!   and zero-divide flags are not modelled — precision alone is set by most
//!   inexact results, so a case that read FNSTSW after an arithmetic operation
//!   would diverge constantly and say nothing. The invalid-operation and
//!   denormal flags *are* modelled and are compared after the loads, stores and
//!   compares, which is where they can be read cleanly.
//! - **Unmasked FPU exceptions.** `FNINIT` masks all six, and the sequences
//!   never unmask them: an unmasked invalid operation would raise #MF inside the
//!   stub and take the test process down, the same reason DIV is excluded.
//! - **Stack overflow.** Pushing onto a full stack is an invalid operation whose
//!   masked result — the QNaN indefinite, with C1 clear and the stack fault flag
//!   set — remu64 does not model. It is a real gap, but one that needs the
//!   emulator changed before a case for it could pass.
//! - **The 16-bit `FNSTENV m14byte` image.** Reachable, but its layout is the
//!   one the *operand size* selects rather than the mode, so the 28-byte image
//!   is the one this process's code actually gets; `x87_test.rs` covers the
//!   other hand-written.
//! - **`FPREM`/`FPREM1`'s condition codes.** The remainder *value* is covered
//!   now — it is exact — but the quotient's C0/C1/C3 bits and the "did this
//!   fully reduce" C2 bit are not, for the same reason the arithmetic status
//!   flags are not: remu64's `fmod` always reduces in one step, so C2 never has
//!   a reason to be 1, while the hardware's 80-bit stack sometimes needs
//!   several. `partial_remainders` explains what that does and does not claim.
//!   One further note on those cases: the `FPREM1` tie — where the discarded
//!   fraction is exactly half and the quotient's parity decides — is a rare
//!   draw. It is reached, but not reliably inside the default iteration count;
//!   a mutation of the parity test survives `cargo test` and dies at
//!   `REMU64_DIFF_ITERS=60000`, which is worth knowing before trusting a green
//!   default run about that one branch.
//! - **The transcendentals' finite values, for `FSIN`/`FCOS`/`FSINCOS`/
//!   `FPTAN`.** Their special-value rows *are* compared, exactly; their values
//!   are not, because the host is not a reference for them. See
//!   `TRANSCENDENTAL_BOUND` and the roster header.
//! - **`FNINIT`, `FNCLEX`, `FDECSTP`, `FINCSTP`, `FFREE`, `FXSAVE`,
//!   `FXRSTOR`.** These
//!   touch control, status or tag state rather than producing a comparable
//!   `ST` value — `FNINIT`/`FNCLEX` reset or clear status bits with nothing to
//!   diff against a single hardware run, `FDECSTP`/`FINCSTP`/`FFREE` move or
//!   retag the stack without changing any value in it, and `FXSAVE`'s
//!   512-byte image — and `FXRSTOR`'s reading of it — is the same "no FPU
//!   state crosses the oracle boundary" problem the module preamble already
//!   explains. `x87_state_test.rs` covers all seven hand-written, directly
//!   against `FpuState`.
//! - **The x87 instructions that do not dispatch yet.** Measured by the P1.5
//!   probe, which enumerates every x87 `Code` variant `iced_x86` has rather
//!   than an opcode range someone typed: of the 148 encodings in the
//!   FPU/FPU287/FPU387/FPU+CMOV/FPU+SSE3 families, **135 dispatch and 13 do
//!   not** (the other 12 `Code` variants are the `FWAIT` aliases below). Task 15
//!   moved 20 of them across — `FISTTP` at all three widths, the
//!   integer-operand arithmetic and comparisons at both operand sizes
//!   (`FIADD`, `FIMUL`, `FISUB`, `FISUBR`, `FIDIV`, `FICOM`, `FICOMP`), and
//!   `FTST`, `FXAM`, `FXTRACT` — and every one of them is covered above rather
//!   than merely dispatched. What is left, by name: `FLDENV` (both images),
//!   `FNSAVE`/`FRSTOR` (both images), `FBLD`/`FBSTP`, `FFREEP`, `FSTPNCE` and
//!   the obsolete 287 no-ops `FNENI`/`FNDISI`/`FNSETPM`.
//!
//!   `FIDIVR` was never on that list, and was the odd one out. It *did*
//!   dispatch — from a handler that had been left in `system.rs` rather than
//!   beside its family, with its own operand decoding, a bare `int / ST(0)`,
//!   and **no status-word write at all**, so the invalid-operation flag the
//!   rest of the family sets was simply absent. Task 15 deleted it and routed
//!   `FIDIVR` through the family handler with the others.
//!
//!   What that change is and is not worth is worth being exact about, because
//!   it was measured rather than asserted. The old handler's *values* were
//!   right: with the family handler's `x87_binary` replaced by the same bare
//!   host arithmetic, `integer_arithmetic` stayed green over 240,000
//!   comparisons. Rust's `/` lowers to `DIVSD`, whose masked invalid response
//!   is the same QNaN indefinite x87 produces and whose NaN quieting matches
//!   x87's whenever at most one operand is a NaN — which for an integer-source
//!   form is always. So it agreed with the hardware by inheriting the host's
//!   SSE unit rather than by any rule written down, and this file cannot tell
//!   the two apart. The IE difference it *can't* see either, for the reason
//!   the "status word after arithmetic" entry above gives: PE is set by most
//!   inexact results and is not modelled, so no case here may read FNSTSW
//!   after an arithmetic operation. Sharing `x87_binary` is therefore a
//!   one-encoding-of-the-rule choice, not something the oracle forced.
//!
//!   The `FWAIT`-prefixed aliases — `FSTENV`, `FSTCW`, `FCLEX`, `FINIT`,
//!   `FSTSW`, `FSAVE` — are *not* on that list and are not a gap: each is two
//!   instructions, and since `9b9cf9b` gave `WAIT` a dispatch arm the prefix
//!   executes and the `FN` form behind it runs. `FSAVE`/`FRSTOR` are missing
//!   for their own reason, above, not for the prefix's.
//!
//!   Nothing here can cover an instruction that does not run; they are listed
//!   so the next probe's count has something to be measured against.

#![cfg(test)]

use iced_x86::code_asm::*;

use crate::{
    BRANCH_NOT_TAKEN, BRANCH_TAKEN, CF, Case, Harness, OF, PF, SF, X87_DST, X87_ENV, X87_SRC_A,
    X87_SRC_B, ZF, asm,
};

/// A second destination slot, for the sequences that store twice.
const X87_DST2: i32 = X87_DST + 0x10;

/// Assemble a sequence that addresses the scratch page through RSP.
///
/// Unlike `transfers.rs` these need no anchor: every address here is an offset
/// from the stack pointer, which both engines are given the same value for, so
/// nothing engine-specific enters the comparison.
fn seq(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    asm(f)
}

// ---------------------------------------------------------------------------
// Load and store, at both memory widths and in both directions. What these pin
// is the format conversion: the stack holds one representation and memory holds
// another, so a load followed by a store is a round trip through it, and a load
// at one width followed by a store at the other is the conversion itself.
// ---------------------------------------------------------------------------

#[test]
fn load_and_store_round_trips() {
    let cases = vec![
        Case::x87(
            "fld m64fp; fstp m64fp",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
        Case::x87(
            "fld m32fp; fstp m32fp",
            32,
            seq(|a| {
                a.fld(dword_ptr(rsp + X87_SRC_A))?;
                a.fstp(dword_ptr(rsp + X87_DST))
            }),
        ),
        // Widening: a single loaded and stored as a double is exact, so any
        // difference is a conversion mistake rather than a rounding one.
        Case::x87(
            "fld m32fp; fstp m64fp",
            32,
            seq(|a| {
                a.fld(dword_ptr(rsp + X87_SRC_A))?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
        // Narrowing: this one *does* round, and it is where the overflow to
        // infinity and the underflow to a denormal live.
        Case::x87(
            "fld m64fp; fstp m32fp",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fstp(dword_ptr(rsp + X87_DST))
            }),
        ),
        // FST does not pop, so the second store must find the same value still
        // on the stack — which is the whole difference between the two.
        Case::x87(
            "fld m64fp; fst m64fp; fstp m64fp",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fst(qword_ptr(rsp + X87_DST))?;
                a.fstp(qword_ptr(rsp + X87_DST2))
            }),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// The integer conversions. FIST is the single most common x87 instruction in
// the VMProtect x86 runtime, and it is where the two rules that are not an `as`
// cast live: an unrepresentable result is the integer indefinite rather than a
// saturated value, and rounding is to nearest with ties to even. At 16 bits the
// indefinite is 0x8000, so a great many perfectly ordinary doubles land on it.
//
// The generated operands are IEEE-754 draws, so the infinities, the NaNs and
// the values past 2^31 all reach these — which is exactly the population where
// a saturating cast and the architecture disagree.
// ---------------------------------------------------------------------------

#[test]
fn integer_stores() {
    let cases = vec![
        Case::x87(
            "fld m64fp; fist m16int",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fist(word_ptr(rsp + X87_DST))
            }),
        ),
        Case::x87(
            "fld m64fp; fist m32int",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fist(dword_ptr(rsp + X87_DST))
            }),
        ),
        // FISTP pops; running two of them proves the pop happened, because the
        // second store has to find the *other* operand on top.
        Case::x87(
            "fld m64fp x2; fistp m32int x2",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fld(qword_ptr(rsp + X87_SRC_B))?;
                a.fistp(dword_ptr(rsp + X87_DST))?;
                a.fistp(dword_ptr(rsp + X87_DST2))
            }),
        ),
        Case::x87(
            "fld m64fp; fistp m16int",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fistp(word_ptr(rsp + X87_DST))
            }),
        ),
        Case::x87(
            "fld m64fp; fistp m64int",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fistp(qword_ptr(rsp + X87_DST))
            }),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// FILD, and the round trip back out through FIST.
///
/// The operands are drawn as integers rather than floats — there is no NaN to
/// feed an integer load — and the round trip is exact at 16 and 32 bits, so any
/// difference there is a conversion mistake rather than a rounding one.
#[test]
fn integer_loads() {
    let cases = vec![
        Case::x87(
            "fild m16int; fistp m32int",
            64,
            seq(|a| {
                a.fild(word_ptr(rsp + X87_SRC_A))?;
                a.fistp(dword_ptr(rsp + X87_DST))
            }),
        )
        .integer_sources(),
        Case::x87(
            "fild m32int; fistp m64int",
            64,
            seq(|a| {
                a.fild(dword_ptr(rsp + X87_SRC_A))?;
                a.fistp(qword_ptr(rsp + X87_DST))
            }),
        )
        .integer_sources(),
        // Sign extension: a negative doubleword must come back out negative at
        // the wider width, which an unsigned read would get wrong for exactly
        // half the draws.
        Case::x87(
            "fild m32int; fstp m64fp",
            64,
            seq(|a| {
                a.fild(dword_ptr(rsp + X87_SRC_A))?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        )
        .integer_sources(),
        Case::x87(
            "fild m16int; fstp m64fp",
            64,
            seq(|a| {
                a.fild(word_ptr(rsp + X87_SRC_A))?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        )
        .integer_sources(),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// The constants, and the stack discipline that reveals whether a push really
/// moved TOP. Two loads then two pops must come back in the opposite order;
/// an implementation that treated the stack as a single register would store
/// the same value twice.
#[test]
fn constants_and_stack_order() {
    let cases = vec![
        Case::x87(
            "fldz; fld1; fstp m64fp x2",
            64,
            seq(|a| {
                a.fldz()?;
                a.fld1()?;
                a.fstp(qword_ptr(rsp + X87_DST))?;
                a.fstp(qword_ptr(rsp + X87_DST2))
            }),
        ),
        Case::x87(
            "fld m64fp x2; fstp m64fp x2",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fld(qword_ptr(rsp + X87_SRC_B))?;
                a.fstp(qword_ptr(rsp + X87_DST))?;
                a.fstp(qword_ptr(rsp + X87_DST2))
            }),
        ),
        // FLD ST(i) reads the source *before* the push, so `fld st(1)` after two
        // loads duplicates the older of the two, not the newer. Getting the
        // order wrong here is invisible unless the two differ, which is why the
        // sequence loads both operands rather than one twice.
        Case::x87(
            "fld m64fp x2; fld st(1); fstp m64fp x3",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fld(qword_ptr(rsp + X87_SRC_B))?;
                a.fld(st1)?;
                a.fstp(qword_ptr(rsp + X87_DST))?;
                a.fstp(qword_ptr(rsp + X87_DST2))?;
                a.fstp(qword_ptr(rsp + X87_DST2 + 0x10))
            }),
        ),
        // FST ST(i) copies without popping; FSTP ST(i) copies then pops, so the
        // slot it names is the one *before* TOP moves.
        Case::x87(
            "fld m64fp x2; fst st(2); fstp m64fp x2",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fld(qword_ptr(rsp + X87_SRC_B))?;
                a.fst(st2)?;
                a.fstp(qword_ptr(rsp + X87_DST))?;
                a.fstp(qword_ptr(rsp + X87_DST2))
            }),
        ),
        Case::x87(
            "fld m64fp x2; fstp st(2); fstp m64fp",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fld(qword_ptr(rsp + X87_SRC_B))?;
                a.fstp(st2)?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// Arithmetic.
//
// These need one thing the other cases do not: the *precision control* field of
// the control word set to double. The hardware computes on an 80-bit stack with
// a 64-bit significand and remu64 computes in `f64`, so the same addition
// rounded once at 64 bits and again at 53 on the way to memory is not always
// the same number as one rounded at 53 directly — classic double rounding.
// Precision control exists precisely to make the FPU round each result to 53
// bits as it goes, which is what remu64's `f64` arithmetic already does, so
// setting it makes the two models agree wherever the *significand* was the only
// thing between them.
//
// It does not close the exponent range, which stays 15 bits whatever PC says,
// and that is not a footnote — it is the residual divergence, measured:
//
// - **Above the top.** A result that overflows `f64` stays finite in a register
//   and only becomes an infinity at the store, where remu64 produced one
//   outright. Both paths apply the same threshold to the same 53-bit value, so
//   this one costs nothing in practice.
// - **Below the bottom, and this one does cost something.** A result under
//   `2^-1022` sits in a register as a *normal* 53-bit value with a small
//   exponent, and `FSTP m64fp` rounds it a second time onto the subnormal grid.
//   remu64 rounds once, straight to the subnormal. That is a double rounding
//   PC cannot remove, and the two answers differ by one ulp whenever the first
//   rounding lands on a halfway point of the second's grid.
//
// Only multiplication and division can reach it. If `a ± b` falls in the
// subnormal range the operation is exact — every representable value down
// there is a multiple of `2^-1074` and so is their difference — so `FADD`,
// `FSUB`, `FSUBR` and `FSCALE`'s exact scaling round once on both engines.
// `FSQRT` of a subnormal is about `2^-537`, comfortably normal, and `FSQRT` of
// a zero is exact, so it never produces an inexact subnormal at all. Products
// and quotients have no such protection.
//
// Measured rather than asserted, over 1,000,000 draws of this file's own
// generator per operation at `0x027F`: `FMUL` diverged 3 times and `FDIV` 2,
// every one of them in the subnormal range and every one of them by exactly one
// ulp. `FADD`, `FSUB` and `FSUBR` diverged 0 times against 87,402, 94,232 and
// 94,232 subnormal results drawn; `FSCALE` 0 against 123,978; `FDIVR` 0 against
// 13,593; `FSQRT` 0 against 0 subnormal results, which is the argument above
// showing up as a measurement. So the products and quotients declare
// `double_rounded_slot` and nothing else does — the window is opened exactly
// where it was proved to be needed, and the rest of the roster stays byte for
// byte. `subnormal_quotient_double_rounds_on_the_hardware` below pins one such
// draw so the limit is a checked fact rather than this paragraph.
//
// What none of this buys is agreement at the control word real programs
// actually run under. See that test's sibling,
// `default_precision_control_double_rounds_on_the_hardware`, and the note on
// `FpuState::st_regs` in `cpu.rs`, for the rate at PC = 64.
// ---------------------------------------------------------------------------

/// Round to 53-bit significands, all exceptions masked, round-to-nearest.
///
/// The PC field is bits 9:8, and `0x027F` puts `10b` there — double precision,
/// a 53-bit significand. `11b` (`0x037F`) is double *extended*, the 64-bit
/// significand the FPU powers up in and every real program runs under; `00b`
/// (`0x007F`) is single and `01b` is reserved. Nothing else in the word moves:
/// bits 5:0 mask all six exceptions and RC in bits 11:10 stays at
/// round-to-nearest-even.
///
/// The name is load-bearing, so it is worth saying what happens if it is wrong.
/// Neither figure below is measured by a committed test: every roster in this
/// file runs at PC = 53 through [`use_double_precision`], so both came from a
/// throwaway counting harness driving these same sequences and this same
/// generator at the other two control words.
///
/// At `0x037F` the hardware rounds every result at 64 bits and the store rounds
/// again at 53. Over 100,000 draws per operation, `FDIV` diverged on 2.18% of
/// them, `FSQRT` on 2.47%, `FDIVR` on 0.17% and `FMUL` on 0.001% — all one ulp,
/// all in the *normal* range, none of them a remu64 bug. At `0x017F`, the
/// reserved encoding, this host rounds narrower still: three of the six memory
/// cases diverge instead of one, `fdiv` at draw 50 and `fdivr` at draw 279 —
/// and `fsub`, which diverged on neither of the other two settings, at draw
/// 51,735.
const CW_DOUBLE_PRECISION: i32 = 0x027F;

/// Emit the control-word load the arithmetic cases open with.
fn use_double_precision(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.mov(word_ptr(rsp + X87_DST2), CW_DOUBLE_PRECISION)?;
    a.fldcw(word_ptr(rsp + X87_DST2))
}

/// `op` applied to the generated pair, stored back out for comparison.
fn arith_case(
    name: &str,
    encode: impl Fn(&mut CodeAssembler) -> Result<(), IcedError> + 'static,
) -> Case {
    Case::x87(
        name.to_string(),
        64,
        seq(move |a| {
            use_double_precision(a)?;
            a.fld(qword_ptr(rsp + X87_SRC_B))?;
            a.fld(qword_ptr(rsp + X87_SRC_A))?;
            encode(a)?;
            a.fstp(qword_ptr(rsp + X87_DST))
        }),
    )
}

#[test]
fn arithmetic_against_a_register() {
    let cases = vec![
        arith_case("fadd st(0), st(1)", |a| a.fadd_2(st0, st1)),
        arith_case("fsub st(0), st(1)", |a| a.fsub_2(st0, st1)),
        arith_case("fsubr st(0), st(1)", |a| a.fsubr_2(st0, st1)),
        arith_case("fmul st(0), st(1)", |a| a.fmul_2(st0, st1)).double_rounded_slot(X87_DST),
        arith_case("fdiv st(0), st(1)", |a| a.fdiv_2(st0, st1)).double_rounded_slot(X87_DST),
        arith_case("fdivr st(0), st(1)", |a| a.fdivr_2(st0, st1)).double_rounded_slot(X87_DST),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// The memory forms, which are what the VMProtect runtime actually emits —
/// `fsub st, qword ptr [edx+41h]` is the shape that blocked a gate.
#[test]
fn arithmetic_against_memory() {
    let cases = vec![
        Case::x87(
            "fadd m64fp",
            64,
            seq(|a| {
                use_double_precision(a)?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fadd(qword_ptr(rsp + X87_SRC_B))?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
        Case::x87(
            "fsub m64fp",
            64,
            seq(|a| {
                use_double_precision(a)?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fsub(qword_ptr(rsp + X87_SRC_B))?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
        Case::x87(
            "fsubr m64fp",
            64,
            seq(|a| {
                use_double_precision(a)?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fsubr(qword_ptr(rsp + X87_SRC_B))?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
        Case::x87(
            "fmul m32fp",
            32,
            seq(|a| {
                use_double_precision(a)?;
                a.fld(dword_ptr(rsp + X87_SRC_A))?;
                a.fmul(dword_ptr(rsp + X87_SRC_B))?;
                a.fstp(dword_ptr(rsp + X87_DST))
            }),
        ),
        Case::x87(
            "fdiv m64fp",
            64,
            seq(|a| {
                use_double_precision(a)?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fdiv(qword_ptr(rsp + X87_SRC_B))?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        )
        .double_rounded_slot(X87_DST),
        Case::x87(
            "fdivr m64fp",
            64,
            seq(|a| {
                use_double_precision(a)?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fdivr(qword_ptr(rsp + X87_SRC_B))?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        )
        .double_rounded_slot(X87_DST),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// The `ST(i), ST(0)` direction and the popping forms, which are where the
/// destination is *not* the top of the stack and where FSUB and FSUBR are most
/// easily confused with each other.
#[test]
fn arithmetic_into_a_lower_slot() {
    let cases = vec![
        arith_case("fsub st(1), st(0)", |a| {
            a.fsub_2(st1, st0)?;
            a.fstp(st0)
        }),
        arith_case("fsubr st(1), st(0)", |a| {
            a.fsubr_2(st1, st0)?;
            a.fstp(st0)
        }),
        arith_case("faddp st(1), st(0)", |a| a.faddp(st1, st0)),
        arith_case("fsubp st(1), st(0)", |a| a.fsubp(st1, st0)),
        arith_case("fsubrp st(1), st(0)", |a| a.fsubrp(st1, st0)),
        arith_case("fmulp st(1), st(0)", |a| a.fmulp(st1, st0)).double_rounded_slot(X87_DST),
        arith_case("fdivp st(1), st(0)", |a| a.fdivp(st1, st0)).double_rounded_slot(X87_DST),
        arith_case("fdivrp st(1), st(0)", |a| a.fdivrp(st1, st0)).double_rounded_slot(X87_DST),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// Where the `f64` stack stops being the hardware — pinned, not described.
//
// The two tests below are the only places in this file that assert remu64 and
// the host *disagree*. Both name their operands, so neither is a fuzz result
// that has to be re-found; both assert the hardware's answer as well as
// remu64's, so a host that behaved differently would be reported rather than
// absorbed; and both fail the day someone widens `FpuState::st_regs` past
// `f64`, which is the point. A comment saying "remu64's x87 is double
// precision" goes stale in silence. These do not.
// ---------------------------------------------------------------------------

/// Run one hand-built x87 sequence on both engines with `a` at [`X87_SRC_A`]
/// and `b` at [`X87_SRC_B`], and return the `m64fp` each stored at [`X87_DST`].
fn both_engines(insn: &[u8], a: u64, b: u64) -> (u64, u64) {
    use crate::oracle::{NativeOracle, STACK_HI, STACK_LO, STACK_OFF};
    use crate::remu;
    use crate::state::{RSP_INDEX, X86State};

    let mut oracle = NativeOracle::new();
    oracle
        .compile(insn, false)
        .expect("JIT the pinned sequence");
    let data_base = oracle.data_base();

    let mut input = X86State::zeroed();
    input.gpr[RSP_INDEX] = oracle.stack_pointer();
    let mut stack = vec![0u8; STACK_HI - STACK_LO];
    for (slot, value) in [(X87_SRC_A, a), (X87_SRC_B, b)] {
        let at = (STACK_OFF as i32 + slot) as usize - STACK_LO;
        stack[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    let (_, native_stack) = oracle.run(&input, &stack);
    let (_, emulated_stack, _) =
        remu::run(insn, &input, data_base, &stack, false).expect("remu64 runs the pinned sequence");
    let at = (STACK_OFF as i32 + X87_DST) as usize - STACK_LO;
    let read = |bytes: &[u8]| u64::from_le_bytes(bytes[at..at + 8].try_into().expect("eight"));
    (read(&native_stack), read(&emulated_stack))
}

/// The draw the 100,000-iteration run found, at the roster's own control word.
///
/// `-0x1.ffffffffffffep-1023 / 2.7516439910684216` — the largest-magnitude
/// subnormal over a value just over 2.75 — has an exact quotient whose 53-bit
/// rounding sits exactly on a halfway point of the subnormal grid it then has
/// to be stored onto. The hardware rounds there twice and lands on `…8c`;
/// remu64 rounds once and lands on `…8b`. Both are one ulp from each other and
/// remu64's is the correctly-rounded one — it is the hardware that is carrying
/// a double rounding, which is exactly what a 53-bit-significand register with
/// a 15-bit exponent does to a subnormal result.
///
/// This is the residual `double_rounded_slot` exists for. If it ever stops
/// holding, the emulator's stack is no longer an `f64` and the window above it
/// should go with it.
#[test]
fn subnormal_quotient_double_rounds_on_the_hardware() {
    let insn = seq(|a| {
        use_double_precision(a)?;
        a.fld(qword_ptr(rsp + X87_SRC_A))?;
        a.fdiv(qword_ptr(rsp + X87_SRC_B))?;
        a.fstp(qword_ptr(rsp + X87_DST))
    });
    let (hardware, remu) = both_engines(&insn, 0x800f_ffff_ffff_ffff, 0x4006_035d_ecbe_fd85);

    assert_eq!(
        hardware, 0x8005_d090_8d82_8e8c,
        "the host's PC=53 fdiv should double-round this quotient onto the subnormal grid"
    );
    assert_eq!(
        remu, 0x8005_d090_8d82_8e8b,
        "remu64 should round this quotient once, straight to f64"
    );
    // The window `double_rounding_diff` opens, stated as the property it is:
    // same sign, both in the subnormal range, one ulp apart.
    assert_eq!(hardware >> 63, remu >> 63, "the sign is not in question");
    assert!(
        (hardware & 0x7fff_ffff_ffff_ffff) < 0x0010_0000_0000_0000,
        "the whole effect lives below the smallest normal"
    );
    assert_eq!(hardware.abs_diff(remu), 1, "and it is one ulp, never more");
}

/// The same instruction at the control word real programs actually use.
///
/// Nothing sets PC to 53 by itself: `FNINIT` and the power-up state both give
/// `0x037F`, a 64-bit significand, and Windows leaves it there. `2^31` divided
/// by the double immediately below `2^31` is a little over one; the hardware
/// rounds that at 64 bits, which lands on exactly `1.0`, and the store to
/// `m64fp` keeps it. remu64 rounds once at 53 bits and gets the next double up.
///
/// So this is not an exotic corner. Over 100,000 draws of this file's generator
/// at `0x037F`, `FDIV` diverged on 2.18% of them, `FSQRT` on 2.47%, `FDIVR` on
/// 0.17% and `FMUL` on 0.001% — always by one ulp, and in the *normal* range,
/// where the subnormal window above does not apply and could not help. That is
/// the honest scope of remu64's x87: exact at PC = 53 outside the subnormals,
/// one ulp adrift at the setting the hardware boots in. Closing it needs an
/// 80-bit significand in `FpuState`, not a wider tolerance here.
#[test]
fn default_precision_control_double_rounds_on_the_hardware() {
    let insn = seq(|a| {
        a.fld(qword_ptr(rsp + X87_SRC_A))?;
        a.fdiv(qword_ptr(rsp + X87_SRC_B))?;
        a.fstp(qword_ptr(rsp + X87_DST))
    });
    // 2^31 / (2^31 - 2^-22).
    let (hardware, remu) = both_engines(&insn, 0x41e0_0000_0000_0000, 0x41df_ffff_ffff_ffff);

    assert_eq!(
        hardware, 0x3ff0_0000_0000_0000,
        "the host's default PC=64 fdiv rounds this quotient to exactly 1.0"
    );
    assert_eq!(
        remu, 0x3ff0_0000_0000_0001,
        "remu64 rounds once at 53 bits and gets the next double above 1.0"
    );
    assert!(
        (hardware & 0x7fff_ffff_ffff_ffff) > 0x0010_0000_0000_0000,
        "and it happens in the normal range, which no subnormal window covers"
    );
}

// ---------------------------------------------------------------------------
// The exact/algebraic unary and stack-control instructions. FABS/FCHS are
// bit-level and exact by construction; FSQRT and FRNDINT need the same
// double-precision control word the binary arithmetic above needs, for the
// same double-rounding reason. FSCALE is exact algebra over ST(0) and ST(1)
// and needs it too. FXCH is pure stack bookkeeping.
// ---------------------------------------------------------------------------

#[test]
fn unary_operations() {
    let cases = vec![
        Case::x87(
            "fabs",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fabs()?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
        Case::x87(
            "fchs",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fchs()?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
        Case::x87(
            "fsqrt",
            64,
            seq(|a| {
                use_double_precision(a)?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fsqrt()?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
        Case::x87(
            "frndint",
            64,
            seq(|a| {
                use_double_precision(a)?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.frndint()?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

#[test]
fn fscale_and_fxch() {
    let cases = vec![
        // ST(0) = A, ST(1) = B: FSCALE multiplies A by 2^trunc(B).
        arith_case("fscale", |a| a.fscale()),
        // ST(0) = A, ST(1) = B going in; the store after the swap must come
        // back as B, not A, or the exchange did not happen.
        Case::x87(
            "fxch st(1)",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_B))?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fxch(st0, st1)?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// The transcendentals — F2XM1, FYL2X, FSIN, FCOS, FSINCOS, FPTAN, FPATAN.
//
// # What is compared, and on whose authority
//
// Not bit for bit, and not everything. The hardware computes these in the
// 80-bit extended format and rounds once; this engine's stack is an `f64` and
// there is no 80-bit intermediate here to round from, so the last bits of a
// finite result are two different numbers by construction. The split is the one
// [`Approx`] makes for `RCP*`/`RSQRT*` — pin what the architecture pins, and
// say plainly where it declines to — applied to the scratch page instead of to
// a vector register:
//
// * every result that is a **NaN, an infinity or a zero** is compared **bit for
//   bit, sign and payload included**. These are the rows of each instruction's
//   special-value table, they are exactly specified, and they are precisely
//   where a handler built on a host math library goes wrong. Every one of the
//   divergences this roster found on its first run was one of these;
// * a **finite non-zero** result is compared under [`TRANSCENDENTAL_BOUND`] for
//   the four functions where the hardware is a usable reference, and **not
//   compared at all** for the four where it is not. Which is which, and why, is
//   the next section.
//
// # Why the host is not a reference for FSIN, FCOS, FSINCOS and FPTAN's values
//
// x87's trigonometric argument reduction uses a 66-bit approximation to pi. The
// error it introduces into the reduced argument grows in proportion to the
// operand: around 2^62 it is a sizeable fraction of a radian, and the answer is
// wrong in its first digit — not because the silicon is faulty but because that
// is what the instruction was specified to do, and Intel documents the accuracy
// loss. Rust's `sin` reduces at full precision and does not lose it. The
// generator draws operands across the whole IEEE range, so a value comparison
// against the host here would be measuring the *host's* documented inaccuracy
// and calling remu64 wrong for not reproducing it. Measured on the first run:
// `FSIN(-2^31)` differs by 6.8e-13 relative, and it gets worse from there
// without bound.
//
// So these four are gated on their specified rows only, and `unpinned_slot`
// says so at each case. Their values keep the hand tests in
// `x87_transcendental_test.rs`, which check against the mathematically-correct
// answer — a real reference, unlike the host — on chosen arguments.
//
// `FYL2X`, `FYL2XP1`, `FPATAN` and `F2XM1` have no argument reduction and no
// such problem, so their values *are* compared, under the bound.
//
// # Staying inside the defined domain
//
// Two of these have one, and outside it the SDM says the result is *undefined*
// — so a case that fed an arbitrary draw to them would be comparing two
// implementations' arbitrary choices. Measured, they differ: `F2XM1(2^63)`
// leaves the operand untouched on this hardware, where the plain `exp2`
// overflows to infinity. Neither is wrong.
//
// Both cases therefore reduce their operand into the domain first, with an
// `FPREM` against a constant the two engines hold *identically* — which is why
// the divisor is built from `FLD1` and exact doublings rather than loaded with
// `FLDPI`: `1.0`, `4.0` and their quotient are the same number in `f64` and in
// the 80-bit format, where pi is not. `FPREM` itself is exact and separately
// gated (see `partial_remainders`), so the reduced argument is bit-identical in
// both engines and the transcendental is the only thing under test.
//
// * `F2XM1` is defined on [-1, +1]: reduced by `FPREM` against 1.0.
// * `FYL2XP1` is defined on [-(1 - sqrt(2)/2), sqrt(2) - 1], about ±0.29 to
//   ±0.41: reduced against 0.25, comfortably inside.
//
// `FYL2X` needs no reduction — its domain is the whole of [0, +inf) and a
// negative operand is a *defined* invalid operation, not an undefined result.
// `FPATAN` has no domain restriction at all.
//
// # The stack shape, and why every slot is stored
//
// Four of these move the stack, and moving it wrongly is the characteristic
// bug: the SDM's wording for `FYL2X` ("ST(1) := ST(1) * log2(ST(0)); pop") is
// easy to implement as a write to ST(0) followed by a pop, which loses the
// answer entirely. So each case stores every slot the instruction should have
// left behind, and `FSINCOS`/`FPTAN` push a sentinel `FLDZ` underneath first.
//
// That sentinel is load-bearing rather than tidy. On an out-of-range draw those
// two leave the stack *untouched*, so the sequence's second `FSTP` would pop a
// register that was never written — a stack underflow, whose masked result
// remu64 does not model and whose value therefore diverges for a reason that
// has nothing to do with the instruction under test. With the sentinel both
// paths pop two real registers. (Stack underflow stays on this file's
// "not covered" list, where it already was.)
// ---------------------------------------------------------------------------

type Trans = fn(&mut CodeAssembler) -> Result<(), IcedError>;

/// Reduce ST(0) by ST(1), driving `FPREM` to completion the way the SDM
/// prescribes — see `partial_remainders` for why a single `FPREM` is not
/// comparable across the two engines and this loop is.
fn reduce(a: &mut CodeAssembler) -> Result<(), IcedError> {
    let mut again = a.create_label();
    a.set_label(&mut again)?;
    a.fprem()?;
    a.fnstsw(ax)?;
    a.sahf()?;
    a.jp(again)
}

/// Push the exact constant 0.25, built out of `FLD1` and doublings so that both
/// engines hold bit-identical values throughout. See the section above on why
/// `FLDPI` would not do.
fn push_quarter(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.fld1()?; // 1
    a.fld1()?; // 1, 1
    a.faddp(st1, st0)?; // 2
    a.fld(st0)?; // 2, 2
    a.faddp(st1, st0)?; // 4
    a.fld1()?; // 1, 4
    a.fdivrp(st1, st0) // ST(1) := ST(0)/ST(1) = 1/4, then pop
}

/// `fld A; <op>; fstp` — one operand in, one value out.
fn transcendental_1(name: &'static str, op: Trans) -> Case {
    Case::x87(
        name,
        64,
        seq(|a| {
            a.fld(qword_ptr(rsp + X87_SRC_A))?;
            op(a)?;
            a.fstp(qword_ptr(rsp + X87_DST))
        }),
    )
}

/// `fld B; fld A; <op>; fstp` — ST(0) = A and ST(1) = B going in, one value out.
fn transcendental_2(name: &'static str, op: Trans) -> Case {
    Case::x87(
        name,
        64,
        seq(|a| {
            a.fld(qword_ptr(rsp + X87_SRC_B))?;
            a.fld(qword_ptr(rsp + X87_SRC_A))?;
            op(a)?;
            a.fstp(qword_ptr(rsp + X87_DST))
        }),
    )
    .approximate_slot(X87_DST)
}

/// A transcendental that pushes, over a sentinel zero: two slots come back on
/// both the computed and the out-of-range path, and both are stored.
fn transcendental_pair(name: &'static str, op: Trans, exact_top: bool) -> Case {
    let case = Case::x87(
        name,
        64,
        seq(|a| {
            a.fldz()?;
            a.fld(qword_ptr(rsp + X87_SRC_A))?;
            op(a)?;
            a.fstp(qword_ptr(rsp + X87_DST))?;
            a.fstp(qword_ptr(rsp + X87_DST2))
        }),
    )
    .unpinned_slot(X87_DST2);
    // FPTAN pushes the exact constant 1.0 — or, out of range, leaves the
    // operand — so its ST(0) is held to the byte. FSINCOS pushes a cosine.
    if exact_top {
        case
    } else {
        case.unpinned_slot(X87_DST)
    }
}

#[test]
fn transcendentals() {
    let cases = vec![
        // Reduced into [-1, +1] by FPREM against 1.0; the divisor is stored
        // afterwards too, where it must still be exactly 1.0.
        Case::x87(
            "f2xm1 (argument reduced into [-1, 1])",
            64,
            seq(|a| {
                a.fld1()?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                reduce(a)?;
                a.f2xm1()?;
                a.fstp(qword_ptr(rsp + X87_DST))?;
                a.fstp(qword_ptr(rsp + X87_DST2))?;
                a.xor(eax, eax)
            }),
        )
        .approximate_slot(X87_DST)
        .defined(CF | PF | ZF | SF | OF),
        transcendental_2("fyl2x", |a| a.fyl2x()),
        // Reduced into ±0.25 by FPREM, inside FYL2XP1's defined domain.
        Case::x87(
            "fyl2xp1 (argument reduced into ±0.25)",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_B))?; // the multiplier, ends as ST(1)
                push_quarter(a)?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                reduce(a)?;
                a.fstp(st1)?; // drop the divisor, keep the remainder
                a.fyl2xp1()?;
                a.fstp(qword_ptr(rsp + X87_DST))?;
                a.xor(eax, eax)
            }),
        )
        .approximate_slot(X87_DST)
        .defined(CF | PF | ZF | SF | OF),
        transcendental_2("fpatan", |a| a.fpatan()),
        transcendental_1("fsin", |a| a.fsin()).unpinned_slot(X87_DST),
        transcendental_1("fcos", |a| a.fcos()).unpinned_slot(X87_DST),
        transcendental_pair("fsincos", |a| a.fsincos(), false),
        transcendental_pair("fptan", |a| a.fptan(), true),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// FPREM / FPREM1 — the partial remainder, driven to completion.
//
// # Why a loop, and what that settles about C2
//
// A single `FPREM` is *not* comparable against hardware, and the reason is the
// instruction's defining feature rather than any limitation of this harness.
// The architectural `FPREM` reduces at most 63 bits of exponent difference per
// execution; when more remains it leaves a **partial** remainder in ST(0) and
// reports "not finished" in C2, and the caller is required to loop until C2 is
// clear. remu64 reduces fully in one step — its stack is an `f64` and its
// remainder is a single `fmod`, so there is no wider exponent range for the
// gap to hide in — and therefore always reports C2 = 0.
//
// So on a draw whose operands differ by 64 or more binary exponents, one
// `FPREM` leaves two different values in ST(0): the hardware's intermediate and
// remu64's final answer. Both are correct; they are answers to different
// questions.
//
// The loop below asks the *same* question of both. It is the idiom the SDM
// itself prescribes — `fprem; fnstsw ax; sahf; jp` — because `SAHF` lands C2 on
// PF, and it terminates at the fully-reduced remainder on either engine: after
// however many iterations the hardware needs, and after exactly one on remu64.
// Comparing there compares the thing both engines agree is the answer.
//
// That is also the whole of what remu64's C2 = 0 is claimed to be. It is not an
// approximation of the hardware's C2 — it is the correct report for a reduction
// that genuinely did complete, and it is correct precisely *because* the
// reduction completed. What it does not reproduce is the hardware's
// intermediate state, and a program that reads ST(0) without testing C2 would
// see the difference. Such a program is wrong by the SDM's own instruction
// description, so nothing here pretends to match it; `x87_state_test.rs` pins
// C2 = 0 directly, and this says what that buys.
//
// The second `FSTP` is not decoration: `FPREM` must leave ST(1) alone, and a
// handler that wrote the divisor instead of the dividend produces a plausible
// ST(0) on many draws.
//
// `XOR EAX, EAX` closes each sequence so both engines finish on identical
// flags whatever the loop did with them, and AF drops out of the comparison
// because XOR leaves it undefined. Without it the comparison would be reading
// `SAHF`'s image of a status word whose precision and underflow bits this
// engine does not model.
// ---------------------------------------------------------------------------

fn prem_case(name: &'static str, op: fn(&mut CodeAssembler) -> Result<(), IcedError>) -> Case {
    Case::x87(
        name,
        64,
        seq(|a| {
            let mut again = a.create_label();
            a.fld(qword_ptr(rsp + X87_SRC_B))?;
            a.fld(qword_ptr(rsp + X87_SRC_A))?;
            a.set_label(&mut again)?;
            op(a)?;
            a.fnstsw(ax)?;
            a.sahf()?;
            a.jp(again)?;
            a.fstp(qword_ptr(rsp + X87_DST))?;
            a.fstp(qword_ptr(rsp + X87_DST2))?;
            a.xor(eax, eax)
        }),
    )
    .defined(CF | PF | ZF | SF | OF)
}

#[test]
fn partial_remainders() {
    let cases = vec![
        prem_case("fprem (looped to completion)", |a| a.fprem()),
        prem_case("fprem1 (looped to completion)", |a| a.fprem1()),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// FCMOVcc — the whole family, eight conditions.
//
// These read *EFLAGS*, not the FPU status word, which is the reason the family
// exists: `FCOMI` leaves its answer in CF/ZF/PF and an `FCMOVcc` acts on it
// with no `FNSTSW AX; SAHF` round trip. The oracle transfers RFLAGS as an
// input, so each draw hands both engines the same incoming condition and the
// sequence needs no comparison of its own to set one up.
//
// # Why each case ends in the matching Jcc
//
// Two reasons, and neither is decoration.
//
// The first is coverage. A conditional move whose condition happened to be
// false on every draw agrees with the hardware no matter what remu64 does with
// it — the same failure `branches.rs` exists to rule out. Appending the
// branch-witness tail makes these `Case::branch` cases, so `Harness::finish`
// refuses any of them that did not go both ways. The condition is *proved*
// exercised rather than assumed to be.
//
// The second is that it pins the two condition evaluations against each other.
// `FCMOVB` and `JB` are separate pieces of code in this engine reading the same
// flag, and the sequence stores the moved value *and* the branch witness, so a
// case where they disagree fails even though each alone might not.
//
// Both `FSTP` stores are kept: a wrong-direction move — writing `ST(i)` from
// `ST(0)` instead of the other way round — leaves the correct value in `ST(0)`
// and the wrong one underneath it, and only the second store can see that.
// ---------------------------------------------------------------------------

type Fcmov = fn(&mut CodeAssembler) -> Result<(), IcedError>;
type Jcc = fn(&mut CodeAssembler, CodeLabel) -> Result<(), IcedError>;

/// `fld B; fld A; fcmovcc st(0), st(1); fstp; fstp;` then the branch-witness
/// tail from `branches.rs`, under the *same* condition.
fn fcmov_case(name: &'static str, mov: Fcmov, jcc: Jcc) -> Case {
    Case::x87(
        name,
        64,
        seq(|a| {
            let mut taken = a.create_label();
            let mut end = a.create_label();

            a.fld(qword_ptr(rsp + X87_SRC_B))?;
            a.fld(qword_ptr(rsp + X87_SRC_A))?;
            mov(a)?;
            a.fstp(qword_ptr(rsp + X87_DST))?;
            a.fstp(qword_ptr(rsp + X87_DST2))?;

            jcc(a, taken)?;
            a.mov(r15, BRANCH_NOT_TAKEN)?;
            a.jmp(end)?;
            a.set_label(&mut taken)?;
            a.mov(r15, BRANCH_TAKEN)?;
            a.set_label(&mut end)?;
            a.zero_bytes()
        }),
    )
    .branch()
}

#[test]
fn conditional_moves() {
    let cases = vec![
        fcmov_case(
            "fcmovb st(0), st(1)",
            |a| a.fcmovb(st0, st1),
            |a, l| a.jb(l),
        ),
        fcmov_case(
            "fcmove st(0), st(1)",
            |a| a.fcmove(st0, st1),
            |a, l| a.je(l),
        ),
        fcmov_case(
            "fcmovbe st(0), st(1)",
            |a| a.fcmovbe(st0, st1),
            |a, l| a.jbe(l),
        ),
        fcmov_case(
            "fcmovu st(0), st(1)",
            |a| a.fcmovu(st0, st1),
            |a, l| a.jp(l),
        ),
        fcmov_case(
            "fcmovnb st(0), st(1)",
            |a| a.fcmovnb(st0, st1),
            |a, l| a.jae(l),
        ),
        fcmov_case(
            "fcmovne st(0), st(1)",
            |a| a.fcmovne(st0, st1),
            |a, l| a.jne(l),
        ),
        fcmov_case(
            "fcmovnbe st(0), st(1)",
            |a| a.fcmovnbe(st0, st1),
            |a, l| a.ja(l),
        ),
        fcmov_case(
            "fcmovnu st(0), st(1)",
            |a| a.fcmovnu(st0, st1),
            |a, l| a.jnp(l),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// The constants. Each is pushed and immediately stored, so this pins the
/// bit pattern `std::f64::consts` produces against the hardware's, not
/// anything about the stack.
#[test]
fn constant_loads() {
    let cases = vec![
        Case::x87(
            "fldpi",
            64,
            seq(|a| {
                a.fldpi()?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
        Case::x87(
            "fldl2e",
            64,
            seq(|a| {
                a.fldl2e()?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
        Case::x87(
            "fldl2t",
            64,
            seq(|a| {
                a.fldl2t()?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
        Case::x87(
            "fldlg2",
            64,
            seq(|a| {
                a.fldlg2()?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
        Case::x87(
            "fldln2",
            64,
            seq(|a| {
                a.fldln2()?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// The compares. FCOM reports through the status word's C3/C2/C0, which only
// becomes visible to ordinary code through FNSTSW — so these sequences end in
// one, and the comparison is of AX. FCOMI reports in EFLAGS directly and needs
// no such round trip.
//
// The operands are IEEE-754 draws related by `gen_state`, so equality, the two
// one-ULP neighbours of it and NaN on either side all arrive by construction.
// That matters more here than anywhere else in this file: a compare on operands
// in general position answers "greater" or "less" every time and never reaches
// the equal or unordered encodings at all.
// ---------------------------------------------------------------------------

/// Load B then A, so ST(0) is A and ST(1) is B and the pair the generator
/// related is the pair being compared.
fn load_pair(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.fld(qword_ptr(rsp + X87_SRC_B))?;
    a.fld(qword_ptr(rsp + X87_SRC_A))
}

#[test]
fn compares_through_the_status_word() {
    let cases = vec![
        Case::x87(
            "fcom st(1); fnstsw ax",
            64,
            seq(|a| {
                load_pair(a)?;
                a.fcom_2(st0, st1)?;
                a.fnstsw(ax)
            }),
        ),
        Case::x87(
            "fcom m64fp; fnstsw ax",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fcom(qword_ptr(rsp + X87_SRC_B))?;
                a.fnstsw(ax)
            }),
        ),
        Case::x87(
            "fcom m32fp; fnstsw ax",
            32,
            seq(|a| {
                a.fld(dword_ptr(rsp + X87_SRC_A))?;
                a.fcom(dword_ptr(rsp + X87_SRC_B))?;
                a.fnstsw(ax)
            }),
        ),
        // FCOMP pops once and FCOMPP twice, so the TOP field FNSTSW reports is
        // what separates the three forms from each other.
        Case::x87(
            "fcomp st(1); fnstsw ax",
            64,
            seq(|a| {
                load_pair(a)?;
                a.fcomp_2(st0, st1)?;
                a.fnstsw(ax)
            }),
        ),
        Case::x87(
            "fcompp; fnstsw ax",
            64,
            seq(|a| {
                load_pair(a)?;
                a.fcompp()?;
                a.fnstsw(ax)
            }),
        ),
        // FUCOM differs from FCOM only in which NaN is an invalid operation, so
        // the two run side by side: same condition codes, different IE.
        Case::x87(
            "fucom st(1); fnstsw ax",
            64,
            seq(|a| {
                load_pair(a)?;
                a.fucom(st0, st1)?;
                a.fnstsw(ax)
            }),
        ),
        Case::x87(
            "fucomp st(1); fnstsw ax",
            64,
            seq(|a| {
                load_pair(a)?;
                a.fucomp(st0, st1)?;
                a.fnstsw(ax)
            }),
        ),
        Case::x87(
            "fucompp; fnstsw ax",
            64,
            seq(|a| {
                load_pair(a)?;
                a.fucompp()?;
                a.fnstsw(ax)
            }),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// The forms that write EFLAGS. These are compared through the flag comparison
/// every case already runs, so what they pin includes the half that is easy to
/// miss: OF, SF and AF are *cleared*, not preserved.
#[test]
fn compares_through_the_flags() {
    let cases = vec![
        Case::x87(
            "fcomi st(1)",
            64,
            seq(|a| {
                load_pair(a)?;
                a.fcomi(st0, st1)
            }),
        ),
        Case::x87(
            "fcomip st(1)",
            64,
            seq(|a| {
                load_pair(a)?;
                a.fcomip(st0, st1)
            }),
        ),
        Case::x87(
            "fucomi st(1)",
            64,
            seq(|a| {
                load_pair(a)?;
                a.fucomi(st0, st1)
            }),
        ),
        Case::x87(
            "fucomip st(1)",
            64,
            seq(|a| {
                load_pair(a)?;
                a.fucomip(st0, st1)
            }),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// The status word. FNSTSW is the only way the TOP field and the condition-code
// bits become visible to ordinary code, and it is how every x87 comparison
// reaches a conditional branch — so this is the x87 analogue of `branches.rs`
// checking that a flag reaches its consumer.
// ---------------------------------------------------------------------------

#[test]
fn status_word_reports_the_stack_top() {
    let mut cases = Vec::new();
    // After n pushes TOP is (8 - n) mod 8, which appears in bits 11-13. Running
    // every depth from zero to seven walks TOP through all eight of its values,
    // including the wrap from 0 back to 7 at the first push.
    for pushes in 0..8u32 {
        cases.push(Case::x87(
            format!("fld m64fp x{pushes}; fnstsw ax"),
            64,
            seq(|a| {
                for _ in 0..pushes {
                    a.fld(qword_ptr(rsp + X87_SRC_A))?;
                }
                a.fnstsw(ax)
            }),
        ));
    }
    // And through memory, which is a different encoding of the same read.
    cases.push(Case::x87(
        "fld m64fp x3; fnstsw m2byte",
        64,
        seq(|a| {
            for _ in 0..3 {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
            }
            a.fnstsw(word_ptr(rsp + X87_DST))
        }),
    ));
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// The control word, which decides how everything above rounds. FNSTCW must
/// report the live word rather than the reset value, and FLDCW must install
/// one.
///
/// The value loaded keeps all six exception masks set — an unmasked exception
/// inside the stub would raise #MF and take the process down — and leaves the
/// rounding-control field at round-to-nearest, which is the only mode remu64
/// models. What it does change is the infinity-control bit, which is
/// architecturally inert on anything since the 387 and therefore exactly the
/// bit that shows whether the word was *stored* rather than reconstructed.
#[test]
fn control_word_round_trip() {
    const SAFE_CW: i32 = 0x137F;
    let cases = vec![
        Case::x87(
            "fnstcw m2byte",
            64,
            seq(|a| a.fnstcw(word_ptr(rsp + X87_DST))),
        ),
        Case::x87(
            "fldcw m2byte; fnstcw m2byte",
            64,
            seq(|a| {
                a.mov(word_ptr(rsp + X87_DST), SAFE_CW)?;
                a.fldcw(word_ptr(rsp + X87_DST))?;
                a.fnstcw(word_ptr(rsp + X87_DST2))
            }),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// FNSTENV, and the idiom that makes it matter.
//
// `fldz; fnstenv [esp-0Ch]; pop eax` is how a packed binary finds its own
// address without a CALL, and it works because FNSTENV reports the address of
// the last *non-control* x87 instruction — the FLDZ — rather than its own. The
// FPU instruction pointer that carries it is an absolute code address, so it is
// a different number in each engine; the sequence normalises it the way
// `transfers.rs` does, by subtracting the sequence's own load address.
// ---------------------------------------------------------------------------

/// Blank the parts of the environment image that cannot be compared across two
/// engines, leaving the parts that can. The same erase-then-compare shape
/// `transfers.rs` uses for a return-address slot; MOV writes no flags.
///
/// Two groups go:
///
/// - **The address fields** — FIP and its selector at 12..20, FDP and its
///   selector at 20..28 — which hold the engine's own code and data addresses
///   and differ by construction. FIP is not thereby untested: the second case
///   below reads it first and compares it normalised, which is the only part of
///   it that means anything across two address spaces.
/// - **The upper half of each of the three 16-bit state fields**, at 2..4, 6..8
///   and 10..12. The SDM calls those bits reserved. This host writes all ones
///   into them and remu64 writes zeros, and neither is more correct than the
///   other — holding an emulator to one CPU's choice of reserved-bit fill is
///   the fast-string argument from `main.rs` again. The *low* halves, which are
///   the control, status and tag words themselves, stay in the comparison and
///   are the point of the case.
fn erase_incomparable_env_fields(a: &mut CodeAssembler) -> Result<(), IcedError> {
    for offset in [12, 16, 20, 24] {
        a.mov(dword_ptr(rsp + X87_ENV + offset), 0i32)?;
    }
    for offset in [2, 6, 10] {
        a.mov(word_ptr(rsp + X87_ENV + offset), 0i32)?;
    }
    Ok(())
}

#[test]
fn store_environment_reports_the_state_and_the_instruction_pointer() {
    let cases = vec![
        // The control, status and tag words, which occupy the first 12 bytes of
        // the image at four-byte spacing. Three loads leave TOP at 5 and three
        // tags non-empty, so none of the three words is at its reset value.
        Case::x87(
            "fld m64fp x3; fnstenv m28byte",
            64,
            seq(|a| {
                for _ in 0..3 {
                    a.fld(qword_ptr(rsp + X87_SRC_A))?;
                }
                a.fnstenv(ptr(rsp + X87_ENV))?;
                erase_incomparable_env_fields(a)
            }),
        ),
        // The GetEIP idiom. R14 receives the reported FIP minus this sequence's
        // own load address, which is the same number in both engines and is
        // zero exactly when FNSTENV reported the address of the FLDZ rather
        // than its own.
        Case::x87(
            "fldz; fnstenv m28byte; getEIP",
            64,
            seq(|a| {
                let mut here = a.create_label();
                a.set_label(&mut here)?;
                a.fldz()?;
                a.fnstenv(ptr(rsp + X87_ENV))?;
                a.mov(r14d, dword_ptr(rsp + X87_ENV + 12))?;
                a.lea(r13, qword_ptr(here))?;
                a.sub(r14d, r13d)?;
                a.mov(r13, 0i64)?;
                erase_incomparable_env_fields(a)
            }),
        )
        // SUB is what makes R14 comparable, and it writes the flags; they are
        // its flags rather than anything x87 computed, so there is nothing to
        // compare.
        .defined(0),
        // Which instructions update FIP at all. The engine keeps a list
        // (`updates_fpu_instruction_pointer` in `engine.rs`) and every entry on
        // it is a claim about the hardware, so the two additions that came with
        // `FCMOVcc` and `FNOP` are checked rather than asserted — as is `WAIT`'s
        // *absence*, which is the same kind of claim in the other direction.
        //
        // The shape is the GetEIP idiom again, with a second x87 instruction
        // between the `FLDZ` and the `FNSTENV`. R14 comes out zero when FIP
        // still names the `FLDZ`, and non-zero when the middle instruction
        // claimed it — so each case pins which of the two the hardware chose,
        // whichever that is, and a wrong list entry moves the number.
        fip_case("fnop updates FIP", |a| a.fnop()),
        fip_case("fcmovnu updates FIP", |a| a.fcmovnu(st0, st0)),
        fip_case("fwait leaves FIP alone", |a| a.wait()),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// `fldz; <op>; fnstenv`, reporting the FIP as an offset from the sequence's
/// own start so the two engines' different load addresses cancel. See the
/// GetEIP case above for the mechanism.
fn fip_case(name: &'static str, op: fn(&mut CodeAssembler) -> Result<(), IcedError>) -> Case {
    Case::x87(
        name,
        64,
        seq(|a| {
            let mut here = a.create_label();
            a.set_label(&mut here)?;
            a.fldz()?;
            op(a)?;
            a.fnstenv(ptr(rsp + X87_ENV))?;
            a.mov(r14d, dword_ptr(rsp + X87_ENV + 12))?;
            a.lea(r13, qword_ptr(here))?;
            a.sub(r14d, r13d)?;
            a.mov(r13, 0i64)?;
            erase_incomparable_env_fields(a)
        }),
    )
    .defined(0)
}

// ---------------------------------------------------------------------------
// FISTTP — SSE3's truncating integer store, and the one instruction in this
// file whose defining property is invisible under the control word everything
// else here runs at.
//
// FISTTP truncates toward zero **whatever the rounding-control field says**.
// That is its entire reason for existing: SSE3 added it so `(int)x` in C would
// stop costing an FNSTCW / FLDCW / FISTP / FLDCW round trip. An implementation
// that reads RC like FIST does is therefore correct on every draw whose
// rounded and truncated answers coincide — which under round-to-nearest is
// most integers, most halves (2.5 rounds to even 2 and truncates to 2), every
// infinity and every NaN — so a roster run only at the default control word can
// agree with the hardware for the wrong reason.
//
// So these run the same three widths under **all four** RC settings. Where each
// setting gets its separating power, and how often:
//
// * **RC = up** separates on any positive magnitude below 1, because `ceil`
//   makes it 1 and truncation makes it 0. Every *positive denormal* is such a
//   value, and `float_lane` spends three of its eighteen arms on denormals, so
//   roughly one draw in twelve separates here. It also separates on `+2.5`
//   (3 against 2), which the generator draws by name.
// * **RC = down** is the mirror image, on negative magnitudes below 1 and on
//   `-2.5`, at the same rate.
// * **RC = nearest** separates only on a value with a nonzero fraction whose
//   nearest integer is not the truncated one — 1.7 to 2 against 1. Halves do
//   *not* qualify, because ties go to even and `2.5` rounds to the 2 it also
//   truncates to, and denormals do not either, because both answers are 0. So
//   this one needs the draw to land in the narrow band where a double has a
//   fractional part at all, and it is measurably rarer: with the truncation
//   replaced by a control-word read, the three RC = up and RC = down cases
//   died at iterations 1, 4 and 5, and the three RC = nearest ones survived
//   the whole default run. The pinned test below is what makes the nearest
//   case a certainty rather than a hope.
// * **RC = zero** is the setting under which the two instructions agree by
//   construction, which is exactly what makes it worth running: it is the
//   control. A handler that read RC still passes this one.
//
// `fisttp_ignores_the_rounding_control_field` pins six separations by name,
// with FISTP beside each answering differently, so none of this depends on a
// draw being re-found.
// ---------------------------------------------------------------------------

/// A control-word scratch slot of this section's own.
///
/// [`use_double_precision`] borrows [`X87_DST2`] for the same purpose, and
/// several cases below need a control word *and* two result slots at once, so
/// the two cannot share.
const X87_CW: i32 = X87_DST2 + 0x20;

/// The four control words that differ only in RC, bits 11:10. All six
/// exceptions stay masked and PC stays at the power-up `11b`, so nothing but
/// the rounding direction moves between them — which is what makes a
/// disagreement between two of them attributable.
const CW_NEAREST: i32 = 0x037F;
/// Round toward negative infinity. See [`CW_NEAREST`].
const CW_DOWN: i32 = 0x077F;
/// Round toward positive infinity. See [`CW_NEAREST`].
const CW_UP: i32 = 0x0B7F;
/// Round toward zero. See [`CW_NEAREST`].
const CW_TRUNCATE: i32 = 0x0F7F;

/// Emit the control-word load that puts the FPU in rounding mode `cw`.
fn use_rounding(a: &mut CodeAssembler, cw: i32) -> Result<(), IcedError> {
    a.mov(word_ptr(rsp + X87_CW), cw)?;
    a.fldcw(word_ptr(rsp + X87_CW))
}

#[test]
fn truncating_integer_stores() {
    let mut cases = Vec::new();
    for (mode, cw) in [
        ("rc=nearest", CW_NEAREST),
        ("rc=down", CW_DOWN),
        ("rc=up", CW_UP),
        ("rc=zero", CW_TRUNCATE),
    ] {
        cases.push(Case::x87(
            format!("fisttp m16int ({mode})"),
            64,
            seq(move |a| {
                use_rounding(a, cw)?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fisttp(word_ptr(rsp + X87_DST))
            }),
        ));
        cases.push(Case::x87(
            format!("fisttp m32int ({mode})"),
            64,
            seq(move |a| {
                use_rounding(a, cw)?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fisttp(dword_ptr(rsp + X87_DST))
            }),
        ));
        cases.push(Case::x87(
            format!("fisttp m64int ({mode})"),
            64,
            seq(move |a| {
                use_rounding(a, cw)?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fisttp(qword_ptr(rsp + X87_DST))
            }),
        ));
    }
    // FISTTP always pops — there is no non-popping form — so two of them must
    // come back in the opposite order from the two loads. A handler that
    // forgot the pop stores the same operand twice, which the byte-for-byte
    // page comparison catches on any draw where the two differ.
    cases.push(Case::x87(
        "fld m64fp x2; fisttp m32int x2",
        64,
        seq(|a| {
            a.fld(qword_ptr(rsp + X87_SRC_A))?;
            a.fld(qword_ptr(rsp + X87_SRC_B))?;
            a.fisttp(dword_ptr(rsp + X87_DST))?;
            a.fisttp(dword_ptr(rsp + X87_DST2))
        }),
    ));
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// FISTTP truncates under a *directed* rounding mode, pinned by name — with
/// FISTP beside it under the same control word, answering differently.
///
/// This is the check the roster above cannot make on its own, because a fuzz
/// result has to be re-found and a green run says nothing about which draws
/// carried it. Each row asserts three things: what the hardware stored, that
/// remu64 stored the same, and — the part that makes the row evidence rather
/// than decoration — that the rounding store's answer *differs*. A handler
/// that read the control word would produce the second number for the first
/// instruction.
///
/// The last two rows are the ones worth noticing: they run at the **default**
/// control word, where 1.7 still rounds to 2 and truncates to 1. So the
/// separation does not depend on a directed mode at all; the directed modes are
/// here because they are where the halves — 2.5, whose two answers coincide
/// under nearest — separate too.
#[test]
fn fisttp_ignores_the_rounding_control_field() {
    for (what, value, cw, truncated, rounded) in [
        ("2.5 under RC=up", 2.5f64, CW_UP, 2i32, 3i32),
        ("-2.5 under RC=down", -2.5, CW_DOWN, -2, -3),
        ("0.5 under RC=up", 0.5, CW_UP, 0, 1),
        ("-0.5 under RC=down", -0.5, CW_DOWN, 0, -1),
        ("1.7 under RC=nearest", 1.7, CW_NEAREST, 1, 2),
        ("-1.7 under RC=nearest", -1.7, CW_NEAREST, -1, -2),
    ] {
        assert_ne!(
            truncated, rounded,
            "{what}: the row cannot separate anything unless the two answers differ"
        );

        let truncating = seq(|a| {
            use_rounding(a, cw)?;
            a.fld(qword_ptr(rsp + X87_SRC_A))?;
            a.fisttp(dword_ptr(rsp + X87_DST))
        });
        let (hardware, remu) = both_engines(&truncating, value.to_bits(), 0);
        assert_eq!(
            hardware, truncated as u32 as u64,
            "{what}: the host's FISTTP should truncate"
        );
        assert_eq!(remu, hardware, "{what}: remu64's FISTTP should agree");

        let rounding = seq(|a| {
            use_rounding(a, cw)?;
            a.fld(qword_ptr(rsp + X87_SRC_A))?;
            a.fistp(dword_ptr(rsp + X87_DST))
        });
        let (hardware, remu) = both_engines(&rounding, value.to_bits(), 0);
        assert_eq!(
            hardware, rounded as u32 as u64,
            "{what}: the host's FISTP should follow RC, which is what FISTTP must not do"
        );
        assert_eq!(remu, hardware, "{what}: remu64's FISTP should agree");
    }
}

// ---------------------------------------------------------------------------
// The integer-operand arithmetic: FIADD, FIMUL, FISUB, FISUBR, FIDIV, FIDIVR,
// at both operand widths.
//
// The source is a signed word or doubleword from memory, converted exactly,
// and the destination is always ST(0) — there are no register forms. So what
// these add over the float arithmetic above is the conversion and the operand
// *order*: `FISUBR` computes `m - ST(0)` and `FISUB` computes `ST(0) - m`, and
// a roster that only ever saw equal operands could not tell them apart.
// Reversal is the classic x87 mistake and the reason the pair runs side by
// side here.
//
// They need the same double-precision control word the float arithmetic needs,
// and for the same reason: the hardware computes at 64 significand bits and
// stores at 53, remu64 computes at 53. See that section's preamble.
//
// And they inherit the same residual, in the same three places. The products
// and quotients declare [`Case::double_rounded_slot`]; the sums and differences
// do not, because a sum or difference that lands in the subnormal range is
// *exact* — every value down there is a multiple of `2^-1074` and so is their
// difference — so it rounds once on both engines. That is the float section's
// argument and nothing about an integer source changes it, but it was
// confirmed rather than assumed: `fidiv m16int` diverged at iteration 5,916 of
// this file's own generator, one ulp, below `2^-1022`, and `fiadd`, `fisub`
// and `fisubr` did not diverge at all over the full 100,000-draw run.
//
// The integer operand comes out of the low half of the generated
// floating-point draw at [`X87_SRC_B`], which is exactly the arbitrary bit
// pattern wanted here: an integer has no special classes to reach, so nothing
// is lost by not drawing it as one, and ST(0) stays a full IEEE draw so the
// NaN and infinity rules are still fed.
// ---------------------------------------------------------------------------

/// `fld A; <op> B; fstp` — ST(0) against the integer at [`X87_SRC_B`].
fn int_arith_case(
    name: &'static str,
    encode: impl Fn(&mut CodeAssembler) -> Result<(), IcedError> + 'static,
) -> Case {
    Case::x87(
        name,
        64,
        seq(move |a| {
            use_double_precision(a)?;
            a.fld(qword_ptr(rsp + X87_SRC_A))?;
            encode(a)?;
            a.fstp(qword_ptr(rsp + X87_DST))
        }),
    )
}

#[test]
fn integer_arithmetic() {
    let cases = vec![
        int_arith_case("fiadd m32int", |a| a.fiadd(dword_ptr(rsp + X87_SRC_B))),
        int_arith_case("fiadd m16int", |a| a.fiadd(word_ptr(rsp + X87_SRC_B))),
        int_arith_case("fimul m32int", |a| a.fimul(dword_ptr(rsp + X87_SRC_B)))
            .double_rounded_slot(X87_DST),
        int_arith_case("fimul m16int", |a| a.fimul(word_ptr(rsp + X87_SRC_B)))
            .double_rounded_slot(X87_DST),
        int_arith_case("fisub m32int", |a| a.fisub(dword_ptr(rsp + X87_SRC_B))),
        int_arith_case("fisub m16int", |a| a.fisub(word_ptr(rsp + X87_SRC_B))),
        int_arith_case("fisubr m32int", |a| a.fisubr(dword_ptr(rsp + X87_SRC_B))),
        int_arith_case("fisubr m16int", |a| a.fisubr(word_ptr(rsp + X87_SRC_B))),
        int_arith_case("fidiv m32int", |a| a.fidiv(dword_ptr(rsp + X87_SRC_B)))
            .double_rounded_slot(X87_DST),
        int_arith_case("fidiv m16int", |a| a.fidiv(word_ptr(rsp + X87_SRC_B)))
            .double_rounded_slot(X87_DST),
        int_arith_case("fidivr m32int", |a| a.fidivr(dword_ptr(rsp + X87_SRC_B)))
            .double_rounded_slot(X87_DST),
        int_arith_case("fidivr m16int", |a| a.fidivr(word_ptr(rsp + X87_SRC_B)))
            .double_rounded_slot(X87_DST),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// FICOM / FICOMP, and the unary FTST and FXAM. All four report through the
// status word's condition codes, so all four end in FNSTSW AX and the
// comparison is of RAX — the same route `compares_through_the_status_word`
// takes.
//
// The **unordered** encoding — C3, C2 and C0 all set — is what these exist to
// reach, and no integer operand can produce it: it needs a NaN, and the only
// place a NaN can come from here is ST(0). The stack is loaded from
// [`X87_SRC_A`], which is a full IEEE draw, so quiet NaNs, signalling NaNs and
// both infinities all arrive; `Harness::finish` refuses a case whose draws
// never included a NaN, so this is checked rather than hoped for.
//
// FICOMP pops and FICOM does not, and the difference is visible in the very
// value being compared: FNSTSW reports TOP in bits 13:11, so the popping form
// answers with a different AX for identical condition codes.
// ---------------------------------------------------------------------------

#[test]
fn integer_compares() {
    let cases = vec![
        Case::x87(
            "ficom m32int; fnstsw ax",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.ficom(dword_ptr(rsp + X87_SRC_B))?;
                a.fnstsw(ax)
            }),
        ),
        Case::x87(
            "ficom m16int; fnstsw ax",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.ficom(word_ptr(rsp + X87_SRC_B))?;
                a.fnstsw(ax)
            }),
        ),
        Case::x87(
            "ficomp m32int; fnstsw ax",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.ficomp(dword_ptr(rsp + X87_SRC_B))?;
                a.fnstsw(ax)
            }),
        ),
        Case::x87(
            "ficomp m16int; fnstsw ax",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.ficomp(word_ptr(rsp + X87_SRC_B))?;
                a.fnstsw(ax)
            }),
        ),
        // FICOMP's pop, shown as a value rather than as a TOP field: the store
        // afterwards must find the *other* operand on the stack.
        Case::x87(
            "fld m64fp x2; ficomp m32int; fstp m64fp",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fld(qword_ptr(rsp + X87_SRC_B))?;
                a.ficomp(dword_ptr(rsp + X87_SRC_B))?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

#[test]
fn test_and_examine() {
    let cases = vec![
        // FTST compares against +0.0 and takes the same unordered case. -0.0
        // must compare *equal*, which the generator supplies by name.
        Case::x87(
            "ftst; fnstsw ax",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.ftst()?;
                a.fnstsw(ax)
            }),
        ),
        // FXAM's seven-way classification. The draws reach NaN (both kinds),
        // both infinities, both zeroes and both denormal extremes, and C1
        // carries the sign of every one of them — including the zeroes, where
        // it is the only thing that distinguishes the two.
        Case::x87(
            "fxam; fnstsw ax",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fxam()?;
                a.fnstsw(ax)
            }),
        ),
        // The empty class, which nothing else in this file can reach: FFREE
        // retags ST(0) without disturbing the bits under it, so FXAM must
        // report `empty` *and* the sign the freed register still carries.
        Case::x87(
            "fld m64fp; ffree st(0); fxam; fnstsw ax",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.ffree(st0)?;
                a.fxam()?;
                a.fnstsw(ax)
            }),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// FXTRACT: split ST(0) into its unbiased exponent and its significand, and
// push, so the significand ends on top.
//
// Both halves are exact — the exponent is an integer and the significand is
// the operand's own fraction field with a new exponent — so this is compared
// byte for byte at the *default* control word, with no precision-control help
// and no window. If either half ever needs one, something is wrong.
//
// Two rows a roster of ordinary values would miss: a zero, whose exponent is
// `-inf` rather than 0, and a negative infinity, which is the one input whose
// two results have opposite signs (exponent `+inf`, significand `-inf`). And
// one row that is not a special case at all but behaves like one — an `f64`
// **subnormal**, whose exponent is that of its *normalized* form (down to
// -1074) rather than the -1022 its stored exponent field encodes, because on
// the hardware's 80-bit stack it is an ordinary normal. `float_lane` draws the
// smallest and the largest subnormal by name, so an implementation that read
// the exponent field straight out of the `f64` fails on the first of them.
// ---------------------------------------------------------------------------

#[test]
fn extract_exponent_and_significand() {
    let cases = vec![Case::x87(
        "fxtract; fstp m64fp x2",
        64,
        seq(|a| {
            a.fld(qword_ptr(rsp + X87_SRC_A))?;
            a.fxtract()?;
            // The significand is on top; the exponent is under it.
            a.fstp(qword_ptr(rsp + X87_DST))?;
            a.fstp(qword_ptr(rsp + X87_DST2))
        }),
    )];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}
