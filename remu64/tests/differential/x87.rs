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
//! and `FIST`/`FISTP`, and the compares — `FCOM`/`FCOMP`/`FCOMPP` and the
//! unordered `FUCOM` forms through the status word, `FCOMI`/`FCOMIP` and
//! `FUCOMI`/`FUCOMIP` through EFLAGS. And the arithmetic — `FADD`, `FSUB`,
//! `FSUBR`, `FMUL`, `FDIV`, `FDIVR` against memory at both widths, against
//! `ST(i)` in both directions, and the popping forms. And the exact/algebraic
//! unary and stack-control instructions — `FABS`, `FCHS`, `FSQRT`,
//! `FRNDINT`, `FSCALE`, `FXCH` — and the five constant loads (`FLDPI`,
//! `FLDL2E`, `FLDL2T`, `FLDLG2`, `FLDLN2`).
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
//! - **The integer-operand arithmetic** — `FIADD`, `FISUB` and friends. Only
//!   `FIDIVR` is implemented, and nothing in the traces that motivated this
//!   reaches the others.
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
//! - **`FPREM`/`FPREM1`.** The quotient's C0/C1/C3 bits and the "did this
//!   fully reduce" C2 bit are not comparable against the hardware here for the
//!   same reason the arithmetic status flags are not: remu64's single `f64`
//!   division always reduces in one step, so C2 never has a reason to be 1,
//!   while the hardware's 80-bit stack sometimes needs several. The remainder
//!   value itself is exact algebra and could be added later.
//! - **`FNINIT`, `FNCLEX`, `FDECSTP`, `FINCSTP`, `FFREE`, `FXSAVE`.** These
//!   touch control, status or tag state rather than producing a comparable
//!   `ST` value — `FNINIT`/`FNCLEX` reset or clear status bits with nothing to
//!   diff against a single hardware run, `FDECSTP`/`FINCSTP`/`FFREE` move or
//!   retag the stack without changing any value in it, and `FXSAVE`'s
//!   512-byte image is the same "no FPU state crosses the oracle boundary"
//!   problem the module preamble already explains. `x87_state_test.rs` covers
//!   all six hand-written, directly against `FpuState`.

#![cfg(test)]

use iced_x86::code_asm::*;

use crate::{Case, Harness, X87_DST, X87_ENV, X87_SRC_A, X87_SRC_B, asm};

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
// setting it makes the two models agree by construction rather than by luck.
//
// It does not close the exponent range, which stays extended whatever PC says.
// A result that overflows `f64` therefore stays finite in a register and only
// becomes an infinity at the store, where remu64 produced an infinity outright;
// underflow is the same story at the other end. Those are the draws where this
// engine's stack is genuinely a different machine, and the generator is
// deliberately biased towards them — see the coverage note below for what that
// means for these cases.
// ---------------------------------------------------------------------------

/// Round to 53-bit significands, all exceptions masked, round-to-nearest.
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
        arith_case("fmul st(0), st(1)", |a| a.fmul_2(st0, st1)),
        arith_case("fdiv st(0), st(1)", |a| a.fdiv_2(st0, st1)),
        arith_case("fdivr st(0), st(1)", |a| a.fdivr_2(st0, st1)),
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
        ),
        Case::x87(
            "fdivr m64fp",
            64,
            seq(|a| {
                use_double_precision(a)?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fdivr(qword_ptr(rsp + X87_SRC_B))?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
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
        arith_case("fmulp st(1), st(0)", |a| a.fmulp(st1, st0)),
        arith_case("fdivp st(1), st(0)", |a| a.fdivp(st1, st0)),
        arith_case("fdivrp st(1), st(0)", |a| a.fdivrp(st1, st0)),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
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
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}
