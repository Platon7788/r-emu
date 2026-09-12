//! `MXCSR`'s six sticky exception flags, derived from the operands.
//!
//! # What this module is for
//!
//! Every SSE and AVX floating-point instruction has a second output besides its
//! register: the bits it ORs into `MXCSR[5:0]` — `IE` invalid, `DE` denormal,
//! `ZE` divide-by-zero, `OE` overflow, `UE` underflow, `PE` inexact. They are
//! sticky (set, never cleared, until something writes `MXCSR`) and they
//! accumulate across the lanes of a packed operation, so one `ADDPS` can raise
//! four lanes' worth into one register.
//!
//! Until this module existed remu64 produced none of them. All four assignments
//! to [`CpuState::mxcsr`](crate::CpuState::mxcsr) were restores — `LDMXCSR`,
//! `XRSTOR`, `FXRSTOR` — and no arithmetic instruction ever set a bit.
//!
//! # The one thing it must not do
//!
//! It must not ask the host. Rust gives no portable access to the host FPU's
//! exception state, and reaching for it through `asm!` would be worse than
//! having none: the differential oracle compares remu64 against the silicon,
//! and an engine that read the silicon's flags to decide its own would agree
//! with the oracle **by construction**, which is the exact failure this project
//! is built against. `remu64` is `#![forbid(unsafe_code)]`, so the compiler
//! enforces the letter of that; this comment is the spirit.
//!
//! So every rule below is derived from the operands, in exact integer
//! arithmetic, the way the SDM states it. Nothing here reads the result the
//! engine computed either — the flags and the value are two independent
//! answers to the same question, and the oracle compares both, which it could
//! not do if one were defined in terms of the other.
//!
//! # How the exact arithmetic works
//!
//! A finite IEEE value is `(-1)^s * m * 2^e` for an **integer** significand `m`
//! and an integer exponent `e` — [`Fin`]. For each operation the exact result is
//! computed as another `(m, e)` pair in a `u128`, plus a `sticky` bit for the
//! one operation whose exact result does not terminate:
//!
//! * **multiply** — `m1 * m2` is at most `2 * PREC` bits, so `u128` holds it
//!   whole and `sticky` is never needed.
//! * **add / subtract** — align to the smaller exponent and add. The shift is
//!   capped at [`FAR_APART`]; past it the smaller operand is below half an ulp
//!   of the larger and [`exact_binary`] says so directly.
//! * **divide** — normalise both significands to `PREC` bits and long-divide
//!   with 64 extra bits. The remainder is the `sticky`.
//! * **square root** — scale to an even exponent and `u128::isqrt`. The
//!   remainder is the `sticky`.
//!
//! With the exact result in hand every flag is a question about it:
//!
//! * `PE` — is it representable? [`representable`] is the whole rule: at most
//!   `PREC` significant bits, lowest set bit not below the smallest subnormal,
//!   highest set bit not above the largest finite.
//! * `OE` / `UE` — round it to `PREC` bits with **unbounded exponent range**
//!   ([`round_rne`]) and look at where the top bit lands. That is what the SDM
//!   means by detecting tininess *after* rounding, and it is why this does not
//!   simply ask whether the delivered result came out subnormal: an exact value
//!   just below the smallest normal can round up to the smallest normal on the
//!   subnormal grid while still being tiny.
//! * `UE` also requires `PE`. "*The underflow exception flag is set only when
//!   the result is both tiny and inexact*", which is why
//!   `MULSD MIN_POSITIVE, 0.5` — tiny, exact — raises nothing at all. That one
//!   is measured, in `tests/mxcsr_sticky_probe.rs`, because it is the rule an
//!   implementation is most likely to get backwards.
//!
//! # What is deliberately not modelled
//!
//! * **Unmasked exceptions.** A real processor with `OM` clear raises `#XM`
//!   rather than delivering `±inf`; remu64 delivers the masked result and sets
//!   the flag regardless. The differential oracle runs with all six masked, so
//!   nothing here is measured against the unmasked behaviour and nothing here
//!   claims it.
//! * **`FTZ` and `DAZ`.** `MXCSR[15]` and `MXCSR[6]` change both the result and
//!   the flags, and the engine's arithmetic does not implement either, so
//!   modelling their effect on the flags alone would be a second wrong answer
//!   rather than a first right one.
//! * **Directed rounding for the four arithmetic operations.** [`round_rne`] is
//!   round-to-nearest-even, which is what `OE` and `UE` are decided under. The
//!   engine's own add, subtract, multiply and divide are Rust `f32`/`f64`
//!   arithmetic and are therefore round-to-nearest too, so the two agree; a
//!   directed mode would need both to change together. `PE` is not affected —
//!   a result is representable or it is not, whichever way a mode would have
//!   rounded it.
//! * **Directed rounding for the conversions, with one exception.** The same
//!   limit reaches [`convert_float_flags`] and [`int_to_float_flags`], which
//!   decide `OE` and `UE` through the same [`round_rne`]: under `RC = 01` a
//!   double a hair above the largest finite single narrows to that single
//!   rather than to an infinity, and does not overflow, where this says it
//!   does. The window is one ulp wide and no drawn operand has landed in it.
//!   The exception is [`flagged_float_to_int`], which takes the mode as an
//!   argument and asks `mode.round(value) == value`, so its `PE` is correct in
//!   all four modes — it has to be, because that is the direction where the
//!   mode decides the *flag* and not merely the last bit: `CVTSD2SI eax` of
//!   `2147483647.5` rounds out of range and reports `IE` under `RC = 00`, and
//!   truncates back into range and reports `PE` under `RC = 11`. Both are
//!   measured in `tests/mxcsr_sticky_probe.rs`.

use std::cell::Cell;
use std::ops::{Add, Div, Mul, Sub};

use super::{
    RoundingMode, SseFloat, float_to_int_checked, sse_binary, sse_max, sse_min, sse_unary,
};
use crate::HookManager;
use crate::engine::ExecutionContext;
use crate::memory::MemoryTrait;

/// Invalid operation.
pub(crate) const IE: u32 = 1 << 0;
/// Denormal operand.
pub(crate) const DE: u32 = 1 << 1;
/// Divide by zero.
pub(crate) const ZE: u32 = 1 << 2;
/// Numeric overflow.
pub(crate) const OE: u32 = 1 << 3;
/// Numeric underflow.
pub(crate) const UE: u32 = 1 << 4;
/// Inexact result.
pub(crate) const PE: u32 = 1 << 5;
/// The six of them: the bits an arithmetic instruction may set, and the only
/// bits [`ExecutionContext::raise_mxcsr`](crate::engine::ExecutionContext) will
/// let through.
pub(crate) const STICKY: u32 = IE | DE | ZE | OE | UE | PE;

/// Which of the four two-operand rules applies. The invalid-operation cases
/// differ between them and nothing else does.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum FpOp {
    Add,
    Sub,
    Mul,
    Div,
}

/// One instruction's accumulated exceptions.
///
/// A [`Cell`] rather than a `&mut u32` because the lane closures are handed to
/// `map_packed` and to `execute_vex_binop`, both of which take `Fn` and are
/// called while `self` is already borrowed mutably. Shared-and-mutable through
/// a `Cell` is the safe way to collect from inside them; the alternative —
/// threading a `(value, flags)` pair back out through every lane helper —
/// changes four signatures used by fifty call sites to say the same thing.
pub(crate) struct FpFlags(Cell<u32>);

impl FpFlags {
    pub(crate) fn new() -> Self {
        FpFlags(Cell::new(0))
    }

    /// OR one lane's exceptions in. This is the lane-accumulation rule: a
    /// four-lane `ADDPS` calls it four times and the register holds the union.
    pub(crate) fn raise(&self, flags: u32) {
        self.0.set(self.0.get() | flags);
    }

    /// Everything raised since this accumulator was made.
    pub(crate) fn take(&self) -> u32 {
        self.0.get()
    }
}

impl Default for FpFlags {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Decomposition.
// ---------------------------------------------------------------------------

/// A finite value as `(-1)^neg * mant * 2^exp`, with `mant` an integer.
///
/// The integer form is what makes every question below exact. `1.0` is
/// `2^52 * 2^-52` at double precision and `2^23 * 2^-23` at single, so the
/// subnormal and normal cases need no separate treatment: a subnormal is simply
/// a value whose `mant` happens to have fewer than `PREC` bits.
#[derive(Clone, Copy, Debug)]
struct Fin {
    neg: bool,
    mant: u128,
    exp: i32,
}

/// What one operand is, in the only four categories the rules distinguish.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Class {
    /// A finite value, including the zeros — `Fin::mant == 0` is a zero.
    Finite,
    Infinite,
    QuietNan,
    SignallingNan,
}

/// One operand, taken apart.
#[derive(Clone, Copy, Debug)]
struct Operand {
    class: Class,
    fin: Fin,
    /// A **non-zero** value whose biased exponent field is zero: the denormal
    /// operand `DE` is about. Not the same as "the result came out subnormal",
    /// which raises nothing on its own.
    subnormal: bool,
}

impl Operand {
    fn is_nan(self) -> bool {
        matches!(self.class, Class::QuietNan | Class::SignallingNan)
    }

    fn is_zero(self) -> bool {
        self.class == Class::Finite && self.fin.mant == 0
    }

    fn is_finite(self) -> bool {
        self.class == Class::Finite
    }
}

/// Take one lane apart into sign, integer significand and exponent.
fn classify<T: SseFloat>(value: T) -> Operand {
    let raw = value.to_lane();
    let mant_mask: u128 = (1u128 << T::MANT_BITS) - 1;
    let exp_mask: u128 = (1u128 << (T::LANE_BITS - T::MANT_BITS - 1)) - 1;
    let neg = (raw >> (T::LANE_BITS - 1)) & 1 == 1;
    let biased = (raw >> T::MANT_BITS) & exp_mask;
    let frac = raw & mant_mask;

    if biased == exp_mask {
        let class = if frac == 0 {
            Class::Infinite
        } else if frac >> (T::MANT_BITS - 1) == 0 {
            // The significand's MSB is what separates the two, and it is clear
            // for a signalling NaN. A NaN whose only set bit is that MSB is
            // quiet; a NaN with the MSB clear must have some other bit set or
            // it would be an infinity, which the branch above already took.
            Class::SignallingNan
        } else {
            Class::QuietNan
        };
        return Operand {
            class,
            fin: Fin {
                neg,
                mant: 0,
                exp: 0,
            },
            subnormal: false,
        };
    }

    if biased == 0 {
        return Operand {
            class: Class::Finite,
            fin: Fin {
                neg,
                mant: frac,
                exp: T::MIN_SUB_EXP,
            },
            subnormal: frac != 0,
        };
    }

    Operand {
        class: Class::Finite,
        fin: Fin {
            neg,
            mant: frac | (1u128 << T::MANT_BITS),
            exp: biased as i32 - T::EXP_BIAS - T::MANT_BITS as i32,
        },
        subnormal: false,
    }
}

// ---------------------------------------------------------------------------
// Exact arithmetic.
// ---------------------------------------------------------------------------

/// The exact result of one operation: `(-1)^neg * (mant + eps) * 2^exp`, where
/// `eps` is somewhere strictly inside `(0, 1)` when `sticky` is set.
///
/// `sticky` is only ever set by the two operations whose exact result need not
/// terminate — divide and square root — and it is enough for both questions
/// asked of it: a sticky result is never representable, and a sticky result
/// rounds the way `mant` rounds with the tie broken upwards.
#[derive(Clone, Copy, Debug)]
struct Exact {
    mant: u128,
    exp: i32,
    sticky: bool,
}

/// Past this exponent gap an addition cannot change the larger operand.
///
/// A significand is at most `PREC` (53) bits, so an operand `FAR_APART` below
/// another is more than ten binary orders below *half an ulp* of it: the sum
/// rounds to the larger operand exactly, is inexact because the smaller one is
/// not zero, and can neither overflow (the larger operand is already
/// representable and rounding does not move it) nor be tiny (the larger operand
/// is normal, since a subnormal's exponent cannot be 64 above anything). The
/// cap also keeps the aligned significands inside a `u128`: `53 + 64` bits.
const FAR_APART: i32 = 64;

/// Significant bits of a non-zero `m`.
fn bits(m: u128) -> u32 {
    128 - m.leading_zeros()
}

/// Is `m * 2^exp` — `m` non-zero — one of the values this format can hold?
///
/// Three conditions, and every one of them is a way for a result to be inexact:
/// too many significant bits, a lowest bit below the subnormal grid, or a
/// magnitude past the largest finite value.
fn representable<T: SseFloat>(m: u128, exp: i32) -> bool {
    let tz = m.trailing_zeros();
    let m = m >> tz;
    let exp = exp + tz as i32;
    let b = bits(m);
    b <= T::PREC && exp >= T::MIN_SUB_EXP && exp + b as i32 - 1 <= T::EMAX
}

/// Round a non-zero `m` to `prec` significant bits, to nearest, ties to even,
/// with `sticky` saying there is more below it.
///
/// Returns `(rounded, dropped)`: the value is `rounded * 2^(exp + dropped)`.
/// `rounded` may come back with `prec + 1` bits when the rounding carried all
/// the way up, which is correct and is why the caller takes its width from
/// [`bits`] rather than assuming `prec`.
fn round_rne(m: u128, prec: u32, sticky: bool) -> (u128, u32) {
    let b = bits(m);
    if b <= prec {
        // Nothing to drop. A sticky tail below an already-short significand
        // cannot change it: the tail is less than one unit in the last place
        // and there is no tie to break, because the half-way point is not
        // representable at this width.
        return (m, 0);
    }
    let drop = b - prec;
    let low = m & ((1u128 << drop) - 1);
    let half = 1u128 << (drop - 1);
    let mut q = m >> drop;
    if low > half || (low == half && (sticky || q & 1 == 1)) {
        q += 1;
    }
    (q, drop)
}

/// Where the top bit of the rounded result sits — `floor(log2 |value|)`, which
/// is what "tiny" and "too large" are both statements about.
fn rounded_msb<T: SseFloat>(ex: Exact) -> i32 {
    let (q, drop) = round_rne(ex.mant, T::PREC, ex.sticky);
    ex.exp + drop as i32 + bits(q) as i32 - 1
}

/// The exact result of a two-operand operation on two finite non-zero operands.
///
/// `None` means "the operands are [`FAR_APART`]": the result is the larger
/// operand, inexact, and neither tiny nor overflowing.
fn exact_binary<T: SseFloat>(op: FpOp, a: Fin, b: Fin) -> Option<Exact> {
    match op {
        FpOp::Mul => Some(Exact {
            // At most `2 * PREC` bits — 106 at double precision — so the
            // product is whole and there is nothing to be sticky about.
            mant: a.mant * b.mant,
            exp: a.exp + b.exp,
            sticky: false,
        }),
        FpOp::Add | FpOp::Sub => {
            let lo = a.exp.min(b.exp);
            if a.exp - lo > FAR_APART || b.exp - lo > FAR_APART {
                return None;
            }
            let av = a.mant << (a.exp - lo);
            let bv = b.mant << (b.exp - lo);
            // `Sub` is `Add` with the second operand's sign flipped, which is
            // the only difference between them anywhere in this file.
            let b_neg = if op == FpOp::Sub { !b.neg } else { b.neg };
            let mant = if a.neg == b_neg {
                av + bv
            } else {
                av.abs_diff(bv)
            };
            Some(Exact {
                mant,
                exp: lo,
                sticky: false,
            })
        }
        FpOp::Div => {
            // Normalise both significands to exactly `PREC` bits so the
            // quotient's magnitude is known in advance: with `1 <= n1/n2 < 2`
            // shifted to `[1/2, 2)`, `n1 << 64 / n2` always lands in
            // `[2^63, 2^65)` and so carries at least `PREC + 10` bits, which is
            // more than enough to round with.
            let s1 = T::PREC - bits(a.mant);
            let s2 = T::PREC - bits(b.mant);
            let n1 = a.mant << s1;
            let n2 = b.mant << s2;
            let num = n1 << 64;
            Some(Exact {
                mant: num / n2,
                exp: (a.exp - s1 as i32) - (b.exp - s2 as i32) - 64,
                sticky: !num.is_multiple_of(n2),
            })
        }
    }
}

/// The exact square root of a finite positive `a`.
fn exact_sqrt<T: SseFloat>(a: Fin) -> Exact {
    // Scale the significand up so the integer square root carries `PREC + 2`
    // bits, and keep the exponent even so that halving it is exact. `2 * PREC`
    // plus four is 110 bits at double precision, well inside a `u128`, and its
    // root is 55 bits: `PREC`, a guard bit, and a place for the remainder to be
    // sticky about.
    let target = 2 * T::PREC + 4;
    let mut shift = target - bits(a.mant);
    if (a.exp - shift as i32) % 2 != 0 {
        shift += 1;
    }
    let scaled = a.mant << shift;
    let root = scaled.isqrt();
    Exact {
        mant: root,
        exp: (a.exp - shift as i32) / 2,
        sticky: root * root != scaled,
    }
}

// ---------------------------------------------------------------------------
// The rules.
// ---------------------------------------------------------------------------

/// The exceptions a finite, non-degenerate result raises: `PE` if it is not
/// representable, and `OE` or `UE` if the value it rounds to is out of range.
///
/// Overflow and underflow both imply `PE`, which is why they are only reachable
/// from inside the inexact branch — and why `MULSD MIN_POSITIVE, 0.5`, tiny and
/// exact, raises nothing.
fn result_flags<T: SseFloat>(ex: Exact) -> u32 {
    if ex.mant == 0 && !ex.sticky {
        // An exact zero — cancellation, or a zero operand. Not tiny: tininess
        // is about a result too small to represent, and this one is exact.
        return 0;
    }
    if !ex.sticky && representable::<T>(ex.mant, ex.exp) {
        return 0;
    }
    let msb = rounded_msb::<T>(ex);
    if msb > T::EMAX {
        PE | OE
    } else if msb < T::EMIN {
        PE | UE
    } else {
        PE
    }
}

/// Everything `ADDPS`/`SUBPS`/`MULPS`/`DIVPS` and their seven siblings raise for
/// one lane.
pub(crate) fn binary_flags<T: SseFloat>(op: FpOp, src1: T, src2: T) -> u32 {
    let a = classify(src1);
    let b = classify(src2);

    // SDM Vol. 1 §4.9.1.1: a signalling NaN operand is an invalid operation.
    // Measured on the host (`mxcsr_sticky_probe.rs`): it is the *only* thing
    // reported, even when the other operand is subnormal — the priority list
    // resolves the invalid-operation exception before the denormal-operand one
    // and the operation does not proceed past it.
    if a.class == Class::SignallingNan || b.class == Class::SignallingNan {
        return IE;
    }
    // A quiet NaN is propagated and no arithmetic happens, so nothing is
    // raised — including no `DE` for a subnormal sitting beside it.
    if a.is_nan() || b.is_nan() {
        return 0;
    }

    let invalid = match op {
        FpOp::Add => !a.is_finite() && !b.is_finite() && a.fin.neg != b.fin.neg,
        FpOp::Sub => !a.is_finite() && !b.is_finite() && a.fin.neg == b.fin.neg,
        FpOp::Mul => (!a.is_finite() && b.is_zero()) || (a.is_zero() && !b.is_finite()),
        FpOp::Div => (!a.is_finite() && !b.is_finite()) || (a.is_zero() && b.is_zero()),
    };
    if invalid {
        return IE;
    }

    if op == FpOp::Div && b.is_zero() {
        // A finite non-zero over zero. `0 / 0` was invalid above and `inf / 0`
        // is already an infinity — measured on the host, it raises nothing.
        //
        // **And `DE` is not reported here, even when the numerator is
        // subnormal.** This is the one rule in this file the SDM's own priority
        // list gets you wrong: that list puts the denormal-operand exception
        // *above* the divide-by-zero one, so reading it says both apply. The
        // silicon says `ZE` alone — a division by zero does not perform the
        // division, so the denormal operand is never examined, the same way a
        // NaN operand's presence suppresses it. The first draft of this
        // function returned `DE | ZE`, and the differential oracle found it on
        // the third draw of `DIVPS` and then on `DIVSS`, `DIVSD`, `DIVPD`,
        // `VDIVPS`, `VDIVPD` and `VDIVSS` in the same run. It is measured in
        // `tests/mxcsr_sticky_probe.rs`, in
        // `a_divide_by_zero_does_not_also_report_a_denormal_numerator`.
        return if a.is_finite() { ZE } else { 0 };
    }

    let mut flags = 0;
    if a.subnormal || b.subnormal {
        flags |= DE;
    }

    // An infinite operand that survived the invalid tests gives an infinite or
    // a zero result, either way exactly.
    if !a.is_finite() || !b.is_finite() {
        return flags;
    }
    // A zero operand does too: `x + 0` is `x`, `x * 0` is zero, `0 / x` is
    // zero, and none of them loses a bit.
    if a.is_zero() || b.is_zero() {
        return flags;
    }

    match exact_binary::<T>(op, a.fin, b.fin) {
        None => flags | PE,
        Some(ex) => flags | result_flags::<T>(ex),
    }
}

/// Everything `SQRTPS`/`SQRTPD`/`SQRTSS`/`SQRTSD` and their VEX forms raise for
/// one lane.
pub(crate) fn sqrt_flags<T: SseFloat>(src: T) -> u32 {
    let a = classify(src);
    if a.class == Class::SignallingNan {
        return IE;
    }
    if a.is_nan() {
        return 0;
    }
    // SDM SQRTSD: "*If the source value is a negative value (other than -0) ...
    // the invalid operation exception is signalled*". Negative zero roots to
    // itself and raises nothing, which the host confirms.
    if a.fin.neg && !a.is_zero() {
        return IE;
    }
    if !a.is_finite() || a.is_zero() {
        return 0;
    }
    let mut flags = 0;
    if a.subnormal {
        flags |= DE;
    }
    flags | result_flags::<T>(exact_sqrt::<T>(a.fin))
}

// ---------------------------------------------------------------------------
// The conversions.
// ---------------------------------------------------------------------------
//
// Three directions with three different rules, and the warning in task 103's
// brief — "do not assume one helper covers all three; if one does, prove it" —
// is answered here rather than assumed either way. **Two of the three share
// [`result_flags`] and the third cannot**, and the measurement that settles it
// is in `tests/mxcsr_sticky_probe.rs`:
//
// * float to float and integer to float both ask "is this exact value one the
//   destination format can hold, and if not, where does it round to" — which is
//   [`result_flags`]'s whole question, unchanged. `CVTSD2SS` of the largest
//   subnormal double reports `DE|UE|PE` and of `2^-140` reports nothing at all,
//   which is the same tiny-but-exact rule `MULSD MIN_POSITIVE, 0.5` obeys.
// * float to *integer* cannot, and differs in two ways that are not
//   presentational. It raises **no `DE`** — `CVTSD2SI` of the largest subnormal
//   double reports `PE` alone, and `CVTPS2DQ` of a subnormal single likewise —
//   and its `IE` is **exclusive of `PE`**: `CVTSD2SI eax, 2147483647.5` is both
//   inexact and out of range and the host reports `IE` by itself. Every other
//   rule in this file treats `OE` and `UE` as implying `PE`; this one treats
//   `IE` as replacing it.

/// Everything `CVTSS2SD`/`CVTSD2SS`/`CVTPS2PD`/`CVTPD2PS` and their VEX forms
/// raise for one lane: a value changing format from `S` to `D`.
///
/// The widening direction is the same code and is always quiet for a finite
/// operand, because every `S` value is exactly a `D` value — [`representable`]
/// says so for all three of its conditions at once, and a test below pins it.
/// It is *not* always quiet overall: a subnormal single is a denormal operand
/// however wide the destination is, and `CVTSS2SD` of one reports `DE`.
pub(crate) fn convert_float_flags<S: SseFloat, D: SseFloat>(src: S) -> u32 {
    let a = classify(src);
    if a.class == Class::SignallingNan {
        return IE;
    }
    if a.is_nan() {
        // Propagated, quieted, and nothing raised — the same rule the binary
        // operations follow.
        return 0;
    }
    let mut flags = 0;
    if a.subnormal {
        flags |= DE;
    }
    if !a.is_finite() {
        // An infinity converts to an infinity. `subnormal` is false here, so
        // this returns nothing; it is written as `flags` rather than `0`
        // because the reason is that there is nothing to add, not that the
        // denormal test above did not happen.
        return flags;
    }
    // A zero reaches `result_flags` with `mant == 0` and comes back quiet,
    // which is why it needs no branch of its own.
    flags
        | result_flags::<D>(Exact {
            mant: a.fin.mant,
            exp: a.fin.exp,
            sticky: false,
        })
}

/// Everything `CVTSI2SS`/`CVTSI2SD`/`CVTDQ2PS`/`CVTDQ2PD` and their VEX forms
/// raise: `PE`, when the integer does not fit the destination's significand,
/// and nothing else.
///
/// There is no operand to be a NaN, an infinity or a denormal, and no `i64` is
/// large enough to overflow a single — `2^63` against a maximum of about
/// `2^128` — so the `OE` and `UE` arms of [`result_flags`] are unreachable from
/// here. Going through it anyway rather than writing "inexact if the integer has
/// more than `PREC` significant bits" keeps one encoding of the representability
/// rule instead of two, which is the same argument the lane helpers below make.
pub(crate) fn int_to_float_flags<D: SseFloat>(int: i64) -> u32 {
    result_flags::<D>(Exact {
        mant: u128::from(int.unsigned_abs()),
        exp: 0,
        sticky: false,
    })
}

/// Everything `CVT[T]SS2SI`, `CVT[T]SD2SI`, `CVT[T]PS2DQ` and `CVT[T]PD2DQ`
/// raise for one lane, and the integer they produce.
///
/// `invalid` comes from [`float_to_int_checked`] rather than being derived a
/// second time here: that function already answers "did the rounded value fit",
/// the handlers already act on its answer to produce the integer indefinite,
/// and a second derivation is a second place for the boundary — `-2^63` fits
/// and `+2^63` does not — to be wrong. Task 102's registry called this "a wire
/// away", and this is the wire.
///
/// **A single-precision source is widened to `f64` by the caller and that is not
/// an approximation.** Every `f32` is exactly an `f64`, so "does rounding change
/// the value" is the same question at either width; and the rule names no other
/// property of the source format, because the one that would differ — the
/// denormal-operand exception — is not raised by this direction at all.
/// Measured: `CVTSS2SI eax, <largest subnormal single>` reports `PE` alone.
pub(crate) fn flagged_float_to_int(
    flags: &FpFlags,
    value: f64,
    dst_bits: u32,
    mode: RoundingMode,
) -> i64 {
    let (int, invalid) = float_to_int_checked(value, dst_bits, mode);
    flags.raise(if invalid {
        // Not `IE | PE`, even when the value that did not fit was also
        // inexact. Measured on the host: `CVTSD2SI eax, 2147483647.5` rounds
        // to 2^31, does not fit, and reports `IE` by itself.
        IE
    } else if mode.round(value) == value {
        0
    } else {
        PE
    });
    int
}

// ---------------------------------------------------------------------------
// MIN and MAX.
// ---------------------------------------------------------------------------

/// Everything `MINPS`/`MAXPD`/`MINSS`/`MAXSD` and their twelve siblings raise
/// for one lane.
///
/// **The one place in the ISA where a quiet NaN is not merely propagated.** The
/// SDM: "*If only one value is a NaN (SNaN or QNaN) for this instruction, the
/// second operand ... is written to the result*", and the invalid-operation
/// exception is signalled either way. So this is the only rule in this file
/// whose `IE` test does not distinguish the two NaN classes — and it is
/// measured, not read: `MINSD qnan, 1.0` reports `IE` on the host, where
/// `ADDSD qnan, 1.0` reports nothing.
///
/// Everything else about it is short. There is no arithmetic, so no result to
/// be inexact, tiny or too large: `MAXSD` of the two infinities is one of them
/// and raises nothing. What remains is `DE` for a denormal operand — and a NaN
/// suppresses that, the same way it does for the binary operations, which is
/// why `MINSD qnan, <subnormal>` reports `IE` alone rather than `IE|DE`.
pub(crate) fn min_max_flags<T: SseFloat>(src1: T, src2: T) -> u32 {
    let a = classify(src1);
    let b = classify(src2);
    if a.is_nan() || b.is_nan() {
        return IE;
    }
    if a.subnormal || b.subnormal { DE } else { 0 }
}

// ---------------------------------------------------------------------------
// The lane helpers the handlers actually call.
// ---------------------------------------------------------------------------
//
// Each is "compute the lane, and record what computing it raised", in that
// order and in one place. The alternative — every handler calling
// `binary_flags` beside its `sse_binary` — is two call sites per lane that have
// to name the same operation, and the ADC carry-out story in
// `tests/differential/main.rs` is what happens when a rule has two encodings.

/// One lane of an addition, and its exceptions.
pub(crate) fn flagged_add<T: SseFloat + Add<Output = T>>(flags: &FpFlags, x: T, y: T) -> T {
    flags.raise(binary_flags(FpOp::Add, x, y));
    sse_binary(x, y, |p, q| p + q)
}

/// One lane of a subtraction, and its exceptions.
pub(crate) fn flagged_sub<T: SseFloat + Sub<Output = T>>(flags: &FpFlags, x: T, y: T) -> T {
    flags.raise(binary_flags(FpOp::Sub, x, y));
    sse_binary(x, y, |p, q| p - q)
}

/// One lane of a multiplication, and its exceptions.
pub(crate) fn flagged_mul<T: SseFloat + Mul<Output = T>>(flags: &FpFlags, x: T, y: T) -> T {
    flags.raise(binary_flags(FpOp::Mul, x, y));
    sse_binary(x, y, |p, q| p * q)
}

/// One lane of a division, and its exceptions.
pub(crate) fn flagged_div<T: SseFloat + Div<Output = T>>(flags: &FpFlags, x: T, y: T) -> T {
    flags.raise(binary_flags(FpOp::Div, x, y));
    sse_binary(x, y, |p, q| p / q)
}

/// One lane of a square root, and its exceptions.
pub(crate) fn flagged_sqrt<T: SseFloat>(flags: &FpFlags, mode: RoundingMode, x: T) -> T {
    flags.raise(sqrt_flags(x));
    sse_unary(x, |v| v.sqrt_rounded(mode))
}

/// One lane of a maximum, and its exceptions.
pub(crate) fn flagged_max<T: SseFloat + PartialOrd>(flags: &FpFlags, x: T, y: T) -> T {
    flags.raise(min_max_flags(x, y));
    sse_max(x, y)
}

/// One lane of a minimum, and its exceptions.
pub(crate) fn flagged_min<T: SseFloat + PartialOrd>(flags: &FpFlags, x: T, y: T) -> T {
    flags.raise(min_max_flags(x, y));
    sse_min(x, y)
}

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    /// OR one instruction's accumulated exceptions into `MXCSR`.
    ///
    /// The masking to [`STICKY`] is not decoration: it is what keeps a handler
    /// from being able to write a rounding-mode or a `FTZ` bit through this
    /// door by accident, which would change how every subsequent instruction
    /// behaves rather than merely reporting what this one did.
    pub(crate) fn raise_mxcsr(&mut self, flags: u32) {
        self.engine.cpu.mxcsr |= flags & STICKY;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The decomposition is the foundation everything else stands on, so it is
    /// checked against values whose integer form can be written down by hand.
    #[test]
    fn the_decomposition_is_the_integer_form_of_the_value() {
        let one = classify(1.0f64);
        assert_eq!(one.fin.mant, 1u128 << 52);
        assert_eq!(one.fin.exp, -52);
        assert!(!one.subnormal);

        let one32 = classify(1.0f32);
        assert_eq!(one32.fin.mant, 1u128 << 23);
        assert_eq!(one32.fin.exp, -23);

        let tiny = classify(f64::from_bits(1));
        assert_eq!(tiny.fin.mant, 1);
        assert_eq!(tiny.fin.exp, -1074);
        assert!(
            tiny.subnormal,
            "the smallest subnormal is a denormal operand"
        );

        let min_normal = classify(f64::MIN_POSITIVE);
        assert_eq!(min_normal.fin.exp, -1074);
        assert_eq!(min_normal.fin.mant, 1u128 << 52);
        assert!(
            !min_normal.subnormal,
            "the smallest *normal* is not a denormal operand, whatever its exponent field looks like next to the largest subnormal"
        );
    }

    /// A signalling NaN is the one with the significand MSB clear, and telling
    /// it from a quiet one is the whole of the `IE` rule for NaN operands.
    #[test]
    fn signalling_and_quiet_nans_are_separated_by_the_significand_msb() {
        assert_eq!(
            classify(f64::from_bits(0x7FF0_0000_0000_0001)).class,
            Class::SignallingNan
        );
        assert_eq!(
            classify(f64::from_bits(0x7FF8_0000_0000_0000)).class,
            Class::QuietNan
        );
        assert_eq!(
            classify(f32::from_bits(0x7F80_0001)).class,
            Class::SignallingNan
        );
        assert_eq!(classify(f32::from_bits(0x7FC0_0000)).class, Class::QuietNan);
        assert_eq!(classify(f64::INFINITY).class, Class::Infinite);
    }

    /// `representable` is `PE`'s whole definition, so each of its three ways to
    /// say no gets a case.
    #[test]
    fn representability_refuses_on_width_on_the_bottom_and_on_the_top() {
        assert!(representable::<f64>(3, 0), "3 * 2^0 is exactly 3.0");
        assert!(
            !representable::<f64>((1u128 << 53) + 1, 0),
            "54 significant bits do not fit in 53"
        );
        assert!(
            representable::<f64>(1u128 << 53, 0),
            "but 54 bits of which the low 53 are zero do"
        );
        assert!(
            !representable::<f64>(1, -1075),
            "one ulp below the smallest subnormal"
        );
        assert!(representable::<f64>(1, -1074), "and the smallest subnormal");
        assert!(
            !representable::<f64>(1, 1024),
            "2^1024 is one binade past the largest finite double"
        );
        assert!(!representable::<f32>((1u128 << 24) + 1, 0));
        assert!(representable::<f32>((1u128 << 24) + 2, 0));
    }

    /// Rounding to nearest-even, including the carry that widens the
    /// significand — the case a `& mask` implementation would lose.
    #[test]
    fn rounding_is_to_nearest_with_ties_to_even() {
        // 0b1011 to three bits: the tie goes to the even neighbour, 0b110.
        assert_eq!(round_rne(0b1011, 3, false), (0b110, 1));
        // 0b1001 to three bits: the tie again, and 0b100 is the even one.
        assert_eq!(round_rne(0b1001, 3, false), (0b100, 1));
        // The same tie with something below it is no longer a tie.
        assert_eq!(round_rne(0b1001, 3, true), (0b101, 1));
        // All ones carries out of the top and comes back one bit wider.
        assert_eq!(round_rne(0b1111, 3, false), (0b1000, 1));
        assert_eq!(round_rne(0b101, 3, false), (0b101, 0));
        assert_eq!(
            round_rne(0b101, 3, true),
            (0b101, 0),
            "a tail below a significand that already fits changes nothing"
        );
    }

    /// The four exact results, on operands whose answers are short enough to
    /// write out.
    #[test]
    fn the_exact_results_are_exact() {
        let three = classify(3.0f64).fin;
        let five = classify(5.0f64).fin;
        let product = exact_binary::<f64>(FpOp::Mul, three, five).expect("finite");
        assert!(!product.sticky);
        assert_eq!(product.mant >> product.mant.trailing_zeros(), 15);

        let sum = exact_binary::<f64>(FpOp::Add, three, five).expect("finite");
        assert_eq!(sum.mant >> sum.mant.trailing_zeros(), 1, "8 is 1 * 2^3");

        let diff = exact_binary::<f64>(FpOp::Sub, three, five).expect("finite");
        assert_eq!(diff.mant >> diff.mant.trailing_zeros(), 1, "|3 - 5| is 2");

        let quarter = exact_binary::<f64>(FpOp::Div, classify(1.0f64).fin, classify(4.0f64).fin)
            .expect("finite");
        assert!(!quarter.sticky, "a power-of-two divisor terminates");
        assert!(representable::<f64>(quarter.mant, quarter.exp));

        let third = exact_binary::<f64>(FpOp::Div, classify(1.0f64).fin, classify(3.0f64).fin)
            .expect("finite");
        assert!(third.sticky, "a third does not terminate in binary");

        let root = exact_sqrt::<f64>(classify(4.0f64).fin);
        assert!(!root.sticky);
        assert_eq!(
            root.mant >> root.mant.trailing_zeros(),
            1,
            "the root of 4 is 2"
        );
        assert!(exact_sqrt::<f64>(classify(2.0f64).fin).sticky);
    }

    /// **The claim task 103's brief asked to be proved rather than assumed:**
    /// one helper serves float-to-float in *both* directions, and it is the
    /// same [`result_flags`] the arithmetic uses.
    ///
    /// Widening is always exact for a finite operand — not by a special case in
    /// [`convert_float_flags`], but because every single-precision value passes
    /// all three of [`representable`]'s tests at double precision. That is
    /// checked here at the significand's widest, at the top of the range and at
    /// the very bottom of it, so the property is measured rather than restated.
    #[test]
    fn widening_is_exact_for_every_finite_single_and_narrowing_is_not() {
        for value in [
            1.0f32,
            f32::MAX,
            f32::MIN_POSITIVE,
            f32::from_bits(1),
            f32::from_bits(0x007F_FFFF),
            -0.0,
        ] {
            assert_eq!(
                convert_float_flags::<f32, f64>(value) & (PE | OE | UE),
                0,
                "{value:e} is exactly a double, so widening it rounds nothing"
            );
        }
        assert_eq!(
            convert_float_flags::<f32, f64>(f32::from_bits(1)),
            DE,
            "a subnormal single is a denormal operand however wide the destination is"
        );
        // And the same function narrowing, where all four of the numeric flags
        // are reachable.
        assert_eq!(convert_float_flags::<f64, f32>(1.0), 0);
        assert_eq!(convert_float_flags::<f64, f32>(1.0 / 3.0), PE);
        assert_eq!(convert_float_flags::<f64, f32>(f64::MAX), PE | OE);
        assert_eq!(
            convert_float_flags::<f64, f32>(f64::from_bits(0x3370_0000_0000_0000)),
            PE | UE,
            "2^-200 is far below the smallest single and flushes to zero"
        );
        assert_eq!(
            convert_float_flags::<f64, f32>(f64::from_bits(0x3730_0000_0000_0000)),
            0,
            "2^-140 is tiny at single precision and exactly a subnormal one, so it is not an underflow - the same rule MULSD MIN_POSITIVE, 0.5 obeys"
        );
        assert_eq!(
            convert_float_flags::<f64, f32>(f64::from_bits(0x000F_FFFF_FFFF_FFFF)),
            DE | UE | PE,
            "the largest subnormal double is a denormal operand *and* underflows to zero"
        );
    }

    /// The NaN rules, which differ between the conversions and MIN/MAX and are
    /// the reason the two cannot share a preamble.
    #[test]
    fn a_quiet_nan_is_invalid_for_min_and_max_and_for_nothing_else_here() {
        assert_eq!(min_max_flags(f64::NAN, 1.0), IE);
        assert_eq!(min_max_flags(1.0, f64::NAN), IE);
        assert_eq!(
            min_max_flags(f64::from_bits(0x7FF0_0000_0000_0001), 1.0),
            IE
        );
        assert_eq!(
            convert_float_flags::<f64, f32>(f64::NAN),
            0,
            "a conversion propagates a quiet NaN and raises nothing"
        );
        assert_eq!(binary_flags(FpOp::Add, f64::NAN, 1.0), 0);
        assert_eq!(
            min_max_flags(f64::NAN, f64::from_bits(0x000F_FFFF_FFFF_FFFF)),
            IE,
            "and a NaN suppresses the denormal-operand report, as everywhere else in this file"
        );
    }

    /// MIN and MAX raise nothing numeric: there is no result to round.
    #[test]
    fn min_and_max_raise_only_invalid_and_denormal() {
        assert_eq!(min_max_flags(1.0f64, 2.0), 0);
        assert_eq!(min_max_flags(f64::INFINITY, f64::NEG_INFINITY), 0);
        assert_eq!(min_max_flags(0.0f64, -0.0), 0);
        assert_eq!(min_max_flags(f64::MAX, f64::MAX), 0);
        assert_eq!(min_max_flags(f64::from_bits(1), 1.0), DE);
        assert_eq!(min_max_flags(1.0f32, f32::from_bits(1)), DE);
        // And "denormal" is a question about the operand's *own* format. The
        // smallest subnormal single is an ordinary normal double, so widening
        // it before asking is a different question with a different answer -
        // which is why `min_max_flags` is generic over the lane type rather
        // than taking everything as an `f64`.
        assert_eq!(min_max_flags(1.0f64, f64::from(f32::from_bits(1))), 0);
    }

    /// Integer to float is `PE` and nothing else, and it is `PE` exactly when
    /// the integer has more significant bits than the destination's
    /// significand.
    #[test]
    fn an_integer_is_inexact_exactly_when_it_does_not_fit_the_significand() {
        assert_eq!(int_to_float_flags::<f64>(0), 0);
        assert_eq!(int_to_float_flags::<f64>(1), 0);
        assert_eq!(int_to_float_flags::<f64>(-1), 0);
        assert_eq!(int_to_float_flags::<f64>(1 << 53), 0);
        assert_eq!(int_to_float_flags::<f64>((1 << 53) + 1), PE);
        assert_eq!(int_to_float_flags::<f64>(-((1 << 53) + 1)), PE);
        assert_eq!(int_to_float_flags::<f64>(i64::MIN), 0, "-2^63 is one bit");
        assert_eq!(int_to_float_flags::<f64>(i64::MAX), PE);
        assert_eq!(int_to_float_flags::<f32>(1 << 24), 0);
        assert_eq!(int_to_float_flags::<f32>((1 << 24) + 1), PE);
        assert_eq!(
            int_to_float_flags::<f32>(i64::MAX) & (OE | UE),
            0,
            "no i64 is large enough to overflow a single, so those arms are unreachable"
        );
    }

    /// Float to integer, the direction that does **not** share
    /// [`result_flags`]: no `DE` for a denormal source, and an `IE` that
    /// excludes `PE` rather than implying it.
    #[test]
    fn float_to_integer_reports_no_denormal_and_never_invalid_with_inexact() {
        // The two sides of a 64-bit destination's range boundary, as bit
        // patterns: `-2^63` is the last value in range and `+2^63` the first
        // one out of it, and a decimal literal for either is 19 digits of
        // precision an `f64` does not need.
        const TWO_POW_63: f64 = f64::from_bits(0x43E0_0000_0000_0000);
        const NEG_TWO_POW_63: f64 = f64::from_bits(0xC3E0_0000_0000_0000);
        let take = |value: f64, dst_bits: u32, mode: RoundingMode| {
            let flags = FpFlags::new();
            let int = flagged_float_to_int(&flags, value, dst_bits, mode);
            (int, flags.take())
        };
        assert_eq!(take(1.0, 64, RoundingMode::Nearest).1, 0);
        assert_eq!(take(1.5, 64, RoundingMode::Nearest), (2, PE));
        assert_eq!(take(2.5, 64, RoundingMode::Nearest), (2, PE));
        assert_eq!(take(1.5, 64, RoundingMode::Zero), (1, PE));
        assert_eq!(take(-0.5, 64, RoundingMode::Zero), (0, PE));
        assert_eq!(
            take(
                f64::from_bits(0x000F_FFFF_FFFF_FFFF),
                64,
                RoundingMode::Zero
            )
            .1,
            PE,
            "the largest subnormal double truncates to zero inexactly, and raises no DE - this direction has none"
        );
        assert_eq!(take(f64::NAN, 64, RoundingMode::Nearest).1, IE);
        assert_eq!(take(f64::INFINITY, 32, RoundingMode::Zero).1, IE);
        assert_eq!(
            take(2147483647.5, 32, RoundingMode::Nearest).1,
            IE,
            "inexact *and* out of range, and the host reports IE alone"
        );
        assert_eq!(
            take(2147483647.5, 32, RoundingMode::Zero),
            (2147483647, PE),
            "the same value truncated fits, and then it is merely inexact"
        );
        assert_eq!(
            take(NEG_TWO_POW_63, 64, RoundingMode::Zero),
            (i64::MIN, 0),
            "-2^63 is the last value in range, exactly"
        );
        assert_eq!(take(TWO_POW_63, 64, RoundingMode::Zero).1, IE);
    }

    /// The far-apart shortcut, and the reason it is allowed to skip the
    /// arithmetic: the answer is the larger operand, inexactly.
    #[test]
    fn operands_a_long_way_apart_short_circuit_to_inexact() {
        let big = classify(1.0f64).fin;
        let small = classify(f64::from_bits(1)).fin;
        assert!(exact_binary::<f64>(FpOp::Add, big, small).is_none());
        assert_eq!(binary_flags(FpOp::Add, 1.0f64, f64::from_bits(1)), DE | PE);
    }
}
