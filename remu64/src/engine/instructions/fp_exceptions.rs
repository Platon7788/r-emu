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
//! Finite SSE/AVX sums, products and quotients pack results and sticky flags
//! using guest MXCSR in every rounding mode. Division retains the integer remainder until rounding;
//! rounding a host quotient first would lose that information.
//!
//! Narrowing a double to a single can produce the same finite bits with
//! different flags. Test overflow and tininess *after rounding to destination
//! precision with an unbounded exponent*, not by inspecting the packed f32.
//!
//! # What is deliberately not modelled
//!
//! * **Unmasked exceptions.** A real processor with `OM` clear raises `#XM`
//!   rather than delivering `±inf`; remu64 delivers the masked result and sets
//!   the flag regardless. The differential oracle runs with all six masked, so
//!   nothing here is measured against the unmasked behaviour and nothing here
//!   claims it.
//! * **`FTZ` and `DAZ`.** SSE/VEX `ROUND*` and floating-point `MIN*`/`MAX*`
//!   apply DAZ before computing the result and flags. Scalar `COMIS*` and
//!   `UCOMIS*` likewise normalize both inputs before setting RFLAGS and
//!   classifying exceptions, including their VEX forms. SSE/VEX scalar and
//!   packed `CMP*` mask predicates apply the same rule to active lanes only.
//!   Scalar and packed square roots likewise apply DAZ before classification
//!   and rounding. Floating ADD/SUB, including horizontal and alternating
//!   forms, normalize both inputs before the sum. MUL/DIV normalize inputs
//!   before checking for invalid operations and zero divisors. Conversions
//!   between f32 and f64 apply DAZ in the source precision before conversion
//!   and status calculation. Rounded and truncating conversions to signed
//!   GPRs or packed doublewords also apply DAZ before integer conversion.
//!   VEX FMA normalizes all three active inputs before computing the single
//!   rounded result and its sticky flags. Narrowing to f32, ADD/SUB, MUL/DIV
//!   and FMA implement masked FTZ on each final result; this is not general FTZ support.

use std::cell::Cell;
use std::ops::{Add, Sub};

use super::{
    IntegerStatus, RoundingMode, SseFloat, compare_predicate, float_to_int_checked, sse_binary,
    sse_max, sse_min, sse_unary,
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
    (shift_nearest_even(m, drop, sticky), drop)
}

/// Round on the requested binary grid. A shift of 128 can still be a tie;
/// a larger shift places even the largest magnitude below half a unit.
fn shift_nearest_even(m: u128, drop: u32, sticky: bool) -> u128 {
    debug_assert!(drop > 0);
    if drop > u128::BITS {
        return 0;
    }
    let half = 1u128 << (drop - 1);
    let low = m & (half | (half - 1));
    let mut q = m.checked_shr(drop).unwrap_or(0);
    if low > half || (low == half && (sticky || q & 1 == 1)) {
        q += 1;
    }
    q
}

/// Round a non-zero magnitude `m` to `prec` significant bits **away from zero**
/// or **toward** it, with `sticky` saying there is more below it.
///
/// The directed companion to [`round_rne`], with the same `(rounded, dropped)`
/// contract. Used for directed sums and for the FMA exception calculation.
fn round_directed(m: u128, prec: u32, sticky: bool, away: bool) -> (u128, u32) {
    let b = bits(m);
    if b <= prec {
        // Nothing to drop at this width. Rounding away from zero can still
        // move the value, but by less than one unit in the last place of a
        // `prec`-bit significand — which cannot move the *leading* bit unless
        // the significand is already `prec` bits of ones.
        if away && sticky && b == prec && m == (1u128 << b) - 1 {
            return (m + 1, 0);
        }
        return (m, 0);
    }
    let drop = b - prec;
    let low = m & ((1u128 << drop) - 1);
    let q = m >> drop;
    if away && (low != 0 || sticky) {
        (q + 1, drop)
    } else {
        (q, drop)
    }
}

/// Which way `mode` moves the magnitude of a result whose sign is `neg`:
/// `None` for round-to-nearest, `Some(true)` away from zero, `Some(false)`
/// toward it.
fn away_from_zero(mode: RoundingMode, neg: bool) -> Option<bool> {
    match mode {
        RoundingMode::Nearest => None,
        RoundingMode::Zero => Some(false),
        RoundingMode::Down => Some(neg),
        RoundingMode::Up => Some(!neg),
    }
}

/// Where the top bit of the rounded result sits — `floor(log2 |value|)`, which
/// is what "tiny" and "too large" are both statements about.
fn rounded_msb<T: SseFloat>(ex: Exact) -> i32 {
    let (q, drop) = round_rne(ex.mant, T::PREC, ex.sticky);
    ex.exp + drop as i32 + bits(q) as i32 - 1
}

/// [`rounded_msb`] under an arbitrary rounding mode.
fn rounded_msb_under<T: SseFloat>(ex: Exact, away: Option<bool>) -> i32 {
    let (q, drop) = match away {
        None => round_rne(ex.mant, T::PREC, ex.sticky),
        Some(away) => round_directed(ex.mant, T::PREC, ex.sticky, away),
    };
    ex.exp + drop as i32 + bits(q) as i32 - 1
}

/// The largest product of two binary64 significands is only 106 bits.
fn exact_product(a: Fin, b: Fin) -> Exact {
    Exact {
        mant: a.mant * b.mant,
        exp: a.exp + b.exp,
        sticky: false,
    }
}

/// Finite, nonzero operands only. Normalizing *both* significands, including
/// subnormals, puts their ratio strictly between 1/2 and 2. Scaling it by
/// 2^64 retains at least 64 significant bits, more than either destination's
/// precision. The remainder is the sticky bit for everything below them.
fn exact_quotient<T: SseFloat>(a: Fin, b: Fin) -> Exact {
    let s1 = T::PREC - bits(a.mant);
    let s2 = T::PREC - bits(b.mant);
    let num = (a.mant << s1) << 64;
    let den = b.mant << s2;
    Exact {
        mant: num / den,
        exp: (a.exp - s1 as i32) - (b.exp - s2 as i32) - 64,
        sticky: !num.is_multiple_of(den),
    }
}

/// The exact result of a two-operand operation on two finite non-zero operands.
///
/// `None` means "the operands are [`FAR_APART`]": the result is the larger
/// operand, inexact, and neither tiny nor overflowing.
fn exact_binary<T: SseFloat>(op: FpOp, a: Fin, b: Fin) -> Option<Exact> {
    match op {
        FpOp::Mul => Some(exact_product(a, b)),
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
        FpOp::Div => Some(exact_quotient::<T>(a, b)),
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

/// [`result_flags`] under an arbitrary rounding mode, for a result whose sign
/// is `neg`.
///
/// **`PE` is mode-independent and `OE`/`UE` are not.** A value either is one the
/// format can hold or it is not, whichever way a mode would have rounded it —
/// so [`representable`] is asked unchanged. But overflow and underflow are both
/// statements about where the *rounded* value's leading bit lands, and the
/// mode decides that: a magnitude a hair above the largest finite rounds back
/// down to it under round-to-nearest and does not overflow, and rounds up to an
/// infinity under round-away and does.
///
/// FMA and format conversion use this for flags. Directed arithmetic
/// computes flags while packing its value in [`pack_directed`].
fn result_flags_under<T: SseFloat>(ex: Exact, neg: bool, mode: RoundingMode) -> u32 {
    if ex.mant == 0 && !ex.sticky {
        return 0;
    }
    if !ex.sticky && representable::<T>(ex.mant, ex.exp) {
        return 0;
    }
    let msb = rounded_msb_under::<T>(ex, away_from_zero(mode, neg));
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
    classified_binary_flags::<T>(op, classify(src1), classify(src2))
}

fn classified_binary_flags<T: SseFloat>(op: FpOp, a: Operand, b: Operand) -> u32 {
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
/// if DAZ is clear, and `CVTSS2SD` of one then reports `DE`.
fn convert_float_flags<S: SseFloat, D: SseFloat>(mode: RoundingMode, src: S) -> u32 {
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
    flags
        | result_flags_under::<D>(
            Exact {
                mant: a.fin.mant,
                exp: a.fin.exp,
                sticky: false,
            },
            a.fin.neg,
            mode,
        )
}

/// All finite f32 values widen exactly: no RC read is necessary. Signalling
/// NaNs and denormal operands can still raise flags.
pub(crate) fn widen_with_flags(src: f32, mxcsr: u32) -> (f64, u32) {
    // A subnormal f32 becomes normal when widened: apply guest DAZ first.
    let src = src.with_daz(mxcsr);
    (
        f64::from(src),
        convert_float_flags::<f32, f64>(RoundingMode::Nearest, src),
    )
}

/// Keep scalar and packed lanes on the same policy: decode RC once and use
/// it for both the delivered bits and their OE/UE/PE classification.
pub(crate) fn narrow_with_flags(src: f64, mxcsr: u32) -> (f32, u32) {
    let src = src.with_daz(mxcsr);
    let mode = RoundingMode::from_mxcsr(mxcsr);
    let flags = FpFlags::new();
    let value = with_masked_ftz(&flags, mxcsr, |lane| {
        lane.raise(convert_float_flags::<f64, f32>(mode, src));
        mode.narrow_f64_to_f32(src)
    });
    (value, flags.take())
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
/// The range and precision decisions come from [`float_to_int_checked`].
/// An invalid lane raises IE, not IE | PE, even if rounding changed it.
/// Flags from other lanes or earlier instructions are not discarded.
///
///
/// Apply DAZ in the original precision, before a subnormal single can
/// become a normal double. After that step widening is exact, so both widths
/// can share rounding, range checks and inexact classification. With DAZ off,
/// a subnormal source raises PE, not DE; with DAZ on it is an exact zero.
pub(crate) fn flagged_float_to_int<T: SseFloat + Into<f64>>(
    flags: &FpFlags,
    src: T,
    dst_bits: u32,
    mode: RoundingMode,
    mxcsr: u32,
) -> i64 {
    let value = src.with_daz(mxcsr).into();
    let (int, status) = float_to_int_checked(value, dst_bits, mode);
    flags.raise(match status {
        IntegerStatus::Exact => 0,
        IntegerStatus::Inexact => PE,
        IntegerStatus::Invalid => IE,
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
// The comparisons.
// ---------------------------------------------------------------------------
//
// `COMISS`/`COMISD` signal the invalid-operation exception for **any** NaN;
// `UCOMISS`/`UCOMISD` only for a signalling one; and `CMPPS`/`CMPPD`/`CMPSS`/
// `CMPSD` split their predicates into a quieting group and a signalling group.
// That is one rule with one parameter — *does a quiet NaN signal here* — and
// [`compare_flags`] is it. Measured on this host, in
// `tests/mxcsr_sticky_probe.rs`:
//
// ```text
// comisd  qnan, 1.0 -> IE      ucomisd qnan, 1.0 -> -
// comisd  snan, 1.0 -> IE      ucomisd snan, 1.0 -> IE
// comisd  sub,  1.0 -> DE      ucomisd sub,  1.0 -> DE
// comisd  qnan, sub -> IE      ucomisd qnan, sub -> -
// ```
//
// The last column is the row that is not guessable from the first three: a
// quiet NaN under `UCOMISD` raises **nothing**, and it suppresses the denormal
// report of the operand beside it even though it signalled no exception of its
// own. That is the same suppression the binary operations obey — a NaN
// propagates and the operation does not proceed — and it is why this function
// returns from inside the NaN branch rather than falling through to the
// denormal test.

/// Does the `CMP*` predicate `imm` signal the invalid-operation exception on a
/// **quiet** NaN?
///
/// The SDM pairs every predicate with a twin sixteen values up — `EQ_OQ`/`EQ_OS`,
/// `NEQ_UQ`/`NEQ_US`, `UNORD_Q`/`UNORD_S` — differing only in this. Measured
/// over all thirty-two of `VCMPPS`'s predicates against a quiet NaN, the
/// signalling set is
///
/// ```text
/// 1 2 5 6 9 10 13 14 16 19 20 23 24 27 28 31
/// ```
///
/// which is the parity of `imm8[0] ^ imm8[1] ^ imm8[4]` and nothing else — the
/// low two bits pick the predicate's position inside its group of four, and
/// `imm8[4]` flips the whole table's sense. Written as that parity rather than
/// as a sixteen-entry list because a list is sixteen chances to mistype a row,
/// and a test below holds the parity to the measured set.
///
/// The legacy three-bit encodings reach only `imm & 7`, where `imm8[4]` is
/// zero and the rule reduces to `imm8[0] ^ imm8[1]`: `LT`, `LE`, `NLT` and
/// `NLE` signal, and `EQ`, `UNORD`, `NEQ` and `ORD` do not.
pub(crate) fn predicate_signals_on_quiet_nan(imm: u8) -> bool {
    let imm = imm & 0x1F;
    (imm ^ (imm >> 1) ^ (imm >> 4)) & 1 == 1
}

/// Everything a floating-point comparison raises for one lane.
///
/// `signal_on_quiet` is the whole difference between `COMISS` and `UCOMISS`,
/// and between a signalling predicate of `CMPPS` and a quieting one. There is
/// no arithmetic here, so no result can be inexact, tiny or too large: what
/// remains is `IE` and the denormal-operand `DE`.
pub(crate) fn compare_flags<T: SseFloat>(src1: T, src2: T, signal_on_quiet: bool) -> u32 {
    let a = classify(src1);
    let b = classify(src2);
    if a.class == Class::SignallingNan || b.class == Class::SignallingNan {
        return IE;
    }
    if a.is_nan() || b.is_nan() {
        // Measured: a quiet NaN beside a subnormal reports `IE` under `COMISD`
        // and **nothing** under `UCOMISD`. Either way the denormal operand is
        // never examined.
        return if signal_on_quiet { IE } else { 0 };
    }
    if a.subnormal || b.subnormal { DE } else { 0 }
}

// ---------------------------------------------------------------------------
// ROUND.
// ---------------------------------------------------------------------------

/// Everything `ROUNDPS`/`ROUNDPD`/`ROUNDSS`/`ROUNDSD` and their VEX forms raise
/// for one lane, given the instruction's `imm8`.
///
/// Three measured facts, none of which the arithmetic rules above would have
/// supplied:
///
/// * **`imm8[3]`, the suppress-precision bit, removes `PE` entirely.** Every
///   immediate from 8 to 15 reports nothing for a source of `1.5`, where every
///   immediate from 0 to 7 reports `PE`.
/// * **`ROUND*` raises no `DE`.** A subnormal source reports `PE` alone — the
///   same shape as float-to-integer, and the opposite of `MIN`/`MAX` and of the
///   comparisons, which do report it.
/// * **`PE` does not depend on the rounding mode**, and so not on `imm8[2]`
///   either, even though the *value* does. Rounding to an integral value
///   changes a non-integral source under every mode and leaves an integral one
///   alone under every mode, so "the result differs from the source" is exactly
///   "the source is not an integer". Measured across all sixteen immediates
///   crossed with all four `MXCSR.RC` settings: 128 rows, and the `PE` column
///   depends on `imm8[3]` and on the source and on nothing else.
///
/// A signalling NaN is an invalid operation and a quiet one raises nothing,
/// which is the rule the whole file shares. Note that a signalling NaN reports
/// `IE` *alone* even though its quieted result differs from the source: the
/// NaN branch returns before the precision test, because there was no rounding.
pub(crate) fn round_flags<T: SseFloat>(src: T, imm8: u8) -> u32 {
    let a = classify(src);
    if a.class == Class::SignallingNan {
        return IE;
    }
    if a.is_nan() || !a.is_finite() {
        return 0;
    }
    /// `imm8[3]`: suppress the precision exception.
    const SUPPRESS_PE: u8 = 0x08;
    if imm8 & SUPPRESS_PE != 0 {
        return 0;
    }
    if is_integral(a.fin) { 0 } else { PE }
}

/// Is `(-1)^neg * mant * 2^exp` a whole number?
///
/// Zero is. A value whose exponent is not negative is. Otherwise it is one
/// exactly when the significand's low `-exp` bits are clear, which is the
/// integer form earning its keep again: no rounding, no comparison against a
/// recomputed result, and nothing for a subnormal to break.
///
/// A non-zero `u128` has fewer than 128 trailing zeros, so needing 128 or more
/// of them settles it — and that arm is **not** a formality. Every double below
/// about `2^-75` has an exponent past `-128`, which is most of the subnormal
/// range and a large slice of the normal one; the first draft folded it into
/// the divisibility test the wrong way round and called all of them integral,
/// and the oracle answered with 99 `roundpd` draws where the hardware reported
/// `PE` and the engine reported nothing.
fn is_integral(fin: Fin) -> bool {
    if fin.mant == 0 || fin.exp >= 0 {
        return true;
    }
    let places = (-fin.exp) as u32;
    places < 128 && fin.mant.trailing_zeros() >= places
}

// ---------------------------------------------------------------------------
// The fused multiply-adds.
// ---------------------------------------------------------------------------
//
// Task 102's registry recorded this family as needing "a `2*PREC`-bit addend
// rather than a `PREC`-bit one", and that is the whole of it: a fused
// multiply-add rounds **once**, at the end, so the product is exact by
// construction and cannot raise anything of its own. What the host says, and
// what no reading of the multiply's rule plus the add's rule would give:
//
// ```text
// vfmadd213sd max*2+-max              -> -          (the product overflows; the sum does not)
// vfmadd213sd (1+e)*(1+e)+-2^-104     -> -          (the product is inexact; the sum is exact)
// vfmadd213sd (1+e)*(1+e)+0           -> PE
// vfmadd213sd inf*0+qnan              -> -          (a NaN operand beats the invalid operation)
// vfmadd213sd inf*0+sub               -> IE         (and invalid beats the denormal report)
// vfmadd213sd sub*1+inf               -> DE         (an infinite result still reports the operand)
// vfmadd213sd tiny*tiny+0             -> DE|UE|PE
// vfmadd213sd min*0.5+0               -> -          (tiny, and exact)
// ```
//
// Two of those rows are the reason the two-step derivation is not merely
// imprecise but wrong in both directions: `max*2+-max` would report `OE|PE`
// from the multiply alone, and `(1+e)*(1+e)+-2^-104` would report `PE`. The
// hardware reports neither.

/// How wide a window [`exact_sum`] keeps around the exact sum.
///
/// Chosen so that the aligned terms and their sum stay inside an `i128`: each
/// retained term is under `2^ALIGN_WINDOW` and there are two of them. It is
/// also what makes the window *safe* to cap, and the argument is short. Suppose
/// the exact sum needs more than `ALIGN_WINDOW` bits between the top of the
/// larger term and the bottom of the smaller. The product carries at most
/// `2*PREC` significant bits and the addend at most `PREC`, so a spread that
/// wide means one term's magnitude exceeds the other's by at least
/// `ALIGN_WINDOW - 2*PREC` binades — fourteen of them at double precision, in
/// the worst arrangement — and two terms that far apart cannot cancel. The
/// dominant term therefore survives into the window with all but one of its
/// leading bits, so the truncated tail is only ever a sticky bit and never the
/// answer.
const ALIGN_WINDOW: i32 = 120;

/// Exact sum of two nonzero finite signed terms (including a full-width
/// significand product in the FMA path). The tail is kept on the correct
/// side of the result even when two terms with very different exponents subtract.
fn exact_sum(product: Fin, addend: Fin) -> (Exact, bool) {
    let top = |t: Fin| t.exp + bits(t.mant) as i32 - 1;
    let highest = top(product).max(top(addend));
    let base = product
        .exp
        .min(addend.exp)
        .max(highest - (ALIGN_WINDOW - 1));

    let mut acc: i128 = 0;
    // At most one of the two terms can fall below `base` — the one that
    // achieves `highest` starts at most `2*PREC` bits below its own top, which
    // is inside the window — so one flag for "something was dropped, and it was
    // negative" is enough.
    let mut dropped_neg = None;
    for t in [product, addend] {
        let magnitude = if t.exp >= base {
            t.mant << (t.exp - base) as u32
        } else {
            let places = (base - t.exp) as u32;
            let (kept, lost) = if places >= 128 {
                (0, t.mant != 0)
            } else {
                (t.mant >> places, t.mant & ((1u128 << places) - 1) != 0)
            };
            if lost {
                dropped_neg = Some(t.neg);
            }
            kept
        };
        let signed = magnitude as i128;
        acc += if t.neg { -signed } else { signed };
    }

    let Some(dropped_neg) = dropped_neg else {
        return (
            Exact {
                mant: acc.unsigned_abs(),
                exp: base,
                sticky: false,
            },
            acc < 0,
        );
    };
    // The retained sum is an integer and what was dropped is a fraction `f` in
    // `(0, 1)` with a sign of its own. When the two signs agree the magnitude
    // is `|acc| + f` and `acc` is the mantissa; when they differ it is
    // `|acc| - f = (|acc| - 1) + (1 - f)`, and the mantissa is one less. Either
    // way the residual is strictly inside `(0, 1)`, which is what `sticky`
    // means.
    let mant = if acc == 0 || (acc < 0) == dropped_neg {
        acc.unsigned_abs()
    } else {
        acc.unsigned_abs() - 1
    };
    (
        Exact {
            mant,
            exp: base,
            sticky: true,
        },
        // An exact cancellation of the retained part leaves only the dropped
        // fraction, whose sign is then the whole answer's.
        if acc == 0 { dropped_neg } else { acc < 0 },
    )
}

/// Compute one fused lane in arithmetic role order (after DAZ, before FTZ).
/// NaN payload priority is independent of which source raised invalid.
pub(super) fn flagged_fma<T: SseFloat>(
    flags: &FpFlags,
    m1: T,
    m2: T,
    addend: T,
    negate_product: bool,
    negate_addend: bool,
    mode: RoundingMode,
) -> T {
    let a = classify(m1);
    let b = classify(m2);
    let c = classify(addend);
    if a.is_nan() || b.is_nan() || c.is_nan() {
        if [a.class, b.class, c.class].contains(&Class::SignallingNan) {
            flags.raise(IE);
        }
        return (if a.is_nan() {
            m1
        } else if b.is_nan() {
            m2
        } else {
            addend
        })
        .quieted();
    }

    let pn = a.fin.neg ^ b.fin.neg ^ negate_product;
    let cn = c.fin.neg ^ negate_addend;
    let pinf = !a.is_finite() || !b.is_finite();
    if (pinf && (a.is_zero() || b.is_zero())) || (pinf && !c.is_finite() && pn != cn) {
        flags.raise(IE);
        return T::INDEFINITE;
    }
    if a.subnormal || b.subnormal || c.subnormal {
        flags.raise(DE);
    }
    let sign = 1_u128 << (T::LANE_BITS - 1);
    let signed = |mag: u128, neg: bool| T::from_lane(mag | if neg { sign } else { 0 });
    if pinf || !c.is_finite() {
        return signed(sign - (1 << T::MANT_BITS), if pinf { pn } else { cn });
    }

    let p = Fin {
        mant: a.fin.mant * b.fin.mant,
        exp: a.fin.exp + b.fin.exp,
        neg: pn,
    };
    let c = Fin { neg: cn, ..c.fin };
    if p.mant == 0 && c.mant == 0 {
        return signed(
            0,
            if pn == cn {
                pn
            } else {
                mode == RoundingMode::Down
            },
        );
    }
    if p.mant == 0 {
        return T::from_lane(addend.to_lane() ^ if negate_addend { sign } else { 0 });
    }
    let (ex, neg) = if c.mant == 0 {
        (
            Exact {
                mant: p.mant,
                exp: p.exp,
                sticky: false,
            },
            pn,
        )
    } else {
        exact_sum(p, c)
    };
    if ex.mant == 0 {
        return signed(0, mode == RoundingMode::Down);
    }
    pack_exact::<T>(flags, ex, neg, mode)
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

/// Add two finite numbers under the guest rounding mode. Gradual underflow
/// requires no extra rounding: a sum of inputs on the subnormal grid stays
/// on that grid. Nonfinite operands go through the existing x86 NaN and
/// exception-priority path without changing the sign of a source NaN.
fn finite_sum<T: SseFloat>(
    flags: &FpFlags,
    x: T,
    y: T,
    mode: RoundingMode,
    subtract: bool,
) -> Option<T> {
    let a = classify(x);
    let b = classify(y);
    if !a.is_finite() || !b.is_finite() {
        return None;
    }
    if a.subnormal || b.subnormal {
        flags.raise(DE);
    }
    let a = a.fin;
    let mut b = b.fin;
    b.neg ^= subtract;
    let sign_bit = 1_u128 << (T::LANE_BITS - 1);
    let zero = |negative: bool| T::from_lane(if negative { sign_bit } else { 0 });
    if a.mant == 0 && b.mant == 0 {
        return Some(zero(if a.neg == b.neg {
            a.neg
        } else {
            mode == RoundingMode::Down
        }));
    }
    if a.mant == 0 {
        return Some(T::from_lane(
            y.to_lane() ^ if subtract { sign_bit } else { 0 },
        ));
    }
    if b.mant == 0 {
        return Some(x);
    }

    let (ex, negative) = exact_sum(a, b);
    if ex.mant == 0 {
        return Some(zero(mode == RoundingMode::Down));
    }
    Some(pack_exact::<T>(flags, ex, negative, mode))
}

/// Classify tininess at destination precision with an unbounded exponent.
/// Pack a tiny result directly on the destination subnormal grid.
fn pack_exact<T: SseFloat>(flags: &FpFlags, ex: Exact, negative: bool, mode: RoundingMode) -> T {
    // A sticky sum fills (at worst, all but one bit of) ALIGN_WINDOW:
    // cancellation large enough to make a short significand is exact.
    // A quotient also has guard bits by construction; a product has no tail.
    debug_assert!(!ex.sticky || bits(ex.mant) > T::PREC);
    let direction = away_from_zero(mode, negative);
    let (q, drop) = match direction {
        None => round_rne(ex.mant, T::PREC, ex.sticky),
        Some(away) => round_directed(ex.mant, T::PREC, ex.sticky, away),
    };
    let sign_bit = 1_u128 << (T::LANE_BITS - 1);
    let exp = ex.exp + drop as i32;
    let width = bits(q);
    let msb = exp + width as i32 - 1;
    let magnitude = if msb > T::EMAX {
        flags.raise(OE | PE);
        let inf = sign_bit - (1 << T::MANT_BITS);
        if direction != Some(false) {
            inf
        } else {
            inf - 1
        }
    } else {
        if ex.sticky || !representable::<T>(ex.mant, ex.exp) {
            flags.raise(if msb < T::EMIN { UE | PE } else { PE });
        }
        if msb < T::EMIN {
            // Start from the exact magnitude, NOT the precision-rounded q:
            // two nearest-even roundings can turn a near tie into a tie.
            if ex.exp >= T::MIN_SUB_EXP {
                debug_assert!(!ex.sticky);
                ex.mant << (ex.exp - T::MIN_SUB_EXP)
            } else {
                let shift = (T::MIN_SUB_EXP - ex.exp) as u32;
                match direction {
                    None => shift_nearest_even(ex.mant, shift, ex.sticky),
                    Some(away) => {
                        ex.mant.checked_shr(shift).unwrap_or(0)
                            + u128::from(away && (ex.sticky || ex.mant.trailing_zeros() < shift))
                    }
                }
            }
        } else {
            // Rounding can add a carry bit. Otherwise restore the implicit
            // leading one to its canonical position before dropping it.
            let sig = if width > T::PREC {
                q >> 1
            } else {
                q << (T::PREC - width)
            };
            (((msb + T::EXP_BIAS) as u128) << T::MANT_BITS) | (sig - (1 << T::MANT_BITS))
        }
    };
    T::from_lane(magnitude | if negative { sign_bit } else { 0 })
}

/// Input and rounding controls, and accumulated exceptions, for one ADD/SUB
/// instruction. Horizontal and alternating forms apply the same lane rules.
pub(super) struct AddSub {
    mxcsr: u32,
    rounding: RoundingMode,
    flags: FpFlags,
}

impl AddSub {
    pub(super) fn new(mxcsr: u32) -> Self {
        Self {
            mxcsr,
            rounding: RoundingMode::from_mxcsr(mxcsr),
            flags: FpFlags::new(),
        }
    }

    fn lane<T: SseFloat>(&self, x: T, y: T, op: FpOp, nonfinite: impl FnOnce(T, T) -> T) -> T {
        // DAZ is applied to both *inputs*, not to the possibly subnormal sum.
        let (x, y) = (x.with_daz(self.mxcsr), y.with_daz(self.mxcsr));
        with_masked_ftz(&self.flags, self.mxcsr, |flags| {
            if let Some(v) = finite_sum(flags, x, y, self.rounding, matches!(op, FpOp::Sub)) {
                return v;
            }
            flags.raise(binary_flags(op, x, y));
            sse_binary(x, y, nonfinite)
        })
    }

    pub(super) fn add<T: SseFloat + Add<Output = T>>(&self, x: T, y: T) -> T {
        self.lane(x, y, FpOp::Add, |p, q| p + q)
    }

    pub(super) fn sub<T: SseFloat + Sub<Output = T>>(&self, x: T, y: T) -> T {
        self.lane(x, y, FpOp::Sub, |p, q| p - q)
    }

    pub(super) fn flags(&self) -> u32 {
        self.flags.take()
    }
}

/// A finite product or quotient has XOR sign, including signed zero. The
/// caller handles nonfinite inputs and a zero divisor first: in particular
/// a denormal divided by zero raises ZE alone, not DE followed by ZE.
fn pack_mul_div<T: SseFloat>(
    flags: &FpFlags,
    mode: RoundingMode,
    a: Operand,
    b: Operand,
    magnitude: impl FnOnce(Fin, Fin) -> Exact,
) -> T {
    if a.subnormal || b.subnormal {
        flags.raise(DE);
    }
    let negative = a.fin.neg ^ b.fin.neg;
    if a.is_zero() || b.is_zero() {
        return T::from_lane(u128::from(negative) << (T::LANE_BITS - 1));
    }
    pack_exact::<T>(flags, magnitude(a.fin, b.fin), negative, mode)
}

/// Apply masked FTZ to this lane only. A tiny exact subnormal raises UE|PE
/// when flushed. An inexact tiny result can round up to the minimum normal
/// on the subnormal grid: UE, not just the delivered exponent, catches that
/// case. Sticky flags from other lanes or earlier instructions must not.
#[inline]
pub(super) fn with_masked_ftz<T: SseFloat>(
    flags: &FpFlags,
    mxcsr: u32,
    compute: impl FnOnce(&FpFlags) -> T,
) -> T {
    const MASKED_FTZ: u32 = (1 << 15) | (1 << 11); // FTZ and underflow mask
    if mxcsr & MASKED_FTZ != MASKED_FTZ {
        return compute(flags);
    }
    let lane = FpFlags::new();
    let value = compute(&lane);
    let raised = lane.take();
    let bits = value.to_lane();
    let sign = 1u128 << (T::LANE_BITS - 1);
    let magnitude = bits & (sign - 1);
    if raised & UE != 0 || (magnitude != 0 && magnitude < (1u128 << T::MANT_BITS)) {
        flags.raise(raised | UE | PE);
        T::from_lane(bits & sign)
    } else {
        flags.raise(raised);
        value
    }
}

/// Deliver a product or quotient outside the finite arithmetic path. The
/// guest has already applied DAZ. Re-evaluating the operands on the host
/// would turn an unflushed subnormal into zero when the caller uses DAZ
/// (for example, infinity * minsub would spuriously become invalid).
fn special_mul_div<T: SseFloat>(
    flags: &FpFlags,
    op: FpOp,
    x: T,
    y: T,
    a: Operand,
    b: Operand,
) -> T {
    debug_assert!(matches!(op, FpOp::Mul | FpOp::Div));
    debug_assert!(!a.is_finite() || !b.is_finite() || (op == FpOp::Div && b.is_zero()));
    let raised = classified_binary_flags::<T>(op, a, b);
    flags.raise(raised);
    // Source order chooses the NaN payload; even a losing sNaN raises IE.
    if a.is_nan() {
        return x.quieted();
    }
    if b.is_nan() {
        return y.quieted();
    }
    if raised & IE != 0 {
        return T::INDEFINITE;
    }

    // The only valid zero here is finite / infinity. Every other surviving
    // combination produces infinity, including infinity / signed zero.
    let sign = 1_u128 << (T::LANE_BITS - 1);
    let magnitude = if op == FpOp::Div && b.class == Class::Infinite {
        0
    } else {
        sign - (1 << T::MANT_BITS)
    };
    T::from_lane(magnitude | if a.fin.neg ^ b.fin.neg { sign } else { 0 })
}

/// One lane of a multiplication, and its exceptions.
pub(crate) fn flagged_mul<T: SseFloat>(flags: &FpFlags, mxcsr: u32, x: T, y: T) -> T {
    let (x, y) = (x.with_daz(mxcsr), y.with_daz(mxcsr));
    let mode = RoundingMode::from_mxcsr(mxcsr);
    with_masked_ftz(flags, mxcsr, |flags| {
        let a = classify(x);
        let b = classify(y);
        if a.is_finite() && b.is_finite() {
            return pack_mul_div::<T>(flags, mode, a, b, exact_product);
        }
        special_mul_div(flags, FpOp::Mul, x, y, a, b)
    })
}

/// One lane of a division, and its exceptions.
pub(crate) fn flagged_div<T: SseFloat>(flags: &FpFlags, mxcsr: u32, x: T, y: T) -> T {
    let (x, y) = (x.with_daz(mxcsr), y.with_daz(mxcsr));
    let mode = RoundingMode::from_mxcsr(mxcsr);
    with_masked_ftz(flags, mxcsr, |flags| {
        let a = classify(x);
        let b = classify(y);
        if a.is_finite() && b.is_finite() && !b.is_zero() {
            return pack_mul_div::<T>(flags, mode, a, b, exact_quotient::<T>);
        }
        special_mul_div(flags, FpOp::Div, x, y, a, b)
    })
}

/// One lane of a square root, and its exceptions.
pub(crate) fn flagged_sqrt<T: SseFloat>(flags: &FpFlags, mxcsr: u32, x: T) -> T {
    // With DAZ, a negative subnormal is -0, not an invalid negative radicand.
    let x = x.with_daz(mxcsr);
    let mode = RoundingMode::from_mxcsr(mxcsr);
    flags.raise(sqrt_flags(x));
    sse_unary(x, |v| v.sqrt_rounded(mode))
}

/// One MIN/MAX instruction's input mode and accumulated lane exceptions.
pub(super) struct MinMax {
    mxcsr: u32,
    flags: FpFlags,
}

impl MinMax {
    pub(super) fn new(mxcsr: u32) -> Self {
        Self {
            mxcsr,
            flags: FpFlags::new(),
        }
    }

    fn select<T: SseFloat>(&self, a: T, b: T, choose: impl FnOnce(T, T) -> T) -> T {
        let (x, y) = (a.with_daz(self.mxcsr), b.with_daz(self.mxcsr));
        self.flags.raise(min_max_flags(x, y));
        choose(x, y)
    }

    pub(super) fn min<T: SseFloat + PartialOrd>(&self, a: T, b: T) -> T {
        self.select(a, b, sse_min)
    }

    pub(super) fn max<T: SseFloat + PartialOrd>(&self, a: T, b: T) -> T {
        self.select(a, b, sse_max)
    }

    pub(super) fn flags(&self) -> u32 {
        self.flags.take()
    }
}

/// One lane of a `CMP*` comparison, and its exceptions.
///
/// The predicate decides both answers — which lanes come back all-ones, and
/// whether a quiet NaN signals — so taking `imm` once and asking
/// [`compare_predicate`] and [`compare_flags`] from one place is what keeps the
/// two from disagreeing about which predicate this is.
pub(crate) fn flagged_compare<T: SseFloat + PartialOrd>(
    flags: &FpFlags,
    mxcsr: u32,
    x: T,
    y: T,
    imm: u8,
) -> bool {
    let (x, y) = (x.with_daz(mxcsr), y.with_daz(mxcsr));
    flags.raise(compare_flags(x, y, predicate_signals_on_quiet_nan(imm)));
    compare_predicate(x, y, imm)
}

/// One lane of a `ROUND*`, and its exceptions.
pub(crate) fn flagged_round<T: SseFloat>(
    flags: &FpFlags,
    x: T,
    imm8: u8,
    mode: RoundingMode,
    round: impl Fn(T, RoundingMode) -> T,
) -> T {
    flags.raise(round_flags(x, imm8));
    round(x, mode)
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

    fn fma_flags<T: SseFloat>(
        m1: T,
        m2: T,
        addend: T,
        np: bool,
        nc: bool,
        mode: RoundingMode,
    ) -> u32 {
        let f = FpFlags::new();
        flagged_fma(&f, m1, m2, addend, np, nc, mode);
        f.take()
    }

    #[test]
    fn fused_far_tail_survives_the_alignment_window() {
        let f = FpFlags::new();
        // One minus the smallest subnormal lies just below one; a nearest
        // host seed cannot tell which direction the exact value lies.
        let v = flagged_fma(
            &f,
            1.0_f64,
            1.0,
            f64::from_bits(1),
            false,
            true,
            RoundingMode::Down,
        );
        assert_eq!(v.to_bits(), 1.0_f64.to_bits() - 1);
        assert_eq!(f.take(), DE | PE);
    }

    #[test]
    fn fused_product_keeps_all_106_bits_through_cancellation() {
        // (1+2^-52)(1-2^-52) - 1 = -2^-104 exactly.
        let f = FpFlags::new();
        let a = f64::from_bits(1.0_f64.to_bits() + 1);
        let b = f64::from_bits(1.0_f64.to_bits() - 2);
        let v = flagged_fma(&f, a, b, 1.0, false, true, RoundingMode::Nearest);
        assert_eq!(v.to_bits(), (1_u64 << 63) | (919_u64 << 52));
        assert_eq!(f.take(), 0);
    }

    #[test]
    fn fused_equal_and_opposite_signed_zeros_obey_guest_control() {
        for mode in [
            RoundingMode::Nearest,
            RoundingMode::Down,
            RoundingMode::Up,
            RoundingMode::Zero,
        ] {
            for pn in [false, true] {
                for cn in [false, true] {
                    let f = FpFlags::new();
                    let v = flagged_fma(&f, 0.0_f32, 1.0, 0.0, pn, cn, mode);
                    let neg = if pn == cn {
                        pn
                    } else {
                        mode == RoundingMode::Down
                    };
                    assert_eq!(v.to_bits(), u32::from(neg) << 31);
                    assert_eq!(f.take(), 0);
                }
            }
        }
    }

    #[test]
    fn nearest_tiny_product_and_quotient_round_once_on_the_final_grid() {
        let flags = FpFlags::new();
        // (1+2^-23)(1-2^-24) * 2^-150 is just ABOVE half a minsub.
        // Rounding first to 24 significant bits would create an exact tie.
        let a = f32::from_bits((52 << 23) + 1);
        let b = f32::from_bits((52 << 23) - 1);
        assert_eq!(flagged_mul(&flags, 0x1f80, a, b).to_bits(), 1);
        assert_eq!(flags.take(), UE | PE);
        for (n, expected) in [(1, 0), (3, 2), (5, 2), (7, 4)] {
            let flags = FpFlags::new();
            let x = f64::from_bits((1u64 << 63) | n);
            assert_eq!(
                flagged_div(&flags, 0x1f80, x, 2.0).to_bits(),
                (1u64 << 63) | expected
            );
            assert_eq!(flags.take(), DE | UE | PE);
        }
    }

    #[test]
    fn finite_nearest_sums_do_not_consult_host_arithmetic() {
        let op = AddSub::new(0x1f80);
        let no_host = |_: f32, _: f32| -> f32 { panic!("finite ADD used host rounding") };
        let above_one = f32::from_bits(0x3f80_0001);
        let half_ulp = f32::from_bits(0x3380_0000);
        let value = op.lane(above_one, half_ulp, FpOp::Add, no_host);
        assert_eq!(value.to_bits(), 0x3f80_0002);
        assert_eq!(op.flags(), PE);
        let sub = AddSub::new(0x1f80);
        let exact = sub.lane(f64::MIN_POSITIVE, f64::from_bits(1), FpOp::Sub, |_, _| {
            panic!("finite SUB used host rounding")
        });
        assert_eq!(exact.to_bits(), f64::MIN_POSITIVE.to_bits() - 1);
        assert_eq!(sub.flags(), DE);
    }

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
                convert_float_flags::<f32, f64>(RoundingMode::Nearest, value) & (PE | OE | UE),
                0,
                "{value:e} is exactly a double, so widening it rounds nothing"
            );
        }
        assert_eq!(
            convert_float_flags::<f32, f64>(RoundingMode::Nearest, f32::from_bits(1)),
            DE,
            "a subnormal single is a denormal operand however wide the destination is"
        );
        // And the same function narrowing, where all four of the numeric flags
        // are reachable.
        assert_eq!(
            convert_float_flags::<f64, f32>(RoundingMode::Nearest, 1.0),
            0
        );
        assert_eq!(
            convert_float_flags::<f64, f32>(RoundingMode::Nearest, 1.0 / 3.0),
            PE
        );
        assert_eq!(
            convert_float_flags::<f64, f32>(RoundingMode::Nearest, f64::MAX),
            PE | OE
        );
        assert_eq!(
            convert_float_flags::<f64, f32>(
                RoundingMode::Nearest,
                f64::from_bits(0x3370_0000_0000_0000)
            ),
            PE | UE,
            "2^-200 is far below the smallest single and flushes to zero"
        );
        assert_eq!(
            convert_float_flags::<f64, f32>(
                RoundingMode::Nearest,
                f64::from_bits(0x3730_0000_0000_0000)
            ),
            0,
            "2^-140 is tiny at single precision and exactly a subnormal one, so it is not an underflow - the same rule MULSD MIN_POSITIVE, 0.5 obeys"
        );
        assert_eq!(
            convert_float_flags::<f64, f32>(
                RoundingMode::Nearest,
                f64::from_bits(0x000F_FFFF_FFFF_FFFF)
            ),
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
            convert_float_flags::<f64, f32>(RoundingMode::Nearest, f64::NAN),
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
            let int = flagged_float_to_int(&flags, value, dst_bits, mode, 0x1f80);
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

    /// The sixteen predicates that signal on a **quiet** NaN, written out as
    /// the host reported them, against the parity
    /// [`predicate_signals_on_quiet_nan`] computes.
    ///
    /// The list is the measurement and the parity is the implementation, and
    /// keeping both is the point: a parity is one expression to get wrong and a
    /// list is sixteen, so the list is the authority and this test is what
    /// stops the expression drifting from it.
    #[test]
    fn the_signalling_predicates_are_the_sixteen_the_host_reported() {
        const MEASURED: [u8; 16] = [1, 2, 5, 6, 9, 10, 13, 14, 16, 19, 20, 23, 24, 27, 28, 31];
        for imm in 0u8..32 {
            assert_eq!(
                predicate_signals_on_quiet_nan(imm),
                MEASURED.contains(&imm),
                "predicate {imm} disagrees with what VCMPPS reported for a quiet NaN"
            );
        }
        // Bits above `imm8[4]` are not part of the predicate, so a `VCMPPS`
        // encoded with them set answers as the low five bits do.
        for imm in 0u8..32 {
            assert_eq!(
                predicate_signals_on_quiet_nan(imm),
                predicate_signals_on_quiet_nan(imm | 0xE0),
                "predicate {imm} changed when bits the ISA ignores were set"
            );
        }
    }

    /// `COMISS` signals for any NaN and `UCOMISS` only for a signalling one,
    /// and both stop looking at their operands once one of them is a NaN.
    #[test]
    fn a_quiet_nan_signals_for_the_ordered_compare_and_not_the_unordered_one() {
        let qnan = f64::NAN;
        let snan = f64::from_bits(0x7FF0_0000_0000_0001);
        let sub = f64::from_bits(0x000F_FFFF_FFFF_FFFF);
        assert_eq!(compare_flags(qnan, 1.0, true), IE, "COMISD of a quiet NaN");
        assert_eq!(compare_flags(qnan, 1.0, false), 0, "UCOMISD of a quiet NaN");
        assert_eq!(
            compare_flags(snan, 1.0, false),
            IE,
            "either signals on SNaN"
        );
        assert_eq!(compare_flags(sub, 1.0, false), DE, "a denormal operand");
        assert_eq!(
            compare_flags(qnan, sub, false),
            0,
            "a NaN suppresses the denormal report even when it signals nothing itself"
        );
        assert_eq!(
            compare_flags(qnan, sub, true),
            IE,
            "and reports only the invalid operation when it does"
        );
        assert_eq!(compare_flags(1.0, 2.0, true), 0, "two ordinary numbers");
    }

    /// Whether a value is a whole number, over the cases the exponent's sign
    /// and magnitude divide it into.
    ///
    /// The last two rows are the ones that caught a wrong answer: every double
    /// below about `2^-75` has an exponent past `-128`, so a test written as
    /// "128 or more places to shift means we cannot tell" calls all of them
    /// integral. A non-zero `u128` never has 128 trailing zeros, so 128 or more
    /// places settles it the other way.
    #[test]
    fn a_value_is_whole_exactly_when_its_low_bits_below_the_point_are_clear() {
        for (name, value, whole) in [
            ("0.0", 0.0f64, true),
            ("-0.0", -0.0, true),
            ("1.0", 1.0, true),
            ("2.0", 2.0, true),
            ("1.5", 1.5, false),
            ("-1.5", -1.5, false),
            ("1e300", 1e300, true),
            ("0.5", 0.5, false),
            ("2^-75", f64::from_bits(0x3B40_0000_0000_0000), false),
            ("2^-200", f64::from_bits(0x3370_0000_0000_0000), false),
            ("smallest subnormal", f64::from_bits(1), false),
        ] {
            assert_eq!(
                is_integral(classify(value).fin),
                whole,
                "{name} is{} a whole number",
                if whole { "" } else { " not" }
            );
        }
    }

    /// `ROUND*`'s three rules, each of which is a measurement rather than a
    /// consequence of the rules above it.
    #[test]
    fn round_suppresses_its_precision_flag_on_a_bit_and_reports_no_denormal() {
        let sub = f64::from_bits(0x000F_FFFF_FFFF_FFFF);
        let snan = f64::from_bits(0x7FF0_0000_0000_0001);
        assert_eq!(round_flags(1.5f64, 0), PE, "a non-integral source");
        assert_eq!(round_flags(2.0f64, 0), 0, "an integral one");
        assert_eq!(
            round_flags(1.5f64, 0x08),
            0,
            "imm8[3] suppresses the precision exception outright"
        );
        assert_eq!(
            round_flags(sub, 0),
            PE,
            "a subnormal source is inexact and reports no denormal operand"
        );
        assert_eq!(round_flags(snan, 0), IE, "a signalling NaN");
        assert_eq!(
            round_flags(snan, 0x08),
            IE,
            "and imm8[3] suppresses precision, not invalid"
        );
        assert_eq!(round_flags(f64::NAN, 0), 0, "a quiet NaN is propagated");
        assert_eq!(round_flags(f64::INFINITY, 0), 0, "an infinity is integral");
        // `imm8[2]` and `imm8[1:0]` choose the rounding mode and nothing here:
        // rounding to an integral value moves a non-integral source under every
        // mode and leaves an integral one alone under every mode.
        for imm in 0u8..8 {
            assert_eq!(round_flags(1.5f64, imm), PE, "imm8 = {imm}");
            assert_eq!(round_flags(1.5f64, imm | 0x08), 0, "imm8 = {}", imm | 0x08);
        }
    }

    /// **The fusion, stated as a test.** A product that is not representable
    /// and an addend that cancels exactly the part of it that was not: the
    /// fused operation is exact and raises nothing, and the multiply on its own
    /// raises `PE`.
    #[test]
    fn the_fused_operation_rounds_once_and_the_two_step_version_rounds_twice() {
        let eps = f64::from_bits(0x3CB0_0000_0000_0000); // 2^-52
        let p104 = f64::from_bits(0x3970_0000_0000_0000); // 2^-104
        let a = 1.0 + eps;
        assert_eq!(
            binary_flags::<f64>(FpOp::Mul, a, a),
            PE,
            "(1+e)*(1+e) needs 105 significand bits and a double has 53"
        );
        assert_eq!(
            fma_flags(a, a, -p104, false, false, RoundingMode::Nearest),
            0,
            "but the fused sum lands exactly on 1 + 2^-51"
        );
        assert_eq!(
            fma_flags(a, a, 0.0, false, false, RoundingMode::Nearest),
            PE,
            "and is inexact when nothing cancels it"
        );
        // The same argument at the top of the range: the product overflows and
        // the fused result is the largest finite value.
        assert_eq!(
            binary_flags::<f64>(FpOp::Mul, f64::MAX, 2.0),
            PE | OE,
            "MAX*2 overflows on its own"
        );
        assert_eq!(
            fma_flags(
                f64::MAX,
                2.0,
                -f64::MAX,
                false,
                false,
                RoundingMode::Nearest
            ),
            0,
            "and MAX*2 - MAX is MAX, exactly, with one rounding"
        );
    }

    /// The FMA family's invalid, denormal and tiny cases, and the priority
    /// between them — all measured on the host and none of them derivable from
    /// the multiply's rule and the add's.
    #[test]
    fn a_fused_multiply_adds_exceptions_have_the_priority_the_host_reported() {
        let sub = f64::from_bits(0x000F_FFFF_FFFF_FFFF);
        let snan = f64::from_bits(0x7FF0_0000_0000_0001);
        let tiny = f64::from_bits(1);
        let nearest = RoundingMode::Nearest;
        let f = |a, b, c| fma_flags(a, b, c, false, false, nearest);
        assert_eq!(f(snan, 1.0, 1.0), IE, "a signalling NaN multiplicand");
        assert_eq!(f(1.0, 1.0, snan), IE, "a signalling NaN addend");
        assert_eq!(f(f64::NAN, 1.0, 1.0), 0, "a quiet NaN propagates quietly");
        assert_eq!(f(f64::INFINITY, 0.0, 1.0), IE, "an infinity times a zero");
        assert_eq!(
            f(f64::INFINITY, 0.0, f64::NAN),
            0,
            "and a NaN operand beats even that"
        );
        assert_eq!(
            f(f64::INFINITY, 0.0, sub),
            IE,
            "while invalid still suppresses the denormal report"
        );
        assert_eq!(
            f(f64::INFINITY, 1.0, f64::NEG_INFINITY),
            IE,
            "an infinite product and an opposite infinite addend"
        );
        assert_eq!(
            fma_flags(f64::INFINITY, 1.0, f64::INFINITY, false, true, nearest),
            IE,
            "and VFMSUB reaches the same case by negating the addend"
        );
        assert_eq!(
            f(f64::INFINITY, 1.0, f64::INFINITY),
            0,
            "two infinities of the same sign are an infinity"
        );
        assert_eq!(
            f(sub, 1.0, f64::INFINITY),
            DE,
            "an infinite result still reports the denormal operand"
        );
        assert_eq!(f(tiny, tiny, 0.0), DE | UE | PE, "tiny and inexact");
        assert_eq!(
            f(f64::MIN_POSITIVE, 0.5, 0.0),
            0,
            "tiny and exact raises nothing, the same rule MULSD obeys"
        );
        assert_eq!(f(1.0, 1.0, -1.0), 0, "an exact cancellation to zero");
    }

    /// The exact three-operand sum, over the arrangements its alignment window
    /// has to survive: operands two thousand binades apart in either direction,
    /// and a cancellation that leaves only what was dropped.
    #[test]
    fn the_exact_fused_sum_is_exact_however_far_apart_the_terms_are() {
        let nearest = RoundingMode::Nearest;
        let f = |a, b, c| fma_flags(a, b, c, false, false, nearest);
        // A subnormal product two thousand binades below a normal addend: the
        // addend is the answer, and the product is what makes it inexact.
        assert_eq!(
            f(f64::from_bits(1), f64::from_bits(1), 1.0),
            DE | PE,
            "2^-2148 added to 1.0"
        );
        // The other direction: an addend far below a huge product.
        assert_eq!(f(1e300, 1e300, 1.0), PE | OE, "1.0 added to 1e600");
        assert_eq!(f(1e150, 1e150, 1.0), PE, "1.0 added to 1e300");
        // Exact: a product with room for the addend underneath it.
        assert_eq!(f(2.0, 2.0, 0.5), 0, "4.5 is representable");
        // Cancellation down to a value the window had to keep: the product's
        // low bits are the whole answer.
        let a = 1.0 + f64::EPSILON;
        assert_eq!(
            f(a, a, -(1.0 + 2.0 * f64::EPSILON)),
            0,
            "(1+e)^2 - (1+2e) is 2^-104, exactly, and representable"
        );
    }
}
