//! The FMA family: `VFMADD`, `VFMSUB`, `VFNMADD`, `VFNMSUB`, `VFMADDSUB` and
//! `VFMSUBADD`, in their `132`/`213`/`231` operand orders and their `ps`/`pd`/
//! `ss`/`sd` widths — 60 mnemonics and 96 encodings over one arithmetic core.
//!
//! Everything that varies between those 96 is a row of [`form_of`]'s table:
//! which two operands multiply, which one is added, whether the product or the
//! addend is negated, whether the parity of the lane flips the addend's sign,
//! and how wide a lane is. What does *not* vary is [`fma_lane`], which is where
//! the two things this family is actually hard about live.
//!
//! # 1. Fusion
//!
//! `a*b + c` is rounded **once**. `round(round(a*b) + c)` is a different
//! function and differs on a large fraction of random triples, so a separate
//! multiply and add is not an approximation of this — it is another operation.
//! [`FmaFloat::fused`] is `mul_add`, which on this target is a call into the
//! C runtime's `fma`/`fmaf` and *is* fused: measured against `vfmadd213sd` and
//! `vfmadd213ss` on this host over ~2M random finite triples each, bit for bit,
//! zero mismatches.
//!
//! # 2. The rounding mode, which is the whole difficulty
//!
//! `mul_add` rounds under the **host process's** MXCSR, not the guest's. So it
//! answers the guest's question only when the guest is in round-to-nearest —
//! which is the default, which is exactly why an implementation that stops
//! there passes every default test run and is wrong in three modes out of four
//! in the field.
//!
//! What makes the other three modes reachable is that the *exact* value of
//! `a*b + c` is a rational number with a small, computable representation:
//! each operand is an integer significand times a power of two, so the exact
//! result is `(ma·mb)·2^(ea+eb) + mc·2^ec`, and `ma·mb` fits in an `i128` with
//! room to spare. [`sum_sign`] compares that against the returned `n` — also
//! an integer times a power of two — **exactly**, with no floating-point
//! arithmetic anywhere in it and so nothing for a subnormal to break. The
//! answer is one of three facts:
//!
//! * the exact result **is** `n`, so every rounding mode returns `n`;
//! * the exact result is greater, so it lies strictly between `n` and
//!   `n.next_up()`;
//! * the exact result is smaller, so it lies strictly between `n.next_down()`
//!   and `n`;
//!
//! and the mode then picks a side of that bracket. Note what the bracket needs
//! of `n`: only that it is a *faithful* rounding of the exact result — one of
//! the two neighbours. Every IEEE-754 rounding mode produces one, so on this
//! bracket the three directed modes stay correct even if the host process's
//! own MXCSR is not round-to-nearest. (The one exception is the residual == 0
//! case below, where the exact result is representable and there is no
//! bracket to pick a side of: `Down` corrects the sign of an exact-zero
//! cancellation by hand, but `Up` and round-toward-zero return the host's `n`
//! verbatim, so only there does the host's rounding mode still reach the
//! guest — harmlessly, since remu64 never changes it and the process default
//! is round-to-nearest.) Round-to-nearest is the one mode that returns `n`
//! unexamined, and it is the mode the rest of remu64's floating point already
//! inherits from the host.
//!
//! The residual is *not* computed with the usual error-free transformations
//! (`e = fma(a, b, -p)` and a two-sum). Those are exact only while nothing
//! underflows, and [`RoundingMode::sqrt_f64`] in `mod.rs` already carries the
//! story of what that costs: a perfectly normal `2^-1020` input came back an
//! ulp wrong after 3869 draws, because the residual it needed had fallen off
//! the bottom of the format. Integers have no bottom of the format.
//!
//! # What was measured rather than read
//!
//! Every rule below was taken off this host with a probe — three distinct
//! operands per position, distinct NaN payloads per operand — before any of it
//! was written, and all of it is gated by `tests/differential/fma.rs` against
//! the silicon afterwards:
//!
//! * **The operand orders.** `132` is `dst*src3 + src2`, `213` is
//!   `src2*dst + src3`, `231` is `src2*src3 + dst`. With `dst=3, src2=5,
//!   src3=7` the hardware answers 26, 22 and 38 — three different numbers, so
//!   the three orders are separated by that draw and by no draw in which two
//!   of the operands coincide.
//! * **NaN priority follows the arithmetic roles, not the encoded operand
//!   positions.** The first multiplicand wins, then the second, then the
//!   addend — which is a *different* register order in each of the three
//!   forms, and is why [`Order::roles`] returns the operands already sorted
//!   into those roles. Measured: `132` prefers dst, then src3, then src2;
//!   `213` prefers src2, then dst, then src3; `231` prefers src2, then src3,
//!   then dst. Signalling versus quiet does not reorder them — position
//!   decides, and the winner is quieted.
//! * **A NaN operand beats an invalid operation.** `inf * 0 + QNaN` returns
//!   the QNaN, not the indefinite.
//! * **The scalar forms merge from the destination**, not from source 1 —
//!   `DEST[127:64] := DEST[127:64]`, which is what the SDM says and is the
//!   opposite of `VADDSD`, whose upper bits come from *its* source 1. That is
//!   not a subtlety of wording: the destination **is** this family's source 1.
//!   Bits 255:128 are zeroed like every other VEX.128 write.
//! * **`VFMADDSUB` subtracts on the even lanes and adds on the odd ones**, and
//!   `VFMSUBADD` is the other way round — the same parity `ADDSUBPD` has.
//!   Measured with a product of `[15, 77]` and an addend of `[1, 2]`:
//!   `VFMADDSUB213PD` gives `[14, 79]` and `VFMSUBADD213PD` gives `[16, 75]`.
//! * **The exact-zero sign rule** (IEEE-754 §6.3): when the exact result is
//!   zero and the two addends were not both `+0`, it is `+0` in every mode
//!   except round-toward-negative, where it is `-0`. Measured: `1*1 + (-1)`
//!   answers `+0` under nearest, up and toward-zero, and `-0` under down.
//! * **The overflow edge.** A finite exact result too large for the format
//!   gives an infinity only when rounding *toward* that infinity; the other
//!   directions cap at `±MAX`. Measured on `MAX*2 + 0`.

use super::avx_arithmetic::keep_above;
use super::fp_exceptions::{FpFlags, fma_flags, with_masked_ftz};
use super::{RoundingMode, SseFloat};
use crate::HookManager;
use crate::engine::ExecutionContext;
use crate::error::{EmulatorError, Result};
use crate::memory::MemoryTrait;
use iced_x86::{Instruction, Mnemonic, OpKind};

// ---------------------------------------------------------------------------
// The exact arithmetic.
// ---------------------------------------------------------------------------

/// An IEEE-754 format this family computes in, plus the handful of operations
/// the exact residual needs that [`SseFloat`] does not carry.
///
/// [`decompose`](Self::decompose) is the one that matters: every finite `f32`
/// and `f64` is an integer significand times a power of two, and saying so in
/// integers is what makes the residual exact for subnormals, for zeros and for
/// operands two thousand binades apart — none of which a floating-point error
/// term survives.
pub(super) trait FmaFloat: SseFloat + PartialOrd {
    /// The largest finite value — what a directed rounding caps an overflow at.
    const MAX: Self;
    const ZERO: Self;

    /// `a * b + c` with a single rounding. See the module note: this is a call
    /// into the C runtime's `fma`, and it rounds under the *host's* MXCSR.
    fn fused(a: Self, b: Self, c: Self) -> Self;

    /// This value as `m · 2^e` with `m` an integer, exactly. Finite inputs
    /// only; a zero decomposes to a zero significand, whose sign then does not
    /// matter because it contributes nothing to a sum.
    fn decompose(self) -> (i128, i32);

    fn next_up(self) -> Self;
    fn next_down(self) -> Self;
    /// This value with its sign bit flipped — including for zeros and
    /// infinities, which is what makes `msub` reachable as `madd` with a
    /// negated addend.
    fn negated(self) -> Self;
    /// This value with its sign bit set to `negative`.
    fn with_sign(self, negative: bool) -> Self;
    fn is_infinite(self) -> bool;
    fn is_sign_negative(self) -> bool;
}

impl FmaFloat for f32 {
    const MAX: f32 = f32::MAX;
    const ZERO: f32 = 0.0;

    fn fused(a: f32, b: f32, c: f32) -> f32 {
        a.mul_add(b, c)
    }

    fn decompose(self) -> (i128, i32) {
        let bits = self.to_bits();
        let frac = i128::from(bits & 0x007F_FFFF);
        let exp = ((bits >> 23) & 0xFF) as i32;
        // A subnormal's significand is scaled by 2^-149; a normal one carries
        // the hidden bit and is scaled by 2^(exp - 127 - 23).
        let (m, e) = if exp == 0 {
            (frac, -149)
        } else {
            (frac | (1 << 23), exp - 150)
        };
        if bits >> 31 == 1 { (-m, e) } else { (m, e) }
    }

    fn next_up(self) -> f32 {
        f32::next_up(self)
    }

    fn next_down(self) -> f32 {
        f32::next_down(self)
    }

    fn negated(self) -> f32 {
        f32::from_bits(self.to_bits() ^ 0x8000_0000)
    }

    fn with_sign(self, negative: bool) -> f32 {
        f32::from_bits((self.to_bits() & 0x7FFF_FFFF) | (u32::from(negative) << 31))
    }

    fn is_infinite(self) -> bool {
        f32::is_infinite(self)
    }

    fn is_sign_negative(self) -> bool {
        f32::is_sign_negative(self)
    }
}

impl FmaFloat for f64 {
    const MAX: f64 = f64::MAX;
    const ZERO: f64 = 0.0;

    fn fused(a: f64, b: f64, c: f64) -> f64 {
        a.mul_add(b, c)
    }

    fn decompose(self) -> (i128, i32) {
        let bits = self.to_bits();
        let frac = i128::from(bits & 0x000F_FFFF_FFFF_FFFF);
        let exp = ((bits >> 52) & 0x7FF) as i32;
        let (m, e) = if exp == 0 {
            (frac, -1074)
        } else {
            (frac | (1 << 52), exp - 1075)
        };
        if bits >> 63 == 1 { (-m, e) } else { (m, e) }
    }

    fn next_up(self) -> f64 {
        f64::next_up(self)
    }

    fn next_down(self) -> f64 {
        f64::next_down(self)
    }

    fn negated(self) -> f64 {
        f64::from_bits(self.to_bits() ^ 0x8000_0000_0000_0000)
    }

    fn with_sign(self, negative: bool) -> f64 {
        f64::from_bits((self.to_bits() & 0x7FFF_FFFF_FFFF_FFFF) | (u64::from(negative) << 63))
    }

    fn is_infinite(self) -> bool {
        f64::is_infinite(self)
    }

    fn is_sign_negative(self) -> bool {
        f64::is_sign_negative(self)
    }
}

/// The number of significant bits in `v`.
fn bit_len(v: i128) -> u32 {
    128 - v.unsigned_abs().leading_zeros()
}

/// The sign of `Σ mᵢ·2^eᵢ` — negative, zero or positive — computed exactly,
/// for at most four terms whose significands fit in 107 bits.
///
/// The exponents involved span some four thousand binades (a product of two
/// subnormal `f64`s sits at `2^-2148`; a product of two maxima at `2^2046`), so
/// the sum itself does not fit in any fixed-width integer. Its **sign** does,
/// and this is the argument that makes a 128-bit accumulator enough:
///
/// The terms are taken in order of *descending* exponent, so everything still
/// to be added is worth less than `2^107·2^e` per term, where `e` is the
/// current term's exponent, and there are at most four of them — under
/// `2^109·2^e` in total. So the moment the accumulator, expressed in units of
/// `2^e`, reaches `2^120`, nothing left to add can change its sign and its
/// sign is the answer. That threshold is exactly the point at which the shift
/// needed to bring the accumulator down to the next term's scale would stop
/// fitting, so the overflow check and the early exit are the same test.
///
/// Below that threshold every step is exact: the shifted accumulator is under
/// `2^120` and a term under `2^107`, so the sum stays inside `i128` with six
/// bits to spare.
fn sum_sign(terms: &mut [(i128, i32)]) -> i32 {
    debug_assert!(terms.len() <= 4);
    terms.sort_unstable_by_key(|&(_, e)| std::cmp::Reverse(e));

    let mut acc: i128 = 0;
    let mut acc_exp: i32 = 0;
    for &(m, e) in terms.iter() {
        if acc == 0 {
            // Nothing accumulated yet, or an exact cancellation: the running
            // value is this term and its exponent, whatever they are.
            acc = m;
            acc_exp = e;
            continue;
        }
        let shift = acc_exp - e; // never negative: the terms are sorted
        if bit_len(acc) as i32 + shift > 120 {
            return acc.signum() as i32;
        }
        acc <<= shift;
        acc_exp = e;
        acc += m;
    }
    acc.signum() as i32
}

/// One lane of an FMA: `±(m1 · m2) ± addend`, rounded once, under `mode`.
///
/// `m1` and `m2` are the multiplicands **in the order the architecture names
/// them**, which is what decides which NaN survives; see [`Order::roles`]. The
/// two negations are applied after the NaN tests, because a NaN that
/// propagates keeps the sign it was given rather than the one the operation
/// would have applied to a number.
fn fma_lane<T: FmaFloat>(
    flags: &FpFlags,
    m1: T,
    m2: T,
    addend: T,
    negate_product: bool,
    negate_addend: bool,
    mode: RoundingMode,
) -> T {
    // The exceptions are derived from the three operands in exact integer
    // arithmetic — `fp_exceptions::fma_flags`, which multiplies exactly, adds
    // exactly and rounds once — and not from `n` below, which is the host's
    // `fma` and would make the engine agree with the oracle by construction.
    flags.raise(fma_flags(
        m1,
        m2,
        addend,
        negate_product,
        negate_addend,
        mode,
    ));
    // Measured priority: first multiplicand, then second, then addend. Quiet
    // or signalling does not reorder them; the winner is quieted either way.
    if m1.is_nan() {
        return m1.quieted();
    }
    if m2.is_nan() {
        return m2.quieted();
    }
    if addend.is_nan() {
        return addend.quieted();
    }

    let a = if negate_product { m1.negated() } else { m1 };
    let b = m2;
    let c = if negate_addend {
        addend.negated()
    } else {
        addend
    };

    let n = T::fused(a, b, c);
    if n.is_nan() {
        // No source was a NaN, so this is an invalid operation — `0·∞`, or a
        // product and an addend that are opposite infinities — and its answer
        // is the QNaN indefinite rather than whichever NaN the host produced.
        return T::INDEFINITE;
    }
    if mode == RoundingMode::Nearest {
        return n;
    }
    if n.is_infinite() {
        if a.is_infinite() || b.is_infinite() || c.is_infinite() {
            // A genuine infinity in, an infinity out, in every mode.
            return n;
        }
        // An overflow. Only rounding *toward* the infinity produces one; the
        // other two directions cap at the largest finite value of that sign.
        let negative = n.is_sign_negative();
        return match (mode, negative) {
            (RoundingMode::Up, false) | (RoundingMode::Down, true) => n,
            _ => T::MAX.with_sign(negative),
        };
    }

    let (am, ae) = a.decompose();
    let (bm, be) = b.decompose();
    let (cm, ce) = c.decompose();
    let (nm, ne) = n.decompose();
    // a·b + c − n, exactly. `am` and `bm` hold at most 53 bits each, so their
    // product holds at most 106 and cannot overflow an `i128`.
    let residual = sum_sign(&mut [(am * bm, ae + be), (cm, ce), (-nm, ne)]);

    if residual == 0 {
        // The exact result is representable, so every mode agrees on its
        // value — but not necessarily on the sign of a zero. IEEE-754 §6.3: an
        // exact zero sum is `+0` under every mode but round-toward-negative,
        // where it is `-0`. Two addends that are both `+0` are the exception,
        // being a same-signed pair rather than a cancellation.
        if mode == RoundingMode::Down && n == T::ZERO {
            let product_is_plus_zero =
                (a == T::ZERO || b == T::ZERO) && a.is_sign_negative() == b.is_sign_negative();
            let addend_is_plus_zero = c == T::ZERO && !c.is_sign_negative();
            if !(product_is_plus_zero && addend_is_plus_zero) {
                return T::ZERO.negated();
            }
        }
        return n;
    }

    // `n` is a faithful rounding, so the exact result lies strictly between it
    // and its neighbour on the residual's side. `positive` is the exact
    // result's own sign, which round-toward-zero needs and which the bracket
    // supplies: strictly above a value that is `≥ 0` the exact result is
    // positive, and strictly below one that is `> 0` it still is.
    let (lo, hi, positive) = if residual > 0 {
        (n, n.next_up(), n >= T::ZERO)
    } else {
        (n.next_down(), n, n > T::ZERO)
    };
    match mode {
        RoundingMode::Down => lo,
        RoundingMode::Up => hi,
        // Round-toward-zero; Nearest returned above.
        _ => {
            if positive {
                lo
            } else {
                hi
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The 96 encodings, as a table.
// ---------------------------------------------------------------------------

/// Which operands multiply and which is added. All three forms are three-
/// operand with the destination also a source, and they differ only in the
/// roles the three registers play.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Order {
    /// `dst = dst·src3 + src2`
    O132,
    /// `dst = src2·dst + src3`
    O213,
    /// `dst = src2·src3 + dst`
    O231,
}

impl Order {
    /// The three operands sorted into their arithmetic roles: first
    /// multiplicand, second multiplicand, addend.
    ///
    /// **The order of the two multiplicands is not decoration**, even though
    /// multiplication commutes: it is the NaN priority, measured on this host,
    /// and it names a different register in each of the three forms. Getting
    /// it wrong is invisible on every draw in which at most one operand is a
    /// NaN.
    fn roles<T>(self, dst: T, src2: T, src3: T) -> (T, T, T) {
        match self {
            Order::O132 => (dst, src3, src2),
            Order::O213 => (src2, dst, src3),
            Order::O231 => (src2, src3, dst),
        }
    }
}

/// Everything that varies across the family's 96 encodings.
#[derive(Clone, Copy)]
struct FmaForm {
    order: Order,
    /// `VFNMADD`/`VFNMSUB`: the negation applies to the **product**, not to
    /// the whole expression, so `nmsub` is `−(a·b) − c` and not `−(a·b − c)`.
    negate_product: bool,
    /// `VFMSUB`/`VFNMSUB`.
    negate_addend: bool,
    /// `Some(true)` — subtract on the even lanes and add on the odd ones
    /// (`VFMADDSUB`); `Some(false)` — the other way round (`VFMSUBADD`);
    /// `None` — every lane alike.
    alternate: Option<bool>,
    lane_bits: u32,
    scalar: bool,
}

impl FmaForm {
    /// Whether lane `lane` flips the addend's sign relative to the form's own.
    fn flips(&self, lane: u32) -> bool {
        match self.alternate {
            Some(subtract_on_even) => lane.is_multiple_of(2) == subtract_on_even,
            None => false,
        }
    }
}

/// The table. One row per mnemonic, which is the whole reason implementing all
/// 96 encodings costs what implementing the sixteen that appear in shipped
/// code would have: the arithmetic is shared, and only these six fields differ.
fn form_of(mnemonic: Mnemonic) -> Option<FmaForm> {
    use Mnemonic as M;
    use Order::{O132, O213, O231};

    const fn f(
        order: Order,
        negate_product: bool,
        negate_addend: bool,
        alternate: Option<bool>,
        lane_bits: u32,
        scalar: bool,
    ) -> FmaForm {
        FmaForm {
            order,
            negate_product,
            negate_addend,
            alternate,
            lane_bits,
            scalar,
        }
    }

    Some(match mnemonic {
        M::Vfmadd132ps => f(O132, false, false, None, 32, false),
        M::Vfmadd132pd => f(O132, false, false, None, 64, false),
        M::Vfmadd132ss => f(O132, false, false, None, 32, true),
        M::Vfmadd132sd => f(O132, false, false, None, 64, true),
        M::Vfmadd213ps => f(O213, false, false, None, 32, false),
        M::Vfmadd213pd => f(O213, false, false, None, 64, false),
        M::Vfmadd213ss => f(O213, false, false, None, 32, true),
        M::Vfmadd213sd => f(O213, false, false, None, 64, true),
        M::Vfmadd231ps => f(O231, false, false, None, 32, false),
        M::Vfmadd231pd => f(O231, false, false, None, 64, false),
        M::Vfmadd231ss => f(O231, false, false, None, 32, true),
        M::Vfmadd231sd => f(O231, false, false, None, 64, true),
        M::Vfmsub132ps => f(O132, false, true, None, 32, false),
        M::Vfmsub132pd => f(O132, false, true, None, 64, false),
        M::Vfmsub132ss => f(O132, false, true, None, 32, true),
        M::Vfmsub132sd => f(O132, false, true, None, 64, true),
        M::Vfmsub213ps => f(O213, false, true, None, 32, false),
        M::Vfmsub213pd => f(O213, false, true, None, 64, false),
        M::Vfmsub213ss => f(O213, false, true, None, 32, true),
        M::Vfmsub213sd => f(O213, false, true, None, 64, true),
        M::Vfmsub231ps => f(O231, false, true, None, 32, false),
        M::Vfmsub231pd => f(O231, false, true, None, 64, false),
        M::Vfmsub231ss => f(O231, false, true, None, 32, true),
        M::Vfmsub231sd => f(O231, false, true, None, 64, true),
        M::Vfnmadd132ps => f(O132, true, false, None, 32, false),
        M::Vfnmadd132pd => f(O132, true, false, None, 64, false),
        M::Vfnmadd132ss => f(O132, true, false, None, 32, true),
        M::Vfnmadd132sd => f(O132, true, false, None, 64, true),
        M::Vfnmadd213ps => f(O213, true, false, None, 32, false),
        M::Vfnmadd213pd => f(O213, true, false, None, 64, false),
        M::Vfnmadd213ss => f(O213, true, false, None, 32, true),
        M::Vfnmadd213sd => f(O213, true, false, None, 64, true),
        M::Vfnmadd231ps => f(O231, true, false, None, 32, false),
        M::Vfnmadd231pd => f(O231, true, false, None, 64, false),
        M::Vfnmadd231ss => f(O231, true, false, None, 32, true),
        M::Vfnmadd231sd => f(O231, true, false, None, 64, true),
        M::Vfnmsub132ps => f(O132, true, true, None, 32, false),
        M::Vfnmsub132pd => f(O132, true, true, None, 64, false),
        M::Vfnmsub132ss => f(O132, true, true, None, 32, true),
        M::Vfnmsub132sd => f(O132, true, true, None, 64, true),
        M::Vfnmsub213ps => f(O213, true, true, None, 32, false),
        M::Vfnmsub213pd => f(O213, true, true, None, 64, false),
        M::Vfnmsub213ss => f(O213, true, true, None, 32, true),
        M::Vfnmsub213sd => f(O213, true, true, None, 64, true),
        M::Vfnmsub231ps => f(O231, true, true, None, 32, false),
        M::Vfnmsub231pd => f(O231, true, true, None, 64, false),
        M::Vfnmsub231ss => f(O231, true, true, None, 32, true),
        M::Vfnmsub231sd => f(O231, true, true, None, 64, true),
        M::Vfmaddsub132ps => f(O132, false, false, Some(true), 32, false),
        M::Vfmaddsub132pd => f(O132, false, false, Some(true), 64, false),
        M::Vfmaddsub213ps => f(O213, false, false, Some(true), 32, false),
        M::Vfmaddsub213pd => f(O213, false, false, Some(true), 64, false),
        M::Vfmaddsub231ps => f(O231, false, false, Some(true), 32, false),
        M::Vfmaddsub231pd => f(O231, false, false, Some(true), 64, false),
        M::Vfmsubadd132ps => f(O132, false, false, Some(false), 32, false),
        M::Vfmsubadd132pd => f(O132, false, false, Some(false), 64, false),
        M::Vfmsubadd213ps => f(O213, false, false, Some(false), 32, false),
        M::Vfmsubadd213pd => f(O213, false, false, Some(false), 64, false),
        M::Vfmsubadd231ps => f(O231, false, false, Some(false), 32, false),
        M::Vfmsubadd231pd => f(O231, false, false, Some(false), 64, false),
        _ => return None,
    })
}

// ---------------------------------------------------------------------------
// The plumbing.
// ---------------------------------------------------------------------------

/// Apply one 128-bit lane group. `dst`, `src2` and `src3` are the three
/// operands' bits for this half, in encoded order.
fn fma_half<T: FmaFloat>(
    flags: &FpFlags,
    dst: u128,
    src2: u128,
    src3: u128,
    form: &FmaForm,
    mxcsr: u32,
) -> u128 {
    // **A scalar form computes lane 0 and no other.** The caller masks the rest
    // away, so which lanes are computed made no difference to the value — but
    // it makes all the difference to `MXCSR`, whose sticky bits accumulate
    // across every lane this loop touches. Running all four lanes of a
    // `VFMADD213SS` would report the exceptions of three lanes the instruction
    // does not have.
    let mode = RoundingMode::from_mxcsr(mxcsr);
    let lanes = if form.scalar { 1 } else { 128 / T::LANE_BITS };
    let mut result = 0u128;
    for lane in 0..lanes {
        let shift = lane * T::LANE_BITS;
        // Normalize active inputs before NaN/invalid priority and the fused operation.
        let (m1, m2, addend) = form.order.roles(
            T::from_lane(dst >> shift).with_daz(mxcsr),
            T::from_lane(src2 >> shift).with_daz(mxcsr),
            T::from_lane(src3 >> shift).with_daz(mxcsr),
        );
        let value = with_masked_ftz(flags, mxcsr, |flags| {
            fma_lane(
                flags,
                m1,
                m2,
                addend,
                form.negate_product,
                form.negate_addend != form.flips(lane),
                mode,
            )
        });
        result |= value.to_lane() << shift;
    }
    result
}

/// [`fma_half`] dispatched on the form's lane width, so the table's `32`/`64`
/// is the only place the precision is named.
fn fma_apply(
    flags: &FpFlags,
    dst: u128,
    src2: u128,
    src3: u128,
    form: &FmaForm,
    mxcsr: u32,
) -> u128 {
    if form.lane_bits == 32 {
        fma_half::<f32>(flags, dst, src2, src3, form, mxcsr)
    } else {
        fma_half::<f64>(flags, dst, src2, src3, form, mxcsr)
    }
}

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    /// Every FMA encoding, dispatched from `engine.rs`'s single arm for the
    /// family and separated here by [`form_of`].
    ///
    /// The destination is operand 0 and is **read as well as written** — it is
    /// this family's source 1 — which is what makes this a different shape
    /// from `execute_vex_binop`'s and why it does not go through it.
    pub(crate) fn execute_fma(&mut self, inst: &Instruction) -> Result<()> {
        let mnemonic = inst.mnemonic();
        let Some(form) = form_of(mnemonic) else {
            return Err(EmulatorError::UnsupportedInstruction(format!(
                "{mnemonic:?} reached the FMA handler but is not one of its forms"
            )));
        };
        if inst.op_count() != 3 {
            return Err(EmulatorError::UnsupportedInstruction(format!(
                "{mnemonic:?} requires exactly 3 operands"
            )));
        }

        let mxcsr = self.engine.cpu.mxcsr;
        let flags = FpFlags::new();
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src2_reg = self.convert_register(inst.op_register(1))?;

        if form.scalar {
            // `DEST[63:0]` (or `[31:0]`) is computed; the rest of the low 128
            // bits comes from the **destination**, which is source 1 here, and
            // bits 255:128 are zeroed by `try_write_xmm`. The third operand is
            // one lane, so a memory form reads four or eight bytes and not
            // sixteen — an implementation that read a whole `m128` would
            // answer identically and fault on an operand in the last eight
            // bytes of a page.
            let dst = self.engine.cpu.try_read_xmm(dst_reg)?;
            let src2 = self.engine.cpu.try_read_xmm(src2_reg)?;
            let src3 = self.sse_scalar_source(inst, 2, form.lane_bits, "FMA")?;
            let low =
                fma_apply(&flags, dst, src2, src3, &form, mxcsr) & !keep_above(form.lane_bits);
            let result = (dst & keep_above(form.lane_bits)) | low;
            self.raise_mxcsr(flags.take());
            return self.engine.cpu.try_write_xmm(dst_reg, result);
        }

        if inst.op_register(0).is_ymm() {
            let dst = self.engine.cpu.try_read_ymm(dst_reg)?;
            let src2 = self.engine.cpu.try_read_ymm(src2_reg)?;
            let src3 = match inst.op_kind(2) {
                OpKind::Register => {
                    let reg = self.convert_register(inst.op_register(2))?;
                    self.engine.cpu.try_read_ymm(reg)?
                }
                OpKind::Memory => self.read_ymm_memory(inst, 2)?,
                kind => {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "Unsupported {mnemonic:?} source operand type: {kind:?}"
                    )));
                }
            };
            let result = [
                fma_apply(&flags, dst[0], src2[0], src3[0], &form, mxcsr),
                fma_apply(&flags, dst[1], src2[1], src3[1], &form, mxcsr),
            ];
            self.raise_mxcsr(flags.take());
            return self.engine.cpu.try_write_ymm(dst_reg, result);
        }

        let dst = self.engine.cpu.try_read_xmm(dst_reg)?;
        let src2 = self.engine.cpu.try_read_xmm(src2_reg)?;
        let src3 = match inst.op_kind(2) {
            OpKind::Register => {
                let reg = self.convert_register(inst.op_register(2))?;
                self.engine.cpu.try_read_xmm(reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 2)?;
                self.read_memory_128(addr)?
            }
            kind => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Unsupported {mnemonic:?} source operand type: {kind:?}"
                )));
            }
        };
        let result = fma_apply(&flags, dst, src2, src3, &form, mxcsr);
        self.raise_mxcsr(flags.take());
        self.engine.cpu.try_write_xmm(dst_reg, result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [`sum_sign`]'s early exit is the part of it that is an argument rather
    /// than an addition, so it is exercised deliberately: a leading term whose
    /// significand is a single bit, followed by a term thousands of binades
    /// below it, is the shape that takes the exit — and the answer must not
    /// depend on that term's sign.
    #[test]
    fn sum_sign_decides_by_dominance_when_the_scales_are_far_apart() {
        assert_eq!(sum_sign(&mut [(1, 0), (-(1 << 100), -3000)]), 1);
        assert_eq!(sum_sign(&mut [(-1, 0), (1 << 100, -3000)]), -1);
        // The same magnitudes close enough together to actually be added.
        assert_eq!(sum_sign(&mut [(1, 0), (-(1 << 100), -100)]), 0);
        assert_eq!(sum_sign(&mut [(1, 0), (-(1 << 100) - 1, -100)]), -1);
    }

    #[test]
    fn sum_sign_handles_zero_terms_and_exact_cancellation() {
        assert_eq!(sum_sign(&mut [(0, 4000), (0, -4000)]), 0);
        assert_eq!(sum_sign(&mut [(0, 4000), (5, 0)]), 1);
        // The two leading terms cancel exactly, so a term 3000 binades down
        // is the whole answer — the case an error-term implementation loses.
        assert_eq!(sum_sign(&mut [(5, 0), (-5, 0), (1, -3000)]), 1);
        assert_eq!(sum_sign(&mut [(5, 0), (-5, 0), (-1, -3000)]), -1);
    }

    /// Every finite value is its significand times a power of two, and that is
    /// the claim `fma_lane`'s exactness rests on. Written out as expected
    /// pairs rather than as a round trip, because reconstructing `m · 2^e`
    /// needs `powi`, and `2f64.powi(-1074)` is `0` — the reconstruction
    /// overflows on the way to the value it is supposed to check.
    #[test]
    fn decompose_names_the_significand_and_the_scale() {
        assert_eq!(1.0f64.decompose(), (1 << 52, -52));
        assert_eq!((-1.0f64).decompose(), (-(1 << 52), -52));
        assert_eq!(0.0f64.decompose(), (0, -1074));
        assert_eq!((-0.0f64).decompose(), (0, -1074));
        // The smallest normal and the smallest subnormal meet at 2^-1074:
        // one carries the hidden bit, the other is a bare significand.
        assert_eq!(f64::MIN_POSITIVE.decompose(), (1 << 52, -1074));
        assert_eq!(f64::from_bits(1).decompose(), (1, -1074));
        assert_eq!(f64::from_bits(3).decompose(), (3, -1074));
        assert_eq!(f64::MAX.decompose(), ((1 << 53) - 1, 971));
        assert_eq!((-f64::MAX).decompose(), (-((1 << 53) - 1), 971));

        assert_eq!(1.0f32.decompose(), (1 << 23, -23));
        assert_eq!((-0.0f32).decompose(), (0, -149));
        assert_eq!(f32::MIN_POSITIVE.decompose(), (1 << 23, -149));
        assert_eq!(f32::from_bits(1).decompose(), (1, -149));
        assert_eq!(f32::MAX.decompose(), ((1 << 24) - 1, 104));
    }
}
