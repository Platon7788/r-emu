mod aes;
mod arithmetic;
mod avx2_integer;
mod avx_arithmetic;
mod bit_manipulation;
mod bitwise;
mod comparison;
mod conditional_mov;
mod conditional_set;
mod control_flow;
mod data_transfer;
mod fma;
pub(crate) mod fp_exceptions;
mod half_conversion;
mod legacy;
mod misc;
mod packed_conversion;
mod packed_integer;
mod packed_misc;
mod packed_shuffle;
mod sha;
mod sse_arithmetic;
mod sse_conversion;
mod sse_logical;
mod sse_shuffle;
mod string_ops;
mod system;
mod x87;

use crate::HookManager;
use crate::engine::ExecutionContext;
use crate::error::{EmulatorError, Result};
use crate::memory::MemoryTrait;
use iced_x86::{Instruction, OpKind};
use std::cmp::Ordering;

/// Mask covering the low `width` bytes (width is 2, 4, or 8).
///
/// The guard on the full width is the whole point of this existing. Written out
/// inline, `(1u64 << (width * 8)) - 1` is a shift by 64 when `width` is 8:
/// a debug build panics, and a release build silently produces `1 << 64 == 1`
/// on x86 — because the hardware masks the shift count to six bits — so the
/// mask comes out `0` instead of all ones. That is the worst possible failure
/// shape, since it only bites the 64-bit form and only in release. It has
/// already happened twice, in PUSHFQ and POPFQ.
pub(crate) fn width_mask(width: usize) -> u64 {
    if width >= 8 {
        u64::MAX
    } else {
        (1u64 << (width * 8)) - 1
    }
}

/// Mask a value down to the low `width` bytes (width is 2, 4, or 8).
///
/// Stack arithmetic has to wrap within the current mode's pointer width:
/// pushing at `ESP == 0` in 32-bit mode must land on `0xFFFFFFFC` rather than
/// borrowing into the upper half of the 64-bit backing register.
pub(crate) fn mask_to_width(value: u64, width: usize) -> u64 {
    value & width_mask(width)
}

/// What a converting instruction returns when the result cannot be
/// represented: Intel SDM Vol. 1 §4.9.2's *integer indefinite value*, which is
/// the most negative integer of the destination width.
pub(crate) fn integer_indefinite(dst_bits: u32) -> i64 {
    match dst_bits {
        16 => i16::MIN as i64,
        32 => i32::MIN as i64,
        _ => i64::MIN,
    }
}

/// Classification of one rounded lane, independent of previously sticky flags.
pub(crate) enum IntegerStatus {
    Exact,
    Inexact,
    Invalid,
}

/// Convert once: status and destination must describe the same rounded value.
/// A valid minimum and the masked-invalid integer indefinite have identical
/// bits. Range therefore takes priority over precision; do not infer status
/// from the output integer. The x87 path makes its own check in F80 precision.
pub(crate) fn float_to_int_checked<T: SseFloat>(
    value: T,
    dst_bits: u32,
    mode: RoundingMode,
) -> (i64, IntegerStatus) {
    debug_assert!(matches!(dst_bits, 16 | 32 | 64));
    let bits = mode.round_lane(value).to_lane() as u64;
    let sign = 1u64 << (T::LANE_BITS - 1);
    let mag = bits & (sign - 1);
    // Nonnegative IEEE encodings are ordered by magnitude. Exact -2^(N-1)
    // fits; its positive twin, infinities and all NaNs are out of range.
    let bound = ((T::EXP_BIAS as u64) + u64::from(dst_bits - 1)) << T::MANT_BITS;
    if mag > bound || (mag == bound && bits & sign == 0) {
        return (integer_indefinite(dst_bits), IntegerStatus::Invalid);
    }
    let magnitude = if mag == 0 {
        0
    } else {
        // The rounded nonzero value is an integer with exponent 0..=63.
        let exp = (mag >> T::MANT_BITS) as u32 - T::EXP_BIAS as u32;
        let one = 1u64 << T::MANT_BITS;
        let mant = one | (mag & (one - 1));
        if exp >= T::MANT_BITS {
            mant << (exp - T::MANT_BITS)
        } else {
            mant >> (T::MANT_BITS - exp)
        }
    };
    let signed = if bits & sign == 0 {
        magnitude
    } else {
        magnitude.wrapping_neg()
    };
    let status = if bits == value.to_lane() as u64 {
        IntegerStatus::Exact
    } else {
        IntegerStatus::Inexact
    };
    (signed as i64, status)
}

/// IEEE-754 rounding-control. The same two-bit encoding is used by the SSE
/// control word MXCSR (bits 13-14) and the x87 FPU control word (bits 10-11).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum RoundingMode {
    /// Round to nearest, ties to even (RC = 00). The architectural default.
    Nearest,
    /// Round toward negative infinity (RC = 01).
    Down,
    /// Round toward positive infinity (RC = 10).
    Up,
    /// Round toward zero — truncate (RC = 11). Also what the `CVTT*` /
    /// truncating conversions do unconditionally, regardless of RC.
    Zero,
}

impl RoundingMode {
    /// Decode the rounding-control field of an `MXCSR` value (bits 13-14).
    pub(crate) fn from_mxcsr(mxcsr: u32) -> Self {
        match (mxcsr >> 13) & 0b11 {
            0b00 => RoundingMode::Nearest,
            0b01 => RoundingMode::Down,
            0b10 => RoundingMode::Up,
            _ => RoundingMode::Zero,
        }
    }

    /// Decode the two-bit rounding-control field the `ROUND*` immediate carries
    /// in `imm8[1:0]`. The SDM defines it with the *same* encoding as MXCSR's RC
    /// (00 nearest, 01 down, 10 up, 11 zero), which is why the two decoders map
    /// identically — see `ROUNDPS`/`ROUNDPD`/`ROUNDSS`/`ROUNDSD`, whose imm8
    /// bit 2 chooses between this field and [`from_mxcsr`](Self::from_mxcsr).
    pub(crate) fn from_imm2(imm: u8) -> Self {
        match imm & 0b11 {
            0b00 => RoundingMode::Nearest,
            0b01 => RoundingMode::Down,
            0b10 => RoundingMode::Up,
            _ => RoundingMode::Zero,
        }
    }

    /// Decode the rounding-control field of an x87 FPU control word (bits
    /// 10-11) — the same two-bit encoding as MXCSR's RC, just at a different
    /// bit position. What `FIST`/`FISTP` and `FRNDINT` round by.
    pub(crate) fn from_x87_control_word(cw: u16) -> Self {
        match (cw >> 10) & 0b11 {
            0b00 => RoundingMode::Nearest,
            0b01 => RoundingMode::Down,
            0b10 => RoundingMode::Up,
            _ => RoundingMode::Zero,
        }
    }

    /// Round an IEEE interchange encoding without executing host FP arithmetic.
    /// Keep the source precision and NaN payload. Guest status is handled by the caller.
    fn round_lane<T: SseFloat>(self, value: T) -> T {
        let bits = value.to_lane() as u64;
        let sign_bit = 1u64 << (T::LANE_BITS - 1);
        let sign = bits & sign_bit;
        let mag = bits & (sign_bit - 1);
        let exp = (mag >> T::MANT_BITS) as i32 - T::EXP_BIAS;
        if exp > T::EMAX {
            return if mag & ((1 << T::MANT_BITS) - 1) != 0 {
                value.quieted()
            } else {
                value // infinity
            };
        }
        if mag == 0 || exp >= T::MANT_BITS as i32 {
            return value; // signed zero, or no fractional positions
        }
        let away = |nearest: bool| match self {
            RoundingMode::Nearest => nearest,
            RoundingMode::Down => sign != 0,
            RoundingMode::Up => sign == 0,
            RoundingMode::Zero => false,
        };
        let rounded = if exp < 0 {
            let half = ((T::EXP_BIAS - 1) as u64) << T::MANT_BITS;
            // An exact half ties to signed zero.
            if away(mag > half) {
                (T::EXP_BIAS as u64) << T::MANT_BITS
            } else {
                0
            }
        } else {
            let unit = 1u64 << (T::MANT_BITS - exp as u32);
            let fraction = mag & (unit - 1);
            if fraction == 0 {
                return value;
            }
            let truncated = mag - fraction;
            // At exponent zero the units bit is the implicit leading one.
            let odd = exp == 0 || truncated & unit != 0;
            let nearest = fraction > unit / 2 || (fraction == unit / 2 && odd);
            if away(nearest) {
                truncated + unit
            } else {
                truncated
            }
        };
        T::from_lane(u128::from(sign | rounded))
    }

    /// Convert a signed 64-bit integer to `f32` under this rounding mode — the
    /// directed rounding `CVTSI2SS` and `CVTDQ2PS` need.
    ///
    /// `i as f32` is the nearest value. Bracketing against the *exact* integer
    /// (`i as i128`, which every i64 fits without loss) is what keeps a 64-bit
    /// source correct: routing through `i as f64` first would round twice.
    /// `|i64|` never reaches `f32`'s overflow threshold, so no infinity edge
    /// arises here.
    pub(crate) fn round_i64_to_f32(self, i: i64) -> f32 {
        let n = i as f32;
        if (n as i128) == (i as i128) {
            return n; // exact — every mode agrees
        }
        let (lo, hi) = if (n as i128) < (i as i128) {
            (n, n.next_up())
        } else {
            (n.next_down(), n)
        };
        match self {
            RoundingMode::Nearest => n,
            RoundingMode::Down => lo,
            RoundingMode::Up => hi,
            RoundingMode::Zero => {
                if i >= 0 {
                    lo
                } else {
                    hi
                }
            }
        }
    }

    /// Convert a signed 64-bit integer to `f64` under this rounding mode — the
    /// directed rounding the 64-bit `CVTSI2SD` needs. Only `|i| > 2^53` can
    /// round; smaller values are exact and returned as-is. `|i64|` never reaches
    /// `f64`'s overflow threshold.
    pub(crate) fn round_i64_to_f64(self, i: i64) -> f64 {
        let n = i as f64;
        if (n as i128) == (i as i128) {
            return n; // exact — every mode agrees
        }
        let (lo, hi) = if (n as i128) < (i as i128) {
            (n, n.next_up())
        } else {
            (n.next_down(), n)
        };
        match self {
            RoundingMode::Nearest => n,
            RoundingMode::Down => lo,
            RoundingMode::Up => hi,
            RoundingMode::Zero => {
                if i >= 0 {
                    lo
                } else {
                    hi
                }
            }
        }
    }
}

/// The IEEE-754 interchange formats SSE and AVX arithmetic work in.
pub(crate) trait SseFloat: Copy {
    /// The QNaN floating-point indefinite — what an invalid operation on
    /// operands that are not themselves NaNs produces. Sign bit set,
    /// significand MSB set, everything else clear.
    const INDEFINITE: Self;
    /// How wide one lane of this type is, in bits: a 128-bit packed operand
    /// holds `128 / LANE_BITS` of them.
    ///
    /// This and the two conversions below are what let one packed helper serve
    /// both precisions. Without them every packed operation needs a
    /// single-precision copy and a double-precision copy that differ only in
    /// the number `32` — which is how `map_packed_single`/`map_packed_double`
    /// and `map_single`/`map_double` came to exist as four functions with one
    /// body, and how the SSE3 horizontal and add/subtract families would have
    /// come to be six more.
    const LANE_BITS: u32;
    /// How many bits of the encoding are the significand's *stored* fraction:
    /// 23 at single precision, 52 at double. The leading one is implicit, so
    /// the precision is one more than this.
    ///
    /// This and [`EXP_BIAS`](Self::EXP_BIAS) are the two numbers that describe
    /// an IEEE-754 interchange format, and every other constant below is
    /// derived from them rather than written out again per type — which is the
    /// difference between `fp_exceptions` serving both precisions and it
    /// serving one with the other's constants pasted in.
    const MANT_BITS: u32;
    /// What is subtracted from the encoded exponent field to get the real one:
    /// 127 at single precision, 1023 at double.
    const EXP_BIAS: i32;
    /// Significand bits including the implicit leading one — the `p` of
    /// IEEE-754. 24 and 53.
    const PREC: u32 = Self::MANT_BITS + 1;
    /// The exponent of the largest finite value's leading bit: 127 and 1023. A
    /// result whose leading bit lands above this has overflowed.
    const EMAX: i32 = Self::EXP_BIAS;
    /// The exponent of the smallest *normal* value: -126 and -1022. A result
    /// whose leading bit lands below this is tiny.
    const EMIN: i32 = 1 - Self::EXP_BIAS;
    /// The exponent of the smallest subnormal — the spacing of the whole
    /// subnormal grid: -149 and -1074. A value with a set bit below this cannot
    /// be represented at all.
    const MIN_SUB_EXP: i32 = 1 - Self::EXP_BIAS - Self::MANT_BITS as i32;
    fn is_nan(self) -> bool;
    /// This value with the significand MSB set: quieting a signalling NaN, and
    /// leaving a quiet one alone.
    fn quieted(self) -> Self;
    /// The value encoded in the low [`LANE_BITS`](Self::LANE_BITS) bits of
    /// `bits`; anything above them is ignored, so a caller may shift a lane
    /// down without masking it.
    fn from_lane(bits: u128) -> Self;
    /// This value's bit pattern, in the low [`LANE_BITS`](Self::LANE_BITS) bits
    /// and zero above them, ready to be shifted into place.
    fn to_lane(self) -> u128;

    /// Apply guest DAZ to an active input. Zero and subnormal magnitudes have
    /// a zero exponent; preserve the sign, including for a negative zero.
    #[inline]
    fn with_daz(self, mxcsr: u32) -> Self {
        const DAZ: u32 = 1 << 6;
        if mxcsr & DAZ != 0 {
            let bits = self.to_lane();
            let sign = 1u128 << (Self::LANE_BITS - 1);
            if (bits & (sign - 1)) < (1u128 << Self::MANT_BITS) {
                return Self::from_lane(bits & sign);
            }
        }
        self
    }
}

impl SseFloat for f32 {
    const INDEFINITE: f32 = f32::from_bits(0xFFC0_0000);
    const LANE_BITS: u32 = 32;
    const MANT_BITS: u32 = 23;
    const EXP_BIAS: i32 = 127;

    fn is_nan(self) -> bool {
        f32::is_nan(self)
    }

    fn quieted(self) -> f32 {
        f32::from_bits(self.to_bits() | 0x0040_0000)
    }

    fn from_lane(bits: u128) -> f32 {
        f32::from_bits(bits as u32)
    }

    fn to_lane(self) -> u128 {
        self.to_bits() as u128
    }
}

impl SseFloat for f64 {
    const INDEFINITE: f64 = f64::from_bits(0xFFF8_0000_0000_0000);
    const LANE_BITS: u32 = 64;
    const MANT_BITS: u32 = 52;
    const EXP_BIAS: i32 = 1023;

    fn is_nan(self) -> bool {
        f64::is_nan(self)
    }

    fn quieted(self) -> f64 {
        f64::from_bits(self.to_bits() | 0x0008_0000_0000_0000)
    }

    fn from_lane(bits: u128) -> f64 {
        f64::from_bits(bits as u64)
    }

    fn to_lane(self) -> u128 {
        self.to_bits() as u128
    }
}

/// One lane of a two-source SSE/AVX floating-point operation, with the
/// architecture's NaN rules applied rather than the host's.
///
/// Intel SDM Vol. 1 Table 4-7: if either source is a NaN the result is that
/// NaN, quieted if it was signalling, and *source 1 wins* when both are. If
/// neither is a NaN and the operation is invalid — `inf - inf`, `0 * inf`,
/// `0 / 0`, `inf / inf` — the result is the QNaN indefinite.
///
/// Doing this explicitly matters because the obvious alternative does not
/// work. Writing `a + b` in Rust and letting the host decide looks like it
/// should be exactly right on an x86 host, since it compiles to the very
/// instruction being emulated. It is not: `fadd` is commutative, so LLVM is
/// free to emit the operands in either order, and `ADDSS` takes its NaN from
/// whichever operand landed in the destination register. Which NaN survives
/// then depends on register allocation. Measured against the hardware, remu64
/// returned source 2's NaN for VADDPS, VMULPS, VADDPD and VMULPD, and source
/// 1's — the correct one — for the SSE forms of the same operations, purely
/// because the two compiled differently.
pub(crate) fn sse_binary<T: SseFloat>(src1: T, src2: T, op: impl FnOnce(T, T) -> T) -> T {
    if src1.is_nan() {
        src1.quieted()
    } else if src2.is_nan() {
        src2.quieted()
    } else {
        // Neither source is a NaN, so a NaN result can only have come from an
        // invalid operation, whose answer is the indefinite rather than
        // whatever the host chose to produce.
        let result = op(src1, src2);
        if result.is_nan() {
            T::INDEFINITE
        } else {
            result
        }
    }
}

/// Compare IEEE binary32/binary64 lanes after application of guest DAZ.
/// Non-NaN magnitudes increase with their unsigned encodings. Negating
/// the magnitude for negative values reverses that order and maps both
/// signed zeros to the same key without running a host FP comparison.
pub(super) fn sse_order<T: SseFloat>(a: T, b: T) -> Option<Ordering> {
    let sign = 1u64 << (T::LANE_BITS - 1);
    let infinity = sign - (1 << T::MANT_BITS);
    let key = |x: T| {
        let bits = x.to_lane() as u64;
        let magnitude = bits & (sign - 1);
        if magnitude > infinity {
            None // unordered, including signaling NaNs; leave the source bits alone
        } else {
            let value = magnitude as i64;
            Some(if bits & sign != 0 { -value } else { value })
        }
    };
    Some(key(a)?.cmp(&key(b)?))
}

/// One lane of `MAXPS`/`MAXPD`/`MAXSS`/`MAXSD`, and of their VEX forms.
///
/// **This is not `f64::max`, and the difference is the whole point.** The SDM's
/// pseudocode (MAXPD, and identically for the other three) is:
///
/// ```text
/// IF ((SRC1 = 0.0) and (SRC2 = 0.0)) THEN DEST := SRC2;
/// ELSE IF (SRC1 = NaN) THEN DEST := SRC2;
/// ELSE IF (SRC2 = NaN) THEN DEST := SRC2;
/// ELSE IF (SRC1 > SRC2) THEN DEST := SRC1;
/// ELSE DEST := SRC2; FI;
/// ```
///
/// Every branch of that collapses into `if src1 > src2 { src1 } else { src2 }`,
/// because an IEEE `>` is false when either operand is a NaN and false when the
/// operands are `+0.0` and `-0.0` in either order. So the asymmetry the SDM
/// spells out — *the second source operand is returned* — falls out of writing
/// the comparison rather than calling a library maximum:
///
/// - either operand a NaN, quiet or signalling, returns `src2` **unquieted**.
///   The SDM says so explicitly ("If only one value is a NaN (SNaN or QNaN) for
///   this instruction, the second operand ... is written to the result"), which
///   is why this does not quiet its selected operand.
/// - `MAX(+0.0, -0.0)` is `-0.0` and `MAX(-0.0, +0.0)` is `+0.0`.
///
/// `f64::max` gets both wrong: it propagates the *non*-NaN operand, and its own
/// documentation says that for inputs that compare equal — precisely the two
/// zeros — "either input may be returned non-deterministically".
pub(crate) fn sse_max<T: SseFloat>(src1: T, src2: T) -> T {
    if sse_order(src1, src2) == Some(Ordering::Greater) {
        src1
    } else {
        src2
    }
}

/// One lane of `MINPS`/`MINPD`/`MINSS`/`MINSD`. [`sse_max`]'s argument with the
/// comparison reversed: `MIN(-0.0, +0.0)` is `+0.0`, and a NaN in either source
/// returns the second operand as it stands.
pub(crate) fn sse_min<T: SseFloat>(src1: T, src2: T) -> T {
    if sse_order(src1, src2) == Some(Ordering::Less) {
        src1
    } else {
        src2
    }
}

/// One lane of `RCPPS`/`RCPSS`.
///
/// **The value is not architecturally specified.** The SDM promises only a
/// bound — "the relative error for this approximation is |Relative Error| ≤ 1.5
/// ∗ 2^−12" — and different parts, and different vendors, land on different
/// numbers inside it. So there is no bit pattern to match, and matching *this*
/// host's would bake one CPU's lookup table into the emulator and be wrong on
/// the next one.
///
/// What remu64 returns instead is the correctly-rounded reciprocal, whose
/// relative error is at most 2^−24 and therefore comfortably inside the
/// architectural bound. That choice is deterministic, host-independent, and the
/// most accurate answer the specification permits. Code that then refines it
/// with a Newton step — which is what compilers emit `RCPPS` for — converges to
/// the same place.
///
/// The *edges*, unlike the value, are pinned by the SDM's result table and are
/// compared bit for bit by the oracle: `±0` and any denormal (`|x| < 2^−126`,
/// treated as a zero of the same sign) give `±∞`, `±∞` gives `±0`, and a NaN
/// comes back quieted.
///
/// **The last edge was measured rather than assumed, and the first attempt got
/// it wrong.** The table's underflow row runs in both directions: a source
/// below `2^−126` gives an infinity, and a *result* below `2^−126` gives a zero
/// of the source's sign — the reciprocal never lands in the subnormal range at
/// all. Returning the mathematically correct subnormal, which is what
/// `1.0 / f32::MAX` produces, is the shape of this the differential oracle
/// caught: the hardware answered `0x00000000` where remu64 answered
/// `0x00200000`. Which is the point of gating an approximation against silicon
/// even though its value cannot be compared — the *classes* still can.
pub(crate) fn sse_reciprocal(x: f32) -> f32 {
    reciprocal_estimate(x, false)
}

/// One lane of `RSQRTPS`/`RSQRTSS` — [`sse_reciprocal`]'s argument, with the
/// same error bound. We round the square root to binary32, then compute
/// its rounded reciprocal; this is not a CPU-specific estimate table.
///
/// Its result table differs where the sign does: a negative source is an
/// invalid operation and gives the QNaN indefinite (`−∞` included), while `−0`
/// still gives `−∞`, because a zero is a zero rather than a negative number.
/// Denormals are again treated as the zero they are nearest to.
pub(crate) fn sse_rsqrt(x: f32) -> f32 {
    reciprocal_estimate(x, true)
}

// These instructions neither consult guest rounding controls nor raise guest
// exceptions. Host comparisons on sNaNs/subnormals and even an ordinary 1/x
// can set the caller's sticky flags. Classify bits first; for finite normals
// reuse the integer-backed arithmetic with fixed nearest-even rounding. Its
// local flags are deliberately not committed to either floating environment.
fn reciprocal_estimate(x: f32, sqrt: bool) -> f32 {
    use fp_exceptions::{FpFlags, flagged_div, flagged_sqrt};

    const INF: u32 = f32::INFINITY.to_bits();
    const MIN: u32 = f32::MIN_POSITIVE.to_bits();
    const NEAREST_MASKED: u32 = 0x1f80;
    let bits = x.to_bits();
    let sign = bits & 0x8000_0000;
    let magnitude = bits & 0x7fff_ffff;
    if magnitude > INF {
        return x.quieted();
    }
    if magnitude < MIN {
        return f32::from_bits(sign | INF);
    }
    if sqrt && sign != 0 {
        return f32::INDEFINITE;
    }
    if magnitude == INF {
        return f32::from_bits(sign);
    }

    let flags = FpFlags::new();
    let denominator = if sqrt {
        flagged_sqrt(&flags, NEAREST_MASKED, x)
    } else {
        x
    };
    let result = flagged_div(&flags, NEAREST_MASKED, 1.0, denominator);
    if result.to_bits() & 0x7fff_ffff < MIN {
        f32::from_bits(sign)
    } else {
        result
    }
}

/// The predicate a `CMP*`/`VCMP*` immediate selects, for either precision.
///
/// One table for all six mnemonics and both widths. `CMPPS`/`CMPPD`/`CMPSS`/
/// `CMPSD` encode three bits and reach only rows 0-7; the VEX forms encode five
/// and reach all of them — but only *four* bits decide anything, because
/// `imm8[4]` selects signalling versus quiet and nothing else. The SDM's table
/// pairs every predicate with a twin sixteen values up — `EQ_OQ`/`EQ_OS`,
/// `NEQ_UQ`/`NEQ_US`, `UNORD_Q`/`UNORD_S` — differing only in which class of
/// NaN raises the invalid-operation exception (handled by `compare_flags`), so
/// the caller masks `imm8` to five bits and this masks it to four.
///
/// **This replaced three tables, and one of them was wrong.** The AVX rows were
/// written out thirty-two at a time, once for `f32` and once for `f64`, and
/// **`EQ_US` (`imm8 = 0x18`) answered `a == b` in both** — false on an unordered
/// pair, where the SDM's table gives *True*. `EQ_US` is `EQ_UQ`'s signalling
/// twin and the `_US` suffix is exactly the claim that an unordered pair
/// compares equal. Nothing caught it because nothing reached it: the compare
/// roster enumerated `imm8[2:0]`, so the sixteen values above 15 were never
/// assembled. They are now, all of them, against the hardware.
///
/// Order the guest lanes after guest DAZ has been applied. A host floating
/// comparison here could silently equate a nonzero subnormal with zero.
pub(crate) fn compare_predicate<T: SseFloat>(a: T, b: T, imm: u8) -> bool {
    use Ordering::{Equal, Greater, Less};
    let order = sse_order(a, b);
    match imm & 0x0f {
        0x0 => order == Some(Equal),                   // EQ_OQ
        0x1 => order == Some(Less),                    // LT_OS
        0x2 => matches!(order, Some(Less | Equal)),    // LE_OS
        0x3 => order.is_none(),                        // UNORD_Q
        0x4 => order != Some(Equal),                   // NEQ_UQ
        0x5 => order != Some(Less),                    // NLT_US
        0x6 => matches!(order, None | Some(Greater)),  // NLE_US
        0x7 => order.is_some(),                        // ORD_Q
        0x8 => matches!(order, None | Some(Equal)),    // EQ_UQ
        0x9 => matches!(order, None | Some(Less)),     // NGE_US
        0xa => order != Some(Greater),                 // NGT_US
        0xb => false,                                  // FALSE_OQ
        0xc => matches!(order, Some(Less | Greater)),  // NEQ_OQ
        0xd => matches!(order, Some(Equal | Greater)), // GE_OS
        0xe => order == Some(Greater),                 // GT_OS
        _ => true,                                     // TRUE_UQ
    }
}

/// Bytes a PUSH/POP-family instruction moves the stack pointer by.
///
/// Read off the decoded instruction rather than a hand-maintained opcode list,
/// so every encoding reports the width the ISA specifies for the mode it was
/// decoded in — including `push imm8`, the segment-register forms, `66h`
/// operand-size overrides, and PUSHA/POPA.
pub(crate) fn stack_operand_size(inst: &Instruction) -> Result<usize> {
    match inst.stack_pointer_increment() {
        0 => Err(EmulatorError::UnsupportedInstruction(format!(
            "{:?} does not adjust the stack pointer",
            inst.code()
        ))),
        n => Ok(n.unsigned_abs() as usize),
    }
}

// ---------------------------------------------------------------------------
// Operand readers, shared by every two-operand SSE handler in this directory.
//
// Each takes its second operand from a register or from memory and nothing
// else, and reports the same `UnsupportedInstruction` for anything else,
// exactly as the ADDPS-era handlers do. `convert_register` and the `try_*`
// accessors are used throughout because the register names come from decoded
// input: a wrong register class has to be an error, never a panic.
//
// They live here rather than beside their first caller because three families
// now share them — the arithmetic of wave 3C.1, and the logic and compares of
// 3C.2 — and a reader in `sse_arithmetic.rs` that `sse_logical.rs` reaches into
// invites the next family to write a fourth copy of the same match instead.
// ---------------------------------------------------------------------------

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    /// The 128-bit second operand of a packed SSE instruction.
    pub(crate) fn sse_source_128(&mut self, inst: &Instruction, what: &str) -> Result<u128> {
        match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)
            }
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Invalid {what} source"
            ))),
        }
    }

    /// The low `bits` bits (32 or 64) of operand `op`: an XMM register's lane 0,
    /// or a load of exactly that width.
    ///
    /// **The load width is the lane width and not sixteen bytes**, which
    /// matters: `CVTSS2SD xmm1, m32` reads four bytes, and an implementation
    /// that read a whole `m128` would answer identically on every draw and
    /// fault on an operand sitting in the last twelve bytes of a page.
    ///
    /// The operand index is a parameter because the VEX forms moved it: the
    /// source of `ADDSD xmm1, xmm2/m64` is operand 1 and of `VADDSD xmm1, xmm2,
    /// xmm3/m64` operand 2.
    pub(crate) fn sse_scalar_source(
        &mut self,
        inst: &Instruction,
        op: u32,
        bits: u32,
        what: &str,
    ) -> Result<u128> {
        match inst.op_kind(op) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(op))?;
                let value = self.engine.cpu.try_read_xmm(src_reg)?;
                Ok(if bits == 32 {
                    value & u128::from(u32::MAX)
                } else {
                    value & u128::from(u64::MAX)
                })
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, op)?;
                if bits == 32 {
                    Ok(u128::from(self.read_memory_32(addr)?))
                } else {
                    Ok(u128::from(self.read_memory_64(addr)?))
                }
            }
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Invalid {what} source"
            ))),
        }
    }

    /// The low 64 bits of the second operand of a scalar double-precision form.
    pub(crate) fn sse_source_64(&mut self, inst: &Instruction, what: &str) -> Result<u64> {
        Ok(self.sse_scalar_source(inst, 1, 64, what)? as u64)
    }

    /// The low 32 bits of the second operand of a scalar single-precision form.
    pub(crate) fn sse_source_32(&mut self, inst: &Instruction, what: &str) -> Result<u32> {
        Ok(self.sse_scalar_source(inst, 1, 32, what)? as u32)
    }
}
