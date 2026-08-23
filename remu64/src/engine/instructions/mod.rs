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
mod legacy;
mod misc;
mod packed_conversion;
mod packed_integer;
mod packed_misc;
mod packed_shuffle;
mod sse_arithmetic;
mod sse_conversion;
mod sse_logical;
mod sse_shuffle;
mod string_ops;
mod system;
mod x87;

use crate::error::{EmulatorError, Result};
use iced_x86::Instruction;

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

/// The integer an x86 float-to-integer conversion produces from `value`, for a
/// destination of `dst_bits` bits, rounding or truncating as the instruction
/// says.
///
/// Shared by the SSE `CVT*` family and by x87's `FIST`/`FISTP`, because the two
/// rules that make this more than an `as` cast are the same for both.
///
/// **Out of range is not saturation.** When the rounded result does not fit,
/// the conversion signals the invalid-operation exception, and masked — as it
/// is by default and as remu64 always leaves it — returns the integer
/// indefinite value. NaN and the infinities take the same path. Rust's `as`
/// clamps to the destination's maximum instead, which produces a plausible
/// number where the architecture produces an unmistakable one, and so hides the
/// overflow from any code that checks for it.
///
/// The rounding is chosen by `mode`. For the round-to-nearest case note that
/// `f64::round` rounds ties *away from zero* and so disagrees on the halfway
/// values (2.5 to 3 rather than to 2); [`RoundingMode::Nearest`] uses
/// `round_ties_even`, which is what MXCSR RC = 00 actually does.
pub(crate) fn float_to_int(value: f64, dst_bits: u32, mode: RoundingMode) -> i64 {
    let rounded = mode.round(value);
    // A destination of `b` bits holds [-2^(b-1), 2^(b-1) - 1]. Since `rounded`
    // is integral, the upper test can be the exclusive `< 2^(b-1)`, which is
    // the only form that works at 64 bits — `i64::MAX as f64` rounds *up* to
    // 2^63, one past the range rather than the last value in it. NaN fails both
    // comparisons and so lands on the indefinite value with the out-of-range
    // cases rather than needing a test of its own.
    let limit = 2f64.powi(dst_bits as i32 - 1);
    if rounded >= -limit && rounded < limit {
        rounded as i64
    } else {
        integer_indefinite(dst_bits)
    }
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

    /// Round `value` to an integral `f64` under this mode. A NaN or infinity
    /// stays a NaN or infinity, so `float_to_int`'s range test routes it to the
    /// integer indefinite exactly as before, and the `ROUND*` handlers route a
    /// NaN through the SDM's quieting rule before ever reaching here.
    pub(crate) fn round(self, value: f64) -> f64 {
        match self {
            RoundingMode::Nearest => value.round_ties_even(),
            RoundingMode::Down => value.floor(),
            RoundingMode::Up => value.ceil(),
            RoundingMode::Zero => value.trunc(),
        }
    }

    /// Narrow an `f64` to `f32` under this rounding mode — the directed rounding
    /// `CVTSD2SS` / `CVTPD2PS` need and that `x as f32` (round-to-nearest only)
    /// cannot give.
    ///
    /// The nearest result is `x as f32`. When `x` is already exactly
    /// representable — or is a NaN or an infinity — every mode agrees on it, so
    /// it is returned directly. (For a NaN the `as` cast is deliberate: it
    /// narrows the payload and quiets a signalling NaN, which is what CVTSD2SS
    /// does.) Otherwise `x` falls strictly between two adjacent f32 values
    /// `lo < x < hi`, and the mode chooses which side to land on.
    ///
    /// **Overflow edge.** When `|x|` exceeds `f32::MAX` the nearest value can be
    /// an infinity while `x` itself is finite. There the directed modes must
    /// still yield the finite `±f32::MAX` where the SDM says so: round-toward-
    /// zero and the "away from the infinity" direction cap at `±f32::MAX`, and
    /// only rounding *toward* the relevant infinity produces one. The two forms
    /// below cover this: when nearest is already `±inf` it is handled explicitly;
    /// when nearest is the finite `f32::MAX` but `x` is larger still, the
    /// bracket's `hi = f32::MAX.next_up() = +inf` supplies the infinity for the
    /// round-up case and `lo = f32::MAX` the finite cap for the others.
    pub(crate) fn narrow_f64_to_f32(self, x: f64) -> f32 {
        let n = x as f32;
        if x.is_nan() || x.is_infinite() || (n as f64) == x {
            return n;
        }
        // |x| > f32::MAX but finite, so nearest overflowed to an infinity.
        if n.is_infinite() {
            return match (self, x > 0.0) {
                (RoundingMode::Nearest, _) => n,
                (RoundingMode::Down, true) => f32::MAX,
                (RoundingMode::Down, false) => f32::NEG_INFINITY,
                (RoundingMode::Up, true) => f32::INFINITY,
                (RoundingMode::Up, false) => -f32::MAX,
                (RoundingMode::Zero, true) => f32::MAX,
                (RoundingMode::Zero, false) => -f32::MAX,
            };
        }
        // x lies strictly between the adjacent f32 values lo < x < hi.
        let (lo, hi) = if (n as f64) < x {
            (n, n.next_up())
        } else {
            (n.next_down(), n)
        };
        match self {
            RoundingMode::Nearest => n,
            RoundingMode::Down => lo,
            RoundingMode::Up => hi,
            RoundingMode::Zero => {
                if x > 0.0 {
                    lo
                } else {
                    hi
                }
            }
        }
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
    fn is_nan(self) -> bool;
    /// This value with the significand MSB set: quieting a signalling NaN, and
    /// leaving a quiet one alone.
    fn quieted(self) -> Self;
}

impl SseFloat for f32 {
    const INDEFINITE: f32 = f32::from_bits(0xFFC0_0000);

    fn is_nan(self) -> bool {
        f32::is_nan(self)
    }

    fn quieted(self) -> f32 {
        f32::from_bits(self.to_bits() | 0x0040_0000)
    }
}

impl SseFloat for f64 {
    const INDEFINITE: f64 = f64::from_bits(0xFFF8_0000_0000_0000);

    fn is_nan(self) -> bool {
        f64::is_nan(self)
    }

    fn quieted(self) -> f64 {
        f64::from_bits(self.to_bits() | 0x0008_0000_0000_0000)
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
