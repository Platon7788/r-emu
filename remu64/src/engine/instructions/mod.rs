mod arithmetic;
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
        if result.is_nan() { T::INDEFINITE } else { result }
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
