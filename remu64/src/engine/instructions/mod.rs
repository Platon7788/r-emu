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

/// Mask a value down to the low `width` bytes (width is 2, 4, or 8).
///
/// Stack arithmetic has to wrap within the current mode's pointer width:
/// pushing at `ESP == 0` in 32-bit mode must land on `0xFFFFFFFC` rather than
/// borrowing into the upper half of the 64-bit backing register.
pub(crate) fn mask_to_width(value: u64, width: usize) -> u64 {
    if width >= 8 {
        value
    } else {
        value & ((1u64 << (width * 8)) - 1)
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
