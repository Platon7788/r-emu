use super::fp_exceptions::{
    FpFlags, flagged_add, flagged_div, flagged_max, flagged_min, flagged_mul, flagged_sqrt,
    flagged_sub,
};
use super::{RoundingMode, SseFloat, sse_reciprocal, sse_rsqrt};
use crate::HookManager;
use crate::engine::ExecutionContext;
use crate::error::{EmulatorError, Result};
use crate::memory::MemoryTrait;
use iced_x86::{Instruction, OpKind};

/// The bits a scalar single-precision form leaves alone: `DEST[127:32]`.
const KEEP_ABOVE_32: u128 = 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_0000_0000;
/// The bits a scalar double-precision form leaves alone: `DEST[127:64]`.
const KEEP_ABOVE_64: u128 = 0xFFFF_FFFF_FFFF_FFFF_0000_0000_0000_0000;

/// Apply `op` to matching lanes of an operand pair, at whichever precision the
/// closure's argument type names.
///
/// One function for `ps` and `pd` both: the packed families differ in the
/// number of lanes and in nothing else, and [`SseFloat::LANE_BITS`] is where
/// that number comes from.
pub(super) fn map_packed<T: SseFloat>(src1: u128, src2: u128, op: impl Fn(T, T) -> T) -> u128 {
    let mut result = 0u128;
    for lane in 0..(128 / T::LANE_BITS) {
        let shift = lane * T::LANE_BITS;
        let a = T::from_lane(src1 >> shift);
        let b = T::from_lane(src2 >> shift);
        result |= op(a, b).to_lane() << shift;
    }
    result
}

/// [`map_packed`] with one source: the square roots and the reciprocal
/// approximations.
pub(super) fn map_lanes<T: SseFloat>(src: u128, op: impl Fn(T) -> T) -> u128 {
    let mut result = 0u128;
    for lane in 0..(128 / T::LANE_BITS) {
        let shift = lane * T::LANE_BITS;
        result |= op(T::from_lane(src >> shift)).to_lane() << shift;
    }
    result
}

/// `CMPPS`/`CMPPD`/`VCMPPS`/`VCMPPD`: each lane becomes all-ones when `pred`
/// holds for that lane's pair and all-zero when it does not.
///
/// [`map_packed`]'s shape with a boolean instead of a value, and here rather
/// than in `comparison.rs` because the lane walk is the same one — the compare
/// families differ from the arithmetic ones only in what a lane produces.
pub(super) fn map_compare<T: SseFloat>(
    src1: u128,
    src2: u128,
    pred: impl Fn(T, T) -> bool,
) -> u128 {
    let ones = (1u128 << T::LANE_BITS) - 1;
    let mut result = 0u128;
    for lane in 0..(128 / T::LANE_BITS) {
        let shift = lane * T::LANE_BITS;
        if pred(T::from_lane(src1 >> shift), T::from_lane(src2 >> shift)) {
            result |= ones << shift;
        }
    }
    result
}

/// The SSE3 horizontal family — `HADDPS`, `HADDPD`, `HSUBPS`, `HSUBPD` — whose
/// lanes are combined with their *neighbour inside the same operand* rather
/// than with the lane opposite them.
///
/// **Which pair goes where is the bug this family has.** `dst` supplies the low
/// half of the result and `src` the high half; they are not interleaved. For
/// `HADDPS` on lanes `x0..x3` (the destination) and `y0..y3` (the source) the
/// answer is `[x0+x1, x2+x3, y0+y1, y2+y3]`, and every other assignment of
/// those four sums to those four lanes is a perfectly well-formed 128-bit
/// value that a hand-written expectation produced by the same misreading
/// agrees with. So it is settled against the hardware in
/// `tests/differential/floats.rs`, on draws the roster requires to have had
/// pairwise-distinct lanes, rather than against this comment.
///
/// `op` receives each pair as `(even, odd)` — the lower-addressed lane first —
/// and the caller decides what to do with them, because the subtraction has a
/// direction: `HSUB*` is `even - odd`, `x0-x1` and never `x1-x0`.
///
/// **Which lane is source 1 was measured, not read off the pseudocode.** The
/// SDM writes the addition as `DEST[31:0] := SRC1[63:32] + SRC1[31:0]` — odd
/// first — and that ordering is visible, because [`sse_binary`](super::sse_binary) returns its
/// first argument's NaN when both arguments are NaNs. Written that way remu64
/// diverged from the hardware at iteration 1: given a signalling NaN in the
/// even lane and a quiet one in the odd, the silicon returned the *even*
/// lane's, quieted, and given the two swapped it returned the even lane's
/// again. So the pseudocode's expression order is not an operand order, and
/// both the add and the subtract take the even lane as source 1 — which makes
/// the family uniform rather than split, and is the rule these callers pass.
///
/// This is the float sibling of `packed_integer.rs`'s `packed_horizontal`,
/// which states the same pairing rule for PHADDW and its relatives.
pub(super) fn map_horizontal<T: SseFloat>(dst: u128, src: u128, op: impl Fn(T, T) -> T) -> u128 {
    let pairs = 128 / T::LANE_BITS / 2;
    let pair = |operand: u128, k: u32| {
        let even = T::from_lane(operand >> (2 * k * T::LANE_BITS));
        let odd = T::from_lane(operand >> ((2 * k + 1) * T::LANE_BITS));
        op(even, odd)
    };

    let mut result = 0u128;
    for k in 0..pairs {
        result |= pair(dst, k).to_lane() << (k * T::LANE_BITS);
        result |= pair(src, k).to_lane() << ((pairs + k) * T::LANE_BITS);
    }
    result
}

/// `ADDSUBPS` and `ADDSUBPD`: **the even lanes subtract and the odd lanes
/// add**, lane 0 being even.
///
/// `DEST[0] := DEST[0] - SRC[0]` and `DEST[1] := DEST[1] + SRC[1]`, repeating
/// upward. Inverting that parity is the characteristic bug and produces a
/// result that is elementwise plausible everywhere, which is why the direction
/// is checked against silicon rather than reasoned about here.
pub(super) fn map_addsub<T>(flags: &FpFlags, mode: RoundingMode, dst: u128, src: u128) -> u128
where
    T: SseFloat + std::ops::Add<Output = T> + std::ops::Sub<Output = T>,
{
    let mut result = 0u128;
    for lane in 0..(128 / T::LANE_BITS) {
        let shift = lane * T::LANE_BITS;
        let a = T::from_lane(dst >> shift);
        let b = T::from_lane(src >> shift);
        let value = if lane % 2 == 0 {
            flagged_sub(flags, mode, a, b)
        } else {
            flagged_add(flags, mode, a, b)
        };
        result |= value.to_lane() << shift;
    }
    result
}

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    pub(crate) fn execute_addps(&mut self, inst: &Instruction) -> Result<()> {
        // ADDPS: Add Packed Single-Precision Floating-Point Values
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid ADDPS source".to_string(),
                ));
            }
        };

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        let result = map_packed(dst_value, src_value, |a: f32, b| {
            flagged_add(&flags, mode, a, b)
        });
        self.raise_mxcsr(flags.take());
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_subps(&mut self, inst: &Instruction) -> Result<()> {
        // SUBPS: Subtract Packed Single-Precision Floating-Point Values
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid SUBPS source".to_string(),
                ));
            }
        };

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        let result = map_packed(dst_value, src_value, |a: f32, b| {
            flagged_sub(&flags, mode, a, b)
        });
        self.raise_mxcsr(flags.take());
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_mulps(&mut self, inst: &Instruction) -> Result<()> {
        // MULPS: Multiply Packed Single-Precision Floating-Point Values
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid MULPS source".to_string(),
                ));
            }
        };

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        let result = map_packed(dst_value, src_value, |a: f32, b| {
            flagged_mul(&flags, mode, a, b)
        });
        self.raise_mxcsr(flags.take());
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_divps(&mut self, inst: &Instruction) -> Result<()> {
        // DIVPS: Divide Packed Single-Precision Floating-Point Values
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid DIVPS source".to_string(),
                ));
            }
        };

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        let result = map_packed(dst_value, src_value, |a: f32, b| {
            flagged_div(&flags, mode, a, b)
        });
        self.raise_mxcsr(flags.take());
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_addsd(&mut self, inst: &Instruction) -> Result<()> {
        // ADDSD: Add Scalar Double-Precision Floating-Point Value
        // Adds the low double-precision float values, preserves upper bits
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)? as u64
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_64(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid ADDSD source".to_string(),
                ));
            }
        };

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let dst_double = f64::from_bits(dst_value as u64);
        let src_double = f64::from_bits(src_value);
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        let result_double = flagged_add(&flags, mode, dst_double, src_double);
        self.raise_mxcsr(flags.take());

        // Replace lower 64 bits with result, preserve upper 64 bits
        let result =
            (result_double.to_bits() as u128) | (dst_value & 0xFFFFFFFFFFFFFFFF0000000000000000);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_subsd(&mut self, inst: &Instruction) -> Result<()> {
        // SUBSD: Subtract Scalar Double-Precision Floating-Point Value
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)? as u64
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_64(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid SUBSD source".to_string(),
                ));
            }
        };

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let dst_double = f64::from_bits(dst_value as u64);
        let src_double = f64::from_bits(src_value);
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        let result_double = flagged_sub(&flags, mode, dst_double, src_double);
        self.raise_mxcsr(flags.take());

        let result =
            (result_double.to_bits() as u128) | (dst_value & 0xFFFFFFFFFFFFFFFF0000000000000000);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_mulsd(&mut self, inst: &Instruction) -> Result<()> {
        // MULSD: Multiply Scalar Double-Precision Floating-Point Value
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)? as u64
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_64(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid MULSD source".to_string(),
                ));
            }
        };

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let dst_double = f64::from_bits(dst_value as u64);
        let src_double = f64::from_bits(src_value);
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        let result_double = flagged_mul(&flags, mode, dst_double, src_double);
        self.raise_mxcsr(flags.take());

        let result =
            (result_double.to_bits() as u128) | (dst_value & 0xFFFFFFFFFFFFFFFF0000000000000000);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_divsd(&mut self, inst: &Instruction) -> Result<()> {
        // DIVSD: Divide Scalar Double-Precision Floating-Point Value
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)? as u64
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_64(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid DIVSD source".to_string(),
                ));
            }
        };

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let dst_double = f64::from_bits(dst_value as u64);
        let src_double = f64::from_bits(src_value);
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        let result_double = flagged_div(&flags, mode, dst_double, src_double);
        self.raise_mxcsr(flags.take());

        let result =
            (result_double.to_bits() as u128) | (dst_value & 0xFFFFFFFFFFFFFFFF0000000000000000);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_addss(&mut self, inst: &Instruction) -> Result<()> {
        // ADDSS: Add Scalar Single-Precision Floating-Point Value
        // Adds the low single-precision float values, preserves upper bits
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)? as u32
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_32(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid ADDSS source".to_string(),
                ));
            }
        };

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let dst_float = f32::from_bits(dst_value as u32);
        let src_float = f32::from_bits(src_value);
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        let result_float = flagged_add(&flags, mode, dst_float, src_float);
        self.raise_mxcsr(flags.take());

        // Replace lower 32 bits with result, preserve upper 96 bits
        let result =
            (result_float.to_bits() as u128) | (dst_value & 0xFFFFFFFFFFFFFFFFFFFFFFFF00000000);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_subss(&mut self, inst: &Instruction) -> Result<()> {
        // SUBSS: Subtract Scalar Single-Precision Floating-Point Value
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)? as u32
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_32(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid SUBSS source".to_string(),
                ));
            }
        };

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let dst_float = f32::from_bits(dst_value as u32);
        let src_float = f32::from_bits(src_value);
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        let result_float = flagged_sub(&flags, mode, dst_float, src_float);
        self.raise_mxcsr(flags.take());

        let result =
            (result_float.to_bits() as u128) | (dst_value & 0xFFFFFFFFFFFFFFFFFFFFFFFF00000000);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_mulss(&mut self, inst: &Instruction) -> Result<()> {
        // MULSS: Multiply Scalar Single-Precision Floating-Point Value
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)? as u32
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_32(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid MULSS source".to_string(),
                ));
            }
        };

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let dst_float = f32::from_bits(dst_value as u32);
        let src_float = f32::from_bits(src_value);
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        let result_float = flagged_mul(&flags, mode, dst_float, src_float);
        self.raise_mxcsr(flags.take());

        let result =
            (result_float.to_bits() as u128) | (dst_value & 0xFFFFFFFFFFFFFFFFFFFFFFFF00000000);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_divss(&mut self, inst: &Instruction) -> Result<()> {
        // DIVSS: Divide Scalar Single-Precision Floating-Point Value
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)? as u32
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_32(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid DIVSS source".to_string(),
                ));
            }
        };

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let dst_float = f32::from_bits(dst_value as u32);
        let src_float = f32::from_bits(src_value);
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        let result_float = flagged_div(&flags, mode, dst_float, src_float);
        self.raise_mxcsr(flags.take());

        let result =
            (result_float.to_bits() as u128) | (dst_value & 0xFFFFFFFFFFFFFFFFFFFFFFFF00000000);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // The packed double-precision arithmetic. The destination is source 1, so
    // it is the operand whose NaN survives — see `sse_binary`.
    // -----------------------------------------------------------------------

    pub(crate) fn execute_addpd(&mut self, inst: &Instruction) -> Result<()> {
        // ADDPD: Add Packed Double-Precision Floating-Point Values
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, "ADDPD")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        let result = map_packed(dst_value, src_value, |a: f64, b| {
            flagged_add(&flags, mode, a, b)
        });
        self.raise_mxcsr(flags.take());
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_subpd(&mut self, inst: &Instruction) -> Result<()> {
        // SUBPD: Subtract Packed Double-Precision Floating-Point Values
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, "SUBPD")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        let result = map_packed(dst_value, src_value, |a: f64, b| {
            flagged_sub(&flags, mode, a, b)
        });
        self.raise_mxcsr(flags.take());
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_mulpd(&mut self, inst: &Instruction) -> Result<()> {
        // MULPD: Multiply Packed Double-Precision Floating-Point Values
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, "MULPD")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        let result = map_packed(dst_value, src_value, |a: f64, b| {
            flagged_mul(&flags, mode, a, b)
        });
        self.raise_mxcsr(flags.take());
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_divpd(&mut self, inst: &Instruction) -> Result<()> {
        // DIVPD: Divide Packed Double-Precision Floating-Point Values
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, "DIVPD")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        let result = map_packed(dst_value, src_value, |a: f64, b| {
            flagged_div(&flags, mode, a, b)
        });
        self.raise_mxcsr(flags.take());
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // MIN and MAX. The destination is source 1 and the operand is source 2, and
    // the SDM returns *source 2* whenever either is a NaN or the two are zeros
    // of opposite sign — see `sse_max`, which is where that rule lives and why
    // `f64::max` cannot implement it.
    //
    // Their **exceptions** are the one thing in this file that is not the
    // arithmetic rule: `fp_exceptions::min_max_flags` signals IE for a *quiet*
    // NaN operand as well as a signalling one, which no other family does, and
    // raises nothing numeric at all because nothing is rounded. The flags go
    // through `flagged_min`/`flagged_max` so the value and the exceptions are
    // named once each, in one place, per lane.
    // -----------------------------------------------------------------------

    pub(crate) fn execute_maxps(&mut self, inst: &Instruction) -> Result<()> {
        // MAXPS: Maximum of Packed Single-Precision Floating-Point Values
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, "MAXPS")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let flags = FpFlags::new();
        let result = map_packed(dst_value, src_value, |a: f32, b| flagged_max(&flags, a, b));
        self.raise_mxcsr(flags.take());
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_minps(&mut self, inst: &Instruction) -> Result<()> {
        // MINPS: Minimum of Packed Single-Precision Floating-Point Values
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, "MINPS")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let flags = FpFlags::new();
        let result = map_packed(dst_value, src_value, |a: f32, b| flagged_min(&flags, a, b));
        self.raise_mxcsr(flags.take());
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_maxpd(&mut self, inst: &Instruction) -> Result<()> {
        // MAXPD: Maximum of Packed Double-Precision Floating-Point Values
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, "MAXPD")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let flags = FpFlags::new();
        let result = map_packed(dst_value, src_value, |a: f64, b| flagged_max(&flags, a, b));
        self.raise_mxcsr(flags.take());
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_minpd(&mut self, inst: &Instruction) -> Result<()> {
        // MINPD: Minimum of Packed Double-Precision Floating-Point Values
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, "MINPD")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let flags = FpFlags::new();
        let result = map_packed(dst_value, src_value, |a: f64, b| flagged_min(&flags, a, b));
        self.raise_mxcsr(flags.take());
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_maxss(&mut self, inst: &Instruction) -> Result<()> {
        // MAXSS: Maximum of Scalar Single-Precision Floating-Point Value
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_32(inst, "MAXSS")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let flags = FpFlags::new();
        let low = flagged_max(
            &flags,
            f32::from_bits(dst_value as u32),
            f32::from_bits(src_value),
        );
        self.raise_mxcsr(flags.take());
        let result = (low.to_bits() as u128) | (dst_value & KEEP_ABOVE_32);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_minss(&mut self, inst: &Instruction) -> Result<()> {
        // MINSS: Minimum of Scalar Single-Precision Floating-Point Value
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_32(inst, "MINSS")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let flags = FpFlags::new();
        let low = flagged_min(
            &flags,
            f32::from_bits(dst_value as u32),
            f32::from_bits(src_value),
        );
        self.raise_mxcsr(flags.take());
        let result = (low.to_bits() as u128) | (dst_value & KEEP_ABOVE_32);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_maxsd(&mut self, inst: &Instruction) -> Result<()> {
        // MAXSD: Maximum of Scalar Double-Precision Floating-Point Value
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_64(inst, "MAXSD")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let flags = FpFlags::new();
        let low = flagged_max(
            &flags,
            f64::from_bits(dst_value as u64),
            f64::from_bits(src_value),
        );
        self.raise_mxcsr(flags.take());
        let result = (low.to_bits() as u128) | (dst_value & KEEP_ABOVE_64);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_minsd(&mut self, inst: &Instruction) -> Result<()> {
        // MINSD: Minimum of Scalar Double-Precision Floating-Point Value
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_64(inst, "MINSD")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let flags = FpFlags::new();
        let low = flagged_min(
            &flags,
            f64::from_bits(dst_value as u64),
            f64::from_bits(src_value),
        );
        self.raise_mxcsr(flags.take());
        let result = (low.to_bits() as u128) | (dst_value & KEEP_ABOVE_64);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // The square roots. These are the arithmetic in this file that MXCSR's
    // rounding control actually reaches in remu64 — see `RoundingMode::sqrt_f32`
    // — and the two-operand forms whose *whole* destination comes from the
    // source rather than from itself.
    // -----------------------------------------------------------------------

    pub(crate) fn execute_sqrtps(&mut self, inst: &Instruction) -> Result<()> {
        // SQRTPS: Square Roots of Packed Single-Precision Floating-Point Values
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, "SQRTPS")?;
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        let result = map_lanes(src_value, |a: f32| flagged_sqrt(&flags, mode, a));
        self.raise_mxcsr(flags.take());
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_sqrtpd(&mut self, inst: &Instruction) -> Result<()> {
        // SQRTPD: Square Roots of Packed Double-Precision Floating-Point Values
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, "SQRTPD")?;
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        let result = map_lanes(src_value, |a: f64| flagged_sqrt(&flags, mode, a));
        self.raise_mxcsr(flags.take());
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_sqrtss(&mut self, inst: &Instruction) -> Result<()> {
        // SQRTSS: Square Root of Scalar Single-Precision Floating-Point Value
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_32(inst, "SQRTSS")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        let low = flagged_sqrt(&flags, mode, f32::from_bits(src_value));
        self.raise_mxcsr(flags.take());
        let result = (low.to_bits() as u128) | (dst_value & KEEP_ABOVE_32);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_sqrtsd(&mut self, inst: &Instruction) -> Result<()> {
        // SQRTSD: Square Root of Scalar Double-Precision Floating-Point Value
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_64(inst, "SQRTSD")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        let low = flagged_sqrt(&flags, mode, f64::from_bits(src_value));
        self.raise_mxcsr(flags.take());
        let result = (low.to_bits() as u128) | (dst_value & KEEP_ABOVE_64);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // The reciprocal approximations. Single precision only — SSE has no RCPPD.
    // What remu64 returns, and why it is not bit-comparable to any particular
    // CPU, is set out on `sse_reciprocal`.
    // -----------------------------------------------------------------------

    pub(crate) fn execute_rcpps(&mut self, inst: &Instruction) -> Result<()> {
        // RCPPS: Reciprocals of Packed Single-Precision Floating-Point Values
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, "RCPPS")?;
        let result = map_lanes(src_value, sse_reciprocal);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_rcpss(&mut self, inst: &Instruction) -> Result<()> {
        // RCPSS: Reciprocal of Scalar Single-Precision Floating-Point Value
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_32(inst, "RCPSS")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let low = sse_reciprocal(f32::from_bits(src_value));
        let result = (low.to_bits() as u128) | (dst_value & KEEP_ABOVE_32);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_rsqrtps(&mut self, inst: &Instruction) -> Result<()> {
        // RSQRTPS: Reciprocals of Square Roots of Packed Single-Precision Values
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, "RSQRTPS")?;
        let result = map_lanes(src_value, sse_rsqrt);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_rsqrtss(&mut self, inst: &Instruction) -> Result<()> {
        // RSQRTSS: Reciprocal of Square Root of Scalar Single-Precision Value
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_32(inst, "RSQRTSS")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let low = sse_rsqrt(f32::from_bits(src_value));
        let result = (low.to_bits() as u128) | (dst_value & KEEP_ABOVE_32);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // SSE3. Six instructions that combine lanes the rest of the SSE arithmetic
    // never does: the horizontal forms pair a lane with its neighbour *inside*
    // one operand, and ADDSUB gives adjacent lanes different operations. Both
    // rules are stated once, on `map_horizontal` and `map_addsub`, and neither
    // is trusted — they are gated by `tests/differential/floats.rs`, which
    // requires the draws that could tell a right pairing from a wrong one.
    //
    // The destination is source 1 throughout, so it is the operand whose NaN
    // survives a pair of them — see `sse_binary`.
    //
    // Their exceptions need no rule of their own: these are additions and
    // subtractions, so each pair goes through the same `flagged_add` /
    // `flagged_sub` the packed forms use and `MXCSR` collects the union.
    // Task 102 left them out only because they pair their lanes through
    // `map_horizontal` and `map_addsub` rather than `map_packed`, so the change
    // that wired the four packed forms did not reach here.
    // -----------------------------------------------------------------------

    pub(crate) fn execute_haddps(&mut self, inst: &Instruction) -> Result<()> {
        // HADDPS: [x0+x1, x2+x3, y0+y1, y2+y3] — the SDM adds odd to even.
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, "HADDPS")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        let result = map_horizontal(dst_value, src_value, |even: f32, odd| {
            flagged_add(&flags, mode, even, odd)
        });
        self.raise_mxcsr(flags.take());
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_haddpd(&mut self, inst: &Instruction) -> Result<()> {
        // HADDPD: [x0+x1, y0+y1].
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, "HADDPD")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        let result = map_horizontal(dst_value, src_value, |even: f64, odd| {
            flagged_add(&flags, mode, even, odd)
        });
        self.raise_mxcsr(flags.take());
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_hsubps(&mut self, inst: &Instruction) -> Result<()> {
        // HSUBPS: [x0-x1, x2-x3, y0-y1, y2-y3] — even minus odd, one direction.
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, "HSUBPS")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        let result = map_horizontal(dst_value, src_value, |even: f32, odd| {
            flagged_sub(&flags, mode, even, odd)
        });
        self.raise_mxcsr(flags.take());
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_hsubpd(&mut self, inst: &Instruction) -> Result<()> {
        // HSUBPD: [x0-x1, y0-y1].
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, "HSUBPD")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        let result = map_horizontal(dst_value, src_value, |even: f64, odd| {
            flagged_sub(&flags, mode, even, odd)
        });
        self.raise_mxcsr(flags.take());
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_addsubps(&mut self, inst: &Instruction) -> Result<()> {
        // ADDSUBPS: subtract in lanes 0 and 2, add in lanes 1 and 3.
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, "ADDSUBPS")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        let result = map_addsub::<f32>(&flags, mode, dst_value, src_value);
        self.raise_mxcsr(flags.take());
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_addsubpd(&mut self, inst: &Instruction) -> Result<()> {
        // ADDSUBPD: subtract in lane 0, add in lane 1.
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, "ADDSUBPD")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        let result = map_addsub::<f64>(&flags, mode, dst_value, src_value);
        self.raise_mxcsr(flags.take());
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }
}
