use super::{RoundingMode, sse_binary, sse_max, sse_min, sse_reciprocal, sse_rsqrt, sse_unary};
use crate::HookManager;
use crate::engine::ExecutionContext;
use crate::error::{EmulatorError, Result};
use crate::memory::MemoryTrait;
use iced_x86::{Instruction, OpKind};

/// The bits a scalar single-precision form leaves alone: `DEST[127:32]`.
const KEEP_ABOVE_32: u128 = 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_0000_0000;
/// The bits a scalar double-precision form leaves alone: `DEST[127:64]`.
const KEEP_ABOVE_64: u128 = 0xFFFF_FFFF_FFFF_FFFF_0000_0000_0000_0000;

/// Apply `op` to each of the four single-precision lanes of an operand pair.
fn map_packed_single(src1: u128, src2: u128, op: impl Fn(f32, f32) -> f32) -> u128 {
    let mut result = 0u128;
    for lane in 0..4 {
        let shift = lane * 32;
        let a = f32::from_bits((src1 >> shift) as u32);
        let b = f32::from_bits((src2 >> shift) as u32);
        result |= (op(a, b).to_bits() as u128) << shift;
    }
    result
}

/// Apply `op` to each of the two double-precision lanes of an operand pair.
fn map_packed_double(src1: u128, src2: u128, op: impl Fn(f64, f64) -> f64) -> u128 {
    let mut result = 0u128;
    for lane in 0..2 {
        let shift = lane * 64;
        let a = f64::from_bits((src1 >> shift) as u64);
        let b = f64::from_bits((src2 >> shift) as u64);
        result |= (op(a, b).to_bits() as u128) << shift;
    }
    result
}

/// Apply `op` to each of the four single-precision lanes of one operand.
fn map_single(src: u128, op: impl Fn(f32) -> f32) -> u128 {
    let mut result = 0u128;
    for lane in 0..4 {
        let shift = lane * 32;
        let a = f32::from_bits((src >> shift) as u32);
        result |= (op(a).to_bits() as u128) << shift;
    }
    result
}

/// Apply `op` to each of the two double-precision lanes of one operand.
fn map_double(src: u128, op: impl Fn(f64) -> f64) -> u128 {
    let mut result = 0u128;
    for lane in 0..2 {
        let shift = lane * 64;
        let a = f64::from_bits((src >> shift) as u64);
        result |= (op(a).to_bits() as u128) << shift;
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
        let result = self.packed_float_operation(dst_value, src_value, |a, b| a + b);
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
        let result = self.packed_float_operation(dst_value, src_value, |a, b| a - b);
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
        let result = self.packed_float_operation(dst_value, src_value, |a, b| a * b);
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
        let result = self.packed_float_operation(dst_value, src_value, |a, b| a / b);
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
        let result_double = sse_binary(dst_double, src_double, |x, y| x + y);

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
        let result_double = sse_binary(dst_double, src_double, |x, y| x - y);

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
        let result_double = sse_binary(dst_double, src_double, |x, y| x * y);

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
        let result_double = sse_binary(dst_double, src_double, |x, y| x / y);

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
        let result_float = sse_binary(dst_float, src_float, |x, y| x + y);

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
        let result_float = sse_binary(dst_float, src_float, |x, y| x - y);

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
        let result_float = sse_binary(dst_float, src_float, |x, y| x * y);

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
        let result_float = sse_binary(dst_float, src_float, |x, y| x / y);

        let result =
            (result_float.to_bits() as u128) | (dst_value & 0xFFFFFFFFFFFFFFFFFFFFFFFF00000000);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Operand readers. Every handler below takes its second operand from a
    // register or from memory and nothing else, and reports the same
    // `UnsupportedInstruction` for anything else, exactly as the ADDPS-era
    // handlers above do. `convert_register` and the `try_*` accessors are used
    // throughout because the register names come from decoded input: a wrong
    // register class has to be an error, never a panic.
    // -----------------------------------------------------------------------

    /// The 128-bit second operand of a packed SSE instruction.
    fn sse_source_128(&mut self, inst: &Instruction, what: &str) -> Result<u128> {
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

    /// The low 64 bits of the second operand of a scalar double-precision form.
    fn sse_source_64(&mut self, inst: &Instruction, what: &str) -> Result<u64> {
        match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                Ok(self.engine.cpu.try_read_xmm(src_reg)? as u64)
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_64(addr)
            }
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Invalid {what} source"
            ))),
        }
    }

    /// The low 32 bits of the second operand of a scalar single-precision form.
    fn sse_source_32(&mut self, inst: &Instruction, what: &str) -> Result<u32> {
        match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                Ok(self.engine.cpu.try_read_xmm(src_reg)? as u32)
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_32(addr)
            }
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Invalid {what} source"
            ))),
        }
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
        let result = map_packed_double(dst_value, src_value, |a, b| sse_binary(a, b, |x, y| x + y));
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_subpd(&mut self, inst: &Instruction) -> Result<()> {
        // SUBPD: Subtract Packed Double-Precision Floating-Point Values
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, "SUBPD")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let result = map_packed_double(dst_value, src_value, |a, b| sse_binary(a, b, |x, y| x - y));
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_mulpd(&mut self, inst: &Instruction) -> Result<()> {
        // MULPD: Multiply Packed Double-Precision Floating-Point Values
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, "MULPD")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let result = map_packed_double(dst_value, src_value, |a, b| sse_binary(a, b, |x, y| x * y));
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_divpd(&mut self, inst: &Instruction) -> Result<()> {
        // DIVPD: Divide Packed Double-Precision Floating-Point Values
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, "DIVPD")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let result = map_packed_double(dst_value, src_value, |a, b| sse_binary(a, b, |x, y| x / y));
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // MIN and MAX. The destination is source 1 and the operand is source 2, and
    // the SDM returns *source 2* whenever either is a NaN or the two are zeros
    // of opposite sign — see `sse_max`, which is where that rule lives and why
    // `f64::max` cannot implement it.
    // -----------------------------------------------------------------------

    pub(crate) fn execute_maxps(&mut self, inst: &Instruction) -> Result<()> {
        // MAXPS: Maximum of Packed Single-Precision Floating-Point Values
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, "MAXPS")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let result = map_packed_single(dst_value, src_value, sse_max);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_minps(&mut self, inst: &Instruction) -> Result<()> {
        // MINPS: Minimum of Packed Single-Precision Floating-Point Values
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, "MINPS")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let result = map_packed_single(dst_value, src_value, sse_min);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_maxpd(&mut self, inst: &Instruction) -> Result<()> {
        // MAXPD: Maximum of Packed Double-Precision Floating-Point Values
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, "MAXPD")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let result = map_packed_double(dst_value, src_value, sse_max);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_minpd(&mut self, inst: &Instruction) -> Result<()> {
        // MINPD: Minimum of Packed Double-Precision Floating-Point Values
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, "MINPD")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let result = map_packed_double(dst_value, src_value, sse_min);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_maxss(&mut self, inst: &Instruction) -> Result<()> {
        // MAXSS: Maximum of Scalar Single-Precision Floating-Point Value
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_32(inst, "MAXSS")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let low = sse_max(f32::from_bits(dst_value as u32), f32::from_bits(src_value));
        let result = (low.to_bits() as u128) | (dst_value & KEEP_ABOVE_32);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_minss(&mut self, inst: &Instruction) -> Result<()> {
        // MINSS: Minimum of Scalar Single-Precision Floating-Point Value
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_32(inst, "MINSS")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let low = sse_min(f32::from_bits(dst_value as u32), f32::from_bits(src_value));
        let result = (low.to_bits() as u128) | (dst_value & KEEP_ABOVE_32);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_maxsd(&mut self, inst: &Instruction) -> Result<()> {
        // MAXSD: Maximum of Scalar Double-Precision Floating-Point Value
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_64(inst, "MAXSD")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let low = sse_max(f64::from_bits(dst_value as u64), f64::from_bits(src_value));
        let result = (low.to_bits() as u128) | (dst_value & KEEP_ABOVE_64);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_minsd(&mut self, inst: &Instruction) -> Result<()> {
        // MINSD: Minimum of Scalar Double-Precision Floating-Point Value
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_64(inst, "MINSD")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let low = sse_min(f64::from_bits(dst_value as u64), f64::from_bits(src_value));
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
        let result = map_single(src_value, |a| sse_unary(a, |x| mode.sqrt_f32(x)));
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_sqrtpd(&mut self, inst: &Instruction) -> Result<()> {
        // SQRTPD: Square Roots of Packed Double-Precision Floating-Point Values
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, "SQRTPD")?;
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let result = map_double(src_value, |a| sse_unary(a, |x| mode.sqrt_f64(x)));
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_sqrtss(&mut self, inst: &Instruction) -> Result<()> {
        // SQRTSS: Square Root of Scalar Single-Precision Floating-Point Value
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_32(inst, "SQRTSS")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let low = sse_unary(f32::from_bits(src_value), |x| mode.sqrt_f32(x));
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
        let low = sse_unary(f64::from_bits(src_value), |x| mode.sqrt_f64(x));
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
        let result = map_single(src_value, sse_reciprocal);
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
        let result = map_single(src_value, sse_rsqrt);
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
}
