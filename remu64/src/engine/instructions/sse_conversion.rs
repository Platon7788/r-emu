#![allow(clippy::needless_range_loop)]

use super::{RoundingMode, SseFloat, float_to_int};
use crate::HookManager;
use crate::engine::ExecutionContext;
use crate::error::{EmulatorError, Result};
use crate::memory::MemoryTrait;
use iced_x86::{Instruction, OpKind};

/// The rounding mode a `ROUND*` instruction operates in, from its `imm8` and the
/// current `MXCSR`. Bit 2 of the immediate ("round using MXCSR.RC") selects the
/// current SSE rounding mode; otherwise `imm8[1:0]` names the mode directly with
/// the same two-bit encoding MXCSR uses. Bit 3 (suppress precision exception)
/// changes no result and is ignored.
fn round_mode(imm8: u8, mxcsr: u32) -> RoundingMode {
    if imm8 & 0x04 != 0 {
        RoundingMode::from_mxcsr(mxcsr)
    } else {
        RoundingMode::from_imm2(imm8)
    }
}

/// Round one single-precision lane to an integral value under `mode`. A NaN is
/// returned quieted (SDM: a signalling NaN raises the masked invalid-operation
/// exception and yields its quiet form; a quiet NaN is unchanged); every other
/// value — including the infinities and denormals — is exact after rounding, so
/// widening to `f64` to reuse [`RoundingMode::round`] and narrowing back is
/// lossless.
fn round_f32(value: f32, mode: RoundingMode) -> f32 {
    if value.is_nan() {
        value.quieted()
    } else {
        mode.round(value as f64) as f32
    }
}

/// Round one double-precision lane to an integral value under `mode`, with the
/// same NaN-quieting rule as [`round_f32`].
fn round_f64(value: f64, mode: RoundingMode) -> f64 {
    if value.is_nan() {
        value.quieted()
    } else {
        mode.round(value)
    }
}

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    pub(crate) fn execute_cvtps2pd(&mut self, inst: &Instruction) -> Result<()> {
        // Convert Packed Single-Precision FP to Packed Double-Precision FP
        // Converts 2 single-precision floats from source to 2 double-precision floats in destination
        let (dst_reg, src_value) = match (inst.op_kind(0), inst.op_kind(1)) {
            (OpKind::Register, OpKind::Register) => {
                let dst = self.convert_register(inst.op_register(0))?;
                let src = self.convert_register(inst.op_register(1))?;
                (dst, self.engine.cpu.try_read_xmm(src)?)
            }
            (OpKind::Register, OpKind::Memory) => {
                let dst = self.convert_register(inst.op_register(0))?;
                let addr = self.calculate_memory_address(inst, 1)?;
                // Only read 64 bits (2 floats) from memory
                let value = self.read_memory_64(addr)?;
                (dst, value as u128)
            }
            _ => return Err(EmulatorError::UnsupportedOperandType),
        };

        // Extract two single-precision floats
        let float1 = f32::from_bits(src_value as u32);
        let float2 = f32::from_bits((src_value >> 32) as u32);

        // Convert to double-precision
        let double1 = float1 as f64;
        let double2 = float2 as f64;

        // Pack the two doubles into the XMM register
        let result = double1.to_bits() as u128 | ((double2.to_bits() as u128) << 64);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_cvtpd2ps(&mut self, inst: &Instruction) -> Result<()> {
        // Convert Packed Double-Precision FP to Packed Single-Precision FP
        // Converts 2 double-precision floats from source to 2 single-precision floats in destination (lower 64 bits)
        let (dst_reg, src_value) = match (inst.op_kind(0), inst.op_kind(1)) {
            (OpKind::Register, OpKind::Register) => {
                let dst = self.convert_register(inst.op_register(0))?;
                let src = self.convert_register(inst.op_register(1))?;
                (dst, self.engine.cpu.try_read_xmm(src)?)
            }
            (OpKind::Register, OpKind::Memory) => {
                let dst = self.convert_register(inst.op_register(0))?;
                let addr = self.calculate_memory_address(inst, 1)?;
                let value = self.read_memory_128(addr)?;
                (dst, value)
            }
            _ => return Err(EmulatorError::UnsupportedOperandType),
        };

        // Extract two double-precision floats
        let double1 = f64::from_bits(src_value as u64);
        let double2 = f64::from_bits((src_value >> 64) as u64);

        // Narrow to single-precision under the current MXCSR rounding mode.
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let float1 = mode.narrow_f64_to_f32(double1);
        let float2 = mode.narrow_f64_to_f32(double2);

        // Pack the two floats into the lower 64 bits, upper 64 bits are zeroed
        let result = float1.to_bits() as u128 | ((float2.to_bits() as u128) << 32);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_cvtss2sd(&mut self, inst: &Instruction) -> Result<()> {
        // Convert Scalar Single-Precision FP to Scalar Double-Precision FP
        // Converts the lower single-precision float to double-precision, preserves upper bits
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_32(addr)? as u128
            }
            _ => return Err(EmulatorError::UnsupportedOperandType),
        };

        // Extract the single-precision float
        let float = f32::from_bits(src_value as u32);

        // Convert to double-precision
        let double = float as f64;

        // Get current destination value to preserve upper bits
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        // Replace lower 64 bits with the converted double, preserve upper 64 bits
        let result = double.to_bits() as u128 | (dst_value & 0xFFFFFFFFFFFFFFFF0000000000000000);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_cvtsd2ss(&mut self, inst: &Instruction) -> Result<()> {
        // Convert Scalar Double-Precision FP to Scalar Single-Precision FP
        // Converts the lower double-precision float to single-precision, preserves upper bits
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_64(addr)? as u128
            }
            _ => return Err(EmulatorError::UnsupportedOperandType),
        };

        // Extract the double-precision float
        let double = f64::from_bits(src_value as u64);

        // Narrow to single-precision under the current MXCSR rounding mode.
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let float = mode.narrow_f64_to_f32(double);

        // Get current destination value to preserve upper bits
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        // Replace lower 32 bits with the converted float, preserve upper 96 bits
        let result = float.to_bits() as u128 | (dst_value & 0xFFFFFFFFFFFFFFFFFFFFFFFF00000000);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    /// `CVTPS2DQ`/`CVTTPS2DQ`: four single-precision lanes to four signed
    /// doublewords, under `mode`.
    ///
    /// The two mnemonics differ only in where the rounding comes from — the
    /// truncating form ignores MXCSR.RC and always rounds toward zero — so they
    /// share everything else rather than being two copies that could disagree
    /// about the out-of-range answer.
    fn packed_f32_to_i32(
        &mut self,
        inst: &Instruction,
        mode: RoundingMode,
        what: &str,
    ) -> Result<()> {
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src = self.sse_source_128(inst, what)?;

        let mut result = 0u128;
        for lane in 0..4 {
            let value = f32::from_bits((src >> (lane * 32)) as u32);
            let int = float_to_int(value as f64, 32, mode);
            result |= (int as u32 as u128) << (lane * 32);
        }
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)
    }

    /// `CVTPD2DQ`/`CVTTPD2DQ`: **two** double-precision lanes to two signed
    /// doublewords in the destination's low half, and the high half **zeroed**.
    ///
    /// That zeroing is the half of this the packed-single form has no analogue
    /// for and the one an implementation forgets: the source is 128 bits and the
    /// result is only 64, so the SDM spells out `DEST[127:64] := 0` rather than
    /// leaving the destination's own bits there. An implementation that
    /// preserved them produces a plausible value in the lanes anyone looks at.
    fn packed_f64_to_i32(
        &mut self,
        inst: &Instruction,
        mode: RoundingMode,
        what: &str,
    ) -> Result<()> {
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src = self.sse_source_128(inst, what)?;

        let mut result = 0u128;
        for lane in 0..2 {
            let value = f64::from_bits((src >> (lane * 64)) as u64);
            let int = float_to_int(value, 32, mode);
            result |= (int as u32 as u128) << (lane * 32);
        }
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)
    }

    pub(crate) fn execute_cvtps2dq(&mut self, inst: &Instruction) -> Result<()> {
        // CVTPS2DQ xmm1, xmm2/m128 — rounds under MXCSR.RC.
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        self.packed_f32_to_i32(inst, mode, "CVTPS2DQ")
    }

    pub(crate) fn execute_cvttps2dq(&mut self, inst: &Instruction) -> Result<()> {
        // CVTTPS2DQ xmm1, xmm2/m128 — truncates, whatever MXCSR.RC says.
        self.packed_f32_to_i32(inst, RoundingMode::Zero, "CVTTPS2DQ")
    }

    /// `CVTPD2DQ xmm1, xmm2/m128` — rounds each of the two doubles under
    /// MXCSR.RC, which is the difference between it and `CVTTPD2DQ` and the
    /// only reason both exist.
    ///
    /// A source that is a NaN, an infinity, or a number no `i32` can hold gives
    /// the integer indefinite `0x8000_0000` — not a saturated `i32::MAX`, which
    /// is what a Rust `as` cast would produce and what would hide the overflow
    /// from code that checks for it. That rule lives in
    /// [`float_to_int`](super::float_to_int), shared with every other
    /// conversion in the engine including x87's.
    pub(crate) fn execute_cvtpd2dq(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        self.packed_f64_to_i32(inst, mode, "CVTPD2DQ")
    }

    /// `CVTTPD2DQ xmm1, xmm2/m128` — the same conversion rounding toward zero
    /// unconditionally. The `T` is not a hint that MXCSR happens to say
    /// truncate; the instruction ignores MXCSR.RC entirely, which is why this
    /// passes the mode rather than reading it.
    pub(crate) fn execute_cvttpd2dq(&mut self, inst: &Instruction) -> Result<()> {
        self.packed_f64_to_i32(inst, RoundingMode::Zero, "CVTTPD2DQ")
    }

    /// `CVTDQ2PD xmm1, xmm2/m64` — two signed doublewords out of the source's
    /// **low 64 bits** into two doubles filling all 128 of the destination.
    ///
    /// Reading the whole 128-bit source and converting four lanes is the
    /// characteristic mistake, and it is invisible in lane 0. The source is a
    /// quadword: `xmm2/m64`, so the memory form loads eight bytes and the
    /// register form uses only the low half of the register.
    ///
    /// No rounding mode appears here and none is missing. Every `i32` is exactly
    /// representable as an `f64` — 32 significand bits into 53 — so all four
    /// MXCSR modes give the same answer and the conversion cannot round. Its
    /// `ps` sibling `CVTDQ2PS` genuinely can, which is why that one takes a
    /// mode and this one does not.
    pub(crate) fn execute_cvtdq2pd(&mut self, inst: &Instruction) -> Result<()> {
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src = self.sse_source_64(inst, "CVTDQ2PD")?;

        let low = f64::from(src as u32 as i32);
        let high = f64::from((src >> 32) as u32 as i32);
        let result = (low.to_bits() as u128) | ((high.to_bits() as u128) << 64);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)
    }

    pub(crate) fn execute_cvtdq2ps(&mut self, inst: &Instruction) -> Result<()> {
        // CVTDQ2PS xmm1, xmm2/m128: four signed doublewords to four
        // single-precision floats. Unlike CVTDQ2PD this really can round — an
        // i32 above 2^24 does not fit an f32's significand — so it honours
        // MXCSR.RC, through the exact bracketing `round_i64_to_f32` does rather
        // than through the host's mode.
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src = self.sse_source_128(inst, "CVTDQ2PS")?;

        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let mut result = 0u128;
        for lane in 0..4 {
            let int = (src >> (lane * 32)) as u32 as i32;
            let float = mode.round_i64_to_f32(int as i64);
            result |= (float.to_bits() as u128) << (lane * 32);
        }
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)
    }

    /// Operand 1 of `CVTSI2SS`/`CVTSI2SD`, read at the width the encoding
    /// selects and sign extended from it.
    ///
    /// The width matters and the sign matters. `cvtsi2ss xmm0, eax` converts
    /// EAX as a *signed doubleword*: reading the whole of RAX instead gives a
    /// different number whenever the upper half is nonzero, and reading the low
    /// 32 bits without extending gives a positive result for every negative
    /// input. The memory form already got this right; the register form read
    /// the full 64-bit register regardless.
    fn read_signed_integer_source(&mut self, inst: &Instruction) -> Result<i64> {
        match inst.op_kind(1) {
            OpKind::Register => {
                let narrow = inst.op_register(1).size() == 4;
                let src = self.convert_register(inst.op_register(1))?;
                let raw = self.engine.cpu.try_read_reg(src)?;
                Ok(if narrow {
                    raw as u32 as i32 as i64
                } else {
                    raw as i64
                })
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                if inst.memory_size().size() == 4 {
                    Ok(self.read_memory_32(addr)? as i32 as i64)
                } else {
                    Ok(self.read_memory_64(addr)? as i64)
                }
            }
            _ => Err(EmulatorError::UnsupportedOperandType),
        }
    }

    pub(crate) fn execute_cvtsi2ss(&mut self, inst: &Instruction) -> Result<()> {
        // Convert Signed Integer to Scalar Single-Precision FP
        // Converts a 32/64-bit signed integer to single-precision float in lower 32 bits
        let dst_reg = self.convert_register(inst.op_register(0))?;

        let int_value = self.read_signed_integer_source(inst)?;

        // Convert to single-precision float under the current MXCSR rounding
        // mode (a 32-bit source above 2^24, or any 64-bit source, can round).
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let float_val = mode.round_i64_to_f32(int_value);

        // Get current destination value to preserve upper bits
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        // Replace lower 32 bits with the converted float, preserve upper 96 bits
        let result = float_val.to_bits() as u128 | (dst_value & 0xFFFFFFFFFFFFFFFFFFFFFFFF00000000);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_cvtsi2sd(&mut self, inst: &Instruction) -> Result<()> {
        // Convert Signed Integer to Scalar Double-Precision FP
        // Converts a 32/64-bit signed integer to double-precision float in lower 64 bits
        let dst_reg = self.convert_register(inst.op_register(0))?;

        let int_value = self.read_signed_integer_source(inst)?;

        // Convert to double-precision float under the current MXCSR rounding
        // mode. The 32-bit source form is exact; only a 64-bit source above
        // 2^53 can round.
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let double_val = mode.round_i64_to_f64(int_value);

        // Get current destination value to preserve upper bits
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        // Replace lower 64 bits with the converted double, preserve upper 64 bits
        let result =
            double_val.to_bits() as u128 | (dst_value & 0xFFFFFFFFFFFFFFFF0000000000000000);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_cvtss2si(&mut self, inst: &Instruction) -> Result<()> {
        // Convert Scalar Single-Precision FP to Signed Integer
        // Converts the lower single-precision float to a 32/64-bit signed integer with rounding
        let dst_reg = self.convert_register(inst.op_register(0))?;

        let float_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src = self.convert_register(inst.op_register(1))?;
                let value = self.engine.cpu.try_read_xmm(src)?;
                f32::from_bits(value as u32)
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                let value = self.read_memory_32(addr)?;
                f32::from_bits(value)
            }
            _ => return Err(EmulatorError::UnsupportedOperandType),
        };

        // Convert to signed integer under the current MXCSR rounding mode.
        let dst_bits = if self.is_64bit_register(dst_reg) {
            64
        } else {
            32
        };
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let int_val = float_to_int(float_value as f64, dst_bits, mode);

        self.engine.cpu.try_write_reg(dst_reg, int_val as u64)?;
        Ok(())
    }

    pub(crate) fn execute_cvtsd2si(&mut self, inst: &Instruction) -> Result<()> {
        // Convert Scalar Double-Precision FP to Signed Integer
        // Converts the lower double-precision float to a 32/64-bit signed integer with rounding
        let dst_reg = self.convert_register(inst.op_register(0))?;

        let double_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src = self.convert_register(inst.op_register(1))?;
                let value = self.engine.cpu.try_read_xmm(src)?;
                f64::from_bits(value as u64)
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                let value = self.read_memory_64(addr)?;
                f64::from_bits(value)
            }
            _ => return Err(EmulatorError::UnsupportedOperandType),
        };

        // Convert to signed integer under the current MXCSR rounding mode.
        let dst_bits = if self.is_64bit_register(dst_reg) {
            64
        } else {
            32
        };
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let int_val = float_to_int(double_value, dst_bits, mode);

        self.engine.cpu.try_write_reg(dst_reg, int_val as u64)?;
        Ok(())
    }

    pub(crate) fn execute_cvttss2si(&mut self, inst: &Instruction) -> Result<()> {
        // Convert Scalar Single-Precision FP to Signed Integer with Truncation
        // Converts the lower single-precision float to a 32/64-bit signed integer with truncation
        let dst_reg = self.convert_register(inst.op_register(0))?;

        let float_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src = self.convert_register(inst.op_register(1))?;
                let value = self.engine.cpu.try_read_xmm(src)?;
                f32::from_bits(value as u32)
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                let value = self.read_memory_32(addr)?;
                f32::from_bits(value)
            }
            _ => return Err(EmulatorError::UnsupportedOperandType),
        };

        // Convert to signed integer with truncation
        let dst_bits = if self.is_64bit_register(dst_reg) {
            64
        } else {
            32
        };
        let int_val = float_to_int(float_value as f64, dst_bits, RoundingMode::Zero);

        self.engine.cpu.try_write_reg(dst_reg, int_val as u64)?;
        Ok(())
    }

    pub(crate) fn execute_cvttsd2si(&mut self, inst: &Instruction) -> Result<()> {
        // Convert Scalar Double-Precision FP to Signed Integer with Truncation
        // Converts the lower double-precision float to a 32/64-bit signed integer with truncation
        let dst_reg = self.convert_register(inst.op_register(0))?;

        let double_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src = self.convert_register(inst.op_register(1))?;
                let value = self.engine.cpu.try_read_xmm(src)?;
                f64::from_bits(value as u64)
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                let value = self.read_memory_64(addr)?;
                f64::from_bits(value)
            }
            _ => return Err(EmulatorError::UnsupportedOperandType),
        };

        // Convert to signed integer with truncation
        let dst_bits = if self.is_64bit_register(dst_reg) {
            64
        } else {
            32
        };
        let int_val = float_to_int(double_value, dst_bits, RoundingMode::Zero);

        self.engine.cpu.try_write_reg(dst_reg, int_val as u64)?;
        Ok(())
    }

    pub(crate) fn execute_movsd_sse(&mut self, inst: &Instruction) -> Result<()> {
        // MOVSD: Move Scalar Double-Precision Floating-Point Value
        // Two variants:
        // 1. movsd xmm1, xmm2/m64 - Load double from memory/XMM to XMM (upper 64 bits zeroed)
        // 2. movsd xmm1/m64, xmm2 - Store double from XMM to memory/XMM

        match (inst.op_kind(0), inst.op_kind(1)) {
            (OpKind::Register, OpKind::Register) => {
                // movsd xmm1, xmm2 - Move from XMM to XMM
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let src_reg = self.convert_register(inst.op_register(1))?;

                let src_value = self.engine.cpu.try_read_xmm(src_reg)?;
                // Only move the lower 64 bits, upper 64 bits of dst are zeroed
                let result = src_value & 0xFFFFFFFFFFFFFFFF;
                self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
                Ok(())
            }
            (OpKind::Register, OpKind::Memory) => {
                // movsd xmm1, m64 - Load double from memory to XMM
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let addr = self.calculate_memory_address(inst, 1)?;

                // Read 64-bit double from memory
                let double_value = self.read_memory_64(addr)?;
                // Store in XMM register with upper 64 bits zeroed
                self.engine
                    .cpu
                    .try_write_xmm_legacy(dst_reg, double_value as u128)?;
                Ok(())
            }
            (OpKind::Memory, OpKind::Register) => {
                // movsd m64, xmm1 - Store double from XMM to memory
                let src_reg = self.convert_register(inst.op_register(1))?;
                let addr = self.calculate_memory_address(inst, 0)?;

                let src_value = self.engine.cpu.try_read_xmm(src_reg)?;
                // Store only the lower 64 bits to memory
                let double_bits = (src_value & 0xFFFFFFFFFFFFFFFF) as u64;
                self.write_memory_sized(addr, double_bits, 8)?;
                Ok(())
            }
            _ => Err(EmulatorError::UnsupportedOperandType),
        }
    }

    pub(crate) fn execute_roundps(&mut self, inst: &Instruction) -> Result<()> {
        // ROUNDPS (SSE4.1): round all four packed single-precision lanes to an
        // integral value, under the mode the imm8 selects.
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => return Err(EmulatorError::UnsupportedOperandType),
        };

        let mode = round_mode(inst.immediate8(), self.engine.cpu.mxcsr);
        let mut result = 0u128;
        for i in 0..4 {
            let lane = f32::from_bits((src_value >> (i * 32)) as u32);
            let rounded = round_f32(lane, mode);
            result |= (rounded.to_bits() as u128) << (i * 32);
        }

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_roundpd(&mut self, inst: &Instruction) -> Result<()> {
        // ROUNDPD (SSE4.1): round both packed double-precision lanes.
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => return Err(EmulatorError::UnsupportedOperandType),
        };

        let mode = round_mode(inst.immediate8(), self.engine.cpu.mxcsr);
        let mut result = 0u128;
        for i in 0..2 {
            let lane = f64::from_bits((src_value >> (i * 64)) as u64);
            let rounded = round_f64(lane, mode);
            result |= (rounded.to_bits() as u128) << (i * 64);
        }

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_roundss(&mut self, inst: &Instruction) -> Result<()> {
        // ROUNDSS (SSE4.1): round only the low single-precision lane of the
        // source; bits [127:32] are copied unchanged from the destination.
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_32(addr)? as u128
            }
            _ => return Err(EmulatorError::UnsupportedOperandType),
        };

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mode = round_mode(inst.immediate8(), self.engine.cpu.mxcsr);
        let rounded = round_f32(f32::from_bits(src_value as u32), mode);

        // Low 32 bits are the rounded lane; the upper 96 come from the destination.
        let result = (rounded.to_bits() as u128) | (dst_value & !0xFFFF_FFFFu128);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_roundsd(&mut self, inst: &Instruction) -> Result<()> {
        // ROUNDSD (SSE4.1): round only the low double-precision lane of the
        // source; bits [127:64] are copied unchanged from the destination.
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_64(addr)? as u128
            }
            _ => return Err(EmulatorError::UnsupportedOperandType),
        };

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mode = round_mode(inst.immediate8(), self.engine.cpu.mxcsr);
        let rounded = round_f64(f64::from_bits(src_value as u64), mode);

        // Low 64 bits are the rounded lane; the upper 64 come from the destination.
        let result = (rounded.to_bits() as u128) | (dst_value & !0xFFFF_FFFF_FFFF_FFFFu128);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_dpps(&mut self, inst: &Instruction) -> Result<()> {
        // DPPS (SSE4.1): dot product of packed single-precision floats. The SDM
        // fixes both the set of products that enter the sum (imm8[7:4]) and the
        // exact add tree, so the arithmetic is done in native f32 in precisely
        // that order rather than as a fold. (On a NaN operand the result is
        // implementation-defined — real silicon diverges from its own pseudocode
        // — so DPPS is validated on finite inputs by tests/dpps_test.rs rather
        // than by the bit-for-bit differential oracle.)
        //   T[i]  = (imm8 bit 4+i) ? dst[i] * src[i] : +0.0   for i in 0..4
        //   T4    = (T[0] + T[1]) + (T[2] + T[3])             (this pairing)
        //   res[i]= (imm8 bit i) ? T4 : +0.0                  for i in 0..4
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => return Err(EmulatorError::UnsupportedOperandType),
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let imm8 = inst.immediate8();

        let mut t = [0.0f32; 4];
        for i in 0..4 {
            if imm8 & (1 << (4 + i)) != 0 {
                let d = f32::from_bits((dst_value >> (i * 32)) as u32);
                let s = f32::from_bits((src_value >> (i * 32)) as u32);
                t[i] = d * s;
            }
        }
        let t4 = (t[0] + t[1]) + (t[2] + t[3]);

        let mut result = 0u128;
        for i in 0..4 {
            let lane = if imm8 & (1 << i) != 0 { t4 } else { 0.0f32 };
            result |= (lane.to_bits() as u128) << (i * 32);
        }

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_dppd(&mut self, inst: &Instruction) -> Result<()> {
        // DPPD (SSE4.1): dot product of packed double-precision floats.
        //   T[i]  = (imm8 bit 4+i) ? dst[i] * src[i] : +0.0   for i in 0..2
        //   T4    = T[0] + T[1]
        //   res[i]= (imm8 bit i) ? T4 : +0.0                  for i in 0..2
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => return Err(EmulatorError::UnsupportedOperandType),
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let imm8 = inst.immediate8();

        let mut t = [0.0f64; 2];
        for i in 0..2 {
            if imm8 & (1 << (4 + i)) != 0 {
                let d = f64::from_bits((dst_value >> (i * 64)) as u64);
                let s = f64::from_bits((src_value >> (i * 64)) as u64);
                t[i] = d * s;
            }
        }
        let t4 = t[0] + t[1];

        let mut result = 0u128;
        for i in 0..2 {
            let lane = if imm8 & (1 << i) != 0 { t4 } else { 0.0f64 };
            result |= (lane.to_bits() as u128) << (i * 64);
        }

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }
}
