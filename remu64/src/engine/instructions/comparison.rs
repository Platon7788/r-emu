use crate::HookManager;
use crate::engine::ExecutionContext;
use crate::error::Result;
use crate::memory::MemoryTrait;
use iced_x86::{Instruction, OpKind};

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    pub(crate) fn execute_test(&mut self, inst: &Instruction) -> Result<()> {
        let src1 = self.read_operand(inst, 0)?;
        let src2 = self.read_operand(inst, 1)?;
        let result = src1 & src2;

        // Update flags (TEST only affects flags, doesn't write result)
        self.update_flags_logical_iced(result, inst)?;
        Ok(())
    }

    pub(crate) fn execute_cmp(&mut self, inst: &Instruction) -> Result<()> {
        let dst_value = self.read_operand(inst, 0)?;
        let src_value = self.read_operand(inst, 1)?;
        let result = dst_value.wrapping_sub(src_value);

        // Update flags (CMP is like SUB but doesn't write result)
        self.update_flags_arithmetic_iced(dst_value, src_value, result, true, inst)?;
        Ok(())
    }

    pub(crate) fn execute_cmpps(&mut self, inst: &Instruction) -> Result<()> {
        // CMPPS: Compare Packed Single-Precision Floating-Point Values
        // Compares four 32-bit floats simultaneously
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, "CMPPS")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let imm = inst.immediate(2) as u8;

        let mut result = 0u128;
        for lane in 0..4 {
            let shift = lane * 32;
            let a = f32::from_bits((dst_value >> shift) as u32);
            let b = f32::from_bits((src_value >> shift) as u32);
            if self.compare_floats(a, b, imm) {
                result |= (u32::MAX as u128) << shift;
            }
        }

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)
    }

    /// `CMPPD xmm1, xmm2/m128, imm8` — Compare Packed Double-Precision
    /// Floating-Point Values.
    ///
    /// CMPPS with two 64-bit lanes instead of four 32-bit ones, and the same
    /// eight predicates in `imm8[2:0]`. Sharing `compare_floats` rather than
    /// writing a second predicate table is the point: four of the eight —
    /// UNORD, ORD, NLT, NLE — are defined entirely by what they answer on a
    /// NaN, and NLT/NLE are *not* the negations of LT/LE there, so a second
    /// table would be a second chance to get that wrong at one precision and
    /// not the other.
    pub(crate) fn execute_cmppd(&mut self, inst: &Instruction) -> Result<()> {
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, "CMPPD")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let imm = inst.immediate(2) as u8;

        let mut result = 0u128;
        for lane in 0..2 {
            let shift = lane * 64;
            let a = f64::from_bits((dst_value >> shift) as u64);
            let b = f64::from_bits((src_value >> shift) as u64);
            if self.compare_floats(a, b, imm) {
                result |= (u64::MAX as u128) << shift;
            }
        }

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)
    }

    pub(crate) fn execute_cmpss(&mut self, inst: &Instruction) -> Result<()> {
        // CMPSS: Compare Scalar Single-Precision Floating-Point Values
        // Compares only the lowest 32-bit float, preserves upper bits
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_32(inst, "CMPSS")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let imm = inst.immediate(2) as u8;

        let matched = self.compare_floats(
            f32::from_bits(dst_value as u32),
            f32::from_bits(src_value),
            imm,
        );
        let result_low = if matched { u32::MAX } else { 0 };

        // Preserve upper 96 bits, replace lower 32 bits
        let result = (dst_value & !0xFFFFFFFF) | result_low as u128;

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)
    }

    /// `CMPSD` names two unrelated instructions — the SSE2 scalar-double
    /// compare and the string compare — and iced reports both under
    /// `Mnemonic::Cmpsd`, so the mnemonic alone cannot pick the handler.
    ///
    /// The SSE form is the one with an XMM destination; the string form has no
    /// register operands. `MOVSD` has the identical collision and is
    /// discriminated the identical way.
    pub(crate) fn execute_cmpsd(&mut self, inst: &Instruction) -> Result<()> {
        if inst.op_kind(0) == OpKind::Register && inst.op_register(0).is_xmm() {
            self.execute_cmpsd_sse(inst)
        } else {
            self.execute_cmpsd_string(inst)
        }
    }

    /// `CMPSD xmm1, xmm2/m64, imm8` — the SSE2 scalar-double compare.
    fn execute_cmpsd_sse(&mut self, inst: &Instruction) -> Result<()> {
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_64(inst, "CMPSD")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let matched = self.compare_floats(
            f64::from_bits(dst_value as u64),
            f64::from_bits(src_value),
            inst.immediate(2) as u8,
        );

        // The upper 64 bits of the destination are untouched.
        let result =
            (dst_value & !0xFFFF_FFFF_FFFF_FFFFu128) | if matched { u64::MAX as u128 } else { 0 };

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)
    }

    pub(crate) fn execute_comiss(&mut self, inst: &Instruction) -> Result<()> {
        // COMISS: Compare Ordered Scalar Single-Precision Floating-Point Values and Set EFLAGS
        let src1_reg = self.convert_register(inst.op_register(0))?;
        let src1_float = f32::from_bits(self.engine.cpu.try_read_xmm(src1_reg)? as u32);
        let src2_float = f32::from_bits(self.sse_source_32(inst, "COMISS")?);

        self.set_comparison_flags(src1_float, src2_float, false);
        Ok(())
    }

    pub(crate) fn execute_ucomiss(&mut self, inst: &Instruction) -> Result<()> {
        // UCOMISS: Compare Unordered Scalar Single-Precision Floating-Point Values and Set EFLAGS
        let src1_reg = self.convert_register(inst.op_register(0))?;
        let src1_float = f32::from_bits(self.engine.cpu.try_read_xmm(src1_reg)? as u32);
        let src2_float = f32::from_bits(self.sse_source_32(inst, "UCOMISS")?);

        self.set_comparison_flags(src1_float, src2_float, true);
        Ok(())
    }

    /// `COMISD xmm1, xmm2/m64` — Compare Scalar Ordered Double-Precision
    /// Floating-Point Values and Set EFLAGS.
    ///
    /// What COMISS does, over the low 64 bits of each operand instead of the
    /// low 32: ZF, PF and CF encode the four outcomes — unordered `111`,
    /// greater-than `000`, less-than `001`, equal `100` — and OF, SF and AF are
    /// *cleared* rather than preserved. `set_comparison_flags` holds all of that
    /// once, for both precisions, which is why it is generic over the operand
    /// type rather than duplicated.
    pub(crate) fn execute_comisd(&mut self, inst: &Instruction) -> Result<()> {
        let src1_reg = self.convert_register(inst.op_register(0))?;
        let src1_float = f64::from_bits(self.engine.cpu.try_read_xmm(src1_reg)? as u64);
        let src2_float = f64::from_bits(self.sse_source_64(inst, "COMISD")?);

        self.set_comparison_flags(src1_float, src2_float, false);
        Ok(())
    }

    /// `UCOMISD xmm1, xmm2/m64` — and its body being identical to
    /// [`execute_comisd`](Self::execute_comisd) is **the architecture, not an
    /// unfinished edit**.
    ///
    /// COMISD and UCOMISD differ in exactly one thing: which class of NaN
    /// raises the invalid-operation exception. COMISD signals on any NaN,
    /// UCOMISD only on a signalling one. That is a difference in the
    /// *exception* and in nothing else — the SDM gives both the same EFLAGS
    /// table, an unordered compare setting `ZF = PF = CF = 1` either way — and
    /// remu64 does not model SSE floating-point exceptions, so there is no
    /// state in which the two are distinguishable here. They stay separate
    /// handlers because they are separate instructions and because modelling
    /// the exception is where the distinction becomes observable; the
    /// `unordered_on_nan` argument carries it until then.
    pub(crate) fn execute_ucomisd(&mut self, inst: &Instruction) -> Result<()> {
        let src1_reg = self.convert_register(inst.op_register(0))?;
        let src1_float = f64::from_bits(self.engine.cpu.try_read_xmm(src1_reg)? as u64);
        let src2_float = f64::from_bits(self.sse_source_64(inst, "UCOMISD")?);

        self.set_comparison_flags(src1_float, src2_float, true);
        Ok(())
    }
}
