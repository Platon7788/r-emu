use super::fp_exceptions::{
    FpFlags, compare_flags, flagged_compare, predicate_signals_on_quiet_nan,
};
use super::sse_arithmetic::map_compare;
use super::{SseFloat, compare_predicate};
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

    /// `CMPPS`/`CMPPD`, and the VEX `VCMPPS`/`VCMPPD` at both widths.
    ///
    /// One handler for four mnemonics and two encodings. The SSE form is
    /// two-operand-plus-imm8 with the destination as source 1; the VEX form is
    /// three-plus-imm8 with source 1 named separately and the upper 128 bits
    /// zeroed (or the whole 256 written). Everything else — the lane width, the
    /// predicate, the all-ones-or-all-zero result — is [`map_compare`] and
    /// [`compare_predicate`], shared with the scalar forms below and with the
    /// legacy encodings, so no precision and no encoding can drift from another.
    fn execute_compare_packed<T: SseFloat + PartialOrd>(
        &mut self,
        inst: &Instruction,
        what: &str,
    ) -> Result<()> {
        if inst.op_count() == 4 {
            let imm = inst.immediate8();
            let flags = FpFlags::new();
            self.execute_vex_binop_imm(inst, what, |a, b, _, _| {
                map_compare(a, b, |x: T, y| flagged_compare(&flags, x, y, imm))
            })?;
            self.raise_mxcsr(flags.take());
            return Ok(());
        }
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, what)?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        // The legacy encoding carries three predicate bits, not five.
        let imm = inst.immediate(2) as u8 & 7;
        let flags = FpFlags::new();
        let result = map_compare(dst_value, src_value, |x: T, y| {
            flagged_compare(&flags, x, y, imm)
        });
        self.raise_mxcsr(flags.take());
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)
    }

    pub(crate) fn execute_cmpps(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_compare_packed::<f32>(inst, "CMPPS")
    }

    /// `CMPPD xmm1, xmm2/m128, imm8` — CMPPS with two 64-bit lanes instead of
    /// four 32-bit ones, and the same predicates. Sharing one table rather than
    /// writing a second is the point: four of the eight — UNORD, ORD, NLT, NLE —
    /// are defined entirely by what they answer on a NaN, and NLT/NLE are *not*
    /// the negations of LT/LE there, so a second table would be a second chance
    /// to get that wrong at one precision and not the other.
    pub(crate) fn execute_cmppd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_compare_packed::<f64>(inst, "CMPPD")
    }

    pub(crate) fn execute_vcmpps(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_compare_packed::<f32>(inst, "VCMPPS")
    }

    pub(crate) fn execute_vcmppd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_compare_packed::<f64>(inst, "VCMPPD")
    }

    /// `CMPSS`/`CMPSD` and the VEX `VCMPSS`/`VCMPSD`: lane 0 becomes all-ones or
    /// all-zero and the bits above it are copied.
    ///
    /// *Copied from where* is the whole difference between the two encodings,
    /// and it is [`execute_vex_scalar`](Self::execute_vex_scalar)'s rule rather
    /// than a second statement of it: the SSE form keeps them from the
    /// destination, the VEX form from source 1 — and then zeroes bits 255:128.
    fn execute_compare_scalar<T: SseFloat + PartialOrd>(
        &mut self,
        inst: &Instruction,
        what: &str,
    ) -> Result<()> {
        let lane_mask = (1u128 << T::LANE_BITS) - 1;
        if inst.op_count() == 4 {
            let imm = inst.immediate8();
            let flags = FpFlags::new();
            self.execute_vex_scalar(inst, what, T::LANE_BITS, |a, b| {
                if flagged_compare(&flags, T::from_lane(a), T::from_lane(b), imm) {
                    lane_mask
                } else {
                    0
                }
            })?;
            self.raise_mxcsr(flags.take());
            return Ok(());
        }

        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = if T::LANE_BITS == 32 {
            self.sse_source_32(inst, what)? as u128
        } else {
            self.sse_source_64(inst, what)? as u128
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let imm = inst.immediate(2) as u8 & 7;
        let a = T::from_lane(dst_value);
        let b = T::from_lane(src_value);
        let matched = compare_predicate(a, b, imm);
        self.raise_mxcsr(compare_flags(a, b, predicate_signals_on_quiet_nan(imm)));
        let result = (dst_value & !lane_mask) | if matched { lane_mask } else { 0 };
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)
    }

    pub(crate) fn execute_cmpss(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_compare_scalar::<f32>(inst, "CMPSS")
    }

    /// `VCMPSS xmm1, xmm2, xmm3/m32, imm8` — the merge comes from source 1.
    pub(crate) fn execute_vcmpss(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_compare_scalar::<f32>(inst, "VCMPSS")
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
            self.execute_compare_scalar::<f64>(inst, "CMPSD")
        } else {
            self.execute_cmpsd_string(inst)
        }
    }

    /// `VCMPSD xmm1, xmm2, xmm3/m64, imm8`. Unlike `CMPSD` the VEX mnemonic is
    /// unambiguous — there is no VEX string compare — so it needs no
    /// discrimination.
    pub(crate) fn execute_vcmpsd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_compare_scalar::<f64>(inst, "VCMPSD")
    }

    pub(crate) fn execute_comiss(&mut self, inst: &Instruction) -> Result<()> {
        // COMISS: Compare Ordered Scalar Single-Precision Floating-Point Values and Set EFLAGS
        let src1_reg = self.convert_register(inst.op_register(0))?;
        let src1_float = f32::from_bits(self.engine.cpu.try_read_xmm(src1_reg)? as u32);
        let src2_float = f32::from_bits(self.sse_source_32(inst, "COMISS")?);

        self.set_comparison_flags(src1_float, src2_float, true);
        Ok(())
    }

    pub(crate) fn execute_ucomiss(&mut self, inst: &Instruction) -> Result<()> {
        // UCOMISS: Compare Unordered Scalar Single-Precision Floating-Point Values and Set EFLAGS
        let src1_reg = self.convert_register(inst.op_register(0))?;
        let src1_float = f32::from_bits(self.engine.cpu.try_read_xmm(src1_reg)? as u32);
        let src2_float = f32::from_bits(self.sse_source_32(inst, "UCOMISS")?);

        self.set_comparison_flags(src1_float, src2_float, false);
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

        self.set_comparison_flags(src1_float, src2_float, true);
        Ok(())
    }

    /// `UCOMISD xmm1, xmm2/m64` — and its body differing from
    /// [`execute_comisd`](Self::execute_comisd) in **one boolean** is the
    /// architecture, not an unfinished edit.
    ///
    /// COMISD and UCOMISD differ in exactly one thing: which class of NaN
    /// raises the invalid-operation exception. COMISD signals on any NaN,
    /// UCOMISD only on a signalling one. That is a difference in the
    /// *exception* and in nothing else — the SDM gives both the same EFLAGS
    /// table, an unordered compare setting `ZF = PF = CF = 1` either way.
    ///
    /// Until task 104 the two bodies were byte for byte identical, because
    /// remu64 raised no SSE floating-point exception and there was no state in
    /// which they were distinguishable. `set_comparison_flags` now takes that
    /// boolean as `quiet_nan_signals` and ORs the answer into `MXCSR`, so the
    /// argument is load-bearing and the two handlers are observably different
    /// instructions. Its polarity is the one thing to get right here, and the
    /// oracle said so immediately: the parameter used to be called
    /// `_unordered_on_nan` and was passed `true` by the *U* forms, which is the
    /// opposite of "signals on a quiet NaN", and the first wiring of it had
    /// `COMISD` reporting nothing where the hardware reported `IE`.
    pub(crate) fn execute_ucomisd(&mut self, inst: &Instruction) -> Result<()> {
        let src1_reg = self.convert_register(inst.op_register(0))?;
        let src1_float = f64::from_bits(self.engine.cpu.try_read_xmm(src1_reg)? as u64);
        let src2_float = f64::from_bits(self.sse_source_64(inst, "UCOMISD")?);

        self.set_comparison_flags(src1_float, src2_float, false);
        Ok(())
    }
}
