use crate::HookManager;
use crate::engine::ExecutionContext;
use crate::error::{EmulatorError, Result};
use crate::memory::MemoryTrait;
use iced_x86::{Instruction, OpKind};

/// A 128-bit mask covering one 128-bit half of an EVEX destination, built
/// from two consecutive one-bit-per-lane opmask flags starting at bit
/// `lane_offset`: each flag becomes a whole 64-bit lane of all-1s (pass this
/// lane through) or all-0s (mask it off), per the SDM's per-element EVEX
/// masking rule for a quadword-granular instruction like VPXORQ.
fn qword_lane_mask_128(k: u64, lane_offset: u32) -> u128 {
    let mut mask: u128 = 0;
    for i in 0..2u32 {
        if (k >> (lane_offset + i)) & 1 != 0 {
            mask |= 0xFFFF_FFFF_FFFF_FFFFu128 << (i * 64);
        }
    }
    mask
}

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    /// The whole of the legacy SSE bitwise family: `op` applied to all 128 bits
    /// of `DEST` and `SRC`, the result written back to `DEST`.
    ///
    /// There is nothing floating-point about these instructions except the
    /// registers they live in — no lanes, no rounding, no NaN rule, and so no
    /// difference at all between the `ps` and `pd` mnemonics beyond the
    /// float-domain tag real hardware uses to avoid a forwarding penalty, which
    /// remu64 does not model. That is why eight instructions share one function
    /// instead of eight copies of the same twenty lines; `what` is only there so
    /// a rejected operand names the mnemonic the program actually contained.
    ///
    /// A non-XMM register operand is rejected by the `try_*` accessors, which is
    /// where that check belongs: the register comes from decoded input, so it
    /// has to produce an error and never a panic.
    fn sse_bitwise(
        &mut self,
        inst: &Instruction,
        what: &str,
        op: impl Fn(u128, u128) -> u128,
    ) -> Result<()> {
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, what)?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        self.engine
            .cpu
            .try_write_xmm_legacy(dst_reg, op(dst_value, src_value))
    }

    pub(crate) fn execute_xorps(&mut self, inst: &Instruction) -> Result<()> {
        // XORPS: Bitwise XOR of Packed Single-Precision Floating-Point Values
        self.sse_bitwise(inst, "XORPS", |dst, src| dst ^ src)
    }

    pub(crate) fn execute_xorpd(&mut self, inst: &Instruction) -> Result<()> {
        // XORPD: Bitwise XOR of Packed Double-Precision Floating-Point Values
        self.sse_bitwise(inst, "XORPD", |dst, src| dst ^ src)
    }

    pub(crate) fn execute_andps(&mut self, inst: &Instruction) -> Result<()> {
        // ANDPS: Bitwise AND of Packed Single-Precision Floating-Point Values
        self.sse_bitwise(inst, "ANDPS", |dst, src| dst & src)
    }

    pub(crate) fn execute_andpd(&mut self, inst: &Instruction) -> Result<()> {
        // ANDPD: Bitwise AND of Packed Double-Precision Floating-Point Values
        self.sse_bitwise(inst, "ANDPD", |dst, src| dst & src)
    }

    /// `ANDNPS xmm1, xmm2/m128` — **`(NOT DEST) AND SRC`**, in that order.
    ///
    /// The SDM's pseudocode is `DEST[127:0] := (NOT(DEST[127:0])) AND
    /// SRC[127:0]`: it is the *destination* that is inverted, not the source.
    /// Written the other way round the instruction still computes something
    /// entirely plausible — an AND of two masks — and still passes any
    /// hand-written test whose author made the same mistake, which is exactly
    /// why this pair is gated against the hardware rather than against a table
    /// of expectations produced by the same reading.
    ///
    /// The asymmetry is what the instruction is *for*: `andnps` is how a
    /// compiler clears the bits a mask selects, so an implementation with the
    /// operands the wrong way round keeps precisely the bits it was asked to
    /// drop.
    pub(crate) fn execute_andnps(&mut self, inst: &Instruction) -> Result<()> {
        self.sse_bitwise(inst, "ANDNPS", |dst, src| !dst & src)
    }

    /// `ANDNPD xmm1, xmm2/m128` — the same operation over the same 128 bits; see
    /// [`execute_andnps`](Self::execute_andnps) for the operand order, which is
    /// the one thing about this family worth stating twice.
    pub(crate) fn execute_andnpd(&mut self, inst: &Instruction) -> Result<()> {
        self.sse_bitwise(inst, "ANDNPD", |dst, src| !dst & src)
    }

    pub(crate) fn execute_orps(&mut self, inst: &Instruction) -> Result<()> {
        // ORPS: Bitwise OR of Packed Single-Precision Floating-Point Values
        self.sse_bitwise(inst, "ORPS", |dst, src| dst | src)
    }

    pub(crate) fn execute_orpd(&mut self, inst: &Instruction) -> Result<()> {
        // ORPD: Bitwise OR of Packed Double-Precision Floating-Point Values
        self.sse_bitwise(inst, "ORPD", |dst, src| dst | src)
    }

    pub(crate) fn execute_vandps(&mut self, inst: &Instruction) -> Result<()> {
        // VANDPS - Bitwise AND of Packed Single-Precision Floating-Point Values
        // VEX.256: VANDPS ymm1, ymm2, ymm3/m256
        // VEX.128: VANDPS xmm1, xmm2, xmm3/m128

        let is_256bit = inst.op_register(0).is_ymm();

        if inst.op_count() != 3 {
            return Err(EmulatorError::UnsupportedInstruction(
                "VANDPS requires exactly 3 operands".to_string(),
            ));
        }

        if is_256bit {
            // 256-bit YMM operation
            let src1_reg = self.convert_register(inst.op_register(1))?;
            let src1_data = self.engine.cpu.try_read_ymm(src1_reg)?;

            let src2_data = match inst.op_kind(2) {
                OpKind::Register => {
                    let src2_reg = self.convert_register(inst.op_register(2))?;
                    self.engine.cpu.try_read_ymm(src2_reg)?
                }
                OpKind::Memory => self.read_ymm_memory(inst, 2)?,
                _ => {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "Unsupported VANDPS source operand type: {:?}",
                        inst.op_kind(2)
                    )));
                }
            };

            // Perform bitwise AND on both 128-bit halves
            let result = [src1_data[0] & src2_data[0], src1_data[1] & src2_data[1]];

            let dst_reg = self.convert_register(inst.op_register(0))?;
            self.engine.cpu.try_write_ymm(dst_reg, result)?;
        } else {
            // 128-bit XMM operation
            let src1_reg = self.convert_register(inst.op_register(1))?;
            let src1_data = self.engine.cpu.try_read_xmm(src1_reg)?;

            let src2_data = match inst.op_kind(2) {
                OpKind::Register => {
                    let src2_reg = self.convert_register(inst.op_register(2))?;
                    self.engine.cpu.try_read_xmm(src2_reg)?
                }
                OpKind::Memory => {
                    let addr = self.calculate_memory_address(inst, 2)?;
                    self.read_memory_128(addr)?
                }
                _ => {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "Unsupported VANDPS source operand type: {:?}",
                        inst.op_kind(2)
                    )));
                }
            };

            // Perform bitwise AND
            let result = src1_data & src2_data;

            let dst_reg = self.convert_register(inst.op_register(0))?;
            self.engine.cpu.try_write_xmm(dst_reg, result)?;
        }

        Ok(())
    }

    pub(crate) fn execute_vandpd(&mut self, inst: &Instruction) -> Result<()> {
        // VANDPD - Bitwise AND of Packed Double-Precision Floating-Point Values
        // VEX.256: VANDPD ymm1, ymm2, ymm3/m256
        // VEX.128: VANDPD xmm1, xmm2, xmm3/m128

        let is_256bit = inst.op_register(0).is_ymm();

        if inst.op_count() != 3 {
            return Err(EmulatorError::UnsupportedInstruction(
                "VANDPD requires exactly 3 operands".to_string(),
            ));
        }

        if is_256bit {
            // 256-bit YMM operation
            let src1_reg = self.convert_register(inst.op_register(1))?;
            let src1_data = self.engine.cpu.try_read_ymm(src1_reg)?;

            let src2_data = match inst.op_kind(2) {
                OpKind::Register => {
                    let src2_reg = self.convert_register(inst.op_register(2))?;
                    self.engine.cpu.try_read_ymm(src2_reg)?
                }
                OpKind::Memory => self.read_ymm_memory(inst, 2)?,
                _ => {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "Unsupported VANDPD source operand type: {:?}",
                        inst.op_kind(2)
                    )));
                }
            };

            // Perform bitwise AND on both 128-bit halves
            let result = [src1_data[0] & src2_data[0], src1_data[1] & src2_data[1]];

            let dst_reg = self.convert_register(inst.op_register(0))?;
            self.engine.cpu.try_write_ymm(dst_reg, result)?;
        } else {
            // 128-bit XMM operation
            let src1_reg = self.convert_register(inst.op_register(1))?;
            let src1_data = self.engine.cpu.try_read_xmm(src1_reg)?;

            let src2_data = match inst.op_kind(2) {
                OpKind::Register => {
                    let src2_reg = self.convert_register(inst.op_register(2))?;
                    self.engine.cpu.try_read_xmm(src2_reg)?
                }
                OpKind::Memory => {
                    let addr = self.calculate_memory_address(inst, 2)?;
                    self.read_memory_128(addr)?
                }
                _ => {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "Unsupported VANDPD source operand type: {:?}",
                        inst.op_kind(2)
                    )));
                }
            };

            // Perform bitwise AND
            let result = src1_data & src2_data;

            let dst_reg = self.convert_register(inst.op_register(0))?;
            self.engine.cpu.try_write_xmm(dst_reg, result)?;
        }

        Ok(())
    }

    /// `VANDNPS xmm1, xmm2, xmm3/m128` and its 256-bit form — **`(NOT SRC1)
    /// AND SRC2`**, in that order, exactly as legacy
    /// [`execute_andnps`](Self::execute_andnps).
    ///
    /// The operand order is the whole risk of this instruction, and it is the
    /// reason the oracle case is drawn on asymmetric operands: `!a & b` and
    /// `a & !b` are both a perfectly plausible AND of two masks, they agree
    /// exactly when the two operands are equal, and an implementation with them
    /// swapped keeps precisely the bits the program asked to drop. This project
    /// has already been bitten once by an `ANDNPD` whose order was right but
    /// unproven.
    ///
    /// What changes from the legacy pair is not the math but which register the
    /// inversion lands on and what happens to the bits nobody wrote. These are
    /// non-destructive three-operand forms, so the inverted operand is the
    /// *first source* rather than the destination; and the write goes through
    /// [`execute_vex_binop`](Self::execute_vex_binop) — `try_write_ymm` at 256
    /// bits, and at 128 a `try_write_xmm` that zeroes YMM bits 255:128 which
    /// `ANDNPS` preserves.
    ///
    /// Nothing here is floating-point beyond the register file: the `ps` and
    /// `pd` forms differ only in the float-domain tag real hardware uses to
    /// avoid a forwarding penalty, which is the same argument `sse_bitwise`
    /// makes for the eight legacy forms it serves.
    ///
    /// Unmasked `EVEX.128`/`EVEX.256` arrive here too, deliberately: P1.6's
    /// policy, since their only architectural difference is zeroing 511:128
    /// rather than 255:128 and remu64 has no ZMM register file to hold those
    /// bits. The masked, broadcast and ZMM forms never reach dispatch —
    /// `engine/evex.rs` refuses them first.
    pub(crate) fn execute_vandnps(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VANDNPS", |src1, src2| !src1 & src2)
    }

    /// `VANDNPD` — [`execute_vandnps`](Self::execute_vandnps)'s
    /// double-precision twin, and the same `(NOT SRC1) AND SRC2` over the same
    /// 128 or 256 bits.
    pub(crate) fn execute_vandnpd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VANDNPD", |src1, src2| !src1 & src2)
    }

    pub(crate) fn execute_vorps(&mut self, inst: &Instruction) -> Result<()> {
        // VORPS - Bitwise OR of Packed Single-Precision Floating-Point Values
        // VEX.256: VORPS ymm1, ymm2, ymm3/m256
        // VEX.128: VORPS xmm1, xmm2, xmm3/m128

        let is_256bit = inst.op_register(0).is_ymm();

        if inst.op_count() != 3 {
            return Err(EmulatorError::UnsupportedInstruction(
                "VORPS requires exactly 3 operands".to_string(),
            ));
        }

        if is_256bit {
            // 256-bit YMM operation
            let src1_reg = self.convert_register(inst.op_register(1))?;
            let src1_data = self.engine.cpu.try_read_ymm(src1_reg)?;

            let src2_data = match inst.op_kind(2) {
                OpKind::Register => {
                    let src2_reg = self.convert_register(inst.op_register(2))?;
                    self.engine.cpu.try_read_ymm(src2_reg)?
                }
                OpKind::Memory => self.read_ymm_memory(inst, 2)?,
                _ => {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "Unsupported VORPS source operand type: {:?}",
                        inst.op_kind(2)
                    )));
                }
            };

            // Perform bitwise OR on both 128-bit halves
            let result = [src1_data[0] | src2_data[0], src1_data[1] | src2_data[1]];

            let dst_reg = self.convert_register(inst.op_register(0))?;
            self.engine.cpu.try_write_ymm(dst_reg, result)?;
        } else {
            // 128-bit XMM operation
            let src1_reg = self.convert_register(inst.op_register(1))?;
            let src1_data = self.engine.cpu.try_read_xmm(src1_reg)?;

            let src2_data = match inst.op_kind(2) {
                OpKind::Register => {
                    let src2_reg = self.convert_register(inst.op_register(2))?;
                    self.engine.cpu.try_read_xmm(src2_reg)?
                }
                OpKind::Memory => {
                    let addr = self.calculate_memory_address(inst, 2)?;
                    self.read_memory_128(addr)?
                }
                _ => {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "Unsupported VORPS source operand type: {:?}",
                        inst.op_kind(2)
                    )));
                }
            };

            // Perform bitwise OR
            let result = src1_data | src2_data;

            let dst_reg = self.convert_register(inst.op_register(0))?;
            self.engine.cpu.try_write_xmm(dst_reg, result)?;
        }

        Ok(())
    }

    pub(crate) fn execute_vorpd(&mut self, inst: &Instruction) -> Result<()> {
        // VORPD - Bitwise OR of Packed Double-Precision Floating-Point Values
        // VEX.256: VORPD ymm1, ymm2, ymm3/m256
        // VEX.128: VORPD xmm1, xmm2, xmm3/m128

        let is_256bit = inst.op_register(0).is_ymm();

        if inst.op_count() != 3 {
            return Err(EmulatorError::UnsupportedInstruction(
                "VORPD requires exactly 3 operands".to_string(),
            ));
        }

        if is_256bit {
            // 256-bit YMM operation
            let src1_reg = self.convert_register(inst.op_register(1))?;
            let src1_data = self.engine.cpu.try_read_ymm(src1_reg)?;

            let src2_data = match inst.op_kind(2) {
                OpKind::Register => {
                    let src2_reg = self.convert_register(inst.op_register(2))?;
                    self.engine.cpu.try_read_ymm(src2_reg)?
                }
                OpKind::Memory => self.read_ymm_memory(inst, 2)?,
                _ => {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "Unsupported VORPD source operand type: {:?}",
                        inst.op_kind(2)
                    )));
                }
            };

            // Perform bitwise OR on both 128-bit halves
            let result = [src1_data[0] | src2_data[0], src1_data[1] | src2_data[1]];

            let dst_reg = self.convert_register(inst.op_register(0))?;
            self.engine.cpu.try_write_ymm(dst_reg, result)?;
        } else {
            // 128-bit XMM operation
            let src1_reg = self.convert_register(inst.op_register(1))?;
            let src1_data = self.engine.cpu.try_read_xmm(src1_reg)?;

            let src2_data = match inst.op_kind(2) {
                OpKind::Register => {
                    let src2_reg = self.convert_register(inst.op_register(2))?;
                    self.engine.cpu.try_read_xmm(src2_reg)?
                }
                OpKind::Memory => {
                    let addr = self.calculate_memory_address(inst, 2)?;
                    self.read_memory_128(addr)?
                }
                _ => {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "Unsupported VORPD source operand type: {:?}",
                        inst.op_kind(2)
                    )));
                }
            };

            // Perform bitwise OR
            let result = src1_data | src2_data;

            let dst_reg = self.convert_register(inst.op_register(0))?;
            self.engine.cpu.try_write_xmm(dst_reg, result)?;
        }

        Ok(())
    }

    pub(crate) fn execute_vxorps(&mut self, inst: &Instruction) -> Result<()> {
        // VXORPS - Bitwise XOR of Packed Single-Precision Floating-Point Values
        // VEX.256: VXORPS ymm1, ymm2, ymm3/m256
        // VEX.128: VXORPS xmm1, xmm2, xmm3/m128

        let is_256bit = inst.op_register(0).is_ymm();

        if inst.op_count() != 3 {
            return Err(EmulatorError::UnsupportedInstruction(
                "VXORPS requires exactly 3 operands".to_string(),
            ));
        }

        if is_256bit {
            // 256-bit YMM operation
            let src1_reg = self.convert_register(inst.op_register(1))?;
            let src1_data = self.engine.cpu.try_read_ymm(src1_reg)?;

            let src2_data = match inst.op_kind(2) {
                OpKind::Register => {
                    let src2_reg = self.convert_register(inst.op_register(2))?;
                    self.engine.cpu.try_read_ymm(src2_reg)?
                }
                OpKind::Memory => self.read_ymm_memory(inst, 2)?,
                _ => {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "Unsupported VXORPS source operand type: {:?}",
                        inst.op_kind(2)
                    )));
                }
            };

            // Perform bitwise XOR on both 128-bit halves
            let result = [src1_data[0] ^ src2_data[0], src1_data[1] ^ src2_data[1]];

            let dst_reg = self.convert_register(inst.op_register(0))?;
            self.engine.cpu.try_write_ymm(dst_reg, result)?;
        } else {
            // 128-bit XMM operation
            let src1_reg = self.convert_register(inst.op_register(1))?;
            let src1_data = self.engine.cpu.try_read_xmm(src1_reg)?;

            let src2_data = match inst.op_kind(2) {
                OpKind::Register => {
                    let src2_reg = self.convert_register(inst.op_register(2))?;
                    self.engine.cpu.try_read_xmm(src2_reg)?
                }
                OpKind::Memory => {
                    let addr = self.calculate_memory_address(inst, 2)?;
                    self.read_memory_128(addr)?
                }
                _ => {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "Unsupported VXORPS source operand type: {:?}",
                        inst.op_kind(2)
                    )));
                }
            };

            // Perform bitwise XOR
            let result = src1_data ^ src2_data;

            let dst_reg = self.convert_register(inst.op_register(0))?;
            self.engine.cpu.try_write_xmm(dst_reg, result)?;
        }

        Ok(())
    }

    pub(crate) fn execute_vxorpd(&mut self, inst: &Instruction) -> Result<()> {
        // VXORPD - Bitwise XOR of Packed Double-Precision Floating-Point Values
        // VEX.256: VXORPD ymm1, ymm2, ymm3/m256
        // VEX.128: VXORPD xmm1, xmm2, xmm3/m128

        let is_256bit = inst.op_register(0).is_ymm();

        if inst.op_count() != 3 {
            return Err(EmulatorError::UnsupportedInstruction(
                "VXORPD requires exactly 3 operands".to_string(),
            ));
        }

        if is_256bit {
            // 256-bit YMM operation
            let src1_reg = self.convert_register(inst.op_register(1))?;
            let src1_data = self.engine.cpu.try_read_ymm(src1_reg)?;

            let src2_data = match inst.op_kind(2) {
                OpKind::Register => {
                    let src2_reg = self.convert_register(inst.op_register(2))?;
                    self.engine.cpu.try_read_ymm(src2_reg)?
                }
                OpKind::Memory => self.read_ymm_memory(inst, 2)?,
                _ => {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "Unsupported VXORPD source operand type: {:?}",
                        inst.op_kind(2)
                    )));
                }
            };

            // Perform bitwise XOR on both 128-bit halves
            let result = [src1_data[0] ^ src2_data[0], src1_data[1] ^ src2_data[1]];

            let dst_reg = self.convert_register(inst.op_register(0))?;
            self.engine.cpu.try_write_ymm(dst_reg, result)?;
        } else {
            // 128-bit XMM operation
            let src1_reg = self.convert_register(inst.op_register(1))?;
            let src1_data = self.engine.cpu.try_read_xmm(src1_reg)?;

            let src2_data = match inst.op_kind(2) {
                OpKind::Register => {
                    let src2_reg = self.convert_register(inst.op_register(2))?;
                    self.engine.cpu.try_read_xmm(src2_reg)?
                }
                OpKind::Memory => {
                    let addr = self.calculate_memory_address(inst, 2)?;
                    self.read_memory_128(addr)?
                }
                _ => {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "Unsupported VXORPD source operand type: {:?}",
                        inst.op_kind(2)
                    )));
                }
            };

            // Perform bitwise XOR
            let result = src1_data ^ src2_data;

            let dst_reg = self.convert_register(inst.op_register(0))?;
            self.engine.cpu.try_write_xmm(dst_reg, result)?;
        }

        Ok(())
    }

    pub(crate) fn execute_vpxor(&mut self, inst: &Instruction) -> Result<()> {
        // VPXOR - Packed Logical XOR (Integer)
        // VEX.256: VPXOR ymm1, ymm2, ymm3/m256
        // VEX.128: VPXOR xmm1, xmm2, xmm3/m128

        let is_256bit = inst.op_register(0).is_ymm();

        if inst.op_count() != 3 {
            return Err(EmulatorError::UnsupportedInstruction(
                "VPXOR requires exactly 3 operands".to_string(),
            ));
        }

        if is_256bit {
            // 256-bit YMM operation
            let src1_reg = self.convert_register(inst.op_register(1))?;
            let src1_data = self.engine.cpu.try_read_ymm(src1_reg)?;

            let src2_data = match inst.op_kind(2) {
                OpKind::Register => {
                    let src2_reg = self.convert_register(inst.op_register(2))?;
                    self.engine.cpu.try_read_ymm(src2_reg)?
                }
                OpKind::Memory => self.read_ymm_memory(inst, 2)?,
                _ => {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "Unsupported VPXOR source operand type: {:?}",
                        inst.op_kind(2)
                    )));
                }
            };

            // Perform bitwise XOR on both 128-bit halves
            let result = [src1_data[0] ^ src2_data[0], src1_data[1] ^ src2_data[1]];

            let dst_reg = self.convert_register(inst.op_register(0))?;
            self.engine.cpu.try_write_ymm(dst_reg, result)?;
        } else {
            // 128-bit XMM operation
            let src1_reg = self.convert_register(inst.op_register(1))?;
            let src1_data = self.engine.cpu.try_read_xmm(src1_reg)?;

            let src2_data = match inst.op_kind(2) {
                OpKind::Register => {
                    let src2_reg = self.convert_register(inst.op_register(2))?;
                    self.engine.cpu.try_read_xmm(src2_reg)?
                }
                OpKind::Memory => {
                    let addr = self.calculate_memory_address(inst, 2)?;
                    self.read_memory_128(addr)?
                }
                _ => {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "Unsupported VPXOR source operand type: {:?}",
                        inst.op_kind(2)
                    )));
                }
            };

            // Perform bitwise XOR
            let result = src1_data ^ src2_data;

            let dst_reg = self.convert_register(inst.op_register(0))?;
            self.engine.cpu.try_write_xmm(dst_reg, result)?;
        }

        Ok(())
    }

    pub(crate) fn execute_vpxorq(&mut self, inst: &Instruction) -> Result<()> {
        // VPXORQ - Packed Logical XOR of Quadwords
        // EVEX.256: VPXORQ ymm1 {k1}{z}, ymm2, ymm3/m256/m64bcst
        // EVEX.128: VPXORQ xmm1 {k1}{z}, xmm2, xmm3/m128/m64bcst
        //
        // Unlike VEX-encoded VPXOR, VPXORQ's EVEX encoding can carry an
        // opmask (k1-k7) selecting per-64-bit-lane merge- or zero-masking,
        // and — for a memory source — an embedded broadcast that replicates
        // one 64-bit element across every lane. Delegating to `execute_vpxor`
        // silently dropped both. (EVEX.512/ZMM is not handled: this engine
        // has no ZMM register file at all, so `convert_register` already
        // errors out on that operand before this function's own logic would
        // matter.)
        if inst.op_count() != 3 {
            return Err(EmulatorError::UnsupportedInstruction(
                "VPXORQ requires exactly 3 operands".to_string(),
            ));
        }

        let is_256bit = inst.op_register(0).is_ymm();
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src1_reg = self.convert_register(inst.op_register(1))?;

        // The opmask, or all-lanes-pass-through if the instruction encodes
        // none (EVEX opmask field 0 — iced represents that as
        // `has_op_mask() == false`, which is exactly the SDM's "no masking"
        // case, not a real K0 read).
        let k: u64 = if inst.has_op_mask() {
            let k_reg = self.convert_register(inst.op_mask())?;
            // Guest-derived register: use the fallible lane so a wrong class
            // returns an error instead of panicking, per the accessor policy.
            self.engine.cpu.try_read_reg(k_reg)?
        } else {
            u64::MAX
        };
        let zeroing = inst.zeroing_masking();

        if is_256bit {
            let old_dst = self.engine.cpu.try_read_ymm(dst_reg)?;
            let src1 = self.engine.cpu.try_read_ymm(src1_reg)?;

            let src2 = match inst.op_kind(2) {
                OpKind::Register => {
                    let reg = self.convert_register(inst.op_register(2))?;
                    self.engine.cpu.try_read_ymm(reg)?
                }
                OpKind::Memory if inst.is_broadcast() => {
                    let addr = self.calculate_memory_address(inst, 2)?;
                    let elem = self.read_memory_64(addr)? as u128;
                    let broadcast = elem | (elem << 64);
                    [broadcast, broadcast]
                }
                OpKind::Memory => self.read_ymm_memory(inst, 2)?,
                kind => {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "Unsupported VPXORQ source operand type: {:?}",
                        kind
                    )));
                }
            };

            let xor = [src1[0] ^ src2[0], src1[1] ^ src2[1]];
            let mask_lo = qword_lane_mask_128(k, 0);
            let mask_hi = qword_lane_mask_128(k, 2);
            let fill_lo = if zeroing { 0 } else { old_dst[0] };
            let fill_hi = if zeroing { 0 } else { old_dst[1] };
            let result = [
                (xor[0] & mask_lo) | (fill_lo & !mask_lo),
                (xor[1] & mask_hi) | (fill_hi & !mask_hi),
            ];

            self.engine.cpu.try_write_ymm(dst_reg, result)?;
        } else {
            let old_dst = self.engine.cpu.try_read_xmm(dst_reg)?;
            let src1 = self.engine.cpu.try_read_xmm(src1_reg)?;

            let src2 = match inst.op_kind(2) {
                OpKind::Register => {
                    let reg = self.convert_register(inst.op_register(2))?;
                    self.engine.cpu.try_read_xmm(reg)?
                }
                OpKind::Memory if inst.is_broadcast() => {
                    let addr = self.calculate_memory_address(inst, 2)?;
                    let elem = self.read_memory_64(addr)? as u128;
                    elem | (elem << 64)
                }
                OpKind::Memory => {
                    let addr = self.calculate_memory_address(inst, 2)?;
                    self.read_memory_128(addr)?
                }
                kind => {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "Unsupported VPXORQ source operand type: {:?}",
                        kind
                    )));
                }
            };

            let xor = src1 ^ src2;
            let mask = qword_lane_mask_128(k, 0);
            let fill = if zeroing { 0 } else { old_dst };
            let result = (xor & mask) | (fill & !mask);

            self.engine.cpu.try_write_xmm(dst_reg, result)?;
        }

        Ok(())
    }
}
