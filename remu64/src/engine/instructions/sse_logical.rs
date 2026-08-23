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
    pub(crate) fn execute_xorps(&mut self, inst: &Instruction) -> Result<()> {
        // XORPS: Bitwise XOR of Packed Single-Precision Floating-Point Values
        // Performs bitwise XOR between two 128-bit XMM registers

        match (inst.op_kind(0), inst.op_kind(1)) {
            (OpKind::Register, OpKind::Register) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let src_reg = self.convert_register(inst.op_register(1))?;

                // Check if both operands are XMM registers
                if !dst_reg.is_xmm() || !src_reg.is_xmm() {
                    return Err(EmulatorError::UnsupportedInstruction(
                        "XORPS requires XMM registers".to_string(),
                    ));
                }

                let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
                let src_value = self.engine.cpu.try_read_xmm(src_reg)?;

                // Perform bitwise XOR
                let result = dst_value ^ src_value;

                self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
                Ok(())
            }
            (OpKind::Register, OpKind::Memory) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;

                if !dst_reg.is_xmm() {
                    return Err(EmulatorError::UnsupportedInstruction(
                        "XORPS requires XMM register as destination".to_string(),
                    ));
                }

                let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
                let addr = self.calculate_memory_address(inst, 1)?;
                let src_value = self.read_memory_128(addr)?;

                // Perform bitwise XOR
                let result = dst_value ^ src_value;

                self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
                Ok(())
            }
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported XORPS operand types: {:?}, {:?}",
                inst.op_kind(0),
                inst.op_kind(1)
            ))),
        }
    }

    pub(crate) fn execute_andps(&mut self, inst: &Instruction) -> Result<()> {
        // ANDPS: Bitwise AND Packed Single-Precision Floating-Point Values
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
                    "Invalid ANDPS source".to_string(),
                ));
            }
        };

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let result = dst_value & src_value;
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_orps(&mut self, inst: &Instruction) -> Result<()> {
        // ORPS: Bitwise OR Packed Single-Precision Floating-Point Values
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
                    "Invalid ORPS source".to_string(),
                ));
            }
        };

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let result = dst_value | src_value;
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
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
