use crate::HookManager;
use crate::Register;
use crate::engine::ExecutionContext;
use crate::error::{EmulatorError, Result};
use crate::memory::MemoryTrait;
use iced_x86::{Instruction, OpKind};

/// Which way [`ExecutionContext::execute_byte_shift_dq`] moves the bytes.
#[derive(Clone, Copy)]
enum ByteShift {
    Left,
    Right,
}

/// Per-lane blend of `dst` and `src` at `lane_bits`-wide lanes (8, 16, 32, or
/// 64). For lane `i`, `select_src(i)` decides whether the result lane comes from
/// `src` (true) or `dst` (false). Both the immediate blends (bit `i` of the
/// imm8 mask) and the variable blends (the high bit of lane `i` of XMM0) reduce
/// to this once the boolean is computed, so the two families share one core and
/// differ only in how they produce the selector.
fn blend_lanes(dst: u128, src: u128, lane_bits: u32, select_src: impl Fn(u32) -> bool) -> u128 {
    let lane_mask = (1u128 << lane_bits) - 1;
    let lanes = 128 / lane_bits;
    let mut result = 0u128;
    for i in 0..lanes {
        let shift = i * lane_bits;
        let lane = if select_src(i) {
            (src >> shift) & lane_mask
        } else {
            (dst >> shift) & lane_mask
        };
        result |= lane << shift;
    }
    result
}

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    /// Read operand 1 as a 128-bit XMM-or-`m128` source — the shape shared by
    /// every blend below.
    fn read_blend_source(&mut self, inst: &Instruction, name: &str) -> Result<u128> {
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
                "Invalid {name} source"
            ))),
        }
    }

    /// `INSERTPS`/`VINSERTPS`: one dword out of the source into a chosen dword
    /// of the destination, then a zeroing pass.
    ///
    /// `imm8` fields: `count_s = imm8[7:6]`, `count_d = imm8[5:4]`,
    /// `zmask = imm8[3:0]`. **The zeroing applies after the insert**, so a
    /// `zmask` bit covering `count_d` wins and clears the dword just written —
    /// an implementation that zeroed first is right on every `imm8` whose two
    /// fields do not overlap.
    ///
    /// The VEX form is three operands plus the immediate and takes the *base*
    /// from source 1 rather than from the destination, then zeroes bits
    /// 255:128; the SSE form is two plus the immediate and modifies the
    /// destination in place.
    fn insertps(&mut self, inst: &Instruction, vex: bool) -> Result<()> {
        let imm8 = inst.immediate8();
        let count_s = u32::from((imm8 >> 6) & 0x3);
        let count_d = u32::from((imm8 >> 4) & 0x3);
        let zmask = imm8 & 0x0F;
        // The immediate is last, so the source is the operand before it and the
        // base is the one before that.
        let src_op = inst.op_count() - 2;

        // For a register source, take dword[count_s]; for an m32 source the
        // loaded value is the whole operand and count_s does not apply.
        let tmp = match inst.op_kind(src_op) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(src_op))?;
                let src = self.engine.cpu.try_read_xmm(src_reg)?;
                ((src >> (count_s * 32)) & 0xFFFF_FFFF) as u32
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, src_op)?;
                self.read_memory_32(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid INSERTPS source".to_string(),
                ));
            }
        };

        let dst_reg = self.convert_register(inst.op_register(0))?;
        let base_reg = if vex {
            self.convert_register(inst.op_register(1))?
        } else {
            dst_reg
        };
        let mut result = self.engine.cpu.try_read_xmm(base_reg)?;
        let d_shift = count_d * 32;
        result &= !(0xFFFF_FFFFu128 << d_shift);
        result |= u128::from(tmp) << d_shift;

        // Apply zmask after the insert.
        for i in 0..4 {
            if (zmask >> i) & 1 != 0 {
                result &= !(0xFFFF_FFFFu128 << (i * 32));
            }
        }

        if vex {
            self.engine.cpu.try_write_xmm(dst_reg, result)
        } else {
            self.engine.cpu.try_write_xmm_legacy(dst_reg, result)
        }
    }

    pub(crate) fn execute_insertps(&mut self, inst: &Instruction) -> Result<()> {
        self.insertps(inst, false)
    }

    pub(crate) fn execute_vinsertps(&mut self, inst: &Instruction) -> Result<()> {
        self.insertps(inst, true)
    }

    /// The immediate blends — `BLENDPS`, `BLENDPD`, `PBLENDW` and their VEX
    /// forms — over lanes of `lane_bits` bits.
    ///
    /// **At 256 bits the immediate is not repeated per 128-bit lane.** Each
    /// lane's selectors continue where the previous lane's left off:
    /// `VBLENDPS ymm` reads `imm8[3:0]` for the low lane and `imm8[7:4]` for the
    /// high one, `VBLENDPD ymm` reads `imm8[1:0]` and `imm8[3:2]`. An
    /// implementation that handed both halves the whole immediate is right on
    /// every value whose halves happen to agree — `0x00`, `0xFF`, `0x55` — which
    /// is why the oracle runs values whose halves differ.
    ///
    /// `execute_vex_binop_imm` passes the 128-bit lane index as its last
    /// argument, which is exactly the offset into the immediate.
    fn blend_immediate(
        &mut self,
        inst: &Instruction,
        what: &str,
        lane_bits: u32,
        vex: bool,
    ) -> Result<()> {
        let mask = inst.immediate8();
        let per_lane = 128 / lane_bits;
        if vex {
            return self.execute_vex_binop_imm(inst, what, move |src1, src2, imm, half| {
                blend_lanes(src1, src2, lane_bits, |i| {
                    (imm >> ((half * per_lane + i) % 8)) & 1 != 0
                })
            });
        }
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src = self.read_blend_source(inst, what)?;
        let dst = self.engine.cpu.try_read_xmm(dst_reg)?;
        let result = blend_lanes(dst, src, lane_bits, |i| (mask >> i) & 1 != 0);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)
    }

    pub(crate) fn execute_blendps(&mut self, inst: &Instruction) -> Result<()> {
        self.blend_immediate(inst, "BLENDPS", 32, false)
    }

    pub(crate) fn execute_vblendps(&mut self, inst: &Instruction) -> Result<()> {
        self.blend_immediate(inst, "VBLENDPS", 32, true)
    }

    pub(crate) fn execute_blendpd(&mut self, inst: &Instruction) -> Result<()> {
        self.blend_immediate(inst, "BLENDPD", 64, false)
    }

    pub(crate) fn execute_vblendpd(&mut self, inst: &Instruction) -> Result<()> {
        self.blend_immediate(inst, "VBLENDPD", 64, true)
    }

    pub(crate) fn execute_pblendw(&mut self, inst: &Instruction) -> Result<()> {
        self.blend_immediate(inst, "PBLENDW", 16, false)
    }

    /// The variable blends — `BLENDVPS`, `BLENDVPD`, `PBLENDVB` and the VEX
    /// `VBLENDVPS`/`VBLENDVPD` — over lanes of `lane_bits` bits.
    ///
    /// **The selector is the mask lane's sign bit, not whether the lane is
    /// non-zero.** A mask lane of `0x0000_0001` selects the destination and one
    /// of `0x8000_0000` selects the source, and an implementation that tested
    /// the whole lane against zero agrees with that on every mask built out of
    /// a compare — which is what compilers feed these — and disagrees on every
    /// other. It is the *high* bit and nothing else.
    ///
    /// Where the mask comes from is the difference between the encodings, and
    /// it is not a small one: the SSE forms read the implicit `XMM0`, which
    /// appears in no operand, while the VEX forms take an **explicit fourth
    /// register operand** through the VEX `is4` field. An implementation that
    /// reached for XMM0 under a VEX prefix would be right only when the mask
    /// register happened to be XMM0.
    fn blend_variable(
        &mut self,
        inst: &Instruction,
        what: &str,
        lane_bits: u32,
        vex: bool,
    ) -> Result<()> {
        let sign = |mask: u128, i: u32| (mask >> (i * lane_bits + lane_bits - 1)) & 1 != 0;

        if vex {
            if inst.op_count() != 4 {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "{what} requires exactly 4 operands"
                )));
            }
            let mask_reg = self.convert_register(inst.op_register(3))?;
            let dst_reg = self.convert_register(inst.op_register(0))?;
            let src1_reg = self.convert_register(inst.op_register(1))?;
            if inst.op_register(0).is_ymm() {
                let src1 = self.engine.cpu.try_read_ymm(src1_reg)?;
                let src2 = self.read_ymm_source(inst, 2, what)?;
                let mask = self.engine.cpu.try_read_ymm(mask_reg)?;
                let result = [
                    blend_lanes(src1[0], src2[0], lane_bits, |i| sign(mask[0], i)),
                    blend_lanes(src1[1], src2[1], lane_bits, |i| sign(mask[1], i)),
                ];
                return self.engine.cpu.try_write_ymm(dst_reg, result);
            }
            let src1 = self.engine.cpu.try_read_xmm(src1_reg)?;
            let src2 = self.read_xmm_source(inst, 2, what)?;
            let mask = self.engine.cpu.try_read_xmm(mask_reg)?;
            let result = blend_lanes(src1, src2, lane_bits, |i| sign(mask, i));
            return self.engine.cpu.try_write_xmm(dst_reg, result);
        }

        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src = self.read_blend_source(inst, what)?;
        let dst = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mask = self.engine.cpu.try_read_xmm(Register::XMM0)?;
        let result = blend_lanes(dst, src, lane_bits, |i| sign(mask, i));
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)
    }

    pub(crate) fn execute_blendvps(&mut self, inst: &Instruction) -> Result<()> {
        self.blend_variable(inst, "BLENDVPS", 32, false)
    }

    pub(crate) fn execute_vblendvps(&mut self, inst: &Instruction) -> Result<()> {
        self.blend_variable(inst, "VBLENDVPS", 32, true)
    }

    pub(crate) fn execute_blendvpd(&mut self, inst: &Instruction) -> Result<()> {
        self.blend_variable(inst, "BLENDVPD", 64, false)
    }

    pub(crate) fn execute_vblendvpd(&mut self, inst: &Instruction) -> Result<()> {
        self.blend_variable(inst, "VBLENDVPD", 64, true)
    }

    pub(crate) fn execute_pblendvb(&mut self, inst: &Instruction) -> Result<()> {
        self.blend_variable(inst, "PBLENDVB", 8, false)
    }

    /// The sign-bit mask family: one bit per lane of the source vector, taken
    /// from that lane's most significant bit and written to a general-purpose
    /// register.
    ///
    /// `PMOVMSKB` (byte lanes), `MOVMSKPS` (dword lanes) and `MOVMSKPD` (qword
    /// lanes) are one operation at three lane widths: for the two float forms
    /// the bit collected is the IEEE sign bit, which is the same
    /// most-significant bit, so nothing about them is floating-point beyond the
    /// name. The VEX forms add a second vector length rather than a second
    /// operation — `VMOVMSKPS r32, ymm` collects eight bits instead of four —
    /// so the lane count comes from the source register's width and the
    /// mnemonics are unchanged.
    ///
    /// **The destination is a GPR, and that is where this family goes wrong.**
    /// In 64-bit mode a write to a 32-bit register zero-extends into the full
    /// 64, and the mask is at most 16 bits wide, so every bit above the lane
    /// count has to come back zero rather than whatever the destination held
    /// before. Handing the decoded register to `try_write_reg` is what gets
    /// that right — it knows EAX from RAX — where merging the mask into the low
    /// half by hand would silently preserve the old upper half and pass any
    /// test that only looked at the mask.
    fn movmsk(&mut self, inst: &Instruction, lane_bits: u32, what: &str) -> Result<()> {
        if inst.op_count() != 2 {
            return Err(EmulatorError::UnsupportedInstruction(format!(
                "{what} requires exactly 2 operands"
            )));
        }
        if inst.op_kind(0) != OpKind::Register || inst.op_kind(1) != OpKind::Register {
            return Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported {what} operand types: {:?}, {:?}",
                inst.op_kind(0),
                inst.op_kind(1)
            )));
        }

        let dst_reg = self.convert_register(inst.op_register(0))?;
        let is_256 = inst.op_register(1).is_ymm();
        let src_reg = self.convert_register(inst.op_register(1))?;
        if !src_reg.is_xmm() && !is_256 {
            return Err(EmulatorError::UnsupportedInstruction(format!(
                "{what} requires a vector register as source"
            )));
        }

        let src = if is_256 {
            self.engine.cpu.try_read_ymm(src_reg)?
        } else {
            [self.engine.cpu.try_read_xmm(src_reg)?, 0]
        };

        let lanes = if is_256 { 256 } else { 128 } / lane_bits;
        let mut mask = 0u64;
        for lane in 0..lanes {
            let bit = lane * lane_bits + lane_bits - 1;
            let sign = ((src[(bit / 128) as usize] >> (bit % 128)) & 1) as u64;
            mask |= sign << lane;
        }

        self.engine.cpu.try_write_reg(dst_reg, mask)
    }

    pub(crate) fn execute_pmovmskb(&mut self, inst: &Instruction) -> Result<()> {
        // PMOVMSKB r32/r64, xmm: one bit per byte lane, sixteen in all.
        self.movmsk(inst, 8, "PMOVMSKB")
    }

    pub(crate) fn execute_movmskps(&mut self, inst: &Instruction) -> Result<()> {
        // MOVMSKPS/VMOVMSKPS r32/r64, xmm/ymm: the single-precision sign bits.
        self.movmsk(inst, 32, "MOVMSKPS")
    }

    pub(crate) fn execute_movmskpd(&mut self, inst: &Instruction) -> Result<()> {
        // MOVMSKPD/VMOVMSKPD r32/r64, xmm/ymm: the double-precision sign bits.
        self.movmsk(inst, 64, "MOVMSKPD")
    }

    pub(crate) fn execute_pavgb(&mut self, inst: &Instruction) -> Result<()> {
        // PAVGB: Packed Average Unsigned Bytes
        // Computes the average of unsigned bytes with rounding: (a + b + 1) >> 1

        match (inst.op_kind(0), inst.op_kind(1)) {
            (OpKind::Register, OpKind::Register) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let src_reg = self.convert_register(inst.op_register(1))?;

                if !dst_reg.is_xmm() || !src_reg.is_xmm() {
                    return Err(EmulatorError::UnsupportedInstruction(
                        "PAVGB requires XMM registers".to_string(),
                    ));
                }

                let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
                let src_value = self.engine.cpu.try_read_xmm(src_reg)?;
                let mut result = 0u128;

                // Process 16 bytes
                for i in 0..16 {
                    let shift = i * 8;
                    let dst_byte = ((dst_value >> shift) & 0xFF) as u16;
                    let src_byte = ((src_value >> shift) & 0xFF) as u16;
                    // Average with rounding: (a + b + 1) >> 1
                    let avg = ((dst_byte + src_byte + 1) >> 1) as u128;
                    result |= avg << shift;
                }

                self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
                Ok(())
            }
            (OpKind::Register, OpKind::Memory) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;

                if !dst_reg.is_xmm() {
                    return Err(EmulatorError::UnsupportedInstruction(
                        "PAVGB requires XMM register as destination".to_string(),
                    ));
                }

                let addr = self.calculate_memory_address(inst, 1)?;
                let src_value = self.read_memory_128(addr)?;
                let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
                let mut result = 0u128;

                // Process 16 bytes
                for i in 0..16 {
                    let shift = i * 8;
                    let dst_byte = ((dst_value >> shift) & 0xFF) as u16;
                    let src_byte = ((src_value >> shift) & 0xFF) as u16;
                    // Average with rounding: (a + b + 1) >> 1
                    let avg = ((dst_byte + src_byte + 1) >> 1) as u128;
                    result |= avg << shift;
                }

                self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
                Ok(())
            }
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported PAVGB operand types: {:?}, {:?}",
                inst.op_kind(0),
                inst.op_kind(1)
            ))),
        }
    }

    pub(crate) fn execute_pavgw(&mut self, inst: &Instruction) -> Result<()> {
        // PAVGW: Packed Average Unsigned Words
        // Computes the average of unsigned words with rounding: (a + b + 1) >> 1

        match (inst.op_kind(0), inst.op_kind(1)) {
            (OpKind::Register, OpKind::Register) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let src_reg = self.convert_register(inst.op_register(1))?;

                if !dst_reg.is_xmm() || !src_reg.is_xmm() {
                    return Err(EmulatorError::UnsupportedInstruction(
                        "PAVGW requires XMM registers".to_string(),
                    ));
                }

                let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
                let src_value = self.engine.cpu.try_read_xmm(src_reg)?;
                let mut result = 0u128;

                // Process 8 words
                for i in 0..8 {
                    let shift = i * 16;
                    let dst_word = ((dst_value >> shift) & 0xFFFF) as u32;
                    let src_word = ((src_value >> shift) & 0xFFFF) as u32;
                    // Average with rounding: (a + b + 1) >> 1
                    let avg = ((dst_word + src_word + 1) >> 1) as u128;
                    result |= avg << shift;
                }

                self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
                Ok(())
            }
            (OpKind::Register, OpKind::Memory) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;

                if !dst_reg.is_xmm() {
                    return Err(EmulatorError::UnsupportedInstruction(
                        "PAVGW requires XMM register as destination".to_string(),
                    ));
                }

                let addr = self.calculate_memory_address(inst, 1)?;
                let src_value = self.read_memory_128(addr)?;
                let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
                let mut result = 0u128;

                // Process 8 words
                for i in 0..8 {
                    let shift = i * 16;
                    let dst_word = ((dst_value >> shift) & 0xFFFF) as u32;
                    let src_word = ((src_value >> shift) & 0xFFFF) as u32;
                    // Average with rounding: (a + b + 1) >> 1
                    let avg = ((dst_word + src_word + 1) >> 1) as u128;
                    result |= avg << shift;
                }

                self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
                Ok(())
            }
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported PAVGW operand types: {:?}, {:?}",
                inst.op_kind(0),
                inst.op_kind(1)
            ))),
        }
    }

    pub(crate) fn execute_pmaxub(&mut self, inst: &Instruction) -> Result<()> {
        // PMAXUB: Packed Maximum Unsigned Bytes
        // Compares unsigned bytes and stores the maximum values

        match (inst.op_kind(0), inst.op_kind(1)) {
            (OpKind::Register, OpKind::Register) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let src_reg = self.convert_register(inst.op_register(1))?;

                if !dst_reg.is_xmm() || !src_reg.is_xmm() {
                    return Err(EmulatorError::UnsupportedInstruction(
                        "PMAXUB requires XMM registers".to_string(),
                    ));
                }

                let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
                let src_value = self.engine.cpu.try_read_xmm(src_reg)?;
                let mut result = 0u128;

                // Process 16 bytes
                for i in 0..16 {
                    let shift = i * 8;
                    let dst_byte = ((dst_value >> shift) & 0xFF) as u8;
                    let src_byte = ((src_value >> shift) & 0xFF) as u8;
                    let max = std::cmp::max(dst_byte, src_byte) as u128;
                    result |= max << shift;
                }

                self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
                Ok(())
            }
            (OpKind::Register, OpKind::Memory) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;

                if !dst_reg.is_xmm() {
                    return Err(EmulatorError::UnsupportedInstruction(
                        "PMAXUB requires XMM register as destination".to_string(),
                    ));
                }

                let addr = self.calculate_memory_address(inst, 1)?;
                let src_value = self.read_memory_128(addr)?;
                let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
                let mut result = 0u128;

                // Process 16 bytes
                for i in 0..16 {
                    let shift = i * 8;
                    let dst_byte = ((dst_value >> shift) & 0xFF) as u8;
                    let src_byte = ((src_value >> shift) & 0xFF) as u8;
                    let max = std::cmp::max(dst_byte, src_byte) as u128;
                    result |= max << shift;
                }

                self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
                Ok(())
            }
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported PMAXUB operand types: {:?}, {:?}",
                inst.op_kind(0),
                inst.op_kind(1)
            ))),
        }
    }

    pub(crate) fn execute_pmaxsw(&mut self, inst: &Instruction) -> Result<()> {
        // PMAXSW: Packed Maximum Signed Words
        // Compares signed words and stores the maximum values

        match (inst.op_kind(0), inst.op_kind(1)) {
            (OpKind::Register, OpKind::Register) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let src_reg = self.convert_register(inst.op_register(1))?;

                if !dst_reg.is_xmm() || !src_reg.is_xmm() {
                    return Err(EmulatorError::UnsupportedInstruction(
                        "PMAXSW requires XMM registers".to_string(),
                    ));
                }

                let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
                let src_value = self.engine.cpu.try_read_xmm(src_reg)?;
                let mut result = 0u128;

                // Process 8 words
                for i in 0..8 {
                    let shift = i * 16;
                    let dst_word = ((dst_value >> shift) & 0xFFFF) as i16;
                    let src_word = ((src_value >> shift) & 0xFFFF) as i16;
                    let max = std::cmp::max(dst_word, src_word) as u16 as u128;
                    result |= max << shift;
                }

                self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
                Ok(())
            }
            (OpKind::Register, OpKind::Memory) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;

                if !dst_reg.is_xmm() {
                    return Err(EmulatorError::UnsupportedInstruction(
                        "PMAXSW requires XMM register as destination".to_string(),
                    ));
                }

                let addr = self.calculate_memory_address(inst, 1)?;
                let src_value = self.read_memory_128(addr)?;
                let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
                let mut result = 0u128;

                // Process 8 words
                for i in 0..8 {
                    let shift = i * 16;
                    let dst_word = ((dst_value >> shift) & 0xFFFF) as i16;
                    let src_word = ((src_value >> shift) & 0xFFFF) as i16;
                    let max = std::cmp::max(dst_word, src_word) as u16 as u128;
                    result |= max << shift;
                }

                self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
                Ok(())
            }
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported PMAXSW operand types: {:?}, {:?}",
                inst.op_kind(0),
                inst.op_kind(1)
            ))),
        }
    }

    pub(crate) fn execute_pminub(&mut self, inst: &Instruction) -> Result<()> {
        // PMINUB: Packed Minimum Unsigned Bytes
        // Compares unsigned bytes and stores the minimum values

        match (inst.op_kind(0), inst.op_kind(1)) {
            (OpKind::Register, OpKind::Register) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let src_reg = self.convert_register(inst.op_register(1))?;

                if !dst_reg.is_xmm() || !src_reg.is_xmm() {
                    return Err(EmulatorError::UnsupportedInstruction(
                        "PMINUB requires XMM registers".to_string(),
                    ));
                }

                let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
                let src_value = self.engine.cpu.try_read_xmm(src_reg)?;
                let mut result = 0u128;

                // Process 16 bytes
                for i in 0..16 {
                    let shift = i * 8;
                    let dst_byte = ((dst_value >> shift) & 0xFF) as u8;
                    let src_byte = ((src_value >> shift) & 0xFF) as u8;
                    let min = std::cmp::min(dst_byte, src_byte) as u128;
                    result |= min << shift;
                }

                self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
                Ok(())
            }
            (OpKind::Register, OpKind::Memory) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;

                if !dst_reg.is_xmm() {
                    return Err(EmulatorError::UnsupportedInstruction(
                        "PMINUB requires XMM register as destination".to_string(),
                    ));
                }

                let addr = self.calculate_memory_address(inst, 1)?;
                let src_value = self.read_memory_128(addr)?;
                let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
                let mut result = 0u128;

                // Process 16 bytes
                for i in 0..16 {
                    let shift = i * 8;
                    let dst_byte = ((dst_value >> shift) & 0xFF) as u8;
                    let src_byte = ((src_value >> shift) & 0xFF) as u8;
                    let min = std::cmp::min(dst_byte, src_byte) as u128;
                    result |= min << shift;
                }

                self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
                Ok(())
            }
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported PMINUB operand types: {:?}, {:?}",
                inst.op_kind(0),
                inst.op_kind(1)
            ))),
        }
    }

    pub(crate) fn execute_pminsw(&mut self, inst: &Instruction) -> Result<()> {
        // PMINSW: Packed Minimum Signed Words
        // Compares signed words and stores the minimum values

        match (inst.op_kind(0), inst.op_kind(1)) {
            (OpKind::Register, OpKind::Register) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let src_reg = self.convert_register(inst.op_register(1))?;

                if !dst_reg.is_xmm() || !src_reg.is_xmm() {
                    return Err(EmulatorError::UnsupportedInstruction(
                        "PMINSW requires XMM registers".to_string(),
                    ));
                }

                let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
                let src_value = self.engine.cpu.try_read_xmm(src_reg)?;
                let mut result = 0u128;

                // Process 8 words
                for i in 0..8 {
                    let shift = i * 16;
                    let dst_word = ((dst_value >> shift) & 0xFFFF) as i16;
                    let src_word = ((src_value >> shift) & 0xFFFF) as i16;
                    let min = std::cmp::min(dst_word, src_word) as u16 as u128;
                    result |= min << shift;
                }

                self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
                Ok(())
            }
            (OpKind::Register, OpKind::Memory) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;

                if !dst_reg.is_xmm() {
                    return Err(EmulatorError::UnsupportedInstruction(
                        "PMINSW requires XMM register as destination".to_string(),
                    ));
                }

                let addr = self.calculate_memory_address(inst, 1)?;
                let src_value = self.read_memory_128(addr)?;
                let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
                let mut result = 0u128;

                // Process 8 words
                for i in 0..8 {
                    let shift = i * 16;
                    let dst_word = ((dst_value >> shift) & 0xFFFF) as i16;
                    let src_word = ((src_value >> shift) & 0xFFFF) as i16;
                    let min = std::cmp::min(dst_word, src_word) as u16 as u128;
                    result |= min << shift;
                }

                self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
                Ok(())
            }
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported PMINSW operand types: {:?}, {:?}",
                inst.op_kind(0),
                inst.op_kind(1)
            ))),
        }
    }

    pub(crate) fn execute_pminud(&mut self, inst: &Instruction) -> Result<()> {
        // PMINUD: Packed Minimum Unsigned Doublewords
        // Compares unsigned doublewords and stores the minimum values

        match (inst.op_kind(0), inst.op_kind(1)) {
            (OpKind::Register, OpKind::Register) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let src_reg = self.convert_register(inst.op_register(1))?;

                if !dst_reg.is_xmm() || !src_reg.is_xmm() {
                    return Err(EmulatorError::UnsupportedInstruction(
                        "PMINUD requires XMM registers".to_string(),
                    ));
                }

                let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
                let src_value = self.engine.cpu.try_read_xmm(src_reg)?;
                let mut result = 0u128;

                // Process 4 doublewords
                for i in 0..4 {
                    let shift = i * 32;
                    let dst_dword = ((dst_value >> shift) & 0xFFFFFFFF) as u32;
                    let src_dword = ((src_value >> shift) & 0xFFFFFFFF) as u32;
                    let min = std::cmp::min(dst_dword, src_dword) as u128;
                    result |= min << shift;
                }

                self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
                Ok(())
            }
            (OpKind::Register, OpKind::Memory) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;

                if !dst_reg.is_xmm() {
                    return Err(EmulatorError::UnsupportedInstruction(
                        "PMINUD requires XMM register as destination".to_string(),
                    ));
                }

                let addr = self.calculate_memory_address(inst, 1)?;
                let src_value = self.read_memory_128(addr)?;
                let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
                let mut result = 0u128;

                // Process 4 doublewords
                for i in 0..4 {
                    let shift = i * 32;
                    let dst_dword = ((dst_value >> shift) & 0xFFFFFFFF) as u32;
                    let src_dword = ((src_value >> shift) & 0xFFFFFFFF) as u32;
                    let min = std::cmp::min(dst_dword, src_dword) as u128;
                    result |= min << shift;
                }

                self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
                Ok(())
            }
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported PMINUD operand types: {:?}, {:?}",
                inst.op_kind(0),
                inst.op_kind(1)
            ))),
        }
    }

    pub(crate) fn execute_psadbw(&mut self, inst: &Instruction) -> Result<()> {
        // PSADBW: Packed Sum of Absolute Differences
        // Computes absolute differences between unsigned bytes, then sums them
        // Result is two 16-bit sums stored in bits [15:0] and [79:64] of destination

        match (inst.op_kind(0), inst.op_kind(1)) {
            (OpKind::Register, OpKind::Register) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let src_reg = self.convert_register(inst.op_register(1))?;

                if !dst_reg.is_xmm() || !src_reg.is_xmm() {
                    return Err(EmulatorError::UnsupportedInstruction(
                        "PSADBW requires XMM registers".to_string(),
                    ));
                }

                let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
                let src_value = self.engine.cpu.try_read_xmm(src_reg)?;

                // Compute sum of absolute differences for low 8 bytes
                let mut sum_low = 0u16;
                for i in 0..8 {
                    let shift = i * 8;
                    let dst_byte = ((dst_value >> shift) & 0xFF) as u8;
                    let src_byte = ((src_value >> shift) & 0xFF) as u8;
                    sum_low += dst_byte.abs_diff(src_byte) as u16;
                }

                // Compute sum of absolute differences for high 8 bytes
                let mut sum_high = 0u16;
                for i in 8..16 {
                    let shift = i * 8;
                    let dst_byte = ((dst_value >> shift) & 0xFF) as u8;
                    let src_byte = ((src_value >> shift) & 0xFF) as u8;
                    sum_high += dst_byte.abs_diff(src_byte) as u16;
                }

                // Store results: low sum in bits [15:0], high sum in bits [79:64]
                // All other bits are zeroed
                let result = (sum_low as u128) | ((sum_high as u128) << 64);

                self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
                Ok(())
            }
            (OpKind::Register, OpKind::Memory) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;

                if !dst_reg.is_xmm() {
                    return Err(EmulatorError::UnsupportedInstruction(
                        "PSADBW requires XMM register as destination".to_string(),
                    ));
                }

                let addr = self.calculate_memory_address(inst, 1)?;
                let src_value = self.read_memory_128(addr)?;
                let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

                // Compute sum of absolute differences for low 8 bytes
                let mut sum_low = 0u16;
                for i in 0..8 {
                    let shift = i * 8;
                    let dst_byte = ((dst_value >> shift) & 0xFF) as u8;
                    let src_byte = ((src_value >> shift) & 0xFF) as u8;
                    sum_low += dst_byte.abs_diff(src_byte) as u16;
                }

                // Compute sum of absolute differences for high 8 bytes
                let mut sum_high = 0u16;
                for i in 8..16 {
                    let shift = i * 8;
                    let dst_byte = ((dst_value >> shift) & 0xFF) as u8;
                    let src_byte = ((src_value >> shift) & 0xFF) as u8;
                    sum_high += dst_byte.abs_diff(src_byte) as u16;
                }

                // Store results: low sum in bits [15:0], high sum in bits [79:64]
                // All other bits are zeroed
                let result = (sum_low as u128) | ((sum_high as u128) << 64);

                self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
                Ok(())
            }
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported PSADBW operand types: {:?}, {:?}",
                inst.op_kind(0),
                inst.op_kind(1)
            ))),
        }
    }

    /// The shift count for a packed shift: the *whole* low quadword of the
    /// source operand, per the SDM's `COUNT ← COUNT_SOURCE[63:0]`.
    ///
    /// Keeping the count at full width is what makes an out-of-range count
    /// behave. The architecture zeroes the destination — or, for the arithmetic
    /// forms, fills each lane with its sign — as soon as the count exceeds the
    /// lane width, and a count is only recognisable as out of range if none of
    /// it has been masked away first.
    fn packed_shift_count(&mut self, inst: &Instruction, name: &str) -> Result<u64> {
        match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                Ok(self.engine.cpu.try_read_xmm(src_reg)? as u64)
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                Ok(self.read_memory_128(addr)? as u64)
            }
            OpKind::Immediate8 => Ok(inst.immediate8() as u64),
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Invalid {name} source"
            ))),
        }
    }

    pub(crate) fn execute_psllw(&mut self, inst: &Instruction) -> Result<()> {
        // PSLLW: Packed shift left logical words
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let shift_amount = self.packed_shift_count(inst, "PSLLW")?;

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mut result = 0u128;

        if shift_amount < 16 {
            // Shift each 16-bit word left
            for i in 0..8 {
                let word = ((dst_value >> (i * 16)) & 0xFFFF) as u16;
                let shifted = word << shift_amount;
                result |= (shifted as u128) << (i * 16);
            }
        }
        // If shift_amount >= 16, all bits are shifted out, result is 0

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_pslld(&mut self, inst: &Instruction) -> Result<()> {
        // PSLLD: Packed shift left logical doublewords
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let shift_amount = self.packed_shift_count(inst, "PSLLD")?;

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mut result = 0u128;

        if shift_amount < 32 {
            // Shift each 32-bit doubleword left
            for i in 0..4 {
                let dword = ((dst_value >> (i * 32)) & 0xFFFFFFFF) as u32;
                let shifted = dword << shift_amount;
                result |= (shifted as u128) << (i * 32);
            }
        }
        // If shift_amount >= 32, all bits are shifted out, result is 0

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_psllq(&mut self, inst: &Instruction) -> Result<()> {
        // PSLLQ: Packed shift left logical quadwords
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let shift_amount = self.packed_shift_count(inst, "PSLLQ")?;

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mut result = 0u128;

        if shift_amount < 64 {
            // Shift each 64-bit quadword left
            let low_qword = (dst_value & 0xFFFFFFFFFFFFFFFF) as u64;
            let high_qword = ((dst_value >> 64) & 0xFFFFFFFFFFFFFFFF) as u64;

            result |= ((low_qword << shift_amount) as u128) & 0xFFFFFFFFFFFFFFFF;
            result |= ((high_qword << shift_amount) as u128) << 64;
        }
        // If shift_amount >= 64, all bits are shifted out, result is 0

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_psrlw(&mut self, inst: &Instruction) -> Result<()> {
        // PSRLW: Packed shift right logical words
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let shift_amount = self.packed_shift_count(inst, "PSRLW")?;

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mut result = 0u128;

        if shift_amount < 16 {
            // Shift each 16-bit word right
            for i in 0..8 {
                let word = ((dst_value >> (i * 16)) & 0xFFFF) as u16;
                let shifted = word >> shift_amount;
                result |= (shifted as u128) << (i * 16);
            }
        }
        // If shift_amount >= 16, all bits are shifted out, result is 0

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_psrld(&mut self, inst: &Instruction) -> Result<()> {
        // PSRLD: Packed shift right logical doublewords
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let shift_amount = self.packed_shift_count(inst, "PSRLD")?;

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mut result = 0u128;

        if shift_amount < 32 {
            // Shift each 32-bit doubleword right
            for i in 0..4 {
                let dword = ((dst_value >> (i * 32)) & 0xFFFFFFFF) as u32;
                let shifted = dword >> shift_amount;
                result |= (shifted as u128) << (i * 32);
            }
        }
        // If shift_amount >= 32, all bits are shifted out, result is 0

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_psrlq(&mut self, inst: &Instruction) -> Result<()> {
        // PSRLQ: Packed shift right logical quadwords
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let shift_amount = self.packed_shift_count(inst, "PSRLQ")?;

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mut result = 0u128;

        if shift_amount < 64 {
            // Shift each 64-bit quadword right
            let low_qword = (dst_value & 0xFFFFFFFFFFFFFFFF) as u64;
            let high_qword = ((dst_value >> 64) & 0xFFFFFFFFFFFFFFFF) as u64;

            result |= (low_qword >> shift_amount) as u128;
            result |= ((high_qword >> shift_amount) as u128) << 64;
        }
        // If shift_amount >= 64, all bits are shifted out, result is 0

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_psraw(&mut self, inst: &Instruction) -> Result<()> {
        // PSRAW: Packed shift right arithmetic words
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let shift_amount = self.packed_shift_count(inst, "PSRAW")?;

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mut result = 0u128;

        // Arithmetic shift preserves sign bit
        let shift = if shift_amount > 15 { 15 } else { shift_amount };

        for i in 0..8 {
            let word = ((dst_value >> (i * 16)) & 0xFFFF) as u16 as i16;
            let shifted = (word >> shift) as u16;
            result |= (shifted as u128) << (i * 16);
        }

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_psrad(&mut self, inst: &Instruction) -> Result<()> {
        // PSRAD: Packed shift right arithmetic doublewords
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let shift_amount = self.packed_shift_count(inst, "PSRAD")?;

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mut result = 0u128;

        // Arithmetic shift preserves sign bit
        let shift = if shift_amount > 31 { 31 } else { shift_amount };

        for i in 0..4 {
            let dword = ((dst_value >> (i * 32)) & 0xFFFFFFFF) as u32 as i32;
            let shifted = (dword >> shift) as u32;
            result |= (shifted as u128) << (i * 32);
        }

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    /// The legacy byte-granular shift of the whole 128-bit register,
    /// `PSRLDQ`/`PSLLDQ`. One body told which way it goes, because the two are
    /// each other's mirror image down to the operand checks, and a second copy
    /// of those checks would only be a second place for them to be wrong.
    ///
    /// Two things here are the architecture rather than an implementation
    /// choice, and both are what the oracle's `16`/`15` pair of cases pins:
    ///
    /// * the count is **saturated, not masked** — an imm8 of 16..=255 produces
    ///   zero, where a `<<` by `count * 8` on a `u128` would panic in debug and
    ///   wrap to a nonsense result in release; and
    /// * the write **preserves** YMM bits 255:128, because these are legacy SSE
    ///   encodings. Their VEX siblings `VPSLLDQ`/`VPSRLDQ` zero that half and
    ///   are a different handler; see `execute_vpslldq` in `avx2_integer.rs`.
    fn execute_byte_shift_dq(
        &mut self,
        inst: &Instruction,
        name: &str,
        direction: ByteShift,
    ) -> Result<()> {
        if inst.op_count() != 2 {
            return Err(EmulatorError::UnsupportedInstruction(format!(
                "{name} requires exactly 2 operands"
            )));
        }

        let dst_reg = self.convert_register(inst.op_register(0))?;

        if !dst_reg.is_xmm() {
            return Err(EmulatorError::UnsupportedInstruction(format!(
                "{name} requires XMM register as destination"
            )));
        }

        let shift_bytes = match inst.op_kind(1) {
            OpKind::Immediate8 => inst.immediate8(),
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "{name} requires immediate byte operand"
                )));
            }
        };

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let result = if shift_bytes >= 16 {
            // Shifting the register out entirely: the whole result is zero.
            0u128
        } else {
            let bits = shift_bytes as u32 * 8;
            match direction {
                ByteShift::Right => dst_value >> bits,
                ByteShift::Left => dst_value << bits,
            }
        };

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    /// `PSRLDQ xmm1, imm8` — shift the register right by whole bytes, zero
    /// filling. See [`execute_byte_shift_dq`](Self::execute_byte_shift_dq).
    pub(crate) fn execute_psrldq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_byte_shift_dq(inst, "PSRLDQ", ByteShift::Right)
    }

    /// `PSLLDQ xmm1, imm8` — the same shift leftwards, and the single broadest
    /// gap the 59-binary measurement found: 13 of those files emit it, 785
    /// times between them, while `PSRLDQ` above dispatched all along.
    pub(crate) fn execute_pslldq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_byte_shift_dq(inst, "PSLLDQ", ByteShift::Left)
    }

    fn execute_pinsr(
        &mut self,
        inst: &Instruction,
        name: &str,
        lane_bits: u32,
        index_mask: u8,
        mem_size: usize,
    ) -> Result<()> {
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let imm8 = inst.immediate8();
        let lane = (imm8 & index_mask) as u32;
        let lane_mask: u128 = if lane_bits >= 128 {
            u128::MAX
        } else {
            (1u128 << lane_bits) - 1
        };

        let value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_reg(src_reg)? as u128 & lane_mask
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_sized(addr, mem_size)? as u128 & lane_mask
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Invalid {name} source"
                )));
            }
        };

        let mut dst = self.engine.cpu.try_read_xmm(dst_reg)?;
        let shift = lane * lane_bits;
        dst &= !(lane_mask << shift);
        dst |= value << shift;
        self.engine.cpu.try_write_xmm_legacy(dst_reg, dst)?;
        Ok(())
    }

    /// Shared core for PEXTRB/PEXTRD/PEXTRQ/EXTRACTPS (SSE4.1): extract
    /// `lane_bits`-wide XMM lane `imm8 & index_mask` of operand 1 into a GPR
    /// or memory destination. A GPR destination narrower than 64 bits
    /// zero-extends to the full register, matching the x86-64 rule for
    /// 32-bit writes; `try_write_reg` already implements that for the 32-bit
    /// register variants, so this needs no special-casing here.
    ///
    /// `pub(crate)` rather than private because `PEXTRW`'s memory-destination
    /// encoding is served from `packed_shuffle.rs`: `execute_pextrw` there owns
    /// the register-only `0F C5` opcode, while the SSE4.1 `66 0F 3A 15` form is
    /// an ordinary member of this family and comes here. That split is
    /// historical rather than semantic — the two register-destination paths
    /// compute the same thing, and the MM source form `0F C5` also carries is
    /// refused identically by either, in `convert_register`, which has no arm
    /// for a register class `remu64::Register` does not have.
    pub(crate) fn execute_pextr(
        &mut self,
        inst: &Instruction,
        name: &str,
        lane_bits: u32,
        index_mask: u8,
        mem_size: usize,
    ) -> Result<()> {
        let src_reg = self.convert_register(inst.op_register(1))?;
        let imm8 = inst.immediate8();
        let lane = (imm8 & index_mask) as u32;
        let lane_mask: u128 = if lane_bits >= 128 {
            u128::MAX
        } else {
            (1u128 << lane_bits) - 1
        };

        let src = self.engine.cpu.try_read_xmm(src_reg)?;
        let shift = lane * lane_bits;
        let value = ((src >> shift) & lane_mask) as u64;

        match inst.op_kind(0) {
            OpKind::Register => {
                let dst_reg = self.convert_register(inst.op_register(0))?;
                self.engine.cpu.try_write_reg(dst_reg, value)?;
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 0)?;
                self.write_memory_sized(addr, value, mem_size)?;
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Invalid {name} destination"
                )));
            }
        }
        Ok(())
    }

    pub(crate) fn execute_pinsrb(&mut self, inst: &Instruction) -> Result<()> {
        // PINSRB xmm1, r32/m8, imm8 (SSE4.1): insert the low byte of r32/m8
        // into XMM byte lane imm8[3:0].
        self.execute_pinsr(inst, "PINSRB", 8, 0x0F, 1)
    }

    pub(crate) fn execute_pinsrd(&mut self, inst: &Instruction) -> Result<()> {
        // PINSRD xmm1, r32/m32, imm8 (SSE4.1): insert r32/m32 into XMM dword
        // lane imm8[1:0].
        self.execute_pinsr(inst, "PINSRD", 32, 0x03, 4)
    }

    pub(crate) fn execute_pinsrq(&mut self, inst: &Instruction) -> Result<()> {
        // PINSRQ xmm1, r64/m64, imm8 (SSE4.1, REX.W): insert r64/m64 into XMM
        // qword lane imm8[0].
        self.execute_pinsr(inst, "PINSRQ", 64, 0x01, 8)
    }

    pub(crate) fn execute_pextrb(&mut self, inst: &Instruction) -> Result<()> {
        // PEXTRB r32/m8, xmm1, imm8 (SSE4.1): XMM byte lane imm8[3:0],
        // zero-extended to r32 for a register destination, or the raw byte
        // for a memory destination.
        self.execute_pextr(inst, "PEXTRB", 8, 0x0F, 1)
    }

    pub(crate) fn execute_pextrd(&mut self, inst: &Instruction) -> Result<()> {
        // PEXTRD r32/m32, xmm1, imm8 (SSE4.1): XMM dword lane imm8[1:0].
        self.execute_pextr(inst, "PEXTRD", 32, 0x03, 4)
    }

    pub(crate) fn execute_pextrq(&mut self, inst: &Instruction) -> Result<()> {
        // PEXTRQ r64/m64, xmm1, imm8 (SSE4.1, REX.W): XMM qword lane imm8[0].
        self.execute_pextr(inst, "PEXTRQ", 64, 0x01, 8)
    }

    /// `EXTRACTPS r32/m32, xmm1, imm8` (SSE4.1): the float-domain mnemonic for
    /// the same dword-lane extract as `PEXTRD`, `imm8[1:0]`.
    ///
    /// `VEXTRACTPS` needs no handler of its own and gets none: its destination
    /// is a GPR or memory, so there is no upper 128 bits to zero and no source 1
    /// to merge from — the two encodings differ in the prefix and in nothing
    /// this engine models. The dispatch table names this function twice.
    pub(crate) fn execute_extractps(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_pextr(inst, "EXTRACTPS", 32, 0x03, 4)
    }

    /// Shared core for `VPINSRB`/`VPINSRW`/`VPINSRD`/`VPINSRQ`, and
    /// deliberately **not** [`execute_pinsr`](Self::execute_pinsr) with a `V`
    /// in front. Two things separate them, and only one of them is visible in
    /// the operand list:
    ///
    /// * **Three sources, not two.** `PINSRD xmm1, r/m32, imm8` merges into the
    ///   destination it reads; `VPINSRD xmm1, xmm2, r/m32, imm8` reads `xmm2`
    ///   and writes `xmm1`, so a handler that read operand 0 would be right
    ///   only on the draws where the two registers hold the same value.
    /// * **`DEST[MAXVL-1:128] := 0`.** The legacy form leaves the aliased YMM's
    ///   upper lane exactly as it found it; the VEX form clears it. That is the
    ///   one line this shares with nothing:
    ///   [`try_write_xmm`](crate::CpuState::try_write_xmm) here against
    ///   `try_write_xmm_legacy` in the sibling above. Getting it wrong is right
    ///   about the datum and wrong about 128 bits, silently — and only a draw
    ///   whose destination already holds a non-zero upper lane can tell the two
    ///   apart, which is why every case in `avx.rs`'s `vex_lane_insert_extract`
    ///   is `.wide()`.
    ///
    /// The lane index is `imm8 & index_mask` — `[3:0]` for bytes, `[2:0]` for
    /// words, `[1:0]` for dwords, `[0]` for quadwords — and the bits above the
    /// mask are ignored rather than faulted on. A roster that only ever passes
    /// an index below the lane count cannot tell that mask from its absence, so
    /// the cases feed indices above it.
    ///
    /// Unmasked EVEX.128 forms arrive here too, deliberately: their only
    /// architectural difference is zeroing 511:128 rather than 255:128, and
    /// remu64 has no ZMM register file for those bits. The masked, broadcast
    /// and ZMM forms never arrive — `engine/evex.rs` refuses them before
    /// dispatch.
    fn execute_vpinsr(
        &mut self,
        inst: &Instruction,
        name: &str,
        lane_bits: u32,
        index_mask: u8,
        mem_size: usize,
    ) -> Result<()> {
        if inst.op_count() != 4 {
            return Err(EmulatorError::UnsupportedInstruction(format!(
                "{name} requires exactly 4 operands"
            )));
        }

        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src1_reg = self.convert_register(inst.op_register(1))?;
        if !dst_reg.is_xmm() || !src1_reg.is_xmm() {
            return Err(EmulatorError::UnsupportedInstruction(format!(
                "{name} requires XMM destination and first source"
            )));
        }

        let imm8 = inst.immediate8();
        let lane = (imm8 & index_mask) as u32;
        let lane_mask: u128 = if lane_bits >= 128 {
            u128::MAX
        } else {
            (1u128 << lane_bits) - 1
        };

        let value = match inst.op_kind(2) {
            OpKind::Register => {
                let src2_reg = self.convert_register(inst.op_register(2))?;
                self.engine.cpu.try_read_reg(src2_reg)? as u128 & lane_mask
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 2)?;
                self.read_memory_sized(addr, mem_size)? as u128 & lane_mask
            }
            kind => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Unsupported {name} source operand type: {kind:?}"
                )));
            }
        };

        // The merge starts from source 1, not from the destination.
        let mut result = self.engine.cpu.try_read_xmm(src1_reg)?;
        let shift = lane * lane_bits;
        result &= !(lane_mask << shift);
        result |= value << shift;
        self.engine.cpu.try_write_xmm(dst_reg, result)
    }

    /// `VPINSRB xmm1, xmm2, r32/m8, imm8`: byte lane `imm8[3:0]`.
    pub(crate) fn execute_vpinsrb(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vpinsr(inst, "VPINSRB", 8, 0x0F, 1)
    }

    /// `VPINSRW xmm1, xmm2, r32/m16, imm8`: word lane `imm8[2:0]`.
    pub(crate) fn execute_vpinsrw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vpinsr(inst, "VPINSRW", 16, 0x07, 2)
    }

    /// `VPINSRD xmm1, xmm2, r/m32, imm8`: dword lane `imm8[1:0]`. The broadest
    /// of the eight in shipped code — 6 of 59 x64 binaries at 421 sites, and 12
    /// of 43 in the 32-bit sample.
    pub(crate) fn execute_vpinsrd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vpinsr(inst, "VPINSRD", 32, 0x03, 4)
    }

    /// `VPINSRQ xmm1, xmm2, r/m64, imm8`: quadword lane `imm8[0]`.
    pub(crate) fn execute_vpinsrq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vpinsr(inst, "VPINSRQ", 64, 0x01, 8)
    }

    // The extract half of the family. Unlike the inserts above, these are
    // genuinely their legacy siblings' computation: the destination is a GPR or
    // memory, so there is no upper 128 bits to zero, and there is no source 1 to
    // merge from — the VEX encodings carry the same three operands. So they
    // share `execute_pextr`, exactly as `VEXTRACTPS` shares it, and differ only
    // in the name a bad operand is reported under.
    //
    // Two rules the shared core already carries and the cases must still reach:
    // a 32-bit GPR destination zero-extends to 64 (`try_write_reg`'s own rule),
    // and a memory destination writes exactly `mem_size` bytes and no more.

    /// `VPEXTRB r32/m8, xmm2, imm8`: byte lane `imm8[3:0]`.
    pub(crate) fn execute_vpextrb(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_pextr(inst, "VPEXTRB", 8, 0x0F, 1)
    }

    /// `VPEXTRW` in **both** of its encodings — `r32, xmm2, imm8` (VEX.0F.C5,
    /// register destination only) and `r32/m16, xmm2, imm8` (VEX.0F3A.15).
    /// They are different encodings of one mnemonic with different destination
    /// widths, and closing one is not closing the other; this handler takes
    /// both because [`execute_pextr`](Self::execute_pextr) already distinguishes
    /// a register destination from a memory one.
    ///
    /// Note this is *not* [`execute_pextrw`](Self::execute_pextrw), the legacy
    /// handler: that one serves the `0F C5` opcode, whose source may be written
    /// as MM (remu64 refuses that in `convert_register`, having no such
    /// register) and whose destination may only be a register.
    pub(crate) fn execute_vpextrw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_pextr(inst, "VPEXTRW", 16, 0x07, 2)
    }

    /// `VPEXTRD r/m32, xmm2, imm8`: dword lane `imm8[1:0]`.
    pub(crate) fn execute_vpextrd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_pextr(inst, "VPEXTRD", 32, 0x03, 4)
    }

    /// `VPEXTRQ r/m64, xmm2, imm8`: quadword lane `imm8[0]`.
    pub(crate) fn execute_vpextrq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_pextr(inst, "VPEXTRQ", 64, 0x01, 8)
    }
}
