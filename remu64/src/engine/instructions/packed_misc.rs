use crate::HookManager;
use crate::Register;
use crate::engine::ExecutionContext;
use crate::error::{EmulatorError, Result};
use crate::memory::MemoryTrait;
use iced_x86::{Instruction, OpKind};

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

    pub(crate) fn execute_insertps(&mut self, inst: &Instruction) -> Result<()> {
        // INSERTPS xmm1, xmm2/m32, imm8 (SSE4.1). imm8 fields:
        //   count_s = imm8[7:6], count_d = imm8[5:4], zmask = imm8[3:0].
        // Pick one 32-bit dword out of the source, drop it into dword[count_d]
        // of the destination, then zero each destination dword whose zmask bit
        // is set — the zeroing applies AFTER the insert, so a zmask bit covering
        // count_d wins and clears the just-inserted lane.
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let imm8 = inst.immediate8();
        let count_s = ((imm8 >> 6) & 0x3) as u32;
        let count_d = ((imm8 >> 4) & 0x3) as u32;
        let zmask = imm8 & 0x0F;

        // For a register source, take dword[count_s]; for an m32 source the
        // loaded value is the whole operand and count_s does not apply.
        let tmp = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                let src = self.engine.cpu.try_read_xmm(src_reg)?;
                ((src >> (count_s * 32)) & 0xFFFF_FFFF) as u32
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_32(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid INSERTPS source".to_string(),
                ));
            }
        };

        let mut dst = self.engine.cpu.try_read_xmm(dst_reg)?;
        let d_shift = count_d * 32;
        dst &= !(0xFFFF_FFFFu128 << d_shift);
        dst |= (tmp as u128) << d_shift;

        // Apply zmask after the insert.
        for i in 0..4 {
            if (zmask >> i) & 1 != 0 {
                dst &= !(0xFFFF_FFFFu128 << (i * 32));
            }
        }

        self.engine.cpu.try_write_xmm_legacy(dst_reg, dst)?;
        Ok(())
    }

    pub(crate) fn execute_blendps(&mut self, inst: &Instruction) -> Result<()> {
        // BLENDPS xmm1, xmm2/m128, imm8 (SSE4.1): 4 dword lanes, mask imm8[3:0];
        // a set bit takes the src lane, a clear bit keeps the dst lane.
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src = self.read_blend_source(inst, "BLENDPS")?;
        let dst = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mask = inst.immediate8();
        let result = blend_lanes(dst, src, 32, |i| (mask >> i) & 1 != 0);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_blendpd(&mut self, inst: &Instruction) -> Result<()> {
        // BLENDPD xmm1, xmm2/m128, imm8 (SSE4.1): 2 qword lanes, mask imm8[1:0].
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src = self.read_blend_source(inst, "BLENDPD")?;
        let dst = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mask = inst.immediate8();
        let result = blend_lanes(dst, src, 64, |i| (mask >> i) & 1 != 0);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_pblendw(&mut self, inst: &Instruction) -> Result<()> {
        // PBLENDW xmm1, xmm2/m128, imm8 (SSE4.1): 8 word lanes, mask imm8[7:0].
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src = self.read_blend_source(inst, "PBLENDW")?;
        let dst = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mask = inst.immediate8();
        let result = blend_lanes(dst, src, 16, |i| (mask >> i) & 1 != 0);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_blendvps(&mut self, inst: &Instruction) -> Result<()> {
        // BLENDVPS xmm1, xmm2/m128, <XMM0> (SSE4.1): 4 dword lanes; each result
        // lane comes from src when the matching XMM0 dword's bit 31 is set, else
        // from dst. XMM0 is the implicit mask register regardless of whether
        // iced surfaces it as an operand.
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src = self.read_blend_source(inst, "BLENDVPS")?;
        let dst = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mask = self.engine.cpu.try_read_xmm(Register::XMM0)?;
        let result = blend_lanes(dst, src, 32, |i| (mask >> (i * 32 + 31)) & 1 != 0);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_blendvpd(&mut self, inst: &Instruction) -> Result<()> {
        // BLENDVPD xmm1, xmm2/m128, <XMM0> (SSE4.1): 2 qword lanes; mask is each
        // XMM0 qword's bit 63.
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src = self.read_blend_source(inst, "BLENDVPD")?;
        let dst = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mask = self.engine.cpu.try_read_xmm(Register::XMM0)?;
        let result = blend_lanes(dst, src, 64, |i| (mask >> (i * 64 + 63)) & 1 != 0);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_pblendvb(&mut self, inst: &Instruction) -> Result<()> {
        // PBLENDVB xmm1, xmm2/m128, <XMM0> (SSE4.1): 16 byte lanes; mask is each
        // XMM0 byte's bit 7.
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src = self.read_blend_source(inst, "PBLENDVB")?;
        let dst = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mask = self.engine.cpu.try_read_xmm(Register::XMM0)?;
        let result = blend_lanes(dst, src, 8, |i| (mask >> (i * 8 + 7)) & 1 != 0);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    /// The sign-bit mask family: one bit per lane of the source XMM, taken from
    /// that lane's most significant bit and written to a general-purpose
    /// register.
    ///
    /// `PMOVMSKB` (16 byte lanes), `MOVMSKPS` (4 dword lanes) and `MOVMSKPD`
    /// (2 qword lanes) are one operation at three lane widths: for the two float
    /// forms the bit collected is the IEEE sign bit, which is the same
    /// most-significant bit, so nothing about them is floating-point beyond the
    /// name.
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
        let src_reg = self.convert_register(inst.op_register(1))?;
        if !src_reg.is_xmm() {
            return Err(EmulatorError::UnsupportedInstruction(format!(
                "{what} requires an XMM register as source"
            )));
        }

        let src_value = self.engine.cpu.try_read_xmm(src_reg)?;
        let mut mask = 0u64;
        for lane in 0..128 / lane_bits {
            let sign = ((src_value >> (lane * lane_bits + lane_bits - 1)) & 1) as u64;
            mask |= sign << lane;
        }

        self.engine.cpu.try_write_reg(dst_reg, mask)
    }

    pub(crate) fn execute_pmovmskb(&mut self, inst: &Instruction) -> Result<()> {
        // PMOVMSKB r32/r64, xmm: one bit per byte lane, sixteen in all.
        self.movmsk(inst, 8, "PMOVMSKB")
    }

    pub(crate) fn execute_movmskps(&mut self, inst: &Instruction) -> Result<()> {
        // MOVMSKPS r32/r64, xmm: the four single-precision sign bits.
        self.movmsk(inst, 32, "MOVMSKPS")
    }

    pub(crate) fn execute_movmskpd(&mut self, inst: &Instruction) -> Result<()> {
        // MOVMSKPD r32/r64, xmm: the two double-precision sign bits.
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

    pub(crate) fn execute_psrldq(&mut self, inst: &Instruction) -> Result<()> {
        // PSRLDQ: Packed shift right logical double quadword
        // Shifts the entire 128-bit register right by the specified number of bytes,
        // filling the shifted-in bytes with zeros

        if inst.op_count() != 2 {
            return Err(EmulatorError::UnsupportedInstruction(
                "PSRLDQ requires exactly 2 operands".to_string(),
            ));
        }

        let dst_reg = self.convert_register(inst.op_register(0))?;

        if !dst_reg.is_xmm() {
            return Err(EmulatorError::UnsupportedInstruction(
                "PSRLDQ requires XMM register as destination".to_string(),
            ));
        }

        let shift_bytes = match inst.op_kind(1) {
            OpKind::Immediate8 => inst.immediate8(),
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "PSRLDQ requires immediate byte operand".to_string(),
                ));
            }
        };

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let result = if shift_bytes >= 16 {
            // If shifting by 16 or more bytes, result is zero
            0u128
        } else {
            // Shift right by the specified number of bytes (8 bits per byte)
            dst_value >> (shift_bytes as u32 * 8)
        };

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_vpmovmskb(&mut self, inst: &Instruction) -> Result<()> {
        // VPMOVMSKB: Move Byte Mask (AVX)
        // Creates a mask from the most significant bits of each byte in a YMM/XMM register
        // VEX.256: VPMOVMSKB reg32, ymm2 (creates 32-bit mask from 32 bytes)
        // VEX.128: VPMOVMSKB reg32, xmm2 (creates 16-bit mask from 16 bytes)

        if inst.op_count() != 2 {
            return Err(EmulatorError::UnsupportedInstruction(
                "VPMOVMSKB requires exactly 2 operands".to_string(),
            ));
        }

        match (inst.op_kind(0), inst.op_kind(1)) {
            (OpKind::Register, OpKind::Register) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let src_reg = self.convert_register(inst.op_register(1))?;

                let is_256bit = src_reg.is_ymm();

                if is_256bit {
                    // 256-bit YMM operation - creates 32-bit mask from 32 bytes
                    let src_value = self.engine.cpu.try_read_ymm(src_reg)?;

                    let mut mask = 0u64;

                    // Extract sign bit from each of 16 bytes in low 128-bit half
                    for i in 0..16 {
                        let byte_shift = i * 8 + 7; // Position of sign bit for byte i
                        let sign_bit = ((src_value[0] >> byte_shift) & 1) as u64;
                        mask |= sign_bit << i;
                    }

                    // Extract sign bit from each of 16 bytes in high 128-bit half
                    for i in 0..16 {
                        let byte_shift = i * 8 + 7; // Position of sign bit for byte i
                        let sign_bit = ((src_value[1] >> byte_shift) & 1) as u64;
                        mask |= sign_bit << (i + 16);
                    }

                    // Zero-extend and write to general-purpose register
                    self.engine.cpu.try_write_reg(dst_reg, mask)?;
                } else {
                    // 128-bit XMM operation - creates 16-bit mask from 16 bytes
                    if !src_reg.is_xmm() {
                        return Err(EmulatorError::UnsupportedInstruction(
                            "VPMOVMSKB requires XMM/YMM register as source".to_string(),
                        ));
                    }

                    let src_value = self.engine.cpu.try_read_xmm(src_reg)?;

                    // Extract sign bit from each of 16 bytes
                    let mut mask = 0u64;
                    for i in 0..16 {
                        let byte_shift = i * 8 + 7; // Position of sign bit for byte i
                        let sign_bit = ((src_value >> byte_shift) & 1) as u64;
                        mask |= sign_bit << i;
                    }

                    // Zero-extend and write to general-purpose register
                    self.engine.cpu.try_write_reg(dst_reg, mask)?;
                }

                Ok(())
            }
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported VPMOVMSKB operand types: {:?}, {:?}",
                inst.op_kind(0),
                inst.op_kind(1)
            ))),
        }
    }

    /// Shared core for PINSRB/PINSRD/PINSRQ (SSE4.1): insert a `lane_bits`-wide
    /// value from a GPR or memory into XMM lane `imm8 & index_mask` of
    /// operand 0, leaving every other lane untouched. `mem_size` is the memory
    /// operand's width in bytes (1/4/8), matching `lane_bits`.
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
    fn execute_pextr(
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

    pub(crate) fn execute_extractps(&mut self, inst: &Instruction) -> Result<()> {
        // EXTRACTPS r32/m32, xmm1, imm8 (SSE4.1): the float-domain mnemonic
        // for the same dword-lane extract as PEXTRD, imm8[1:0].
        self.execute_pextr(inst, "EXTRACTPS", 32, 0x03, 4)
    }
}
