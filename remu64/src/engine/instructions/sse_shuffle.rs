//! `SHUFPS`/`SHUFPD` and the float unpacks, in both encodings.

use super::SseFloat;
use crate::HookManager;
use crate::engine::ExecutionContext;
use crate::error::{EmulatorError, Result};
use crate::memory::MemoryTrait;
use iced_x86::{Instruction, OpKind};

/// `UNPCKLPS`/`UNPCKHPS`/`UNPCKLPD`/`UNPCKHPD` over one 128-bit lane:
/// interleave the named half of `src1` with the named half of `src2`, source 1
/// first.
///
/// The four are one operation at two lane widths and two halves, and the *half*
/// is what they get wrong: every result is a well-formed 128-bit value whichever
/// half was read, and a hand-written expectation produced by the same misreading
/// agrees with it. So the halves are a parameter here rather than four
/// hand-unrolled bodies, and which is which is settled against the hardware.
///
/// At 256 bits the interleave does **not** cross the 128-bit boundary — each
/// lane unpacks its own halves — which is `execute_vex_binop`'s per-half
/// application rather than something these need to know about.
fn unpack_lanes<T: SseFloat>(src1: u128, src2: u128, high: bool) -> u128 {
    let lanes = 128 / T::LANE_BITS;
    let base = if high { lanes / 2 } else { 0 };
    let mut result = 0u128;
    for i in 0..(lanes / 2) {
        let shift = (base + i) * T::LANE_BITS;
        let a = T::from_lane(src1 >> shift).to_lane();
        let b = T::from_lane(src2 >> shift).to_lane();
        result |= a << (2 * i * T::LANE_BITS);
        result |= b << ((2 * i + 1) * T::LANE_BITS);
    }
    result
}

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    /// `UNPCK[LH]P[SD]` and their VEX forms.
    ///
    /// The SSE encoding is two-operand with the destination as source 1; the
    /// VEX encoding names source 1 separately and zeroes bits 255:128 (or
    /// writes all 256). Everything else is [`unpack_lanes`].
    fn unpack_float<T: SseFloat>(
        &mut self,
        inst: &Instruction,
        what: &str,
        high: bool,
        vex: bool,
    ) -> Result<()> {
        if vex {
            return self.execute_vex_binop(inst, what, move |a, b| unpack_lanes::<T>(a, b, high));
        }
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src = self.sse_source_128(inst, what)?;
        let dst = self.engine.cpu.try_read_xmm(dst_reg)?;
        let result = unpack_lanes::<T>(dst, src, high);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)
    }

    pub(crate) fn execute_unpcklps(&mut self, inst: &Instruction) -> Result<()> {
        self.unpack_float::<f32>(inst, "UNPCKLPS", false, false)
    }

    pub(crate) fn execute_vunpcklps(&mut self, inst: &Instruction) -> Result<()> {
        self.unpack_float::<f32>(inst, "VUNPCKLPS", false, true)
    }

    pub(crate) fn execute_unpckhps(&mut self, inst: &Instruction) -> Result<()> {
        self.unpack_float::<f32>(inst, "UNPCKHPS", true, false)
    }

    pub(crate) fn execute_vunpckhps(&mut self, inst: &Instruction) -> Result<()> {
        self.unpack_float::<f32>(inst, "VUNPCKHPS", true, true)
    }

    pub(crate) fn execute_unpcklpd(&mut self, inst: &Instruction) -> Result<()> {
        self.unpack_float::<f64>(inst, "UNPCKLPD", false, false)
    }

    pub(crate) fn execute_vunpcklpd(&mut self, inst: &Instruction) -> Result<()> {
        self.unpack_float::<f64>(inst, "VUNPCKLPD", false, true)
    }

    pub(crate) fn execute_unpckhpd(&mut self, inst: &Instruction) -> Result<()> {
        self.unpack_float::<f64>(inst, "UNPCKHPD", true, false)
    }

    pub(crate) fn execute_vunpckhpd(&mut self, inst: &Instruction) -> Result<()> {
        self.unpack_float::<f64>(inst, "VUNPCKHPD", true, true)
    }

    pub(crate) fn execute_shufps(&mut self, inst: &Instruction) -> Result<()> {
        // SHUFPS xmm1, xmm2/m128, imm8: result lanes 0 and 1 are selected out
        // of the destination by imm8[3:0], lanes 2 and 3 out of the source by
        // imm8[7:4].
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
            _ => return Err(EmulatorError::UnsupportedOperandType),
        };

        let imm8 = inst.immediate8();
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        let pick = |value: u128, sel: u8| (value >> (u32::from(sel) * 32)) & 0xFFFF_FFFF;
        let result = pick(dst_value, imm8 & 0x03)
            | (pick(dst_value, (imm8 >> 2) & 0x03) << 32)
            | (pick(src_value, (imm8 >> 4) & 0x03) << 64)
            | (pick(src_value, (imm8 >> 6) & 0x03) << 96);

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_shufpd(&mut self, inst: &Instruction) -> Result<()> {
        // SHUFPD xmm1, xmm2/m128, imm8: lane 0 out of the destination by
        // imm8[0], lane 1 out of the source by imm8[1].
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
            _ => return Err(EmulatorError::UnsupportedOperandType),
        };

        let imm8 = inst.immediate8();
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        let pick = |value: u128, sel: u8| (value >> (u32::from(sel) * 64)) & u128::from(u64::MAX);
        let result = pick(dst_value, imm8 & 0x01) | (pick(src_value, (imm8 >> 1) & 0x01) << 64);

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }
}
