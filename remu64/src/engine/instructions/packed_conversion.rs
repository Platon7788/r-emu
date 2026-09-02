use super::packed_integer::sign_extend_lane;
use crate::HookManager;
use crate::engine::ExecutionContext;
use crate::error::{EmulatorError, Result};
use crate::memory::MemoryTrait;
use iced_x86::{Instruction, OpKind};

/// A mask of the low `bits` bits, for `bits` in 8..=64.
fn lane_mask(bits: u32) -> u128 {
    (1u128 << bits) - 1
}

/// One 128-bit lane of PMADDWD/VPMADDWD (SSE2/AVX2): four output doubleword
/// lanes, each the sum of two products of adjacent *signed word* lanes.
///
/// ```text
///   out.dword[i] = a.i16[2i] * b.i16[2i] + a.i16[2i+1] * b.i16[2i+1]
/// ```
///
/// The sum wraps rather than saturating, and the one input that reaches the
/// wraparound is `-32768 * -32768` in both halves — `0x8000_0000 +
/// 0x8000_0000` — which is why the addition is `wrapping_add` and not a plain
/// one that would panic in a debug build.
pub(super) fn packed_madd_wd(a: u128, b: u128) -> u128 {
    let mut result = 0u128;
    for i in 0..4 {
        let word = |v: u128, k: u32| ((v >> (i * 32 + k * 16)) & 0xFFFF) as u16 as i16 as i32;
        let sum = (word(a, 0) * word(b, 0)).wrapping_add(word(a, 1) * word(b, 1));
        result |= (sum as u32 as u128) << (i * 32);
    }
    result
}

/// The widening of `PMOVSX*`/`PMOVZX*`: take `count` elements of `src_bits`
/// bits from the low end of `src` and extend each to `dst_bits`, filling with
/// the element's sign bit when `signed` and with zero otherwise.
///
/// Returned as the two 128-bit halves of a 256-bit value, because the VEX.256
/// forms produce twice as many elements from the *same* 128-bit source. A
/// 128-bit caller uses `[0]` and ignores `[1]`, which is always zero there
/// because `count * dst_bits` is then exactly 128.
///
/// **Sign versus zero is the whole content of this function**, and it is
/// invisible on any source whose elements are all non-negative — which random
/// bytes are half the time and small hand-written constants nearly always are.
/// `tests/differential/avx.rs` pins it against the hardware on drawn operands
/// instead.
fn widen_lanes(src: u128, src_bits: u32, dst_bits: u32, signed: bool, count: u32) -> [u128; 2] {
    let mut out = [0u128; 2];
    let per_half = 128 / dst_bits;
    for i in 0..count {
        let raw = (src >> (i * src_bits)) & lane_mask(src_bits);
        let extended = if signed {
            sign_extend_lane(raw, src_bits) as u128
        } else {
            raw
        };
        out[(i / per_half) as usize] |=
            (extended & lane_mask(dst_bits)) << ((i % per_half) * dst_bits);
    }
    out
}

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    pub(crate) fn execute_packsswb(&mut self, inst: &Instruction) -> Result<()> {
        // PACKSSWB: Pack signed words to signed bytes with saturation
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
                    "Invalid PACKSSWB source".to_string(),
                ));
            }
        };

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mut result = 0u128;

        // Process destination words (low 8 bytes of result)
        for i in 0..8 {
            let word = ((dst_value >> (i * 16)) & 0xFFFF) as i16;
            let byte = if word > 127 {
                127i8
            } else if word < -128 {
                -128i8
            } else {
                word as i8
            };
            result |= ((byte as u8) as u128) << (i * 8);
        }

        // Process source words (high 8 bytes of result)
        for i in 0..8 {
            let word = ((src_value >> (i * 16)) & 0xFFFF) as i16;
            let byte = if word > 127 {
                127i8
            } else if word < -128 {
                -128i8
            } else {
                word as i8
            };
            result |= ((byte as u8) as u128) << ((i + 8) * 8);
        }

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_packuswb(&mut self, inst: &Instruction) -> Result<()> {
        // PACKUSWB: Pack signed words to unsigned bytes with saturation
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
                    "Invalid PACKUSWB source".to_string(),
                ));
            }
        };

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mut result = 0u128;

        // Process destination words (low 8 bytes of result)
        for i in 0..8 {
            let word = ((dst_value >> (i * 16)) & 0xFFFF) as i16;
            let byte = if word > 255 {
                255u8
            } else if word < 0 {
                0u8
            } else {
                word as u8
            };
            result |= (byte as u128) << (i * 8);
        }

        // Process source words (high 8 bytes of result)
        for i in 0..8 {
            let word = ((src_value >> (i * 16)) & 0xFFFF) as i16;
            let byte = if word > 255 {
                255u8
            } else if word < 0 {
                0u8
            } else {
                word as u8
            };
            result |= (byte as u128) << ((i + 8) * 8);
        }

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_pmaddwd(&mut self, inst: &Instruction) -> Result<()> {
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, "PMADDWD")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let result = packed_madd_wd(dst_value, src_value);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_packssdw(&mut self, inst: &Instruction) -> Result<()> {
        // PACKSSDW: Pack signed doublewords to signed words with saturation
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
                    "Invalid PACKSSDW source".to_string(),
                ));
            }
        };

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mut result = 0u128;

        // Process destination dwords (low 4 words of result)
        for i in 0..4 {
            let dword = ((dst_value >> (i * 32)) & 0xFFFFFFFF) as i32;
            let word = if dword > 32767 {
                32767i16
            } else if dword < -32768 {
                -32768i16
            } else {
                dword as i16
            };
            result |= ((word as u16) as u128) << (i * 16);
        }

        // Process source dwords (high 4 words of result)
        for i in 0..4 {
            let dword = ((src_value >> (i * 32)) & 0xFFFFFFFF) as i32;
            let word = if dword > 32767 {
                32767i16
            } else if dword < -32768 {
                -32768i16
            } else {
                dword as i16
            };
            result |= ((word as u16) as u128) << ((i + 4) * 16);
        }

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // The widening moves — `PMOVSX*`/`PMOVZX*` and their VEX forms.
    //
    // Twelve mnemonics that differ in three numbers and a boolean: how wide a
    // source element is, how wide it becomes, and whether the fill is the sign
    // bit or zero. They used to be twelve byte-for-byte copies of one loop, and
    // the copy is what made the family risky: `PMOVSXWD` and `PMOVZXWD` are one
    // letter apart in the mnemonic and produce identical results for every
    // source whose elements happen to be positive, so a sign/zero mix-up
    // survives any test that did not deliberately draw a negative element.
    // -----------------------------------------------------------------------

    /// The source of a widening move: `count` elements of `src_bits` bits,
    /// taken from the **low end** of an XMM register or read as exactly that
    /// many bytes from memory.
    ///
    /// Reading only what is used is the architecture and not an optimisation.
    /// `PMOVSXBW xmm1, m64` is an eight-byte load; a sixteen-byte one would
    /// fault on an operand in the last eight bytes of a page, and at VEX.256 the
    /// same instruction really does read sixteen — the width is a function of
    /// the destination, which is why it is computed rather than written down
    /// twelve times.
    fn widen_source(&mut self, inst: &Instruction, mnemonic: &str, bytes: usize) -> Result<u128> {
        match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                Ok(self.engine.cpu.try_read_xmm(src_reg)?)
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                if bytes == 16 {
                    self.read_memory_128(addr)
                } else {
                    Ok(self.read_memory_sized(addr, bytes)? as u128)
                }
            }
            kind => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported {mnemonic} source operand type: {kind:?}"
            ))),
        }
    }

    /// `PMOVSX*`/`PMOVZX*` (SSE4.1): the legacy 128-bit forms, which leave the
    /// destination's upper 128 bits alone.
    fn execute_widen(
        &mut self,
        inst: &Instruction,
        mnemonic: &str,
        src_bits: u32,
        dst_bits: u32,
        signed: bool,
    ) -> Result<()> {
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let count = 128 / dst_bits;
        let src = self.widen_source(inst, mnemonic, (count * src_bits / 8) as usize)?;
        let result = widen_lanes(src, src_bits, dst_bits, signed, count);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result[0])
    }

    /// `VPMOVSX*`/`VPMOVZX*`: the same widening, with the VEX write rules.
    ///
    /// At VEX.256 the destination is a YMM and the source is a whole XMM — the
    /// element count doubles and the source stays 128 bits wide, so the two
    /// output lanes are *not* two independent applications of the 128-bit form.
    /// This is the family where `execute_vex_unop`'s per-128-bit-half loop would
    /// be exactly wrong: applying the widening to the source's upper half as
    /// well would read bytes the instruction never looks at.
    fn execute_vex_widen(
        &mut self,
        inst: &Instruction,
        mnemonic: &str,
        src_bits: u32,
        dst_bits: u32,
        signed: bool,
    ) -> Result<()> {
        if inst.op_count() != 2 {
            return Err(EmulatorError::UnsupportedInstruction(format!(
                "{mnemonic} requires exactly 2 operands"
            )));
        }

        let is_256bit = inst.op_register(0).is_ymm();
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let count = if is_256bit { 256 } else { 128 } / dst_bits;
        let src = self.widen_source(inst, mnemonic, (count * src_bits / 8) as usize)?;
        let result = widen_lanes(src, src_bits, dst_bits, signed, count);

        if is_256bit {
            self.engine.cpu.try_write_ymm(dst_reg, result)
        } else {
            self.engine.cpu.try_write_xmm(dst_reg, result[0])
        }
    }

    pub(crate) fn execute_pmovsxbw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_widen(inst, "PMOVSXBW", 8, 16, true)
    }
    pub(crate) fn execute_pmovsxbd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_widen(inst, "PMOVSXBD", 8, 32, true)
    }
    pub(crate) fn execute_pmovsxbq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_widen(inst, "PMOVSXBQ", 8, 64, true)
    }
    pub(crate) fn execute_pmovsxwd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_widen(inst, "PMOVSXWD", 16, 32, true)
    }
    pub(crate) fn execute_pmovsxwq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_widen(inst, "PMOVSXWQ", 16, 64, true)
    }
    pub(crate) fn execute_pmovsxdq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_widen(inst, "PMOVSXDQ", 32, 64, true)
    }
    pub(crate) fn execute_pmovzxbw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_widen(inst, "PMOVZXBW", 8, 16, false)
    }
    pub(crate) fn execute_pmovzxbd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_widen(inst, "PMOVZXBD", 8, 32, false)
    }
    pub(crate) fn execute_pmovzxbq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_widen(inst, "PMOVZXBQ", 8, 64, false)
    }
    pub(crate) fn execute_pmovzxwd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_widen(inst, "PMOVZXWD", 16, 32, false)
    }
    pub(crate) fn execute_pmovzxwq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_widen(inst, "PMOVZXWQ", 16, 64, false)
    }
    pub(crate) fn execute_pmovzxdq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_widen(inst, "PMOVZXDQ", 32, 64, false)
    }

    pub(crate) fn execute_vpmovsxbw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_widen(inst, "VPMOVSXBW", 8, 16, true)
    }
    pub(crate) fn execute_vpmovsxbd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_widen(inst, "VPMOVSXBD", 8, 32, true)
    }
    pub(crate) fn execute_vpmovsxbq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_widen(inst, "VPMOVSXBQ", 8, 64, true)
    }
    pub(crate) fn execute_vpmovsxwd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_widen(inst, "VPMOVSXWD", 16, 32, true)
    }
    pub(crate) fn execute_vpmovsxwq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_widen(inst, "VPMOVSXWQ", 16, 64, true)
    }
    pub(crate) fn execute_vpmovsxdq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_widen(inst, "VPMOVSXDQ", 32, 64, true)
    }
    pub(crate) fn execute_vpmovzxbw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_widen(inst, "VPMOVZXBW", 8, 16, false)
    }
    pub(crate) fn execute_vpmovzxbd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_widen(inst, "VPMOVZXBD", 8, 32, false)
    }
    pub(crate) fn execute_vpmovzxbq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_widen(inst, "VPMOVZXBQ", 8, 64, false)
    }
    pub(crate) fn execute_vpmovzxwd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_widen(inst, "VPMOVZXWD", 16, 32, false)
    }
    pub(crate) fn execute_vpmovzxwq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_widen(inst, "VPMOVZXWQ", 16, 64, false)
    }
    pub(crate) fn execute_vpmovzxdq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_widen(inst, "VPMOVZXDQ", 32, 64, false)
    }
}
