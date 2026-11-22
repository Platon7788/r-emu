use crate::engine::ExecutionContext;
use crate::error::{EmulatorError, Result};
use crate::memory::MemoryTrait;
use crate::{Flags, HookManager};
use iced_x86::{Instruction, OpKind};

/// A modifying BT-family form's memory write-back target, as the exact
/// `(address, size)` `bt_operand` computed the read from — never re-derived,
/// so the write cannot drift from what was tested.
type BtMemoryWriteback = Option<(u64, usize)>;

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    /// Resolve the bit-base value and bit position shared by BT/BTS/BTR/BTC,
    /// plus, when operand 0 is memory, the exact `(address, size)` a
    /// modifying form must write back to.
    ///
    /// SDM Vol 1 4.2's "bit string" addressing applies only when the base
    /// (operand 0) is memory *and* the bit index (operand 1) is a register:
    /// the effective address is extended by `bit_index / 8` bytes (signed,
    /// rounding toward negative infinity — an arithmetic right shift), and
    /// only the single byte containing the tested bit is touched. An
    /// immediate index, or a register base of any width, never extends the
    /// address — the index just wraps modulo the base operand's own width,
    /// exactly as before.
    fn bt_operand(&mut self, inst: &Instruction) -> Result<(u64, u32, BtMemoryWriteback)> {
        let size = self.get_operand_size_from_instruction(inst, 0)?;

        if inst.op_kind(0) == OpKind::Memory && inst.op_kind(1) == OpKind::Register {
            let raw = self.read_operand(inst, 1)?;
            let bits = (size * 8) as u32;
            let signed: i64 = match bits {
                16 => raw as u16 as i16 as i64,
                32 => raw as u32 as i32 as i64,
                64 => raw as i64,
                _ => {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "BT-family bit-string addressing with operand size {size}"
                    )));
                }
            };
            // Floor division by 8: an arithmetic shift, not a masked shift,
            // so a negative bit_index walks the address backward instead of
            // wrapping into a huge positive displacement.
            let byte_disp = signed >> 3;
            let bit_pos = (signed & 7) as u32;
            let base_addr = self.effective_address(inst, 0)?;
            let addr = base_addr.wrapping_add(byte_disp as u64);
            let byte_val = self.read_memory_sized(addr, 1)?;
            Ok((byte_val, bit_pos, Some((addr, 1))))
        } else {
            let bit_offset = self.read_operand(inst, 1)?;
            let bit_pos = (bit_offset & ((size * 8 - 1) as u64)) as u32;
            let value = self.read_operand(inst, 0)?;
            let mem = if inst.op_kind(0) == OpKind::Memory {
                Some((self.effective_address(inst, 0)?, size))
            } else {
                None
            };
            Ok((value, bit_pos, mem))
        }
    }

    /// Write a BTS/BTR/BTC result back to wherever `bt_operand` read it from
    /// — the exact `(address, size)` it returned for a memory destination
    /// (never re-derived, so this cannot drift from the address that was
    /// tested), or operand 0 itself for a register destination.
    fn bt_write_back(
        &mut self,
        inst: &Instruction,
        mem: BtMemoryWriteback,
        value: u64,
        carry: bool,
    ) -> Result<()> {
        match mem {
            Some((addr, size)) => {
                self.write_memory_sized(addr, value, size)?;
                self.engine.cpu.rflags.set(Flags::CF, carry);
                Ok(())
            }
            None => {
                // Preserve the register-only path's existing publication order.
                self.engine.cpu.rflags.set(Flags::CF, carry);
                self.write_operand(inst, 0, value)
            }
        }
    }

    pub(crate) fn execute_bt(&mut self, inst: &Instruction) -> Result<()> {
        // BT: Bit Test - Test bit in first operand by second operand, set CF accordingly
        let (bit_base, bit_pos, _mem) = self.bt_operand(inst)?;
        let bit_value = (bit_base >> bit_pos) & 1;
        self.engine.cpu.rflags.set(Flags::CF, bit_value != 0);
        Ok(())
    }

    pub(crate) fn execute_bts(&mut self, inst: &Instruction) -> Result<()> {
        // BTS: Bit Test and Set - Test bit and set it to 1
        let (bit_base, bit_pos, mem) = self.bt_operand(inst)?;
        let bit_value = (bit_base >> bit_pos) & 1;

        let new_value = bit_base | (1u64 << bit_pos);
        self.bt_write_back(inst, mem, new_value, bit_value != 0)?;

        Ok(())
    }

    pub(crate) fn execute_btr(&mut self, inst: &Instruction) -> Result<()> {
        // BTR: Bit Test and Reset - Test bit and set it to 0
        let (bit_base, bit_pos, mem) = self.bt_operand(inst)?;
        let bit_value = (bit_base >> bit_pos) & 1;

        let new_value = bit_base & !(1u64 << bit_pos);
        self.bt_write_back(inst, mem, new_value, bit_value != 0)?;

        Ok(())
    }

    pub(crate) fn execute_btc(&mut self, inst: &Instruction) -> Result<()> {
        // BTC: Bit Test and Complement - Test bit and flip it
        let (bit_base, bit_pos, mem) = self.bt_operand(inst)?;
        let bit_value = (bit_base >> bit_pos) & 1;

        let new_value = bit_base ^ (1u64 << bit_pos);
        self.bt_write_back(inst, mem, new_value, bit_value != 0)?;

        Ok(())
    }

    pub(crate) fn execute_bsf(&mut self, inst: &Instruction) -> Result<()> {
        // BSF: Bit Scan Forward - Find first set bit (from LSB)
        let source = self.read_operand(inst, 1)?;

        if source == 0 {
            // If source is 0, set ZF and destination is undefined
            self.engine.cpu.rflags.insert(Flags::ZF);
        } else {
            // Find the position of the first set bit
            let bit_pos = source.trailing_zeros() as u64;
            self.engine.cpu.rflags.remove(Flags::ZF);

            // Write result to destination
            self.write_operand(inst, 0, bit_pos)?;
        }

        Ok(())
    }

    pub(crate) fn execute_bsr(&mut self, inst: &Instruction) -> Result<()> {
        // BSR: Bit Scan Reverse - Find first set bit (from MSB)
        let source = self.read_operand(inst, 1)?;

        if source == 0 {
            // If source is 0, set ZF and destination is undefined
            self.engine.cpu.rflags.insert(Flags::ZF);
        } else {
            // Find the position of the first set bit from MSB
            let size = self.get_operand_size_from_instruction(inst, 1)?;
            let bit_pos = match size {
                1 => 7 - (source as u8).leading_zeros() as u64,
                2 => 15 - (source as u16).leading_zeros() as u64,
                4 => 31 - (source as u32).leading_zeros() as u64,
                8 => 63 - source.leading_zeros() as u64,
                _ => {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "Unsupported BSR operand size: {}",
                        size
                    )));
                }
            };

            self.engine.cpu.rflags.remove(Flags::ZF);

            // Write result to destination
            self.write_operand(inst, 0, bit_pos)?;
        }

        Ok(())
    }

    pub(crate) fn execute_popcnt(&mut self, inst: &Instruction) -> Result<()> {
        // POPCNT: Count the number of set bits
        let source = self.read_operand(inst, 1)?;

        // Count the number of 1 bits
        let count = source.count_ones() as u64;

        // Write result to destination
        self.write_operand(inst, 0, count)?;

        // Update flags
        // POPCNT clears all flags except CF and ZF
        self.engine
            .cpu
            .rflags
            .remove(Flags::SF | Flags::OF | Flags::AF | Flags::PF);
        self.engine.cpu.rflags.remove(Flags::CF); // CF is always cleared

        if count == 0 {
            self.engine.cpu.rflags.insert(Flags::ZF);
        } else {
            self.engine.cpu.rflags.remove(Flags::ZF);
        }

        Ok(())
    }

    pub(crate) fn execute_lzcnt(&mut self, inst: &Instruction) -> Result<()> {
        // LZCNT: Leading Zero Count - Count number of leading zero bits
        let source = self.read_operand(inst, 1)?;
        let size = self.get_operand_size_from_instruction(inst, 1)?;

        let masked = match size {
            1 => source & 0xFF,
            2 => source & 0xFFFF,
            4 => source & 0xFFFF_FFFF,
            8 => source,
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Unsupported LZCNT operand size: {}",
                    size
                )));
            }
        };
        let bits = size as u64 * 8;
        let count = masked.leading_zeros() as u64 - (64 - bits);

        // Write result to destination
        self.write_operand(inst, 0, count)?;

        // Update flags
        // LZCNT clears all flags except CF and ZF
        self.engine
            .cpu
            .rflags
            .remove(Flags::SF | Flags::OF | Flags::AF | Flags::PF);

        // CF reports a zero source; ZF reports a zero *result*, i.e. that the
        // top bit was already set. The two are near-opposites — a zero source
        // gives a count equal to the operand width, so ZF is clear precisely
        // when CF is set — which is why driving both off `source == 0` was
        // wrong in each direction at once.
        self.engine.cpu.rflags.set(Flags::CF, masked == 0);
        self.engine.cpu.rflags.set(Flags::ZF, count == 0);

        Ok(())
    }

    pub(crate) fn execute_tzcnt(&mut self, inst: &Instruction) -> Result<()> {
        // TZCNT: Trailing Zero Count - Count number of trailing zero bits
        let source = self.read_operand(inst, 1)?;
        let size = self.get_operand_size_from_instruction(inst, 1)?;

        // Count trailing zeros within the operand width. Counting over the
        // whole 64-bit register instead would overshoot whenever the operand
        // is all zeros but the bits above it are not.
        let masked = match size {
            1 => source & 0xFF,
            2 => source & 0xFFFF,
            4 => source & 0xFFFF_FFFF,
            8 => source,
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Unsupported TZCNT operand size: {}",
                    size
                )));
            }
        };
        let bits = size as u64 * 8;
        let count = if masked == 0 {
            bits
        } else {
            masked.trailing_zeros() as u64
        };

        // Write result to destination
        self.write_operand(inst, 0, count)?;

        // Update flags
        // TZCNT clears all flags except CF and ZF
        self.engine
            .cpu
            .rflags
            .remove(Flags::SF | Flags::OF | Flags::AF | Flags::PF);

        // CF reports a zero source; ZF reports a zero *result*, i.e. that bit 0
        // was already set. See the matching note in `execute_lzcnt`.
        self.engine.cpu.rflags.set(Flags::CF, masked == 0);
        self.engine.cpu.rflags.set(Flags::ZF, count == 0);

        Ok(())
    }

    /// CRC32: accumulate a source operand into a running CRC-32C
    /// (Castagnoli, polynomial 0x82F63B78) checksum held in the low 32 bits
    /// of the destination register.
    ///
    /// iced exposes every width combination — `r32, r/m8`, `r32, r/m16`,
    /// `r32, r/m32`, `r64, r/m8`, `r64, r/m64` — as the single
    /// `Mnemonic::Crc32`. The source width (how many bytes get folded in,
    /// and the register/memory size actually read) comes from
    /// `get_operand_size_from_instruction`/`read_operand` on operand 1,
    /// which iced already sizes correctly per opcode form (the F0 vs F1
    /// opcode byte and the 66/REX.W prefixes it decoded). The destination
    /// width (r32 vs r64) needs no separate branch: the running CRC only
    /// ever occupies 32 bits, so writing that value back through
    /// `write_operand` zero-extends it correctly whether operand 0 is a
    /// 32-bit or a 64-bit register — the same zero-extension a plain 32-bit
    /// GPR write already gets, and exactly the explicit zeroing the SDM
    /// specifies for the 64-bit destination form.
    ///
    /// CRC32 does not affect any flags.
    pub(crate) fn execute_crc32(&mut self, inst: &Instruction) -> Result<()> {
        let mut crc = self.read_operand(inst, 0)? as u32;
        let source = self.read_operand(inst, 1)?;
        let size = self.get_operand_size_from_instruction(inst, 1)?;

        for i in 0..size {
            let byte = ((source >> (i * 8)) & 0xFF) as u8;
            crc ^= byte as u32;
            for _ in 0..8 {
                let mask = 0u32.wrapping_sub(crc & 1);
                crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
            }
        }

        self.write_operand(inst, 0, crc as u64)
    }
}
