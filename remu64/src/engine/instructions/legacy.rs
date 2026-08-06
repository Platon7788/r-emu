use crate::engine::ExecutionContext;
use crate::error::{EmulatorError, Result};
use crate::memory::MemoryTrait;
use crate::{Flags, HookManager, Register};
use iced_x86::{Code, Instruction, OpKind};

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    /// Set SF/ZF/PF from an 8-bit result.
    ///
    /// The BCD adjusts that define these three (DAA, DAS, AAM, AAD) all derive
    /// them from AL, and never from a wider value.
    fn set_flags_from_al(&mut self, al: u8) {
        self.engine.cpu.rflags.set(Flags::ZF, al == 0);
        self.engine.cpu.rflags.set(Flags::SF, al & 0x80 != 0);
        self.engine
            .cpu
            .rflags
            .set(Flags::PF, al.count_ones().is_multiple_of(2));
    }

    fn read_ax(&self) -> Result<u16> {
        Ok(self.engine.cpu.read_reg(Register::AX)? as u16)
    }

    fn write_ax(&mut self, value: u16) -> Result<()> {
        self.engine.cpu.write_reg(Register::AX, value as u64)
    }

    /// ARPL r/m16, r16 — Adjust RPL Field of Segment Selector.
    ///
    /// `IF DEST[RPL] < SRC[RPL] THEN ZF <- 1; DEST[RPL] <- SRC[RPL];
    /// ELSE ZF <- 0;`. ZF is the only flag written. Opcode 63h means this only
    /// in 32-bit mode — in 64-bit mode the same byte is MOVSXD.
    ///
    /// Only the two RPL bits are written back; everything above them is
    /// preserved. That has to be done by rewriting the whole destination,
    /// because iced reports the register form as `Arpl_r32m16_r32` with 32-bit
    /// register operands, so writing a bare 16-bit value would clear the top
    /// half of the register.
    pub(crate) fn execute_arpl(&mut self, inst: &Instruction) -> Result<()> {
        let dest = self.read_operand(inst, 0)?;
        let src = self.read_operand(inst, 1)?;

        if dest & 3 < src & 3 {
            self.engine.cpu.rflags.insert(Flags::ZF);
            self.write_operand(inst, 0, (dest & !3) | (src & 3))?;
        } else {
            self.engine.cpu.rflags.remove(Flags::ZF);
        }
        Ok(())
    }

    /// SALC (opcode D6h) — undocumented "Set AL from Carry".
    ///
    /// `AL <- CF ? FFh : 00h`, touching no flags.
    pub(crate) fn execute_salc(&mut self) -> Result<()> {
        let value = if self.engine.cpu.rflags.contains(Flags::CF) {
            0xFF
        } else {
            0x00
        };
        self.engine.cpu.write_reg(Register::AL, value)?;
        Ok(())
    }

    /// AAA — ASCII Adjust After Addition.
    ///
    /// The adjust is `AX <- AX + 106H` as a single 16-bit add, so a carry out
    /// of `AL + 6` bumps AH on top of the +1. Only AF and CF are defined.
    pub(crate) fn execute_aaa(&mut self) -> Result<()> {
        let ax = self.read_ax()?;

        let adjusted = if (ax & 0x0F) > 9 || self.engine.cpu.rflags.contains(Flags::AF) {
            self.engine.cpu.rflags.insert(Flags::AF);
            self.engine.cpu.rflags.insert(Flags::CF);
            ax.wrapping_add(0x106)
        } else {
            self.engine.cpu.rflags.remove(Flags::AF);
            self.engine.cpu.rflags.remove(Flags::CF);
            ax
        };

        self.write_ax(adjusted & 0xFF0F)?;
        Ok(())
    }

    /// AAS — ASCII Adjust After Subtraction.
    ///
    /// `AX <- AX - 6` followed by `AH <- AH - 1`, which together are a wrapping
    /// `AX - 106H`. Only AF and CF are defined.
    pub(crate) fn execute_aas(&mut self) -> Result<()> {
        let ax = self.read_ax()?;

        let adjusted = if (ax & 0x0F) > 9 || self.engine.cpu.rflags.contains(Flags::AF) {
            self.engine.cpu.rflags.insert(Flags::AF);
            self.engine.cpu.rflags.insert(Flags::CF);
            ax.wrapping_sub(0x106)
        } else {
            self.engine.cpu.rflags.remove(Flags::AF);
            self.engine.cpu.rflags.remove(Flags::CF);
            ax
        };

        self.write_ax(adjusted & 0xFF0F)?;
        Ok(())
    }

    /// DAA — Decimal Adjust AL After Addition.
    pub(crate) fn execute_daa(&mut self) -> Result<()> {
        let old_al = self.engine.cpu.read_reg(Register::AL)? as u8;
        let old_cf = self.engine.cpu.rflags.contains(Flags::CF);
        let mut al = old_al;

        if (al & 0x0F) > 9 || self.engine.cpu.rflags.contains(Flags::AF) {
            let (sum, carry) = al.overflowing_add(6);
            al = sum;
            self.engine.cpu.rflags.set(Flags::CF, old_cf || carry);
            self.engine.cpu.rflags.insert(Flags::AF);
        } else {
            self.engine.cpu.rflags.remove(Flags::AF);
        }

        if old_al > 0x99 || old_cf {
            al = al.wrapping_add(0x60);
            self.engine.cpu.rflags.insert(Flags::CF);
        } else {
            self.engine.cpu.rflags.remove(Flags::CF);
        }

        self.engine.cpu.write_reg(Register::AL, al as u64)?;
        self.set_flags_from_al(al);
        Ok(())
    }

    /// DAS — Decimal Adjust AL After Subtraction.
    ///
    /// Deliberately *not* symmetric with [`Self::execute_daa`]: the
    /// high-nibble conditional has no ELSE in the Intel pseudocode, so a CF
    /// raised by the low-nibble borrow survives when it does not run.
    pub(crate) fn execute_das(&mut self) -> Result<()> {
        let old_al = self.engine.cpu.read_reg(Register::AL)? as u8;
        let old_cf = self.engine.cpu.rflags.contains(Flags::CF);
        let mut al = old_al;
        self.engine.cpu.rflags.remove(Flags::CF);

        if (al & 0x0F) > 9 || self.engine.cpu.rflags.contains(Flags::AF) {
            let (difference, borrow) = al.overflowing_sub(6);
            al = difference;
            self.engine.cpu.rflags.set(Flags::CF, old_cf || borrow);
            self.engine.cpu.rflags.insert(Flags::AF);
        } else {
            self.engine.cpu.rflags.remove(Flags::AF);
        }

        if old_al > 0x99 || old_cf {
            al = al.wrapping_sub(0x60);
            self.engine.cpu.rflags.insert(Flags::CF);
        }

        self.engine.cpu.write_reg(Register::AL, al as u64)?;
        self.set_flags_from_al(al);
        Ok(())
    }

    /// AAM — ASCII Adjust AX After Multiply. `AH <- AL / imm8; AL <- AL % imm8`.
    pub(crate) fn execute_aam(&mut self, inst: &Instruction) -> Result<()> {
        let base = self.read_operand(inst, 0)? as u8;
        if base == 0 {
            return Err(EmulatorError::DivisionByZero);
        }

        let al = self.engine.cpu.read_reg(Register::AL)? as u8;
        let (quotient, remainder) = (al / base, al % base);

        self.write_ax(u16::from(quotient) << 8 | u16::from(remainder))?;
        self.set_flags_from_al(remainder);
        Ok(())
    }

    /// AAD — ASCII Adjust AX Before Division. `AL <- (AL + AH * imm8) & FFh; AH <- 0`.
    pub(crate) fn execute_aad(&mut self, inst: &Instruction) -> Result<()> {
        let base = self.read_operand(inst, 0)? as u8;
        let al = self.engine.cpu.read_reg(Register::AL)? as u8;
        let ah = self.engine.cpu.read_reg(Register::AH)? as u8;

        let result = al.wrapping_add(ah.wrapping_mul(base));

        self.write_ax(u16::from(result))?;
        self.set_flags_from_al(result);
        Ok(())
    }

    /// CMPXCHG8B m64 — the 32-bit sibling of the already-supported
    /// CMPXCHG16B.
    ///
    /// On a match `ECX:EBX` goes to the destination; on a mismatch the
    /// destination is loaded into `EDX:EAX` and memory is left alone. ZF is
    /// the only flag written.
    pub(crate) fn execute_cmpxchg8b(&mut self, inst: &Instruction) -> Result<()> {
        let addr = self.calculate_memory_address(inst, 0)?;
        let dest_low = self.read_memory_sized(addr, 4)?;
        let dest_high = self.read_memory_sized(addr + 4, 4)?;

        let matches = dest_low == self.engine.cpu.read_reg(Register::EAX)?
            && dest_high == self.engine.cpu.read_reg(Register::EDX)?;

        if matches {
            self.engine.cpu.rflags.insert(Flags::ZF);
            let new_low = self.engine.cpu.read_reg(Register::EBX)?;
            let new_high = self.engine.cpu.read_reg(Register::ECX)?;
            self.write_memory_sized(addr, new_low, 4)?;
            self.write_memory_sized(addr + 4, new_high, 4)?;
        } else {
            self.engine.cpu.rflags.remove(Flags::ZF);
            self.engine.cpu.write_reg(Register::EAX, dest_low)?;
            self.engine.cpu.write_reg(Register::EDX, dest_high)?;
        }
        Ok(())
    }

    /// SGDT / SIDT — store the descriptor-table pseudo-descriptor: a 2-byte
    /// limit followed by the base, 4 bytes wide in 32-bit mode and 8 in
    /// 64-bit.
    pub(crate) fn execute_store_descriptor_table(&mut self, inst: &Instruction) -> Result<()> {
        let table = match inst.code() {
            Code::Sgdt_m1632_16 | Code::Sgdt_m1632 | Code::Sgdt_m1664 => self.engine.cpu.gdtr,
            Code::Sidt_m1632_16 | Code::Sidt_m1632 | Code::Sidt_m1664 => self.engine.cpu.idtr,
            code => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Unsupported descriptor-table store: {:?}",
                    code
                )));
            }
        };

        // A 16-bit operand size stores only 24 bits of base and zeroes the
        // fourth byte, per the SDM's SGDT/SIDT pseudocode.
        let (base_width, base) = match inst.code() {
            Code::Sgdt_m1632_16 | Code::Sidt_m1632_16 => (4, table.base & 0x00FF_FFFF),
            Code::Sgdt_m1664 | Code::Sidt_m1664 => (8, table.base),
            _ => (4, table.base & 0xFFFF_FFFF),
        };

        let addr = self.calculate_memory_address(inst, 0)?;
        self.write_memory_sized(addr, u64::from(table.limit), 2)?;
        self.write_memory_sized(addr + 2, base, base_width)
    }

    /// SLDT r/m16 — store the local descriptor table selector.
    pub(crate) fn execute_sldt(&mut self, inst: &Instruction) -> Result<()> {
        let selector = u64::from(self.engine.cpu.ldtr);
        self.write_operand(inst, 0, selector)
    }

    /// SMSW r/m — store the machine status word.
    ///
    /// A register destination takes CR0 across the whole operand size; a
    /// memory destination takes exactly the low 16 bits.
    pub(crate) fn execute_smsw(&mut self, inst: &Instruction) -> Result<()> {
        let cr0 = self.engine.cpu.cr0;
        let value = if inst.op_kind(0) == OpKind::Memory {
            cr0 & 0xFFFF
        } else {
            cr0
        };
        self.write_operand(inst, 0, value)
    }
}
