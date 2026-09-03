use super::mask_to_width;
use crate::engine::ExecutionContext;
use crate::error::Result;
use crate::memory::MemoryTrait;
use crate::{Flags, HookManager, Register};
use iced_x86::{Instruction, OpKind};

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    /// Address-size attribute of a string instruction, in bytes: which slice of
    /// RCX repeats and which slice of RSI/RDI addresses.
    ///
    /// Derived from the operand kinds iced assigns so an explicit address-size
    /// prefix beats the CPU mode's default; the mode is only the fallback.
    ///
    /// The `MemorySeg*` forms of the *destination* pointer are here for
    /// `MASKMOVDQU`, which is not a string instruction but names DI/EDI/RDI the
    /// same implicit way and has to answer the same question about how wide the
    /// register is. See [`implicit_di_pointer`](Self::implicit_di_pointer).
    fn string_addr_width(&self, inst: &Instruction) -> usize {
        for i in 0..inst.op_count() {
            match inst.op_kind(i) {
                OpKind::MemorySegSI | OpKind::MemoryESDI | OpKind::MemorySegDI => return 2,
                OpKind::MemorySegESI | OpKind::MemoryESEDI | OpKind::MemorySegEDI => return 4,
                OpKind::MemorySegRSI | OpKind::MemoryESRDI | OpKind::MemorySegRDI => return 8,
                _ => {}
            }
        }
        self.engine.stack_width()
    }

    /// The linear address an instruction with an implicit `DS:(E)DI`
    /// destination writes to — `MASKMOVDQU`'s, and nothing else's today.
    ///
    /// It lives beside the string helpers because it is the same question they
    /// answer: DI, EDI or RDI depending on the address size the encoding
    /// selects, masked to that width so the pointer wraps in-mode rather than
    /// borrowing bits from a register half the mode does not have. The one
    /// thing added on top is the segment base, because unlike the `ES:(E)DI`
    /// string destination this one names DS and can be overridden — and in
    /// 64-bit mode an FS or GS override is the only way a segment base is ever
    /// nonzero.
    pub(crate) fn implicit_di_pointer(&mut self, inst: &Instruction) -> Result<u64> {
        let mut addr = self.string_ptr(inst, Register::RDI);
        if inst.has_segment_prefix() {
            addr = addr.wrapping_add(self.get_segment_base(inst.segment_prefix())?);
        }
        Ok(addr)
    }

    /// Repeat counter (CX/ECX/RCX) for this instruction's address size.
    fn string_count(&self, inst: &Instruction) -> u64 {
        let raw = self.engine.cpu.read_reg(Register::RCX);
        mask_to_width(raw, self.string_addr_width(inst))
    }

    fn string_set_count(&mut self, inst: &Instruction, value: u64) {
        let width = self.string_addr_width(inst);
        self.string_write_sized(Register::RCX, value, width);
    }

    /// String pointer (SI/ESI/RSI or DI/EDI/RDI) for this address size.
    fn string_ptr(&self, inst: &Instruction, reg: Register) -> u64 {
        mask_to_width(self.engine.cpu.read_reg(reg), self.string_addr_width(inst))
    }

    fn string_set_ptr(&mut self, inst: &Instruction, reg: Register, value: u64) {
        let width = self.string_addr_width(inst);
        self.string_write_sized(reg, value, width);
    }

    /// Narrow a write to the address width so pointers wrap in-mode. 32-bit
    /// writes zero-extend, matching how the engine models EAX/RAX; 16-bit
    /// writes leave the upper half alone.
    fn string_write_sized(&mut self, reg: Register, value: u64, width: usize) {
        let merged = if width >= 8 {
            value
        } else if width == 4 {
            value & 0xFFFF_FFFF
        } else {
            let mask = (1u64 << (width * 8)) - 1;
            (self.engine.cpu.read_reg(reg) & !mask) | (value & mask)
        };
        self.engine.cpu.write_reg(reg, merged);
    }

    pub(crate) fn execute_movsb(&mut self, inst: &Instruction) -> Result<()> {
        // MOVSB: Move Byte from [RSI] to [RDI]
        let count = if inst.has_rep_prefix() || inst.has_repne_prefix() {
            self.string_count(inst)
        } else {
            1
        };

        let mut remaining = count;
        while remaining > 0 {
            let rsi = self.string_ptr(inst, Register::RSI);
            let rdi = self.string_ptr(inst, Register::RDI);

            // Move byte from [RSI] to [RDI]
            let byte = self.read_memory_sized(rsi, 1)? as u8;
            self.write_memory_sized(rdi, byte as u64, 1)?;

            // Update RSI and RDI based on direction flag
            let df = self.engine.cpu.rflags.contains(Flags::DF);
            let increment = if df { -1i64 as u64 } else { 1 };

            self.string_set_ptr(inst, Register::RSI, rsi.wrapping_add(increment));
            self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(increment));

            remaining -= 1;
        }

        if inst.has_rep_prefix() || inst.has_repne_prefix() {
            self.string_set_count(inst, 0);
        }

        Ok(())
    }

    pub(crate) fn execute_stosb(&mut self, inst: &Instruction) -> Result<()> {
        // STOSB: Store AL to [RDI]
        let count = if inst.has_rep_prefix() || inst.has_repne_prefix() {
            self.string_count(inst)
        } else {
            1
        };

        let al_value = (self.engine.cpu.read_reg(Register::RAX) & 0xFF) as u8;
        let mut remaining = count;

        while remaining > 0 {
            let rdi = self.string_ptr(inst, Register::RDI);

            // Store AL to [RDI]
            self.write_memory_sized(rdi, al_value as u64, 1)?;

            // Update RDI based on direction flag
            let df = self.engine.cpu.rflags.contains(Flags::DF);
            let increment = if df { -1i64 as u64 } else { 1 };

            self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(increment));

            remaining -= 1;
        }

        if inst.has_rep_prefix() || inst.has_repne_prefix() {
            self.string_set_count(inst, 0);
        }

        Ok(())
    }

    pub(crate) fn execute_lodsb(&mut self, inst: &Instruction) -> Result<()> {
        // LODSB: Load byte from [RSI] into AL
        let count = if inst.has_rep_prefix() || inst.has_repne_prefix() {
            self.string_count(inst)
        } else {
            1
        };

        let mut remaining = count;

        while remaining > 0 {
            let rsi = self.string_ptr(inst, Register::RSI);

            // Load byte from [RSI] into AL
            let byte = self.read_memory_sized(rsi, 1)? as u8;
            let rax = self.engine.cpu.read_reg(Register::RAX);
            self.engine
                .cpu
                .write_reg(Register::RAX, (rax & !0xFF) | (byte as u64));

            // Update RSI based on direction flag
            let df = self.engine.cpu.rflags.contains(Flags::DF);
            let increment = if df { -1i64 as u64 } else { 1 };

            self.string_set_ptr(inst, Register::RSI, rsi.wrapping_add(increment));

            remaining -= 1;
        }

        if inst.has_rep_prefix() || inst.has_repne_prefix() {
            self.string_set_count(inst, 0);
        }

        Ok(())
    }

    pub(crate) fn execute_scasb(&mut self, inst: &Instruction) -> Result<()> {
        // SCASB: Compare AL with [RDI]
        let al_value = (self.engine.cpu.read_reg(Register::RAX) & 0xFF) as u8;

        if inst.has_repne_prefix() {
            // REPNE SCASB: Repeat while not equal and RCX > 0
            while self.string_count(inst) > 0 {
                let rdi = self.string_ptr(inst, Register::RDI);
                let byte = self.read_memory_sized(rdi, 1)? as u8;

                // Compare AL with [RDI]
                self.update_flags_arithmetic_iced(
                    al_value as u64,
                    byte as u64,
                    (al_value as i16 - byte as i16) as u64,
                    true,
                    inst,
                )?;

                // Update RDI and RCX
                let df = self.engine.cpu.rflags.contains(Flags::DF);
                let increment = if df { -1i64 as u64 } else { 1 };
                self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(increment));
                let remaining = self.string_count(inst);
                self.string_set_count(inst, remaining - 1);

                // Stop if equal (ZF set)
                if self.engine.cpu.rflags.contains(Flags::ZF) {
                    break;
                }
            }
        } else if inst.has_rep_prefix() {
            // REPE SCASB: Repeat while equal and RCX > 0
            while self.string_count(inst) > 0 {
                let rdi = self.string_ptr(inst, Register::RDI);
                let byte = self.read_memory_sized(rdi, 1)? as u8;

                // Compare AL with [RDI]
                self.update_flags_arithmetic_iced(
                    al_value as u64,
                    byte as u64,
                    (al_value as i16 - byte as i16) as u64,
                    true,
                    inst,
                )?;

                // Update RDI and RCX
                let df = self.engine.cpu.rflags.contains(Flags::DF);
                let increment = if df { -1i64 as u64 } else { 1 };
                self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(increment));
                let remaining = self.string_count(inst);
                self.string_set_count(inst, remaining - 1);

                // Stop if not equal (ZF clear)
                if !self.engine.cpu.rflags.contains(Flags::ZF) {
                    break;
                }
            }
        } else {
            // Single SCASB
            let rdi = self.string_ptr(inst, Register::RDI);
            let byte = self.read_memory_sized(rdi, 1)? as u8;

            // Compare AL with [RDI]
            self.update_flags_arithmetic_iced(
                al_value as u64,
                byte as u64,
                (al_value as i16 - byte as i16) as u64,
                true,
                inst,
            )?;

            // Update RDI
            let df = self.engine.cpu.rflags.contains(Flags::DF);
            let increment = if df { -1i64 as u64 } else { 1 };
            self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(increment));
        }

        Ok(())
    }

    pub(crate) fn execute_cmpsb(&mut self, inst: &Instruction) -> Result<()> {
        // CMPSB: Compare bytes at [RSI] and [RDI]
        if inst.has_repne_prefix() {
            // REPNE CMPSB: Repeat while not equal and RCX > 0
            while self.string_count(inst) > 0 {
                let rsi = self.string_ptr(inst, Register::RSI);
                let rdi = self.string_ptr(inst, Register::RDI);
                let byte1 = self.read_memory_sized(rsi, 1)? as u8;
                let byte2 = self.read_memory_sized(rdi, 1)? as u8;

                // Compare bytes
                self.update_flags_arithmetic_iced(
                    byte1 as u64,
                    byte2 as u64,
                    (byte1 as i16 - byte2 as i16) as u64,
                    true,
                    inst,
                )?;

                // Update RSI, RDI and RCX
                let df = self.engine.cpu.rflags.contains(Flags::DF);
                let increment = if df { -1i64 as u64 } else { 1 };
                self.string_set_ptr(inst, Register::RSI, rsi.wrapping_add(increment));
                self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(increment));
                let remaining = self.string_count(inst);
                self.string_set_count(inst, remaining - 1);

                // Stop if equal (ZF set)
                if self.engine.cpu.rflags.contains(Flags::ZF) {
                    break;
                }
            }
        } else if inst.has_rep_prefix() {
            // REPE CMPSB: Repeat while equal and RCX > 0
            while self.string_count(inst) > 0 {
                let rsi = self.string_ptr(inst, Register::RSI);
                let rdi = self.string_ptr(inst, Register::RDI);
                let byte1 = self.read_memory_sized(rsi, 1)? as u8;
                let byte2 = self.read_memory_sized(rdi, 1)? as u8;

                // Compare bytes
                self.update_flags_arithmetic_iced(
                    byte1 as u64,
                    byte2 as u64,
                    (byte1 as i16 - byte2 as i16) as u64,
                    true,
                    inst,
                )?;

                // Update RSI, RDI and RCX
                let df = self.engine.cpu.rflags.contains(Flags::DF);
                let increment = if df { -1i64 as u64 } else { 1 };
                self.string_set_ptr(inst, Register::RSI, rsi.wrapping_add(increment));
                self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(increment));
                let remaining = self.string_count(inst);
                self.string_set_count(inst, remaining - 1);

                // Stop if not equal (ZF clear)
                if !self.engine.cpu.rflags.contains(Flags::ZF) {
                    break;
                }
            }
        } else {
            // Single CMPSB
            let rsi = self.string_ptr(inst, Register::RSI);
            let rdi = self.string_ptr(inst, Register::RDI);
            let byte1 = self.read_memory_sized(rsi, 1)? as u8;
            let byte2 = self.read_memory_sized(rdi, 1)? as u8;

            // Compare bytes
            self.update_flags_arithmetic_iced(
                byte1 as u64,
                byte2 as u64,
                (byte1 as i16 - byte2 as i16) as u64,
                true,
                inst,
            )?;

            // Update RSI and RDI
            let df = self.engine.cpu.rflags.contains(Flags::DF);
            let increment = if df { -1i64 as u64 } else { 1 };
            self.string_set_ptr(inst, Register::RSI, rsi.wrapping_add(increment));
            self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(increment));
        }

        Ok(())
    }

    pub(crate) fn execute_movsw(&mut self, inst: &Instruction) -> Result<()> {
        // MOVSW: Move Word from [RSI] to [RDI]
        let count = if inst.has_rep_prefix() || inst.has_repne_prefix() {
            self.string_count(inst)
        } else {
            1
        };

        let mut remaining = count;
        while remaining > 0 {
            let rsi = self.string_ptr(inst, Register::RSI);
            let rdi = self.string_ptr(inst, Register::RDI);

            // Move word from [RSI] to [RDI]
            let word = self.read_memory_sized(rsi, 2)? as u16;
            self.write_memory_sized(rdi, word as u64, 2)?;

            // Update RSI and RDI
            let df = self.engine.cpu.rflags.contains(Flags::DF);
            let increment = if df { -2i64 as u64 } else { 2 };
            self.string_set_ptr(inst, Register::RSI, rsi.wrapping_add(increment));
            self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(increment));

            remaining -= 1;
        }

        if inst.has_rep_prefix() || inst.has_repne_prefix() {
            self.string_set_count(inst, 0);
        }

        Ok(())
    }

    pub(crate) fn execute_movsd_string(&mut self, inst: &Instruction) -> Result<()> {
        // MOVSD: Move Doubleword from [RSI] to [RDI] (string operation, not SSE)
        let count = if inst.has_rep_prefix() || inst.has_repne_prefix() {
            self.string_count(inst)
        } else {
            1
        };

        let mut remaining = count;
        while remaining > 0 {
            let rsi = self.string_ptr(inst, Register::RSI);
            let rdi = self.string_ptr(inst, Register::RDI);

            // Move dword from [RSI] to [RDI]
            let dword = self.read_memory_sized(rsi, 4)? as u32;
            self.write_memory_sized(rdi, dword as u64, 4)?;

            // Update RSI and RDI
            let df = self.engine.cpu.rflags.contains(Flags::DF);
            let increment = if df { -4i64 as u64 } else { 4 };
            self.string_set_ptr(inst, Register::RSI, rsi.wrapping_add(increment));
            self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(increment));

            remaining -= 1;
        }

        if inst.has_rep_prefix() || inst.has_repne_prefix() {
            self.string_set_count(inst, 0);
        }

        Ok(())
    }

    pub(crate) fn execute_movsq(&mut self, inst: &Instruction) -> Result<()> {
        // MOVSQ: Move Quadword from [RSI] to [RDI]
        let count = if inst.has_rep_prefix() || inst.has_repne_prefix() {
            self.string_count(inst)
        } else {
            1
        };

        let mut remaining = count;
        while remaining > 0 {
            let rsi = self.string_ptr(inst, Register::RSI);
            let rdi = self.string_ptr(inst, Register::RDI);

            // Move qword from [RSI] to [RDI]
            let qword = self.read_memory_sized(rsi, 8)?;
            self.write_memory_sized(rdi, qword, 8)?;

            // Update RSI and RDI
            let df = self.engine.cpu.rflags.contains(Flags::DF);
            let increment = if df { -8i64 as u64 } else { 8 };
            self.string_set_ptr(inst, Register::RSI, rsi.wrapping_add(increment));
            self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(increment));

            remaining -= 1;
        }

        if inst.has_rep_prefix() || inst.has_repne_prefix() {
            self.string_set_count(inst, 0);
        }

        Ok(())
    }

    pub(crate) fn execute_stosw(&mut self, inst: &Instruction) -> Result<()> {
        // STOSW: Store AX to [RDI]
        let count = if inst.has_rep_prefix() || inst.has_repne_prefix() {
            self.string_count(inst)
        } else {
            1
        };

        let ax_value = (self.engine.cpu.read_reg(Register::RAX) & 0xFFFF) as u16;
        let mut remaining = count;

        while remaining > 0 {
            let rdi = self.string_ptr(inst, Register::RDI);

            // Store AX to [RDI]
            self.write_memory_sized(rdi, ax_value as u64, 2)?;

            // Update RDI
            let df = self.engine.cpu.rflags.contains(Flags::DF);
            let increment = if df { -2i64 as u64 } else { 2 };
            self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(increment));

            remaining -= 1;
        }

        if inst.has_rep_prefix() || inst.has_repne_prefix() {
            self.string_set_count(inst, 0);
        }

        Ok(())
    }

    pub(crate) fn execute_stosd(&mut self, inst: &Instruction) -> Result<()> {
        // STOSD: Store EAX to [RDI]
        let count = if inst.has_rep_prefix() || inst.has_repne_prefix() {
            self.string_count(inst)
        } else {
            1
        };

        let eax_value = (self.engine.cpu.read_reg(Register::RAX) & 0xFFFFFFFF) as u32;
        let mut remaining = count;

        while remaining > 0 {
            let rdi = self.string_ptr(inst, Register::RDI);

            // Store EAX to [RDI]
            self.write_memory_sized(rdi, eax_value as u64, 4)?;

            // Update RDI
            let df = self.engine.cpu.rflags.contains(Flags::DF);
            let increment = if df { -4i64 as u64 } else { 4 };
            self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(increment));

            remaining -= 1;
        }

        if inst.has_rep_prefix() || inst.has_repne_prefix() {
            self.string_set_count(inst, 0);
        }

        Ok(())
    }

    pub(crate) fn execute_stosq(&mut self, inst: &Instruction) -> Result<()> {
        // STOSQ: Store RAX to [RDI]
        let count = if inst.has_rep_prefix() || inst.has_repne_prefix() {
            self.string_count(inst)
        } else {
            1
        };

        let rax_value = self.engine.cpu.read_reg(Register::RAX);
        let mut remaining = count;

        while remaining > 0 {
            let rdi = self.string_ptr(inst, Register::RDI);

            // Store RAX to [RDI]
            self.write_memory_sized(rdi, rax_value, 8)?;

            // Update RDI
            let df = self.engine.cpu.rflags.contains(Flags::DF);
            let increment = if df { -8i64 as u64 } else { 8 };
            self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(increment));

            remaining -= 1;
        }

        if inst.has_rep_prefix() || inst.has_repne_prefix() {
            self.string_set_count(inst, 0);
        }

        Ok(())
    }

    pub(crate) fn execute_lodsw(&mut self, inst: &Instruction) -> Result<()> {
        // LODSW: Load word from [RSI] into AX
        let count = if inst.has_rep_prefix() || inst.has_repne_prefix() {
            self.string_count(inst)
        } else {
            1
        };

        let mut remaining = count;

        while remaining > 0 {
            let rsi = self.string_ptr(inst, Register::RSI);

            // Load word from [RSI] into AX
            let word = self.read_memory_sized(rsi, 2)? as u16;
            let rax = self.engine.cpu.read_reg(Register::RAX);
            self.engine
                .cpu
                .write_reg(Register::RAX, (rax & !0xFFFF) | (word as u64));

            // Update RSI
            let df = self.engine.cpu.rflags.contains(Flags::DF);
            let increment = if df { -2i64 as u64 } else { 2 };
            self.string_set_ptr(inst, Register::RSI, rsi.wrapping_add(increment));

            remaining -= 1;
        }

        if inst.has_rep_prefix() || inst.has_repne_prefix() {
            self.string_set_count(inst, 0);
        }

        Ok(())
    }

    pub(crate) fn execute_lodsd(&mut self, inst: &Instruction) -> Result<()> {
        // LODSD: Load doubleword from [RSI] into EAX
        let count = if inst.has_rep_prefix() || inst.has_repne_prefix() {
            self.string_count(inst)
        } else {
            1
        };

        let mut remaining = count;

        while remaining > 0 {
            let rsi = self.string_ptr(inst, Register::RSI);

            // Load dword from [RSI] into EAX. The destination is EAX, not the
            // low half of RAX: a 32-bit write clears bits 63:32, which is what
            // writing through Register::EAX does and what merging into RAX
            // would not.
            let dword = self.read_memory_sized(rsi, 4)? as u32;
            self.engine.cpu.write_reg(Register::EAX, dword as u64);

            // Update RSI
            let df = self.engine.cpu.rflags.contains(Flags::DF);
            let increment = if df { -4i64 as u64 } else { 4 };
            self.string_set_ptr(inst, Register::RSI, rsi.wrapping_add(increment));

            remaining -= 1;
        }

        if inst.has_rep_prefix() || inst.has_repne_prefix() {
            self.string_set_count(inst, 0);
        }

        Ok(())
    }

    pub(crate) fn execute_lodsq(&mut self, inst: &Instruction) -> Result<()> {
        // LODSQ: Load quadword from [RSI] into RAX
        let count = if inst.has_rep_prefix() || inst.has_repne_prefix() {
            self.string_count(inst)
        } else {
            1
        };

        let mut remaining = count;

        while remaining > 0 {
            let rsi = self.string_ptr(inst, Register::RSI);

            // Load qword from [RSI] into RAX
            let qword = self.read_memory_sized(rsi, 8)?;
            self.engine.cpu.write_reg(Register::RAX, qword);

            // Update RSI
            let df = self.engine.cpu.rflags.contains(Flags::DF);
            let increment = if df { -8i64 as u64 } else { 8 };
            self.string_set_ptr(inst, Register::RSI, rsi.wrapping_add(increment));

            remaining -= 1;
        }

        if inst.has_rep_prefix() || inst.has_repne_prefix() {
            self.string_set_count(inst, 0);
        }

        Ok(())
    }

    pub(crate) fn execute_scasw(&mut self, inst: &Instruction) -> Result<()> {
        // SCASW: Scan Word - Compare AX with word at [RDI]
        let ax_value = (self.engine.cpu.read_reg(Register::RAX) & 0xFFFF) as u16;

        if inst.has_repne_prefix() {
            // REPNE SCASW: Repeat while not equal and RCX > 0
            while self.string_count(inst) > 0 {
                let rdi = self.string_ptr(inst, Register::RDI);

                // Compare AX with word at [RDI]
                let word = self.read_memory_sized(rdi, 2)? as u16;

                // Update flags
                self.update_flags_arithmetic_iced(
                    ax_value as u64,
                    word as u64,
                    (ax_value as i32 - word as i32) as u64,
                    true,
                    inst,
                )?;

                // Update RDI
                let df = self.engine.cpu.rflags.contains(Flags::DF);
                let increment = if df { -2i64 as u64 } else { 2 };
                self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(increment));

                // Decrement RCX
                let rcx = self.string_count(inst);
                self.string_set_count(inst, rcx - 1);

                // Check ZF for termination
                if self.engine.cpu.rflags.contains(Flags::ZF) {
                    break;
                }
            }
        } else if inst.has_rep_prefix() {
            // REPE SCASW: Repeat while equal and RCX > 0
            while self.string_count(inst) > 0 {
                let rdi = self.string_ptr(inst, Register::RDI);

                // Compare AX with word at [RDI]
                let word = self.read_memory_sized(rdi, 2)? as u16;

                // Update flags
                self.update_flags_arithmetic_iced(
                    ax_value as u64,
                    word as u64,
                    (ax_value as i32 - word as i32) as u64,
                    true,
                    inst,
                )?;

                // Update RDI
                let df = self.engine.cpu.rflags.contains(Flags::DF);
                let increment = if df { -2i64 as u64 } else { 2 };
                self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(increment));

                // Decrement RCX
                let rcx = self.string_count(inst);
                self.string_set_count(inst, rcx - 1);

                // Check ZF for termination
                if !self.engine.cpu.rflags.contains(Flags::ZF) {
                    break;
                }
            }
        } else {
            // Single SCASW
            let rdi = self.string_ptr(inst, Register::RDI);

            // Compare AX with word at [RDI]
            let word = self.read_memory_sized(rdi, 2)? as u16;

            // Update flags
            self.update_flags_arithmetic_iced(
                ax_value as u64,
                word as u64,
                (ax_value as i32 - word as i32) as u64,
                true,
                inst,
            )?;

            // Update RDI
            let df = self.engine.cpu.rflags.contains(Flags::DF);
            let increment = if df { -2i64 as u64 } else { 2 };
            self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(increment));
        }

        Ok(())
    }

    pub(crate) fn execute_scasd(&mut self, inst: &Instruction) -> Result<()> {
        // SCASD: Scan Doubleword - Compare EAX with dword at [RDI]
        let eax_value = (self.engine.cpu.read_reg(Register::RAX) & 0xFFFFFFFF) as u32;

        if inst.has_repne_prefix() {
            // REPNE SCASD: Repeat while not equal and RCX > 0
            while self.string_count(inst) > 0 {
                let rdi = self.string_ptr(inst, Register::RDI);

                // Compare EAX with dword at [RDI]
                let dword = self.read_memory_sized(rdi, 4)? as u32;

                // Update flags
                self.update_flags_arithmetic_iced(
                    eax_value as u64,
                    dword as u64,
                    (eax_value as i64 - dword as i64) as u64,
                    true,
                    inst,
                )?;

                // Update RDI
                let df = self.engine.cpu.rflags.contains(Flags::DF);
                let increment = if df { -4i64 as u64 } else { 4 };
                self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(increment));

                // Decrement RCX
                let rcx = self.string_count(inst);
                self.string_set_count(inst, rcx - 1);

                // Check ZF for termination
                if self.engine.cpu.rflags.contains(Flags::ZF) {
                    break;
                }
            }
        } else if inst.has_rep_prefix() {
            // REPE SCASD: Repeat while equal and RCX > 0
            while self.string_count(inst) > 0 {
                let rdi = self.string_ptr(inst, Register::RDI);

                // Compare EAX with dword at [RDI]
                let dword = self.read_memory_sized(rdi, 4)? as u32;

                // Update flags
                self.update_flags_arithmetic_iced(
                    eax_value as u64,
                    dword as u64,
                    (eax_value as i64 - dword as i64) as u64,
                    true,
                    inst,
                )?;

                // Update RDI
                let df = self.engine.cpu.rflags.contains(Flags::DF);
                let increment = if df { -4i64 as u64 } else { 4 };
                self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(increment));

                // Decrement RCX
                let rcx = self.string_count(inst);
                self.string_set_count(inst, rcx - 1);

                // Check ZF for termination
                if !self.engine.cpu.rflags.contains(Flags::ZF) {
                    break;
                }
            }
        } else {
            // Single SCASD
            let rdi = self.string_ptr(inst, Register::RDI);

            // Compare EAX with dword at [RDI]
            let dword = self.read_memory_sized(rdi, 4)? as u32;

            // Update flags
            self.update_flags_arithmetic_iced(
                eax_value as u64,
                dword as u64,
                (eax_value as i64 - dword as i64) as u64,
                true,
                inst,
            )?;

            // Update RDI
            let df = self.engine.cpu.rflags.contains(Flags::DF);
            let increment = if df { -4i64 as u64 } else { 4 };
            self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(increment));
        }

        Ok(())
    }

    pub(crate) fn execute_scasq(&mut self, inst: &Instruction) -> Result<()> {
        // SCASQ: Scan Quadword - Compare RAX with qword at [RDI]
        let rax_value = self.engine.cpu.read_reg(Register::RAX);

        if inst.has_repne_prefix() {
            // REPNE SCASQ: Repeat while not equal and RCX > 0
            while self.string_count(inst) > 0 {
                let rdi = self.string_ptr(inst, Register::RDI);

                // Compare RAX with qword at [RDI]
                let qword = self.read_memory_sized(rdi, 8)?;

                // Update flags
                self.update_flags_arithmetic_iced(
                    rax_value,
                    qword,
                    rax_value.wrapping_sub(qword),
                    true,
                    inst,
                )?;

                // Update RDI
                let df = self.engine.cpu.rflags.contains(Flags::DF);
                let increment = if df { -8i64 as u64 } else { 8 };
                self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(increment));

                // Decrement RCX
                let rcx = self.string_count(inst);
                self.string_set_count(inst, rcx - 1);

                // Check ZF for termination
                if self.engine.cpu.rflags.contains(Flags::ZF) {
                    break;
                }
            }
        } else if inst.has_rep_prefix() {
            // REPE SCASQ: Repeat while equal and RCX > 0
            while self.string_count(inst) > 0 {
                let rdi = self.string_ptr(inst, Register::RDI);

                // Compare RAX with qword at [RDI]
                let qword = self.read_memory_sized(rdi, 8)?;

                // Update flags
                self.update_flags_arithmetic_iced(
                    rax_value,
                    qword,
                    rax_value.wrapping_sub(qword),
                    true,
                    inst,
                )?;

                // Update RDI
                let df = self.engine.cpu.rflags.contains(Flags::DF);
                let increment = if df { -8i64 as u64 } else { 8 };
                self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(increment));

                // Decrement RCX
                let rcx = self.string_count(inst);
                self.string_set_count(inst, rcx - 1);

                // Check ZF for termination
                if !self.engine.cpu.rflags.contains(Flags::ZF) {
                    break;
                }
            }
        } else {
            // Single SCASQ
            let rdi = self.string_ptr(inst, Register::RDI);

            // Compare RAX with qword at [RDI]
            let qword = self.read_memory_sized(rdi, 8)?;

            // Update flags
            self.update_flags_arithmetic_iced(
                rax_value,
                qword,
                rax_value.wrapping_sub(qword),
                true,
                inst,
            )?;

            // Update RDI
            let df = self.engine.cpu.rflags.contains(Flags::DF);
            let increment = if df { -8i64 as u64 } else { 8 };
            self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(increment));
        }

        Ok(())
    }

    pub(crate) fn execute_cmpsw(&mut self, inst: &Instruction) -> Result<()> {
        // CMPSW: Compare words at [RSI] and [RDI]
        if inst.has_repne_prefix() {
            // REPNE CMPSW: Repeat while not equal and RCX > 0
            while self.string_count(inst) > 0 {
                let rsi = self.string_ptr(inst, Register::RSI);
                let rdi = self.string_ptr(inst, Register::RDI);

                // Compare words
                let word1 = self.read_memory_sized(rsi, 2)? as u16;
                let word2 = self.read_memory_sized(rdi, 2)? as u16;

                // Update flags
                self.update_flags_arithmetic_iced(
                    word1 as u64,
                    word2 as u64,
                    (word1 as i32 - word2 as i32) as u64,
                    true,
                    inst,
                )?;

                // Update RSI and RDI
                let df = self.engine.cpu.rflags.contains(Flags::DF);
                let increment = if df { -2i64 as u64 } else { 2 };
                self.string_set_ptr(inst, Register::RSI, rsi.wrapping_add(increment));
                self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(increment));

                // Decrement RCX
                let rcx = self.string_count(inst);
                self.string_set_count(inst, rcx - 1);

                // Check ZF for termination
                if self.engine.cpu.rflags.contains(Flags::ZF) {
                    break;
                }
            }
        } else if inst.has_rep_prefix() {
            // REPE CMPSW: Repeat while equal and RCX > 0
            while self.string_count(inst) > 0 {
                let rsi = self.string_ptr(inst, Register::RSI);
                let rdi = self.string_ptr(inst, Register::RDI);

                // Compare words
                let word1 = self.read_memory_sized(rsi, 2)? as u16;
                let word2 = self.read_memory_sized(rdi, 2)? as u16;

                // Update flags
                self.update_flags_arithmetic_iced(
                    word1 as u64,
                    word2 as u64,
                    (word1 as i32 - word2 as i32) as u64,
                    true,
                    inst,
                )?;

                // Update RSI and RDI
                let df = self.engine.cpu.rflags.contains(Flags::DF);
                let increment = if df { -2i64 as u64 } else { 2 };
                self.string_set_ptr(inst, Register::RSI, rsi.wrapping_add(increment));
                self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(increment));

                // Decrement RCX
                let rcx = self.string_count(inst);
                self.string_set_count(inst, rcx - 1);

                // Check ZF for termination
                if !self.engine.cpu.rflags.contains(Flags::ZF) {
                    break;
                }
            }
        } else {
            // Single CMPSW
            let rsi = self.string_ptr(inst, Register::RSI);
            let rdi = self.string_ptr(inst, Register::RDI);

            // Compare words
            let word1 = self.read_memory_sized(rsi, 2)? as u16;
            let word2 = self.read_memory_sized(rdi, 2)? as u16;

            // Update flags
            self.update_flags_arithmetic_iced(
                word1 as u64,
                word2 as u64,
                (word1 as i32 - word2 as i32) as u64,
                true,
                inst,
            )?;

            // Update RSI and RDI
            let df = self.engine.cpu.rflags.contains(Flags::DF);
            let increment = if df { -2i64 as u64 } else { 2 };
            self.string_set_ptr(inst, Register::RSI, rsi.wrapping_add(increment));
            self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(increment));
        }

        Ok(())
    }

    pub(crate) fn execute_cmpsd_string(&mut self, inst: &Instruction) -> Result<()> {
        // CMPSD: Compare doublewords at [RSI] and [RDI] (string operation, not SSE)
        if inst.has_repne_prefix() {
            // REPNE CMPSD: Repeat while not equal and RCX > 0
            while self.string_count(inst) > 0 {
                let rsi = self.string_ptr(inst, Register::RSI);
                let rdi = self.string_ptr(inst, Register::RDI);

                // Compare dwords
                let dword1 = self.read_memory_sized(rsi, 4)? as u32;
                let dword2 = self.read_memory_sized(rdi, 4)? as u32;

                // Update flags
                self.update_flags_arithmetic_iced(
                    dword1 as u64,
                    dword2 as u64,
                    (dword1 as i64 - dword2 as i64) as u64,
                    true,
                    inst,
                )?;

                // Update RSI and RDI
                let df = self.engine.cpu.rflags.contains(Flags::DF);
                let increment = if df { -4i64 as u64 } else { 4 };
                self.string_set_ptr(inst, Register::RSI, rsi.wrapping_add(increment));
                self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(increment));

                // Decrement RCX
                let rcx = self.string_count(inst);
                self.string_set_count(inst, rcx - 1);

                // Check ZF for termination
                if self.engine.cpu.rflags.contains(Flags::ZF) {
                    break;
                }
            }
        } else if inst.has_rep_prefix() {
            // REPE CMPSD: Repeat while equal and RCX > 0
            while self.string_count(inst) > 0 {
                let rsi = self.string_ptr(inst, Register::RSI);
                let rdi = self.string_ptr(inst, Register::RDI);

                // Compare dwords
                let dword1 = self.read_memory_sized(rsi, 4)? as u32;
                let dword2 = self.read_memory_sized(rdi, 4)? as u32;

                // Update flags
                self.update_flags_arithmetic_iced(
                    dword1 as u64,
                    dword2 as u64,
                    (dword1 as i64 - dword2 as i64) as u64,
                    true,
                    inst,
                )?;

                // Update RSI and RDI
                let df = self.engine.cpu.rflags.contains(Flags::DF);
                let increment = if df { -4i64 as u64 } else { 4 };
                self.string_set_ptr(inst, Register::RSI, rsi.wrapping_add(increment));
                self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(increment));

                // Decrement RCX
                let rcx = self.string_count(inst);
                self.string_set_count(inst, rcx - 1);

                // Check ZF for termination
                if !self.engine.cpu.rflags.contains(Flags::ZF) {
                    break;
                }
            }
        } else {
            // Single CMPSD
            let rsi = self.string_ptr(inst, Register::RSI);
            let rdi = self.string_ptr(inst, Register::RDI);

            // Compare dwords
            let dword1 = self.read_memory_sized(rsi, 4)? as u32;
            let dword2 = self.read_memory_sized(rdi, 4)? as u32;

            // Update flags
            self.update_flags_arithmetic_iced(
                dword1 as u64,
                dword2 as u64,
                (dword1 as i64 - dword2 as i64) as u64,
                true,
                inst,
            )?;

            // Update RSI and RDI
            let df = self.engine.cpu.rflags.contains(Flags::DF);
            let increment = if df { -4i64 as u64 } else { 4 };
            self.string_set_ptr(inst, Register::RSI, rsi.wrapping_add(increment));
            self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(increment));
        }

        Ok(())
    }

    pub(crate) fn execute_cmpsq(&mut self, inst: &Instruction) -> Result<()> {
        // CMPSQ: Compare quadwords at [RSI] and [RDI]
        if inst.has_repne_prefix() {
            // REPNE CMPSQ: Repeat while not equal and RCX > 0
            while self.string_count(inst) > 0 {
                let rsi = self.string_ptr(inst, Register::RSI);
                let rdi = self.string_ptr(inst, Register::RDI);

                // Compare qwords
                let qword1 = self.read_memory_sized(rsi, 8)?;
                let qword2 = self.read_memory_sized(rdi, 8)?;

                // Update flags
                self.update_flags_arithmetic_iced(
                    qword1,
                    qword2,
                    qword1.wrapping_sub(qword2),
                    true,
                    inst,
                )?;

                // Update RSI and RDI
                let df = self.engine.cpu.rflags.contains(Flags::DF);
                let increment = if df { -8i64 as u64 } else { 8 };
                self.string_set_ptr(inst, Register::RSI, rsi.wrapping_add(increment));
                self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(increment));

                // Decrement RCX
                let rcx = self.string_count(inst);
                self.string_set_count(inst, rcx - 1);

                // Check ZF for termination
                if self.engine.cpu.rflags.contains(Flags::ZF) {
                    break;
                }
            }
        } else if inst.has_rep_prefix() {
            // REPE CMPSQ: Repeat while equal and RCX > 0
            while self.string_count(inst) > 0 {
                let rsi = self.string_ptr(inst, Register::RSI);
                let rdi = self.string_ptr(inst, Register::RDI);

                // Compare qwords
                let qword1 = self.read_memory_sized(rsi, 8)?;
                let qword2 = self.read_memory_sized(rdi, 8)?;

                // Update flags
                self.update_flags_arithmetic_iced(
                    qword1,
                    qword2,
                    qword1.wrapping_sub(qword2),
                    true,
                    inst,
                )?;

                // Update RSI and RDI
                let df = self.engine.cpu.rflags.contains(Flags::DF);
                let increment = if df { -8i64 as u64 } else { 8 };
                self.string_set_ptr(inst, Register::RSI, rsi.wrapping_add(increment));
                self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(increment));

                // Decrement RCX
                let rcx = self.string_count(inst);
                self.string_set_count(inst, rcx - 1);

                // Check ZF for termination
                if !self.engine.cpu.rflags.contains(Flags::ZF) {
                    break;
                }
            }
        } else {
            // Single CMPSQ
            let rsi = self.string_ptr(inst, Register::RSI);
            let rdi = self.string_ptr(inst, Register::RDI);

            // Compare qwords
            let qword1 = self.read_memory_sized(rsi, 8)?;
            let qword2 = self.read_memory_sized(rdi, 8)?;

            // Update flags
            self.update_flags_arithmetic_iced(
                qword1,
                qword2,
                qword1.wrapping_sub(qword2),
                true,
                inst,
            )?;

            // Update RSI and RDI
            let df = self.engine.cpu.rflags.contains(Flags::DF);
            let increment = if df { -8i64 as u64 } else { 8 };
            self.string_set_ptr(inst, Register::RSI, rsi.wrapping_add(increment));
            self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(increment));
        }

        Ok(())
    }

    /// Read the two vector operands and the imm8 control byte shared by all
    /// four PCMPxSTRx forms: src1 is always an XMM register (op0), src2 is an
    /// XMM register or m128 (op1), and the control byte is the imm8.
    fn pcmpstr_operands(&mut self, inst: &Instruction) -> Result<(u128, u128, u8)> {
        use crate::error::EmulatorError;

        if inst.op_count() != 3 {
            return Err(EmulatorError::UnsupportedInstruction(
                "PCMPxSTRx requires exactly 3 operands".to_string(),
            ));
        }

        let src1_reg = self.convert_register(inst.op_register(0))?;
        let src1_data = self.engine.cpu.try_read_xmm(src1_reg)?;

        let src2_data = match inst.op_kind(1) {
            OpKind::Register => {
                let src2_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src2_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PCMPxSTRx operand types".to_string(),
                ));
            }
        };

        Ok((src1_data, src2_data, inst.immediate8()))
    }

    /// Explicit valid lengths (ESTR forms): len1 from EAX/RAX, len2 from
    /// EDX/RDX. Each is the absolute value of the register read as a **signed**
    /// value, saturated to the element count (16 for byte formats, 8 for word
    /// formats), per the SDM. `unsigned_abs` avoids the overflow of negating
    /// `i32::MIN`/`i64::MIN`.
    ///
    /// `bits` is 32 for `PCMPESTRI`/`PCMPESTRM` and 64 for the REX.W forms
    /// `PCMPESTRI64`/`PCMPESTRM64`, which iced gives their own `Mnemonic` —
    /// which is why the 32-bit arms never caught them, and why this is a
    /// parameter rather than two copies of the clamp.
    ///
    /// The width is the *only* difference between the two forms, and it is
    /// invisible on any length that is small and positive: the readings
    /// disagree exactly when the upper 32 bits of RAX/RDX are not the sign
    /// extension of the lower. `RAX = 0x0000_0000_FFFF_FFFF` is length 1 read
    /// as an `i32` and, read as an `i64`, a length that saturates to the whole
    /// element count — 16 at byte format, 8 at word. It is an `EDGE_VALUES`
    /// entry the generator draws several times in a hundred, which is what
    /// makes the `pcmpestri64` case able to fail against a 32-bit read rather
    /// than merely able to pass.
    fn pcmpstr_explicit_lengths(&self, imm8: u8, bits: u32) -> (usize, usize) {
        let n = pcmpstr_elem_count(imm8);
        let clamp = |raw: u64| -> usize {
            let signed = if bits == 64 {
                raw as i64
            } else {
                (raw & 0xFFFF_FFFF) as u32 as i32 as i64
            };
            signed.unsigned_abs().min(n as u64) as usize
        };
        let len1 = clamp(self.engine.cpu.read_reg(Register::RAX));
        let len2 = clamp(self.engine.cpu.read_reg(Register::RDX));
        (len1, len2)
    }

    /// Write the index result to ECX (the I forms). imm8[6] selects least- vs
    /// most-significant set bit of IntRes2; an all-zero IntRes2 yields the
    /// element count. The result is 32-bit, zero-extended into RCX.
    fn pcmpstr_write_index(&mut self, int_res2: u32, imm8: u8) {
        let n = pcmpstr_elem_count(imm8);
        let use_msb_index = imm8 & 0x40 != 0;
        let ecx: u64 = if int_res2 == 0 {
            n as u64
        } else if use_msb_index {
            (31 - int_res2.leading_zeros()) as u64
        } else {
            int_res2.trailing_zeros() as u64
        };
        self.engine.cpu.write_reg(Register::ECX, ecx);
    }

    /// Write the mask result to XMM0 (the M forms). imm8[6]=0 stores IntRes2
    /// zero-extended into XMM0's low bits (bit mask); imm8[6]=1 stores an
    /// element-wide mask, each element all-ones or all-zero per its IntRes2 bit
    /// (expanded mask).
    ///
    /// `enc` decides the one thing that separates `PCMPxSTRM` from
    /// `VPCMPxSTRM`: the legacy encodings write XMM0 through the legacy-SSE
    /// path, preserving YMM0[255:128], while the VEX forms zero it. See
    /// [`StringEncoding`].
    fn pcmpstr_write_mask(&mut self, int_res2: u32, imm8: u8, enc: StringEncoding) -> Result<()> {
        let n = pcmpstr_elem_count(imm8);
        let elt_size = 16 / n;
        let expand = imm8 & 0x40 != 0;
        let value: u128 = if !expand {
            int_res2 as u128
        } else {
            let elem_mask: u128 = if elt_size == 1 { 0xFF } else { 0xFFFF };
            let mut out = 0u128;
            for i in 0..n {
                if (int_res2 >> i) & 1 != 0 {
                    out |= elem_mask << (i * elt_size * 8);
                }
            }
            out
        };
        match enc {
            StringEncoding::Legacy => self.engine.cpu.try_write_xmm_legacy(Register::XMM0, value),
            StringEncoding::Vex => self.engine.cpu.try_write_xmm(Register::XMM0, value),
        }
    }

    /// Apply the flag values PCMPxSTRx defines. AF and PF are architecturally
    /// cleared; CF/ZF/SF/OF come from the shared core.
    fn pcmpstr_set_flags(&mut self, flags: StringFlags) {
        self.engine.cpu.rflags.set(Flags::CF, flags.cf);
        self.engine.cpu.rflags.set(Flags::ZF, flags.zf);
        self.engine.cpu.rflags.set(Flags::SF, flags.sf);
        self.engine.cpu.rflags.set(Flags::OF, flags.of);
        self.engine.cpu.rflags.remove(Flags::AF);
        self.engine.cpu.rflags.remove(Flags::PF);
    }

    /// One `PCMPxSTRx`, told where its lengths come from, which encoding it
    /// arrived through, and which of the two results it writes.
    ///
    /// Twelve `Code` forms across eight `Mnemonic`s reach this. Everything they
    /// share — the operand decode, the aggregation core, the flag rules, the
    /// index and mask writes — is shared here rather than copied, because the
    /// three axes below are genuinely all that differ between them, and a copy
    /// of the rest would only be somewhere else for it to be wrong.
    fn pcmpstr(
        &mut self,
        inst: &Instruction,
        lengths: StringLengths,
        enc: StringEncoding,
        result: StringResult,
    ) -> Result<()> {
        let (src1, src2, imm8) = self.pcmpstr_operands(inst)?;
        let (len1, len2) = match lengths {
            StringLengths::Implicit => pcmpstr_implicit_lengths(src1, src2, imm8),
            StringLengths::Explicit { bits } => self.pcmpstr_explicit_lengths(imm8, bits),
        };
        let (int_res2, flags) = pcmpstr_core(src1, src2, len1, len2, imm8);
        match result {
            StringResult::Index => self.pcmpstr_write_index(int_res2, imm8),
            StringResult::Mask => self.pcmpstr_write_mask(int_res2, imm8, enc)?,
        }
        self.pcmpstr_set_flags(flags);
        Ok(())
    }

    /// PCMPISTRI: Packed Compare Implicit Length Strings, Return Index.
    /// Format: PCMPISTRI xmm1, xmm2/m128, imm8. Result → ECX.
    pub(crate) fn execute_pcmpistri(&mut self, inst: &Instruction) -> Result<()> {
        self.pcmpstr(
            inst,
            StringLengths::Implicit,
            StringEncoding::Legacy,
            StringResult::Index,
        )
    }

    /// PCMPESTRI: Packed Compare Explicit Length Strings, Return Index.
    /// Lengths come from EAX (src1) and EDX (src2). Result → ECX.
    pub(crate) fn execute_pcmpestri(&mut self, inst: &Instruction) -> Result<()> {
        self.pcmpstr(
            inst,
            StringLengths::Explicit { bits: 32 },
            StringEncoding::Legacy,
            StringResult::Index,
        )
    }

    /// PCMPESTRI with REX.W — a **separate iced `Mnemonic`**, not a wider
    /// operand on `Pcmpestri`, which is why the arm above never caught it. The
    /// lengths come from the whole of RAX and RDX; see
    /// [`pcmpstr_explicit_lengths`](Self::pcmpstr_explicit_lengths).
    pub(crate) fn execute_pcmpestri64(&mut self, inst: &Instruction) -> Result<()> {
        self.pcmpstr(
            inst,
            StringLengths::Explicit { bits: 64 },
            StringEncoding::Legacy,
            StringResult::Index,
        )
    }

    /// PCMPISTRM: Packed Compare Implicit Length Strings, Return Mask.
    /// Result → XMM0, with YMM0[255:128] preserved.
    pub(crate) fn execute_pcmpistrm(&mut self, inst: &Instruction) -> Result<()> {
        self.pcmpstr(
            inst,
            StringLengths::Implicit,
            StringEncoding::Legacy,
            StringResult::Mask,
        )
    }

    /// PCMPESTRM: Packed Compare Explicit Length Strings, Return Mask.
    /// Lengths come from EAX (src1) and EDX (src2). Result → XMM0.
    pub(crate) fn execute_pcmpestrm(&mut self, inst: &Instruction) -> Result<()> {
        self.pcmpstr(
            inst,
            StringLengths::Explicit { bits: 32 },
            StringEncoding::Legacy,
            StringResult::Mask,
        )
    }

    /// PCMPESTRM with REX.W: RAX/RDX read as 64-bit lengths. The `64` twin of
    /// [`execute_pcmpestrm`](Self::execute_pcmpestrm), and its own `Mnemonic`.
    pub(crate) fn execute_pcmpestrm64(&mut self, inst: &Instruction) -> Result<()> {
        self.pcmpstr(
            inst,
            StringLengths::Explicit { bits: 64 },
            StringEncoding::Legacy,
            StringResult::Mask,
        )
    }

    /// VPCMPISTRI — the VEX encoding of `PCMPISTRI`. It writes ECX and the
    /// flags and no vector state at all, so it is its legacy original exactly;
    /// see [`StringEncoding`] for why that is still spelled out.
    pub(crate) fn execute_vpcmpistri(&mut self, inst: &Instruction) -> Result<()> {
        self.pcmpstr(
            inst,
            StringLengths::Implicit,
            StringEncoding::Vex,
            StringResult::Index,
        )
    }

    /// VPCMPESTRI — the VEX encoding of `PCMPESTRI`, lengths from EAX/EDX.
    pub(crate) fn execute_vpcmpestri(&mut self, inst: &Instruction) -> Result<()> {
        self.pcmpstr(
            inst,
            StringLengths::Explicit { bits: 32 },
            StringEncoding::Vex,
            StringResult::Index,
        )
    }

    /// VPCMPESTRI with REX.W — lengths from RAX/RDX.
    pub(crate) fn execute_vpcmpestri64(&mut self, inst: &Instruction) -> Result<()> {
        self.pcmpstr(
            inst,
            StringLengths::Explicit { bits: 64 },
            StringEncoding::Vex,
            StringResult::Index,
        )
    }

    /// VPCMPISTRM — the VEX encoding of `PCMPISTRM`, and **not** that
    /// instruction with a `V` in front: it writes the same mask into XMM0 and
    /// then zeroes YMM0[255:128], which the legacy form leaves alone.
    pub(crate) fn execute_vpcmpistrm(&mut self, inst: &Instruction) -> Result<()> {
        self.pcmpstr(
            inst,
            StringLengths::Implicit,
            StringEncoding::Vex,
            StringResult::Mask,
        )
    }

    /// VPCMPESTRM — the VEX encoding of `PCMPESTRM`, lengths from EAX/EDX, and
    /// the same upper-lane zeroing as
    /// [`execute_vpcmpistrm`](Self::execute_vpcmpistrm).
    pub(crate) fn execute_vpcmpestrm(&mut self, inst: &Instruction) -> Result<()> {
        self.pcmpstr(
            inst,
            StringLengths::Explicit { bits: 32 },
            StringEncoding::Vex,
            StringResult::Mask,
        )
    }

    /// VPCMPESTRM with REX.W — lengths from RAX/RDX, upper lane zeroed.
    pub(crate) fn execute_vpcmpestrm64(&mut self, inst: &Instruction) -> Result<()> {
        self.pcmpstr(
            inst,
            StringLengths::Explicit { bits: 64 },
            StringEncoding::Vex,
            StringResult::Mask,
        )
    }
}

/// Which encoding one of the `PCMPxSTRx` handlers was reached through.
///
/// It decides exactly one thing, and only for the `M` (mask) forms: the legacy
/// SSE4.2 encodings write XMM0 and leave YMM0[255:128] as they found it, while
/// `VPCMPESTRM`/`VPCMPISTRM` zero it, which is the general VEX.128 rule. The
/// `I` (index) forms write ECX and the flags and no vector state at all, so for
/// them the two encodings really are the same instruction.
///
/// It is a parameter rather than a second copy of the body because the mask
/// expansion, the flag rules and the length handling are identical either way.
/// But it is deliberately not left implicit: routing a VEX form into the legacy
/// write would be right about the mask and wrong about 128 bits, silently —
/// which is a wrong answer rather than an honest halt, and so the failure this
/// project keeps removing.
#[derive(Clone, Copy, PartialEq, Eq)]
enum StringEncoding {
    Legacy,
    Vex,
}

/// Where a `PCMPxSTRx` form gets the two string lengths it compares over.
#[derive(Clone, Copy, PartialEq, Eq)]
enum StringLengths {
    /// The `I` forms: a null element ends the string, so the lengths come out
    /// of the operands themselves.
    Implicit,
    /// The `E` forms: an explicit signed length in EAX/EDX (`bits == 32`) or,
    /// under REX.W, in RAX/RDX (`bits == 64`).
    Explicit { bits: u32 },
}

/// Which result a `PCMPxSTRx` form writes: the `I` forms an index into ECX, the
/// `M` forms a mask into XMM0. Both also write the flags.
#[derive(Clone, Copy, PartialEq, Eq)]
enum StringResult {
    Index,
    Mask,
}

/// The subset of RFLAGS that PCMPxSTRx computes. AF and PF are cleared
/// separately by the caller.
pub(crate) struct StringFlags {
    pub cf: bool,
    pub zf: bool,
    pub sf: bool,
    pub of: bool,
}

/// Number of elements in the 128-bit window for this data format: 16 for the
/// byte formats (imm8[0]=0), 8 for the word formats (imm8[0]=1).
fn pcmpstr_elem_count(imm8: u8) -> usize {
    if imm8 & 0x01 == 0 { 16 } else { 8 }
}

/// Implicit valid lengths (ISTR forms): scan each operand for the first null
/// element (byte or word per imm8[0]); the length is that element's index, or
/// the element count if there is no null in the window.
fn pcmpstr_implicit_lengths(xmm1: u128, xmm2: u128, imm8: u8) -> (usize, usize) {
    let n = pcmpstr_elem_count(imm8);
    let elt_size = 16 / n;
    let scan = |data: u128| -> usize {
        for i in 0..n {
            let elem = if elt_size == 1 {
                (data >> (i * 8)) & 0xFF
            } else {
                (data >> (i * 16)) & 0xFFFF
            };
            if elem == 0 {
                return i;
            }
        }
        n
    };
    (scan(xmm1), scan(xmm2))
}

/// Shared PCMPxSTRx core: given the two 128-bit operands and their EXPLICIT
/// valid lengths, compute IntRes2 (the polarity-adjusted intermediate result,
/// up to 16 bits) and the CF/ZF/SF/OF flag values. The output form (index vs
/// mask, and how IntRes2 is rendered) is applied by the caller.
fn pcmpstr_core(xmm1: u128, xmm2: u128, len1: usize, len2: usize, imm8: u8) -> (u32, StringFlags) {
    // imm8[1:0]: element format. 00=unsigned byte, 01=unsigned word,
    // 10=signed byte, 11=signed word.
    let fmt = imm8 & 0x03;
    let elt_size: usize = if fmt == 0b00 || fmt == 0b10 { 1 } else { 2 };
    let signed = fmt == 0b10 || fmt == 0b11;
    let n: usize = 16 / elt_size;

    // imm8[3:2]: aggregation operation. imm8[5:4]: polarity.
    let agg = (imm8 >> 2) & 0x03;
    let polarity = (imm8 >> 4) & 0x03;

    let extract = |data: u128, i: usize| -> i64 {
        if elt_size == 1 {
            let byte = ((data >> (i * 8)) & 0xFF) as u8;
            if signed {
                byte as i8 as i64
            } else {
                byte as i64
            }
        } else {
            let word = ((data >> (i * 16)) & 0xFFFF) as u16;
            if signed {
                word as i16 as i64
            } else {
                word as i64
            }
        }
    };

    let a: Vec<i64> = (0..n).map(|i| extract(xmm1, i)).collect();
    let b: Vec<i64> = (0..n).map(|i| extract(xmm2, i)).collect();

    // Valid lengths are supplied explicitly by the caller (implicit forms
    // pass the null-scan result; explicit forms pass the saturated EAX/EDX).
    let la = len1;
    let lb = len2;

    // IntRes1: bit j set per the aggregation operation.
    //
    // Equal Any, Ranges and Equal Ordered all compare against elements of
    // `b` (xmm2/src2), and a `b` position at or beyond `lb` is not real
    // string data — it never contributes a match, however the raw byte
    // happens to compare. This is *not* spelled out by a naive reading of
    // the SDM's per-mode formulas (which look like they scan the full
    // n-element window), but the hardware oracle in
    // `tests/differential/strings.rs` disagreed with a first
    // implementation that scanned the whole window, on real inputs where
    // `lb` was short and the tail of `b` happened to collide with a valid
    // `a` element or range. Equal Each does not need this: its formula
    // already gates every position on `i < la`/`i < lb` directly.
    let mut int_res1: u32 = 0;
    match agg {
        0b00 => {
            // Equal Any: bit j set if b[j] is itself valid (j < lb) and
            // matches any of a[0..la].
            for (j, &bj) in b.iter().enumerate() {
                if j < lb && a[..la].contains(&bj) {
                    int_res1 |= 1 << j;
                }
            }
        }
        0b01 => {
            // Ranges: a[0..la] read as (lo, hi) pairs; bit j set if b[j]
            // is valid (j < lb) and falls within any pair.
            let mut k = 0;
            while 2 * k + 1 < la {
                let (lo, hi) = (a[2 * k], a[2 * k + 1]);
                for (j, &bj) in b.iter().enumerate() {
                    if j < lb && bj >= lo && bj <= hi {
                        int_res1 |= 1 << j;
                    }
                }
                k += 1;
            }
        }
        0b10 => {
            // Equal Each: positional compare; a position past both strings'
            // valid length is a vacuous match.
            for i in 0..n {
                let (va, vb) = (i < la, i < lb);
                let bit = (!va && !vb) || (va == vb && a[i] == b[i]);
                if bit {
                    int_res1 |= 1 << i;
                }
            }
        }
        0b11 => {
            // Equal Ordered (substring search): bit j set unless some
            // element of a[0..la] contradicts b starting at j. Running
            // past the 16-byte register window (j+k >= n) is a vacuous
            // pass, per the SDM; running past b's own implicit length
            // while still inside the window (lb <= j+k < n) is real
            // register data past the string's end and is treated as a
            // forced mismatch, same as Equal Any/Ranges above.
            for j in 0..n {
                let mismatch = (0..la).any(|k| {
                    let idx = j + k;
                    idx < n && (idx >= lb || a[k] != b[idx])
                });
                if !mismatch {
                    int_res1 |= 1 << j;
                }
            }
        }
        _ => unreachable!("2-bit field"),
    }

    let mask: u32 = if n == 16 { 0xFFFF } else { 0x00FF };
    int_res1 &= mask;

    // IntRes2: IntRes1 with polarity applied.
    let int_res2 = match polarity {
        0b00 | 0b10 => int_res1,
        0b01 => (!int_res1) & mask,
        0b11 => {
            let mut r = 0u32;
            for i in 0..n {
                let bit = (int_res1 >> i) & 1;
                let out = if i < lb { bit ^ 1 } else { bit };
                r |= out << i;
            }
            r
        }
        _ => unreachable!("2-bit field"),
    };

    let flags = StringFlags {
        cf: int_res2 != 0,
        zf: lb < n,
        sf: la < n,
        of: int_res2 & 1 != 0,
    };

    (int_res2, flags)
}
