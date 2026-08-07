use crate::engine::ExecutionContext;
use crate::error::{EmulatorError, Result};
use crate::memory::MemoryTrait;
use crate::{EngineMode, Flags, HookManager, Register};
use super::mask_to_width;
use iced_x86::{Code, Instruction, OpKind};

/// Byte width of the offset half of a far pointer, or `None` if `inst` is not
/// a far branch.
///
/// Both halves of the decision live here so `execute_jmp` and `execute_call`
/// agree on what counts as far: the direct `ptr16:16`/`ptr16:32` immediates
/// show up as a `FarBranch*` operand kind, while the indirect `m16:16`,
/// `m16:32` and `m16:64` forms are ordinary memory operands distinguishable
/// only by opcode.
fn far_offset_width(inst: &Instruction) -> Option<usize> {
    match inst.op_kind(0) {
        OpKind::FarBranch16 => Some(2),
        OpKind::FarBranch32 => Some(4),
        _ => match inst.code() {
            Code::Jmp_m1616 | Code::Call_m1616 => Some(2),
            Code::Jmp_m1632 | Code::Call_m1632 => Some(4),
            Code::Jmp_m1664 | Code::Call_m1664 => Some(8),
            _ => None,
        },
    }
}

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    /// Resolve a far branch's `selector:offset` pair.
    ///
    /// For the indirect forms the offset occupies the low `width` bytes of the
    /// memory operand and the selector the two bytes immediately above it.
    fn read_far_pointer(&mut self, inst: &Instruction, width: usize) -> Result<(u16, u64)> {
        match inst.op_kind(0) {
            OpKind::FarBranch16 => Ok((inst.far_branch_selector(), inst.far_branch16() as u64)),
            OpKind::FarBranch32 => Ok((inst.far_branch_selector(), inst.far_branch32() as u64)),
            OpKind::Memory => {
                let addr = self.effective_address(inst, 0)?;
                let offset = self.read_memory_sized(addr, width)?;
                let selector = self.read_memory_sized(addr.wrapping_add(width as u64), 2)? as u16;
                Ok((selector, offset))
            }
            kind => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported far branch operand kind: {:?}",
                kind
            ))),
        }
    }

    /// Load a new CS selector for a far transfer.
    ///
    /// The emulator has no GDT/LDT, and `step()` fetches straight from RIP
    /// without adding `CS.base` — RIP is the linear address everywhere else in
    /// the engine. So the selector is recorded for consumers that care (a
    /// tracer reading `cpu.segments.cs`), but no descriptor is loaded and
    /// `CS.base`/limit/attributes are left alone. Under the flat model every
    /// real target already has base 0.
    fn load_cs_selector(&mut self, selector: u16) {
        self.engine.cpu.segments.cs.selector = selector;
    }

    /// `JMP ptr16:x` / `JMP m16:x`: CS <- selector, (E|R)IP <- offset.
    fn execute_jmp_far(&mut self, inst: &Instruction, width: usize) -> Result<()> {
        let (selector, offset) = self.read_far_pointer(inst, width)?;
        self.load_cs_selector(selector);
        self.engine.cpu.write_reg(Register::RIP, offset);
        Ok(())
    }

    /// `CALL ptr16:x` / `CALL m16:x`: push CS, push the return offset, then
    /// transfer. Each push is one operand-sized slot, so a 32-bit far call
    /// moves the stack pointer by 8 and CS lands zero-extended at the higher
    /// address.
    fn execute_call_far(&mut self, inst: &Instruction, width: usize) -> Result<()> {
        let (selector, offset) = self.read_far_pointer(inst, width)?;

        let sp_width = self.engine.stack_width();
        let old_cs = self.engine.cpu.segments.cs.selector;
        let mut sp = mask_to_width(self.engine.cpu.read_reg(Register::RSP), sp_width);

        sp = mask_to_width(sp.wrapping_sub(width as u64), sp_width);
        self.write_memory_sized(sp, old_cs as u64, width)?;

        sp = mask_to_width(sp.wrapping_sub(width as u64), sp_width);
        self.write_memory_sized(sp, mask_to_width(inst.next_ip(), width), width)?;

        self.engine.cpu.write_reg(Register::RSP, sp);
        self.load_cs_selector(selector);
        self.engine.cpu.write_reg(Register::RIP, offset);
        Ok(())
    }

    /// `RETF` / `RETF imm16`: pop the offset, then the selector from the slot
    /// above it, then release the optional immediate on top of both.
    pub(crate) fn execute_retf(&mut self, inst: &Instruction) -> Result<()> {
        // The far return's operand size is carried by the opcode, not the
        // engine mode: in 64-bit mode a bare `CB` is still `Retfd`, and only
        // REX.W promotes it to 8-byte slots.
        let slot = match inst.code() {
            Code::Retfw | Code::Retfw_imm16 => 2,
            Code::Retfd | Code::Retfd_imm16 => 4,
            Code::Retfq | Code::Retfq_imm16 => 8,
            code => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Unsupported far return encoding: {:?}",
                    code
                )));
            }
        };

        let sp_width = self.engine.stack_width();
        let sp = mask_to_width(self.engine.cpu.read_reg(Register::RSP), sp_width);

        let offset = self.read_memory_sized(sp, slot)?;
        let selector = self.read_memory_sized(sp.wrapping_add(slot as u64), slot)? as u16;

        let mut new_sp = sp.wrapping_add(2 * slot as u64);
        if inst.op_count() > 0 {
            new_sp = new_sp.wrapping_add(self.read_operand(inst, 0)?);
        }
        self.engine
            .cpu
            .write_reg(Register::RSP, mask_to_width(new_sp, sp_width));

        self.load_cs_selector(selector);
        self.engine.cpu.write_reg(Register::RIP, offset);
        Ok(())
    }

    /// Port I/O — IN, OUT and the string forms.
    ///
    /// Every one of them raises #GP when CPL exceeds IOPL, which is the case
    /// for the whole of user mode on any ordinary process: IOPL is 0 and code
    /// runs at 3. There is no port space to model and no correct answer to
    /// return; reporting the fault is the answer.
    pub(crate) fn execute_port_io(&mut self, inst: &Instruction) -> Result<()> {
        Err(EmulatorError::FaultsInUserMode(format!(
            "{:?} (#GP: I/O privilege level)",
            inst.mnemonic()
        )))
    }

    /// INTO: trap to the overflow vector, but *only* if OF is set.
    ///
    /// With OF clear it does nothing at all and execution falls through, which
    /// is why this is a real handler rather than an unconditional fault — that
    /// half is ordinary, emulable behaviour and reporting it as a fault would
    /// be wrong. Only the OF-set half raises #OF, which this engine does not
    /// deliver.
    ///
    /// 64-bit mode does not have this instruction; the opcode is invalid there
    /// and never decodes to it.
    pub(crate) fn execute_into(&mut self) -> Result<()> {
        if self.engine.cpu.rflags.contains(Flags::OF) {
            return Err(EmulatorError::FaultsInUserMode(
                "INTO with OF set (#OF trap)".to_string(),
            ));
        }
        Ok(())
    }

    /// IRET/IRETD/IRETQ: return from an interrupt handler.
    ///
    /// Reaching one in a user-mode trace means either that the trace is
    /// somewhere a real run never goes, or that an exception frame was
    /// delivered that this engine did not build. Either way the honest report
    /// is the fault, not a guess at what the stack held.
    pub(crate) fn execute_iret(&mut self, inst: &Instruction) -> Result<()> {
        Err(EmulatorError::FaultsInUserMode(format!(
            "{:?} outside an interrupt handler (#GP)",
            inst.mnemonic()
        )))
    }

    pub(crate) fn execute_call(&mut self, inst: &Instruction) -> Result<()> {
        if let Some(width) = far_offset_width(inst) {
            return self.execute_call_far(inst, width);
        }

        let width = self.engine.stack_width();

        // Push return address onto stack
        let return_addr = inst.next_ip();
        let sp = mask_to_width(self.engine.cpu.read_reg(Register::RSP), width);
        let new_sp = mask_to_width(sp.wrapping_sub(width as u64), width);
        self.engine.cpu.write_reg(Register::RSP, new_sp);
        self.write_memory_sized(new_sp, return_addr, width)?;

        // Get target address (handles NearBranch16/32/64, Memory, and Register operands)
        let target = self.read_operand(inst, 0)?;

        // Update RIP to target
        self.engine.cpu.write_reg(Register::RIP, target);
        Ok(())
    }

    pub(crate) fn execute_jcc(&mut self, inst: &Instruction, condition: bool) -> Result<()> {
        if condition {
            let target = self.read_operand(inst, 0)?;
            self.engine.cpu.write_reg(Register::RIP, target);
        }
        Ok(())
    }

    pub(crate) fn execute_jmp(&mut self, inst: &Instruction) -> Result<()> {
        if let Some(width) = far_offset_width(inst) {
            return self.execute_jmp_far(inst, width);
        }

        let target = self.read_operand(inst, 0)?;
        self.engine.cpu.write_reg(Register::RIP, target);
        Ok(())
    }

    pub(crate) fn execute_ret(&mut self, inst: &Instruction) -> Result<()> {
        let width = self.engine.stack_width();

        // Pop return address from stack
        let sp = mask_to_width(self.engine.cpu.read_reg(Register::RSP), width);
        let return_addr = self.read_memory_sized(sp, width)?;
        let mut new_sp = sp.wrapping_add(width as u64);

        // Handle ret with immediate (ret imm16) - adjust stack pointer by additional amount
        if inst.op_count() > 0 {
            let imm = self.read_operand(inst, 0)?;
            new_sp = new_sp.wrapping_add(imm);
        }
        self.engine
            .cpu
            .write_reg(Register::RSP, mask_to_width(new_sp, width));

        // Jump to return address
        self.engine.cpu.write_reg(Register::RIP, return_addr);
        Ok(())
    }

    /// JCXZ / JECXZ / JRCXZ: branch when the counter register is zero.
    ///
    /// Which slice of RCX is consulted comes from the mnemonic, since the
    /// address-size prefix — not the CPU mode — selects it.
    pub(crate) fn execute_jcxz(&mut self, inst: &Instruction, counter_width: usize) -> Result<()> {
        let counter = self.engine.cpu.read_reg(Register::RCX);
        let masked = mask_to_width(counter, counter_width);

        if masked == 0 {
            self.engine.cpu.rip = inst.near_branch_target();
        }
        Ok(())
    }

    pub(crate) fn execute_loop(&mut self, inst: &Instruction) -> Result<()> {
        // LOOP: Decrement RCX/ECX and jump if not zero
        // Get address mode to determine if using RCX or ECX
        let address_size = match self.engine.mode {
            EngineMode::Mode64 => 8, // Use RCX in 64-bit mode
            EngineMode::Mode32 => 4, // Use ECX in 32-bit mode
            EngineMode::Mode16 => 2, // Use CX in 16-bit mode
        };

        let counter_reg = Register::RCX;
        let counter_value = self.engine.cpu.read_reg(counter_reg);

        // Decrement counter based on address size
        let new_counter = match address_size {
            8 => counter_value.wrapping_sub(1),
            4 => {
                (counter_value & 0xFFFFFFFF00000000)
                    | ((counter_value as u32).wrapping_sub(1) as u64)
            }
            2 => {
                (counter_value & 0xFFFFFFFFFFFF0000)
                    | ((counter_value as u16).wrapping_sub(1) as u64)
            }
            _ => unreachable!(),
        };

        self.engine.cpu.write_reg(counter_reg, new_counter);

        // Check if counter is zero (based on address size)
        let counter_zero = match address_size {
            8 => new_counter == 0,
            4 => (new_counter as u32) == 0,
            2 => (new_counter as u16) == 0,
            _ => unreachable!(),
        };

        // Jump if counter is not zero
        if !counter_zero {
            let target_address = inst.near_branch_target();
            self.engine.cpu.rip = target_address;
        }

        Ok(())
    }

    pub(crate) fn execute_loope(&mut self, inst: &Instruction) -> Result<()> {
        // LOOPE: Decrement RCX/ECX and jump if not zero AND ZF=1
        let address_size = match self.engine.mode {
            EngineMode::Mode64 => 8,
            EngineMode::Mode32 => 4,
            EngineMode::Mode16 => 2,
        };

        let counter_reg = Register::RCX;
        let counter_value = self.engine.cpu.read_reg(counter_reg);

        // Decrement counter
        let new_counter = match address_size {
            8 => counter_value.wrapping_sub(1),
            4 => {
                (counter_value & 0xFFFFFFFF00000000)
                    | ((counter_value as u32).wrapping_sub(1) as u64)
            }
            2 => {
                (counter_value & 0xFFFFFFFFFFFF0000)
                    | ((counter_value as u16).wrapping_sub(1) as u64)
            }
            _ => unreachable!(),
        };

        self.engine.cpu.write_reg(counter_reg, new_counter);

        // Check conditions
        let counter_zero = match address_size {
            8 => new_counter == 0,
            4 => (new_counter as u32) == 0,
            2 => (new_counter as u16) == 0,
            _ => unreachable!(),
        };

        let zero_flag_set = self.engine.cpu.rflags.contains(Flags::ZF);

        // Jump if counter is not zero AND zero flag is set
        if !counter_zero && zero_flag_set {
            let target_address = inst.near_branch_target();
            self.engine.cpu.rip = target_address;
        }

        Ok(())
    }

    pub(crate) fn execute_loopne(&mut self, inst: &Instruction) -> Result<()> {
        // LOOPNE: Decrement RCX/ECX and jump if not zero AND ZF=0
        let address_size = match self.engine.mode {
            EngineMode::Mode64 => 8,
            EngineMode::Mode32 => 4,
            EngineMode::Mode16 => 2,
        };

        let counter_reg = Register::RCX;
        let counter_value = self.engine.cpu.read_reg(counter_reg);

        // Decrement counter
        let new_counter = match address_size {
            8 => counter_value.wrapping_sub(1),
            4 => {
                (counter_value & 0xFFFFFFFF00000000)
                    | ((counter_value as u32).wrapping_sub(1) as u64)
            }
            2 => {
                (counter_value & 0xFFFFFFFFFFFF0000)
                    | ((counter_value as u16).wrapping_sub(1) as u64)
            }
            _ => unreachable!(),
        };

        self.engine.cpu.write_reg(counter_reg, new_counter);

        // Check conditions
        let counter_zero = match address_size {
            8 => new_counter == 0,
            4 => (new_counter as u32) == 0,
            2 => (new_counter as u16) == 0,
            _ => unreachable!(),
        };

        let zero_flag_clear = !self.engine.cpu.rflags.contains(Flags::ZF);

        // Jump if counter is not zero AND zero flag is clear
        if !counter_zero && zero_flag_clear {
            let target_address = inst.near_branch_target();
            self.engine.cpu.rip = target_address;
        }

        Ok(())
    }

    pub(crate) fn execute_enter(&mut self, inst: &Instruction) -> Result<()> {
        // ENTER: Create stack frame for procedure
        // Enter imm16, imm8
        // imm16 = size of stack frame, imm8 = nesting level (we'll only implement level 0)

        // Get operands - for ENTER, operands are immediates
        let frame_size = inst.immediate(0);
        let nesting_level = inst.immediate(1) as u8;

        if nesting_level != 0 {
            return Err(EmulatorError::UnsupportedInstruction(format!(
                "ENTER with nesting level {} not supported",
                nesting_level
            )));
        }

        let width = self.engine.stack_width();

        // Push RBP
        let rbp_value = self.engine.cpu.read_reg(Register::RBP);
        let rsp_value = mask_to_width(self.engine.cpu.read_reg(Register::RSP), width);

        // Decrement RSP and store RBP
        let new_rsp = mask_to_width(rsp_value.wrapping_sub(width as u64), width);
        self.write_memory_sized(new_rsp, rbp_value, width)?;
        self.engine.cpu.write_reg(Register::RSP, new_rsp);

        // Set RBP to current RSP
        self.engine.cpu.write_reg(Register::RBP, new_rsp);

        // Allocate space for local variables (subtract frame_size from RSP)
        let final_rsp = mask_to_width(new_rsp.wrapping_sub(frame_size), width);
        self.engine.cpu.write_reg(Register::RSP, final_rsp);

        Ok(())
    }

    pub(crate) fn execute_leave(&mut self, _inst: &Instruction) -> Result<()> {
        // LEAVE: Destroy stack frame before returning
        // Equivalent to: MOV RSP, RBP; POP RBP
        let width = self.engine.stack_width();

        // Set RSP to RBP
        let rbp_value = mask_to_width(self.engine.cpu.read_reg(Register::RBP), width);
        self.engine.cpu.write_reg(Register::RSP, rbp_value);

        // Pop RBP
        let old_rbp = self.read_memory_sized(rbp_value, width)?;
        self.engine.cpu.write_reg(Register::RBP, old_rbp);

        // Increment RSP
        let new_rsp = mask_to_width(rbp_value.wrapping_add(width as u64), width);
        self.engine.cpu.write_reg(Register::RSP, new_rsp);

        Ok(())
    }
}
