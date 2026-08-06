use crate::engine::ExecutionContext;
use crate::error::{EmulatorError, Result};
use crate::memory::MemoryTrait;
use crate::{EngineMode, Flags, HookManager, Register};
use super::mask_to_width;
use iced_x86::Instruction;

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    pub(crate) fn execute_call(&mut self, inst: &Instruction) -> Result<()> {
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
