use super::{mask_to_width, stack_operand_size};
use crate::engine::ExecutionContext;
use crate::error::{EmulatorError, Result};
use crate::memory::MemoryTrait;
use crate::{HookManager, Register};
use iced_x86::{Instruction, OpKind};

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    pub(crate) fn execute_mov(&mut self, inst: &Instruction) -> Result<()> {
        let src_value = self.read_operand(inst, 1)?;
        self.write_operand(inst, 0, src_value)?;
        Ok(())
    }

    pub(crate) fn execute_push(&mut self, inst: &Instruction) -> Result<()> {
        // Read the source before moving SP: `push [esp+4]` addresses off the
        // pre-decrement ESP.
        let value = self.read_operand(inst, 0)?;
        let stack_size = stack_operand_size(inst)?;
        let sp_width = self.engine.stack_width();

        let sp = mask_to_width(self.engine.cpu.read_reg(Register::RSP), sp_width);
        let new_sp = mask_to_width(sp.wrapping_sub(stack_size as u64), sp_width);
        self.engine.cpu.write_reg(Register::RSP, new_sp);

        self.write_memory_sized(new_sp, value, stack_size)?;
        Ok(())
    }

    /// PUSHA/PUSHAD: push AX/EAX, CX, DX, BX, the *original* SP, BP, SI, DI.
    pub(crate) fn execute_pushad(&mut self, inst: &Instruction) -> Result<()> {
        // `stack_pointer_increment` is -32 for PUSHAD and -16 for PUSHAW, so
        // one eighth of it is the per-register slot width.
        let slot = stack_operand_size(inst)? / 8;
        let sp_width = self.engine.stack_width();

        let original_sp = mask_to_width(self.engine.cpu.read_reg(Register::RSP), sp_width);
        let mut sp = original_sp;

        for reg in [
            Register::RAX,
            Register::RCX,
            Register::RDX,
            Register::RBX,
            Register::RSP,
            Register::RBP,
            Register::RSI,
            Register::RDI,
        ] {
            // The SP slot holds the value from before the sequence started.
            let value = if reg == Register::RSP {
                original_sp
            } else {
                self.engine.cpu.try_read_reg(reg)?
            };
            sp = mask_to_width(sp.wrapping_sub(slot as u64), sp_width);
            self.write_memory_sized(sp, value, slot)?;
        }

        self.engine.cpu.write_reg(Register::RSP, sp);
        Ok(())
    }

    /// POPA/POPAD: pop DI, SI, BP, (discard the saved SP), BX, DX, CX, AX.
    pub(crate) fn execute_popad(&mut self, inst: &Instruction) -> Result<()> {
        let slot = stack_operand_size(inst)? / 8;
        let sp_width = self.engine.stack_width();

        let mut sp = mask_to_width(self.engine.cpu.read_reg(Register::RSP), sp_width);

        for reg in [
            Register::RDI,
            Register::RSI,
            Register::RBP,
            Register::RSP,
            Register::RBX,
            Register::RDX,
            Register::RCX,
            Register::RAX,
        ] {
            let value = self.read_memory_sized(sp, slot)?;
            sp = mask_to_width(sp.wrapping_add(slot as u64), sp_width);
            // The saved SP slot is read but discarded; SP ends up past the
            // whole block regardless of what was stored there.
            if reg != Register::RSP {
                self.write_reg_sized(reg, value, slot);
            }
        }

        self.engine.cpu.write_reg(Register::RSP, sp);
        Ok(())
    }

    /// Write `value` into `reg`, narrowed to `slot` bytes so the 16-bit POPA
    /// form leaves the upper half of each register intact.
    fn write_reg_sized(&mut self, reg: Register, value: u64, slot: usize) {
        if slot >= 8 {
            self.engine.cpu.write_reg(reg, value);
            return;
        }
        let mask = (1u64 << (slot * 8)) - 1;
        let current = self.engine.cpu.read_reg(reg);
        // A 32-bit write zero-extends, matching how the engine models EAX/RAX.
        let merged = if slot == 4 {
            value & mask
        } else {
            (current & !mask) | (value & mask)
        };
        self.engine.cpu.write_reg(reg, merged);
    }

    pub(crate) fn execute_lea(&mut self, inst: &Instruction) -> Result<()> {
        // LEA (Load Effective Address) calculates the memory address but doesn't actually access memory
        let address = self.calculate_memory_address(inst, 1)?;
        self.write_operand(inst, 0, address)?;
        Ok(())
    }

    pub(crate) fn execute_pop(&mut self, inst: &Instruction) -> Result<()> {
        let stack_size = stack_operand_size(inst)?;
        let sp_width = self.engine.stack_width();

        let sp = mask_to_width(self.engine.cpu.read_reg(Register::RSP), sp_width);
        let value = self.read_memory_sized(sp, stack_size)?;

        // SP moves before the destination is written, so `pop [esp+8]`
        // addresses off the post-increment ESP and `pop esp` keeps the popped
        // value rather than the incremented one.
        let new_sp = mask_to_width(sp.wrapping_add(stack_size as u64), sp_width);
        self.engine.cpu.write_reg(Register::RSP, new_sp);

        self.write_operand(inst, 0, value)?;
        Ok(())
    }

    pub(crate) fn execute_movsxd(&mut self, inst: &Instruction) -> Result<()> {
        // MOVSXD: Move with sign extension from 32-bit to 64-bit
        let src_value = self.read_operand(inst, 1)? as u32; // Read as 32-bit
        let result = src_value as i32 as i64 as u64; // Sign extend to 64-bit

        // Write 64-bit result to destination
        self.write_operand(inst, 0, result)?;
        Ok(())
    }

    pub(crate) fn execute_movzx(&mut self, inst: &Instruction) -> Result<()> {
        // MOVZX: Move with zero extension
        let src_value = self.read_operand(inst, 1)?;
        let src_size = self.get_operand_size_from_instruction(inst, 1)?;

        // Zero extend based on source size
        let result = match src_size {
            1 => src_value & 0xFF,   // byte to word/dword/qword
            2 => src_value & 0xFFFF, // word to dword/qword
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Invalid MOVZX source size: {}",
                    src_size
                )));
            }
        };

        // Write result to destination (automatically zero-extends to full register size)
        self.write_operand(inst, 0, result)?;
        Ok(())
    }

    pub(crate) fn execute_movsx(&mut self, inst: &Instruction) -> Result<()> {
        // MOVSX: Move with sign extension
        let src_value = self.read_operand(inst, 1)?;
        let src_size = self.get_operand_size_from_instruction(inst, 1)?;

        // Sign extend based on source size
        let result = match src_size {
            1 => ((src_value as i8) as i64) as u64, // byte to word/dword/qword (sign extend)
            2 => ((src_value as i16) as i64) as u64, // word to dword/qword (sign extend)
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Invalid MOVSX source size: {}",
                    src_size
                )));
            }
        };

        // Write result to destination
        self.write_operand(inst, 0, result)?;
        Ok(())
    }

    pub(crate) fn execute_vmovdqu(&mut self, inst: &Instruction) -> Result<()> {
        // VMOVDQU: Vector Move Unaligned Packed Integer Values (256-bit)
        // Can move from YMM to memory, memory to YMM, or YMM to YMM

        match (inst.op_kind(0), inst.op_kind(1)) {
            (OpKind::Register, OpKind::Memory) => {
                // ymm, [mem] - load from memory to YMM register
                let src_data = self.read_ymm_memory(inst, 1)?;
                let dst_reg = self.convert_register(inst.op_register(0))?;
                self.engine.cpu.try_write_ymm(dst_reg, src_data)?;
                Ok(())
            }
            (OpKind::Memory, OpKind::Register) => {
                // [mem], ymm - store from YMM register to memory
                let src_reg = self.convert_register(inst.op_register(1))?;
                let src_data = self.engine.cpu.try_read_ymm(src_reg)?;
                self.write_ymm_memory(inst, 0, src_data)?;
                Ok(())
            }
            (OpKind::Register, OpKind::Register) => {
                // ymm, ymm - move YMM register to YMM register
                let src_reg = self.convert_register(inst.op_register(1))?;
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let src_data = self.engine.cpu.try_read_ymm(src_reg)?;
                self.engine.cpu.try_write_ymm(dst_reg, src_data)?;
                Ok(())
            }
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported VMOVDQU operand types: {:?}, {:?}",
                inst.op_kind(0),
                inst.op_kind(1)
            ))),
        }
    }

    pub(crate) fn execute_vmovdqa(&mut self, inst: &Instruction) -> Result<()> {
        // VMOVDQA: Vector Move Aligned Packed Integer Values (256-bit)
        // Same as VMOVDQU but requires 32-byte alignment (we'll ignore alignment for now)
        match (inst.op_kind(0), inst.op_kind(1)) {
            (OpKind::Register, OpKind::Memory) => {
                // ymm, [mem] - load from memory to YMM register
                let src_data = self.read_ymm_memory(inst, 1)?;
                let dst_reg = self.convert_register(inst.op_register(0))?;
                self.engine.cpu.try_write_ymm(dst_reg, src_data)?;
                Ok(())
            }
            (OpKind::Memory, OpKind::Register) => {
                // [mem], ymm - store from YMM register to memory
                let src_reg = self.convert_register(inst.op_register(1))?;
                let src_data = self.engine.cpu.try_read_ymm(src_reg)?;
                self.write_ymm_memory(inst, 0, src_data)?;
                Ok(())
            }
            (OpKind::Register, OpKind::Register) => {
                // ymm, ymm - move YMM register to YMM register
                let src_reg = self.convert_register(inst.op_register(1))?;
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let src_data = self.engine.cpu.try_read_ymm(src_reg)?;
                self.engine.cpu.try_write_ymm(dst_reg, src_data)?;
                Ok(())
            }
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported VMOVDQA operand types: {:?}, {:?}",
                inst.op_kind(0),
                inst.op_kind(1)
            ))),
        }
    }

    pub(crate) fn execute_movups(&mut self, inst: &Instruction) -> Result<()> {
        // MOVUPS: Move Unaligned Packed Single Precision Floating-Point Values (128-bit SSE)
        match (inst.op_kind(0), inst.op_kind(1)) {
            (OpKind::Register, OpKind::Memory) => {
                // xmm, [mem] - load from memory to XMM register
                let addr = self.calculate_memory_address(inst, 1)?;
                let src_data = self.read_memory_128(addr)?;
                let dst_reg = self.convert_register(inst.op_register(0))?;
                self.engine.cpu.try_write_xmm_legacy(dst_reg, src_data)?;
                Ok(())
            }
            (OpKind::Memory, OpKind::Register) => {
                // [mem], xmm - store from XMM register to memory
                let addr = self.calculate_memory_address(inst, 0)?;
                let src_reg = self.convert_register(inst.op_register(1))?;
                let src_data = self.engine.cpu.try_read_xmm(src_reg)?;
                self.write_memory_128(addr, src_data)?;
                Ok(())
            }
            (OpKind::Register, OpKind::Register) => {
                // xmm, xmm - move XMM register to XMM register
                let src_reg = self.convert_register(inst.op_register(1))?;
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let src_data = self.engine.cpu.try_read_xmm(src_reg)?;
                self.engine.cpu.try_write_xmm_legacy(dst_reg, src_data)?;
                Ok(())
            }
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported MOVUPS operand types: {:?}, {:?}",
                inst.op_kind(0),
                inst.op_kind(1)
            ))),
        }
    }

    pub(crate) fn execute_movdqu(&mut self, inst: &Instruction) -> Result<()> {
        // MOVDQU: Move Unaligned Packed Integer Values (128-bit SSE)
        match (inst.op_kind(0), inst.op_kind(1)) {
            (OpKind::Register, OpKind::Memory) => {
                // xmm, [mem] - load from memory to XMM register
                let addr = self.calculate_memory_address(inst, 1)?;
                let src_data = self.read_memory_128(addr)?;
                let dst_reg = self.convert_register(inst.op_register(0))?;
                self.engine.cpu.try_write_xmm_legacy(dst_reg, src_data)?;
                Ok(())
            }
            (OpKind::Memory, OpKind::Register) => {
                // [mem], xmm - store from XMM register to memory
                let addr = self.calculate_memory_address(inst, 0)?;
                let src_reg = self.convert_register(inst.op_register(1))?;
                let src_data = self.engine.cpu.try_read_xmm(src_reg)?;
                self.write_memory_128(addr, src_data)?;
                Ok(())
            }
            (OpKind::Register, OpKind::Register) => {
                // xmm, xmm - move XMM register to XMM register
                let src_reg = self.convert_register(inst.op_register(1))?;
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let src_data = self.engine.cpu.try_read_xmm(src_reg)?;
                self.engine.cpu.try_write_xmm_legacy(dst_reg, src_data)?;
                Ok(())
            }
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported MOVDQU operand types: {:?}, {:?}",
                inst.op_kind(0),
                inst.op_kind(1)
            ))),
        }
    }

    pub(crate) fn execute_movdqa(&mut self, inst: &Instruction) -> Result<()> {
        // MOVDQA: Move Aligned Packed Integer Values (128-bit SSE)
        // Same as MOVDQU but requires 16-byte alignment (we'll ignore alignment for now)
        match (inst.op_kind(0), inst.op_kind(1)) {
            (OpKind::Register, OpKind::Memory) => {
                // xmm, [mem] - load from memory to XMM register
                let addr = self.calculate_memory_address(inst, 1)?;
                let src_data = self.read_memory_128(addr)?;
                let dst_reg = self.convert_register(inst.op_register(0))?;
                self.engine.cpu.try_write_xmm_legacy(dst_reg, src_data)?;
                Ok(())
            }
            (OpKind::Memory, OpKind::Register) => {
                // [mem], xmm - store from XMM register to memory
                let addr = self.calculate_memory_address(inst, 0)?;
                let src_reg = self.convert_register(inst.op_register(1))?;
                let src_data = self.engine.cpu.try_read_xmm(src_reg)?;
                self.write_memory_128(addr, src_data)?;
                Ok(())
            }
            (OpKind::Register, OpKind::Register) => {
                // xmm, xmm - move XMM register to XMM register
                let src_reg = self.convert_register(inst.op_register(1))?;
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let src_data = self.engine.cpu.try_read_xmm(src_reg)?;
                self.engine.cpu.try_write_xmm_legacy(dst_reg, src_data)?;
                Ok(())
            }
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported MOVDQA operand types: {:?}, {:?}",
                inst.op_kind(0),
                inst.op_kind(1)
            ))),
        }
    }

    pub(crate) fn execute_movd(&mut self, inst: &Instruction) -> Result<()> {
        // MOVD: Move 32-bit value between general-purpose register and XMM register
        match (inst.op_kind(0), inst.op_kind(1)) {
            (OpKind::Register, OpKind::Register) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let src_reg = self.convert_register(inst.op_register(1))?;

                // Check if destination is XMM and source is general-purpose
                if matches!(
                    dst_reg,
                    Register::XMM0
                        | Register::XMM1
                        | Register::XMM2
                        | Register::XMM3
                        | Register::XMM4
                        | Register::XMM5
                        | Register::XMM6
                        | Register::XMM7
                        | Register::XMM8
                        | Register::XMM9
                        | Register::XMM10
                        | Register::XMM11
                        | Register::XMM12
                        | Register::XMM13
                        | Register::XMM14
                        | Register::XMM15
                ) {
                    // Moving from general-purpose register to XMM
                    let src_value = self.engine.cpu.try_read_reg(src_reg)? as u32; // Take lower 32 bits
                    // Zero out the XMM register and set the lower 32 bits
                    self.engine
                        .cpu
                        .try_write_xmm_legacy(dst_reg, src_value as u128)?;
                } else if matches!(
                    src_reg,
                    Register::XMM0
                        | Register::XMM1
                        | Register::XMM2
                        | Register::XMM3
                        | Register::XMM4
                        | Register::XMM5
                        | Register::XMM6
                        | Register::XMM7
                        | Register::XMM8
                        | Register::XMM9
                        | Register::XMM10
                        | Register::XMM11
                        | Register::XMM12
                        | Register::XMM13
                        | Register::XMM14
                        | Register::XMM15
                ) {
                    // Moving from XMM register to general-purpose register
                    let src_value = self.engine.cpu.try_read_xmm(src_reg)? as u32; // Take lower 32 bits
                    self.engine.cpu.try_write_reg(dst_reg, src_value as u64)?;
                } else {
                    return Err(EmulatorError::UnsupportedInstruction(
                        "MOVD requires one XMM and one general-purpose register".to_string(),
                    ));
                }
                Ok(())
            }
            (OpKind::Register, OpKind::Memory) => {
                // xmm, [mem] - load 32 bits from memory to XMM register
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let addr = self.calculate_memory_address(inst, 1)?;
                let src_value = self.read_memory_sized(addr, 4)? as u32;
                self.engine
                    .cpu
                    .try_write_xmm_legacy(dst_reg, src_value as u128)?;
                Ok(())
            }
            (OpKind::Memory, OpKind::Register) => {
                // [mem], xmm - store lower 32 bits of XMM register to memory
                let src_reg = self.convert_register(inst.op_register(1))?;
                let addr = self.calculate_memory_address(inst, 0)?;
                let src_value = self.engine.cpu.try_read_xmm(src_reg)? as u32;
                self.write_memory_sized(addr, src_value as u64, 4)?;
                Ok(())
            }
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported MOVD operand types: {:?}, {:?}",
                inst.op_kind(0),
                inst.op_kind(1)
            ))),
        }
    }

    pub(crate) fn execute_movq(&mut self, inst: &Instruction) -> Result<()> {
        // MOVQ: Move 64-bit value between general-purpose register and XMM register
        match (inst.op_kind(0), inst.op_kind(1)) {
            (OpKind::Register, OpKind::Register) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let src_reg = self.convert_register(inst.op_register(1))?;

                // Handle all combinations of XMM and general-purpose registers
                if dst_reg.is_xmm() && src_reg.is_xmm() {
                    // XMM to XMM move - copy lower 64 bits
                    let src_value = self.engine.cpu.try_read_xmm(src_reg)? as u64;
                    self.engine
                        .cpu
                        .try_write_xmm_legacy(dst_reg, src_value as u128)?;
                } else if dst_reg.is_xmm() {
                    // Moving from general-purpose register to XMM
                    let src_value = self.engine.cpu.try_read_reg(src_reg)?; // Take full 64 bits
                    // Zero out the XMM register and set the lower 64 bits
                    self.engine
                        .cpu
                        .try_write_xmm_legacy(dst_reg, src_value as u128)?;
                } else if src_reg.is_xmm() {
                    // Moving from XMM register to general-purpose register
                    let src_value = self.engine.cpu.try_read_xmm(src_reg)? as u64; // Take lower 64 bits
                    self.engine.cpu.try_write_reg(dst_reg, src_value)?;
                } else {
                    return Err(EmulatorError::UnsupportedInstruction(
                        "MOVQ requires at least one XMM register".to_string(),
                    ));
                }
                Ok(())
            }
            (OpKind::Register, OpKind::Memory) => {
                // xmm, [mem] - load 64 bits from memory to XMM register
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let addr = self.calculate_memory_address(inst, 1)?;
                let src_value = self.read_memory_sized(addr, 8)?;
                // Zero upper 64 bits and set lower 64 bits
                self.engine
                    .cpu
                    .try_write_xmm_legacy(dst_reg, src_value as u128)?;
                Ok(())
            }
            (OpKind::Memory, OpKind::Register) => {
                // [mem], xmm - store lower 64 bits of XMM register to memory
                let src_reg = self.convert_register(inst.op_register(1))?;
                let addr = self.calculate_memory_address(inst, 0)?;
                let src_value = self.engine.cpu.try_read_xmm(src_reg)? as u64;
                self.write_memory_sized(addr, src_value, 8)?;
                Ok(())
            }
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported MOVQ operand types: {:?}, {:?}",
                inst.op_kind(0),
                inst.op_kind(1)
            ))),
        }
    }

    pub(crate) fn execute_movaps(&mut self, inst: &Instruction) -> Result<()> {
        // MOVAPS: Move Aligned Packed Single-Precision Floating-Point Values
        // Same as MOVDQA/MOVDQU but with float semantics (we ignore alignment requirements)
        match (inst.op_kind(0), inst.op_kind(1)) {
            (OpKind::Register, OpKind::Register) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let src_reg = self.convert_register(inst.op_register(1))?;
                let src_value = self.engine.cpu.try_read_xmm(src_reg)?;
                self.engine.cpu.try_write_xmm_legacy(dst_reg, src_value)?;
                Ok(())
            }
            (OpKind::Register, OpKind::Memory) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let addr = self.calculate_memory_address(inst, 1)?;
                let src_value = self.read_memory_128(addr)?;
                self.engine.cpu.try_write_xmm_legacy(dst_reg, src_value)?;
                Ok(())
            }
            (OpKind::Memory, OpKind::Register) => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                let addr = self.calculate_memory_address(inst, 0)?;
                let src_value = self.engine.cpu.try_read_xmm(src_reg)?;
                self.write_memory_128(addr, src_value)?;
                Ok(())
            }
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported MOVAPS operand types: {:?}, {:?}",
                inst.op_kind(0),
                inst.op_kind(1)
            ))),
        }
    }

    pub(crate) fn execute_xchg(&mut self, inst: &Instruction) -> Result<()> {
        // XCHG: Exchange values between two operands
        let operand1_value = self.read_operand(inst, 0)?;
        let operand2_value = self.read_operand(inst, 1)?;

        // Write values in swapped positions
        self.write_operand(inst, 0, operand2_value)?;
        self.write_operand(inst, 1, operand1_value)?;

        // XCHG doesn't affect flags
        Ok(())
    }

    pub(crate) fn execute_vinsertf128(&mut self, inst: &Instruction) -> Result<()> {
        // VINSERTF128: Insert 128-bit Floating-Point Value
        // Format: VINSERTF128 ymm1, ymm2, xmm3/m128, imm8
        // Inserts a 128-bit value into a 256-bit YMM register at the specified position

        if inst.op_count() != 4 {
            return Err(EmulatorError::UnsupportedInstruction(
                "VINSERTF128 requires exactly 4 operands".to_string(),
            ));
        }

        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src1_reg = self.convert_register(inst.op_register(1))?;

        if !dst_reg.is_ymm() || !src1_reg.is_ymm() {
            return Err(EmulatorError::UnsupportedInstruction(
                "VINSERTF128 requires YMM registers".to_string(),
            ));
        }

        // Read the source YMM register (ymm2)
        let src1_data = self.engine.cpu.try_read_ymm(src1_reg)?;

        // Read the 128-bit value to insert (xmm3/m128)
        let src2_data = match inst.op_kind(2) {
            OpKind::Register => {
                let src2_reg = self.convert_register(inst.op_register(2))?;
                if src2_reg.is_xmm() {
                    self.engine.cpu.try_read_xmm(src2_reg)?
                } else {
                    return Err(EmulatorError::UnsupportedInstruction(
                        "VINSERTF128 source operand must be XMM register or memory".to_string(),
                    ));
                }
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 2)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "VINSERTF128 source operand must be XMM register or memory".to_string(),
                ));
            }
        };

        // Get the immediate byte to determine which 128-bit half to replace
        let imm = inst.immediate8();
        let select = imm & 1; // Only bit 0 is used

        let mut result = src1_data;

        if select == 0 {
            // Insert into lower 128 bits (bits 127:0)
            result[0] = src2_data;
        } else {
            // Insert into upper 128 bits (bits 255:128)
            result[1] = src2_data;
        }

        // Write result to destination YMM register
        self.engine.cpu.try_write_ymm(dst_reg, result)?;

        Ok(())
    }

    pub(crate) fn execute_movlhps(&mut self, inst: &Instruction) -> Result<()> {
        // MOVLHPS: Move Low to High Packed Single-precision
        // Moves the lower 64 bits of the source XMM register to the upper 64 bits of the destination XMM register
        // The lower 64 bits of the destination register are unchanged
        // Format: MOVLHPS xmm1, xmm2

        if inst.op_count() != 2 {
            return Err(EmulatorError::UnsupportedInstruction(
                "MOVLHPS requires exactly 2 operands".to_string(),
            ));
        }

        match (inst.op_kind(0), inst.op_kind(1)) {
            (OpKind::Register, OpKind::Register) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let src_reg = self.convert_register(inst.op_register(1))?;

                if !dst_reg.is_xmm() || !src_reg.is_xmm() {
                    return Err(EmulatorError::UnsupportedInstruction(
                        "MOVLHPS requires XMM registers".to_string(),
                    ));
                }

                let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
                let src_value = self.engine.cpu.try_read_xmm(src_reg)?;

                // Take lower 64 bits from destination (unchanged)
                let lower_64 = dst_value & 0xFFFFFFFFFFFFFFFF;

                // Take lower 64 bits from source and move to upper 64 bits of destination
                let upper_64 = (src_value & 0xFFFFFFFFFFFFFFFF) << 64;

                let result = lower_64 | upper_64;

                self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
                Ok(())
            }
            _ => Err(EmulatorError::UnsupportedInstruction(
                "MOVLHPS only supports register-to-register operations".to_string(),
            )),
        }
    }

    pub(crate) fn execute_vmovups(&mut self, inst: &Instruction) -> Result<()> {
        // VMOVUPS: Vector Move Unaligned Packed Single-Precision Floating-Point Values
        // Can move from YMM/XMM to memory, memory to YMM/XMM, or YMM/XMM to YMM/XMM
        let is_256bit = match inst.op_kind(0) {
            OpKind::Register => self.convert_register(inst.op_register(0))?.is_ymm(),
            _ => match inst.op_kind(1) {
                OpKind::Register => self.convert_register(inst.op_register(1))?.is_ymm(),
                _ => false, // Default to 128-bit if we can't determine from registers
            },
        };

        match (inst.op_kind(0), inst.op_kind(1)) {
            (OpKind::Register, OpKind::Memory) => {
                // ymm/xmm, [mem] - load from memory to YMM/XMM register
                let dst_reg = self.convert_register(inst.op_register(0))?;

                if is_256bit {
                    let src_data = self.read_ymm_memory(inst, 1)?;
                    self.engine.cpu.try_write_ymm(dst_reg, src_data)?;
                } else {
                    let addr = self.calculate_memory_address(inst, 1)?;
                    let src_data = self.read_memory_128(addr)?;
                    self.engine.cpu.try_write_xmm(dst_reg, src_data)?;
                }
                Ok(())
            }
            (OpKind::Memory, OpKind::Register) => {
                // [mem], ymm/xmm - store from YMM/XMM register to memory
                let src_reg = self.convert_register(inst.op_register(1))?;

                if is_256bit {
                    let src_data = self.engine.cpu.try_read_ymm(src_reg)?;
                    self.write_ymm_memory(inst, 0, src_data)?;
                } else {
                    let addr = self.calculate_memory_address(inst, 0)?;
                    let src_data = self.engine.cpu.try_read_xmm(src_reg)?;
                    self.write_memory_128(addr, src_data)?;
                }
                Ok(())
            }
            (OpKind::Register, OpKind::Register) => {
                // ymm/xmm, ymm/xmm - move YMM/XMM register to YMM/XMM register
                let src_reg = self.convert_register(inst.op_register(1))?;
                let dst_reg = self.convert_register(inst.op_register(0))?;

                if is_256bit {
                    let src_data = self.engine.cpu.try_read_ymm(src_reg)?;
                    self.engine.cpu.try_write_ymm(dst_reg, src_data)?;
                } else {
                    let src_data = self.engine.cpu.try_read_xmm(src_reg)?;
                    self.engine.cpu.try_write_xmm(dst_reg, src_data)?;
                }
                Ok(())
            }
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported VMOVUPS operand types: {:?}, {:?}",
                inst.op_kind(0),
                inst.op_kind(1)
            ))),
        }
    }

    pub(crate) fn execute_vmovaps(&mut self, inst: &Instruction) -> Result<()> {
        // VMOVAPS: Vector Move Aligned Packed Single-Precision Floating-Point Values
        // Same as VMOVUPS but requires alignment (we ignore alignment for emulation)
        let is_256bit = match inst.op_kind(0) {
            OpKind::Register => self.convert_register(inst.op_register(0))?.is_ymm(),
            _ => match inst.op_kind(1) {
                OpKind::Register => self.convert_register(inst.op_register(1))?.is_ymm(),
                _ => false, // Default to 128-bit if we can't determine from registers
            },
        };

        match (inst.op_kind(0), inst.op_kind(1)) {
            (OpKind::Register, OpKind::Memory) => {
                // ymm/xmm, [mem] - load from memory to YMM/XMM register
                let dst_reg = self.convert_register(inst.op_register(0))?;

                if is_256bit {
                    let src_data = self.read_ymm_memory(inst, 1)?;
                    self.engine.cpu.try_write_ymm(dst_reg, src_data)?;
                } else {
                    let addr = self.calculate_memory_address(inst, 1)?;
                    let src_data = self.read_memory_128(addr)?;
                    self.engine.cpu.try_write_xmm(dst_reg, src_data)?;
                }
                Ok(())
            }
            (OpKind::Memory, OpKind::Register) => {
                // [mem], ymm/xmm - store from YMM/XMM register to memory
                let src_reg = self.convert_register(inst.op_register(1))?;

                if is_256bit {
                    let src_data = self.engine.cpu.try_read_ymm(src_reg)?;
                    self.write_ymm_memory(inst, 0, src_data)?;
                } else {
                    let addr = self.calculate_memory_address(inst, 0)?;
                    let src_data = self.engine.cpu.try_read_xmm(src_reg)?;
                    self.write_memory_128(addr, src_data)?;
                }
                Ok(())
            }
            (OpKind::Register, OpKind::Register) => {
                // ymm/xmm, ymm/xmm - move YMM/XMM register to YMM/XMM register
                let src_reg = self.convert_register(inst.op_register(1))?;
                let dst_reg = self.convert_register(inst.op_register(0))?;

                if is_256bit {
                    let src_data = self.engine.cpu.try_read_ymm(src_reg)?;
                    self.engine.cpu.try_write_ymm(dst_reg, src_data)?;
                } else {
                    let src_data = self.engine.cpu.try_read_xmm(src_reg)?;
                    self.engine.cpu.try_write_xmm(dst_reg, src_data)?;
                }
                Ok(())
            }
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported VMOVAPS operand types: {:?}, {:?}",
                inst.op_kind(0),
                inst.op_kind(1)
            ))),
        }
    }

    pub(crate) fn execute_pushfq(&mut self, inst: &Instruction) -> Result<()> {
        // PUSHFQ/PUSHFD/PUSHF: push RFLAGS/EFLAGS/FLAGS on the stack.
        // Width follows the mnemonic: PUSHFQ=8, PUSHFD=4, PUSHF=2
        // (matches iced-x86's `Code::Pushfq` / `Pushfd` / `Pushfw`).
        // Real hardware in 32-bit mode never issues PUSHFQ, so
        // dispatching by `inst.code()` picks the right width regardless
        // of `EngineMode`.

        if inst.op_count() != 0 {
            return Err(EmulatorError::UnsupportedInstruction(
                "PUSHF* takes no operands".to_string(),
            ));
        }

        use iced_x86::Code;
        let width: usize = match inst.code() {
            Code::Pushfq => 8,
            Code::Pushfd => 4,
            Code::Pushfw => 2,
            other => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Unsupported pushf variant: {:?}",
                    other
                )));
            }
        };

        // Only the low bits that fit in the target width.
        let rflags_value = super::mask_to_width(self.engine.cpu.rflags.bits(), width);

        let rsp = self.engine.cpu.read_reg(Register::RSP);
        let new_rsp = rsp.wrapping_sub(width as u64);
        self.engine.cpu.write_reg(Register::RSP, new_rsp);

        self.write_memory_sized(new_rsp, rflags_value, width)?;

        Ok(())
    }

    pub(crate) fn execute_popfq(&mut self, inst: &Instruction) -> Result<()> {
        // POPFQ/POPFD/POPF: pop into RFLAGS/EFLAGS/FLAGS. Width by
        // mnemonic (matches iced-x86's Code::Popfq / Popfd / Popfw).

        if inst.op_count() != 0 {
            return Err(EmulatorError::UnsupportedInstruction(
                "POPF* takes no operands".to_string(),
            ));
        }

        use iced_x86::Code;
        let width: usize = match inst.code() {
            Code::Popfq => 8,
            Code::Popfd => 4,
            Code::Popfw => 2,
            other => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Unsupported popf variant: {:?}",
                    other
                )));
            }
        };

        let rsp = self.engine.cpu.read_reg(Register::RSP);
        let rflags_value = self.read_memory_sized(rsp, width)?;

        let new_rsp = rsp.wrapping_add(width as u64);
        self.engine.cpu.write_reg(Register::RSP, new_rsp);

        // Restore into RFLAGS — narrower widths only affect the low
        // bits; upper bits stay whatever the CPU had before (matches
        // real x86 semantics for POPFD on x86-64).
        use crate::cpu::Flags;
        let existing_high = self.engine.cpu.rflags.bits() & !super::width_mask(width);
        // Bit 1 is hardwired to 1; a popped image with it clear must not
        // clear it here either.
        self.engine.cpu.rflags =
            Flags::from_bits_truncate(existing_high | rflags_value) | Flags::RESERVED1;

        Ok(())
    }

    pub(crate) fn execute_movss(&mut self, inst: &Instruction) -> Result<()> {
        // MOVSS: Move Scalar Single-Precision Floating-Point Value
        // Moves a 32-bit single-precision floating-point value between memory and XMM register
        // When loading from memory to XMM, zeroes the upper 96 bits of the XMM register
        // When moving between XMM registers, preserves the upper 96 bits of the destination

        match (inst.op_kind(0), inst.op_kind(1)) {
            (OpKind::Register, OpKind::Memory) => {
                // xmm, [mem] - load 32-bit float from memory to XMM register, zero upper bits
                let dst_reg = self.convert_register(inst.op_register(0))?;
                if !dst_reg.is_xmm() {
                    return Err(EmulatorError::UnsupportedInstruction(
                        "MOVSS destination must be XMM register".to_string(),
                    ));
                }

                let addr = self.calculate_memory_address(inst, 1)?;
                let src_value = self.read_memory_sized(addr, 4)? as u32; // Read 32-bit float

                // Zero entire XMM register and set lower 32 bits
                self.engine
                    .cpu
                    .try_write_xmm_legacy(dst_reg, src_value as u128)?;
                Ok(())
            }
            (OpKind::Memory, OpKind::Register) => {
                // [mem], xmm - store lower 32 bits of XMM register to memory
                let src_reg = self.convert_register(inst.op_register(1))?;
                if !src_reg.is_xmm() {
                    return Err(EmulatorError::UnsupportedInstruction(
                        "MOVSS source must be XMM register".to_string(),
                    ));
                }

                let addr = self.calculate_memory_address(inst, 0)?;
                let src_value = self.engine.cpu.try_read_xmm(src_reg)? as u32; // Get lower 32 bits
                self.write_memory_sized(addr, src_value as u64, 4)?;
                Ok(())
            }
            (OpKind::Register, OpKind::Register) => {
                // xmm1, xmm2 - move lower 32 bits from xmm2 to xmm1, preserve upper bits of xmm1
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let src_reg = self.convert_register(inst.op_register(1))?;

                if !dst_reg.is_xmm() || !src_reg.is_xmm() {
                    return Err(EmulatorError::UnsupportedInstruction(
                        "MOVSS requires XMM registers".to_string(),
                    ));
                }

                let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
                let src_value = self.engine.cpu.try_read_xmm(src_reg)?;

                // Preserve upper 96 bits of destination, replace lower 32 bits with source
                let result = (dst_value & !0xFFFFFFFF_u128) | (src_value & 0xFFFFFFFF);
                self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
                Ok(())
            }
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported MOVSS operand types: {:?}, {:?}",
                inst.op_kind(0),
                inst.op_kind(1)
            ))),
        }
    }
}
