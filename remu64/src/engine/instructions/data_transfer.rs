use super::{mask_to_width, stack_operand_size};
use crate::engine::ExecutionContext;
use crate::error::{EmulatorError, Result};
use crate::memory::MemoryTrait;
use crate::{HookManager, Register};
use iced_x86::{Instruction, OpKind};

/// Which 64-bit half of an XMM register a `MOVH*`/`MOVL*` form names.
///
/// A named half rather than a shift count repeated at each call site: the one
/// mistake this family invites is using the wrong one, and a literal `64`
/// written out six times is six chances to write `0`.
#[derive(Clone, Copy)]
enum XmmHalf {
    /// Bits 63:0.
    Low,
    /// Bits 127:64.
    High,
}

impl XmmHalf {
    /// This half of `value`.
    fn get(self, value: u128) -> u64 {
        match self {
            XmmHalf::Low => value as u64,
            XmmHalf::High => (value >> 64) as u64,
        }
    }

    /// `value` with this half replaced by `half`, the other half untouched.
    fn replace(self, value: u128, half: u64) -> u128 {
        let half = half as u128;
        match self {
            XmmHalf::Low => (value & !(u64::MAX as u128)) | half,
            XmmHalf::High => (value & u64::MAX as u128) | (half << 64),
        }
    }
}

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

    /// The whole of the 128-bit SSE register/memory move family: load, store,
    /// or register-to-register, whichever of the three the encoding names.
    ///
    /// `MOVAPS`, `MOVUPS`, `MOVAPD`, `MOVUPD`, `MOVDQA` and `MOVDQU` were four
    /// byte-for-byte copies of this function. They differ on real hardware in
    /// exactly two ways, and remu64 models neither: the aligned forms fault on
    /// a misaligned operand, which this engine does not check for any of them
    /// (a pre-existing and documented gap, not one introduced here), and the
    /// float/integer domain tag that decides a bypass-forwarding penalty, which
    /// is a timing property of a pipeline this emulator does not simulate.
    ///
    /// So the family closes over the non-temporal and streaming members too,
    /// and for the same reason rather than by analogy:
    ///
    /// - **`MOVNTPS`/`MOVNTPD`/`MOVNTDQ`** are stores whose only difference
    ///   from `MOVAPS`/`MOVAPD`/`MOVDQA` is that they hint the write should not
    ///   allocate a cache line, plus a weak ordering only an `SFENCE` or
    ///   another observer can detect. remu64 has one flat memory, no cache and
    ///   no second observer, so the hint has nothing to change; a *separate*
    ///   implementation of them could only differ from this one by being wrong.
    /// - **`MOVNTDQA`** is the load carrying the same hint, and
    /// - **`LDDQU`** is architecturally `MOVDQU` outright. The SDM's own
    ///   description is that it may fetch more data than the 16 bytes named and
    ///   extract the operand from it — a permission about how the *bus* is
    ///   used, offered to "improve performance", that changes no architectural
    ///   state and is unobservable to the program.
    ///
    /// Those five encodings name one direction each, so the arms they cannot
    /// reach are unreachable rather than wrong; `what` names the mnemonic the
    /// program actually contained if a decode ever produces an operand pair
    /// nothing in this family has.
    fn sse_move_128(&mut self, inst: &Instruction, what: &str) -> Result<()> {
        match (inst.op_kind(0), inst.op_kind(1)) {
            (OpKind::Register, OpKind::Register) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let src_reg = self.convert_register(inst.op_register(1))?;
                let src_value = self.engine.cpu.try_read_xmm(src_reg)?;
                self.engine.cpu.try_write_xmm_legacy(dst_reg, src_value)
            }
            (OpKind::Register, OpKind::Memory) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let addr = self.calculate_memory_address(inst, 1)?;
                let src_value = self.read_memory_128(addr)?;
                self.engine.cpu.try_write_xmm_legacy(dst_reg, src_value)
            }
            (OpKind::Memory, OpKind::Register) => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                let addr = self.calculate_memory_address(inst, 0)?;
                let src_value = self.engine.cpu.try_read_xmm(src_reg)?;
                self.write_memory_128(addr, src_value)
            }
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported {what} operand types: {:?}, {:?}",
                inst.op_kind(0),
                inst.op_kind(1)
            ))),
        }
    }

    pub(crate) fn execute_movups(&mut self, inst: &Instruction) -> Result<()> {
        // MOVUPS: Move Unaligned Packed Single-Precision Floating-Point Values
        self.sse_move_128(inst, "MOVUPS")
    }

    pub(crate) fn execute_movaps(&mut self, inst: &Instruction) -> Result<()> {
        // MOVAPS: Move Aligned Packed Single-Precision Floating-Point Values
        self.sse_move_128(inst, "MOVAPS")
    }

    pub(crate) fn execute_movdqu(&mut self, inst: &Instruction) -> Result<()> {
        // MOVDQU: Move Unaligned Packed Integer Values
        self.sse_move_128(inst, "MOVDQU")
    }

    pub(crate) fn execute_movdqa(&mut self, inst: &Instruction) -> Result<()> {
        // MOVDQA: Move Aligned Packed Integer Values
        self.sse_move_128(inst, "MOVDQA")
    }

    pub(crate) fn execute_lddqu(&mut self, inst: &Instruction) -> Result<()> {
        // LDDQU xmm1, m128 — see `sse_move_128`: architecturally MOVDQU.
        self.sse_move_128(inst, "LDDQU")
    }

    pub(crate) fn execute_movntps(&mut self, inst: &Instruction) -> Result<()> {
        // MOVNTPS m128, xmm1 — a MOVAPS store carrying a non-temporal hint.
        self.sse_move_128(inst, "MOVNTPS")
    }

    pub(crate) fn execute_movntpd(&mut self, inst: &Instruction) -> Result<()> {
        // MOVNTPD m128, xmm1 — a MOVAPD store carrying a non-temporal hint.
        self.sse_move_128(inst, "MOVNTPD")
    }

    pub(crate) fn execute_movntdq(&mut self, inst: &Instruction) -> Result<()> {
        // MOVNTDQ m128, xmm1 — a MOVDQA store carrying a non-temporal hint.
        self.sse_move_128(inst, "MOVNTDQ")
    }

    pub(crate) fn execute_movntdqa(&mut self, inst: &Instruction) -> Result<()> {
        // MOVNTDQA xmm1, m128 — a MOVDQA load carrying a non-temporal hint.
        self.sse_move_128(inst, "MOVNTDQA")
    }

    /// `MOVNTI m32/m64, r32/r64` — the general-purpose member of the same
    /// family, and the only one whose source is a GPR rather than an XMM
    /// register. Routed through the ordinary operand path, which already reads
    /// and writes at the width the encoding names, because a non-temporal store
    /// is an ordinary store here for the reason `sse_move_128` sets out.
    pub(crate) fn execute_movnti(&mut self, inst: &Instruction) -> Result<()> {
        let value = self.read_operand(inst, 1)?;
        self.write_operand(inst, 0, value)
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

    /// One 64-bit half of an XMM register moved to or from memory: the whole
    /// of `MOVHPS`/`MOVLPS`/`MOVHPD`/`MOVLPD`, in both directions.
    ///
    /// The family is *about* which half, and getting a half backwards is its
    /// characteristic bug: the result is a perfectly ordinary 128-bit value,
    /// every lane well-formed, and a hand-written expectation produced by the
    /// same misreading agrees with it. Which is why the halves are a named type
    /// rather than a shift count spelled out at each site, and why the answer is
    /// settled against the hardware in `tests/differential/floats.rs` rather
    /// than against this comment.
    fn move_xmm_half(&mut self, inst: &Instruction, half: XmmHalf, what: &str) -> Result<()> {
        match (inst.op_kind(0), inst.op_kind(1)) {
            // `MOVHPS xmm1, m64` / `MOVLPS xmm1, m64`: load the named half and
            // leave the other one exactly as it was. "Leave alone" is the part
            // an implementation that writes the whole register still gets right
            // whenever the other half happened to hold zero.
            (OpKind::Register, OpKind::Memory) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let addr = self.calculate_memory_address(inst, 1)?;
                let value = self.read_memory_64(addr)?;
                let dst = self.engine.cpu.try_read_xmm(dst_reg)?;
                self.engine
                    .cpu
                    .try_write_xmm_legacy(dst_reg, half.replace(dst, value))
            }
            // `MOVHPS m64, xmm1` / `MOVLPS m64, xmm1`: the store direction,
            // which is a different instruction sharing a mnemonic — eight bytes
            // out of the named half, and nothing at all written to the other
            // eight.
            (OpKind::Memory, OpKind::Register) => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                let addr = self.calculate_memory_address(inst, 0)?;
                let src = self.engine.cpu.try_read_xmm(src_reg)?;
                self.write_memory_64(addr, half.get(src))
            }
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported {what} operand types: {:?}, {:?}",
                inst.op_kind(0),
                inst.op_kind(1)
            ))),
        }
    }

    /// `MOVHLPS`/`MOVLHPS`: `DEST[dst_half] := SRC[src_half]`, with the other
    /// half of the destination untouched.
    ///
    /// These are the register-source forms of the very opcodes `MOVLPS` and
    /// `MOVHPS` use with a memory operand, and they are *not* the same
    /// instruction: `movlps xmm1, m64` fills the low half from memory, while the
    /// reg/reg encoding of that same opcode is `MOVHLPS`, which fills the low
    /// half from the source's **high** one. Both halves are named explicitly so
    /// the mirror pair reads as each other's reverse.
    fn move_xmm_half_reg(
        &mut self,
        inst: &Instruction,
        dst_half: XmmHalf,
        src_half: XmmHalf,
        what: &str,
    ) -> Result<()> {
        match (inst.op_kind(0), inst.op_kind(1)) {
            (OpKind::Register, OpKind::Register) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let src_reg = self.convert_register(inst.op_register(1))?;
                let src = self.engine.cpu.try_read_xmm(src_reg)?;
                let dst = self.engine.cpu.try_read_xmm(dst_reg)?;
                self.engine
                    .cpu
                    .try_write_xmm_legacy(dst_reg, dst_half.replace(dst, src_half.get(src)))
            }
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "{what} takes two XMM registers, got {:?}, {:?}",
                inst.op_kind(0),
                inst.op_kind(1)
            ))),
        }
    }

    pub(crate) fn execute_movhps(&mut self, inst: &Instruction) -> Result<()> {
        // MOVHPS xmm1, m64 / MOVHPS m64, xmm1 — the *high* quadword.
        self.move_xmm_half(inst, XmmHalf::High, "MOVHPS")
    }

    pub(crate) fn execute_movlps(&mut self, inst: &Instruction) -> Result<()> {
        // MOVLPS xmm1, m64 / MOVLPS m64, xmm1 — the *low* quadword.
        self.move_xmm_half(inst, XmmHalf::Low, "MOVLPS")
    }

    /// `MOVHPD` moves the same eight bytes to and from the same half as
    /// [`MOVHPS`](Self::execute_movhps); the two mnemonics differ only by the
    /// float-domain tag [`sse_move_128`](Self::sse_move_128) describes, which
    /// remu64 does not model.
    pub(crate) fn execute_movhpd(&mut self, inst: &Instruction) -> Result<()> {
        self.move_xmm_half(inst, XmmHalf::High, "MOVHPD")
    }

    /// `MOVLPD`, likewise, is [`MOVLPS`](Self::execute_movlps)'s low quadword.
    pub(crate) fn execute_movlpd(&mut self, inst: &Instruction) -> Result<()> {
        self.move_xmm_half(inst, XmmHalf::Low, "MOVLPD")
    }

    pub(crate) fn execute_movhlps(&mut self, inst: &Instruction) -> Result<()> {
        // MOVHLPS xmm1, xmm2: DEST[63:0] := SRC[127:64]; DEST[127:64] unchanged
        self.move_xmm_half_reg(inst, XmmHalf::Low, XmmHalf::High, "MOVHLPS")
    }

    pub(crate) fn execute_movlhps(&mut self, inst: &Instruction) -> Result<()> {
        // MOVLHPS xmm1, xmm2: DEST[127:64] := SRC[63:0]; DEST[63:0] unchanged
        self.move_xmm_half_reg(inst, XmmHalf::High, XmmHalf::Low, "MOVLHPS")
    }

    /// `MOVSLDUP` and `MOVSHDUP` (SSE3): each 64-bit half of the source
    /// contributes *one* of its two doublewords to both of the destination's,
    /// and `odd` says which.
    ///
    /// `MOVSLDUP` takes the **even** (low) element of each pair — the source
    /// `[s0, s1, s2, s3]` becomes `[s0, s0, s2, s2]` — and `MOVSHDUP` the
    /// **odd** (high) one, `[s1, s1, s3, s3]`. The mnemonics differ by one
    /// letter, both results are well-formed, and half of every random draw has
    /// them agreeing, so which is which is settled against the hardware in
    /// `tests/differential/floats.rs` on draws whose lanes the roster requires
    /// to have been pairwise distinct.
    ///
    /// The whole destination is written, unlike the `MOVH*`/`MOVL*` family
    /// above: nothing of the old value survives.
    fn duplicate_dwords(&mut self, inst: &Instruction, odd: bool, what: &str) -> Result<()> {
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, what)?;
        let mut result = 0u128;
        for lane in 0..4u32 {
            // Lane 0 and 1 both take pair 0's chosen element, 2 and 3 pair 1's.
            let from = (lane & !1) | u32::from(odd);
            let element = (src_value >> (from * 32)) & 0xFFFF_FFFF;
            result |= element << (lane * 32);
        }
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_movsldup(&mut self, inst: &Instruction) -> Result<()> {
        // MOVSLDUP xmm1, xmm2/m128: [s0, s0, s2, s2].
        self.duplicate_dwords(inst, false, "MOVSLDUP")
    }

    pub(crate) fn execute_movshdup(&mut self, inst: &Instruction) -> Result<()> {
        // MOVSHDUP xmm1, xmm2/m128: [s1, s1, s3, s3].
        self.duplicate_dwords(inst, true, "MOVSHDUP")
    }

    /// `MOVDDUP xmm1, xmm2/m64` (SSE3): the source's low quadword, written to
    /// both quadwords of the destination.
    ///
    /// The memory form reads **eight** bytes, not sixteen — it is the one
    /// member of this wave whose operand is narrower than the register — which
    /// is what `sse_source_64` gives it, and which also means it has no
    /// 16-byte alignment requirement to observe. The register form takes the
    /// low half of the source register and ignores its high half, so a draw
    /// whose two halves differ is what separates this from a broadcast of the
    /// wrong one.
    pub(crate) fn execute_movddup(&mut self, inst: &Instruction) -> Result<()> {
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let low = self.sse_source_64(inst, "MOVDDUP")? as u128;
        self.engine
            .cpu
            .try_write_xmm_legacy(dst_reg, low | (low << 64))?;
        Ok(())
    }

    /// `MASKMOVDQU xmm1, xmm2` — store the bytes of `xmm1` to `DS:(E)DI`, one
    /// byte per lane, but **only** where the corresponding byte of the mask
    /// `xmm2` has its most significant bit set.
    ///
    /// Three things about it are easy to get wrong, and all three are settled
    /// against the hardware rather than against this comment:
    ///
    /// - **The address is implicit.** It comes from DI/EDI/RDI at the
    ///   instruction's address size and never from an operand, so the pointer is
    ///   read through the same helper the string instructions use for the same
    ///   register.
    /// - **A masked-off byte is not written.** Not written as zero, and not
    ///   written back with the value already there: not written. In this
    ///   emulator's flat memory a read-modify-write of all sixteen bytes would
    ///   be indistinguishable from the correct thing *except* through the write
    ///   hooks and the permission check — which are exactly what a caller uses
    ///   to watch what a routine touches — so the loop below writes only the
    ///   bytes the mask selects.
    /// - **The mask is the second register operand.** iced reports three
    ///   operands for this encoding: the implicit `DS:(E)DI` destination, then
    ///   the data register, then the mask register.
    ///
    /// The store is non-temporal and weakly ordered, which for the reasons
    /// [`sse_move_128`](Self::sse_move_128) sets out changes nothing observable
    /// here.
    pub(crate) fn execute_maskmovdqu(&mut self, inst: &Instruction) -> Result<()> {
        let base = self.implicit_di_pointer(inst)?;
        let data_reg = self.convert_register(inst.op_register(1))?;
        let mask_reg = self.convert_register(inst.op_register(2))?;
        let data = self.engine.cpu.try_read_xmm(data_reg)?.to_le_bytes();
        let mask = self.engine.cpu.try_read_xmm(mask_reg)?.to_le_bytes();

        for (i, (byte, selector)) in data.iter().zip(mask.iter()).enumerate() {
            if selector & 0x80 != 0 {
                self.write_memory_8(base.wrapping_add(i as u64), *byte)?;
            }
        }
        Ok(())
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

    /// `MOVSS`/`MOVSD` — the legacy SSE scalar moves, whose three forms do
    /// **three different things** to the bits the move does not write.
    ///
    /// * `MOVSD xmm1, xmm2` (register to register) *merges*:
    ///   `DEST[63:0] := SRC[63:0]` and `DEST[127:64]` is **unmodified**.
    /// * `MOVSD xmm1, m64` (load) zeroes: `DEST[127:64] := 0`.
    /// * `MOVSD m64, xmm1` (store) writes the lane and no register at all.
    ///
    /// **The first two are the pair that gets confused, and remu64 had it
    /// wrong**: `execute_movsd_sse` zeroed `DEST[127:64]` on the register form
    /// as well, which is the load's rule. The oracle found it at iteration 0
    /// once `floats.rs` grew a case — before this wave neither mnemonic had one
    /// in any form, which is how a bug this plain survived. MOVSS, written
    /// separately, happened to have the merge right; sharing one body is what
    /// stops the two from disagreeing again.
    ///
    /// The VEX forms have the same split and a third operand besides; see
    /// `avx_arithmetic.rs`'s `execute_vex_move_scalar`.
    fn execute_move_scalar(
        &mut self,
        inst: &Instruction,
        mnemonic: &str,
        lane_bits: u32,
    ) -> Result<()> {
        let lane_mask = (1u128 << lane_bits) - 1;
        match (inst.op_kind(0), inst.op_kind(1)) {
            (OpKind::Register, OpKind::Register) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let src_reg = self.convert_register(inst.op_register(1))?;
                let dst = self.engine.cpu.try_read_xmm(dst_reg)?;
                let src = self.engine.cpu.try_read_xmm(src_reg)?;
                let result = (dst & !lane_mask) | (src & lane_mask);
                self.engine.cpu.try_write_xmm_legacy(dst_reg, result)
            }
            (OpKind::Register, OpKind::Memory) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let addr = self.calculate_memory_address(inst, 1)?;
                let value = self.read_memory_sized(addr, (lane_bits / 8) as usize)?;
                self.engine.cpu.try_write_xmm_legacy(dst_reg, value as u128)
            }
            (OpKind::Memory, OpKind::Register) => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                let value = self.engine.cpu.try_read_xmm(src_reg)? as u64;
                let addr = self.calculate_memory_address(inst, 0)?;
                self.write_memory_sized(addr, value & (lane_mask as u64), (lane_bits / 8) as usize)
            }
            (a, b) => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported {mnemonic} operand types: {a:?}, {b:?}"
            ))),
        }
    }

    pub(crate) fn execute_movss(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_move_scalar(inst, "MOVSS", 32)
    }

    /// The SSE2 scalar-double move. Separate from
    /// [`execute_movss`](Self::execute_movss) only because `MOVSD` also names
    /// the string instruction and the dispatch has to pick between them — see
    /// `engine.rs` — not because the two do anything different.
    pub(crate) fn execute_movsd_sse(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_move_scalar(inst, "MOVSD", 64)
    }
}
