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
    /// Move a big-endian integer through the normal register/memory operand paths.
    pub(crate) fn execute_movbe(&mut self, inst: &Instruction) -> Result<()> {
        let reg = match (inst.op0_kind(), inst.op1_kind()) {
            (OpKind::Register, OpKind::Memory) => inst.op0_register(),
            (OpKind::Memory, OpKind::Register) => inst.op1_register(),
            _ => return Err(EmulatorError::InvalidOperand),
        };
        let value = self.read_operand(inst, 1)?;
        let value = match reg.size() {
            2 => u64::from((value as u16).swap_bytes()),
            4 => u64::from((value as u32).swap_bytes()),
            8 => value.swap_bytes(),
            _ => return Err(EmulatorError::InvalidOperand),
        };
        self.write_operand(inst, 0, value)
    }

    /// `LFS`, `LGS`, `LSS` - load a far pointer: the offset into the
    /// destination GPR, the selector into `segment`.
    ///
    /// The memory operand is a `m16:16`, `m16:32` or `m16:64`: the offset
    /// occupies the low bytes and the two-byte selector sits immediately above
    /// it, which is `read_far_pointer`'s layout in `control_flow.rs` and the
    /// same one `RETF` pops. The width comes from the *destination register*
    /// rather than from a `match` over `Code`, because iced already knows it and
    /// a transcribed table of three widths would end in the wildcard that
    /// commit `f070a5a` removed from three other width helpers.
    ///
    /// # Why this family was missing, and why it is not just another mnemonic
    ///
    /// `LSS` is how a stack switch is written: `SS` and `ESP` have to change
    /// together or a single interrupt between two separate loads lands on a
    /// half-built stack, and `LSS` is the instruction that exists so they can.
    /// Any 32-bit code that changes stacks uses it, and until now all three fell
    /// to the dispatch table's fall-through arm. `BOUND`, `LDS` and `LES` were
    /// struck from this row on 2026-09-05: the sweep that ranked them was
    /// reading jump tables inside `.text` as instructions, and under a decode
    /// anchored on the export directory almost nothing survives.
    ///
    /// # What a guest can observe, which is the delicate part
    ///
    /// remu64 models a segment register as a **selector and a base that are not
    /// connected**: there is no GDT/LDT, so writing a selector cannot look a
    /// descriptor up and cannot change the base. That is already true of the two
    /// other spellings of this load - `MOV Sreg, r/m` and `POP Sreg`
    /// (`cpu.rs`'s `write_reg`) - and this is the third, so it does the same
    /// thing rather than inventing a fourth behaviour. What a guest sees is the
    /// selector it wrote, read back by `MOV r/m, Sreg` or `PUSH Sreg`; what it
    /// does **not** see is any change to how `fs:[X]` resolves, which stays on
    /// whatever base the *host* installed with `set_fs_base`. `EngineMode`'s doc
    /// comment and the crate root both already say this is the model.
    ///
    /// Three consequences are therefore deliberate non-behaviours, named so that
    /// the next reader does not take them for oversights:
    ///
    /// * **A null selector into `SS` is not `#GP`.** The architecture faults
    ///   because there is a descriptor to be invalid; there is none here.
    ///   `MOV SS, AX` with `AX == 0` has always been accepted for the same
    ///   reason.
    /// * **`LSS` does not inhibit interrupts for the next instruction.** The
    ///   `MOV SS` shadow exists so a stack switch cannot be interrupted
    ///   mid-flight; remu64 delivers no interrupts at all, so there is nothing
    ///   to inhibit.
    /// * **Loading `GS` does not zero the GS base.** On real hardware in 64-bit
    ///   mode it would; here the base is a host-supplied fact about the address
    ///   space and the selector is a guest-visible number, and they do not
    ///   interact. Changing that is a segmentation model, which is 4B.8's
    ///   documented-not-built decision.
    ///
    /// # Why there is no oracle case, with the measurement that settles it
    ///
    /// The differential oracle cannot run these, and it is not for want of
    /// trying: `encoding_fuzz.rs`'s "writes a segment register" refusal exists
    /// *because* a sampled `LFS` was executed on the host and left the test
    /// process's own `FS` at `0x52` instead of `0x53`, after which every
    /// subsequent `PUSH FS` reported a false divergence. With `GS` the process
    /// would not have survived - it holds the thread's TEB - and `LSS` replaces
    /// the stack segment the stub returns through. The `X86State` the oracle
    /// transfers has no segment field either, so even a survivable load would be
    /// invisible to `compare`. `tests/segment_load_test.rs` is where these are
    /// checked instead, and it says so at the top.
    ///
    /// Both memory reads happen before either write. A selector read that faults
    /// must not leave the destination register already holding the offset -
    /// there is nothing to roll back with, and a half-applied `LSS` is the exact
    /// state the instruction exists to make impossible.
    pub(crate) fn execute_load_far_pointer(
        &mut self,
        inst: &Instruction,
        segment: Register,
    ) -> Result<()> {
        if inst.op_kind(0) != OpKind::Register || inst.op_kind(1) != OpKind::Memory {
            return Err(EmulatorError::UnsupportedInstruction(format!(
                "{:?} wants a register and a far pointer in memory, got {:?} and {:?}",
                inst.mnemonic(),
                inst.op_kind(0),
                inst.op_kind(1)
            )));
        }

        let width = inst.op_register(0).size();
        let addr = self.effective_address(inst, 1)?;
        let offset = self.read_memory_sized(addr, width)?;
        let selector = self.read_memory_sized(addr.wrapping_add(width as u64), 2)?;

        self.write_operand(inst, 0, offset)?;
        self.engine.cpu.write_reg(segment, selector);
        Ok(())
    }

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
        self.write_memory_sized(new_sp, value, stack_size)?;
        self.write_stack_reg(Register::RSP, new_sp, sp_width);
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

        self.write_stack_reg(Register::RSP, sp, sp_width);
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

        self.write_stack_reg(Register::RSP, sp, sp_width);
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
        if inst.op_kind(1) != OpKind::Memory {
            return Err(EmulatorError::UnsupportedInstruction(
                "Expected memory operand for LEA".to_string(),
            ));
        }
        // LEA returns an offset, never a segmented linear address.
        let offset = self.effective_offset(inst)?;
        self.write_operand(inst, 0, offset)
    }

    pub(crate) fn execute_pop(&mut self, inst: &Instruction) -> Result<()> {
        let stack_size = stack_operand_size(inst)?;
        let sp_width = self.engine.stack_width();

        let sp = mask_to_width(self.engine.cpu.read_reg(Register::RSP), sp_width);
        let value = self.read_memory_sized(sp, stack_size)?;

        let new_sp = mask_to_width(sp.wrapping_add(stack_size as u64), sp_width);
        if inst.op_kind(0) == OpKind::Memory {
            // A 16-bit stack update retains the upper backing-register bits;
            // a 32-bit update zero-extends, exactly as write_stack_reg does.
            let post_rsp = if sp_width == 2 {
                (self.engine.cpu.read_reg(Register::RSP) & !0xFFFF) | new_sp
            } else {
                new_sp
            };
            let addr = self.pop_memory_address(inst, post_rsp)?;
            let size = self.get_operand_size_from_instruction(inst, 0)?;
            self.write_memory_sized(addr, value, size)?;
            self.write_stack_reg(Register::RSP, new_sp, sp_width);
        } else {
            // Preserve register ordering: POP SP keeps the popped value, not
            // the increment, including partial-register merge semantics.
            self.write_stack_reg(Register::RSP, new_sp, sp_width);
            self.write_operand(inst, 0, value)?;
        }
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

    /// The whole of the VEX register/memory move family, at either vector
    /// length and in all three directions.
    ///
    /// `VMOVUPS`, `VMOVAPS`, `VMOVUPD`, `VMOVAPD`, `VMOVDQU`, `VMOVDQA`,
    /// `VLDDQU`, `VMOVNTPS`, `VMOVNTPD`, `VMOVNTDQ` and `VMOVNTDQA` were, or
    /// would have been, eleven copies of this function. They differ on real
    /// hardware in the ways [`sse_move_128`](Self::sse_move_128) sets out for
    /// their legacy twins — a float/integer domain tag that decides a bypass
    /// penalty, and a non-temporal hint that has nothing to change in one flat
    /// memory with no cache and no second observer — and in one thing the
    /// engine does model, though no longer here: the aligned forms `#GP(0)` on
    /// a memory operand that is not aligned to the vector length.
    /// `LDDQU` is architecturally `MOVDQU` outright.
    ///
    /// What is **not** shared with the legacy twins is the one thing that
    /// actually differs: a VEX.128 register write zeroes bits 255:128
    /// (`try_write_xmm`) where a legacy write preserves them
    /// (`try_write_xmm_legacy`). Routing a VEX encoding through
    /// `sse_move_128` would be right about all 128 bits it names and wrong
    /// about the 128 it does not.
    ///
    /// # The alignment requirement, and the two encodings it does not reach
    ///
    /// 16 bytes at VEX.128, 32 at VEX.256 — both measured on the host rather
    /// than read off a table, by `tests/differential/faults.rs`. **The check
    /// itself is not in this function and never was a property of it**: it is
    /// `Engine::required_operand_alignment`, consulted by
    /// `calculate_memory_address`, which is what makes the same rule reach the
    /// other thousand-odd encodings that take a vector memory operand instead
    /// of only the eleven here. An **EVEX**
    /// encoding of one of these mnemonics arrives here too, and the plain
    /// unmasked EVEX.128/256 forms obey exactly the same rule, which was
    /// measured alongside the VEX ones. The two EVEX forms this does *not*
    /// speak for are refused before they reach any handler, by
    /// `engine/evex.rs`'s guard:
    ///
    /// * **a masked form.** Measured: an EVEX aligned move whose opmask is
    ///   **zero** does not fault at any misalignment, and one with any element
    ///   enabled faults on the whole operand's alignment exactly as the
    ///   unmasked form does. Modelling that needs the opmask, which the guard
    ///   refuses, so nothing here has to know it.
    /// * **a ZMM-width form**, whose requirement is 64 rather than the 16 that
    ///   `is_256` being false would produce here. Also refused by the guard —
    ///   for the far larger reason that this function moves 128 or 256 bits and
    ///   a ZMM operand is 512.
    fn vex_move(&mut self, inst: &Instruction, what: &str) -> Result<()> {
        // The vector length comes from whichever operand is a register; a
        // memory operand's size agrees with it, but only one of the two is
        // always present.
        let is_256 = match (inst.op_kind(0), inst.op_kind(1)) {
            (OpKind::Register, _) => inst.op_register(0).is_ymm(),
            (_, OpKind::Register) => inst.op_register(1).is_ymm(),
            _ => false,
        };
        match (inst.op_kind(0), inst.op_kind(1)) {
            (OpKind::Register, OpKind::Register) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let src_reg = self.convert_register(inst.op_register(1))?;
                if is_256 {
                    let value = self.engine.cpu.try_read_ymm(src_reg)?;
                    self.engine.cpu.try_write_ymm(dst_reg, value)
                } else {
                    let value = self.engine.cpu.try_read_xmm(src_reg)?;
                    self.engine.cpu.try_write_xmm(dst_reg, value)
                }
            }
            (OpKind::Register, OpKind::Memory) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;
                if is_256 {
                    let value = self.read_ymm_memory(inst, 1)?;
                    self.engine.cpu.try_write_ymm(dst_reg, value)
                } else {
                    let addr = self.calculate_memory_address(inst, 1)?;
                    let value = self.read_memory_128(addr)?;
                    self.engine.cpu.try_write_xmm(dst_reg, value)
                }
            }
            (OpKind::Memory, OpKind::Register) => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                // Both widths check alignment before issuing the store.
                if is_256 {
                    let value = self.engine.cpu.try_read_ymm(src_reg)?;
                    self.write_ymm_memory(inst, 0, value)
                } else {
                    let addr = self.calculate_memory_address(inst, 0)?;
                    let value = self.engine.cpu.try_read_xmm(src_reg)?;
                    self.write_memory_128(addr, value)
                }
            }
            (a, b) => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported {what} operand types: {a:?}, {b:?}"
            ))),
        }
    }

    pub(crate) fn execute_vmovdqu(&mut self, inst: &Instruction) -> Result<()> {
        self.vex_move(inst, "VMOVDQU")
    }

    pub(crate) fn execute_vmovdqa(&mut self, inst: &Instruction) -> Result<()> {
        self.vex_move(inst, "VMOVDQA")
    }

    pub(crate) fn execute_vmovups(&mut self, inst: &Instruction) -> Result<()> {
        self.vex_move(inst, "VMOVUPS")
    }

    pub(crate) fn execute_vmovaps(&mut self, inst: &Instruction) -> Result<()> {
        self.vex_move(inst, "VMOVAPS")
    }

    /// `VLDDQU xmm1, m128` / `VLDDQU ymm1, m256` — architecturally `VMOVDQU`.
    pub(crate) fn execute_vlddqu(&mut self, inst: &Instruction) -> Result<()> {
        self.vex_move(inst, "VLDDQU")
    }

    pub(crate) fn execute_vmovntps(&mut self, inst: &Instruction) -> Result<()> {
        self.vex_move(inst, "VMOVNTPS")
    }

    pub(crate) fn execute_vmovntpd(&mut self, inst: &Instruction) -> Result<()> {
        self.vex_move(inst, "VMOVNTPD")
    }

    pub(crate) fn execute_vmovntdq(&mut self, inst: &Instruction) -> Result<()> {
        self.vex_move(inst, "VMOVNTDQ")
    }

    pub(crate) fn execute_vmovntdqa(&mut self, inst: &Instruction) -> Result<()> {
        self.vex_move(inst, "VMOVNTDQA")
    }

    /// The whole of the 128-bit SSE register/memory move family: load, store,
    /// or register-to-register, whichever of the three the encoding names.
    ///
    /// `MOVAPS`, `MOVUPS`, `MOVAPD`, `MOVUPD`, `MOVDQA` and `MOVDQU` were four
    /// byte-for-byte copies of this function. They differ on real hardware in
    /// exactly two ways. One the engine models, though not in this function:
    /// the `A` forms raise `#GP(0)` on a memory operand that is not 16-byte
    /// aligned and the `U` forms do not, which
    /// `Engine::required_operand_alignment` decides for every encoding at
    /// once rather than for these six. The other it does not and cannot: the
    /// float/integer domain tag that decides a bypass-forwarding penalty is a
    /// timing property of a pipeline this emulator does not simulate.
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
    ///   They **do** take the alignment check — measured, not assumed.
    /// - **`MOVNTDQA`** is the load carrying the same hint, and takes it too.
    /// - **`LDDQU`** is architecturally `MOVDQU` outright, alignment included.
    ///   The SDM's own description is that it may fetch more data than the 16
    ///   bytes named and extract the operand from it — a permission about how
    ///   the *bus* is used, offered to "improve performance", that changes no
    ///   architectural state and is unobservable to the program.
    ///
    /// `MOVNTI` is the one member of the non-temporal family that is *not*
    /// here, and it is the one that does not fault: it is routed through the
    /// ordinary operand path by `execute_movnti`, which is right, and the host
    /// agrees — `movnti m32/m64` at every misalignment completes.
    ///
    /// Those five encodings name one direction each, so the arms they cannot
    /// reach are unreachable rather than wrong; `what` names the mnemonic the
    /// program actually contained if a decode ever produces an operand pair
    /// nothing in this family has.
    fn sse_move_128(&mut self, inst: &Instruction, what: &str) -> Result<()> {
        match (inst.op_kind(0), inst.op_kind(1)) {
            (OpKind::Register, OpKind::Register) => {
                // No memory operand, so no alignment to require: `movaps xmm0,
                // xmm1` is legal at every value of every register.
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

    /// `VMOVD`/`VMOVQ` — the scalar-vector boundary, and **not**
    /// `MOVD`/`MOVQ` with a `V` in front.
    ///
    /// The whole difference is what happens to the bits the instruction does
    /// not write. `MOVD xmm1, r32` is a legacy SSE encoding: it zeroes
    /// `DEST[127:32]` but leaves `DEST[255:128]` — bits of the aliased YMM
    /// register — exactly as it found them. The VEX forms zero everything above
    /// the datum instead: `VMOVD xmm1, r32` gives `DEST[255:32] := 0`, and
    /// `VMOVQ xmm1, r64` and `VMOVQ xmm1, xmm2/m64` give `DEST[255:64] := 0`.
    /// So routing these into [`execute_movd`](Self::execute_movd) would be
    /// right about the datum and wrong about 128 bits, silently — which is why
    /// the upper-lane rule is the one thing this handler does *not* share with
    /// the legacy pair: [`try_write_xmm`](crate::CpuState::try_write_xmm) here
    /// against `try_write_xmm_legacy` there. Only a draw whose destination
    /// already holds a non-zero upper lane can tell those two apart, which is
    /// why every case in `avx.rs`'s `vex_gpr_moves` is `.wide()`.
    ///
    /// The store directions write the low 32 or 64 bits and no vector state at
    /// all: to a GPR through
    /// [`try_write_reg`](crate::CpuState::try_write_reg), which applies
    /// x86-64's own zero-extension rule for a 32-bit destination, or to memory
    /// as exactly 4 or 8 bytes.
    ///
    /// Unmasked EVEX.128 forms reach this too, deliberately: their only
    /// architectural difference is zeroing 511:128 rather than 255:128, and
    /// remu64 has no ZMM register file for those bits to live in. The masked,
    /// broadcast and ZMM forms never arrive — `engine/evex.rs` refuses them
    /// before dispatch.
    fn execute_vex_move_gpr(&mut self, inst: &Instruction, name: &str, width: u32) -> Result<()> {
        // `width` is this handler's own contract, so the datum is narrowed here
        // rather than left to the accessors. They happen to narrow it too — a
        // read of `Register::EAX` returns 32 bits, a 4-byte memory read returns
        // 4 bytes — but that makes VMOVD's width depend on `convert_register`
        // having mapped operand 1 to the 32-bit register name, which is a fact
        // about the decoder rather than about this instruction.
        let mask: u64 = if width == 64 {
            u64::MAX
        } else {
            u32::MAX as u64
        };
        let bytes = (width / 8) as usize;

        match (inst.op_kind(0), inst.op_kind(1)) {
            (OpKind::Register, OpKind::Register) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let src_reg = self.convert_register(inst.op_register(1))?;
                if dst_reg.is_xmm() {
                    // xmm <- r32/r64, or xmm <- xmm for VMOVQ's F3.0F.7E and
                    // 66.0F.D6 register forms. Both zero everything above the
                    // datum, so both go through the VEX write path.
                    let source = if src_reg.is_xmm() {
                        self.engine.cpu.try_read_xmm(src_reg)? as u64
                    } else {
                        self.engine.cpu.try_read_reg(src_reg)?
                    };
                    self.engine
                        .cpu
                        .try_write_xmm(dst_reg, (source & mask) as u128)
                } else if src_reg.is_xmm() {
                    let source = self.engine.cpu.try_read_xmm(src_reg)? as u64;
                    self.engine.cpu.try_write_reg(dst_reg, source & mask)
                } else {
                    Err(EmulatorError::UnsupportedInstruction(format!(
                        "{name} requires at least one XMM register"
                    )))
                }
            }
            (OpKind::Register, OpKind::Memory) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;
                if !dst_reg.is_xmm() {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "{name} requires an XMM destination for a memory source"
                    )));
                }
                let addr = self.calculate_memory_address(inst, 1)?;
                let source = self.read_memory_sized(addr, bytes)?;
                self.engine
                    .cpu
                    .try_write_xmm(dst_reg, (source & mask) as u128)
            }
            (OpKind::Memory, OpKind::Register) => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                if !src_reg.is_xmm() {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "{name} requires an XMM source for a memory destination"
                    )));
                }
                let source = self.engine.cpu.try_read_xmm(src_reg)? as u64;
                let addr = self.calculate_memory_address(inst, 0)?;
                self.write_memory_sized(addr, source & mask, bytes)
            }
            (a, b) => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported {name} operand types: {a:?}, {b:?}"
            ))),
        }
    }

    /// `VMOVD xmm1, r/m32` and `VMOVD r/m32, xmm1`. See
    /// [`execute_vex_move_gpr`](Self::execute_vex_move_gpr) for the upper-lane
    /// rule that makes this a different instruction from `MOVD`.
    pub(crate) fn execute_vmovd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_move_gpr(inst, "VMOVD", 32)
    }

    /// `VMOVQ` in all four of its encodings — `xmm1, r/m64`, `r/m64, xmm1`,
    /// `xmm1, xmm2/m64` and `xmm2/m64, xmm1`. iced hands them all to this one
    /// mnemonic, and the architecture gives them all one rule: move the low 64
    /// bits, and zero everything above them in a register destination.
    pub(crate) fn execute_vmovq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_move_gpr(inst, "VMOVQ", 64)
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
        // The VEX load form has three operands — `VMOVHPS xmm1, xmm2, m64` —
        // and takes the half it does *not* load from source 1 rather than from
        // the destination, then zeroes bits 255:128. The store form has two in
        // both encodings and writes no register at all, so there is nothing for
        // the VEX rule to apply to.
        let vex = inst.op_count() == 3;
        let base_op = if vex { 1 } else { 0 };
        let src_op = inst.op_count() - 1;

        match (inst.op_kind(0), inst.op_kind(src_op)) {
            // `MOVHPS xmm1, m64` / `MOVLPS xmm1, m64`: load the named half and
            // leave the other one exactly as it was. "Leave alone" is the part
            // an implementation that writes the whole register still gets right
            // whenever the other half happened to hold zero.
            (OpKind::Register, OpKind::Memory) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let base_reg = self.convert_register(inst.op_register(base_op))?;
                let addr = self.calculate_memory_address(inst, src_op)?;
                let value = self.read_memory_64(addr)?;
                let base = self.engine.cpu.try_read_xmm(base_reg)?;
                let result = half.replace(base, value);
                if vex {
                    self.engine.cpu.try_write_xmm(dst_reg, result)
                } else {
                    self.engine.cpu.try_write_xmm_legacy(dst_reg, result)
                }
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
                inst.op_kind(src_op)
            ))),
        }
    }

    /// `MOVHLPS`/`MOVLHPS` and their VEX forms:
    /// `DEST[dst_half] := SRC2[src_half]`, with the other half of the
    /// destination taken from the merge source.
    ///
    /// These are the register-source forms of the very opcodes `MOVLPS` and
    /// `MOVHPS` use with a memory operand, and they are *not* the same
    /// instruction: `movlps xmm1, m64` fills the low half from memory, while the
    /// reg/reg encoding of that same opcode is `MOVHLPS`, which fills the low
    /// half from the source's **high** one. Both halves are named explicitly so
    /// the mirror pair reads as each other's reverse.
    ///
    /// The VEX form takes the untouched half from source 1 and zeroes bits
    /// 255:128; the SSE form leaves the destination's own untouched half and
    /// its upper 128 alone.
    fn move_xmm_half_reg(
        &mut self,
        inst: &Instruction,
        dst_half: XmmHalf,
        src_half: XmmHalf,
        what: &str,
    ) -> Result<()> {
        let vex = inst.op_count() == 3;
        let base_op = if vex { 1 } else { 0 };
        let src_op = inst.op_count() - 1;

        if inst.op_kind(0) != OpKind::Register || inst.op_kind(src_op) != OpKind::Register {
            return Err(EmulatorError::UnsupportedInstruction(format!(
                "{what} takes vector registers, got {:?}, {:?}",
                inst.op_kind(0),
                inst.op_kind(src_op)
            )));
        }

        let dst_reg = self.convert_register(inst.op_register(0))?;
        let base_reg = self.convert_register(inst.op_register(base_op))?;
        let src_reg = self.convert_register(inst.op_register(src_op))?;
        let src = self.engine.cpu.try_read_xmm(src_reg)?;
        let base = self.engine.cpu.try_read_xmm(base_reg)?;
        let result = dst_half.replace(base, src_half.get(src));
        if vex {
            self.engine.cpu.try_write_xmm(dst_reg, result)
        } else {
            self.engine.cpu.try_write_xmm_legacy(dst_reg, result)
        }
    }

    pub(crate) fn execute_movhps(&mut self, inst: &Instruction) -> Result<()> {
        // MOVHPS/VMOVHPS — the *high* quadword, loaded or stored.
        self.move_xmm_half(inst, XmmHalf::High, "MOVHPS")
    }

    pub(crate) fn execute_movlps(&mut self, inst: &Instruction) -> Result<()> {
        // MOVLPS/VMOVLPS — the *low* quadword.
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

    /// `MOVSLDUP` and `MOVSHDUP` (SSE3), and their VEX forms: each 64-bit half
    /// of the source contributes *one* of its two doublewords to both of the
    /// destination's, and `odd` says which.
    ///
    /// `MOVSLDUP` takes the **even** (low) element of each pair — the source
    /// `[s0, s1, s2, s3]` becomes `[s0, s0, s2, s2]` — and `MOVSHDUP` the
    /// **odd** (high) one, `[s1, s1, s3, s3]`. The mnemonics differ by one
    /// letter, both results are well-formed, and half of every random draw has
    /// them agreeing, so which is which is settled against the hardware on
    /// draws whose lanes the roster requires to have been pairwise distinct.
    ///
    /// The whole destination is written, unlike the `MOVH*`/`MOVL*` family
    /// above: nothing of the old value survives.
    fn duplicate_dwords(
        &mut self,
        inst: &Instruction,
        odd: bool,
        what: &str,
        vex: bool,
    ) -> Result<()> {
        let dup = move |src: u128| {
            let mut result = 0u128;
            for lane in 0..4u32 {
                // Lane 0 and 1 both take pair 0's chosen element, 2 and 3 pair 1's.
                let from = (lane & !1) | u32::from(odd);
                result |= ((src >> (from * 32)) & 0xFFFF_FFFF) << (lane * 32);
            }
            result
        };
        if vex {
            return self.execute_vex_unop(inst, what, dup);
        }
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src = self.sse_source_128(inst, what)?;
        self.engine.cpu.try_write_xmm_legacy(dst_reg, dup(src))
    }

    pub(crate) fn execute_movsldup(&mut self, inst: &Instruction) -> Result<()> {
        // MOVSLDUP xmm1, xmm2/m128: [s0, s0, s2, s2].
        self.duplicate_dwords(inst, false, "MOVSLDUP", false)
    }

    pub(crate) fn execute_vmovsldup(&mut self, inst: &Instruction) -> Result<()> {
        self.duplicate_dwords(inst, false, "VMOVSLDUP", true)
    }

    pub(crate) fn execute_movshdup(&mut self, inst: &Instruction) -> Result<()> {
        // MOVSHDUP xmm1, xmm2/m128: [s1, s1, s3, s3].
        self.duplicate_dwords(inst, true, "MOVSHDUP", false)
    }

    pub(crate) fn execute_vmovshdup(&mut self, inst: &Instruction) -> Result<()> {
        self.duplicate_dwords(inst, true, "VMOVSHDUP", true)
    }

    /// `MOVDDUP xmm1, xmm2/m64` (SSE3) and `VMOVDDUP` at both vector lengths:
    /// each 128-bit lane's **low** quadword, written to both of that lane's
    /// quadwords.
    ///
    /// **The 128-bit memory form reads eight bytes, not sixteen** — it is the
    /// one member of this family whose operand is narrower than the register,
    /// which also means it has no 16-byte alignment requirement to observe. The
    /// 256-bit form does read a full `m256` and duplicates within each lane, so
    /// the two cannot share a fixed load width; that is the whole reason this
    /// does not go through `execute_vex_unop`, whose 128-bit path loads an
    /// `m128`.
    ///
    /// The register form takes the low half of each lane and ignores its high
    /// half, so a draw whose two halves differ is what separates this from a
    /// broadcast of the wrong one.
    pub(crate) fn execute_movddup(&mut self, inst: &Instruction) -> Result<()> {
        self.move_and_duplicate(inst, "MOVDDUP", false)
    }

    pub(crate) fn execute_vmovddup(&mut self, inst: &Instruction) -> Result<()> {
        self.move_and_duplicate(inst, "VMOVDDUP", true)
    }

    fn move_and_duplicate(&mut self, inst: &Instruction, what: &str, vex: bool) -> Result<()> {
        let dup = |lane: u128| {
            let low = lane & u128::from(u64::MAX);
            low | (low << 64)
        };
        let dst_reg = self.convert_register(inst.op_register(0))?;

        if inst.op_register(0).is_ymm() {
            let src = match inst.op_kind(1) {
                OpKind::Register => {
                    let reg = self.convert_register(inst.op_register(1))?;
                    self.engine.cpu.try_read_ymm(reg)?
                }
                OpKind::Memory => self.read_ymm_memory(inst, 1)?,
                kind => {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "Unsupported {what} source operand type: {kind:?}"
                    )));
                }
            };
            return self
                .engine
                .cpu
                .try_write_ymm(dst_reg, [dup(src[0]), dup(src[1])]);
        }

        let low = u128::from(self.sse_source_64(inst, what)?);
        let result = dup(low);
        if vex {
            self.engine.cpu.try_write_xmm(dst_reg, result)
        } else {
            self.engine.cpu.try_write_xmm_legacy(dst_reg, result)
        }
    }

    /// `[V]MASKMOVDQU xmm1, xmm2` — store the bytes of `xmm1` to `DS:(E)DI`, one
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
    ///
    /// **A fault commits nothing, and the mask does not decide whether there
    /// is one.** The SDM calls MASKMOVDQU's page faults implementation
    /// specific, so the host decides: `masked_stores_at_a_guard_page` in
    /// `tests/differential/veh.rs` runs it sixteen bytes across a guard page
    /// under every kind of mask, the empty one included, and this host faults
    /// at the guard's first byte every time and leaves the writable page
    /// untouched. So write rights are proven for all sixteen bytes (each at
    /// its own wrapped address) before a selected byte is written, and only
    /// the selected bytes reach the write hook and memory.
    ///
    /// Checking the masked-off bytes is **the AMD-observed choice** of an
    /// implementation-specific behaviour (AMD Ryzen 9 9950X3D, AuthenticAMD),
    /// not an architectural rule: another implementation may skip them, and
    /// the oracle compares those rows in full only on an AuthenticAMD host.
    pub(crate) fn execute_maskmovdqu(&mut self, inst: &Instruction) -> Result<()> {
        let base = self.implicit_di_pointer(inst)?;
        let data_reg = self.convert_register(inst.op_register(1))?;
        let mask_reg = self.convert_register(inst.op_register(2))?;
        let data = self.engine.cpu.try_read_xmm(data_reg)?.to_le_bytes();
        let mask = self.engine.cpu.try_read_xmm(mask_reg)?.to_le_bytes();

        let checked: [(u64, usize); 16] = std::array::from_fn(|i| (base.at(i), 1));
        let pieces: Vec<(u64, &[u8])> = (0..16)
            .filter(|&i| mask[i] & 0x80 != 0)
            .map(|i| (base.at(i), std::slice::from_ref(&data[i])))
            .collect();
        self.masked_store(&pieces, &checked)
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

        // Only the low bits that fit in the target width — and for the two
        // widths that reach bits 16 and 17, not those two. SDM Vol. 2B,
        // PUSHF/PUSHFD/PUSHFQ, Operation: the `OperandSize = 32` arm is
        // `push (EFLAGS AND 00FCFFFFH); (* VM and RF bits are cleared in
        // image stored on the stack *)`, the `OperandSize = 64` arm is
        // `push (RFLAGS AND 00000000_00FCFFFFH)` with the same comment, and
        // the 16-bit arm is `push (EFLAGS); (* Lower 16 bits only *)`, whose
        // image stops below bit 16 and so has nothing to clear. The register
        // file is untouched: the mask is on the image. Until hardening wave 4
        // this stored both bits as found, and the differential oracle could
        // not see it — nothing in this engine sets RF or VM, and silicon
        // stores both as 0, so "clear" and "keep" were the same answer
        // through it. `tests/popf_rf_clear_test.rs` (`pushfd_*`/`pushfq_*`)
        // sets both bits in the register file by hand and is the one test
        // that can tell the two apart.
        use crate::cpu::Flags;
        let mut rflags_value = super::mask_to_width(self.engine.cpu.rflags.bits(), width);
        if width > 2 {
            rflags_value &= !(Flags::RF | Flags::VM).bits();
        }

        // PUSHF/POPF consulted `stack_width()` nowhere at all until task 113,
        // which is the *other* half of 4B.7's defect rather than the same one:
        // every other push masked the pointer and then replaced the whole
        // 64-bit register, and these two did neither. So `SP` did not wrap at
        // 16 bits here, where the SDM's `PUSHF` pseudocode wraps it exactly as
        // `PUSH`'s does, and the upper half of `ESP` survived by accident
        // instead of on purpose. Both are fixed by routing through the same two
        // things every other stack handler uses.
        let sp_width = self.engine.stack_width();
        let rsp = mask_to_width(self.engine.cpu.read_reg(Register::RSP), sp_width);
        let new_rsp = mask_to_width(rsp.wrapping_sub(width as u64), sp_width);
        // Store first, as PUSH does: a refused store leaves RSP where it was.
        self.write_memory_sized(new_rsp, rflags_value, width)?;
        self.write_stack_reg(Register::RSP, new_rsp, sp_width);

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

        // The same two omissions as `PUSHF` above, in the other direction.
        let sp_width = self.engine.stack_width();
        let rsp = mask_to_width(self.engine.cpu.read_reg(Register::RSP), sp_width);
        let rflags_value = self.read_memory_sized(rsp, width)?;

        let new_rsp = mask_to_width(rsp.wrapping_add(width as u64), sp_width);
        self.write_stack_reg(Register::RSP, new_rsp, sp_width);

        // Restore into RFLAGS — narrower widths only affect the low
        // bits; upper bits stay whatever the CPU had before (matches
        // real x86 semantics for POPFD on x86-64).
        use crate::cpu::Flags;
        let existing = self.engine.cpu.rflags.bits();
        // **The bits a user-mode POPF cannot install.** This engine models
        // execution at CPL 3 (`FaultsInUserMode` is the variant that says so),
        // and the SDM's POPF pseudocode for `CPL > 0` — protected,
        // compatibility and 64-bit mode alike — is: IOPL, VIP, VIF and VM
        // are unchanged, IF is unchanged when `CPL > IOPL`, and the 32- and
        // 64-bit pops *clear* RF ("RF is cleared" is in every `OperandSize =
        // 4` and `= 8` arm of the pseudocode; only the 16-bit pop, whose image
        // stops at bit 15, leaves it). Measured on the host at CPL 3 with
        // IOPL 0 (`tests/differential/mode32_blind.rs`,
        // `popfd_at_cpl3_leaves_if_and_iopl_alone`): an image of `0x3002` —
        // IF clear, IOPL 3 — popped by POPFD and pushed back by PUSHFD came
        // out `0x202` on silicon, and `0x3002` here. Every earlier POPF case
        // in the suite handed both engines an image with IF set and IOPL zero,
        // the values a user thread runs with, so the rule had never been
        // asked. `Flags::IOPL` is read from the *current* flags rather than
        // assumed zero, so a consumer that seeds a context with IOPL 3 gets
        // the SDM's other arm rather than a constant this engine invented.
        //
        // The RF clear is **not observable through the oracle**: nothing in
        // this engine ever sets RF, and PUSHF on silicon stores it as 0, so an
        // image with bit 16 set can only come from a hand-written store —
        // `tests/popf_rf_clear_test.rs` is that store, and the one test that
        // can tell "clear RF" from "keep RF".
        let cpl: u64 = 3;
        let iopl = (existing & Flags::IOPL.bits()) >> 12;
        let mut kept = Flags::IOPL | Flags::VIP | Flags::VIF | Flags::VM;
        if cpl > iopl {
            kept |= Flags::IF;
        }
        let existing_high = existing & !super::width_mask(width);
        let mut merged = ((existing_high | rflags_value) & !kept.bits()) | (existing & kept.bits());
        if width > 2 {
            merged &= !Flags::RF.bits();
        }
        // Bit 1 is hardwired to 1; a popped image with it clear must not
        // clear it here either.
        self.engine.cpu.rflags = Flags::from_bits_truncate(merged) | Flags::RESERVED1;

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
