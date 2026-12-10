use super::{mask_to_width, width_mask};
use crate::engine::ExecutionContext;
use crate::error::{EmulatorError, Result};
use crate::memory::MemoryTrait;
use crate::{FaultOutcome, Flags, HookManager, PortInOutcome, Register};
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

/// Width, in bytes, of the operand near CALL/RET push or pop — 2 under a
/// `66h` operand-size override, 4 in 32-bit mode, 8 in 64-bit mode (where
/// `66h` has no effect on RET/CALL's default of 64, since REX.W would be the
/// only thing able to widen it further and 64 is already the ceiling).
///
/// This is deliberately independent of [`ExecutionContext::engine`]'s mode:
/// iced decodes a `66h`-prefixed near CALL/RET into a distinct `Code` variant
/// (`Callw_rel16`/`Retnw` vs. the unprefixed `Calld_rel32`/`Retnd` or
/// `Callq_rel32`/`Retnq`), the same way it does for [`far_offset_width`]
/// above and for `execute_retf`'s far-return slot width — so keying off the
/// variant is both correct and already this file's convention, rather than
/// introducing a new way to read the prefix.
///
/// Not used for RET's own `imm16` adjustment: that is a separate stack-
/// pointer displacement on top of this slot width, read directly off the
/// operand in `execute_ret`.
fn near_call_ret_width(inst: &Instruction) -> usize {
    match inst.code() {
        Code::Call_rel16 | Code::Call_rm16 | Code::Retnw | Code::Retnw_imm16 => 2,
        Code::Call_rel32_32 | Code::Call_rm32 | Code::Retnd | Code::Retnd_imm16 => 4,
        Code::Call_rel32_64 | Code::Call_rm64 | Code::Retnq | Code::Retnq_imm16 => 8,
        // Not a near CALL/RET (far forms are dispatched elsewhere before this
        // is ever consulted) — the engine mode is the only sensible fallback.
        _ => 8,
    }
}

/// Width, in bytes, of ENTER's/LEAVE's saved-frame-pointer slot — the same
/// `66h`-sensitive operand size as `near_call_ret_width`, keyed off the same
/// kind of `Code` variant split (`Enterw_imm16_imm8`/`Leavew` vs. the 32- and
/// 64-bit forms).
fn enter_leave_width(inst: &Instruction) -> usize {
    match inst.code() {
        Code::Enterw_imm16_imm8 | Code::Leavew => 2,
        Code::Enterd_imm16_imm8 | Code::Leaved => 4,
        Code::Enterq_imm16_imm8 | Code::Leaveq => 8,
        _ => 8,
    }
}

/// Counter width (2/4/8, for CX/ECX/RCX) LOOP/LOOPE/LOOPNE decrement and test.
///
/// The address-size attribute — not the operand-size or the engine's default
/// mode — picks this register, exactly as it does for the string-instruction
/// pointer/count registers (`string_addr_width` in `string_ops.rs`). iced
/// bakes the *actual* counter register into the `Code` variant itself
/// (`Loop_rel8_64_RCX` vs `Loop_rel8_64_ECX` is the difference a bare LOOP vs.
/// a `67h`-prefixed LOOP decodes to in 64-bit mode), which is more direct
/// here than re-deriving it from a prefix byte, and it is the same technique
/// `far_offset_width` above already uses to key off a `Code` variant rather
/// than the engine mode.
fn loop_counter_width(inst: &Instruction) -> usize {
    match inst.code() {
        Code::Loop_rel8_16_CX
        | Code::Loop_rel8_32_CX
        | Code::Loope_rel8_16_CX
        | Code::Loope_rel8_32_CX
        | Code::Loopne_rel8_16_CX
        | Code::Loopne_rel8_32_CX => 2,
        Code::Loop_rel8_16_ECX
        | Code::Loop_rel8_32_ECX
        | Code::Loop_rel8_64_ECX
        | Code::Loope_rel8_16_ECX
        | Code::Loope_rel8_32_ECX
        | Code::Loope_rel8_64_ECX
        | Code::Loopne_rel8_16_ECX
        | Code::Loopne_rel8_32_ECX
        | Code::Loopne_rel8_64_ECX => 4,
        Code::Loop_rel8_16_RCX
        | Code::Loop_rel8_64_RCX
        | Code::Loope_rel8_16_RCX
        | Code::Loope_rel8_64_RCX
        | Code::Loopne_rel8_16_RCX
        | Code::Loopne_rel8_64_RCX => 8,
        // Not a LOOP/LOOPE/LOOPNE — unreachable from execute_loop*, which
        // only ever get one of the variants above from the dispatch table.
        _ => 8,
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
    ///
    /// Every caller passes [`far_transfer_cs`](Self::far_transfer_cs)
    /// first: loading a selector for code of another width without switching
    /// the engine's mode would decode the target in the wrong width.
    fn load_cs_selector(&mut self, selector: u16) {
        self.engine.cpu.segments.cs.selector = selector;
    }

    /// Decide a far transfer to `selector:target`: the selector CS is to hold
    /// afterwards, or the refusal. Every far transfer calls this after reading
    /// its operands and before changing anything a guest can see.
    ///
    /// The engine's mode is fixed at construction, so a transfer into a code
    /// segment of another width cannot be honoured, and letting it through
    /// would decode the target in the old width — a silently wrong answer.
    /// The width of the target segment is what the embedder's code-segment
    /// model ([`Engine::set_code_segment_width`](crate::Engine::set_code_segment_width))
    /// names for it; a segment the model does not name passes only if it is
    /// the one already in CS. A model entry is believed over the shortcut, so
    /// an engine left on a CS its model names at another width refuses even a
    /// transfer that keeps the selector. See
    /// [`EmulatorError::FarTransferChangesCodeWidth`].
    ///
    /// In `Mode32`/`Mode64` the RPL is handled as the SDM says (Vol. 2, JMP,
    /// CALL, RET): segments are compared without it; a far `JMP`/`CALL` loads
    /// `CS = segment | CPL`; a `RETF` below the CPL is `#GP` and above it is a
    /// return to an outer privilege level, refused as
    /// [`EmulatorError::FarReturnToOuterPrivilege`]. `Mode16` has no RPL and
    /// loads the selector as given.
    fn far_transfer_cs(
        &self,
        inst: &Instruction,
        selector: u16,
        target: u64,
        is_return: bool,
    ) -> Result<u16> {
        let current = self.engine.cpu.segments.cs.selector;
        let from_width = self.engine.mode;
        let protected = from_width != crate::EngineMode::Mode16;
        let cpl = current & 3;

        if protected && is_return {
            let rpl = selector & 3;
            if rpl < cpl {
                return Err(EmulatorError::FaultsInUserMode(format!(
                    "{:?} to CS {selector:#06x}: RPL {rpl} is more privileged than CPL {cpl} (#GP)",
                    inst.code()
                )));
            }
            if rpl > cpl {
                return Err(EmulatorError::FarReturnToOuterPrivilege(Box::new(
                    crate::error::FarReturnDetail {
                        address: inst.ip(),
                        instruction: format!("{:?}", inst.code()),
                        from_selector: current,
                        to_selector: selector,
                        target,
                    },
                )));
            }
        }

        let key = self.engine.code_segment_key(selector);
        let same_segment = key == self.engine.code_segment_key(current);
        let allowed = match self.engine.code_segment_width(selector) {
            Some(width) => width == from_width,
            None => same_segment,
        };
        if !allowed {
            return Err(EmulatorError::FarTransferChangesCodeWidth(Box::new(
                crate::error::FarTransferDetail {
                    address: inst.ip(),
                    instruction: format!("{:?}", inst.code()),
                    from_selector: current,
                    to_selector: selector,
                    target,
                    from_width,
                    to_width: self.engine.code_segment_width(selector),
                },
            )));
        }

        // RETF's RPL equals the CPL by now, so `key | cpl` is the popped
        // selector itself; a far JMP/CALL gets `CS(RPL) <- CPL`.
        Ok(if protected { key | cpl } else { selector })
    }

    /// `JMP ptr16:x` / `JMP m16:x`: CS <- selector, (E|R)IP <- offset.
    fn execute_jmp_far(&mut self, inst: &Instruction, width: usize) -> Result<()> {
        let (selector, offset) = self.read_far_pointer(inst, width)?;
        let cs = self.far_transfer_cs(inst, selector, offset, false)?;
        self.load_cs_selector(cs);
        self.engine.cpu.write_reg(Register::RIP, offset);
        Ok(())
    }

    /// `CALL ptr16:x` / `CALL m16:x`: push CS, push the return offset, then
    /// transfer. Each push is one operand-sized slot, so a 32-bit far call
    /// moves the stack pointer by 8 and CS lands zero-extended at the higher
    /// address.
    fn execute_call_far(&mut self, inst: &Instruction, width: usize) -> Result<()> {
        let (selector, offset) = self.read_far_pointer(inst, width)?;
        let cs = self.far_transfer_cs(inst, selector, offset, false)?;

        let sp_width = self.engine.stack_width();
        let old_cs = self.engine.cpu.segments.cs.selector;
        let mut sp = mask_to_width(self.engine.cpu.read_reg(Register::RSP), sp_width);

        sp = mask_to_width(sp.wrapping_sub(width as u64), sp_width);
        self.write_memory_sized(sp, old_cs as u64, width)?;

        sp = mask_to_width(sp.wrapping_sub(width as u64), sp_width);
        self.write_memory_sized(sp, mask_to_width(inst.next_ip(), width), width)?;

        self.write_stack_reg(Register::RSP, sp, sp_width);
        self.load_cs_selector(cs);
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
        let cs = self.far_transfer_cs(inst, selector, offset, true)?;

        let mut new_sp = sp.wrapping_add(2 * slot as u64);
        if inst.op_count() > 0 {
            new_sp = new_sp.wrapping_add(self.read_operand(inst, 0)?);
        }
        self.write_stack_reg(Register::RSP, new_sp, sp_width);

        self.load_cs_selector(cs);
        self.engine.cpu.write_reg(Register::RIP, offset);
        Ok(())
    }

    /// Port I/O — IN, OUT and the string forms.
    ///
    /// Every one of them raises #GP when CPL exceeds IOPL, which is the case
    /// for the whole of user mode on any ordinary process: IOPL is 0 and code
    /// runs at 3. Real analysed code legitimately probes ports anyway — VM
    /// detection via the VMware backdoor port `0x5658` is the common case —
    /// so IN and OUT's register/immediate forms consult
    /// [`HookManager::on_port_in`]/[`HookManager::on_port_out`] before
    /// reporting the fault: a hook that declines (the `NoHooks` default)
    /// gets exactly the fault this always reported, and one that answers
    /// [`PortInOutcome::Stop`]/[`FaultOutcome::Stop`] declines it *and* ends
    /// the run cleanly, the fault discarded.
    ///
    /// `INS*`/`OUTS*` (the string forms) are deliberately **not** offered to
    /// a hook and keep unconditionally faulting: on top of the port, they
    /// also move a memory operand and adjust RSI/RDI/RCX on every iteration,
    /// which is a separate piece of work this change does not attempt.
    pub(crate) fn execute_port_io(&mut self, inst: &Instruction) -> Result<()> {
        // (operand size in bytes, true for IN / false for OUT). Every IN/OUT
        // `Code` variant keeps the same operand layout: IN's operand 0 is the
        // AL/AX/EAX destination and operand 1 the port; OUT's operand 0 is the
        // port and operand 1 the AL/AX/EAX source. `INS*`/`OUTS*` fall through
        // the wildcard arm below, unconditionally faulting as documented above.
        let (size, is_in) = match inst.code() {
            Code::In_AL_imm8 | Code::In_AL_DX => (1, true),
            Code::In_AX_imm8 | Code::In_AX_DX => (2, true),
            Code::In_EAX_imm8 | Code::In_EAX_DX => (4, true),
            Code::Out_imm8_AL | Code::Out_DX_AL => (1, false),
            Code::Out_imm8_AX | Code::Out_DX_AX => (2, false),
            Code::Out_imm8_EAX | Code::Out_DX_EAX => (4, false),
            _ => {
                return Err(EmulatorError::FaultsInUserMode(format!(
                    "{:?} (#GP: I/O privilege level)",
                    inst.mnemonic()
                )));
            }
        };

        let (port_idx, accum_idx) = if is_in { (1, 0) } else { (0, 1) };
        let port = self.read_operand(inst, port_idx)? as u16;

        let iopl_fault = || {
            EmulatorError::FaultsInUserMode(format!(
                "{:?} (#GP: I/O privilege level)",
                inst.mnemonic()
            ))
        };

        if is_in {
            match self.hooks.on_port_in(self.engine, port, size)? {
                PortInOutcome::Value(value) => {
                    self.write_operand(inst, accum_idx, value)?;
                    Ok(())
                }
                PortInOutcome::Declined => Err(iopl_fault()),
                // Declined, and the run is to end cleanly rather than report
                // the fault: the `IN` does not complete and the accumulator is
                // left alone.
                PortInOutcome::Stop => Err(self.hook_requested_stop()),
            }
        } else {
            let value = self.read_operand(inst, accum_idx)?;
            match self.hooks.on_port_out(self.engine, port, size, value)? {
                FaultOutcome::Handled => Ok(()),
                FaultOutcome::Declined => Err(iopl_fault()),
                FaultOutcome::Stop => Err(self.hook_requested_stop()),
            }
        }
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
    ///
    /// It therefore never loads CS, and cannot carry the guest into code of
    /// another width. An IRET that did pop a frame would have to pass
    /// [`far_transfer_cs`](Self::far_transfer_cs) like
    /// `RETF` does; `far_branch_test.rs` pins that it loads nothing today.
    pub(crate) fn execute_iret(&mut self, inst: &Instruction) -> Result<()> {
        // This refusal precedes any frame read or selector change. Direct
        // callers can repair the frame or instruction and retry from its PC.
        self.engine.cpu.rip = inst.ip();
        Err(EmulatorError::FaultsInUserMode(format!(
            "{:?} outside an interrupt handler (#GP)",
            inst.mnemonic()
        )))
    }

    pub(crate) fn execute_call(&mut self, inst: &Instruction) -> Result<()> {
        if let Some(width) = far_offset_width(inst) {
            return self.execute_call_far(inst, width);
        }

        // The pushed slot's width follows the `66h` operand-size override
        // (`near_call_ret_width`); RSP's own wrap width does not — it stays
        // keyed on the engine mode, same as every other push in this engine.
        let slot = near_call_ret_width(inst);
        let sp_width = self.engine.stack_width();

        // The target is fetched before the return address is pushed (SDM,
        // CALL: the operand is evaluated with the stack pointer as it was on
        // entry). A `call qword ptr [rsp+disp]` addresses its slot through
        // the register the push is about to move, so the order is observable:
        // pushing first read one slot lower, and a memory operand that
        // faulted left RSP already moved. Pinned by the differential case
        // `call qword [rsp+disp]` in `transfers.rs` (2026-09-18).
        let target = self.read_operand(inst, 0)?;

        // Push return address onto stack
        let return_addr = inst.next_ip();
        let sp = mask_to_width(self.engine.cpu.read_reg(Register::RSP), sp_width);
        let new_sp = mask_to_width(sp.wrapping_sub(slot as u64), sp_width);
        // Store first, as PUSH does: a refused store leaves RSP where it was.
        self.write_memory_sized(new_sp, return_addr, slot)?;
        self.write_stack_reg(Register::RSP, new_sp, sp_width);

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
        let slot = near_call_ret_width(inst);
        let sp_width = self.engine.stack_width();

        // Pop return address from stack
        let sp = mask_to_width(self.engine.cpu.read_reg(Register::RSP), sp_width);
        let return_addr = self.read_memory_sized(sp, slot)?;
        let mut new_sp = sp.wrapping_add(slot as u64);

        // Handle ret with immediate (ret imm16) - adjust stack pointer by additional amount
        if inst.op_count() > 0 {
            let imm = self.read_operand(inst, 0)?;
            new_sp = new_sp.wrapping_add(imm);
        }
        self.write_stack_reg(Register::RSP, new_sp, sp_width);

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

    /// Decrement RCX/ECX/CX by the address-size-selected width `loop_counter_width`
    /// resolves, write it back (zero-extending at 32/64 bits, preserving the
    /// upper bits at 16, same convention `string_write_sized` uses for the
    /// string-instruction pointer/count registers), and return the new value
    /// masked to that same width so the caller's zero test only looks at the
    /// bits that were actually decremented.
    fn loop_decrement_counter(&mut self, width: usize) -> u64 {
        let old = self.engine.cpu.read_reg(Register::RCX);
        let new = mask_to_width(old, width).wrapping_sub(1) & width_mask(width);

        let merged = if width >= 4 {
            new
        } else {
            (old & !width_mask(width)) | new
        };
        self.engine.cpu.write_reg(Register::RCX, merged);

        new
    }

    pub(crate) fn execute_loop(&mut self, inst: &Instruction) -> Result<()> {
        // LOOP: Decrement RCX/ECX/CX (per the address-size attribute) and jump
        // if the result is not zero.
        let width = loop_counter_width(inst);
        let new_counter = self.loop_decrement_counter(width);

        if new_counter != 0 {
            self.engine.cpu.rip = inst.near_branch_target();
        }

        Ok(())
    }

    pub(crate) fn execute_loope(&mut self, inst: &Instruction) -> Result<()> {
        // LOOPE: Decrement RCX/ECX/CX and jump if not zero AND ZF=1
        let width = loop_counter_width(inst);
        let new_counter = self.loop_decrement_counter(width);
        let zero_flag_set = self.engine.cpu.rflags.contains(Flags::ZF);

        if new_counter != 0 && zero_flag_set {
            self.engine.cpu.rip = inst.near_branch_target();
        }

        Ok(())
    }

    pub(crate) fn execute_loopne(&mut self, inst: &Instruction) -> Result<()> {
        // LOOPNE: Decrement RCX/ECX/CX and jump if not zero AND ZF=0
        let width = loop_counter_width(inst);
        let new_counter = self.loop_decrement_counter(width);
        let zero_flag_clear = !self.engine.cpu.rflags.contains(Flags::ZF);

        if new_counter != 0 && zero_flag_clear {
            self.engine.cpu.rip = inst.near_branch_target();
        }

        Ok(())
    }

    /// Write `value`'s low `width` bytes into the register of that width in
    /// `base`'s family (RBP -> BP/EBP/RBP, RSP -> SP/ESP/RSP), so the write
    /// zero-extends at 32/64 bits or preserves the upper bits at 16 - the
    /// same convention `try_write_reg`'s EAX/AX-style arms already give any
    /// write through a register's own name, instead of always replacing the
    /// full 64-bit register the way a mode-only `width` would.
    ///
    /// **It was called `write_frame_reg` and was private to this file until
    /// task 113, and the rename is the finding.** It was written for
    /// `ENTER`/`LEAVE`'s `66h`-sensitive frame-pointer transfers, and
    /// `dual-architecture.md`'s 4B.7 named it as the model the *stack pointer*
    /// should have been using all along - because it was not. Every other stack
    /// handler in the engine wrote `Register::RSP` with a value masked to
    /// `stack_width()` first, which at `Mode16` replaces the whole 64-bit
    /// register with a 16-bit value and so **zeroes `ESP[31:16]`**. The SDM's
    /// `PUSH` pseudocode is explicit that at a 16-bit stack address size the
    /// register written is `SP`, not `ESP`, and a write to `SP` leaves the rest
    /// alone. Measured before the fix: `Mode16`, `RSP = 0xDEAD_BEEF_1234_1000`,
    /// `push ax` left `RSP = 0x0FFE`.
    ///
    /// `LEAVE`'s first half was already calling it for `RSP` and was the only
    /// site in the engine that got this right, which is why 4B.7 could name a
    /// model at all.
    ///
    /// So this is now the engine's single writer of `(E/R)SP` and `(E/R)BP` at
    /// a chosen width, and it is `pub(crate)` because the other half of the
    /// stack lives in `data_transfer.rs`. `Mode32` and `Mode64` are unaffected
    /// by construction: at width 4 the `ESP` arm zero-extends, which is what
    /// masking to four bytes and writing `RSP` already did, and at width 8 the
    /// two are the same write.
    pub(crate) fn write_stack_reg(&mut self, base: Register, value: u64, width: usize) {
        let reg = match (base, width) {
            (Register::RBP, 2) => Register::BP,
            (Register::RBP, 4) => Register::EBP,
            (Register::RSP, 2) => Register::SP,
            (Register::RSP, 4) => Register::ESP,
            _ => base,
        };
        self.engine.cpu.write_reg(reg, value);
    }

    /// `ENTER imm16, imm8` — build a stack frame, at every nesting level the
    /// SDM defines rather than only at zero.
    ///
    /// The nesting level is taken **modulo 32**, which the SDM states in as
    /// many words, so `enter n, 33` is `enter n, 1` and there is no immediate
    /// this handler refuses.
    ///
    /// The order is the manual's and it is load-bearing in two places. The
    /// display copy reads through the **caller's** frame pointer, so `RBP` may
    /// not be repointed at the new frame until after the loop; and the copy
    /// runs `level - 1` times, followed by one push of the new frame pointer
    /// itself, so a level of 1 pushes the frame pointer twice and copies
    /// nothing. The differential oracle covers levels 0, 1 and 3 against the
    /// hardware for that reason: level 1 is the only level at which the copy
    /// loop is empty and the second push still happens.
    pub(crate) fn execute_enter(&mut self, inst: &Instruction) -> Result<()> {
        let frame_size = inst.immediate(0);
        // "The nesting level ranges from 0 to 31" — an immediate above that is
        // reduced, not refused.
        let nesting_level = (inst.immediate(1) as u8) % 32;

        // The pushed/restored frame-pointer width follows the `66h`
        // operand-size override (`enter_leave_width`); RSP's own wrap width
        // does not — same split as `execute_call`/`execute_ret` above.
        let slot = enter_leave_width(inst);
        let sp_width = self.engine.stack_width();

        // Push the caller's frame pointer. `FrameTemp` is the stack pointer
        // that leaves behind, and it is both what the new frame pointer
        // becomes and what the display's last entry holds.
        let rbp_value = self.engine.cpu.read_reg(Register::RBP);
        let rsp_value = mask_to_width(self.engine.cpu.read_reg(Register::RSP), sp_width);
        let frame_temp = mask_to_width(rsp_value.wrapping_sub(slot as u64), sp_width);
        self.write_memory_sized(frame_temp, rbp_value, slot)?;
        let mut sp = frame_temp;

        if nesting_level > 0 {
            // The display copy walks RBP down before reading through it, and
            // both the read and the push after it can fault. A fault leaves
            // every register as it found it (the SDM's #PF is a fault, so the
            // ENTER restarts), and RSP is only written at the end, so RBP is
            // the one register the walk has to put back.
            if let Err(error) =
                self.enter_display(nesting_level, slot, sp_width, frame_temp, &mut sp)
            {
                self.engine.cpu.write_reg(Register::RBP, rbp_value);
                return Err(error);
            }
        }

        // Set (E/R)BP to the frame pointer, at the same operand-selected width.
        self.write_stack_reg(Register::RBP, frame_temp, slot);

        // Allocate space for local variables (subtract frame_size from RSP).
        let final_rsp = mask_to_width(sp.wrapping_sub(frame_size), sp_width);
        self.write_stack_reg(Register::RSP, final_rsp, sp_width);

        Ok(())
    }

    /// ENTER's display: `level - 1` saved frame pointers copied out of the
    /// enclosing frame, then the new frame's own pointer. Moves RBP as it walks;
    /// [`Self::execute_enter`] puts RBP back if this fails.
    fn enter_display(
        &mut self,
        nesting_level: u8,
        slot: usize,
        sp_width: usize,
        frame_temp: u64,
        sp: &mut u64,
    ) -> Result<()> {
        // Each saved pointer is found by stepping the caller's frame pointer
        // down one slot *first* and reading there — and the step is a write
        // through the register of the operand-selected width, so a
        // `66h`-prefixed ENTER walks BP and leaves RBP's upper bits alone
        // exactly as its push and its frame-pointer transfer do.
        for _ in 1..nesting_level {
            let walked = self.engine.cpu.read_reg(Register::RBP);
            self.write_stack_reg(Register::RBP, walked.wrapping_sub(slot as u64), slot);
            let addr = self.engine.cpu.read_reg(Register::RBP);
            let entry = self.read_memory_sized(addr, slot)?;
            *sp = mask_to_width(sp.wrapping_sub(slot as u64), sp_width);
            self.write_memory_sized(*sp, entry, slot)?;
        }
        // And the new frame's own pointer on top of them.
        *sp = mask_to_width(sp.wrapping_sub(slot as u64), sp_width);
        self.write_memory_sized(*sp, frame_temp, slot)
    }

    /// `LEAVE` — tear the frame down, at the **two different widths** the SDM
    /// gives it.
    ///
    /// This is the one instruction in the pair whose halves do not share a
    /// width, and reading `enter_leave_width` as if they did was a shipped bug:
    ///
    /// ```text
    /// IF StackAddressSize = 32 THEN ESP <- EBP;
    ///   ELSE IF StackAddressSize = 64 THEN RSP <- RBP;
    ///   ELSE (* 16 *) SP <- BP; FI;
    /// IF OperandSize = 32 THEN EBP <- Pop();
    ///   ELSE IF OperandSize = 64 THEN RBP <- Pop();
    ///   ELSE (* 16 *) BP <- Pop(); FI;
    /// ```
    ///
    /// The transfer follows the **stack-address size** — the engine mode, i.e.
    /// `stack_width` — and only the pop follows the `66h`-selected operand size.
    /// So `66 C9` in 64-bit mode copies the *whole* of RBP into RSP and then
    /// pops two bytes into BP, leaving RBP's upper 48 bits standing. Measured on
    /// hardware rather than reasoned: with RBP pointed at a frame far from the
    /// stack and RSP's low 16 bits poisoned so the two rules disagree, `leavew`
    /// lands RSP on RBP's full 64-bit value. `ENTER` is not like this — its
    /// frame-pointer store *is* operand-sized, which is why `execute_enter`
    /// above uses `slot` for it and why the asymmetry is worth stating twice.
    ///
    /// The differential oracle has a `leavew` case and structurally cannot
    /// catch this; see `tests/differential/final_forms.rs`.
    pub(crate) fn execute_leave(&mut self, inst: &Instruction) -> Result<()> {
        let slot = enter_leave_width(inst);
        let sp_width = self.engine.stack_width();

        // (E/R)SP <- (E/R)BP, at the stack-address size. Committed only after
        // the pop below succeeds: a refused load leaves RSP where it was.
        let sp = mask_to_width(self.engine.cpu.read_reg(Register::RBP), sp_width);

        // Pop (E/R)BP from there, `slot` bytes wide — this is the half the
        // `66h` prefix governs, so a `leavew` writes BP and leaves the rest of
        // RBP alone.
        let old_rbp = self.read_memory_sized(sp, slot)?;
        self.write_stack_reg(Register::RBP, old_rbp, slot);

        // Increment RSP
        let new_sp = mask_to_width(sp.wrapping_add(slot as u64), sp_width);
        self.write_stack_reg(Register::RSP, new_sp, sp_width);

        Ok(())
    }
}
