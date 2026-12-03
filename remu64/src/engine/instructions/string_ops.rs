use super::mask_to_width;
use crate::engine::{
    ElementBase, EngineMode, ExecutionContext, Phase, RepEntryWriteback, RepReadFaultFlags,
};
use crate::error::{AccessKind, EmulatorError, Result};
use crate::hooks::HookAction;
use crate::memory::MemoryTrait;
use crate::{Flags, HookManager, Register};
use iced_x86::{Instruction, OpKind, Register as IcedRegister};

/// The three string families whose repetition is unconditional: they run
/// exactly the count they were given, with no data-dependent exit.
///
/// One enum rather than twelve near-identical handlers, because the twelve
/// differed only in an element width and an accumulator merge — and because
/// the per-iteration count rule of [`ExecutionContext::string_rep`] is a rule
/// a thirteenth copy would be free to get wrong. The conditional families
/// (`SCAS`, `CMPS`) are not here: their loops test flags and can stop early,
/// and they already kept the count per iteration.
#[derive(Clone, Copy, PartialEq, Eq)]
enum StringOp {
    Movs,
    Stos,
    Lods,
}

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    /// Pause only between elements; an element's memory/register commit stays
    /// indivisible. Do not inspect the legacy stop flag here: it intentionally
    /// finishes the whole instruction. This checkpoint is the opt-in lane.
    fn string_rep_checkpoint(&mut self, inst: &Instruction) -> Result<()> {
        if let Err(error) = self
            .engine
            .work
            .check()
            .and_then(|()| self.engine.check_wall_time())
        {
            self.engine.work.phase = Phase::RepeatRefused;
            self.engine.cpu.rip = inst.ip();
            return Err(error);
        }
        let result = match self.hooks.on_rep_iteration(self.engine, inst.ip()) {
            Ok(HookAction::Continue) => {
                let result = self.engine.check_wall_time();
                if result.is_err() {
                    self.engine.work.phase = Phase::RepeatRefused;
                }
                result
            }
            Ok(HookAction::Stop) => Err(self.hook_requested_stop()),
            Ok(HookAction::Skip) => Err(EmulatorError::InvalidArgument(
                "on_rep_iteration cannot skip a repeat element".to_string(),
            )),
            Err(error) => Err(error),
        };
        if result.is_err() {
            self.engine.cpu.rip = inst.ip();
        }
        result
    }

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
    ///
    /// It hands back the parts rather than their sum, because the operand is
    /// sixteen bytes long and each byte's offset wraps at the same width.
    pub(crate) fn implicit_di_pointer(&mut self, inst: &Instruction) -> Result<ElementBase> {
        let width = self.string_addr_width(inst);
        let segment_base = if inst.has_segment_prefix() {
            self.get_segment_base(inst.segment_prefix())?
        } else {
            0
        };
        Ok(ElementBase {
            offset: self.string_ptr(inst, Register::RDI),
            segment_base,
            bits: (width * 8) as u32,
        })
    }

    /// Repeat counter (CX/ECX/RCX) for this instruction's address size.
    fn string_count(&self, inst: &Instruction) -> u64 {
        let raw = self.engine.cpu.read_reg(Register::RCX);
        mask_to_width(raw, self.string_addr_width(inst))
    }

    /// Common commit boundary for both unconditional and conditional REP.
    /// Entry normalization, an attempted element, and the unrepeated forms
    /// are not retirement and must not notify an observer.
    fn string_retire_element(&mut self, inst: &Instruction, remaining: u64) {
        let width = self.string_addr_width(inst);
        self.string_write_sized(Register::RCX, remaining, width);
        if self.engine.work.phase == Phase::Repeat {
            self.engine.work.retire();
        }
        self.commit_precise_element();
        self.hooks.on_rep_retired(self.engine, inst.ip());
    }

    /// String pointer (SI/ESI/RSI or DI/EDI/RDI) for this address size.
    fn string_ptr(&self, inst: &Instruction, reg: Register) -> u64 {
        mask_to_width(self.engine.cpu.read_reg(reg), self.string_addr_width(inst))
    }

    /// FS/GS may override the source only. Keep the address-size-truncated
    /// offset for RSI write-back and add the base only for the actual read.
    fn read_string_source(&mut self, inst: &Instruction, offset: u64, size: usize) -> Result<u64> {
        let address = match inst.segment_prefix() {
            segment @ (IcedRegister::FS | IcedRegister::GS)
                if self.engine.mode != EngineMode::Mode16 =>
            {
                let linear = offset.wrapping_add(self.get_segment_base(segment)?);
                if self.engine.mode == EngineMode::Mode32 {
                    mask_to_width(linear, 4)
                } else {
                    linear
                }
            }
            _ => offset,
        };
        self.read_memory_sized(address, size)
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

    /// The accumulator a `STOS` writes, at this element width.
    ///
    /// Reading it once, before the loop, is deliberate and is what the
    /// per-width handlers did: nothing inside a `STOS` iteration writes RAX,
    /// so a re-read every iteration would be the same value at the cost of a
    /// register read per element.
    fn string_accumulator(&self, size: usize) -> u64 {
        let rax = self.engine.cpu.read_reg(Register::RAX);
        match size {
            1 => rax & 0xFF,
            2 => rax & 0xFFFF,
            4 => rax & 0xFFFF_FFFF,
            _ => rax,
        }
    }

    /// Put a `LODS` element into the accumulator at this element width.
    ///
    /// The widths are not interchangeable and the 32-bit one is the reason
    /// this is a `match` rather than a mask: `LODSD`'s destination is EAX, and
    /// a 32-bit write clears bits 63:32, which merging into RAX would not do.
    /// The byte and word forms merge, because AL and AX leave the rest of RAX
    /// alone.
    fn string_load_accumulator(&mut self, size: usize, value: u64) {
        match size {
            1 => {
                let rax = self.engine.cpu.read_reg(Register::RAX);
                self.engine
                    .cpu
                    .write_reg(Register::RAX, (rax & !0xFF) | (value & 0xFF));
            }
            2 => {
                let rax = self.engine.cpu.read_reg(Register::RAX);
                self.engine
                    .cpu
                    .write_reg(Register::RAX, (rax & !0xFFFF) | (value & 0xFFFF));
            }
            4 => self
                .engine
                .cpu
                .write_reg(Register::EAX, value & 0xFFFF_FFFF),
            _ => self.engine.cpu.write_reg(Register::RAX, value),
        }
    }

    /// The write-back a **repeated** string instruction has already performed
    /// before its first element, and which a fault on that first element
    /// leaves behind.
    ///
    /// # The question
    ///
    /// At address size 32 the count and the pointers are `ECX`, `ESI` and
    /// `EDI`, and a 32-bit write zero-extends. Every iteration's write-back
    /// therefore clears bits 63:32 — but until wave 6 task H2R2 the *first*
    /// write-back happened only after an iteration had completed, so a REP
    /// that faulted on element one, or completed no element at all because its
    /// count was already zero, left whatever bits 63:32 held on entry. That is
    /// re-review finding I-1.
    ///
    /// # The default (eager) profile, measured
    ///
    /// For the default guest, the SDM says nothing about the halves above a 32-bit string register at
    /// an interruption, so the host arbitrates (the repository's rule). Asked
    /// on the original measurement host through the differential fault net — `veh.rs`'s
    /// `rep_state_at_a_fault`, both the first-iteration rows and the
    /// zero-count case, with `0xDEAD_BEEF` seeded above every 32-bit register:
    ///
    /// * the count register is zero-extended for **every** family, whether the
    ///   REP faulted on its first element or did nothing at all;
    /// * `MOVS` zero-extends **both** pointers and `STOS` zero-extends `EDI`,
    ///   before the access that faults, whichever of the two pointers it is;
    /// * `LODS`, `SCAS` and `CMPS` zero-extend **neither** — their pointer
    ///   halves come back exactly as they went in, although `LODS` reads
    ///   `ESI` and `SCAS` reads `EDI`. The write-back is not "the registers
    ///   this form uses";
    /// * an **unrepeated** string instruction that faults writes back nothing
    ///   at all, count or pointer. The write-back belongs to the repeat
    ///   prefix, not to the string family, which is why this is guarded on it.
    ///
    /// # Why it is cheap
    ///
    /// Only address size 4 can be observed: at 8 this would write `RCX` back
    /// over itself, and at 2 it would merge `CX` over `CX`. The early return
    /// is a cost decision rather than a semantic one, and it is what keeps a
    /// 64-bit `rep movsb` at one address-width walk and no register writes.
    /// (No bench workload executes a string instruction at all, so the cost
    /// here is argued rather than gated; see `remu64/benches/perf.recorded`.)
    fn string_rep_entry_writeback(&mut self, inst: &Instruction, pointers: &[Register]) {
        if !(inst.has_rep_prefix() || inst.has_repne_prefix()) {
            return;
        }
        self.engine.work.phase = Phase::Repeat;
        let width = self.string_addr_width(inst);
        if width != 4
            || (self.engine.mode == EngineMode::Mode64
                && self.engine.rep_entry_writeback == RepEntryWriteback::AfterFirstElement)
        {
            return;
        }
        let count = self.engine.cpu.read_reg(Register::RCX);
        self.string_write_sized(Register::RCX, count, width);
        for &reg in pointers {
            let value = self.engine.cpu.read_reg(reg);
            self.string_write_sized(reg, value, width);
        }
    }

    /// The entry state a conditional form has to carry: the flags
    /// [`Self::string_restartable`] puts back, taken after the entry
    /// write-back [`Self::string_rep_entry_writeback`] performs.
    ///
    /// `SCAS` and `CMPS` write back no pointer on entry — measured, see there
    /// — so the list is empty and only the count is zero-extended.
    fn string_conditional_entry(&mut self, inst: &Instruction) -> Flags {
        self.string_rep_entry_writeback(inst, &[]);
        self.engine.cpu.rflags
    }

    /// One element of a `MOVS`, `STOS` or `LODS`: the accesses, then the
    /// pointer advance.
    ///
    /// The order is the whole point. Every access this iteration needs happens
    /// **before** any register the next iteration would read is written, so an
    /// iteration that faults has changed nothing: RSI and RDI still name the
    /// element that faulted, which is what [`Self::string_rep`] then leaves
    /// behind together with the count.
    fn string_element(
        &mut self,
        inst: &Instruction,
        op: StringOp,
        size: usize,
        step: u64,
        store: u64,
    ) -> Result<()> {
        match op {
            StringOp::Movs => {
                let rsi = self.string_ptr(inst, Register::RSI);
                let rdi = self.string_ptr(inst, Register::RDI);
                let value = self.read_string_source(inst, rsi, size)?;
                self.write_memory_sized(rdi, value, size)?;
                self.string_set_ptr(inst, Register::RSI, rsi.wrapping_add(step));
                self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(step));
            }
            StringOp::Stos => {
                let rdi = self.string_ptr(inst, Register::RDI);
                self.write_memory_sized(rdi, store, size)?;
                self.string_set_ptr(inst, Register::RDI, rdi.wrapping_add(step));
            }
            StringOp::Lods => {
                let rsi = self.string_ptr(inst, Register::RSI);
                let value = self.read_string_source(inst, rsi, size)?;
                self.string_load_accumulator(size, value);
                self.string_set_ptr(inst, Register::RSI, rsi.wrapping_add(step));
            }
        }
        Ok(())
    }

    /// `MOVS`, `STOS` and `LODS` at every element width, repeated or not.
    ///
    /// # Why the count is written every iteration
    ///
    /// A REP string instruction is **restartable**: the SDM allows it to be
    /// interrupted between iterations, and says what the architectural state
    /// then holds — (E)CX is the iterations *still to do*, (E)SI/(E)DI name
    /// the element that was being worked on, and the instruction pointer is
    /// still on the instruction, so re-executing it finishes the job. That is
    /// what makes `rep movsb` over a guard page work on a real machine: the
    /// page fault lands, the handler maps the page, and the instruction runs
    /// again from where it stopped.
    ///
    /// Until wave 6 task H2-R these three families set the count to zero
    /// **after** the loop, so a fault four elements into a six-element
    /// `rep movsb` left RSI and RDI advanced by four and RCX still holding
    /// six. A consumer that continued — rdex dispatches a guest exception and
    /// can resume — re-ran six more elements from the wrong place. `SCAS` and
    /// `CMPS` already decremented per iteration and were never wrong about
    /// this. The case that measured it against the host's own `CONTEXT` is
    /// `remu64/tests/differential/veh.rs`'s `rep_state_at_a_fault`.
    ///
    /// The cost is one masked register write per element, on a path that
    /// already does a memory access per element. No gated bench ratio runs a
    /// REP; see `remu64/benches/perf.recorded`.
    ///
    /// # What "the state the hardware leaves" covers, and where the rest lives
    ///
    /// The matrix in `veh.rs` compares the count, both pointers, the
    /// accumulator, the flags, the instruction pointer, the faulting address
    /// and kind, and the buffer itself, at every element width, both
    /// directions, both repeat prefixes, both address sizes 64-bit mode can
    /// express, and in Mode32 — with the faulting element wholly inside the
    /// guard page or split by it at each of three offsets, with a nonzero
    /// status-flag seed, and faulting **either** after four iterations or on
    /// its first. Three of those rows are not this loop's doing and are worth
    /// naming here because a reader looking for them will look here first: a
    /// split element commits neither half because `MemoryTrait::write` refuses
    /// before it commits (review finding F1), the conditional families' entry
    /// flags are restored by [`Self::string_restartable`] (F2), and what a
    /// first-iteration fault leaves in the halves above a 32-bit register is
    /// [`Self::string_rep_entry_writeback`]'s (re-review finding I-1). A
    /// 16-bit address size is the one shape no host in this repository can
    /// arbitrate — see `x86_string_ops_mode_test.rs`, which pins it against
    /// the SDM alone.
    fn string_rep(&mut self, inst: &Instruction, op: StringOp, size: usize) -> Result<()> {
        let repeated = inst.has_rep_prefix() || inst.has_repne_prefix();
        let mut remaining = if repeated { self.string_count(inst) } else { 1 };
        // DF cannot change while one instruction runs, so it is read once.
        let step = if self.engine.cpu.rflags.contains(Flags::DF) {
            (size as u64).wrapping_neg()
        } else {
            size as u64
        };
        // Only STOS has anything to store, and only it pays the register read.
        let store = if op == StringOp::Stos {
            self.string_accumulator(size)
        } else {
            0
        };

        // What the hardware has written back before the first access, which is
        // all a first-iteration fault — or a count of zero — leaves behind.
        // The pointer list is the host's answer per family, not a guess; see
        // [`Self::string_rep_entry_writeback`].
        self.string_rep_entry_writeback(
            inst,
            match op {
                StringOp::Movs => &[Register::RSI, Register::RDI][..],
                StringOp::Stos => &[Register::RDI][..],
                StringOp::Lods => &[][..],
            },
        );

        while remaining > 0 {
            if repeated {
                self.string_rep_checkpoint(inst)?;
            }
            if let Err(error) = self.string_element(inst, op, size, step, store) {
                if repeated {
                    // The iterations that completed stand, the count names
                    // what is left, and RIP goes back on the instruction so
                    // that whoever repairs the fault can re-execute it. The
                    // engine advances RIP before an instruction runs, which is
                    // the right answer for an instruction that committed
                    // nothing and the wrong one for a REP that committed part
                    // of its work.
                    self.engine.cpu.rip = inst.ip();
                }
                return Err(error);
            }
            remaining -= 1;
            if repeated {
                self.string_retire_element(inst, remaining);
            }
        }

        Ok(())
    }

    /// The same restart rule for the conditional forms, plus the one piece of
    /// state only they have: the flags.
    ///
    /// Their bodies already keep the count per iteration, so the instruction
    /// pointer would be the whole story — except that `REPE`/`REPNE`
    /// `SCAS`/`CMPS` write the flags on *every* iteration, and a fault leaves
    /// the question of which iteration's flags the guest sees.
    ///
    /// Intel SDM Vol. 2, REP/REPE/REPNE: on a comparison fault, restore
    /// instruction-entry EFLAGS; count and pointers keep completed progress.
    /// This remains the default. A saved trace can instead expose the last
    /// completed comparison (observed on a Ryzen 9 9950X3D for REPE SCASB).
    /// An embedder must explicitly select that replay behavior.
    ///
    /// Unrepeated forms are left alone: a single `SCASB` that faults committed
    /// nothing — its flag update comes after the load it faulted on — and RIP
    /// past it is the engine's convention for every other instruction that
    /// refuses.
    ///
    /// `MOVS`, `STOS` and `LODS` need none of this and do not call it: they
    /// write no flag, so their entry value is still in place.
    fn string_restartable(
        &mut self,
        inst: &Instruction,
        entry_flags: Flags,
        outcome: Result<()>,
    ) -> Result<()> {
        if outcome.is_err() && (inst.has_rep_prefix() || inst.has_repne_prefix()) {
            self.engine.cpu.rip = inst.ip();
            // A quota refusal between elements is not an architectural fault:
            // expose the last committed comparison, just like its count and pointers.
            let keep_comparison = self.engine.rep_read_fault_flags
                == RepReadFaultFlags::LastComparison
                && matches!(
                    &outcome,
                    Err(EmulatorError::UnmappedMemory {
                        kind: AccessKind::Read,
                        ..
                    } | EmulatorError::PermissionDenied {
                        kind: AccessKind::Read,
                        ..
                    })
                );
            if self.engine.work.phase != Phase::RepeatRefused && !keep_comparison {
                self.engine.cpu.rflags = entry_flags;
            }
        }
        outcome
    }

    pub(crate) fn execute_movsb(&mut self, inst: &Instruction) -> Result<()> {
        self.string_rep(inst, StringOp::Movs, 1)
    }

    pub(crate) fn execute_movsw(&mut self, inst: &Instruction) -> Result<()> {
        self.string_rep(inst, StringOp::Movs, 2)
    }

    /// `MOVSD` the string operation, not the SSE scalar double move.
    pub(crate) fn execute_movsd_string(&mut self, inst: &Instruction) -> Result<()> {
        self.string_rep(inst, StringOp::Movs, 4)
    }

    pub(crate) fn execute_movsq(&mut self, inst: &Instruction) -> Result<()> {
        self.string_rep(inst, StringOp::Movs, 8)
    }

    pub(crate) fn execute_stosb(&mut self, inst: &Instruction) -> Result<()> {
        self.string_rep(inst, StringOp::Stos, 1)
    }

    pub(crate) fn execute_stosw(&mut self, inst: &Instruction) -> Result<()> {
        self.string_rep(inst, StringOp::Stos, 2)
    }

    pub(crate) fn execute_stosd(&mut self, inst: &Instruction) -> Result<()> {
        self.string_rep(inst, StringOp::Stos, 4)
    }

    pub(crate) fn execute_stosq(&mut self, inst: &Instruction) -> Result<()> {
        self.string_rep(inst, StringOp::Stos, 8)
    }

    pub(crate) fn execute_lodsb(&mut self, inst: &Instruction) -> Result<()> {
        self.string_rep(inst, StringOp::Lods, 1)
    }

    pub(crate) fn execute_lodsw(&mut self, inst: &Instruction) -> Result<()> {
        self.string_rep(inst, StringOp::Lods, 2)
    }

    pub(crate) fn execute_lodsd(&mut self, inst: &Instruction) -> Result<()> {
        self.string_rep(inst, StringOp::Lods, 4)
    }

    pub(crate) fn execute_lodsq(&mut self, inst: &Instruction) -> Result<()> {
        self.string_rep(inst, StringOp::Lods, 8)
    }

    pub(crate) fn execute_scasb(&mut self, inst: &Instruction) -> Result<()> {
        let entry_flags = self.string_conditional_entry(inst);
        let outcome = self.scasb_body(inst);
        self.string_restartable(inst, entry_flags, outcome)
    }

    pub(crate) fn execute_scasw(&mut self, inst: &Instruction) -> Result<()> {
        let entry_flags = self.string_conditional_entry(inst);
        let outcome = self.scasw_body(inst);
        self.string_restartable(inst, entry_flags, outcome)
    }

    pub(crate) fn execute_scasd(&mut self, inst: &Instruction) -> Result<()> {
        let entry_flags = self.string_conditional_entry(inst);
        let outcome = self.scasd_body(inst);
        self.string_restartable(inst, entry_flags, outcome)
    }

    pub(crate) fn execute_scasq(&mut self, inst: &Instruction) -> Result<()> {
        let entry_flags = self.string_conditional_entry(inst);
        let outcome = self.scasq_body(inst);
        self.string_restartable(inst, entry_flags, outcome)
    }

    pub(crate) fn execute_cmpsb(&mut self, inst: &Instruction) -> Result<()> {
        let entry_flags = self.string_conditional_entry(inst);
        let outcome = self.cmpsb_body(inst);
        self.string_restartable(inst, entry_flags, outcome)
    }

    pub(crate) fn execute_cmpsw(&mut self, inst: &Instruction) -> Result<()> {
        let entry_flags = self.string_conditional_entry(inst);
        let outcome = self.cmpsw_body(inst);
        self.string_restartable(inst, entry_flags, outcome)
    }

    /// `CMPSD` the string operation, not the SSE scalar double compare.
    pub(crate) fn execute_cmpsd_string(&mut self, inst: &Instruction) -> Result<()> {
        let entry_flags = self.string_conditional_entry(inst);
        let outcome = self.cmpsd_string_body(inst);
        self.string_restartable(inst, entry_flags, outcome)
    }

    pub(crate) fn execute_cmpsq(&mut self, inst: &Instruction) -> Result<()> {
        let entry_flags = self.string_conditional_entry(inst);
        let outcome = self.cmpsq_body(inst);
        self.string_restartable(inst, entry_flags, outcome)
    }

    fn scasb_body(&mut self, inst: &Instruction) -> Result<()> {
        // SCASB: Compare AL with [RDI]
        let al_value = (self.engine.cpu.read_reg(Register::RAX) & 0xFF) as u8;

        if inst.has_repne_prefix() {
            // REPNE SCASB: Repeat while not equal and RCX > 0
            while self.string_count(inst) > 0 {
                self.string_rep_checkpoint(inst)?;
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
                self.string_retire_element(inst, remaining - 1);

                // Stop if equal (ZF set)
                if self.engine.cpu.rflags.contains(Flags::ZF) {
                    break;
                }
            }
        } else if inst.has_rep_prefix() {
            // REPE SCASB: Repeat while equal and RCX > 0
            while self.string_count(inst) > 0 {
                self.string_rep_checkpoint(inst)?;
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
                self.string_retire_element(inst, remaining - 1);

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

    fn cmpsb_body(&mut self, inst: &Instruction) -> Result<()> {
        // CMPSB: Compare bytes at [RSI] and [RDI]
        if inst.has_repne_prefix() {
            // REPNE CMPSB: Repeat while not equal and RCX > 0
            while self.string_count(inst) > 0 {
                self.string_rep_checkpoint(inst)?;
                let rsi = self.string_ptr(inst, Register::RSI);
                let rdi = self.string_ptr(inst, Register::RDI);
                let byte1 = self.read_string_source(inst, rsi, 1)? as u8;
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
                self.string_retire_element(inst, remaining - 1);

                // Stop if equal (ZF set)
                if self.engine.cpu.rflags.contains(Flags::ZF) {
                    break;
                }
            }
        } else if inst.has_rep_prefix() {
            // REPE CMPSB: Repeat while equal and RCX > 0
            while self.string_count(inst) > 0 {
                self.string_rep_checkpoint(inst)?;
                let rsi = self.string_ptr(inst, Register::RSI);
                let rdi = self.string_ptr(inst, Register::RDI);
                let byte1 = self.read_string_source(inst, rsi, 1)? as u8;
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
                self.string_retire_element(inst, remaining - 1);

                // Stop if not equal (ZF clear)
                if !self.engine.cpu.rflags.contains(Flags::ZF) {
                    break;
                }
            }
        } else {
            // Single CMPSB
            let rsi = self.string_ptr(inst, Register::RSI);
            let rdi = self.string_ptr(inst, Register::RDI);
            let byte1 = self.read_string_source(inst, rsi, 1)? as u8;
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

    fn scasw_body(&mut self, inst: &Instruction) -> Result<()> {
        // SCASW: Scan Word - Compare AX with word at [RDI]
        let ax_value = (self.engine.cpu.read_reg(Register::RAX) & 0xFFFF) as u16;

        if inst.has_repne_prefix() {
            // REPNE SCASW: Repeat while not equal and RCX > 0
            while self.string_count(inst) > 0 {
                self.string_rep_checkpoint(inst)?;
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
                self.string_retire_element(inst, rcx - 1);

                // Check ZF for termination
                if self.engine.cpu.rflags.contains(Flags::ZF) {
                    break;
                }
            }
        } else if inst.has_rep_prefix() {
            // REPE SCASW: Repeat while equal and RCX > 0
            while self.string_count(inst) > 0 {
                self.string_rep_checkpoint(inst)?;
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
                self.string_retire_element(inst, rcx - 1);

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

    fn scasd_body(&mut self, inst: &Instruction) -> Result<()> {
        // SCASD: Scan Doubleword - Compare EAX with dword at [RDI]
        let eax_value = (self.engine.cpu.read_reg(Register::RAX) & 0xFFFFFFFF) as u32;

        if inst.has_repne_prefix() {
            // REPNE SCASD: Repeat while not equal and RCX > 0
            while self.string_count(inst) > 0 {
                self.string_rep_checkpoint(inst)?;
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
                self.string_retire_element(inst, rcx - 1);

                // Check ZF for termination
                if self.engine.cpu.rflags.contains(Flags::ZF) {
                    break;
                }
            }
        } else if inst.has_rep_prefix() {
            // REPE SCASD: Repeat while equal and RCX > 0
            while self.string_count(inst) > 0 {
                self.string_rep_checkpoint(inst)?;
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
                self.string_retire_element(inst, rcx - 1);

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

    fn scasq_body(&mut self, inst: &Instruction) -> Result<()> {
        // SCASQ: Scan Quadword - Compare RAX with qword at [RDI]
        let rax_value = self.engine.cpu.read_reg(Register::RAX);

        if inst.has_repne_prefix() {
            // REPNE SCASQ: Repeat while not equal and RCX > 0
            while self.string_count(inst) > 0 {
                self.string_rep_checkpoint(inst)?;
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
                self.string_retire_element(inst, rcx - 1);

                // Check ZF for termination
                if self.engine.cpu.rflags.contains(Flags::ZF) {
                    break;
                }
            }
        } else if inst.has_rep_prefix() {
            // REPE SCASQ: Repeat while equal and RCX > 0
            while self.string_count(inst) > 0 {
                self.string_rep_checkpoint(inst)?;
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
                self.string_retire_element(inst, rcx - 1);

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

    fn cmpsw_body(&mut self, inst: &Instruction) -> Result<()> {
        // CMPSW: Compare words at [RSI] and [RDI]
        if inst.has_repne_prefix() {
            // REPNE CMPSW: Repeat while not equal and RCX > 0
            while self.string_count(inst) > 0 {
                self.string_rep_checkpoint(inst)?;
                let rsi = self.string_ptr(inst, Register::RSI);
                let rdi = self.string_ptr(inst, Register::RDI);

                // Compare words
                let word1 = self.read_string_source(inst, rsi, 2)? as u16;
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
                self.string_retire_element(inst, rcx - 1);

                // Check ZF for termination
                if self.engine.cpu.rflags.contains(Flags::ZF) {
                    break;
                }
            }
        } else if inst.has_rep_prefix() {
            // REPE CMPSW: Repeat while equal and RCX > 0
            while self.string_count(inst) > 0 {
                self.string_rep_checkpoint(inst)?;
                let rsi = self.string_ptr(inst, Register::RSI);
                let rdi = self.string_ptr(inst, Register::RDI);

                // Compare words
                let word1 = self.read_string_source(inst, rsi, 2)? as u16;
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
                self.string_retire_element(inst, rcx - 1);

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
            let word1 = self.read_string_source(inst, rsi, 2)? as u16;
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

    fn cmpsd_string_body(&mut self, inst: &Instruction) -> Result<()> {
        // CMPSD: Compare doublewords at [RSI] and [RDI] (string operation, not SSE)
        if inst.has_repne_prefix() {
            // REPNE CMPSD: Repeat while not equal and RCX > 0
            while self.string_count(inst) > 0 {
                self.string_rep_checkpoint(inst)?;
                let rsi = self.string_ptr(inst, Register::RSI);
                let rdi = self.string_ptr(inst, Register::RDI);

                // Compare dwords
                let dword1 = self.read_string_source(inst, rsi, 4)? as u32;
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
                self.string_retire_element(inst, rcx - 1);

                // Check ZF for termination
                if self.engine.cpu.rflags.contains(Flags::ZF) {
                    break;
                }
            }
        } else if inst.has_rep_prefix() {
            // REPE CMPSD: Repeat while equal and RCX > 0
            while self.string_count(inst) > 0 {
                self.string_rep_checkpoint(inst)?;
                let rsi = self.string_ptr(inst, Register::RSI);
                let rdi = self.string_ptr(inst, Register::RDI);

                // Compare dwords
                let dword1 = self.read_string_source(inst, rsi, 4)? as u32;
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
                self.string_retire_element(inst, rcx - 1);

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
            let dword1 = self.read_string_source(inst, rsi, 4)? as u32;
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

    fn cmpsq_body(&mut self, inst: &Instruction) -> Result<()> {
        // CMPSQ: Compare quadwords at [RSI] and [RDI]
        if inst.has_repne_prefix() {
            // REPNE CMPSQ: Repeat while not equal and RCX > 0
            while self.string_count(inst) > 0 {
                self.string_rep_checkpoint(inst)?;
                let rsi = self.string_ptr(inst, Register::RSI);
                let rdi = self.string_ptr(inst, Register::RDI);

                // Compare qwords
                let qword1 = self.read_string_source(inst, rsi, 8)?;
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
                self.string_retire_element(inst, rcx - 1);

                // Check ZF for termination
                if self.engine.cpu.rflags.contains(Flags::ZF) {
                    break;
                }
            }
        } else if inst.has_rep_prefix() {
            // REPE CMPSQ: Repeat while equal and RCX > 0
            while self.string_count(inst) > 0 {
                self.string_rep_checkpoint(inst)?;
                let rsi = self.string_ptr(inst, Register::RSI);
                let rdi = self.string_ptr(inst, Register::RDI);

                // Compare qwords
                let qword1 = self.read_string_source(inst, rsi, 8)?;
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
                self.string_retire_element(inst, rcx - 1);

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
            let qword1 = self.read_string_source(inst, rsi, 8)?;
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

    let extract = |data: u128, i: usize| -> i32 {
        if elt_size == 1 {
            let byte = ((data >> (i * 8)) & 0xFF) as u8;
            if signed {
                byte as i8 as i32
            } else {
                byte as i32
            }
        } else {
            let word = ((data >> (i * 16)) & 0xFFFF) as u16;
            if signed {
                word as i16 as i32
            } else {
                word as i32
            }
        }
    };

    // An XMM operand holds at most 16 lanes. i32 represents both signed and
    // unsigned byte/word values without changing range comparisons.
    let mut left = [0_i32; 16];
    let mut right = [0_i32; 16];
    let a = &mut left[..n];
    let b = &mut right[..n];
    for i in 0..n {
        a[i] = extract(xmm1, i);
        b[i] = extract(xmm2, i);
    }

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
