//! Replay policy for a *host allocation* refusal, not an architectural memory
//! fault. External hook effects cannot be undone. A precise run uses the real
//! no-hook dispatcher and a backing that can undo its own successful stores.
use super::*;
use crate::memory::CpuStoreJournal;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Worker {
    #[default]
    Ready,
    InFlight,
    Discard,
}
pub(super) fn is_host(e: &EmulatorError) -> bool {
    matches!(
        e,
        EmulatorError::BudgetExhausted {
            resource: crate::BudgetResource::HostMemory,
            ..
        }
    )
}
pub(super) struct Saved {
    cpu: CpuState,
    mode: EngineMode,
    journal: CpuStoreJournal,
}
#[derive(Default)]
pub(super) struct Recovery {
    saved: Option<Box<Saved>>,
    repaired: bool,
    /// A hook answered a refused data access with `Stop`. Taken back by the
    /// error path that stop unwinds through, so no step has to clear it.
    pub(super) stopped_at_access: bool,
}
impl<M: MemoryTrait<PS>, const PS: u64> Engine<M, PS> {
    /// After an opaque callback may have observed a refused operation, this
    /// worker must be discarded. A panicked precise instruction is also terminal.
    /// Cloning a failed worker or restoring only its CPU does not clear this flag.
    pub fn requires_discard(&self) -> bool {
        self.host_worker != Worker::Ready
    }
    pub(super) fn reject_discarded(&self) -> Result<()> {
        if self.requires_discard() {
            Err(EmulatorError::InvalidArgument("discard this worker and restore an intact CPU and memory checkpoint before running again".into()))
        } else {
            Ok(())
        }
    }
}
impl<'a, H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'a, H, M, PS> {
    pub(super) fn new(engine: &'a mut Engine<M, PS>, hooks: &'a mut H, plain: bool) -> Self {
        Self {
            engine,
            hooks,
            plain,
            recovery: Recovery::default(),
        }
    }
    pub(super) fn execute_with_recovery(&mut self, inst: &Instruction, rip: u64) -> Result<()> {
        let precise = self.plain && self.engine.memory.cpu_store_surface().is_some();
        if precise {
            if let Some(saved) = self.recovery.saved.as_mut() {
                saved.cpu.clone_from(&self.engine.cpu);
                saved.mode = self.engine.mode;
            } else {
                self.recovery.saved = Some(Box::new(Saved {
                    cpu: self.engine.cpu.clone(),
                    mode: self.engine.mode,
                    journal: CpuStoreJournal::default(),
                }));
            }
            // Unless we finish the scope below, a panic made the worker unusable.
            self.engine.host_worker = Worker::InFlight;
        }
        self.engine.cpu.rip = self.next_ip(rip, inst.len());
        let result = self.execute_instruction(inst);
        if precise {
            let saved = self.recovery.saved.as_mut().unwrap();
            if result.as_ref().is_err_and(is_host) {
                self.engine
                    .memory
                    .cpu_store_surface()
                    .expect("active COW store surface")
                    .0
                    .restore(&mut saved.journal);
                self.engine.cpu.clone_from(&saved.cpu);
                self.engine.cpu.rip = rip;
                self.engine.mode = saved.mode;
                self.recovery.repaired = true;
            } else {
                saved.journal.clear();
            }
            self.engine.host_worker = Worker::Ready;
        }
        match result {
            Ok(()) => Ok(()),
            Err(error) => Err(self.restart_refused_access(error, rip, inst.len())),
        }
    }
    pub(super) fn commit_precise_element(&mut self) {
        if self.engine.host_worker == Worker::InFlight {
            let saved = self.recovery.saved.as_mut().unwrap();
            saved.journal.clear();
            saved.cpu.clone_from(&self.engine.cpu);
            saved.mode = self.engine.mode;
        }
    }
    pub(super) fn guest_store(&mut self, addr: u64, bytes: &[u8]) -> Result<()> {
        if self.engine.host_worker == Worker::InFlight {
            let journal = &mut self.recovery.saved.as_mut().unwrap().journal;
            self.engine
                .memory
                .cpu_store_surface()
                .expect("active COW store surface")
                .0
                .cpu_write(addr, bytes, journal)
        } else {
            self.engine.memory.write(addr, bytes)
        }
    }
    pub(super) fn begin_step(&mut self) {
        self.recovery.repaired = false;
    }
    pub(super) fn check_step(&mut self, result: Result<bool>) -> Result<bool> {
        if result.as_ref().is_err_and(is_host) && !self.recovery.repaired {
            self.engine.host_worker = Worker::Discard;
        }
        if matches!(result, Ok(_) | Err(EmulatorError::EmulationStopped))
            && self.engine.host_worker == Worker::Discard
        {
            self.engine.reject_discarded()?;
        }
        result
    }
}
