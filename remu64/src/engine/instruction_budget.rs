//! Deterministic guest work, independent of the caller's per-start slot count.
use super::Engine;
use crate::{BudgetResource, EmulatorError, error::Result, memory::MemoryTrait};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Phase {
    #[default]
    Idle,
    Active,
    Boundary(u64),
    Scalar,
    Repeat,
    RepeatRefused,
    Transferred,
}

#[derive(Default)]
pub(super) struct InstructionBudget {
    pub(super) limit: Option<u64>,
    pub(super) spent: u64,
    pub(super) phase: Phase,
}

impl Clone for InstructionBudget {
    fn clone(&self) -> Self {
        // The fork inherits the remaining allowance, not its parent's call stack.
        Self {
            limit: self.limit,
            spent: self.spent,
            phase: Phase::Idle,
        }
    }
}

impl InstructionBudget {
    pub(super) fn enabled(&self) -> bool {
        self.limit.is_some()
    }

    pub(super) fn check(&self) -> Result<()> {
        if let Some(limit) = self.limit
            && self.spent >= limit
        {
            return Err(EmulatorError::BudgetExhausted {
                resource: BudgetResource::Instructions,
                limit,
                spent: self.spent,
            });
        }
        Ok(())
    }

    pub(super) fn retire(&mut self) {
        // A bounded frame has admission; an unbounded observation saturates.
        // Software transfers retire before calling out, never twice.
        debug_assert!(self.limit.is_none_or(|limit| self.spent < limit));
        self.spent = self.spent.saturating_add(1);
    }

    pub(super) fn transfer(&mut self) {
        if self.phase == Phase::Scalar {
            self.retire();
            self.phase = Phase::Transferred;
        }
    }
}

impl<M: MemoryTrait<PS>, const PS: u64> Engine<M, PS> {
    /// Start a fresh instruction-budget epoch, or disable metering with `None`.
    /// May only be called outside a run. Every start and resume on this engine
    /// shares the allowance, including calls made from a hook. Cloning an
    /// engine copies the balance into an independent epoch; restoring CPU
    /// registers does not restore spent work.
    ///
    /// One successful scalar instruction or one completed REP element costs
    /// one. A software interrupt or syscall is committed on transfer to its
    /// handler. Skips, zero-count repeats and uncompleted elements cost zero.
    /// Exhaustion refuses the next fetch or element; an explicit run bound
    /// already reached at an instruction boundary can still end the run normally.
    /// A metered hook may reenter at an instruction boundary or after a committed
    /// transfer, not from inside an unfinished instruction or memory element.
    /// This does not bound host callbacks, wall time, memory, or handled invalid
    /// instructions that do not retire. It is not a general liveness guarantee.
    pub fn set_instruction_budget(&mut self, limit: Option<u64>) -> Result<()> {
        if self.work.phase != Phase::Idle {
            return Err(EmulatorError::InvalidArgument(
                "cannot replace instruction budget during execution".into(),
            ));
        }
        self.work = InstructionBudget {
            limit,
            ..Default::default()
        };
        Ok(())
    }

    /// Current `(limit, retired)` for the active budget epoch, or `None` if disabled.
    pub fn instruction_budget(&self) -> Option<(u64, u64)> {
        self.work.limit.map(|limit| (limit, self.work.spent))
    }

    /// Recheck after a pre-execution callback. A child may have spent the
    /// remaining allowance and left its own RIP in the shared CPU.
    ///
    /// Runs up to four times per instruction, so "nothing is armed" is an
    /// inlined test of exactly the three conditions the full check reads, and
    /// the full check is the out-of-line `#[cold]` body below. Measured on
    /// 2026-12-02 (Ryzen 9 9950X3D, paired interleaved runs of the stock
    /// `ratios` bench against c60e1012): compiling these calls out recovered
    /// 4.6 of the 7.6 ns/insn `hot_loop` lost since 4657ff17. The split keeps
    /// every call site and every refusal; it only stops paying an out-of-line
    /// call and a `Result<(), EmulatorError>` when nothing can fire.
    #[inline(always)]
    pub(super) fn check_work_boundary(&mut self) -> Result<()> {
        if self.host_worker != super::Worker::Discard
            && self.work.limit.is_none()
            && self.wall.limit.is_none()
        {
            return Ok(());
        }
        self.check_work_boundary_armed()
    }

    /// The boundaries the wall-time contract does not name: before a step's
    /// user hooks, and after a fetch hook. They hold the instruction budget
    /// and the discard flag as [`Self::check_work_boundary`] does, but they
    /// do not read the clock. `set_wall_time_budget` promises a check before
    /// dispatch, between repeated elements and before a successful return.
    /// Before this a hooked step read the host clock four times, and three
    /// of those reads were beyond that promise (task V.2; the cost is
    /// measured in `rdex/benches/emulate_step.recorded`). The
    /// read before dispatch still stops the run before the instruction runs,
    /// at the same boundary. What can move is that a hook already called in
    /// the step in which the deadline passed is followed by the step's next
    /// hook before the stop. The contract allows that overshoot. So can the
    /// step's own fetch and decode, and an error they raise (an unmapped or
    /// non-executable page) now wins over a deadline that had already passed:
    /// a guest error is not hidden by a deadline.
    #[inline]
    pub(super) fn check_step_boundary(&mut self) -> Result<()> {
        if self.host_worker != super::Worker::Discard && self.work.limit.is_none() {
            return Ok(());
        }
        self.check_step_boundary_armed()
    }

    #[cold]
    #[inline(never)]
    fn check_step_boundary_armed(&mut self) -> Result<()> {
        if self.host_worker == super::Worker::Discard {
            self.reject_discarded()?;
        }
        if let Err(err) = self.work.check() {
            if let Phase::Boundary(ip) = self.work.phase {
                self.cpu.rip = ip;
            }
            return Err(err);
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn check_work_boundary_armed(&mut self) -> Result<()> {
        if self.host_worker == super::Worker::Discard {
            self.reject_discarded()?;
        }
        if let Err(err) = self.work.check().and_then(|()| self.check_wall_time()) {
            if let Phase::Boundary(ip) = self.work.phase {
                self.cpu.rip = ip;
            }
            return Err(err);
        }
        Ok(())
    }
}

/// Save only the caller's execution phase, never its spent count. Borrowing
/// the engine through the guard keeps unwinding safe without unsafe pointers
/// or allocating a frame for each instruction.
pub(super) struct RunScope<'a, M: MemoryTrait<PS>, const PS: u64> {
    pub(super) engine: &'a mut Engine<M, PS>,
    previous: Phase,
    previous_stop: bool,
}
impl<'a, M: MemoryTrait<PS>, const PS: u64> RunScope<'a, M, PS> {
    pub(super) fn enter(engine: &'a mut Engine<M, PS>) -> Result<Self> {
        engine.reject_discarded()?;
        if engine.work.enabled()
            && matches!(
                engine.work.phase,
                Phase::Scalar | Phase::Repeat | Phase::RepeatRefused
            )
        {
            return Err(EmulatorError::InvalidArgument(
                "nested execution during an uncommitted metered instruction".into(),
            ));
        }
        if engine.work.phase == Phase::Idle {
            engine.wall.enter();
            // An allowance already spent refuses the run before any callback,
            // fetch or guest effect. The step reads the clock only before
            // dispatch (task V.2), after `on_pre_code` and `on_fetch`, so this
            // one read per outermost run is what keeps an expired budget from
            // calling a hook at all. Without a deadline it reads nothing.
            if let Err(err) = engine.check_wall_time() {
                engine.wall.pause();
                return Err(err);
            }
        }
        let previous = std::mem::replace(&mut engine.work.phase, Phase::Active);
        let previous_stop = engine.stop_requested;
        // A nested run's steps are not the outer hook's instruction (task C5).
        engine.dispatched.clear();
        Ok(Self {
            engine,
            previous,
            previous_stop,
        })
    }
    /// Sample the end even if a count, address, or hook would otherwise
    /// return success after an overlong callback. Faults propagate unchanged.
    pub(super) fn finish<T>(self, value: T) -> Result<T> {
        if self.previous == Phase::Idle {
            self.engine.wall.pause();
        }
        self.engine.check_wall_time()?;
        Ok(value)
    }
}
impl<M: MemoryTrait<PS>, const PS: u64> Drop for RunScope<'_, M, PS> {
    fn drop(&mut self) {
        if self.previous == Phase::Idle {
            self.engine.wall.pause(); // also on early errors and panic unwind
        } else {
            // A nested run starts with its own stop flag. Its caller receives
            // the outcome rather than inheriting or losing a stop request.
            self.engine.stop_requested = self.previous_stop;
        }
        self.engine.work.phase = self.previous;
        // Nor are they once it has returned to that hook.
        self.engine.dispatched.clear();
    }
}
