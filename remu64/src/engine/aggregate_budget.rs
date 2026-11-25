//! Absolute ceilings over the current resource epochs. The scalar ledgers
//! are infallible assignments after the backing has accepted its own limit.
use super::{Engine, Phase};
use crate::{Budget, BudgetSpent, EmulatorError, error::Result, memory::MemoryTrait};
impl<M: MemoryTrait<PS>, const PS: u64> Engine<M, PS> {
    /// Replace all four absolute ceilings without starting new epochs. Equality
    /// with spent is valid; a smaller ceiling or an unsupported backing is not.
    /// On refusal the previous policy and counters are intact. Configuration
    /// is allowed only outside execution, including execution in a callback.
    /// The individual CPU/time/service setters intentionally start fresh epochs.
    pub fn set_budget(&mut self, policy: Budget) -> Result<()> {
        if self.work.phase != Phase::Idle {
            return Err(EmulatorError::InvalidArgument(
                "cannot replace aggregate budget during execution".into(),
            ));
        }
        if policy.instructions.is_some_and(|v| v < self.work.spent)
            || policy.calls.is_some_and(|v| v < self.calls.spent)
            || policy.wall_time.is_some_and(|v| v < self.wall.elapsed())
        {
            return Err(EmulatorError::InvalidArgument(
                "budget ceiling below already completed work".into(),
            ));
        }
        // Do not split validation and mutation of a COW family across two
        // calls. The backing is the final fallible participant in the update.
        if self.memory.host_byte_limit() != policy.host_bytes {
            self.memory.set_host_byte_limit(policy.host_bytes)?;
        }
        self.work.limit = policy.instructions;
        self.calls.limit = policy.calls;
        self.wall.limit = policy.wall_time;
        Ok(())
    }
    /// Current policy, including any direct backing or individual setter change.
    pub fn budget(&self) -> Budget {
        Budget {
            instructions: self.work.limit,
            calls: self.calls.limit,
            wall_time: self.wall.limit,
            host_bytes: self.memory.host_byte_limit(),
        }
    }
    /// Remove ceilings atomically without erasing observations. A shared COW
    /// family can refuse this change while other members retain its ceiling.
    pub fn clear_budget(&mut self) -> Result<()> {
        self.set_budget(Budget::default())
    }
    /// Read work, service admissions, outer-run elapsed time and the backing's
    /// current payload gauge, whether or not ceilings are enabled. Elapsed time
    /// excludes idle gaps; snapshots taken during execution sample the clock.
    /// A backing with no usage measurement produces an error, never a fake zero.
    /// CPU forks inherit the current observations and then count independently;
    /// a metered COW backing still reports its shared family's payload.
    pub fn budget_spent(&self) -> Result<BudgetSpent> {
        let host_bytes = self.memory.host_byte_usage().ok_or_else(|| {
            EmulatorError::InvalidArgument("backing cannot report host payload usage".into())
        })?;
        Ok(BudgetSpent {
            instructions: self.work.spent,
            calls: self.calls.spent,
            wall_time: self.wall.elapsed(),
            host_bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EngineMode, OwnedMemory};
    #[test]
    fn unbounded_ledgers_saturate_and_max_is_still_a_finite_ceiling() {
        let mut e = Engine::new_memory(EngineMode::Mode64, OwnedMemory::<64>::new());
        e.work.spent = u64::MAX - 1;
        e.calls.spent = u64::MAX - 1;
        for _ in 0..3 {
            e.work.retire();
            e.charge_call().unwrap();
        }
        let s = e.budget_spent().unwrap();
        assert_eq!((s.instructions, s.calls), (u64::MAX, u64::MAX));
        e.set_budget(Budget {
            instructions: Some(u64::MAX),
            calls: Some(u64::MAX),
            ..Default::default()
        })
        .unwrap();
        assert!(e.work.check().is_err());
        assert!(e.charge_call().is_err());
        e.clear_budget().unwrap();
        e.work.retire();
        e.charge_call().unwrap();
        assert_eq!(e.budget_spent().unwrap(), s);
    }
}
