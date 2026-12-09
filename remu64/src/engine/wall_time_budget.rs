//! Cumulative monotonic time in outermost engine runs, not time between calls.
use super::{Engine, Phase};
use crate::{BudgetResource, EmulatorError, error::Result, memory::MemoryTrait};
use std::time::{Duration, Instant};

#[derive(Default)]
pub(super) struct WallTimeBudget {
    pub(super) limit: Option<Duration>,
    saved: Duration,
    since: Option<Instant>,
    #[cfg(test)]
    clock: Option<std::sync::Arc<tests::ManualClock>>,
}

impl WallTimeBudget {
    fn now(&self) -> Instant {
        #[cfg(test)]
        if let Some(clock) = &self.clock {
            return clock.now();
        }
        Instant::now()
    }
    pub(super) fn enter(&mut self) {
        debug_assert!(self.since.is_none());
        self.since = Some(self.now());
    }
    pub(super) fn elapsed(&self) -> Duration {
        match self.since {
            None => self.saved,
            Some(start) => self
                .saved
                .saturating_add(self.now().saturating_duration_since(start)),
        }
    }
    pub(super) fn pause(&mut self) {
        if self.since.is_some() {
            self.saved = self.elapsed();
            self.since = None;
        }
    }
    fn check_active(&self, limit: Duration) -> Result<()> {
        let spent = self.elapsed();
        if spent >= limit {
            return Err(EmulatorError::BudgetExhausted {
                resource: BudgetResource::WallTime,
                limit: millis(limit),
                spent: millis(spent),
            });
        }
        Ok(())
    }
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

impl Clone for WallTimeBudget {
    fn clone(&self) -> Self {
        // An engine fork does not inherit its parent's active run scope.
        Self {
            limit: self.limit,
            saved: self.elapsed(),
            since: None,
            #[cfg(test)]
            clock: self.clock.clone(),
        }
    }
}

impl<M: MemoryTrait<PS>, const PS: u64> Engine<M, PS> {
    /// Start a fresh cumulative wall-time allowance, or disable it with `None`.
    /// The monotonic clock runs from outermost entry to exit, including host
    /// callbacks, but not between runs. Nested execution is not charged twice.
    /// Only configurable while idle; CPU restore cannot replenish this
    /// allowance. A fork copies the elapsed time and starts paused.
    ///
    /// This is a cooperative deadline, not a watchdog: it cannot interrupt a
    /// blocked callback or tear down an instruction in progress. The engine
    /// checks on entry to an outermost run (a spent allowance refuses before
    /// any callback), before dispatch, between repeated elements, and before
    /// reporting a successful return. A callback or element already in progress may
    /// overshoot; its completed effects stand. The clock is read once a
    /// step, at the check before dispatch, so the step's fetch and the hooks
    /// that come before dispatch (`on_pre_code`, `on_fetch`, `on_code`) may
    /// still run after the deadline has passed; the instruction does not. A
    /// guest/host error is not hidden by a deadline. Without a deadline the clock is sampled only at outer run boundaries,
    /// active forks and explicit live snapshots, never by per-step deadline polls.
    pub fn set_wall_time_budget(&mut self, limit: Option<Duration>) -> Result<()> {
        if self.work.phase != Phase::Idle {
            return Err(EmulatorError::InvalidArgument(
                "cannot replace wall-time budget during execution".into(),
            ));
        }
        self.wall = WallTimeBudget {
            limit,
            ..Default::default()
        };
        Ok(())
    }
    /// Current `(limit, elapsed)` with full duration precision. The typed
    /// refusal reports the same values in whole milliseconds, saturating at
    /// `u64::MAX`; comparison occurs before that conversion.
    pub fn wall_time_budget(&self) -> Option<(Duration, Duration)> {
        self.wall.limit.map(|limit| (limit, self.wall.elapsed()))
    }
    #[inline]
    pub(super) fn check_wall_time(&self) -> Result<()> {
        match self.wall.limit {
            None => Ok(()),
            Some(limit) => self.wall.check_active(limit),
        }
    }
}

#[cfg(test)]
#[path = "../../tests/common/wall_clock.rs"]
mod tests;
