//! The work half of the oracles (task FUZZ fix round 1, review M5): this
//! thread's CPU time for one input, held to a bound linear in the input.
//!
//! Allocation volume is each oracle's measure of the work a reader does per
//! byte it copies or decodes; a walk that allocates nothing — a quadratic
//! loop over rows already read, say — does not show there, and libFuzzer's
//! per-input time limit names it only past seconds. The CPU time of the
//! calling thread (its cycle counter through the calibrated rate,
//! `thread_clock`) is the measure here: noise from other processes does not
//! enter it (the rate is read from the stopless time-stamp counter, see
//! `thread_clock::calibrate`), and the bounds are ten times the most
//! measured.

use std::time::Duration;

use super::thread_clock::Stopwatch;

/// A linear bound: `per_unit` × units + `base`.
#[derive(Debug, Clone, Copy)]
pub struct Linear {
    pub per_unit: Duration,
    pub base: Duration,
}

impl Linear {
    /// The bound for `units`.
    pub fn at(self, units: u64) -> Duration {
        self.per_unit * u32::try_from(units).unwrap_or(u32::MAX) + self.base
    }
}

/// `f`'s result and this thread's CPU time for it.
pub fn timed<T>(f: impl FnOnce() -> T) -> (T, Duration) {
    let clock = Stopwatch::start();
    let out = f();
    (out, clock.cpu())
}

/// `Err` naming the target when `cpu` is past `bound` at `units`.
pub fn hold(
    target: &str,
    what: &str,
    cpu: Duration,
    units: u64,
    bound: Linear,
) -> Result<(), String> {
    let limit = bound.at(units);
    if cpu > limit {
        return Err(format!(
            "{target}: {cpu:?} of this thread's CPU for {units} {what}, above the linear bound of {limit:?} ({:?} each and {:?}): work that grows faster than the input, which no allocation shows",
            bound.per_unit, bound.base
        ));
    }
    Ok(())
}

/// `f`'s result and this process's CPU time for it (every thread's): for a
/// reader that runs its work on a helper thread — `rdex::demangle` runs
/// each demangler on its own stack — where this thread's time would read
/// the wait. Other threads of the process count too, so its bound carries
/// a larger base.
pub fn timed_process<T>(f: impl FnOnce() -> T) -> (T, Duration) {
    // No other process-CPU measurement, nor the clock's self-test burn, runs
    // while this one does (fix round 2, R-N1).
    let _alone = super::thread_clock::process_cpu_exclusive();
    use super::thread_clock::{cycle_rate, cycles_to_cpu, process_cycles};
    let _ = cycle_rate();
    let before = process_cycles();
    let wall = std::time::Instant::now();
    let out = f();
    let cpu = match (before, process_cycles()) {
        (Some(then), Some(now)) => {
            cycles_to_cpu(now.saturating_sub(then)).unwrap_or_else(|| wall.elapsed())
        }
        _ => wall.elapsed(),
    };
    (out, cpu)
}
