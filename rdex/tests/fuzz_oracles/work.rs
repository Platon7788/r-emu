//! The work half of the oracles (task FUZZ fix round 1, review M5): the CPU
//! time of the threads that did the work for one input, held to a bound
//! linear in the input.
//!
//! Allocation volume is each oracle's measure of the work a reader does per
//! byte it copies or decodes; a walk that allocates nothing — a quadratic
//! loop over rows already read, say — does not show there, and libFuzzer's
//! per-input time limit names it only past seconds. Cycle counters through
//! the calibrated rate (`thread_clock`) are the measure here: noise from
//! other processes does not enter them (the rate is read from the stopless
//! time-stamp counter, see `thread_clock::calibrate`), and the bounds are
//! ten times the most measured.
//!
//! # Whose CPU counts (task ORACLE-CPU)
//!
//! Until this task [`timed`] read the calling thread's clock alone. A door
//! that fans out over rayon (`rtti`'s section sweep under `parallel`) then
//! had its workers' share outside the reading, so a limit calibrated in the
//! default build judged the thread layout rather than the work: the
//! no-rayon build does the same work on the calling thread, and three
//! `pe_image` inputs went red there. [`timed`] now reads the work wherever
//! it ran, under the allocator's attribution (`alloc`, "Whose allocations
//! count"):
//!
//! * **the calling thread**, by its own clock;
//! * **every other thread of the process**, through the process's clock:
//!   rayon's workers, a reader's helper thread, libtest's main thread;
//! * **except a thread that has measured** and is not measuring now (a test
//!   thread after its replay, the only kind that runs libtest's post-test
//!   copy): each enrols itself ([`enrol`]; the replay's lock and [`timed`]
//!   do it), and its cycles over the measurement are subtracted, read
//!   through a handle that outlives the thread.
//!
//! One such reading at a time: [`timed`] holds
//! `thread_clock::process_cpu_exclusive`, as [`timed_process`] does, so the
//! clock's self-test burn never lands in it. The process's total lags a
//! running thread's own count by its current stint (microseconds,
//! `thread_clock`'s self-test), so the reading is within a stint of the
//! work either way.

use std::sync::Mutex;
use std::time::Duration;

use super::thread_clock::{
    ThreadHandle, cycle_rate, cycles_to_cpu, process_cpu_exclusive, process_cycles, thread_cycles,
};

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

/// The threads that have measured, each with a handle its cycles are read
/// through ([`enrol`]).
static ENROLLED: Mutex<Vec<(std::thread::ThreadId, ThreadHandle)>> = Mutex::new(Vec::new());

thread_local! {
    static IS_ENROLLED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Names the calling thread as one that measures: from now on its cycles
/// outside its own [`timed`] are kept out of every other thread's.
/// Idempotent, and cheap after the first call.
pub fn enrol() {
    if IS_ENROLLED.with(|e| e.replace(true)) {
        return;
    }
    if let Some(handle) = ThreadHandle::this_thread() {
        ENROLLED
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((std::thread::current().id(), handle));
    }
}

/// A start point for [`timed`]'s reading: this thread's cycles, the
/// process's, and every other enrolled thread's.
struct WorkClock {
    own: Option<u64>,
    process: Option<u64>,
    others: Vec<(ThreadHandle, Option<u64>)>,
    wall: std::time::Instant,
}

impl WorkClock {
    fn start() -> Self {
        enrol();
        let _ = cycle_rate();
        let me = std::thread::current().id();
        let others = ENROLLED
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(id, _)| *id != me)
            .map(|&(_, handle)| (handle, handle.cycles()))
            .collect();
        WorkClock {
            others,
            process: process_cycles(),
            own: thread_cycles(),
            wall: std::time::Instant::now(),
        }
    }

    /// The work's cycles since the start: this thread's, and the rest of
    /// the process's less the other enrolled threads'. `None` without a
    /// cycle clock. A thread enrolled after the start is not kept out; in
    /// the replay none is, its threads enrolling while they hold the
    /// replay's lock or this reading's.
    fn cycles(&self) -> Option<u64> {
        let own = thread_cycles()?.saturating_sub(self.own?);
        let process = process_cycles()?.saturating_sub(self.process?);
        let kept_out = self
            .others
            .iter()
            .filter_map(|(handle, then)| Some(handle.cycles()?.saturating_sub((*then)?)))
            .fold(0u64, u64::saturating_add);
        Some(own.saturating_add(process.saturating_sub(own).saturating_sub(kept_out)))
    }

    fn cpu(&self) -> Duration {
        self.cycles()
            .and_then(cycles_to_cpu)
            .unwrap_or_else(|| self.wall.elapsed())
    }
}

/// `f`'s result and the CPU time of the threads that did its work (the
/// module's "Whose CPU counts"); the wall time where the host has no cycle
/// clock. Not nested in itself or in [`timed_process`]: both hold the one
/// process-CPU lock.
pub fn timed<T>(f: impl FnOnce() -> T) -> (T, Duration) {
    let _alone = process_cpu_exclusive();
    let clock = WorkClock::start();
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
            "{target}: {cpu:?} of the work's CPU for {units} {what}, above the linear bound of {limit:?} ({:?} each and {:?}): work that grows faster than the input, which no allocation shows",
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
