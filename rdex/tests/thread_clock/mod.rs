//! The CPU cycle clocks, calibrated once per test binary, for tests that
//! judge how much work a call did rather than how long the host took to let
//! it finish. Shared by `cancel_latency.rs` (wave 6 task R8, where these
//! functions were written, and the controller's starvation ruling) and the
//! ceilings task GATEFLAKE-A moved off the wall clock; one copy, so the two
//! cannot drift (GATEFLAKE-A fix round 1, M1).
//!
//! # Why
//!
//! A wall-clock ceiling or ratio asks two questions at once: did the code do
//! too much work, and did the host deschedule the thread. On a busy host the
//! second answers yes, and the test goes red about the tree without the tree
//! having changed. A thread's cycle clock advances only while the thread
//! runs, so it answers the first question alone.
//!
//! # The clock, and its error
//!
//! `QueryThreadCycleTime` / `QueryProcessCycleTime`: ticks of the invariant
//! time-stamp counter while the thread (every thread of the process) was
//! scheduled, user and kernel. Not core cycles, so frequency scaling does not
//! move it; and not the scheduler's 15.6 ms tick that `GetThreadTimes`
//! reports in, which read "0 ns" for a 5 ms call. Turned into time through
//! [`cycle_rate`], whose error is [`CYCLE_RATE_TOLERANCE`].
//!
//! # What it cannot see
//!
//! Work done on **another** thread, for the thread clock. A call that fans
//! out over rayon puts its workers' time outside it, so the reading is low,
//! never high: a ceiling judged on it can miss a regression on a worker, but
//! cannot go red because of the host. A test on such a call says so where it
//! uses it, or reads [`process_cycles`].
//!
//! Off Windows there is no cycle clock here: the raw readings are `None`,
//! and [`Stopwatch`] falls back to the wall clock, as the tests were before.
//!
//! # `unsafe`
//!
//! Two `kernel32` calls on pseudo-handles. `tests/` is a separate crate and
//! exempt from `rdex`'s `deny(unsafe_code)`.

#![allow(dead_code)]

use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// The calling thread's CPU cycle count (`QueryThreadCycleTime`: ticks of
/// the invariant time-stamp counter while the thread was scheduled, user and
/// kernel — not core cycles, so frequency scaling does not move it, and not
/// the scheduler's 15.6 ms tick that `GetThreadTimes` reports in); `None`
/// off Windows.
#[cfg(windows)]
pub fn thread_cycles() -> Option<u64> {
    unsafe extern "system" {
        fn GetCurrentThread() -> *mut std::ffi::c_void;
        fn QueryThreadCycleTime(thread: *mut std::ffi::c_void, cycles: *mut u64) -> i32;
    }
    let mut cycles = 0u64;
    // SAFETY: the pseudo handle names this thread, and the out-pointer is to
    // a live stack `u64`, the type the call writes.
    let ok = unsafe { QueryThreadCycleTime(GetCurrentThread(), &mut cycles) };
    (ok != 0).then_some(cycles)
}

#[cfg(not(windows))]
pub fn thread_cycles() -> Option<u64> {
    None
}

/// This process's CPU cycle count, every thread's (`QueryProcessCycleTime`,
/// the same invariant counter as [`thread_cycles`]); `None` off Windows.
#[cfg(windows)]
pub fn process_cycles() -> Option<u64> {
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut std::ffi::c_void;
        fn QueryProcessCycleTime(process: *mut std::ffi::c_void, cycles: *mut u64) -> i32;
    }
    let mut cycles = 0u64;
    // SAFETY: the pseudo handle names this process, and the out-pointer is
    // to a live stack `u64`, the type the call writes.
    let ok = unsafe { QueryProcessCycleTime(GetCurrentProcess(), &mut cycles) };
    (ok != 0).then_some(cycles)
}

#[cfg(not(windows))]
pub fn process_cycles() -> Option<u64> {
    None
}

/// Ticks per second of this thread's cycle clock, calibrated once per test
/// binary by spinning for [`CALIBRATION`] of wall time and reading the clock
/// across it. The clock is the invariant time-stamp counter, which ticks at
/// a fixed rate whatever the core's frequency (2.49 GHz on the host this was
/// measured on, its nominal clock); what can bias the calibration is the
/// spin being descheduled for part of its 50 ms, which reads a rate too low.
/// Forty calibrations on a loaded host spread 0.6 % (R8 fix round 4, the
/// re-review's measurement), so [`CYCLE_RATE_TOLERANCE`] is a conservative
/// bound, printed beside every figure.
pub fn cycle_rate() -> Option<f64> {
    static RATE: OnceLock<Option<f64>> = OnceLock::new();
    *RATE.get_or_init(|| {
        let before = thread_cycles()?;
        let start = Instant::now();
        let mut spin = 0u64;
        while start.elapsed() < CALIBRATION {
            spin = spin
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            std::hint::black_box(spin);
        }
        let elapsed = start.elapsed();
        let after = thread_cycles()?;
        let cycles = after.saturating_sub(before);
        (cycles > 0).then(|| cycles as f64 / elapsed.as_secs_f64())
    })
}

/// How long the cycle-rate calibration spins.
pub const CALIBRATION: Duration = Duration::from_millis(50);

/// The tolerance printed beside every CPU figure: a conservative bound on
/// the calibration's error, which is a spin descheduled for part of its run
/// — 0.6 % spread over forty calibrations on a loaded host (R8 fix round 4),
/// not frequency scaling, which the invariant counter does not see. A figure
/// is capped at the gap it describes, so a figure **equal to the gap** means
/// the whole gap was the thread's own time — never "possibly the host".
pub const CYCLE_RATE_TOLERANCE: &str = "±10 %";

/// `cycles` as CPU time, through the calibrated rate.
pub fn cycles_to_cpu(cycles: u64) -> Option<Duration> {
    cycle_rate().map(|rate| Duration::from_secs_f64(cycles as f64 / rate))
}

/// A start point on the wall clock and the calling thread's cycle clock.
/// Start and read it on the same thread.
pub struct Stopwatch {
    wall: Instant,
    cycles: Option<u64>,
}

impl Stopwatch {
    /// Starts after calibrating the rate, if this binary has not yet, so the
    /// calibration's spin is never inside a measurement.
    pub fn start() -> Self {
        let _ = cycle_rate();
        Stopwatch {
            cycles: thread_cycles(),
            wall: Instant::now(),
        }
    }

    /// Wall time since the start. For printing, not for judging.
    pub fn wall(&self) -> Duration {
        self.wall.elapsed()
    }

    /// This thread's CPU time since the start: its cycle count through the
    /// calibrated rate, within [`CYCLE_RATE_TOLERANCE`], and exact at any
    /// size (no scheduler tick). The wall time where the host has no cycle
    /// clock.
    pub fn cpu(&self) -> Duration {
        match (self.cycles, thread_cycles()) {
            (Some(then), Some(now)) => {
                cycles_to_cpu(now.saturating_sub(then)).unwrap_or_else(|| self.wall.elapsed())
            }
            _ => self.wall.elapsed(),
        }
    }

    /// This thread's cycle count since the start, in the counter's own
    /// units, so only ratios of two readings mean anything; no calibration
    /// enters it. Wall-clock nanoseconds where the host has no cycle clock.
    pub fn cycles(&self) -> u64 {
        match (self.cycles, thread_cycles()) {
            (Some(then), Some(now)) => now.saturating_sub(then),
            _ => u64::try_from(self.wall.elapsed().as_nanos()).unwrap_or(u64::MAX),
        }
    }
}
