//! The calling thread's own CPU clock, for tests that judge how much work a
//! call did rather than how long the host took to let it finish (task
//! GATEFLAKE-A).
//!
//! # Why
//!
//! A wall-clock ceiling or ratio asks two questions at once: did the code do
//! too much work, and did the host deschedule the thread. On a busy host the
//! second answers yes, and the test goes red about the tree without the tree
//! having changed. A thread's CPU clock advances only while the thread runs,
//! so it answers the first question alone. This is the judgement
//! `cancel_latency.rs` already makes (wave 6 task R8, the controller's
//! starvation ruling), cut down to what a ceiling needs: no starvation
//! verdict, because a ceiling judged on CPU cannot be moved by starvation.
//!
//! # What it cannot see
//!
//! Work done on **another** thread. A call that fans out over rayon puts its
//! workers' time outside this clock, so the reading is low, never high: a
//! ceiling judged on it can miss a regression on a worker, but cannot go red
//! because of the host. A test on such a call says so where it uses it.
//!
//! Off Windows there is no thread clock here, and the readings fall back to
//! the wall clock, as the tests were before.
//!
//! # `unsafe`
//!
//! Two `kernel32` calls on the current thread's pseudo-handle. `tests/` is a
//! separate crate and exempt from `rdex`'s `deny(unsafe_code)`.

#![allow(dead_code)]

use std::time::{Duration, Instant};

/// A start point on the wall clock, the thread's CPU time and the thread's
/// cycle count at once.
pub struct Stopwatch {
    wall: Instant,
    cpu: Option<Duration>,
    cycles: Option<u64>,
}

impl Stopwatch {
    pub fn start() -> Self {
        Stopwatch {
            cpu: cpu_time(),
            cycles: cycles(),
            wall: Instant::now(),
        }
    }

    /// Wall time since the start. For printing, not for judging.
    pub fn wall(&self) -> Duration {
        self.wall.elapsed()
    }

    /// This thread's CPU time (user + kernel) since the start, from
    /// `GetThreadTimes`: 100 ns units, advanced at the scheduler's tick, so
    /// good for ceilings of tens of milliseconds and more, not for a
    /// millisecond. The wall time where the host has no thread clock.
    pub fn cpu(&self) -> Duration {
        match (self.cpu, cpu_time()) {
            (Some(then), Some(now)) => now.saturating_sub(then),
            _ => self.wall.elapsed(),
        }
    }

    /// This thread's cycle count since the start, from
    /// `QueryThreadCycleTime`: exact at any size, and in the counter's own
    /// units, so only ratios of two readings mean anything. Wall-clock
    /// nanoseconds where the host has no cycle clock.
    pub fn cycles(&self) -> u64 {
        match (self.cycles, cycles()) {
            (Some(then), Some(now)) => now.saturating_sub(then),
            _ => u64::try_from(self.wall.elapsed().as_nanos()).unwrap_or(u64::MAX),
        }
    }
}

#[cfg(windows)]
mod ffi {
    use std::ffi::c_void;

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    pub struct FileTime {
        pub low: u32,
        pub high: u32,
    }

    unsafe extern "system" {
        pub fn GetCurrentThread() -> *mut c_void;
        pub fn GetThreadTimes(
            thread: *mut c_void,
            creation: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
        pub fn QueryThreadCycleTime(thread: *mut c_void, cycles: *mut u64) -> i32;
    }
}

/// This thread's user plus kernel time so far.
#[cfg(windows)]
fn cpu_time() -> Option<Duration> {
    let mut times = [ffi::FileTime::default(); 4];
    let [creation, exit, kernel, user] = &mut times;
    // SAFETY: the current thread's pseudo-handle, which needs no closing, and
    // four `FILETIME`s this frame owns.
    let ok = unsafe { ffi::GetThreadTimes(ffi::GetCurrentThread(), creation, exit, kernel, user) };
    if ok == 0 {
        return None;
    }
    let hundreds = |t: &ffi::FileTime| (u64::from(t.high) << 32) | u64::from(t.low);
    Some(Duration::from_nanos(
        (hundreds(&times[2]) + hundreds(&times[3])).saturating_mul(100),
    ))
}

#[cfg(not(windows))]
fn cpu_time() -> Option<Duration> {
    None
}

/// This thread's cycle count so far.
#[cfg(windows)]
fn cycles() -> Option<u64> {
    let mut cycles = 0u64;
    // SAFETY: the current thread's pseudo-handle, and an 8-byte out-parameter
    // this frame owns.
    let ok = unsafe { ffi::QueryThreadCycleTime(ffi::GetCurrentThread(), &mut cycles) };
    (ok != 0).then_some(cycles)
}

#[cfg(not(windows))]
fn cycles() -> Option<u64> {
    None
}
