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
//! uses it, or reads [`process_cycles`] (the fuzz oracles' `work::timed`
//! does, less the threads [`ThreadHandle`] names as not the work's).
//!
//! Off Windows there is no cycle clock here: the raw readings are `None`,
//! and [`Stopwatch`] falls back to the wall clock, as the tests were before.
//!
//! # `unsafe`
//!
//! Three `kernel32` calls on pseudo-handles (`QueryThreadCycleTime`,
//! `QueryProcessCycleTime`, `GetThreadTimes`), `DuplicateHandle` for a
//! real handle to a thread and `QueryThreadCycleTime` on it
//! ([`ThreadHandle`], task ORACLE-CPU), and the `RDTSC` intrinsic.
//! `tests/` is a separate crate and exempt from `rdex`'s `deny(unsafe_code)`.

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

/// A real handle to a thread, which another thread can read the cycle count
/// of ([`ThreadHandle::cycles`]), and keeps reading after the thread has
/// ended: the thread object lives while a handle to it is open, and this
/// one is never closed (task ORACLE-CPU: one per thread that measures, a
/// few dozen in a test binary).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThreadHandle(usize);

#[cfg(windows)]
unsafe extern "system" {
    fn GetCurrentProcess() -> *mut std::ffi::c_void;
    fn GetCurrentThread() -> *mut std::ffi::c_void;
    fn DuplicateHandle(
        source_process: *mut std::ffi::c_void,
        source: *mut std::ffi::c_void,
        target_process: *mut std::ffi::c_void,
        target: *mut *mut std::ffi::c_void,
        access: u32,
        inherit: i32,
        options: u32,
    ) -> i32;
    fn QueryThreadCycleTime(thread: *mut std::ffi::c_void, cycles: *mut u64) -> i32;
}

impl ThreadHandle {
    /// A real handle to the calling thread (`DuplicateHandle` of its pseudo
    /// handle, same access); `None` off Windows or when the call fails.
    #[cfg(windows)]
    pub fn this_thread() -> Option<Self> {
        const DUPLICATE_SAME_ACCESS: u32 = 2;
        let mut handle: *mut std::ffi::c_void = std::ptr::null_mut();
        // SAFETY: both process handles are the current-process pseudo
        // handle, the source is the current-thread pseudo handle, and the
        // out-pointer is to a live stack pointer, the type the call writes.
        let ok = unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                GetCurrentThread(),
                GetCurrentProcess(),
                &mut handle,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        };
        (ok != 0 && !handle.is_null()).then_some(ThreadHandle(handle as usize))
    }

    #[cfg(not(windows))]
    pub fn this_thread() -> Option<Self> {
        None
    }

    /// The thread's cycle count (`QueryThreadCycleTime`, as
    /// [`thread_cycles`]), whichever thread asks; `None` when the call fails.
    #[cfg(windows)]
    pub fn cycles(self) -> Option<u64> {
        let mut cycles = 0u64;
        // SAFETY: the handle is a real thread handle `this_thread` opened
        // and nothing closes, and the out-pointer is to a live stack `u64`.
        let ok = unsafe { QueryThreadCycleTime(self.0 as *mut std::ffi::c_void, &mut cycles) };
        (ok != 0).then_some(cycles)
    }

    #[cfg(not(windows))]
    pub fn cycles(self) -> Option<u64> {
        None
    }
}

/// One process-CPU measurement at a time, in a test binary: a reading of
/// [`process_cycles`] takes in every thread's work, so a measurement that
/// judges by it holds this, and so does this module's self-test, whose
/// 250 ms burn would otherwise be charged to whatever it overlapped (task
/// FUZZ fix round 2, re-review R-N1: the `demangle` fuzz oracle times the
/// demangler's helper thread through the process clock).
pub fn process_cpu_exclusive() -> std::sync::MutexGuard<'static, ()> {
    static PROCESS_CPU: std::sync::Mutex<()> = std::sync::Mutex::new(());
    PROCESS_CPU.lock().unwrap_or_else(|e| e.into_inner())
}

/// Ticks per second of this thread's cycle clock, calibrated once per test
/// binary by [`calibrate`] across a sleep. The clock counts ticks of the
/// invariant time-stamp counter while the thread runs, so its rate is the
/// counter's: fixed whatever the core's frequency (2.49 GHz on the host this
/// was measured on, its nominal clock).
pub fn cycle_rate() -> Option<f64> {
    static RATE: OnceLock<Option<f64>> = OnceLock::new();
    *RATE.get_or_init(|| {
        thread_cycles()?;
        calibrate(std::thread::sleep)
    })
}

/// The calibration [`cycle_rate`] runs, with the wait between its two
/// readings supplied, so the test below exercises this exact path under a
/// sleep and under a spin.
///
/// **The rate is read from the counter itself, which never stops**
/// (FUZZ merge gate, 2026-09-28).
/// - **The old way.** The calibration used to read the *thread's* clock
///   across a spin of known wall time. That clock stops whenever the thread
///   is descheduled, so a descheduled spin read the rate low, and every CPU
///   figure high by the same factor.
/// - **Why it broke.** Taking the fastest of ten 5 ms spins (GATEFLAKE-A fix
///   round 2) assumed one of them would run undisturbed. The FUZZ merge gate
///   ran beside two other builds, none did, and the calibration read
///   750 MHz. The self-test below then read 250 ms of work as 780 ms and went
///   red, which was the correct verdict on that calibration.
/// - **Why this is right.** `RDTSC` reads the same counter, and on a CPU
///   whose time-stamp counter is invariant ([`stopless_counter`]) it advances
///   whether or not this thread runs and whether or not the core sleeps. So
///   the wait may be a sleep. The only error is how tightly the wall clock
///   brackets each of the two readings: the narrowest of [`BRACKET_TRIES`]
///   brackets, about 100 ns of wall-clock resolution over [`CALIBRATION`].
///
/// The self-test still checks the result against `GetThreadTimes`, which is
/// a different mechanism. Where the counter is not invariant, or there is no
/// `RDTSC`, it falls back to [`fastest_spin_rate`], with the bias described
/// above.
pub fn calibrate(wait: impl FnOnce(Duration)) -> Option<f64> {
    match stopless_counter() {
        Some(counter) => calibrate_rate(counter, wait),
        None => fastest_spin_rate(),
    }
}

/// `RDTSC`, if this CPU's time-stamp counter is invariant, meaning it ticks
/// at a constant rate through frequency changes and sleep states. That is
/// CPUID leaf `0x8000_0007`, EDX bit 8, the bit Intel and AMD both define.
/// On any other CPU, `None`.
#[cfg(target_arch = "x86_64")]
pub fn stopless_counter() -> Option<fn() -> u64> {
    use core::arch::x86_64::__cpuid;
    let invariant =
        __cpuid(0x8000_0000).eax >= 0x8000_0007 && __cpuid(0x8000_0007).edx & (1 << 8) != 0;
    invariant.then_some(tsc as fn() -> u64)
}

#[cfg(not(target_arch = "x86_64"))]
pub fn stopless_counter() -> Option<fn() -> u64> {
    None
}

/// The time-stamp counter, read directly. It is the counter
/// [`thread_cycles`] counts in, and it advances whether or not this thread
/// runs.
#[cfg(target_arch = "x86_64")]
fn tsc() -> u64 {
    // SAFETY: `RDTSC` reads a counter. It has no memory effect and no
    // precondition in x86-64 user mode. (The intrinsic is still `unsafe fn`
    // on this toolchain; `tests/` is exempt from rdex's `deny(unsafe_code)`.)
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// `counter`'s ticks per second of wall time: read it, `wait` for
/// [`CALIBRATION`], and read it again. Each reading is the narrowest of
/// [`BRACKET_TRIES`] wall-clock brackets, timed at the bracket's midpoint.
/// It is right for any `wait` only when `counter` never stops.
pub fn calibrate_rate(counter: impl Fn() -> u64, wait: impl FnOnce(Duration)) -> Option<f64> {
    let tightest = || {
        let mut best: Option<(Instant, u64, Duration)> = None;
        for _ in 0..BRACKET_TRIES {
            let before = Instant::now();
            let ticks = counter();
            let width = before.elapsed();
            if best.is_none_or(|(_, _, narrowest)| width < narrowest) {
                best = Some((before + width / 2, ticks, width));
            }
        }
        best.map(|(at, ticks, _)| (at, ticks))
    };
    let (start, first) = tightest()?;
    wait(CALIBRATION);
    let (end, last) = tightest()?;
    let seconds = end.checked_duration_since(start)?.as_secs_f64();
    let ticks = last.checked_sub(first)?;
    (ticks > 0 && seconds > 0.0).then(|| ticks as f64 / seconds)
}

/// How many wall-clock brackets [`calibrate_rate`] takes of each reading,
/// keeping the narrowest.
pub const BRACKET_TRIES: u32 = 32;

/// The thread clock's rate by spinning, where there is no stopless counter:
/// the fastest of [`CALIBRATION_SPINS`] spins. It reads low whenever every
/// spin is descheduled for part of its run.
fn fastest_spin_rate() -> Option<f64> {
    let mut fastest: Option<f64> = None;
    for _ in 0..CALIBRATION_SPINS {
        let before = thread_cycles()?;
        let start = Instant::now();
        let mut spin = 0u64;
        while start.elapsed() < CALIBRATION / CALIBRATION_SPINS {
            spin = spin
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            std::hint::black_box(spin);
        }
        let elapsed = start.elapsed();
        let after = thread_cycles()?;
        let cycles = after.saturating_sub(before);
        if cycles > 0 {
            let rate = cycles as f64 / elapsed.as_secs_f64();
            fastest = Some(fastest.map_or(rate, |best| best.max(rate)));
        }
    }
    fastest
}

/// How many spins [`CALIBRATION`] is cut into, where the rate is spun for.
pub const CALIBRATION_SPINS: u32 = 10;

/// How long the calibration waits between its two readings.
pub const CALIBRATION: Duration = Duration::from_millis(50);

/// The tolerance printed beside every CPU figure: a conservative bound on
/// the calibration's error. On a CPU with a stopless counter that error is
/// the wall clock's bracketing, about 1e-5 of the rate; the spin fallback
/// can read low by the share of its spins that were descheduled. Frequency
/// scaling does not enter it: the invariant counter does not see it. A figure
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
    /// calibration's wait is never inside a measurement.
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

// ===========================================================================
// The clock's own check (GATEFLAKE-A fix round 2)
// ===========================================================================
//
// Every CPU-time ceiling in the binaries that include this module is judged
// on this clock, and until this test nothing judged the clock: the
// controller's probe made `Stopwatch::cpu()` answer zero, and apiset,
// cancel_latency, function_map_test and pointer_tables_budget_test all stayed
// green, because a ceiling is met by a clock that reads nothing. The test
// sits in this module so every binary that uses the clock runs it.

/// How much of this thread's CPU the self-test burns, on the independent
/// reference clock, before it compares: enough that the reference's
/// scheduler tick (15.6 ms) is a few per cent of it.
const SELF_TEST_WORK: Duration = Duration::from_millis(250);

/// How far the calibrated clock may sit from the reference over
/// [`SELF_TEST_WORK`]: the reference is tick-sampled (a few ticks either
/// way) and the calibration is within [`CYCLE_RATE_TOLERANCE`]. A clock that
/// reads zero, or ten times too much, is far outside it.
const SELF_TEST_BAND: (f64, f64) = (0.6, 1.6);

/// The wall-clock backstop on the burn. The burn ends when the thread has
/// had [`SELF_TEST_WORK`] of CPU, however long a busy host takes to give it
/// that, so load only delays it; this is here so a reference clock that
/// never moves fails by name rather than hanging the gate.
const SELF_TEST_BACKSTOP: Duration = Duration::from_secs(600);

/// The reference: this thread's user plus kernel time from
/// `GetThreadTimes`. A different API and a different mechanism (the
/// scheduler's tick) from the cycle clock under test, so one broken clock
/// cannot vouch for itself.
#[cfg(windows)]
fn reference_cpu() -> Duration {
    unsafe extern "system" {
        fn GetCurrentThread() -> *mut std::ffi::c_void;
        fn GetThreadTimes(
            thread: *mut std::ffi::c_void,
            creation: *mut u64,
            exit: *mut u64,
            kernel: *mut u64,
            user: *mut u64,
        ) -> i32;
    }
    let mut times = [0u64; 4];
    let [creation, exit, kernel, user] = &mut times;
    // SAFETY: the pseudo handle names this thread, and the four
    // out-pointers are live stack `u64`s, the size and a stricter alignment
    // than the `FILETIME`s the call writes.
    let ok = unsafe { GetThreadTimes(GetCurrentThread(), creation, exit, kernel, user) };
    assert!(
        ok != 0,
        "GetThreadTimes failed on this thread, so the thread clock has no reference to be checked against"
    );
    Duration::from_nanos((times[2] + times[3]).saturating_mul(100))
}

/// **The thread clock measures this thread's own work** (GATEFLAKE-A fix
/// round 2). Burns real work until the reference clock says this thread has
/// had [`SELF_TEST_WORK`] of CPU, then requires of the clock every consumer
/// uses:
///
/// - the raw thread and process cycle counts exist on this host, and never
///   go backwards across the burn (checked at every step);
/// - [`Stopwatch::cpu`] agrees with the reference within [`SELF_TEST_BAND`]
///   (a zero clock, or a clock ten times fast, fails here);
/// - [`Stopwatch::cpu`] is no more than the wall time over the same stretch,
///   plus the calibration's tolerance: one thread cannot have more CPU than
///   there was time;
/// - the process's cycles moved as far as this thread's, less what the
///   running thread has not yet handed to its process's total.
///
/// Robust to load by construction: the burn is measured in the thread's
/// own CPU, so a host that holds the thread off only makes it take longer,
/// and every comparison is between two clocks that both stop while it is
/// held off (and the wall clock, which can only run ahead of them).
#[cfg(windows)]
#[test]
fn the_thread_clock_measures_this_threads_own_work() {
    // Its burn is process CPU too: no process-CPU measurement may overlap it.
    let _alone = process_cpu_exclusive();
    let rate = cycle_rate().expect(
        "QueryThreadCycleTime gave no rate on Windows, so every CPU-time ceiling in this binary would fall back to the wall clock",
    );
    let thread_start = thread_cycles().expect("QueryThreadCycleTime failed on Windows");
    let process_start = process_cycles().expect("QueryProcessCycleTime failed on Windows");
    let reference_start = reference_cpu();
    let clock = Stopwatch::start();
    let wall_start = Instant::now();

    let mut last = thread_start;
    let mut spin = 1u64;
    while reference_cpu().saturating_sub(reference_start) < SELF_TEST_WORK {
        for _ in 0..100_000 {
            spin = std::hint::black_box(spin.wrapping_mul(6364136223846793005).wrapping_add(1));
        }
        let now = thread_cycles().expect("QueryThreadCycleTime failed on Windows");
        assert!(
            now >= last,
            "this thread's cycle count went backwards, from {last} to {now}"
        );
        last = now;
        assert!(
            wall_start.elapsed() < SELF_TEST_BACKSTOP,
            "this thread burned CPU for {:?} of wall time and the reference clock (GetThreadTimes) moved only {:?}: the reference does not advance, so the thread clock cannot be checked",
            wall_start.elapsed(),
            reference_cpu().saturating_sub(reference_start)
        );
    }
    let cpu = clock.cpu();
    let wall = clock.wall();
    let reference = reference_cpu().saturating_sub(reference_start);
    let thread_moved = thread_cycles()
        .expect("QueryThreadCycleTime failed on Windows")
        .saturating_sub(thread_start);
    let process_moved = process_cycles()
        .expect("QueryProcessCycleTime failed on Windows")
        .saturating_sub(process_start);

    let (low, high) = SELF_TEST_BAND;
    let ratio = cpu.as_secs_f64() / reference.as_secs_f64();
    assert!(
        (low..=high).contains(&ratio),
        "the thread clock read {cpu:?} for work the reference clock (GetThreadTimes) read as {reference:?}: {ratio:.2} times, outside {low}..{high}. Every CPU-time ceiling judged on it is judged on a clock that does not measure this thread's work (rate {rate:.0} ticks/s)"
    );
    assert!(
        cpu <= wall.mul_f64(1.10) + Duration::from_millis(5),
        "the thread clock read {cpu:?} of CPU over {wall:?} of wall time: one thread cannot have more CPU than there was time, so the clock or its calibration (rate {rate:.0} ticks/s) is wrong"
    );
    // Not `process_moved >= thread_moved`, which was the first draft and
    // failed 20 of 20 runs under load (quiet, it passed): the process's total
    // lags the running thread's own count by the cycles of the thread's
    // current stint on the CPU, measured at 12,000-29,000 cycles (5-12 us),
    // because `QueryProcessCycleTime` sums what the scheduler has folded in
    // and `QueryThreadCycleTime` on the running thread includes what it has
    // not. So the check is that the process total moved as far, less one
    // stint: a process clock that does not move, or moves a fraction of its
    // own thread's, still fails. (`cancel_latency` reads the process total as
    // an upper bound on any one thread's; that lag is microseconds against
    // its 100 ms bound.)
    assert!(
        process_moved.saturating_add(PROCESS_LAG_ALLOWANCE) >= thread_moved,
        "this process's cycles moved {process_moved} while one of its threads moved {thread_moved}, more than one stint's lag ({PROCESS_LAG_ALLOWANCE} cycles) apart"
    );
}

/// How far the process's cycle total may lag its running thread's own count
/// (see the assertion that uses it): 1 ms of the invariant counter at up to
/// 5 GHz, about forty times the lag measured under load.
#[cfg(windows)]
const PROCESS_LAG_ALLOWANCE: u64 = 5_000_000;

/// Off Windows there is no cycle clock, and [`Stopwatch`] must say so by
/// falling back to the wall clock, not by reading zero.
#[cfg(not(windows))]
#[test]
fn the_thread_clock_measures_this_threads_own_work() {
    assert!(thread_cycles().is_none() && process_cycles().is_none());
    let clock = Stopwatch::start();
    let wall_start = Instant::now();
    while wall_start.elapsed() < SELF_TEST_WORK {
        std::hint::black_box(0u64);
    }
    assert!(
        clock.cpu() >= SELF_TEST_WORK,
        "with no cycle clock, Stopwatch::cpu must be the wall time, and it read {:?} after {SELF_TEST_WORK:?}",
        clock.cpu()
    );
}

/// Read the reference *outside* both thread snapshots. A query can take its
/// snapshot before it returns; that tail is charged to the thread. Starting
/// the reference after the first query would miss those ticks.
fn sample_cycle_deltas(
    reference: impl Fn() -> u64,
    thread: impl Fn() -> u64,
    work: impl FnOnce(),
) -> (u64, u64) {
    let reference_before = reference();
    let thread_before = thread();
    work();
    let thread_after = thread();
    let reference_after = reference();
    (
        thread_after.saturating_sub(thread_before),
        reference_after.saturating_sub(reference_before),
    )
}

#[test]
fn the_reference_encloses_a_thread_query_that_returns_late() {
    use std::cell::Cell;
    let ticks = Cell::new(0u64);
    let first = Cell::new(true);
    let deltas = sample_cycle_deltas(
        || ticks.get(),
        || {
            let snapshot = ticks.get();
            if first.replace(false) {
                ticks.set(snapshot + 250_000);
            }
            snapshot
        },
        || ticks.set(ticks.get() + 10_000_000),
    );
    assert_eq!(deltas, (10_250_000, 10_250_000));
}

/// **The calibration does not need this thread to run, and the clock never
/// runs ahead of the counter it is calibrated on** (FUZZ merge gate,
/// 2026-09-28, and its review).
///
/// - **Same path, both waits.** [`calibrate`], the path [`cycle_rate`] runs,
///   gives the same rate whether this thread sleeps or spins through the
///   interval, and that rate is the one every consumer uses. A calibration
///   read from the thread's own clock fails here: across a sleep it reads
///   close to zero, which is the bias the loaded gate showed as 750 MHz.
/// - **The premise.** Across a spin, this thread's cycle count never exceeds
///   the stopless counter's advance, because the thread clock counts the same
///   ticks, only while running. A thread clock in other units, running ahead,
///   fails here by more than a fraction of a per cent. The self-test's
///   0.6..1.6 band against `GetThreadTimes` would miss that.
///
/// The test is robust to load by construction: being descheduled can only
/// lower the thread's count, never raise it. It holds the process-CPU lock
/// because its spins are process CPU.
#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn the_calibration_reads_the_same_rate_whether_this_thread_runs_or_not() {
    let _alone = process_cpu_exclusive();
    let counter = stopless_counter().expect(
        "this x86-64 host's time-stamp counter is not invariant (CPUID 0x80000007 EDX bit 8), so the thread clock falls back to a spin calibration that reads low under load",
    );
    let spin_for = |interval: Duration| {
        let start = Instant::now();
        let mut spin = 1u64;
        while start.elapsed() < interval {
            spin = std::hint::black_box(spin.wrapping_mul(6364136223846793005).wrapping_add(1));
        }
    };
    let rate = cycle_rate().expect("QueryThreadCycleTime gave no rate on Windows");
    let slept = calibrate(std::thread::sleep).expect(
        "the calibration read no rate across a sleep: it is reading a counter that stops when this thread does",
    );
    let spun = calibrate(spin_for).expect("the calibration read no rate across a spin");
    for (what, other) in [("slept through", slept), ("spun through", spun)] {
        let ratio = other / rate;
        assert!(
            (0.99..=1.01).contains(&ratio),
            "the rate read while this thread {what} the interval is {other:.0} ticks/s, {ratio:.4} times the calibrated {rate:.0}: a calibration that depends on this thread being scheduled reads every CPU figure wrong on a loaded host"
        );
    }
    for _ in 0..20 {
        let (thread_moved, counter_moved) = sample_cycle_deltas(
            counter,
            || thread_cycles().expect("QueryThreadCycleTime failed on Windows"),
            || spin_for(Duration::from_millis(5)),
        );
        assert!(
            thread_moved as f64 <= counter_moved as f64 * 1.001 + 20_000.0,
            "this thread's cycle count moved {thread_moved} while the time-stamp counter moved {counter_moved} across the same 5 ms spin: the thread clock runs ahead of the counter it is calibrated on, so it does not count that counter's ticks"
        );
    }
}
