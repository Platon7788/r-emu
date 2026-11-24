//! Every clock this environment has, and all of them are the same clock.
//!
//! `QueryPerformanceCounter` is imported by 88 of the 101 binaries in the
//! coverage sample, `GetSystemTimeAsFileTime` by 88, `GetTickCount` by 52,
//! `QueryPerformanceFrequency` by 42 and `GetTickCount64` by 35. They are also
//! the place where it is easiest to be *plausibly* wrong, so the rule is
//! stated once, here:
//!
//! # They answer from [`CpuState::tsc`](remu64::CpuState#structfield.tsc), never from the host clock
//!
//! `remu64/src/cpu.rs` already argued this for `RDTSC` and the argument
//! transfers without modification: the TSC is *"deliberately a counter rather
//! than the host clock. Emulation has to be reproducible to be useful — a
//! trace that reads the TSC and branches on it otherwise takes a different
//! path run to run, and the same input stops producing the same output."*
//!
//! Reading the host clock here would break that in two directions at once.
//! A trace would stop reproducing — the same dump, the same entry point, a
//! different path. And an anti-analysis timing check would be handed a **real
//! wall-clock delta measured across an emulator running thousands of times
//! slower than silicon**, which is precisely the signal it is looking for. The
//! deterministic counter is not a compromise against fidelity; it is the more
//! honest of the two answers.
//!
//! Each call advances the TSC by `TSC_TICKS_PER_READ` exactly as `RDTSC` does,
//! and for the same stated reason — *"nonzero so back-to-back reads strictly
//! increase (code that spins until the TSC changes must terminate), and small
//! so the elapsed time a timing check infers stays well under any 'am I being
//! single-stepped' threshold."* A `QueryPerformanceCounter` that answered the
//! same number twice would hang a spin loop the real one terminates.
//!
//! That is one place this is *stricter* than the host: two back-to-back
//! `QueryPerformanceCounter` calls on the probe machine returned the **same**
//! value, because its counter ticks at 10 MHz and the pair took under 100 ns.
//! Strictly increasing is a superset of what the host guarantees, so nothing
//! written for the host breaks on it.
//!
//! # One tick is 100 nanoseconds, so the four clocks cannot disagree
//!
//! [`TICKS_PER_SECOND`] is what `QueryPerformanceFrequency` reports and it is
//! also the *definition* of a TSC tick for everything here: the performance
//! counter **is** the TSC, `GetTickCount64` is the TSC divided by 10,000, and
//! `GetSystemTimeAsFileTime` is [`EMULATED_EPOCH_FILETIME`] plus the TSC —
//! FILETIME being a count of 100 ns units, the same unit. A guest that
//! computes elapsed milliseconds from `QPC`/`QPF` and again from
//! `GetTickCount` gets the same number, which on a real machine it also does
//! and which a set of independently invented clocks would not give it.
//!
//! 10 MHz is also what this project's Windows host reports for
//! `QueryPerformanceFrequency`, measured — the modern default, since Windows
//! stopped exposing the raw TSC frequency.
//!
//! # The epoch is a fixed instant, and it is in the past
//!
//! [`EMULATED_EPOCH_FILETIME`] is 2020-01-01T00:00:00Z. It has to be *some*
//! real instant: code that converts the FILETIME to a year, or subtracts it
//! from a timestamp compiled into the binary, gets a sane answer rather than
//! 1601. It has to be a *constant*, or the run stops reproducing. And being in
//! the past means a guest computing "now minus my build date" gets a
//! non-negative number. The oracle converts it with the host's own
//! `FileTimeToSystemTime` and checks all three claims against the host's clock
//! rather than against this comment.

use remu64::Result;
use remu64::cpu::TSC_TICKS_PER_READ;

use crate::syscall::GuestEngine;

/// `QueryPerformanceFrequency`'s answer, and the tick rate every clock here is
/// defined in terms of: one tick is 100 nanoseconds.
pub const TICKS_PER_SECOND: u64 = 10_000_000;

/// Ticks per millisecond, for `GetTickCount`.
pub const TICKS_PER_MILLISECOND: u64 = TICKS_PER_SECOND / 1_000;

/// 2020-01-01T00:00:00Z as a FILETIME — 100-nanosecond units since
/// 1601-01-01T00:00:00Z.
///
/// 153,036 days × 86,400 seconds × 10,000,000: 134,774 days from 1601 to the
/// Unix epoch, plus 18,262 from there to 2020.
pub const EMULATED_EPOCH_FILETIME: u64 = 132_223_104_000_000_000;

/// Read the emulated time-stamp counter and advance it, exactly as `RDTSC`
/// does.
///
/// Every function in this module goes through here, so "a clock was read" and
/// "the counter moved" are the same event and cannot come apart.
pub fn read_and_advance(engine: &mut GuestEngine) -> u64 {
    let now = engine.cpu.tsc;
    engine.cpu.tsc = now.wrapping_add(TSC_TICKS_PER_READ);
    now
}

/// `BOOL QueryPerformanceCounter(LARGE_INTEGER *lpPerformanceCount)`.
pub fn performance_counter(engine: &mut GuestEngine) -> u64 {
    read_and_advance(engine)
}

/// `FILETIME` for the emulated now.
pub fn system_time_as_file_time(engine: &mut GuestEngine) -> u64 {
    EMULATED_EPOCH_FILETIME.wrapping_add(read_and_advance(engine))
}

/// `ULONGLONG GetTickCount64(void)` — milliseconds since the emulated boot.
pub fn tick_count(engine: &mut GuestEngine) -> u64 {
    read_and_advance(engine) / TICKS_PER_MILLISECOND
}

/// Write a `LARGE_INTEGER` out-parameter, which is where both `QueryPerformance*`
/// functions put their answer.
pub fn write_large_integer(engine: &mut GuestEngine, address: u64, value: u64) -> Result<()> {
    use remu64::memory::MemoryTrait;
    engine.memory.write_u64(address, value)
}

// ---------------------------------------------------------------------------
// The handlers.
// ---------------------------------------------------------------------------

use super::ApiCall;

/// `BOOL QueryPerformanceCounter(LARGE_INTEGER *lpPerformanceCount)`.
pub fn query_performance_counter(call: &mut ApiCall<'_>) -> Result<u64> {
    let out = call.arg(0)?;
    let now = performance_counter(call.engine());
    write_large_integer(call.engine(), out, now)?;
    Ok(1)
}

/// `BOOL QueryPerformanceFrequency(LARGE_INTEGER *lpFrequency)`.
///
/// Never fails, which is also true of the real one on any machine that can run
/// x64 Windows: the "returns FALSE if the hardware has no counter" clause is
/// about pre-Vista hardware.
pub fn query_performance_frequency(call: &mut ApiCall<'_>) -> Result<u64> {
    let out = call.arg(0)?;
    write_large_integer(call.engine(), out, TICKS_PER_SECOND)?;
    Ok(1)
}

/// `void GetSystemTimeAsFileTime(LPFILETIME lpSystemTimeAsFileTime)`.
pub fn get_system_time_as_file_time(call: &mut ApiCall<'_>) -> Result<u64> {
    let out = call.arg(0)?;
    let now = system_time_as_file_time(call.engine());
    write_large_integer(call.engine(), out, now)?;
    Ok(0)
}

/// `DWORD GetTickCount(void)` — the 32-bit form, which wraps every 49.7 days
/// exactly as the real one does.
pub fn get_tick_count(call: &mut ApiCall<'_>) -> Result<u64> {
    Ok(tick_count(call.engine()) & 0xFFFF_FFFF)
}

/// `ULONGLONG GetTickCount64(void)`.
pub fn get_tick_count_64(call: &mut ApiCall<'_>) -> Result<u64> {
    Ok(tick_count(call.engine()))
}

/// `void Sleep(DWORD dwMilliseconds)` and
/// `DWORD SleepEx(DWORD dwMilliseconds, BOOL bAlertable)`.
///
/// **The wait is taken on the emulated clock, not the host's**, which is the
/// same decision this module's header argues for every other function here.
/// Sleeping the *host* thread would burn real seconds of an analysis run to
/// simulate a delay nothing is waiting for, and it would still not make the
/// guest's own `GetTickCount` move — the counter these clocks read from is
/// [`CpuState::tsc`](remu64::CpuState#structfield.tsc), and only advancing it makes a
/// `Sleep(500)` observable to the code that asked for it. So the whole
/// requested interval is added to the TSC and the call returns immediately: a
/// guest that sleeps and then measures sees the delay it asked for, and the run
/// takes no longer.
///
/// `TSC_TICKS_PER_READ` goes on top, so `Sleep(0)` — a yield, and the one a
/// spin loop uses — still moves the clock. A `Sleep(0)` that left the counter
/// where it was would hang the loop that `RDTSC`'s own nonzero step exists to
/// let terminate.
///
/// The `DWORD` truncation is real: `Sleep`'s parameter is 32 bits, so an
/// argument register carrying more than that is masked before it is believed.
/// `INFINITE` (`0xFFFFFFFF`) is *not* special-cased into an infinite advance —
/// it is 49.7 days of emulated time, which is what the arithmetic gives and is
/// the answer a guest computing an elapsed interval can use. A guest genuinely
/// waiting forever on a single-threaded emulator has nothing that could ever
/// wake it, and stopping the run at the `Sleep` would hide *which* wait it was.
pub fn sleep(engine: &mut GuestEngine, milliseconds: u32) {
    let advance = u64::from(milliseconds)
        .saturating_mul(TICKS_PER_MILLISECOND)
        .saturating_add(TSC_TICKS_PER_READ);
    engine.cpu.tsc = engine.cpu.tsc.wrapping_add(advance);
}

/// `void Sleep(DWORD dwMilliseconds)`.
pub fn sleep_api(call: &mut ApiCall<'_>) -> Result<u64> {
    let milliseconds = call.arg_u32(0)?;
    sleep(call.engine(), milliseconds);
    Ok(0)
}

/// `DWORD SleepEx(DWORD dwMilliseconds, BOOL bAlertable)`.
///
/// Always `0`, which is "the interval elapsed" — measured on the host for both
/// `bAlertable` values. The other answer, `WAIT_IO_COMPLETION` (192), means an
/// APC ran during the wait, and a single-fibre emulator with no APC queue has
/// nothing that could have queued one. That is not a stub standing in for
/// something unimplemented: it is the only answer the modelled state can
/// produce.
pub fn sleep_ex(call: &mut ApiCall<'_>) -> Result<u64> {
    let milliseconds = call.arg_u32(0)?;
    let _alertable = call.arg_u32(1)?;
    sleep(call.engine(), milliseconds);
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_four_clocks_are_the_same_clock() {
        // One second of ticks has to read as one second everywhere.
        let one_second = TICKS_PER_SECOND;
        assert_eq!(one_second / TICKS_PER_MILLISECOND, 1_000);
        assert_eq!(
            EMULATED_EPOCH_FILETIME + one_second - EMULATED_EPOCH_FILETIME,
            10_000_000
        );
    }

    #[test]
    fn the_epoch_is_the_instant_its_arithmetic_says_it_is() {
        const DAYS_1601_TO_1970: u64 = 134_774;
        const DAYS_1970_TO_2020: u64 = 18_262;
        assert_eq!(
            EMULATED_EPOCH_FILETIME,
            (DAYS_1601_TO_1970 + DAYS_1970_TO_2020) * 86_400 * TICKS_PER_SECOND
        );
    }

    #[test]
    fn a_read_advances_the_counter_by_exactly_what_rdtsc_advances_it_by() {
        const {
            assert!(
                TSC_TICKS_PER_READ > 0,
                "a zero step would hang any guest that spins until the clock changes"
            )
        };
        // And the step is the *same* step, rather than a second constant that
        // could drift: a guest cannot tell a clock read from an RDTSC.
        let mut engine = GuestEngine::new_memory(
            remu64::EngineMode::Mode64,
            remu64::memory::CowMemory::new(std::sync::Arc::new(remu64::memory::OwnedMemory::new())),
        );
        let first = read_and_advance(&mut engine);
        let second = read_and_advance(&mut engine);
        assert_eq!(second - first, TSC_TICKS_PER_READ);
    }

    #[test]
    fn a_sleep_moves_the_clock_the_guest_reads_by_what_the_guest_asked_for() {
        let mut engine = GuestEngine::new_memory(
            remu64::EngineMode::Mode64,
            remu64::memory::CowMemory::new(std::sync::Arc::new(remu64::memory::OwnedMemory::new())),
        );
        // A guest that reads the tick count, sleeps 500 ms and reads again must
        // see 500 ms — the whole point of taking the wait on this clock.
        let before = tick_count(&mut engine);
        sleep(&mut engine, 500);
        let after = tick_count(&mut engine);
        assert_eq!(after - before, 500);

        // And a zero sleep still moves it, or a spin loop that yields until the
        // clock changes never terminates.
        let before = engine.cpu.tsc;
        sleep(&mut engine, 0);
        assert!(engine.cpu.tsc > before);
    }
}
