//! Waitable timers. When nothing else can run, a wait for one moves the clock to it.

use remu64::Result;

use super::object::{CreateOutcome, finish_create, optional_wide_name};
use super::world::Row;
use super::{ApiCall, ShimAbi, probe_work};

const ERROR_INVALID_HANDLE: u32 = 6;
const MANUAL_RESET: u32 = 1;

fn create(call: &mut ApiCall<'_>, manual: bool, name: usize) -> Result<u64> {
    let name = call.arg(name)?;
    if optional_wide_name(call, name)?.is_some() {
        return Err(call.fail("a timer with a name is not modelled"));
    }
    let made = call.state_mut().objects.create_event(manual, false, None);
    if let CreateOutcome::Created(handle) = made {
        call.state_mut().objects.make_timer(handle);
    }
    finish_create(call, made)
}

/// `HANDLE CreateWaitableTimerExW(LPSECURITY_ATTRIBUTES, LPCWSTR, DWORD flags, DWORD)`.
fn create_ex(call: &mut ApiCall<'_>) -> Result<u64> {
    let manual = call.arg_u32(2)? & MANUAL_RESET != 0;
    create(call, manual, 1)
}

/// `HANDLE CreateWaitableTimerW(LPSECURITY_ATTRIBUTES, BOOL manual, LPCWSTR)`.
fn create_plain(call: &mut ApiCall<'_>) -> Result<u64> {
    let manual = call.arg_u32(1)? != 0;
    create(call, manual, 2)
}

fn change(call: &mut ApiCall<'_>, due: Option<u64>) -> Result<u64> {
    let handle = call.arg_handle(0)?;
    if call.state_mut().objects.set_timer(handle, due) {
        return Ok(1);
    }
    call.set_last_error(ERROR_INVALID_HANDLE)?;
    Ok(0)
}

/// `BOOL SetWaitableTimer(HANDLE, const LARGE_INTEGER *due, LONG period,
/// PTIMERAPCROUTINE, LPVOID, BOOL resume)`.
fn set(call: &mut ApiCall<'_>) -> Result<u64> {
    let (due, period, routine) = (call.arg(1)?, call.arg_u32(2)?, call.arg(3)?);
    if period != 0 || routine != 0 {
        return Err(call.fail("a timer that repeats or calls back is not modelled"));
    }
    let mut bytes = [0; 8];
    probe_work::read(call.engine(), due, &mut bytes)?;
    // Below zero it is from now on, and otherwise a date.
    let due = i64::from_le_bytes(bytes);
    let at = if due < 0 {
        call.engine().cpu.tsc.saturating_add(due.unsigned_abs())
    } else {
        (due as u64).saturating_sub(super::clock::EMULATED_EPOCH_FILETIME)
    };
    change(call, Some(at))
}

/// `BOOL CancelWaitableTimer(HANDLE)`.
fn cancel(call: &mut ApiCall<'_>) -> Result<u64> {
    change(call, None)
}

pub(super) const HANDLERS: &[Row] = &[
    ("CreateWaitableTimerExW", ShimAbi::stdcall(4), create_ex),
    ("CreateWaitableTimerW", ShimAbi::stdcall(3), create_plain),
    ("SetWaitableTimer", ShimAbi::stdcall(6), set),
    ("CancelWaitableTimer", ShimAbi::stdcall(1), cancel),
];
