//! Condition variables, waits on an address, and what is done once.
//!
//! When there is one thread, nothing ends such a wait: it takes its whole time, and
//! one without end stops the run.

use remu64::Result;

use super::exceptions::{CallOutcome, GuestHooks, Invoked, Reentrant, reentrant_placeholder};
use super::object::{deadline, unsatisfied_wait};
use super::sync::Lock;
use super::threads::For;
use super::world::Row;
use super::{ApiCall, GuestEngine, ShimAbi, WindowsEnvironment, probe_work, teb};

const ERROR_GEN_FAILURE: u32 = 31;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_TIMEOUT: u32 = 1460;

/// What the low two bits of an `INIT_ONCE` say; the others are its context.
const STATE: u64 = 3;
const BEGUN: u64 = 1;
const DONE: u64 = 2;
const BEGUN_ASYNC: u64 = 3;

const CHECK_ONLY: u32 = 1;
const ASYNC: u32 = 2;
const INIT_FAILED: u32 = 4;

/// The lock a condition variable is used with is shared.
const SHARED: u32 = 1;

fn refuse(call: &mut ApiCall<'_>, error: u32) -> Result<u64> {
    call.set_last_error(error)?;
    Ok(0)
}

fn wait(call: &mut ApiCall<'_>, timeout: u32, what: &str) -> Result<u64> {
    unsatisfied_wait(call, timeout, what)?;
    refuse(call, ERROR_TIMEOUT)
}

/// `void InitializeConditionVariable(PCONDITION_VARIABLE)`, and `InitOnceInitialize`.
fn initialize(call: &mut ApiCall<'_>) -> Result<u64> {
    let at = call.arg(0)?;
    call.write_pointer(at, 0)?;
    Ok(0)
}

fn wake(call: &mut ApiCall<'_>, every: bool) -> Result<u64> {
    let at = call.arg(0)?;
    call.wake(at, every);
    Ok(0)
}

/// `BOOL SleepConditionVariableSRW(PCONDITION_VARIABLE, PSRWLOCK, DWORD, ULONG)`, and
/// `SleepConditionVariableCS` with a section. The lock is the caller's again after it.
fn sleep_on_condition(call: &mut ApiCall<'_>, section: bool) -> Result<u64> {
    let (condition, at, timeout) = (call.arg(0)?, call.arg(1)?, call.arg_u32(2)?);
    let lock = match section {
        true => Lock::Section(at),
        false if call.arg_u32(3)? & SHARED != 0 => Lock::Shared(at),
        false => Lock::Exclusive(at),
    };
    if let Some(woken) = call.woken() {
        if !lock.take(call)? {
            return lock.wait(call, Some(woken));
        }
        return match woken {
            Some(_) => Ok(1),
            None => refuse(call, ERROR_TIMEOUT),
        };
    }
    if timeout != 0 && call.has_company() {
        lock.release(call)?;
        let until = deadline(call, timeout);
        return call.wait(For::Wake(condition), until, None);
    }
    let what = format!("the condition variable {condition:#x}");
    wait(call, timeout, &what)
}

/// `BOOL WaitOnAddress(volatile VOID *, PVOID compared, SIZE_T, DWORD)`.
fn wait_on_address(call: &mut ApiCall<'_>) -> Result<u64> {
    let (at, compared, size) = (call.arg(0)?, call.arg(1)?, call.arg(2)?);
    let timeout = call.arg_u32(3)?;
    if !matches!(size, 1 | 2 | 4 | 8) {
        return refuse(call, ERROR_INVALID_PARAMETER);
    }
    let (mut own, mut other) = ([0; 8], [0; 8]);
    probe_work::read(call.engine(), at, &mut own[..size as usize])?;
    probe_work::read(call.engine(), compared, &mut other[..size as usize])?;
    match call.woken() {
        Some(Some(_)) => return Ok(1),
        Some(None) => return refuse(call, ERROR_TIMEOUT),
        None if own != other => return Ok(1),
        None => {}
    }
    if timeout != 0 && call.has_company() {
        let until = deadline(call, timeout);
        return call.wait(For::Wake(at), until, None);
    }
    wait(call, timeout, &format!("the address {at:#x}"))
}

/// What `RtlRunOnceBeginInitialize` and `RtlRunOnceComplete` answer; `kernel32` turns
/// [`UNSUCCESSFUL`] into `ERROR_GEN_FAILURE` and the two parameter statuses into
/// `ERROR_INVALID_PARAMETER` (Windows 11 26300, x64 and x86, `emulate-call/probes/once.c`).
const SUCCESS: u32 = 0;
const PENDING: u32 = 0x103;
const UNSUCCESSFUL: u32 = 0xC000_0001;
const INVALID_PARAMETER_2: u32 = 0xC000_00F0;
const INVALID_PARAMETER_3: u32 = 0xC000_00F1;

/// A status, or the answer of a wait the call has become.
enum Once {
    Status(u32),
    Waits(u64),
}

/// Begin an initialisation: `PENDING` when this caller is to do it, `SUCCESS` with the
/// context when it was done.
fn begin_once(call: &mut ApiCall<'_>, once: u64, flags: u32, context: u64) -> Result<Once> {
    if flags >= CHECK_ONLY | ASYNC {
        return Ok(Once::Status(INVALID_PARAMETER_2));
    }
    let word = call.read_pointer(once)?;
    let next = if flags == ASYNC { BEGUN_ASYNC } else { BEGUN };
    if word & STATE == DONE {
        if context != 0 {
            call.write_pointer(context, word & !STATE)?;
        }
        return Ok(Once::Status(SUCCESS));
    }
    if flags == CHECK_ONLY {
        return Ok(Once::Status(UNSUCCESSFUL));
    }
    if word & STATE == BEGUN && next == BEGUN {
        if call.has_company() {
            return Ok(Once::Waits(call.wait(
                For::Change(once, word),
                u64::MAX,
                None,
            )?));
        }
        return Err(call.fail(format!(
            "the initialisation at {once:#x} has begun and nothing can complete it meanwhile"
        )));
    }
    if word & STATE != 0 && word & STATE != next {
        return Ok(Once::Status(INVALID_PARAMETER_2));
    }
    call.write_pointer(once, next)?;
    Ok(Once::Status(PENDING))
}

/// Complete an initialisation that was begun, or let it be begun again.
fn complete_once(call: &mut ApiCall<'_>, once: u64, flags: u32, context: u64) -> Result<u32> {
    let failed = flags == INIT_FAILED;
    if !matches!(flags, 0 | ASYNC | INIT_FAILED) {
        return Ok(INVALID_PARAMETER_2);
    }
    if context & STATE != 0 || failed && context != 0 {
        return Ok(INVALID_PARAMETER_3);
    }
    let begun = match call.read_pointer(once)? & STATE {
        BEGUN => 0,
        BEGUN_ASYNC => ASYNC,
        _ => return Ok(UNSUCCESSFUL),
    };
    if flags & ASYNC != begun {
        return Ok(INVALID_PARAMETER_2);
    }
    call.write_pointer(once, if failed { 0 } else { context | DONE })?;
    Ok(SUCCESS)
}

/// A status as `kernel32` tells it.
fn told(call: &mut ApiCall<'_>, status: u32) -> Result<u64> {
    match status {
        SUCCESS => Ok(1),
        UNSUCCESSFUL => refuse(call, ERROR_GEN_FAILURE),
        _ => refuse(call, ERROR_INVALID_PARAMETER),
    }
}

/// `BOOL InitOnceBeginInitialize(LPINIT_ONCE, DWORD flags, PBOOL pending, LPVOID *context)`.
fn begin(call: &mut ApiCall<'_>) -> Result<u64> {
    let (once, flags) = (call.arg(0)?, call.arg_u32(1)?);
    let (pending, context) = (call.arg(2)?, call.arg(3)?);
    let status = match begin_once(call, once, flags, context)? {
        Once::Waits(answer) => return Ok(answer),
        Once::Status(PENDING) => {
            probe_work::write(call.engine(), pending, &1u32.to_le_bytes())?;
            return Ok(1);
        }
        Once::Status(status) => status,
    };
    if status == SUCCESS {
        probe_work::write(call.engine(), pending, &0u32.to_le_bytes())?;
    }
    told(call, status)
}

/// `NTSTATUS RtlRunOnceBeginInitialize(PRTL_RUN_ONCE, ULONG flags, PVOID *context)`.
fn run_once_begin(call: &mut ApiCall<'_>) -> Result<u64> {
    let (once, flags, context) = (call.arg(0)?, call.arg_u32(1)?, call.arg(2)?);
    Ok(match begin_once(call, once, flags, context)? {
        Once::Waits(answer) => answer,
        Once::Status(status) => status.into(),
    })
}

/// `BOOL InitOnceComplete(LPINIT_ONCE, DWORD flags, LPVOID context)`.
fn complete(call: &mut ApiCall<'_>) -> Result<u64> {
    let (once, flags, context) = (call.arg(0)?, call.arg_u32(1)?, call.arg(2)?);
    let status = complete_once(call, once, flags, context)?;
    told(call, status)
}

/// `NTSTATUS RtlRunOnceComplete(PRTL_RUN_ONCE, ULONG flags, PVOID context)`.
fn run_once_complete(call: &mut ApiCall<'_>) -> Result<u64> {
    let (once, flags, context) = (call.arg(0)?, call.arg_u32(1)?, call.arg(2)?);
    Ok(complete_once(call, once, flags, context)?.into())
}

impl WindowsEnvironment {
    /// `BOOL InitOnceExecuteOnce(PINIT_ONCE, PINIT_ONCE_FN, PVOID, LPVOID *context)`, or with
    /// `status` `NTSTATUS RtlRunOnceExecuteOnce`, the same with `STATUS_UNSUCCESSFUL` for
    /// `FALSE` and `STATUS_SUCCESS` for `TRUE`.
    pub(super) fn execute_once(
        &mut self,
        engine: &mut GuestEngine,
        rest: &mut GuestHooks<'_>,
        call: &Reentrant,
        status: bool,
    ) -> Result<Invoked> {
        let answer = |done: bool| match (status, done) {
            (false, done) => u64::from(done),
            (true, true) => u64::from(SUCCESS),
            (true, false) => u64::from(UNSUCCESSFUL),
        };
        let layout = self.state().teb_layout;
        let (once, function) = (call.arg(engine, 0)?, call.arg(engine, 1)?);
        let (parameter, context) = (call.arg(engine, 2)?, call.arg(engine, 3)?);
        let word = teb::read_pointer(engine, &layout, once)?;
        if word & STATE == DONE {
            if context != 0 {
                teb::write_pointer(engine, &layout, context, word & !STATE)?;
            }
            return Ok(Invoked::Returned(answer(true)));
        }
        if word != 0 {
            return Err(call.fail(format!("the initialisation at {once:#x} has begun already")));
        }
        teb::write_pointer(engine, &layout, once, BEGUN)?;
        let what = format!("the function {function:#x} to call once");
        let args = [once, parameter, context];
        match self.call_guest(engine, rest, function, &args, &what, None)? {
            CallOutcome::Returned(value) if value as u32 == 0 => {
                teb::write_pointer(engine, &layout, once, 0)?;
                Ok(Invoked::Returned(answer(false)))
            }
            CallOutcome::Returned(_) => {
                let found = match context {
                    0 => 0,
                    at => teb::read_pointer(engine, &layout, at)?,
                };
                teb::write_pointer(engine, &layout, once, found & !STATE | DONE)?;
                Ok(Invoked::Returned(answer(true)))
            }
            CallOutcome::Landed(landing) => self.hand_up(engine, *landing),
        }
    }
}

pub(super) const HANDLERS: &[Row] = &[
    (
        "InitializeConditionVariable",
        ShimAbi::stdcall(1),
        initialize,
    ),
    ("WakeConditionVariable", ShimAbi::stdcall(1), |call| {
        wake(call, false)
    }),
    ("WakeAllConditionVariable", ShimAbi::stdcall(1), |call| {
        wake(call, true)
    }),
    ("SleepConditionVariableSRW", ShimAbi::stdcall(4), |call| {
        sleep_on_condition(call, false)
    }),
    ("SleepConditionVariableCS", ShimAbi::stdcall(3), |call| {
        sleep_on_condition(call, true)
    }),
    ("WaitOnAddress", ShimAbi::stdcall(4), wait_on_address),
    ("WakeByAddressSingle", ShimAbi::stdcall(1), |call| {
        wake(call, false)
    }),
    ("WakeByAddressAll", ShimAbi::stdcall(1), |call| {
        wake(call, true)
    }),
    ("InitOnceInitialize", ShimAbi::stdcall(1), initialize),
    ("InitOnceBeginInitialize", ShimAbi::stdcall(4), begin),
    ("InitOnceComplete", ShimAbi::stdcall(3), complete),
    (
        "InitOnceExecuteOnce",
        ShimAbi::stdcall(4),
        reentrant_placeholder,
    ),
    ("RtlRunOnceInitialize", ShimAbi::stdcall(1), initialize),
    (
        "RtlRunOnceBeginInitialize",
        ShimAbi::stdcall(3),
        run_once_begin,
    ),
    ("RtlRunOnceComplete", ShimAbi::stdcall(3), run_once_complete),
    (
        "RtlRunOnceExecuteOnce",
        ShimAbi::stdcall(4),
        reentrant_placeholder,
    ),
];
