//! Functions that need no simulated world: arithmetic, comparison, and what a program
//! with one thread knows of itself.

use remu64::Result;

use super::text::letters::upper;
use super::world::{Row, processes};
use super::{ApiCall, CURRENT_PROCESS_HANDLE, CURRENT_THREAD_HANDLE, ShimAbi};
use super::{clock, environment, probe_work, units};

const ERROR_INVALID_PARAMETER: u32 = 87;
const STILL_ACTIVE: u32 = 259;

/// `int MulDiv(int, int, int)`: rounded, half away from zero; -1 when it does not fit.
fn mul_div(call: &mut ApiCall<'_>) -> Result<u64> {
    let mut arg = |n| Ok::<_, remu64::EmulatorError>(i64::from(call.arg_u32(n)? as i32));
    let (product, by) = (arg(0)? * arg(1)?, arg(2)?);
    if by == 0 {
        return Ok(u64::from(u32::MAX));
    }
    let rounded = (product.abs() + by.abs() / 2) / by.abs();
    let signed = rounded * product.signum() * by.signum();
    let fits = rounded <= i64::from(i32::MAX);
    Ok(u64::from(if fits { signed as u32 } else { u32::MAX }))
}

/// One unit of a text with a length, or with an end when that is -1.
pub(super) fn unit(call: &mut ApiCall<'_>, text: u64, length: u32, at: u32) -> Result<Option<u16>> {
    if at >= length {
        return Ok(None);
    }
    let unit = probe_work::read_u16(call.engine_ref(), text.wrapping_add(2 * u64::from(at)))?;
    Ok(Some(unit).filter(|unit| length != u32::MAX || *unit != 0))
}

/// `int CompareStringOrdinal(LPCWCH, int, LPCWCH, int, BOOL ignore_case)`.
fn compare_ordinal(call: &mut ApiCall<'_>) -> Result<u64> {
    let (a, a_length) = (call.arg(0)?, call.arg_u32(1)?);
    let (b, b_length) = (call.arg(2)?, call.arg_u32(3)?);
    let ignores_case = call.arg_u32(4)? != 0;
    let bad = |length: u32| (length as i32) < -1;
    if a == 0 || b == 0 || bad(a_length) || bad(b_length) {
        call.set_last_error(ERROR_INVALID_PARAMETER)?;
        return Ok(0);
    }
    for at in 0.. {
        let pair = (unit(call, a, a_length, at)?, unit(call, b, b_length, at)?);
        let letter = |unit: Option<u16>| if ignores_case { unit.map(upper) } else { unit };
        let order = letter(pair.0).cmp(&letter(pair.1));
        if order.is_ne() || pair.0.is_none() {
            return Ok((order as i64 + 2) as u64);
        }
    }
    unreachable!("one of them ended")
}

/// `int FindStringOrdinal(DWORD flags, LPCWSTR, int, LPCWSTR wanted, int, BOOL ignore_case)`.
fn find_ordinal(call: &mut ApiCall<'_>) -> Result<u64> {
    const FROM_START: u32 = 0x40_0000;
    if call.arg_u32(0)? != FROM_START {
        return Err(call.fail("only a search from the start is modelled"));
    }
    let (all_at, all_length) = (call.arg(1)?, call.arg_u32(2)?);
    let (own_at, own_length) = (call.arg(3)?, call.arg_u32(4)?);
    let ignores_case = call.arg_u32(5)? != 0;
    let mut read = |text, length| {
        let mut all = Vec::new();
        while let Some(unit) = unit(call, text, length, all.len() as u32)? {
            all.push(if ignores_case { upper(unit) } else { unit });
        }
        Ok::<_, remu64::EmulatorError>(all)
    };
    let (all, own) = (read(all_at, all_length)?, read(own_at, own_length)?);
    let found = units::find(&all, &own)?;
    Ok(found.map_or(u64::from(u32::MAX), |at| at as u64))
}

/// `DWORD GetCurrentProcessorNumber(void)`: there is one.
fn processor(_: &mut ApiCall<'_>) -> Result<u64> {
    Ok(0)
}

/// `MMRESULT timeBeginPeriod(UINT)`, and `timeEndPeriod`: it is always that exact.
fn exactness(_: &mut ApiCall<'_>) -> Result<u64> {
    Ok(0)
}

/// `BOOL SetDllDirectory(LPCTSTR)`, and others that change where libraries are looked for.
fn library_folders(_: &mut ApiCall<'_>) -> Result<u64> {
    Ok(1)
}

/// Whether argument 0 is the program, or its thread; anything else ends the run.
fn own(call: &mut ApiCall<'_>, thread: bool) -> Result<()> {
    let handle = call.arg_handle(0)?;
    let (own, what) = match thread {
        true => (CURRENT_THREAD_HANDLE, "thread"),
        false => (CURRENT_PROCESS_HANDLE, "process"),
    };
    if handle == own {
        return Ok(());
    }
    Err(call.fail(format!("{handle:#x} is not the current {what}")))
}

fn exit_code(call: &mut ApiCall<'_>, thread: bool) -> Result<u64> {
    let handle = call.arg_handle(0)?;
    let known = call.thread_facts(handle).filter(|_| thread);
    let code = match known.or_else(|| processes::facts(call, handle, thread)) {
        Some((_, code)) => code,
        None => {
            own(call, thread)?;
            STILL_ACTIVE
        }
    };
    let to = call.arg(1)?;
    probe_work::write(call.engine(), to, &code.to_le_bytes())?;
    Ok(1)
}

/// `BOOL GetExitCodeProcess(HANDLE, LPDWORD)`.
fn process_exit_code(call: &mut ApiCall<'_>) -> Result<u64> {
    exit_code(call, false)
}

/// `BOOL GetExitCodeThread(HANDLE, LPDWORD)`.
fn thread_exit_code(call: &mut ApiCall<'_>) -> Result<u64> {
    exit_code(call, true)
}

/// `DWORD GetProcessId(HANDLE)`.
fn process_id(call: &mut ApiCall<'_>) -> Result<u64> {
    let handle = call.arg_handle(0)?;
    if let Some((id, _)) = processes::facts(call, handle, false) {
        return Ok(id);
    }
    own(call, false)?;
    environment::get_current_process_id(call)
}

/// `DWORD GetThreadId(HANDLE)`.
fn thread_id(call: &mut ApiCall<'_>) -> Result<u64> {
    let handle = call.arg_handle(0)?;
    let known = call.thread_facts(handle);
    if let Some((id, _)) = known.or_else(|| processes::facts(call, handle, true)) {
        return Ok(id);
    }
    own(call, true)?;
    environment::get_current_thread_id(call)
}

/// `BOOL FlushInstructionCache(HANDLE, LPCVOID, SIZE_T)`: code is never stale here.
fn flush_instructions(call: &mut ApiCall<'_>) -> Result<u64> {
    own(call, false)?;
    Ok(1)
}

/// `UINT SetHandleCount(UINT)`.
fn handle_count(call: &mut ApiCall<'_>) -> Result<u64> {
    Ok(call.arg_u32(0)?.into())
}

pub(super) const HANDLERS: &[Row] = &[
    ("MulDiv", ShimAbi::stdcall(3), mul_div),
    ("timeGetTime", ShimAbi::stdcall(0), clock::get_tick_count),
    ("timeBeginPeriod", ShimAbi::stdcall(1), exactness),
    ("timeEndPeriod", ShimAbi::stdcall(1), exactness),
    ("FindStringOrdinal", ShimAbi::stdcall(6), find_ordinal),
    ("GetCurrentProcessorNumber", ShimAbi::stdcall(0), processor),
    ("SetDllDirectoryA", ShimAbi::stdcall(1), library_folders),
    ("SetDllDirectoryW", ShimAbi::stdcall(1), library_folders),
    (
        "SetDefaultDllDirectories",
        ShimAbi::stdcall(1),
        library_folders,
    ),
    ("CompareStringOrdinal", ShimAbi::stdcall(5), compare_ordinal),
    ("GetExitCodeProcess", ShimAbi::stdcall(2), process_exit_code),
    ("GetExitCodeThread", ShimAbi::stdcall(2), thread_exit_code),
    ("GetProcessId", ShimAbi::stdcall(1), process_id),
    ("GetThreadId", ShimAbi::stdcall(1), thread_id),
    (
        "FlushInstructionCache",
        ShimAbi::stdcall(3),
        flush_instructions,
    ),
    ("SetHandleCount", ShimAbi::stdcall(1), handle_count),
    (
        "GetSystemTimePreciseAsFileTime",
        ShimAbi::stdcall(1),
        clock::get_system_time_as_file_time,
    ),
];
