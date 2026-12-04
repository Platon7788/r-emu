//! Functions that need no simulated world: arithmetic, comparison, and what a program
//! with one thread knows of itself.

use remu64::Result;

use super::text::letters::upper;
use super::world::Row;
use super::{ApiCall, CURRENT_PROCESS_HANDLE, CURRENT_THREAD_HANDLE, ShimAbi};
use super::{clock, environment, probe_work};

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
fn unit(call: &mut ApiCall<'_>, text: u64, length: u32, at: u32) -> Result<Option<u16>> {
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
    own(call, thread)?;
    let to = call.arg(1)?;
    probe_work::write(call.engine(), to, &STILL_ACTIVE.to_le_bytes())?;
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
    own(call, false)?;
    environment::get_current_process_id(call)
}

/// `DWORD GetThreadId(HANDLE)`.
fn thread_id(call: &mut ApiCall<'_>) -> Result<u64> {
    own(call, true)?;
    environment::get_current_thread_id(call)
}

/// `BOOL FlushInstructionCache(HANDLE, LPCVOID, SIZE_T)`: code is never stale here.
fn flush_instructions(call: &mut ApiCall<'_>) -> Result<u64> {
    own(call, false)?;
    Ok(1)
}

/// `void GetNativeSystemInfo(LPSYSTEM_INFO)`: a 32-bit program is on a 64-bit Windows.
fn native_system_info(call: &mut ApiCall<'_>) -> Result<u64> {
    environment::get_system_info(call)?;
    if call.teb_layout().pointer_bytes() == 4 {
        let at = call.arg(0)?;
        let native = [(0, 9), (12, 0xFFFE_FFFF), (24, 8664)];
        for (offset, value) in native {
            probe_work::write(call.engine(), at + offset, &u32::to_le_bytes(value))?;
        }
    }
    Ok(0)
}

/// `UINT SetHandleCount(UINT)`.
fn handle_count(call: &mut ApiCall<'_>) -> Result<u64> {
    Ok(call.arg_u32(0)?.into())
}

/// `SIZE_T GetLargePageMinimum(void)`.
fn large_page(_call: &mut ApiCall<'_>) -> Result<u64> {
    Ok(2 << 20)
}

pub(super) const HANDLERS: &[Row] = &[
    ("MulDiv", ShimAbi::stdcall(3), mul_div),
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
    (
        "GetNativeSystemInfo",
        ShimAbi::stdcall(1),
        native_system_info,
    ),
    ("SetHandleCount", ShimAbi::stdcall(1), handle_count),
    ("GetLargePageMinimum", ShimAbi::stdcall(0), large_page),
    (
        "GetSystemTimePreciseAsFileTime",
        ShimAbi::stdcall(1),
        clock::get_system_time_as_file_time,
    ),
];
