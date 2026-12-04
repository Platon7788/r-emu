//! `ntdll`'s own versions of usual functions. Code that goes round the usual ones calls
//! these.

use remu64::Result;

use super::world::Row;
use super::{ApiCall, ShimAbi, clock, counted, crt, exceptions, loader, probe_work};

const INVALID_PARAMETER: u64 = 0xc000_000d;
const DLL_NOT_FOUND: u64 = 0xc000_0135;
const ENTRYPOINT_NOT_FOUND: u64 = 0xc000_0139;

/// The module named by argument 2, for argument 3.
fn module(call: &mut ApiCall<'_>, loads: bool) -> Result<u64> {
    let (name, to) = (call.arg(2)?, call.arg(3)?);
    let name = counted::text(call, name, true)?;
    let base = match loads {
        true => loader::load(call, &name)?,
        false => loader::resolve_optional(call, &name)?.unwrap_or(0),
    };
    if base == 0 {
        return Ok(DLL_NOT_FOUND);
    }
    call.write_pointer(to, base)?;
    Ok(0)
}

/// `NTSTATUS LdrLoadDll(PCWSTR path, PULONG flags, PUNICODE_STRING name, PVOID *)`.
fn load(call: &mut ApiCall<'_>) -> Result<u64> {
    module(call, true)
}

/// `NTSTATUS LdrGetDllHandle(PCWSTR path, PULONG flags, PUNICODE_STRING name, PVOID *)`.
fn handle(call: &mut ApiCall<'_>) -> Result<u64> {
    module(call, false)
}

/// `NTSTATUS LdrGetProcedureAddress(PVOID, PANSI_STRING name, ULONG ordinal, PVOID *)`.
fn address(call: &mut ApiCall<'_>) -> Result<u64> {
    let (module, name, to) = (call.arg(0)?, call.arg(1)?, call.arg(3)?);
    let name = match name {
        0 => format!("#{}", call.arg_u32(2)?),
        _ => counted::text(call, name, false)?,
    };
    match loader::function(call, module, &name)? {
        0 => Ok(ENTRYPOINT_NOT_FOUND),
        found => {
            call.write_pointer(to, found)?;
            Ok(0)
        }
    }
}

/// `NTSTATUS NtDelayExecution(BOOLEAN alertable, PLARGE_INTEGER)`: how long, negative, in
/// 100 ns.
fn delay(call: &mut ApiCall<'_>) -> Result<u64> {
    let at = call.arg(1)?;
    let wait = u64::from(call.read_u32(at)?) | u64::from(call.read_u32(at + 4)?) << 32;
    let wait = wait as i64;
    if wait > 0 {
        return Err(call.fail("a wait until a time of the day is not modelled"));
    }
    let ticks = wait.unsigned_abs();
    if !call.pause(ticks)? {
        let milliseconds = ticks.div_ceil(clock::TICKS_PER_MILLISECOND);
        clock::sleep(call.engine(), milliseconds.try_into().unwrap_or(u32::MAX));
    }
    Ok(0)
}

/// `NTSTATUS NtQueryPerformanceCounter(PLARGE_INTEGER, PLARGE_INTEGER frequency)`.
fn counter(call: &mut ApiCall<'_>) -> Result<u64> {
    let frequency = call.arg(1)?;
    clock::query_performance_counter(call)?;
    if frequency != 0 {
        clock::write_large_integer(call.engine(), frequency, clock::TICKS_PER_SECOND)?;
    }
    Ok(0)
}

/// `NTSTATUS NtQuerySystemTime(PLARGE_INTEGER)`.
fn time(call: &mut ApiCall<'_>) -> Result<u64> {
    if call.arg(0)? == 0 {
        return Ok(INVALID_PARAMETER);
    }
    clock::get_system_time_as_file_time(call)?;
    Ok(0)
}

fn fill(call: &mut ApiCall<'_>, byte: u8) -> Result<u64> {
    let (to, size) = (call.arg(0)?, call.arg(1)?);
    let bytes = [byte; 0x1000];
    let mut done = 0;
    while done < size {
        let part = (size - done).min(bytes.len() as u64);
        let part = &bytes[..part as usize];
        probe_work::write(call.engine(), to.wrapping_add(done), part)?;
        done += part.len() as u64;
    }
    Ok(0)
}

/// `SIZE_T RtlCompareMemory(const void *, const void *, SIZE_T)`: how many bytes are the
/// same before the first that is not.
fn compare(call: &mut ApiCall<'_>) -> Result<u64> {
    let (a, b, size) = (call.arg(0)?, call.arg(1)?, call.arg(2)?);
    for at in 0..size {
        let own = probe_work::read_u8(call.engine_ref(), a.wrapping_add(at))?;
        if own != probe_work::read_u8(call.engine_ref(), b.wrapping_add(at))? {
            return Ok(at);
        }
    }
    Ok(size)
}

/// `ULONG RtlComputeCrc32(ULONG, const void *, int)`.
fn sum(call: &mut ApiCall<'_>) -> Result<u64> {
    let (start, at, size) = (call.arg_u32(0)?, call.arg(1)?, call.arg_u32(2)?);
    let mut sum = !start;
    for n in 0..u64::from(size) {
        sum ^= u32::from(probe_work::read_u8(call.engine_ref(), at.wrapping_add(n))?);
        for _ in 0..8 {
            sum = sum >> 1 ^ if sum & 1 != 0 { 0xedb8_8320 } else { 0 };
        }
    }
    Ok(u64::from(!sum))
}

pub(super) const HANDLERS: &[Row] = &[
    ("LdrLoadDll", ShimAbi::stdcall(4), load),
    ("LdrGetDllHandle", ShimAbi::stdcall(4), handle),
    ("LdrGetProcedureAddress", ShimAbi::stdcall(4), address),
    (
        "RtlAddVectoredExceptionHandler",
        ShimAbi::stdcall(2),
        exceptions::add_vectored_exception_handler,
    ),
    (
        "RtlRemoveVectoredExceptionHandler",
        ShimAbi::stdcall(1),
        exceptions::remove_vectored_exception_handler,
    ),
    ("NtDelayExecution", ShimAbi::stdcall(2), delay),
    ("NtQueryPerformanceCounter", ShimAbi::stdcall(2), counter),
    ("NtQuerySystemTime", ShimAbi::stdcall(1), time),
    ("RtlMoveMemory", ShimAbi::stdcall(3), crt::memmove),
    ("RtlFillMemory", ShimAbi::stdcall(3), |call| {
        let byte = call.arg_u32(2)? as u8;
        fill(call, byte)
    }),
    ("RtlZeroMemory", ShimAbi::stdcall(2), |call| fill(call, 0)),
    ("RtlCompareMemory", ShimAbi::stdcall(3), compare),
    ("RtlComputeCrc32", ShimAbi::stdcall(3), sum),
];
