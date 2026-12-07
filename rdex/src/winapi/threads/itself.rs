//! Threads and waits as `ntdll` has them: a status is the answer, and the last error stays
//! as it was.

use remu64::Result;

use super::super::object::wait_one;
use super::super::world::{Row, injection, processes, world_of};
use super::super::{ApiCall, CURRENT_PROCESS_HANDLE, ShimAbi, clock, last_error_api};
use super::{begin, control, exit, suspend, switch};

const INVALID_CID: u64 = 0xc000_000b;
const INVALID_HANDLE: u64 = 0xc000_0008;
const ACCESS_DENIED: u64 = 0xc000_0022;
const NO_MEMORY: u64 = 0xc000_0017;
const NO_YIELD: u64 = 0x4000_0024;

/// The answer of `body`, and the last error it set, which is taken back.
pub(in crate::winapi) fn quietly(
    call: &mut ApiCall<'_>,
    body: impl FnOnce(&mut ApiCall<'_>) -> Result<u64>,
) -> Result<(u64, u32)> {
    let before = last_error_api::get(call)? as u32;
    let answer = body(call)?;
    let error = last_error_api::get(call)? as u32;
    call.set_last_error(before)?;
    Ok((answer, error))
}

/// Start a thread in `process`: its handle and its id.
fn start(
    call: &mut ApiCall<'_>,
    process: u64,
    entry: (u64, u64),
    suspended: bool,
) -> Result<(u64, u32)> {
    if let Some(n) = processes::process_of(call, process) {
        // `CREATE_SUSPENDED`.
        let handle = injection::start(call, n, entry, if suspended { 4 } else { 0 })?;
        let (id, _) = processes::facts(call, handle, true).expect("just made");
        return Ok((handle, id as u32));
    }
    if process != CURRENT_PROCESS_HANDLE {
        return Err(call.fail("another process is not modelled"));
    }
    begin(call, 0, entry, suspended)
}

/// `NTSTATUS NtCreateThreadEx(PHANDLE, ACCESS_MASK, PVOID, HANDLE process, PVOID, PVOID,
/// ULONG flags, SIZE_T, SIZE_T, SIZE_T, PVOID attributes)`.
fn create(call: &mut ApiCall<'_>) -> Result<u64> {
    let (to, process) = (call.arg(0)?, call.arg_handle(3)?);
    let (entry, flags) = ((call.arg(4)?, call.arg(5)?), call.arg_u32(6)?);
    if call.arg(10)? != 0 {
        return Err(call.fail("a thread's attributes are not modelled"));
    }
    // Suspended; and unseen by a debugger, of which there is none.
    if flags & !0b101 != 0 {
        return Err(call.fail(format_args!("the flags {flags:#x} are not modelled")));
    }
    let (handle, _) = start(call, process, entry, flags & 1 != 0)?;
    if handle == 0 {
        return Ok(NO_MEMORY);
    }
    call.write_pointer(to, handle)?;
    Ok(0)
}

/// `NTSTATUS RtlCreateUserThread(HANDLE process, PVOID, BOOLEAN suspended, ULONG, SIZE_T,
/// SIZE_T, PVOID, PVOID, PHANDLE, PCLIENT_ID)`.
fn create_user(call: &mut ApiCall<'_>) -> Result<u64> {
    let (process, suspended) = (call.arg_handle(0)?, call.arg_u32(2)? & 0xff != 0);
    let (entry, to, id_at) = ((call.arg(6)?, call.arg(7)?), call.arg(8)?, call.arg(9)?);
    let (handle, id) = start(call, process, entry, suspended)?;
    if handle == 0 {
        return Ok(NO_MEMORY);
    }
    if to != 0 {
        call.write_pointer(to, handle)?;
    }
    if id_at != 0 {
        let width = call.teb_layout().pointer_bytes();
        let owner = match processes::facts(call, process, false) {
            Some((id, _)) => id,
            None => super::super::environment::get_current_process_id(call)?,
        };
        call.write_pointer(id_at, owner)?;
        call.write_pointer(id_at + width, id.into())?;
    }
    Ok(0)
}

/// `NTSTATUS NtSuspendThread(HANDLE, PULONG)` and `NtResumeThread`.
fn count(call: &mut ApiCall<'_>, more: bool) -> Result<u64> {
    let to = call.arg(1)?;
    let (before, _) = quietly(call, |call| suspend(call, more))?;
    if before == u64::from(u32::MAX) {
        return Ok(INVALID_HANDLE);
    }
    if to != 0 {
        call.write_u32(to, before as u32)?;
    }
    Ok(0)
}

/// `NTSTATUS NtGetContextThread(HANDLE, PCONTEXT)` and `NtSetContextThread`.
fn registers(call: &mut ApiCall<'_>, body: fn(&mut ApiCall<'_>) -> Result<u64>) -> Result<u64> {
    let (good, _) = quietly(call, body)?;
    Ok(if good == 0 { INVALID_HANDLE } else { 0 })
}

/// A native wait's `PLARGE_INTEGER` in milliseconds: none is `INFINITE`, a negative one is
/// a time from now in 100 ns.
pub(in crate::winapi) fn timeout(call: &mut ApiCall<'_>, at: u64) -> Result<u32> {
    if at == 0 {
        return Ok(u32::MAX);
    }
    let time = u64::from(call.read_u32(at)?) | u64::from(call.read_u32(at + 4)?) << 32;
    if time as i64 > 0 {
        return Err(call.fail("a wait until a time of the day is not modelled"));
    }
    let time = (time as i64).unsigned_abs();
    let time = time.div_ceil(clock::TICKS_PER_MILLISECOND);
    Ok(time.min(u64::from(u32::MAX) - 1) as u32)
}

/// `NTSTATUS NtWaitForSingleObject(HANDLE, BOOLEAN, PLARGE_INTEGER)`: how long, negative,
/// in 100 ns.
fn wait(call: &mut ApiCall<'_>) -> Result<u64> {
    let (handle, at) = (call.arg_handle(0)?, call.arg(2)?);
    let timeout = timeout(call, at)?;
    let (answer, _) = quietly(call, |call| wait_one(call, handle, timeout))?;
    Ok(match answer {
        0xffff_ffff => INVALID_HANDLE,
        answer => answer,
    })
}

/// `NTSTATUS NtOpenProcess(PHANDLE, ACCESS_MASK, PVOID, PCLIENT_ID)`.
fn open(call: &mut ApiCall<'_>) -> Result<u64> {
    let (to, id) = (call.arg(0)?, call.arg(3)?);
    let id = call.read_pointer(id)? as u32;
    let (handle, error) = quietly(call, |call| processes::open(call, id))?;
    match (handle, error) {
        (0, 5) => Ok(ACCESS_DENIED),
        (0, _) => Ok(INVALID_CID),
        _ => {
            call.write_pointer(to, handle)?;
            Ok(0)
        }
    }
}

/// `NTSTATUS NtYieldExecution(void)`.
fn give_way(call: &mut ApiCall<'_>) -> Result<u64> {
    world_of(call);
    Ok(if switch(call)? == 0 { NO_YIELD } else { 0 })
}

pub(in crate::winapi) const ROWS: &[Row] = &[
    ("NtCreateThreadEx", ShimAbi::stdcall(11), create),
    ("RtlCreateUserThread", ShimAbi::stdcall(10), create_user),
    ("NtSuspendThread", ShimAbi::stdcall(2), |call| {
        count(call, true)
    }),
    ("NtResumeThread", ShimAbi::stdcall(2), |call| {
        count(call, false)
    }),
    ("NtGetContextThread", ShimAbi::stdcall(2), |call| {
        registers(call, control::get)
    }),
    ("NtSetContextThread", ShimAbi::stdcall(2), |call| {
        registers(call, control::set)
    }),
    ("NtOpenProcess", ShimAbi::stdcall(4), open),
    ("NtYieldExecution", ShimAbi::stdcall(0), give_way),
    ("RtlExitUserThread", ShimAbi::stdcall(1), |call| {
        exit(call, 0)
    }),
];

/// What needs no simulated world.
pub(in crate::winapi) const HANDLERS: &[Row] =
    &[("NtWaitForSingleObject", ShimAbi::stdcall(3), wait)];
