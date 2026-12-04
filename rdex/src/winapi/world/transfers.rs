//! Transfers at a place of a file (`OVERLAPPED`). Each is done when it was
//! asked for, so nothing is ever waited for or cancelled.

use remu64::Result;

use super::{ApiCall, ERROR_INVALID_HANDLE, Row, ShimAbi, Target, disk, moved, put, take, target};
use crate::winapi::ntstatus::to_dos_error;

const NOT_FOUND: u32 = 1168;
const END_OF_FILE: u32 = 0xC000_0011;

/// The 64-bit number at `at`.
pub(super) fn wide(call: &mut ApiCall<'_>, at: u64) -> Result<u64> {
    Ok(u64::from(call.read_u32(at)?) | u64::from(call.read_u32(at + 4)?) << 32)
}

/// Go to the place of a transfer, and take the event it tells back.
pub(super) fn begin(call: &mut ApiCall<'_>, place: Option<u64>, event: u64) -> Result<()> {
    let Some(place) = place else {
        return Ok(());
    };
    match target(call)? {
        Some(Target::Disk(object)) => disk::go_to(call, object, place),
        Some(_) => return Err(call.fail("an overlapped transfer of a pipe is not modelled")),
        None => return Ok(()),
    }
    tell(call, event, false);
    Ok(())
}

pub(super) fn tell(call: &mut ApiCall<'_>, event: u64, done: bool) {
    // The lowest bit only keeps the transfer from a completion port.
    call.state_mut().objects.set_event(event & !1, done);
}

/// `ReadFile` or `WriteFile` with an `OVERLAPPED` at `block`.
pub(super) fn transfer(call: &mut ApiCall<'_>, write: bool, block: u64) -> Result<u64> {
    let (buffer, size, count) = (call.arg(1)?, call.arg_u32(2)?, call.arg(3)?);
    let width = call.teb_layout().pointer_bytes();
    let at = block + 2 * width;
    let place = wide(call, at)?;
    let event = call.read_pointer(at + 8)?;
    begin(call, Some(place), event)?;
    let result = if write {
        put(call, buffer, size)?
    } else {
        take(call, buffer, size)?
    };
    let Some(result) = result else {
        return Ok(0);
    };
    let (status, result) = match result {
        Ok(0) if !write && size != 0 => (END_OF_FILE, Err(to_dos_error(END_OF_FILE))),
        Ok(done) => (0, Ok(done)),
        Err(code) => (disk::status_of(code), Err(code)),
    };
    call.write_pointer(block, status.into())?;
    call.write_pointer(block + width, result.unwrap_or(0))?;
    tell(call, event, true);
    moved(call, count, result)
}

/// `BOOL GetOverlappedResult(HANDLE, LPOVERLAPPED, LPDWORD, BOOL wait)`, and
/// `GetOverlappedResultEx`.
fn result(call: &mut ApiCall<'_>) -> Result<u64> {
    let (block, count) = (call.arg(1)?, call.arg(2)?);
    if target(call)?.is_none() {
        return Ok(0);
    }
    let width = call.teb_layout().pointer_bytes();
    let done = call.read_pointer(block + width)?;
    let status = call.read_pointer(block)? as u32;
    let result = if status == 0 {
        Ok(done)
    } else {
        Err(to_dos_error(status))
    };
    moved(call, count, result)
}

/// `BOOL CancelIoEx(HANDLE, LPOVERLAPPED)`: nothing is under way.
fn cancel(call: &mut ApiCall<'_>) -> Result<u64> {
    if target(call)?.is_some() {
        call.set_last_error(NOT_FOUND)?;
    }
    Ok(0)
}

/// `BOOL CancelSynchronousIo(HANDLE thread)`.
fn cancel_of_thread(call: &mut ApiCall<'_>) -> Result<u64> {
    let handle = call.arg_handle(0)?;
    super::world_of(call);
    let thread = call.state().objects.status(handle) != super::HandleStatus::Closed;
    call.set_last_error(if thread {
        NOT_FOUND
    } else {
        ERROR_INVALID_HANDLE
    })?;
    Ok(0)
}

pub(super) const ROWS: &[Row] = &[
    ("GetOverlappedResult", ShimAbi::stdcall(4), result),
    ("GetOverlappedResultEx", ShimAbi::stdcall(5), result),
    ("CancelIoEx", ShimAbi::stdcall(2), cancel),
    ("CancelIo", ShimAbi::stdcall(1), |call| {
        Ok(u64::from(target(call)?.is_some()))
    }),
    ("CancelSynchronousIo", ShimAbi::stdcall(1), cancel_of_thread),
];
