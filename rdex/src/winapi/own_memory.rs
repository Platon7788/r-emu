//! The memory of a process, read and written by its handle: the program's own.

use remu64::memory::MemoryTrait;
use remu64::{Permission, Result};

use super::world::Row;
use super::{ApiCall, CURRENT_PROCESS_HANDLE, ShimAbi, probe_work, virtual_memory};

const PARTIAL_COPY: u32 = 299;
const NO_ACCESS: u32 = 998;
const PAGE: u64 = remu64::DEFAULT_PAGE_SIZE;

fn check(call: &mut ApiCall<'_>) -> Result<()> {
    match call.arg_handle(0)? {
        CURRENT_PROCESS_HANDLE => Ok(()),
        _ => Err(call.fail("another process is not modelled")),
    }
}

/// Copy page by page as far as it goes, and say how much at argument 4.
fn copy(call: &mut ApiCall<'_>, from: u64, to: u64, own: u64, needs: Permission) -> Result<u64> {
    let (size, count_at) = (call.arg(3)?, call.arg(4)?);
    let reads = needs.contains(Permission::READ);
    let mut done = 0;
    let mut page = [0; PAGE as usize];
    while done < size {
        let at = own.wrapping_add(done);
        let held = call.engine_ref().memory.permissions(at);
        if !held.as_ref().is_ok_and(|held| held.intersects(needs)) {
            break;
        }
        let part = (PAGE - at % PAGE).min(size - done) as usize;
        probe_work::read(
            call.engine_ref(),
            from.wrapping_add(done),
            &mut page[..part],
        )?;
        // Memory that is only run is written as well.
        let locked = held
            .as_ref()
            .is_ok_and(|held| !reads && !held.contains(Permission::WRITE));
        let start = at - at % PAGE;
        if locked {
            let open = Permission::READ | Permission::WRITE;
            call.engine().memory.protect(start, PAGE as usize, open)?;
        }
        let written = probe_work::write(call.engine(), to.wrapping_add(done), &page[..part]);
        if locked {
            let held = held.expect("it is mapped");
            call.engine().memory.protect(start, PAGE as usize, held)?;
        }
        written?;
        done += part as u64;
    }
    if count_at != 0 {
        call.write_pointer(count_at, done)?;
    }
    if done == size {
        return Ok(1);
    }
    call.set_last_error(if reads { PARTIAL_COPY } else { NO_ACCESS })?;
    Ok(0)
}

/// `BOOL ReadProcessMemory(HANDLE, LPCVOID, LPVOID to, SIZE_T, SIZE_T *)`.
fn read(call: &mut ApiCall<'_>) -> Result<u64> {
    check(call)?;
    let (from, to) = (call.arg(1)?, call.arg(2)?);
    copy(call, from, to, from, Permission::READ)
}

/// `BOOL WriteProcessMemory(HANDLE, LPVOID to, LPCVOID from, SIZE_T, SIZE_T *)`. Code can be
/// written too.
fn write(call: &mut ApiCall<'_>) -> Result<u64> {
    check(call)?;
    let (to, from) = (call.arg(1)?, call.arg(2)?);
    copy(call, from, to, to, Permission::WRITE | Permission::EXEC)
}

/// `SIZE_T VirtualQueryEx(HANDLE, LPCVOID, PMEMORY_BASIC_INFORMATION, SIZE_T)`.
fn query(call: &mut ApiCall<'_>) -> Result<u64> {
    check(call)?;
    virtual_memory::query(call, 1)
}

pub(super) const HANDLERS: &[Row] = &[
    ("ReadProcessMemory", ShimAbi::stdcall(5), read),
    ("WriteProcessMemory", ShimAbi::stdcall(5), write),
    ("VirtualQueryEx", ShimAbi::stdcall(4), query),
];
