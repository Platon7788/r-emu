//! The memory of a process, read and written by its handle: the program's own.

use remu64::memory::MemoryTrait;
use remu64::{Permission, Result};

use super::memory::{page_permission, protect_from};
use super::world::{Row, injection, processes};
use super::{ApiCall, CURRENT_PROCESS_HANDLE, ShimAbi, last_error_api, probe_work, virtual_memory};

const PARTIAL_COPY: u32 = 299;
const INVALID_ADDRESS: u32 = 487;
const NO_ACCESS: u32 = 998;
const PAGE: u64 = remu64::DEFAULT_PAGE_SIZE;

fn check(call: &mut ApiCall<'_>) -> Result<()> {
    match call.arg_handle(0)? {
        CURRENT_PROCESS_HANDLE => Ok(()),
        _ => Err(call.fail("another process is not modelled")),
    }
}

/// The process at argument 0, if it is another one that the world has.
fn other(call: &mut ApiCall<'_>) -> Result<Option<usize>> {
    let handle = call.arg_handle(0)?;
    match processes::process_of(call, handle) {
        None => check(call).map(|()| None),
        other => Ok(other),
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
    let (from, to) = (call.arg(1)?, call.arg(2)?);
    if let Some(n) = other(call)? {
        return injection::copy(call, n, from, to, false);
    }
    copy(call, from, to, from, Permission::READ)
}

/// `BOOL WriteProcessMemory(HANDLE, LPVOID to, LPCVOID from, SIZE_T, SIZE_T *)`. Code can be
/// written too.
fn write(call: &mut ApiCall<'_>) -> Result<u64> {
    let (to, from) = (call.arg(1)?, call.arg(2)?);
    if let Some(n) = other(call)? {
        return injection::copy(call, n, to, from, true);
    }
    copy(call, from, to, to, Permission::WRITE | Permission::EXEC)
}

/// `SIZE_T VirtualQueryEx(HANDLE, LPCVOID, PMEMORY_BASIC_INFORMATION, SIZE_T)`.
fn query(call: &mut ApiCall<'_>) -> Result<u64> {
    check(call)?;
    virtual_memory::query(call, 1)
}

/// `LPVOID VirtualAllocEx(HANDLE, LPVOID, SIZE_T, DWORD, DWORD)`.
fn allocate(call: &mut ApiCall<'_>) -> Result<u64> {
    let (address, size) = (call.arg(1)?, call.arg(2)?);
    let (kind, protect) = (call.arg_u32(3)?, call.arg_u32(4)?);
    if let Some(n) = other(call)? {
        return injection::allocate(call, n, (address, size), protect);
    }
    virtual_memory::allocate(call, address, size, kind, protect)
}

/// `BOOL VirtualFreeEx(HANDLE, LPVOID, SIZE_T, DWORD)`.
fn free(call: &mut ApiCall<'_>) -> Result<u64> {
    let (address, size, kind) = (call.arg(1)?, call.arg(2)?, call.arg_u32(3)?);
    if let Some(n) = other(call)? {
        return injection::free(call, n, address, kind);
    }
    virtual_memory::free(call, address, size, kind)
}

/// `BOOL VirtualProtectEx(HANDLE, LPVOID, SIZE_T, DWORD, PDWORD)`.
fn protect(call: &mut ApiCall<'_>) -> Result<u64> {
    let Some(n) = other(call)? else {
        return protect_from(call, 1);
    };
    let (place, new, to) = ((call.arg(1)?, call.arg(2)?), call.arg_u32(3)?, call.arg(4)?);
    let Some(old) = injection::protect(call, n, place, new)? else {
        call.set_last_error(INVALID_ADDRESS)?;
        return Ok(0);
    };
    call.write_u32(to, old)?;
    Ok(1)
}

const INFO_LENGTH_MISMATCH: u64 = 0xc000_0004;
const INVALID_PARAMETER: u64 = 0xc000_000d;
const NO_MEMORY: u64 = 0xc000_0017;
const CONFLICTING_ADDRESSES: u64 = 0xc000_0018;
const UNABLE_TO_FREE: u64 = 0xc000_001a;
const INVALID_PAGE_PROTECTION: u64 = 0xc000_0045;
const FREE_NOT_AT_BASE: u64 = 0xc000_009f;
const MEMORY_NOT_ALLOCATED: u64 = 0xc000_00a0;
const INVALID_PARAMETER_4: u64 = 0xc000_00f2;
const COMMITMENT_LIMIT: u64 = 0xc000_012d;

/// `NTSTATUS NtAllocateVirtualMemory(HANDLE, PVOID *, ULONG_PTR zeros, PSIZE_T, ULONG,
/// ULONG)`. The last error stays as it was.
fn nt_allocate(call: &mut ApiCall<'_>) -> Result<u64> {
    let other = other(call)?;
    let (base_at, size_at) = (call.arg(1)?, call.arg(3)?);
    let (kind, protect) = (call.arg_u32(4)?, call.arg_u32(5)?);
    if call.arg(2)? != 0 {
        return Err(call.fail("a limit of the address is not modelled"));
    }
    let (base, size) = (call.read_pointer(base_at)?, call.read_pointer(size_at)?);
    if size == 0 || kind == 0 {
        return Ok(INVALID_PARAMETER);
    }
    if page_permission(protect).is_none() {
        return Ok(INVALID_PAGE_PROTECTION);
    }
    let before = last_error_api::get(call)? as u32;
    let given = match other {
        Some(n) => injection::allocate(call, n, (base, size), protect)?,
        None => virtual_memory::allocate(call, base, size, kind, protect)?,
    };
    let error = last_error_api::get(call)? as u32;
    call.set_last_error(before)?;
    if given == 0 {
        return Ok(match error {
            8 => NO_MEMORY,
            1455 => COMMITMENT_LIMIT,
            _ => CONFLICTING_ADDRESSES,
        });
    }
    let end = if base == 0 { given + size } else { base + size };
    call.write_pointer(base_at, given)?;
    call.write_pointer(size_at, end.next_multiple_of(PAGE) - given)?;
    Ok(0)
}

/// `NTSTATUS NtFreeVirtualMemory(HANDLE, PVOID *, PSIZE_T, ULONG)`.
fn nt_free(call: &mut ApiCall<'_>) -> Result<u64> {
    check(call)?;
    let (base_at, size_at, kind) = (call.arg(1)?, call.arg(2)?, call.arg_u32(3)?);
    let (asked, size) = (call.read_pointer(base_at)?, call.read_pointer(size_at)?);
    let whole = match kind {
        virtual_memory::MEM_RELEASE => true,
        virtual_memory::MEM_DECOMMIT => false,
        _ => return Ok(INVALID_PARAMETER_4),
    };
    let Some((start, length)) = call.state().virtual_memory.reserved(asked) else {
        return Ok(MEMORY_NOT_ALLOCATED);
    };
    let base = asked - asked % PAGE;
    let end = match size {
        0 if base != start => return Ok(FREE_NOT_AT_BASE),
        0 => start + length,
        _ => asked.saturating_add(size).next_multiple_of(PAGE),
    };
    if end > start + length {
        return Ok(UNABLE_TO_FREE);
    }
    if whole && (base, end) != (start, start + length) {
        return Err(call.fail("a part of an allocation cannot be released"));
    }
    let size = if whole { 0 } else { end - base };
    virtual_memory::free(call, base, size, kind)?;
    call.write_pointer(base_at, base)?;
    call.write_pointer(size_at, end - base)?;
    Ok(0)
}

/// `NTSTATUS NtQueryVirtualMemory(HANDLE, PVOID, int kind, PVOID, SIZE_T, PSIZE_T)`.
fn nt_query(call: &mut ApiCall<'_>) -> Result<u64> {
    check(call)?;
    let (address, to, length_at) = (call.arg(1)?, call.arg(3)?, call.arg(5)?);
    if call.arg_u32(2)? != 0 {
        return Err(call.fail("only the basic facts of memory are modelled"));
    }
    if call.arg(4)? < virtual_memory::facts_size(call) {
        return Ok(INFO_LENGTH_MISMATCH);
    }
    if address > virtual_memory::highest_address(call) {
        return Ok(INVALID_PARAMETER);
    }
    let facts = virtual_memory::facts_of(call, address)?;
    probe_work::write(call.engine(), to, &facts)?;
    if length_at != 0 {
        call.write_pointer(length_at, facts.len() as u64)?;
    }
    Ok(0)
}

/// `NtReadVirtualMemory` and `NtWriteVirtualMemory`: as the functions above, but the last
/// error stays as it was.
fn status(call: &mut ApiCall<'_>, copy: fn(&mut ApiCall<'_>) -> Result<u64>) -> Result<u64> {
    let before = last_error_api::get(call)? as u32;
    if copy(call)? != 0 {
        return Ok(0);
    }
    let error = last_error_api::get(call)? as u32;
    call.set_last_error(before)?;
    Ok(if error == PARTIAL_COPY {
        0x8000_000d
    } else {
        0xc000_0005
    })
}

pub(super) const HANDLERS: &[Row] = &[
    ("NtAllocateVirtualMemory", ShimAbi::stdcall(6), nt_allocate),
    ("NtFreeVirtualMemory", ShimAbi::stdcall(4), nt_free),
    ("NtQueryVirtualMemory", ShimAbi::stdcall(6), nt_query),
    ("NtReadVirtualMemory", ShimAbi::stdcall(5), |call| {
        status(call, read)
    }),
    ("NtWriteVirtualMemory", ShimAbi::stdcall(5), |call| {
        status(call, write)
    }),
    ("ReadProcessMemory", ShimAbi::stdcall(5), read),
    ("WriteProcessMemory", ShimAbi::stdcall(5), write),
    ("VirtualAllocEx", ShimAbi::stdcall(5), allocate),
    ("VirtualFreeEx", ShimAbi::stdcall(4), free),
    ("VirtualProtectEx", ShimAbi::stdcall(5), protect),
    ("VirtualQueryEx", ShimAbi::stdcall(4), query),
];
