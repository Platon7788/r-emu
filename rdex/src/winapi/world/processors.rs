//! The one processor of a simulated world, and what the program takes of the machine.

use remu64::Result;

use super::disk::answer;
use super::tree::Failure;
use super::{ApiCall, Row, ShimAbi, probe_work, world_of};
#[cfg(feature = "emulate")]
use crate::syscall::GuestEngine;
#[cfg(feature = "emulate")]
use crate::winapi::WinEnvState;
use crate::winapi::record::Record;
use crate::winapi::teb;

const INVALID_PARAMETER: u32 = 87;
const INSUFFICIENT_BUFFER: u32 = 122;

const CORE: u32 = 0;
const NODE: u32 = 1;
const CACHE: u32 = 2;
const PACKAGE: u32 = 3;
const GROUP: u32 = 4;
const ALL: u32 = 0xFFFF;

/// Level, kind (all, code or data) and size of the caches.
const CACHES: [(u32, u32, u32); 3] = [(1, 2, 32 << 10), (1, 1, 32 << 10), (2, 0, 256 << 10)];
/// 8 ways of 64 bytes.
const WAYS: u32 = 8 << 8 | 64 << 16;

/// What the program takes of memory: the same at any time.
const WORKING_SET: u64 = 4 << 20;

/// Write `bytes` at argument `to` when its size, at argument `size`, allows it.
fn fill(call: &mut ApiCall<'_>, to: usize, size: usize, bytes: &[u8]) -> Result<u64> {
    let (to, size) = (call.arg(to)?, call.arg(size)?);
    answer(call, 0, |call| {
        if size == 0 {
            return Err(Failure::Code(INVALID_PARAMETER));
        }
        let room = call.read_u32(size)?;
        call.write_u32(size, bytes.len() as u32)?;
        if (room as usize) < bytes.len() {
            return Err(Failure::Code(INSUFFICIENT_BUFFER));
        }
        probe_work::write(call.engine(), to, bytes)?;
        Ok(1)
    })
}

/// `BOOL GetLogicalProcessorInformation(PSYSTEM_LOGICAL_PROCESSOR_INFORMATION, PDWORD)`.
fn information(call: &mut ApiCall<'_>) -> Result<u64> {
    let mut record = Record::new(&call.teb_layout());
    let mut add = |relation, about: [u32; 3]| {
        record.pointers(&[1]);
        record.numbers(&[relation]);
        record.pointers(&[]);
        record.numbers(&about);
        record.numbers(&[0]);
    };
    add(CORE, [0; 3]);
    for (level, kind, size) in CACHES {
        add(CACHE, [level | WAYS, size, kind]);
    }
    add(NODE, [0; 3]);
    add(PACKAGE, [0; 3]);
    fill(call, 0, 1, &record.bytes)
}

/// `BOOL GetLogicalProcessorInformationEx(LOGICAL_PROCESSOR_RELATIONSHIP, PVOID, PDWORD)`.
fn information_ex(call: &mut ApiCall<'_>) -> Result<u64> {
    let asked = call.arg_u32(0)?;
    let layout = call.teb_layout();
    let mut all = Vec::new();
    let mut add = |relation: u32, about: &[u32]| {
        if asked != relation && asked != ALL {
            return;
        }
        let mut record = Record::new(&layout);
        record.numbers(&[relation, 0]);
        record.numbers(about);
        // Which processors: the mask and the group.
        record.pointers(&[1]);
        if relation != GROUP {
            record.numbers(&[0, 0]);
        }
        let size = record.bytes.len() as u32;
        record.bytes[4..8].copy_from_slice(&size.to_le_bytes());
        all.append(&mut record.bytes);
    };
    // One group follows.
    let one = [0, 0, 0, 0, 0, 1 << 16];
    add(CORE, &one);
    for (level, kind, size) in CACHES {
        add(CACHE, &[level | WAYS, size, kind, 0, 0, 0, 0, 1 << 16]);
    }
    add(NODE, &one);
    add(PACKAGE, &one);
    let mut group = [0; 16];
    (group[0], group[6]) = (1 | 1 << 16, 1 | 1 << 8);
    add(GROUP, &group);
    if all.is_empty() {
        return answer(call, 0, |_| Err(Failure::Code(INVALID_PARAMETER)));
    }
    fill(call, 1, 2, &all)
}

/// `BOOL SetProcessAffinityMask(HANDLE, DWORD_PTR)` and `DWORD_PTR
/// SetThreadAffinityMask(HANDLE, DWORD_PTR)`, which gives the old mask: there is one
/// processor to choose.
fn set_affinity(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| match call.arg(1)? {
        1 => Ok(1),
        _ => Err(Failure::Code(INVALID_PARAMETER)),
    })
}

/// `BOOL GetProcessMemoryInfo(HANDLE, PPROCESS_MEMORY_COUNTERS, DWORD)`.
fn memory(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let (process, to, size) = (call.arg_handle(0)?, call.arg(1)?, call.arg_u32(2)?);
        if process != super::CURRENT_PROCESS_HANDLE {
            return Err(call.fail("another process is not modelled").into());
        }
        let width = call.teb_layout().pointer_bytes() as u32;
        // With `PrivateUsage`, or without it.
        let (short, long) = (8 + 8 * width, 8 + 9 * width);
        if size < short {
            return Err(Failure::Code(INSUFFICIENT_BUFFER));
        }
        let size = if size < long { short } else { long };
        let mut record = Record::new(&call.teb_layout());
        let pages = (WORKING_SET / 4096) as u32;
        record.numbers(&[size, pages]);
        let pool = 64 << 10;
        record.pointers(&[WORKING_SET, WORKING_SET, pool, pool, pool, pool]);
        record.pointers(&[WORKING_SET; 3]);
        probe_work::write(call.engine(), to, &record.bytes[..size as usize])?;
        Ok(1)
    })
}

/// Let a thread made for the run know its stack; a captured one knows its own.
#[cfg(feature = "emulate")]
pub(crate) fn tell_stack(
    engine: &mut GuestEngine,
    state: &WinEnvState,
    (low, high): (u64, u64),
) -> Result<()> {
    let (layout, at) = (state.teb_layout, state.teb);
    if teb::read_pointer(engine, &layout, layout.stack_base(at))? != 0 {
        return Ok(());
    }
    teb::write_pointer(engine, &layout, layout.stack_base(at), high)?;
    teb::write_pointer(engine, &layout, layout.stack_limit(at), low)
}

/// `void GetCurrentThreadStackLimits(PULONG_PTR low, PULONG_PTR high)`.
fn stack(call: &mut ApiCall<'_>) -> Result<u64> {
    let (low, high) = (call.arg(0)?, call.arg(1)?);
    world_of(call);
    let (layout, at) = (call.teb_layout(), call.teb());
    let ends = [(low, layout.stack_limit(at)), (high, layout.stack_base(at))];
    for (to, from) in ends {
        let end = teb::read_pointer(call.engine_ref(), &layout, from)?;
        call.write_pointer(to, end)?;
    }
    Ok(0)
}

pub(super) const ROWS: &[Row] = &[
    (
        "GetLogicalProcessorInformation",
        ShimAbi::stdcall(2),
        information,
    ),
    (
        "GetLogicalProcessorInformationEx",
        ShimAbi::stdcall(3),
        information_ex,
    ),
    ("SetProcessAffinityMask", ShimAbi::stdcall(2), set_affinity),
    ("SetThreadAffinityMask", ShimAbi::stdcall(2), set_affinity),
    ("GetProcessMemoryInfo", ShimAbi::stdcall(3), memory),
    ("K32GetProcessMemoryInfo", ShimAbi::stdcall(3), memory),
    ("GetCurrentThreadStackLimits", ShimAbi::stdcall(2), stack),
];
