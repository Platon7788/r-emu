//! Heaps the program makes for itself.

use remu64::Result;

use super::record::Record;
use super::world::Row;
use super::{ApiCall, ShimAbi, probe_work};

const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const NO_MORE_ITEMS: u32 = 259;
/// `PROCESS_HEAP_ENTRY_BUSY`.
const BUSY: u32 = 4;
const NO_SERIALIZE: u32 = 1;

/// `HeapCompatibilityInformation`, and `HeapEnableTerminationOnCorruption`.
const COMPATIBILITY: u32 = 0;
const TERMINATION: u32 = 1;

/// `HANDLE HeapCreate(DWORD flags, SIZE_T committed, SIZE_T maximum)`.
fn create(call: &mut ApiCall<'_>) -> Result<u64> {
    let (flags, maximum) = (call.arg_u32(0)?, call.arg(2)?);
    if flags & !NO_SERIALIZE != 0 || maximum != 0 {
        return Err(call.fail(format!(
            "a heap with flags {flags:#x} and a limit of {maximum:#x} bytes is not modelled"
        )));
    }
    let (engine, state) = call.split();
    Ok(state.heap.create(engine)?.unwrap_or(0))
}

/// `BOOL HeapDestroy(HANDLE)`.
fn destroy(call: &mut ApiCall<'_>) -> Result<u64> {
    let heap = call.arg(0)?;
    if !call.state_mut().heap.destroy(heap) {
        return Err(call.fail(format!("{heap:#x} is no heap the program made")));
    }
    Ok(1)
}

/// `BOOL HeapValidate(HANDLE, DWORD, LPCVOID)`: one block, or all of them.
fn validate(call: &mut ApiCall<'_>) -> Result<u64> {
    let (heap, block) = (call.arg(0)?, call.arg(2)?);
    let state = &call.state().heap;
    let valid = state.owns_handle(heap) && (block == 0 || state.is_live(block));
    Ok(valid.into())
}

/// `BOOL HeapSetInformation(HANDLE, HEAP_INFORMATION_CLASS, PVOID, SIZE_T)`.
fn set_information(call: &mut ApiCall<'_>) -> Result<u64> {
    match call.arg_u32(1)? {
        // Neither changes what a program sees.
        COMPATIBILITY | TERMINATION => Ok(1),
        class => Err(call.fail(format!("class {class} is not modelled"))),
    }
}

/// `BOOL HeapQueryInformation(HANDLE, HEAP_INFORMATION_CLASS, PVOID, SIZE_T, PSIZE_T)`.
fn query_information(call: &mut ApiCall<'_>) -> Result<u64> {
    let (class, to, size, needed) = (call.arg_u32(1)?, call.arg(2)?, call.arg(3)?, call.arg(4)?);
    if class != COMPATIBILITY {
        return Err(call.fail(format!("class {class} is not modelled")));
    }
    if needed != 0 {
        call.write_pointer(needed, 4)?;
    }
    if size < 4 {
        call.set_last_error(ERROR_INSUFFICIENT_BUFFER)?;
        return Ok(0);
    }
    // The low-fragmentation heap.
    probe_work::write(call.engine(), to, &2u32.to_le_bytes())?;
    Ok(1)
}

/// `BOOL HeapWalk(HANDLE, LPPROCESS_HEAP_ENTRY)`: the blocks in use.
fn walk(call: &mut ApiCall<'_>) -> Result<u64> {
    let (heap, entry) = (call.arg(0)?, call.arg(1)?);
    let before = call.read_pointer(entry)?;
    probe_work::access(call.state().heap.count() as u64)?;
    let Some((at, size)) = call.state().heap.after(heap, before) else {
        call.set_last_error(NO_MORE_ITEMS)?;
        return Ok(0);
    };
    let mut record = Record::new(&call.teb_layout());
    record.pointers(&[at]);
    record.numbers(&[size as u32, BUSY << 16]);
    record.pointers(&[0]);
    record.numbers(&[0; 3]);
    record.pointers(&[]);
    probe_work::write(call.engine(), entry, &record.bytes)?;
    Ok(1)
}

/// `BOOL HeapLock(HANDLE)`, and `HeapUnlock`: no other thread runs meanwhile.
fn lock(_: &mut ApiCall<'_>) -> Result<u64> {
    Ok(1)
}

pub(super) const HANDLERS: &[Row] = &[
    ("HeapLock", ShimAbi::stdcall(1), lock),
    ("HeapUnlock", ShimAbi::stdcall(1), lock),
    ("HeapWalk", ShimAbi::stdcall(2), walk),
    ("HeapCreate", ShimAbi::stdcall(3), create),
    ("HeapDestroy", ShimAbi::stdcall(1), destroy),
    ("HeapValidate", ShimAbi::stdcall(3), validate),
    ("HeapSetInformation", ShimAbi::stdcall(4), set_information),
    (
        "HeapQueryInformation",
        ShimAbi::stdcall(5),
        query_information,
    ),
];
