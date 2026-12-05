//! Memory a program asked for with `GMEM_MOVEABLE`: a handle, which is memory only while it
//! is locked. The handle is the address of a pointer to the block, as on Windows, and some
//! programs read it.

use remu64::Result;

use super::local_heap::{
    ERROR_INVALID_HANDLE, ERROR_NOT_ENOUGH_MEMORY, LMEM_MOVEABLE, LMEM_ZEROINIT,
};
use super::world::Row;
use super::{ApiCall, ShimAbi, ShimRefusalReason};

/// `ERROR_DISCARDED` and `ERROR_NOT_LOCKED`.
const DISCARDED: u32 = 157;
const NOT_LOCKED: u32 = 158;
/// What the flags of a block say: it has no memory, and it may lose it.
const HAS_NONE: u32 = 0x4000;
const DISCARDABLE: u32 = 0x100;

#[derive(Debug, Clone, Copy)]
pub(crate) struct Movable {
    /// 0 when it has no memory.
    block: u64,
    locks: u8,
    discardable: bool,
}

/// Give the handle its memory, of no bytes or more.
fn fill(call: &mut ApiCall<'_>, handle: u64, bytes: u64, zero: bool) -> Result<bool> {
    let (engine, state) = call.split();
    let block = match bytes {
        0 => Some(0),
        _ => state.heap.allocate(engine, bytes, zero)?,
    };
    let Some(block) = block else {
        return Ok(false);
    };
    call.write_pointer(handle, block)?;
    if let Some(movable) = call.state_mut().movable.get_mut(&handle) {
        movable.block = block;
    }
    Ok(true)
}

/// `LocalAlloc` and `GlobalAlloc` for a movable block.
pub(super) fn allocate(call: &mut ApiCall<'_>, flags: u64, bytes: u64) -> Result<u64> {
    let width = call.teb_layout().pointer_bytes();
    let (engine, state) = call.split();
    if let Some(entry) = state.heap.allocate(engine, 2 * width, true)? {
        let handle = entry + width;
        let movable = Movable {
            block: 0,
            locks: 0,
            discardable: flags & u64::from(DISCARDABLE) != 0,
        };
        state.movable.insert(handle, movable);
        if fill(call, handle, bytes, flags & LMEM_ZEROINIT != 0)? {
            return Ok(handle);
        }
        free(call, handle);
    }
    call.set_last_error(ERROR_NOT_ENOUGH_MEMORY)?;
    Ok(0)
}

/// Free a movable block; `false` when `handle` is none.
pub(super) fn free(call: &mut ApiCall<'_>, handle: u64) -> bool {
    let width = call.teb_layout().pointer_bytes();
    let state = call.state_mut();
    let Some(movable) = state.movable.remove(&handle) else {
        return false;
    };
    if movable.block != 0 {
        state.heap.free(movable.block);
    }
    state.heap.free(handle - width)
}

/// Where a movable block is.
pub(super) fn block(call: &ApiCall<'_>, handle: u64) -> Option<u64> {
    Some(call.state().movable.get(&handle)?.block)
}

/// How many bytes a movable block has.
pub(super) fn size(call: &ApiCall<'_>, handle: u64) -> Option<u64> {
    let state = call.state();
    let block = state.movable.get(&handle)?.block;
    Some(state.heap.block_size(block).unwrap_or(0))
}

/// `LocalReAlloc` and `GlobalReAlloc` of a movable block, which keeps its handle.
pub(super) fn reallocate(
    call: &mut ApiCall<'_>,
    handle: u64,
    bytes: u64,
    flags: u64,
) -> Result<Option<u64>> {
    let Some(movable) = call.state().movable.get(&handle).copied() else {
        return Ok(None);
    };
    let zero = flags & LMEM_ZEROINIT != 0;
    if bytes == 0 && movable.locks != 0 {
        return Err(call.fail("to take the memory of a locked block is not modelled"));
    }
    if bytes == 0 || movable.block == 0 {
        call.state_mut().heap.free(movable.block);
        if fill(call, handle, bytes, zero)? {
            return Ok(Some(handle));
        }
    } else {
        let stays = movable.locks != 0 && flags & LMEM_MOVEABLE == 0;
        let (engine, state) = call.split();
        let moved = state
            .heap
            .reallocate(engine, movable.block, bytes, zero, stays)?;
        if let Some(block) = moved {
            call.write_pointer(handle, block)?;
            let movable = Movable { block, ..movable };
            call.state_mut().movable.insert(handle, movable);
            return Ok(Some(handle));
        }
    }
    call.set_last_error(ERROR_NOT_ENOUGH_MEMORY)?;
    Ok(Some(0))
}

/// End the run when `handle` is no fixed block either.
fn fixed(call: &mut ApiCall<'_>, handle: u64) -> Result<u64> {
    if call.state().heap.is_live(handle) {
        return Ok(handle);
    }
    let what = format!("{handle:#x} is not a live block of this heap");
    Err(call.refuse(ShimRefusalReason::NotALiveBlock, what))
}

/// `LPVOID GlobalLock(HGLOBAL)`, and `LocalLock`.
fn lock(call: &mut ApiCall<'_>) -> Result<u64> {
    let handle = call.arg(0)?;
    if handle == 0 {
        return Ok(0);
    }
    let Some(movable) = call.state_mut().movable.get_mut(&handle) else {
        return fixed(call, handle);
    };
    let block = movable.block;
    if block == 0 {
        call.set_last_error(DISCARDED)?;
    } else {
        movable.locks = movable.locks.saturating_add(1);
    }
    Ok(block)
}

/// `BOOL GlobalUnlock(HGLOBAL)`, and `LocalUnlock`: whether it is still locked.
fn unlock(call: &mut ApiCall<'_>, global: bool) -> Result<u64> {
    let handle = call.arg(0)?;
    if handle == 0 && global {
        return Ok(1);
    }
    let Some(movable) = call.state_mut().movable.get_mut(&handle) else {
        fixed(call, handle)?;
        if !global {
            call.set_last_error(NOT_LOCKED)?;
        }
        return Ok(global.into());
    };
    let was = movable.locks;
    movable.locks = was.saturating_sub(1);
    match was {
        0 => call.set_last_error(NOT_LOCKED)?,
        1 => call.set_last_error(0)?,
        _ => return Ok(1),
    }
    Ok(0)
}

/// `HGLOBAL GlobalHandle(LPCVOID)`, and `LocalHandle`.
fn handle(call: &mut ApiCall<'_>) -> Result<u64> {
    let at = call.arg(0)?;
    let mut all = call.state().movable.iter();
    let own = all.find(|(_, movable)| at != 0 && movable.block == at);
    match own.map(|(handle, _)| *handle) {
        Some(handle) => Ok(handle),
        None => fixed(call, at),
    }
}

/// `UINT GlobalFlags(HGLOBAL)`, and `LocalFlags`.
fn flags(call: &mut ApiCall<'_>) -> Result<u64> {
    let handle = call.arg(0)?;
    if handle == 0 {
        call.set_last_error(ERROR_INVALID_HANDLE)?;
        return Ok(0x8000);
    }
    let Some(movable) = call.state().movable.get(&handle) else {
        fixed(call, handle)?;
        return Ok(0);
    };
    let mut flags = u32::from(movable.locks);
    if movable.block == 0 {
        flags |= HAS_NONE;
    }
    if movable.discardable {
        flags |= DISCARDABLE;
    }
    Ok(flags.into())
}

pub(super) const HANDLERS: &[Row] = &[
    ("GlobalLock", ShimAbi::stdcall(1), lock),
    ("LocalLock", ShimAbi::stdcall(1), lock),
    ("GlobalUnlock", ShimAbi::stdcall(1), |call| {
        unlock(call, true)
    }),
    ("LocalUnlock", ShimAbi::stdcall(1), |call| {
        unlock(call, false)
    }),
    ("GlobalHandle", ShimAbi::stdcall(1), handle),
    ("LocalHandle", ShimAbi::stdcall(1), handle),
    ("GlobalFlags", ShimAbi::stdcall(1), flags),
    ("LocalFlags", ShimAbi::stdcall(1), flags),
];
