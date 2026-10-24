//! `CoTaskMemAlloc`/`CoTaskMemFree`/`CoTaskMemRealloc` — the COM task
//! allocator, which on this host is the process heap.
//!
//! # Why they are here, and why the process heap is the right backing
//!
//! They are here for the same reason [`local_heap`](super::local_heap)'s eight
//! are: they are what the Win32 surface's own out-parameters are released with.
//! `CoTaskMemFree` is reached by **498 of the 43,371** entry points in the
//! coverage sample within three calls, from 34 of the 101 binaries, and
//! `CoTaskMemAlloc` by 465 from 30 — every `IShellItem::GetDisplayName`,
//! `StringFromCLSID` and `SHGetKnownFolderPath` hands back a block the caller
//! frees with one, and a run that stops at `CoTaskMemFree` stops one call after
//! it got its answer.
//!
//! **That the task allocator is the process heap was measured, not assumed.**
//! On this host, for every size from 0 to 4096,
//! `HeapSize(GetProcessHeap(), 0, CoTaskMemAlloc(n))` answers `n` back exactly
//! and `HeapValidate(GetProcessHeap(), 0, p)` answers true — the same finding,
//! by the same probe shape, that put `LocalAlloc` and the CRT's `malloc` on
//! this one [`HeapAllocator`](super::heap::HeapAllocator). Had the probe said
//! otherwise, this module would have needed a second allocator: backing a
//! distinct heap with a shared one lets `HeapFree(GetProcessHeap(), 0, p)`
//! succeed on a block Windows would have corrupted the heap over, which is the
//! *succeeds-where-Windows-fails* direction this crate's oracles exist to
//! catch.
//!
//! # The measured contract
//!
//! | call | answer | `GetLastError` |
//! |---|---|---|
//! | `CoTaskMemAlloc(n)` | a 16-byte-aligned block, `HeapSize` = `n` | **untouched** |
//! | `CoTaskMemAlloc(0)` | a distinct non-null block of size 0 | **untouched** |
//! | `CoTaskMemAlloc(huge)` | `NULL` | `ERROR_NOT_ENOUGH_MEMORY` (8) |
//! | `CoTaskMemFree(NULL)` | — (void) | **untouched** |
//! | `CoTaskMemRealloc(NULL, n)` | a fresh block | **untouched** |
//! | `CoTaskMemRealloc(p, 0)` | `NULL`, and `p` is freed | **untouched** |
//!
//! Two rows differ from the `Local*` family and both were measured rather than
//! carried across. `CoTaskMemAlloc(0)` returns a **usable pointer**, not
//! `NULL`, so a guest that treats `NULL` as failure does not take its error
//! path. And `CoTaskMemRealloc(NULL, n)` **allocates**, following the C
//! `realloc` convention, where `LocalReAlloc(NULL, …)` was measured answering
//! `NULL` with `ERROR_INVALID_PARAMETER`. Assuming the `Local*` rule here would
//! have been a plausible guess and wrong in the direction that makes a guest
//! think it is out of memory.
//!
//! # `CoTaskMemRealloc(p, 0)` frees, and answers `NULL` for it
//!
//! That is the C rule and the host follows it: the block is released and the
//! call returns `NULL`, which is *success*, not failure. A shim that returned
//! the old pointer would hand a guest a dangling block; one that reported
//! `ERROR_NOT_ENOUGH_MEMORY` would send it down an out-of-memory path it has no
//! reason to take.
//!
//! # What is refused
//!
//! `CoTaskMemFree` of a pointer this heap never handed out fails the run rather
//! than returning quietly, which is exactly the call
//! [`local_heap`](super::local_heap)'s `LocalFree` makes and for the same
//! reason: on Windows that is heap corruption, not a documented failure, so
//! there is no host answer to copy. `CoGetMalloc` and the `IMalloc` interface
//! are not here — they hand back a COM object with a vtable, which is a
//! different mechanism from an emulated import and not one this layer models.

use remu64::Result;

use super::ApiCall;
use super::local_heap::ERROR_NOT_ENOUGH_MEMORY;

/// `LPVOID CoTaskMemAlloc(SIZE_T cb)`.
///
/// One parameter, one slot: `_CoTaskMemAlloc@4`.
///
/// A zero request is **not** rounded up to one byte. The host hands back a
/// distinct non-null block whose size is zero, which is what this allocator
/// already does for a zero request — the CRT's `malloc(0)` is the one that
/// rounds, and it does that in [`crt`](super::crt) where it was measured
/// separately.
pub fn co_task_mem_alloc(call: &mut ApiCall<'_>) -> Result<u64> {
    let bytes = call.arg(0)?;
    let (engine, state) = call.split();
    match state.heap.allocate(engine, bytes, false)? {
        Some(address) => Ok(address),
        None => {
            call.set_last_error(ERROR_NOT_ENOUGH_MEMORY)?;
            Ok(0)
        }
    }
}

/// `void CoTaskMemFree(LPVOID pv)`.
///
/// One parameter, one slot: `_CoTaskMemFree@4`. It returns `void`, so the
/// value this handler puts in RAX is not a value the guest may read — zero is
/// the convention the rest of this layer's void shims use.
///
/// A null pointer is a documented no-op and leaves `GetLastError` alone, which
/// was measured: a guest that frees a null between a failing call and its
/// `GetLastError` must still read the original code.
pub fn co_task_mem_free(call: &mut ApiCall<'_>) -> Result<u64> {
    let pointer = call.arg(0)?;
    if pointer == 0 {
        return Ok(0);
    }
    if call.state_mut().heap.free(pointer) {
        Ok(0)
    } else {
        Err(call.refuse(
            super::ShimRefusalReason::NotALiveBlock,
            format!(
                "{pointer:#x} is not a live block of this heap, so CoTaskMemFree has nothing to \
             release — a double free, an interior pointer, or a pointer from somewhere else. On \
             Windows this corrupts the heap rather than failing, so there is no answer to copy"
            ),
        ))
    }
}

/// `LPVOID CoTaskMemRealloc(LPVOID pv, SIZE_T cb)`.
///
/// Two parameters, two slots: `_CoTaskMemRealloc@8`.
///
/// The two edge rows are the C `realloc` rules, both measured on the host and
/// both different from `LocalReAlloc`:
///
/// * `pv == NULL` **allocates**, rather than failing with
///   `ERROR_INVALID_PARAMETER` the way `LocalReAlloc(NULL, …)` was measured
///   doing;
/// * `cb == 0` with a live `pv` **frees it and answers `NULL`**, which is
///   success. The guest must not read the old pointer afterwards and must not
///   take an out-of-memory path.
///
/// The block may move, so this does not ask the allocator for an in-place
/// resize: there is no flag here corresponding to `LMEM_MOVEABLE`, and the
/// contract is that the caller uses the returned pointer.
pub fn co_task_mem_realloc(call: &mut ApiCall<'_>) -> Result<u64> {
    let pointer = call.arg(0)?;
    let bytes = call.arg(1)?;

    if pointer == 0 {
        let (engine, state) = call.split();
        return match state.heap.allocate(engine, bytes, false)? {
            Some(address) => Ok(address),
            None => {
                call.set_last_error(ERROR_NOT_ENOUGH_MEMORY)?;
                Ok(0)
            }
        };
    }

    if !call.state().heap.is_live(pointer) {
        return Err(call.refuse(
            super::ShimRefusalReason::NotALiveBlock,
            format!(
                "{pointer:#x} is not a live block of this heap, so CoTaskMemRealloc has nothing to \
             resize"
            ),
        ));
    }

    if bytes == 0 {
        // Freed, and NULL is the *success* answer. `GetLastError` is left
        // alone: there is no failure here to report.
        call.state_mut().heap.free(pointer);
        return Ok(0);
    }

    let (engine, state) = call.split();
    match state
        .heap
        .reallocate(engine, pointer, bytes, false, false)?
    {
        Some(address) => Ok(address),
        None => {
            call.set_last_error(ERROR_NOT_ENOUGH_MEMORY)?;
            Ok(0)
        }
    }
}
