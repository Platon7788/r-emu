//! `LocalAlloc`/`LocalFree`/`LocalSize`/`LocalReAlloc` and the `Global*` four,
//! which on modern Windows are the same eight functions over the process heap.
//!
//! `LocalFree` is the highest-ranked name in the depth measurement that this
//! tree had neither implemented nor refused — 2,327 of 43,371 entry points
//! reach it within three calls, from 66 of the 101 binaries — and `LocalAlloc`
//! is 1,395 / 50. They rank there because they are what the Win32 surface's own
//! out-parameters are freed with: `FormatMessage`, `ConvertSidToStringSid`,
//! `CommandLineToArgvW` and the `Local*` half of the shell API all hand back a
//! block the caller releases with `LocalFree`.
//!
//! # They are the process heap, measured rather than assumed
//!
//! On this host `HeapSize(GetProcessHeap(), 0, LocalAlloc(LMEM_FIXED, 100))`
//! answers `100`, and `HeapValidate` on the same pointer answers true. The
//! 16-bit "local heap" has been a thin skin over `RtlAllocateHeap` since NT,
//! and so is this: every fixed block below comes out of the same
//! [`HeapAllocator`](super::heap::HeapAllocator) that `HeapAlloc` and the CRT's
//! `malloc` use, which is why a guest can mix the three families the way real
//! code does.
//!
//! `LocalSize` reports the **requested** size, exactly as `HeapSize` does:
//! measured at 1, 8, 15 and 100 bytes, each answering the request back.
//!
//! # The failure paths, which is the half a shim gets wrong
//!
//! All of these were taken from the host, not from the documentation:
//!
//! | call | answer | `GetLastError` |
//! |---|---|---|
//! | `LocalFree(NULL)` | `NULL` | **untouched** |
//! | `LocalFree(live block)` | `NULL` | **untouched** |
//! | `LocalSize(NULL)` | `0` | `ERROR_INVALID_HANDLE` (6) |
//! | `LocalAlloc(LMEM_FIXED, huge)` | `NULL` | `ERROR_NOT_ENOUGH_MEMORY` (8) |
//! | `LocalAlloc(0x0080, 16)` | `NULL` | `ERROR_INVALID_PARAMETER` (87) |
//! | `LocalAlloc(0x1000, 16)` | `NULL` | `ERROR_INVALID_PARAMETER` (87) |
//! | `GlobalAlloc(0x1000, 16)` | a block | untouched |
//!
//! The last two rows are the reason [`LOCAL_VALID_FLAGS`] and
//! [`GLOBAL_VALID_FLAGS`] are two constants rather than one: **`GlobalAlloc`
//! accepts three flag bits `LocalAlloc` rejects** — `0x1000`, `0x2000` and
//! `0x4000`, the dead 16-bit `GMEM_NOT_BANKED`/`DDESHARE`/`NOTIFY` — while both
//! reject `0x0080` and `0x8000`. Every bit from `0x0000` to `0x8000` was walked
//! against both functions to find that, because a single shared mask would have
//! been a plausible guess and wrong in one direction on three bits.
//!
//! # `LMEM_MOVEABLE` is refused rather than stubbed
//!
//! `LocalAlloc(LMEM_MOVEABLE, 32)` succeeds on the host and **does not return a
//! pointer**: it returns a *handle* that only `LocalLock` turns into one. The
//! probe that assumed otherwise proved it the hard way — passing that handle to
//! `HeapSize` ended the process with `STATUS_HEAP_CORRUPTION` (`0xC0000374`).
//!
//! A shim that handed back a plain pointer there would be the dangerous
//! direction twice over: the guest would dereference a handle as memory, and
//! its `LocalLock` would then never be called because it already had something
//! that worked. `LocalLock`/`LocalUnlock`/`LocalHandle` are not in this tree, so
//! the moveable family is **refused in full** — the run stops naming the flag,
//! which is the same call `sync.rs` makes about the SList operations and the
//! plan makes about the unwinder trio. A `LocalReAlloc` of a *fixed* block with
//! `LMEM_MOVEABLE` is a different thing and is implemented: there the flag means
//! only "you may move it", and the host was measured returning a usable pointer
//! with the old contents intact.

use remu64::Result;

use super::ApiCall;

/// `ERROR_INVALID_HANDLE`, which is what `LocalSize`/`GlobalSize` report for a
/// null handle — measured, and *not* `ERROR_INVALID_PARAMETER`, which is what
/// the same argument gets from `LocalAlloc`.
pub const ERROR_INVALID_HANDLE: u32 = 6;

/// `ERROR_NOT_ENOUGH_MEMORY`, the code behind a `NULL` from a request the heap
/// cannot service.
pub const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;

/// `ERROR_INVALID_PARAMETER`, the code behind a `NULL` from a flag outside the
/// valid mask.
pub const ERROR_INVALID_PARAMETER: u32 = 87;

/// `LMEM_MOVEABLE` — the flag this module refuses, because the host answers it
/// with a handle rather than a pointer.
pub const LMEM_MOVEABLE: u64 = 0x0002;

/// `LMEM_ZEROINIT` / `GMEM_ZEROINIT`. `LPTR` and `GPTR` are this OR'd with
/// `LMEM_FIXED`, which is zero.
pub const LMEM_ZEROINIT: u64 = 0x0040;

/// `LMEM_MODIFY`, which does not mean "reallocate" — with `LMEM_MOVEABLE` it
/// changes a block's *type* and ignores the size. `LocalAlloc` rejects it
/// outright (measured: `NULL` / `ERROR_INVALID_PARAMETER`), and `LocalReAlloc`
/// is refused for it here rather than being given a meaning.
pub const LMEM_MODIFY: u64 = 0x0080;

/// Every flag bit `LocalAlloc` accepts: `LMEM_MOVEABLE`, `LMEM_NOCOMPACT`,
/// `LMEM_NODISCARD`, `LMEM_ZEROINIT` and the two-bit `LMEM_DISCARDABLE` field.
///
/// This is the documented `LMEM_VALID_FLAGS`, and every bit of it was
/// confirmed against the host one at a time.
pub const LOCAL_VALID_FLAGS: u64 = 0x0F72;

/// Every flag bit `GlobalAlloc` accepts: [`LOCAL_VALID_FLAGS`] plus `0x1000`,
/// `0x2000` and `0x4000`.
///
/// The extra three are measured, not documented-and-copied: `GlobalAlloc(0x1000,
/// 16)` returns a block where `LocalAlloc(0x1000, 16)` returns `NULL` with
/// `ERROR_INVALID_PARAMETER`.
pub const GLOBAL_VALID_FLAGS: u64 = 0x7F72;

/// Which of the two families a call belongs to — the only thing that differs
/// between them, and it differs on three bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// `LocalAlloc`/`LocalFree`/…, validating against [`LOCAL_VALID_FLAGS`].
    Local,
    /// `GlobalAlloc`/`GlobalFree`/…, validating against the three-bits-wider
    /// [`GLOBAL_VALID_FLAGS`].
    Global,
}

impl Family {
    /// The mask this family validates against.
    pub fn valid_flags(self) -> u64 {
        match self {
            Family::Local => LOCAL_VALID_FLAGS,
            Family::Global => GLOBAL_VALID_FLAGS,
        }
    }

    fn prefix(self) -> &'static str {
        match self {
            Family::Local => "Local",
            Family::Global => "Global",
        }
    }
}

/// What an allocation request means once its flags have been read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllocRequest {
    /// A fixed block, zeroed if `zero`.
    Fixed {
        /// `LMEM_ZEROINIT` was asked for. When false the block keeps whatever
        /// the last owner left in it, as on Windows.
        zero: bool,
    },
    /// `LMEM_MOVEABLE` — a handle, which this module does not model.
    Moveable,
    /// A flag bit outside the family's mask: `NULL` and
    /// `ERROR_INVALID_PARAMETER`.
    InvalidFlags,
}

/// The rule [`local_alloc`] follows, as a function of the flags alone, so the
/// three-way split can be tested without a heap.
pub fn alloc_request(family: Family, flags: u64) -> AllocRequest {
    if flags & !family.valid_flags() != 0 {
        return AllocRequest::InvalidFlags;
    }
    if flags & LMEM_MOVEABLE != 0 {
        return AllocRequest::Moveable;
    }
    AllocRequest::Fixed {
        zero: flags & LMEM_ZEROINIT != 0,
    }
}

/// `HLOCAL LocalAlloc(UINT uFlags, SIZE_T uBytes)` and
/// `HGLOBAL GlobalAlloc(UINT uFlags, SIZE_T dwBytes)`.
fn alloc(call: &mut ApiCall<'_>, family: Family) -> Result<u64> {
    let flags = call.arg(0)?;
    let bytes = call.arg(1)?;

    match alloc_request(family, flags) {
        AllocRequest::InvalidFlags => {
            call.set_last_error(ERROR_INVALID_PARAMETER)?;
            Ok(0)
        }
        AllocRequest::Moveable => {
            let prefix = family.prefix();
            Err(call.fail(format!(
                "LMEM_MOVEABLE ({LMEM_MOVEABLE:#06x}) asks for a movable block, and the host \
                 answers that with a *handle* rather than a pointer — dereferencing one ends a \
                 real process with STATUS_HEAP_CORRUPTION. {prefix}Lock, {prefix}Unlock and \
                 {prefix}Handle are not implemented here, so there is nothing that could turn the \
                 handle back into memory and a plain pointer would be a lie the guest cannot \
                 detect"
            )))
        }
        AllocRequest::Fixed { zero } => {
            let (engine, state) = call.split();
            // `bytes.max(1)` is *not* applied here: the host's `LocalAlloc(0)`
            // hands back a distinct block whose `LocalSize` is 0, which is what
            // this allocator already does for a zero request. The CRT's
            // `malloc(0)` is the one that rounds up to 1, and it does that in
            // `crt.rs` where it was measured.
            match state.heap.allocate(engine, bytes, zero)? {
                Some(address) => Ok(address),
                None => {
                    call.set_last_error(ERROR_NOT_ENOUGH_MEMORY)?;
                    Ok(0)
                }
            }
        }
    }
}

/// `HLOCAL LocalAlloc(UINT uFlags, SIZE_T uBytes)`.
pub fn local_alloc(call: &mut ApiCall<'_>) -> Result<u64> {
    alloc(call, Family::Local)
}

/// `HGLOBAL GlobalAlloc(UINT uFlags, SIZE_T dwBytes)`.
pub fn global_alloc(call: &mut ApiCall<'_>) -> Result<u64> {
    alloc(call, Family::Global)
}

/// `HLOCAL LocalFree(HLOCAL hMem)` and `HGLOBAL GlobalFree(HGLOBAL hMem)`.
///
/// Returns `NULL` on success — the *handle* is what it returns on failure —
/// and leaves `GetLastError` alone in both the null and the live-block case,
/// which is measured rather than assumed: a guest that calls `LocalFree`
/// between a failing call and its `GetLastError` must still read the original
/// code.
///
/// A pointer this heap never handed out fails loudly rather than answering
/// `hMem`, for the reason `HeapFree` gives: on Windows that is heap corruption,
/// not a documented failure, so there is no host answer to copy.
fn free(call: &mut ApiCall<'_>, family: Family) -> Result<u64> {
    let handle = call.arg(0)?;
    if handle == 0 {
        return Ok(0);
    }
    if call.state_mut().heap.free(handle) {
        Ok(0)
    } else {
        Err(call.refuse(super::ShimRefusalReason::NotALiveBlock, format!(
            "{:#x} is not a live block of this heap, so {}Free has nothing to release — a double \
             free, an interior pointer, or a pointer from somewhere else",
            handle,
            family.prefix()
        )))
    }
}

/// `HLOCAL LocalFree(HLOCAL hMem)`.
pub fn local_free(call: &mut ApiCall<'_>) -> Result<u64> {
    free(call, Family::Local)
}

/// `HGLOBAL GlobalFree(HGLOBAL hMem)`.
pub fn global_free(call: &mut ApiCall<'_>) -> Result<u64> {
    free(call, Family::Global)
}

/// `SIZE_T LocalSize(HLOCAL hMem)` and `SIZE_T GlobalSize(HGLOBAL hMem)`.
///
/// A null handle answers `0` and sets `ERROR_INVALID_HANDLE` — **not**
/// `ERROR_INVALID_PARAMETER`, which is what the same argument gets out of
/// `LocalAlloc`; the two codes were measured separately for that reason.
fn size(call: &mut ApiCall<'_>, family: Family) -> Result<u64> {
    let handle = call.arg(0)?;
    if handle == 0 {
        call.set_last_error(ERROR_INVALID_HANDLE)?;
        return Ok(0);
    }
    match call.state().heap.block_size(handle) {
        Some(size) => Ok(size),
        None => Err(call.refuse(
            super::ShimRefusalReason::NotALiveBlock,
            format!(
                "{:#x} is not a live block of this heap, so {}Size has nothing to measure",
                handle,
                family.prefix()
            ),
        )),
    }
}

/// `SIZE_T LocalSize(HLOCAL hMem)`.
pub fn local_size(call: &mut ApiCall<'_>) -> Result<u64> {
    size(call, Family::Local)
}

/// `SIZE_T GlobalSize(HGLOBAL hMem)`.
pub fn global_size(call: &mut ApiCall<'_>) -> Result<u64> {
    size(call, Family::Global)
}

/// `HLOCAL LocalReAlloc(HLOCAL hMem, SIZE_T uBytes, UINT uFlags)` and
/// `HGLOBAL GlobalReAlloc(HGLOBAL hMem, SIZE_T dwBytes, UINT uFlags)`.
///
/// Note the argument order: unlike `HeapReAlloc`, the flags come **last**.
///
/// `LMEM_MOVEABLE` here does not mean what it means to `LocalAlloc`. On a fixed
/// block it is the caller's permission to *move* the block, and the host was
/// measured returning an ordinary pointer with the old contents intact from
/// `LocalReAlloc(fixed, 4096, LMEM_MOVEABLE)`. Without it the block may not
/// move, so this passes `in_place_only` to the allocator and answers `NULL` /
/// `ERROR_NOT_ENOUGH_MEMORY` when it cannot grow where it stands. That is the
/// failing direction — the host's own allocator can often absorb its
/// neighbour and succeed — and it is the same trade
/// [`HeapAllocator::reallocate`](super::heap::HeapAllocator::reallocate)
/// already documents for `HEAP_REALLOC_IN_PLACE_ONLY`.
fn reallocate(call: &mut ApiCall<'_>, family: Family) -> Result<u64> {
    let handle = call.arg(0)?;
    let bytes = call.arg(1)?;
    let flags = call.arg(2)?;

    if flags & !(family.valid_flags() | LMEM_MODIFY) != 0 {
        call.set_last_error(ERROR_INVALID_PARAMETER)?;
        return Ok(0);
    }
    if flags & LMEM_MODIFY != 0 {
        return Err(call.fail(format!(
            "LMEM_MODIFY ({:#06x}) asks {}ReAlloc to change the block's *type* rather than its \
             size, which only means anything for the movable blocks this module refuses to hand \
             out in the first place",
            LMEM_MODIFY,
            family.prefix()
        )));
    }
    if handle == 0 {
        // The host answers a null handle with ERROR_INVALID_PARAMETER rather
        // than the C `realloc` convention of allocating. Answering with a block
        // would hand the guest something it never asked for and will never free.
        call.set_last_error(ERROR_INVALID_PARAMETER)?;
        return Ok(0);
    }
    if !call.state().heap.is_live(handle) {
        return Err(call.refuse(
            super::ShimRefusalReason::NotALiveBlock,
            format!(
                "{:#x} is not a live block of this heap, so {}ReAlloc has nothing to resize",
                handle,
                family.prefix()
            ),
        ));
    }

    let zero = flags & LMEM_ZEROINIT != 0;
    let in_place_only = flags & LMEM_MOVEABLE == 0;
    let (engine, state) = call.split();
    match state
        .heap
        .reallocate(engine, handle, bytes, zero, in_place_only)?
    {
        Some(address) => Ok(address),
        None => {
            call.set_last_error(ERROR_NOT_ENOUGH_MEMORY)?;
            Ok(0)
        }
    }
}

/// `HLOCAL LocalReAlloc(HLOCAL hMem, SIZE_T uBytes, UINT uFlags)`.
pub fn local_realloc(call: &mut ApiCall<'_>) -> Result<u64> {
    reallocate(call, Family::Local)
}

/// `HGLOBAL GlobalReAlloc(HGLOBAL hMem, SIZE_T dwBytes, UINT uFlags)`.
pub fn global_realloc(call: &mut ApiCall<'_>) -> Result<u64> {
    reallocate(call, Family::Global)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_two_masks_differ_on_exactly_the_three_bits_the_host_differed_on() {
        // Walked bit by bit against the host: 0x1000, 0x2000 and 0x4000 are a
        // block from GlobalAlloc and ERROR_INVALID_PARAMETER from LocalAlloc.
        assert_eq!(GLOBAL_VALID_FLAGS & !LOCAL_VALID_FLAGS, 0x7000);
        // And both reject these two, so neither mask may grow to cover them.
        for rejected in [LMEM_MODIFY, 0x8000] {
            assert_eq!(LOCAL_VALID_FLAGS & rejected, 0);
            assert_eq!(GLOBAL_VALID_FLAGS & rejected, 0);
        }
    }

    #[test]
    fn every_flag_bit_the_host_was_asked_about_lands_where_it_landed_there() {
        // Each row is one measured `LocalAlloc(flag, 16)` /
        // `GlobalAlloc(flag, 16)` pair.
        let measured: [(u64, bool, bool); 15] = [
            //  flag,  local ok, global ok
            (0x0000, true, true),
            (0x0002, true, true),
            (0x0010, true, true),
            (0x0020, true, true),
            (0x0040, true, true),
            (0x0080, false, false),
            (0x0100, true, true),
            (0x0200, true, true),
            (0x0400, true, true),
            (0x0800, true, true),
            (0x0F00, true, true),
            (0x1000, false, true),
            (0x2000, false, true),
            (0x4000, false, true),
            (0x8000, false, false),
        ];
        for (flag, local_ok, global_ok) in measured {
            assert_eq!(
                alloc_request(Family::Local, flag) != AllocRequest::InvalidFlags,
                local_ok,
                "LocalAlloc({flag:#06x})"
            );
            assert_eq!(
                alloc_request(Family::Global, flag) != AllocRequest::InvalidFlags,
                global_ok,
                "GlobalAlloc({flag:#06x})"
            );
        }
    }

    #[test]
    fn moveable_is_refused_before_zeroinit_is_honoured() {
        // LPTR is LMEM_FIXED|LMEM_ZEROINIT and is the ordinary zeroed request.
        assert_eq!(
            alloc_request(Family::Local, LMEM_ZEROINIT),
            AllocRequest::Fixed { zero: true }
        );
        assert_eq!(
            alloc_request(Family::Local, 0),
            AllocRequest::Fixed { zero: false }
        );
        // GHND / LHND is LMEM_MOVEABLE|LMEM_ZEROINIT, and the zeroing does not
        // make the handle a pointer.
        assert_eq!(
            alloc_request(Family::Local, LMEM_MOVEABLE | LMEM_ZEROINIT),
            AllocRequest::Moveable
        );
        // An invalid bit wins over both, which is the order the host takes them
        // in: LocalAlloc(0x1000|LMEM_ZEROINIT) is ERROR_INVALID_PARAMETER.
        assert_eq!(
            alloc_request(Family::Local, 0x1000 | LMEM_ZEROINIT),
            AllocRequest::InvalidFlags
        );
    }
}
