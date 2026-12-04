//! The CRT memory, allocation and string block: `memset`, `memcpy`, `memmove`,
//! `memcmp`, `memcpy_s`, the `malloc` four, and the narrow and wide string
//! comparisons and searches.
//!
//! `memset` is the largest non-Rust call-site count in the whole sample —
//! 16,834 anchored sites across 77 of 101 binaries — and fifth by *depth*,
//! with 5,251 of 43,371 entry points reaching it within three calls. `memcpy`
//! is sixth. They are also the cheapest correct shims in the ranking: a
//! read/write loop, no handle table, no state, no policy. And they are what a
//! string-decryption routine calls, which is this crate's own worked example.
//!
//! # Chunked at the page, because the memory layer commits at the page
//!
//! Nothing here allocates a host buffer the size of the guest's request. A
//! copy moves at most `CHUNK` bytes at a time, so `memcpy(dst, src, 1 << 30)`
//! costs one page of host memory rather than a gigabyte, and a fault partway
//! through is reported at the address that faulted.
//!
//! Each *store* also stops at the next page boundary, and that is a correctness
//! rule rather than a tuning choice. `MemoryTrait::write` is all-or-nothing —
//! a store that cannot finish must not start — and `CowMemory`, which is what
//! [`GuestEngine`] writes through, decides that per page. A 4096-byte store at
//! a guest-chosen, therefore unaligned, address straddles two pages, so a
//! `memset` that runs off the end of its mapping used to commit **none** of the
//! chunk containing the boundary: up to 4,095 bytes a real `rep stosb` would
//! have written were silently not written, and a guest whose handler caught the
//! fault and read its own buffer saw them missing. Cutting at the page puts
//! every store inside one region again, which restores the byte semantics and
//! costs fewer region lookups rather than more — see `step_to_page_end`.
//!
//! The *reads* are not cut: `read` walks regions, transfers what it can and
//! reports what it could not, so a straddling read is already honest and
//! splitting it would only cost lookups.
//!
//! # Return values, measured
//!
//! `memset`, `memcpy` and `memmove` return their destination pointer.
//! `memcmp` and `wcscmp` return **-1, 0 or 1** on this host's UCRT rather than
//! the byte difference — a normalisation the C standard permits and does not
//! require, so it was measured rather than assumed — and both compare
//! *unsigned*: `0x80` sorts above `0x01`, and the wide unit `0xFFFF` above
//! `0x0001`.
//!
//! # `memcpy_s`, and the failure path that kills the process
//!
//! Its constraint violations were measured with a thread-local
//! invalid-parameter handler installed, because with the *default* handler the
//! host does not return at all — the probe process died on the first bad call.
//! With one installed the host returns `EINVAL` (22) for a null pointer and
//! `ERANGE` (34) when the destination is too small, and in both cases **zeroes
//! the whole destination buffer** first. `count == 0` succeeds and touches
//! nothing, even when both pointers are null.
//!
//! # Overlap
//!
//! `memmove` handles it, and copies backwards when it has to. `memcpy` with
//! overlapping regions is undefined on the host — its SSE implementation
//! produces whatever it produces — so there is no host answer to compare
//! against, and this one copies forwards without complaint. That is the same
//! call the oracle already makes about `HeapFree` of a pointer the heap never
//! handed out.
//!
//! # The CRT allocator *is* the process heap, and `malloc(0)` is one byte
//!
//! Measured, not assumed: `HeapSize(GetProcessHeap(), 0, malloc(24))` answers
//! `24` on this host, so the UCRT's allocator and `HeapAlloc` hand out of the
//! same heap and a guest may mix them. This module therefore allocates from the
//! same [`HeapAllocator`](super::heap::HeapAllocator) everything else uses.
//!
//! Two of its rules are *not* the ones the heap family follows, and both were
//! taken from the host:
//!
//! - **`malloc(0)` and `calloc(0, 0)` allocate one byte**, not zero: `_msize`
//!   and `HeapSize` both report `1`. `LocalAlloc(LMEM_FIXED, 0)` by contrast
//!   reports `0`, which is why the rounding lives here and not in the
//!   allocator.
//! - **`realloc(p, 0)` frees `p` and returns `NULL`.** That is the UCRT's
//!   answer, and it is the opposite of `HeapReAlloc(h, 0, p, 0)`, which returns
//!   a live zero-byte block. A shim that returned a block here would leave the
//!   guest a pointer it believes it already released.
//!
//! `realloc(NULL, n)` is `malloc(n)`; a failing `realloc` returns `NULL` and
//! **leaves the original block live and untouched**, which the allocator
//! already guarantees and which the host was measured doing.
//!
//! `_callnewh` answers `0`: with no `new` handler installed the host's returns
//! `0` for every size, including a size no heap could service.
//!
//! # The comparison functions do not all normalise, and the split is not where
//! # it looks like it should be
//!
//! Three of the eight return **-1, 0 or 1** — `strcmp`, **`strncmp`** and
//! `wcscmp`. The other five return the **raw difference of the first differing
//! unit, compared unsigned** — `wcsncmp`, `_stricmp`, `_strnicmp`, `_wcsicmp`,
//! `_wcsnicmp`. Measured on this host:
//!
//! ```text
//! strcmp("a", "z")            -1     wcscmp(U+FFFF, U+0001)          1
//! strncmp("a", "z", 1)        -1     wcsncmp(U+FFFF, U+0001, 1)  65534
//! _stricmp("a", "z")         -25     _wcsicmp(U+FFFF, U+0001)    65534
//! _strnicmp("a", "z", 1)     -25     _wcsnicmp(U+FFFF, U+0001, 1) 65534
//! ```
//!
//! **`strncmp` normalises and `wcsncmp` does not**, which is the row nobody
//! would guess: the two functions are the same algorithm at two widths and
//! their answers are shaped differently. A guest that branches on the *sign*
//! cannot tell the two conventions apart; one that stores the result, or that
//! computes an index from it, can.
//!
//! ## How this was nearly got wrong, recorded because it is the fourth time
//!
//! The first measurement said `strncmp("a", "z", 1)` was `-25`, and the shim
//! was written to return `-25`. It was not the CRT's answer: the probe called
//! `strncmp` with a **literal** count, and LLVM rewrites `strncmp(a, b, 1)`
//! into a byte subtraction rather than emitting the call. The bug was in the
//! *reference*, not in the subject — the same shape as the two the plan already
//! records for the coverage tool, where a REX-prefixed opcode and a
//! branch-seeded call graph each produced a publishable-looking number.
//! `winapi_host_oracle.rs` caught it on the first run, because its counts come
//! out of a loop variable and cannot be folded. Every row of the table above
//! now survives `black_box` on both pointers and the count, in debug and in
//! release.
//!
//! ## Case folding is ASCII-only, and it folds *down*
//!
//! `_wcsicmp` is not a Unicode comparison in the C locale this emulator
//! models. Measured, one code point at a time:
//!
//! ```text
//! 'A' vs 'a'                 0     U+00C0 vs U+00E0        -32   (unfolded)
//! 'Z' vs 'z'                 0     U+0100 vs U+0101         -1   (unfolded)
//! '[' vs '{'               -32     U+0410 vs U+0430        -32   (unfolded)
//! ```
//!
//! Only `A`-`Z` fold. And the fold is to *lower* case, which the ordering of
//! the punctuation between the two ASCII cases settles: `_stricmp("_", "a")` is
//! `-2` (`0x5F - 0x61`), where folding up would have given `+30`
//! (`0x5F - 0x41`). The same measurement was taken for `_wcsicmp`, and it
//! agrees.
//!
//! # Every scan is bounded
//!
//! A guest hands these functions raw pointers, and a `strlen` of a pointer that
//! is not a string would otherwise walk the address space until it faulted —
//! or, in an emulator with a large mapped region, not fault at all. Each scan
//! stops after [`MAX_SCAN_UNITS`] and the call then fails naming the pointer,
//! which is the same call [`compare_wide`] already makes. The bound is much
//! larger than `read_c_string`'s because these run over guest *data* — a
//! decrypted buffer — rather than over a DLL name.

use remu64::Result;
#[cfg(test)]
use remu64::memory::MemoryTrait;

use crate::syscall::GuestEngine;

/// How much of a copy or compare crosses the host at once.
///
/// One page, and the equality is load-bearing rather than tidy: every *write*
/// below is cut at the next page boundary, so a chunk can never be larger than
/// a page and this buffer can never be too small for one. The assertion under
/// it is what keeps the two numbers together if either moves.
const CHUNK: usize = PAGE as usize;

/// The granule the memory layer commits in, and therefore the granule these
/// helpers write in.
///
/// [`GuestEngine`] is `Engine<CowMemory<VmMemory>>` at the default page size,
/// and `CowMemory::write` refuses or commits **a whole store** — its
/// preparation walk is per page, so a store that stays inside one page is
/// served by one overlay region and cannot be half-refused. Cutting at this
/// boundary is therefore what makes "the bytes before the fault land" true
/// again; see [`step_to_page_end`].
const PAGE: u64 = remu64::DEFAULT_PAGE_SIZE;

const _: () = assert!(
    CHUNK as u64 == PAGE,
    "the copy buffer has to hold a whole page, because that is the largest chunk the splitters emit"
);

/// The largest step starting at `address` that stays inside one page, capped at
/// the `remaining` bytes.
///
/// Never zero for a non-zero `remaining`: `address` is at most `PAGE - 1` bytes
/// into its page, so the distance to the next boundary is at least one.
fn step_to_page_end(address: u64, remaining: u64) -> usize {
    let to_page_end = PAGE - (address & (PAGE - 1));
    remaining.min(to_page_end) as usize
}

/// The largest step *ending* at `end` (exclusive) that stays inside one page,
/// capped at the `remaining` bytes — the backward twin of
/// [`step_to_page_end`].
///
/// `end` is the exclusive end of the bytes still to copy, so `end - 1` is the
/// last byte this step will write and the page it lives in is the one the step
/// must not leave.
fn step_from_page_start(end: u64, remaining: u64) -> usize {
    let page_start = (end - 1) & !(PAGE - 1);
    remaining.min(end - page_start) as usize
}

/// `EINVAL`, the `errno_t` `memcpy_s` returns for a null pointer.
pub const EINVAL: u64 = 22;

/// `ERANGE`, the `errno_t` `memcpy_s` returns when the destination is too
/// small.
pub const ERANGE: u64 = 34;

/// Fill `count` bytes at `destination` with `value`.
///
/// Each store stops at the next page boundary, so a fill that runs off the end
/// of a mapping writes every byte below the boundary and then faults — which is
/// what `rep stosb` does, and what this stopped doing when
/// [`MemoryTrait::write`](remu64::memory::MemoryTrait::write) became all-or-nothing.
pub fn fill(engine: &mut GuestEngine, destination: u64, value: u8, count: u64) -> Result<()> {
    let block = [value; CHUNK];
    let mut done = 0u64;
    while done < count {
        let step = step_to_page_end(destination + done, count - done);
        super::probe_work::write(engine, destination + done, &block[..step])?;
        done += step as u64;
    }
    Ok(())
}

/// Copy `count` bytes from `source` to `destination`, low addresses first.
///
/// The step is cut at the **destination's** next page boundary, for the reason
/// [`fill`] gives: the read walks regions and reports what it could not fetch
/// without pretending to have fetched it, while the write is the side that
/// commits or refuses as a whole.
pub fn copy_forward(
    engine: &mut GuestEngine,
    destination: u64,
    source: u64,
    count: u64,
) -> Result<()> {
    let mut block = [0u8; CHUNK];
    let mut done = 0u64;
    while done < count {
        let step = step_to_page_end(destination + done, count - done);
        super::probe_work::read(engine, source + done, &mut block[..step])?;
        super::probe_work::write(engine, destination + done, &block[..step])?;
        done += step as u64;
    }
    Ok(())
}

/// Copy `count` bytes from `source` to `destination`, high addresses first.
///
/// Cut at the destination's page boundaries like [`copy_forward`], but from the
/// top down: the boundary this direction meets last is the *low* one, and the
/// bytes above it have to land before it is reached.
fn copy_backward(
    engine: &mut GuestEngine,
    destination: u64,
    source: u64,
    count: u64,
) -> Result<()> {
    let mut block = [0u8; CHUNK];
    let mut left = count;
    while left > 0 {
        let step = step_from_page_start(destination + left, left);
        left -= step as u64;
        super::probe_work::read(engine, source + left, &mut block[..step])?;
        super::probe_work::write(engine, destination + left, &block[..step])?;
    }
    Ok(())
}

/// Copy that survives overlap, choosing its direction the way `memmove` does.
pub fn copy_overlapping(
    engine: &mut GuestEngine,
    destination: u64,
    source: u64,
    count: u64,
) -> Result<()> {
    if destination > source && destination - source < count {
        copy_backward(engine, destination, source, count)
    } else {
        copy_forward(engine, destination, source, count)
    }
}

/// Compare `count` bytes, unsigned, normalised to -1 / 0 / 1 as this host's
/// UCRT does.
pub fn compare(engine: &GuestEngine, left: u64, right: u64, count: u64) -> Result<i64> {
    let mut a = [0u8; CHUNK];
    let mut b = [0u8; CHUNK];
    let mut done = 0u64;
    while done < count {
        let step = (count - done).min(CHUNK as u64) as usize;
        super::probe_work::read(engine, left + done, &mut a[..step])?;
        super::probe_work::read(engine, right + done, &mut b[..step])?;
        for i in 0..step {
            if a[i] != b[i] {
                return Ok(if a[i] < b[i] { -1 } else { 1 });
            }
        }
        done += step as u64;
    }
    Ok(0)
}

/// The longest wide string `wcscmp` will walk before deciding neither pointer
/// is a string. Lives in the ceilings registry since wave 6 (D7); re-exported
/// here.
pub use crate::limits::MAX_WIDE_COMPARE_UNITS;

/// Compare two NUL-terminated UTF-16 strings, unsigned by code unit,
/// normalised to -1 / 0 / 1.
///
/// `None` when neither string terminated inside [`MAX_WIDE_COMPARE_UNITS`],
/// which the caller turns into a loud failure: on the host that call reads
/// until it faults or finds a zero, and an emulator that answered "equal" for
/// two runaway pointers would be inventing the one thing the guest asked.
pub fn compare_wide(engine: &GuestEngine, left: u64, right: u64) -> Result<Option<i64>> {
    for step in 0..MAX_WIDE_COMPARE_UNITS {
        let a = super::probe_work::read_u16(engine, left + 2 * step)?;
        let b = super::probe_work::read_u16(engine, right + 2 * step)?;
        if a != b {
            return Ok(Some(if a < b { -1 } else { 1 }));
        }
        if a == 0 {
            return Ok(Some(0));
        }
    }
    Ok(None)
}

/// What `memcpy_s` should do with this argument list, decided before anything
/// is written.
///
/// Split out from the handler so the ordering of the three checks — which the
/// host settles and a reading of the standard does not — is one testable
/// function rather than a chain of early returns inside an I/O path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopySafe {
    /// Nothing to do and nothing to check: `count == 0` succeeds even with two
    /// null pointers. Measured.
    Nothing,
    /// Copy `count` bytes and return zero.
    Copy,
    /// Return the error, having first zeroed `zero` bytes at the destination.
    /// `zero` is `None` when the destination pointer is itself null and there
    /// is nothing that can be zeroed.
    Refuse {
        /// The `errno_t` to return — `EINVAL` or `ERANGE`, which the caller
        /// distinguishes.
        error: u64,
        /// Bytes to zero at the destination before returning, or `None` when
        /// the destination pointer is null. `memcpy_s` clears the destination
        /// buffer on a refusal so a caller cannot read stale contents and
        /// mistake them for output.
        zero: Option<u64>,
    },
}

/// The rule `memcpy_s` follows, measured against a UCRT with a thread-local
/// invalid-parameter handler installed.
pub fn memcpy_s_rule(destination: u64, destination_size: u64, source: u64, count: u64) -> CopySafe {
    if count == 0 {
        return CopySafe::Nothing;
    }
    if destination == 0 {
        return CopySafe::Refuse {
            error: EINVAL,
            zero: None,
        };
    }
    if source == 0 {
        return CopySafe::Refuse {
            error: EINVAL,
            zero: Some(destination_size),
        };
    }
    if destination_size < count {
        return CopySafe::Refuse {
            error: ERANGE,
            zero: Some(destination_size),
        };
    }
    CopySafe::Copy
}

// ---------------------------------------------------------------------------
// The handlers.
// ---------------------------------------------------------------------------

use super::ApiCall;

/// `void *memset(void *dest, int c, size_t count)`.
pub fn memset(call: &mut ApiCall<'_>) -> Result<u64> {
    let destination = call.arg(0)?;
    let value = call.arg_u32(1)? as u8;
    let count = call.arg(2)?;
    fill(call.engine(), destination, value, count)?;
    Ok(destination)
}

/// `void *memcpy(void *dest, const void *src, size_t count)`.
pub fn memcpy(call: &mut ApiCall<'_>) -> Result<u64> {
    let destination = call.arg(0)?;
    let source = call.arg(1)?;
    let count = call.arg(2)?;
    copy_forward(call.engine(), destination, source, count)?;
    Ok(destination)
}

/// `void *memmove(void *dest, const void *src, size_t count)`.
pub fn memmove(call: &mut ApiCall<'_>) -> Result<u64> {
    let destination = call.arg(0)?;
    let source = call.arg(1)?;
    let count = call.arg(2)?;
    copy_overlapping(call.engine(), destination, source, count)?;
    Ok(destination)
}

/// `int memcmp(const void *lhs, const void *rhs, size_t count)`.
///
/// The result is sign-extended into RAX because the C return type is `int`:
/// a `-1` has to read as `0xFFFFFFFF` in EAX, and a caller that widens EAX
/// with `movsxd` has to see `-1` in RAX too.
pub fn memcmp(call: &mut ApiCall<'_>) -> Result<u64> {
    let left = call.arg(0)?;
    let right = call.arg(1)?;
    let count = call.arg(2)?;
    let order = compare(call.engine_ref(), left, right, count)?;
    Ok(order as u64)
}

/// `int wcscmp(const wchar_t *lhs, const wchar_t *rhs)`.
pub fn wcscmp(call: &mut ApiCall<'_>) -> Result<u64> {
    let left = call.arg(0)?;
    let right = call.arg(1)?;
    match compare_wide(call.engine_ref(), left, right)? {
        Some(order) => Ok(order as u64),
        None => Err(call.fail(format!(
            "neither of the wide strings at {:#x} and {:#x} terminated within {} code units, so \
             this is not a pair of strings and there is no comparison to report",
            left, right, MAX_WIDE_COMPARE_UNITS
        ))),
    }
}

/// `errno_t memcpy_s(void *dest, rsize_t destSize, const void *src, rsize_t count)`.
pub fn memcpy_s(call: &mut ApiCall<'_>) -> Result<u64> {
    let destination = call.arg(0)?;
    let destination_size = call.arg(1)?;
    let source = call.arg(2)?;
    let count = call.arg(3)?;
    match memcpy_s_rule(destination, destination_size, source, count) {
        CopySafe::Nothing => Ok(0),
        CopySafe::Copy => {
            copy_forward(call.engine(), destination, source, count)?;
            Ok(0)
        }
        CopySafe::Refuse { error, zero } => {
            if let Some(bytes) = zero {
                fill(call.engine(), destination, 0, bytes)?;
            }
            Ok(error)
        }
    }
}

// ---------------------------------------------------------------------------
// Allocation.
// ---------------------------------------------------------------------------

/// `void *malloc(size_t size)`.
///
/// `size == 0` allocates **one** byte, which is what this host does: `_msize`
/// and `HeapSize` both report 1 for `malloc(0)`. A guest that sizes a copy from
/// the block it just allocated therefore gets the host's number.
pub fn malloc(call: &mut ApiCall<'_>) -> Result<u64> {
    let bytes = call.arg(0)?;
    allocate(call, bytes.max(1), false)
}

/// `void *calloc(size_t count, size_t size)`.
///
/// The product is checked: `calloc(SIZE_MAX/2, 2)` must answer `NULL` rather
/// than wrap to a small allocation the guest then writes past the end of.
pub fn calloc(call: &mut ApiCall<'_>) -> Result<u64> {
    let count = call.arg(0)?;
    let size = call.arg(1)?;
    let Some(bytes) = count.checked_mul(size) else {
        return Ok(0);
    };
    allocate(call, bytes.max(1), true)
}

/// The half of [`malloc`] and [`calloc`] that talks to the heap.
fn allocate(call: &mut ApiCall<'_>, bytes: u64, zero: bool) -> Result<u64> {
    let (engine, state) = call.split();
    Ok(state.heap.allocate(engine, bytes, zero)?.unwrap_or(0))
}

/// `void free(void *block)`.
///
/// `free(NULL)` is a no-op that returns. A pointer this heap never handed out
/// fails loudly, for the reason `HeapFree` gives: on the host it is heap
/// corruption rather than a documented failure, so there is no answer to copy.
pub fn free(call: &mut ApiCall<'_>) -> Result<u64> {
    let block = call.arg(0)?;
    if block == 0 {
        return Ok(0);
    }
    if call.state_mut().heap.free(block) {
        Ok(0)
    } else {
        Err(call.refuse(
            super::ShimRefusalReason::NotALiveBlock,
            format!(
                "{:#x} is not a live block of this heap — a double free, an interior pointer, or a \
             pointer from somewhere else",
                block
            ),
        ))
    }
}

/// `void *realloc(void *block, size_t size)`.
///
/// Three rules, all measured, and two of them are the opposite of
/// `HeapReAlloc`'s: a null block **allocates**, and a zero size **frees and
/// answers NULL**. A failure answers `NULL` with the original block still live,
/// which the allocator guarantees.
pub fn realloc(call: &mut ApiCall<'_>) -> Result<u64> {
    let block = call.arg(0)?;
    let bytes = call.arg(1)?;

    if block == 0 {
        return allocate(call, bytes.max(1), false);
    }
    if !call.state().heap.is_live(block) {
        return Err(call.refuse(
            super::ShimRefusalReason::NotALiveBlock,
            format!(
                "{:#x} is not a live block of this heap, so there is nothing to reallocate — an \
             interior pointer, one already freed, or one from somewhere else",
                block
            ),
        ));
    }
    if bytes == 0 {
        call.state_mut().heap.free(block);
        return Ok(0);
    }

    let (engine, state) = call.split();
    Ok(state
        .heap
        .reallocate(engine, block, bytes, false, false)?
        .unwrap_or(0))
}

/// `int _callnewh(size_t size)`.
///
/// Zero, for every size. The host's answer with no `new` handler installed, and
/// there is no way to install one here: `_set_new_handler` would have to call
/// back into guest code.
pub fn callnewh(call: &mut ApiCall<'_>) -> Result<u64> {
    let _ = call.arg(0)?;
    Ok(0)
}

/// `void _lock_locales(void)` and `void _unlock_locales(void)`.
///
/// No-ops, and for the reason the SRW locks are: a single-fibre emulator has
/// exactly one thread of control, so a lock that exists to keep two of them out
/// of the UCRT's locale table can never be contended and has nothing to record.
/// Unlike a critical section there is no *structure* a guest can read back —
/// these take no arguments and return nothing — so there is no observable state
/// a no-op could get wrong.
///
/// They are here rather than refused because the depth ranking puts them at
/// 1,421 and 1,405 entry points: the UCRT's locale-sensitive entry points all
/// pass through them.
pub fn lock_locales(_call: &mut ApiCall<'_>) -> Result<u64> {
    Ok(0)
}

// ---------------------------------------------------------------------------
// Strings: the scan bound, the fold, and the walkers.
// ---------------------------------------------------------------------------

/// How far any of the scanning functions below will walk before deciding the
/// pointer it was given is not a string. Lives in the ceilings registry since
/// wave 6 (D7); re-exported here.
pub use crate::limits::MAX_SCAN_UNITS;

/// The case fold `_stricmp` and `_wcsicmp` apply, measured one code point at a
/// time on the host: **`A`-`Z` only, and downward**.
///
/// Taking `u32` so the narrow and wide forms share it — a byte widens without
/// changing any answer, because nothing above `0x5A` folds.
pub fn fold_case(unit: u32) -> u32 {
    if (0x41..=0x5A).contains(&unit) {
        unit + 0x20
    } else {
        unit
    }
}

/// The width one of these functions walks in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Width {
    Byte,
    Wide,
}

impl Width {
    pub(super) fn stride(self) -> u64 {
        match self {
            Width::Byte => 1,
            Width::Wide => 2,
        }
    }

    pub(super) fn read(self, engine: &GuestEngine, address: u64) -> Result<u32> {
        match self {
            Width::Byte => Ok(u32::from(super::probe_work::read_u8(engine, address)?)),
            Width::Wide => Ok(u32::from(super::probe_work::read_u16(engine, address)?)),
        }
    }
}

/// The number of units before the terminator at `pointer`, or `None` when
/// nothing terminated within [`MAX_SCAN_UNITS`].
fn scan_length(engine: &GuestEngine, width: Width, pointer: u64) -> Result<Option<u64>> {
    for index in 0..MAX_SCAN_UNITS {
        if width.read(engine, pointer + index * width.stride())? == 0 {
            return Ok(Some(index));
        }
    }
    Ok(None)
}

/// Compare two strings unit by unit, unsigned, returning the **raw difference**
/// of the first pair that differs.
///
/// `limit` is `strncmp`'s count; `None` is the unbounded form, which stops at
/// the first terminator. `fold` applies [`fold_case`] to both sides. `None` is
/// returned when neither string terminated within [`MAX_SCAN_UNITS`], which the
/// caller turns into a loud failure.
fn compare_strings(
    engine: &GuestEngine,
    width: Width,
    left: u64,
    right: u64,
    limit: Option<u64>,
    fold: bool,
) -> Result<Option<i64>> {
    let stride = width.stride();
    let ceiling = limit.unwrap_or(MAX_SCAN_UNITS).min(MAX_SCAN_UNITS);
    for index in 0..ceiling {
        let a = width.read(engine, left + index * stride)?;
        let b = width.read(engine, right + index * stride)?;
        let (a, b) = if fold {
            (fold_case(a), fold_case(b))
        } else {
            (a, b)
        };
        if a != b {
            return Ok(Some(i64::from(a) - i64::from(b)));
        }
        if a == 0 {
            return Ok(Some(0));
        }
    }
    // A count that ran out is "equal so far", which is the answer; a scan that
    // ran out of *bound* without a terminator is not.
    match limit {
        Some(count) if count <= MAX_SCAN_UNITS => Ok(Some(0)),
        _ => Ok(None),
    }
}

/// The address of the first (or last) `unit` in the string at `pointer`,
/// terminator included, or `Ok(Some(0))` for no match.
///
/// The terminator is part of the search on purpose: `strchr(s, 0)` returns a
/// pointer to it, measured.
fn search_unit(
    engine: &GuestEngine,
    width: Width,
    pointer: u64,
    unit: u32,
    last: bool,
) -> Result<Option<u64>> {
    let stride = width.stride();
    let mut found = 0u64;
    for index in 0..MAX_SCAN_UNITS {
        let address = pointer + index * stride;
        let value = width.read(engine, address)?;
        if value == unit && (last || found == 0) {
            found = address;
            if !last {
                return Ok(Some(found));
            }
        }
        if value == 0 {
            return Ok(Some(found));
        }
    }
    Ok(None)
}

/// The address of the first occurrence of the string at `needle` inside the one
/// at `haystack`, or `Ok(Some(0))` for no match.
///
/// An empty needle answers `haystack`, measured.
fn search_string(
    engine: &GuestEngine,
    width: Width,
    haystack: u64,
    needle: u64,
) -> Result<Option<u64>> {
    let stride = width.stride();
    let (Some(hay_len), Some(needle_len)) = (
        scan_length(engine, width, haystack)?,
        scan_length(engine, width, needle)?,
    ) else {
        return Ok(None);
    };
    if needle_len == 0 {
        return Ok(Some(haystack));
    }
    if needle_len > hay_len {
        return Ok(Some(0));
    }
    for start in 0..=(hay_len - needle_len) {
        let mut matched = true;
        for offset in 0..needle_len {
            if width.read(engine, haystack + (start + offset) * stride)?
                != width.read(engine, needle + offset * stride)?
            {
                matched = false;
                break;
            }
        }
        if matched {
            return Ok(Some(haystack + start * stride));
        }
    }
    Ok(Some(0))
}

// ---------------------------------------------------------------------------
// Strings: the handlers.
// ---------------------------------------------------------------------------

/// The failure a scan that never terminated produces, phrased the same way for
/// every function that can hit it.
pub(super) fn runaway(call: &ApiCall<'_>, pointer: u64) -> remu64::EmulatorError {
    call.fail(format!(
        "no terminator within {} units of {:#x}, so this is not a string and there is no answer \
         to report",
        MAX_SCAN_UNITS, pointer
    ))
}

/// `size_t strlen(const char *s)`.
pub fn strlen(call: &mut ApiCall<'_>) -> Result<u64> {
    let s = call.arg(0)?;
    match scan_length(call.engine_ref(), Width::Byte, s)? {
        Some(length) => Ok(length),
        None => Err(runaway(call, s)),
    }
}

/// `size_t wcslen(const wchar_t *s)`.
pub fn wcslen(call: &mut ApiCall<'_>) -> Result<u64> {
    let s = call.arg(0)?;
    match scan_length(call.engine_ref(), Width::Wide, s)? {
        Some(length) => Ok(length),
        None => Err(runaway(call, s)),
    }
}

/// `lstrlen` catches its own access violation, so what cannot be read has
/// length 0, the null pointer included.
fn lstrlen(call: &mut ApiCall<'_>, width: Width) -> Result<u64> {
    use remu64::EmulatorError::{PermissionDenied, UnmappedMemory};
    let s = call.arg(0)?;
    match scan_length(call.engine_ref(), width, s) {
        Ok(Some(length)) => Ok(length),
        Ok(None) => Err(runaway(call, s)),
        Err(UnmappedMemory { .. } | PermissionDenied { .. }) => Ok(0),
        Err(error) => Err(error),
    }
}

/// `int lstrlenA(LPCSTR lpString)`.
pub fn lstrlen_a(call: &mut ApiCall<'_>) -> Result<u64> {
    lstrlen(call, Width::Byte)
}

/// `int lstrlenW(LPCWSTR lpString)`.
pub fn lstrlen_w(call: &mut ApiCall<'_>) -> Result<u64> {
    lstrlen(call, Width::Wide)
}

/// The shape every comparison handler below has: read two pointers and an
/// optional count, walk, and sign-extend the answer into RAX because the C
/// return type is `int`.
fn compare_handler(
    call: &mut ApiCall<'_>,
    width: Width,
    limit: Option<u64>,
    fold: bool,
    normalise: bool,
) -> Result<u64> {
    let left = call.arg(0)?;
    let right = call.arg(1)?;
    match compare_strings(call.engine_ref(), width, left, right, limit, fold)? {
        Some(difference) => Ok(if normalise {
            difference.signum() as u64
        } else {
            difference as u64
        }),
        None => Err(runaway(call, left)),
    }
}

/// `int strcmp(const char *a, const char *b)` — normalised to -1 / 0 / 1.
pub fn strcmp(call: &mut ApiCall<'_>) -> Result<u64> {
    compare_handler(call, Width::Byte, None, false, true)
}

/// `int strncmp(const char *a, const char *b, size_t n)` — normalised to
/// -1 / 0 / 1, unlike its wide twin [`wcsncmp`]. Measured, twice.
pub fn strncmp(call: &mut ApiCall<'_>) -> Result<u64> {
    let count = call.arg(2)?;
    compare_handler(call, Width::Byte, Some(count), false, true)
}

/// `int _stricmp(const char *a, const char *b)` — ASCII fold, raw difference.
pub fn stricmp(call: &mut ApiCall<'_>) -> Result<u64> {
    compare_handler(call, Width::Byte, None, true, false)
}

/// `int _strnicmp(const char *a, const char *b, size_t n)`.
pub fn strnicmp(call: &mut ApiCall<'_>) -> Result<u64> {
    let count = call.arg(2)?;
    compare_handler(call, Width::Byte, Some(count), true, false)
}

/// `int wcsncmp(const wchar_t *a, const wchar_t *b, size_t n)` — the raw
/// difference, which for wide units reaches 65,534.
///
/// **Not** normalised, where the narrow [`strncmp`] is. The oracle compares the
/// exact integer for both, which is the only way that row is visible.
pub fn wcsncmp(call: &mut ApiCall<'_>) -> Result<u64> {
    let count = call.arg(2)?;
    compare_handler(call, Width::Wide, Some(count), false, false)
}

/// `int _wcsicmp(const wchar_t *a, const wchar_t *b)`.
pub fn wcsicmp(call: &mut ApiCall<'_>) -> Result<u64> {
    compare_handler(call, Width::Wide, None, true, false)
}

/// `int _wcsnicmp(const wchar_t *a, const wchar_t *b, size_t n)`.
pub fn wcsnicmp(call: &mut ApiCall<'_>) -> Result<u64> {
    let count = call.arg(2)?;
    compare_handler(call, Width::Wide, Some(count), true, false)
}

/// The shape of `strchr`/`strrchr`/`wcschr`/`wcsrchr`.
fn search_unit_handler(call: &mut ApiCall<'_>, width: Width, last: bool) -> Result<u64> {
    let pointer = call.arg(0)?;
    // The C parameter is `int` for the narrow forms and `wchar_t` for the wide
    // ones, and the host converts before comparing: `strchr(s, 0x16F)` finds
    // `'o'`. Measured, both widths.
    let unit = match width {
        Width::Byte => u32::from(call.arg(1)? as u8),
        Width::Wide => u32::from(call.arg(1)? as u16),
    };
    match search_unit(call.engine_ref(), width, pointer, unit, last)? {
        Some(address) => Ok(address),
        None => Err(runaway(call, pointer)),
    }
}

/// `char *strchr(const char *s, int c)`.
pub fn strchr(call: &mut ApiCall<'_>) -> Result<u64> {
    search_unit_handler(call, Width::Byte, false)
}

/// `char *strrchr(const char *s, int c)`.
pub fn strrchr(call: &mut ApiCall<'_>) -> Result<u64> {
    search_unit_handler(call, Width::Byte, true)
}

/// `wchar_t *wcschr(const wchar_t *s, wchar_t c)`.
pub fn wcschr(call: &mut ApiCall<'_>) -> Result<u64> {
    search_unit_handler(call, Width::Wide, false)
}

/// `wchar_t *wcsrchr(const wchar_t *s, wchar_t c)`.
pub fn wcsrchr(call: &mut ApiCall<'_>) -> Result<u64> {
    search_unit_handler(call, Width::Wide, true)
}

/// The shape of `strstr`/`wcsstr`.
fn search_string_handler(call: &mut ApiCall<'_>, width: Width) -> Result<u64> {
    let haystack = call.arg(0)?;
    let needle = call.arg(1)?;
    match search_string(call.engine_ref(), width, haystack, needle)? {
        Some(address) => Ok(address),
        None => Err(runaway(call, haystack)),
    }
}

/// `char *strstr(const char *haystack, const char *needle)`.
pub fn strstr(call: &mut ApiCall<'_>) -> Result<u64> {
    search_string_handler(call, Width::Byte)
}

/// `wchar_t *wcsstr(const wchar_t *haystack, const wchar_t *needle)`.
pub fn wcsstr(call: &mut ApiCall<'_>) -> Result<u64> {
    search_string_handler(call, Width::Wide)
}

/// `void *memchr(const void *block, int c, size_t count)`.
///
/// Counted rather than terminated, so unlike everything above it is not bounded
/// by [`MAX_SCAN_UNITS`]: the guest named the length, exactly as it does for
/// `memcmp`, and a length that runs off its mapping faults where the host would
/// fault. `count == 0` answers NULL without reading anything, measured.
pub fn memchr(call: &mut ApiCall<'_>) -> Result<u64> {
    let block = call.arg(0)?;
    let wanted = call.arg(1)? as u8;
    let count = call.arg(2)?;

    let mut buffer = [0u8; CHUNK];
    let mut done = 0u64;
    while done < count {
        let step = (count - done).min(CHUNK as u64) as usize;
        super::probe_work::read(call.engine_ref(), block + done, &mut buffer[..step])?;
        if let Some(offset) = buffer[..step].iter().position(|byte| *byte == wanted) {
            return Ok(block + done + offset as u64);
        }
        done += step as u64;
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use remu64::memory::{CowMemory, OwnedMemory, Permission};
    use remu64::{Engine, EngineMode};
    use std::sync::Arc;

    use crate::process_trait::VmMemory;

    /// An engine whose *base* holds exactly the regions described, so a copy
    /// that runs past one of them faults where a dump's would.
    ///
    /// The regions go in the base rather than the overlay on purpose: that is
    /// the shape `rdex` actually runs in, and it is what makes
    /// [`CowMemory`]'s per-page rule — not [`OwnedMemory`]'s per-region one —
    /// the rule these helpers meet.
    fn engine_with(regions: &[(u64, usize, Permission)]) -> GuestEngine {
        let mut backing = OwnedMemory::new();
        for (address, size, permissions) in regions {
            backing
                .map(*address, *size, *permissions)
                .expect("the fixture's regions are page-aligned and do not overlap");
        }
        let backing: VmMemory = Arc::new(backing);
        Engine::new_memory(EngineMode::Mode64, CowMemory::new(backing))
    }

    /// Every byte of `[base, base + expected.len())`, named when one of them
    /// is not what the call claims to have left there.
    fn assert_bytes(engine: &GuestEngine, base: u64, expected: &[u8], what: &str) {
        let mut seen = vec![0u8; expected.len()];
        engine
            .memory
            .read(base, &mut seen)
            .expect("the fixture's own mapping is readable");
        let Some(index) = (0..expected.len()).find(|index| seen[*index] != expected[*index]) else {
            return;
        };
        let wrong = (index..expected.len())
            .filter(|index| seen[*index] != expected[*index])
            .count();
        panic!(
            "{what}: {:#x} holds {:#04x} where the call left {:#04x}, and {} of the {} bytes in the mapping disagree — a chunk that straddled the boundary was refused whole and the bytes before the boundary never landed",
            base + index as u64,
            seen[index],
            expected[index],
            wrong,
            expected.len()
        );
    }

    /// Where the straddling cases put their mapping: clear of everything else,
    /// two pages long, with nothing mapped after it.
    const CLIFF: u64 = 0x2_0000;

    #[test]
    fn a_fill_that_runs_off_the_end_of_its_mapping_writes_every_byte_below_the_boundary() {
        let mut engine = engine_with(&[(CLIFF, 0x2000, Permission::READ | Permission::WRITE)]);

        // A `rep stosb` from CLIFF+0x10 fills up to CLIFF+0x2000 and faults on
        // the first byte past it. The offset is deliberately *not* page
        // aligned: that is the address a guest hands `memset`.
        let error = fill(&mut engine, CLIFF + 0x10, 0xAB, 0x2100)
            .expect_err("the fill runs 0x110 bytes past the end of the mapping");
        assert!(
            format!("{error}").contains(&format!("{:#x}", CLIFF + 0x2000)),
            "the fault names the first unmapped byte, not the start of a chunk: {error}"
        );

        let mut expected = vec![0u8; 0x2000];
        expected[0x10..].fill(0xAB);
        assert_bytes(
            &engine,
            CLIFF,
            &expected,
            "memset off the end of its mapping",
        );
    }

    #[test]
    fn a_forward_copy_that_runs_off_the_end_writes_every_byte_below_the_boundary() {
        const SOURCE: u64 = 0x1_0000;
        let mut engine = engine_with(&[
            (SOURCE, 0x3000, Permission::READ | Permission::WRITE),
            (CLIFF, 0x2000, Permission::READ | Permission::WRITE),
        ]);
        let seed: Vec<u8> = (0..0x3000).map(|index| (index % 251) as u8).collect();
        engine.memory.write(SOURCE, &seed).unwrap();

        let error = copy_forward(&mut engine, CLIFF + 0x10, SOURCE, 0x2100)
            .expect_err("the copy runs 0x110 bytes past the end of the destination");
        assert!(
            format!("{error}").contains(&format!("{:#x}", CLIFF + 0x2000)),
            "the fault names the first unmapped byte: {error}"
        );

        let mut expected = vec![0u8; 0x2000];
        expected[0x10..].copy_from_slice(&seed[..0x1FF0]);
        assert_bytes(
            &engine,
            CLIFF,
            &expected,
            "memcpy off the end of its mapping",
        );
    }

    #[test]
    fn a_backward_copy_that_runs_into_a_read_only_page_writes_every_byte_above_it() {
        // `memmove` copies high addresses first when the windows overlap
        // upwards, so the boundary it meets last is the *low* one. A
        // read-only page under a writable one puts that boundary where the
        // source is still readable, which is the only layout in which the
        // backward direction can reach it at all.
        const LOW: u64 = 0x3_0000;
        let seed: Vec<u8> = (0..0x4000).map(|index| (index % 241) as u8).collect();
        // Seeded and then protected in the base, because the low page is not
        // writable through the overlay either once it is read-only.
        let mut backing = OwnedMemory::new();
        backing
            .map(LOW, 0x4000, Permission::READ | Permission::WRITE)
            .unwrap();
        backing.write(LOW, &seed).unwrap();
        backing.protect(LOW, 0x1000, Permission::READ).unwrap();
        let backing: VmMemory = Arc::new(backing);
        let mut engine = Engine::new_memory(EngineMode::Mode64, CowMemory::new(backing));

        let source = LOW + 0x080;
        let destination = LOW + 0x100;
        let error = copy_overlapping(&mut engine, destination, source, 0x2000)
            .expect_err("the low 0xF00 bytes of the destination are not writable");
        assert!(
            format!("{error}").contains(&format!("{:#x}", LOW + 0x100)),
            "the fault names the lowest byte the copy could not write: {error}"
        );

        // Everything from the first writable byte upwards is the source
        // window shifted by 0x80; below it the read-only page is untouched.
        let mut expected = seed.clone();
        expected[0x1000..0x2100].copy_from_slice(&seed[0x0F80..0x2080]);
        assert_bytes(
            &engine,
            LOW,
            &expected[..0x2100],
            "memmove into a read-only page",
        );
    }

    #[test]
    fn the_fold_is_ascii_only_and_downward() {
        // Every measured pair, as a table: (left, right, host answer).
        let measured: [(u32, u32, i64); 7] = [
            (0x41, 0x61, 0),    // 'A' vs 'a'
            (0x5A, 0x7A, 0),    // 'Z' vs 'z'
            (0x5B, 0x7B, -32),  // '[' vs '{' — past 'Z', so unfolded
            (0x40, 0x60, -32),  // '@' vs '`' — before 'A', so unfolded
            (0xC0, 0xE0, -32),  // U+00C0 vs U+00E0 — not folded
            (0x100, 0x101, -1), // U+0100 vs U+0101 — not folded
            (0x410, 0x430, -32),
        ];
        for (left, right, expected) in measured {
            assert_eq!(
                i64::from(fold_case(left)) - i64::from(fold_case(right)),
                expected,
                "_wcsicmp({left:#x}, {right:#x})"
            );
        }
    }

    #[test]
    fn the_fold_goes_down_because_the_punctuation_between_the_cases_says_so() {
        // `_stricmp("_", "a")` measured -2. Folding up would give +30, and the
        // sign is what a caller branches on.
        assert_eq!(i64::from(fold_case(0x5F)) - i64::from(fold_case(0x61)), -2);
        assert_eq!(i64::from(fold_case(0x5B)) - i64::from(fold_case(0x61)), -6);
        // And with the arguments the other way, +2 rather than -30.
        assert_eq!(i64::from(fold_case(0x61)) - i64::from(fold_case(0x5F)), 2);
    }

    #[test]
    fn memcpy_s_matches_the_four_answers_the_host_gave() {
        // memcpy_s(d, 8, src, 4) -> 0
        assert_eq!(memcpy_s_rule(0x1000, 8, 0x2000, 4), CopySafe::Copy);
        // memcpy_s(d, 2, src, 4) -> 34, first 2 bytes of d zeroed
        assert_eq!(
            memcpy_s_rule(0x1000, 2, 0x2000, 4),
            CopySafe::Refuse {
                error: ERANGE,
                zero: Some(2)
            }
        );
        // memcpy_s(d, 8, NULL, 4) -> 22, all 8 bytes of d zeroed
        assert_eq!(
            memcpy_s_rule(0x1000, 8, 0, 4),
            CopySafe::Refuse {
                error: EINVAL,
                zero: Some(8)
            }
        );
        // memcpy_s(NULL, 8, src, 4) -> 22, nothing to zero
        assert_eq!(
            memcpy_s_rule(0, 8, 0x2000, 4),
            CopySafe::Refuse {
                error: EINVAL,
                zero: None
            }
        );
    }

    #[test]
    fn a_zero_count_succeeds_however_null_the_pointers_are() {
        // Measured three ways on the host: (d, 8, src, 0), (NULL, 8, src, 0)
        // and (NULL, 0, NULL, 0) all returned 0 and touched nothing.
        assert_eq!(memcpy_s_rule(0x1000, 8, 0x2000, 0), CopySafe::Nothing);
        assert_eq!(memcpy_s_rule(0, 8, 0x2000, 0), CopySafe::Nothing);
        assert_eq!(memcpy_s_rule(0, 0, 0, 0), CopySafe::Nothing);
    }
}
