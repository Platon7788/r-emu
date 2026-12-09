//! Reserving, committing and querying address space: `VirtualAlloc`,
//! `VirtualFree` and `VirtualQuery`.
//!
//! A PE loaded and run allocates, and until this module existed a guest that
//! called `VirtualAlloc` got the unimplemented-import failure and stopped.
//! Every rule below was **measured on a live Windows host** before it was
//! written, and the measurements are re-made inside
//! `rdex/tests/winapi_host_oracle.rs` on every run rather than copied into a
//! constant here.
//!
//! # The two granularities
//!
//! Windows reserves on a **64 KiB** granularity and commits on **4 KiB**
//! pages, and they are not the same number:
//!
//! - `VirtualAlloc(NULL, 1, MEM_RESERVE, …)` returns a 64 KiB-aligned base and
//!   reserves **one page**, not one granule. The other fifteen pages of the
//!   granule stay `MEM_FREE`.
//! - A hint is rounded **down to the granule**, while the end of the range is
//!   rounded **up to the page**: reserving `0x1000` bytes at `granule + 0x1000`
//!   produces a region at `granule` of size `0x2000`.
//! - `MEM_COMMIT` rounds the base down to a *page*, not to a granule.
//!
//! # `MEM_RESERVE` is not mapped at all
//!
//! A reserved page is recorded here and left unmapped in the engine, so a guest
//! that touches it faults. Windows raises an access violation for the same
//! access. The two faults do not carry the same text — remu64 says "unmapped"
//! where Windows says "access denied" — and that is the accepted divergence:
//! both stop the run at the same instruction, which is what the guest's
//! behaviour depends on.
//!
//! # `VirtualQuery`'s `BaseAddress` is the *queried* page
//!
//! Measured, and easy to get wrong: `VirtualQuery` does **not** report the
//! start of the region containing the address. It reports the address rounded
//! down to a page, and `RegionSize` counts from *there* to the end of the run.
//! Querying the middle of a four-page committed run answers `BaseAddress =
//! that page` and `RegionSize = 0x3000`, not the run's start and `0x4000`. A
//! shim that reported the run's start would hand a guest walking its own
//! address space a different walk.
//!
//! Adjacent pages coalesce into one region when their state *and* protection
//! agree and they belong to the same reservation. Two reservations that happen
//! to be adjacent do not coalesce, because their `AllocationBase` differs.
//!
//! # Divergence from Windows
//!
//! - **`AllocationBase` for memory this layer did not allocate.** A dump's own
//!   pages were allocated by the dumped process long before this emulator
//!   existed, and nothing records which `VirtualAlloc` they came from. For
//!   those, `AllocationBase` is reported as the start of the engine memory
//!   region containing the page and `AllocationProtect` as that region's
//!   protection. It is the best answer available, and it is a guess where every
//!   other field is not.
//! - **`RegionSize` of a free run is capped** at
//!   [`MAX_REGION_SCAN_BYTES`]. There is no "next mapped region" query on
//!   [`MemoryTrait`], so the end of a free run is found by walking pages, and
//!   an uncapped walk across a 47-bit address space would hang. The cap
//!   *understates* a free region, which is the safe direction: a guest told
//!   less space is free than really is never allocates into memory that is
//!   already someone's.
//! - **`Type`** is always `MEM_PRIVATE`. The emulator has one kind of page and
//!   cannot tell a mapped image from a private allocation.
//! - **`MEM_RESET`, `MEM_RESET_UNDO`, `MEM_LARGE_PAGES`, `MEM_PHYSICAL`,
//!   `MEM_WRITE_WATCH`, `MEM_TOP_DOWN`** are not implemented and are refused
//!   with `ERROR_INVALID_PARAMETER` rather than quietly ignored. This is a
//!   divergence and not agreement: the host *accepts* `MEM_PHYSICAL |
//!   MEM_RESERVE` and hands back an AWE region, measured. The emulator has one
//!   kind of page, so dropping the flag would give a guest ordinary memory it
//!   then maps windows into, or waits for write-watch notifications on that
//!   never come. Failing costs the run and names itself.
//!   `allocation_types_this_layer_cannot_model_are_refused_whatever_the_host_does`
//!   keeps this paragraph and the code together.
//!
//! # The direction that matters
//!
//! Every failing path below returns the failure value the host returns *and*
//! the `GetLastError` code the host sets, because a guest that checks
//! `VirtualAlloc` for NULL and branches on `ERROR_NOT_ENOUGH_MEMORY` takes a
//! different path than one that sees `ERROR_INVALID_ADDRESS`. A shim that
//! succeeded where Windows fails would let the guest proceed on a lie; the
//! failure cases in the oracle are written first for that reason.

use std::collections::{BTreeMap, BTreeSet};

use remu64::memory::MemoryTrait;
use remu64::{Permission, Result};

use super::memory::{page_permission, permission_to_protection};
use super::{ApiCall, WinEnvState, record::Record};
use crate::syscall::GuestEngine;
use crate::winapi::heap::DEFAULT_HEAP_BASE;

/// remu64's page size, which is the commit granularity.
const PAGE: u64 = remu64::DEFAULT_PAGE_SIZE;

/// The reservation granularity `GetSystemInfo` reports on x64 Windows, and the
/// alignment every `VirtualAlloc` base has.
pub const ALLOCATION_GRANULARITY: u64 = 0x1_0000;

/// The highest address `VirtualQuery` will answer for, matching this host's
/// `SYSTEM_INFO.lpMaximumApplicationAddress`. Above it the real function fails
/// with `ERROR_INVALID_PARAMETER` rather than describing kernel space.
pub const MAXIMUM_APPLICATION_ADDRESS: u64 = 0x0000_7FFF_FFFE_FFFF;

/// The lowest address `VirtualAlloc` will place anything at, matching this
/// host's `SYSTEM_INFO.lpMinimumApplicationAddress` — which is the *allocation
/// granularity*, not the page size.
///
/// It is worth its own constant because the error code below it is different
/// from the one just above it, and both were measured: an allocation *hint*
/// below this is `ERROR_INVALID_PARAMETER`, while a legal address that simply
/// is not reserved is `ERROR_INVALID_ADDRESS`. A shim that answered
/// `ERROR_INVALID_ADDRESS` for both would be right about the failure and wrong
/// about the reason, and a guest that retries on one and gives up on the other
/// takes the wrong branch. (`VirtualFree` does *not* make the distinction: it
/// is `ERROR_INVALID_ADDRESS` all the way down.)
pub const MINIMUM_APPLICATION_ADDRESS: u64 = ALLOCATION_GRANULARITY;

/// `MEM_COMMIT`. Honoured: backs the range with pages.
pub const MEM_COMMIT: u32 = 0x0000_1000;
/// `MEM_RESERVE`. Honoured: claims the address range without backing it.
pub const MEM_RESERVE: u32 = 0x0000_2000;
/// `MEM_DECOMMIT`, a `VirtualFree` type — drops the pages, keeps the
/// reservation.
pub const MEM_DECOMMIT: u32 = 0x0000_4000;
/// `MEM_RELEASE`, a `VirtualFree` type — drops the reservation too. Windows
/// requires a size of zero with it, and so does this layer.
pub const MEM_RELEASE: u32 = 0x0000_8000;
/// `MEM_FREE`, a `VirtualQuery` *result* state rather than a request flag:
/// nothing is reserved at the queried address.
pub const MEM_FREE: u32 = 0x0001_0000;
/// `MEM_PRIVATE`, the `VirtualQuery` result type for non-file-backed memory —
/// the only type this layer reports, because it has one kind of page.
pub const MEM_PRIVATE: u32 = 0x0002_0000;
/// `MEM_MAPPED`: a view of a file.
pub const MEM_MAPPED: u32 = 0x0004_0000;

/// The allocation-type bits this layer knows how to honour. Anything else is
/// refused rather than dropped.
const SUPPORTED_ALLOCATION_TYPES: u32 = MEM_COMMIT | MEM_RESERVE;

/// `sizeof(MEMORY_BASIC_INFORMATION)` on x64. `VirtualQuery` fails with
/// `ERROR_BAD_LENGTH` for any smaller buffer — measured, including the
/// one-byte-short case — and returns this number, never the caller's length,
/// for any larger one.
///
/// **x64 only, like every out-parameter *structure* in this layer**, and for
/// the reason given on
/// [`SYSTEM_INFO_SIZE`](super::environment::SYSTEM_INFO_SIZE): the 32-bit
/// structure is 28 bytes, and the whole handler set is unreachable from a
/// 32-bit guest until Stage 6.6 gives the trampoline a 32-bit return address
/// and a stdcall pop. Stage 6.3 made the *TEB* architecture-aware because a
/// guest reads that inline through `fs:` without calling anything.
pub const MEMORY_BASIC_INFORMATION_SIZE: u64 = 48;

// The four `GetLastError` codes this layer sets. Each was measured against
// the host rather than chosen, because a guest branches on which one it gets;
// see `MINIMUM_APPLICATION_ADDRESS` for the pair that are easiest to confuse.
/// `ERROR_NOT_ENOUGH_MEMORY` — the search band had no room for the request.
pub const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
/// `ERROR_BAD_LENGTH` — `VirtualQuery` was given a buffer shorter than
/// [`MEMORY_BASIC_INFORMATION_SIZE`].
pub const ERROR_BAD_LENGTH: u32 = 24;
/// `ERROR_INVALID_PARAMETER` — the request itself was malformed: an
/// unsupported allocation type, a zero size, or a hint below
/// [`MINIMUM_APPLICATION_ADDRESS`].
pub const ERROR_INVALID_PARAMETER: u32 = 87;
/// `ERROR_INVALID_ADDRESS` — the address was legal but nothing is reserved
/// there. Distinct from [`ERROR_INVALID_PARAMETER`] on purpose; see
/// [`MINIMUM_APPLICATION_ADDRESS`].
pub const ERROR_INVALID_ADDRESS: u32 = 487;

/// `ERROR_COMMITMENT_LIMIT`: what the host answers a commit it cannot back
/// (measured with 1 TiB, 2026-12-03).
pub const ERROR_COMMITMENT_LIMIT: u32 = 1455;

// Defined in `address_space`, below this module (task ARCH-AUDIT-1).
pub use crate::address_space::DEFAULT_VIRTUAL_BASE;

/// How much address space `VirtualAlloc(NULL, …)` will search before answering
/// NULL, when nobody has said otherwise: 48 GiB, from [`DEFAULT_VIRTUAL_BASE`]
/// up to the default heap. No dumped function is going to exhaust that; a guest
/// that does gets the documented out-of-memory answer rather than a silently
/// wrong address.
///
/// It is a *span* rather than a granule count because the span is what has to
/// be right: a 32-bit guest's search band is bounded by the stack above it and
/// by `SharedUserData` above that, and a count of granules chosen for a 64-bit
/// address space would walk straight through both. See
/// [`AddressSpaceLayout`](crate::AddressSpaceLayout).
const DEFAULT_SEARCH_SPAN: u64 = DEFAULT_HEAP_BASE - DEFAULT_VIRTUAL_BASE;

/// How far [`virtual_query`] will walk looking for the end of a region. Lives in the
/// ceilings registry since wave 6 (D7); re-exported here.
pub use crate::limits::MAX_REGION_SCAN_BYTES;

/// One `VirtualAlloc` reservation.
#[derive(Debug, Clone)]
struct Reservation {
    /// Page-rounded length, which is what `VirtualQuery` walks.
    size: u64,
    /// The `flProtect` the *reservation* was made with, which is what
    /// `VirtualQuery` reports as `AllocationProtect` for every page of it —
    /// committed or not, and whatever the committed pages were later protected
    /// to.
    protect: u32,
    /// Page addresses currently committed. Their access rights live in the
    /// engine's own permissions, so there is one copy of that fact rather than
    /// two that can disagree.
    committed: BTreeSet<u64>,
    /// A view of a file, not memory of its own.
    mapped: bool,
}

/// Every live reservation, keyed by base address.
///
/// The engine's memory is the authority on what is *mapped* and with what
/// rights; this is the authority on what is *reserved*, which the engine has no
/// concept of. Keeping the two apart is what lets a reserved-but-uncommitted
/// page be a fault rather than a silently readable zero page.
///
/// `Clone` (task R21): restored before every function probe.
#[derive(Debug, Clone)]
pub struct VirtualRegions {
    reservations: BTreeMap<u64, Reservation>,
    /// Lowest address `VirtualAlloc(NULL, …)` will consider.
    search_base: u64,
    /// How far above [`search_base`](Self::search_base) it will look. Together
    /// these are the band an `AddressSpaceLayout` gives this allocator; the
    /// default pair is the 64-bit one.
    search_span: u64,
    /// The bytes the guest may have committed at once;
    /// [`MAX_GUEST_COMMIT`](crate::limits::MAX_GUEST_COMMIT) unless a run sets less.
    pub(crate) max_commit: u64,
    /// The most bytes committed at once since a run last set it to what was
    /// committed then; counted page by page, so a commit an error cut short
    /// counts the pages it made.
    pub(crate) peak_commit: u64,
}

impl Default for VirtualRegions {
    fn default() -> Self {
        Self {
            reservations: BTreeMap::new(),
            search_base: DEFAULT_VIRTUAL_BASE,
            search_span: DEFAULT_SEARCH_SPAN,
            max_commit: crate::limits::MAX_GUEST_COMMIT,
            peak_commit: 0,
        }
    }
}

impl VirtualRegions {
    /// An allocator searching the 64-bit default band. Use
    /// [`searching`](Self::searching) for a 32-bit guest, whose pointers
    /// cannot name that band at all.
    pub fn new() -> Self {
        Self::default()
    }

    /// An allocator that searches `band` instead of the 64-bit default.
    ///
    /// This is how a 32-bit guest gets a `VirtualAlloc` that stays inside its
    /// own address space: the default band starts at `0x0000_7FF0_0000_0000`,
    /// which a 32-bit pointer cannot name at all.
    pub fn searching(band: crate::address_space::Band) -> Self {
        Self {
            reservations: BTreeMap::new(),
            search_base: band.base,
            search_span: band.size,
            max_commit: crate::limits::MAX_GUEST_COMMIT,
            peak_commit: 0,
        }
    }

    /// Whether `bytes` more may be committed under `max_commit`.
    /// The reservation `address` is in: where it starts and its size; nothing for a
    /// view of a file.
    pub(super) fn reserved(&self, address: u64) -> Option<(u64, u64)> {
        let (base, reservation) = self.reservation_at(address)?;
        (!reservation.mapped).then_some((*base, reservation.size))
    }

    fn may_commit(&self, bytes: u64) -> bool {
        self.committed_bytes().saturating_add(bytes) <= self.max_commit
    }

    /// The bytes committed now.
    pub(crate) fn committed_bytes(&self) -> u64 {
        let committed: usize = self.reservations.values().map(|r| r.committed.len()).sum();
        committed as u64 * PAGE
    }

    /// Count one more committed page against the peak; `now` is the running
    /// total its caller keeps.
    fn note_commit(&mut self, now: &mut u64) {
        *now += PAGE;
        self.peak_commit = self.peak_commit.max(*now);
    }

    /// Whether every page of `[base, end)` is committed, for a range that
    /// starts in a reservation; `None` for one that does not.
    pub(super) fn is_committed(&self, base: u64, end: u64) -> Option<bool> {
        let (_, reservation) = self.reservation_at(base)?;
        Some(reservation.committed.range(base..end).count() as u64 == (end - base) / PAGE)
    }

    /// The reservation containing `address`, if any.
    fn reservation_at(&self, address: u64) -> Option<(&u64, &Reservation)> {
        self.reservations
            .range(..=address)
            .next_back()
            .filter(|&(&base, reservation)| address < base + reservation.size)
    }

    /// Whether `[base, base + size)` is free of both reservations and mapped
    /// pages.
    fn range_is_free(&self, engine: &GuestEngine, base: u64, size: u64) -> bool {
        let Some(end) = base.checked_add(size) else {
            return false;
        };
        if self
            .reservations
            .range(..end)
            .next_back()
            .is_some_and(|(&other, reservation)| other + reservation.size > base)
        {
            return false;
        }
        let mut page = base;
        while page < end {
            if super::probe_work::access(1).is_err() {
                return false;
            }
            if engine.memory.is_mapped(page) {
                return false;
            }
            page += PAGE;
        }
        true
    }

    /// The lowest granule-aligned base with `size` bytes free after it.
    ///
    /// The search restarts from [`search_base`](Self::search_base) every time
    /// rather than carrying a bump pointer, so a released reservation's address
    /// space is reused. That is what the host does — reserve, release and
    /// reserve again hands back the same base — and it is checked against the
    /// host rather than assumed.
    ///
    /// The walk stops at the end of the band rather than after a fixed number
    /// of steps, so a placement is never made outside the space this guest's
    /// layout gave the allocator.
    fn find_room(&self, engine: &GuestEngine, size: u64) -> Option<u64> {
        let limit = self.search_base.checked_add(self.search_span)?;
        let mut candidate = self.search_base;
        while candidate.checked_add(size)? <= limit {
            super::probe_work::access(1).ok()?;
            if self.range_is_free(engine, candidate, size) {
                return Some(candidate);
            }
            candidate = candidate.checked_add(ALLOCATION_GRANULARITY)?;
        }
        None
    }
}

/// What one page looks like to `VirtualQuery`. Two adjacent pages are one
/// region exactly when every field of this is equal, which is the coalescing
/// rule the host was measured to use.
#[derive(Clone, Copy, PartialEq, Eq)]
struct PageFacts {
    state: u32,
    protect: u32,
    allocation_base: u64,
    allocation_protect: u32,
    kind: u32,
}

/// `PAGE_WRITECOPY` and `PAGE_READWRITE`.
const COPIED: u32 = 8;
const WRITTEN: u32 = 4;

/// Classify one page: reserved, committed, or free.
fn facts_at(regions: &VirtualRegions, engine: &GuestEngine, page: u64) -> PageFacts {
    if let Some((&base, reservation)) = regions.reservation_at(page) {
        let committed = reservation.committed.contains(&page);
        return PageFacts {
            state: if committed { MEM_COMMIT } else { MEM_RESERVE },
            // A reserved page reports protection 0, not the reservation's
            // protection: measured, and the difference is how a guest tells a
            // reservation from a committed `PAGE_NOACCESS` page.
            protect: if committed {
                engine.memory.permissions(page).map_or(0, |held| {
                    match (reservation.protect, permission_to_protection(held)) {
                        // A page that is copied when it is written.
                        (COPIED, WRITTEN) if reservation.mapped => COPIED,
                        (_, protect) => protect,
                    }
                })
            } else {
                0
            },
            allocation_base: base,
            allocation_protect: reservation.protect,
            kind: if reservation.mapped {
                MEM_MAPPED
            } else {
                MEM_PRIVATE
            },
        };
    }

    if engine.memory.is_mapped(page) {
        let protection = engine
            .memory
            .permissions(page)
            .map_or(0, permission_to_protection);
        // See the divergence note: nothing recorded which allocation the dump's
        // own pages came from, so the containing engine region stands in.
        let region_start = engine
            .memory
            .find_region(page)
            .map_or(page, |region| region.start());
        return PageFacts {
            state: MEM_COMMIT,
            protect: protection,
            allocation_base: region_start,
            allocation_protect: protection,
            kind: MEM_PRIVATE,
        };
    }

    PageFacts {
        state: MEM_FREE,
        protect: 0,
        allocation_base: 0,
        allocation_protect: 0,
        kind: 0,
    }
}

/// Commit one page: map it if it is not mapped, re-protect it if it is.
///
/// Re-committing an already-committed page with a different protection
/// **changes** the protection and succeeds, which is measured host behaviour
/// and not obvious — the naive reading of the documentation is that it is a
/// no-op.
fn commit_page(engine: &mut GuestEngine, page: u64, permission: Permission) -> Result<()> {
    if engine.memory.is_mapped(page) {
        engine.memory.protect(page, PAGE as usize, permission)
    } else {
        super::probe_work::map_page(engine, page, permission)
    }
}

/// Record `code` in `TEB.LastErrorValue`, as the real function does on the way
/// out of a failure.
///
/// Only on failure. A successful `VirtualAlloc`, `VirtualFree` or
/// `VirtualQuery` leaves the last error alone — measured, and the reason is
/// that a great deal of code calls `SetLastError(0)` itself and then reads the
/// value after a call it expects to succeed.
fn fail_with(call: &mut ApiCall<'_>, code: u32, value: u64) -> Result<u64> {
    let teb = call.teb();
    let layout = call.teb_layout();
    super::last_error::set(call.engine(), &layout, teb, code)?;
    Ok(value)
}

/// `LPVOID VirtualAlloc(LPVOID lpAddress, SIZE_T dwSize, DWORD flAllocationType,
/// DWORD flProtect)`
pub fn virtual_alloc(call: &mut ApiCall<'_>) -> Result<u64> {
    let address = call.arg(0)?;
    let size = call.arg(1)?;
    let allocation_type = call.arg_u32(2)?;
    let protect = call.arg_u32(3)?;
    allocate(call, address, size, allocation_type, protect)
}

/// [`virtual_alloc`] with these arguments.
pub(super) fn allocate(
    call: &mut ApiCall<'_>,
    address: u64,
    size: u64,
    allocation_type: u32,
    protect: u32,
) -> Result<u64> {
    if size == 0 {
        return fail_with(call, ERROR_INVALID_PARAMETER, 0);
    }
    if allocation_type & !SUPPORTED_ALLOCATION_TYPES != 0
        || allocation_type & SUPPORTED_ALLOCATION_TYPES == 0
    {
        return fail_with(call, ERROR_INVALID_PARAMETER, 0);
    }
    let Some(permission) = page_permission(protect) else {
        return fail_with(call, ERROR_INVALID_PARAMETER, 0);
    };
    // A hint outside the range the process may allocate in is a malformed
    // *request*, not a request for memory that happens to be taken. See
    // [`MINIMUM_APPLICATION_ADDRESS`] for why the two carry different codes.
    if address != 0
        && !(MINIMUM_APPLICATION_ADDRESS..=MAXIMUM_APPLICATION_ADDRESS).contains(&address)
    {
        return fail_with(call, ERROR_INVALID_PARAMETER, 0);
    }

    // The end of the range is rounded up to a page in both the reserve and the
    // commit path; only the *base* rounding differs between them.
    let Some(end) = address
        .checked_add(size)
        .and_then(|end| end.checked_next_multiple_of(PAGE))
    else {
        return fail_with(call, ERROR_INVALID_PARAMETER, 0);
    };

    // `MEM_COMMIT` with a null address reserves as well as commits, so the two
    // reserving paths are the same path.
    if allocation_type & MEM_RESERVE != 0 || address == 0 {
        return reserve(
            call,
            address,
            end,
            size,
            permission,
            protect,
            allocation_type,
        );
    }

    commit(call, address, end, permission)
}

/// The `MEM_RESERVE` half, and the `MEM_COMMIT`-with-a-null-address case that
/// behaves identically.
fn reserve(
    call: &mut ApiCall<'_>,
    address: u64,
    end: u64,
    size: u64,
    permission: Permission,
    protect: u32,
    allocation_type: u32,
) -> Result<u64> {
    if allocation_type & MEM_COMMIT != 0 && !call.split().1.virtual_memory.may_commit(size) {
        return fail_with(call, ERROR_COMMITMENT_LIMIT, 0);
    }
    let (engine, state) = call.split();

    let (base, reserved) = if address == 0 {
        let Some(reserved) = size.checked_next_multiple_of(PAGE) else {
            return fail_with(call, ERROR_INVALID_PARAMETER, 0);
        };
        match state.virtual_memory.find_room(engine, reserved) {
            Some(base) => (base, reserved),
            None => return fail_with(call, ERROR_NOT_ENOUGH_MEMORY, 0),
        }
    } else {
        // A hint is rounded **down to the granule** while the end is rounded up
        // to the page, so reserving one page at `granule + 0x1000` reserves
        // two. Measured; rounding the base to a page instead would put the
        // reservation somewhere Windows never puts one.
        let base = address & !(ALLOCATION_GRANULARITY - 1);
        if !state.virtual_memory.range_is_free(engine, base, end - base) {
            return fail_with(call, ERROR_INVALID_ADDRESS, 0);
        }
        (base, end - base)
    };

    state.virtual_memory.reservations.insert(
        base,
        Reservation {
            size: reserved,
            protect,
            committed: BTreeSet::new(),
            mapped: false,
        },
    );

    if allocation_type & MEM_COMMIT != 0 {
        let mut page = base;
        let mut now = state.virtual_memory.committed_bytes();
        while page < base + reserved {
            super::probe_work::access(1)?;
            commit_page(engine, page, permission)?;
            let fresh = state
                .virtual_memory
                .reservations
                .get_mut(&base)
                .expect("just inserted")
                .committed
                .insert(page);
            if fresh {
                state.virtual_memory.note_commit(&mut now);
            }
            page += PAGE;
        }
    }

    Ok(base)
}

/// The `MEM_COMMIT`-without-`MEM_RESERVE` half, which must land entirely inside
/// one existing reservation.
fn commit(call: &mut ApiCall<'_>, address: u64, end: u64, permission: Permission) -> Result<u64> {
    let base = address & !(PAGE - 1);
    let (engine, state) = call.split();

    let Some((&reservation_base, reservation)) = state.virtual_memory.reservation_at(base) else {
        return fail_with(call, ERROR_INVALID_ADDRESS, 0);
    };
    if end > reservation_base + reservation.size {
        // Committing off the end of a reservation is `ERROR_INVALID_ADDRESS`,
        // not a partial success. Measured.
        return fail_with(call, ERROR_INVALID_ADDRESS, 0);
    }
    let held = reservation.committed.range(base..end).count() as u64 * PAGE;
    if !state.virtual_memory.may_commit(end - base - held) {
        return fail_with(call, ERROR_COMMITMENT_LIMIT, 0);
    }

    let mut page = base;
    let mut now = state.virtual_memory.committed_bytes();
    while page < end {
        super::probe_work::access(1)?;
        commit_page(engine, page, permission)?;
        let fresh = state
            .virtual_memory
            .reservations
            .get_mut(&reservation_base)
            .expect("found above")
            .committed
            .insert(page);
        if fresh {
            state.virtual_memory.note_commit(&mut now);
        }
        page += PAGE;
    }

    Ok(base)
}

/// `BOOL VirtualFree(LPVOID lpAddress, SIZE_T dwSize, DWORD dwFreeType)`
///
/// Getting `MEM_RELEASE` wrong is the classic, so both of its rules are here
/// and both were measured: the size **must** be zero, and the address **must**
/// be the exact base the reservation was made at. A release of an interior
/// address fails with `ERROR_INVALID_ADDRESS`, not with a partial free.
pub fn virtual_free(call: &mut ApiCall<'_>) -> Result<u64> {
    let address = call.arg(0)?;
    let size = call.arg(1)?;
    let free_type = call.arg_u32(2)?;
    free(call, address, size, free_type)
}

/// [`virtual_free`] with these arguments.
pub(super) fn free(call: &mut ApiCall<'_>, address: u64, size: u64, free_type: u32) -> Result<u64> {
    let regions = &call.state().virtual_memory;
    if regions
        .reservation_at(address)
        .is_some_and(|(_, r)| r.mapped)
    {
        return fail_with(call, ERROR_INVALID_PARAMETER, 0);
    }

    // Exactly one of the two, never both and never neither. `MEM_RELEASE |
    // MEM_DECOMMIT` is `ERROR_INVALID_PARAMETER` on the host, which is worth
    // reproducing: it is what a guest that computed its flags wrongly gets.
    match free_type {
        MEM_RELEASE => release(call, address, size),
        MEM_DECOMMIT => decommit(call, address, size),
        _ => fail_with(call, ERROR_INVALID_PARAMETER, 0),
    }
}

/// Make room for a view of `size` bytes, whole pages, anywhere or at `address`. 0 when
/// there is none; the last error says why. It can be written until [`protect_view`].
pub(super) fn map_view(
    call: &mut ApiCall<'_>,
    address: u64,
    size: u64,
    protect: u32,
) -> Result<u64> {
    let permission = Permission::READ | Permission::WRITE;
    let Some(end) = address.checked_add(size) else {
        return fail_with(call, ERROR_INVALID_PARAMETER, 0);
    };
    let kind = MEM_RESERVE | MEM_COMMIT;
    let base = reserve(call, address, end, size, permission, protect, kind)?;
    let regions = &mut call.state_mut().virtual_memory.reservations;
    if let Some(view) = regions.get_mut(&base).filter(|_| base != 0) {
        view.mapped = true;
    }
    Ok(base)
}

/// Memory of the program's own, as `VirtualAlloc` gives it; 0 when there is no room.
pub(super) fn map_private(call: &mut ApiCall<'_>, size: u64) -> Result<u64> {
    let permission = Permission::READ | Permission::WRITE;
    let kind = MEM_RESERVE | MEM_COMMIT;
    reserve(call, 0, size, size, permission, 4, kind)
}

pub(super) fn protect_view(
    call: &mut ApiCall<'_>,
    base: u64,
    size: u64,
    protect: u32,
) -> Result<()> {
    let permission = page_permission(protect).unwrap_or(Permission::NONE);
    call.engine()
        .memory
        .protect(base, size as usize, permission)
}

pub(super) fn unmap_view(call: &mut ApiCall<'_>, base: u64) -> Result<()> {
    release(call, base, 0)?;
    Ok(())
}

fn release(call: &mut ApiCall<'_>, address: u64, size: u64) -> Result<u64> {
    if size != 0 {
        return fail_with(call, ERROR_INVALID_PARAMETER, 0);
    }

    let (engine, state) = call.split();
    if unmap(engine, state, address)? {
        return Ok(1);
    }
    // Including a null address and an address in the middle of a live
    // reservation: both are `ERROR_INVALID_ADDRESS` on the host.
    fail_with(call, ERROR_INVALID_ADDRESS, 0)
}

/// Give back the whole reservation at `address`, if there is one.
pub(super) fn unmap(
    engine: &mut GuestEngine,
    state: &mut WinEnvState,
    address: u64,
) -> Result<bool> {
    let Some(reservation) = state.virtual_memory.reservations.remove(&address) else {
        return Ok(false);
    };

    for page in reservation.committed {
        super::probe_work::access(1)?;
        super::probe_work::unmapping(engine, page);
        engine.memory.unmap(page, PAGE as usize)?;
    }
    Ok(true)
}

fn decommit(call: &mut ApiCall<'_>, address: u64, size: u64) -> Result<u64> {
    let base = address & !(PAGE - 1);
    let (engine, state) = call.split();

    let Some((&reservation_base, reservation)) = state.virtual_memory.reservation_at(base) else {
        return fail_with(call, ERROR_INVALID_ADDRESS, 0);
    };
    let reservation_end = reservation_base + reservation.size;

    // Size zero decommits the whole reservation, but **only** from its base.
    // From any other address it is `ERROR_INVALID_ADDRESS`. Both measured; a
    // shim that treated size zero as "the rest of the reservation" from
    // anywhere would decommit memory Windows leaves alone.
    let end = if size == 0 {
        if base != reservation_base {
            return fail_with(call, ERROR_INVALID_ADDRESS, 0);
        }
        reservation_end
    } else {
        let Some(end) = address
            .checked_add(size)
            .and_then(|end| end.checked_next_multiple_of(PAGE))
        else {
            return fail_with(call, ERROR_INVALID_PARAMETER, 0);
        };
        if end > reservation_end {
            // Note the different code from the commit path's off-the-end case:
            // `ERROR_INVALID_PARAMETER` here, `ERROR_INVALID_ADDRESS` there.
            // Measured both ways round.
            return fail_with(call, ERROR_INVALID_PARAMETER, 0);
        }
        end
    };

    // A range that is only partly committed succeeds and decommits the part
    // that is, which is measured host behaviour rather than a convenience.
    let mut page = base;
    while page < end {
        super::probe_work::access(1)?;
        let was_committed = state
            .virtual_memory
            .reservations
            .get_mut(&reservation_base)
            .expect("found above")
            .committed
            .remove(&page);
        if was_committed {
            super::probe_work::unmapping(engine, page);
            engine.memory.unmap(page, PAGE as usize)?;
        }
        page += PAGE;
    }
    Ok(1)
}

/// The highest address a program can use. A 32-bit one has 2 GiB, or 4 when its
/// file says it can handle them.
pub(super) fn highest_address(call: &ApiCall<'_>) -> u64 {
    if call.teb_layout().pointer_bytes() == 8 {
        return MAXIMUM_APPLICATION_ADDRESS;
    }
    let memory = &call.engine_ref().memory;
    let image = call.state().modules.first().map_or(0, |m| m.base_address);
    let characteristics = memory
        .read_u32(image + 0x3c)
        .and_then(|header| memory.read_u16(image + u64::from(header) + 22));
    match characteristics {
        Ok(flags) if flags & 0x20 != 0 => 0xFFFE_FFFF,
        _ => 0x7FFE_FFFF,
    }
}

/// `SIZE_T VirtualQuery(LPCVOID lpAddress, PMEMORY_BASIC_INFORMATION lpBuffer,
/// SIZE_T dwLength)`
///
/// Returns `sizeof(MEMORY_BASIC_INFORMATION)` on success and 0 on failure —
/// never the caller's length, and never a partial write.
pub fn virtual_query(call: &mut ApiCall<'_>) -> Result<u64> {
    query(call, 0)
}

/// [`virtual_query`], whose first argument is argument `first`.
pub(super) fn query(call: &mut ApiCall<'_>, first: usize) -> Result<u64> {
    let address = call.arg(first)?;
    let buffer = call.arg(first + 1)?;
    let length = call.arg(first + 2)?;

    if length < facts_size(call) {
        return fail_with(call, ERROR_BAD_LENGTH, 0);
    }
    if address > highest_address(call) {
        return fail_with(call, ERROR_INVALID_PARAMETER, 0);
    }
    if buffer == 0 {
        // Windows raises rather than returning here, so there is no host answer
        // to match; refusing is the failing direction.
        return fail_with(call, ERROR_INVALID_PARAMETER, 0);
    }
    let bytes = facts_of(call, address)?;
    super::probe_work::write(call.engine(), buffer, &bytes)?;
    Ok(bytes.len() as u64)
}

/// How long a `MEMORY_BASIC_INFORMATION` is.
pub(super) fn facts_size(call: &ApiCall<'_>) -> u64 {
    match call.teb_layout().pointer_bytes() {
        8 => MEMORY_BASIC_INFORMATION_SIZE,
        _ => 0x1c,
    }
}

/// The `MEMORY_BASIC_INFORMATION` of `address`, which the program can use.
pub(super) fn facts_of(call: &mut ApiCall<'_>, address: u64) -> Result<Vec<u8>> {
    let mut record = Record::new(&call.teb_layout());
    let highest = highest_address(call);
    let page = address & !(PAGE - 1);
    let (engine, state) = call.split();
    let facts = facts_at(&state.virtual_memory, engine, page);

    // `BaseAddress` is the *queried* page and `RegionSize` counts from there,
    // not from the start of the run. See the module header.
    let ceiling = page.saturating_add(MAX_REGION_SCAN_BYTES);
    let mut end = page;
    while end < ceiling && end <= highest && facts_at(&state.virtual_memory, engine, end) == facts {
        super::probe_work::access(1)?;
        end += PAGE;
    }

    record.pointers(&[page, facts.allocation_base]);
    // `PartitionId` and the padding, which only the wide one has, are zero.
    record.numbers(&[facts.allocation_protect]);
    record.pointers(&[end - page]);
    record.numbers(&[facts.state, facts.protect, facts.kind]);
    record.pointers(&[]);
    Ok(record.bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The two granularities are different numbers, and the constants have to
    /// stay that way: a page-granular `ALLOCATION_GRANULARITY` would make every
    /// base-rounding rule above a no-op and every test of it vacuous.
    #[test]
    fn the_reservation_granularity_is_coarser_than_the_page() {
        // A `const` block, because clippy is right that comparing two constants
        // at run time proves nothing the compiler could not have said: this way
        // the build fails rather than the suite.
        const { assert!(ALLOCATION_GRANULARITY > PAGE) };
        assert_eq!(ALLOCATION_GRANULARITY % PAGE, 0);
        assert_eq!(DEFAULT_VIRTUAL_BASE % ALLOCATION_GRANULARITY, 0);
    }

    /// `MEM_RELEASE` and `MEM_DECOMMIT` must not overlap, or the `match` in
    /// [`virtual_free`] would silently favour one.
    #[test]
    fn the_free_types_are_distinct_bits() {
        assert_eq!(MEM_RELEASE & MEM_DECOMMIT, 0);
        assert_eq!(MEM_COMMIT & MEM_RESERVE, 0);
    }

    /// An empty engine, to ask [`VirtualRegions::find_room`] where it would put
    /// something.
    fn empty_engine() -> GuestEngine {
        use remu64::memory::{CowMemory, OwnedMemory};
        use remu64::{Engine, EngineMode};
        let backing: crate::process_trait::VmMemory = std::sync::Arc::new(OwnedMemory::new());
        Engine::new_memory(EngineMode::Mode64, CowMemory::new(backing))
    }

    /// Stage 6.2: the search band comes from the guest's
    /// [`AddressSpaceLayout`](crate::AddressSpaceLayout), so a 32-bit guest is
    /// never handed a pointer it cannot hold.
    ///
    /// The default band starts at `0x0000_7FF0_0000_0000`, so without this the
    /// very first `VirtualAlloc(NULL, …)` in a 32-bit process would answer an
    /// address 47 bits wide.
    #[test]
    fn the_search_band_is_the_one_the_layout_gave_this_allocator() {
        use crate::address_space::AddressSpaceLayout;
        use crate::thread_context::ProcessArchitecture;

        let engine = empty_engine();

        let band = AddressSpaceLayout::for_architecture(ProcessArchitecture::X86)
            .unwrap()
            .virtual_alloc();
        let regions = VirtualRegions::searching(band);
        let placed = regions
            .find_room(&engine, 0x1000)
            .expect("an empty engine has room in the band");
        assert_eq!(placed, band.base, "the search starts at the band's base");
        assert!(
            placed <= 0xFFFF_FFFF,
            "a 32-bit guest cannot hold {placed:#x}"
        );

        // And the band is a ceiling, not just a floor: an allocation larger
        // than the whole band is refused rather than placed past its end.
        assert!(
            regions.find_room(&engine, band.size + PAGE).is_none(),
            "a request larger than the band must be answered NULL, not placed above it"
        );
    }

    /// The 64-bit default is unchanged: the same base, and the same 48 GiB of
    /// search span the old fixed granule count covered.
    #[test]
    fn the_default_band_is_the_one_rdex_always_searched() {
        let regions = VirtualRegions::new();
        assert_eq!(regions.search_base, DEFAULT_VIRTUAL_BASE);
        assert_eq!(regions.search_span, 0xC_0000 * ALLOCATION_GRANULARITY);
    }
}
