//! Guest address space, as a trait rather than a data structure.
//!
//! [`Engine`](crate::Engine) is generic over [`MemoryTrait`], so what backs the
//! guest's memory is the consumer's choice: [`OwnedMemory`] holds pages the way
//! Unicorn does, [`CowMemory`] lays a copy-on-write overlay over a read-only
//! backing — which is how `rdex` runs a minidump without being able to write to
//! it — and `remu64-protocol` answers the same trait over a socket. Page size is
//! a const generic (`PS`), defaulting to
//! [`DEFAULT_PAGE_SIZE`].
//!
//! Two conventions run through the whole module and are worth reading before
//! implementing the trait:
//!
//! * **A fault names the byte that could not be satisfied, not the access.**
//!   An access is served region by region; the address and size in an
//!   [`EmulatorError::UnmappedMemory`] are where it stopped and what was left,
//!   which is the only pair that names a page a repair can act on. The engine
//!   forwards that pair to the fault hooks unchanged.
//! * **Presence and permission are different questions.**
//!   [`MemoryTrait::is_mapped`] answers the first; a successful read answers
//!   neither on its own, because a mapped page with no `READ` fails it. Mapping
//!   over a page that is present but unreadable replaces real data with zeroes,
//!   so the distinction is not pedantic.
//!
//! Most of the trait has a default body written in terms of
//! [`find_region`](MemoryTrait::find_region) and
//! [`permissions`](MemoryTrait::permissions); an implementor supplies those,
//! plus [`map`](MemoryTrait::map)/[`unmap`](MemoryTrait::unmap)/
//! [`protect`](MemoryTrait::protect), and overrides the rest only to be faster
//! or to answer differently on purpose.

mod cow_payload;
mod write_watch;
pub use cow_payload::cpu_undo::CpuStoreSurface;
pub(crate) use cow_payload::cpu_undo::Journal as CpuStoreJournal;
mod host_payload;
type CowOverlay = Arc<BTreeMap<u64, Arc<MemoryRegion>>>;

use crate::DEFAULT_PAGE_SIZE;
use crate::error::{AccessKind, EmulatorError, Result};
use bitflags::bitflags;
use std::{
    collections::BTreeMap,
    num::NonZeroUsize,
    ops::Range,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
};

/// "No hint yet." A nonempty region with a representable exclusive end
/// cannot start at `u64::MAX`; this is the initial value of the one-slot hints on
/// [`OwnedMemory`] and [`CowMemory`], and the only value they are ever set
/// to that is not a real key.
const NO_REGION: u64 = u64::MAX;

/// The hints are `AtomicU64` and not `Cell<u64>` so that [`OwnedMemory`] and
/// [`CowMemory`] stay `Send + Sync`: a `Cell` there would silently remove
/// `Sync` from a public type the consumer project (VectRE) holds. This
/// refuses to compile the day that happens.
pub(crate) const fn assert_send_sync<T: Send + Sync>() {}
const _: () = {
    assert_send_sync::<OwnedMemory>();
    assert_send_sync::<CowMemory<OwnedMemory>>();
};

// Alignment and COW page lookup use a mask. Validate its precondition when
// the backing is constructed, rather than on every memory access.
fn assert_valid_page_size(page_size: u64) {
    assert!(
        page_size.is_power_of_two(),
        "page size must be a nonzero power of two, got {page_size}"
    );
}

fn assert_valid_region(addr: u64, size: usize, page_size: u64, operation: &str) {
    assert_eq!(
        addr & (page_size - 1),
        0,
        "{}() addr must be page-aligned: {:#x}",
        operation,
        addr
    );
    assert!(size > 0, "{}() size must > 0: {:#x}", operation, addr);
    assert_eq!(
        (size as u64) & (page_size - 1),
        0,
        "{}() size must be page-aligned: {:#x}",
        operation,
        size
    );
}

/// The exclusive end of `[addr, addr + size)`, or an `Err` rather than a panic
/// when that sum would run off the top of the address space.
///
/// **Why this is an error and the checks above it are assertions.** A
/// misaligned `map()` is a caller that has misunderstood the page size, and
/// there is no sensible thing to return; a range that reaches past `u64::MAX`
/// is an ordinary out-of-range argument, and every operation that computes one
/// already returns [`Result`] and already has an
/// [`EmulatorError::InvalidArgument`] for arguments it will not serve. `addr +
/// size as u64` there panicked with `attempt to add with overflow` in a debug
/// build and wrapped silently in a release one — the release case being the
/// worse of the two, because it produces a region whose end is below its start
/// and every overlap test against it then answers wrongly.
///
/// **This refuses the very last page as well, and that is not new.** A region
/// ending exactly at `u64::MAX + 1` is a perfectly good region whose exclusive
/// end is not a `u64`, and every one of these operations is written in terms of
/// that end. The old code answered the same request with a panic; this one
/// answers it with a reason. Representing it properly means a `u128` end or an
/// inclusive one throughout the module, which is a larger change than the
/// defect justifies and is written down here rather than done quietly.
///
/// Found by task 108 on `OwnedMemory::map` and closed here for `map`, `unmap`
/// and `protect` on both backings, which all made the same addition.
fn region_end(addr: u64, size: usize, operation: &str) -> Result<u64> {
    addr.checked_add(size as u64).ok_or_else(|| {
        EmulatorError::InvalidArgument(format!(
            "{}() range {:#x}+{:#x} has no end this module can represent: the sum is above u64::MAX, so the range reaches the top of the address space",
            operation, addr, size
        ))
    })
}

bitflags! {
    /// What a mapped region allows.
    ///
    /// A region carries one of these whether or not any bit is set: an empty
    /// `Permission` is a page that is *present and refuses everything*, which
    /// is why [`MemoryTrait::is_mapped`] exists and why a read probe is not a
    /// mapping test. The engine checks these on every guest access; the
    /// exception is [`MemoryTrait::write_code`], which bypasses them on purpose
    /// so a host can seed a page the guest itself may not write.
    ///
    /// No relationship between the bits is implied here — but the engine's
    /// fetch path imposes one, and it catches people out: **`EXEC` without
    /// `READ` does not execute.** `Engine::check_executable` asks only for
    /// `EXEC` and is satisfied, then the fetch itself goes through
    /// [`MemoryTrait::read`] and is denied. A fault hook that grants exactly
    /// the `EXEC` it was asked for will fault again on the retry.
    #[derive(Debug, Clone, Copy)]
    pub struct Permission: u32 {
        /// Present, and refuses every access.
        const NONE = 0;
        /// Data reads are allowed.
        const READ = 1 << 0;
        /// Data writes are allowed. Independent of `READ`.
        const WRITE = 1 << 1;
        /// Instruction fetch is allowed — but see the note above: on its own it
        /// is not enough to execute from, because the fetch reads.
        const EXEC = 1 << 2;
        /// All three. What a test or a scratch mapping usually wants, and what
        /// nothing modelling a real process should.
        const ALL = Self::READ.bits() | Self::WRITE.bits() | Self::EXEC.bits();
    }
}

/// Mapping operations are page-aligned; copy-on-write regions can be subpage runs.
///
/// One contiguous run of guest bytes with a single [`Permission`]. Regions are
/// split and merged as `map`/`unmap`/`protect` carve them up, so a caller must
/// not assume the region containing an address is the one it was mapped with.
#[derive(Clone)]
pub struct MemoryRegion {
    /// Guest address of `data[0]`.
    pub address: u64,
    /// The bytes. Its length is the region's size; there is no separate field.
    pub data: Vec<u8>,
    /// Applies to the whole region — a region is precisely a run of bytes that
    /// share one permission set.
    pub permissions: Permission,
}
/// Mapping operations are page-aligned; a backing may lend a shorter or
/// unaligned run. Its permission set applies to every byte of the run.
///
/// A borrowed [`MemoryRegion`], which is what
/// [`MemoryTrait::find_region`] hands back so that an implementor whose bytes
/// live somewhere it does not own — a memory-mapped dump, another process — can
/// answer without copying.
///
/// The lifetime is the one thing to be careful with. `data` is a public `Copy`
/// field, so a `MemoryRegionRef<'a>` handed out with a lifetime longer than the
/// borrow of `self` lets a caller keep the slice after the owner is gone;
/// `rdex`'s `minidump_memory.rs` documents that trap in full, and it is why the
/// trait's signature says `MemoryRegionRef<'_>`.
///
/// It stays a plain struct of public fields, **not** `#[non_exhaustive]`, on
/// purpose: every [`MemoryTrait`] implementor outside this crate builds one in
/// `find_region` (rdex's `ImageMemory` and `MinidumpMemory` do, and so would
/// a consumer's own backing), so a new field or `#[non_exhaustive]` is a
/// breaking change for every backing — and for `rdex::facts`, which
/// re-exports this type since its version 7.
#[derive(Clone)]
pub struct MemoryRegionRef<'a> {
    /// Guest address of `data[0]`.
    pub address: u64,
    /// The bytes, borrowed from whatever owns them.
    pub data: &'a [u8],
    /// The whole region's permissions.
    pub permissions: Permission,
}
/// Like a borrowed region, this can represent a subpage run.
///
/// The mutable counterpart of [`MemoryRegionRef`], returned by
/// [`MemoryTrait::find_region_mut`]. Writing through `data` **bypasses
/// `permissions` entirely** — the field is here to be read, and the caller that
/// went looking for a mutable region is the one answerable for having checked
/// it. A backing that cannot hand out mutable bytes at all (a read-only dump)
/// answers `None` rather than lying.
pub struct MemoryRegionMut<'a> {
    /// Guest address of `data[0]`.
    pub address: u64,
    /// The bytes, mutably borrowed. Writing here is not permission-checked.
    pub data: &'a mut [u8],
    /// The whole region's permissions, for the caller to honour or to bypass
    /// deliberately.
    pub permissions: Permission,
}

/// The six accessors every region shape has, defined once.
///
/// The owned, borrowed and mutably-borrowed regions differ only in how they
/// hold `data`, and all three are public, so writing these out three times
/// would be three chances for them to drift apart.
macro_rules! region {
    ($name:ident) => {
        /// First address in the region.
        pub fn start(&self) -> u64 {
            self.address
        }
        /// One past the last address — the region is half-open, `[start, end)`.
        pub fn end(&self) -> u64 {
            self.address + self.data.len() as u64
        }
        /// `start..end`, for the half-open arithmetic the region splitting is
        /// written in.
        pub fn range(&self) -> Range<u64> {
            self.start()..self.end()
        }
        /// Whether `addr` is one of this region's bytes. `end()` itself is not.
        pub fn contains(&self, addr: u64) -> bool {
            self.range().contains(&addr)
        }
        /// Length in bytes, which is `data.len()`.
        pub fn size(&self) -> usize {
            (self.end() - self.start()) as usize
        }
        /// Index into `data` for the guest address `addr`.
        ///
        /// # Panics
        ///
        /// If `addr` is outside the region. Every caller here has already
        /// established containment — usually by having found the region *by*
        /// this address — so a failure is a bug in the lookup and not a
        /// condition to hand back as an error.
        pub fn offset(&self, addr: u64) -> usize {
            assert!(self.contains(addr));
            (addr - self.address) as usize
        }
    };
}
impl MemoryRegion {
    region!(MemoryRegionOwned);
}
impl MemoryRegionRef<'_> {
    region!(MemoryRegionOwned);
}
impl MemoryRegionMut<'_> {
    region!(MemoryRegionOwned);
}

impl MemoryRegion {
    /// Page-alignment is validated by callers (`map()`) with the actual `PS`
    /// in effect; `copy_page` also legitimately constructs partial-page
    /// regions here, so this constructor itself must not assume page
    /// alignment or a full-page size.
    pub fn new(address: u64, size: usize, permissions: Permission) -> Self {
        assert!(
            size > 0,
            "MemoryRegion::new() size must > 0: {:#x}",
            address
        );

        Self {
            address,
            permissions,
            data: vec![0; size],
        }
    }
    /// Borrow this region in the shape [`MemoryTrait::find_region`] returns.
    pub fn as_ref(&self) -> MemoryRegionRef<'_> {
        MemoryRegionRef {
            address: self.address,
            data: &self.data,
            permissions: self.permissions,
        }
    }
    /// Borrow this region mutably, in the shape
    /// [`MemoryTrait::find_region_mut`] returns.
    pub fn as_mut(&mut self) -> MemoryRegionMut<'_> {
        MemoryRegionMut {
            address: self.address,
            data: &mut self.data,
            permissions: self.permissions,
        }
    }

    /// Cut `[start, end)` out of a region that overlaps it, yielding the
    /// untouched part below the range, the part inside it, and the untouched
    /// part above. The outer parts are `None` when the range reaches that
    /// edge of the region; the inside part always exists because the caller
    /// only carves regions it has already established overlap the range.
    fn carve(
        self,
        start: u64,
        end: u64,
    ) -> (Option<MemoryRegion>, MemoryRegion, Option<MemoryRegion>) {
        let MemoryRegion {
            address,
            mut data,
            permissions,
        } = self;
        let region_end = address + data.len() as u64;

        let above = if end < region_end {
            Some(MemoryRegion {
                address: end,
                data: data.split_off((end - address) as usize),
                permissions,
            })
        } else {
            None
        };

        let (below, inside_address, inside_data) = if start > address {
            let inside = data.split_off((start - address) as usize);
            (
                Some(MemoryRegion {
                    address,
                    data,
                    permissions,
                }),
                start,
                inside,
            )
        } else {
            (None, address, data)
        };

        (
            below,
            MemoryRegion {
                address: inside_address,
                data: inside_data,
                permissions,
            },
            above,
        )
    }
}

/// Restate a fault raised by one step of a composite access in terms of the
/// whole access.
///
/// [`CowMemory`] satisfies an access in steps - faulting a page into the
/// overlay, or handing a chunk to its base - and each step raises a fault
/// describing *itself*: a page-sized `Read` when the caller asked to write four
/// bytes, or a chunk's tail when the caller wanted the whole span. Left alone,
/// those reach a fault hook as a lie about all three fields, and the hook is
/// expected to *act* on them. So every step that can fault runs its error
/// through here, restoring the contract [`MemoryTrait::read`] and
/// [`MemoryTrait::write`] promise: the first byte that could not be satisfied,
/// the bytes still wanted from there, and what the caller was actually doing.
///
/// `from` is where this step began. The address the step reported is kept when
/// it names a byte inside `[from, access_end)` - that is the faulting byte, and
/// it is more precise than `from` - and replaced by `from` otherwise, which is
/// what a page fault-in needs: it names the page base, which can sit before the
/// access even starts.
/// Restate a fault met in the part of an access below the top page against
/// the whole access, `len` bytes from `addr`, whose end is 2^64 and so has no
/// `u64` to give [`restate_fault`].
/// Whether `addr..addr + len` ends exactly at 2^64, its last byte `u64::MAX`:
/// the one access whose end a `u64` cannot hold and that is still a real
/// access. One that runs further wraps, and stays refused by `region_end`.
fn ends_on_the_top_byte(addr: u64, len: usize) -> bool {
    u128::from(addr) + len as u128 == 1u128 << 64
}

fn with_size_to_the_top(error: EmulatorError, addr: u64, len: usize) -> EmulatorError {
    let size_from = |address: u64| len - (address - addr) as usize;
    match error {
        EmulatorError::UnmappedMemory { address, kind, .. } if address >= addr => {
            EmulatorError::UnmappedMemory {
                address,
                size: size_from(address),
                kind,
            }
        }
        EmulatorError::PermissionDenied { address, kind, .. } if address >= addr => {
            EmulatorError::PermissionDenied {
                address,
                size: size_from(address),
                kind,
            }
        }
        other => other,
    }
}

fn restate_fault(
    error: EmulatorError,
    from: u64,
    access_end: u64,
    kind: AccessKind,
) -> EmulatorError {
    // `from < access_end` whenever there are bytes left to satisfy, so the
    // restated size is always at least 1.
    let restate = |reported: u64| {
        let address = if (from..access_end).contains(&reported) {
            reported
        } else {
            from
        };
        (address, (access_end - address) as usize)
    };

    match error {
        EmulatorError::UnmappedMemory { address, .. } => {
            let (address, size) = restate(address);
            EmulatorError::UnmappedMemory {
                address,
                size,
                kind,
            }
        }
        EmulatorError::PermissionDenied { address, .. } => {
            let (address, size) = restate(address);
            EmulatorError::PermissionDenied {
                address,
                size,
                kind,
            }
        }
        other => other,
    }
}

/// How a region map holds its regions: [`OwnedMemory`] owns each one
/// outright, [`CowMemory`]'s overlay holds each behind an `Arc` so clones can
/// share it. The two carving operations below are written once over this.
trait RegionSlot: Sized {
    fn region(&self) -> &MemoryRegion;
    /// The region by value — for a shared one, a copy, which is the
    /// copy-on-write: carving edits the region, so this map's holder must
    /// stop sharing it first.
    fn into_region(self) -> MemoryRegion;
    fn from_region(region: MemoryRegion) -> Self;
}

impl RegionSlot for MemoryRegion {
    fn region(&self) -> &MemoryRegion {
        self
    }
    fn into_region(self) -> MemoryRegion {
        self
    }
    fn from_region(region: MemoryRegion) -> Self {
        region
    }
}

impl RegionSlot for Arc<MemoryRegion> {
    fn region(&self) -> &MemoryRegion {
        self
    }
    fn into_region(self) -> MemoryRegion {
        Arc::unwrap_or_clone(self)
    }
    fn from_region(region: MemoryRegion) -> Self {
        Arc::new(region)
    }
}

/// Regions overlapping a nonempty half-open interval, in address order.
fn overlapping_regions<S: RegionSlot>(
    regions: &BTreeMap<u64, S>,
    addr: u64,
    end: u64,
) -> std::collections::btree_map::Range<'_, u64, S> {
    debug_assert!(addr < end);
    // Regions are nonempty, disjoint and keyed by their start. Only the
    // immediate predecessor can extend into the interval from the left.
    // Every start in [addr, end) is itself an intersection.
    let first = regions
        .range(..addr)
        .next_back()
        .filter(|(_, slot)| slot.region().end() > addr)
        .map_or(addr, |(&start, _)| start);
    regions.range(first..end)
}

fn overlapping_starts<S: RegionSlot>(regions: &BTreeMap<u64, S>, addr: u64, end: u64) -> Vec<u64> {
    overlapping_regions(regions, addr, end)
        .map(|(&start, _)| start)
        .collect()
}

/// Remove `[addr, end)` from `regions`, splitting any region it only
/// partially covers so the rest of that region stays mapped as it was.
///
/// Managing the map is not a guest access, so there is no truly right
/// [`AccessKind`] for "there was nothing here to unmap". It reports the whole
/// requested range as an [`AccessKind::Write`], that being the kind that
/// describes *modifying* the mapping.
fn unmap_range<S: RegionSlot>(regions: &mut BTreeMap<u64, S>, addr: u64, end: u64) -> Result<()> {
    let overlapping = overlapping_starts(regions, addr, end);
    if overlapping.is_empty() {
        return Err(EmulatorError::UnmappedMemory {
            address: addr,
            size: (end - addr) as usize,
            kind: AccessKind::Write,
        });
    }

    for start in overlapping {
        if let Some(slot) = regions.remove(&start) {
            let (below, _inside, above) = slot.into_region().carve(addr, end);
            for part in [below, above].into_iter().flatten() {
                regions.insert(part.address, S::from_region(part));
            }
        }
    }

    Ok(())
}

/// The message [`CowMemory::read`] refuses with when an overlay region starts
/// at the address being read and `find_region` did not report it: the page
/// filter has fallen out of step with the overlay map. A function so the test
/// in this file and the returned `InternalError` cannot drift apart unnoticed.
fn hidden_overlay_region(addr: u64) -> String {
    format!(
        "overlay region at {addr:#x} is hidden from find_region (page filter out of step with the overlay)"
    )
}

/// The message [`CowMemory::unmap`] refuses a base-backed page with.
///
/// One function so the wording is stated once. `tests/memory_model_test.rs`'s
/// reference model repeats it verbatim — the property test compares
/// `InvalidArgument` messages by equality, so any edit here that is not
/// mirrored there fails immediately rather than drifting.
fn cow_unmap_refusal(page_addr: u64) -> String {
    format!(
        "Cannot unmap {page_addr:#x} from a CowMemory: the base still holds this page, \
         and only the overlay can be edited. Dropping the overlay copy would leave the \
         page mapped with the base's original bytes and silently discard the \
         copy-on-write modifications. Use reset_to_base() to discard modifications."
    )
}

/// Apply `perms` to `[addr, end)`, splitting any region it only partially
/// covers so the rest of that region keeps its own permissions.
///
/// Reports a miss the way [`unmap_range`] does: the whole requested range, as
/// an [`AccessKind::Write`], because re-protecting modifies the mapping rather
/// than reading or writing guest data.
fn protect_range<S: RegionSlot>(
    regions: &mut BTreeMap<u64, S>,
    addr: u64,
    end: u64,
    perms: Permission,
) -> Result<()> {
    let overlapping = overlapping_starts(regions, addr, end);
    if overlapping.is_empty() {
        return Err(EmulatorError::UnmappedMemory {
            address: addr,
            size: (end - addr) as usize,
            kind: AccessKind::Write,
        });
    }

    for start in overlapping {
        if let Some(slot) = regions.remove(&start) {
            let (below, mut inside, above) = slot.into_region().carve(addr, end);
            inside.permissions = perms;
            for part in [below, Some(inside), above].into_iter().flatten() {
                regions.insert(part.address, S::from_region(part));
            }
        }
    }

    Ok(())
}

/// What a memory knows about a stretch of addresses without reading them —
/// [`MemoryTrait::stretch_at`]'s answer. Each known kind carries the end of
/// the stretch (exclusive, above the address asked); the next stretch
/// begins there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Stretch {
    /// Nothing is known: read the bytes to find out.
    Unknown,
    /// Not mapped up to `end`: a read of any byte there fails as unmapped.
    Absent {
        /// One past the last unmapped address of the stretch.
        end: u64,
    },
    /// Mapped up to `end`, and every byte reads as zero.
    Zero {
        /// One past the last zero address of the stretch.
        end: u64,
    },
    /// Mapped up to `end`: bytes the memory holds, to be read.
    Held {
        /// One past the last address of the stretch.
        end: u64,
    },
}

/// An optional proof of mapping and protection from the queried address.
///
/// A known answer describes every byte in the half-open interval from that
/// address to `end`. It requires `end` to be strictly greater than the query.
/// It does not predict whether the backing can supply a later read.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Default)]
pub enum PermissionSpan {
    /// The backing has no proof. Query one byte or use another operation.
    #[default]
    Unknown,
    /// All bytes in the span are unmapped.
    Unmapped {
        /// Exclusive end of the unmapped run.
        end: u64,
    },
    /// All bytes are mapped with these exact permissions, possibly none.
    Mapped {
        /// Exclusive end of the homogeneous run.
        end: u64,
        /// Permission bits for every byte in the run.
        permissions: Permission,
    },
}

impl PermissionSpan {
    /// Ignore malformed or non-progressing hints and respect a nearer boundary.
    fn clipped(self, addr: u64, limit: u64) -> Self {
        match self {
            Self::Mapped { end, permissions } if addr < end.min(limit) => Self::Mapped {
                end: end.min(limit),
                permissions,
            },
            Self::Unmapped { end } if addr < end.min(limit) => Self::Unmapped {
                end: end.min(limit),
            },
            _ => Self::Unknown,
        }
    }
}

/// The result of reading a source-coupled prefix of a guest memory range.
///
/// Unlike [`PermissionSpan`], a mapped result proves that the bytes copied
/// and the permissions came from the same selected source. The nonzero length
/// cannot exceed the destination offered to [`MemoryTrait::materialize_run`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Default)]
pub enum MaterializedRun {
    /// The backing cannot promise a source-coupled answer.
    #[default]
    Unsupported,
    /// The selected prefix is genuinely unmapped; no bytes were supplied.
    Unmapped {
        /// Length of the unmapped prefix.
        len: NonZeroUsize,
    },
    /// The selected prefix was read with these exact permissions.
    Mapped {
        /// Number of initialized bytes at the front of the destination.
        len: NonZeroUsize,
        /// The selected source's permissions, including READ.
        permissions: Permission,
    },
}

impl MaterializedRun {
    fn checked(self, addr: u64, offered: usize) -> Result<Self> {
        let len = match self {
            Self::Unsupported => return Ok(self),
            Self::Unmapped { len } => len,
            Self::Mapped { len, permissions } => {
                if !permissions.contains(Permission::READ) || !Permission::ALL.contains(permissions)
                {
                    return Err(EmulatorError::InternalError(format!(
                        "materializing at {addr:#x}: backing returned bytes with invalid rights {permissions:?}"
                    )));
                }
                len
            }
        };
        if len.get() > offered {
            return Err(EmulatorError::InternalError(format!(
                "materializing at {addr:#x}: backing returned {} bytes for destination length {offered}",
                len.get()
            )));
        }
        Ok(self)
    }
}

/// Select the representable nonempty prefix starting at `addr` and ending
/// no later than the supplied source boundary.
fn materialized_prefix(addr: u64, end: u64, offered: usize) -> Result<NonZeroUsize> {
    NonZeroUsize::new(end.saturating_sub(addr).min(offered as u64) as usize).ok_or_else(|| {
        EmulatorError::InternalError(format!(
            "materializing at {addr:#x}: no progress toward the selected boundary {end:#x}"
        ))
    })
}

/// Read a region already selected in a stable local backing. The region
/// lends its own bytes and rights, not a view that resolves again on read.
fn materialize_local(
    region: MemoryRegionRef<'_>,
    addr: u64,
    dst: &mut [u8],
) -> Result<MaterializedRun> {
    if !region.permissions.contains(Permission::READ) {
        return Err(EmulatorError::PermissionDenied {
            address: addr,
            size: dst.len(),
            kind: AccessKind::Read,
        });
    }
    let len = materialized_prefix(addr, region.end(), dst.len())?;
    let run = (MaterializedRun::Mapped {
        len,
        permissions: region.permissions,
    })
    .checked(addr, dst.len())?;
    let offset = region.offset(addr);
    dst[..len.get()].copy_from_slice(&region.data[offset..offset + len.get()]);
    Ok(run)
}

/// A guest address space the engine can run against.
///
/// # What an implementor actually has to write
///
/// Six methods have no default: [`find_region`](Self::find_region),
/// [`find_region_mut`](Self::find_region_mut), [`permissions`](Self::permissions),
/// [`map`](Self::map), [`unmap`](Self::unmap) and [`protect`](Self::protect).
/// Everything else — the whole read/write surface the engine actually uses — is
/// written once here in terms of those, so a new backing gets the fault
/// conventions right by construction rather than by remembering them.
///
/// Overriding a defaulted method is for going faster or for answering
/// *differently on purpose*, and the second case has to be argued: the
/// defaults are where "a fault names the byte that could not be satisfied" and
/// "a refusal is never silently an `Ok`" are enforced.
///
/// # `PS` is a promise about `map`, not about `read`
///
/// The page size is a const generic because [`CowMemory`] copies whole pages and
/// has to agree with its base about how big one is. It constrains
/// [`map`](Self::map)/[`unmap`](Self::unmap)/[`protect`](Self::protect), whose
/// arguments must be page-aligned — `OwnedMemory` *asserts* this rather than
/// returning an error, because a misaligned map is a caller bug and not a
/// runtime condition. Reads and writes are byte-granular and unaffected.
///
/// An erased backing in a `Box`, `Rc`, or `Arc` can borrow from its caller;
/// the adapter cannot outlive that borrow. The erased `Arc` backing also
/// requires `Send + Sync`. An embedding API may require a longer lifetime.
pub trait MemoryTrait<const PS: u64 = DEFAULT_PAGE_SIZE> {
    /// Internal precise-store capability. Transparent adapters may forward it
    /// only for the same stable backing to which they forward all guest stores.
    #[doc(hidden)]
    fn cpu_store_surface(&mut self) -> Option<CpuStoreSurface<'_>> {
        None
    }

    /// Payload capacity retained by this backing, in bytes, or `None` when
    /// unknown. Excludes region metadata, allocator overhead and external
    /// base pages. Shared overlay payload is reported per retaining backing;
    /// summing reports across forks does not measure process RSS. When COW is
    /// metered the report instead covers its entire fork family, counting each
    /// buffer once, including in-flight payload reservations.
    fn host_byte_usage(&self) -> Option<u64> {
        None
    }

    /// Enforced payload ceiling, if any. Telemetry alone is not enforcement.
    fn host_byte_limit(&self) -> Option<u64> {
        None
    }

    /// Set a ceiling only if the backing can enforce admission before allocating
    /// payload. Unsupported providers must refuse a finite limit, never guess.
    fn set_host_byte_limit(&mut self, limit: Option<u64>) -> Result<()> {
        if limit.is_some() {
            Err(EmulatorError::InvalidArgument(
                "backing cannot enforce a host payload-byte limit".into(),
            ))
        } else {
            Ok(())
        }
    }

    /// Find a memory region containing the given address.
    ///
    /// **IMPORTANT: This method is for optimization purposes ONLY.**
    /// It is NOT required to return a region even if the address is valid.
    /// If this method returns `None`, callers should fall back to using
    /// `read`/`write` methods instead.
    fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>>;

    /// Find a mutable memory region containing the given address.
    ///
    /// **IMPORTANT: This method is for optimization purposes ONLY.**
    /// It is NOT required to return a region even if the address is valid.
    /// If this method returns `None`, callers should fall back to using
    /// `read`/`write` methods instead.
    ///
    /// It is free to be *less* generous than [`MemoryTrait::find_region`], and
    /// four implementors in this workspace are — `MinidumpMemory`,
    /// `&MinidumpMemory`, `DumpWithDiskImages` and `ImageMemory` answer `None`
    /// for every address, which is how a read-only backing refuses every
    /// write at its first lookup. What it must not do is answer for a
    /// *sub-range* of an extent that [`MemoryTrait::write`] is about to
    /// commit: the default `write` checks the whole extent and commits it
    /// through **this** method, so a backing whose two lookups disagree part
    /// of the way through a straddling store would be checked on one map and
    /// written through another.
    fn find_region_mut(&mut self, addr: u64) -> Option<MemoryRegionMut<'_>>;

    /// Get the permissions for the memory at the given address.
    /// Returns the permissions if the address is valid, or an error if unmapped.
    fn permissions(&self, addr: u64) -> Result<Permission>;

    /// Is anything mapped at `addr`?
    ///
    /// This asks about *presence* only. A region is mapped whether or not it
    /// is readable, writable or executable — a page with no permissions at all
    /// is still a page, and mapping something else over it destroys a real
    /// region.
    ///
    /// That is the distinction a read probe cannot make: `read(addr, &mut [0;
    /// 1]).is_ok()` is `false` both for "nothing here" and for "here, but not
    /// readable", so any caller using one as a mapping test treats a
    /// protected region as absent. Ask this instead.
    ///
    /// The default is written in terms of [`MemoryTrait::permissions`], which
    /// already tells [`EmulatorError::UnmappedMemory`] apart from a successful
    /// lookup of a zero-permission region. Override it only to answer presence
    /// more cheaply, or if an implementor's `permissions` can fail for an
    /// address that is nevertheless mapped.
    fn is_mapped(&self, addr: u64) -> bool {
        self.permissions(addr).is_ok()
    }

    /// What this memory knows about the bytes from `addr` on without
    /// reading them: that they are not mapped, that they read as zeros, or
    /// that they are held — each up to an end — or nothing
    /// ([`Stretch::Unknown`], the default).
    ///
    /// A reader that walks a range page by page (a module read back out of
    /// a dump, a scan of a section) asks this to step over what is not there
    /// in one move instead of one failed read per page, so that its work
    /// follows the bytes the memory holds, not the size of the range it was
    /// handed (rdex task FUZZ-F1 round 1: a header declaring 1 GiB cost a
    /// second of page reads). The answer is a promise about the whole
    /// stretch: [`Stretch::Absent`] means a read of any byte of it fails as
    /// unmapped, [`Stretch::Zero`] that any byte of it reads as zero, and
    /// [`Stretch::Held`] only that it is mapped — a held byte is read.
    /// [`Stretch::Unknown`] is always a correct answer; an override answers
    /// more only where it is sure. Nothing in the engine asks this.
    fn stretch_at(&self, addr: u64) -> Stretch {
        let _ = addr;
        Stretch::Unknown
    }

    /// Prove the exact mapping and permissions of a run beginning at `addr`
    /// without reading its bytes. Returning [`PermissionSpan::Unknown`] is
    /// always valid. A known result must advance past `addr` and agree with
    /// [`Self::is_mapped`] and [`Self::permissions`] throughout the run.
    ///
    /// By default only a borrowed region proves permissions. An absent
    /// stretch proves a gap, but a held or zero stretch does not prove rights.
    fn permission_span(&self, addr: u64) -> PermissionSpan {
        if let Some(region) = self.find_region(addr)
            && region.address <= addr
            && let Some(end) = region.address.checked_add(region.data.len() as u64)
            && end > addr
        {
            return PermissionSpan::Mapped {
                end,
                permissions: region.permissions,
            };
        }
        match self.stretch_at(addr) {
            Stretch::Absent { end } if end > addr => PermissionSpan::Unmapped { end },
            _ => PermissionSpan::Unknown,
        }
    }

    /// Read one homogeneous prefix and return its exact permissions, both
    /// from the same selected source. For a mapped result, initialize exactly
    /// the returned prefix of `dst`; it must be readable. For a genuinely
    /// unmapped prefix return [`MaterializedRun::Unmapped`], not fabricated
    /// zero bytes. An empty destination returns [`MaterializedRun::Unsupported`].
    ///
    /// Keep the source selection fixed through the read. If that provider
    /// cannot supply the bytes, propagate its actual error, or return a
    /// diagnostic [`EmulatorError::InternalError`] when the selection can no
    /// longer be justified. Do not pair a new provider's bytes with old
    /// rights. An error does not describe any publishable bytes in `dst`.
    ///
    /// The default is [`MaterializedRun::Unsupported`]; separate calls to
    /// [`Self::permission_span`] and [`Self::read`] cannot in general meet
    /// this contract. Existing backings may leave this method alone for
    /// ordinary reads. To serve as a writable CoW backing, implement this
    /// method or wrap the backing in an adapter that can prove source
    /// consistency. CoW refuses unsupported materialization in a named
    /// `InternalError`, rather than silently changing guest bytes or rights.
    fn materialize_run(&self, _addr: u64, _dst: &mut [u8]) -> Result<MaterializedRun> {
        Ok(MaterializedRun::Unsupported)
    }

    /// Optional fast path for one nonempty, contiguous decoder window.
    ///
    /// A successful call must initialize the entire buffer with readable
    /// and executable bytes from the same selected source and agree with
    /// its regular read and exact permission queries. Return false without
    /// modifying the buffer or performing any observable read if the whole
    /// window cannot be proved. The normal fetch then retains its faults
    /// and hooks. By default a backing never opts in.
    #[doc(hidden)]
    fn try_read_execute_window(&self, _addr: u64, _buf: &mut [u8]) -> bool {
        false
    }

    /// Read `buf.len()` bytes starting at `addr`.
    ///
    /// A fault names the first byte that could not be satisfied and how many
    /// bytes were still wanted from there, so a consumer that maps
    /// `[address, address + size)` has fixed the whole remaining access.
    ///
    /// That pair — not the access base and its full length — is what the engine
    /// forwards verbatim to `on_mem_fault`/`on_prot_fault`, because it is the
    /// one that names a page a repair can act on.
    ///
    /// The kind is always [`AccessKind::Read`]: memory cannot tell that a read
    /// is really an instruction fetch. The engine's fetch path relabels it.
    //
    // `#[inline]` because this is the fetch, once per executed instruction,
    // and the default (multi-codegen-unit) profile stopped inlining it into
    // the engine's loop at `6064b55` (ERRSIZE): an out-of-line call with a
    // full eight-register prologue per instruction, 8% more instructions
    // retired by a `hot_loop`-only build than at `6eb1857`, and a
    // branch-mispredict storm in that layout. With the hint the loop calls
    // what it called at `6eb1857` again, and the excess is 4%. The
    // measurement is in `remu64/benches/perf.recorded` (task PERFREG).
    #[inline]
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<()> {
        let mut offset = 0;
        let mut current_addr = addr;

        while offset < buf.len() {
            let region =
                self.find_region(current_addr)
                    .ok_or_else(|| EmulatorError::UnmappedMemory {
                        address: current_addr,
                        size: buf.len() - offset,
                        kind: AccessKind::Read,
                    })?;

            if !region.permissions.contains(Permission::READ) {
                return Err(EmulatorError::PermissionDenied {
                    address: current_addr,
                    size: buf.len() - offset,
                    kind: AccessKind::Read,
                });
            }

            let region_offset = region.offset(current_addr);
            let available = region.size() - region_offset;
            let to_copy = std::cmp::min(available, buf.len() - offset);

            buf[offset..offset + to_copy]
                .copy_from_slice(&region.data[region_offset..region_offset + to_copy]);

            offset += to_copy;
            current_addr += to_copy as u64;
        }

        Ok(())
    }

    /// Write `data` starting at `addr`.
    ///
    /// A fault names the first byte that could not be satisfied and how many
    /// bytes were still wanted from there, and always reports
    /// [`AccessKind::Write`]. As with [`MemoryTrait::read`], that pair is what
    /// reaches a fault hook unchanged.
    ///
    /// # A guest store is all-or-nothing
    ///
    /// A store that runs off the end of a mapping commits **none** of itself,
    /// which is what the hardware does and is not what this walk used to do.
    /// It wrote region by region and kept whatever fit, so a four-byte store
    /// two bytes below a guard page left those two bytes changed and then
    /// reported the fault. Measured on this host through the differential
    /// oracle's fault net (wave 6 task H2-R, review finding F1): a
    /// `rep movsw` whose element straddles the boundary leaves the bytes below
    /// it **untouched** on silicon, and remu64 had overwritten them. A guest
    /// that handles the fault and reads its own buffer — exactly rdex's shape,
    /// a VEH running on a page fault — could see bytes no processor would have
    /// written there.
    ///
    /// The cost is paid only by a store that spans more than one region: the
    /// first lookup answers the common case, and only a straddling access
    /// walks the extent twice, once to check it and once to commit it.
    /// [`MemoryTrait::write_code`] keeps the opposite contract on purpose —
    /// it is the *host's* door and its doc says so.
    fn write(&mut self, addr: u64, data: &[u8]) -> Result<()> {
        // A write of nothing succeeds anywhere, including at an address
        // nothing is mapped at. That is what the walk this replaced did — its
        // `while offset < data.len()` never ran — and it is the same answer
        // `read` gives an empty buffer. Stated rather than inherited, because
        // the single-region path below looks up the region *before* it looks
        // at the length and would otherwise refuse.
        if data.is_empty() {
            return Ok(());
        }

        // The whole store inside one region, which is nearly every store: one
        // lookup, one copy, and no second walk.
        {
            // Built on the miss only; see `OwnedMemory::permissions`.
            let Some(region) = self.find_region_mut(addr) else {
                return Err(EmulatorError::UnmappedMemory {
                    address: addr,
                    size: data.len(),
                    kind: AccessKind::Write,
                });
            };
            if !region.permissions.contains(Permission::WRITE) {
                return Err(EmulatorError::PermissionDenied {
                    address: addr,
                    size: data.len(),
                    kind: AccessKind::Write,
                });
            }
            let region_offset = region.offset(addr);
            if region.size() - region_offset >= data.len() {
                region.data[region_offset..region_offset + data.len()].copy_from_slice(data);
                return Ok(());
            }
        }

        // Straddling. Walk the whole extent first and refuse before anything
        // is committed; the error is the same one the commit walk below would
        // have raised at the same byte.
        //
        // The walk asks [`MemoryTrait::find_region_mut`], the same lookup the
        // commit walk uses, and that is load-bearing rather than incidental.
        // Checking with `find_region` and committing with `find_region_mut`
        // would make the rule only as strong as the agreement between two
        // methods nothing requires to agree — and four implementors in this
        // workspace deliberately disagree, answering `find_region_mut` with
        // `None` for every address so that they are read-only. They are
        // refused at the fast path today, so nothing was wrong; but an
        // implementor whose `find_region` was more generous than its
        // `find_region_mut` over *part* of an extent would have passed the
        // check and then committed a partial write, which is the one thing
        // this body exists to prevent (re-review finding M-9). Pinned by
        // `mem_fault_test.rs`'s `a_backing_whose_two_lookups_disagree…`.
        {
            let mut offset = 0;
            let mut current_addr = addr;
            while offset < data.len() {
                let region = self.find_region_mut(current_addr).ok_or_else(|| {
                    EmulatorError::UnmappedMemory {
                        address: current_addr,
                        size: data.len() - offset,
                        kind: AccessKind::Write,
                    }
                })?;
                if !region.permissions.contains(Permission::WRITE) {
                    return Err(EmulatorError::PermissionDenied {
                        address: current_addr,
                        size: data.len() - offset,
                        kind: AccessKind::Write,
                    });
                }
                let available = region.size() - region.offset(current_addr);
                let step = std::cmp::min(available, data.len() - offset);
                offset += step;
                current_addr += step as u64;
            }
        }

        let mut offset = 0;
        let mut current_addr = addr;

        while offset < data.len() {
            let region = self.find_region_mut(current_addr).ok_or_else(|| {
                EmulatorError::UnmappedMemory {
                    address: current_addr,
                    size: data.len() - offset,
                    kind: AccessKind::Write,
                }
            })?;

            if !region.permissions.contains(Permission::WRITE) {
                return Err(EmulatorError::PermissionDenied {
                    address: current_addr,
                    size: data.len() - offset,
                    kind: AccessKind::Write,
                });
            }

            let region_offset = region.offset(current_addr);
            let available = region.size() - region_offset;
            let to_copy = std::cmp::min(available, data.len() - offset);

            region.data[region_offset..region_offset + to_copy]
                .copy_from_slice(&data[offset..offset + to_copy]);

            offset += to_copy;
            current_addr += to_copy as u64;
        }

        Ok(())
    }

    /// Write `data` at `addr` **without checking [`Permission::WRITE`]**.
    ///
    /// This is how a host seeds guest memory: the code a run is about to
    /// execute lives on a page that is `READ | EXEC`, and an image's `.rdata`
    /// is not writable either, so a permission-respecting write cannot place
    /// them. Every other rule still applies — the page must be *mapped*, and an
    /// unmapped one is refused with [`EmulatorError::UnmappedMemory`] carrying
    /// [`AccessKind::Write`].
    ///
    /// Not on any guest path. Nothing the emulated program does reaches it;
    /// this is the host's own door, and using it to service a guest store would
    /// make every `PermissionDenied` in the engine a lie.
    ///
    /// It is **not atomic**: the walk writes region by region, so a call that
    /// runs off the end of a mapping has already written the part that fit.
    /// `tests/cow_write_code_test.rs` pins that.
    fn write_code(&mut self, addr: u64, data: &[u8]) -> Result<()> {
        let mut offset = 0;
        let mut current_addr = addr;

        while offset < data.len() {
            let region = self.find_region_mut(current_addr).ok_or_else(|| {
                EmulatorError::UnmappedMemory {
                    address: current_addr,
                    size: data.len() - offset,
                    kind: AccessKind::Write,
                }
            })?;

            let region_offset = region.offset(current_addr);
            let available = region.size() - region_offset;
            let to_copy = std::cmp::min(available, data.len() - offset);

            region.data[region_offset..region_offset + to_copy]
                .copy_from_slice(&data[offset..offset + to_copy]);

            offset += to_copy;
            current_addr += to_copy as u64;
        }

        Ok(())
    }

    /// Read one byte.
    ///
    /// This and the seven fixed-width helpers after it are defined in terms of
    /// [`read`](Self::read)/[`write`](Self::write), which gives them three
    /// properties worth stating once: they are permission-checked, they are
    /// **little-endian**, and they are **not atomic**. A value straddling two
    /// regions is transferred in pieces and can fault half-way, having already
    /// moved the part that fit — there is no wider guarantee here than the byte
    /// loop underneath provides.
    fn read_u8(&self, addr: u64) -> Result<u8> {
        let mut buf = [0u8; 1];
        self.read(addr, &mut buf)?;
        Ok(buf[0])
    }

    /// Two bytes, little-endian. See [`read_u8`](Self::read_u8).
    fn read_u16(&self, addr: u64) -> Result<u16> {
        let mut buf = [0u8; 2];
        self.read(addr, &mut buf)?;
        Ok(u16::from_le_bytes(buf))
    }

    /// Four bytes, little-endian. See [`read_u8`](Self::read_u8).
    fn read_u32(&self, addr: u64) -> Result<u32> {
        let mut buf = [0u8; 4];
        self.read(addr, &mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    /// Eight bytes, little-endian. See [`read_u8`](Self::read_u8).
    fn read_u64(&self, addr: u64) -> Result<u64> {
        let mut buf = [0u8; 8];
        self.read(addr, &mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    /// Store one byte. See [`read_u8`](Self::read_u8) for what these helpers
    /// do and do not guarantee.
    fn write_u8(&mut self, addr: u64, value: u8) -> Result<()> {
        self.write(addr, &[value])
    }

    /// Store two bytes, little-endian.
    fn write_u16(&mut self, addr: u64, value: u16) -> Result<()> {
        self.write(addr, &value.to_le_bytes())
    }

    /// Store four bytes, little-endian.
    fn write_u32(&mut self, addr: u64, value: u32) -> Result<()> {
        self.write(addr, &value.to_le_bytes())
    }

    /// Store eight bytes, little-endian.
    fn write_u64(&mut self, addr: u64, value: u64) -> Result<()> {
        self.write(addr, &value.to_le_bytes())
    }

    /// Map memory at the given address with the specified permissions.
    ///
    /// **IMPORTANT: All parameters must be aligned to page boundaries.**
    /// - `addr` must be page-aligned
    /// - `size` must be a multiple of the page size
    fn map(&mut self, addr: u64, size: usize, perms: Permission) -> Result<()>;

    /// Unmap memory at the given address.
    ///
    /// **IMPORTANT: All parameters must be aligned to page boundaries.**
    /// - `addr` must be page-aligned
    /// - `size` must be a multiple of the page size
    fn unmap(&mut self, addr: u64, size: usize) -> Result<()>;

    /// Change memory permissions for the given address range.
    ///
    /// **IMPORTANT: All parameters must be aligned to page boundaries.**
    /// - `addr` must be page-aligned
    /// - `size` must be a multiple of the page size
    fn protect(&mut self, addr: u64, size: usize, perms: Permission) -> Result<()>;
}

/// A guest address space this crate owns outright: a sorted map of regions,
/// each holding its own `Vec<u8>`.
///
/// The Unicorn-shaped default, and what [`Engine::new`](crate::Engine::new)
/// gives you. Nothing is allocated until [`map`](MemoryTrait::map), and an
/// address with no region is genuinely absent rather than zero — which is the
/// property `rdex` learned to want the hard way, and why nothing here fills a
/// gap on a caller's behalf.
///
/// `map` refuses to overlap an existing region with
/// [`EmulatorError::InvalidArgument`]; `unmap` and `protect` split regions they
/// only partly cover, so the region containing an address is not necessarily
/// the one that was mapped there.
pub struct OwnedMemory<const PS: u64 = DEFAULT_PAGE_SIZE> {
    regions: BTreeMap<u64, MemoryRegion>,
    payload: Option<host_payload::Limit>,
    /// Start address of the region the last successful `find_region`/
    /// `find_region_mut` hit, or [`NO_REGION`] before the first one. This is
    /// only ever a *key* into `regions`, never a copy of what the key held:
    /// on every use it is re-fetched from the live map with `get` and the
    /// region that comes back is `contains`-checked before it is believed.
    /// So a key that `unmap` removed answers `None` and the full scan runs;
    /// a key that `protect` re-inserted, or that `unmap` then `map` put back
    /// with other permissions, answers with the region the map holds *now*;
    /// and a key whose region was split answers with whichever part now
    /// starts at that key, which either contains the address (and is then
    /// the right answer) or fails the check and yields to the scan. Nothing
    /// resets this on mutation, and nothing needs to, because a region that
    /// is present at its key and contains the address is the only region
    /// that can contain it: regions in `regions` never overlap (`map` refuses
    /// an overlap outright; `unmap_range` and `protect_range` only carve a
    /// region into non-overlapping parts). A backing that let two regions
    /// overlap could not use this cache. `AtomicU64`/`Relaxed` rather than
    /// `Cell` keeps `OwnedMemory` `Sync`; Relaxed is enough because the value
    /// is a hint, not a source of truth.
    last_hit: AtomicU64,
}

impl<const PS: u64> Default for OwnedMemory<PS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const PS: u64> OwnedMemory<PS> {
    /// An address space with nothing mapped, where every access faults.
    ///
    /// # Panics
    /// Panics if `PS` is not a nonzero power of two.
    pub fn new() -> Self {
        assert_valid_page_size(PS);
        Self {
            regions: BTreeMap::new(),
            payload: None,
            last_hit: AtomicU64::new(NO_REGION),
        }
    }
    /// Every region, in ascending address order.
    ///
    /// The count is not stable across `unmap`/`protect`, which split regions —
    /// a caller asserting on it is asserting on the splitting, not on what the
    /// guest can reach.
    pub fn regions(&self) -> impl Iterator<Item = &MemoryRegion> {
        self.regions.values()
    }
}

impl<const PS: u64> MemoryTrait<PS> for OwnedMemory<PS> {
    fn host_byte_usage(&self) -> Option<u64> {
        Some(self.retained_payload())
    }
    fn host_byte_limit(&self) -> Option<u64> {
        self.payload.map(|b| b.ceiling)
    }
    fn set_host_byte_limit(&mut self, limit: Option<u64>) -> Result<()> {
        self.configure_payload(limit)
    }

    /// A region is held to its end; between regions nothing is mapped, up
    /// to the next region's start.
    fn stretch_at(&self, addr: u64) -> Stretch {
        if let Some((_, region)) = self.regions.range(..=addr).next_back()
            && region.contains(addr)
        {
            return Stretch::Held { end: region.end() };
        }
        let end = self
            .regions
            .range(addr..)
            .next()
            .map_or(u64::MAX, |(&start, _)| start);
        Stretch::Absent { end }
    }

    fn materialize_run(&self, addr: u64, dst: &mut [u8]) -> Result<MaterializedRun> {
        if dst.is_empty() {
            return Ok(MaterializedRun::Unsupported);
        }
        let end = region_end(addr, dst.len(), "materialize_run")?;
        if let Some(region) = self.find_region(addr) {
            return materialize_local(region, addr, dst);
        }
        let boundary = self
            .regions
            .range(addr..)
            .next()
            .map_or(end, |(&start, _)| start.min(end));
        Ok(MaterializedRun::Unmapped {
            len: materialized_prefix(addr, boundary, dst.len())?,
        })
    }

    #[inline]
    fn try_read_execute_window(&self, addr: u64, buf: &mut [u8]) -> bool {
        if buf.is_empty() {
            return false;
        }
        let Some(region) = self.find_region(addr) else {
            return false;
        };
        if !region
            .permissions
            .contains(Permission::READ | Permission::EXEC)
        {
            return false;
        }
        let offset = region.offset(addr);
        let Some(bytes) = region.data[offset..].get(..buf.len()) else {
            return false;
        };
        buf.copy_from_slice(bytes);
        true
    }

    fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        let hint = self.last_hit.load(Relaxed);
        if hint != NO_REGION
            && let Some(region) = self.regions.get(&hint)
            && region.contains(addr)
        {
            return Some(region.as_ref());
        }

        let (start, region) = self.regions.range(..=addr).next_back()?;
        if !region.contains(addr) {
            return None;
        }
        self.last_hit.store(*start, Relaxed);
        Some(region.as_ref())
    }

    fn find_region_mut(&mut self, addr: u64) -> Option<MemoryRegionMut<'_>> {
        let hint = self.last_hit.load(Relaxed);
        // Resolved as a plain `bool` through a *shared* borrow first: a
        // `get_mut` for the check and another for the return would be two
        // overlapping mutable borrows of `self.regions` with the same
        // output lifetime as `&mut self`, which the borrow checker refuses
        // even though the two never execute together (E0499).
        let hint_hits = hint != NO_REGION
            && self
                .regions
                .get(&hint)
                .is_some_and(|region| region.contains(addr));
        if hint_hits {
            return self.regions.get_mut(&hint).map(|region| region.as_mut());
        }

        let (start, region) = self.regions.range_mut(..=addr).next_back()?;
        if !region.contains(addr) {
            return None;
        }
        // Copy the start out before it is believed: `region` still borrows
        // `self.regions` at this point, so the store below reads a plain
        // `u64` rather than holding the map borrow open any longer than
        // `region.as_mut()` needs it.
        let start = *start;
        self.last_hit.store(start, Relaxed);
        Some(region.as_mut())
    }

    /// A permission query concerns a single address, so a miss is reported as
    /// a 1-byte [`AccessKind::Read`]; a caller that knows better — the engine's
    /// executability check, for one — relabels it.
    fn permissions(&self, addr: u64) -> Result<Permission> {
        // The error is built on the miss only, never on the hit. This runs
        // twice per executed instruction (`check_executable`), and an
        // `ok_or(EmulatorError::..)` here built one on every call and dropped
        // it on every hit, through `EmulatorError`'s out-of-line drop glue
        // (task PERFREG; the figures are in `remu64/benches/perf.recorded`).
        // `let .. else` rather than `ok_or_else`, because clippy's
        // `unnecessary_lazy_evaluations` calls a closure around a plain enum
        // literal unnecessary and asks for exactly that eager form back.
        let Some(region) = self.find_region(addr) else {
            return Err(EmulatorError::UnmappedMemory {
                address: addr,
                size: 1,
                kind: AccessKind::Read,
            });
        };
        Ok(region.permissions)
    }

    fn map(&mut self, addr: u64, size: usize, perms: Permission) -> Result<()> {
        assert_valid_region(addr, size, PS, "map");

        let end = region_end(addr, size, "map")?;

        if overlapping_regions(&self.regions, addr, end)
            .next()
            .is_some()
        {
            return Err(EmulatorError::InvalidArgument(format!(
                "Memory overlap at {:#x}-{:#x}",
                addr, end
            )));
        }

        if let Some(b) = self.payload {
            let used = b.admit(b.used, size as u64)?;
            let data = vec![0; size].into_boxed_slice().into_vec();
            self.regions.insert(
                addr,
                MemoryRegion {
                    address: addr,
                    data,
                    permissions: perms,
                },
            );
            self.payload = Some(host_payload::Limit { used, ..b });
        } else {
            self.regions
                .insert(addr, MemoryRegion::new(addr, size, perms));
        }
        Ok(())
    }

    fn unmap(&mut self, addr: u64, size: usize) -> Result<()> {
        assert_valid_region(addr, size, PS, "unmap");
        let end = region_end(addr, size, "unmap")?;
        if let Some(limit) = self.payload {
            return self.edit_with_limit(addr, end, None, limit);
        }
        unmap_range(&mut self.regions, addr, end)
    }

    fn protect(&mut self, addr: u64, size: usize, perms: Permission) -> Result<()> {
        assert_valid_region(addr, size, PS, "protect");
        let end = region_end(addr, size, "protect")?;
        if let Some(limit) = self.payload {
            return self.edit_with_limit(addr, end, Some(perms), limit);
        }
        protect_range(&mut self.regions, addr, end, perms)
    }
}

/// A writable address space over a backing that cannot be written.
///
/// Reads fall through to `base`; the first write to a page copies that page
/// into an overlay and every later access to it is served from there. That is
/// what lets `rdex` run a guest out of a memory-mapped minidump — the dump is
/// read-only and shared, and the guest still gets to store.
///
/// Three consequences that are not obvious from the shape:
///
/// * **A page the base will not hand over is not copied.** If the base has the
///   page but refuses to read it, `copy_page` raises
///   [`EmulatorError::PermissionDenied`] rather than filling the overlay with
///   zeroes. There is no honest way to invent those bytes.
/// * **`unmap` of a base-backed page is refused**, with a message
///   `tests/memory_model_test.rs` compares verbatim. Dropping the overlay copy
///   would leave the page mapped with the base's *original* bytes and silently
///   discard the modifications; [`reset_to_base`](Self::reset_to_base) is the
///   deliberate way to do that.
/// * **`map` will not shadow the base.** A page the base already holds cannot
///   have a fresh zeroed overlay laid over it, which is what stops a fault hook
///   from turning a permission problem into invented data.
///
/// A Bloom filter over page addresses keeps the common case — a read of a page
/// with no overlay — from touching the overlay map at all. It is consulted only
/// as a negative test, so a false positive costs a lookup and nothing else.
///
/// # Clones share, and copy a page only when one of them writes it
///
/// [`Clone`] is O(1) whatever the overlay holds (task COWSNAP): the page map
/// sits behind one `Arc`, each overlay region behind another, and a clone takes
/// two reference counts, copies the 512-byte filter and clones the base. So a
/// clone is a cheap snapshot — to fork a run, to reset one, or to give each
/// reader thread its own copy and with it its own last-hit hint.
///
/// Sharing is invisible. Every path that changes the overlay goes through
/// `Arc::make_mut`: the first write after a clone copies the page map (its
/// pointers, not its pages) and the one region it writes, and every later
/// write to that region is in place. A write through one clone is never seen
/// by another, which `tests/memory_model_test.rs` checks against deep-copied
/// models over random interleavings of accesses, clones, drops and resets,
/// and `tests/cow_clone_cost_test.rs` counts the allocations of.
///
/// [`find_region_mut`](MemoryTrait::find_region_mut) is where a shared region
/// is copied, because a mutable borrow is a promise to write: the region it
/// returns is always this clone's own. With a finite host-byte ceiling the
/// optional mutable view returns None rather than allocating; use a fallible
/// write to detach. Set the limit before forking (or on an unshared overlay).
/// Subsequent forks share one ceiling, including base materialization scratch;
/// an active family cannot remove or change it until other members drop.
/// Metered range edits and writes publish no changes on error. Retaining an
/// old buffer until the whole operation commits can require temporary headroom.
/// External base storage, region bookkeeping and allocator overhead are excluded.
///
/// # Branching from a fixed, unmetered checkpoint
///
/// If many writers start from the same fixed checkpoint, a fresh overlay over
/// an `Arc` to that checkpoint starts with an empty page index. Its first write
/// does not copy the checkpoint's index; reads of unchanged bytes go through
/// an extra layer. This also changes what it means to reset the branch:
///
/// ```
/// use std::sync::Arc;
/// use remu64::{CowMemory, OwnedMemory, Permission, memory::MemoryTrait};
///
/// let mut image = OwnedMemory::<4096>::new();
/// image.map(0x1000, 8192, Permission::READ | Permission::WRITE)?;
/// let mut checkpoint = CowMemory::new(Arc::new(image));
/// checkpoint.write(0x1fff, &[1, 2])?; // one byte on each of two pages
/// let checkpoint = Arc::new(checkpoint);
///
/// let mut direct = (*checkpoint).clone();
/// let mut layer = CowMemory::new(Arc::clone(&checkpoint));
/// direct.write(0x1fff, &[3, 4])?;
/// layer.write(0x1fff, &[5, 6])?;
/// let mut bytes = [0; 2];
/// direct.read(0x1fff, &mut bytes)?;
/// assert_eq!(bytes, [3, 4]);
/// layer.read(0x1fff, &mut bytes)?;
/// assert_eq!(bytes, [5, 6]);
/// checkpoint.read(0x1fff, &mut bytes)?;
/// assert_eq!(bytes, [1, 2]);
///
/// direct.reset_to_base();
/// direct.read(0x1fff, &mut bytes)?;
/// assert_eq!(bytes, [0, 0]); // its base is the original image
/// layer.reset_to_base();
/// layer.read(0x1fff, &mut bytes)?;
/// assert_eq!(bytes, [1, 2]); // its base is the dirty checkpoint
/// # Ok::<(), remu64::EmulatorError>(())
/// ```
///
/// This layers memory only; it does not copy CPU state. An overlay made with
/// [`new`](Self::new) does not join the inner overlay's payload-budget family.
/// To share a ceiling over both layers, set it before forking and use
/// [`layer_with_shared_budget`](Self::layer_with_shared_budget).
pub struct CowMemory<T: MemoryTrait<PS>, const PS: u64 = DEFAULT_PAGE_SIZE> {
    base: T,
    /// The overlay's regions by start address. Shared between clones until one
    /// of them changes it; see the struct doc.
    overlay: CowOverlay,
    write_watch: Option<Arc<write_watch::Page>>,
    // Drop payload references before their corresponding tickets.
    member: Option<cow_payload::Member>,
    /// Bloom filter over guest page numbers, one bit per `(address / PS) % 4096`.
    /// Held inline rather than on the heap: a clone copies 512 bytes and
    /// allocates nothing, and a test reads it without a pointer chase. Task
    /// COWSNAP measured the three candidates side by side (under load, three
    /// runs): clone 4.0 ns inline, 8.4 ns as a shared `Arc<BitVec>`, 36 ns as
    /// the `BitVec` this replaced; one membership test 0.67, 0.94 and 0.85 ns.
    page_filter: [u64; FILTER_WORDS],
    /// Start address of the region the last successful overlay
    /// `find_region`/`find_region_mut` hit, or [`NO_REGION`] before the first
    /// one. Keyed on the **overlay** map only — the base is never cached here,
    /// because it may be a `MinidumpMemory` with its own cache, or a shared
    /// backing behind `Arc<dyn MemoryTrait>`. As on [`OwnedMemory`], this is
    /// only ever a *key*: on every use it is re-fetched from the live overlay
    /// with `get` and the region that comes back is `contains`-checked before
    /// it is believed, so a key that `unmap` or `reset_to_base` removed
    /// answers `None`, and a key that `protect`, `copy_page` or a
    /// re-`map` put back answers with the region the overlay holds *now*.
    /// Nothing resets this on mutation, and nothing needs to, because
    /// overlay regions never overlap: `map` refuses an overlap with the
    /// overlay and with the base; `copy_page` inserts all captured runs at
    /// once and refuses to insert into a page the overlay already covers; and
    /// `unmap_range` and `protect_range` only carve a region into
    /// non-overlapping parts. A backing that let two regions overlap could
    /// not use this cache. The hint is consulted only *after* the Bloom
    /// filter: a filter negative already means no overlay region holds the
    /// address, so the hint could not hit, and asking it first would cost a
    /// base-only access the overlay-map lookup the filter exists to spare.
    /// `AtomicU64`/`Relaxed`, not `Cell`, so `CowMemory` stays `Sync`. Each
    /// clone has its own, so threads that each read their own clone never
    /// write a shared line — the pattern the struct doc recommends.
    last_hit: AtomicU64,
}

/// Bits in [`CowMemory`]'s page filter, and the words that hold them.
const FILTER_BITS: u64 = 4096;
const FILTER_WORDS: usize = (FILTER_BITS / 64) as usize;

// A full page needs no temporary list of regions. A reservation travels with
// its bytes until publication.
type CopiedRegion = (MemoryRegion, Option<Arc<cow_payload::Ticket>>);
enum PreparedPage {
    Whole(CopiedRegion),
    Fragments(Vec<CopiedRegion>),
}

impl<T: MemoryTrait<PS>, const PS: u64> CowMemory<T, PS> {
    /// Wrap `base` with an empty overlay: every read still comes from the base,
    /// and nothing is copied until something is written.
    ///
    /// Copying a base page for a write, code patch, or protection change
    /// requires [`MemoryTrait::materialize_run`] on the backing. A backing
    /// that returns Unsupported still serves ordinary reads, but operations
    /// requiring a copy return a diagnostic [`EmulatorError::InternalError`].
    ///
    /// # Panics
    /// Panics if `PS` is not a nonzero power of two, regardless of the base backing.
    pub fn new(base: T) -> Self {
        assert_valid_page_size(PS);
        Self {
            base,
            overlay: Arc::default(),
            write_watch: None,
            member: None,
            page_filter: [0; FILTER_WORDS],
            last_hit: AtomicU64::new(NO_REGION),
        }
    }

    /// Freeze a clone of this checkpoint beneath a fresh, page-granular
    /// overlay. `wrap_base` adapts the frozen checkpoint, for example to an
    /// `Arc<dyn MemoryTrait>`; it should retain that checkpoint as the backing.
    ///
    /// An installed payload limit is shared by the new layer, the frozen
    /// backing, and their clones. The frozen backing retains its own tickets;
    /// the layer acquires tickets only for its own allocations. With no limit,
    /// the layer behaves like [`Self::new`] over the same backing.
    pub fn layer_with_shared_budget<B: MemoryTrait<PS>>(
        &self,
        wrap_base: impl FnOnce(Self) -> B,
    ) -> CowMemory<B, PS>
    where
        T: Clone,
    {
        let mut layer = CowMemory::new(wrap_base(self.clone()));
        layer.member = self.member.as_ref().map(cow_payload::Member::empty_layer);
        layer
    }

    /// Reset the copy-on-write overlay, discarding all modifications
    /// and returning to the original base memory state.
    ///
    /// Only this memory's view: a clone taken earlier keeps its overlay. The
    /// map is replaced rather than cleared, so resetting a memory whose map is
    /// shared with a clone copies nothing.
    pub fn reset_to_base(&mut self) {
        self.overlay = Arc::default();
        self.reset_write_watch();
        if let Some(m) = &mut self.member {
            m.reset();
        }
        self.page_filter = [0; FILTER_WORDS];
    }

    fn bloom_hash(&self, page_addr: u64) -> usize {
        ((page_addr >> PS.trailing_zeros()) & (FILTER_BITS - 1)) as usize
    }

    fn bloom_insert(&mut self, page_addr: u64) {
        let hash = self.bloom_hash(page_addr);
        self.page_filter[hash / 64] |= 1 << (hash % 64);
    }

    fn bloom_might_contain(&self, page_addr: u64) -> bool {
        let hash = self.bloom_hash(page_addr);
        self.page_filter[hash / 64] & (1 << (hash % 64)) != 0
    }

    /// The overlay map, for a change. Copies the map — its pointers, not the
    /// regions they point at — if a clone still shares it.
    fn overlay_mut(&mut self) -> &mut BTreeMap<u64, Arc<MemoryRegion>> {
        Arc::make_mut(&mut self.overlay)
    }

    /// The backing, unmodified — reading through it sees the original bytes,
    /// not the overlay's.
    ///
    /// The backing as an object — **not** a window on "memory before my
    /// writes".
    ///
    /// The reason it is public is a test, and a good one:
    /// `remu64-protocol/tests/remote_memory_test.rs` reaches through here to
    /// ask its socket peer *how many writes it was actually sent*, and asserts
    /// zero — the whole claim of that suite being that a `CowMemory` over a
    /// write-refusing peer absorbs every store instead of forwarding it. That
    /// question can only be asked of the base, so this stays.
    ///
    /// It is not a way to read "the state before my writes". Reading around the
    /// overlay by accident is exactly what a copy-on-write wrapper exists to
    /// prevent; use it to interrogate the backing *as an object*, not as
    /// memory.
    pub fn base(&self) -> &T {
        &self.base
    }

    /// The pages that have been copied out of the base, in ascending address
    /// order — which is to say, every page the guest has *touched* in a way
    /// that could have modified it.
    ///
    /// It is not "everything the guest has modified", and the difference is
    /// worth a consumer's attention. A page arrives here when it is copied out
    /// of the base, and a copy can outlive the write that asked for it: a
    /// straddling store that is then **refused** — because the far page is
    /// unmapped or read-only — has already copied the near page, and that page
    /// stays in the overlay holding bytes identical to the base's. `protect`
    /// over-reports the same way. So this iterator is an *upper bound* on what
    /// changed, exact in the ordinary case and generous after a refused
    /// straddling store or a permission change.
    ///
    /// The alternative — copying only after the whole store is known to
    /// succeed — was considered and not taken (re-review finding M-8). The
    /// pre-pass exists to answer "will every page of this store commit?", and
    /// on a copy-on-write overlay the honest way to answer it *is* to bring
    /// each page in: the base's regions can be finer than a page and carry
    /// their own permissions, so a check that avoided `copy_page` would be a
    /// second, differently-written model of what `copy_page` already decides —
    /// exactly the two-models-of-one-question shape that re-review finding M-9
    /// is about. The behaviour is also unchanged from before wave 6 task H2-R,
    /// whose commit loop copied the same page before writing it, so nothing a
    /// consumer relies on moved.
    ///
    /// What a consumer sees, concretely. The minidump reader and VectRE use
    /// this to ask "which pages of the dump did the run dirty?" — for a diff,
    /// or to write a modified region back out. After a refused straddling
    /// store they get one extra page whose bytes equal the base's, so a
    /// consumer that *compares* loses nothing and one that *trusts the list*
    /// reports a page as modified that is not. Comparing is the cheap answer
    /// and the reliable one; the page is present and readable either way.
    ///
    /// The region *count* is a fact about the copying, not about the guest.
    /// Two separately materialized pages stay separate, and one page
    /// can contain multiple runs when the base has holes or different rights.
    /// `tests/memory_region_split_test.rs` pins the first case.
    pub fn overlay_regions(&self) -> impl Iterator<Item = &MemoryRegion> {
        self.overlay.values().map(|region| &**region)
    }

    /// Any overlay coverage in a page means that page is materialized. A
    /// mapping covers whole pages; a copied page publishes all captured runs
    /// together. In particular, a run may start after an unmapped page head.
    fn overlay_has_page(&self, page_addr: u64, page_end: u64) -> bool {
        self.overlay
            .range(..=page_addr)
            .next_back()
            .is_some_and(|(_, region)| region.contains(page_addr))
            || self.overlay.range(page_addr..page_end).next().is_some()
    }

    /// Look for backing anywhere in the range without reading bytes.
    /// Skip proven gaps. With no proof, a byte of any permission, even none,
    /// is enough to refuse the overlay operation.
    fn first_base_byte(&self, mut addr: u64, end: u64) -> Option<u64> {
        while addr < end {
            match self.base.permission_span(addr).clipped(addr, end) {
                PermissionSpan::Unmapped { end } => addr = end,
                PermissionSpan::Mapped { .. } => return Some(addr),
                PermissionSpan::Unknown if self.base.is_mapped(addr) => return Some(addr),
                PermissionSpan::Unknown => addr += 1,
            }
        }
        None
    }

    /// Select and read each captured run of one page into private storage.
    /// A later refusal leaves all runs unpublished. In particular, metadata
    /// from an earlier permission query cannot label these bytes.
    fn prepare_page(&self, page_addr: u64) -> Result<Option<PreparedPage>> {
        // u64::MAX is the last representable exclusive end.
        let page_end = page_addr.saturating_add(PS);
        if self.overlay_has_page(page_addr, page_end) {
            return Ok(None);
        }
        let size = usize::try_from(page_end - page_addr).map_err(|_| {
            EmulatorError::InternalError(format!(
                "materializing page at {page_addr:#x}: page size does not fit usize"
            ))
        })?;
        let scratch = self.reserve_payload(size)?;
        let mut bytes = vec![0; size];
        let mut runs: Vec<(usize, usize, Permission)> = Vec::new();
        let mut offset = 0;
        while offset < size {
            let at = page_addr + offset as u64;
            let dst = &mut bytes[offset..];
            let run = self.base.materialize_run(at, dst)?.checked(at, dst.len())?;
            match run {
                MaterializedRun::Unsupported => {
                    return Err(EmulatorError::InternalError(format!(
                        "materializing CoW page at {page_addr:#x}: backing cannot couple bytes and rights at {at:#x}"
                    )));
                }
                MaterializedRun::Unmapped { len } => offset += len.get(),
                MaterializedRun::Mapped { len, permissions } => {
                    let end = offset + len.get();
                    if offset == 0 && end == size {
                        return Ok(Some(PreparedPage::Whole((
                            MemoryRegion {
                                address: page_addr,
                                data: bytes,
                                permissions,
                            },
                            scratch,
                        ))));
                    }
                    if let Some((_, previous_end, previous_permissions)) = runs.last_mut()
                        && *previous_end == offset
                        && previous_permissions.bits() == permissions.bits()
                    {
                        *previous_end = end;
                    } else {
                        runs.push((offset, end, permissions));
                    }
                    offset = end;
                }
            }
        }
        if runs.is_empty() {
            return Ok(None);
        }
        // Stage all fragment copies: no run becomes visible if a later
        // scratch-plus-fragment reservation fails. Drop bytes before tickets.
        let mut regions = Vec::with_capacity(runs.len());
        for (start, end, permissions) in runs {
            let t = self.reserve_payload(end - start)?;
            let data = Box::<[u8]>::from(&bytes[start..end]).into_vec();
            regions.push((
                MemoryRegion {
                    address: page_addr + start as u64,
                    data,
                    permissions,
                },
                t,
            ));
        }
        Ok(Some(PreparedPage::Fragments(regions)))
    }

    fn publish_page(&mut self, page_addr: u64, page: PreparedPage) {
        match page {
            PreparedPage::Whole((region, ticket)) => self.put_payload(region, ticket),
            PreparedPage::Fragments(regions) => {
                for (region, ticket) in regions {
                    self.put_payload(region, ticket);
                }
            }
        }
        self.bloom_insert(page_addr);
    }

    fn copy_page(&mut self, addr: u64) -> Result<()> {
        let page_addr = addr & !(PS - 1);
        if let Some(page) = self.prepare_page(page_addr)? {
            self.publish_page(page_addr, page);
        }
        Ok(())
    }

    /// Locate the region through which an overlay write will commit, copying
    /// the page if necessary. This does not check guest WRITE, so write_code
    /// can use the same preparation without weakening guest stores.
    fn prepare_write_region(&mut self, addr: u64, access_end: u64) -> Result<MemoryRegionMut<'_>> {
        self.copy_page(addr)
            .map_err(|e| restate_fault(e, addr, access_end, AccessKind::Write))?;
        self.find_region_mut(addr)
            .ok_or_else(|| EmulatorError::UnmappedMemory {
                address: addr,
                size: (access_end - addr) as usize,
                kind: AccessKind::Write,
            })
    }

    /// Store a prefix followed by `zeros` zero bytes, without constructing
    /// an intermediate buffer. This is one permission-checked guest write:
    /// a fault in the tail does not publish the prefix.
    pub fn write_zero_padded(&mut self, addr: u64, prefix: &[u8], zeros: usize) -> Result<()> {
        if zeros == 0 {
            return self.write(addr, prefix);
        }
        let len = prefix
            .len()
            .checked_add(zeros)
            .ok_or_else(|| EmulatorError::InvalidArgument("padded write length overflow".into()))?;
        self.write_guest_with(addr, len, |offset, dst| {
            let copied = prefix.len().saturating_sub(offset).min(dst.len());
            if copied != 0 {
                dst[..copied].copy_from_slice(&prefix[offset..offset + copied]);
            }
            dst[copied..].fill(0);
        })
    }

    /// The first byte of the highest page. No region of this module can hold
    /// it — a region's end must be representable, and this page's end is 2^64
    /// — so the overlay never covers it and only the base can answer for it.
    const TOP_PAGE: u64 = !(PS - 1);

    /// A guest read whose last byte is `u64::MAX`: the bytes below the top
    /// page as usual, then the top page from the base. Before this it was
    /// refused as an `InvalidArgument`, which the engine does not offer to
    /// `on_mem_fault` and does not restart, so a dereference of `-1` stopped
    /// with RIP past the instruction on this backing and faulted cleanly on
    /// `OwnedMemory` (independent review of task 1.2, 2026-12-10).
    fn read_to_the_top(&self, addr: u64, buf: &mut [u8]) -> Result<()> {
        let from = addr.max(Self::TOP_PAGE);
        let below = (from - addr) as usize;
        if below != 0 {
            self.read(addr, &mut buf[..below])
                .map_err(|e| with_size_to_the_top(e, addr, buf.len()))?;
        }
        self.base.read(from, &mut buf[below..])
    }

    /// A guest write whose last byte is `u64::MAX`. The overlay cannot copy
    /// the top page, so the write cannot succeed; what it owes is the fault a
    /// write would meet first. Bytes below the top page are checked without
    /// being written or materialized (a write is all or nothing), then the top
    /// page answers: unmapped in the base is `UnmappedMemory`, as on
    /// `OwnedMemory`. A base that does map it — only a custom one can — stays
    /// refused by name, since copy-on-write has nowhere to put the page.
    fn refuse_write_to_the_top(&self, addr: u64, len: usize) -> Result<()> {
        let from = addr.max(Self::TOP_PAGE);
        let remaining = |at: u64| len - (at - addr) as usize;
        let mut at = addr;
        while at < from {
            let (next, permissions) = match self.permission_span(at) {
                PermissionSpan::Mapped { end, permissions } => (end.min(from), Some(permissions)),
                PermissionSpan::Unmapped { .. } => (at, None),
                PermissionSpan::Unknown => (at + 1, self.permissions(at).ok()),
            };
            match permissions {
                Some(permissions) if permissions.contains(Permission::WRITE) => at = next,
                Some(_) => {
                    return Err(EmulatorError::PermissionDenied {
                        address: at,
                        size: remaining(at),
                        kind: AccessKind::Write,
                    });
                }
                None => {
                    return Err(EmulatorError::UnmappedMemory {
                        address: at,
                        size: remaining(at),
                        kind: AccessKind::Write,
                    });
                }
            }
        }
        if self.base.is_mapped(from) {
            return Err(EmulatorError::InvalidArgument(format!(
                "write() at {addr:#x}+{len:#x} reaches the top page, which the base maps and copy-on-write cannot copy: no overlay region can end at 2^64"
            )));
        }
        Err(EmulatorError::UnmappedMemory {
            address: from,
            size: remaining(from),
            kind: AccessKind::Write,
        })
    }

    fn write_guest_with(
        &mut self,
        addr: u64,
        len: usize,
        fill: impl Fn(usize, &mut [u8]),
    ) -> Result<()> {
        let Some(access_end) = addr.checked_add(len as u64) else {
            if ends_on_the_top_byte(addr, len) {
                return self.refuse_write_to_the_top(addr, len);
            }
            return region_end(addr, len, "write").map(|_| ());
        };
        self.commit_guest_write(addr, access_end, len, fill)?;
        self.mark_watch(addr, access_end, true);
        Ok(())
    }

    fn commit_guest_write(
        &mut self,
        addr: u64,
        access_end: u64,
        len: usize,
        fill: impl Fn(usize, &mut [u8]),
    ) -> Result<()> {
        if self.member.is_some() {
            return self.limited_write(addr, access_end, len, false, fill);
        }
        if len == 0 {
            return Ok(());
        }

        // A store that fits in one region needs only one lookup. Even a
        // same-page store can otherwise cross a permission seam or a hole.
        let mut probe = {
            let region = self.writable_region(addr, access_end)?;
            let offset = region.offset(addr);
            if len <= region.data.len() - offset {
                fill(0, &mut region.data[offset..offset + len]);
                return Ok(());
            }
            region.end()
        };

        // Materialize and validate every destination region, including
        // fragments of the same page, before committing any guest byte.
        while probe < access_end {
            probe = self.writable_region(probe, access_end)?.end();
        }

        let mut current_addr = addr;
        while current_addr < access_end {
            // The preflight used the same mutable region lookup. Serialization
            // through &mut self and a non-overlapping overlay mean nothing can
            // invalidate it during this commit.
            let region = self.find_region_mut(current_addr).ok_or_else(|| {
                EmulatorError::InternalError(format!(
                    "prepared overlay write at {current_addr:#x} lost its region"
                ))
            })?;
            let offset = region.offset(current_addr);
            let size = (region.data.len() - offset).min((access_end - current_addr) as usize);
            fill(
                (current_addr - addr) as usize,
                &mut region.data[offset..offset + size],
            );
            current_addr += size as u64;
        }
        Ok(())
    }

    fn writable_region(&mut self, addr: u64, access_end: u64) -> Result<MemoryRegionMut<'_>> {
        let region = self.prepare_write_region(addr, access_end)?;
        if !region.permissions.contains(Permission::WRITE) {
            return Err(EmulatorError::PermissionDenied {
                address: addr,
                size: (access_end - addr) as usize,
                kind: AccessKind::Write,
            });
        }
        Ok(region)
    }

    /// Bring every page in `[addr, end)` that is backed by `self.base` but not yet
    /// in the overlay into the overlay, so `protect` (which only ever acts on
    /// `self.overlay`) can see and operate on base-only pages too. Pages that
    /// are unmapped in both the overlay and the base are left alone here - the
    /// overlay-only `protect_range` call that follows already produces the
    /// correct `UnmappedMemory` error for a sub-range that's unmapped
    /// everywhere.
    ///
    /// `unmap` deliberately does *not* use this: dropping an overlay copy of a
    /// base-backed page would revert it rather than unmap it, so `unmap`
    /// refuses such a page outright. See [`CowMemory::unmap`].
    ///
    /// A base page that is mapped but unreadable is neither of those cases: it
    /// exists, so it must not be skipped, and it cannot be copied, so it is
    /// reported. [`CowMemory::copy_page`]'s `PermissionDenied` propagates and
    /// `protect` fails with it. That is a real limitation — `protect` cannot
    /// currently make an unreadable base page readable — but it is the
    /// truthful failure: the alternative is fabricating the page's contents.
    ///
    /// Because this function is private and never reaches `cargo doc`, that
    /// limitation is stated for consumers on the surfaces they actually read:
    /// `CowMemory`'s [`protect`](CowMemory::protect) and
    /// [`HookManager::on_prot_fault`](crate::hooks::HookManager::on_prot_fault),
    /// which is what recommends the repair that hits it. Keep the two in step.
    fn ensure_overlay_covers_base(&mut self, addr: u64, end: u64) -> Result<()> {
        // The caller supplies a nonempty, page-aligned protect range.
        if end - addr == PS {
            return self.copy_page(addr);
        }
        // Do not publish even a readable prefix until all remaining base
        // reads succeed. In particular a failed protect must not increase
        // host_byte_usage() on an unmetered backing. Stage newly copied
        // pages only; no snapshot or traversal of unrelated overlays.
        let mut pending = Vec::new();
        let mut page_addr = addr;
        while page_addr < end {
            if let Some(page) = self.prepare_page(page_addr)? {
                pending.push((page_addr, page));
            }
            page_addr += PS;
        }
        for (addr, page) in pending {
            self.publish_page(addr, page);
        }
        Ok(())
    }
}

/// O(1) in the overlay: two reference counts, the 512-byte filter copied, and
/// whatever `T::clone` costs (one reference count for an `Arc` base such as
/// `rdex`'s `VmMemory`). See the struct doc for how writes stay private.
///
/// Written by hand because `AtomicU64` is not `Clone`: `#[derive(Clone)]`
/// would refuse to compile once `last_hit` was added. The clone starts with
/// no hint. Copying the source's key would be just as sound — the overlay it
/// indexes is the same map — but a fresh slot costs one full lookup, once.
impl<T: MemoryTrait<PS> + Clone, const PS: u64> Clone for CowMemory<T, PS> {
    fn clone(&self) -> Self {
        Self {
            base: self.base.clone(),
            overlay: Arc::clone(&self.overlay),
            write_watch: self.write_watch.clone(),
            member: self.member.clone(),
            page_filter: self.page_filter,
            last_hit: AtomicU64::new(NO_REGION),
        }
    }
}

impl<T: MemoryTrait<PS>, const PS: u64> MemoryTrait<PS> for CowMemory<T, PS> {
    fn cpu_store_surface(&mut self) -> Option<CpuStoreSurface<'_>> {
        self.member.is_some().then_some(CpuStoreSurface(self))
    }
    fn host_byte_limit(&self) -> Option<u64> {
        self.member.as_ref().map(cow_payload::Member::ceiling)
    }
    fn set_host_byte_limit(&mut self, limit: Option<u64>) -> Result<()> {
        self.configure_family(limit)
    }

    fn host_byte_usage(&self) -> Option<u64> {
        if let Some(m) = &self.member {
            return Some(m.used());
        }
        Some(
            self.overlay
                .values()
                .map(|r| r.data.capacity() as u64)
                .sum(),
        )
    }

    /// An overlay region is held to its end; elsewhere the base's answer,
    /// cut at the next overlay region.
    fn stretch_at(&self, addr: u64) -> Stretch {
        if let Some((_, region)) = self.overlay.range(..=addr).next_back()
            && region.contains(addr)
        {
            return Stretch::Held { end: region.end() };
        }
        let next = self
            .overlay
            .range(addr..)
            .next()
            .map_or(u64::MAX, |(&start, _)| start);
        match self.base.stretch_at(addr) {
            Stretch::Absent { end } => Stretch::Absent { end: end.min(next) },
            Stretch::Zero { end } => Stretch::Zero { end: end.min(next) },
            Stretch::Held { end } => Stretch::Held { end: end.min(next) },
            _ => Stretch::Unknown,
        }
    }

    /// An overlay region proves its own rights. Elsewhere the backing's
    /// proof ends no later than the next overlay; it does not lend base bytes.
    fn permission_span(&self, addr: u64) -> PermissionSpan {
        if let Some((_, region)) = self.overlay.range(..=addr).next_back()
            && region.contains(addr)
        {
            return PermissionSpan::Mapped {
                end: region.end(),
                permissions: region.permissions,
            };
        }
        let limit = self
            .overlay
            .range(addr..)
            .next()
            .map_or(u64::MAX, |(&start, _)| start);
        self.base.permission_span(addr).clipped(addr, limit)
    }

    fn materialize_run(&self, addr: u64, dst: &mut [u8]) -> Result<MaterializedRun> {
        if dst.is_empty() {
            return Ok(MaterializedRun::Unsupported);
        }
        let end = region_end(addr, dst.len(), "materialize_run")?;
        if let Some((_, region)) = self.overlay.range(..=addr).next_back()
            && region.contains(addr)
        {
            return materialize_local(MemoryRegion::as_ref(region), addr, dst);
        }
        let boundary = self
            .overlay
            .range(addr..)
            .next()
            .map_or(end, |(&start, _)| start.min(end));
        let offered = materialized_prefix(addr, boundary, dst.len())?.get();
        self.base
            .materialize_run(addr, &mut dst[..offered])?
            .checked(addr, offered)
    }

    /// Find a region in the CoW overlay only (optimization method).
    ///
    /// This only searches overlay regions for performance. If no overlay
    /// region is found, this returns `None` even if the address exists
    /// in the base memory. Callers must fall back to `read`/`write`.
    fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        let page_addr = addr & !(PS - 1);

        // Quick bloom filter check - if false, definitely not in overlay.
        // Asked before the hint: a negative here already means no overlay
        // region holds `addr`, so the hint could not hit, and a base-only
        // access must not touch the overlay map at all (see the struct doc).
        if !self.bloom_might_contain(page_addr) {
            return None;
        }

        let hint = self.last_hit.load(Relaxed);
        if hint != NO_REGION
            && let Some(region) = self.overlay.get(&hint)
            && region.contains(addr)
        {
            return Some(MemoryRegion::as_ref(region));
        }

        // Proceed with existing tree search
        let (start, region) = self.overlay.range(..=addr).next_back()?;
        if !region.contains(addr) {
            return None;
        }
        self.last_hit.store(*start, Relaxed);
        Some(MemoryRegion::as_ref(region))
    }

    /// Find a mutable region in the CoW overlay only (optimization method).
    ///
    /// This only searches overlay regions for performance. If no overlay
    /// region is found, this returns `None` even if the address exists
    /// in the base memory. Callers must fall back to `read`/`write`.
    ///
    /// A region found here is this memory's own: if a clone still shares it,
    /// it is copied first (and the page map with it, if that is shared too).
    /// So calling this unshares the region — code that only wants to look
    /// should call [`find_region`](MemoryTrait::find_region), which never
    /// copies.
    /// A miss never copies a region. A miss that gets past the Bloom filter
    /// and the hint may unshare the page *map* — its pointers — which the
    /// next write to this clone would have done anyway; the callers only ask
    /// this on the way to writing.
    fn find_region_mut(&mut self, addr: u64) -> Option<MemoryRegionMut<'_>> {
        if self.member.is_some() {
            return self.unique_view(addr);
        }
        let page_addr = addr & !(PS - 1);

        // Quick bloom filter check - if false, definitely not in overlay.
        // Before the hint, for the reason given in `find_region`.
        if !self.bloom_might_contain(page_addr) {
            return None;
        }

        let hint = self.last_hit.load(Relaxed);
        // See the comment on `OwnedMemory::find_region_mut`: the hit test
        // has to resolve to a `bool` through a shared borrow before the one
        // `get_mut` this function is allowed to hold is taken.
        let hint_hits = hint != NO_REGION
            && self
                .overlay
                .get(&hint)
                .is_some_and(|region| region.contains(addr));
        if hint_hits {
            return self
                .overlay_mut()
                .get_mut(&hint)
                .map(|region| Arc::make_mut(region).as_mut());
        }

        // Proceed with existing tree search — one lookup, as before COWSNAP,
        // which is why the map is taken for writing before it rather than
        // after (see the doc above for what a miss costs).
        let (&start, region) = Arc::make_mut(&mut self.overlay)
            .range_mut(..=addr)
            .next_back()?;
        if !region.contains(addr) {
            return None;
        }
        self.last_hit.store(start, Relaxed);
        Some(Arc::make_mut(region).as_mut())
    }

    /// The window answers exactly as [`read`](MemoryTrait::read) would,
    /// branch for branch (task B1, `openspec/changes/engine-speed-tiers`):
    /// an overlay region that holds `addr` proves the window itself, as
    /// [`OwnedMemory`] does; a window no overlay region reaches is the base's
    /// to prove; anything else (a window that runs into an overlay region)
    /// declines and the engine fetches normally. Before this a fetch on
    /// copy-on-write memory always took the slow road, a read, an execute
    /// check and a permission span: about a third of rdex's emulate step
    /// (`rdex/benches/emulate_step.recorded`).
    #[inline]
    fn try_read_execute_window(&self, addr: u64, buf: &mut [u8]) -> bool {
        let Some(last) = (buf.len() as u64)
            .checked_sub(1)
            .and_then(|n| addr.checked_add(n))
        else {
            return false;
        };
        if let Some(region) = self.find_region(addr) {
            if !region
                .permissions
                .contains(Permission::READ | Permission::EXEC)
            {
                return false;
            }
            let offset = region.offset(addr);
            let Some(bytes) = region.data[offset..].get(..buf.len()) else {
                return false;
            };
            buf.copy_from_slice(bytes);
            return true;
        }
        // An overlay region that starts inside the window marks the page it
        // starts on, so two clear pages mean none does. Wider, or marked,
        // asks the map, as `read` does for its base chunk.
        let (first_page, last_page) = (addr & !(PS - 1), last & !(PS - 1));
        let clear = last_page - first_page <= PS
            && !self.bloom_might_contain(first_page)
            && !self.bloom_might_contain(last_page);
        if !clear && self.overlay.range(addr..=last).next().is_some() {
            return false;
        }
        self.base.try_read_execute_window(addr, buf)
    }

    fn permissions(&self, addr: u64) -> Result<Permission> {
        // First check overlay regions
        if let Some(region) = self.find_region(addr) {
            return Ok(region.permissions);
        }

        // Fall back to base memory
        self.base.permissions(addr)
    }

    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<()> {
        let mut offset = 0;
        let mut current_addr = addr;
        // Checked: an access whose end is past `u64::MAX` is refused by name
        // rather than wrapped (release) or panicked on (debug). The engine
        // passes a guest's address and length through unchanged, so this is
        // the first place that can refuse it. The one end it cannot represent
        // is 2^64 itself, an access that ends on the top byte, and that is
        // not a refusal but a read of the top page (`read_to_the_top`).
        let Some(read_end) = addr.checked_add(buf.len() as u64) else {
            if ends_on_the_top_byte(addr, buf.len()) {
                return self.read_to_the_top(addr, buf);
            }
            return region_end(addr, buf.len(), "read").map(|_| ());
        };

        while offset < buf.len() {
            // First check overlay
            if let Some(overlay_region) = self.find_region(current_addr) {
                // An overlay region is a real region and carries real
                // permissions, so it answers to them exactly as the base
                // would. Without this the overlay is a hole in the protection
                // model: a page faulted in readable and then re-protected
                // without `READ` — `protect` only ever edits the overlay —
                // would still hand its bytes back, while the same page read
                // straight from the base, or written through
                // [`CowMemory::write`]'s own `WRITE` check, correctly faults.
                if !overlay_region.permissions.contains(Permission::READ) {
                    return Err(EmulatorError::PermissionDenied {
                        address: current_addr,
                        size: buf.len() - offset,
                        kind: AccessKind::Read,
                    });
                }

                let region_offset = overlay_region.offset(current_addr);
                let available = overlay_region.size() - region_offset;
                let to_copy = std::cmp::min(available, buf.len() - offset);

                buf[offset..offset + to_copy]
                    .copy_from_slice(&overlay_region.data[region_offset..region_offset + to_copy]);

                offset += to_copy;
                current_addr += to_copy as u64;
            } else {
                // Fall back to base memory - use base.read() instead of find_region
                // since find_region is optimization-only and may return None for valid addresses.
                // Only read up to the start of the next overlay region (if any falls within
                // the remaining span), since that region may hold CoW-modified data that
                // must not be shadowed by a single unconditional base read of the whole tail.
                //
                // Going through `base.read` rather than a region's bytes is
                // also what keeps this branch honest about permissions: the
                // base enforces its own `READ`, and its `PermissionDenied`
                // reaches the caller restated below. Only the overlay branch
                // above has to check for itself, because it copies out of a
                // region directly.
                let chunk_end = self
                    .overlay
                    .range(current_addr..)
                    .next()
                    .map(|(&start, _)| start)
                    .filter(|&start| start < read_end)
                    .unwrap_or(read_end);
                let chunk_len = (chunk_end - current_addr) as usize;

                // A chunk that ends where it starts means an overlay region
                // begins at `current_addr` and `find_region` did not see it —
                // the page filter is out of step with the map. The filter and
                // the map are separate fields (and since COWSNAP are cloned
                // separately), so this is refused by name rather than looped
                // on forever, which is what a zero-length chunk did. No
                // `debug_assert!` in front of it: the tests run with debug
                // assertions on, so one would fire first and this refusal —
                // the only thing a release build has — would never run under
                // test (COWSNAP fix round 2).
                if chunk_len == 0 {
                    return Err(EmulatorError::InternalError(hidden_overlay_region(
                        current_addr,
                    )));
                }

                // The base is only being asked for this chunk, so a fault
                // from it reports the bytes remaining in the *chunk*. The
                // caller asked for the whole span; restate against that.
                self.base
                    .read(current_addr, &mut buf[offset..offset + chunk_len])
                    .map_err(|e| restate_fault(e, current_addr, read_end, AccessKind::Read))?;

                offset += chunk_len;
                current_addr += chunk_len as u64;
            }
        }

        Ok(())
    }

    /// Write through the overlay, copying each page out of the base first.
    ///
    /// # The reported fault address is the access base, not always the
    /// offending byte
    ///
    /// `copy_page` reads the **whole page** — including
    /// bytes this write never touches — so it can fault on a byte nobody asked
    /// for. When that byte falls outside `[addr, addr + data.len())`,
    /// `restate_fault` deliberately replaces it with `addr`: reporting a byte
    /// the caller did not request would send a hook off repairing the wrong
    /// thing, and the page a repair must act on is the same either way.
    ///
    /// So a base with `[DATA, DATA+0x800)` mapped `READ | WRITE` and
    /// `[DATA+0x800, DATA+0x1000)` mapped `WRITE`-only — one page, two regions
    /// — answers `write(DATA, &[0; 4])` with
    /// `PermissionDenied { address: DATA, size: 4, kind: Write }`, even though
    /// `DATA` itself is writable and `DATA+0x800` is the unsatisfiable byte.
    /// The error is still correct and still fails safe; only the address is
    /// coarser than the general contract on
    /// [`MemoryTrait::write`] suggests.
    fn write(&mut self, addr: u64, data: &[u8]) -> Result<()> {
        self.write_guest_with(addr, data.len(), |offset, dst| {
            dst.copy_from_slice(&data[offset..offset + dst.len()])
        })
    }

    fn write_code(&mut self, addr: u64, data: &[u8]) -> Result<()> {
        let access_end = region_end(addr, data.len(), "write_code")?;
        if self.member.is_some() {
            self.limited_write(addr, access_end, data.len(), true, |offset, dst| {
                dst.copy_from_slice(&data[offset..offset + dst.len()])
            })?;
            self.mark_watch(addr, access_end, true);
            return Ok(());
        }
        let mut current_addr = addr;
        let mut remaining = data;
        while !remaining.is_empty() {
            let region = self.prepare_write_region(current_addr, access_end)?;
            let offset = region.offset(current_addr);
            let size = (region.data.len() - offset).min(remaining.len());
            region.data[offset..offset + size].copy_from_slice(&remaining[..size]);
            remaining = &remaining[size..];
            self.mark_watch(current_addr, current_addr + size as u64, true);
            current_addr += size as u64;
        }
        Ok(())
    }

    fn map(&mut self, addr: u64, size: usize, perms: Permission) -> Result<()> {
        assert_valid_region(addr, size, PS, "map");

        let end = region_end(addr, size, "map")?;

        if overlapping_regions(&self.overlay, addr, end)
            .next()
            .is_some()
        {
            return Err(EmulatorError::InvalidArgument(format!(
                "Memory overlap at {:#x}-{:#x}",
                addr, end
            )));
        }

        // A base region can start inside a page and can be unreadable.
        // Presence anywhere in the range is enough to refuse the overlay.
        if self.first_base_byte(addr, end).is_some() {
            return Err(EmulatorError::InvalidArgument(format!(
                "Memory overlap with base at {:#x}-{:#x}",
                addr, end
            )));
        }

        let t = self.reserve_payload(size)?;
        let region = MemoryRegion::new(addr, size, perms);
        self.put_payload(region, t);
        // Update bloom filter for each page in the mapped region
        let mut page_addr = addr;
        while page_addr < end {
            self.bloom_insert(page_addr);
            page_addr += PS;
        }
        Ok(())
    }

    /// Unmap `[addr, addr + size)` — **overlay-only pages, or nothing**.
    ///
    /// A page that exists only in the overlay (one this `CowMemory` mapped
    /// itself, over an address its base does not cover) is removed exactly as
    /// [`OwnedMemory::unmap`] removes one, splitting a partially covered
    /// region so the rest of it stays mapped. A range that is unmapped
    /// everywhere reports [`EmulatorError::UnmappedMemory`], as it always did.
    ///
    /// # Why a base-backed page is refused
    ///
    /// If the base holds *any* byte in the range, this returns
    /// [`EmulatorError::InvalidArgument`] and changes nothing.
    ///
    /// `CowMemory` can only edit its overlay; it has no way to edit or mask its
    /// base. So the most an "unmap" of a base-backed page could do is drop the
    /// overlay copy — after which the page is *still mapped*, reads fall
    /// straight through to the base's original bytes, and every copy-on-write
    /// modification the page was carrying is gone. A subsequent
    /// [`map`](MemoryTrait::map) of that address is then refused as overlapping
    /// the base, so the caller cannot even put back what they thought they had
    /// removed. That is a revert wearing the name of a removal, and it is
    /// exactly the kind of confidently-wrong answer this type must not give:
    /// silently doing something other than what the method promises is worse
    /// than refusing.
    ///
    /// A caller who wants "throw away my modifications to this backing" already
    /// has [`reset_to_base`](CowMemory::reset_to_base), which says so in its
    /// name.
    ///
    /// # If real unmapping is ever needed
    ///
    /// Genuinely removing a base-backed page needs a *tombstone* set in
    /// `CowMemory` — a record of pages that have been unmapped — consulted by
    /// `is_mapped`, `permissions`, `read`, `write`, `copy_page` and `map`, so
    /// that a read over the hole faults as unmapped instead of falling through
    /// to the base, and a later `map` may fill it. That is a feature with
    /// fault-routing consequences across the whole type, not a tweak to this
    /// method; nothing in the tree needs it today, so it is deliberately not
    /// bolted on here.
    ///
    /// # Deliberate divergence
    ///
    /// A real MMU can of course unmap any page. This is a limitation of the
    /// copy-on-write backing, reported rather than papered over; see above for
    /// what it would take to lift it.
    ///
    /// The base is checked over the whole range before anything is touched, so
    /// a refusal leaves the overlay byte-for-byte as it was — no half-applied
    /// unmap, and no pages copied in as a side effect.
    fn unmap(&mut self, addr: u64, size: usize) -> Result<()> {
        assert_valid_region(addr, size, PS, "unmap");
        let end = region_end(addr, size, "unmap")?;

        if let Some(base_addr) = self.first_base_byte(addr, end) {
            let page_addr = base_addr & !(PS - 1);
            return Err(EmulatorError::InvalidArgument(cow_unmap_refusal(page_addr)));
        }

        if self.member.is_some() {
            self.limited_edit(addr, end, None)?;
        } else {
            unmap_range(self.overlay_mut(), addr, end)?;
        }
        self.mark_watch(addr, end, false);
        Ok(())
    }

    /// Set the permissions of `[addr, addr + size)`.
    ///
    /// `CowMemory` only ever edits its overlay, so any page in the range that
    /// is still base-only is first copied in. That copy is a read of the base.
    ///
    /// # Limitation: a base page that is mapped but not readable
    ///
    /// If the base holds a page here that it will not let be read, the copy
    /// cannot be made — fabricating its contents is the only alternative — so
    /// this returns that page's [`EmulatorError::PermissionDenied`] and
    /// changes no permissions and retains no newly copied base pages. **`protect` therefore cannot make an unreadable
    /// base page readable**, which is the one repair a caller most wants it
    /// for. The failure is truthful rather than silent, but it is a failure:
    /// the page stays exactly as it was.
    ///
    /// This is the case an `on_prot_fault` hook must plan for — see
    /// [`HookManager::on_prot_fault`](crate::hooks::HookManager::on_prot_fault)
    /// for what a hook can do instead. This can arise over any base with a
    /// mapped-but-unreadable region, including a minidump backing.
    fn protect(&mut self, addr: u64, size: usize, perms: Permission) -> Result<()> {
        assert_valid_region(addr, size, PS, "protect");
        let end = region_end(addr, size, "protect")?;
        if self.member.is_some() {
            return self.limited_edit(addr, end, Some(perms));
        }
        self.ensure_overlay_covers_base(addr, end)?;
        protect_range(self.overlay_mut(), addr, end, perms)
    }
}

// Implementation for Box<dyn MemoryTrait> to enable trait object usage
impl<const PS: u64> MemoryTrait<PS> for Box<dyn MemoryTrait<PS> + '_> {
    fn cpu_store_surface(&mut self) -> Option<CpuStoreSurface<'_>> {
        (**self).cpu_store_surface()
    }
    fn host_byte_usage(&self) -> Option<u64> {
        (**self).host_byte_usage()
    }
    fn host_byte_limit(&self) -> Option<u64> {
        (**self).host_byte_limit()
    }
    fn set_host_byte_limit(&mut self, l: Option<u64>) -> Result<()> {
        (**self).set_host_byte_limit(l)
    }

    fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        (**self).find_region(addr)
    }

    fn find_region_mut(&mut self, addr: u64) -> Option<MemoryRegionMut<'_>> {
        (**self).find_region_mut(addr)
    }

    fn permissions(&self, addr: u64) -> Result<Permission> {
        (**self).permissions(addr)
    }

    fn is_mapped(&self, addr: u64) -> bool {
        (**self).is_mapped(addr)
    }

    fn stretch_at(&self, addr: u64) -> Stretch {
        (**self).stretch_at(addr)
    }

    fn permission_span(&self, addr: u64) -> PermissionSpan {
        (**self).permission_span(addr)
    }

    fn materialize_run(&self, addr: u64, dst: &mut [u8]) -> Result<MaterializedRun> {
        (**self).materialize_run(addr, dst)
    }

    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<()> {
        (**self).read(addr, buf)
    }

    #[inline]
    fn try_read_execute_window(&self, addr: u64, buf: &mut [u8]) -> bool {
        (**self).try_read_execute_window(addr, buf)
    }

    fn write(&mut self, addr: u64, data: &[u8]) -> Result<()> {
        (**self).write(addr, data)
    }

    fn write_code(&mut self, addr: u64, data: &[u8]) -> Result<()> {
        (**self).write_code(addr, data)
    }

    fn map(&mut self, addr: u64, size: usize, perms: Permission) -> Result<()> {
        (**self).map(addr, size, perms)
    }

    fn unmap(&mut self, addr: u64, size: usize) -> Result<()> {
        (**self).unmap(addr, size)
    }

    fn protect(&mut self, addr: u64, size: usize, perms: Permission) -> Result<()> {
        (**self).protect(addr, size, perms)
    }
}

// Policy belongs to the provider, not the smart pointer. A weak reference
// can also prevent exclusive access; failure is an ordinary configuration error.
macro_rules! shared_payload_limit {
    ($get_mut:path) => {
        fn cpu_store_surface(&mut self) -> Option<CpuStoreSurface<'_>> {
            $get_mut(self)?.cpu_store_surface()
        }
        fn host_byte_usage(&self) -> Option<u64> {
            (**self).host_byte_usage()
        }
        fn host_byte_limit(&self) -> Option<u64> {
            (**self).host_byte_limit()
        }
        fn set_host_byte_limit(&mut self, limit: Option<u64>) -> Result<()> {
            if limit.is_none() && self.host_byte_limit().is_none() {
                return Ok(());
            }
            $get_mut(self)
                .ok_or_else(|| {
                    EmulatorError::InvalidArgument(
                        "cannot reconfigure a shared memory backing".into(),
                    )
                })?
                .set_host_byte_limit(limit)
        }
    };
}

// Implementation for generic Rc<M> where M: MemoryTrait
//
// `Rc<M>` and `Rc<dyn MemoryTrait>` are kept beside the `Arc` impls below
// rather than replaced by them: `remu64`'s own tests still build an engine over
// an `Rc`, and a single-threaded consumer loses nothing by it. `rdex`'s
// `VmMemory` moved to `Arc` (2026-09-18) because VectRE's salsa core needs its
// inputs `Send + Sync`; nothing in that crate builds an `Rc` memory any more.
impl<M: MemoryTrait<PS>, const PS: u64> MemoryTrait<PS> for std::rc::Rc<M> {
    shared_payload_limit!(std::rc::Rc::get_mut);
    fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        (**self).find_region(addr)
    }

    fn find_region_mut(&mut self, addr: u64) -> Option<MemoryRegionMut<'_>> {
        // Note: Rc doesn't allow mutable access when there are multiple references
        if std::rc::Rc::strong_count(self) > 1 {
            panic!("Cannot get mutable reference to Rc with multiple references");
        }
        std::rc::Rc::get_mut(self).unwrap().find_region_mut(addr)
    }

    fn permissions(&self, addr: u64) -> Result<Permission> {
        (**self).permissions(addr)
    }

    fn is_mapped(&self, addr: u64) -> bool {
        (**self).is_mapped(addr)
    }

    fn stretch_at(&self, addr: u64) -> Stretch {
        (**self).stretch_at(addr)
    }

    fn permission_span(&self, addr: u64) -> PermissionSpan {
        (**self).permission_span(addr)
    }

    fn materialize_run(&self, addr: u64, dst: &mut [u8]) -> Result<MaterializedRun> {
        (**self).materialize_run(addr, dst)
    }

    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<()> {
        (**self).read(addr, buf)
    }

    #[inline]
    fn try_read_execute_window(&self, addr: u64, buf: &mut [u8]) -> bool {
        (**self).try_read_execute_window(addr, buf)
    }

    fn write(&mut self, addr: u64, data: &[u8]) -> Result<()> {
        if std::rc::Rc::strong_count(self) > 1 {
            panic!("Cannot write to Rc with multiple references");
        }
        std::rc::Rc::get_mut(self).unwrap().write(addr, data)
    }

    fn write_code(&mut self, addr: u64, data: &[u8]) -> Result<()> {
        if std::rc::Rc::strong_count(self) > 1 {
            panic!("Cannot write to Rc with multiple references");
        }
        std::rc::Rc::get_mut(self).unwrap().write_code(addr, data)
    }

    fn map(&mut self, addr: u64, size: usize, perms: Permission) -> Result<()> {
        if std::rc::Rc::strong_count(self) > 1 {
            panic!("Cannot map to Rc with multiple references");
        }
        std::rc::Rc::get_mut(self).unwrap().map(addr, size, perms)
    }

    fn unmap(&mut self, addr: u64, size: usize) -> Result<()> {
        if std::rc::Rc::strong_count(self) > 1 {
            panic!("Cannot unmap from Rc with multiple references");
        }
        std::rc::Rc::get_mut(self).unwrap().unmap(addr, size)
    }

    fn protect(&mut self, addr: u64, size: usize, perms: Permission) -> Result<()> {
        if std::rc::Rc::strong_count(self) > 1 {
            panic!("Cannot protect Rc with multiple references");
        }
        std::rc::Rc::get_mut(self)
            .unwrap()
            .protect(addr, size, perms)
    }
}

// Implementation for Rc<dyn MemoryTrait> to enable trait object usage with cloning
impl<const PS: u64> MemoryTrait<PS> for std::rc::Rc<dyn MemoryTrait<PS> + '_> {
    shared_payload_limit!(std::rc::Rc::get_mut);
    fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        (**self).find_region(addr)
    }

    fn find_region_mut(&mut self, addr: u64) -> Option<MemoryRegionMut<'_>> {
        // Note: Rc doesn't allow mutable access to the inner value when there are multiple references
        // This is a fundamental limitation of Rc - we can't get mutable references
        // For now, we'll panic if this is called with multiple references
        if std::rc::Rc::strong_count(self) > 1 {
            panic!("Cannot get mutable reference to Rc<dyn MemoryTrait> with multiple references");
        }
        std::rc::Rc::get_mut(self).unwrap().find_region_mut(addr)
    }

    fn permissions(&self, addr: u64) -> Result<Permission> {
        (**self).permissions(addr)
    }

    fn is_mapped(&self, addr: u64) -> bool {
        (**self).is_mapped(addr)
    }

    fn stretch_at(&self, addr: u64) -> Stretch {
        (**self).stretch_at(addr)
    }

    fn permission_span(&self, addr: u64) -> PermissionSpan {
        (**self).permission_span(addr)
    }

    fn materialize_run(&self, addr: u64, dst: &mut [u8]) -> Result<MaterializedRun> {
        (**self).materialize_run(addr, dst)
    }

    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<()> {
        (**self).read(addr, buf)
    }

    #[inline]
    fn try_read_execute_window(&self, addr: u64, buf: &mut [u8]) -> bool {
        (**self).try_read_execute_window(addr, buf)
    }

    fn write(&mut self, addr: u64, data: &[u8]) -> Result<()> {
        if std::rc::Rc::strong_count(self) > 1 {
            panic!("Cannot write to Rc<dyn MemoryTrait> with multiple references");
        }
        std::rc::Rc::get_mut(self).unwrap().write(addr, data)
    }

    fn write_code(&mut self, addr: u64, data: &[u8]) -> Result<()> {
        if std::rc::Rc::strong_count(self) > 1 {
            panic!("Cannot write to Rc<dyn MemoryTrait> with multiple references");
        }
        std::rc::Rc::get_mut(self).unwrap().write_code(addr, data)
    }

    fn map(&mut self, addr: u64, size: usize, perms: Permission) -> Result<()> {
        if std::rc::Rc::strong_count(self) > 1 {
            panic!("Cannot map to Rc<dyn MemoryTrait> with multiple references");
        }
        std::rc::Rc::get_mut(self).unwrap().map(addr, size, perms)
    }

    fn unmap(&mut self, addr: u64, size: usize) -> Result<()> {
        if std::rc::Rc::strong_count(self) > 1 {
            panic!("Cannot unmap from Rc<dyn MemoryTrait> with multiple references");
        }
        std::rc::Rc::get_mut(self).unwrap().unmap(addr, size)
    }

    fn protect(&mut self, addr: u64, size: usize, perms: Permission) -> Result<()> {
        if std::rc::Rc::strong_count(self) > 1 {
            panic!("Cannot protect Rc<dyn MemoryTrait> with multiple references");
        }
        std::rc::Rc::get_mut(self)
            .unwrap()
            .protect(addr, size, perms)
    }
}

// Implementation for generic Arc<M> where M: MemoryTrait — the `Send + Sync`
// twin of the `Rc<M>` impl above, with the same rule: the backing may be
// shared for reading, and a mutator on a shared `Arc` panics rather than
// racing. `CowMemory` never calls its base's mutators, so an engine over
// `CowMemory<Arc<_>>` never reaches these panics; a caller that maps or
// writes through the `Arc` directly must hold the only clone. The guard
// mirrors the `Rc` rule exactly, gap included: `get_mut` also answers `None`
// under a live `Weak`, which `strong_count` does not see, and the `unwrap`
// then panics with its own message rather than the named one. Nothing in
// tree makes a `Weak` to a memory; closing it for all four impls at once is
// a follow-up, not a difference between the pairs.
//
// Two impls, the same shape as the `Rc` pair, rather than one
// `impl<M: MemoryTrait + ?Sized> for Arc<M>`: the second names the exact
// trait object `VmMemory` is, so a reader looking for "what does the engine
// call through when its base is a process memory" finds it by name.
impl<M: MemoryTrait<PS>, const PS: u64> MemoryTrait<PS> for std::sync::Arc<M> {
    shared_payload_limit!(std::sync::Arc::get_mut);
    fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        (**self).find_region(addr)
    }

    fn find_region_mut(&mut self, addr: u64) -> Option<MemoryRegionMut<'_>> {
        // Note: Arc doesn't allow mutable access when there are multiple references
        if std::sync::Arc::strong_count(self) > 1 {
            panic!("Cannot get mutable reference to Arc with multiple references");
        }
        std::sync::Arc::get_mut(self).unwrap().find_region_mut(addr)
    }

    fn permissions(&self, addr: u64) -> Result<Permission> {
        (**self).permissions(addr)
    }

    fn is_mapped(&self, addr: u64) -> bool {
        (**self).is_mapped(addr)
    }

    fn stretch_at(&self, addr: u64) -> Stretch {
        (**self).stretch_at(addr)
    }

    fn permission_span(&self, addr: u64) -> PermissionSpan {
        (**self).permission_span(addr)
    }

    fn materialize_run(&self, addr: u64, dst: &mut [u8]) -> Result<MaterializedRun> {
        (**self).materialize_run(addr, dst)
    }

    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<()> {
        (**self).read(addr, buf)
    }

    #[inline]
    fn try_read_execute_window(&self, addr: u64, buf: &mut [u8]) -> bool {
        (**self).try_read_execute_window(addr, buf)
    }

    fn write(&mut self, addr: u64, data: &[u8]) -> Result<()> {
        if std::sync::Arc::strong_count(self) > 1 {
            panic!("Cannot write to Arc with multiple references");
        }
        std::sync::Arc::get_mut(self).unwrap().write(addr, data)
    }

    fn write_code(&mut self, addr: u64, data: &[u8]) -> Result<()> {
        if std::sync::Arc::strong_count(self) > 1 {
            panic!("Cannot write to Arc with multiple references");
        }
        std::sync::Arc::get_mut(self)
            .unwrap()
            .write_code(addr, data)
    }

    fn map(&mut self, addr: u64, size: usize, perms: Permission) -> Result<()> {
        if std::sync::Arc::strong_count(self) > 1 {
            panic!("Cannot map to Arc with multiple references");
        }
        std::sync::Arc::get_mut(self)
            .unwrap()
            .map(addr, size, perms)
    }

    fn unmap(&mut self, addr: u64, size: usize) -> Result<()> {
        if std::sync::Arc::strong_count(self) > 1 {
            panic!("Cannot unmap from Arc with multiple references");
        }
        std::sync::Arc::get_mut(self).unwrap().unmap(addr, size)
    }

    fn protect(&mut self, addr: u64, size: usize, perms: Permission) -> Result<()> {
        if std::sync::Arc::strong_count(self) > 1 {
            panic!("Cannot protect Arc with multiple references");
        }
        std::sync::Arc::get_mut(self)
            .unwrap()
            .protect(addr, size, perms)
    }
}

// Implementation for Arc<dyn MemoryTrait> to enable trait object usage with cloning
impl<const PS: u64> MemoryTrait<PS> for std::sync::Arc<dyn MemoryTrait<PS> + Send + Sync + '_> {
    shared_payload_limit!(std::sync::Arc::get_mut);
    fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        (**self).find_region(addr)
    }

    fn find_region_mut(&mut self, addr: u64) -> Option<MemoryRegionMut<'_>> {
        // Note: Arc doesn't allow mutable access to the inner value when there are multiple references
        // This is a fundamental limitation of Arc - we can't get mutable references
        // For now, we'll panic if this is called with multiple references
        if std::sync::Arc::strong_count(self) > 1 {
            panic!("Cannot get mutable reference to Arc<dyn MemoryTrait> with multiple references");
        }
        std::sync::Arc::get_mut(self).unwrap().find_region_mut(addr)
    }

    fn permissions(&self, addr: u64) -> Result<Permission> {
        (**self).permissions(addr)
    }

    fn is_mapped(&self, addr: u64) -> bool {
        (**self).is_mapped(addr)
    }

    fn stretch_at(&self, addr: u64) -> Stretch {
        (**self).stretch_at(addr)
    }

    fn permission_span(&self, addr: u64) -> PermissionSpan {
        (**self).permission_span(addr)
    }

    fn materialize_run(&self, addr: u64, dst: &mut [u8]) -> Result<MaterializedRun> {
        (**self).materialize_run(addr, dst)
    }

    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<()> {
        (**self).read(addr, buf)
    }

    #[inline]
    fn try_read_execute_window(&self, addr: u64, buf: &mut [u8]) -> bool {
        (**self).try_read_execute_window(addr, buf)
    }

    fn write(&mut self, addr: u64, data: &[u8]) -> Result<()> {
        if std::sync::Arc::strong_count(self) > 1 {
            panic!("Cannot write to Arc<dyn MemoryTrait> with multiple references");
        }
        std::sync::Arc::get_mut(self).unwrap().write(addr, data)
    }

    fn write_code(&mut self, addr: u64, data: &[u8]) -> Result<()> {
        if std::sync::Arc::strong_count(self) > 1 {
            panic!("Cannot write to Arc<dyn MemoryTrait> with multiple references");
        }
        std::sync::Arc::get_mut(self)
            .unwrap()
            .write_code(addr, data)
    }

    fn map(&mut self, addr: u64, size: usize, perms: Permission) -> Result<()> {
        if std::sync::Arc::strong_count(self) > 1 {
            panic!("Cannot map to Arc<dyn MemoryTrait> with multiple references");
        }
        std::sync::Arc::get_mut(self)
            .unwrap()
            .map(addr, size, perms)
    }

    fn unmap(&mut self, addr: u64, size: usize) -> Result<()> {
        if std::sync::Arc::strong_count(self) > 1 {
            panic!("Cannot unmap from Arc<dyn MemoryTrait> with multiple references");
        }
        std::sync::Arc::get_mut(self).unwrap().unmap(addr, size)
    }

    fn protect(&mut self, addr: u64, size: usize, perms: Permission) -> Result<()> {
        if std::sync::Arc::strong_count(self) > 1 {
            panic!("Cannot protect Arc<dyn MemoryTrait> with multiple references");
        }
        std::sync::Arc::get_mut(self)
            .unwrap()
            .protect(addr, size, perms)
    }
}

#[cfg(test)]
mod overlap_index_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn erased_memory_adapters_accept_a_caller_scoped_lifetime() {
        fn sample<M: MemoryTrait<64>>(mut m: M) -> Result<u8> {
            m.map(0, 64, Permission::READ | Permission::WRITE)?;
            m.write_u8(1, 37)?;
            m.read_u8(1)
        }
        // The body must type-check for any 'a, not just for a 'static object.
        fn check<'a>(
            boxed: Box<dyn MemoryTrait<64> + 'a>,
            local: std::rc::Rc<dyn MemoryTrait<64> + 'a>,
            threaded: Arc<dyn MemoryTrait<64> + Send + Sync + 'a>,
        ) -> Result<[u8; 3]> {
            Ok([sample(boxed)?, sample(local)?, sample(threaded)?])
        }
        let result = check(
            Box::new(OwnedMemory::<64>::new()),
            std::rc::Rc::new(OwnedMemory::<64>::new()),
            Arc::new(OwnedMemory::<64>::new()),
        );
        assert_eq!(result.unwrap(), [37; 3]);
    }

    #[test]
    fn cow_filter_indexes_guest_pages_at_the_configured_granularity() {
        fn check<const P: u64>() {
            let mut cow = CowMemory::new(OwnedMemory::<P>::new());
            let address = |page: u64| (1u64 << 32) + page * P;
            // Within one filter period distinct guest pages need not alias.
            let inserted = 257;
            for page in 0..inserted {
                cow.bloom_insert(address(page));
            }
            for page in 0..FILTER_BITS {
                assert_eq!(
                    cow.bloom_might_contain(address(page)),
                    page < inserted,
                    "page size {P}, guest page {page}",
                );
            }
        }
        check::<64>();
        check::<4096>();
        check::<65536>();
    }

    #[test]
    #[should_panic(expected = "page size must be a nonzero power of two")]
    fn page_geometry_rejects_zero_on_owned_default() {
        let _ = OwnedMemory::<0>::default();
    }

    #[test]
    #[should_panic(expected = "page size must be a nonzero power of two")]
    fn page_geometry_checked_by_overlay_itself() {
        // Isolate the overlay check: a caller's native MemoryTrait backing
        // need not have run OwnedMemory::new or enforced its preconditions.
        let unchecked_base = OwnedMemory::<6> {
            regions: BTreeMap::new(),
            payload: None,
            last_hit: AtomicU64::new(NO_REGION),
        };
        let _ = CowMemory::new(unchecked_base);
    }

    #[test]
    #[should_panic(expected = "size must be page-aligned")]
    fn page_geometry_alignment_uses_the_guest_width() {
        // Even on a 32-bit host, a small (misaligned) length for a valid
        // 4-GiB page is a normal alignment error, not arithmetic overflow.
        assert_valid_region(0, 1, 1 << 32, "map");
    }

    // Offers no stretch hint and can decline to lend bytes. Its individual
    // permission and read answers still identify a ragged off-head mapping.
    #[derive(Clone)]
    struct SubpageBase {
        region: MemoryRegion,
        lend: bool,
    }

    impl MemoryTrait<16> for SubpageBase {
        fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
            (self.lend && self.region.contains(addr)).then(|| self.region.as_ref())
        }

        fn find_region_mut(&mut self, _: u64) -> Option<MemoryRegionMut<'_>> {
            None
        }

        fn permissions(&self, addr: u64) -> Result<Permission> {
            if self.region.contains(addr) {
                Ok(self.region.permissions)
            } else {
                Err(EmulatorError::UnmappedMemory {
                    address: addr,
                    size: 1,
                    kind: AccessKind::Read,
                })
            }
        }

        fn materialize_run(&self, addr: u64, dst: &mut [u8]) -> Result<MaterializedRun> {
            if dst.is_empty() {
                return Ok(MaterializedRun::Unsupported);
            }
            let end = region_end(addr, dst.len(), "materialize_run")?;
            if self.region.contains(addr) {
                let size = materialized_prefix(addr, self.region.end(), dst.len())?;
                self.read(addr, &mut dst[..size.get()])?;
                return Ok(MaterializedRun::Mapped {
                    len: size,
                    permissions: self.region.permissions,
                });
            }
            let boundary = if addr < self.region.address {
                self.region.address.min(end)
            } else {
                end
            };
            Ok(MaterializedRun::Unmapped {
                len: materialized_prefix(addr, boundary, dst.len())?,
            })
        }

        fn read(&self, addr: u64, buf: &mut [u8]) -> Result<()> {
            let end = region_end(addr, buf.len(), "read")?;
            for (i, byte) in buf.iter_mut().enumerate() {
                let at = addr + i as u64;
                let perms = self
                    .permissions(at)
                    .map_err(|error| restate_fault(error, at, end, AccessKind::Read))?;
                if !perms.contains(Permission::READ) {
                    return Err(EmulatorError::PermissionDenied {
                        address: at,
                        size: (end - at) as usize,
                        kind: AccessKind::Read,
                    });
                }
                *byte = self.region.data[self.region.offset(at)];
            }
            Ok(())
        }

        fn map(&mut self, _: u64, _: usize, _: Permission) -> Result<()> {
            Err(EmulatorError::InvalidArgument(
                "immutable test backing".into(),
            ))
        }

        fn unmap(&mut self, _: u64, _: usize) -> Result<()> {
            Err(EmulatorError::InvalidArgument(
                "immutable test backing".into(),
            ))
        }

        fn protect(&mut self, _: u64, _: usize, _: Permission) -> Result<()> {
            Err(EmulatorError::InvalidArgument(
                "immutable test backing".into(),
            ))
        }
    }

    #[test]
    fn cow_off_head_run_is_not_shadowed_reverted_or_repopulated() {
        const PAGE: u64 = 0x1000;
        const HELD: u64 = PAGE + 4;
        for lend in [true, false] {
            let mut region = MemoryRegion::new(HELD, 2, Permission::READ | Permission::WRITE);
            region.data.copy_from_slice(&[1, 2]);
            let mut cow = CowMemory::new(SubpageBase { region, lend });

            assert!(matches!(
                cow.map(PAGE, 16, Permission::ALL),
                Err(EmulatorError::InvalidArgument(_))
            ));
            assert!(!cow.is_mapped(PAGE));
            cow.protect(PAGE, 16, Permission::READ | Permission::WRITE)
                .unwrap();
            cow.write_u8(HELD, 3).unwrap();
            assert!(matches!(
                cow.unmap(PAGE, 16),
                Err(EmulatorError::InvalidArgument(_))
            ));
            assert_eq!(cow.read_u8(HELD).unwrap(), 3);
            let fork = cow.clone();

            cow.protect(PAGE, 16, Permission::READ).unwrap();
            assert!(!cow.is_mapped(PAGE));
            assert!(matches!(
                cow.write_u8(HELD, 4),
                Err(EmulatorError::PermissionDenied { .. })
            ));
            cow.write_code(HELD + 1, &[5]).unwrap();
            assert_eq!(cow.read_u8(HELD).unwrap(), 3);
            assert_eq!(cow.read_u8(HELD + 1).unwrap(), 5);
            assert_eq!(fork.read_u8(HELD + 1).unwrap(), 2);
            assert_eq!(cow.overlay_regions().count(), 1);

            cow.reset_to_base();
            assert_eq!(cow.read_u8(HELD).unwrap(), 1);
            assert_eq!(fork.read_u8(HELD).unwrap(), 3);
        }
    }

    #[test]
    fn cow_can_copy_the_last_representable_byte_without_wrapping_its_page_end() {
        let address = u64::MAX - 1;
        let region = MemoryRegion::new(address, 1, Permission::READ | Permission::WRITE);
        let mut cow = CowMemory::new(SubpageBase {
            region,
            lend: false,
        });
        cow.write_u8(address, 9).unwrap();
        assert_eq!(cow.read_u8(address).unwrap(), 9);
        assert!(!cow.is_mapped(u64::MAX));
    }

    #[derive(Clone, Copy)]
    enum MaterializeFault {
        OversizeMapped,
        OversizeGap,
        UnreadableMapped,
        UnknownRightsMapped,
        ProviderError,
    }

    struct SpanProbe {
        memory: OwnedMemory<16>,
        materialize_fault: Option<MaterializeFault>,
        malformed: bool,
        refuse_read: bool,
        queries: std::cell::Cell<usize>,
        reads: std::cell::Cell<usize>,
    }

    impl SpanProbe {
        fn new(malformed: bool, refuse_read: bool) -> Self {
            let mut memory = OwnedMemory::<16>::new();
            memory
                .map(0x1000, 16, Permission::READ | Permission::WRITE)
                .unwrap();
            Self {
                memory,
                materialize_fault: None,
                malformed,
                refuse_read,
                queries: std::cell::Cell::new(0),
                reads: std::cell::Cell::new(0),
            }
        }
    }

    impl MemoryTrait<16> for SpanProbe {
        fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
            self.memory.find_region(addr)
        }

        fn find_region_mut(&mut self, addr: u64) -> Option<MemoryRegionMut<'_>> {
            self.memory.find_region_mut(addr)
        }

        fn permissions(&self, addr: u64) -> Result<Permission> {
            self.queries.set(self.queries.get() + 1);
            self.memory.permissions(addr)
        }

        fn permission_span(&self, addr: u64) -> PermissionSpan {
            if !self.malformed {
                return self.memory.permission_span(addr);
            }
            if addr & 1 == 0 {
                PermissionSpan::Mapped {
                    end: addr,
                    permissions: Permission::NONE,
                }
            } else {
                PermissionSpan::Unmapped { end: addr - 1 }
            }
        }

        fn materialize_run(&self, addr: u64, dst: &mut [u8]) -> Result<MaterializedRun> {
            if dst.is_empty() {
                return Ok(MaterializedRun::Unsupported);
            }
            let mut end = region_end(addr, dst.len(), "materialize_run")?;
            if let Some(fault) = self.materialize_fault {
                if addr == 0x1000 {
                    // The first half has been read successfully before the
                    // second provider answer goes wrong.
                    end = end.min(0x1008);
                } else {
                    let one = NonZeroUsize::MIN;
                    let large = NonZeroUsize::new(dst.len() + 1).unwrap();
                    return match fault {
                        MaterializeFault::OversizeMapped => Ok(MaterializedRun::Mapped {
                            len: large,
                            permissions: Permission::READ,
                        }),
                        MaterializeFault::OversizeGap => {
                            Ok(MaterializedRun::Unmapped { len: large })
                        }
                        MaterializeFault::UnreadableMapped => Ok(MaterializedRun::Mapped {
                            len: one,
                            permissions: Permission::WRITE,
                        }),
                        MaterializeFault::UnknownRightsMapped => Ok(MaterializedRun::Mapped {
                            len: one,
                            permissions: Permission::from_bits_retain(
                                Permission::READ.bits() | 0x8000,
                            ),
                        }),
                        MaterializeFault::ProviderError => Err(EmulatorError::InternalError(
                            "test provider failed after its first run".into(),
                        )),
                    };
                }
            }
            // The test wrapper owns a stable map, but its own reader can
            // refuse. Selecting from the owned map must not bypass it.
            match self.memory.permission_span(addr).clipped(addr, end) {
                PermissionSpan::Mapped { end, permissions } => {
                    let len = materialized_prefix(addr, end, dst.len())?;
                    self.read(addr, &mut dst[..len.get()])?;
                    Ok(MaterializedRun::Mapped { len, permissions })
                }
                PermissionSpan::Unmapped { end } => Ok(MaterializedRun::Unmapped {
                    len: materialized_prefix(addr, end, dst.len())?,
                }),
                PermissionSpan::Unknown => Ok(MaterializedRun::Unsupported),
            }
        }

        fn read(&self, addr: u64, buf: &mut [u8]) -> Result<()> {
            self.reads.set(self.reads.get() + 1);
            if self.refuse_read {
                return Err(EmulatorError::PermissionDenied {
                    address: addr,
                    size: buf.len(),
                    kind: AccessKind::Read,
                });
            }
            self.memory.read(addr, buf)
        }

        fn map(&mut self, addr: u64, size: usize, perms: Permission) -> Result<()> {
            self.memory.map(addr, size, perms)
        }

        fn unmap(&mut self, addr: u64, size: usize) -> Result<()> {
            self.memory.unmap(addr, size)
        }

        fn protect(&mut self, addr: u64, size: usize, perms: Permission) -> Result<()> {
            self.memory.protect(addr, size, perms)
        }
    }

    #[test]
    fn cow_permission_span_falls_back_on_nonadvancing_hints() {
        let mut cow = CowMemory::new(SpanProbe::new(true, false));
        assert!(matches!(
            cow.permission_span(0x1000),
            PermissionSpan::Unknown
        ));
        assert!(matches!(
            cow.permission_span(0x1001),
            PermissionSpan::Unknown
        ));
        assert!(matches!(
            cow.map(0x1000, 16, Permission::ALL),
            Err(EmulatorError::InvalidArgument(_))
        ));
        assert_eq!(cow.base().queries.get(), 1);
        assert_eq!(cow.base().reads.get(), 0);
        cow.base().queries.set(0);

        cow.write_u8(0x1001, 7).unwrap();
        // Copying no longer consults an independent permission hint at all.
        assert_eq!(cow.base().queries.get(), 0);
        assert_eq!(cow.base().reads.get(), 1);
        assert_eq!(cow.read_u8(0x1001).unwrap(), 7);
        assert_eq!(cow.overlay_regions().count(), 1);
    }

    #[test]
    fn cow_permission_span_metadata_does_not_replace_the_backing_read() {
        let mut cow = CowMemory::new(SpanProbe::new(false, true));
        assert!(matches!(
            cow.permission_span(0x1000),
            PermissionSpan::Mapped { end: 0x1010, permissions }
                if permissions.bits() == (Permission::READ | Permission::WRITE).bits()
        ));
        assert!(cow.find_region(0x1000).is_none());
        assert!(matches!(
            cow.write_u8(0x1002, 1),
            Err(EmulatorError::PermissionDenied {
                address: 0x1002,
                size: 1,
                kind: AccessKind::Write,
            })
        ));
        assert_eq!(cow.base().reads.get(), 1);
        assert_eq!(cow.overlay_regions().count(), 0);
    }

    #[test]
    fn cow_permission_span_clips_the_base_at_an_overlay_and_follows_clone_reset() {
        let mut base = OwnedMemory::<16>::new();
        base.map(0x1000, 48, Permission::READ).unwrap();
        let mut cow = CowMemory::new(Arc::new(base));
        cow.protect(0x1010, 16, Permission::NONE).unwrap();
        let snapshot = cow.clone();

        assert!(matches!(
            cow.permission_span(0x1000),
            PermissionSpan::Mapped { end: 0x1010, permissions }
                if permissions.bits() == Permission::READ.bits()
        ));
        assert!(cow.find_region(0x1000).is_none());
        assert!(matches!(
            cow.permission_span(0x1010),
            PermissionSpan::Mapped { end: 0x1020, permissions }
                if permissions.bits() == Permission::NONE.bits()
        ));
        assert!(cow.is_mapped(0x1010));

        cow.reset_to_base();
        assert!(matches!(
            cow.permission_span(0x1000),
            PermissionSpan::Mapped { end: 0x1030, permissions }
                if permissions.bits() == Permission::READ.bits()
        ));
        assert!(matches!(
            snapshot.permission_span(0x1000),
            PermissionSpan::Mapped { end: 0x1010, .. }
        ));
        assert!(matches!(
            snapshot.permission_span(0x1010),
            PermissionSpan::Mapped { end: 0x1020, permissions }
                if permissions.bits() == Permission::NONE.bits()
        ));
    }

    #[test]
    fn cow_permission_span_clips_a_proven_gap_at_the_next_overlay() {
        let mut cow = CowMemory::new(OwnedMemory::<16>::new());
        cow.map(0x1010, 16, Permission::NONE).unwrap();
        assert!(matches!(
            cow.permission_span(0x1000),
            PermissionSpan::Unmapped { end: 0x1010 }
        ));
        cow.unmap(0x1010, 16).unwrap();
        assert!(matches!(
            cow.permission_span(0x1000),
            PermissionSpan::Unmapped { end: u64::MAX }
        ));
    }

    struct Uncoupled(OwnedMemory<16>);

    impl MemoryTrait<16> for Uncoupled {
        fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
            self.0.find_region(addr)
        }
        fn find_region_mut(&mut self, addr: u64) -> Option<MemoryRegionMut<'_>> {
            self.0.find_region_mut(addr)
        }
        fn permissions(&self, addr: u64) -> Result<Permission> {
            self.0.permissions(addr)
        }
        fn map(&mut self, addr: u64, size: usize, perms: Permission) -> Result<()> {
            self.0.map(addr, size, perms)
        }
        fn unmap(&mut self, addr: u64, size: usize) -> Result<()> {
            self.0.unmap(addr, size)
        }
        fn protect(&mut self, addr: u64, size: usize, perms: Permission) -> Result<()> {
            self.0.protect(addr, size, perms)
        }
    }

    #[test]
    fn cow_materialization_without_an_explicit_capability_refuses_without_an_overlay() {
        let mut owned = OwnedMemory::<16>::new();
        owned
            .map(0x1000, 16, Permission::READ | Permission::WRITE)
            .unwrap();
        owned.write_u8(0x1000, 7).unwrap();
        let mut cow = CowMemory::new(Uncoupled(owned));
        assert_eq!(cow.read_u8(0x1000).unwrap(), 7);
        assert!(matches!(
            cow.write_u8(0x1000, 9),
            Err(EmulatorError::InternalError(text)) if text.contains("cannot couple bytes and rights")
        ));
        assert!(cow.overlay_regions().next().is_none());
        assert_eq!(cow.read_u8(0x1000).unwrap(), 7);
    }

    #[test]
    fn cow_materialization_discards_the_private_prefix_after_a_bad_answer_or_error() {
        for (fault, message) in [
            (
                MaterializeFault::OversizeMapped,
                "returned 9 bytes for destination length 8",
            ),
            (
                MaterializeFault::OversizeGap,
                "returned 9 bytes for destination length 8",
            ),
            (MaterializeFault::UnreadableMapped, "invalid rights"),
            (MaterializeFault::UnknownRightsMapped, "invalid rights"),
            (
                MaterializeFault::ProviderError,
                "test provider failed after its first run",
            ),
        ] {
            let mut provider = SpanProbe::new(false, false);
            provider.materialize_fault = Some(fault);
            let mut cow = CowMemory::new(provider);
            assert!(matches!(
                cow.write_u8(0x1000, 0x12),
                Err(EmulatorError::InternalError(text)) if text.contains(message)
            ));
            assert_eq!(cow.base().reads.get(), 1);
            assert!(cow.overlay_regions().next().is_none());
            assert_eq!(cow.read_u8(0x1000).unwrap(), 0);
        }
    }

    #[test]
    fn nested_cow_materialization_clips_the_base_and_keeps_overlay_bytes_and_rights_together() {
        let mut owned = OwnedMemory::<16>::new();
        owned
            .map(0x1000, 32, Permission::READ | Permission::WRITE)
            .unwrap();
        owned.write(0x1000, &[0x33; 32]).unwrap();
        let mut inner = CowMemory::new(owned);
        inner.protect(0x1010, 16, Permission::READ).unwrap();
        inner.write_code(0x1010, &[0x7a]).unwrap();
        let mut outer = CowMemory::new(inner);
        let mut buf = [0xee; 16];
        assert!(matches!(
            outer.materialize_run(0x1008, &mut buf).unwrap(),
            MaterializedRun::Mapped { len, permissions }
                if len.get() == 8 && permissions.bits() == (Permission::READ | Permission::WRITE).bits()
        ));
        assert_eq!(&buf[..8], &[0x33; 8]);
        assert_eq!(&buf[8..], &[0xee; 8]);
        assert!(matches!(
            outer.materialize_run(0x1010, &mut buf).unwrap(),
            MaterializedRun::Mapped { len, permissions }
                if len.get() == 16 && permissions.bits() == Permission::READ.bits()
        ));
        assert_eq!(buf[0], 0x7a);
        assert!(matches!(
            outer.write_u8(0x1010, 0x91),
            Err(EmulatorError::PermissionDenied {
                address: 0x1010,
                size: 1,
                kind: AccessKind::Write,
            })
        ));
        assert_eq!(outer.read_u8(0x1010).unwrap(), 0x7a);
    }

    fn create_base_memory() -> OwnedMemory {
        let mut memory = OwnedMemory::new();
        // Map some base pages with test data
        memory
            .map(0x1000, 0x3000, Permission::READ | Permission::WRITE)
            .unwrap();

        // Fill base memory with predictable pattern
        for i in 0..0x3000u64 {
            memory.write_u8(0x1000 + i, (i % 256) as u8).unwrap();
        }

        memory
    }

    #[test]
    fn test_cow_memory_basic_reads() {
        let base = create_base_memory();
        let cow = CowMemory::new(base);

        // Verify we can read from base memory
        assert_eq!(cow.read_u8(0x1000).unwrap(), 0);
        assert_eq!(cow.read_u8(0x1001).unwrap(), 1);
        assert_eq!(cow.read_u8(0x1100).unwrap(), 0); // 0x100 % 256 = 0
        assert_eq!(cow.read_u8(0x3fff).unwrap(), 255); // (0x2fff) % 256 = 255

        // Verify no overlay pages exist yet
        assert_eq!(cow.overlay_regions().count(), 0);
    }

    #[test]
    fn test_cow_memory_basic_writes() {
        let base = create_base_memory();
        let mut cow = CowMemory::new(base);

        // Write to first page - should trigger CoW
        cow.write_u8(0x1000, 42).unwrap();

        // Verify write took effect
        assert_eq!(cow.read_u8(0x1000).unwrap(), 42);

        // Verify overlay page was created
        assert_eq!(cow.overlay_regions().count(), 1);
        let overlay_region = cow.overlay_regions().next().unwrap();
        assert_eq!(overlay_region.start(), 0x1000);
        assert_eq!(overlay_region.end(), 0x2000);

        // Verify base memory is unchanged
        assert_eq!(cow.base().read_u8(0x1000).unwrap(), 0);

        // Verify other data in the same page was copied correctly
        assert_eq!(cow.read_u8(0x1001).unwrap(), 1);
        assert_eq!(cow.read_u8(0x1fff).unwrap(), 255); // (0xfff) % 256 = 255
    }

    #[test]
    fn test_cow_memory_overlapping_pages() {
        let base = create_base_memory();
        let mut cow = CowMemory::new(base);

        // Write to multiple overlapping locations in the same page
        cow.write_u8(0x1000, 100).unwrap();
        cow.write_u8(0x1500, 200).unwrap(); // Same page as 0x1000
        cow.write_u8(0x1fff, 255).unwrap(); // Same page as 0x1000

        // Should only have one overlay page
        assert_eq!(cow.overlay_regions().count(), 1);

        // Verify all writes are visible
        assert_eq!(cow.read_u8(0x1000).unwrap(), 100);
        assert_eq!(cow.read_u8(0x1500).unwrap(), 200);
        assert_eq!(cow.read_u8(0x1fff).unwrap(), 255);

        // Write to different page
        cow.write_u8(0x2000, 50).unwrap();

        // Should now have two overlay pages
        assert_eq!(cow.overlay_regions().count(), 2);

        // Verify reads from both pages
        assert_eq!(cow.read_u8(0x1000).unwrap(), 100);
        assert_eq!(cow.read_u8(0x2000).unwrap(), 50);
    }

    #[test]
    fn test_cow_memory_page_copying_preserves_data() {
        let base = create_base_memory();
        let mut cow = CowMemory::new(base);

        // Read original values from a page
        let original_values: Vec<u8> = (0..4096).map(|i| ((0x1000 + i) % 256) as u8).collect();

        // Write to one byte in the middle of the page
        cow.write_u8(0x1800, 123).unwrap();

        // Verify the rest of the page was preserved during CoW
        for i in 0..4096u64 {
            let addr = 0x1000 + i;
            let expected = if addr == 0x1800 {
                123
            } else {
                original_values[i as usize]
            };
            assert_eq!(
                cow.read_u8(addr).unwrap(),
                expected,
                "Mismatch at address {:#x}",
                addr
            );
        }
    }

    #[test]
    fn test_cow_memory_cross_page_operations() {
        let base = create_base_memory();
        let mut cow = CowMemory::new(base);

        // Write data that spans two pages
        let test_data = vec![1, 2, 3, 4, 5, 6, 7, 8];
        cow.write(0x1ffe, &test_data).unwrap(); // Spans pages 0x1000 and 0x2000

        // Should have created two overlay pages
        assert_eq!(cow.overlay_regions().count(), 2);

        // Verify we can read the data back correctly
        let mut read_data = vec![0u8; 8];
        cow.read(0x1ffe, &mut read_data).unwrap();
        assert_eq!(read_data, test_data);

        // Verify the data is split correctly across pages
        assert_eq!(cow.read_u8(0x1ffe).unwrap(), 1);
        assert_eq!(cow.read_u8(0x1fff).unwrap(), 2);
        assert_eq!(cow.read_u8(0x2000).unwrap(), 3);
        assert_eq!(cow.read_u8(0x2005).unwrap(), 8);
    }

    #[test]
    fn test_cow_memory_multiple_layers() {
        // Test CoW on top of CoW
        let base = create_base_memory();
        let mut cow1 = CowMemory::new(base);

        // Modify first layer
        cow1.write_u8(0x1000, 42).unwrap();

        // Create second layer on top
        let mut cow2 = CowMemory::new(cow1);

        // Verify we can read from the stack
        assert_eq!(cow2.read_u8(0x1000).unwrap(), 42); // From cow1
        assert_eq!(cow2.read_u8(0x1001).unwrap(), 1); // From original base

        // Modify second layer
        cow2.write_u8(0x1000, 99).unwrap();

        // Verify layered changes
        assert_eq!(cow2.read_u8(0x1000).unwrap(), 99); // From cow2 overlay
        assert_eq!(cow2.base().read_u8(0x1000).unwrap(), 42); // cow1 still has 42
        assert_eq!(cow2.base().base().read_u8(0x1000).unwrap(), 0); // original base unchanged
    }

    #[test]
    fn test_cow_memory_permissions() {
        let mut base = <OwnedMemory>::new();
        base.map(0x1000, 0x1000, Permission::READ).unwrap(); // Read-only base

        // Fill with data
        base.write_code(0x1000, &vec![42u8; 0x1000]).unwrap(); // Use write_bytes to bypass permission check

        let mut cow = CowMemory::new(base);

        // Should be able to read
        assert_eq!(cow.read_u8(0x1000).unwrap(), 42);

        // Should fail to write due to permission
        assert!(cow.write_u8(0x1000, 99).is_err());
    }

    /// A page the overlay owns outright — one `CowMemory` mapped itself, over
    /// an address the base does not cover — unmaps exactly like any other.
    #[test]
    fn test_cow_memory_unmap_overlay_only_pages() {
        let base = create_base_memory(); // maps 0x1000..0x4000, nothing above
        let mut cow = CowMemory::new(base);

        // Three pages that exist only in the overlay.
        for page in [0x5000u64, 0x6000, 0x7000] {
            cow.map(page, 0x1000, Permission::READ | Permission::WRITE)
                .unwrap();
            cow.write_u8(page, (page >> 12) as u8).unwrap();
        }
        assert_eq!(cow.overlay_regions().count(), 3);

        // Unmap the middle one.
        cow.unmap(0x6000, 0x1000).unwrap();

        assert_eq!(cow.overlay_regions().count(), 2);
        assert!(
            !cow.is_mapped(0x6000),
            "an overlay-only page really goes away"
        );
        assert!(cow.read_u8(0x6000).is_err());

        // The neighbours are untouched.
        assert_eq!(cow.read_u8(0x5000).unwrap(), 5);
        assert_eq!(cow.read_u8(0x7000).unwrap(), 7);
    }

    /// A page the base holds cannot be unmapped, and says so instead of
    /// quietly reverting it to the base's bytes.
    #[test]
    fn test_cow_memory_unmap_refuses_a_base_backed_page() {
        let base = create_base_memory();
        let mut cow = CowMemory::new(base);

        cow.write_u8(0x2000, 99).unwrap();

        let err = cow
            .unmap(0x2000, 0x1000)
            .expect_err("the base still holds this page");
        assert!(
            matches!(&err, EmulatorError::InvalidArgument(m)
                     if m.contains("the base still holds this page")
                        && m.contains("reset_to_base()")),
            "unexpected error: {err:?}"
        );

        // Nothing changed: the modification is still there.
        assert_eq!(cow.read_u8(0x2000).unwrap(), 99);
        assert_eq!(cow.overlay_regions().count(), 1);

        // And the deliberate way to throw it away still works.
        cow.reset_to_base();
        assert_eq!(cow.read_u8(0x2000).unwrap(), 0);
    }

    /// A range refused for one of its pages is refused whole: the pages that
    /// *could* have gone are still there.
    #[test]
    fn test_cow_memory_unmap_of_a_mixed_range_changes_nothing() {
        let base = create_base_memory(); // 0x1000..0x4000
        let mut cow = CowMemory::new(base);
        cow.map(0x4000, 0x1000, Permission::READ | Permission::WRITE)
            .unwrap();

        // 0x3000 is base-backed, 0x4000 is overlay-only.
        assert!(cow.unmap(0x3000, 0x2000).is_err());

        assert!(cow.is_mapped(0x3000));
        assert!(cow.is_mapped(0x4000), "the overlay-only page must survive");
        assert_eq!(cow.overlay_regions().count(), 1);
    }

    #[test]
    fn test_cow_memory_map_new_regions() {
        let base = create_base_memory();
        let mut cow = CowMemory::new(base);

        // Map a new region that doesn't exist in base
        cow.map(0x5000, 0x1000, Permission::READ | Permission::WRITE)
            .unwrap();

        // Should be able to write to it
        cow.write_u8(0x5000, 123).unwrap();
        assert_eq!(cow.read_u8(0x5000).unwrap(), 123);

        // Should appear in overlay
        assert_eq!(cow.overlay_regions().count(), 1);
    }

    #[test]
    fn test_cow_memory_write_bytes_bypass_permissions() {
        let mut base = <OwnedMemory>::new();
        base.map(0x1000, 0x1000, Permission::READ).unwrap(); // Read-only

        let mut cow = CowMemory::new(base);

        // write_bytes should bypass permission checks
        cow.write_code(0x1000, &[1, 2, 3, 4]).unwrap();

        // Should be able to read back the data
        assert_eq!(cow.read_u8(0x1000).unwrap(), 1);
        assert_eq!(cow.read_u8(0x1003).unwrap(), 4);

        // Should have created overlay page
        assert_eq!(cow.overlay_regions().count(), 1);
    }

    #[test]
    fn test_cow_memory_large_cross_page_write() {
        let base = create_base_memory();
        let mut cow = CowMemory::new(base);

        // Write 8KB of data spanning 3 pages
        let large_data: Vec<u8> = (0..8192).map(|i| (i % 256) as u8).collect();
        cow.write(0x1800, &large_data).unwrap(); // Spans pages 0x1000, 0x2000, 0x3000

        // Should create 3 overlay pages
        assert_eq!(cow.overlay_regions().count(), 3);

        // Verify we can read all data back
        let mut read_back = vec![0u8; 8192];
        cow.read(0x1800, &mut read_back).unwrap();
        assert_eq!(read_back, large_data);
    }

    #[test]
    fn test_cow_memory_write_to_mapped_region() {
        // Test the specific case that was failing: write to address within a mapped overlay region
        let base = create_base_memory();
        let mut cow = CowMemory::new(base);

        // Map a large region (like a stack)
        let stack_base = 0x7fff_f000_0000u64;
        let stack_size = 0x100000; // 1MB
        cow.map(
            stack_base - stack_size,
            stack_size as usize,
            Permission::READ | Permission::WRITE | Permission::EXEC,
        )
        .unwrap();

        // Should have one overlay region
        assert_eq!(cow.overlay_regions().count(), 1);

        // Test writing to various addresses within the mapped region
        let test_addresses = [
            stack_base - stack_size,          // Start of region
            stack_base - stack_size + 0x1000, // One page in
            stack_base - 0x1000,              // Near end of region
            stack_base - 8,                   // Very end of region (typical stack pointer)
        ];

        for &addr in &test_addresses {
            // Write should succeed
            cow.write_u8(addr, 0x42).unwrap();

            // Read back should work
            assert_eq!(cow.read_u8(addr).unwrap(), 0x42);
        }

        // Test the specific failing case from the bug report
        let failing_addr = 0x7fffeffff000; // Page-aligned address within stack
        cow.write_u8(failing_addr, 0x55).unwrap();
        assert_eq!(cow.read_u8(failing_addr).unwrap(), 0x55);

        // Should still have only one overlay region (the original mapped region)
        assert_eq!(cow.overlay_regions().count(), 1);
    }

    #[test]
    fn test_cow_memory_bloom_filter() {
        let base = create_base_memory();
        let mut cow = CowMemory::new(base);

        // Initially, no pages should be in the bloom filter
        assert!(!cow.bloom_might_contain(0x1000));
        assert!(!cow.bloom_might_contain(0x2000));
        assert!(!cow.bloom_might_contain(0x3000));

        // Write to a page - should add it to bloom filter
        cow.write_u8(0x1000, 42).unwrap();

        // Page should now be in bloom filter
        assert!(cow.bloom_might_contain(0x1000));

        // Other pages should still not be in bloom filter
        assert!(!cow.bloom_might_contain(0x2000));
        assert!(!cow.bloom_might_contain(0x3000));

        // Map a new region - should add all pages to bloom filter
        cow.map(0x10000, 0x2000, Permission::READ | Permission::WRITE)
            .unwrap();

        // Both pages in the mapped region should be in bloom filter
        assert!(cow.bloom_might_contain(0x10000));
        assert!(cow.bloom_might_contain(0x11000));

        // And no page past its end. The filter is a fast negative, so an extra
        // bit costs only a wasted tree lookup and nothing this type says
        // changes -- which is exactly why `map`'s insert loop can grow an
        // off-by-one and stay green everywhere else. The 2026-09-07 mutation
        // run of this file found `while page_addr < end_addr` surviving as
        // `<=`; this line is what notices it, and it is the same shape as the
        // three negative assertions above.
        assert!(!cow.bloom_might_contain(0x12000));

        // Reset should clear bloom filter
        cow.reset_to_base();
        assert!(!cow.bloom_might_contain(0x1000));
        assert!(!cow.bloom_might_contain(0x10000));
        assert!(!cow.bloom_might_contain(0x11000));
    }

    #[test]
    fn test_cow_memory_bloom_filter_performance() {
        let base = create_base_memory();
        let mut cow = CowMemory::new(base);

        // Write to one page to create overlay region
        cow.write_u8(0x1000, 42).unwrap();

        // Accessing addresses not in overlay should be fast (bloom filter miss)
        // This is more of a correctness test - the performance improvement
        // would be measured in benchmarks
        for addr in [0x20000, 0x30000, 0x40000, 0x50000] {
            assert!(cow.find_region(addr).is_none());
        }

        // Accessing address in overlay should work
        assert!(cow.find_region(0x1000).is_some());
    }

    #[test]
    fn test_cow_memory_permissions_fallback() {
        // Test that permissions properly falls back to base memory
        let mut base = create_base_memory();

        // Map an executable region in base
        base.map(0x10000, 0x1000, Permission::READ | Permission::EXEC)
            .unwrap();

        let mut cow = CowMemory::new(base);

        // Map a stack region in overlay (without EXEC)
        cow.map(0x7fff0000, 0x1000, Permission::READ | Permission::WRITE)
            .unwrap();

        // permissions should return EXEC for base memory executable region
        let perms = cow.permissions(0x10000).unwrap();
        assert!(perms.contains(Permission::EXEC));

        // permissions should not return EXEC for overlay region without EXEC permission
        let perms = cow.permissions(0x7fff0000).unwrap();
        assert!(!perms.contains(Permission::EXEC));
        assert!(perms.contains(Permission::READ | Permission::WRITE));

        // Map an executable region in overlay
        cow.map(
            0x20000,
            0x1000,
            Permission::READ | Permission::WRITE | Permission::EXEC,
        )
        .unwrap();

        // permissions should return EXEC for overlay executable region
        let perms = cow.permissions(0x20000).unwrap();
        assert!(perms.contains(Permission::EXEC));

        // Test addresses not in either overlay or base
        assert!(cow.permissions(0x50000).is_err());
    }

    #[test]
    fn test_cow_memory_read_crossing_into_overlay_page() {
        // Bug 1: a read that starts on a base-only page and crosses into a page
        // that HAS been CoW-modified must not shadow the modified page with a
        // single unconditional base read of the whole remaining span.
        let base = create_base_memory();
        let mut cow = CowMemory::new(base);

        // Modify the second page (0x2000-0x2fff) only.
        cow.write_u8(0x2000, 0xAA).unwrap();

        // Read spans the tail of the untouched first page and the head of the
        // modified second page.
        let mut buf = [0u8; 0x200];
        cow.read(0x1f00, &mut buf).unwrap();

        // Bytes from the untouched page still come from base.
        assert_eq!(buf[0], (0x0f00u64 % 256) as u8);
        // The byte at 0x2000 (offset 0x100 into buf) must reflect the overlay write,
        // not the stale base value (which would be (0x1000 % 256) == 0).
        assert_eq!(buf[0x100], 0xAA);
    }

    #[test]
    fn test_cow_memory_map_overlap_missed_by_sampling() {
        // Bug 2: a base region entirely between the old start/middle/end sample
        // points must still be detected as an overlap.
        let mut base = <OwnedMemory>::new();
        // Base region sits inside [0x10000, 0x20000) but touches none of
        // addr(0x10000), mid(0x18000), or end-1(0x1ffff).
        base.map(0x14000, 0x1000, Permission::READ).unwrap();

        let mut cow = CowMemory::new(base);

        let result = cow.map(0x10000, 0x10000, Permission::READ | Permission::WRITE);
        assert!(
            result.is_err(),
            "map() must detect base overlap missed by 3-point sampling"
        );
    }

    #[test]
    fn test_cow_memory_protect_base_only_page() {
        // Bug 3: protect (and unmap) must be able to act on a page that's mapped
        // via base memory but was never write-touched into the overlay.
        let base = create_base_memory();
        let mut cow = CowMemory::new(base);

        // Page 0x1000 has never been through copy_page - no overlay entry exists.
        assert_eq!(cow.overlay_regions().count(), 0);

        cow.protect(0x1000, 0x1000, Permission::READ).unwrap();

        // Write must now fail under the restricted permissions.
        assert!(cow.write_u8(0x1000, 0xAA).is_err());
        // Read must still succeed and see the original base data.
        assert_eq!(cow.read_u8(0x1000).unwrap(), 0);
    }

    #[test]
    fn test_cow_memory_non_default_page_size() {
        // Bug 4: MemoryRegion::new must not hardcode DEFAULT_PAGE_SIZE (4096) for
        // its alignment check - a CowMemory<_, PS> with PS != 4096 must be able to
        // map a PS-aligned-but-not-4096-aligned address.
        type Mem = OwnedMemory<2048>;
        let mut base = Mem::new();
        base.map(0, 2048, Permission::READ | Permission::WRITE)
            .unwrap();

        let mut cow: CowMemory<Mem, 2048> = CowMemory::new(base);

        // 0x800 (2048) is 2048-aligned but not 4096-aligned.
        cow.map(0x800, 2048, Permission::READ | Permission::WRITE)
            .unwrap();

        cow.write_u8(0x800, 7).unwrap();
        assert_eq!(cow.read_u8(0x800).unwrap(), 7);
    }

    /// Run `f` on its own thread and give it `seconds` to return. A read that
    /// fails to advance spins forever, and a test that hangs is not a test
    /// that fails, so the hang is turned into a failure here. On a timeout the
    /// spinning thread is left behind; the harness ends the process when the
    /// tests are done.
    ///
    /// `Err` carries the thread's panic message, if it panicked.
    fn within<R: Send + 'static>(
        seconds: u64,
        f: impl FnOnce() -> R + Send + 'static,
    ) -> std::result::Result<R, String> {
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        match rx.recv_timeout(std::time::Duration::from_secs(seconds)) {
            Ok(value) => Ok(value),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                panic!("did not return within {seconds} s: the access loop failed to advance")
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                let payload = worker.join().expect_err("the sender only drops on a panic");
                Err(payload
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
                    .unwrap_or_default())
            }
        }
    }

    /// COWSNAP review finding 1: the page filter and the overlay map are two
    /// fields, and since COWSNAP they are cloned separately (the map by
    /// reference count, the filter by copy). If they ever fall out of step so
    /// that the filter hides a region the map holds, `read`'s base branch
    /// computed a chunk that ended where it started — at that region — and
    /// looped forever (task COWSNAP's injection A, which hung the property
    /// test for ten minutes). It must refuse instead, by name.
    ///
    /// Only the returned `InternalError` passes, naming the region's address:
    /// a panic, a timeout or any other answer fails. (Fix round 1 also
    /// accepted a `debug_assert!`'s panic, which let the refusal itself go
    /// unexercised in every test build; with the refusal deleted the test
    /// stayed green. Without the assertion, deleting it hits the deadline.)
    #[test]
    fn a_page_filter_out_of_step_with_the_overlay_is_refused_and_not_a_hang() {
        let mut base = OwnedMemory::<DEFAULT_PAGE_SIZE>::new();
        base.map(0x1000, 0x2000, Permission::READ | Permission::WRITE)
            .unwrap();
        let mut cow = CowMemory::new(base);
        cow.write(0x1800, &[1]).unwrap();
        // The out-of-step state: the overlay holds the page at 0x1000, the
        // filter says nothing is there.
        cow.page_filter = [0; FILTER_WORDS];

        let outcome = within(10, move || {
            let mut buf = [0u8; 4];
            cow.read(0x1000, &mut buf).map(|()| buf)
        });
        match outcome {
            Ok(Err(EmulatorError::InternalError(message))) => assert_eq!(
                message,
                "overlay region at 0x1000 is hidden from find_region (page filter out of step with the overlay)"
            ),
            Ok(other) => panic!("expected InternalError for the out-of-step filter, got {other:?}"),
            Err(panic) => panic!(
                "expected InternalError for the out-of-step filter, the read panicked: {panic}"
            ),
        }
    }

    /// COWSNAP review finding 1, second half: an access whose end is past
    /// `u64::MAX` is refused with the module's named range error. `read`,
    /// `write` and `write_code` each computed `addr + len` unchecked, which
    /// panicked in a debug build and wrapped in a release one. The engine does
    /// not refuse such an access before it gets here: `mem_read_with_hooks`
    /// hands the guest's address and length to `MemoryTrait::read` as they
    /// are.
    #[test]
    fn a_cow_access_that_runs_past_the_top_of_the_address_space_is_refused() {
        let top = u64::MAX - 1;
        let refused = |what: &str, outcome: std::result::Result<Result<()>, String>| match outcome {
            Ok(Err(EmulatorError::InvalidArgument(message))) => {
                assert!(message.contains("above u64::MAX"), "{what}: {message}")
            }
            other => panic!("{what}: expected the range error, got {other:?}"),
        };

        let cow = CowMemory::new(OwnedMemory::<DEFAULT_PAGE_SIZE>::new());
        refused("read", within(10, move || cow.read(top, &mut [0u8; 4])));
        let mut cow = CowMemory::new(OwnedMemory::<DEFAULT_PAGE_SIZE>::new());
        refused("write", within(10, move || cow.write(top, &[1, 2, 3, 4])));
        let mut cow = CowMemory::new(OwnedMemory::<DEFAULT_PAGE_SIZE>::new());
        refused(
            "write_code",
            within(10, move || cow.write_code(top, &[1, 2, 3, 4])),
        );
    }
}
