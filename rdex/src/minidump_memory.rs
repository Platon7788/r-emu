//! Guest memory that reads straight out of the mapped dump file.
//!
//! Nothing is copied: each captured range becomes a borrowed slice into the
//! mmap, which is what makes a multi-gigabyte dump cheap to open and why
//! [`MinidumpMemory`] is read-only. Writes come from wrapping it in a
//! [`CowMemory`](remu64::CowMemory), where the guest's stores land in an
//! overlay and the file's bytes stay as recorded.
//!
//! The other job here is translating Windows' `PAGE_*` protections into
//! [`remu64::Permission`], and that translation has a case worth knowing
//! about: a dump with no `MemoryInfoListStream` carries no protections at all,
//! so they are synthesized — and the fact that they were is reported rather
//! than hidden. See [`protection_is_recognised`] and
//! [`MinidumpMemory::protections_are_synthetic`].

use minidump::format::MemoryProtection;
use minidump::{MinidumpMemoryInfoList, MmapMinidump, UnifiedMemory};
use remu64::{
    AccessKind, EmulatorError, Permission, Result,
    memory::{MaterializedRun, MemoryRegionMut, MemoryRegionRef, MemoryTrait, Stretch},
};
use std::cell::Cell;
use std::num::NonZeroUsize;
use std::sync::Arc;

thread_local! {
    /// This thread's last `find_region` hit on any [`MinidumpMemory`], as
    /// `(address of the view, region start, region end, region index)`.
    ///
    /// Per thread rather than in the view, because a hint in the view is one
    /// cache line every reader of a shared `VmMemory` writes: the `AtomicU64`
    /// that lived there made eight threads' reads four to ten times slower
    /// than one thread's (task R5, `benches/region_lookup.recorded`). Here a
    /// thread writes only its own slot.
    ///
    /// Only ever a *hint*, checked before it is believed: the owner must be
    /// this view, the address inside the recorded bounds, and the region at
    /// the index must itself contain the address. A view dropped and another
    /// built at the same address can inherit a stale slot, and the checks are
    /// what make that harmless — regions do not overlap, so a region of *this*
    /// view that contains `addr` is the answer, whichever lookup found it. The
    /// bounds ride in the slot so that a miss is decided without loading the
    /// hinted region from the view. `protect` edits a region in place and the
    /// hit returns the region as the view holds it now, so a re-protection is
    /// seen by the next lookup through the hint as through the search.
    static THREAD_HINT: Cell<(usize, u64, u64, usize)> =
        const { Cell::new((0, 0, 0, usize::MAX)) };
}

/// `MinidumpMemory` must stay `Send + Sync`: `rdex::process_trait::VmMemory`
/// is `Arc<dyn MemoryTrait + Send + Sync>`, and this is the type behind it
/// for a dump. A `RefCell` or `Cell` in a lookup cache — which is exactly what
/// the region hint once was — would silently make `create_memory` fail to
/// type-check for a dump. This refuses to compile the day that happens.
const fn assert_send_sync<T: Send + Sync>() {}
const _: () = assert_send_sync::<MinidumpMemory<'static>>();

/// Translate a Win32 memory-protection constant into a `remu64`
/// [`Permission`] set.
///
/// This is the whole of the protection story and it is deliberately a free
/// function over a plain `u32`: it is pure, so it can be tested exhaustively
/// without a minidump anywhere in sight.
///
/// The mapping follows the Win32 [memory protection constants]:
///
/// | Win32 | `Permission` |
/// |---|---|
/// | `PAGE_NOACCESS` | *(none)* |
/// | `PAGE_READONLY` | `READ` |
/// | `PAGE_READWRITE`, `PAGE_WRITECOPY` | `READ \| WRITE` |
/// | `PAGE_EXECUTE` | `READ \| EXEC` |
/// | `PAGE_EXECUTE_READ` | `READ \| EXEC` |
/// | `PAGE_EXECUTE_READWRITE`, `PAGE_EXECUTE_WRITECOPY` | `READ \| WRITE \| EXEC` |
///
/// Two details are easy to get wrong:
///
/// - `PAGE_NOCACHE` (0x200) and `PAGE_WRITECOMBINE` (0x400) are *cache*
///   modifiers, not access bits. They are masked off before the match; a
///   `PAGE_READONLY | PAGE_NOCACHE` region is still `READ`.
/// - `PAGE_EXECUTE` grants `READ` as well. x86-64 paging has no execute-only
///   bit without EPT/MBEC, so such a page really is readable on the hardware
///   the dump came from; `EXEC` alone would make the region unfetchable here,
///   which is a fact about this emulator rather than about the process.
/// - `PAGE_GUARD` (0x100) is a one-shot trap, not a permission. A guard page
///   faults on the first touch, so the honest emulation of it is no access at
///   all — it clears everything, whatever the access bits say. remu64 has no
///   way to model "faults once then behaves", so a guard page stays
///   inaccessible rather than pretending the first access already happened.
///
/// An unrecognised value maps to no access. That is the conservative
/// direction: an emulated access to such a page fails loudly instead of
/// succeeding against a protection nobody understood. It is *not* silent,
/// though — see [`protection_is_recognised`] and
/// [`guessed_protection_regions`](MinidumpMemory::guessed_protection_regions).
///
/// [memory protection constants]: https://learn.microsoft.com/en-us/windows/win32/Memory/memory-protection-constants
pub fn protection_to_permission(protection: u32) -> Permission {
    translate_protection(protection).unwrap_or(Permission::NONE)
}

/// Whether `protection` is a value [`protection_to_permission`] actually
/// understood, as opposed to one it denied because it had no idea.
///
/// The distinction matters because both answer `Permission::NONE`:
/// `PAGE_NOACCESS` is a deliberate "nobody may touch this" the dump recorded,
/// while `0` — which a dump writer that never filled the field in emits — is a
/// blank the reader turned into a denial. The first is the process's real
/// protection; the second is this code's guess, and a caller deserves to know
/// which it got. `MinidumpMemory` records the second in
/// [`guessed_protection_regions`](MinidumpMemory::guessed_protection_regions).
pub fn protection_is_recognised(protection: u32) -> bool {
    translate_protection(protection).is_some()
}

/// Whether the info list describes all of `[first.base, end)` — from the
/// entry `first` at a region's base to the region's exclusive `end` — one
/// way: every byte in an entry, every entry carrying `first`'s protection
/// value. `false` marks the region [`ProtectionSource::Mixed`].
///
/// Walks entry to entry from the end of `first`; each step starts at the end
/// of the entry before it, so it moves forward by at least one byte or stops,
/// and it visits no more entries than the list holds. An entry whose end
/// would pass `u64::MAX` covers the rest of the address space (its end
/// saturates); one that does not advance (a zero size) ends the walk as a
/// description this code cannot follow, which is `false`.
fn described_one_way(
    list: &MinidumpMemoryInfoList<'_>,
    first: &minidump::MinidumpMemoryInfo<'_>,
    end: u64,
) -> bool {
    let entry_end = |entry: &minidump::MinidumpMemoryInfo<'_>| {
        entry.raw.base_address.saturating_add(entry.raw.region_size)
    };
    let mut at = entry_end(first);
    while at < end {
        let Some(next) = list.memory_info_at_address(at) else {
            return false; // a byte no entry covers
        };
        let next_end = entry_end(next);
        if next.raw.protection != first.raw.protection || next_end <= at {
            return false;
        }
        at = next_end;
    }
    true
}

/// The single translation both public functions read: `None` for a protection
/// value this code does not understand.
fn translate_protection(protection: u32) -> Option<Permission> {
    // A guard page traps on first access regardless of its access bits.
    if protection & MemoryProtection::PAGE_GUARD.bits() != 0 {
        return Some(Permission::NONE);
    }

    // Drop the cache modifiers; only the low byte carries access rights.
    let access = protection & MemoryProtection::ACCESS_MASK.bits();

    if access == MemoryProtection::PAGE_NOACCESS.bits() {
        Some(Permission::NONE)
    } else if access == MemoryProtection::PAGE_READONLY.bits() {
        Some(Permission::READ)
    } else if access == MemoryProtection::PAGE_READWRITE.bits()
        || access == MemoryProtection::PAGE_WRITECOPY.bits()
    {
        Some(Permission::READ | Permission::WRITE)
    } else if access == MemoryProtection::PAGE_EXECUTE.bits() {
        // READ as well as EXEC, and not as a convenience. x86-64 paging has no
        // execute-only bit without EPT/MBEC, so a Windows PAGE_EXECUTE page is
        // readable on the hardware the dump was taken from — the name records
        // the caller's intent, not a permission the CPU enforces.
        //
        // Translating it to EXEC alone made such a region unfetchable here:
        // `check_executable` passes, because EXEC is exactly what it asks, and
        // then the fetch needs READ and is denied. `ExecutionHooks` implements
        // no `on_prot_fault`, so nothing in tree could repair it either. That
        // described this translation's limitation, not the dumped memory.
        Some(Permission::READ | Permission::EXEC)
    } else if access == MemoryProtection::PAGE_EXECUTE_READ.bits() {
        Some(Permission::READ | Permission::EXEC)
    } else if access == MemoryProtection::PAGE_EXECUTE_READWRITE.bits()
        || access == MemoryProtection::PAGE_EXECUTE_WRITECOPY.bits()
    {
        Some(Permission::READ | Permission::WRITE | Permission::EXEC)
    } else {
        None
    }
}

/// Where a captured region's permission came from — the per-region form of
/// [`MinidumpMemory::protections_are_synthetic`] and
/// [`MinidumpMemory::guessed_protection_regions`], carried by each
/// [`CapturedRegion`].
///
/// Only [`Recorded`](Self::Recorded) is the dump's own word; every other
/// variant is a permission this code chose, and says why it had to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum ProtectionSource {
    /// The `MemoryInfoListStream` entry at the region's base carries a Win32
    /// protection constant, and the permission is its translation by
    /// [`protection_to_permission`].
    Recorded,
    /// The entry at the region's base carries a value that is not a Win32
    /// constant (`0`, from a writer that left the field blank, most often),
    /// so the region is denied all access by this code's choice. Listed in
    /// [`guessed_protection_regions`](MinidumpMemory::guessed_protection_regions).
    Unrecognised,
    /// The dump has a `MemoryInfoListStream`, but no entry of it holds the
    /// region's base, so the region keeps a guessed `READ | WRITE | EXEC`.
    /// Listed in
    /// [`guessed_protection_regions`](MinidumpMemory::guessed_protection_regions).
    Undescribed,
    /// The dump has no `MemoryInfoListStream` at all: every region keeps a
    /// guessed `READ | WRITE | EXEC`, and
    /// [`protections_are_synthetic`](MinidumpMemory::protections_are_synthetic)
    /// is `true`.
    NoInfoStream,
    /// The entry at the region's base carries a Win32 constant and the
    /// permission is its translation — but the info list describes the rest
    /// of the region's span another way: a later byte lies in an entry with a
    /// different protection value, or in no entry at all. The permission is
    /// the dump's word for the **head** of the region only; extending it over
    /// the whole region is this code's choice, since a region carries one
    /// permission. Listed in
    /// [`guessed_protection_regions`](MinidumpMemory::guessed_protection_regions).
    ///
    /// Measured 0 such regions on real `MiniDumpWriteDump` output (task R4:
    /// the writer cuts its descriptors where the protection changes), so this
    /// is a malformed or foreign writer's case.
    Mixed,
}

impl ProtectionSource {
    /// Whether the permission is this code's choice rather than the dump's —
    /// every variant but [`Recorded`](Self::Recorded).
    ///
    /// [`Mixed`](Self::Mixed) counts as a guess. The question is asked of the
    /// region, and a region has one permission: for a mixed one, that
    /// permission is the dump's word about some of its bytes and this code's
    /// extrapolation about the others, so "the dump said this region is X"
    /// would be false. A caller that wants the head's recorded value can
    /// still read it — it *is* the permission — but only after being told.
    pub fn is_guess(self) -> bool {
        self != ProtectionSource::Recorded
    }
}

/// One captured range of a dump, as the region of guest memory rdex builds
/// for it: its address, its bytes (borrowed from the mapped dump, nothing
/// copied), its permission, and where that permission came from.
///
/// Served by
/// [`MinidumpLoader::captured_regions`](crate::MinidumpLoader::captured_regions),
/// which states the contract these obey. The bytes are the **dump's**: a view
/// wrapped in a [`CowMemory`](remu64::CowMemory) keeps a guest's writes in
/// its overlay, and they are not here.
#[derive(Clone, Copy, Debug)]
pub struct CapturedRegion<'a> {
    address: u64,
    data: &'a [u8],
    permissions: Permission,
    protection_source: ProtectionSource,
}

impl<'a> CapturedRegion<'a> {
    /// The first address.
    pub fn start(&self) -> u64 {
        self.address
    }

    /// One past the last address: the region is `[start, end)`. Never wraps —
    /// a dump holding a descriptor whose exclusive end would be 2^64 or more
    /// is refused at load (see [`MinidumpMemory::unaddressable_regions`]).
    pub fn end(&self) -> u64 {
        self.address + self.data.len() as u64
    }

    /// How many bytes; never zero — an empty descriptor is no region.
    pub fn size(&self) -> usize {
        self.data.len()
    }

    /// The region's bytes as the dump holds them.
    pub fn bytes(&self) -> &'a [u8] {
        self.data
    }

    /// The permission the region is mapped with in the memory
    /// `create_memory` builds, until a caller re-protects it there.
    ///
    /// One permission for the whole region, taken from the memory-info entry
    /// at the region's **base**. When the info list describes the rest of the
    /// region another way — a later byte in an entry with a different
    /// protection value, or in no entry — that one permission is right for
    /// the head only, and [`protection_source`](Self::protection_source) says
    /// so: [`ProtectionSource::Mixed`], a guess. Read the two together.
    pub fn permissions(&self) -> Permission {
        self.permissions
    }

    /// Whether [`permissions`](Self::permissions) is the dump's word or a
    /// guess, and which guess.
    pub fn protection_source(&self) -> ProtectionSource {
        self.protection_source
    }

    /// Whether `address` is in `[start, end)`.
    pub fn contains(&self, address: u64) -> bool {
        self.address <= address && address - self.address < self.data.len() as u64
    }

    /// `len` bytes at `address` when all of `[address, address + len)` lies
    /// in this region, else `None` — including for `len == 0` at an address
    /// the region does not contain. The shape of VectRE's `bytes_at`, so a
    /// read that fits one captured range is answered from that range alone.
    pub fn bytes_at(&self, address: u64, len: usize) -> Option<&'a [u8]> {
        if !self.contains(address) {
            return None;
        }
        let offset = usize::try_from(address - self.address).ok()?;
        self.data.get(offset..offset.checked_add(len)?)
    }
}

/// Read-only guest memory backed directly by the mmap'd dump file.
///
/// Every region here is a `&'a [u8]` *into the mapping* — nothing is copied,
/// which is what makes opening a multi-gigabyte dump cheap. That is also why
/// it is read-only and why it is normally wrapped in a
/// [`CowMemory`](remu64::CowMemory): a guest's writes land in the overlay, and
/// the dump's own bytes stay as the file recorded them.
// MinidumpMemoryRegion holds a slice directly from the mmap'd minidump
pub struct MinidumpMemory<'a> {
    /// Every captured range, ascending by address, non-overlapping, none
    /// empty — the order [`new`](Self::new) builds them in. `starts[i]` is
    /// `regions[i].address`, kept beside it so the binary search in
    /// `find_region` walks a dense array of eight-byte keys rather than
    /// thirty-two-byte regions.
    ///
    /// A sorted vector and a binary search, with the last-hit hint kept per
    /// thread in [`THREAD_HINT`] rather than here (task R5, VectRE's request
    /// R5, measured 2026-09-23 in `benches/region_lookup.rs`, figures in
    /// `benches/region_lookup.recorded`). This used to be a `BTreeMap` behind a
    /// one-slot `AtomicU64` hint in the view, the one `OwnedMemory` and
    /// `CowMemory` carry. The measurement found, for a dump: on random reads
    /// that hint misses almost always and then costs a tree `get` and a store
    /// on top of the search; the store is to one cache line every reader of a
    /// shared `VmMemory` writes, so eight threads' reads ran four to ten times
    /// slower than one thread's; and the vector's search beats the tree's.
    /// Taking the hint out altogether cost the hint's best case — reads
    /// walking forward through one region, a disassembler's shape — about a
    /// fifth; kept per thread, that case came out twice as fast as before
    /// instead. A dump view is read-only after `new`, so nothing here needs a
    /// tree's cheap insertion.
    ///
    /// The search is only right if regions never overlap: with two regions
    /// holding one address, "the region starting nearest below it" need not be
    /// the one that holds it. `OwnedMemory` gets that from `map` refusing an
    /// overlap; a dump's memory list promises nothing, so [`new`](Self::new)
    /// establishes it by construction — a range that starts inside a kept
    /// range is left out and recorded in
    /// [`overlapping_regions`](Self::overlapping_regions) — and
    /// `MinidumpLoader::from_handle` enforces it loudly, refusing a dump whose
    /// captured ranges overlap before any view of it is built.
    ///
    /// Nothing in a lookup writes to `self` — only to the calling thread's own
    /// hint slot — so any number of threads read one view without writing a
    /// shared cache line.
    regions: Vec<MemoryRegionRef<'a>>,
    starts: Vec<u64>,
    /// True when the dump carried no `MemoryInfoListStream` at all, so every
    /// region's protection is a guess. See
    /// [`protections_are_synthetic`](Self::protections_are_synthetic).
    protections_synthetic: bool,
    /// Regions whose permission this code chose rather than read out of the
    /// dump, as `(base_address, size)` — either not described by the
    /// memory-info stream at all, or described with a protection value that is
    /// not a Win32 constant. See
    /// [`guessed_protection_regions`](Self::guessed_protection_regions).
    guessed_regions: Vec<(u64, usize)>,
    /// Captured ranges `new` left out because they started inside a range it
    /// had already kept, as `(base_address, size)` in address order (the
    /// order `new` walks after sorting). See
    /// [`overlapping_regions`](Self::overlapping_regions).
    overlapping_regions: Vec<(u64, usize)>,
    /// Captured ranges `new` left out because their end would pass
    /// `u64::MAX`, as `(base_address, size)` in address order. See
    /// [`unaddressable_regions`](Self::unaddressable_regions).
    unaddressable_regions: Vec<(u64, usize)>,
    /// Where each region's permission came from, `sources[i]` for
    /// `regions[i]`, as [`new`](Self::new) decided it. The one fact
    /// `guessed_regions` and `protections_synthetic` are read out of, and
    /// what [`MinidumpLoader::captured_regions`](crate::MinidumpLoader::captured_regions)
    /// serves; `protect` does not touch it, which is why no view-level
    /// accessor pairs it with a region's *current* permission.
    sources: Vec<ProtectionSource>,
    /// The mapping every slice in `regions` points into, when this view owns it
    /// rather than borrowing it — see [`from_arc`](Self::from_arc). `None` for
    /// a view built by [`new`](Self::new) from a borrow the caller keeps alive.
    ///
    /// Declared last so it is dropped last: fields are dropped in declaration
    /// order, and the mapping must outlive the slices that point into it.
    _dump: Option<Arc<MmapMinidump>>,
}

impl<'a> MinidumpMemory<'a> {
    /// Build the memory view of `dump`, giving each region the protection the
    /// dump recorded for it.
    ///
    /// A dump written with `MiniDumpWithFullMemoryInfo` carries a
    /// `MemoryInfoListStream` holding the real Win32 protection of every range,
    /// and that is what is used here. Dumps written without it have no
    /// protection information at all; those regions keep the historical
    /// `READ | WRITE | EXEC`, and
    /// [`protections_are_synthetic`](Self::protections_are_synthetic) says so
    /// rather than leaving a caller to assume the dump meant RWX.
    /// Infallible: every stream this reads is optional, and a dump missing all
    /// of them yields an empty view rather than an error. It used to return
    /// `Result` — with a single `Ok` and no `?` in the body — and that unused
    /// error channel was a live hazard rather than harmless future-proofing.
    /// [`ProcessTrait::captured_ranges`](crate::ProcessTrait::captured_ranges)
    /// returns a bare `Vec`, so a loader forwarding to this had to turn any
    /// error into an empty range list, and empty is precisely what
    /// [`ZeroPageFiller`](crate::ZeroPageFiller) reads as "nothing is captured,
    /// invent freely" — the configuration the required argument on
    /// `enable_zero_fill` exists to prevent. An error here would have quietly
    /// become zero pages written over real dump bytes.
    ///
    /// So: if this ever needs a failing path, adding one is deliberately a
    /// breaking change. Whoever adds it has to look at every caller and decide
    /// what the failure means there, which is the point.
    pub fn new(dump: &'a MmapMinidump) -> Self {
        let mut regions = Vec::new();
        let mut sources = Vec::new();
        let mut overlapping_regions = Vec::new();
        let mut unaddressable_regions = Vec::new();

        let info_list = dump.get_stream::<MinidumpMemoryInfoList>().ok();
        let protections_synthetic = info_list.is_none();

        if let Some(memory_list) = dump.get_memory() {
            // The list in the dump's own order, empty ranges dropped, then
            // sorted by address — stably, so two ranges with one base keep
            // the writer's order and the first of them is the one kept below.
            // `iter()` is the raw descriptor order with overlaps intact (the
            // crate resolves overlaps only in `by_addr()`); the sort is what
            // lets one pass decide overlap against the previous kept range.
            let mut captured: Vec<(u64, &[u8])> = memory_list
                .iter()
                .map(|memory| match memory {
                    UnifiedMemory::Memory(mem) => (mem.base_address, mem.bytes),
                    UnifiedMemory::Memory64(mem) => (mem.base_address, mem.bytes),
                })
                .filter(|(_, bytes)| !bytes.is_empty())
                .collect();
            captured.sort_by_key(|&(base_address, _)| base_address);

            // The exclusive end of the last range kept, so far.
            let mut kept_end: u64 = 0;
            for (base_address, bytes) in captured {
                let size = bytes.len();

                // A region is `[start, end)` with `end` a `u64`, so a range
                // whose exclusive end would be 2^64 or more has no end to
                // give (so a byte at `u64::MAX` can never be captured): kept,
                // it made `memory_ranges` and every `find_region` near it
                // overflow (task R4 found it; a panic
                // in a debug build, a range ending at a wrapped address in a
                // release one). Left out and recorded, like an overlap, and
                // refused by the loader the same way.
                let Some(end) = base_address.checked_add(size as u64) else {
                    unaddressable_regions.push((base_address, size));
                    continue;
                };

                // The region set must be overlap-free for `find_region` to
                // name the region that holds an address (see `regions`). A
                // range that starts inside the one kept before it is *left
                // out whole* rather than truncated: truncation would keep a
                // tail the writer described together with a head it did
                // not, a region the dump never held, and which bytes were
                // "right" for the overlap is not knowable here. Left out is
                // recorded, so nothing is silent — and a dump that reaches
                // here through `MinidumpLoader` never has such a range,
                // because the loader refuses it first.
                if base_address < kept_end {
                    overlapping_regions.push((base_address, size));
                    continue;
                }
                kept_end = end;

                let (permissions, source) = match info_list.as_ref().and_then(|list| {
                    list.memory_info_at_address(base_address)
                        .map(|info| (list, info))
                }) {
                    // A described range whose protection value means nothing
                    // to us — `0` from a writer that left the field blank,
                    // most often — is denied outright, which is the safe
                    // direction but not one the dump asked for. That is a
                    // guess like any other and goes on the record; otherwise
                    // the caller sees bytes that were readable under the old
                    // blanket-RWX behaviour turn into a hard
                    // `PermissionDenied` with nothing to explain it.
                    Some((list, info)) => (
                        protection_to_permission(info.raw.protection),
                        if !protection_is_recognised(info.raw.protection) {
                            ProtectionSource::Unrecognised
                        } else if described_one_way(list, info, end) {
                            ProtectionSource::Recorded
                        } else {
                            ProtectionSource::Mixed
                        },
                    ),
                    // Either there is no memory-info stream, or there is one
                    // and it does not cover this range. Both are guesses; the
                    // second is recorded per-region so a caller can see
                    // exactly which ranges were invented.
                    None => (
                        Permission::READ | Permission::WRITE | Permission::EXEC,
                        if protections_synthetic {
                            ProtectionSource::NoInfoStream
                        } else {
                            ProtectionSource::Undescribed
                        },
                    ),
                };

                let region = MemoryRegionRef {
                    address: base_address,
                    data: bytes,
                    permissions,
                };

                // Ascending, because `captured` was sorted and every range
                // kept starts at or after the end of the one before it.
                regions.push(region);
                sources.push(source);
            }
        }

        // The per-range record of guesses is the sources read one way, so
        // the two cannot disagree.
        let guessed_regions = regions
            .iter()
            .zip(&sources)
            .filter(|(_, source)| {
                matches!(
                    source,
                    ProtectionSource::Unrecognised
                        | ProtectionSource::Undescribed
                        | ProtectionSource::Mixed
                )
            })
            .map(|(region, _)| (region.address, region.data.len()))
            .collect();

        MinidumpMemory {
            starts: regions.iter().map(|region| region.address).collect(),
            regions,
            protections_synthetic,
            guessed_regions,
            overlapping_regions,
            unaddressable_regions,
            sources,
            _dump: None,
        }
    }

    /// Build the memory view of a dump this view will keep alive itself.
    ///
    /// Identical to [`new`](Self::new) in what it reads; the difference is
    /// ownership. `new` borrows, so the caller must hold the `MmapMinidump`
    /// for at least as long as the view — and that is impossible to arrange
    /// for the value [`MinidumpLoader::create_memory`](crate::MinidumpLoader)
    /// has to return, an `Arc<dyn MemoryTrait + 'static>` that may outlive the
    /// loader it came from. That impossibility is why `MinidumpLoader::load`
    /// used to `Box::leak` the whole mapping. Here the view holds a clone of
    /// the `Arc` instead, so the mapping is unmapped when the last view and
    /// loader referring to it are dropped, and the dump file becomes deletable
    /// again (on Windows a live mapping keeps the file open).
    ///
    /// `Arc` rather than `Rc` only so that `MinidumpMemory` and
    /// `MinidumpLoader` keep whatever `Send`/`Sync` the dump itself has; the
    /// clone happens twice per load and the atomics do not matter.
    ///
    /// # Why this is `pub(crate)`
    ///
    /// It produces the only `MinidumpMemory<'static>` in the crate, and
    /// `'static` here is a claim the type system cannot check: it is true only
    /// because the value keeps its own share of the mapping. Handing that
    /// value to outside code means handing out a type whose lifetime parameter
    /// lies about where its bytes come from, and every borrow-shortening rule
    /// below then has to hold against arbitrary callers rather than one.
    ///
    /// Its single caller, `MinidumpLoader::create_memory`, immediately erases
    /// it to `Arc<dyn MemoryTrait>`, through which the only way to reach a
    /// region is `MemoryTrait::find_region` — whose `MemoryRegionRef<'_>` is
    /// tied to the borrow of the trait object. So no caller outside this crate
    /// can name, construct, or borrow from a `MinidumpMemory<'static>` at all.
    pub(crate) fn from_arc(dump: Arc<MmapMinidump>) -> MinidumpMemory<'static> {
        // SAFETY: the borrow is extended to `'static` and then confined to a
        // value that owns a clone of the `Arc` it came from. The extension is
        // sound only while the confinement holds, so both halves are load-
        // bearing and both are checked here.
        //
        // The extension:
        //
        // - The `MmapMinidump` lives in the `Arc`'s allocation, at an address
        //   that does not change for the life of that allocation. A reference
        //   taken through `Arc::as_ptr` therefore stays valid as long as any
        //   clone of the `Arc` is alive.
        // - The clone stored in `_dump` below is alive for exactly as long as
        //   the returned `MinidumpMemory`, so every slice `new` takes out of
        //   the mapping outlives its use and dies before the mapping does.
        //   `_dump` is the last-declared field, so it is also dropped last.
        // - The reference is shared, and nothing can obtain a `&mut` to contend
        //   with it: `Arc::get_mut`/`make_mut` need the sole `Arc`, and the
        //   clone this function stores is a private field of a type with no
        //   `Clone`, no `Copy` and no accessor for it.
        //
        // The confinement — no `&'static [u8]` may escape the returned value,
        // because the mapping dies with it. `'a` is `'static` for a view built
        // here, so any public signature mentioning `'a` in its return type
        // hands out a borrow that outlives the mapping. Every one of them is
        // therefore either owned or re-tied to `&self`:
        //
        // - `regions()` yields `&MemoryRegionRef<'_>`, not `&MemoryRegionRef<'a>`
        //   — this is the whole reason for that signature. `MemoryRegionRef` is
        //   covariant in its lifetime, so the shortening is a free coercion.
        //   Written with `'a` it let a caller copy `MemoryRegionRef::data` (a
        //   public `Copy` field of type `&'a [u8]`) straight out as a
        //   `&'static [u8]` and read it after the view dropped.
        // - `find_region` / `find_region_mut` (the `MemoryTrait` impls) return
        //   `MemoryRegionRef<'_>` / `MemoryRegionMut<'_>`, tied to `&self` by
        //   the trait's own signature.
        // - `memory_ranges()` returns an owned `Vec<(u64, u64)>` of addresses,
        //   which borrow nothing.
        // - `guessed_protection_regions()`, `overlapping_regions()` and
        //   `unaddressable_regions()` return
        //   `&[(u64, usize)]` tied to `&self`, and their elements are integers
        //   regardless.
        // - `region_count()`, `protections_are_synthetic()` return scalars.
        // - `captured_regions_of` returns `CapturedRegion<'a>`, but it is
        //   `pub(crate)`, takes a `&'a MmapMinidump` rather than a view, and
        //   builds its own view with `new` — never with this function — so
        //   its `'a` is always a real borrow of a mapping the caller holds.
        // - `starts` is private and holds integers; `_dump` has no accessor.
        //
        // Anything added to this type that returns `'a` in its output must
        // either shorten to `&self` or be `pub(crate)`.

        // The crate is `#![deny(unsafe_code)]`; this is the one exception, and
        // the argument for it is everything above. The attribute is here rather
        // than at the crate root so that the next `unsafe` block in `rdex` is a
        // compile error until someone writes its own line like this one — and
        // writes it where a reviewer reads the reasoning next to it.
        //
        // `expect` rather than `allow`, and that is the whole ratchet: the day
        // this keepalive stops needing `unsafe` — a `MinidumpMemory` that owns
        // its dump would do it — the attribute goes red, instead of staying
        // here implying `rdex` still holds an `unsafe` block it no longer has.
        // `lib.rs` names this spelling as the one to grep for.
        #[expect(unsafe_code)]
        let dump_ref: &'static MmapMinidump = unsafe { &*Arc::as_ptr(&dump) };
        let mut memory = MinidumpMemory::new(dump_ref);
        memory._dump = Some(dump);
        memory
    }

    /// A view over regions a test built by hand — ascending, non-overlapping,
    /// non-empty, the three things [`new`](Self::new) establishes from a dump.
    #[cfg(test)]
    pub(crate) fn from_sorted_regions(regions: Vec<MemoryRegionRef<'a>>) -> Self {
        assert!(
            regions
                .windows(2)
                .all(|pair| pair[0].end() <= pair[1].start())
                && regions.iter().all(|region| !region.data.is_empty()),
            "a test's regions must be what `new` would build"
        );
        MinidumpMemory {
            starts: regions.iter().map(|region| region.address).collect(),
            sources: vec![ProtectionSource::NoInfoStream; regions.len()],
            regions,
            protections_synthetic: true,
            guessed_regions: Vec::new(),
            overlapping_regions: Vec::new(),
            unaddressable_regions: Vec::new(),
            _dump: None,
        }
    }

    /// The captured regions of `dump`, each with its bytes borrowed for `'a`
    /// and the permission and source [`new`](Self::new) gave it — built by
    /// `new` itself, so they are the regions of every view of `dump` by
    /// construction rather than by a second walk that could drift.
    ///
    /// `pub(crate)` and taking the dump rather than a view, for the
    /// confinement [`from_arc`](Self::from_arc) relies on: the result carries
    /// `'a` in its output, which is sound here because `'a` is the caller's
    /// own borrow of `dump`, never the `'static` a `from_arc` view claims.
    /// Its one caller is
    /// [`MinidumpLoader::captured_regions`](crate::MinidumpLoader::captured_regions).
    pub(crate) fn captured_regions_of(dump: &'a MmapMinidump) -> Vec<CapturedRegion<'a>> {
        let view = MinidumpMemory::new(dump);
        view.regions
            .into_iter()
            .zip(view.sources)
            .map(|(region, protection_source)| CapturedRegion {
                address: region.address,
                data: region.data,
                permissions: region.permissions,
                protection_source,
            })
            .collect()
    }

    /// Whether the region protections are invented rather than read from the
    /// dump.
    ///
    /// `true` means the dump had no `MemoryInfoListStream`, so every region was
    /// stamped `READ | WRITE | EXEC` because nothing better was available. An
    /// analysis that concludes "this page was writable" off such a dump has
    /// concluded nothing; this is how it finds out.
    ///
    /// `false` means the protections came from the dump — but note that a
    /// memory-info stream can still fail to describe an individual range, or
    /// describe it with a value nobody recognises. Those ranges are listed by
    /// [`guessed_protection_regions`](Self::guessed_protection_regions).
    pub fn protections_are_synthetic(&self) -> bool {
        self.protections_synthetic
    }

    /// Ranges, as `(base_address, size)`, whose permission this code chose
    /// rather than read out of the dump. Three things land here:
    ///
    /// - a range the memory-info stream did not describe at all, which keeps a
    ///   guessed `READ | WRITE | EXEC`;
    /// - a range it *did* describe with a protection value that is not a Win32
    ///   constant — `0` from a writer that never filled the field in — which is
    ///   conservatively denied all access. Left unlisted this is the nastier of
    ///   the first two: bytes that used to read fine become a hard `PermissionDenied`
    ///   with no signal anywhere that a guess was involved;
    /// - a range whose base entry carries a Win32 constant but whose span the
    ///   info list describes another way — a later byte under a different
    ///   protection, or under no entry ([`ProtectionSource::Mixed`]): the
    ///   permission is the head's, extended over the rest by this code.
    ///
    /// Always empty when [`protections_are_synthetic`](Self::protections_are_synthetic)
    /// is `true` — there, *every* region is a guess and the flag already says so.
    pub fn guessed_protection_regions(&self) -> &[(u64, usize)] {
        &self.guessed_regions
    }

    /// Captured ranges this view left out because they overlap one it kept,
    /// as `(base_address, size)`.
    ///
    /// A well-formed dump has none: the writer captures each range once, and
    /// [`MinidumpLoader`](crate::MinidumpLoader) refuses a dump whose memory
    /// list says otherwise before any view is built. The list exists for a
    /// caller that builds a view with [`new`](Self::new) directly — which
    /// [`new`](Self::new) keeps infallible — so that a malformed dump's
    /// missing bytes are visible rather than merely absent. Each entry is a
    /// range that *started* inside an already-kept range; the kept one is the
    /// one with the lower base, or the earlier in the dump's own order when
    /// two share a base (the sort is stable).
    pub fn overlapping_regions(&self) -> &[(u64, usize)] {
        &self.overlapping_regions
    }

    /// Captured ranges this view left out because their exclusive end would
    /// be 2^64 or more — so a byte at `u64::MAX` can never be captured — as
    /// `(base_address, size)`.
    ///
    /// A region is `[start, end)` with `end` a `u64`, and such a range has no
    /// `end` to give. No user-mode dump holds one — the top of the address
    /// space is kernel memory — so a range there is a malformed descriptor,
    /// and [`MinidumpLoader`](crate::MinidumpLoader) refuses the dump at load.
    /// As with [`overlapping_regions`](Self::overlapping_regions), the list is
    /// for a caller of [`new`](Self::new), which stays infallible: the
    /// missing bytes are visible rather than merely absent. Before task R4
    /// such a range was kept, and `memory_ranges` or a lookup near it
    /// overflowed.
    pub fn unaddressable_regions(&self) -> &[(u64, usize)] {
        &self.unaddressable_regions
    }

    /// The regions this view holds, borrowed for no longer than the view.
    ///
    /// The item is `&MemoryRegionRef<'_>` and **not** `&MemoryRegionRef<'a>`,
    /// deliberately. For a view built by `from_arc` `'a` is
    /// `'static`, and `MemoryRegionRef::data` is a public `Copy` field of type
    /// `&'a [u8]`, so the wider signature let a caller copy a `&'static [u8]`
    /// out of the iterator and read it after the view — and with it the mapping
    /// those bytes live in — had dropped. `MemoryRegionRef` is covariant in its
    /// lifetime, so shortening it costs nothing.
    pub fn regions(&self) -> impl Iterator<Item = &MemoryRegionRef<'_>> {
        self.regions.iter()
    }

    /// How many captured ranges this dump held — a scalar, so it escapes the
    /// lifetime problem [`regions`](Self::regions) has to be careful about.
    pub fn region_count(&self) -> usize {
        self.regions.len()
    }

    /// Every captured range as `(start, end)`, exclusive at the end.
    ///
    /// This is the list [`ZeroPageFiller`](crate::ZeroPageFiller) must be
    /// given: it is what the dump *has*, so it is what the filler refuses to
    /// synthesize over. A filler handed a shorter list would invent zeroes on
    /// top of real captured bytes, which is the failure that whole type exists
    /// to prevent.
    ///
    /// Owned rather than borrowed, deliberately — see the note on
    /// [`regions`](Self::regions) about handing out `'a`-tied data.
    pub fn memory_ranges(&self) -> Vec<(u64, u64)> {
        self.regions
            .iter()
            .map(|region| (region.start(), region.end()))
            .collect()
    }
}

impl<'a> MemoryTrait for MinidumpMemory<'a> {
    /// A captured range is held to its end; between ranges nothing is
    /// mapped, up to the next one (task FUZZ-F1 round 1). One binary search.
    fn stretch_at(&self, addr: u64) -> Stretch {
        let index = self.starts.partition_point(|&start| start <= addr);
        if let Some(region) = index.checked_sub(1).map(|i| &self.regions[i])
            && region.contains(addr)
        {
            return Stretch::Held { end: region.end() };
        }
        Stretch::Absent {
            end: self.starts.get(index).copied().unwrap_or(u64::MAX),
        }
    }

    /// This thread's last hit if it still holds `addr`, else one binary search
    /// over the region starts: O(log n), no allocation, and no write to
    /// anything another thread reads (see `regions` and `THREAD_HINT`).
    ///
    /// The slot is one per thread across **all** views, not one per view: a
    /// caller that alternates reads between two views on one thread (code
    /// fetch through one, stack through another) overwrites it every time and
    /// pays the random-pattern cost, a search per read. Correct either way. A
    /// second slot, or trying `index + 1` on a miss, would be the cheap
    /// improvement if that pattern shows up; not done here.
    fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        let me = self as *const Self as usize;
        let (owner, start, end, index) = THREAD_HINT.with(Cell::get);
        if owner == me
            && start <= addr
            && addr < end
            && let Some(region) = self.regions.get(index)
            && region.contains(addr)
        {
            return Some(region.clone());
        }

        // How many regions start at or below `addr`; the last of them is the
        // only one that can hold it, because regions do not overlap.
        let index = self
            .starts
            .partition_point(|&start| start <= addr)
            .checked_sub(1)?;
        let region = &self.regions[index];
        if !region.contains(addr) {
            return None;
        }
        THREAD_HINT.with(|hint| hint.set((me, region.start(), region.end(), index)));
        Some(region.clone())
    }

    fn find_region_mut(&mut self, _addr: u64) -> Option<MemoryRegionMut<'_>> {
        None
    }

    /// A fetch window inside one captured range that may be read and run:
    /// the bytes `read` would give, proved in the one lookup `find_region`
    /// makes (task B1b). Anything else declines, and the engine fetches
    /// normally, with its faults and hooks.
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
        let Some(bytes) = region.data[region.offset(addr)..].get(..buf.len()) else {
            return false;
        };
        buf.copy_from_slice(bytes);
        true
    }

    /// A permission query concerns a single address, so a miss is reported as
    /// a 1-byte [`AccessKind::Read`] — the same convention `OwnedMemory` uses.
    /// A caller that knows the access was really a fetch relabels it.
    fn permissions(&self, addr: u64) -> Result<Permission> {
        // Built on the miss only, as `remu64::OwnedMemory::permissions` says
        // why: the engine asks this twice per instruction (task PERFREG).
        let Some(region) = self.find_region(addr) else {
            return Err(EmulatorError::UnmappedMemory {
                address: addr,
                size: 1,
                kind: AccessKind::Read,
            });
        };
        Ok(region.permissions)
    }

    fn map(&mut self, _addr: u64, _size: usize, _perms: Permission) -> Result<()> {
        Err(EmulatorError::InvalidArgument(
            "Cannot map new memory regions in MinidumpMemory".into(),
        ))
    }

    fn unmap(&mut self, _addr: u64, _size: usize) -> Result<()> {
        Err(EmulatorError::InvalidArgument(
            "Cannot unmap memory regions in MinidumpMemory".into(),
        ))
    }

    fn materialize_run(&self, addr: u64, dst: &mut [u8]) -> Result<MaterializedRun> {
        if let Some(region) = self.find_region(addr) {
            let available = region.data.len() - region.offset(addr);
            let Some(len) = NonZeroUsize::new(available.min(dst.len())) else {
                return Ok(MaterializedRun::Unsupported);
            };
            // An immutable dump view has no alternate byte source; protection
            // edits require &mut. Its normal read enforces the selected rights.
            if !region.permissions.contains(Permission::READ) {
                return Err(EmulatorError::PermissionDenied {
                    address: addr,
                    size: dst.len(),
                    kind: AccessKind::Read,
                });
            }
            self.read(addr, &mut dst[..len.get()])?;
            Ok(MaterializedRun::Mapped {
                len,
                permissions: region.permissions,
            })
        } else if let Stretch::Absent { end } = self.stretch_at(addr) {
            let max = usize::try_from(end.saturating_sub(addr)).unwrap_or(usize::MAX);
            Ok(
                NonZeroUsize::new(dst.len().min(max)).map_or(MaterializedRun::Unsupported, |len| {
                    MaterializedRun::Unmapped { len }
                }),
            )
        } else {
            Ok(MaterializedRun::Unsupported)
        }
    }

    /// Re-protect `[addr, addr + size)`.
    ///
    /// Managing the map is not a guest access, so a miss is reported the way
    /// `remu64`'s own `protect_range` reports one: the whole requested range,
    /// as an [`AccessKind::Write`], that being the kind that describes
    /// modifying the mapping.
    ///
    /// Nothing caches a region's permissions: `THREAD_HINT` holds an index
    /// and bounds, and a hit returns the region as the view holds it now, so
    /// a re-protected one is seen by the very next lookup. (A by-value clone
    /// of the last region hit once lived here and had to be cleared by this
    /// method, or a re-protected page read back as a no-op.)
    fn protect(&mut self, addr: u64, size: usize, perms: Permission) -> Result<()> {
        // A range with no `u64` end is refused whole, by name — the answer
        // remu64's own backings give (`region_end` in `remu64/src/memory.rs`,
        // private there). `addr + size` overflowed here until R4's fix round.
        let end = addr.checked_add(size as u64).ok_or_else(|| {
            EmulatorError::InvalidArgument(format!(
                "protect() range {addr:#x}+{size:#x} has no end this module can represent: the sum is above u64::MAX, so the range reaches the top of the address space"
            ))
        })?;

        // The regions overlapping `[addr, end)` are a contiguous run of the
        // sorted list: the first whose end is past `addr`, up to the last
        // that starts before `end`. Regions are disjoint and ascending, so
        // their ends ascend too and both bounds are one binary search each.
        let first = self.regions.partition_point(|region| region.end() <= addr);
        let past = self.starts.partition_point(|&start| start < end);

        if first >= past {
            return Err(EmulatorError::UnmappedMemory {
                address: addr,
                size,
                kind: AccessKind::Write,
            });
        }

        for region in &mut self.regions[first..past] {
            region.permissions = perms;
        }

        Ok(())
    }
}

impl<'a> MemoryTrait for &MinidumpMemory<'a> {
    fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        <MinidumpMemory>::find_region(self, addr)
    }
    #[inline]
    fn try_read_execute_window(&self, addr: u64, buf: &mut [u8]) -> bool {
        <MinidumpMemory>::try_read_execute_window(self, addr, buf)
    }
    fn stretch_at(&self, addr: u64) -> Stretch {
        <MinidumpMemory>::stretch_at(self, addr)
    }
    fn materialize_run(&self, addr: u64, dst: &mut [u8]) -> Result<MaterializedRun> {
        <MinidumpMemory>::materialize_run(self, addr, dst)
    }
    fn find_region_mut(&mut self, _addr: u64) -> Option<MemoryRegionMut<'_>> {
        None
    }
    fn permissions(&self, addr: u64) -> Result<Permission> {
        <MinidumpMemory>::permissions(self, addr)
    }
    fn map(&mut self, _addr: u64, _size: usize, _perms: Permission) -> Result<()> {
        Err(EmulatorError::InvalidArgument(
            "Cannot map new memory regions in MinidumpMemory".into(),
        ))
    }
    fn unmap(&mut self, _addr: u64, _size: usize) -> Result<()> {
        Err(EmulatorError::InvalidArgument(
            "Cannot unmap memory regions in MinidumpMemory".into(),
        ))
    }
    fn protect(&mut self, _addr: u64, _size: usize, _perms: Permission) -> Result<()> {
        Err(EmulatorError::InvalidArgument(
            "Cannot protect memory regions in &MinidumpMemory".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE_NOACCESS: u32 = 0x01;
    const PAGE_READONLY: u32 = 0x02;
    const PAGE_READWRITE: u32 = 0x04;
    const PAGE_WRITECOPY: u32 = 0x08;
    const PAGE_EXECUTE: u32 = 0x10;
    const PAGE_EXECUTE_READ: u32 = 0x20;
    const PAGE_EXECUTE_READWRITE: u32 = 0x40;
    const PAGE_EXECUTE_WRITECOPY: u32 = 0x80;
    const PAGE_GUARD: u32 = 0x100;
    const PAGE_NOCACHE: u32 = 0x200;
    const PAGE_WRITECOMBINE: u32 = 0x400;

    // -----------------------------------------------------------------------
    // Region lookup (task R5). These pin what `find_region` and `read` answer
    // at every edge a lookup structure can get wrong — a region's first and
    // last byte, one past it, a read straddling into an adjacent region and
    // into a gap, below the first region and above the last — and hold the
    // lookup to a linear scan over every address near every boundary, in an
    // order that defeats any last-hit memory. They were written against the
    // `BTreeMap`-and-hint lookup and pass there; the lookup that replaced it
    // is held to the same answers.
    // -----------------------------------------------------------------------

    /// Three regions: two adjacent (`A` then `B`), a gap, then `C`, each byte
    /// its own address's low byte plus a per-region tag, so a read from the
    /// wrong region reads back wrong bytes.
    const A: u64 = 0x1_0000;
    const B: u64 = 0x1_1000; // A's end: A and B touch
    const C: u64 = 0x1_4000; // B ends at 0x1_2000; 0x1_2000..0x1_4000 is a gap
    const C_END: u64 = 0x1_6000;

    fn byte_at(address: u64) -> u8 {
        let tag = if address < B {
            0x10
        } else if address < C {
            0x20
        } else {
            0x30
        };
        (address as u8).wrapping_add(tag)
    }

    fn fixture_bytes() -> Vec<Vec<u8>> {
        [(A, B), (B, 0x1_2000), (C, C_END)]
            .iter()
            .map(|&(start, end)| (start..end).map(byte_at).collect())
            .collect()
    }

    fn fixture(bytes: &[Vec<u8>]) -> MinidumpMemory<'_> {
        MinidumpMemory::from_sorted_regions(
            [A, B, C]
                .iter()
                .zip(bytes)
                .map(|(&address, data)| MemoryRegionRef {
                    address,
                    data,
                    permissions: Permission::READ | Permission::EXEC,
                })
                .collect(),
        )
    }

    /// The fetch window (task B1b) gives what `read` gives, and fires
    /// exactly where one captured range that may be read and run holds the
    /// whole window: never across two ranges (even adjacent ones), into a
    /// gap, or over a range without both rights. Walked over every address
    /// near every edge and every length, through the view and a borrow of it.
    #[test]
    fn a_fetch_window_agrees_with_read_and_fires_inside_one_runnable_range() {
        let bytes = fixture_bytes();
        let mut memory = fixture(&bytes);
        // C may be read but not run. The reference for what may run is the
        // backing's own `permissions`, which the slow fetch consults.
        memory.protect(C, 0x1000, Permission::READ).unwrap();
        assert!(!memory.permissions(C).unwrap().contains(Permission::EXEC));
        let range_of = |at: u64| {
            [A, B, C, C_END]
                .into_iter()
                .rev()
                .find(|&start| start <= at)
        };
        let mut fired = 0;
        for edge in [A, B, 0x1_2000, C, C_END] {
            for at in edge - 20..edge + 20 {
                for len in 1..=16usize {
                    let last = at + len as u64 - 1;
                    let runnable = |a: u64| {
                        memory
                            .permissions(a)
                            .is_ok_and(|r| r.contains(Permission::READ | Permission::EXEC))
                    };
                    let expected = (at..=last).all(runnable) && range_of(at) == range_of(last);
                    for view in [&memory as &dyn MemoryTrait, &&memory as &dyn MemoryTrait] {
                        let mut window = vec![0xCC; len];
                        let got = view.try_read_execute_window(at, &mut window);
                        assert_eq!(got, expected, "{at:#x}+{len}");
                        if got {
                            let mut read = vec![0; len];
                            view.read(at, &mut read).unwrap();
                            assert_eq!(window, read, "{at:#x}+{len}");
                            fired += 1;
                        }
                    }
                }
            }
        }
        assert!(fired > 500, "{fired}");
    }

    #[test]
    fn borrowed_dump_materializes_one_permission_run() {
        let bytes = fixture_bytes();
        let memory = fixture(&bytes);
        let view: &dyn MemoryTrait = &&memory;
        let mut got = [0xcc; 4];
        assert!(matches!(view.materialize_run(B - 2, &mut got).unwrap(),
            MaterializedRun::Mapped { len, permissions }
                if len.get() == 2 && permissions.bits() == (Permission::READ | Permission::EXEC).bits()));
        assert_eq!(got, [byte_at(B - 2), byte_at(B - 1), 0xcc, 0xcc]);
        assert!(matches!(view.materialize_run(C - 1, &mut got).unwrap(),
            MaterializedRun::Unmapped { len } if len.get() == 1));
    }

    #[track_caller]
    fn assert_unmapped(result: Result<()>, address: u64, size: usize) {
        match result {
            Err(EmulatorError::UnmappedMemory {
                address: a,
                size: s,
                kind: AccessKind::Read,
            }) => assert_eq!(
                (a, s),
                (address, size),
                "the fault names the first missing byte and what was left"
            ),
            other => {
                panic!("expected an unmapped read at {address:#x} ({size} left), got {other:?}")
            }
        }
    }

    #[test]
    fn a_region_answers_for_its_first_and_last_byte_and_not_one_past_it() {
        let bytes = fixture_bytes();
        let memory = fixture(&bytes);
        for (start, end, next) in [(A, B, Some(B)), (B, 0x1_2000, None), (C, C_END, None)] {
            assert_eq!(memory.find_region(start).map(|r| r.address), Some(start));
            assert_eq!(memory.find_region(end - 1).map(|r| r.address), Some(start));
            assert_eq!(
                memory.find_region(end).map(|r| r.address),
                next,
                "one past {start:#x}'s end"
            );
        }
    }

    #[test]
    fn nothing_below_the_first_region_in_a_gap_or_above_the_last_is_found() {
        let bytes = fixture_bytes();
        let memory = fixture(&bytes);
        for address in [
            0,
            1,
            A - 1,
            0x1_2000,
            0x1_3fff,
            C_END,
            C_END + 1,
            u64::MAX - 1,
            u64::MAX,
        ] {
            assert!(
                memory.find_region(address).is_none(),
                "{address:#x} is not captured"
            );
            let mut buf = [0u8; 16];
            assert_unmapped(memory.read(address, &mut buf), address, 16);
        }
    }

    #[test]
    fn a_read_of_a_regions_last_byte_succeeds_and_one_more_byte_faults_past_it() {
        let bytes = fixture_bytes();
        let memory = fixture(&bytes);
        let last = 0x1_2000 - 1; // B's last byte; a gap follows
        let mut one = [0u8; 1];
        memory
            .read(last, &mut one)
            .expect("the last byte is captured");
        assert_eq!(one[0], byte_at(last));
        let mut two = [0u8; 2];
        assert_unmapped(memory.read(last, &mut two), 0x1_2000, 1);
        let mut end = [0u8; 1];
        memory
            .read(C_END - 1, &mut end)
            .expect("the last region's last byte");
        assert_eq!(end[0], byte_at(C_END - 1));
    }

    #[test]
    fn a_read_straddling_two_adjacent_regions_takes_each_part_from_its_own_region() {
        let bytes = fixture_bytes();
        let memory = fixture(&bytes);
        let mut buf = [0u8; 16];
        memory.read(B - 8, &mut buf).expect("A and B touch");
        let expected: Vec<u8> = (B - 8..B + 8).map(byte_at).collect();
        assert_eq!(buf.as_slice(), expected.as_slice());
    }

    #[test]
    fn a_read_straddling_into_a_gap_faults_at_the_regions_end_with_the_remainder() {
        let bytes = fixture_bytes();
        let memory = fixture(&bytes);
        let mut buf = [0u8; 16];
        assert_unmapped(memory.read(0x1_2000 - 8, &mut buf), 0x1_2000, 8);
        // And from a gap into a region: the first byte is already missing.
        assert_unmapped(memory.read(C - 8, &mut buf), C - 8, 16);
    }

    #[test]
    fn every_address_near_every_boundary_is_answered_as_a_linear_scan_answers_it() {
        // Many regions of varied size and gap, so the lookup's structure has
        // depth; every address within 2 bytes of every boundary, visited in
        // an order that jumps between far regions so no last-hit memory can
        // carry an answer from one lookup to the next.
        let mut layout = Vec::new();
        let mut address = 0x1000u64;
        for i in 0..300u64 {
            let size = 1 + (i * 37) % 0x300;
            layout.push((address, size as usize));
            address += size + [0, 1, 0x40, 0][i as usize % 4];
        }
        let bytes: Vec<Vec<u8>> = layout
            .iter()
            .map(|&(start, size)| (0..size).map(|k| (start as usize + k) as u8).collect())
            .collect();
        let memory = MinidumpMemory::from_sorted_regions(
            layout
                .iter()
                .zip(&bytes)
                .map(|(&(address, _), data)| MemoryRegionRef {
                    address,
                    data,
                    permissions: Permission::READ,
                })
                .collect(),
        );
        let scan = |address: u64| {
            layout
                .iter()
                .find(|&&(start, size)| start <= address && address < start + size as u64)
                .map(|&(start, _)| start)
        };
        let mut probes: Vec<u64> = layout
            .iter()
            .flat_map(|&(start, size)| {
                let end = start + size as u64;
                [
                    start.saturating_sub(2),
                    start.saturating_sub(1),
                    start,
                    start + 1,
                    end - 1,
                    end,
                    end + 1,
                ]
            })
            .collect();
        // Far-apart order: alternate from both ends.
        let mut order = Vec::with_capacity(probes.len());
        while !probes.is_empty() {
            order.push(probes.remove(0));
            if let Some(last) = probes.pop() {
                order.push(last);
            }
        }
        for address in order {
            assert_eq!(
                memory.find_region(address).map(|r| r.address),
                scan(address),
                "find_region({address:#x})"
            );
            let mut buf = [0u8; 1];
            assert_eq!(
                memory.read(address, &mut buf).is_ok(),
                scan(address).is_some(),
                "read({address:#x})"
            );
            if scan(address).is_some() {
                assert_eq!(
                    buf[0], address as u8,
                    "read({address:#x}) came from the wrong region"
                );
            }
        }
    }

    #[test]
    fn two_views_on_one_thread_each_answer_from_their_own_regions() {
        // The per-thread hint is shared by every view this thread reads. Two
        // views whose regions sit at the same indices and addresses but hold
        // different bytes, looked up alternately: each must answer from its
        // own regions, whatever the other left in the slot.
        let first = fixture_bytes();
        let second: Vec<Vec<u8>> = first
            .iter()
            .map(|region| region.iter().map(|b| !b).collect())
            .collect();
        let one = fixture(&first);
        let two = fixture(&second);
        let mut buf = [0u8; 1];
        for address in [A, A + 5, B + 9, C, C_END - 1, A + 5, C] {
            one.read(address, &mut buf).expect("captured in one");
            assert_eq!(buf[0], byte_at(address), "{address:#x} read through one");
            two.read(address, &mut buf).expect("captured in two");
            assert_eq!(buf[0], !byte_at(address), "{address:#x} read through two");
        }
        // And one view with a region where the other has a gap: the slot one
        // leaves for the gap's address must not make two find it.
        let lone = [0u8; 0x1000];
        let three = MinidumpMemory::from_sorted_regions(vec![MemoryRegionRef {
            address: 0x1_2000,
            data: &lone,
            permissions: Permission::READ,
        }]);
        three.read(0x1_2000, &mut buf).expect("three captures it");
        assert_unmapped(one.read(0x1_2000, &mut buf), 0x1_2000, 1);
    }

    #[test]
    fn a_view_built_where_a_dropped_one_lived_does_not_believe_its_hint() {
        // Assigning over a local puts the new view at the old one's address,
        // so the slot's owner check passes for a view that never set it. The
        // slot's bounds and index then name a region of the *old* view; only
        // the check that the region at that index holds the address stands
        // between the new view and a region it does not have.
        let old_bytes = fixture_bytes();
        let new_bytes = vec![0x5Au8; 0x1000];
        let mut view = fixture(&old_bytes);
        let mut buf = [0u8; 1];
        view.read(A + 3, &mut buf).expect("the old view captures A");
        view = MinidumpMemory::from_sorted_regions(vec![MemoryRegionRef {
            address: 0x9_0000,
            data: &new_bytes,
            permissions: Permission::READ,
        }]);
        assert!(
            view.find_region(A + 3).is_none(),
            "the new view has nothing at A"
        );
        assert_unmapped(view.read(A + 3, &mut buf), A + 3, 1);
        view.read(0x9_0000, &mut buf)
            .expect("the new view's own region");
        assert_eq!(buf[0], 0x5A);
    }

    #[test]
    fn protect_is_seen_by_the_next_lookup_whatever_was_looked_up_before() {
        let bytes = fixture_bytes();
        let mut memory = fixture(&bytes);
        let mut buf = [0u8; 4];
        memory.read(C, &mut buf).expect("readable before");
        memory.read(A, &mut buf).expect("readable before");
        memory
            .protect(C, 0x1000, Permission::NONE)
            .expect("C is captured");
        // C was looked up, then A; C's next lookup must see NONE either way.
        assert!(matches!(
            memory.read(C, &mut buf),
            Err(EmulatorError::PermissionDenied { address: C, .. })
        ));
        memory.read(A, &mut buf).expect("A is untouched");
        assert!(matches!(
            memory.read(C + 0x1000, &mut buf),
            Err(EmulatorError::PermissionDenied { .. })
        ));
        // A protect that reaches no region is the whole request, as a write.
        assert!(matches!(
            memory.protect(0x1_2000, 0x2000, Permission::READ),
            Err(EmulatorError::UnmappedMemory {
                address: 0x1_2000,
                size: 0x2000,
                kind: AccessKind::Write
            })
        ));
        // Exactly A's extent: B starts where it ends and is not touched, nor
        // is A when exactly B's extent is protected (the two half-open edges
        // a run-of-regions search can get wrong).
        memory
            .protect(A, 0x1000, Permission::NONE)
            .expect("A is captured");
        assert!(memory.read(A, &mut buf).is_err(), "A is re-protected");
        memory
            .read(B, &mut buf)
            .expect("B starts at A's end and is untouched");
        memory
            .protect(A, 0x1000, Permission::READ)
            .expect("A is captured");
        memory
            .protect(B, 0x1000, Permission::NONE)
            .expect("B is captured");
        memory
            .read(A, &mut buf)
            .expect("A ends where B starts and is untouched");
        assert!(memory.read(B, &mut buf).is_err(), "B is re-protected");
        memory
            .protect(B, 0x1000, Permission::READ)
            .expect("B is captured");
        // One spanning A and B re-protects both.
        memory
            .protect(B - 1, 2, Permission::NONE)
            .expect("A and B are captured");
        assert!(memory.read(A, &mut buf).is_err() && memory.read(B, &mut buf).is_err());
    }

    /// A `protect` whose range has no `u64` end — reaching exactly 2^64 or
    /// past it — is refused by name for the whole request, as remu64's own
    /// backings refuse it (`region_end` in `remu64/src/memory.rs`), rather
    /// than overflowing `addr + size` (a panic in a debug build before R4's
    /// fix round, a wrapped end in a release one).
    #[test]
    fn a_protect_whose_range_passes_the_top_of_the_address_space_is_refused() {
        let bytes = fixture_bytes();
        let mut memory = fixture(&bytes);
        for (addr, size) in [
            (u64::MAX - 0xfff, 0x1000usize),
            (u64::MAX - 0x10, 0x100),
            (A, usize::MAX),
        ] {
            match memory.protect(addr, size, Permission::NONE) {
                Err(EmulatorError::InvalidArgument(message)) => assert!(
                    message.contains(&format!("{addr:#x}+{size:#x}")),
                    "the refusal names the range: {message}"
                ),
                other => panic!("protect({addr:#x}, {size:#x}) answered {other:?}"),
            }
        }
        let mut buf = [0u8; 4];
        memory.read(A, &mut buf).expect("nothing was re-protected");
    }

    /// `Permission` is a `bitflags` type without `PartialEq`, so tests compare
    /// the raw bits rather than the flag sets.
    #[track_caller]
    fn assert_perm(protection: u32, expected: Permission) {
        let got = protection_to_permission(protection);
        assert_eq!(
            got.bits(),
            expected.bits(),
            "protection {protection:#x}: got {got:?}, expected {expected:?}"
        );
    }

    #[test]
    fn every_win32_protection_maps_to_the_right_permission() {
        assert_perm(PAGE_NOACCESS, Permission::NONE);
        assert_perm(PAGE_READONLY, Permission::READ);
        assert_perm(PAGE_READWRITE, Permission::READ | Permission::WRITE);
        assert_perm(PAGE_WRITECOPY, Permission::READ | Permission::WRITE);
        assert_perm(PAGE_EXECUTE, Permission::READ | Permission::EXEC);
        assert_perm(PAGE_EXECUTE_READ, Permission::READ | Permission::EXEC);
        assert_perm(
            PAGE_EXECUTE_READWRITE,
            Permission::READ | Permission::WRITE | Permission::EXEC,
        );
        assert_perm(
            PAGE_EXECUTE_WRITECOPY,
            Permission::READ | Permission::WRITE | Permission::EXEC,
        );
    }

    #[test]
    fn cache_modifiers_are_masked_off_and_do_not_change_access() {
        // NOCACHE and WRITECOMBINE say how the page is cached, not who may
        // touch it.
        assert_perm(PAGE_READONLY | PAGE_NOCACHE, Permission::READ);
        assert_perm(
            PAGE_EXECUTE_READ | PAGE_WRITECOMBINE,
            Permission::READ | Permission::EXEC,
        );
        assert_perm(
            PAGE_READWRITE | PAGE_NOCACHE | PAGE_WRITECOMBINE,
            Permission::READ | Permission::WRITE,
        );
    }

    #[test]
    fn a_guard_page_has_no_access_whatever_its_access_bits_say() {
        assert_perm(PAGE_READWRITE | PAGE_GUARD, Permission::NONE);
        assert_perm(PAGE_EXECUTE_READWRITE | PAGE_GUARD, Permission::NONE);
        // Guard wins even alongside a cache modifier.
        assert_perm(PAGE_READONLY | PAGE_GUARD | PAGE_NOCACHE, Permission::NONE);
    }

    #[test]
    fn an_unrecognised_protection_is_denied_rather_than_waved_through() {
        assert_perm(0, Permission::NONE);
        assert_perm(0x1000, Permission::NONE);
        // Two access bits at once is not a thing Win32 produces.
        assert_perm(PAGE_READONLY | PAGE_EXECUTE, Permission::NONE);
    }

    #[test]
    fn a_deliberate_denial_is_told_apart_from_one_we_invented() {
        // Recognised: the dump said what it meant.
        assert!(protection_is_recognised(PAGE_NOACCESS));
        assert!(protection_is_recognised(PAGE_READONLY));
        assert!(protection_is_recognised(PAGE_EXECUTE_WRITECOPY));
        assert!(protection_is_recognised(PAGE_READWRITE | PAGE_NOCACHE));
        // A guard page is a protection we understand, even though we model it
        // as no access at all.
        assert!(protection_is_recognised(PAGE_READWRITE | PAGE_GUARD));

        // Not recognised: `Permission::NONE` here is this code's guess.
        assert!(
            !protection_is_recognised(0),
            "a blank protection field is a guess, not a denial the dump asked for"
        );
        assert!(!protection_is_recognised(0x1000));
        assert!(!protection_is_recognised(PAGE_READONLY | PAGE_EXECUTE));
        // Cache bits alone carry no access rights.
        assert!(!protection_is_recognised(PAGE_NOCACHE));
    }
}
