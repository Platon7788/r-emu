//! The heaps of a captured process, read from the heap manager's own
//! metadata in a minidump (task K1, plan `2026-10-01-program-model-kit.md`).
//!
//! [`walk_dump_heaps`] lists every heap block of the process the dump
//! captured: its address, the size the program asked for, the allocator's
//! own size, its state ([`BlockState`]: busy, free, or internal to the
//! allocator) and the heap and segment it belongs to. It is what lets the
//! object census (K2, the class plan's P7) tell a live object from a stale
//! vptr in a freed block.
//!
//! This is **not** `winapi/heap.rs`, which is the heap rdex *emulates* for a
//! guest; this reads a heap someone else's process built.
//!
//! # Every answer is proven, or it is a refusal
//!
//! - A block is reported only under one of the proofs of [`BlockProof`],
//!   and each proof establishes only some of a block's fields: the ones it
//!   does not establish are `None` (the table is on [`HeapBlock`]).
//! - Everything else inside a heap's segments is a [`HeapGap`] that says why
//!   it is not a block: the segment's own header, uncommitted (the heap says
//!   so), not captured (the dump has no bytes), free pages, or unwalkable (a
//!   [`HeapRefusalReason`]). **A range the walker cannot prove is never
//!   reported as busy or free.**
//! - A heap is walked only with a layout table accepted for the `ntdll` the
//!   dump recorded (TimeDateStamp + SizeOfImage + pointer width), and only when
//!   the heap's own redundancy holds at that table's offsets. Any other
//!   identity is refused as [`HeapRefusalReason::UnknownLayout`], which names
//!   the stamp; the enclosing refusal records the image size; version text is diagnostic only. See `dump_heap/layout.rs`.
//!
//! # Which heaps
//!
//! On Windows 10.0.26200 `PEB.ProcessHeaps` holds only the process heap
//! (measured, task K1's pilot); the heap manager's list is
//! `ntdll!RtlpProcessHeaps`, which is not exported. rdex finds it without a
//! PDB: the one list head in `ntdll`'s writable data whose every descriptor
//! names a heap that validates, and which names `PEB.ProcessHeap`
//! ([`Discovery::HeapList`]). Both worlds of a WOW64 process are walked
//! (each [`Heap`] has its [`HeapWidth`]); when a world's list is not captured
//! (the 64-bit `ntdll` of a dump written by a 32-bit writer) its process heap
//! comes from its PEB ([`Discovery::ProcessHeap`]) and the rest from a scan
//! of captured region starts for a heap that validates
//! ([`Discovery::SignatureScan`], a weaker tier: found, not listed). The
//! TEB is the first of the dump's threads whose TEB validates, each world
//! on its own.
//!
//! # Which byte is in the dump
//!
//! **The dump's memory list is the truth** for whether a byte was captured.
//! A [`HeapGapKind::NotCaptured`] gap is always a range the memory list does
//! not carry, and the walk splits every gap it makes on the memory list's
//! boundaries, so a gap never says "not captured" of a captured byte (the
//! captured rest of a stretch the walk lost its place in is
//! `Unwalkable(NotCaptured)`). The converse does not hold: a byte the dump
//! does not carry can also sit inside a block (its body, the header having
//! been captured) or an uncommitted range.
//!
//! # Bounds
//!
//! Work is linear in the captured heap bytes: every list is walked with a
//! visited set and a ceiling, the number of heaps, segments and blocks is
//! capped, and nothing is reserved from a count the dump declares. The
//! ceilings are [`HeapWalkLimits`] (the constants of [`crate::limits`] by
//! default), a reached one is [`HeapRefusalReason::LimitReached`] naming it
//! ([`HeapLimit`]) and the count, and the walk is cancellable
//! ([`HeapWalkOptions::with_cancel`]).

mod crt;
mod discover;
pub(crate) mod layout;
mod lfh;
pub(crate) mod mem;
mod nt;
#[cfg(feature = "serde")]
mod refusal_wire;
mod segment;
#[cfg(test)]
mod segment_tests;
#[cfg(test)]
mod tests;

use std::fmt;

use crate::cancel::{CancelProbe, Cancelled, Checkpoint};
use crate::diagnostics;
use crate::limits;
use crate::minidump_loader::MinidumpLoader;
use crate::minidump_memory::MinidumpMemory;

pub use layout::LayoutFamily;

/// Which world of the process a heap belongs to. A WOW64 process has both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum HeapWidth {
    /// A 32-bit heap (x86, or the WOW64 world of a 64-bit system).
    Bits32,
    /// A 64-bit heap.
    Bits64,
}

impl HeapWidth {
    /// The pointer size in bytes.
    #[must_use]
    pub fn pointer_bytes(self) -> u64 {
        match self {
            HeapWidth::Bits32 => 4,
            HeapWidth::Bits64 => 8,
        }
    }
}

/// Which allocator a heap is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum HeapKind {
    /// The NT heap (`_HEAP`, signature `0xEEFFEEFF`).
    Nt,
    /// The segment heap (`_SEGMENT_HEAP`, signature `0xDDEEDDEE`).
    Segment,
    /// Not classified: the heap was refused before its kind was read (an
    /// unknown build, a head that does not validate, bytes not captured).
    Unknown,
}

/// An NT heap's front end (`_HEAP.FrontEndHeapType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum FrontEnd {
    /// No front end: every block is a back-end block.
    None,
    /// The low-fragmentation heap (type 2).
    Lfh,
    /// A value this reader does not know; the front end is not walked, and
    /// the heap carries [`HeapRefusalReason::UnknownFrontEnd`].
    Other(u8),
    /// Not applicable (a segment heap) or not read.
    NotApplicable,
}

/// How a heap was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum Discovery {
    /// On the heap manager's own list (`ntdll!RtlpProcessHeaps`).
    HeapList,
    /// `PEB.ProcessHeap`, the world's heap list not being captured.
    ProcessHeap,
    /// A captured region start whose bytes validate as a heap, on no list
    /// this dump captures: found, not proven live.
    SignatureScan,
}

/// The state of a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum BlockState {
    /// Allocated to the program.
    Busy,
    /// Free.
    Free,
    /// Allocated by the heap manager to itself.
    Internal(InternalKind),
}

/// What an allocator-internal block holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum InternalKind {
    /// A back-end block holding an LFH subsegment's user blocks (its
    /// `_HEAP_USERDATA_HEADER` and the subsegment it names point at each
    /// other); its own blocks are reported one by one with
    /// [`BlockOrigin::Lfh`] when the subsegment walks. A **container**: the
    /// blocks inside it are reported too.
    LfhSubsegment,
    /// A segment heap's VS subsegment; its chunks are reported one by one
    /// with [`BlockOrigin::Vs`]. A **container**, as above.
    VsSubsegment,
    /// A back-end block the heap manager allocated for its own metadata
    /// (its header's flag 0x08; the lookup lists), or a VS chunk it skips
    /// when walking.
    Allocator,
    /// A busy back-end block whose unused-byte count is below what any
    /// allocation leaves, directly before an uncommitted range or the end of
    /// its segment: the heap's own marker (measured there and only there).
    Marker,
}

impl InternalKind {
    /// Whether a block of this kind holds other reported blocks.
    #[must_use]
    pub fn is_container(self) -> bool {
        matches!(
            self,
            InternalKind::LfhSubsegment | InternalKind::VsSubsegment
        )
    }
}

/// Which part of the allocator a block comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum BlockOrigin {
    /// A back-end block of segment `segment` (an index into
    /// [`Heap::segments`]).
    Backend {
        /// The segment's index.
        segment: u32,
    },
    /// A block of the LFH subsegment at `subsegment` (an NT heap's
    /// `_HEAP_SUBSEGMENT`, a segment heap's `_HEAP_LFH_SUBSEGMENT`).
    Lfh {
        /// The subsegment's address.
        subsegment: u64,
    },
    /// A virtual (large) allocation of its own.
    VirtualAlloc,
    /// A segment heap's VS chunk in the subsegment at `subsegment`.
    Vs {
        /// The VS subsegment's address.
        subsegment: u64,
    },
    /// A segment heap's page range of segment `segment` (an index into
    /// [`Heap::segments`]).
    PageRange {
        /// The segment's index.
        segment: u32,
    },
    /// A segment heap's large block (its own virtual allocation).
    Large,
}

/// What proved a block, and so which of its fields are established (the
/// table on [`HeapBlock`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum BlockProof {
    /// An NT back-end block: its header decoded with the heap's key, its
    /// checksum held, and the blocks before it tiled the segment up to it.
    HeaderChecksum,
    /// An NT LFH block: its subsegment validated (back-pointers, signature,
    /// offsets decoded with the proven LFH key), its header's
    /// `SubSegmentCode` decodes to its own offset in the subsegment, its
    /// header carries the LFH mark, and its bit in the busy bitmap.
    LfhBitmap,
    /// On the heap's `VirtualAllocdBlocks` list, its header decoded.
    VirtualAllocList,
    /// A segment heap's VS chunk: its header decoded with the heap key and
    /// chained to the chunk before it.
    VsChunkHeader,
    /// A segment heap's page-range descriptor, in a tiling of its segment.
    PageRangeDescriptor,
    /// On a segment heap's large-block tree.
    LargeAllocTree,
    /// A segment heap's LFH slot: its subsegment's offsets decoded with the
    /// proven LFH key, and its bits in the subsegment's bitmap (the slot has
    /// no header of its own).
    SegmentLfhBitmap,
}

/// One heap block.
///
/// # Which fields each proof establishes
///
/// `address`, `block_size`, `state`, `origin` and `proof` are established
/// by every proof. The program's range, `user_address` and `user_size`, is
/// established where the proof reads it from the allocator's own record
/// **and** `HeapWalk` was measured to agree (`tests/heap_host_oracle.rs`);
/// elsewhere it is `None`, never a value worked out from the block's size:
///
/// | proof | busy | free | internal |
/// |---|---|---|---|
/// | [`HeaderChecksum`](BlockProof::HeaderChecksum) | both | both: the bytes past the free-list links, as `HeapWalk` reports them | neither |
/// | [`LfhBitmap`](BlockProof::LfhBitmap) | both | both | — |
/// | [`VirtualAllocList`](BlockProof::VirtualAllocList) | both | — | — |
/// | [`VsChunkHeader`](BlockProof::VsChunkHeader) | both | neither (`HeapWalk` lists no free block of a segment heap) | neither |
/// | [`PageRangeDescriptor`](BlockProof::PageRangeDescriptor) | both | — | neither |
/// | [`LargeAllocTree`](BlockProof::LargeAllocTree) | both | — | — |
/// | [`SegmentLfhBitmap`](BlockProof::SegmentLfhBitmap) | both | neither | — |
///
/// `block_size` is the allocator's own extent of the block in every row:
/// the header's size, the subsegment's stride (decoded with a key the
/// subsegments proved, and equal to the subsegment's own `BlockSize`), the
/// descriptor's units, the tree's pages, the virtual block's commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct HeapBlock {
    /// The block's first byte (its header, when it has one).
    pub address: u64,
    /// The first byte the program sees (what `HeapAlloc` returned), when
    /// the proof establishes it (see the table above).
    pub user_address: Option<u64>,
    /// Busy: the size the program asked for. Free: the usable bytes, as
    /// `HeapWalk` reports them. When the proof establishes it.
    pub user_size: Option<u64>,
    /// The allocator's own size of the block, header included.
    pub block_size: u64,
    /// Busy, free or internal.
    pub state: BlockState,
    /// Back end, LFH or virtual.
    pub origin: BlockOrigin,
    /// What proved it.
    pub proof: BlockProof,
}

impl HeapBlock {
    /// One past the block's last byte.
    #[must_use]
    pub fn end(&self) -> u64 {
        self.address.saturating_add(self.block_size)
    }

    /// Whether `address` is one of the block's bytes.
    #[must_use]
    pub fn contains(&self, address: u64) -> bool {
        self.address <= address && address < self.end()
    }

    /// Whether the block holds other reported blocks (an LFH or VS
    /// subsegment's container).
    #[must_use]
    pub fn is_container(&self) -> bool {
        matches!(self.state, BlockState::Internal(kind) if kind.is_container())
    }
}

/// A segment of a heap: an NT heap's `_HEAP_SEGMENT`, or a segment heap's
/// page segment (`_HEAP_PAGE_SEGMENT`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct HeapSegment {
    /// The segment's base (its `_HEAP_SEGMENT`, or its page segment).
    pub base: u64,
    /// Its first block (`FirstEntry`; a page segment's first range after
    /// its descriptors). `[base, first_block)` is a
    /// [`HeapGapKind::SegmentHeader`] gap.
    pub first_block: u64,
    /// One past its last block (`LastValidEntry`; a page segment's end).
    pub end: u64,
}

/// Why a range inside a heap is not a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum HeapGapKind {
    /// The segment's own header (and, in a heap's first segment, the heap's
    /// own `_HEAP`): from the segment's base to its first block.
    SegmentHeader,
    /// The heap names it uncommitted (`_HEAP_UCR_DESCRIPTOR`, or a segment
    /// heap's range descriptor).
    Uncommitted,
    /// The dump's memory list does not carry these bytes (see the module
    /// doc: the memory list is the truth for this).
    NotCaptured,
    /// Pages a segment heap's range descriptor says are not allocated.
    FreePages,
    /// The walker could not prove what is there.
    Unwalkable(HeapRefusalReason),
}

impl HeapGapKind {
    /// The registry code of an [`Unwalkable`](Self::Unwalkable) gap: its
    /// reason's ([`HeapRefusalReason::code`]); `None` for the other kinds,
    /// which are facts about the heap rather than refusals.
    #[must_use]
    pub fn code(&self) -> Option<&'static str> {
        match self {
            HeapGapKind::Unwalkable(reason) => Some(reason.code()),
            _ => None,
        }
    }
}

/// A range inside a heap that is not a block, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct HeapGap {
    /// First byte.
    pub start: u64,
    /// One past the last byte.
    pub end: u64,
    /// Why it is not a block.
    pub kind: HeapGapKind,
}

/// A ceiling of the walk, as [`HeapRefusalReason::LimitReached`] names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum HeapLimit {
    /// [`HeapWalkLimits::max_heaps`] ([`limits::MAX_HEAPS`]).
    Heaps,
    /// [`HeapWalkLimits::max_segments`] ([`limits::MAX_HEAP_SEGMENTS`]).
    Segments,
    /// [`HeapWalkLimits::max_list_nodes`] ([`limits::MAX_HEAP_LIST_NODES`]).
    ListNodes,
    /// [`HeapWalkLimits::max_blocks`] ([`limits::MAX_HEAP_BLOCKS`]).
    Blocks,
    /// [`HeapWalkLimits::max_list_search_bytes`]
    /// ([`limits::MAX_HEAP_LIST_SEARCH_BYTES`]).
    ListSearchBytes,
    /// [`HeapWalkLimits::max_lfh_key_candidates`]
    /// ([`limits::MAX_LFH_KEY_CANDIDATES`]).
    LfhKeyCandidates,
    /// [`limits::MAX_HEAP_IMAGE_SECTIONS`] (not adjustable: it bounds a
    /// header, not a walk).
    ImageSections,
}

impl HeapLimit {
    /// The constant of [`crate::limits`] that is its default.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            HeapLimit::Heaps => "MAX_HEAPS",
            HeapLimit::Segments => "MAX_HEAP_SEGMENTS",
            HeapLimit::ListNodes => "MAX_HEAP_LIST_NODES",
            HeapLimit::Blocks => "MAX_HEAP_BLOCKS",
            HeapLimit::ListSearchBytes => "MAX_HEAP_LIST_SEARCH_BYTES",
            HeapLimit::LfhKeyCandidates => "MAX_LFH_KEY_CANDIDATES",
            HeapLimit::ImageSections => "MAX_HEAP_IMAGE_SECTIONS",
        }
    }
}

/// Why something could not be walked. Each reason has a stable registry
/// code ([`code`](Self::code), `PE0140`..`PE0166`, in
/// [`crate::diagnostics`]) and a sentence (`Display`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum HeapRefusalReason {
    /// The world's `ntdll` is a build no layout table of this build of rdex
    /// is accepted for. The build is the version the dump recorded for
    /// `ntdll` (`0.0.0` when it recorded none) and its timestamp.
    UnknownLayout {
        /// The version's major number.
        major: u16,
        /// The version's minor number.
        minor: u16,
        /// The version's build number.
        build: u16,
        /// `ntdll`'s `TimeDateStamp` as the dump recorded it, when the dump
        /// lists an `ntdll` for the world.
        ntdll_timestamp: Option<u32>,
    },
    /// More than one layout family validates on the heap.
    AmbiguousLayout,
    /// The build is one a table is accepted for, but the heap's head does
    /// not validate at that table's offsets (signature, self-pointers,
    /// segment signature, first block's checksum).
    HeadInvalid,
    /// The heap's block headers are not encoded (`EncodeFlagMask` clear):
    /// no checksum proves a header, and no witness on this host has such a
    /// heap, so it is not walked.
    UnencodedHeap,
    /// Bytes the walk needs are not in the dump.
    NotCaptured,
    /// The bytes are in the dump but all zero where the structure cannot
    /// be (a writer that zero-filled what it could not read: measured, one
    /// heap and one segment in an owner's dump).
    ZeroFilled,
    /// A block header's checksum fails after decoding.
    HeaderChecksum,
    /// A block header says size zero.
    BlockSizeZero,
    /// A busy block's unused-byte count is below the header or above the
    /// block, or below what any allocation leaves anywhere but directly
    /// before an uncommitted range or the segment's end.
    UnusedBytesInvalid,
    /// A block runs past its segment's end or into an uncommitted range.
    BlockPastSegmentEnd,
    /// A block's `PreviousSize` is not the size of the block before it.
    PreviousSizeMismatch,
    /// A linked list returned to a node it had already visited, or a
    /// node's back-link does not name the node before it.
    ListBroken,
    /// A ceiling was reached: which, and the count the walk had (or, for a
    /// count a header declares, the count it declares).
    LimitReached {
        /// The ceiling.
        limit: HeapLimit,
        /// The count.
        reached: u64,
    },
    /// A segment's own signature or back-pointer to its heap fails.
    SegmentInvalid,
    /// A virtual block's header fails to decode or its sizes disagree.
    VirtualBlockInvalid,
    /// An LFH subsegment failed validation; its container is kept as
    /// internal and its blocks are not reported.
    SubsegmentInvalid,
    /// The LFH's encoding key is not proven: no key is the plurality of at
    /// least two subsegments, or a key one subsegment alone yields lacks the
    /// second proof (see `dump_heap/lfh.rs`).
    LfhKeyNotProven,
    /// A heap kind this build does not walk (a 32-bit segment heap).
    UnsupportedHeapKind,
    /// The process's TEB or PEB is not in the dump or does not validate.
    NoProcessEnvironment,
    /// More than one list in `ntdll`'s data looks like the heap list.
    HeapListAmbiguous,
    /// No list in `ntdll`'s data validates as the heap list.
    HeapListNotFound,
    /// The front end has a type this reader does not know.
    UnknownFrontEnd,
    /// The segment heap's key is not proven: not the plurality of at least
    /// two page segments, or one segment's key without a VS subsegment that
    /// chains under it.
    HeapKeyNotProven,
    /// A VS chunk header does not decode to a chunk that fits its
    /// subsegment and chains to the one before it.
    VsChunkInvalid,
    /// A page segment's range descriptors do not tile it, or one carries a
    /// `RangeFlags` value not measured on this host.
    RangeInvalid,
    /// The segment heap's large-block tree is encoded; not read.
    LargeTreeEncoded,
    /// A range overlaps one another part of the walk already holds: an NT
    /// segment, a segment heap's page segment, a virtual block or a large
    /// block whose range another of these (of any heap of the dump) already
    /// claimed. A real dump has none; the second claim is refused whole.
    RangeOverlap,
}

impl HeapRefusalReason {
    /// The stable registry code (`PE0140`..`PE0166`, see
    /// [`crate::diagnostics`]): one per reason, never renumbered.
    #[must_use]
    pub fn code(&self) -> &'static str {
        use HeapRefusalReason as R;
        match self {
            R::UnknownLayout { .. } => diagnostics::HEAP_UNKNOWN_LAYOUT,
            R::AmbiguousLayout => diagnostics::HEAP_AMBIGUOUS_LAYOUT,
            R::HeadInvalid => diagnostics::HEAP_HEAD_INVALID,
            R::UnencodedHeap => diagnostics::HEAP_UNENCODED,
            R::NotCaptured => diagnostics::HEAP_NOT_CAPTURED,
            R::ZeroFilled => diagnostics::HEAP_ZERO_FILLED,
            R::HeaderChecksum => diagnostics::HEAP_HEADER_CHECKSUM,
            R::BlockSizeZero => diagnostics::HEAP_BLOCK_SIZE_ZERO,
            R::UnusedBytesInvalid => diagnostics::HEAP_UNUSED_BYTES_INVALID,
            R::BlockPastSegmentEnd => diagnostics::HEAP_BLOCK_PAST_SEGMENT_END,
            R::PreviousSizeMismatch => diagnostics::HEAP_PREVIOUS_SIZE_MISMATCH,
            R::ListBroken => diagnostics::HEAP_LIST_BROKEN,
            R::LimitReached { .. } => diagnostics::HEAP_LIMIT_REACHED,
            R::SegmentInvalid => diagnostics::HEAP_SEGMENT_INVALID,
            R::VirtualBlockInvalid => diagnostics::HEAP_VIRTUAL_BLOCK_INVALID,
            R::SubsegmentInvalid => diagnostics::HEAP_SUBSEGMENT_INVALID,
            R::LfhKeyNotProven => diagnostics::HEAP_LFH_KEY_NOT_PROVEN,
            R::UnsupportedHeapKind => diagnostics::HEAP_KIND_UNSUPPORTED,
            R::NoProcessEnvironment => diagnostics::HEAP_NO_PROCESS_ENVIRONMENT,
            R::HeapListAmbiguous => diagnostics::HEAP_LIST_AMBIGUOUS,
            R::HeapListNotFound => diagnostics::HEAP_LIST_NOT_FOUND,
            R::UnknownFrontEnd => diagnostics::HEAP_FRONT_END_UNKNOWN,
            R::HeapKeyNotProven => diagnostics::HEAP_KEY_NOT_PROVEN,
            R::VsChunkInvalid => diagnostics::HEAP_VS_CHUNK_INVALID,
            R::RangeInvalid => diagnostics::HEAP_RANGE_INVALID,
            R::LargeTreeEncoded => diagnostics::HEAP_LARGE_TREE_ENCODED,
            R::RangeOverlap => diagnostics::HEAP_RANGE_OVERLAP,
        }
    }
}

impl fmt::Display for HeapRefusalReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.fmt_with_image_size(f, None)
    }
}

impl HeapRefusalReason {
    fn fmt_with_image_size(
        &self,
        f: &mut fmt::Formatter<'_>,
        refusal: Option<&HeapRefusal>,
    ) -> fmt::Result {
        use HeapRefusalReason as R;
        let sentence = match self {
            R::UnknownLayout {
                major,
                minor,
                build,
                ntdll_timestamp,
            } => {
                let recorded = (*major, *minor, *build) != (0, 0, 0);
                let ntdll_size_of_image = refusal.and_then(HeapRefusal::ntdll_size_of_image);
                if !recorded && ntdll_timestamp.is_none() && ntdll_size_of_image.is_none() {
                    if refusal.is_none() {
                        return write!(
                            f,
                            "no version and no ntdll timestamp in this refusal reason: no measured heap layout identity"
                        );
                    }
                    return write!(
                        f,
                        "the dump recorded no version and lists no ntdll for this world: no measured heap layout identity"
                    );
                }
                let version = if recorded {
                    format!("ntdll {major}.{minor}.{build}")
                } else {
                    "the dump recorded no version for ntdll".to_string()
                };
                let stamp = ntdll_timestamp
                    .map_or_else(|| "not recorded".to_string(), |v| format!("{v:#010x}"));
                // A bare published reason has no size field. It must not say
                // that the dump omitted evidence which the full refusal carries.
                if refusal.is_none() {
                    return write!(
                        f,
                        "{version} (TimeDateStamp {stamp}) has no measured heap layout for this identity"
                    );
                }
                let size = ntdll_size_of_image
                    .map_or_else(|| "not recorded".to_string(), |v| format!("{v:#x}"));
                return write!(
                    f,
                    "{version} (TimeDateStamp {stamp}, SizeOfImage {size}) has no measured heap layout for this identity"
                );
            }
            R::LimitReached { limit, reached } => {
                return write!(f, "the ceiling {} was reached at {reached}", limit.name());
            }
            R::AmbiguousLayout => "more than one heap layout validates on this heap",
            R::HeadInvalid => {
                "the heap's head does not validate at its build's offsets (signature, self-pointers, segment signature, first block's checksum)"
            }
            R::UnencodedHeap => {
                "the heap's block headers are not encoded, so no checksum proves them; not walked"
            }
            R::NotCaptured => "the dump does not carry the bytes this step needs",
            R::ZeroFilled => {
                "the dump carries these bytes as zeros where the structure cannot be zero (a writer that zero-filled what it could not read)"
            }
            R::HeaderChecksum => {
                "a block header's checksum fails after decoding with the heap's key"
            }
            R::BlockSizeZero => "a block header says size zero",
            R::UnusedBytesInvalid => {
                "a busy block's unused-byte count is below its header or above its size, or a marker's count away from an uncommitted range or the segment's end"
            }
            R::BlockPastSegmentEnd => {
                "a block runs past its segment's end or into an uncommitted range"
            }
            R::PreviousSizeMismatch => {
                "a block's PreviousSize is not the size of the block before it"
            }
            R::ListBroken => "a linked list revisits a node or a back-link does not match",
            R::SegmentInvalid => "a segment's signature or its pointer to its heap fails",
            R::VirtualBlockInvalid => {
                "a virtual block's header fails to decode or its sizes disagree"
            }
            R::SubsegmentInvalid => {
                "an LFH subsegment failed validation; its container stays internal"
            }
            R::LfhKeyNotProven => {
                "the LFH encoding key is not proven (no plurality of two subsegments, or one subsegment's key without its second proof)"
            }
            R::UnsupportedHeapKind => {
                "a heap kind this build of rdex does not walk (a 32-bit segment heap)"
            }
            R::NoProcessEnvironment => {
                "the process's TEB or PEB is not in the dump or does not validate"
            }
            R::HeapListAmbiguous => "more than one list in ntdll's data validates as the heap list",
            R::HeapListNotFound => "no list in ntdll's data validates as the heap list",
            R::UnknownFrontEnd => {
                "the heap's front end has a type this reader does not know; its front end is not walked"
            }
            R::HeapKeyNotProven => {
                "the segment heap key is not proven (no plurality of two page segments, or one segment's key without a VS subsegment that chains under it)"
            }
            R::VsChunkInvalid => {
                "a VS chunk header does not decode to a chunk that fits and chains"
            }
            R::RangeInvalid => {
                "a page segment's range descriptors do not tile it, or carry a RangeFlags value not measured on this host"
            }
            R::LargeTreeEncoded => {
                "the large-block tree is encoded, which this build of rdex does not read"
            }
            R::RangeOverlap => {
                "a segment, page segment, virtual or large block overlaps a range another part of the walk already holds"
            }
        };
        f.write_str(sentence)
    }
}

/// A refusal, with the address it is about when there is one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(
    feature = "serde",
    serde(from = "refusal_wire::Refusal", into = "refusal_wire::Refusal")
)]
#[non_exhaustive]
pub struct HeapRefusal {
    /// The address the refusal is about (a block, a list node, a heap).
    pub at: Option<u64>,
    /// Why.
    pub reason: HeapRefusalReason,
    ntdll_size_of_image: Option<u32>,
}

impl HeapRefusal {
    fn new(at: Option<u64>, reason: HeapRefusalReason) -> Self {
        Self {
            at,
            reason,
            ntdll_size_of_image: None,
        }
    }

    /// The listed ntdll image size for an unknown-layout refusal, if recorded.
    /// Together with the timestamp and the world width it identifies the refused image.
    ///
    /// Code that previously looked for a fifth field on
    /// [`HeapRefusalReason::UnknownLayout`] should read the size here. The
    /// reason itself keeps its original four fields for exhaustive patterns.
    /// Full serialized refusals still carry the size inside the nested reason;
    /// an older report with no size produces `None`, not a guessed value.
    #[must_use]
    pub fn ntdll_size_of_image(&self) -> Option<u32> {
        self.ntdll_size_of_image
    }

    /// The reason's registry code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        self.reason.code()
    }
}

impl fmt::Display for HeapRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code())?;
        if let Some(at) = self.at {
            write!(f, " at {at:#x}")?;
        }
        write!(f, ": ")?;
        self.reason.fmt_with_image_size(f, Some(self))
    }
}

/// A debug CRT allocation's `_block_use` (its low half).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum CrtBlockUse {
    /// `_FREE_BLOCK`: freed, kept by `_CRTDBG_DELAY_FREE_MEM_DF`.
    Free,
    /// `_NORMAL_BLOCK`: `malloc`.
    Normal,
    /// `_CRT_BLOCK`: the CRT's own.
    Crt,
    /// `_IGNORE_BLOCK`.
    Ignore,
    /// `_CLIENT_BLOCK`, with a subtype.
    Client,
}

/// What a busy heap block holds when it is a debug CRT allocation
/// (`_CrtMemBlockHeader`), recognised by its no-man's-land fill on both
/// sides and a data size that fills the block exactly.
///
/// It is a **refinement of one [`HeapBlock`]**, not a second block: `block`
/// is that block's address, [`DumpHeaps::block_of`] and [`Heap::block`]
/// find it, and [`Heap::crt_debug_block`] goes the other way. The heap
/// block's facts (its size, state, proof) are read there and nowhere else;
/// this carries only what the CRT header adds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct CrtDebugBlock {
    /// The heap block's address ([`HeapBlock::address`]).
    pub block: u64,
    /// What `malloc` returned.
    pub user_address: u64,
    /// What `malloc` was asked for.
    pub user_size: u64,
    /// The block's use.
    pub block_use: CrtBlockUse,
    /// `_block_use`'s high half (a client block's subtype).
    pub subtype: u16,
    /// `_request_number`.
    pub request: u32,
    /// `_line_number`.
    pub line: u32,
}

/// One heap of the process.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct Heap {
    /// The heap's base (its handle).
    pub base: u64,
    /// Which world.
    pub width: HeapWidth,
    /// NT heap or segment heap.
    pub kind: HeapKind,
    /// The NT heap's front end.
    pub front_end: FrontEnd,
    /// How it was found.
    pub discovery: Discovery,
    /// The layout that proved itself on it, when one did.
    pub layout: Option<LayoutFamily>,
    /// Its segments, in list order.
    pub segments: Vec<HeapSegment>,
    /// Its blocks, ascending by address (a container before the blocks it
    /// holds).
    pub blocks: Vec<HeapBlock>,
    /// The ranges of its segments that are not blocks, ascending.
    pub gaps: Vec<HeapGap>,
    /// What could not be walked.
    pub refusals: Vec<HeapRefusal>,
    /// The busy blocks that hold a debug CRT allocation, ascending by
    /// block: the program's own range inside each.
    pub crt_debug_blocks: Vec<CrtDebugBlock>,
}

impl Heap {
    /// The block of this heap that starts at `address` exactly (a
    /// container's first byte answers the container).
    #[must_use]
    pub fn block(&self, address: u64) -> Option<&HeapBlock> {
        let at = self.blocks.partition_point(|b| b.address < address);
        self.blocks.get(at).filter(|b| b.address == address)
    }

    /// The debug CRT allocation `block` holds, when it holds one.
    #[must_use]
    pub fn crt_debug_block(&self, block: &HeapBlock) -> Option<&CrtDebugBlock> {
        let at = self
            .crt_debug_blocks
            .partition_point(|c| c.block < block.address);
        self.crt_debug_blocks
            .get(at)
            .filter(|c| c.block == block.address)
    }
}

/// Where an address falls among a dump's heaps ([`DumpHeaps::place_at`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HeapPlace<'a> {
    /// Inside a block: a busy, free or internal leaf block first; else the
    /// container (an LFH or VS subsegment) around it.
    Block(&'a Heap, &'a HeapBlock),
    /// Inside a heap's segment, in a range that is not a block.
    Gap(&'a Heap, &'a HeapGap),
    /// Inside a heap the walk could not finish, where no block or gap was
    /// proven: the refusal that stopped it (the heap's last refusal about an
    /// address at or below this one, else its first). A heap refused before
    /// any of its segments was proven has no extent but its base address.
    RefusedHeap(&'a Heap, &'a HeapRefusal),
    /// In no heap the walk found.
    Outside,
}

/// The ceilings of one walk: the constants of [`crate::limits`] by default.
/// A walk that reaches one stops that part of the walk and says so
/// ([`HeapRefusalReason::LimitReached`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct HeapWalkLimits {
    heaps: usize,
    segments: usize,
    list_nodes: usize,
    blocks: usize,
    list_search_bytes: u64,
    lfh_key_candidates: u64,
}

impl Default for HeapWalkLimits {
    fn default() -> Self {
        HeapWalkLimits::new()
    }
}

impl HeapWalkLimits {
    /// The defaults: [`limits::MAX_HEAPS`], [`limits::MAX_HEAP_SEGMENTS`],
    /// [`limits::MAX_HEAP_LIST_NODES`], [`limits::MAX_HEAP_BLOCKS`],
    /// [`limits::MAX_HEAP_LIST_SEARCH_BYTES`],
    /// [`limits::MAX_LFH_KEY_CANDIDATES`].
    #[must_use]
    pub const fn new() -> Self {
        HeapWalkLimits {
            heaps: limits::MAX_HEAPS,
            segments: limits::MAX_HEAP_SEGMENTS,
            list_nodes: limits::MAX_HEAP_LIST_NODES,
            blocks: limits::MAX_HEAP_BLOCKS,
            list_search_bytes: limits::MAX_HEAP_LIST_SEARCH_BYTES,
            lfh_key_candidates: limits::MAX_LFH_KEY_CANDIDATES,
        }
    }

    /// The most heaps one walk reports, both worlds together.
    #[must_use]
    pub const fn with_max_heaps(mut self, n: usize) -> Self {
        self.heaps = n;
        self
    }

    /// The most segments one heap's segment list is followed for.
    #[must_use]
    pub const fn with_max_segments(mut self, n: usize) -> Self {
        self.segments = n;
        self
    }

    /// The most nodes any one list or tree is followed for.
    #[must_use]
    pub const fn with_max_list_nodes(mut self, n: usize) -> Self {
        self.list_nodes = n;
        self
    }

    /// The most blocks one walk reports, every heap together.
    #[must_use]
    pub const fn with_max_blocks(mut self, n: usize) -> Self {
        self.blocks = n;
        self
    }

    /// The most bytes of one writable section of `ntdll` searched for the
    /// heap list.
    #[must_use]
    pub const fn with_max_list_search_bytes(mut self, n: u64) -> Self {
        self.list_search_bytes = n;
        self
    }

    /// The most candidate keys a segment heap's LFH key search tries.
    #[must_use]
    pub const fn with_max_lfh_key_candidates(mut self, n: u64) -> Self {
        self.lfh_key_candidates = n;
        self
    }

    /// See [`with_max_heaps`](Self::with_max_heaps).
    #[must_use]
    pub const fn max_heaps(&self) -> usize {
        self.heaps
    }

    /// See [`with_max_segments`](Self::with_max_segments).
    #[must_use]
    pub const fn max_segments(&self) -> usize {
        self.segments
    }

    /// See [`with_max_list_nodes`](Self::with_max_list_nodes).
    #[must_use]
    pub const fn max_list_nodes(&self) -> usize {
        self.list_nodes
    }

    /// See [`with_max_blocks`](Self::with_max_blocks).
    #[must_use]
    pub const fn max_blocks(&self) -> usize {
        self.blocks
    }

    /// See [`with_max_list_search_bytes`](Self::with_max_list_search_bytes).
    #[must_use]
    pub const fn max_list_search_bytes(&self) -> u64 {
        self.list_search_bytes
    }

    /// See [`with_max_lfh_key_candidates`](Self::with_max_lfh_key_candidates).
    #[must_use]
    pub const fn max_lfh_key_candidates(&self) -> u64 {
        self.lfh_key_candidates
    }

    /// The cap of a list whose own ceiling is `limit`: the smaller of it
    /// and the list-node ceiling, with the name of the one that binds.
    pub(crate) fn list_cap(&self, limit: HeapLimit) -> (HeapLimit, usize) {
        let own = match limit {
            HeapLimit::Heaps => self.heaps,
            HeapLimit::Segments => self.segments,
            _ => self.list_nodes,
        };
        if own <= self.list_nodes {
            (limit, own)
        } else {
            (HeapLimit::ListNodes, self.list_nodes)
        }
    }
}

/// How [`walk_dump_heaps`] runs: its probe and its ceilings. Owned
/// (`'static + Send + Sync + Clone`), built with [`new`](Self::new) and the
/// builder methods, the shape of the crate's other per-reader options
/// ([`crate::pointer_tables::PointerTableOptions`],
/// [`crate::rtti::RecoverOptions`]); the default asks no probe and keeps the
/// constants of [`crate::limits`].
#[non_exhaustive]
#[derive(Clone, Default)]
pub struct HeapWalkOptions {
    cancel: Option<crate::cancel::HeldProbe>,
    limits: HeapWalkLimits,
}

impl HeapWalkOptions {
    /// No probe, the default ceilings.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Ask `probe` between pieces of the walk, and return [`Cancelled`] once
    /// it answers `true` — see [`crate::cancel`] for the contract.
    #[must_use]
    pub fn with_cancel(mut self, probe: CancelProbe) -> Self {
        self.cancel = Some(crate::cancel::HeldProbe(probe));
        self
    }

    /// The walk's ceilings.
    #[must_use]
    pub fn with_limits(mut self, limits: HeapWalkLimits) -> Self {
        self.limits = limits;
        self
    }

    /// The probe, if one was given.
    #[must_use]
    pub fn cancel(&self) -> Option<&CancelProbe> {
        self.cancel.as_ref().map(crate::cancel::HeldProbe::get)
    }

    /// The ceilings.
    #[must_use]
    pub fn limits(&self) -> &HeapWalkLimits {
        &self.limits
    }

    fn checkpoint(&self) -> Checkpoint<'_> {
        Checkpoint::new(self.cancel.as_ref().map(crate::cancel::HeldProbe::get))
    }
}

impl From<&crate::cancel::ReadOptions> for HeapWalkOptions {
    /// The probe of a [`crate::cancel::ReadOptions`], the default ceilings.
    fn from(options: &crate::cancel::ReadOptions) -> Self {
        match options.cancel() {
            Some(probe) => HeapWalkOptions::new().with_cancel(probe.clone()),
            None => HeapWalkOptions::new(),
        }
    }
}

impl fmt::Debug for HeapWalkOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeapWalkOptions")
            .field(
                "cancel",
                &crate::cancel::probe_label(
                    self.cancel.as_ref().map(crate::cancel::HeldProbe::get),
                ),
            )
            .field("limits", &self.limits)
            .finish()
    }
}

/// `(start, heap index, item index)`.
type Entry = (u64, u32, u32);

/// Every heap of a dump.
///
/// # Order and overlap
///
/// [`blocks`](Self::blocks) is every block of every heap in ascending
/// address order across all heaps (a container before the blocks it holds;
/// equal addresses by heap, then block, index). Two heaps' extents **cannot
/// overlap in a walk's result**: every segment, virtual block and large
/// block is claimed once across the whole walk, and a second claim is
/// refused ([`HeapRefusalReason::RangeOverlap`]).
/// Nor can two leaf blocks, or two gaps. A value built otherwise (a
/// deserialised one that was edited) is still answered deterministically:
/// [`place_at`](Self::place_at) and [`block_at`](Self::block_at) look at
/// the one entry starting last at or before the address (ties: the later
/// heap, then the later block) in each index, so a block hidden under an
/// overlap is not found there.
///
/// The serialised form is `heaps`, `refusals` and `notes`; the lookup indexes
/// are rebuilt when it is deserialised.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(from = "DumpHeapsWire"))]
#[non_exhaustive]
pub struct DumpHeaps {
    /// The heaps, 32-bit world first, each in discovery order.
    pub heaps: Vec<Heap>,
    /// Dump-level refusals (no TEB, no heap list found), with the world they
    /// are about.
    pub refusals: Vec<(HeapWidth, HeapRefusal)>,
    /// What the walk found worth naming that is no refusal: an `ntdll`
    /// revision of an accepted build that the tables were not measured on
    /// (`PE0167`, a note; the walk went ahead). Added in K1 fix round 2.
    pub notes: crate::diagnostics::Diagnostics,
    /// Every leaf block (not a container), ascending.
    #[cfg_attr(feature = "serde", serde(skip))]
    leaves: Vec<Entry>,
    /// Every container block, ascending.
    #[cfg_attr(feature = "serde", serde(skip))]
    containers: Vec<Entry>,
    /// Every gap, ascending.
    #[cfg_attr(feature = "serde", serde(skip))]
    gaps: Vec<Entry>,
    /// `(start, end, heap)` of every heap's extent: its segments, or its
    /// base alone when it has none and was refused.
    #[cfg_attr(feature = "serde", serde(skip))]
    extents: Vec<(u64, u64, u32)>,
    /// `(heap, at, refusal index)` of every heap refusal with an address,
    /// ascending.
    #[cfg_attr(feature = "serde", serde(skip))]
    refusal_index: Vec<(u32, u64, u32)>,
}

/// What [`DumpHeaps`] serialises: the public fields.
#[cfg(feature = "serde")]
#[derive(serde::Deserialize)]
struct DumpHeapsWire {
    heaps: Vec<Heap>,
    refusals: Vec<(HeapWidth, HeapRefusal)>,
    #[serde(default)]
    notes: crate::diagnostics::Diagnostics,
}

#[cfg(feature = "serde")]
impl From<DumpHeapsWire> for DumpHeaps {
    fn from(wire: DumpHeapsWire) -> Self {
        let mut out = DumpHeaps::from_parts(wire.heaps, wire.refusals);
        out.notes = wire.notes;
        out
    }
}

/// The last entry of `index` starting at or before `address`.
fn last_at_or_before(index: &[Entry], address: u64) -> Option<Entry> {
    let upper = index.partition_point(|&(start, _, _)| start <= address);
    index[..upper].last().copied()
}

impl DumpHeaps {
    /// The heaps and dump-level refusals of a walk, with the lookups built.
    #[must_use]
    pub fn from_parts(heaps: Vec<Heap>, refusals: Vec<(HeapWidth, HeapRefusal)>) -> Self {
        let mut out = DumpHeaps {
            heaps,
            refusals,
            ..DumpHeaps::default()
        };
        out.build_index();
        out
    }

    /// The block holding `address` (header or user bytes), and its heap: a
    /// busy, free or internal leaf block first, else the container (an LFH
    /// or VS subsegment) around it. The shortcut of
    /// [`place_at`](Self::place_at) for a caller that wants blocks only.
    #[must_use]
    pub fn block_at(&self, address: u64) -> Option<(&Heap, &HeapBlock)> {
        self.find_block(&self.leaves, address)
            .or_else(|| self.find_block(&self.containers, address))
    }

    /// Where `address` falls: a block, a gap, a heap the walk could not
    /// finish, or no heap; in that order of preference (a leaf block, then a
    /// gap, then a container, then a refused heap). `O(log n)` in the
    /// blocks, gaps and refusals; see the type's doc for overlap.
    #[must_use]
    pub fn place_at(&self, address: u64) -> HeapPlace<'_> {
        if let Some((heap, block)) = self.find_block(&self.leaves, address) {
            return HeapPlace::Block(heap, block);
        }
        if let Some((_, h, g)) = last_at_or_before(&self.gaps, address)
            && let Some(heap) = self.heaps.get(h as usize)
            && let Some(gap) = heap.gaps.get(g as usize)
            && gap.start <= address
            && address < gap.end
        {
            return HeapPlace::Gap(heap, gap);
        }
        if let Some((heap, block)) = self.find_block(&self.containers, address) {
            return HeapPlace::Block(heap, block);
        }
        let upper = self
            .extents
            .partition_point(|&(start, _, _)| start <= address);
        if let Some(&(_, end, h)) = self.extents[..upper].last()
            && address < end
            && let Some(heap) = self.heaps.get(h as usize)
            && let Some(refusal) = self.refusal_for(h, heap, address)
        {
            return HeapPlace::RefusedHeap(heap, refusal);
        }
        HeapPlace::Outside
    }

    /// Heap `h`'s last refusal about an address at or below `address`, else
    /// its first refusal.
    fn refusal_for<'a>(&self, h: u32, heap: &'a Heap, address: u64) -> Option<&'a HeapRefusal> {
        let upper = self
            .refusal_index
            .partition_point(|&(heap, at, _)| (heap, at) <= (h, address));
        let found = self.refusal_index[..upper]
            .last()
            .filter(|&&(heap, _, _)| heap == h)
            .and_then(|&(_, _, r)| heap.refusals.get(r as usize));
        found.or_else(|| heap.refusals.first())
    }

    fn find_block(&self, index: &[Entry], address: u64) -> Option<(&Heap, &HeapBlock)> {
        let (_, h, b) = last_at_or_before(index, address)?;
        let heap = self.heaps.get(h as usize)?;
        let block = heap.blocks.get(b as usize)?;
        block.contains(address).then_some((heap, block))
    }

    /// The heap block a debug CRT allocation refines, and its heap.
    #[must_use]
    pub fn block_of(&self, crt: &CrtDebugBlock) -> Option<(&Heap, &HeapBlock)> {
        self.block_at(crt.block)
            .filter(|(_, block)| block.address == crt.block)
    }

    /// Every block of every heap, with its heap, in ascending address order
    /// across all heaps (see the type's doc).
    pub fn blocks(&self) -> impl Iterator<Item = (&Heap, &HeapBlock)> {
        let mut leaves = self.leaves.iter().peekable();
        let mut containers = self.containers.iter().peekable();
        std::iter::from_fn(move || {
            let next = match (leaves.peek(), containers.peek()) {
                (Some(&&leaf), Some(&&container)) => {
                    if container <= leaf {
                        containers.next()
                    } else {
                        leaves.next()
                    }
                }
                (Some(_), None) => leaves.next(),
                (None, Some(_)) => containers.next(),
                (None, None) => None,
            }?;
            let heap = &self.heaps[next.1 as usize];
            Some((heap, &heap.blocks[next.2 as usize]))
        })
    }

    fn build_index(&mut self) {
        let mut leaves = Vec::new();
        let mut containers = Vec::new();
        let mut gaps = Vec::new();
        let mut extents = Vec::new();
        let mut refusal_index = Vec::new();
        for (h, heap) in self.heaps.iter().enumerate() {
            let h = h as u32;
            for (b, block) in heap.blocks.iter().enumerate() {
                let entry = (block.address, h, b as u32);
                if block.is_container() {
                    containers.push(entry);
                } else {
                    leaves.push(entry);
                }
            }
            for (g, gap) in heap.gaps.iter().enumerate() {
                gaps.push((gap.start, h, g as u32));
            }
            for segment in &heap.segments {
                extents.push((segment.base, segment.end, h));
            }
            if heap.segments.is_empty() && !heap.refusals.is_empty() {
                extents.push((heap.base, heap.base.saturating_add(1), h));
            }
            for (r, refusal) in heap.refusals.iter().enumerate() {
                if let Some(at) = refusal.at {
                    refusal_index.push((h, at, r as u32));
                }
            }
        }
        leaves.sort_unstable();
        containers.sort_unstable();
        gaps.sort_unstable();
        extents.sort_unstable();
        refusal_index.sort_unstable();
        self.leaves = leaves;
        self.containers = containers;
        self.gaps = gaps;
        self.extents = extents;
        self.refusal_index = refusal_index;
    }
}

/// What the dump recorded about one module, as the walk reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ModuleRecord {
    /// The recorded path.
    pub path: String,
    /// Its base.
    pub base: u64,
    /// Its size.
    pub size: u64,
    /// Its version resource as the dump recorded it, when it did.
    pub version: Option<[u16; 4]>,
    /// Its `TimeDateStamp` as the dump recorded it.
    pub timestamp: Option<u32>,
}

/// `VS_FIXEDFILEINFO.dwSignature`.
const FIXED_FILE_INFO_SIGNATURE: u32 = 0xFEEF_04BD;

/// Walk every heap the dump's process had (see the module doc).
///
/// # Errors
///
/// [`Cancelled`] when `options`' probe answers `true` before the walk is
/// done. Everything else is in the result: a heap or a world that cannot
/// be walked is a refusal inside [`DumpHeaps`], not an error.
pub fn walk_dump_heaps(
    loader: &MinidumpLoader<'_>,
    options: &HeapWalkOptions,
) -> Result<DumpHeaps, Cancelled> {
    use minidump::MinidumpThreadList;
    let memory = MinidumpMemory::new(loader.get_dump());
    let tebs: Vec<u64> = match loader.get_dump().get_stream::<MinidumpThreadList>() {
        Ok(list) => list.threads.iter().map(|t| t.raw.teb).collect(),
        Err(_) => Vec::new(),
    };
    let modules = module_records(loader);
    let checkpoint = options.checkpoint();
    discover::walk_all(&memory, &tebs, &modules, &options.limits, &checkpoint)
}

/// The loader's modules with the version and timestamp the dump recorded
/// for each (matched by base).
fn module_records(loader: &MinidumpLoader<'_>) -> Vec<ModuleRecord> {
    use minidump::MinidumpModuleList;
    let recorded: std::collections::HashMap<u64, (Option<[u16; 4]>, u32)> =
        match loader.get_dump().get_stream::<MinidumpModuleList>() {
            Ok(list) => list
                .iter()
                .map(|m| {
                    let v = &m.raw.version_info;
                    let version = (v.signature == FIXED_FILE_INFO_SIGNATURE).then_some([
                        (v.file_version_hi >> 16) as u16,
                        v.file_version_hi as u16,
                        (v.file_version_lo >> 16) as u16,
                        v.file_version_lo as u16,
                    ]);
                    (m.raw.base_of_image, (version, m.raw.time_date_stamp))
                })
                .collect(),
            Err(_) => std::collections::HashMap::new(),
        };
    loader
        .list_modules()
        .into_iter()
        .map(|(path, base, size)| {
            let (version, timestamp) = recorded
                .get(&base)
                .map_or((None, None), |&(v, t)| (v, Some(t)));
            ModuleRecord {
                path,
                base,
                size,
                version,
                timestamp,
            }
        })
        .collect()
}

/// `(path, version, timestamp)` of every module the dump lists, as the walk
/// reads them for its identity gate (the fixed version is diagnostic). **A test hook** for the host oracle,
/// `#[doc(hidden)]`, not in `rdex::facts`.
#[doc(hidden)]
pub fn module_identities(
    loader: &MinidumpLoader<'_>,
) -> Vec<(String, Option<[u16; 4]>, Option<u32>)> {
    module_records(loader)
        .into_iter()
        .map(|m| (m.path, m.version, m.timestamp))
        .collect()
}

/// The same walk over captured regions given as `(start, bytes)`, a TEB
/// and a module list `(path, base, size)` whose every module is taken to
/// carry `version` (`major.minor.build.revision`) and `timestamp`. The listed
/// size plus timestamp must name a measured binary at that width. **A test
/// hook** for the `minidump_streams` fuzz target's heap branch (task K1),
/// `#[doc(hidden)]`, not in `rdex::facts`: a later version may rename or
/// remove it. Overlapping regions after the first are left out.
#[doc(hidden)]
pub fn walk_regions(
    regions: &[(u64, &[u8])],
    teb: Option<u64>,
    modules: &[(String, u64, u64)],
    version: [u16; 4],
    timestamp: u32,
) -> DumpHeaps {
    let regions = mem::Regions::new(regions);
    let checkpoint = crate::cancel::Checkpoint::never();
    let modules = records(modules, Some(version), Some(timestamp));
    let tebs: Vec<u64> = teb.into_iter().collect();
    discover::walk_all(
        &regions,
        &tebs,
        &modules,
        &HeapWalkLimits::new(),
        &checkpoint,
    )
    .unwrap_or_default()
}

/// `(path, base, size)` as records carrying `version` and `timestamp`.
pub(crate) fn records(
    modules: &[(String, u64, u64)],
    version: Option<[u16; 4]>,
    timestamp: Option<u32>,
) -> Vec<ModuleRecord> {
    modules
        .iter()
        .map(|(path, base, size)| ModuleRecord {
            path: path.clone(),
            base: *base,
            size: *size,
            version,
            timestamp,
        })
        .collect()
}

/// Synthetic fixtures carry an explicitly measured image identity even
/// when only their PE prefix is captured. This helper is never production.
#[cfg(test)]
fn test_records(
    bytes: &dyn mem::HeapBytes,
    modules: &[(String, u64, u64)],
    version: Option<[u16; 4]>,
    timestamp: Option<u32>,
) -> Vec<ModuleRecord> {
    let r = mem::Reader::new(bytes, 8);
    records(modules, version, timestamp)
        .into_iter()
        .map(|mut m| {
            if m.path
                .rsplit(['\\', '/'])
                .next()
                .is_some_and(|n| n.eq_ignore_ascii_case("ntdll.dll"))
                && timestamp.is_none()
            {
                m.timestamp = m
                    .base
                    .checked_add(0x3c)
                    .and_then(|at| r.u32(at))
                    .and_then(|off| m.base.checked_add(u64::from(off)))
                    .and_then(|pe| pe.checked_add(8))
                    .and_then(|at| r.u32(at));
            }
            m
        })
        .collect()
}

/// The version every module of the unit tests carries: this host's
/// `ntdll`.
#[cfg(test)]
pub(crate) const HOST_NTDLL: [u16; 4] = [10, 0, 26100, 7920];

/// The same walk with `limits` instead of the defaults, for the tests of
/// what reaching one does.
#[cfg(test)]
pub(crate) fn walk_bytes_with_limits(
    bytes: &dyn mem::HeapBytes,
    teb: Option<u64>,
    modules: &[(String, u64, u64)],
    limits: &HeapWalkLimits,
) -> DumpHeaps {
    let checkpoint = crate::cancel::Checkpoint::never();
    let tebs: Vec<u64> = teb.into_iter().collect();
    let modules = test_records(bytes, modules, Some(HOST_NTDLL), None);
    discover::walk_all(bytes, &tebs, &modules, limits, &checkpoint).expect("no probe")
}

/// The walk with everything given: the TEBs in thread order, the modules'
/// recorded version and timestamp, the limits and the checkpoint.
#[cfg(test)]
pub(crate) fn walk_bytes_as(
    bytes: &dyn mem::HeapBytes,
    tebs: &[u64],
    modules: &[(String, u64, u64)],
    version: Option<[u16; 4]>,
    timestamp: Option<u32>,
    limits: &HeapWalkLimits,
    checkpoint: &Checkpoint<'_>,
) -> Result<DumpHeaps, Cancelled> {
    let modules = test_records(bytes, modules, version, timestamp);
    discover::walk_all(bytes, tebs, &modules, limits, checkpoint)
}

/// The same walk with a block ceiling of `budget`.
#[cfg(test)]
pub(crate) fn walk_bytes_with_budget(
    bytes: &dyn mem::HeapBytes,
    teb: Option<u64>,
    modules: &[(String, u64, u64)],
    budget: usize,
) -> DumpHeaps {
    walk_bytes_with_limits(
        bytes,
        teb,
        modules,
        &HeapWalkLimits::new().with_max_blocks(budget),
    )
}

/// The same walk over any [`mem::HeapBytes`], for the unit tests.
#[cfg(test)]
pub(crate) fn walk_bytes(
    bytes: &dyn mem::HeapBytes,
    teb: Option<u64>,
    modules: &[(String, u64, u64)],
) -> DumpHeaps {
    walk_bytes_with_limits(bytes, teb, modules, &HeapWalkLimits::new())
}

/// `(structure, field, offset)` for every offset the walker reads at
/// `width`, from its layout table. **A test hook** for the host oracle's
/// check against the host's own `ntdll` PDB, `#[doc(hidden)]`, not in
/// `rdex::facts`.
#[doc(hidden)]
pub fn layout_fields(width: HeapWidth) -> Vec<(&'static str, &'static str, u64)> {
    let mut fields = layout::table(LayoutFamily::Nt26100, width.pointer_bytes())
        .map(layout::fields)
        .unwrap_or_default();
    if width == HeapWidth::Bits64 {
        fields.extend(segment::fields());
    }
    fields
}

/// PDB-oracle hook for the exact listed ntdll identity. Unknown identities
/// return None rather than a neighboring table. Not part of rdex::facts.
#[doc(hidden)]
pub fn layout_fields_for_ntdll(
    width: HeapWidth,
    timestamp: u32,
    size_of_image: u32,
) -> Option<Vec<(&'static str, &'static str, u64)>> {
    let identity = layout::NtdllIdentity {
        version: None,
        timestamp: Some(timestamp),
        size_of_image: Some(size_of_image),
    };
    let family = identity.family(width.pointer_bytes())?;
    let mut fields = layout::fields(layout::table(family, width.pointer_bytes())?);
    if width == HeapWidth::Bits64 {
        fields.extend(segment::fields());
    }
    Some(fields)
}
