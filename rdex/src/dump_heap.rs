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
//! - A block is reported only when its header decoded with the heap's own
//!   `Encoding` key to a header whose checksum holds, and the blocks tile
//!   their segment ([`BlockProof::HeaderChecksum`]); or when its LFH
//!   subsegment validated and its bit in the subsegment's busy bitmap says
//!   so ([`BlockProof::LfhBitmap`]); or when it is on the heap's list of
//!   virtual blocks and its header decodes ([`BlockProof::VirtualAllocList`]).
//! - Everything else inside a heap is a [`HeapGap`] that says why it is not
//!   a block: uncommitted (the heap says so), not captured (the dump has no
//!   bytes), or unwalkable (a [`HeapRefusalReason`]). **A range the walker
//!   cannot prove is never reported as busy or free.**
//! - A heap whose layout this build of rdex does not know is refused as
//!   [`HeapRefusalReason::UnknownLayout`]; it is never walked with offsets
//!   that did not prove themselves on it (see `dump_heap/layout.rs`).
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
//! ([`Discovery::SignatureScan`], a weaker tier: found, not listed).
//!
//! # Bounds
//!
//! Work is linear in the captured heap bytes: every list is walked with a
//! visited set and a ceiling ([`crate::limits::MAX_HEAP_LIST_NODES`]), the
//! number of heaps, segments and blocks is capped
//! ([`crate::limits::MAX_HEAPS`], [`crate::limits::MAX_HEAP_SEGMENTS`],
//! [`crate::limits::MAX_HEAP_BLOCKS`]), and nothing is reserved from a
//! count the dump declares. The walk is cancellable through
//! [`ReadOptions`].

mod crt;
mod discover;
pub(crate) mod layout;
mod lfh;
pub(crate) mod mem;
mod nt;
mod segment;
#[cfg(test)]
mod segment_tests;
#[cfg(test)]
mod tests;

use std::fmt;

use crate::cancel::{Cancelled, ReadOptions};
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
    /// A value this reader does not know; the front end is not walked.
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
    /// A back-end block holding an LFH subsegment's user blocks; its own
    /// blocks are reported one by one with [`BlockOrigin::Lfh`].
    LfhSubsegment,
    /// A segment heap's VS subsegment; its chunks are reported one by one
    /// with [`BlockOrigin::Vs`].
    VsSubsegment,
    /// A back-end block the heap manager allocated for its own metadata
    /// (its header's flag 0x08; LFH subsegment zones, lookup lists).
    Allocator,
    /// A busy back-end block whose unused-byte count is below what any
    /// allocation leaves: the heap's own marker (measured: the last block
    /// before an uncommitted range).
    Marker,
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
    /// A block of the LFH subsegment at `subsegment` (`_HEAP_SUBSEGMENT`).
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

/// What proved a block's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum BlockProof {
    /// Its header decoded with the heap's key, its checksum held, and the
    /// blocks before it tiled the segment up to it.
    HeaderChecksum,
    /// Its subsegment validated (back-pointers, signature, decoded offsets)
    /// and its bit in the subsegment's busy bitmap.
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
}

/// One heap block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct HeapBlock {
    /// The block's first byte (its header).
    pub address: u64,
    /// The first byte the program sees (what `HeapAlloc` returned).
    pub user_address: u64,
    /// Busy: the size the program asked for. Free: the usable bytes.
    pub user_size: u64,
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
}

/// A segment of an NT heap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct HeapSegment {
    /// The segment's base (its `_HEAP_SEGMENT`).
    pub base: u64,
    /// Its first block (`FirstEntry`).
    pub first_block: u64,
    /// One past its last block (`LastValidEntry`).
    pub end: u64,
}

/// Why a range inside a heap is not a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum HeapGapKind {
    /// The heap names it uncommitted (`_HEAP_UCR_DESCRIPTOR`).
    Uncommitted,
    /// The dump does not carry these bytes.
    NotCaptured,
    /// Pages a segment heap's range descriptor says are not allocated.
    FreePages,
    /// The walker could not prove what is there.
    Unwalkable(HeapRefusalReason),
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

/// Why something could not be walked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum HeapRefusalReason {
    /// No layout family this build knows validates on the heap.
    UnknownLayout,
    /// More than one layout family validates on the heap.
    AmbiguousLayout,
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
    /// A busy block's unused-byte count is below the header or above the block.
    UnusedBytesInvalid,
    /// A block runs past its segment's end or into an uncommitted range.
    BlockPastSegmentEnd,
    /// A block's `PreviousSize` is not the size of the block before it.
    PreviousSizeMismatch,
    /// A linked list returned to a node it had already visited, or a
    /// node's back-link does not name the node before it.
    ListBroken,
    /// A ceiling in `crate::limits` was reached.
    LimitReached,
    /// A segment's own signature or back-pointer to its heap fails.
    SegmentInvalid,
    /// A virtual block's header fails to decode or its sizes disagree.
    VirtualBlockInvalid,
    /// An LFH subsegment failed validation; its back-end block is kept as
    /// internal and its blocks are not reported.
    SubsegmentInvalid,
    /// The LFH's encoding key could not be proven (no value, or more than
    /// one, is consistent with every subsegment).
    LfhKeyNotProven,
    /// A heap kind this build does not walk (the segment heap).
    UnsupportedHeapKind,
    /// The process's TEB or PEB is not in the dump or does not validate.
    NoProcessEnvironment,
    /// More than one list in `ntdll`'s data looks like the heap list.
    HeapListAmbiguous,
    /// No list in `ntdll`'s data validates as the heap list.
    HeapListNotFound,
    /// The front end has a type this reader does not know.
    UnknownFrontEnd,
    /// The segment heap's key is not the one value its page segments agree
    /// on.
    HeapKeyNotProven,
    /// A VS chunk header does not decode to a chunk that fits its
    /// subsegment and chains to the one before it.
    VsChunkInvalid,
    /// A page segment's range descriptors do not tile it.
    RangeInvalid,
    /// The segment heap's large-block tree is encoded; not read.
    LargeTreeEncoded,
}

impl fmt::Display for HeapRefusalReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            HeapRefusalReason::UnknownLayout => "no heap layout this build of rdex knows validates on this heap (signature, self-pointers, first block checksum)",
            HeapRefusalReason::AmbiguousLayout => "more than one heap layout validates on this heap",
            HeapRefusalReason::NotCaptured => "the dump does not carry the bytes this step needs",
            HeapRefusalReason::ZeroFilled => "the dump carries these bytes as zeros where the structure cannot be zero (a writer that zero-filled what it could not read)",
            HeapRefusalReason::HeaderChecksum => "a block header's checksum fails after decoding with the heap's key",
            HeapRefusalReason::BlockSizeZero => "a block header says size zero",
            HeapRefusalReason::UnusedBytesInvalid => "a busy block's unused-byte count is below its header or above its size",
            HeapRefusalReason::BlockPastSegmentEnd => "a block runs past its segment's end or into an uncommitted range",
            HeapRefusalReason::PreviousSizeMismatch => "a block's PreviousSize is not the size of the block before it",
            HeapRefusalReason::ListBroken => "a linked list revisits a node or a back-link does not match",
            HeapRefusalReason::LimitReached => "a ceiling in rdex::limits was reached",
            HeapRefusalReason::SegmentInvalid => "a segment's signature or its pointer to its heap fails",
            HeapRefusalReason::VirtualBlockInvalid => "a virtual block's header fails to decode or its sizes disagree",
            HeapRefusalReason::SubsegmentInvalid => "an LFH subsegment failed validation; its back-end block stays internal",
            HeapRefusalReason::LfhKeyNotProven => "the LFH encoding key is not the one value every subsegment admits",
            HeapRefusalReason::UnsupportedHeapKind => "a heap kind this build of rdex does not walk (the segment heap)",
            HeapRefusalReason::NoProcessEnvironment => "the process's TEB or PEB is not in the dump or does not validate",
            HeapRefusalReason::HeapListAmbiguous => "more than one list in ntdll's data validates as the heap list",
            HeapRefusalReason::HeapListNotFound => "no list in ntdll's data validates as the heap list",
            HeapRefusalReason::UnknownFrontEnd => "the heap's front end has a type this reader does not know",
            HeapRefusalReason::HeapKeyNotProven => "the segment heap key is not the one value the page segments' signatures agree on",
            HeapRefusalReason::VsChunkInvalid => "a VS chunk header does not decode to a chunk that fits and chains",
            HeapRefusalReason::RangeInvalid => "a page segment's range descriptors do not tile it",
            HeapRefusalReason::LargeTreeEncoded => "the large-block tree is encoded, which this build of rdex does not read",
        })
    }
}

/// A refusal, with the address it is about when there is one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct HeapRefusal {
    /// The address the refusal is about (a block, a list node, a heap).
    pub at: Option<u64>,
    /// Why.
    pub reason: HeapRefusalReason,
}

impl fmt::Display for HeapRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.at {
            Some(at) => write!(f, "at {at:#x}: {}", self.reason),
            None => write!(f, "{}", self.reason),
        }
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

/// A busy heap block holding a debug CRT allocation (`_CrtMemBlockHeader`),
/// recognised by its no-man's-land fill on both sides and a data size that
/// fills the block exactly.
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
    /// Its blocks, ascending by address.
    pub blocks: Vec<HeapBlock>,
    /// The ranges of its segments that are not blocks, ascending.
    pub gaps: Vec<HeapGap>,
    /// What could not be walked.
    pub refusals: Vec<HeapRefusal>,
    /// The busy blocks that hold a debug CRT allocation, ascending by
    /// block: the program's own range inside each.
    pub crt_debug_blocks: Vec<CrtDebugBlock>,
}

/// Every heap of a dump.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct DumpHeaps {
    /// The heaps, 32-bit world first, each in discovery order.
    pub heaps: Vec<Heap>,
    /// Dump-level refusals (no TEB, no heap list found), with the world they
    /// are about.
    pub refusals: Vec<(HeapWidth, HeapRefusal)>,
    /// `(address, heap index, block index)` for every block that is not
    /// internal, ascending: these never overlap, so one binary search
    /// answers [`block_at`](Self::block_at).
    index: Vec<(u64, u32, u32)>,
    /// The same for internal blocks (an LFH subsegment's container), which
    /// hold blocks of the first index.
    internal_index: Vec<(u64, u32, u32)>,
}

impl DumpHeaps {
    /// The block holding `address` (header or user bytes), and its heap: a
    /// busy, free or virtual block first, else the internal block (an LFH
    /// subsegment's container) around it.
    #[must_use]
    pub fn block_at(&self, address: u64) -> Option<(&Heap, &HeapBlock)> {
        self.find(&self.index, address)
            .or_else(|| self.find(&self.internal_index, address))
    }

    fn find(&self, index: &[(u64, u32, u32)], address: u64) -> Option<(&Heap, &HeapBlock)> {
        let upper = index.partition_point(|&(start, _, _)| start <= address);
        let &(_, h, b) = index[..upper].last()?;
        let heap = self.heaps.get(h as usize)?;
        let block = heap.blocks.get(b as usize)?;
        (address < block.end()).then_some((heap, block))
    }

    /// Every block of every heap, with its heap.
    pub fn blocks(&self) -> impl Iterator<Item = (&Heap, &HeapBlock)> {
        self.heaps
            .iter()
            .flat_map(|heap| heap.blocks.iter().map(move |block| (heap, block)))
    }

    fn build_index(&mut self) {
        let mut index = Vec::new();
        let mut internal = Vec::new();
        for (h, heap) in self.heaps.iter().enumerate() {
            for (b, block) in heap.blocks.iter().enumerate() {
                let entry = (block.address, h as u32, b as u32);
                if matches!(block.state, BlockState::Internal(_)) {
                    internal.push(entry);
                } else {
                    index.push(entry);
                }
            }
        }
        index.sort_unstable();
        internal.sort_unstable();
        self.index = index;
        self.internal_index = internal;
    }
}

/// Walk every heap the dump's process had (see the module doc).
///
/// # Errors
///
/// [`Cancelled`] when `options`' probe answers `true` before the walk is
/// done. Everything else is in the result: a heap or a world that cannot
/// be walked is a refusal inside [`DumpHeaps`], not an error.
pub fn walk_dump_heaps(
    loader: &MinidumpLoader<'_>,
    options: &ReadOptions,
) -> Result<DumpHeaps, Cancelled> {
    let memory = MinidumpMemory::new(loader.get_dump());
    let teb = loader.get_teb_address().ok();
    let modules: Vec<(String, u64, u64)> = loader.list_modules();
    let checkpoint = options.checkpoint();
    let mut result = discover::walk_all(&memory, teb, &modules, nt::initial_budget(), &checkpoint)?;
    result.build_index();
    Ok(result)
}

/// The same walk over captured regions given as `(start, bytes)`, a TEB
/// and a module list `(path, base, size)`. **A test hook** for the
/// `minidump_streams` fuzz target's heap branch (task K1), `#[doc(hidden)]`,
/// not in `rdex::facts`: a later version may rename or remove it. Overlapping
/// regions after the first are left out.
#[doc(hidden)]
pub fn walk_regions(
    regions: &[(u64, &[u8])],
    teb: Option<u64>,
    modules: &[(String, u64, u64)],
) -> DumpHeaps {
    let regions = mem::Regions::new(regions);
    let checkpoint = crate::cancel::Checkpoint::never();
    match discover::walk_all(&regions, teb, modules, nt::initial_budget(), &checkpoint) {
        Ok(mut result) => {
            result.build_index();
            result
        }
        Err(Cancelled) => DumpHeaps::default(),
    }
}

/// The same walk with a block budget of `budget` instead of
/// [`crate::limits::MAX_HEAP_BLOCKS`], for the tests of what reaching it
/// does.
#[cfg(test)]
pub(crate) fn walk_bytes_with_budget(
    bytes: &dyn mem::HeapBytes,
    teb: Option<u64>,
    modules: &[(String, u64, u64)],
    budget: usize,
) -> DumpHeaps {
    let checkpoint = crate::cancel::Checkpoint::never();
    let mut result =
        discover::walk_all(bytes, teb, modules, budget, &checkpoint).expect("no probe");
    result.build_index();
    result
}

/// The same walk over any [`mem::HeapBytes`], for the unit tests.
#[cfg(test)]
pub(crate) fn walk_bytes(
    bytes: &dyn mem::HeapBytes,
    teb: Option<u64>,
    modules: &[(String, u64, u64)],
) -> DumpHeaps {
    let options = ReadOptions::new();
    let checkpoint = options.checkpoint();
    let mut result = discover::walk_all(bytes, teb, modules, nt::initial_budget(), &checkpoint)
        .expect("no probe");
    result.build_index();
    result
}

/// `(structure, field, offset)` for every offset the walker reads at
/// `width`, from its layout table. **A test hook** for the host oracle's
/// check against the host's own `ntdll` PDB, `#[doc(hidden)]`, not in
/// `rdex::facts`.
#[doc(hidden)]
pub fn layout_fields(width: HeapWidth) -> Vec<(&'static str, &'static str, u64)> {
    let mut fields = layout::table(LayoutFamily::Nt26200, width.pointer_bytes())
        .map(layout::fields)
        .unwrap_or_default();
    if width == HeapWidth::Bits64 {
        fields.extend(segment::fields());
    }
    fields
}
