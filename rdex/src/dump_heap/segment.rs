//! The segment heap (`_SEGMENT_HEAP`, signature `0xDDEEDDEE`), 64-bit,
//! Windows 10.0.26200 (task K1, step 4).
//!
//! # What is walked
//!
//! A segment heap carves its memory into page segments (`_HEAP_PAGE_SEGMENT`,
//! 256 units of 4 KiB or 64 KiB, one list per `_HEAP_SEG_CONTEXT`), and
//! each segment's page-range descriptors tile it: a range is a block of its
//! own (the back end's large-in-segment allocations), an LFH subsegment, a
//! VS subsegment, or free pages. Allocations too large for a segment are on
//! the heap's large-block tree. The walk reads the descriptors' tiling, the
//! VS chunks' headers, the LFH subsegments' bitmaps and delay-free lists,
//! and the tree.
//!
//! # The two keys, without a PDB
//!
//! Both secrets live in `ntdll!RtlpHpHeapGlobals`, which is not exported.
//!
//! * **`HeapKey`**: every page segment's `Signature` is
//!   `segment ^ context ^ HeapKey` (`context` the
//!   `_HEAP_SEG_CONTEXT` holding its list; measured on this host's x64
//!   `ntdll` against the PDB's `RtlpHpHeapGlobals.HeapKey`), so each segment
//!   yields the key; the one most segments of the world yield (at least two
//!   agreeing when there are two or more) is accepted, and every VS chunk
//!   header is then decoded with it (`HeaderBits ^ chunk ^ HeapKey`) and
//!   must chain.
//! * **`LfhKey`** (its low 32 bits): an LFH subsegment's `BlockOffsets` is
//!   `(BlockSize | FirstBlockOffset << 16) ^ LfhKey ^ (subsegment >> 12)`.
//!   Each subsegment admits the keys that decode to offsets it can hold
//!   (a multiple of 16 for both, the first block after the header and its
//!   bitmap, every block inside the range); the key is the one candidate of
//!   the most constrained subsegment that every other subsegment admits,
//!   and it must be unique.
//!
//! A 32-bit segment heap is refused by name: none was found in either
//! owner dump or in a WOW64 witness built with the segment-heap manifest
//! (its 32-bit heaps stay NT heaps), so there is no ground truth for one.

use std::collections::HashMap;

use super::mem::{HeapBytes, Reader};
use super::nt::{self, Claims};
use super::{
    BlockOrigin, BlockProof, BlockState, Heap, HeapBlock, HeapGap, HeapGapKind, HeapKind,
    HeapRefusal, HeapRefusalReason, HeapSegment, HeapWidth, InternalKind, LayoutFamily,
};
use crate::cancel::{Cancelled, Checkpoint, PER_READ};
use crate::limits::{MAX_HEAP_LIST_NODES, MAX_HEAP_SEGMENTS, MAX_LFH_KEY_CANDIDATES};

/// `_SEGMENT_HEAP` and its parts, x64, 10.0.26200 (`ntdll.pdb`; held to the
/// host's PDB by `tests/heap_host_oracle.rs`).
pub(crate) mod x64 {
    pub const SIGNATURE: u64 = 0x10;
    pub const LARGE_ROOT: u64 = 0x48;
    pub const LARGE_ENCODED: u64 = 0x50;
    pub const SEG_CONTEXTS: u64 = 0x140;
    pub const SEG_CONTEXT_SIZE: u64 = 0xc0;
    pub const CTX_UNIT_SHIFT: u64 = 0x08;
    pub const CTX_FIRST_DESCRIPTOR: u64 = 0x0a;
    pub const CTX_HEAP: u64 = 0x38;
    pub const CTX_SEGMENT_LIST: u64 = 0x48;
    pub const PAGE_SEGMENT_SIGNATURE: u64 = 0x10;
    pub const DESCRIPTOR_SIZE: u64 = 0x20;
    pub const DESCRIPTOR_UNUSED_BYTES: u64 = 0x04;
    pub const DESCRIPTOR_RANGE_FLAGS: u64 = 0x18;
    pub const DESCRIPTOR_UNIT_OFFSET: u64 = 0x1a;
    pub const DESCRIPTOR_UNIT_SIZE: u64 = 0x1f;
    pub const VS_SUBSEGMENT_SIZE: u64 = 0x28;
    pub const VS_SUBSEGMENT_SIZE_FIELD: u64 = 0x20;
    pub const VS_CHUNK_HEADER: u64 = 0x10;
    pub const VS_ALLOCATED_BITS: u64 = 0x08;
    pub const LFH_STATE: u64 = 0x10;
    pub const LFH_DELAY_FREE_COUNT: u64 = 0x12;
    pub const LFH_BLOCK_COUNT: u64 = 0x22;
    pub const LFH_BLOCK_OFFSETS: u64 = 0x28;
    pub const LFH_BLOCK_BITMAP: u64 = 0x40;
    pub const LARGE_VIRTUAL_ADDRESS: u64 = 0x18;
    pub const LARGE_PAGES: u64 = 0x20;
}

/// Every `(structure, field, offset)` of [`x64`] that names a PDB field.
pub(crate) fn fields() -> Vec<(&'static str, &'static str, u64)> {
    use x64::*;
    vec![
        ("_SEGMENT_HEAP", "Signature", SIGNATURE),
        ("_SEGMENT_HEAP", "LargeAllocMetadata", LARGE_ROOT),
        ("_SEGMENT_HEAP", "SegContexts", SEG_CONTEXTS),
        ("_HEAP_SEG_CONTEXT", "sizeof", SEG_CONTEXT_SIZE),
        ("_HEAP_SEG_CONTEXT", "UnitShift", CTX_UNIT_SHIFT),
        (
            "_HEAP_SEG_CONTEXT",
            "FirstDescriptorIndex",
            CTX_FIRST_DESCRIPTOR,
        ),
        ("_HEAP_SEG_CONTEXT", "Heap", CTX_HEAP),
        ("_HEAP_SEG_CONTEXT", "SegmentListHead", CTX_SEGMENT_LIST),
        ("_HEAP_PAGE_SEGMENT", "Signature", PAGE_SEGMENT_SIGNATURE),
        ("_HEAP_PAGE_RANGE_DESCRIPTOR", "sizeof", DESCRIPTOR_SIZE),
        (
            "_HEAP_PAGE_RANGE_DESCRIPTOR",
            "UnusedBytes",
            DESCRIPTOR_UNUSED_BYTES,
        ),
        (
            "_HEAP_PAGE_RANGE_DESCRIPTOR",
            "RangeFlags",
            DESCRIPTOR_RANGE_FLAGS,
        ),
        (
            "_HEAP_PAGE_RANGE_DESCRIPTOR",
            "UnitOffset",
            DESCRIPTOR_UNIT_OFFSET,
        ),
        (
            "_HEAP_PAGE_RANGE_DESCRIPTOR",
            "UnitSize",
            DESCRIPTOR_UNIT_SIZE,
        ),
        ("_HEAP_VS_SUBSEGMENT", "sizeof", VS_SUBSEGMENT_SIZE),
        ("_HEAP_VS_SUBSEGMENT", "Size", VS_SUBSEGMENT_SIZE_FIELD),
        ("_HEAP_VS_CHUNK_HEADER", "sizeof", VS_CHUNK_HEADER),
        (
            "_HEAP_VS_CHUNK_HEADER",
            "AllocatedChunkBits",
            VS_ALLOCATED_BITS,
        ),
        ("_HEAP_LFH_SUBSEGMENT", "State", LFH_STATE),
        ("_HEAP_LFH_SUBSEGMENT", "BlockCount", LFH_BLOCK_COUNT),
        ("_HEAP_LFH_SUBSEGMENT", "BlockOffsets", LFH_BLOCK_OFFSETS),
        ("_HEAP_LFH_SUBSEGMENT", "BlockBitmap", LFH_BLOCK_BITMAP),
        (
            "_HEAP_LARGE_ALLOC_DATA",
            "VirtualAddress",
            LARGE_VIRTUAL_ADDRESS,
        ),
        ("_HEAP_LARGE_ALLOC_DATA", "ExtraPresent", LARGE_PAGES),
    ]
}

/// Descriptors per page segment.
const DESCRIPTORS: u64 = 256;

/// `RangeFlags`: measured on this host (committed 0x01, allocated 0x02,
/// VS 0x04, subsegment 0x08).
const RANGE_BLOCK: u8 = 0x03;
const RANGE_LFH: u8 = 0x0b;
const RANGE_VS: u8 = 0x0f;
const RANGE_ALLOCATED: u8 = 0x02;

/// One page segment to walk.
#[derive(Debug, Clone, Copy)]
struct PageSegment {
    heap: usize,
    context: u64,
    base: u64,
    unit_shift: u32,
    first_descriptor: u64,
}

/// An LFH subsegment of a segment heap.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LfhRange {
    heap: usize,
    segment: u32,
    address: u64,
    bytes: u64,
    count: u64,
    /// `BlockOffsets ^ (address >> 12)`: the key XOR the true offsets.
    masked: u32,
}

impl LfhRange {
    /// A subsegment as data, for the tests.
    #[cfg(test)]
    pub(crate) fn for_test(address: u64, bytes: u64, count: u64, masked: u32) -> Self {
        LfhRange {
            heap: 0,
            segment: 0,
            address,
            bytes,
            count,
            masked,
        }
    }

    /// The first block can start no earlier than this: the header and its
    /// bitmap (one `u64` per 32 blocks).
    fn min_first(&self) -> u64 {
        x64::LFH_BLOCK_BITMAP + self.count.div_ceil(32) * 8
    }

    /// Whether `key` decodes this subsegment to offsets it can hold.
    pub(crate) fn admits(&self, key: u32) -> bool {
        let decoded = self.masked ^ key;
        let size = u64::from(decoded & 0xffff);
        let first = u64::from(decoded >> 16);
        size != 0
            && size % 16 == 0
            && first % 16 == 0
            && first >= self.min_first()
            && first + self.count * size <= self.bytes
    }

    /// How many offsets this subsegment admits, before any key: the cost
    /// of enumerating its candidates.
    pub(crate) fn candidate_count(&self) -> u64 {
        if self.count == 0 {
            return u64::MAX;
        }
        let mut total = 0u64;
        let mut size = 16;
        while self.min_first() + self.count * size <= self.bytes && size <= 0xffff {
            total += (self.bytes - self.count * size - self.min_first()) / 16 + 1;
            size += 16;
        }
        total
    }

    /// Every key this subsegment admits.
    pub(crate) fn candidates(&self) -> Vec<u32> {
        let mut out = Vec::new();
        let mut size = 16u64;
        while self.min_first() + self.count * size <= self.bytes && size <= 0xffff {
            let mut first = self.min_first().div_ceil(16) * 16;
            while first + self.count * size <= self.bytes && first <= 0xffff {
                out.push(self.masked ^ ((first as u32) << 16 | size as u32));
                first += 16;
            }
            size += 16;
        }
        out
    }
}

/// The LFH key every subsegment admits, from the most constrained one's
/// candidates; `None` when there is none, or more than one.
pub(crate) fn derive_lfh_key(ranges: &[LfhRange]) -> Option<u32> {
    derive_lfh_key_capped(ranges, MAX_LFH_KEY_CANDIDATES)
}

/// [`derive_lfh_key`] with the candidate cap as an argument (the tests
/// reach it without 65,536 candidates).
pub(crate) fn derive_lfh_key_capped(ranges: &[LfhRange], cap: u64) -> Option<u32> {
    let seed = ranges.iter().min_by_key(|r| r.candidate_count())?;
    if seed.candidate_count() > cap {
        return None;
    }
    let mut survivors = seed
        .candidates()
        .into_iter()
        .filter(|&key| ranges.iter().all(|r| r.admits(key)));
    let key = survivors.next()?;
    survivors.all(|other| other == key).then_some(key)
}

/// The heap key most page segments yield: unique, and agreed by two when
/// there are two or more.
pub(crate) fn derive_heap_key(votes: &[u64]) -> Option<u64> {
    let mut count: HashMap<u64, usize> = HashMap::new();
    for &key in votes {
        *count.entry(key).or_default() += 1;
    }
    let mut ranked: Vec<(usize, u64)> = count.into_iter().map(|(k, n)| (n, k)).collect();
    ranked.sort_unstable_by(|a, b| b.cmp(a));
    let &(best, key) = ranked.first()?;
    let unique = ranked.get(1).is_none_or(|&(second, _)| second < best);
    (unique && (best >= 2 || votes.len() == 1)).then_some(key)
}

fn refuse(heap: &mut Heap, at: Option<u64>, reason: HeapRefusalReason) {
    heap.refusals.push(HeapRefusal { at, reason });
}

/// Walk every segment heap among `heaps`.
pub(crate) fn walk_segment_heaps(
    bytes: &dyn HeapBytes,
    heaps: &mut [Heap],
    budget: &mut usize,
    claims: &mut Claims,
    checkpoint: &Checkpoint<'_>,
) -> Result<(), Cancelled> {
    let r = Reader::new(bytes, 8);
    let mut segments: Vec<PageSegment> = Vec::new();
    for (index, heap) in heaps.iter_mut().enumerate() {
        if heap.kind != HeapKind::Segment {
            continue;
        }
        if heap.width == HeapWidth::Bits32 {
            refuse(
                heap,
                Some(heap.base),
                HeapRefusalReason::UnsupportedHeapKind,
            );
            continue;
        }
        let base = heap.base;
        let mut valid = true;
        let mut mine = Vec::new();
        for c in 0..2u64 {
            let Some(context) = Reader::at(base, x64::SEG_CONTEXTS + c * x64::SEG_CONTEXT_SIZE)
            else {
                valid = false;
                break;
            };
            let shift = r.u8(context.saturating_add(x64::CTX_UNIT_SHIFT));
            let first = r.u8(context.saturating_add(x64::CTX_FIRST_DESCRIPTOR));
            let owner = r.ptr_at(context, x64::CTX_HEAP);
            let (Some(shift), Some(first), Some(owner)) = (shift, first, owner) else {
                valid = false;
                break;
            };
            if owner != base || !(12..=20).contains(&shift) || u64::from(first) >= DESCRIPTORS {
                valid = false;
                break;
            }
            let Some(head) = Reader::at(context, x64::CTX_SEGMENT_LIST) else {
                valid = false;
                break;
            };
            let (nodes, refusal) =
                nt::walk_list(&r, head, MAX_HEAP_SEGMENTS.min(MAX_HEAP_LIST_NODES), claims);
            heap.refusals.extend(refusal);
            for node in nodes {
                mine.push(PageSegment {
                    heap: index,
                    context,
                    base: node,
                    unit_shift: u32::from(shift),
                    first_descriptor: u64::from(first),
                });
            }
        }
        if !valid {
            refuse(heap, Some(base), HeapRefusalReason::UnknownLayout);
            continue;
        }
        heap.layout = Some(LayoutFamily::Segment26200);
        segments.extend(mine);
    }
    if segments.is_empty() {
        return Ok(());
    }
    checkpoint.check()?;
    // The heap key, from every segment's signature.
    let votes: Vec<u64> = segments
        .iter()
        .filter_map(|s| {
            r.u64(s.base.checked_add(x64::PAGE_SEGMENT_SIGNATURE)?)
                .map(|signature| signature ^ s.base ^ s.context)
        })
        .collect();
    let Some(heap_key) = derive_heap_key(&votes) else {
        for heap in heaps
            .iter_mut()
            .filter(|h| h.layout == Some(LayoutFamily::Segment26200))
        {
            refuse(heap, None, HeapRefusalReason::HeapKeyNotProven);
        }
        return Ok(());
    };
    // Each segment's ranges, by its descriptors' tiling.
    let mut stride = checkpoint.stride(PER_READ);
    let mut lfh_ranges: Vec<LfhRange> = Vec::new();
    let mut vs_ranges: Vec<(usize, u32, u64, u64)> = Vec::new();
    for segment in &segments {
        if stride.tick() {
            checkpoint.check()?;
        }
        let heap = &mut heaps[segment.heap];
        let signature = r.u64(segment.base.saturating_add(x64::PAGE_SEGMENT_SIGNATURE));
        if signature != Some(segment.base ^ segment.context ^ heap_key) {
            refuse(heap, Some(segment.base), HeapRefusalReason::SegmentInvalid);
            continue;
        }
        let unit = 1u64 << segment.unit_shift;
        let Some(end) = segment.base.checked_add(DESCRIPTORS * unit) else {
            refuse(heap, Some(segment.base), HeapRefusalReason::SegmentInvalid);
            continue;
        };
        if !claims.claim_range(segment.base, end) {
            refuse(heap, Some(segment.base), HeapRefusalReason::SegmentInvalid);
            continue;
        }
        let index = heap.segments.len() as u32;
        heap.segments.push(HeapSegment {
            base: segment.base,
            first_block: segment.base + segment.first_descriptor * unit,
            end,
        });
        let mut i = segment.first_descriptor;
        while i < DESCRIPTORS {
            let descriptor = segment.base + i * x64::DESCRIPTOR_SIZE;
            let range = segment.base + i * unit;
            let (Some(flags), Some(units), Some(offset)) = (
                r.u8(descriptor + x64::DESCRIPTOR_RANGE_FLAGS),
                r.u8(descriptor + x64::DESCRIPTOR_UNIT_SIZE),
                r.u8(descriptor + x64::DESCRIPTOR_UNIT_OFFSET),
            ) else {
                refuse(heap, Some(descriptor), HeapRefusalReason::NotCaptured);
                heap.gaps.push(HeapGap {
                    start: range,
                    end,
                    kind: HeapGapKind::NotCaptured,
                });
                break;
            };
            let units = u64::from(units);
            if units == 0 || offset != 0 || i + units > DESCRIPTORS {
                refuse(heap, Some(descriptor), HeapRefusalReason::RangeInvalid);
                heap.gaps.push(HeapGap {
                    start: range,
                    end,
                    kind: HeapGapKind::Unwalkable(HeapRefusalReason::RangeInvalid),
                });
                break;
            }
            let size = units * unit;
            let push = |heap: &mut Heap, block: HeapBlock, budget: &mut usize| {
                if *budget > 0 {
                    heap.blocks.push(block);
                    *budget -= 1;
                    true
                } else {
                    false
                }
            };
            match flags {
                RANGE_BLOCK => {
                    let unused = r
                        .u32(descriptor + x64::DESCRIPTOR_UNUSED_BYTES)
                        .map(u64::from)
                        .filter(|&u| u <= size);
                    match unused {
                        Some(unused) => {
                            let block = HeapBlock {
                                address: range,
                                user_address: range,
                                user_size: size - unused,
                                block_size: size,
                                state: BlockState::Busy,
                                origin: BlockOrigin::PageRange { segment: index },
                                proof: BlockProof::PageRangeDescriptor,
                            };
                            if !push(heap, block, budget) {
                                refuse(heap, Some(range), HeapRefusalReason::LimitReached);
                            }
                        }
                        None => refuse(heap, Some(descriptor), HeapRefusalReason::RangeInvalid),
                    }
                }
                RANGE_LFH | RANGE_VS => {
                    let kind = if flags == RANGE_LFH {
                        InternalKind::LfhSubsegment
                    } else {
                        InternalKind::VsSubsegment
                    };
                    let block = HeapBlock {
                        address: range,
                        user_address: range,
                        user_size: size,
                        block_size: size,
                        state: BlockState::Internal(kind),
                        origin: BlockOrigin::PageRange { segment: index },
                        proof: BlockProof::PageRangeDescriptor,
                    };
                    if !push(heap, block, budget) {
                        refuse(heap, Some(range), HeapRefusalReason::LimitReached);
                    } else if flags == RANGE_VS {
                        vs_ranges.push((segment.heap, index, range, size));
                    } else {
                        let count = r.u16(range + x64::LFH_BLOCK_COUNT).map(u64::from);
                        let encoded = r.u32(range + x64::LFH_BLOCK_OFFSETS);
                        match (count, encoded) {
                            (Some(count), Some(encoded)) if count > 0 => {
                                lfh_ranges.push(LfhRange {
                                    heap: segment.heap,
                                    segment: index,
                                    address: range,
                                    bytes: size,
                                    count,
                                    masked: encoded ^ ((range >> 12) as u32),
                                })
                            }
                            _ => refuse(heap, Some(range), HeapRefusalReason::SubsegmentInvalid),
                        }
                    }
                }
                _ if flags & RANGE_ALLOCATED == 0 => heap.gaps.push(HeapGap {
                    start: range,
                    end: range + size,
                    kind: HeapGapKind::FreePages,
                }),
                _ => heap.gaps.push(HeapGap {
                    start: range,
                    end: range + size,
                    kind: HeapGapKind::Uncommitted,
                }),
            }
            i += units;
        }
    }
    for &(heap_index, segment, range, size) in &vs_ranges {
        checkpoint.check()?;
        walk_vs(
            &r,
            &mut heaps[heap_index],
            segment,
            range,
            size,
            heap_key,
            budget,
            &mut stride,
        );
    }
    // The LFH key, from every LFH subsegment of the world.
    if !lfh_ranges.is_empty() {
        match derive_lfh_key(&lfh_ranges) {
            Some(key) => {
                for range in &lfh_ranges {
                    if stride.tick() {
                        checkpoint.check()?;
                    }
                    walk_lfh(&r, &mut heaps[range.heap], range, key, budget);
                }
            }
            None => {
                for range in &lfh_ranges {
                    refuse(
                        &mut heaps[range.heap],
                        Some(range.address),
                        HeapRefusalReason::LfhKeyNotProven,
                    );
                }
            }
        }
    }
    for heap in heaps
        .iter_mut()
        .filter(|h| h.layout == Some(LayoutFamily::Segment26200))
    {
        walk_large(&r, heap, budget, claims);
    }
    Ok(())
}

/// A VS subsegment's chunks: each header decoded with the heap key and
/// chained by its previous size.
#[allow(clippy::too_many_arguments)]
fn walk_vs(
    r: &Reader<'_>,
    heap: &mut Heap,
    segment: u32,
    range: u64,
    size: u64,
    heap_key: u64,
    budget: &mut usize,
    stride: &mut crate::cancel::Stride<'_, '_>,
) {
    // The chunks start after the subsegment header and run for its `Size`
    // (16-byte units, counted from there): measured, a 17-page range whose
    // chunks end at its sixteenth page.
    let mut chunk = range + x64::VS_SUBSEGMENT_SIZE.div_ceil(16) * 16;
    let Some(units) = r.u16(range + x64::VS_SUBSEGMENT_SIZE_FIELD) else {
        refuse(heap, Some(range), HeapRefusalReason::NotCaptured);
        return;
    };
    let end = chunk + u64::from(units) * 16;
    if end > range + size {
        refuse(heap, Some(range), HeapRefusalReason::SubsegmentInvalid);
        return;
    }
    let mut previous: Option<u64> = None;
    let fail = |heap: &mut Heap, at: u64, reason: HeapRefusalReason| {
        refuse(heap, Some(at), reason);
        heap.gaps.push(HeapGap {
            start: at,
            end,
            kind: if reason == HeapRefusalReason::NotCaptured {
                HeapGapKind::NotCaptured
            } else {
                HeapGapKind::Unwalkable(reason)
            },
        });
    };
    while chunk < end {
        if stride.tick() {
            return;
        }
        let Some(bits) = r.u64(chunk) else {
            fail(heap, chunk, HeapRefusalReason::NotCaptured);
            return;
        };
        let decoded = bits ^ chunk ^ heap_key;
        let units = (decoded >> 16) & 0xffff;
        let previous_units = (decoded >> 32) & 0xffff;
        let allocated = (decoded >> 48) & 0xff;
        let chunk_size = units * 16;
        if units == 0
            || allocated > 1
            || decoded >> 56 != 0
            || chunk + chunk_size > end
            || previous.is_some_and(|p| p != previous_units)
        {
            fail(heap, chunk, HeapRefusalReason::VsChunkInvalid);
            return;
        }
        if *budget == 0 {
            fail(heap, chunk, HeapRefusalReason::LimitReached);
            return;
        }
        let header = x64::VS_CHUNK_HEADER;
        let (state, user_size) = if allocated == 1 {
            let Some(chunk_bits) = r.u32(chunk + x64::VS_ALLOCATED_BITS) else {
                fail(heap, chunk, HeapRefusalReason::NotCaptured);
                return;
            };
            if chunk_bits & (1 << 9) != 0 {
                // SkipDuringWalk: the heap's own chunk.
                (
                    BlockState::Internal(InternalKind::Allocator),
                    chunk_size.saturating_sub(header),
                )
            } else {
                let unused = if chunk_bits & (1 << 8) != 0 {
                    match r.u16(chunk + chunk_size - 2) {
                        Some(info) if info & 0x8000 != 0 => 1,
                        Some(info) => u64::from(info & 0x1fff),
                        None => {
                            fail(heap, chunk, HeapRefusalReason::NotCaptured);
                            return;
                        }
                    }
                } else {
                    0
                };
                if unused + header > chunk_size {
                    fail(heap, chunk, HeapRefusalReason::UnusedBytesInvalid);
                    return;
                }
                (BlockState::Busy, chunk_size - header - unused)
            }
        } else {
            (BlockState::Free, chunk_size.saturating_sub(header))
        };
        heap.blocks.push(HeapBlock {
            address: chunk,
            user_address: chunk + header,
            user_size,
            block_size: chunk_size,
            state,
            origin: BlockOrigin::Vs { subsegment: range },
            proof: BlockProof::VsChunkHeader,
        });
        *budget -= 1;
        let _ = segment;
        previous = Some(units);
        chunk += chunk_size;
    }
}

/// An LFH subsegment's blocks: busy by its bitmap, unless on its
/// delay-free list (freed by the program, not yet returned to the bitmap).
fn walk_lfh(r: &Reader<'_>, heap: &mut Heap, range: &LfhRange, key: u32, budget: &mut usize) {
    let decoded = range.masked ^ key;
    let block_size = u64::from(decoded & 0xffff);
    let first = u64::from(decoded >> 16);
    if !range.admits(key) {
        refuse(
            heap,
            Some(range.address),
            HeapRefusalReason::SubsegmentInvalid,
        );
        return;
    }
    let words = range.count.div_ceil(32);
    let Some(bitmap) = r.slice(range.address + x64::LFH_BLOCK_BITMAP, words * 8) else {
        refuse(heap, Some(range.address), HeapRefusalReason::NotCaptured);
        return;
    };
    let word = |i: u64| -> u64 {
        let at = (i / 32 * 8) as usize;
        u64::from_le_bytes(bitmap[at..at + 8].try_into().unwrap_or([0; 8]))
    };
    let busy = |i: u64| (word(i) >> (i % 32)) & 1 == 1;
    let has_unused = |i: u64| (word(i) >> (32 + i % 32)) & 1 == 1;
    // The delay-free list: indices + 1, linked through each block's first
    // `u16`, `DelayFreeCount` long, ending in 0.
    let (Some(mut link), Some(delayed_count)) = (
        r.u16(range.address + x64::LFH_STATE),
        r.u16(range.address + x64::LFH_DELAY_FREE_COUNT),
    ) else {
        refuse(heap, Some(range.address), HeapRefusalReason::NotCaptured);
        return;
    };
    let mut delayed = std::collections::HashSet::new();
    let mut hops = 0usize;
    while link != 0 {
        hops += 1;
        let index = u64::from(link) - 1;
        // Longer than its count, past the blocks, a block not busy, or one
        // already on the list: the hop count also bounds the loop on its own.
        if hops > usize::from(delayed_count)
            || index >= range.count
            || !busy(index)
            || !delayed.insert(index)
        {
            refuse(heap, Some(range.address), HeapRefusalReason::ListBroken);
            return;
        }
        let Some(next) = r.u16(range.address + first + index * block_size) else {
            refuse(heap, Some(range.address), HeapRefusalReason::NotCaptured);
            return;
        };
        link = next;
    }
    if delayed.len() != usize::from(delayed_count) {
        refuse(heap, Some(range.address), HeapRefusalReason::ListBroken);
        return;
    }
    let mut blocks = Vec::new();
    for i in 0..range.count {
        if *budget == blocks.len() {
            refuse(heap, Some(range.address), HeapRefusalReason::LimitReached);
            return;
        }
        let address = range.address + first + i * block_size;
        let (state, user_size) = if busy(i) && !delayed.contains(&i) {
            let unused = if has_unused(i) {
                match r.u16(address + block_size - 2) {
                    Some(info) if info & 0x8000 != 0 => 1,
                    Some(info) => u64::from(info & 0x3ff),
                    None => {
                        refuse(heap, Some(range.address), HeapRefusalReason::NotCaptured);
                        return;
                    }
                }
            } else {
                0
            };
            if unused > block_size {
                refuse(heap, Some(address), HeapRefusalReason::UnusedBytesInvalid);
                return;
            }
            (BlockState::Busy, block_size - unused)
        } else {
            (BlockState::Free, block_size)
        };
        blocks.push(HeapBlock {
            address,
            user_address: address,
            user_size,
            block_size,
            state,
            origin: BlockOrigin::Lfh {
                subsegment: range.address,
            },
            proof: BlockProof::LfhBitmap,
        });
    }
    *budget -= blocks.len();
    let _ = range.segment;
    heap.blocks.extend(blocks);
}

/// The large-block tree (`LargeAllocMetadata`, an `_RTL_RB_TREE` of
/// `_HEAP_LARGE_ALLOC_DATA`). An encoded tree is refused by name: none was
/// seen on this host, so its encoding has no ground truth here.
fn walk_large(r: &Reader<'_>, heap: &mut Heap, budget: &mut usize, claims: &mut Claims) {
    let base = heap.base;
    let (Some(root), Some(encoded)) = (
        r.ptr_at(base, x64::LARGE_ROOT),
        r.ptr_at(base, x64::LARGE_ENCODED),
    ) else {
        refuse(heap, Some(base), HeapRefusalReason::NotCaptured);
        return;
    };
    if encoded & 1 != 0 {
        refuse(heap, Some(base), HeapRefusalReason::LargeTreeEncoded);
        return;
    }
    let mut stack = vec![root];
    let mut visited = 0usize;
    while let Some(node) = stack.pop() {
        if node == 0 {
            continue;
        }
        // A node met twice, here or on another list of the walk, is claimed
        // already.
        visited += 1;
        if visited > MAX_HEAP_LIST_NODES || !claims.claim_node(node) {
            refuse(heap, Some(node), HeapRefusalReason::ListBroken);
            return;
        }
        let (Some(left), Some(right), Some(va), Some(pages)) = (
            r.ptr(node),
            r.ptr_at(node, 8),
            r.ptr_at(node, x64::LARGE_VIRTUAL_ADDRESS),
            r.ptr_at(node, x64::LARGE_PAGES),
        ) else {
            refuse(heap, Some(node), HeapRefusalReason::NotCaptured);
            return;
        };
        let address = va & !0xffff;
        let unused = va & 0xffff;
        let size = (pages >> 12).saturating_mul(0x1000);
        if size == 0 || unused > size || address == 0 {
            refuse(heap, Some(node), HeapRefusalReason::VirtualBlockInvalid);
            continue;
        }
        if *budget == 0 {
            refuse(heap, Some(node), HeapRefusalReason::LimitReached);
            return;
        }
        heap.blocks.push(HeapBlock {
            address,
            user_address: address,
            user_size: size - unused,
            block_size: size,
            state: BlockState::Busy,
            origin: BlockOrigin::Large,
            proof: BlockProof::LargeAllocTree,
        });
        *budget -= 1;
        stack.push(left);
        stack.push(right);
    }
}
