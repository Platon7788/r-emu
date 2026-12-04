//! The LFH front end of an NT heap: its subsegments, found in the back
//! end's own blocks, and their blocks, by the subsegment's busy bitmap.
//!
//! # Finding a subsegment
//!
//! An LFH subsegment's user blocks are one back-end block the heap manager
//! allocated for itself. Its first bytes are a `_HEAP_USERDATA_HEADER`
//! (signature `0xF0E0D0C0`) naming its `_HEAP_SUBSEGMENT`, which names the
//! user blocks back, and whose `LocalInfo -> LocalData -> LowFragHeap` is
//! the heap's own `FrontEndHeap`. All of that must hold; the back-end block
//! is then `Internal(LfhSubsegment)`, a container, whether or not its blocks
//! can be walked.
//!
//! # The encoding key, without a PDB
//!
//! Where the blocks start and how far apart they are is in
//! `EncodedOffsets`, a `u32` stored as
//! `(FirstAllocationOffset | BlockStride << 16) ^ UserBlocks ^ LowFragHeap ^ RtlpLFHKey`
//! (low 32 bits of each; measured on this host's x86 and x64 `ntdll`
//! against the key at the PDB's `RtlpLFHKey`). The key is a secret in
//! `ntdll`'s data and is not exported. But the stride is known (the
//! subsegment's `BlockSize`) and the first allocation offset follows from
//! the header and its bitmap (`Sub::first_offset`), so each subsegment
//! yields one key (one *vote*). **The key accepted is the one most
//! subsegments of the world yield, when no other key has as many votes and
//! it has at least two** (`derive_key`); a subsegment whose first offset
//! does not follow the rule (measured: a 352-block x86 subsegment in an
//! owner's dump) then still decodes with the key the others proved.
//!
//! A key with **one vote** (a world with one subsegment) is accepted only
//! with a second, independent proof (review I2): a subsegment whose every
//! block's `SubSegmentCode` decodes under it (below), an equation the
//! `EncodedOffsets` vote does not share (it holds the heap's base, not the
//! LFH's, and each block's own address). Until K1 fix round 2 the second
//! proof was a free slot carrying the bare mark `0x80`, which refused a
//! fully busy subsegment for nothing. Otherwise it is
//! [`HeapRefusalReason::LfhKeyNotProven`], and the subsegments' blocks are
//! not reported.
//!
//! # Every block, its own proof
//!
//! Each block's header is checked under the key, in both widths, busy and
//! free (measured: every NT LFH block of the five witnesses and of both
//! owner dumps): its `SubSegmentCode` (the first four of the header's
//! eight encoded bytes) is
//! `((header - UserBlocks) >> s) << 16 ^ (header >> s) ^ heap ^ RtlpLFHKey`
//! (`s` 3 for x86, 4 for x64; low 32 bits), so the header decodes back to
//! its own offset in its own subsegment; and its unused-byte field carries
//! the mark `0x80`. A block that fails either refuses its subsegment.
//!
//! A freed block waiting on the subsegment's `DelayFreeList` keeps its busy
//! bit while its header already carries the bare mark: it is free, as
//! `HeapWalk` lists it (measured 2026-12-04 on an x64 witness's dump).
//!
//! An intersection of key *sets* (every legal first offset per subsegment)
//! was tried first and does not work: `EncodedOffsets ^ UserBlocks` is the
//! same for nearly every subsegment of a world, so the sets overlap almost
//! entirely (measured, task K1).

use super::discover::Walk;
use super::layout::{self, NtLayout, USERDATA_SIGNATURE};
use super::mem::{HeapBytes, Reader};
use super::{
    BlockOrigin, BlockProof, BlockState, FrontEnd, Heap, HeapBlock, HeapRefusal, HeapRefusalReason,
    HeapWidth, InternalKind,
};
use crate::cancel::{Cancelled, PER_READ};

/// The bit every LFH block header sets in its unused-byte field.
const LFH_HEADER_MARK: u8 = 0x80;

/// One LFH subsegment found in a back-end block.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Sub {
    pub heap: usize,
    pub heap_base: u64,
    pub layout: &'static NtLayout,
    pub user_blocks: u64,
    pub container_end: u64,
    pub subsegment: u64,
    pub lfh: u64,
    pub block_units: u16,
    pub block_count: u16,
    pub encoded: u32,
}

impl Sub {
    fn stride(&self) -> u64 {
        u64::from(self.block_units) * self.layout.granularity
    }

    /// `EncodedOffsets ^ UserBlocks ^ LowFragHeap`: the key XOR the true
    /// offsets.
    fn masked(&self) -> u32 {
        self.encoded ^ (self.user_blocks as u32) ^ (self.lfh as u32)
    }

    /// Where the first block starts: after the header and its busy bitmap,
    /// the bitmap rounded up to whole pointer-sized words and the whole
    /// rounded up to the block unit (measured on this host's x86 and x64
    /// heaps against the PDB's `RtlpLFHKey`: 0x20 and 0x28 for x86 counts up
    /// to 32 and up to 64, 0x40 for x64 counts up to 64).
    pub(crate) fn first_offset(&self) -> u64 {
        let word = self.layout.ptr;
        let bitmap = u64::from(self.block_count).div_ceil(8).div_ceil(word) * word;
        let unit = self.layout.granularity;
        (self.layout.ud_bitmap_data + bitmap).div_ceil(unit) * unit
    }

    /// The key this subsegment yields: its offsets known, the encoding
    /// solved for the key.
    fn key(&self) -> Option<u32> {
        let stride = self.stride();
        let first = self.first_offset();
        (stride <= 0xffff && first <= 0xffff)
            .then(|| self.masked() ^ ((first as u32) | ((stride as u32) << 16)))
    }

    /// Whether the `SubSegmentCode` of the block whose header is at
    /// `address` decodes, under `key`, to the block's own offset in this
    /// subsegment (see the module doc).
    pub(crate) fn code_holds(&self, code: u32, address: u64, key: u32) -> bool {
        let shift = self.layout.granularity.trailing_zeros();
        let offset = address.wrapping_sub(self.user_blocks) >> shift;
        let decoded = code ^ ((address >> shift) as u32) ^ (self.heap_base as u32) ^ key;
        offset <= 0xffff && decoded == (offset as u32) << 16
    }
}

/// The subsegments in `heap`'s back-end blocks; a block whose bytes carry
/// the user-data signature but fail the back-pointers is a refusal and
/// stays what the back end said it was. A block whose back-pointers hold
/// becomes `Internal(LfhSubsegment)` here.
fn find_subs(
    r: &Reader<'_>,
    layout: &'static NtLayout,
    heap_index: usize,
    heap: &mut Heap,
) -> Vec<Sub> {
    let mut out = Vec::new();
    let Some(lfh) = r.ptr_at(heap.base, layout.front_end_heap) else {
        return out;
    };
    if lfh == 0 || r.ptr_at(lfh, layout.lfh_heap) != Some(heap.base) {
        heap.refusals.push(HeapRefusal::new(
            Some(lfh),
            HeapRefusalReason::SubsegmentInvalid,
        ));
        return out;
    }
    let heap_base = heap.base;
    let mut refusals = Vec::new();
    for block in heap.blocks.iter_mut() {
        if !matches!(
            block.state,
            BlockState::Busy | BlockState::Internal(InternalKind::Allocator)
        ) || !matches!(block.origin, BlockOrigin::Backend { .. })
        {
            continue;
        }
        let Some(ud) = Reader::at(block.address, layout.granularity) else {
            continue;
        };
        if r.u32_at(ud, layout.ud_signature) != Some(USERDATA_SIGNATURE) {
            continue;
        }
        let refuse = |refusals: &mut Vec<HeapRefusal>, at: u64| {
            refusals.push(HeapRefusal::new(
                Some(at),
                HeapRefusalReason::SubsegmentInvalid,
            ));
        };
        let Some(ss) = r.ptr_at(ud, layout.ud_sub_segment) else {
            refuse(&mut refusals, ud);
            continue;
        };
        let back = r.ptr_at(ss, layout.ss_user_blocks);
        let low = r
            .ptr_at(ss, layout.ss_local_info)
            .and_then(|li| r.ptr_at(li, layout.lsi_local_data))
            .and_then(|ld| r.ptr_at(ld, layout.ld_low_frag_heap));
        let buffer = r.ptr_at(ud, layout.ud_bitmap_buffer);
        let bits = if layout.ptr == 8 {
            Reader::at(ud, layout.ud_bitmap_size).and_then(|at| r.u64(at))
        } else {
            r.u32_at(ud, layout.ud_bitmap_size).map(u64::from)
        };
        let (Some(units), Some(count), Some(encoded)) = (
            r.u16_at(ss, layout.ss_block_size),
            r.u16_at(ss, layout.ss_block_count),
            r.u32_at(ud, layout.ud_encoded_offsets),
        ) else {
            refuse(&mut refusals, ss);
            continue;
        };
        if back != Some(ud) || low != Some(lfh) || buffer != Reader::at(ud, layout.ud_bitmap_data) {
            refuse(&mut refusals, ss);
            continue;
        }
        // The back-pointers hold: this block is the subsegment's container,
        // whatever its counts say (review minor: never left busy).
        block.state = BlockState::Internal(InternalKind::LfhSubsegment);
        block.user_address = None;
        block.user_size = None;
        if bits != Some(u64::from(count)) || units == 0 || count == 0 {
            refuse(&mut refusals, ss);
            continue;
        }
        out.push(Sub {
            heap: heap_index,
            heap_base,
            layout,
            user_blocks: ud,
            container_end: block.end(),
            subsegment: ss,
            lfh,
            block_units: units,
            block_count: count,
            encoded,
        });
    }
    heap.refusals.extend(refusals);
    out
}

/// The key most subsegments yield, with its votes: accepted when no other
/// key has as many and, with more than one subsegment, at least two agree.
/// A key with one vote needs the second proof of the module doc before it
/// is used (`walk_front_ends`).
pub(crate) fn derive_key(subs: &[Sub]) -> Option<(u32, usize)> {
    let mut votes: std::collections::HashMap<u32, usize> = std::collections::HashMap::new();
    for key in subs.iter().filter_map(Sub::key) {
        *votes.entry(key).or_default() += 1;
    }
    let mut ranked: Vec<(usize, u32)> = votes.into_iter().map(|(key, n)| (n, key)).collect();
    ranked.sort_unstable_by(|a, b| b.cmp(a));
    let &(best, key) = ranked.first()?;
    let unique = ranked.get(1).is_none_or(|&(second, _)| second < best);
    let agreed = best >= 2 || subs.len() == 1;
    (unique && agreed).then_some((key, best))
}

/// What walking one subsegment under a key gave.
struct Walked {
    blocks: Vec<HeapBlock>,
}

/// Why a subsegment's walk stopped: a reason, or the block budget.
enum Stopped {
    Refused(HeapRefusalReason),
    Budget,
}

impl From<HeapRefusalReason> for Stopped {
    fn from(reason: HeapRefusalReason) -> Self {
        Stopped::Refused(reason)
    }
}

/// The blocks of `sub` under `key`, at most `budget` of them.
fn walk_sub(r: &Reader<'_>, sub: &Sub, key: u32, budget: usize) -> Result<Walked, Stopped> {
    let offsets = sub.masked() ^ key;
    let first = u64::from(offsets & 0xffff);
    let stride = u64::from(offsets >> 16);
    let count = u64::from(sub.block_count);
    let end = sub
        .user_blocks
        .checked_add(first + count * stride)
        .ok_or(HeapRefusalReason::SubsegmentInvalid)?;
    let layout = sub.layout;
    let header_and_bitmap = layout.ud_bitmap_data + count.div_ceil(8);
    if stride != sub.stride() || first < header_and_bitmap || end > sub.container_end {
        return Err(HeapRefusalReason::SubsegmentInvalid.into());
    }
    // Below `end`: `first` is at least the header and its bitmap.
    let bitmap = r
        .slice(sub.user_blocks + layout.ud_bitmap_data, count.div_ceil(8))
        .ok_or(HeapRefusalReason::NotCaptured)?;
    let header = layout.granularity;
    let min_unused = header - layout.entry_code;
    let mut blocks = Vec::new();

    for i in 0..count {
        if blocks.len() == budget {
            return Err(Stopped::Budget);
        }
        let address = sub.user_blocks + first + i * stride;
        let marked = bitmap[(i / 8) as usize] & (1 << (i % 8)) != 0;
        // Below `end` too: `entry_code + 8` is at most the stride.
        let Some(raw) = r.read::<8>(address + layout.entry_code) else {
            return Err(HeapRefusalReason::NotCaptured.into());
        };
        let code = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let unused = raw[7];
        // Every LFH block's header carries 0x80 in its unused-byte field,
        // busy or free, and decodes back to its own offset (see the module
        // doc). A block without either means the offsets the key decoded do
        // not land on this subsegment's headers.
        if unused & LFH_HEADER_MARK == 0 || !sub.code_holds(code, address, key) {
            return Err(HeapRefusalReason::SubsegmentInvalid.into());
        }
        // The bare mark is no busy block's count: a delayed free.
        let busy = marked && unused != LFH_HEADER_MARK;
        let user_size = if busy {
            let unused = if unused & 0x3f == 0x3f {
                // Too many unused bytes for the header's six bits: the
                // count is the last pointer-sized word of what the block
                // can use (its stride, plus on x64 the next header's
                // first eight bytes). Measured, task K1.
                let extended = r
                    .u16_at(address + stride - layout.ptr, layout.entry_code)
                    .ok_or(HeapRefusalReason::NotCaptured)?;
                u64::from(extended)
            } else {
                u64::from(unused & 0x7f)
            };
            if unused < min_unused || unused > stride {
                return Err(HeapRefusalReason::UnusedBytesInvalid.into());
            }
            stride - unused
        } else {
            stride - header
        };
        blocks.push(HeapBlock {
            address,
            user_address: Some(address + header),
            user_size: Some(user_size),
            block_size: stride,
            state: if busy {
                BlockState::Busy
            } else {
                BlockState::Free
            },
            origin: BlockOrigin::Lfh {
                subsegment: sub.subsegment,
            },
            proof: BlockProof::LfhBitmap,
        });
    }
    Ok(Walked { blocks })
}

/// A subsegment's blocks into its heap, or its refusal.
fn commit(heap: &mut Heap, sub: &Sub, result: Result<Walked, HeapRefusalReason>) {
    match result {
        Ok(walked) => heap.blocks.extend(walked.blocks),
        Err(reason) => heap
            .refusals
            .push(HeapRefusal::new(Some(sub.subsegment), reason)),
    }
}

/// Walk the LFH subsegments of every heap with an LFH front end.
pub(crate) fn walk_front_ends(
    bytes: &dyn HeapBytes,
    heaps: &mut [Heap],
    walk: &mut Walk<'_, '_>,
) -> Result<(), Cancelled> {
    let checkpoint = walk.checkpoint;
    let mut stride_check = checkpoint.stride(PER_READ);
    for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
        let ptr = width.pointer_bytes();
        let r = Reader::new(bytes, ptr);
        let mut subs = Vec::new();
        for (i, heap) in heaps.iter_mut().enumerate() {
            if heap.width != width || heap.front_end != FrontEnd::Lfh {
                continue;
            }
            let Some(family) = walk.families[usize::from(ptr == 8)] else {
                continue;
            };
            let Some(layout) = layout::table(family, ptr) else {
                continue;
            };
            subs.extend(find_subs(&r, layout, i, heap));
            if stride_check.tick() {
                checkpoint.check()?;
            }
        }
        checkpoint.check()?;
        if subs.is_empty() {
            continue;
        }
        let refuse_world = |heaps: &mut [Heap]| {
            for heap in heaps.iter_mut() {
                if heap.width == width && heap.front_end == FrontEnd::Lfh {
                    heap.refusals
                        .push(HeapRefusal::new(None, HeapRefusalReason::LfhKeyNotProven));
                }
            }
        };
        let Some((key, votes)) = derive_key(&subs) else {
            refuse_world(heaps);
            continue;
        };
        // Every subsegment under the key. A one-vote key is kept only if a
        // subsegment walked whole under it (every block's code held), so its
        // subsegments are staged until that is known; a key two or more agree
        // on is committed as each subsegment walks (the blocks still in cache).
        let mut staged: Vec<(usize, Result<Walked, HeapRefusalReason>)> = Vec::new();
        let mut proven = false;
        for (s, sub) in subs.iter().enumerate() {
            if stride_check.tick() {
                checkpoint.check()?;
            }
            let result = match walk_sub(&r, sub, key, walk.budget) {
                Ok(walked) => Ok(walked),
                Err(Stopped::Refused(reason)) => Err(reason),
                Err(Stopped::Budget) => Err(walk.blocks_reached()),
            };
            if let Ok(walked) = &result {
                walk.budget -= walked.blocks.len();
                proven = true;
            }
            if votes < 2 {
                staged.push((s, result));
            } else {
                commit(&mut heaps[sub.heap], sub, result);
            }
        }
        if votes < 2 && !proven {
            // The key stands unproven; what each subsegment's own walk
            // found wrong is still said.
            for (s, result) in staged {
                match result {
                    Ok(walked) => walk.budget += walked.blocks.len(),
                    Err(reason) => commit(&mut heaps[subs[s].heap], &subs[s], Err(reason)),
                }
            }
            refuse_world(heaps);
            continue;
        }
        for (s, result) in staged {
            let sub = &subs[s];
            commit(&mut heaps[sub.heap], sub, result);
        }
    }
    Ok(())
}
