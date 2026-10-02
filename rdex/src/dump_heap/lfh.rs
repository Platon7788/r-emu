//! The LFH front end of an NT heap: its subsegments, found in the back
//! end's own blocks, and their blocks, by the subsegment's busy bitmap.
//!
//! # Finding a subsegment
//!
//! An LFH subsegment's user blocks are one back-end block the heap manager
//! allocated for itself. Its first bytes are a `_HEAP_USERDATA_HEADER`
//! (signature `0xF0E0D0C0`) naming its `_HEAP_SUBSEGMENT`, which names the
//! user blocks back, and whose `LocalInfo -> LocalData -> LowFragHeap` is
//! the heap's own `FrontEndHeap`. All of that must hold.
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
//! yields one key; **the key is accepted only when every subsegment of the
//! world yields the same one**, which proves the key, the formula and the
//! offset rule together. A disagreement is
//! [`HeapRefusalReason::LfhKeyNotProven`], and the subsegments' blocks are
//! then not reported (their back-end blocks stay internal). Each block's
//! header is then checked against its bit (`walk_front_ends`).
//!
//! An intersection of key *sets* (every legal first offset per subsegment)
//! was tried first and does not work: `EncodedOffsets ^ UserBlocks` is the
//! same for nearly every subsegment of a world, so the sets overlap almost
//! entirely (measured, task K1).

use super::layout::{self, NtLayout, USERDATA_SIGNATURE};
use super::mem::{HeapBytes, Reader};
use super::{
    BlockOrigin, BlockProof, BlockState, FrontEnd, Heap, HeapBlock, HeapRefusal, HeapRefusalReason,
    HeapWidth, InternalKind,
};
use crate::cancel::{Cancelled, Checkpoint, PER_READ};

/// The bit every LFH block header sets in its unused-byte field.
const LFH_HEADER_MARK: u8 = 0x80;

/// One LFH subsegment found in a back-end block.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Sub {
    pub heap: usize,
    pub block: usize,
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
}

/// The subsegments in `heap`'s back-end blocks; a block whose bytes carry
/// the user-data signature but fail the back-pointers is a refusal and
/// stays what the back end said it was.
fn find_subs(
    r: &Reader<'_>,
    layout: &'static NtLayout,
    heap_index: usize,
    heap: &Heap,
    refusals: &mut Vec<HeapRefusal>,
) -> Vec<Sub> {
    let mut out = Vec::new();
    let Some(lfh) = r.ptr_at(heap.base, layout.front_end_heap) else {
        return out;
    };
    if lfh == 0 || r.ptr_at(lfh, layout.lfh_heap) != Some(heap.base) {
        refusals.push(HeapRefusal {
            at: Some(lfh),
            reason: HeapRefusalReason::SubsegmentInvalid,
        });
        return out;
    }
    for (index, block) in heap.blocks.iter().enumerate() {
        if !matches!(
            block.state,
            BlockState::Busy | BlockState::Internal(InternalKind::Allocator)
        ) || !matches!(block.origin, BlockOrigin::Backend { .. })
        {
            continue;
        }
        let ud = block.user_address;
        if r.u32_at(ud, layout.ud_signature) != Some(USERDATA_SIGNATURE) {
            continue;
        }
        let refuse = |refusals: &mut Vec<HeapRefusal>, at: u64| {
            refusals.push(HeapRefusal {
                at: Some(at),
                reason: HeapRefusalReason::SubsegmentInvalid,
            });
        };
        let Some(ss) = r.ptr_at(ud, layout.ud_sub_segment) else {
            refuse(refusals, ud);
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
            refuse(refusals, ss);
            continue;
        };
        if back != Some(ud)
            || low != Some(lfh)
            || buffer != Reader::at(ud, layout.ud_bitmap_data)
            || bits != Some(u64::from(count))
            || units == 0
            || count == 0
        {
            refuse(refusals, ss);
            continue;
        }
        out.push(Sub {
            heap: heap_index,
            block: index,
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
    out
}

/// The key most subsegments yield, with its votes: accepted when no other
/// key has as many and, with more than one subsegment, at least two agree.
/// Each subsegment is then decoded with it and checked on its own
/// (`walk_front_ends`): one whose first offset does not follow the rule
/// (measured: a 352-block x86 subsegment in an owner's dump) still decodes
/// with the key the others proved.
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

/// Walk the LFH subsegments of every heap with an LFH front end.
pub(crate) fn walk_front_ends(
    bytes: &dyn HeapBytes,
    heaps: &mut [Heap],
    budget: &mut usize,
    checkpoint: &Checkpoint<'_>,
) -> Result<(), Cancelled> {
    let mut stride_check = checkpoint.stride(PER_READ);
    for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
        let ptr = width.pointer_bytes();
        let r = Reader::new(bytes, ptr);
        let mut subs = Vec::new();
        for (i, heap) in heaps.iter_mut().enumerate() {
            if heap.width != width || heap.front_end != FrontEnd::Lfh {
                continue;
            }
            let Some(family) = heap.layout else { continue };
            let Some(layout) = layout::table(family, ptr) else {
                continue;
            };
            let mut refusals = Vec::new();
            subs.extend(find_subs(&r, layout, i, heap, &mut refusals));
            heap.refusals.extend(refusals);
        }
        checkpoint.check()?;
        if subs.is_empty() {
            continue;
        }
        let Some((key, _votes)) = derive_key(&subs) else {
            for heap in heaps.iter_mut() {
                if heap.width == width && heap.front_end == FrontEnd::Lfh {
                    heap.refusals.push(HeapRefusal {
                        at: None,
                        reason: HeapRefusalReason::LfhKeyNotProven,
                    });
                }
            }
            continue;
        };
        for sub in &subs {
            if stride_check.tick() {
                checkpoint.check()?;
            }
            let offsets = sub.masked() ^ key;
            let first = u64::from(offsets & 0xffff);
            let stride = u64::from(offsets >> 16);
            let count = u64::from(sub.block_count);
            let Some(end) = sub.user_blocks.checked_add(first + count * stride) else {
                heaps[sub.heap].refusals.push(HeapRefusal {
                    at: Some(sub.subsegment),
                    reason: HeapRefusalReason::SubsegmentInvalid,
                });
                continue;
            };
            let heap = &mut heaps[sub.heap];
            let header_and_bitmap = sub.layout.ud_bitmap_data + count.div_ceil(8);
            if stride != sub.stride() || first < header_and_bitmap || end > sub.container_end {
                heap.refusals.push(HeapRefusal {
                    at: Some(sub.subsegment),
                    reason: HeapRefusalReason::SubsegmentInvalid,
                });
                continue;
            }
            let layout = sub.layout;
            // Below `end`: `first` is at least the header and its bitmap.
            let Some(bitmap) = r.slice(sub.user_blocks + layout.ud_bitmap_data, count.div_ceil(8))
            else {
                heap.refusals.push(HeapRefusal {
                    at: Some(sub.subsegment),
                    reason: HeapRefusalReason::NotCaptured,
                });
                continue;
            };
            let header = layout.granularity;
            let min_unused = header - layout.entry_code;
            let mut blocks = Vec::new();
            let mut failed = None;
            for i in 0..count {
                if *budget == 0 {
                    failed = Some(HeapRefusalReason::LimitReached);
                    break;
                }
                let address = sub.user_blocks + first + i * stride;
                let busy = bitmap[(i / 8) as usize] & (1 << (i % 8)) != 0;
                let Some(unused) = r.u8(address + layout.entry_code + 7) else {
                    failed = Some(HeapRefusalReason::NotCaptured);
                    break;
                };
                // Every LFH block's header carries 0x80 in its unused-byte
                // field, busy or free (measured: every block of both owner
                // dumps and both witnesses). A block without it means the
                // offsets the key decoded do not land on headers.
                if unused & LFH_HEADER_MARK == 0 {
                    failed = Some(HeapRefusalReason::SubsegmentInvalid);
                    break;
                }
                let user_size = if busy {
                    let unused = if unused & 0x3f == 0x3f {
                        // Too many unused bytes for the header's six bits: the
                        // count is the last pointer-sized word of what the block
                        // can use (its stride, plus on x64 the next header's
                        // first eight bytes). Measured, task K1.
                        match r.u16_at(address + stride - layout.ptr, layout.entry_code) {
                            Some(extended) => u64::from(extended),
                            None => {
                                failed = Some(HeapRefusalReason::NotCaptured);
                                break;
                            }
                        }
                    } else {
                        u64::from(unused & 0x7f)
                    };
                    if unused < min_unused || unused > stride {
                        failed = Some(HeapRefusalReason::UnusedBytesInvalid);
                        break;
                    }
                    stride - unused
                } else {
                    stride - header
                };
                blocks.push(HeapBlock {
                    address,
                    user_address: address + header,
                    user_size,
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
                *budget -= 1;
            }
            if let Some(reason) = failed {
                *budget += blocks.len();
                heap.refusals.push(HeapRefusal {
                    at: Some(sub.subsegment),
                    reason,
                });
                continue;
            }
            heap.blocks[sub.block].state = BlockState::Internal(InternalKind::LfhSubsegment);
            heap.blocks.extend(blocks);
        }
    }
    Ok(())
}
