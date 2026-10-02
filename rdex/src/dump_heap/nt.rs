//! The NT heap's back end: the `_HEAP`, its segments, their block headers
//! and uncommitted ranges, and the virtual (large) blocks.
//!
//! One walker for both widths; the width is the layout's.

use std::collections::{BTreeMap, HashSet};

use super::discover::Walk;
use super::layout::{ENCODE_HEADERS, HEAP_SIGNATURE, NtLayout, SEGMENT_SIGNATURE};
use super::mem::Reader;
use super::{
    BlockOrigin, BlockProof, BlockState, HeapBlock, HeapGap, HeapGapKind, HeapLimit, HeapRefusal,
    HeapRefusalReason, HeapSegment, InternalKind,
};
use crate::cancel::{Cancelled, PER_READ};

/// `_HEAP_ENTRY.Flags`: the block is allocated.
pub(crate) const FLAG_BUSY: u8 = 0x01;
/// `_HEAP_ENTRY.Flags` bit 0x08 on a back-end block: allocated by the heap
/// manager for itself (measured: HeapWalk lists none of these blocks).
pub(crate) const FLAG_INTERNAL: u8 = 0x08;

/// One decoded `_HEAP_ENTRY` (its eight encoded bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Entry {
    pub size: u16,
    pub flags: u8,
    pub small_tag: u8,
    pub previous_size: u16,
    pub segment_offset: u8,
    pub unused: u8,
}

/// Decode the eight bytes of a `_HEAP_ENTRY` with the heap's key and check
/// the checksum the encoding carries: `SmallTagIndex` is the XOR of the
/// first three bytes. `None` when the checksum fails.
pub(crate) fn decode(raw: [u8; 8], key: [u8; 8]) -> Option<Entry> {
    let mut b = raw;
    for (byte, k) in b.iter_mut().zip(key) {
        *byte ^= k;
    }
    if b[0] ^ b[1] ^ b[2] != b[3] {
        return None;
    }
    Some(Entry {
        size: u16::from_le_bytes([b[0], b[1]]),
        flags: b[2],
        small_tag: b[3],
        previous_size: u16::from_le_bytes([b[4], b[5]]),
        segment_offset: b[6],
        unused: b[7],
    })
}

/// The inverse of [`decode`], for the synthetic layouts of the tests.
#[cfg(test)]
pub(crate) fn encode(entry: Entry, key: Option<[u8; 8]>) -> [u8; 8] {
    let size = entry.size.to_le_bytes();
    let previous = entry.previous_size.to_le_bytes();
    let mut b = [
        size[0],
        size[1],
        entry.flags,
        size[0] ^ size[1] ^ entry.flags,
        previous[0],
        previous[1],
        entry.segment_offset,
        entry.unused,
    ];
    if let Some(key) = key {
        for (byte, k) in b.iter_mut().zip(key) {
            *byte ^= k;
        }
    }
    b
}

/// What validating a heap's head found.
#[derive(Debug, Clone, Copy)]
pub(crate) struct HeapHead {
    /// The header key (`_HEAP.Encoding`).
    pub key: [u8; 8],
    pub front_end_type: u8,
}

/// Whether `layout` describes the heap at `base`: its signature, the
/// segment signature and both self-pointers of its first segment, and the
/// first block header's checksum. The refusal says which: `HeadInvalid`
/// for a head that does not hold, `UnencodedHeap` for a head that holds
/// with headers no checksum proves (review I1: not walked until a witness
/// covers it).
pub(crate) fn validate_heap(
    r: &Reader<'_>,
    layout: &NtLayout,
    base: u64,
) -> Result<HeapHead, HeapRefusalReason> {
    if !r.captured(base, layout.heap_size) {
        return Err(HeapRefusalReason::NotCaptured);
    }
    let field = |offset: u64| base.checked_add(offset);
    let read32 = |offset: u64| field(offset).and_then(|at| r.u32(at));
    let read_ptr = |offset: u64| field(offset).and_then(|at| r.ptr(at));
    if read32(layout.signature) != Some(HEAP_SIGNATURE)
        || read32(layout.segment_signature) != Some(SEGMENT_SIGNATURE)
        || read_ptr(layout.segment_heap) != Some(base)
        || read_ptr(layout.segment_base) != Some(base)
    {
        let zeroed = r
            .slice(base, 0x40)
            .is_some_and(|bytes| bytes.iter().all(|&b| b == 0));
        return Err(if zeroed {
            HeapRefusalReason::ZeroFilled
        } else {
            HeapRefusalReason::HeadInvalid
        });
    }
    let mask = read32(layout.encode_flag_mask).ok_or(HeapRefusalReason::NotCaptured)?;
    if mask & ENCODE_HEADERS == 0 {
        return Err(HeapRefusalReason::UnencodedHeap);
    }
    let at = field(layout.encoding + layout.entry_code).ok_or(HeapRefusalReason::HeadInvalid)?;
    let key = r.read::<8>(at).ok_or(HeapRefusalReason::NotCaptured)?;
    let first = read_ptr(layout.segment_first_entry).ok_or(HeapRefusalReason::NotCaptured)?;
    let last = read_ptr(layout.segment_last_valid_entry).ok_or(HeapRefusalReason::NotCaptured)?;
    if first <= base || first >= last {
        return Err(HeapRefusalReason::HeadInvalid);
    }
    let raw = first
        .checked_add(layout.entry_code)
        .and_then(|at| r.read::<8>(at))
        .ok_or(HeapRefusalReason::NotCaptured)?;
    match decode(raw, key) {
        Some(entry) if entry.size != 0 && raw != [0; 8] => {}
        _ => return Err(HeapRefusalReason::HeadInvalid),
    }
    let front_end_type = field(layout.front_end_heap_type)
        .and_then(|at| r.u8(at))
        .ok_or(HeapRefusalReason::NotCaptured)?;
    Ok(HeapHead {
        key,
        front_end_type,
    })
}

/// What one walk of a dump has already visited, so that no byte is walked
/// twice however the metadata points: every list node any list has
/// visited, and every range (a segment, a virtual or large block) whose
/// bytes the walk reported. A real heap never shares a list node between
/// two lists or a range between two owners; a dump that does is refused
/// there (`ListBroken`, `SegmentInvalid`, `RangeOverlap`) rather than walked
/// again, which keeps the walk linear in the captured bytes and the
/// result's ranges disjoint.
#[derive(Default)]
pub(crate) struct Claims {
    nodes: HashSet<u64>,
    ranges: BTreeMap<u64, u64>,
}

impl Claims {
    /// Claim one list or tree node, or `false` when it was claimed before.
    pub(crate) fn claim_node(&mut self, node: u64) -> bool {
        self.nodes.insert(node)
    }

    /// Claim `[start, end)`, or `false` when it overlaps a range claimed
    /// before (an empty range claims nothing and overlaps nothing).
    pub(crate) fn claim_range(&mut self, start: u64, end: u64) -> bool {
        if start >= end {
            return true;
        }
        if let Some((_, &previous_end)) = self.ranges.range(..end).next_back()
            && previous_end > start
        {
            return false;
        }
        self.ranges.insert(start, end);
        true
    }
}

/// The nodes of a `LIST_ENTRY` list headed at `head`, in `Flink` order,
/// each node's `Blink` checked against its predecessor; at most `cap.1`,
/// past which the refusal names `cap.0`. A node visited before (by this
/// list or any other of the walk, see [`Claims`]), a broken back-link or an
/// uncaptured node is a refusal after the nodes before it.
pub(crate) fn walk_list(
    r: &Reader<'_>,
    head: u64,
    cap: (HeapLimit, usize),
    claims: &mut Claims,
) -> (Vec<u64>, Option<HeapRefusal>) {
    let mut nodes = Vec::new();
    let seen = &mut claims.nodes;
    let mut previous = head;
    let Some(mut link) = r.ptr(head) else {
        return (
            nodes,
            Some(HeapRefusal {
                at: Some(head),
                reason: HeapRefusalReason::NotCaptured,
            }),
        );
    };
    loop {
        if link == head {
            return (nodes, None);
        }
        let refuse = |at: u64, reason| {
            Some(HeapRefusal {
                at: Some(at),
                reason,
            })
        };
        if nodes.len() >= cap.1 {
            let reason = HeapRefusalReason::LimitReached {
                limit: cap.0,
                reached: nodes.len() as u64,
            };
            return (nodes, refuse(link, reason));
        }
        if !seen.insert(link) {
            return (nodes, refuse(link, HeapRefusalReason::ListBroken));
        }
        let (Some(next), Some(back)) = (
            r.ptr(link),
            link.checked_add(r.ptr).and_then(|at| r.ptr(at)),
        ) else {
            return (nodes, refuse(link, HeapRefusalReason::NotCaptured));
        };
        if next == 0 && back == 0 {
            return (nodes, refuse(link, HeapRefusalReason::ZeroFilled));
        }
        if back != previous {
            return (nodes, refuse(link, HeapRefusalReason::ListBroken));
        }
        nodes.push(link);
        previous = link;
        link = next;
    }
}

/// What the back-end walk of one heap produced.
#[derive(Default)]
pub(crate) struct Backend {
    pub segments: Vec<HeapSegment>,
    pub blocks: Vec<HeapBlock>,
    pub gaps: Vec<HeapGap>,
    pub refusals: Vec<HeapRefusal>,
}

/// Walk every segment of the heap at `base` and its virtual blocks.
pub(crate) fn walk_backend(
    r: &Reader<'_>,
    layout: &NtLayout,
    base: u64,
    head: &HeapHead,
    walk: &mut Walk<'_, '_>,
) -> Result<Backend, Cancelled> {
    let mut out = Backend::default();
    let checkpoint = walk.checkpoint;
    let Some(list_head) = Reader::at(base, layout.segment_list) else {
        return Ok(out);
    };
    let (nodes, refusal) = walk_list(
        r,
        list_head,
        walk.limits.list_cap(HeapLimit::Segments),
        &mut walk.claims,
    );
    out.refusals.extend(refusal);
    let mut stride = checkpoint.stride(PER_READ);
    for node in nodes {
        checkpoint.check()?;
        let Some(segment) = node.checked_sub(layout.segment_list_entry) else {
            continue;
        };
        let read_ptr = |offset: u64| segment.checked_add(offset).and_then(|at| r.ptr(at));
        let signature = segment
            .checked_add(layout.segment_signature)
            .and_then(|at| r.u32(at));
        if signature != Some(SEGMENT_SIGNATURE) || read_ptr(layout.segment_heap) != Some(base) {
            out.refusals.push(HeapRefusal {
                at: Some(segment),
                reason: if signature.is_none() {
                    HeapRefusalReason::NotCaptured
                } else {
                    HeapRefusalReason::SegmentInvalid
                },
            });
            continue;
        }
        let (Some(first), Some(last)) = (
            read_ptr(layout.segment_first_entry),
            read_ptr(layout.segment_last_valid_entry),
        ) else {
            out.refusals.push(HeapRefusal {
                at: Some(segment),
                reason: HeapRefusalReason::NotCaptured,
            });
            continue;
        };
        let reason = if first < segment || first >= last {
            Some(HeapRefusalReason::SegmentInvalid)
        } else if !walk.claims.claim_range(segment, last) {
            // Another segment, heap or block of the walk holds part of it
            // (K1 fix round 2: this was `SegmentInvalid`).
            Some(HeapRefusalReason::RangeOverlap)
        } else {
            None
        };
        if let Some(reason) = reason {
            out.refusals.push(HeapRefusal {
                at: Some(segment),
                reason,
            });
            continue;
        }
        let index = out.segments.len() as u32;
        out.segments.push(HeapSegment {
            base: segment,
            first_block: first,
            end: last,
        });
        if first > segment {
            out.gaps.push(HeapGap {
                start: segment,
                end: first,
                kind: HeapGapKind::SegmentHeader,
            });
        }
        // The segment's uncommitted ranges, by address.
        let (ucr_nodes, ucr_refusal) = match Reader::at(segment, layout.segment_ucr_list) {
            Some(head) => walk_list(
                r,
                head,
                walk.limits.list_cap(HeapLimit::ListNodes),
                &mut walk.claims,
            ),
            None => (Vec::new(), None),
        };
        let mut ucrs: Vec<(u64, u64)> = Vec::new();
        out.refusals.extend(ucr_refusal);
        for node in ucr_nodes {
            let descriptor = node.wrapping_sub(layout.ucr_segment_entry);
            let address = descriptor
                .checked_add(layout.ucr_address)
                .and_then(|at| r.ptr(at));
            let size = descriptor
                .checked_add(layout.ucr_size)
                .and_then(|at| r.ptr(at));
            match (address, size) {
                (Some(address), Some(size)) if size > 0 && address >= first => {
                    if let Some(end) = address.checked_add(size) {
                        ucrs.push((address, end.min(last.max(address))));
                    }
                }
                (Some(_), Some(_)) => {}
                _ => out.refusals.push(HeapRefusal {
                    at: Some(descriptor),
                    reason: HeapRefusalReason::NotCaptured,
                }),
            }
        }
        ucrs.sort_unstable();
        walk_segment(
            r,
            layout,
            head,
            index,
            first,
            last,
            &ucrs,
            walk,
            &mut stride,
            &mut out,
        );
        if stride.tick() {
            checkpoint.check()?;
        }
    }
    walk_virtual_blocks(r, layout, base, head, walk, &mut stride, &mut out);
    Ok(out)
}

/// Walk one segment's blocks from `first` to `last`, stepping over the
/// uncommitted ranges `ucrs` (ascending). A block that cannot be proven
/// ends the walk up to the next point where a block is known to start (the
/// end of the next uncommitted range), and that span is a gap with the
/// reason.
#[allow(clippy::too_many_arguments)]
fn walk_segment(
    r: &Reader<'_>,
    layout: &NtLayout,
    head: &HeapHead,
    segment: u32,
    first: u64,
    last: u64,
    ucrs: &[(u64, u64)],
    walk: &mut Walk<'_, '_>,
    stride: &mut crate::cancel::Stride<'_, '_>,
    out: &mut Backend,
) {
    let granularity = layout.granularity;
    let mut at = first;
    let mut previous: Option<u16> = None;
    let mut next_ucr = ucrs.partition_point(|&(start, _)| start < first);
    while at < last {
        if stride.tick() {
            return;
        }
        // An uncommitted range starting here: the heap names it.
        if let Some(&(start, end)) = ucrs.get(next_ucr)
            && start <= at
        {
            if start == at {
                out.gaps.push(HeapGap {
                    start,
                    end,
                    kind: HeapGapKind::Uncommitted,
                });
                at = end;
                previous = None;
            }
            next_ucr += 1;
            continue;
        }
        // Where the next block is known to start whatever happens here.
        let resync = ucrs
            .get(next_ucr)
            .map_or(last, |&(start, _)| start.min(last));
        let stop = |reason: HeapRefusalReason, at: u64, out: &mut Backend| {
            out.refusals.push(HeapRefusal {
                at: Some(at),
                reason,
            });
            out.gaps.push(HeapGap {
                start: at,
                end: resync,
                kind: if reason == HeapRefusalReason::NotCaptured {
                    HeapGapKind::NotCaptured
                } else {
                    HeapGapKind::Unwalkable(reason)
                },
            });
        };
        if walk.budget == 0 {
            stop(walk.blocks_reached(), at, out);
            return;
        }
        let Some(raw) = at
            .checked_add(layout.entry_code)
            .and_then(|code| r.read::<8>(code))
        else {
            stop(HeapRefusalReason::NotCaptured, at, out);
            at = resync;
            previous = None;
            continue;
        };
        // Eight zero bytes are a page the writer zero-filled, whatever they
        // would decode to: the heap key itself can pass the checksum
        // (measured on a synthetic heap whose key does), so they are named
        // before decoding.
        if raw == [0; 8] {
            stop(HeapRefusalReason::ZeroFilled, at, out);
            at = resync;
            previous = None;
            continue;
        }
        let Some(entry) = decode(raw, head.key) else {
            stop(HeapRefusalReason::HeaderChecksum, at, out);
            at = resync;
            previous = None;
            continue;
        };
        if entry.size == 0 {
            stop(HeapRefusalReason::BlockSizeZero, at, out);
            at = resync;
            previous = None;
            continue;
        }
        let size = u64::from(entry.size) * granularity;
        let end = at.saturating_add(size);
        if end > resync {
            stop(HeapRefusalReason::BlockPastSegmentEnd, at, out);
            at = resync;
            previous = None;
            continue;
        }
        if let Some(previous) = previous
            && entry.previous_size != previous
        {
            stop(HeapRefusalReason::PreviousSizeMismatch, at, out);
            at = resync;
            continue;
        }
        let header = layout.granularity;
        let (state, user) = if entry.flags & FLAG_BUSY != 0 {
            let unused = u64::from(entry.unused);
            if entry.flags & FLAG_INTERNAL != 0 {
                // The heap manager's own allocation (LFH metadata, the
                // lookup lists): HeapWalk does not list it.
                (BlockState::Internal(InternalKind::Allocator), None)
            } else if unused < header - layout.entry_code {
                // No allocation can leave fewer unused bytes than the part
                // of the header it cannot use: the heap's own marker, which
                // is measured directly before an uncommitted range or the
                // segment's end and nowhere else (review minor).
                if end != resync {
                    stop(HeapRefusalReason::UnusedBytesInvalid, at, out);
                    at = resync;
                    previous = None;
                    continue;
                }
                (BlockState::Internal(InternalKind::Marker), None)
            } else if unused > size {
                stop(HeapRefusalReason::UnusedBytesInvalid, at, out);
                at = resync;
                previous = None;
                continue;
            } else {
                (BlockState::Busy, Some((at + header, size - unused)))
            }
        } else {
            // What HeapWalk reports for a free block: the bytes past the
            // free-list links (`_HEAP_FREE_ENTRY`, two units).
            (
                BlockState::Free,
                Some((
                    at.saturating_add(2 * header),
                    size.saturating_sub(2 * header),
                )),
            )
        };
        out.blocks.push(HeapBlock {
            address: at,
            user_address: user.map(|(address, _)| address),
            user_size: user.map(|(_, size)| size),
            block_size: size,
            state,
            origin: BlockOrigin::Backend { segment },
            proof: BlockProof::HeaderChecksum,
        });
        walk.budget -= 1;
        previous = Some(entry.size);
        at = end;
    }
}

/// The heap's `VirtualAllocdBlocks`: each a `_HEAP_VIRTUAL_ALLOC_ENTRY`
/// whose `BusyBlock` header decodes and whose sizes agree, and whose range
/// no other part of the walk holds.
fn walk_virtual_blocks(
    r: &Reader<'_>,
    layout: &NtLayout,
    base: u64,
    head: &HeapHead,
    walk: &mut Walk<'_, '_>,
    stride: &mut crate::cancel::Stride<'_, '_>,
    out: &mut Backend,
) {
    let Some(list_head) = Reader::at(base, layout.virtual_allocd_blocks) else {
        return;
    };
    let (nodes, refusal) = walk_list(
        r,
        list_head,
        walk.limits.list_cap(HeapLimit::ListNodes),
        &mut walk.claims,
    );
    out.refusals.extend(refusal);
    for entry_at in nodes {
        if stride.tick() {
            return;
        }
        if walk.budget == 0 {
            out.refusals.push(HeapRefusal {
                at: Some(entry_at),
                reason: walk.blocks_reached(),
            });
            return;
        }
        let commit = entry_at
            .checked_add(layout.vae_commit_size)
            .and_then(|at| r.ptr(at));
        let raw = entry_at
            .checked_add(layout.vae_busy_block + layout.entry_code)
            .and_then(|at| r.read::<8>(at));
        let (Some(commit), Some(raw)) = (commit, raw) else {
            out.refusals.push(HeapRefusal {
                at: Some(entry_at),
                reason: HeapRefusalReason::NotCaptured,
            });
            continue;
        };
        let decoded = decode(raw, head.key);
        // The busy block's `Size` holds the committed bytes the program
        // does not use, the entry's own header included, not a size in units.
        let user = decoded.and_then(|entry| {
            commit.checked_sub(u64::from(entry.size)).filter(|_| {
                entry.flags & FLAG_BUSY != 0 && u64::from(entry.size) >= layout.vae_size
            })
        });
        let Some(user_size) = user else {
            out.refusals.push(HeapRefusal {
                at: Some(entry_at),
                reason: HeapRefusalReason::VirtualBlockInvalid,
            });
            continue;
        };
        let Some(end) = entry_at.checked_add(commit) else {
            out.refusals.push(HeapRefusal {
                at: Some(entry_at),
                reason: HeapRefusalReason::VirtualBlockInvalid,
            });
            continue;
        };
        if !walk.claims.claim_range(entry_at, end) {
            out.refusals.push(HeapRefusal {
                at: Some(entry_at),
                reason: HeapRefusalReason::RangeOverlap,
            });
            continue;
        }
        out.blocks.push(HeapBlock {
            address: entry_at,
            user_address: Some(entry_at.saturating_add(layout.vae_size)),
            user_size: Some(user_size),
            block_size: commit,
            state: BlockState::Busy,
            origin: BlockOrigin::VirtualAlloc,
            proof: BlockProof::VirtualAllocList,
        });
        walk.budget -= 1;
    }
}
