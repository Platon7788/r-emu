//! Finding the heaps: the TEBs, the PEBs, the heap manager's list in
//! `ntdll`'s data, and a scan of captured region starts; then each heap's
//! layout and walk.

use std::collections::BTreeSet;

use super::layout::{self, NtLayout, SEGMENT_HEAP_SIGNATURE, SEGMENT_HEAP_SIGNATURE_AT};
use super::mem::{HeapBytes, Reader};
use super::nt::{self, HeapHead};
use super::{
    Discovery, DumpHeaps, FrontEnd, Heap, HeapKind, HeapRefusal, HeapRefusalReason, HeapWidth,
};
use crate::cancel::{Cancelled, Checkpoint, PER_ITEM};
use crate::limits::{MAX_HEAP_LIST_SEARCH_BYTES, MAX_HEAPS, MAX_USER_ADDRESS_32};

/// A world's TEB and PEB, each validated by its self-pointer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct World {
    pub width: HeapWidth,
    pub teb: u64,
    pub peb: u64,
}

/// `NT_TIB.Self`: +0x18 in a TEB32, +0x30 in a TEB64.
const TEB32_SELF: u64 = 0x18;
const TEB64_SELF: u64 = 0x30;
/// `TEB.ProcessEnvironmentBlock`.
const TEB32_PEB: u64 = 0x30;
const TEB64_PEB: u64 = 0x60;
/// `PEB.ProcessHeap`.
const PEB32_PROCESS_HEAP: u64 = 0x18;
const PEB64_PROCESS_HEAP: u64 = 0x30;
/// In a WOW64 thread the TEB32 sits this far above the TEB64.
const WOW64_TEB_DISTANCE: u64 = 0x2000;

/// The worlds of the process, from the thread list's TEB: which kind it is
/// is read from its self-pointer, never assumed from the writer (a 32-bit
/// writer's thread list has carried the TEB64, measured on an owner's dump).
pub(crate) fn worlds(bytes: &dyn HeapBytes, teb: u64) -> Vec<World> {
    let r32 = Reader::new(bytes, 4);
    let r64 = Reader::new(bytes, 8);
    let is32 = |t: u64| {
        t <= MAX_USER_ADDRESS_32 && t.checked_add(TEB32_SELF).and_then(|a| r32.ptr(a)) == Some(t)
    };
    let is64 = |t: u64| t.checked_add(TEB64_SELF).and_then(|a| r64.ptr(a)) == Some(t);
    let (teb32, teb64) = if is32(teb) {
        (
            Some(teb),
            teb.checked_sub(WOW64_TEB_DISTANCE).filter(|&t| is64(t)),
        )
    } else if is64(teb) {
        (
            teb.checked_add(WOW64_TEB_DISTANCE).filter(|&t| is32(t)),
            Some(teb),
        )
    } else {
        (None, None)
    };
    let mut out = Vec::new();
    if let Some(teb) = teb32
        && let Some(peb) = r32.ptr_at(teb, TEB32_PEB).filter(|&p| p != 0)
    {
        out.push(World {
            width: HeapWidth::Bits32,
            teb,
            peb,
        });
    }
    if let Some(teb) = teb64
        && let Some(peb) = r64.ptr_at(teb, TEB64_PEB).filter(|&p| p != 0)
    {
        out.push(World {
            width: HeapWidth::Bits64,
            teb,
            peb,
        });
    }
    out
}

/// How a candidate heap base answers.
enum Candidate {
    Nt(&'static NtLayout, HeapHead),
    Segment,
    Refused(HeapRefusalReason),
}

/// Which heap is at `base` in a world of pointer size `ptr`: a segment heap
/// by its signature, an NT heap by the one layout family that validates.
fn classify(bytes: &dyn HeapBytes, ptr: u64, base: u64) -> Candidate {
    let r = Reader::new(bytes, ptr);
    let segment_at = SEGMENT_HEAP_SIGNATURE_AT[usize::from(ptr == 8)];
    if base.checked_add(segment_at).and_then(|at| r.u32(at)) == Some(SEGMENT_HEAP_SIGNATURE) {
        return Candidate::Segment;
    }
    let mut found: Option<(&'static NtLayout, HeapHead)> = None;
    let mut not_captured = false;
    let mut zero_filled = false;
    for family in layout::families(ptr) {
        match nt::validate_heap(&r, family, base) {
            Ok(head) => {
                if found.is_some() {
                    return Candidate::Refused(HeapRefusalReason::AmbiguousLayout);
                }
                found = Some((family, head));
            }
            Err(HeapRefusalReason::NotCaptured) => not_captured = true,
            Err(HeapRefusalReason::ZeroFilled) => zero_filled = true,
            Err(_) => {}
        }
    }
    match found {
        Some((family, head)) => Candidate::Nt(family, head),
        None if not_captured => Candidate::Refused(HeapRefusalReason::NotCaptured),
        None if zero_filled => Candidate::Refused(HeapRefusalReason::ZeroFilled),
        None => Candidate::Refused(HeapRefusalReason::UnknownLayout),
    }
}

/// Whether `base` holds a heap that validates (either kind).
fn is_heap(bytes: &dyn HeapBytes, ptr: u64, base: u64) -> bool {
    matches!(
        classify(bytes, ptr, base),
        Candidate::Nt(..) | Candidate::Segment
    )
}

/// `ntdll!RtlpProcessHeaps`, found by its contents: the one `LIST_ENTRY`
/// head in a writable section of the world's `ntdll` whose first
/// descriptor names the process heap and whose every descriptor
/// (`_RTLP_PROCESS_HEAP_DESCRIPTOR`: `DescriptorLink`, then `Heap`) names a
/// heap that validates. Returns the heaps in list order.
fn heap_list(
    bytes: &dyn HeapBytes,
    ptr: u64,
    process_heap: u64,
    ntdll: Option<u64>,
) -> Result<Vec<u64>, HeapRefusalReason> {
    let r = Reader::new(bytes, ptr);
    let ntdll = ntdll.ok_or(HeapRefusalReason::HeapListNotFound)?;
    let mut found: Vec<Vec<u64>> = Vec::new();
    for (start, size) in writable_sections(&r, ntdll) {
        let size = size.min(MAX_HEAP_LIST_SEARCH_BYTES);
        let Some(data) = r.slice(start, size) else {
            continue;
        };
        let step = ptr as usize;
        for offset in (0..data.len().saturating_sub(2 * step - 1)).step_by(step) {
            let word = |o: usize| -> u64 {
                if step == 8 {
                    u64::from_le_bytes(data[o..o + 8].try_into().unwrap_or([0; 8]))
                } else {
                    u64::from(u32::from_le_bytes(
                        data[o..o + 4].try_into().unwrap_or([0; 4]),
                    ))
                }
            };
            let flink = word(offset);
            let Some(head) = Reader::at(start, offset as u64) else {
                continue;
            };
            if flink == 0 || flink == head {
                continue;
            }
            // The first descriptor names the process heap (it is created
            // first): the filter that makes the search cheap.
            if flink.checked_add(2 * ptr).and_then(|at| r.ptr(at)) != Some(process_heap) {
                continue;
            }
            let (nodes, refusal) = nt::walk_list(&r, head, MAX_HEAPS, &mut nt::Claims::default());
            if refusal.is_some() || nodes.is_empty() {
                continue;
            }
            let mut heaps = Vec::new();
            let mut all_valid = true;
            for node in nodes {
                match node.checked_add(2 * ptr).and_then(|at| r.ptr(at)) {
                    Some(heap) if is_heap(bytes, ptr, heap) || heap_page_is_zero(&r, heap) => {
                        heaps.push(heap)
                    }
                    _ => {
                        all_valid = false;
                        break;
                    }
                }
            }
            if all_valid {
                found.push(heaps);
            }
        }
    }
    match found.len() {
        0 => Err(HeapRefusalReason::HeapListNotFound),
        1 => Ok(found.pop().unwrap_or_default()),
        _ => Err(HeapRefusalReason::HeapListAmbiguous),
    }
}

/// A listed heap whose first bytes are captured as zeros (a writer that
/// zero-filled a page it could not read): it stays on the list, and is
/// refused when walked.
fn heap_page_is_zero(r: &Reader<'_>, heap: u64) -> bool {
    r.slice(heap, 0x40)
        .is_some_and(|bytes| bytes.iter().all(|&b| b == 0))
}

/// The writable sections of the PE image at `base`, read from its headers
/// in memory: `(start, size)`, ascending and merged where they overlap, so
/// a header that names one range many times costs one search of it.
fn writable_sections(r: &Reader<'_>, base: u64) -> Vec<(u64, u64)> {
    const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
    let mut out: Vec<(u64, u64)> = Vec::new();
    if r.u16(base) != Some(0x5a4d) {
        return out;
    }
    let Some(nt) = r
        .u32_at(base, 0x3c)
        .and_then(|lfanew| Reader::at(base, u64::from(lfanew)))
    else {
        return out;
    };
    if r.u32(nt) != Some(0x0000_4550) {
        return out;
    }
    let (Some(count), Some(optional)) = (r.u16_at(nt, 6), r.u16_at(nt, 20)) else {
        return out;
    };
    let Some(table) = Reader::at(nt, 24 + u64::from(optional)) else {
        return out;
    };
    for i in 0..u64::from(count.min(96)) {
        let Some(header) = Reader::at(table, i * 40) else {
            break;
        };
        let (Some(virtual_size), Some(rva), Some(characteristics)) = (
            r.u32_at(header, 8),
            r.u32_at(header, 12),
            r.u32_at(header, 36),
        ) else {
            continue;
        };
        if characteristics & IMAGE_SCN_MEM_WRITE != 0
            && virtual_size > 0
            && let Some(start) = Reader::at(base, u64::from(rva))
        {
            let size = u64::from(virtual_size).min(MAX_HEAP_LIST_SEARCH_BYTES);
            out.push((start, start.saturating_add(size)));
        }
    }
    out.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (start, end) in out {
        match merged.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    merged
        .into_iter()
        .map(|(start, end)| (start, end - start))
        .collect()
}

/// The machine of the PE image at `base`, from its file header.
fn machine(r: &Reader<'_>, base: u64) -> Option<u16> {
    let lfanew = u64::from(r.u32_at(base, 0x3c)?);
    r.u16_at(Reader::at(base, lfanew)?, 4)
}

/// Walk every heap of the dump (see the module doc of `dump_heap`).
pub(crate) fn walk_all(
    bytes: &dyn HeapBytes,
    teb: Option<u64>,
    modules: &[(String, u64, u64)],
    checkpoint: &Checkpoint<'_>,
) -> Result<DumpHeaps, Cancelled> {
    let mut out = DumpHeaps::default();
    let worlds = teb.map(|teb| worlds(bytes, teb)).unwrap_or_default();
    if worlds.is_empty() {
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            out.refusals.push((
                width,
                HeapRefusal {
                    at: teb,
                    reason: HeapRefusalReason::NoProcessEnvironment,
                },
            ));
        }
    }
    let mut budget = nt::initial_budget();
    let mut claims = nt::Claims::default();
    let mut seen: BTreeSet<(HeapWidth, u64)> = BTreeSet::new();
    let mut found: Vec<(HeapWidth, u64, Discovery)> = Vec::new();
    for world in &worlds {
        let ptr = world.width.pointer_bytes();
        let r = Reader::new(bytes, ptr);
        let process_heap_at = world.peb.saturating_add(if ptr == 8 {
            PEB64_PROCESS_HEAP
        } else {
            PEB32_PROCESS_HEAP
        });
        let Some(process_heap) = r.ptr(process_heap_at).filter(|&h| h != 0) else {
            out.refusals.push((
                world.width,
                HeapRefusal {
                    at: Some(process_heap_at),
                    reason: HeapRefusalReason::NoProcessEnvironment,
                },
            ));
            continue;
        };
        let machine_wanted = if ptr == 8 { 0x8664 } else { 0x014c };
        let ntdll = modules
            .iter()
            .filter(|(name, _, _)| {
                name.rsplit(['\\', '/'])
                    .next()
                    .is_some_and(|file| file.eq_ignore_ascii_case("ntdll.dll"))
            })
            .map(|&(_, base, _)| base)
            .find(|&base| machine(&r, base) == Some(machine_wanted));
        match heap_list(bytes, ptr, process_heap, ntdll) {
            Ok(heaps) => {
                for heap in heaps {
                    if seen.insert((world.width, heap)) {
                        found.push((world.width, heap, Discovery::HeapList));
                    }
                }
            }
            Err(reason) => {
                out.refusals
                    .push((world.width, HeapRefusal { at: ntdll, reason }));
                if seen.insert((world.width, process_heap)) {
                    found.push((world.width, process_heap, Discovery::ProcessHeap));
                }
            }
        }
        checkpoint.check()?;
    }
    // The scan: every captured region start that validates as a heap and is
    // on no list.
    let mut stride = checkpoint.stride(PER_ITEM);
    for (start, _) in bytes.region_spans() {
        if stride.tick() {
            checkpoint.check()?;
        }
        if start & 0xfff != 0 {
            continue;
        }
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            if width == HeapWidth::Bits32 && start > MAX_USER_ADDRESS_32 {
                continue;
            }
            if seen.contains(&(width, start)) {
                continue;
            }
            if is_heap(bytes, width.pointer_bytes(), start) {
                seen.insert((width, start));
                found.push((width, start, Discovery::SignatureScan));
            }
        }
    }
    if found.len() > MAX_HEAPS {
        found.truncate(MAX_HEAPS);
        out.refusals.push((
            HeapWidth::Bits32,
            HeapRefusal {
                at: None,
                reason: HeapRefusalReason::LimitReached,
            },
        ));
    }
    found.sort_by_key(|&(width, _, _)| width);
    for (width, base, discovery) in found {
        checkpoint.check()?;
        let heap = walk_heap(
            bytes,
            width,
            base,
            discovery,
            &mut budget,
            &mut claims,
            checkpoint,
        )?;
        out.heaps.push(heap);
    }
    super::segment::walk_segment_heaps(
        bytes,
        &mut out.heaps,
        &mut budget,
        &mut claims,
        checkpoint,
    )?;
    super::lfh::walk_front_ends(bytes, &mut out.heaps, &mut budget, checkpoint)?;
    for heap in &mut out.heaps {
        heap.blocks.sort_by_key(|block| block.address);
        heap.gaps.sort_by_key(|gap| gap.start);
        super::crt::refine(&Reader::new(bytes, heap.width.pointer_bytes()), heap);
        checkpoint.check()?;
    }
    checkpoint.finish(out)
}

/// Walk one heap: classify it, then its back end.
fn walk_heap(
    bytes: &dyn HeapBytes,
    width: HeapWidth,
    base: u64,
    discovery: Discovery,
    budget: &mut usize,
    claims: &mut nt::Claims,
    checkpoint: &Checkpoint<'_>,
) -> Result<Heap, Cancelled> {
    let ptr = width.pointer_bytes();
    let mut heap = Heap {
        base,
        width,
        kind: HeapKind::Nt,
        front_end: FrontEnd::NotApplicable,
        discovery,
        layout: None,
        segments: Vec::new(),
        blocks: Vec::new(),
        gaps: Vec::new(),
        refusals: Vec::new(),
        crt_debug_blocks: Vec::new(),
    };
    match classify(bytes, ptr, base) {
        // Walked after every heap is classified: its keys are the world's.
        Candidate::Segment => heap.kind = HeapKind::Segment,
        Candidate::Refused(reason) => heap.refusals.push(HeapRefusal {
            at: Some(base),
            reason,
        }),
        Candidate::Nt(layout, head) => {
            heap.layout = Some(layout.family);
            heap.front_end = match head.front_end_type {
                0 => FrontEnd::None,
                2 => FrontEnd::Lfh,
                other => FrontEnd::Other(other),
            };
            let r = Reader::new(bytes, ptr);
            let backend = nt::walk_backend(&r, layout, base, &head, budget, claims, checkpoint)?;
            heap.segments = backend.segments;
            heap.blocks = backend.blocks;
            heap.gaps = backend.gaps;
            heap.refusals.extend(backend.refusals);
        }
    }
    Ok(heap)
}
