//! Finding the heaps: the TEBs, the PEBs, the heap manager's list in
//! `ntdll`'s data, and a scan of captured region starts; then each heap's
//! layout and walk.

use std::collections::BTreeSet;

use super::layout::{
    self, NtLayout, NtdllIdentity, SEGMENT_HEAP_SIGNATURE, SEGMENT_HEAP_SIGNATURE_AT,
};
use super::mem::{HeapBytes, Reader};
use super::nt::{self, HeapHead};
use super::{
    Discovery, DumpHeaps, FrontEnd, Heap, HeapGap, HeapGapKind, HeapKind, HeapLimit, HeapRefusal,
    HeapRefusalReason, HeapWalkLimits, HeapWidth, ModuleRecord,
};
use crate::cancel::{Cancelled, Checkpoint, PER_ITEM};
use crate::limits::{MAX_HEAP_IMAGE_SECTIONS, MAX_USER_ADDRESS_32};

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

/// The worlds of the process from one thread's TEB: which kind it is is
/// read from its self-pointer, never assumed from the writer (a 32-bit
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

/// The worlds of the process from every thread's TEB, in thread order: the
/// first thread whose TEB yields a world of a width gives that world (a
/// thread whose TEB the dump does not carry, or carries as zeros, does not
/// hide the others).
pub(crate) fn worlds_of_threads(
    bytes: &dyn HeapBytes,
    tebs: &[u64],
    checkpoint: &Checkpoint<'_>,
) -> Result<Vec<World>, Cancelled> {
    let mut out: Vec<World> = Vec::new();
    let mut stride = checkpoint.stride(PER_ITEM);
    for &teb in tebs {
        if stride.tick() {
            checkpoint.check()?;
        }
        for world in worlds(bytes, teb) {
            if !out.iter().any(|w| w.width == world.width) {
                out.push(world);
            }
        }
        if out.len() == 2 {
            break;
        }
    }
    out.sort_by_key(|w| w.width);
    Ok(out)
}

/// How a candidate heap base answers.
enum Candidate {
    Nt(&'static NtLayout, HeapHead),
    Segment,
    Refused(HeapRefusalReason),
}

/// Which heap is at `base` in a world of pointer size `ptr` (whose `ntdll`
/// is a build a family is accepted for): a segment heap by its signature,
/// an NT heap by the one layout family that validates.
fn classify(bytes: &dyn HeapBytes, ptr: u64, base: u64) -> Candidate {
    let r = Reader::new(bytes, ptr);
    let segment_at = SEGMENT_HEAP_SIGNATURE_AT[usize::from(ptr == 8)];
    if base.checked_add(segment_at).and_then(|at| r.u32(at)) == Some(SEGMENT_HEAP_SIGNATURE) {
        return Candidate::Segment;
    }
    let mut found: Option<(&'static NtLayout, HeapHead)> = None;
    let mut refused: Option<HeapRefusalReason> = None;
    for family in layout::families(ptr) {
        match nt::validate_heap(&r, family, base) {
            Ok(head) => {
                if found.is_some() {
                    return Candidate::Refused(HeapRefusalReason::AmbiguousLayout);
                }
                found = Some((family, head));
            }
            // One family per width today: its own refusal. (When a width has
            // several, the first family's refusal is kept; a heap no family
            // validates on is that.)
            Err(reason) => {
                refused.get_or_insert(reason);
            }
        }
    }
    match found {
        Some((family, head)) => Candidate::Nt(family, head),
        None => Candidate::Refused(refused.unwrap_or(HeapRefusalReason::HeadInvalid)),
    }
}

/// Whether `base` holds a heap that validates (either kind), or an NT heap
/// whose head validates with headers that are not encoded (a heap, refused
/// when walked).
fn is_heap(bytes: &dyn HeapBytes, ptr: u64, base: u64) -> bool {
    matches!(
        classify(bytes, ptr, base),
        Candidate::Nt(..)
            | Candidate::Segment
            | Candidate::Refused(HeapRefusalReason::UnencodedHeap)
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
    limits: &HeapWalkLimits,
    checkpoint: &Checkpoint<'_>,
) -> Result<Result<Vec<u64>, HeapRefusalReason>, Cancelled> {
    let r = Reader::new(bytes, ptr);
    let Some(ntdll) = ntdll else {
        return Ok(Err(HeapRefusalReason::HeapListNotFound));
    };
    let sections = match writable_sections(&r, ntdll) {
        Ok(sections) => sections,
        Err(reason) => return Ok(Err(reason)),
    };
    let mut found: Vec<Vec<u64>> = Vec::new();
    let mut cut: Option<u64> = None;
    let mut stride = checkpoint.stride(PER_ITEM);
    for (start, declared) in sections {
        let size = declared.min(limits.max_list_search_bytes());
        if size < declared {
            cut = Some(cut.unwrap_or(0).max(declared));
        }
        let Some(data) = r.slice(start, size) else {
            continue;
        };
        let step = ptr as usize;
        for offset in (0..data.len().saturating_sub(2 * step - 1)).step_by(step) {
            if stride.tick() {
                checkpoint.check()?;
            }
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
            // The first descriptor names the process heap (it is created
            // first): the filter that makes the search cheap.
            if flink.checked_add(2 * ptr).and_then(|at| r.ptr(at)) != Some(process_heap) {
                continue;
            }
            let (nodes, refusal) = nt::walk_list(
                &r,
                head,
                limits.list_cap(HeapLimit::Heaps),
                &mut nt::Claims::default(),
            );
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
    Ok(match found.len() {
        0 => Err(match cut {
            // Not found in what was searched, and a section was searched in
            // part: the ceiling is the reason, not the absence.
            Some(declared) => HeapRefusalReason::LimitReached {
                limit: HeapLimit::ListSearchBytes,
                reached: declared,
            },
            None => HeapRefusalReason::HeapListNotFound,
        }),
        1 => Ok(found.pop().unwrap_or_default()),
        _ => Err(HeapRefusalReason::HeapListAmbiguous),
    })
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
/// a header that names one range many times costs one search of it. A
/// header declaring more than [`MAX_HEAP_IMAGE_SECTIONS`] sections is
/// refused by name.
fn writable_sections(r: &Reader<'_>, base: u64) -> Result<Vec<(u64, u64)>, HeapRefusalReason> {
    const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
    let mut out: Vec<(u64, u64)> = Vec::new();
    if r.u16(base) != Some(0x5a4d) {
        return Ok(out);
    }
    let Some(nt) = r
        .u32_at(base, 0x3c)
        .and_then(|lfanew| Reader::at(base, u64::from(lfanew)))
    else {
        return Ok(out);
    };
    if r.u32(nt) != Some(0x0000_4550) {
        return Ok(out);
    }
    let (Some(count), Some(optional)) = (r.u16_at(nt, 6), r.u16_at(nt, 20)) else {
        return Ok(out);
    };
    if u64::from(count) > MAX_HEAP_IMAGE_SECTIONS {
        return Err(HeapRefusalReason::LimitReached {
            limit: HeapLimit::ImageSections,
            reached: u64::from(count),
        });
    }
    let Some(table) = Reader::at(nt, 24 + u64::from(optional)) else {
        return Ok(out);
    };
    for i in 0..u64::from(count) {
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
            out.push((start, start.saturating_add(u64::from(virtual_size))));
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
    Ok(merged
        .into_iter()
        .map(|(start, end)| (start, end - start))
        .collect())
}

/// The machine of the PE image at `base`, from its file header.
fn machine(r: &Reader<'_>, base: u64) -> Option<u16> {
    let lfanew = u64::from(r.u32_at(base, 0x3c)?);
    r.u16_at(Reader::at(base, lfanew)?, 4)
}

/// Whether `path` names `ntdll.dll`.
fn is_ntdll(path: &str) -> bool {
    path.rsplit(['\\', '/'])
        .next()
        .is_some_and(|file| file.eq_ignore_ascii_case("ntdll.dll"))
}

/// The `ntdll` of the world of pointer size `ptr`: the module named
/// `ntdll.dll` whose in-memory header says the world's machine.
fn ntdll_of<'m>(
    bytes: &dyn HeapBytes,
    modules: &'m [ModuleRecord],
    ptr: u64,
) -> Option<&'m ModuleRecord> {
    let r = Reader::new(bytes, ptr);
    let wanted = if ptr == 8 { 0x8664 } else { 0x014c };
    modules
        .iter()
        .filter(|m| is_ntdll(&m.path))
        .find(|m| machine(&r, m.base) == Some(wanted))
}

/// The identity of the world's `ntdll`: its own, else the other world's
/// (one system ships both from one build), else a record whose machine the
/// dump does not carry (its header not captured), else none. A record whose
/// header names another machine (an ARM64 `ntdll`) is never taken: its
/// build number says nothing about these tables (K1 fix round 2).
fn identity_of(bytes: &dyn HeapBytes, modules: &[ModuleRecord], ptr: u64) -> NtdllIdentity {
    let other = if ptr == 8 { 4 } else { 8 };
    ntdll_of(bytes, modules, ptr)
        .or_else(|| ntdll_of(bytes, modules, other))
        .or_else(|| {
            let r = Reader::new(bytes, ptr);
            modules
                .iter()
                .find(|m| is_ntdll(&m.path) && machine(&r, m.base).is_none())
        })
        .map(|m| NtdllIdentity {
            version: m.version,
            timestamp: m.timestamp,
        })
        .unwrap_or_default()
}

/// What the walk of every heap shares.
pub(crate) struct Walk<'a, 'p> {
    pub limits: &'a HeapWalkLimits,
    pub checkpoint: &'a Checkpoint<'p>,
    /// The blocks the walk may still report.
    pub budget: usize,
    pub claims: nt::Claims,
}

impl Walk<'_, '_> {
    /// The refusal for a spent block budget.
    pub(crate) fn blocks_reached(&self) -> HeapRefusalReason {
        HeapRefusalReason::LimitReached {
            limit: HeapLimit::Blocks,
            reached: self.limits.max_blocks() as u64,
        }
    }
}

/// Walk every heap of the dump (see the module doc of `dump_heap`).
pub(crate) fn walk_all(
    bytes: &dyn HeapBytes,
    tebs: &[u64],
    modules: &[ModuleRecord],
    limits: &HeapWalkLimits,
    checkpoint: &Checkpoint<'_>,
) -> Result<DumpHeaps, Cancelled> {
    let mut refusals: Vec<(HeapWidth, HeapRefusal)> = Vec::new();
    let worlds = worlds_of_threads(bytes, tebs, checkpoint)?;
    for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
        if worlds.is_empty() {
            refusals.push((
                width,
                HeapRefusal {
                    at: tebs.first().copied(),
                    reason: HeapRefusalReason::NoProcessEnvironment,
                },
            ));
        }
    }
    let mut walk = Walk {
        limits,
        checkpoint,
        budget: limits.max_blocks(),
        claims: nt::Claims::default(),
    };
    let mut seen: BTreeSet<(HeapWidth, u64)> = BTreeSet::new();
    // `(width, base, discovery, refused before any read)`.
    let mut found: Vec<(HeapWidth, u64, Discovery, Option<HeapRefusalReason>)> = Vec::new();
    // Which widths' builds a family is accepted for: read from the module
    // list, so a dump without a usable TEB is still scanned when its
    // `ntdll` is known.
    let accepted = [4u64, 8].map(|ptr| identity_of(bytes, modules, ptr).accepted());
    // An accepted build at a revision the tables were not measured on is
    // walked, and named once per ntdll.
    let mut notes = crate::diagnostics::Diagnostics::new();
    let mut noted: Vec<[u16; 4]> = Vec::new();
    for ptr in [4u64, 8] {
        if let Some(v) = identity_of(bytes, modules, ptr).unmeasured_revision()
            && !noted.contains(&v)
        {
            noted.push(v);
            notes.push(crate::diagnostics::Refusal::note(
                "ntdll",
                format!(
                    "ntdll {}.{}.{}.{} is build {} at a revision the heap layout tables were not measured on; its heaps are walked with them, each head and block still proving itself",
                    v[0], v[1], v[2], v[3], v[2]
                ),
                crate::diagnostics::HEAP_NTDLL_REVISION_UNMEASURED,
            ));
        }
    }
    for world in &worlds {
        let ptr = world.width.pointer_bytes();
        let r = Reader::new(bytes, ptr);
        let identity = identity_of(bytes, modules, ptr);
        let ntdll = ntdll_of(bytes, modules, ptr).map(|m| m.base);
        let process_heap_at = world.peb.saturating_add(if ptr == 8 {
            PEB64_PROCESS_HEAP
        } else {
            PEB32_PROCESS_HEAP
        });
        let Some(process_heap) = r.ptr(process_heap_at).filter(|&h| h != 0) else {
            refusals.push((
                world.width,
                HeapRefusal {
                    at: Some(process_heap_at),
                    reason: HeapRefusalReason::NoProcessEnvironment,
                },
            ));
            continue;
        };
        if !identity.accepted() {
            // Not a byte of this world's heaps is read as structure: the
            // build is refused by name, once for the world and on the heap
            // its PEB names.
            let reason = identity.unknown();
            refusals.push((world.width, HeapRefusal { at: ntdll, reason }));
            if seen.insert((world.width, process_heap)) {
                found.push((
                    world.width,
                    process_heap,
                    Discovery::ProcessHeap,
                    Some(reason),
                ));
            }
            continue;
        }
        match heap_list(bytes, ptr, process_heap, ntdll, limits, checkpoint)? {
            Ok(heaps) => {
                for heap in heaps {
                    if seen.insert((world.width, heap)) {
                        found.push((world.width, heap, Discovery::HeapList, None));
                    }
                }
            }
            Err(reason) => {
                refusals.push((world.width, HeapRefusal { at: ntdll, reason }));
                if seen.insert((world.width, process_heap)) {
                    found.push((world.width, process_heap, Discovery::ProcessHeap, None));
                }
            }
        }
        checkpoint.check()?;
    }
    // The scan: every captured region start that validates as a heap and is
    // on no list, in a world whose build is accepted.
    let mut stride = checkpoint.stride(PER_ITEM);
    for (start, _) in bytes.region_spans() {
        if stride.tick() {
            checkpoint.check()?;
        }
        if start & 0xfff != 0 {
            continue;
        }
        for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
            let ptr = width.pointer_bytes();
            if !accepted[usize::from(ptr == 8)] {
                continue;
            }
            if width == HeapWidth::Bits32 && start > MAX_USER_ADDRESS_32 {
                continue;
            }
            if seen.contains(&(width, start)) {
                continue;
            }
            if is_heap(bytes, ptr, start) {
                seen.insert((width, start));
                found.push((width, start, Discovery::SignatureScan, None));
            }
        }
    }
    // The worlds in order (32-bit first, each in discovery order) before the
    // ceiling cuts, and one refusal for each world that lost heaps (K1 fix
    // round 2: the cut used to fall before the sort, and was always filed
    // under the 32-bit world).
    found.sort_by_key(|&(width, _, _, _)| width);
    if found.len() > limits.max_heaps() {
        let lost: BTreeSet<HeapWidth> = found[limits.max_heaps()..]
            .iter()
            .map(|&(width, _, _, _)| width)
            .collect();
        found.truncate(limits.max_heaps());
        for width in lost {
            refusals.push((
                width,
                HeapRefusal {
                    at: None,
                    reason: HeapRefusalReason::LimitReached {
                        limit: HeapLimit::Heaps,
                        reached: limits.max_heaps() as u64,
                    },
                },
            ));
        }
    }
    let mut heaps = Vec::new();
    for (width, base, discovery, refused) in found {
        checkpoint.check()?;
        let heap = walk_heap(bytes, width, base, discovery, refused, &mut walk)?;
        heaps.push(heap);
    }
    super::segment::walk_segment_heaps(bytes, &mut heaps, &mut walk)?;
    super::lfh::walk_front_ends(bytes, &mut heaps, &mut walk)?;
    let spans = bytes.region_spans();
    for heap in &mut heaps {
        checkpoint.check()?;
        heap.blocks.sort_by_key(|block| block.address);
        heap.gaps = split_on_capture(std::mem::take(&mut heap.gaps), &spans);
        heap.gaps.sort_by_key(|gap| gap.start);
        super::crt::refine(&Reader::new(bytes, heap.width.pointer_bytes()), heap);
    }
    let mut out = DumpHeaps::from_parts(heaps, refusals);
    out.notes = notes;
    checkpoint.finish(out)
}

/// Every gap that says what the dump carries (`NotCaptured`, and the
/// `Unwalkable` stretches a walk could not prove) split on the dump's
/// captured ranges `spans` (ascending, `(start, length)`), so a
/// `NotCaptured` gap is exactly bytes the dump does not carry: the captured
/// part of a `NotCaptured` gap is `Unwalkable(NotCaptured)` (the walk lost
/// its place at bytes before it), and the uncaptured part of an
/// `Unwalkable` gap is `NotCaptured`. Linear in the gaps and the spans each
/// one crosses.
pub(crate) fn split_on_capture(gaps: Vec<HeapGap>, spans: &[(u64, u64)]) -> Vec<HeapGap> {
    let mut out = Vec::new();
    for gap in gaps {
        let captured_kind = match gap.kind {
            HeapGapKind::NotCaptured => HeapGapKind::Unwalkable(HeapRefusalReason::NotCaptured),
            HeapGapKind::Unwalkable(_) => gap.kind,
            _ => {
                out.push(gap);
                continue;
            }
        };
        let mut at = gap.start;
        // The first span that ends after `at`.
        let mut i = spans.partition_point(|&(start, len)| start.saturating_add(len) <= at);
        let push = |start: u64, end: u64, kind: HeapGapKind, out: &mut Vec<HeapGap>| {
            if start >= end {
                return;
            }
            match out.last_mut() {
                Some(last) if last.end == start && last.kind == kind => last.end = end,
                _ => out.push(HeapGap { start, end, kind }),
            }
        };
        while at < gap.end {
            match spans.get(i) {
                Some(&(start, len)) if start <= at => {
                    let end = start.saturating_add(len).min(gap.end);
                    push(at, end, captured_kind, &mut out);
                    at = end;
                    i += 1;
                }
                Some(&(start, _)) => {
                    let end = start.min(gap.end);
                    push(at, end, HeapGapKind::NotCaptured, &mut out);
                    at = end;
                }
                None => {
                    push(at, gap.end, HeapGapKind::NotCaptured, &mut out);
                    at = gap.end;
                }
            }
        }
    }
    out
}

/// Walk one heap: classify it, then its back end.
fn walk_heap(
    bytes: &dyn HeapBytes,
    width: HeapWidth,
    base: u64,
    discovery: Discovery,
    refused: Option<HeapRefusalReason>,
    walk: &mut Walk<'_, '_>,
) -> Result<Heap, Cancelled> {
    let ptr = width.pointer_bytes();
    let mut heap = Heap {
        base,
        width,
        kind: HeapKind::Unknown,
        front_end: FrontEnd::NotApplicable,
        discovery,
        layout: None,
        segments: Vec::new(),
        blocks: Vec::new(),
        gaps: Vec::new(),
        refusals: Vec::new(),
        crt_debug_blocks: Vec::new(),
    };
    if let Some(reason) = refused {
        heap.refusals.push(HeapRefusal {
            at: Some(base),
            reason,
        });
        return Ok(heap);
    }
    match classify(bytes, ptr, base) {
        // Walked after every heap is classified: its keys are the world's.
        Candidate::Segment => heap.kind = HeapKind::Segment,
        Candidate::Refused(reason) => {
            // An unencoded heap's head held: it is an NT heap.
            if reason == HeapRefusalReason::UnencodedHeap {
                heap.kind = HeapKind::Nt;
            }
            heap.refusals.push(HeapRefusal {
                at: Some(base),
                reason,
            });
        }
        Candidate::Nt(layout, head) => {
            heap.kind = HeapKind::Nt;
            heap.layout = Some(layout.family);
            heap.front_end = match head.front_end_type {
                0 => FrontEnd::None,
                2 => FrontEnd::Lfh,
                other => {
                    heap.refusals.push(HeapRefusal {
                        at: Some(base),
                        reason: HeapRefusalReason::UnknownFrontEnd,
                    });
                    FrontEnd::Other(other)
                }
            };
            let r = Reader::new(bytes, ptr);
            let backend = nt::walk_backend(&r, layout, base, &head, walk)?;
            heap.segments = backend.segments;
            heap.blocks = backend.blocks;
            heap.gaps = backend.gaps;
            heap.refusals.extend(backend.refusals);
        }
    }
    Ok(heap)
}
