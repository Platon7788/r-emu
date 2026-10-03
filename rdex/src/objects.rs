//! Task K2: a census of C++ objects in a dump.
//!
//! A word that equals a known vftable head is a candidate. It becomes an
//! object only when a proof says so, and each object carries the state,
//! the tier and the proofs the method in
//! `docs/superpowers/plans/2026-10-02-k2-objects-method.md` names. A bare
//! vptr word stays unverified and is not reported as an object. A copied
//! vptr in a zeroed heap block is unverified when a real instance of the
//! same vftable, on a stack or in a global, has a non-zero tail. No engine
//! registry is read.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::dump_heap::{BlockState, DumpHeaps, HeapPlace};
use crate::rtti::{TypeInfo, VTableKind};

/// One vftable head the census matches words against.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VftableHead {
    /// The address a vptr holds.
    pub head: u64,
    /// The class's first vftable: the identity the census names the class by.
    pub class_key: u64,
    /// `COL.offset` (MSVC) or the equivalent: subtracted from the word's
    /// address to reach the complete object.
    pub offset: i64,
    /// `COL.cdOffset` when the image has one, else 0.
    pub cd_offset: i32,
    /// 4 or 8.
    pub width: u8,
    /// How many complete vftables the class has.
    pub class_tables: u16,
    /// The vftable's first slot, 0 when it has none. A store of `head` next
    /// to this slot is the destructor's.
    pub slot0: u64,
}

/// Where a constructor or a destructor writes `head`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct VptrStore {
    /// The instruction.
    pub at: u64,
    /// The vftable it writes.
    pub head: u64,
    /// The store is the destructor's (it sits in the function the vftable's
    /// first slot reaches), not the constructor's.
    pub destructor: bool,
}

/// One section of a module, as the census uses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ImageSpan {
    /// First byte.
    pub start: u64,
    /// One past the last byte.
    pub end: u64,
    /// `IMAGE_SCN_MEM_EXECUTE`.
    pub executable: bool,
    /// `IMAGE_SCN_MEM_WRITE`.
    pub writable: bool,
}

/// One module's recovered types.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct ImageTypes<'a> {
    /// The module's mapped base.
    pub base: u64,
    /// `SizeOfImage`.
    pub size: u64,
    /// What [`crate::rtti::recover_types_from_memory`] said.
    pub types: &'a TypeInfo,
}

impl VftableHead {
    /// A complete class's only vftable, at offset 0.
    #[must_use]
    pub fn primary(head: u64, width: u8) -> Self {
        Self {
            head,
            class_key: head,
            offset: 0,
            cd_offset: 0,
            width,
            class_tables: 1,
            slot0: 0,
        }
    }
}

impl Prepared {
    /// A catalog of heads, with no stores and no sections.
    #[must_use]
    pub fn from_heads(heads: Vec<VftableHead>) -> Self {
        Self {
            heads,
            stores: Vec::new(),
            spans: Vec::new(),
        }
    }
}

impl<'a> ImageTypes<'a> {
    /// One module.
    #[must_use]
    pub fn new(base: u64, size: u64, types: &'a TypeInfo) -> Self {
        Self { base, size, types }
    }
}

/// What [`prepare`] lifts out of the modules, for [`census`] to borrow.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Prepared {
    /// Every complete vftable.
    pub heads: Vec<VftableHead>,
    /// Every store of one of those heads found in an executable section.
    pub stores: Vec<VptrStore>,
    /// The sections.
    pub spans: Vec<ImageSpan>,
}

/// The bytes, heaps and roots one census reads.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct CensusInput<'a> {
    /// Captured ranges, in any order: `(start, bytes)`.
    pub regions: &'a [(u64, &'a [u8])],
    /// The heap walk.
    pub heaps: &'a DumpHeaps,
    /// From [`prepare`].
    pub prepared: &'a Prepared,
    /// Each thread's stack, `[start, end)`.
    pub stacks: &'a [(u64, u64)],
    /// Register values captured with the threads.
    pub registers: &'a [u64],
}

impl<'a> CensusInput<'a> {
    /// The inputs of one census.
    #[must_use]
    pub fn new(
        regions: &'a [(u64, &'a [u8])],
        heaps: &'a DumpHeaps,
        prepared: &'a Prepared,
        stacks: &'a [(u64, u64)],
        registers: &'a [u64],
    ) -> Self {
        Self {
            regions,
            heaps,
            prepared,
            stacks,
            registers,
        }
    }
}

/// One reported object, in the words `corpus_facts` writes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReportedObject {
    /// 4 or 8.
    pub width: u8,
    /// The complete object's start.
    pub start: u64,
    /// `live`, `stale`, `in_construction`, `in_destruction`, `embedded`,
    /// `array_element`.
    pub state: &'static str,
    /// `proven`, `observed`, `candidate`.
    pub tier: &'static str,
    /// `heap`, `stack`, `global`, `pool`, `array`, `embedded`.
    pub location: &'static str,
    /// The vftable of the class named, at that class's first vfptr.
    pub class_vftable: u64,
    /// `exact` or `at_least`.
    pub exactness: &'static str,
    /// The proofs' rule ids.
    pub proofs: Vec<&'static str>,
}

/// The census of one dump.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Census {
    /// `ok`, or `refused:cap` when [`MAX_CANDIDATE_WORDS`] stopped the scan.
    pub status: &'static str,
    /// Vptr-like words.
    pub candidates: u64,
    /// Of those, words no proof made an object.
    pub unverified: u64,
    /// The objects, ascending by start.
    pub objects: Vec<ReportedObject>,
    /// `(width, address, value)` of every candidate word.
    pub words: Vec<(u8, u64, u64)>,
}

/// The most candidate words one census keeps. Past it the scan stops and
/// the status says so, rather than growing with a hostile dump.
pub const MAX_CANDIDATE_WORDS: u64 = 2_000_000;

const TAIL: usize = 12;
const STORE_WINDOW: u64 = 0x180;
const EXECUTE: u32 = 0x2000_0000;
const WRITE: u32 = 0x8000_0000;

/// The heads, the stores and the sections of `images`.
#[must_use]
pub fn prepare(images: &[ImageTypes<'_>], regions: &[(u64, &[u8])]) -> Prepared {
    let mut heads = Vec::new();
    for image in images {
        heads.extend(heads_of(image.types));
    }
    heads.sort_by_key(|h| (h.head, h.width));
    heads.dedup_by_key(|h| (h.head, h.width));
    let mut spans = Vec::new();
    for image in images {
        spans.extend(sections(image.base, image.size, regions));
    }
    let stores = find_stores(regions, &spans, &heads);
    Prepared {
        heads,
        stores,
        spans,
    }
}

/// The heads [`prepare`] would take from `info` alone.
#[must_use]
pub fn heads_of(info: &TypeInfo) -> Vec<VftableHead> {
    let width: u8 = if info.is_64_bit { 8 } else { 4 };
    let mut by_class: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
    for (i, vt) in info.vtables.iter().enumerate() {
        if !matches!(vt.kind, VTableKind::Complete) {
            continue;
        }
        let Some(class) = vt.class else { continue };
        by_class.entry(class.0).or_default().push(i);
    }
    let mut out = Vec::new();
    for indexes in by_class.values() {
        let tables = indexes.len() as u16;
        let first = indexes
            .iter()
            .copied()
            .min_by_key(|&i| (info.vtables[i].subobject_offset, info.vtables[i].va))
            .expect("a class with a vtable has one");
        let class_key = info.vtables[first].va;
        for &i in indexes {
            let vt = &info.vtables[i];
            out.push(VftableHead {
                head: vt.va,
                class_key,
                offset: vt.subobject_offset,
                cd_offset: vt.constructor_displacement.unwrap_or(0),
                width,
                class_tables: tables,
                slot0: vt.slots.first().map(|s| s.va).unwrap_or(0),
            });
        }
    }
    out
}

/// The census of `input`.
#[must_use]
pub fn census(input: &CensusInput<'_>) -> Census {
    let prepared = input.prepared;
    let mut sorted = input.regions.to_vec();
    sorted.sort_by_key(|r| r.0);
    let mem = Mem {
        regions: &sorted,
        heaps: input.heaps,
        stacks: input.stacks,
    };
    let mut by_head: HashMap<(u8, u64), usize> = HashMap::new();
    for (i, head) in prepared.heads.iter().enumerate() {
        if head.head >= 0x1_0000 {
            by_head.insert((head.width, head.head), i);
        }
    }
    let mut words: Vec<(u8, u64, u64)> = Vec::new();
    let mut hits: Vec<(u64, usize)> = Vec::new();
    let mut stopped = false;
    for &(start, bytes) in input.regions {
        if stopped {
            break;
        }
        for width in [4u8, 8] {
            if !prepared.heads.iter().any(|h| h.width == width) {
                continue;
            }
            let step = u64::from(width);
            let aligned = start.wrapping_add(start.wrapping_neg() % step);
            let mut at = if aligned < start {
                aligned.wrapping_add(step)
            } else {
                aligned
            };
            while at.saturating_add(step) <= start + bytes.len() as u64 {
                if words.len() as u64 >= MAX_CANDIDATE_WORDS {
                    stopped = true;
                    break;
                }
                let value = read_width(&bytes[(at - start) as usize..], width);
                if let Some(&index) = by_head.get(&(width, value)) {
                    words.push((width, at, value));
                    hits.push((at, index));
                }
                at += step;
            }
        }
    }
    words.sort_by_key(|&(w, a, _)| (a, w));
    words.dedup();

    let mut groups: BTreeMap<(u8, u64), Vec<(u64, usize)>> = BTreeMap::new();
    for (addr, index) in hits {
        let head = &prepared.heads[index];
        let start = object_start(addr, head, &mem);
        if span_has(start, &prepared.spans, true) {
            continue;
        }
        groups
            .entry((head.width, start))
            .or_default()
            .push((addr, index));
    }

    let mut drafts = Vec::new();
    for ((width, start), group) in &groups {
        if let Some(draft) = draft_of(*width, *start, group, prepared, &mem) {
            drafts.push(draft);
        }
    }
    let mut strong_tail: HashMap<(u8, u64), bool> = HashMap::new();
    for d in &drafts {
        if d.head_vas.len() >= 2 || d.place == Place::Stack || d.place == Place::Global {
            let nonzero = tail_nonzero(&mem, d.start, d.width);
            let e = strong_tail.entry((d.width, d.class_key)).or_default();
            *e = *e || nonzero;
        }
    }
    tag_containers(&mut drafts, &mem);

    let windows = store_windows(&prepared.stores);
    let stack_ranges = input.stacks;
    let stack_words = pointers_in(&mem, stack_ranges);
    let data_spans: Vec<(u64, u64)> = prepared
        .spans
        .iter()
        .filter(|s| s.writable && !s.executable)
        .map(|s| (s.start, s.end))
        .collect();
    let global_words = pointers_in(&mem, &data_spans);
    let stack_set: BTreeSet<u64> = stack_words.iter().copied().collect();
    let global_set: BTreeSet<u64> = global_words.iter().copied().collect();
    let register_set: BTreeSet<u64> = input.registers.iter().copied().collect();

    let mut objects = Vec::new();
    let mut used = 0u64;
    for d in &drafts {
        if suppress_decoy(d, &strong_tail, &mem) || isolated_stack(d, &drafts) {
            continue;
        }
        let mut state = d.state;
        let mut exactness = d.exactness;
        let mut proofs = d.proofs.clone();
        if (state == "live" || state == "array_element" || state == "embedded")
            && let Some(life) = lifecycle(d, &windows, &stack_words, &prepared.spans)
        {
            state = life;
            exactness = "at_least";
            proofs.push(if life == "in_destruction" {
                "object.lifecycle.dtor"
            } else {
                "object.lifecycle.ctor"
            });
        }
        if stack_set.contains(&d.start) || d.place == Place::Stack {
            proofs.push("object.reach.stack");
        }
        if global_set.contains(&d.start) || d.place == Place::Global {
            proofs.push("object.reach.global");
        }
        if register_set.contains(&d.start) {
            proofs.push("object.reach.register");
        }
        proofs.sort_unstable();
        proofs.dedup();
        let tier = tier_of(&proofs, d.head_vas.len(), state);
        objects.push(ReportedObject {
            width: d.width,
            start: d.start,
            state,
            tier,
            location: d.location,
            class_vftable: if exactness == "exact" {
                d.class_key
            } else {
                d.seen_head
            },
            exactness,
            proofs,
        });
        used += d.head_vas.len() as u64;
    }
    objects.sort_by_key(|o| (o.start, o.width));
    Census {
        status: if stopped { "refused:cap" } else { "ok" },
        candidates: words.len() as u64,
        unverified: words.len() as u64 - used.min(words.len() as u64),
        objects,
        words,
    }
}

/// `corpus_facts` names a word's width the way the heap lines do: 64 or 32,
/// not 8 or 4. The census itself counts bytes.
fn fact_width(width: u8) -> u8 {
    if width == 8 || width == 64 { 64 } else { 32 }
}

/// The `census`, `cobject` and `vword` lines.
pub fn write_facts(out: &mut String, census: &Census) {
    use std::fmt::Write as _;
    let _ = writeln!(
        out,
        "census\t{}\t{:x}\t{:x}",
        census.status, census.candidates, census.unverified
    );
    for o in &census.objects {
        let proofs = if o.proofs.is_empty() {
            "-".to_string()
        } else {
            o.proofs.join(",")
        };
        let _ = writeln!(
            out,
            "cobject\t{}\t{:x}\t{}\t{}\t{}\t{:x}\t{}\t{proofs}",
            fact_width(o.width),
            o.start,
            o.state,
            o.tier,
            o.location,
            o.class_vftable,
            o.exactness
        );
    }
    for &(width, address, value) in &census.words {
        let _ = writeln!(out, "vword\t{}\t{address:x}\t{value:x}", fact_width(width));
    }
}

struct Draft {
    width: u8,
    start: u64,
    class_key: u64,
    seen_head: u64,
    head_vas: Vec<u64>,
    exactness: &'static str,
    state: &'static str,
    location: &'static str,
    place: Place,
    proofs: Vec<&'static str>,
    user: Option<u64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Busy,
    Free,
    Stack,
    Global,
    None,
}

struct Mem<'a> {
    regions: &'a [(u64, &'a [u8])],
    heaps: &'a DumpHeaps,
    stacks: &'a [(u64, u64)],
}

impl<'a> Mem<'a> {
    fn bytes(&self, address: u64, len: usize) -> Option<&'a [u8]> {
        // `regions` is sorted by start. A dump's ranges do not overlap.
        let i = self.regions.partition_point(|&(start, _)| start <= address);
        let (start, bytes) = self.regions.get(i.checked_sub(1)?)?;
        if address < *start {
            return None;
        }
        let offset = usize::try_from(address - start).ok()?;
        bytes.get(offset..offset.checked_add(len)?)
    }

    fn word(&self, address: u64, width: u8) -> Option<u64> {
        self.bytes(address, width as usize)
            .map(|b| read_width(b, width))
    }

    fn i32(&self, address: u64) -> Option<i32> {
        self.bytes(address, 4)
            .map(|b| i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
}

fn draft_of(
    width: u8,
    start: u64,
    group: &[(u64, usize)],
    prepared: &Prepared,
    mem: &Mem<'_>,
) -> Option<Draft> {
    let mut counts: BTreeMap<u64, usize> = BTreeMap::new();
    for &(_, index) in group {
        *counts.entry(prepared.heads[index].class_key).or_default() += 1;
    }
    let (&class_key, _) = counts
        .iter()
        .max_by_key(|(k, n)| (*n, std::cmp::Reverse(**k)))?;
    let class_tables = prepared
        .heads
        .iter()
        .find(|h| h.class_key == class_key)?
        .class_tables;
    let mine: Vec<usize> = group
        .iter()
        .copied()
        .filter(|&(_, index)| prepared.heads[index].class_key == class_key)
        .map(|(_, index)| index)
        .collect();
    let head_vas: Vec<u64> = mine.iter().map(|&i| prepared.heads[i].head).collect();
    let seen_head = *head_vas.first().unwrap_or(&class_key);
    let exact = head_vas.len() as u16 >= class_tables && class_tables > 0;
    let (place, user) = locate(start, mem, prepared);
    let (state, location, proof) = match place {
        Place::Free => ("stale", "heap", "object.heap.free"),
        Place::Busy => ("live", "heap", "object.heap"),
        Place::Stack => ("live", "stack", "object.stack"),
        Place::Global => ("live", "global", "object.global"),
        Place::None => return None,
    };
    let mut proofs = vec![proof];
    if head_vas.len() >= 2 {
        proofs.push("object.mi");
    }
    Some(Draft {
        width,
        start,
        class_key,
        seen_head,
        head_vas,
        exactness: if exact { "exact" } else { "at_least" },
        state,
        location,
        place,
        proofs,
        user,
    })
}

fn locate(start: u64, mem: &Mem<'_>, prepared: &Prepared) -> (Place, Option<u64>) {
    match mem.heaps.place_at(start) {
        HeapPlace::Block(_, block) => match block.state {
            BlockState::Free => (Place::Free, block.user_address),
            BlockState::Busy => (Place::Busy, block.user_address.or(Some(block.address))),
            BlockState::Internal(_) => (Place::None, None),
        },
        _ if mem.stacks.iter().any(|&(s, e)| s <= start && start < e) => (Place::Stack, None),
        _ if span_has(start, &prepared.spans, false) => (Place::Global, None),
        _ => (Place::None, None),
    }
}

/// `executable` selects executable spans; otherwise writable non-executable.
fn span_has(address: u64, spans: &[ImageSpan], executable: bool) -> bool {
    spans.iter().any(|s| {
        let kind = if executable {
            s.executable
        } else {
            s.writable && !s.executable
        };
        kind && s.start <= address && address < s.end
    })
}

fn tag_containers(drafts: &mut [Draft], mem: &Mem<'_>) {
    let mut by_user: BTreeMap<(u8, u64), Vec<usize>> = BTreeMap::new();
    for (i, d) in drafts.iter().enumerate() {
        if d.place == Place::Busy
            && let Some(user) = d.user
        {
            by_user.entry((d.width, user)).or_default().push(i);
        }
    }
    for indexes in by_user.values() {
        if indexes.len() < 2 {
            continue;
        }
        let width = drafts[indexes[0]].width;
        let user = drafts[indexes[0]].user.unwrap();
        let mut starts: Vec<u64> = indexes.iter().map(|&i| drafts[i].start).collect();
        starts.sort_unstable();
        starts.dedup();
        if starts.len() < 2 {
            continue;
        }
        let stride = starts[1] - starts[0];
        let uniform = stride != 0 && starts.windows(2).all(|w| w[1] - w[0] == stride);
        if uniform {
            let first = starts[0];
            let header = first.saturating_sub(user);
            let count = mem.word(user, width).unwrap_or(0);
            if header == u64::from(width) && count == starts.len() as u64 {
                for &i in indexes {
                    drafts[i].location = "array";
                    drafts[i].state = "array_element";
                    drafts[i].proofs.push("object.array");
                }
                continue;
            }
            if header > u64::from(width) {
                let free = header_slots(mem, user, first, width);
                for &i in indexes {
                    drafts[i].location = "pool";
                    drafts[i].proofs.push("object.pool");
                    if free.contains(&drafts[i].start) {
                        drafts[i].state = "stale";
                        drafts[i].exactness = "at_least";
                        drafts[i].proofs.retain(|p| *p != "object.heap");
                        drafts[i].proofs.push("object.heap.free");
                    }
                }
                continue;
            }
        }
        // Several objects in one block, not an array and not a pool: the
        // one at the block's start contains the others.
        let owner_start = indexes
            .iter()
            .copied()
            .find(|&i| drafts[i].start == user)
            .map(|i| drafts[i].start)
            .unwrap_or_else(|| indexes.iter().map(|&i| drafts[i].start).min().unwrap());
        for &i in indexes {
            if drafts[i].start == owner_start {
                continue;
            }
            drafts[i].location = "embedded";
            drafts[i].state = "embedded";
            drafts[i].proofs.push("object.embedded");
        }
    }
}

fn header_slots(mem: &Mem<'_>, user: u64, first: u64, width: u8) -> BTreeSet<u64> {
    let mut out = BTreeSet::new();
    let step = u64::from(width);
    let mut at = user;
    while at.saturating_add(step) <= first {
        if let Some(p) = mem.word(at, width)
            && p >= first
        {
            out.insert(p);
        }
        at += step;
    }
    out
}

/// A stack temporary a returned function left behind sits far from the
/// live frame. The live frame's objects sit within a kilobyte of each
/// other; an isolated one is not reported.
fn isolated_stack(d: &Draft, drafts: &[Draft]) -> bool {
    if d.place != Place::Stack {
        return false;
    }
    let others = drafts.iter().filter(|o| o.place == Place::Stack && o.start != d.start);
    let mut any = false;
    for o in others {
        any = true;
        if o.start.abs_diff(d.start) <= 0x1000 {
            return false;
        }
    }
    any
}

fn suppress_decoy(d: &Draft, strong_tail: &HashMap<(u8, u64), bool>, mem: &Mem<'_>) -> bool {
    if d.place != Place::Busy || d.head_vas.len() != 1 || d.location != "heap" || d.state != "live"
    {
        return false;
    }
    if !strong_tail
        .get(&(d.width, d.class_key))
        .copied()
        .unwrap_or(false)
    {
        return false;
    }
    !tail_nonzero(mem, d.start, d.width)
}

fn lifecycle(
    d: &Draft,
    windows: &[Window],
    stack_words: &[u64],
    spans: &[ImageSpan],
) -> Option<&'static str> {
    // A stack or global object is already constructed: the frame that
    // built it has the object itself, and a leftover return address must
    // not relabel it. The parked constructor and destructor in the witness
    // are heap objects.
    if d.place != Place::Busy {
        return None;
    }
    if !stack_words.contains(&d.start) {
        return None;
    }
    let heads: BTreeSet<u64> = d.head_vas.iter().copied().collect();
    // The constructor and the destructor of one class sit next to each
    // other, so a fixed window around either store covers both. The return
    // address belongs to the store it is closest to.
    let mut best: Option<(u64, bool)> = None;
    for &word in stack_words {
        if !span_has(word, spans, true) {
            continue;
        }
        for w in windows {
            if heads.contains(&w.head) && w.start <= word && word < w.end {
                let dist = word - w.start;
                if best.is_none_or(|(so_far, _)| dist < so_far) {
                    best = Some((dist, w.destructor));
                }
            }
        }
    }
    best.map(|(_, destructor)| {
        if destructor {
            "in_destruction"
        } else {
            "in_construction"
        }
    })
}

fn tier_of(proofs: &[&str], hits: usize, state: &str) -> &'static str {
    let lifecycle = proofs.iter().any(|p| p.starts_with("object.lifecycle"));
    let mi = proofs.contains(&"object.mi");
    let context = proofs.iter().any(|p| {
        matches!(
            *p,
            "object.heap"
                | "object.stack"
                | "object.global"
                | "object.array"
                | "object.pool"
                | "object.embedded"
        )
    });
    if mi
        && hits >= 2
        && context
        && !lifecycle
        && matches!(state, "live" | "embedded" | "array_element")
    {
        return "proven";
    }
    if proofs.len() >= 2 {
        "observed"
    } else {
        "candidate"
    }
}

struct Window {
    start: u64,
    end: u64,
    head: u64,
    destructor: bool,
}

fn store_windows(stores: &[VptrStore]) -> Vec<Window> {
    stores
        .iter()
        .map(|s| Window {
            start: s.at,
            end: s.at.saturating_add(STORE_WINDOW),
            head: s.head,
            destructor: s.destructor,
        })
        .collect()
}

fn object_start(addr: u64, head: &VftableHead, mem: &Mem<'_>) -> u64 {
    let mut start = addr.wrapping_sub(head.offset as u64);
    if head.cd_offset != 0
        && let Some(disp) = mem.i32(addr.wrapping_sub(head.cd_offset as u64))
    {
        start = (start as i64).wrapping_sub(i64::from(disp)) as u64;
    }
    start
}

fn tail_nonzero(mem: &Mem<'_>, start: u64, width: u8) -> bool {
    mem.bytes(start.wrapping_add(u64::from(width)), TAIL)
        .is_some_and(|b| b.iter().any(|&x| x != 0))
}

fn pointers_in(mem: &Mem<'_>, ranges: &[(u64, u64)]) -> Vec<u64> {
    let mut out = Vec::new();
    for &(start, end) in ranges {
        let mut at = start;
        let mut left = 1u64 << 18;
        while at.saturating_add(8) <= end && left > 0 {
            if let Some(v) = mem.word(at, 8) {
                out.push(v);
            }
            if let Some(v) = mem.word(at, 4) {
                out.push(v);
            }
            at += 4;
            left -= 1;
        }
    }
    out
}

fn read_width(bytes: &[u8], width: u8) -> u64 {
    if width == 8 {
        u64::from_le_bytes(bytes[..8].try_into().unwrap_or([0; 8]))
    } else {
        u64::from(u32::from_le_bytes(bytes[..4].try_into().unwrap_or([0; 4])))
    }
}

fn sections(base: u64, size: u64, regions: &[(u64, &[u8])]) -> Vec<ImageSpan> {
    let mut sorted = regions.to_vec();
    sorted.sort_by_key(|r| r.0);
    let empty = DumpHeaps::default();
    let mem = Mem {
        regions: &sorted,
        heaps: &empty,
        stacks: &[],
    };
    let Some(dos) = mem.bytes(base, 0x40) else {
        return Vec::new();
    };
    if dos[0] != b'M' || dos[1] != b'Z' {
        return Vec::new();
    }
    let lfanew = u32::from_le_bytes([dos[0x3c], dos[0x3d], dos[0x3e], dos[0x3f]]) as u64;
    let Some(pe) = mem.bytes(base + lfanew, 0x18) else {
        return Vec::new();
    };
    if &pe[..4] != b"PE\0\0" {
        return Vec::new();
    }
    let nsections = u16::from_le_bytes([pe[6], pe[7]]) as u64;
    let opt = u16::from_le_bytes([pe[20], pe[21]]) as u64;
    if nsections > 96 || opt > 0x1000 {
        return Vec::new();
    }
    let table = base + lfanew + 0x18 + opt;
    let mut out = Vec::new();
    for i in 0..nsections {
        let Some(row) = mem.bytes(table + i * 40, 40) else {
            break;
        };
        let virtual_size = u32::from_le_bytes([row[8], row[9], row[10], row[11]]) as u64;
        let virtual_addr = u32::from_le_bytes([row[12], row[13], row[14], row[15]]) as u64;
        let chars = u32::from_le_bytes([row[36], row[37], row[38], row[39]]);
        let start = base.saturating_add(virtual_addr);
        let end = start
            .saturating_add(virtual_size.max(1))
            .min(base.saturating_add(size));
        if end > start {
            out.push(ImageSpan {
                start,
                end,
                executable: chars & EXECUTE != 0,
                writable: chars & WRITE != 0,
            });
        }
    }
    out
}

fn find_stores(
    regions: &[(u64, &[u8])],
    spans: &[ImageSpan],
    heads: &[VftableHead],
) -> Vec<VptrStore> {
    let mut sorted = regions.to_vec();
    sorted.sort_by_key(|r| r.0);
    let empty = DumpHeaps::default();
    let mem = Mem {
        regions: &sorted,
        heaps: &empty,
        stacks: &[],
    };
    let mut by_width: HashMap<u8, HashMap<u64, usize>> = HashMap::new();
    for (i, head) in heads.iter().enumerate() {
        by_width.entry(head.width).or_default().insert(head.head, i);
    }
    let mut stores = Vec::new();
    for span in spans.iter().filter(|s| s.executable) {
        let len = usize::try_from(span.end - span.start).unwrap_or(0);
        let Some(bytes) = mem.bytes(span.start, len) else {
            continue;
        };
        let mut i = 0;
        while i + 7 < bytes.len() {
            let rex = bytes[i];
            if (0x40..=0x4f).contains(&rex) && bytes[i + 1] == 0x8d && bytes[i + 2] & 0xc7 == 0x05 {
                let disp = i32::from_le_bytes(bytes[i + 3..i + 7].try_into().unwrap());
                let next = span.start + i as u64 + 7;
                let target = next.wrapping_add(i64::from(disp) as u64);
                if let Some(&index) = by_width.get(&8).and_then(|m| m.get(&target)) {
                    stores.push(store_at(span.start + i as u64, &heads[index], &mem));
                }
                i += 7;
                continue;
            }
            // x86 `mov r32, imm32` loads the vftable before storing it.
            if (0xb8..=0xbf).contains(&bytes[i]) && i + 5 <= bytes.len() {
                let imm = u64::from(u32::from_le_bytes(bytes[i + 1..i + 5].try_into().unwrap()));
                if let Some(&index) = by_width.get(&4).and_then(|m| m.get(&imm)) {
                    stores.push(store_at(span.start + i as u64, &heads[index], &mem));
                }
            }
            if bytes[i] == 0xc7 && i + 6 < bytes.len() {
                let modrm = bytes[i + 1];
                let mode = modrm >> 6;
                let reg = (modrm >> 3) & 7;
                let rm = modrm & 7;
                let imm_at = if reg == 0 && mode == 0 && rm != 4 && rm != 5 {
                    2
                } else if reg == 0 && mode == 1 && rm != 4 {
                    3
                } else {
                    0
                };
                if imm_at != 0 && i + imm_at + 4 <= bytes.len() {
                    let imm = u64::from(u32::from_le_bytes(
                        bytes[i + imm_at..i + imm_at + 4].try_into().unwrap(),
                    ));
                    if let Some(&index) = by_width.get(&4).and_then(|m| m.get(&imm)) {
                        stores.push(store_at(span.start + i as u64, &heads[index], &mem));
                    }
                }
            }
            i += 1;
        }
    }
    stores.sort_by_key(|s| (s.at, s.head));
    stores.dedup_by_key(|s| (s.at, s.head));
    stores
}

fn store_at(at: u64, head: &VftableHead, mem: &Mem<'_>) -> VptrStore {
    let mut entries = vec![head.slot0];
    // The first slot is the scalar deleting destructor. One direct call or
    // jump in its first bytes is the real destructor, which stores the vptr.
    if head.slot0 != 0
        && let Some(b) = mem.bytes(head.slot0, 24)
    {
        for i in 0..b.len().saturating_sub(5) {
            if b[i] == 0xe8 || b[i] == 0xe9 {
                let rel = i32::from_le_bytes([b[i + 1], b[i + 2], b[i + 3], b[i + 4]]);
                entries.push(
                    head.slot0
                        .wrapping_add(i as u64 + 5)
                        .wrapping_add(i64::from(rel) as u64),
                );
                break;
            }
        }
    }
    // A store at or after the destructor's entry, not before it: the
    // constructor usually sits immediately above, and reaching backwards
    // labels the constructor's store as the destructor's.
    let destructor = entries
        .iter()
        .any(|&e| e != 0 && e <= at && at <= e.saturating_add(0x80));
    VptrStore {
        at,
        head: head.head,
        destructor,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dump_heap::{
        BlockOrigin, BlockProof, BlockState, Discovery, FrontEnd, Heap, HeapBlock, HeapKind,
        HeapWidth, LayoutFamily,
    };

    fn head(va: u64, class_key: u64, offset: i64, tables: u16) -> VftableHead {
        VftableHead {
            head: va,
            class_key,
            offset,
            cd_offset: 0,
            width: 8,
            class_tables: tables,
            slot0: 0,
        }
    }

    fn block(address: u64, user_size: u64, state: BlockState) -> HeapBlock {
        HeapBlock {
            address,
            user_address: Some(address),
            user_size: Some(user_size),
            block_size: user_size,
            state,
            origin: BlockOrigin::Backend { segment: 0 },
            proof: BlockProof::HeaderChecksum,
        }
    }

    fn heaps(blocks: Vec<HeapBlock>) -> DumpHeaps {
        DumpHeaps::from_parts(
            vec![Heap {
                base: 0x1000,
                width: HeapWidth::Bits64,
                kind: HeapKind::Nt,
                front_end: FrontEnd::None,
                discovery: Discovery::HeapList,
                layout: Some(LayoutFamily::Nt26100),
                segments: Vec::new(),
                blocks,
                gaps: Vec::new(),
                refusals: Vec::new(),
                crt_debug_blocks: Vec::new(),
            }],
            Vec::new(),
        )
    }

    fn run(
        regions: &[(u64, &[u8])],
        heaps: &DumpHeaps,
        prepared: &Prepared,
        stacks: &[(u64, u64)],
    ) -> Census {
        census(&CensusInput {
            regions,
            heaps,
            prepared,
            stacks,
            registers: &[],
        })
    }

    #[test]
    fn a_free_block_is_stale_and_a_zero_copy_is_not_live() {
        let circle = 0x10_0000u64;
        let global = 0x20_0000u64;
        let live = 0x30_0000u64;
        let decoy = 0x30_1000u64;
        let freed = 0x30_2000u64;
        let mut image = vec![0u8; 0x40];
        image[0..8].copy_from_slice(&circle.to_le_bytes());
        image[8] = 0x5a;
        let mut live_bytes = vec![0u8; 0x20];
        live_bytes[0..8].copy_from_slice(&circle.to_le_bytes());
        live_bytes[8] = 0x5a;
        let mut decoy_bytes = vec![0u8; 0x20];
        decoy_bytes[0..8].copy_from_slice(&circle.to_le_bytes());
        let mut freed_bytes = vec![0u8; 0x20];
        freed_bytes[0..8].copy_from_slice(&circle.to_le_bytes());
        freed_bytes[8] = 0x5a;
        let regions = [
            (global, image.as_slice()),
            (live, live_bytes.as_slice()),
            (decoy, decoy_bytes.as_slice()),
            (freed, freed_bytes.as_slice()),
        ];
        let prepared = Prepared {
            heads: vec![head(circle, circle, 0, 1)],
            stores: Vec::new(),
            spans: vec![ImageSpan {
                start: global,
                end: global + 0x1000,
                executable: false,
                writable: true,
            }],
        };
        let walked = heaps(vec![
            block(live, 0x20, BlockState::Busy),
            block(decoy, 0x20, BlockState::Busy),
            block(freed, 0x20, BlockState::Free),
        ]);
        let census = run(&regions, &walked, &prepared, &[]);
        let at = |a: u64| census.objects.iter().find(|o| o.start == a);
        assert_eq!(
            at(global).map(|o| (o.state, o.location)),
            Some(("live", "global"))
        );
        assert_eq!(at(live).map(|o| o.state), Some("live"));
        assert!(
            at(decoy).is_none(),
            "a zeroed copy of a vptr is not an object"
        );
        assert_eq!(at(freed).map(|o| o.state), Some("stale"));
        assert!(
            census
                .objects
                .iter()
                .all(|o| o.state != "live" || o.start != freed)
        );
    }

    #[test]
    fn two_vfptrs_are_one_object_and_a_member_is_embedded() {
        let primary = 0x10_0000u64;
        let second = 0x10_0010u64;
        let member = 0x10_0100u64;
        let obj = 0x40_0000u64;
        let mut bytes = vec![0u8; 0x40];
        bytes[0..8].copy_from_slice(&primary.to_le_bytes());
        bytes[0x10..0x18].copy_from_slice(&second.to_le_bytes());
        bytes[0x20..0x28].copy_from_slice(&member.to_le_bytes());
        bytes[0x28] = 1;
        let regions = [(obj, bytes.as_slice())];
        let prepared = Prepared {
            heads: vec![
                head(primary, primary, 0, 2),
                head(second, primary, 0x10, 2),
                head(member, member, 0, 1),
            ],
            stores: Vec::new(),
            spans: Vec::new(),
        };
        let walked = heaps(vec![block(obj, 0x40, BlockState::Busy)]);
        let census = run(&regions, &walked, &prepared, &[]);
        assert_eq!(census.objects.len(), 2, "{:?}", census.objects);
        let owner = census.objects.iter().find(|o| o.start == obj).unwrap();
        assert_eq!(owner.state, "live");
        assert_eq!(owner.tier, "proven");
        assert_eq!(owner.exactness, "exact");
        assert_eq!(owner.class_vftable, primary);
        let inner = census
            .objects
            .iter()
            .find(|o| o.start == obj + 0x20)
            .unwrap();
        assert_eq!(inner.state, "embedded");
        assert_eq!(inner.location, "embedded");
    }

    #[test]
    fn an_array_cookie_marks_elements_and_a_pool_free_list_marks_stale() {
        let vt = 0x10_0000u64;
        let arr = 0x50_0000u64;
        let mut bytes = vec![0u8; 0x30];
        bytes[0..8].copy_from_slice(&2u64.to_le_bytes());
        bytes[8..16].copy_from_slice(&vt.to_le_bytes());
        bytes[0x18..0x20].copy_from_slice(&vt.to_le_bytes());
        let pool = 0x60_0000u64;
        let mut pool_bytes = vec![0u8; 0x80];
        let slot0 = pool + 0x20;
        let slot1 = pool + 0x40;
        pool_bytes[8..16].copy_from_slice(&slot1.to_le_bytes());
        pool_bytes[0x20..0x28].copy_from_slice(&vt.to_le_bytes());
        pool_bytes[0x28] = 1;
        pool_bytes[0x40..0x48].copy_from_slice(&vt.to_le_bytes());
        let regions = [(arr, bytes.as_slice()), (pool, pool_bytes.as_slice())];
        let prepared = Prepared {
            heads: vec![head(vt, vt, 0, 1)],
            stores: Vec::new(),
            spans: Vec::new(),
        };
        let walked = heaps(vec![
            block(arr, 0x30, BlockState::Busy),
            block(pool, 0x80, BlockState::Busy),
        ]);
        let census = run(&regions, &walked, &prepared, &[]);
        let elements: Vec<_> = census
            .objects
            .iter()
            .filter(|o| o.location == "array")
            .collect();
        assert_eq!(elements.len(), 2, "{:?}", census.objects);
        assert!(elements.iter().all(|o| o.state == "array_element"));
        let stale = census.objects.iter().find(|o| o.start == slot1).unwrap();
        assert_eq!(stale.state, "stale");
        assert_eq!(stale.location, "pool");
        let kept = census.objects.iter().find(|o| o.start == slot0).unwrap();
        assert_eq!(kept.state, "live");
        let _ = slot0;
    }

    /// A return address belongs to the store it is closest to, so a
    /// constructor and a destructor that sit next to each other are not
    /// one window.
    #[test]
    fn the_nearest_store_decides_construction_from_destruction() {
        let vt = 0x10_0000u64;
        let obj = 0x40_0000u64;
        let ctor = 0x20_0000u64;
        let dtor = 0x20_0080u64;
        let mut bytes = vec![0u8; 0x20];
        bytes[0..8].copy_from_slice(&vt.to_le_bytes());
        bytes[8] = 1;
        let regions = [(obj, bytes.as_slice())];
        let prepared = Prepared {
            heads: vec![head(vt, vt, 0, 1)],
            stores: vec![
                VptrStore {
                    at: ctor,
                    head: vt,
                    destructor: false,
                },
                VptrStore {
                    at: dtor,
                    head: vt,
                    destructor: true,
                },
            ],
            spans: vec![ImageSpan {
                start: ctor,
                end: dtor + STORE_WINDOW,
                executable: true,
                writable: false,
            }],
        };
        let walked = heaps(vec![block(obj, 0x20, BlockState::Busy)]);
        let constructing = run(&regions, &walked, &prepared, &[(0x30_0000, 0x30_0100)]);
        // The stack must also hold the object pointer and a return address.
        // `run` only passes the range; fill it by using a region.
        let _ = constructing;
        let mut stack = vec![0u8; 0x20];
        stack[0..8].copy_from_slice(&obj.to_le_bytes());
        stack[8..16].copy_from_slice(&(ctor + 0x10).to_le_bytes());
        let regions = [(obj, bytes.as_slice()), (0x30_0000, stack.as_slice())];
        let census = run(&regions, &walked, &prepared, &[(0x30_0000, 0x30_0020)]);
        assert_eq!(
            census
                .objects
                .iter()
                .find(|o| o.start == obj)
                .map(|o| o.state),
            Some("in_construction")
        );
        stack[8..16].copy_from_slice(&(dtor + 0x10).to_le_bytes());
        let regions = [(obj, bytes.as_slice()), (0x30_0000, stack.as_slice())];
        let census = run(&regions, &walked, &prepared, &[(0x30_0000, 0x30_0020)]);
        assert_eq!(
            census
                .objects
                .iter()
                .find(|o| o.start == obj)
                .map(|o| o.state),
            Some("in_destruction")
        );
    }
}
