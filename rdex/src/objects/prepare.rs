//! What the census takes out of the modules before it reads a word of data:
//! the vftable heads, the sections, the functions, the stores of each head
//! and the destructors.
//!
//! Everything here reads code and read-only data through a [`MemoryTrait`],
//! so a dump that did not capture a module's pages is answered from the
//! module's file when the caller hands [`crate::MinidumpLoader::memory_with_disk_images`].

use std::collections::BTreeMap;

use iced_x86::{Decoder, DecoderOptions, FlowControl};
use remu64::memory::MemoryTrait;

use super::{
    FunctionSpan, ImageSpan, ImageTypes, MAX_FLOW_STEPS, MAX_STORE_SCAN_BYTES, MAX_VPTR_STORES,
    Prepared, VftableHead, VptrStore, refused,
};
use crate::cancel::{Cancelled, Checkpoint};
use crate::diagnostics::{CENSUS_ANALYSIS_CAPPED, CENSUS_CODE_NOT_CAPTURED, Refusal};
use crate::limits::{MAX_DESTRUCTOR_FUNCTIONS, MAX_SEED_STEPS};
use crate::rtti::{TypeInfo, VTableKind};

const EXECUTE: u32 = 0x2000_0000;
const WRITE: u32 = 0x8000_0000;

/// How many direct calls below a vftable's first slot are still the
/// destructor: the scalar deleting destructor (depth 0), the class's
/// destructor it calls (1), a base's destructor that one calls without
/// inlining (2, a `/Od` build), and a base of that base (3).
const DESTRUCTOR_DEPTH: usize = 3;
/// The bytes of one destructor decoded for its calls.
const DESTRUCTOR_BYTES: usize = 0x400;
/// `jmp` thunks followed to a function's body: an incremental-linking
/// thunk, then a forwarding one.
const THUNK_HOPS: usize = 2;
/// The bytes read at a time from a section.
const PAGE: u64 = 0x1000;
/// The bytes the store scan reads at a time: a section is scanned a piece
/// at a time rather than read whole.
const SCAN_CHUNK: u64 = 1 << 20;
/// The farthest an instruction may lie past the entry a function's flow is
/// followed from ([`flow_from`]), and so the farthest below a return
/// address an entry is looked for.
pub(super) const FLOW_WINDOW: u64 = 0x4000;
/// The most instructions one [`flow_from`] decodes.
const FLOW_INSTRUCTIONS: usize = 4096;
/// What one [`flow_from`] costs before it decodes anything, in
/// [`Budget`] steps: it reads [`FLOW_WINDOW`] bytes of code and clears a
/// map of as many. A decoded instruction is one step; reading and clearing
/// 32 KiB is of the order of 64 of them.
const FLOW_CALL_STEPS: u64 = 64;

// A flow's instructions are kept as offsets from its entry.
const _: () = assert!(FLOW_WINDOW <= 1 << 16);

/// The code-analysis work one phase may still spend, in steps: an
/// instruction decoded, an entry or a store examined, or a [`flow_from`]
/// begun ([`FLOW_CALL_STEPS`]). Preparation has its own
/// [`MAX_FLOW_STEPS`], and the census its own. Once a request does not fit,
/// every later one is refused as well: the phase is capped, and says so.
#[derive(Debug)]
pub(super) struct Budget {
    left: u64,
    capped: bool,
}

impl Budget {
    pub(super) fn new(steps: u64) -> Self {
        Self {
            left: steps,
            capped: false,
        }
    }

    /// Spends `steps`; `false`, from then on for every request, when they
    /// do not fit.
    pub(super) fn take(&mut self, steps: u64) -> bool {
        if self.capped || self.left < steps {
            self.capped = true;
            return false;
        }
        self.left -= steps;
        true
    }

    pub(super) fn capped(&self) -> bool {
        self.capped
    }

    /// The steps still left.
    pub(super) fn left(&self) -> u64 {
        self.left
    }
}

/// One [`flow_from`] answer: the instruction starts its entry's flow
/// reaches, as ascending offsets from the entry (every one is within
/// [`FLOW_WINDOW`]), two bytes each.
#[derive(Debug, Clone)]
pub(super) struct Flow {
    from: u64,
    offsets: Box<[u16]>,
    /// [`FLOW_INSTRUCTIONS`] stopped it: the paths not followed may join
    /// any it did follow (task K2 fix round G3, C2).
    truncated: bool,
}

impl Flow {
    /// Whether the flow reaches the instruction at `at`.
    pub(super) fn holds(&self, at: u64) -> bool {
        at.checked_sub(self.from)
            .and_then(|o| u16::try_from(o).ok())
            .is_some_and(|o| self.offsets.binary_search(&o).is_ok())
    }

    /// The instructions, ascending.
    pub(super) fn instructions(&self) -> impl Iterator<Item = u64> + '_ {
        self.offsets
            .iter()
            .map(|&o| self.from.wrapping_add(u64::from(o)))
    }

    /// Whether [`FLOW_INSTRUCTIONS`] stopped the flow before every path was
    /// followed: what it holds was reached, but a path it did not follow may
    /// join one it did, so nothing it says of a join is a proof.
    pub(super) fn truncated(&self) -> bool {
        self.truncated
    }
}

/// The heads, the sections, the functions, the stores and the destructors
/// of `images`, reading their code through `code`.
#[must_use]
pub fn prepare(images: &[ImageTypes<'_>], code: &dyn MemoryTrait) -> Prepared {
    prepare_under(images, code, &Checkpoint::never()).unwrap_or_default()
}

pub(crate) fn prepare_under(
    images: &[ImageTypes<'_>],
    code: &dyn MemoryTrait,
    checkpoint: &Checkpoint<'_>,
) -> Result<Prepared, Cancelled> {
    let mut heads = Vec::new();
    let mut chain_heads: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let mut tables = Vec::new();
    for image in images {
        // One ask per module: lifting the heads and the hierarchies of a
        // large image is a stretch of its own (task K2 stage GREEN part 2,
        // the measured 144 ms before this function's first check).
        checkpoint.check()?;
        heads.extend(heads_of(image.types));
        for (class, chain) in chains_of(image.types) {
            chain_heads.entry(class).or_default().extend(chain);
        }
        tables.extend(slot_tables(image.types));
    }
    let mut stride = checkpoint.stride(256);
    for chain in chain_heads.values_mut() {
        if stride.tick() {
            return Err(Cancelled);
        }
        chain.sort_unstable();
        chain.dedup();
    }
    checkpoint.check()?;
    heads.sort_by_key(|h| (h.head, h.width));
    heads.dedup_by_key(|h| (h.head, h.width));
    checkpoint.check()?;
    let mut spans = Vec::new();
    let mut functions = Vec::new();
    let mut names: Vec<(u64, u64, String)> = Vec::new();
    for image in images {
        checkpoint.check()?;
        for (span, name) in sections(image.base, image.size, code) {
            names.push((span.start, image.base, name));
            spans.push(span);
        }
        functions.extend_from_slice(image.functions);
    }
    // A section listed twice (two modules at one base) is one section.
    checkpoint.check()?;
    spans.sort_by_key(|s| (s.start, s.end, s.executable, s.writable));
    spans.dedup();
    checkpoint.check()?;
    names.sort_by_key(|n| n.0);
    names.dedup_by_key(|n| n.0);
    let names = SpanNames(names);
    checkpoint.check()?;
    // Every module's functions in one order. A plain `sort_by_key` of them
    // measured **73.6 ms** on the latency fixture, whose images include a
    // 348 MB Chromium one, and a sort has no place to ask the probe (task K2
    // stage GREEN part 2).
    let mut functions = sorted_under(functions, |f| (f.start, f.owner), checkpoint)?;
    functions.dedup_by_key(|f| f.start);
    checkpoint.check()?;
    let mut budget = Budget::new(MAX_FLOW_STEPS);
    let mut refusals = Vec::new();
    let mut prepared = Prepared {
        heads,
        spans,
        functions,
        chain_heads,
        ..Prepared::default()
    };
    let (stores, unread_code) = find_stores(&prepared, code, &names, checkpoint, &mut refusals)?;
    prepared.stores = stores;
    prepared.unread_code = unread_code;
    let walked = destructors(
        &prepared,
        &tables,
        code,
        checkpoint,
        &mut budget,
        &mut refusals,
    )?;
    prepared.destructors = walked.of.keys().copied().collect();
    prepared.destructor_classes = walked.of;
    prepared.deleting = walked.deleting;
    prepared.seeded_classes = walked.seeded;
    prepared.vector_deleting_classes = walked.vector;
    prepared.seed_steps = walked.seed_steps;
    prepared.refusals = refusals;
    Ok(prepared)
}

/// How many items [`sorted_under`] sorts, and how many it merges, between two
/// asks of the cancel probe: 16,384. Sorting that many `FunctionSpan`s is
/// microseconds; the ask is one atomic load.
const SORT_CHUNK: usize = 1 << 14;

/// `items` sorted by `key`, asking `checkpoint` every [`SORT_CHUNK`] items: a
/// bottom-up merge sort, because `slice::sort_by_key` is one stretch of work
/// the probe never sees and the census's function list is as long as the
/// modules make it (task K2 stage GREEN part 2).
///
/// Stable, as `sort_by_key` is: equal keys keep their order, so the dedup
/// after it drops the same duplicates.
fn sorted_under<T: Copy, K: Ord>(
    mut items: Vec<T>,
    key: impl Fn(&T) -> K,
    checkpoint: &Checkpoint<'_>,
) -> Result<Vec<T>, Cancelled> {
    for part in items.chunks_mut(SORT_CHUNK) {
        checkpoint.check()?;
        part.sort_by_key(&key);
    }
    // Grown rather than reserved: `items.len()` is proved (the items are in
    // memory already), but the guard that refuses a reservation sized by a
    // value does not read that, and the buffer is reused by every merge pass
    // after the first, so it grows once.
    let mut buffer: Vec<T> = Vec::new();
    let mut width = SORT_CHUNK;
    while width < items.len() {
        buffer.clear();
        let mut at = 0;
        while at < items.len() {
            checkpoint.check()?;
            let mid = (at + width).min(items.len());
            let end = (at + 2 * width).min(items.len());
            let (mut i, mut j) = (at, mid);
            while i < mid || j < end {
                // The left run wins a tie, which is what keeps this stable.
                if j >= end || (i < mid && key(&items[i]) <= key(&items[j])) {
                    buffer.push(items[i]);
                    i += 1;
                } else {
                    buffer.push(items[j]);
                    j += 1;
                }
            }
            at = end;
        }
        std::mem::swap(&mut items, &mut buffer);
        width *= 2;
    }
    Ok(items)
}

/// Where each section came from: `(the section's first byte, its module's
/// base, its name)`, ascending by start. Only the refusals that name an
/// unread section read it; the census itself works in addresses.
pub(super) struct SpanNames(Vec<(u64, u64, String)>);

impl SpanNames {
    /// The module base and section name of the section starting at `start`,
    /// as a refusal names it. A section no module claimed (the headers did
    /// not read) is named by its own address alone.
    fn of(&self, start: u64) -> String {
        match self.0.binary_search_by_key(&start, |n| n.0) {
            Ok(i) => format!(
                "module {:#x} section `{}` [{:#x}",
                self.0[i].1, self.0[i].2, start
            ),
            Err(_) => format!("section [{start:#x}"),
        }
    }
}

/// Each class of `info` with a vftable, by its key (as [`heads_of`] names
/// it), with its chain: its own heads and those of every class the RTTI
/// hierarchy lists as its base, transitively.
fn chains_of(info: &TypeInfo) -> Vec<(u64, Vec<u64>)> {
    let mut by_class: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
    for (i, vt) in info.vtables.iter().enumerate() {
        if !matches!(vt.kind, VTableKind::Complete) {
            continue;
        }
        let Some(class) = vt.class else { continue };
        by_class.entry(class.0).or_default().push(i);
    }
    let heads = |class: u32| -> Vec<u64> {
        by_class
            .get(&class)
            .map(|v| v.iter().map(|&i| info.vtables[i].va).collect())
            .unwrap_or_default()
    };
    let mut out = Vec::new();
    for (&class, indexes) in &by_class {
        let Some(first) = indexes
            .iter()
            .copied()
            .min_by_key(|&i| (info.vtables[i].subobject_offset, info.vtables[i].va))
        else {
            continue;
        };
        let mut chain = heads(class);
        for base in info
            .hierarchy
            .try_all_bases(crate::rtti::ClassId(class))
            .unwrap_or(&[])
        {
            chain.extend(heads(base.base.0));
        }
        chain.sort_unstable();
        chain.dedup();
        out.push((info.vtables[first].va, chain));
    }
    out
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
        let tables = u16::try_from(indexes.len()).unwrap_or(u16::MAX);
        let Some(first) = indexes
            .iter()
            .copied()
            .min_by_key(|&i| (info.vtables[i].subobject_offset, info.vtables[i].va))
        else {
            continue;
        };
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

/// One complete vftable's slots, for the destructor walk's seeds: its
/// class (by key, as [`heads_of`] names it), its width, and every slot's
/// value in order.
pub(super) struct SlotTable {
    pub(super) class: u64,
    pub(super) width: u8,
    pub(super) slots: Vec<u64>,
}

/// Every complete vftable of `info` with its slots (task K2 fix round G3,
/// C3: a virtual destructor is not always the first slot).
fn slot_tables(info: &TypeInfo) -> Vec<SlotTable> {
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
        let Some(first) = indexes
            .iter()
            .copied()
            .min_by_key(|&i| (info.vtables[i].subobject_offset, info.vtables[i].va))
        else {
            continue;
        };
        let class = info.vtables[first].va;
        for &i in indexes {
            out.push(SlotTable {
                class,
                width,
                slots: info.vtables[i].slots.iter().map(|s| s.va).collect(),
            });
        }
    }
    out
}

impl Prepared {
    /// The function `address` is in, by its first byte: the function whose
    /// start is the nearest at or below `address` in the same executable
    /// section, and whose extent, when the map measured one, holds it.
    /// `None` for an address in no executable section or past a measured
    /// extent.
    ///
    /// On a map that holds starts alone (x86) this is the nearest start,
    /// which is not a proof: a start discovery missed puts the address in
    /// the function before it. The census asks
    /// [`flow_from`] before it believes an unmeasured answer.
    #[must_use]
    pub fn function_of(&self, address: u64) -> Option<u64> {
        let span = self
            .spans
            .iter()
            .find(|s| s.executable && s.start <= address && address < s.end)?;
        self.function_in(span, address)
    }

    /// [`function_of`](Self::function_of), given the executable section
    /// that holds `address`.
    pub(super) fn function_in(&self, span: &ImageSpan, address: u64) -> Option<u64> {
        let f = self.span_in(span, address)?;
        if f.end.is_some_and(|end| address >= end) {
            return None;
        }
        Some(f.owner)
    }

    /// The function span with the nearest start at or below `address` in
    /// `span`, the executable section that holds it, whatever its extent.
    pub(super) fn span_in(&self, span: &ImageSpan, address: u64) -> Option<&FunctionSpan> {
        let i = self.functions.partition_point(|f| f.start <= address);
        let f = self.functions.get(i.checked_sub(1)?)?;
        (f.start >= span.start).then_some(f)
    }

    /// Whether `address` is a function's entry: a start the map holds (not
    /// a chained fragment's) or a destructor's.
    pub(super) fn is_entry(&self, address: u64) -> bool {
        self.functions
            .binary_search_by_key(&address, |f| f.start)
            .is_ok_and(|i| self.functions[i].owner == address)
            || self.destructors.binary_search(&address).is_ok()
    }

    /// Whether `function` (a start [`function_of`](Self::function_of)
    /// answers) is a destructor of some class: reached by the walk from a
    /// deleting destructor.
    #[must_use]
    pub fn is_destructor(&self, function: u64) -> bool {
        self.destructors.binary_search(&function).is_ok()
    }

    /// Whether `function` destroys an object that holds `head`: some class
    /// whose walk reached `function` has `head` in its chain (task K2,
    /// ruling R2). A constructor a destructor calls for another object is
    /// in no walk of that object's classes.
    #[must_use]
    pub fn destructor_for(&self, function: u64, head: u64) -> bool {
        self.destructor_classes
            .get(&function)
            .is_some_and(|classes| {
                classes.iter().any(|c| {
                    self.chain_heads
                        .get(c)
                        .is_some_and(|chain| chain.binary_search(&head).is_ok())
                })
            })
    }
}

/// The executable sections of a [`Prepared`], indexed: which one holds an
/// address is `O(log n)` in them rather than a walk over every section of
/// every module for every question. Among overlapping sections the answer
/// is the one with the lowest start, as a walk of `spans` (ascending by
/// start) finds first.
pub(super) struct CodeSpans<'a> {
    spans: &'a [ImageSpan],
    /// `(index into spans, the highest end of the executable sections up
    /// to it)`, ascending by start.
    reach: Vec<(usize, u64)>,
}

impl<'a> CodeSpans<'a> {
    pub(super) fn new(spans: &'a [ImageSpan]) -> Self {
        let mut order: Vec<usize> = (0..spans.len()).filter(|&i| spans[i].executable).collect();
        order.sort_by_key(|&i| (spans[i].start, i));
        let mut high = 0u64;
        let reach = order
            .into_iter()
            .map(|i| {
                high = high.max(spans[i].end);
                (i, high)
            })
            .collect();
        Self { spans, reach }
    }

    /// The index in `spans` of the executable section holding `address`.
    pub(super) fn index_of(&self, address: u64) -> Option<usize> {
        // The first section whose running highest end passes `address` is
        // the first to reach it; every later one starts at or after its
        // start.
        let k = self.reach.partition_point(|&(_, high)| high <= address);
        let &(i, _) = self.reach.get(k)?;
        let s = &self.spans[i];
        (s.start <= address && address < s.end).then_some(i)
    }

    /// The executable section holding `address`.
    pub(super) fn of(&self, address: u64) -> Option<&'a ImageSpan> {
        self.index_of(address).map(|i| &self.spans[i])
    }
}

/// What the destructor walk found.
pub(super) struct Walked {
    /// Each destructor → the classes (by key) whose walk reached it.
    pub(super) of: BTreeMap<u64, Vec<u64>>,
    /// The slots proven to be deleting destructors, past thunks.
    pub(super) deleting: Vec<u64>,
    /// The classes (by key) with a seed, ascending: those whose destructors
    /// the walk looked for ([`Prepared::seeded_classes`]).
    pub(super) seeded: Vec<u64>,
    /// The classes (by key) with a vector deleting destructor, ascending
    /// ([`Prepared::vector_deleting_classes`]).
    pub(super) vector: Vec<u64>,
    /// The steps the seed search spent of [`MAX_SEED_STEPS`].
    pub(super) seed_steps: u64,
}

/// The subject of the seed search's own `PE0194`: the census does not read
/// it as preparation cut short (fix round G4, M-4).
pub(super) const SEED_SEARCH: &str = "deleting-destructor search";

/// The destructors, class by class (task K2, ruling R2).
///
/// A walk is seeded only from a vftable slot (past `jmp` thunks) whose code
/// has the deleting destructor's shape
/// ([`dataflow::facts_of`](super::dataflow::facts_of)): a slot that is an
/// ordinary virtual function seeds nothing. **Every slot is tried** (task K2
/// fix round G3, C3: a virtual destructor declared after other virtual
/// functions is not slot 0, and before this round such a class had no
/// destructor at all, so its destructor read as a constructor): slot 0 is
/// read whole as before, a later slot only when a cheap straight-line look
/// ([`maybe_deleting`]) finds a test of an immediate 1, and a vftable's
/// slots stop at its first seed (a vftable has one deleting destructor).
/// From class `C`'s seeds it follows direct calls within
/// [`DESTRUCTOR_DEPTH`], and admits only a function that stores a head of
/// `C` or of one of `C`'s bases (its chain, [`Prepared::chain_heads`]): a
/// constructor a destructor calls for another object (a local it builds)
/// stores another class's heads and is not admitted. A seed is walked from
/// whatever it stores, but is itself a destructor of `C` only when it stores
/// a head of that chain (fix round G3, M3). The walk is breadth first, so
/// each function is reached at its least depth whatever the order of the
/// calls.
///
/// It visits at most [`MAX_DESTRUCTOR_FUNCTIONS`] (class, function) pairs
/// and decodes within `budget`; past either it stops, and a `PE0194` in
/// `refusals` says the list is short.
fn destructors(
    prepared: &Prepared,
    tables: &[SlotTable],
    code: &dyn MemoryTrait,
    checkpoint: &Checkpoint<'_>,
    budget: &mut Budget,
    refusals: &mut Vec<Refusal>,
) -> Result<Walked, Cancelled> {
    destructors_under(
        prepared,
        tables,
        code,
        checkpoint,
        budget,
        refusals,
        MAX_DESTRUCTOR_FUNCTIONS,
    )
}

/// [`destructors`] with its pair ceiling given, so a test can reach it.
fn destructors_under(
    prepared: &Prepared,
    tables: &[SlotTable],
    code: &dyn MemoryTrait,
    checkpoint: &Checkpoint<'_>,
    budget: &mut Budget,
    refusals: &mut Vec<Refusal>,
    max_pairs: usize,
) -> Result<Walked, Cancelled> {
    let sections = CodeSpans::new(&prepared.spans);
    let executable = |a: u64| sections.index_of(a).is_some();
    // Heads stored by each measured function, by its owner.
    let mut measured: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    for st in &prepared.stores {
        if let Some(span) = sections.of(st.at)
            && prepared
                .span_in(span, st.at)
                .is_some_and(|f| f.end.is_some())
            && let Some(f) = prepared.function_in(span, st.at)
        {
            measured.entry(f).or_default().push(st.head);
        }
    }
    let width_of: BTreeMap<u64, u8> = prepared.heads.iter().map(|h| (h.head, h.width)).collect();
    // Seeds, by class: every slot of every vftable, slot 0 read whole, a
    // later slot only past the cheap look, each vftable up to its first seed.
    //
    // The search spends a budget of its own ([`MAX_SEED_STEPS`], fix round
    // G4, M-4): on the walk's, a large module's slots could reach the
    // ceiling that cuts every lifecycle short. Past its own, the classes it
    // did not reach have no seed, and their objects' lifecycles are unknown
    // one by one.
    let mut seed_budget = Budget::new(MAX_SEED_STEPS);
    let mut seed_capped = false;
    let mut seeds: BTreeMap<u64, (u8, Vec<u64>)> = BTreeMap::new();
    let mut vector: Vec<u64> = Vec::new();
    let mut deleting_of: BTreeMap<(u64, u8), (bool, bool)> = BTreeMap::new();
    let mut looked: BTreeMap<(u64, u8), bool> = BTreeMap::new();
    let mut stride = checkpoint.stride(256);
    let mut capped = None;
    'tables: for table in tables {
        let width = table.width;
        for (index, &slot) in table.slots.iter().enumerate() {
            if stride.tick() {
                return Err(Cancelled);
            }
            if slot == 0 {
                continue;
            }
            if !seed_budget.take(THUNK_HOPS as u64) {
                seed_capped = true;
                break 'tables;
            }
            let entry = through_thunks(slot, width, code);
            if !executable(entry) {
                continue;
            }
            if index > 0 {
                let worth = match looked.get(&(entry, width)) {
                    Some(&w) => w,
                    None => {
                        let Some(w) = maybe_deleting(entry, width, code, &mut seed_budget) else {
                            seed_capped = true;
                            break 'tables;
                        };
                        looked.insert((entry, width), w);
                        w
                    }
                };
                if !worth {
                    continue;
                }
            }
            let (deleting, is_vector) = match deleting_of.get(&(entry, width)) {
                Some(&d) => d,
                None => {
                    let Some(facts) = super::dataflow::facts_of(
                        entry,
                        width,
                        code,
                        prepared,
                        &mut seed_budget,
                        &[],
                    ) else {
                        seed_capped = true;
                        break 'tables;
                    };
                    deleting_of.insert((entry, width), (facts.deleting, facts.vector));
                    (facts.deleting, facts.vector)
                }
            };
            // Every slot of the shape seeds: the search goes on past the
            // first (fix round G4, M-3 — an earlier `f(int flags)` testing
            // its low bit used to stop it before the real one).
            if deleting {
                let e = seeds.entry(table.class).or_insert((width, Vec::new()));
                e.1.push(entry);
                if is_vector {
                    vector.push(table.class);
                }
            }
        }
    }
    let deleting: Vec<u64> = deleting_of
        .iter()
        .filter(|&(_, &(d, _))| d)
        .map(|(&(a, _), _)| a)
        .collect();
    vector.sort_unstable();
    vector.dedup();
    if seed_capped {
        refusals.push(refused(
            CENSUS_ANALYSIS_CAPPED,
            SEED_SEARCH,
            format!("the search for deleting destructors spent its {MAX_SEED_STEPS} code-analysis steps: a class it did not reach has no seed, and an object of it a thread holds is object.lifecycle.unknown"),
        ));
    }
    let seed_steps = MAX_SEED_STEPS - seed_budget.left();
    let seeded: Vec<u64> = seeds.keys().copied().collect();
    let mut of: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let mut calls: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let mut stored: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let mut pairs = 0usize;
    'classes: for (&class, (width, entries)) in &seeds {
        if capped.is_some() {
            break;
        }
        let width = *width;
        let chain: &[u64] = prepared.chain_heads.get(&class).map_or(&[], Vec::as_slice);
        let mut depth: BTreeMap<u64, usize> = BTreeMap::new();
        let mut queue = std::collections::VecDeque::new();
        for &e in entries {
            if depth.insert(e, 0).is_none() {
                queue.push_back(e);
            }
        }
        // The seeds that store a head of the chain: only those are
        // destructors of this class themselves (fix round G3, M3); the rest
        // are walked from and no more.
        let mut storing_seeds: Vec<u64> = Vec::new();
        while let Some(f) = queue.pop_front() {
            if stride.tick() {
                return Err(Cancelled);
            }
            pairs += 1;
            if pairs > max_pairs {
                capped = Some(format!(
                    "the destructor walk stopped at {max_pairs} (class, function) pairs"
                ));
                break 'classes;
            }
            let d = depth[&f];
            if d == 0 {
                let heads = if let Some(h) = stored.get(&f) {
                    h.clone()
                } else {
                    let h = if let Some(h) = measured.get(&f) {
                        h.clone()
                    } else {
                        let Some(flow) = flow_from(f, width, code, prepared, budget) else {
                            capped = Some(flow_steps_message("preparation"));
                            break 'classes;
                        };
                        heads_in_flow(&flow, &prepared.stores)
                    };
                    stored.insert(f, h.clone());
                    h
                };
                if heads
                    .iter()
                    .any(|h| chain.binary_search(h).is_ok() && width_of.get(h) == Some(&width))
                {
                    storing_seeds.push(f);
                }
            }
            if d >= DESTRUCTOR_DEPTH {
                continue;
            }
            let targets = if let Some(t) = calls.get(&f) {
                t.clone()
            } else {
                let Some(t) = direct_calls(f, width, code, budget) else {
                    capped = Some(flow_steps_message("preparation"));
                    break 'classes;
                };
                let mut entries = Vec::new();
                for target in t {
                    if !budget.take(THUNK_HOPS as u64) {
                        capped = Some(flow_steps_message("preparation"));
                        break 'classes;
                    }
                    let e = through_thunks(target, width, code);
                    if executable(e) {
                        entries.push(e);
                    }
                }
                entries.sort_unstable();
                entries.dedup();
                calls.insert(f, entries.clone());
                entries
            };
            for e in targets {
                if depth.contains_key(&e) {
                    // Breadth first: an entry already reached was reached
                    // at a depth no greater than this one.
                    continue;
                }
                let heads = if let Some(h) = stored.get(&e) {
                    h.clone()
                } else {
                    let h = if let Some(h) = measured.get(&e) {
                        h.clone()
                    } else if sections
                        .of(e)
                        .and_then(|span| prepared.span_in(span, e))
                        .is_some_and(|s| s.start == e && s.end.is_some())
                    {
                        // A measured function with no store.
                        Vec::new()
                    } else {
                        let Some(flow) = flow_from(e, width, code, prepared, budget) else {
                            capped = Some(flow_steps_message("preparation"));
                            break 'classes;
                        };
                        heads_in_flow(&flow, &prepared.stores)
                    };
                    stored.insert(e, h.clone());
                    h
                };
                let admitted = heads
                    .iter()
                    .any(|h| chain.binary_search(h).is_ok() && width_of.get(h) == Some(&width));
                if admitted {
                    depth.insert(e, d + 1);
                    queue.push_back(e);
                }
            }
        }
        for (f, d) in depth {
            if d > 0 || storing_seeds.contains(&f) {
                of.entry(f).or_default().push(class);
            }
        }
    }
    for classes in of.values_mut() {
        classes.sort_unstable();
        classes.dedup();
    }
    if let Some(message) = capped {
        refusals.push(refused(
            CENSUS_ANALYSIS_CAPPED,
            "destructor walk",
            format!("{message}: the destructors past it are not known, so no construction or destruction is judged"),
        ));
    }
    Ok(Walked {
        of,
        deleting,
        seeded,
        vector,
        seed_steps,
    })
}

/// How many instructions [`maybe_deleting`] reads straight on from an entry.
const LOOK_INSTRUCTIONS: usize = 256;

/// The cheap look before a later vftable slot is read whole: whether the
/// code straight on from `entry` (falling through conditional branches, up to
/// its first `ret`, `int3`, unconditional jump or [`LOOK_INSTRUCTIONS`])
/// holds a `test` or an `and` of an immediate 1, or a `bt` of bit 0 — the
/// only ways the deleting destructor's flag is tested. A slot without one
/// cannot have the shape, and the data flow is not spent on it. A step of
/// `budget` per instruction; `None` when it ran out.
fn maybe_deleting(
    entry: u64,
    width: u8,
    code: &dyn MemoryTrait,
    budget: &mut Budget,
) -> Option<bool> {
    let bytes = read_up_to(code, entry, LOOK_INSTRUCTIONS * 4);
    let mut decoder = Decoder::with_ip(bitness(width), &bytes, entry, DecoderOptions::NONE);
    for _ in 0..LOOK_INSTRUCTIONS {
        if !decoder.can_decode() {
            break;
        }
        if !budget.take(1) {
            return None;
        }
        let insn = decoder.decode();
        if insn.is_invalid() {
            break;
        }
        let imm = |k: u32| -> Option<u64> {
            (insn.op_count() > k
                && matches!(
                    insn.op_kind(k),
                    iced_x86::OpKind::Immediate8
                        | iced_x86::OpKind::Immediate8to16
                        | iced_x86::OpKind::Immediate8to32
                        | iced_x86::OpKind::Immediate8to64
                        | iced_x86::OpKind::Immediate16
                        | iced_x86::OpKind::Immediate32
                        | iced_x86::OpKind::Immediate32to64
                ))
            .then(|| insn.immediate(k))
        };
        match insn.mnemonic() {
            iced_x86::Mnemonic::Test | iced_x86::Mnemonic::And if imm(1) == Some(1) => {
                return Some(true);
            }
            iced_x86::Mnemonic::Bt if imm(1) == Some(0) => return Some(true),
            _ => {}
        }
        match insn.flow_control() {
            FlowControl::Return
            | FlowControl::Interrupt
            | FlowControl::UnconditionalBranch
            | FlowControl::IndirectBranch => break,
            _ => {}
        }
    }
    Some(false)
}

/// The executable sections of each module of `modules` (`(base, size)`),
/// read from its headers through `code`: the frame boundaries of modules the
/// census has no types in (task K2 fix round G3, I4). A return address into
/// one is a frame boundary, and its function stores no head the census
/// knows, so it decides nothing.
pub(crate) fn boundary_spans(modules: &[(u64, u64)], code: &dyn MemoryTrait) -> Vec<ImageSpan> {
    let mut out: Vec<ImageSpan> = modules
        .iter()
        .flat_map(|&(base, size)| sections(base, size, code))
        .map(|(span, _)| span)
        .filter(|span| span.executable)
        .collect();
    out.sort_by_key(|s| (s.start, s.end));
    out.dedup();
    out
}

/// Whether the module at `base` (`size` bytes) imports one of `heads`: a
/// slot of its import address table (data directory 12) holds a vftable
/// address the census knows — a `__declspec(dllimport)` class, whose
/// inlined constructor in that module loads the slot (`mov rax,
/// [__imp_??_7…]`) and stores it (task K2 fix round G5: such a module has
/// no vftable of its own, so its frames were boundaries that decide
/// nothing, and an object under construction there read `live`).
///
/// `Some(false)` is said only when it is established: the headers read, and
/// either no import directory at all or every slot of the IAT read and none
/// a head. An unreadable header, an import directory with no IAT, an IAT
/// that is not wholly captured, or `left` (a step per slot) running out is
/// `None`, which the caller treats as an import.
pub(crate) fn imports_a_head(
    base: u64,
    size: u64,
    code: &dyn MemoryTrait,
    heads: &std::collections::HashSet<(u8, u64)>,
    left: &mut u64,
) -> Option<bool> {
    let dos = read_up_to(code, base, 0x40);
    if dos.len() < 0x40 || dos[0] != b'M' || dos[1] != b'Z' {
        return None;
    }
    let lfanew = u64::from(u32::from_le_bytes([
        dos[0x3c], dos[0x3d], dos[0x3e], dos[0x3f],
    ]));
    let opt_at = base.checked_add(lfanew)?.checked_add(0x18)?;
    let magic = read_up_to(code, opt_at, 2);
    let (width, dirs_at): (u8, u64) = match magic.as_slice() {
        [0x0b, 0x01] => (4, 96),
        [0x0b, 0x02] => (8, 112),
        _ => return None,
    };
    let count = read_up_to(code, opt_at.checked_add(dirs_at - 4)?, 4);
    let count = u32::from_le_bytes(count.as_slice().try_into().ok()?);
    let dir = |k: u32| -> Option<(u64, u64)> {
        if k >= count.min(16) {
            return Some((0, 0));
        }
        let row = read_up_to(code, opt_at.checked_add(dirs_at + 8 * u64::from(k))?, 8);
        let row: [u8; 8] = row.as_slice().try_into().ok()?;
        Some((
            u64::from(u32::from_le_bytes([row[0], row[1], row[2], row[3]])),
            u64::from(u32::from_le_bytes([row[4], row[5], row[6], row[7]])),
        ))
    };
    let (import_rva, import_size) = dir(1)?;
    let (iat_rva, iat_size) = dir(12)?;
    if iat_rva == 0 || iat_size == 0 {
        // No IAT: established only when there are no imports either.
        return (import_rva == 0 && import_size == 0).then_some(false);
    }
    if iat_rva.checked_add(iat_size)? > size {
        return None;
    }
    let slots = iat_size / u64::from(width);
    *left = left.checked_sub(slots)?;
    let bytes = read_up_to(
        code,
        base.checked_add(iat_rva)?,
        usize::try_from(iat_size).ok()?,
    );
    if (bytes.len() as u64) < iat_size {
        return None;
    }
    let found = bytes.chunks_exact(usize::from(width)).any(|slot| {
        let mut word = [0u8; 8];
        word[..slot.len()].copy_from_slice(slot);
        heads.contains(&(width, u64::from_le_bytes(word)))
    });
    Some(found)
}

/// `boundaries` less every span that overlaps one of `analysed` (any
/// section, executable or not): an analysed module's sections win over a
/// boundary module's (task K2 fix round G4, I-2). `O((b + a) log a)`.
pub(crate) fn drop_overlapping(
    boundaries: Vec<ImageSpan>,
    analysed: &[ImageSpan],
) -> Vec<ImageSpan> {
    let mut merged: Vec<(u64, u64)> = analysed
        .iter()
        .filter(|s| s.start < s.end)
        .map(|s| (s.start, s.end))
        .collect();
    merged.sort_unstable();
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    for (start, end) in merged {
        match ranges.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => ranges.push((start, end)),
        }
    }
    boundaries
        .into_iter()
        .filter(|b| {
            // The first merged range ending past `b.start` is the only one
            // that can overlap it from the left.
            let k = ranges.partition_point(|&(_, end)| end <= b.start);
            !ranges.get(k).is_some_and(|&(start, _)| start < b.end)
        })
        .collect()
}

/// The heads of the stores `flow` reaches.
pub(super) fn heads_in_flow(flow: &Flow, stores: &[VptrStore]) -> Vec<u64> {
    let mut heads = Vec::new();
    for at in flow.instructions() {
        let first = stores.partition_point(|st| st.at < at);
        heads.extend(
            stores[first..]
                .iter()
                .take_while(|st| st.at == at)
                .map(|st| st.head),
        );
    }
    heads.sort_unstable();
    heads.dedup();
    heads
}

/// What a refusal says when a phase's [`MAX_FLOW_STEPS`] ran out.
pub(super) fn flow_steps_message(phase: &str) -> String {
    format!("the {phase} spent its {MAX_FLOW_STEPS} code-analysis steps")
}

fn bitness(width: u8) -> u32 {
    if width == 8 { 64 } else { 32 }
}

/// `at`, past up to [`THUNK_HOPS`] direct `jmp`s.
fn through_thunks(mut at: u64, width: u8, code: &dyn MemoryTrait) -> u64 {
    for _ in 0..THUNK_HOPS {
        let bytes = read_up_to(code, at, 16);
        let mut decoder = Decoder::with_ip(bitness(width), &bytes, at, DecoderOptions::NONE);
        if !decoder.can_decode() {
            break;
        }
        let insn = decoder.decode();
        if insn.is_invalid()
            || insn.flow_control() != FlowControl::UnconditionalBranch
            || !insn.is_jmp_short_or_near()
        {
            break;
        }
        at = insn.near_branch_target();
    }
    at
}

/// The targets of the direct calls in the first [`DESTRUCTOR_BYTES`] of
/// the function at `entry`, decoded straight on until its first `ret` or
/// `int3`, and of a `jmp` out of that range (a tail call), where decoding
/// stops. Each instruction is a step of `budget`; `None` when it ran out.
fn direct_calls(
    entry: u64,
    width: u8,
    code: &dyn MemoryTrait,
    budget: &mut Budget,
) -> Option<Vec<u64>> {
    let bytes = read_up_to(code, entry, DESTRUCTOR_BYTES);
    let end = entry.saturating_add(bytes.len() as u64);
    let mut decoder = Decoder::with_ip(bitness(width), &bytes, entry, DecoderOptions::NONE);
    let mut out = Vec::new();
    while decoder.can_decode() {
        if !budget.take(1) {
            return None;
        }
        let insn = decoder.decode();
        if insn.is_invalid() {
            break;
        }
        match insn.flow_control() {
            FlowControl::Call if insn.is_call_near() => out.push(insn.near_branch_target()),
            FlowControl::UnconditionalBranch if insn.is_jmp_short_or_near() => {
                let target = insn.near_branch_target();
                if target < entry || target >= end {
                    out.push(target);
                    break;
                }
            }
            FlowControl::Return | FlowControl::Interrupt => break,
            _ => {}
        }
    }
    Some(out)
}

/// Whether the instruction that ends at `address` is a call: the test a
/// return address passes and a code pointer kept for another reason does
/// not.
#[cfg(test)]
pub(super) fn follows_call(address: u64, width: u8, code: &dyn MemoryTrait) -> bool {
    !call_sites(address, width, code).is_empty()
}

/// The starts of every call instruction that ends at `address`, by each
/// length that decodes as one, shortest first, with the direct target of
/// each that has one (0 for an indirect call).
pub(super) fn call_sites(address: u64, width: u8, code: &dyn MemoryTrait) -> Vec<(u64, u64)> {
    // Each length reads its own window: a call at a section's first byte
    // has no readable byte before it.
    (2..=7usize)
        .filter_map(|len| {
            let from = address.checked_sub(len as u64)?;
            let bytes = read_up_to(code, from, len);
            if bytes.len() < len {
                return None;
            }
            let mut decoder = Decoder::with_ip(bitness(width), &bytes, from, DecoderOptions::NONE);
            let insn = decoder.decode();
            let call = !insn.is_invalid()
                && insn.len() == len
                && matches!(
                    insn.flow_control(),
                    FlowControl::Call | FlowControl::IndirectCall
                );
            call.then(|| {
                let target = if insn.is_call_near() {
                    insn.near_branch_target()
                } else {
                    0
                };
                (from, target)
            })
        })
        .collect()
}

/// `at` past the jump thunks in front of a function, as the destructor walk
/// steps over them: the entry a direct call to `at` runs.
pub(super) fn entry_behind(at: u64, width: u8, code: &dyn MemoryTrait) -> u64 {
    through_thunks(at, width, code)
}

/// The instruction starts the code at `from` reaches by its own flow, in
/// ascending order: straight on past calls (a call returns), both ways at a
/// conditional jump, and to a direct jump's target, within
/// [`FLOW_WINDOW`] bytes from `from`. A path ends at a `ret`, an `int3`, an
/// indirect jump, an undecodable byte, and at another function's entry
/// ([`Prepared::is_entry`]), reached by falling or jumping into it.
///
/// An instruction in the answer is one the function that runs `from` is
/// proven to hold: what the map's nearest start below an address cannot
/// say on its own when the map has starts alone. The answer may miss code
/// (a jump table's targets, past [`FLOW_INSTRUCTIONS`]; the second is said,
/// [`Flow::truncated`]); what it holds was reached.
///
/// It costs `budget` [`FLOW_CALL_STEPS`] and a step per instruction; `None`
/// when that ran out before the answer was whole.
pub(super) fn flow_from(
    from: u64,
    width: u8,
    code: &dyn MemoryTrait,
    prepared: &Prepared,
    budget: &mut Budget,
) -> Option<Flow> {
    if !budget.take(FLOW_CALL_STEPS) {
        return None;
    }
    let bytes = read_up_to(code, from, FLOW_WINDOW as usize);
    let end = from.saturating_add(bytes.len() as u64);
    let mut seen = vec![false; bytes.len()];
    let mut out = Vec::new();
    let mut work = vec![from];
    let mut left = FLOW_INSTRUCTIONS;
    let mut truncated = false;
    'paths: while let Some(mut at) = work.pop() {
        loop {
            if at < from || at >= end {
                continue 'paths;
            }
            let offset = (at - from) as usize;
            if seen[offset] || (at != from && prepared.is_entry(at)) {
                continue 'paths;
            }
            if left == 0 {
                truncated = true;
                break 'paths;
            }
            left -= 1;
            if !budget.take(1) {
                return None;
            }
            let mut decoder =
                Decoder::with_ip(bitness(width), &bytes[offset..], at, DecoderOptions::NONE);
            let insn = decoder.decode();
            if insn.is_invalid() {
                continue 'paths;
            }
            seen[offset] = true;
            // `offset` is below the window's length, which fits.
            out.push(u16::try_from(offset).unwrap_or(u16::MAX));
            let next = insn.next_ip();
            match insn.flow_control() {
                FlowControl::Next
                | FlowControl::Call
                | FlowControl::IndirectCall
                | FlowControl::XbeginXabortXend => at = next,
                FlowControl::ConditionalBranch => {
                    // Every conditional branch is near; a target the
                    // decoder does not give reads as 0, outside the window.
                    work.push(insn.near_branch_target());
                    at = next;
                }
                FlowControl::UnconditionalBranch if insn.is_jmp_short_or_near() => {
                    at = insn.near_branch_target();
                }
                _ => continue 'paths,
            }
        }
    }
    out.sort_unstable();
    Some(Flow {
        from,
        offsets: out.into_boxed_slice(),
        truncated,
    })
}

/// Up to `len` bytes from `address`, a page at a time, stopping at the
/// first page `code` cannot read.
pub(super) fn read_up_to(code: &dyn MemoryTrait, address: u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len.min(PAGE as usize * 4));
    let mut at = address;
    let end = address.saturating_add(len as u64);
    while at < end {
        let page_end = (at | (PAGE - 1)).saturating_add(1).min(end);
        let n = usize::try_from(page_end - at).unwrap_or(0);
        let start = out.len();
        out.resize(start + n, 0);
        if code.read(at, &mut out[start..]).is_err() {
            out.truncate(start);
            break;
        }
        at = page_end;
    }
    out
}

fn sections(base: u64, size: u64, code: &dyn MemoryTrait) -> Vec<(ImageSpan, String)> {
    let dos = read_up_to(code, base, 0x40);
    if dos.len() < 0x40 || dos[0] != b'M' || dos[1] != b'Z' {
        return Vec::new();
    }
    let lfanew = u64::from(u32::from_le_bytes([
        dos[0x3c], dos[0x3d], dos[0x3e], dos[0x3f],
    ]));
    let pe = read_up_to(code, base.saturating_add(lfanew), 0x18);
    if pe.len() < 0x18 || &pe[..4] != b"PE\0\0" {
        return Vec::new();
    }
    let nsections = u64::from(u16::from_le_bytes([pe[6], pe[7]]));
    let opt = u64::from(u16::from_le_bytes([pe[20], pe[21]]));
    if nsections > 96 || opt > 0x1000 {
        return Vec::new();
    }
    let Some(table) = base
        .checked_add(lfanew)
        .and_then(|a| a.checked_add(0x18 + opt))
    else {
        return Vec::new();
    };
    let rows = read_up_to(code, table, nsections as usize * 40);
    let mut out = Vec::new();
    let (rows, _) = rows.as_chunks::<40>();
    for row in rows {
        let name_len = row[..8].iter().position(|&b| b == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&row[..name_len]).into_owned();
        let virtual_size = u64::from(u32::from_le_bytes([row[8], row[9], row[10], row[11]]));
        let virtual_addr = u64::from(u32::from_le_bytes([row[12], row[13], row[14], row[15]]));
        let chars = u32::from_le_bytes([row[36], row[37], row[38], row[39]]);
        let start = base.saturating_add(virtual_addr);
        let end = start
            .saturating_add(virtual_size.max(1))
            .min(base.saturating_add(size));
        if end > start {
            out.push((
                ImageSpan {
                    start,
                    end,
                    executable: chars & EXECUTE != 0,
                    writable: chars & WRITE != 0,
                },
                name,
            ));
        }
    }
    out
}

/// The stores [`find_stores`] found, and the executable ranges it could not
/// read whole ([`Prepared::unread_code`]).
type Stores = (Vec<VptrStore>, Vec<(u64, u64)>);

/// Every store of a head in an executable section: x64 `lea r64, [rip+head]`,
/// x86 `mov r32, head` and `mov dword [r32(+disp8)], head`.
///
/// At most [`MAX_VPTR_STORES`] matches are kept; past them the scan stops
/// and a `PE0194` in `refusals` says so. The census decides destructors per
/// frame ([`Prepared::destructor_for`]).
///
/// A section whose bytes neither the dump nor the module's file supplies is
/// read up to the first page that is missing, and the scan of that section
/// stops there: the stores past it are not known, so the section is named
/// in a `PE0195` and returned among the unread ranges
/// ([`Prepared::unread_code`]). Before task K2 stage GREEN part 2 that
/// short read ended the section's scan in silence, and a constructor on an
/// uncaptured page read as "this frame stores nothing".
fn find_stores(
    prepared: &Prepared,
    code: &dyn MemoryTrait,
    names: &SpanNames,
    checkpoint: &Checkpoint<'_>,
    refusals: &mut Vec<Refusal>,
) -> Result<Stores, Cancelled> {
    let mut by_width: BTreeMap<u8, BTreeMap<u64, usize>> = BTreeMap::new();
    for (i, head) in prepared.heads.iter().enumerate() {
        by_width.entry(head.width).or_default().insert(head.head, i);
    }
    let heads64 = by_width.get(&8);
    let heads32 = by_width.get(&4);
    let mut stores = Vec::new();
    let push = |stores: &mut Vec<VptrStore>, at: u64, index: usize| {
        stores.push(VptrStore {
            at,
            head: prepared.heads[index].head,
        });
    };
    let mut full = None;
    let mut scanned = 0u64;
    let mut unread: Vec<(u64, u64)> = Vec::new();
    'spans: for span in prepared.spans.iter().filter(|s| s.executable) {
        let len = span
            .end
            .saturating_sub(span.start)
            .min(crate::limits::MAX_IMAGE_SIZE);
        let end = span.start + len;
        let mut unread_from: Option<u64> = None;
        // A chunk reads 7 bytes past itself, so a position near its end is
        // matched as it is in one read of the whole section; a read that
        // comes back short is where the section stops reading.
        let mut base = span.start;
        loop {
            checkpoint.check()?;
            let want = (end - base).min(SCAN_CHUNK + 7);
            if scanned.saturating_add(want) > MAX_STORE_SCAN_BYTES {
                full = Some(format!(
                    "the store scan stopped at {MAX_STORE_SCAN_BYTES} bytes of code"
                ));
                break 'spans;
            }
            scanned += want;
            let bytes = read_up_to(code, base, want as usize);
            if (bytes.len() as u64) < want {
                unread_from = Some(base.saturating_add(bytes.len() as u64));
            }
            let positions = bytes.len().min(SCAN_CHUNK as usize);
            let mut i = 0;
            while i < positions && i + 7 < bytes.len() {
                // One position adds at most one match: its first byte selects
                // one of the three forms.
                if stores.len() >= MAX_VPTR_STORES {
                    full = Some(format!(
                        "the store scan stopped at {MAX_VPTR_STORES} matches"
                    ));
                    break 'spans;
                }
                let rex = bytes[i];
                if (0x48..=0x4f).contains(&rex)
                    && bytes[i + 1] == 0x8d
                    && bytes[i + 2] & 0xc7 == 0x05
                {
                    let disp = i32::from_le_bytes([
                        bytes[i + 3],
                        bytes[i + 4],
                        bytes[i + 5],
                        bytes[i + 6],
                    ]);
                    let next = base.wrapping_add(i as u64 + 7);
                    let target = next.wrapping_add(i64::from(disp) as u64);
                    if let Some(&index) = heads64.and_then(|m| m.get(&target)) {
                        push(&mut stores, base.wrapping_add(i as u64), index);
                    }
                }
                if let Some(heads32) = heads32 {
                    // `mov r32, imm32` loads the vftable before storing it.
                    if (0xb8..=0xbf).contains(&bytes[i]) {
                        let imm = u64::from(u32::from_le_bytes([
                            bytes[i + 1],
                            bytes[i + 2],
                            bytes[i + 3],
                            bytes[i + 4],
                        ]));
                        if let Some(&index) = heads32.get(&imm) {
                            push(&mut stores, base.wrapping_add(i as u64), index);
                        }
                    }
                    if bytes[i] == 0xc7 {
                        let modrm = bytes[i + 1];
                        let (mode, reg, rm) = (modrm >> 6, (modrm >> 3) & 7, modrm & 7);
                        let imm_at = match (reg, mode) {
                            (0, 0) if rm != 4 && rm != 5 => 2,
                            (0, 1) if rm != 4 => 3,
                            _ => 0,
                        };
                        // The immediate's last byte, `i + imm_at + 3`, is at
                        // most `i + 6`, inside the bytes the loop's own bound
                        // (`i + 7 < bytes.len()`) holds (K2 mutation sweep: a
                        // second bound here could not fail).
                        if imm_at != 0 {
                            let imm = u64::from(u32::from_le_bytes([
                                bytes[i + imm_at],
                                bytes[i + imm_at + 1],
                                bytes[i + imm_at + 2],
                                bytes[i + imm_at + 3],
                            ]));
                            if let Some(&index) = heads32.get(&imm) {
                                push(&mut stores, base.wrapping_add(i as u64), index);
                            }
                        }
                    }
                }
                i += 1;
            }
            if (bytes.len() as u64) < want || want < SCAN_CHUNK + 7 {
                break;
            }
            base += SCAN_CHUNK;
        }
        // A short read stops before `base + want`, which is at most `end`:
        // `unread_from` is always inside the section (K2 mutation sweep: a
        // filter of that here could not fail).
        if let Some(at) = unread_from {
            unread.push((span.start, span.end));
            refusals.push(refused(
                CENSUS_CODE_NOT_CAPTURED,
                format!("{}, {:#x})", names.of(span.start), span.end),
                format!("neither the dump nor the module's file supplies its bytes from {at:#x}: the vptr stores in the {:#x} bytes not read are not known, so the scan of this section stopped there, a thread frame whose return address lies in it decides nothing, and every object it would have judged is object.lifecycle.unknown", end.saturating_sub(at)),
            ));
        }
    }
    if let Some(message) = full {
        refusals.push(refused(
            CENSUS_ANALYSIS_CAPPED,
            "vptr stores",
            format!("{message}: the stores past it are not known, so no construction or destruction is judged"),
        ));
    }
    stores.sort_by_key(|s| (s.at, s.head));
    stores.dedup_by_key(|s| (s.at, s.head));
    unread.sort_unstable();
    unread.dedup();
    Ok((stores, unread))
}

/// A function map's functions as the census's spans: each function's
/// measured extent (or its start alone), and each chained fragment as a
/// span of its own owned by the function.
#[must_use]
pub fn function_spans(map: &crate::function_map::FunctionMap) -> Vec<FunctionSpan> {
    crate::cancel::uncancelled(function_spans_under(
        map,
        &crate::cancel::Checkpoint::never(),
    ))
}

/// [`function_spans`] asking `checkpoint` every [`crate::cancel::PER_ITEM`]
/// functions (task K2 fix round G5b: on a large module the one pass was the
/// census's largest stretch without an ask, 31-36 ms).
pub(crate) fn function_spans_under(
    map: &crate::function_map::FunctionMap,
    checkpoint: &crate::cancel::Checkpoint<'_>,
) -> Result<Vec<FunctionSpan>, crate::cancel::Cancelled> {
    let base = map.base();
    let mut out = Vec::new();
    // A function past the top of the address space (a base the dump
    // declares near it) is left out rather than wrapped.
    let at = |rva: u32| base.checked_add(u64::from(rva));
    let mut stride = checkpoint.stride(crate::cancel::PER_ITEM);
    for f in map.functions() {
        if stride.tick() {
            return Err(crate::cancel::Cancelled);
        }
        let Some(owner) = at(f.start) else { continue };
        let (start, end) = match &f.extent {
            Some(extent) => match (at(extent.start.min(f.start)), at(extent.end)) {
                (Some(start), Some(end)) => (start, Some(end)),
                _ => continue,
            },
            None => (owner, None),
        };
        out.push(FunctionSpan { start, end, owner });
        for fragment in &f.fragments {
            if let (Some(start), Some(end)) = (at(fragment.start), at(fragment.end)) {
                out.push(FunctionSpan {
                    start,
                    end: Some(end),
                    owner,
                });
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use remu64::memory::{MemoryTrait, OwnedMemory, Permission};

    use crate::diagnostics::CENSUS_ANALYSIS_CAPPED;

    use super::*;

    const TEXT: u64 = 0x20_0000;

    fn text(bytes: &[u8]) -> OwnedMemory {
        let mut memory = OwnedMemory::new();
        memory.map(TEXT, 0x1000, Permission::ALL).unwrap();
        memory.write(TEXT, bytes).unwrap();
        memory
    }

    fn rel32(from_end: u64, to: u64) -> [u8; 4] {
        (to.wrapping_sub(from_end) as u32).to_le_bytes()
    }

    /// The walk's code: an incremental-linking thunk to a scalar deleting
    /// destructor (`mov edi, edx; call dtor; test dil, 1; je; call delete`),
    /// the class's destructor (stores its head, calls its base's and a
    /// local's constructor), the base's destructor (stores the base's head),
    /// the local's constructor (stores another class's head), and an
    /// ordinary virtual function.
    struct WalkCode {
        memory: OwnedMemory,
        prepared: Prepared,
        thunk: u64,
        deleting: u64,
        dtor: u64,
        base_dtor: u64,
        local_ctor: u64,
        plain: u64,
        vt: u64,
    }

    fn walk_code() -> WalkCode {
        let thunk = TEXT;
        let deleting = TEXT + 0x10;
        let dtor = TEXT + 0x40;
        let base_dtor = TEXT + 0x80;
        let local_ctor = TEXT + 0xc0;
        let delete = TEXT + 0x100;
        let plain = TEXT + 0x140;
        let (vt, base_vt, local_vt) = (TEXT + 0x800, TEXT + 0x900, TEXT + 0xa00);
        let mut b = vec![0xccu8; 0x200];
        let mut put = |at: u64, bytes: &[u8]| {
            let o = (at - TEXT) as usize;
            b[o..o + bytes.len()].copy_from_slice(bytes);
        };
        let lea_store = |at: u64, head: u64| -> Vec<u8> {
            // lea rax, [rip+head]; mov [rcx], rax
            let mut v = vec![0x48, 0x8d, 0x05];
            v.extend(rel32(at + 7, head));
            v.extend([0x48, 0x89, 0x01]);
            v
        };
        let call = |at: u64, to: u64| -> Vec<u8> {
            let mut v = vec![0xe8];
            v.extend(rel32(at + 5, to));
            v
        };
        let mut jmp = vec![0xe9];
        jmp.extend(rel32(thunk + 5, deleting));
        put(thunk, &jmp);
        // mov rbx, rcx; mov edi, edx; call dtor; test dil, 1; je +8;
        // mov rcx, rbx; call delete; ret
        put(deleting, &[0x48, 0x89, 0xcb, 0x89, 0xd7]);
        put(deleting + 5, &call(deleting + 5, dtor));
        put(
            deleting + 10,
            &[0x40, 0xf6, 0xc7, 0x01, 0x74, 0x08, 0x48, 0x8b, 0xcb],
        );
        put(deleting + 19, &call(deleting + 19, delete));
        put(deleting + 24, &[0xc3]);
        // dtor: store vt; call local_ctor; call base_dtor; ret
        put(dtor, &lea_store(dtor, vt));
        put(dtor + 10, &call(dtor + 10, local_ctor));
        put(dtor + 15, &call(dtor + 15, base_dtor));
        put(dtor + 20, &[0xc3]);
        put(base_dtor, &lea_store(base_dtor, base_vt));
        put(base_dtor + 10, &[0xc3]);
        put(local_ctor, &lea_store(local_ctor, local_vt));
        put(local_ctor + 10, &[0xc3]);
        put(delete, &[0xc3]);
        // An ordinary virtual function: it calls the destructor, but tests
        // no flags.
        put(plain, &call(plain, dtor));
        put(plain + 5, &[0xc3]);
        let memory = text(&b);
        let mut h = VftableHead::primary(vt, 8);
        h.slot0 = thunk;
        let mut base = VftableHead::primary(base_vt, 8);
        base.slot0 = plain;
        let local = VftableHead::primary(local_vt, 8);
        let mut prepared = Prepared {
            heads: vec![h, base, local],
            spans: vec![ImageSpan {
                start: TEXT,
                end: TEXT + 0x200,
                executable: true,
                writable: false,
            }],
            chain_heads: BTreeMap::from([
                (vt, vec![vt, base_vt]),
                (base_vt, vec![base_vt]),
                (local_vt, vec![local_vt]),
            ]),
            ..Prepared::default()
        };
        let mut refusals = Vec::new();
        prepared.stores = find_stores(
            &prepared,
            &memory,
            &SpanNames(Vec::new()),
            &Checkpoint::never(),
            &mut refusals,
        )
        .unwrap()
        .0;
        assert_eq!(prepared.stores.len(), 3);
        WalkCode {
            memory,
            prepared,
            thunk,
            deleting,
            dtor,
            base_dtor,
            local_ctor,
            plain,
            vt,
        }
    }

    /// [`sorted_under`] is `sort_by_key` broken into pieces: the same order,
    /// stable, over every length around its chunk boundary, and it answers
    /// `Cancelled` when the probe does.
    #[test]
    fn a_sort_in_pieces_is_the_sort_it_replaces() {
        // `(key, the order it came in)`, so stability is visible.
        let make = |n: usize| -> Vec<(u32, u32)> {
            (0..n)
                .map(|i| {
                    let k = ((i as u64 * 2_654_435_761) % 97) as u32;
                    (k, i as u32)
                })
                .collect()
        };
        for n in [
            0usize,
            1,
            SORT_CHUNK - 1,
            SORT_CHUNK,
            SORT_CHUNK + 1,
            2 * SORT_CHUNK,
            3 * SORT_CHUNK + 7,
        ] {
            let items = make(n);
            let mut want = items.clone();
            want.sort_by_key(|&(k, _)| k);
            let got = sorted_under(items, |&(k, _)| k, &Checkpoint::never()).unwrap();
            assert_eq!(got, want, "n = {n}");
        }
        // A probe that says `true` stops it; nothing is answered in part.
        let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let probe = crate::cancel::probe_from_flag(flag);
        let checkpoint = Checkpoint::new(Some(&probe));
        assert!(sorted_under(make(3 * SORT_CHUNK), |&(k, _)| k, &checkpoint).is_err());
    }

    /// A section the memory does not supply whole: the scan stops at the
    /// hole, the section is named by its module and its name (`PE0195`) and
    /// returned among the unread ranges, so the census stops believing a
    /// frame in it. Before task K2 stage GREEN part 2 the short read ended
    /// the section's scan in silence.
    #[test]
    fn a_section_the_memory_does_not_hold_whole_is_named_and_returned() {
        let vt = TEXT + 0x1800;
        // Two pages of `.text`; the dump and the module's file supply the
        // first only, and the store of the head sits on the second.
        let mut b = vec![0x90u8; 0x1000];
        b[0..7].copy_from_slice(&{
            let mut v = vec![0x48u8, 0x8d, 0x05];
            v.extend(rel32(TEXT + 7, vt));
            v
        });
        let memory = text(&b);
        let prepared = Prepared {
            heads: vec![VftableHead::primary(vt, 8)],
            spans: vec![ImageSpan {
                start: TEXT,
                end: TEXT + 0x2000,
                executable: true,
                writable: false,
            }],
            ..Prepared::default()
        };
        let names = SpanNames(vec![(TEXT, 0x40_0000, ".text".to_string())]);
        let mut refusals = Vec::new();
        let (stores, unread) = find_stores(
            &prepared,
            &memory,
            &names,
            &Checkpoint::never(),
            &mut refusals,
        )
        .unwrap();
        assert_eq!(stores.len(), 1, "the store on the page that is there");
        assert_eq!(unread, vec![(TEXT, TEXT + 0x2000)]);
        assert_eq!(refusals.len(), 1, "{refusals:?}");
        assert_eq!(
            refusals[0].code,
            crate::diagnostics::CENSUS_CODE_NOT_CAPTURED
        );
        assert_eq!(
            refusals[0].subject,
            format!(
                "module 0x400000 section `.text` [{TEXT:#x}, {:#x})",
                TEXT + 0x2000
            )
        );
        assert!(
            refusals[0].message.contains("0x1000 bytes not read"),
            "{}",
            refusals[0].message
        );

        // The whole section readable: nothing is said and nothing is unread.
        let mut whole = OwnedMemory::new();
        whole.map(TEXT, 0x2000, Permission::ALL).unwrap();
        whole.write(TEXT, &b).unwrap();
        let mut refusals = Vec::new();
        let (_, unread) = find_stores(
            &prepared,
            &whole,
            &names,
            &Checkpoint::never(),
            &mut refusals,
        )
        .unwrap();
        assert!(unread.is_empty());
        assert!(refusals.is_empty(), "{refusals:?}");
    }

    /// Each head's vftable as one slot, its `slot0`: what the walk's seeds
    /// are looked for in, as `prepare` builds them from the type info.
    fn tables_of(prepared: &Prepared) -> Vec<SlotTable> {
        prepared
            .heads
            .iter()
            .filter(|h| h.slot0 != 0)
            .map(|h| SlotTable {
                class: h.class_key,
                width: h.width,
                slots: vec![h.slot0],
            })
            .collect()
    }

    fn walk_tables(w: &WalkCode, tables: &[SlotTable]) -> Walked {
        let mut budget = Budget::new(MAX_FLOW_STEPS);
        let mut refusals = Vec::new();
        let walked = destructors(
            &w.prepared,
            tables,
            &w.memory,
            &Checkpoint::never(),
            &mut budget,
            &mut refusals,
        )
        .unwrap();
        assert!(refusals.is_empty(), "{refusals:?}");
        walked
    }

    fn walk(w: &WalkCode) -> Walked {
        walk_tables(w, &tables_of(&w.prepared))
    }

    /// Ruling R2: the walk is seeded from a first slot proven a deleting
    /// destructor (past its thunk), follows direct calls, and admits only
    /// functions that store a head of the class's chain: the class's and
    /// its base's destructors are destructors of the class; the constructor
    /// of a local the destructor builds is not (review finding 3), nor is
    /// `operator delete`, which stores nothing. The seed itself calls the
    /// destructor and stores no head, so it is walked from and is not a
    /// destructor of the class (fix round G3, M3).
    #[test]
    fn the_destructor_walk_follows_thunks_and_admits_the_chain_only() {
        let w = walk_code();
        let walked = walk(&w);
        assert_eq!(walked.deleting, vec![w.deleting]);
        assert_eq!(walked.seeded, vec![w.vt]);
        assert_eq!(
            walked.of.keys().copied().collect::<Vec<_>>(),
            vec![w.dtor, w.base_dtor]
        );
        assert!(walked.of.values().all(|c| c == &vec![w.vt]));
        assert!(!walked.of.contains_key(&w.local_ctor));
        assert!(!walked.of.contains_key(&w.thunk));
        assert!(!walked.of.contains_key(&w.deleting));
    }

    /// Fix round G3, C3: the deleting destructor in a later slot seeds the
    /// walk as in slot 0 (a class whose virtual destructor is declared after
    /// other virtual functions); a slot before it with no test of an
    /// immediate 1 is passed over by the cheap look.
    #[test]
    fn a_deleting_destructor_in_a_later_slot_seeds_the_walk() {
        let w = walk_code();
        let tables = vec![SlotTable {
            class: w.vt,
            width: 8,
            slots: vec![w.plain, w.plain, w.thunk],
        }];
        let walked = walk_tables(&w, &tables);
        assert_eq!(walked.deleting, vec![w.deleting]);
        assert_eq!(walked.seeded, vec![w.vt]);
        assert_eq!(
            walked.of.keys().copied().collect::<Vec<_>>(),
            vec![w.dtor, w.base_dtor]
        );
        // The cheap look: `plain` tests nothing; the deleting shape does.
        let mut budget = Budget::new(MAX_FLOW_STEPS);
        assert_eq!(
            maybe_deleting(w.plain, 8, &w.memory, &mut budget),
            Some(false)
        );
        assert_eq!(
            maybe_deleting(w.deleting, 8, &w.memory, &mut budget),
            Some(true)
        );
    }

    /// Fix round G4, M-3: an earlier slot `f(int flags)` that tests its
    /// low bit and calls a function not handed `this` is not a deleting
    /// destructor, and the search goes on to the real one in a later slot
    /// (before, the first match seeded the walk and ended the search).
    #[test]
    fn an_earlier_flag_test_does_not_take_the_seeds_place() {
        let mut w = walk_code();
        let stealer = TEXT + 0x160;
        // test dl,1; je +5; call delete; ret: `rcx` and `rdx` as they came.
        let mut bytes = vec![0xf6, 0xc2, 0x01, 0x74, 0x05, 0xe8];
        bytes.extend(rel32(stealer + 10, TEXT + 0x100));
        bytes.push(0xc3);
        w.memory.write(stealer, &bytes).unwrap();
        let tables = vec![SlotTable {
            class: w.vt,
            width: 8,
            slots: vec![stealer, w.thunk],
        }];
        let walked = walk_tables(&w, &tables);
        assert_eq!(walked.deleting, vec![w.deleting]);
        assert_eq!(
            walked.of.keys().copied().collect::<Vec<_>>(),
            vec![w.dtor, w.base_dtor]
        );
    }

    /// Ruling R2: a first slot that is an ordinary virtual function (no
    /// test of the flags argument) seeds nothing, though it calls the
    /// destructor.
    #[test]
    fn a_first_slot_that_is_not_a_deleting_destructor_seeds_nothing() {
        let mut w = walk_code();
        w.prepared.heads[0].slot0 = w.plain;
        let walked = walk(&w);
        assert!(walked.deleting.is_empty());
        assert!(walked.seeded.is_empty());
        assert!(walked.of.is_empty(), "{:?}", walked.of);
    }

    #[test]
    fn a_return_address_follows_a_direct_or_an_indirect_call() {
        // call rel32; call qword [rip+0]; call rax; nop
        let b = [
            0xe8, 0, 0, 0, 0, //
            0xff, 0x15, 0, 0, 0, 0, //
            0xff, 0xd0, //
            0x90, 0x90,
        ];
        let memory = text(&b);
        assert!(
            follows_call(TEXT + 5, 8, &memory),
            "a call at the section's first byte"
        );
        assert!(follows_call(TEXT + 11, 8, &memory));
        assert!(follows_call(TEXT + 13, 8, &memory));
        assert!(!follows_call(TEXT + 14, 8, &memory));
        assert!(!follows_call(TEXT + 3, 8, &memory));
    }

    /// Flow goes both ways at a conditional jump, past a call, to a jump's
    /// target, and stops at `ret`, at code nothing reaches, and at another
    /// function's entry.
    #[test]
    fn flow_follows_the_function_and_stops_at_its_ends() {
        let b = [
            0x74, 0x03, // +0 je +5
            0x90, // +2 nop
            0xc3, // +3 ret
            0xcc, // +4 int3: not reached
            0xe8, 0, 0, 0, 0, // +5 call +0xa
            0xeb, 0x04, // +0xa jmp +0x10
            0x90, 0x90, 0x90, 0x90, // +0xc not reached
            0x90, // +0x10
            0x90, // +0x11: another function's entry
            0xc3,
        ];
        let memory = text(&b);
        let prepared = Prepared {
            functions: vec![FunctionSpan::new(TEXT + 0x11, None)],
            ..Prepared::default()
        };
        let mut budget = Budget::new(MAX_FLOW_STEPS);
        let flow = flow_from(TEXT, 8, &memory, &prepared, &mut budget).unwrap();
        let offsets: Vec<u64> = flow.instructions().map(|a| a - TEXT).collect();
        assert_eq!(offsets, vec![0, 2, 3, 5, 0xa, 0x10]);
        assert!(flow.holds(TEXT + 0xa) && !flow.holds(TEXT + 0xc));
        assert_eq!(
            budget.left(),
            MAX_FLOW_STEPS - FLOW_CALL_STEPS - 6,
            "a flow costs its call and one step per instruction"
        );
        // A budget that cannot pay for the whole flow answers nothing.
        let mut short = Budget::new(FLOW_CALL_STEPS + 3);
        assert!(flow_from(TEXT, 8, &memory, &prepared, &mut short).is_none());
        assert!(short.capped());
    }

    /// The store scan's hot spot, before: a section a hostile image fills
    /// with one pattern matched at every byte. Every byte of this section is
    /// `mov eax, head`: the scan keeps [`MAX_VPTR_STORES`] and refuses the
    /// rest by name. No store is decided a destructor's any more (task K2
    /// fix round G3, M4: that work was read by nothing, spent the
    /// preparation's budget and could raise the `PE0194` that cut every
    /// lifecycle short), so the scan's is the one refusal.
    #[test]
    fn a_section_of_store_patterns_is_held_to_its_ceilings() {
        let head = 0xb8b8_b8b8u64;
        let len = (MAX_VPTR_STORES as u64 + 0x1000).next_multiple_of(0x1000);
        let mut memory = OwnedMemory::new();
        memory.map(TEXT, len as usize, Permission::ALL).unwrap();
        memory.write(TEXT, &vec![0xb8u8; len as usize]).unwrap();
        let prepared = Prepared {
            heads: vec![VftableHead::primary(head, 4)],
            spans: vec![ImageSpan {
                start: TEXT,
                end: TEXT + len,
                executable: true,
                writable: false,
            }],
            destructors: (0..len).step_by(0x40).map(|o| TEXT + o).collect(),
            ..Prepared::default()
        };
        let mut refusals = Vec::new();
        let stores = find_stores(
            &prepared,
            &memory,
            &SpanNames(Vec::new()),
            &Checkpoint::never(),
            &mut refusals,
        )
        .unwrap()
        .0;
        assert_eq!(stores.len(), MAX_VPTR_STORES);
        let subjects: Vec<_> = refusals
            .iter()
            .map(|r| (r.code, r.subject.as_str()))
            .collect();
        assert_eq!(subjects, vec![(CENSUS_ANALYSIS_CAPPED, "vptr stores")]);
    }

    /// K2 mutation sweep: a budget spends exactly what it holds — the last
    /// step fits, one more does not, and once refused it refuses everything.
    #[test]
    fn a_budget_spends_exactly_what_it_holds() {
        let mut b = Budget::new(5);
        assert!(b.take(5));
        assert_eq!(b.left(), 0);
        assert!(!b.take(1));
        assert!(b.capped());
        assert!(!b.take(0), "refused once, refused from then on");
        let mut b = Budget::new(5);
        assert!(!b.take(6));
        assert!(b.capped());
        let mut b = Budget::new(5);
        assert!(b.take(3) && b.take(2));
    }

    /// K2 mutation sweep: the chunked merge sort sorts lists longer than one
    /// chunk (three chunks and a tail here), stably.
    #[test]
    fn the_chunked_sort_sorts_past_a_chunk_stably() {
        let n = 3 * SORT_CHUNK + 17;
        let items: Vec<(u32, u32)> = (0..n as u32).map(|i| ((i * 7919) % 1000, i)).collect();
        let sorted = sorted_under(items.clone(), |&(k, _)| k, &Checkpoint::never()).unwrap();
        let mut expected = items;
        expected.sort_by_key(|&(k, _)| k);
        assert_eq!(sorted, expected);
    }

    /// K2 mutation sweep: a flow the instruction ceiling stops says so; one
    /// that ends by itself does not.
    #[test]
    fn a_flow_cut_by_the_instruction_ceiling_says_so() {
        let mut memory = OwnedMemory::new();
        memory.map(TEXT, 0x4000, Permission::ALL).unwrap();
        let mut long = vec![0x90u8; FLOW_INSTRUCTIONS + 16];
        long.push(0xc3);
        memory.write(TEXT, &long).unwrap();
        memory.write(TEXT + 0x3000, &[0x90, 0x90, 0xc3]).unwrap();
        let prepared = Prepared::default();
        let mut budget = Budget::new(MAX_FLOW_STEPS);
        let cut = flow_from(TEXT, 8, &memory, &prepared, &mut budget).unwrap();
        assert!(cut.truncated());
        let short = flow_from(TEXT + 0x3000, 8, &memory, &prepared, &mut budget).unwrap();
        assert!(!short.truncated());
    }

    /// `lea rax, [head]; mov [rcx], rax` at `at`.
    fn lea_store_at(at: u64, head: u64) -> Vec<u8> {
        let mut v = vec![0x48, 0x8d, 0x05];
        v.extend(rel32(at + 7, head));
        v.extend([0x48, 0x89, 0x01]);
        v
    }

    /// The deleting shape's tail at `at`: `test dl, 1; je +10;
    /// mov edx, 18h; call delete; ret`.
    fn flag_tail(at: u64, delete: u64) -> Vec<u8> {
        let mut v = vec![0xf6, 0xc2, 0x01, 0x74, 0x0a, 0xba, 0x18, 0, 0, 0, 0xe8];
        v.extend(rel32(at + 15, delete));
        v.push(0xc3);
        v
    }

    /// A walk over `tables` in a fresh text of `pieces`, with every
    /// executable byte one section, `stores` and `functions` given.
    fn walk_over(
        pieces: &[(u64, Vec<u8>)],
        stores: &[(u64, u64)],
        functions: &[FunctionSpan],
        chains: &[(u64, Vec<u64>)],
        tables: &[SlotTable],
        max_pairs: usize,
    ) -> (Walked, Vec<Refusal>) {
        let mut memory = OwnedMemory::new();
        memory.map(TEXT, 0x2000, Permission::ALL).unwrap();
        memory.write(TEXT, &vec![0xcc; 0x2000]).unwrap();
        for (at, bytes) in pieces {
            memory.write(*at, bytes).unwrap();
        }
        let mut heads: Vec<VftableHead> = chains
            .iter()
            .flat_map(|(_, c)| c.iter().map(|&h| VftableHead::primary(h, 8)))
            .collect();
        heads.sort_by_key(|h| (h.head, h.width));
        heads.dedup_by_key(|h| (h.head, h.width));
        let mut stores: Vec<VptrStore> = stores
            .iter()
            .map(|&(at, h)| VptrStore::new(at, h))
            .collect();
        stores.sort_by_key(|st| (st.at, st.head));
        let mut functions = functions.to_vec();
        functions.sort_by_key(|f| f.start);
        let prepared = Prepared {
            heads,
            stores,
            spans: vec![ImageSpan::new(TEXT, TEXT + 0x2000, true, false)],
            functions,
            chain_heads: chains.iter().cloned().collect(),
            ..Prepared::default()
        };
        let mut budget = Budget::new(MAX_FLOW_STEPS);
        let mut refusals = Vec::new();
        let walked = destructors_under(
            &prepared,
            tables,
            &memory,
            &Checkpoint::never(),
            &mut budget,
            &mut refusals,
            max_pairs,
        )
        .unwrap();
        (walked, refusals)
    }

    /// K2 mutation sweep: slot 0 is read whole; a later slot only past the
    /// cheap look, which reads straight on (stopping at an unconditional
    /// jump; a `nop` first, so the entry is no thunk) for a `test`/`and` of an immediate 1 or a `bt` of bit 0, over
    /// up to 256 instructions in 1 KiB. So the deleting shape behind a
    /// `jmp` seeds from slot 0 and not from a later slot (`bt edx, eax` and
    /// `test eax, eax` before the jump do not count), and the shape 300
    /// bytes into a later slot does.
    #[test]
    fn the_cheap_look_gates_only_the_later_slots() {
        let delete = TEXT + 0x1f00;
        let behind_jmp = |at: u64, prefix: &[u8]| {
            let mut v = prefix.to_vec();
            v.extend([0xeb, 0x00]); // jmp +0
            let tail_at = at + v.len() as u64;
            v.extend(flag_tail(tail_at, delete));
            v
        };
        let (jmp_shape, bt_rr, test_rr, far, plain) =
            (TEXT, TEXT + 0x100, TEXT + 0x200, TEXT + 0x300, TEXT + 0x800);
        let mut far_bytes: Vec<u8> = std::iter::repeat_n([0x0f, 0x1f, 0x00], 100)
            .flatten()
            .collect();
        far_bytes.extend(flag_tail(far + 300, delete));
        let pieces = vec![
            (jmp_shape, behind_jmp(jmp_shape, &[0x90])),
            (bt_rr, behind_jmp(bt_rr, &[0x0f, 0xa3, 0xc2])),
            (test_rr, behind_jmp(test_rr, &[0x85, 0xc0])),
            (far, far_bytes),
            (plain, vec![0xc3]),
            (delete, vec![0xc3]),
        ];
        let class = |k: u64| 0x9000_0000 + k;
        let tables = vec![
            SlotTable {
                class: class(1),
                width: 8,
                slots: vec![plain, jmp_shape],
            },
            SlotTable {
                class: class(2),
                width: 8,
                slots: vec![jmp_shape],
            },
            SlotTable {
                class: class(3),
                width: 8,
                slots: vec![plain, bt_rr],
            },
            SlotTable {
                class: class(4),
                width: 8,
                slots: vec![plain, test_rr],
            },
            SlotTable {
                class: class(5),
                width: 8,
                slots: vec![plain, far],
            },
        ];
        let (walked, _) = walk_over(&pieces, &[], &[], &[], &tables, MAX_DESTRUCTOR_FUNCTIONS);
        assert_eq!(walked.seeded, vec![class(2), class(5)]);
    }

    /// K2 mutation sweep: a seed is a destructor of its class only when it
    /// stores a head of the class's chain; a deleting-shaped seed that
    /// stores another class's head is walked from and nothing more.
    #[test]
    fn a_seed_storing_a_head_outside_the_chain_is_no_destructor_of_it() {
        let (vt, other_vt) = (TEXT + 0x1800, TEXT + 0x1900);
        let delete = TEXT + 0x1f00;
        let seed = TEXT;
        let mut b = lea_store_at(seed, other_vt);
        b.extend(flag_tail(seed + 10, delete));
        let pieces = vec![(seed, b), (delete, vec![0xc3])];
        let tables = vec![SlotTable {
            class: vt,
            width: 8,
            slots: vec![seed],
        }];
        let chains = vec![(vt, vec![vt]), (other_vt, vec![other_vt])];
        let (walked, _) = walk_over(
            &pieces,
            &[(seed, other_vt)],
            &[],
            &chains,
            &tables,
            MAX_DESTRUCTOR_FUNCTIONS,
        );
        assert_eq!(walked.seeded, vec![vt]);
        assert!(walked.of.is_empty(), "{:?}", walked.of);
    }

    /// The code, the stores, the functions after the seed, and the head.
    type CallChain = (Vec<(u64, Vec<u8>)>, Vec<(u64, u64)>, Vec<u64>, u64);

    /// The walk from a seed `seed` that calls `f1`, which calls `f2`, ...:
    /// each `f` stores the class's head and calls the next.
    fn call_chain(n: usize) -> CallChain {
        let vt = TEXT + 0x1800;
        let delete = TEXT + 0x1f00;
        let seed = TEXT;
        let fs: Vec<u64> = (1..=n as u64).map(|k| TEXT + 0x100 * k).collect();
        // seed: mov rbx, rcx; mov edi, edx; call f1; test dil, 1; je +8;
        // mov rcx, rbx; call delete; ret
        let mut b = vec![0x48, 0x89, 0xcb, 0x89, 0xd7, 0xe8];
        b.extend(rel32(seed + 10, fs[0]));
        b.extend([0x40, 0xf6, 0xc7, 0x01, 0x74, 0x08, 0x48, 0x8b, 0xcb, 0xe8]);
        b.extend(rel32(seed + 24, delete));
        b.push(0xc3);
        let mut pieces = vec![(seed, b), (delete, vec![0xc3])];
        let mut stores = Vec::new();
        for (i, &f) in fs.iter().enumerate() {
            let mut v = lea_store_at(f, vt);
            stores.push((f, vt));
            if let Some(&next) = fs.get(i + 1) {
                v.push(0xe8);
                v.extend(rel32(f + 15, next));
            }
            v.push(0xc3);
            pieces.push((f, v));
        }
        (pieces, stores, fs, vt)
    }

    /// K2 mutation sweep: the walk goes three calls deep from a seed and no
    /// further (`DESTRUCTOR_DEPTH`).
    #[test]
    fn the_destructor_walk_stops_three_calls_deep() {
        let (pieces, stores, fs, vt) = call_chain(4);
        let tables = vec![SlotTable {
            class: vt,
            width: 8,
            slots: vec![TEXT],
        }];
        let (walked, _) = walk_over(
            &pieces,
            &stores,
            &[],
            &[(vt, vec![vt])],
            &tables,
            MAX_DESTRUCTOR_FUNCTIONS,
        );
        assert_eq!(
            walked.of.keys().copied().collect::<Vec<_>>(),
            fs[..3].to_vec()
        );
    }

    /// K2 mutation sweep: the walk's pair ceiling counts every (class,
    /// function) it takes from the queue — a seed and three callees are
    /// four — and stops past it, saying so.
    #[test]
    fn the_destructor_walk_stops_past_its_pair_ceiling() {
        let (pieces, stores, fs, vt) = call_chain(3);
        let tables = vec![SlotTable {
            class: vt,
            width: 8,
            slots: vec![TEXT],
        }];
        let chains = [(vt, vec![vt])];
        let (walked, refusals) = walk_over(&pieces, &stores, &[], &chains, &tables, 4);
        assert!(refusals.is_empty(), "{refusals:?}");
        assert_eq!(walked.of.keys().copied().collect::<Vec<_>>(), fs);
        let (_, refusals) = walk_over(&pieces, &stores, &[], &chains, &tables, 3);
        assert_eq!(refusals.len(), 1, "{refusals:?}");
        assert!(
            refusals[0].message.contains("stopped at 3"),
            "{}",
            refusals[0].message
        );
    }

    /// K2 mutation sweep: a callee whose start is a measured function's
    /// that stores nothing is not walked into, though its code falls into
    /// a function that does; a callee in the middle of a measured function
    /// is read by its own flow.
    #[test]
    fn a_measured_callee_is_judged_by_its_own_stores() {
        let vt = TEXT + 0x1800;
        let delete = TEXT + 0x1f00;
        let seed = TEXT;
        let (f, g, m) = (TEXT + 0x100, TEXT + 0x102, TEXT + 0x200);
        let build = |callee: u64| {
            let mut b = vec![0x48, 0x89, 0xcb, 0x89, 0xd7, 0xe8];
            b.extend(rel32(seed + 10, callee));
            b.extend([0x40, 0xf6, 0xc7, 0x01, 0x74, 0x08, 0x48, 0x8b, 0xcb, 0xe8]);
            b.extend(rel32(seed + 24, delete));
            b.push(0xc3);
            let mut gb = lea_store_at(g, vt);
            gb.push(0xc3);
            let mut mb = vec![0x90, 0x90, 0x90];
            mb.extend(lea_store_at(m + 3, vt));
            mb.push(0xc3);
            vec![
                (seed, b),
                (delete, vec![0xc3]),
                (f, vec![0x90, 0x90]),
                (g, gb),
                (m, mb),
            ]
        };
        let functions = [
            FunctionSpan::new(f, Some(f + 2)),
            FunctionSpan::new(g, Some(g + 0x20)),
            FunctionSpan::new(m, Some(m + 0x20)),
        ];
        let stores = [(g, vt), (m + 3, vt)];
        let tables = vec![SlotTable {
            class: vt,
            width: 8,
            slots: vec![seed],
        }];
        let chains = [(vt, vec![vt])];
        let (walked, _) = walk_over(
            &build(f),
            &stores,
            &functions,
            &chains,
            &tables,
            MAX_DESTRUCTOR_FUNCTIONS,
        );
        assert!(!walked.of.contains_key(&f), "{:?}", walked.of);
        let (walked, _) = walk_over(
            &build(m + 3),
            &stores,
            &functions,
            &chains,
            &tables,
            MAX_DESTRUCTOR_FUNCTIONS,
        );
        assert!(walked.of.contains_key(&(m + 3)), "{:?}", walked.of);
    }

    /// K2 mutation sweep: an address between two executable sections is in
    /// neither.
    #[test]
    fn an_address_between_sections_is_in_none() {
        let spans = [
            ImageSpan::new(0x1000, 0x2000, true, false),
            ImageSpan::new(0x3000, 0x4000, true, false),
        ];
        let sections = CodeSpans::new(&spans);
        assert_eq!(sections.index_of(0x1fff), Some(0));
        assert_eq!(sections.index_of(0x2800), None);
        assert_eq!(sections.index_of(0x3000), Some(1));
        assert_eq!(sections.index_of(0x4000), None);
    }

    /// K2 mutation sweep: a later slot whose flag test is `bt edx, 0`
    /// passes the cheap look and seeds.
    #[test]
    fn a_bt_of_bit_zero_passes_the_cheap_look() {
        let delete = TEXT + 0x1f00;
        let (plain, bt) = (TEXT + 0x800, TEXT);
        // bt edx, 0; jae +10; mov edx, 18h; call delete; ret
        let mut b = vec![
            0x0f, 0xba, 0xe2, 0x00, 0x73, 0x0a, 0xba, 0x18, 0, 0, 0, 0xe8,
        ];
        b.extend(rel32(bt + 16, delete));
        b.push(0xc3);
        let pieces = vec![(bt, b), (plain, vec![0xc3]), (delete, vec![0xc3])];
        let class = 0x9000_0001u64;
        let tables = vec![SlotTable {
            class,
            width: 8,
            slots: vec![plain, bt],
        }];
        let (walked, _) = walk_over(&pieces, &[], &[], &[], &tables, MAX_DESTRUCTOR_FUNCTIONS);
        assert_eq!(walked.seeded, vec![class]);
    }

    /// Headers at `base` with `rows` (name, RVA, size, characteristics),
    /// `nsections`/`opt` as given (the table read at `0x58 + opt`).
    fn headers(rows: &[(&[u8], u32, u32, u32)], nsections: u16, opt: u16) -> Vec<u8> {
        let mut h = vec![0u8; 0x1000];
        h[0] = b'M';
        h[1] = b'Z';
        h[0x3c] = 0x40;
        h[0x40..0x44].copy_from_slice(b"PE\0\0");
        h[0x46..0x48].copy_from_slice(&nsections.to_le_bytes());
        h[0x54..0x56].copy_from_slice(&opt.to_le_bytes());
        let table = 0x58 + usize::from(opt);
        for (i, (name, rva, size, chars)) in rows.iter().enumerate() {
            let row = table + i * 40;
            if row + 40 > h.len() {
                break;
            }
            h[row..row + name.len()].copy_from_slice(name);
            h[row + 8..row + 12].copy_from_slice(&size.to_le_bytes());
            h[row + 12..row + 16].copy_from_slice(&rva.to_le_bytes());
            h[row + 36..row + 40].copy_from_slice(&chars.to_le_bytes());
        }
        h
    }

    fn sections_of(h: &[u8], size: u64) -> Vec<(u64, u64, bool, bool, String)> {
        let base = 0x50_0000u64;
        let mut memory = OwnedMemory::new();
        memory.map(base, 0x1000, Permission::ALL).unwrap();
        memory.write(base, h).unwrap();
        sections(base, size, &memory)
            .into_iter()
            .map(|(s, n)| (s.start - base, s.end - base, s.executable, s.writable, n))
            .collect()
    }

    /// K2 mutation sweep: what `sections` reads from a module's headers,
    /// and what it refuses — no `MZ`, no `PE` signature, more than 96
    /// sections, an optional header past 0x1000 — and a section that lies
    /// at or past `SizeOfImage` is none.
    #[test]
    fn sections_read_the_table_and_refuse_bad_headers() {
        let rows: [(&[u8], u32, u32, u32); 3] = [
            (b".text", 0x1000, 0x1000, 0x6000_0020),
            (b".data", 0x2000, 0, 0xc000_0040),
            (b".late", 0x4000, 0x100, 0x4000_0040),
        ];
        let h = headers(&rows, 3, 0xe0);
        assert_eq!(
            sections_of(&h, 0x4000),
            vec![
                (0x1000, 0x2000, true, false, ".text".to_string()),
                (0x2000, 0x2001, false, true, ".data".to_string()),
            ],
            "a zero-size section is one byte; one at SizeOfImage is none"
        );
        let mut bad = h.clone();
        bad[1] = b'Y';
        assert!(sections_of(&bad, 0x4000).is_empty(), "no MZ");
        let mut bad = h.clone();
        bad[0x41] = b'Q';
        assert!(sections_of(&bad, 0x4000).is_empty(), "no PE signature");
        assert!(
            sections_of(&headers(&rows, 97, 0xe0), 0x4000).is_empty(),
            "97 sections"
        );
        // 96 rows asked: the 93 the captured page holds are read (the 90
        // empty ones past the three are a byte each; one is at SizeOfImage).
        assert_eq!(
            sections_of(&headers(&rows, 96, 0xe0), 0x4000).len(),
            2 + 91,
            "96 sections"
        );
        assert!(
            sections_of(&headers(&rows, 3, 0x1001), 0x4000).is_empty(),
            "opt 0x1001"
        );
        assert!(
            sections_of(&headers(&[], 3, 0x1000), 0x4000).is_empty(),
            "opt 0x1000 reads"
        );
    }

    /// K2 mutation sweep: `direct_calls` decodes straight on: a backward
    /// or forward `jmp` inside its window is followed past (not a tail
    /// call), a `jmp` out of it is the last target, and a far `jmp` is
    /// passed over.
    #[test]
    fn direct_calls_take_only_a_jump_out_of_the_window_as_a_tail_call() {
        let (a, b) = (TEXT + 0x800, TEXT + 0x900);
        let call = |at: u64, to: u64| {
            let mut v = vec![0xe8];
            v.extend(rel32(at + 5, to));
            v
        };
        // call a; jmp entry; call b; ret
        let mut code = call(TEXT, a);
        code.extend([0xeb, (-7i8) as u8]);
        code.extend(call(TEXT + 7, b));
        code.push(0xc3);
        let memory = text(&code);
        let mut budget = Budget::new(MAX_FLOW_STEPS);
        assert_eq!(
            direct_calls(TEXT, 8, &memory, &mut budget),
            Some(vec![a, b])
        );
        // jmp +2; nop; nop; call b; ret
        let mut code = vec![0xeb, 0x02, 0x90, 0x90];
        code.extend(call(TEXT + 4, b));
        code.push(0xc3);
        let memory = text(&code);
        assert_eq!(direct_calls(TEXT, 8, &memory, &mut budget), Some(vec![b]));
        // jmp far away (a tail call); call b
        let far = TEXT + 0x10_0000;
        let mut code = vec![0xe9];
        code.extend(rel32(TEXT + 5, far));
        code.extend(call(TEXT + 5, b));
        let memory = text(&code);
        assert_eq!(direct_calls(TEXT, 8, &memory, &mut budget), Some(vec![far]));
        // 32-bit: jmp far ptr 0008:00000000; call b; ret
        let mut code = vec![0xea, 0, 0, 0, 0, 0x08, 0x00];
        code.extend(call(TEXT + 7, b));
        code.push(0xc3);
        let memory = text(&code);
        assert_eq!(direct_calls(TEXT, 4, &memory, &mut budget), Some(vec![b]));
        // A far jmp is no thunk.
        assert_eq!(through_thunks(TEXT, 4, &memory), TEXT);
    }

    /// K2 mutation sweep: an analysed section wins over a boundary span it
    /// overlaps — an analysed section inside another counts, an empty one
    /// does not, and one that starts where the boundary ends does not
    /// overlap it.
    #[test]
    fn drop_overlapping_drops_only_what_an_analysed_section_overlaps() {
        let span = |a: u64, b: u64| ImageSpan::new(a, b, true, false);
        let kept = |boundary: ImageSpan, analysed: &[ImageSpan]| {
            !drop_overlapping(vec![boundary], analysed).is_empty()
        };
        let nested = [span(0, 0x100), span(0x10, 0x20), span(0x200, 0x300)];
        assert!(!kept(span(0x80, 0x90), &nested), "inside the outer section");
        assert!(kept(
            span(0x110, 0x120),
            &[span(0, 0x10), span(0x200, 0x300)]
        ));
        assert!(
            kept(span(0x20, 0x30), &[span(0, 0x10), span(0x50, 0x60)]),
            "between"
        );
        assert!(
            kept(span(0x1000, 0x2000), &[span(0x1500, 0x1500)]),
            "an empty section"
        );
        assert!(
            kept(span(0x1000, 0x2000), &[span(0x2000, 0x3000)]),
            "starts at its end"
        );
    }

    /// K2 mutation sweep: a refusal for spent steps names the phase and
    /// the ceiling.
    #[test]
    fn a_spent_steps_message_names_the_phase_and_the_ceiling() {
        assert_eq!(
            flow_steps_message("preparation"),
            format!("the preparation spent its {MAX_FLOW_STEPS} code-analysis steps")
        );
    }

    /// K2 mutation sweep: only `lea r64, [rip+head]` loads a head in x64
    /// code: `mov rax, [rip+head]` (a load from the vftable) and
    /// `lea rax, [rbx+disp32]` whose displacement would land on the head
    /// as if rip-relative are not stores.
    #[test]
    fn only_a_rip_relative_lea_of_a_head_is_a_store() {
        let head = TEXT + 0x800;
        let with = |op: [u8; 3]| {
            let mut code = op.to_vec();
            code.extend(rel32(TEXT + 7, head));
            code.extend([0x48, 0x89, 0x01, 0xc3]);
            let memory = text(&code);
            let prepared = Prepared {
                heads: vec![VftableHead::primary(head, 8)],
                spans: vec![ImageSpan::new(TEXT, TEXT + 0x1000, true, false)],
                ..Prepared::default()
            };
            let mut refusals = Vec::new();
            find_stores(
                &prepared,
                &memory,
                &SpanNames(Vec::new()),
                &Checkpoint::never(),
                &mut refusals,
            )
            .unwrap()
        };
        assert_eq!(with([0x48, 0x8d, 0x05]).0.len(), 1, "lea rax, [rip+head]");
        assert!(with([0x48, 0x8b, 0x05]).0.is_empty(), "mov rax, [rip+head]");
        assert!(
            with([0x48, 0x8d, 0x83]).0.is_empty(),
            "lea rax, [rbx+disp32]"
        );
        // A section read whole leaves nothing unread.
        assert!(with([0x48, 0x8d, 0x05]).1.is_empty());
    }

    /// K2 mutation sweep: the x86 forms of a vptr load or store the scan
    /// takes — `mov r32, head`, `mov dword [r32], head`, `mov dword
    /// [r32+disp8], head` — and the ones it leaves (through a SIB byte, an
    /// absolute address, a 32-bit displacement), each at its own address.
    #[test]
    fn the_x86_store_forms_are_found_where_they_are() {
        let head = 0x0040_1000u32;
        let imm = head.to_le_bytes();
        let mut code = Vec::new();
        let mut expect = Vec::new();
        let mut put = |bytes: &[u8], found: bool| {
            if found {
                expect.push(TEXT + code.len() as u64);
            }
            code.extend_from_slice(bytes);
        };
        put(&[0xb8, imm[0], imm[1], imm[2], imm[3]], true); // mov eax, head
        put(&[0xc7, 0x01, imm[0], imm[1], imm[2], imm[3]], true); // [ecx]
        put(&[0xc7, 0x41, 0x04, imm[0], imm[1], imm[2], imm[3]], true); // [ecx+4]
        put(&[0xc7, 0x04, 0x24, imm[0], imm[1], imm[2], imm[3]], false); // [esp]
        put(
            &[0xc7, 0x05, 0, 0x10, 0, 0, imm[0], imm[1], imm[2], imm[3]],
            false,
        ); // [abs]
        put(
            &[0xc7, 0x81, 4, 0, 0, 0, imm[0], imm[1], imm[2], imm[3]],
            false,
        ); // [ecx+disp32]
        put(&[0xc3], false);
        code.resize(0x40, 0xcc);
        let memory = text(&code);
        let prepared = Prepared {
            heads: vec![VftableHead::primary(u64::from(head), 4)],
            spans: vec![ImageSpan::new(TEXT, TEXT + 0x1000, true, false)],
            ..Prepared::default()
        };
        let mut refusals = Vec::new();
        let (stores, _) = find_stores(
            &prepared,
            &memory,
            &SpanNames(Vec::new()),
            &Checkpoint::never(),
            &mut refusals,
        )
        .unwrap();
        let at: Vec<u64> = stores.iter().map(|s| s.at).collect();
        assert_eq!(at, expect);
    }

    /// K2 mutation sweep: a read that starts past the middle of a page goes
    /// to that page's end and on: every byte, in order.
    #[test]
    fn a_read_from_inside_a_page_is_every_byte_in_order() {
        let mut memory = OwnedMemory::new();
        memory.map(TEXT, 0x2000, Permission::ALL).unwrap();
        let bytes: Vec<u8> = (0..0x2000u32).map(|i| (i % 251) as u8).collect();
        memory.write(TEXT, &bytes).unwrap();
        assert_eq!(
            read_up_to(&memory, TEXT + 0x900, 0x900),
            bytes[0x900..0x1200].to_vec()
        );
        assert_eq!(
            read_up_to(&memory, TEXT + 0x10, 0x20),
            bytes[0x10..0x30].to_vec()
        );
        assert_eq!(
            read_up_to(&memory, TEXT + 0x1ff0, 0x20),
            bytes[0x1ff0..].to_vec()
        );
    }
}
