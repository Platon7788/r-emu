//! The comparators of `cargo xtask corpus-check` (task DUMP-CORPUS). Each
//! takes facts and a truth and returns counts; none of them prints an
//! address. Every one is held, in the tests below, to report a difference
//! injected into otherwise equal inputs: a comparator that cannot fail is
//! the defect this project ranks worst.

use std::collections::{BTreeMap, BTreeSet};

use super::cdb::{CdbHeap, CdbHeapKind, CdbOrigin, CdbState};
use super::dumpfacts::{BlockFact, Facts};
use super::truth::{Truth, WalkEntry};

pub(crate) const PAGE: u64 = 0x1000;

/// rdex's heap walk of a dump against the witness's own `HeapWalk`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct TruthReport {
    pub heaps_listed: usize,
    pub heaps_missing: usize,
    pub blocks_compared: usize,
    pub blocks_matched: usize,
    pub state_differs: usize,
    pub size_differs: usize,
    pub missing_in_rdex: usize,
    pub extra_in_rdex: usize,
    /// Blocks that changed between the walk and the walk after release:
    /// left out, counted.
    pub unstable: usize,
}

impl TruthReport {
    pub(crate) fn differences(&self) -> usize {
        self.heaps_missing
            + self.state_differs
            + self.size_differs
            + self.missing_in_rdex
            + self.extra_in_rdex
    }
}

/// The width of the world a truth describes.
pub(crate) fn truth_width(truth: &Truth) -> u8 {
    if truth.pointer_bytes == 8 { 64 } else { 32 }
}

/// Every block HeapWalk listed is a block of rdex's walk with the same
/// program address, state and size; every block rdex proved a program
/// range for is one HeapWalk listed. Blocks that changed between the walk
/// and the walk after release are left out and counted. A segment heap's
/// free blocks are not compared (HeapWalk lists its busy blocks only), as
/// in `rdex/tests/heap_host_oracle.rs`.
pub(crate) fn rdex_vs_truth(facts: &Facts, truth: &Truth) -> TruthReport {
    let width = truth_width(truth);
    let mut r = TruthReport::default();
    let key = |e: &WalkEntry| (e.heap, e.data, e.size, e.flags);
    let after: BTreeSet<_> = truth.walk_after.iter().map(key).collect();
    for &handle in &truth.heaps {
        r.heaps_listed += 1;
        let Some(heap) = facts
            .heaps
            .iter()
            .find(|h| h.width == width && h.base == handle)
        else {
            r.heaps_missing += 1;
            continue;
        };
        let blocks_of = |entries: &[WalkEntry]| -> BTreeSet<u64> {
            entries
                .iter()
                .filter(|e| e.heap == handle && e.is_block())
                .map(|e| e.data)
                .collect()
        };
        let before = blocks_of(&truth.walk);
        let mut moved: BTreeSet<u64> = truth
            .walk
            .iter()
            .filter(|e| e.heap == handle && e.is_block() && !after.contains(&key(e)))
            .map(|e| e.data)
            .collect();
        moved.extend(
            blocks_of(&truth.walk_after)
                .into_iter()
                .filter(|d| !before.contains(d)),
        );
        r.unstable += moved.len();
        let theirs: BTreeMap<u64, &WalkEntry> = truth
            .walk
            .iter()
            .filter(|e| e.heap == handle && e.is_block() && !moved.contains(&e.data))
            .map(|e| (e.data, e))
            .collect();
        let segment = heap.kind == "Segment";
        let mine: BTreeMap<u64, &BlockFact> = facts
            .blocks
            .iter()
            .filter(|b| b.width == width && b.heap == handle)
            .filter(|b| b.state == "busy" || (!segment && b.state == "free"))
            .filter_map(|b| b.user.map(|u| (u, b)))
            .collect();
        for (data, entry) in &theirs {
            match mine.get(data) {
                None => r.missing_in_rdex += 1,
                Some(b) => {
                    r.blocks_compared += 1;
                    if (b.state == "busy") != entry.is_busy() {
                        r.state_differs += 1;
                    } else if b.user_size != Some(entry.size) {
                        r.size_differs += 1;
                    } else {
                        r.blocks_matched += 1;
                    }
                }
            }
        }
        r.extra_in_rdex += mine
            .keys()
            .filter(|u| !theirs.contains_key(u) && !moved.contains(u))
            .count();
    }
    r
}

/// rdex's heap walk against cdb's `!heap -hl` of the same dump.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct CdbReport {
    pub heaps_compared: usize,
    /// Heaps cdb listed that rdex did not walk.
    pub heaps_only_cdb: usize,
    /// Heaps rdex found on the heap list that cdb did not list.
    pub heaps_only_rdex: usize,
    /// Heaps rdex found by a weaker tier (by discovery) that cdb did not
    /// list: reported, not a difference.
    pub heaps_only_rdex_unlisted: BTreeMap<String, usize>,
    /// Named skips: `(reason, heaps)`.
    pub skipped: BTreeMap<String, usize>,
    pub blocks_matched: usize,
    pub state_differs: usize,
    pub size_differs: usize,
    pub only_rdex: usize,
    pub only_cdb: usize,
    /// cdb's own "unable to read" lines and unknown lines.
    pub cdb_read_errors: usize,
    pub cdb_unparsed: usize,
    /// `(rdex state, cdb state) -> count` for every state difference.
    pub state_pairs: BTreeMap<(String, String), usize>,
    /// `(rdex origin, side) -> count` for blocks only one side has.
    pub one_sided: BTreeMap<(String, &'static str), usize>,
    /// cdb's busy block at a segment's base: the segment's own header,
    /// which rdex reports as a gap ([`EXPLAINED`]); not a difference.
    pub headers_only_cdb: usize,
    /// State pairs [`EXPLAINED`] names, with their counts; not differences.
    pub explained_states: BTreeMap<(String, String), usize>,
}

/// The differences between rdex and cdb that are a difference of
/// vocabulary, each with the evidence that says so. Everything else is
/// counted as a difference.
///
/// - **A segment's header.** cdb lists `[segment base, first block)` (the
///   `_HEAP` or `_HEAP_SEGMENT` structure) as a busy back-end block; rdex
///   reports it as the segment's header gap. HeapWalk lists it as the
///   region entry, not a block (the witness's rdex-against-HeapWalk leg has
///   no extra or missing block for it).
/// - **`(internal:Marker, Busy)`.** The busy block before an uncommitted
///   range or a segment's end, with an unused-byte count below any
///   allocation's: rdex calls it the heap's own marker, cdb busy. HeapWalk
///   does not list it as a block (same leg, same evidence).
pub(crate) const EXPLAINED: &[(&str, &str)] = &[("internal:Marker", "Busy")];

impl CdbReport {
    pub(crate) fn differences(&self) -> usize {
        self.heaps_only_cdb
            + self.heaps_only_rdex
            + self.state_differs
            + self.size_differs
            + self.only_rdex
            + self.only_cdb
    }
}

/// cdb's name for a block's state, from rdex's.
fn as_cdb_state(state: &str) -> CdbState {
    match state {
        "busy" => CdbState::Busy,
        "free" => CdbState::Free,
        _ => CdbState::Internal,
    }
}

/// Every heap cdb listed and walked is compared block by block, keyed by
/// the block's first byte (both print the header's address): the state
/// (rdex's internal kinds are cdb's `Internal`) and the allocator's size.
/// A heap cdb listed as a segment heap, or whose walk is a named skip, is
/// counted under its reason and compared not at all.
pub(crate) fn rdex_vs_cdb(
    facts: &Facts,
    listed: &[(u64, CdbHeapKind)],
    walk: &BTreeMap<u64, CdbHeap>,
) -> CdbReport {
    let mut r = CdbReport::default();
    let mut worlds = BTreeSet::new();
    for &(base, kind) in listed {
        let rdex_heap = facts.heaps.iter().find(|h| h.base == base);
        if let Some(h) = rdex_heap {
            worlds.insert(h.width);
        }
        if kind == CdbHeapKind::Segment {
            *r.skipped
                .entry("a segment heap: `!heap -hl` lists the NT heap only".into())
                .or_default() += 1;
            continue;
        }
        let Some(theirs) = walk.get(&base) else {
            *r.skipped
                .entry("listed by `!heap`, not walked".into())
                .or_default() += 1;
            continue;
        };
        if let Some(reason) = &theirs.skip {
            *r.skipped.entry(reason.clone()).or_default() += 1;
            continue;
        }
        let Some(heap) = rdex_heap else {
            r.heaps_only_cdb += 1;
            continue;
        };
        r.heaps_compared += 1;
        r.cdb_read_errors += theirs.read_errors;
        r.cdb_unparsed += theirs.unparsed;
        let mine: BTreeMap<u64, &BlockFact> = facts
            .blocks
            .iter()
            .filter(|b| b.width == heap.width && b.heap == base)
            .map(|b| (b.address, b))
            .collect();
        let cdb_blocks: BTreeMap<u64, _> = theirs.blocks.iter().map(|b| (b.address, b)).collect();
        for (address, b) in &mine {
            match cdb_blocks.get(address) {
                None => {
                    r.only_rdex += 1;
                    *r.one_sided.entry((b.origin.clone(), "rdex")).or_default() += 1;
                }
                Some(c) => {
                    if as_cdb_state(&b.state) != c.state {
                        let pair = (b.state.clone(), format!("{:?}", c.state));
                        if EXPLAINED.contains(&(pair.0.as_str(), pair.1.as_str())) {
                            *r.explained_states.entry(pair).or_default() += 1;
                        } else {
                            r.state_differs += 1;
                            *r.state_pairs.entry(pair).or_default() += 1;
                        }
                    } else if b.size != c.size {
                        r.size_differs += 1;
                    } else {
                        r.blocks_matched += 1;
                    }
                }
            }
        }
        let segment_bases: BTreeSet<u64> = facts
            .segments
            .iter()
            .filter(|s| s.width == heap.width && s.heap == base)
            .map(|s| s.base)
            .collect();
        for (address, c) in &cdb_blocks {
            if !mine.contains_key(address) {
                if c.state == CdbState::Busy
                    && c.origin == CdbOrigin::Backend
                    && segment_bases.contains(address)
                {
                    r.headers_only_cdb += 1;
                    continue;
                }
                r.only_cdb += 1;
                *r.one_sided
                    .entry((format!("{:?}", c.origin).to_ascii_lowercase(), "cdb"))
                    .or_default() += 1;
            }
        }
    }
    // rdex's heaps of the world cdb walked that cdb did not list.
    let bases: BTreeSet<u64> = listed.iter().map(|&(b, _)| b).collect();
    for h in facts
        .heaps
        .iter()
        .filter(|h| worlds.contains(&h.width) && !bases.contains(&h.base))
    {
        // A heap rdex found on the heap manager's own list is a
        // difference; one found by its weaker tiers (a signature scan, a
        // PEB field) is what rdex itself calls "found, not listed".
        if h.discovery == "HeapList" {
            r.heaps_only_rdex += 1;
        } else {
            *r.heaps_only_rdex_unlisted
                .entry(h.discovery.clone())
                .or_default() += 1;
        }
    }
    r
}

/// Who HeapWalk sides with, for each block rdex and cdb disagree on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Arbitration {
    /// HeapWalk lists the block as rdex has it (and cdb does not).
    pub rdex_right: usize,
    /// HeapWalk lists the block as cdb has it (and rdex does not).
    pub cdb_right: usize,
    /// HeapWalk lists it as neither has it.
    pub neither: usize,
    /// Blocks HeapWalk cannot judge: allocator-internal on the side that
    /// has them, or a virtual block (no header size to step over).
    pub unjudged: usize,
}

/// For every block only one of rdex and cdb has, and every block whose
/// state they disagree on, ask the witness's `HeapWalk`. A block's program
/// address is cdb's header address plus the header (16 bytes on x64, 8 on
/// x86) for back-end and LFH blocks: HeapWalk's `lpData`.
pub(crate) fn arbitrate(
    facts: &Facts,
    walk: &BTreeMap<u64, CdbHeap>,
    truth: &Truth,
) -> Arbitration {
    let width = truth_width(truth);
    let header = u64::from(width / 4);
    let listed: BTreeMap<u64, bool> = truth
        .walk
        .iter()
        .filter(|e| e.is_block())
        .map(|e| (e.data, e.is_busy()))
        .collect();
    let mut a = Arbitration::default();
    for (&base, theirs) in walk {
        if theirs.skip.is_some() {
            continue;
        }
        let mine: BTreeMap<u64, &BlockFact> = facts
            .blocks
            .iter()
            .filter(|b| b.width == width && b.heap == base)
            .map(|b| (b.address, b))
            .collect();
        if mine.is_empty() {
            continue;
        }
        let cdb_blocks: BTreeMap<u64, _> = theirs.blocks.iter().map(|b| (b.address, b)).collect();
        for (address, b) in &mine {
            let c = cdb_blocks.get(address);
            let disagree = match c {
                None => true,
                Some(c) => as_cdb_state(&b.state) != c.state,
            };
            if !disagree {
                continue;
            }
            let Some(user) = b.user.filter(|_| b.state == "busy" || b.state == "free") else {
                a.unjudged += 1;
                continue;
            };
            match (listed.get(&user), c) {
                (Some(&busy), None) if busy == (b.state == "busy") => a.rdex_right += 1,
                (Some(&busy), Some(c)) if busy == (c.state == CdbState::Busy) => a.cdb_right += 1,
                (Some(&busy), Some(_)) if busy == (b.state == "busy") => a.rdex_right += 1,
                _ => a.neither += 1,
            }
        }
        let segment_bases: BTreeSet<u64> = facts
            .segments
            .iter()
            .filter(|s| s.width == width && s.heap == base)
            .map(|s| s.base)
            .collect();
        for (address, c) in &cdb_blocks {
            if mine.contains_key(address) || segment_bases.contains(address) {
                continue;
            }
            if c.origin == CdbOrigin::Virtual || c.state == CdbState::Internal {
                a.unjudged += 1;
                continue;
            }
            match listed.get(&(address + header)) {
                Some(&busy) if busy == (c.state == CdbState::Busy) => a.cdb_right += 1,
                _ => a.neither += 1,
            }
        }
    }
    a
}

/// One writer against the others of the same park.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct WriterReport {
    pub label: String,
    pub pages: usize,
    /// Pages this writer has that no other writer of the park has.
    pub pages_only_here: usize,
    /// Pages of the union of all writers this one lacks.
    pub pages_lacking: usize,
    /// Streams (by type) other writers have and this one lacks.
    pub streams_lacking: BTreeSet<u32>,
    /// Streams this one has and no other has.
    pub streams_only_here: BTreeSet<u32>,
    /// Whole pages this writer wrote as zero that both brackets captured
    /// whole, equal and non-zero.
    pub suspected_fabricated_zero: usize,
    /// Zero pages here whose brackets differ: left out, counted.
    pub zero_unstable: usize,
    /// Module identity fields that differ from the reference writer:
    /// `field -> modules`.
    pub module_fields_differ: BTreeMap<&'static str, usize>,
    /// Modules the reference lists and this writer does not.
    pub modules_lacking: usize,
    /// Zero pages this writer holds, whole or partial.
    pub zero_pages: usize,
    /// Zero pages judged against every other full-memory writer.
    pub zero_judged: usize,
    /// Zero pages not judged, by reason.
    pub zero_not_judged: BTreeMap<&'static str, usize>,
    /// Stack words (32-bit) compared with every other full-memory writer.
    pub stack_words: usize,
    /// Stack words this writer holds as zero where every full-memory
    /// writer that holds them agrees on one non-zero value: scrubbed.
    pub stack_scrubbed: usize,
    /// Stack words that differ, non-zero, from what the full-memory
    /// writers agree on.
    pub stack_changed: usize,
    /// Stack words the full-memory writers disagree on: left out, counted.
    pub stack_unstable: usize,
    /// Stack words no other full-memory writer holds.
    pub stack_not_judged: usize,
}

impl WriterReport {
    /// Suspected fabrications and identity differences: what injecting a
    /// zero, a scrub or a changed CV record must move.
    #[cfg(test)]
    pub(crate) fn differences(&self) -> usize {
        self.suspected_fabricated_zero
            + self.stack_scrubbed
            + self.module_fields_differ.values().sum::<usize>()
            + self.modules_lacking
    }
}

/// One writer of a park, as the writer comparison sees it.
pub(crate) struct WriterInput<'a> {
    pub label: String,
    pub facts: &'a Facts,
    /// It captured all the process's memory (MiniDumpWithFullMemory, cdb
    /// `/ma` or `/mf`): a judge of the others' pages and stack words.
    pub full: bool,
}

/// What every full-memory writer other than the one judged says of one
/// unit (a page's hash, a stack word).
enum Judges<T> {
    /// No other full-memory writer holds it (whole).
    None,
    /// They all hold the same value.
    Agree(T),
    /// They hold different values.
    Disagree,
}

fn judge<T: PartialEq + Copy>(values: impl Iterator<Item = T>) -> Judges<T> {
    let mut seen: Option<T> = None;
    for v in values {
        match seen {
            None => seen = Some(v),
            Some(s) if s != v => return Judges::Disagree,
            Some(_) => {}
        }
    }
    seen.map_or(Judges::None, Judges::Agree)
}

/// Each writer of one park against the others:
/// - the pages and streams it alone has and the ones it lacks;
/// - each zero page it holds, judged by **every other full-memory writer**
///   that holds the page whole: all of them non-zero and equal is a
///   suspected fabricated zero, all zero is agreement, any disagreement is
///   unstable (the page moved: counted, never as fabricated); a page held
///   here in part, or by no full writer whole, is not judged, by reason;
/// - each 32-bit stack word it holds, judged the same way: zero where the
///   full writers agree on a non-zero value is scrubbed, another non-zero
///   value is changed;
/// - its module identities against `reference`'s.
pub(crate) fn writers(all: &[WriterInput<'_>], reference: &Facts) -> Vec<WriterReport> {
    let mut page_holders: BTreeMap<u64, usize> = BTreeMap::new();
    let mut stream_holders: BTreeMap<u32, usize> = BTreeMap::new();
    for w in all {
        for (&page, p) in &w.facts.pages {
            if p.captured > 0 {
                *page_holders.entry(page).or_default() += 1;
            }
        }
        for &t in w.facts.streams.keys() {
            *stream_holders.entry(t).or_default() += 1;
        }
    }
    all.iter()
        .enumerate()
        .map(|(me, w)| {
            let f = w.facts;
            let judges: Vec<&Facts> = all
                .iter()
                .enumerate()
                .filter(|&(i, x)| i != me && x.full)
                .map(|(_, x)| x.facts)
                .collect();
            let mut r = WriterReport {
                label: w.label.clone(),
                pages: f.pages.values().filter(|p| p.captured > 0).count(),
                ..WriterReport::default()
            };
            r.pages_only_here = f
                .pages
                .iter()
                .filter(|(page, p)| p.captured > 0 && page_holders.get(page) == Some(&1))
                .count();
            r.pages_lacking = page_holders.len() - r.pages;
            for (&t, &holders) in &stream_holders {
                let here = f.streams.contains_key(&t);
                if !here {
                    r.streams_lacking.insert(t);
                } else if holders == 1 && all.len() > 1 {
                    r.streams_only_here.insert(t);
                }
            }
            for (page, p) in &f.pages {
                if !p.zero || p.captured == 0 {
                    continue;
                }
                r.zero_pages += 1;
                if p.captured != PAGE {
                    *r.zero_not_judged.entry("partial page").or_default() += 1;
                    continue;
                }
                let held = judges
                    .iter()
                    .filter_map(|j| j.pages.get(page))
                    .filter(|q| q.captured == PAGE)
                    .map(|q| (q.hash, q.zero));
                match judge(held) {
                    Judges::None => {
                        *r.zero_not_judged
                            .entry("no full-memory writer has it whole")
                            .or_default() += 1;
                    }
                    Judges::Disagree => {
                        r.zero_judged += 1;
                        r.zero_unstable += 1;
                    }
                    Judges::Agree((_, zero)) => {
                        r.zero_judged += 1;
                        if !zero {
                            r.suspected_fabricated_zero += 1;
                        }
                    }
                }
            }
            for (address, &v) in &f.swords {
                match judge(judges.iter().filter_map(|j| j.swords.get(address).copied())) {
                    Judges::None => r.stack_not_judged += 1,
                    Judges::Disagree => {
                        r.stack_words += 1;
                        r.stack_unstable += 1;
                    }
                    Judges::Agree(agreed) => {
                        r.stack_words += 1;
                        if v != agreed && v == 0 {
                            r.stack_scrubbed += 1;
                        } else if v != agreed {
                            r.stack_changed += 1;
                        }
                    }
                }
            }
            for m in &reference.modules {
                let Some(here) = f.modules.iter().find(|x| x.base == m.base) else {
                    r.modules_lacking += 1;
                    continue;
                };
                let fields: [(&'static str, bool); 5] = [
                    ("size", here.size != m.size),
                    ("timestamp", here.timestamp != m.timestamp),
                    ("checksum", here.checksum != m.checksum),
                    ("debug_id", here.debug_id != m.debug_id),
                    ("debug_file", here.debug_file != m.debug_file),
                ];
                for (name, differs) in fields {
                    if differs {
                        *r.module_fields_differ.entry(name).or_default() += 1;
                    }
                }
            }
            r
        })
        .collect()
}

/// The stability pair: two dumps a second apart by one writer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct StabilityReport {
    pub heaps_differ: usize,
    pub blocks_compared: usize,
    pub blocks_differ: usize,
    /// Whole pages captured by both whose bytes differ (information: the
    /// clock page and the writer's own effects move).
    pub pages_differ: usize,
}

pub(crate) fn stability(a: &Facts, b: &Facts) -> StabilityReport {
    let heaps = |f: &Facts| -> BTreeSet<(u8, u64, String)> {
        f.heaps
            .iter()
            .map(|h| (h.width, h.base, h.kind.clone()))
            .collect()
    };
    type BlockValue = (u64, String, Option<u64>, Option<u64>);
    let blocks = |f: &Facts| -> BTreeMap<(u8, u64, u64), BlockValue> {
        f.blocks
            .iter()
            .map(|x| {
                (
                    (x.width, x.heap, x.address),
                    (x.size, x.state.clone(), x.user, x.user_size),
                )
            })
            .collect()
    };
    let (ha, hb) = (heaps(a), heaps(b));
    let (ba, bb) = (blocks(a), blocks(b));
    let mut r = StabilityReport {
        heaps_differ: ha.symmetric_difference(&hb).count(),
        ..StabilityReport::default()
    };
    for (k, v) in &ba {
        match bb.get(k) {
            Some(w) => {
                r.blocks_compared += 1;
                if v != w {
                    r.blocks_differ += 1;
                }
            }
            None => r.blocks_differ += 1,
        }
    }
    r.blocks_differ += bb.keys().filter(|k| !ba.contains_key(k)).count();
    r.pages_differ = a
        .pages
        .iter()
        .filter(|(page, p)| {
            b.pages.get(page).is_some_and(|q| {
                p.captured == PAGE && q.captured == PAGE && (p.hash != q.hash || p.zero != q.zero)
            })
        })
        .count();
    r
}

/// FNV-1a 64 of a page of zeros: what `corpus_facts` writes for one.
pub(crate) fn zero_page_hash() -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for _ in 0..PAGE {
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// The witness's object set against one dump: counts only, what K2 will
/// start from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ObjectsReport {
    pub live: usize,
    /// Every vptr word the dump holds equals the one the witness recorded.
    pub intact: usize,
    /// Some vptr word the dump holds differs from the recorded one.
    pub changed: usize,
    /// Some vptr word is not in the dump.
    pub absent: usize,
    pub heap_objects: usize,
    /// Heap objects inside a busy rdex block.
    pub in_busy: usize,
    pub freed: usize,
    /// Freed objects with a stale vptr surviving (see [`objects`]).
    pub stale: usize,
    /// Of those, the class's own vftable.
    pub stale_own: usize,
    /// Of those, the root's vftable (the last destructor's).
    pub stale_root: usize,
    /// A vftable word at a freed object's vfptr offset that is on no class
    /// of its destructor chain: not a stale vptr of this object.
    pub foreign_vftable: usize,
    /// Per freed object, `class@storage: offset=what` for each vfptr
    /// offset: `own`, `base:<class>`, `root:<class>`, `foreign`, `data`, or
    /// `absent` (the witness's own classes and storage only: no address).
    pub freed_words: Vec<String>,
    pub freed_absent: usize,
    pub in_free: usize,
    pub reused: usize,
    pub decoys: usize,
    pub decoys_captured: usize,
}

impl ObjectsReport {
    /// The objects whose words the dump held: what was compared.
    pub(crate) fn units(&self) -> usize {
        self.intact + self.changed + (self.freed - self.freed_absent)
    }
}

/// The object set of `t` against the words and blocks of `f`.
pub(crate) fn objects(f: &Facts, t: &Truth) -> ObjectsReport {
    let width = truth_width(t);
    let block_with = |address: u64, state: &str| {
        f.blocks.iter().any(|b| {
            b.width == width
                && b.state == state
                && b.user
                    .zip(b.user_size)
                    .is_some_and(|(u, s)| u <= address && address < u + s.max(1))
        })
    };
    let mut r = ObjectsReport {
        live: t.objects.len(),
        freed: t.freed.len(),
        decoys: t.decoys.len(),
        ..ObjectsReport::default()
    };
    let mut vf_of: BTreeMap<&str, Vec<(u64, u64)>> = BTreeMap::new();
    for o in &t.objects {
        let words: Vec<Option<Option<u64>>> = o
            .vfptrs
            .iter()
            .map(|v| f.words.get(&(o.address + v.offset)).copied())
            .collect();
        if words.iter().any(|w| matches!(w, None | Some(None))) {
            r.absent += 1;
        } else if o
            .vfptrs
            .iter()
            .zip(&words)
            .all(|(v, w)| *w == Some(Some(v.value)))
        {
            r.intact += 1;
        } else {
            r.changed += 1;
        }
        if o.storage == "heap" || o.storage == "private_heap" {
            r.heap_objects += 1;
            if block_with(o.address, "busy") {
                r.in_busy += 1;
            }
        }
        vf_of
            .entry(o.class.as_str())
            .or_insert_with(|| o.vfptrs.iter().map(|v| (v.offset, v.value)).collect());
    }
    // A stale vptr is a vftable of the freed class's destructor chain: its
    // own, a base's, or the root's (each destructor leaves its own class's
    // vftable before the next runs). Another class's vftable at that offset
    // is foreign: not this object's.
    let mut class_of: BTreeMap<u64, &str> = BTreeMap::new();
    for v in &t.vftables {
        class_of.entry(v.value).or_insert(v.class.as_str());
    }
    for o in &t.objects {
        for v in &o.vfptrs {
            class_of.entry(v.value).or_insert(o.class.as_str());
        }
    }
    let offsets = super::run::class_offsets(t);
    for fr in &t.freed {
        let own_chain = vec![fr.class.clone()];
        let offs = offsets
            .get(fr.class.as_str())
            .cloned()
            .unwrap_or_else(|| vec![0]);
        let (mut any, mut own, mut at_root, mut foreign, mut absent) =
            (false, false, false, false, 0);
        let mut words = Vec::new();
        for off in &offs {
            let chain = t
                .chains
                .get(&(fr.class.clone(), *off))
                .unwrap_or(&own_chain);
            let root = chain.last().map(String::as_str);
            let what = match f.words.get(&(fr.address + off)).copied().flatten() {
                None => {
                    absent += 1;
                    "absent".to_string()
                }
                Some(w) => match class_of.get(&w) {
                    Some(c) if *c == fr.class => {
                        any = true;
                        own = true;
                        "own".to_string()
                    }
                    Some(c) if chain.iter().any(|x| x == c) => {
                        any = true;
                        if Some(*c) == root {
                            at_root = true;
                            format!("root:{c}")
                        } else {
                            format!("base:{c}")
                        }
                    }
                    Some(_) => {
                        foreign = true;
                        "foreign".to_string()
                    }
                    None => "data".to_string(),
                },
            };
            words.push(format!("{off:x}={what}"));
        }
        r.freed_words
            .push(format!("{}@{}: {}", fr.class, fr.storage, words.join(", ")));
        if absent == offs.len() {
            r.freed_absent += 1;
        }
        r.stale += usize::from(any);
        r.stale_own += usize::from(own);
        r.stale_root += usize::from(at_root);
        r.foreign_vftable += usize::from(foreign);
        if block_with(fr.address, "free") {
            r.in_free += 1;
        } else if block_with(fr.address, "busy") {
            r.reused += 1;
        }
    }
    r.decoys_captured = t
        .decoys
        .iter()
        .filter(|d| f.words.get(&d.address) == Some(&Some(d.value)))
        .count();
    r
}

/// The truth's modules (by base and size) and threads against one dump's,
/// and the heaps rdex found beyond `GetProcessHeaps`'s list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ProcessReport {
    pub modules: usize,
    pub modules_found: usize,
    pub extra_modules: usize,
    pub threads: usize,
    pub threads_found: usize,
    pub extra_threads: usize,
    /// rdex's heaps of the truth's world beyond its list, by discovery.
    pub beyond: BTreeMap<String, usize>,
    pub other_world: usize,
}

impl ProcessReport {
    pub(crate) fn units(&self) -> usize {
        self.modules + self.threads
    }

    /// The truth's modules and threads the dump does not list.
    pub(crate) fn missing(&self) -> usize {
        (self.modules - self.modules_found) + (self.threads - self.threads_found)
    }
}

pub(crate) fn process(f: &Facts, t: &Truth) -> ProcessReport {
    let width = truth_width(t);
    let mut r = ProcessReport {
        modules: t.modules.len(),
        threads: t.threads.len(),
        ..ProcessReport::default()
    };
    r.modules_found = t
        .modules
        .iter()
        .filter(|m| {
            f.modules
                .iter()
                .any(|x| x.base == m.base && x.size == m.size)
        })
        .count();
    r.extra_modules = f
        .modules
        .iter()
        .filter(|x| !t.modules.iter().any(|m| m.base == x.base))
        .count();
    r.threads_found = t.threads.iter().filter(|id| f.threads.contains(id)).count();
    r.extra_threads = f
        .threads
        .iter()
        .filter(|id| !t.threads.contains(id))
        .count();
    for h in &f.heaps {
        if h.width == width && !t.heaps.contains(&h.base) {
            *r.beyond.entry(h.discovery.clone()).or_default() += 1;
        }
    }
    r.other_world = f.heaps.iter().filter(|h| h.width != width).count();
    r
}

/// The injections that need the truth to choose their fact: a live
/// object's vptr word (`ChangeWord`), one of the truth's modules
/// (`DropModule`) or threads (`DropThread`). `None` when nothing was
/// eligible, or for another injection.
pub(crate) fn inject_truth(what: Injection, facts: &mut Facts, truth: &Truth) -> Option<String> {
    match what {
        Injection::ChangeWord => {
            let address = truth.objects.iter().find_map(|o| {
                o.vfptrs
                    .iter()
                    .map(|v| o.address + v.offset)
                    .find(|a| matches!(facts.words.get(a), Some(Some(_))))
            })?;
            if let Some(Some(word)) = facts.words.get_mut(&address) {
                *word ^= 0x8;
            }
            Some("changed one live object's vptr word".to_string())
        }
        Injection::DropModule => {
            let base = truth
                .modules
                .iter()
                .map(|m| m.base)
                .find(|b| facts.modules.iter().any(|x| x.base == *b))?;
            facts.modules.retain(|m| m.base != base);
            Some("dropped one of the truth's modules".to_string())
        }
        Injection::DropThread => {
            let id = *truth.threads.iter().find(|t| facts.threads.contains(t))?;
            facts.threads.remove(&id);
            Some("dropped one of the truth's threads".to_string())
        }
        Injection::DropCensusObject => super::census::drop_matched_object(facts, truth),
        Injection::FlipCensusState => super::census::flip_matched_state(facts, truth),
        Injection::FlipCensusClass => super::census::flip_matched_class(facts, truth),
        Injection::DropCensusRecall => super::census::drop_matched_object(facts, truth),
        Injection::TypeInfoDecoy => super::census::plant_type_info_decoy(facts, truth),
        _ => None,
    }
}

/// A known difference to inject into live facts, to show each comparator
/// reports it (`corpus-check --inject <kind>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Injection {
    DropBlock,
    FlipState,
    ZeroPage,
    DropStream,
    ChangeCv,
    /// One captured range's pages dropped from a writer.
    DropRange,
    /// A live object's probed vptr word changed.
    ChangeWord,
    /// One of the truth's modules dropped from a dump's module list.
    DropModule,
    /// One of the truth's threads dropped from a dump's thread list.
    DropThread,
    /// One heap rdex walked dropped from its facts, with its blocks.
    DropHeap,
    /// One stack word the full-memory writers agree on zeroed in another.
    ZeroStackWord,
    /// Task K2: one census object that matched a truth object dropped.
    DropCensusObject,
    /// Task K2, stage RED: one census object judged right given a state
    /// the truth does not give it.
    FlipCensusState,
    /// Task K2, stage RED: one census object judged right given another
    /// class of the witness's, named exact.
    FlipCensusClass,
    /// Task K2 fix round G3: one census object that matched a truth object
    /// dropped from a full-memory dump, which must **fail the run** (the
    /// per-location recall floor), not only move a count.
    DropCensusRecall,
    /// Task K2 fix round G4 (I-4): a `type_info` report planted on the heap,
    /// which the narrowed rule must judge (and find wrong).
    TypeInfoDecoy,
    /// Task K2 fix round G5: the `t0` dump with its thread list's directory
    /// entry made unused, re-read by rdex. No object may then be `live` on
    /// a complete basis: the lifecycle floor must fail.
    StripThreadList,
    /// Fix round G5: the `t0` dump with its first thread's context zeroed,
    /// re-read by rdex. That thread's world is incomplete, and the floor
    /// must fail.
    ZeroThreadContext,
    /// Fix round G5b: the `t0` dump with the TEB `StackBase` of a thread
    /// the truth parks in a constructor lowered to just above its stack
    /// pointer, hiding the constructor's frame. rdex must not be fooled: no
    /// `live` on a complete basis the truth refutes, and the disagreement
    /// named.
    LowerStackBase,
}

impl Injection {
    pub(crate) const ALL: [Injection; 19] = [
        Injection::DropBlock,
        Injection::FlipState,
        Injection::ZeroPage,
        Injection::DropStream,
        Injection::ChangeCv,
        Injection::DropRange,
        Injection::ChangeWord,
        Injection::DropModule,
        Injection::DropThread,
        Injection::DropHeap,
        Injection::ZeroStackWord,
        Injection::DropCensusObject,
        Injection::FlipCensusState,
        Injection::FlipCensusClass,
        Injection::DropCensusRecall,
        Injection::TypeInfoDecoy,
        Injection::StripThreadList,
        Injection::ZeroThreadContext,
        Injection::LowerStackBase,
    ];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Injection::DropBlock => "drop-block",
            Injection::FlipState => "flip-state",
            Injection::ZeroPage => "zero-page",
            Injection::DropStream => "drop-stream",
            Injection::ChangeCv => "change-cv",
            Injection::DropRange => "drop-range",
            Injection::ChangeWord => "change-word",
            Injection::DropModule => "drop-module",
            Injection::DropThread => "drop-thread",
            Injection::DropHeap => "drop-heap",
            Injection::ZeroStackWord => "zero-stack-word",
            Injection::DropCensusObject => "drop-census-object",
            Injection::FlipCensusState => "flip-census-state",
            Injection::FlipCensusClass => "flip-census-class",
            Injection::DropCensusRecall => "drop-census-recall",
            Injection::TypeInfoDecoy => "type-info-decoy",
            Injection::StripThreadList => "strip-thread-list",
            Injection::ZeroThreadContext => "zero-thread-context",
            Injection::LowerStackBase => "lower-stack-base",
        }
    }

    pub(crate) fn parse(s: &str) -> Option<Injection> {
        Injection::ALL.into_iter().find(|i| i.name() == s)
    }
}

/// Apply `what` to `facts`, choosing the first eligible fact; `bracket` is
/// the reference a zeroed page must be non-zero in. Returns what was
/// changed, or `None` when nothing was eligible (a named outcome, not a
/// silent pass).
pub(crate) fn inject(
    what: Injection,
    facts: &mut Facts,
    bracket: Option<&Facts>,
) -> Option<String> {
    inject_where(what, facts, bracket, &|_| true)
}

/// [`inject`], choosing only among the blocks `eligible` accepts (a
/// comparator that sees only some heaps is shown a block it can see).
pub(crate) fn inject_where(
    what: Injection,
    facts: &mut Facts,
    bracket: Option<&Facts>,
    eligible: &dyn Fn(&BlockFact) -> bool,
) -> Option<String> {
    match what {
        Injection::DropBlock => {
            let i = facts
                .blocks
                .iter()
                .position(|b| b.state == "busy" && b.user.is_some() && eligible(b))?;
            let b = facts.blocks.remove(i);
            Some(format!("dropped a busy {} block", b.origin))
        }
        Injection::FlipState => {
            let b = facts.blocks.iter_mut().find(|b| {
                (b.state == "busy" || b.state == "free") && b.user.is_some() && eligible(b)
            })?;
            b.state = if b.state == "busy" { "free" } else { "busy" }.into();
            Some(format!("flipped a {} block to {}", b.origin, b.state))
        }
        Injection::ZeroPage => {
            let page = facts
                .pages
                .iter()
                .find(|(addr, p)| {
                    p.captured == PAGE
                        && !p.zero
                        && bracket.is_none_or(|br| {
                            br.pages
                                .get(addr)
                                .is_some_and(|q| q.captured == PAGE && !q.zero && q.hash == p.hash)
                        })
                })
                .map(|(&addr, _)| addr)?;
            let p = facts.pages.get_mut(&page)?;
            p.zero = true;
            p.hash = zero_page_hash();
            Some("zeroed a whole non-zero page".to_string())
        }
        Injection::DropStream => {
            // A real stream, not a directory slot left unused (type 0).
            let t = facts
                .streams
                .keys()
                .copied()
                .find(|&t| t != 0)
                .or_else(|| facts.streams.keys().next().copied())?;
            facts.streams.remove(&t);
            Some(format!("dropped stream type {t}"))
        }
        Injection::ChangeCv => {
            let m = facts.modules.iter_mut().find(|m| m.debug_id != "-")?;
            m.debug_id.push('X');
            Some("changed one module's CodeView identity".to_string())
        }
        Injection::DropRange => {
            // The first range whose pages the facts hold: the range and
            // every page that starts inside it go.
            let (start, end) = facts
                .ranges
                .iter()
                .copied()
                .find(|&(s, e)| facts.pages.range(s & !(PAGE - 1)..e).next().is_some())?;
            facts.ranges.retain(|&r| r != (start, end));
            let before = facts.pages.len();
            facts
                .pages
                .retain(|&p, _| !(p >= start & !(PAGE - 1) && p < end));
            Some(format!(
                "dropped one range ({} pages)",
                before - facts.pages.len()
            ))
        }
        Injection::DropHeap => {
            let heap = facts.blocks.iter().find(|b| eligible(b))?.heap;
            facts.heaps.retain(|h| h.base != heap);
            facts.blocks.retain(|b| b.heap != heap);
            facts.segments.retain(|s| s.heap != heap);
            Some("dropped one heap rdex walked, with its blocks".to_string())
        }
        Injection::ZeroStackWord => {
            let address = facts
                .swords
                .iter()
                .find(|&(a, &v)| v != 0 && bracket.is_none_or(|b| b.swords.get(a) == Some(&v)))
                .map(|(&a, _)| a)?;
            facts.swords.insert(address, 0);
            Some("zeroed one stack word".to_string())
        }
        Injection::ChangeWord
        | Injection::DropModule
        | Injection::DropThread
        | Injection::DropCensusObject
        | Injection::FlipCensusState
        | Injection::FlipCensusClass
        | Injection::DropCensusRecall
        | Injection::TypeInfoDecoy
        | Injection::StripThreadList
        | Injection::ZeroThreadContext
        | Injection::LowerStackBase => None,
    }
}

/// The minidump stream type of the thread list.
const THREAD_LIST_STREAM: u32 = 3;
/// `ExceptionStream`.
const EXCEPTION_STREAM: u32 = 6;

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

/// The directory entries `(index, type, size, rva)` of a minidump's bytes.
fn stream_directory(dump: &[u8]) -> Option<Vec<(usize, u32, u32, u32)>> {
    if dump.get(..4)? != b"MDMP" {
        return None;
    }
    let count = usize::try_from(u32_at(dump, 8)?).ok()?;
    let rva = usize::try_from(u32_at(dump, 12)?).ok()?;
    (0..count.min(1024))
        .map(|k| {
            let at = rva.checked_add(k.checked_mul(12)?)?;
            Some((
                k,
                u32_at(dump, at)?,
                u32_at(dump, at + 4)?,
                u32_at(dump, at + 8)?,
            ))
        })
        .collect()
}

/// Task K2 fix round G5, the `strip-thread-list` injection: the thread
/// list's directory entry made unused (type 0), so a reader finds no
/// thread list. `None` when the bytes are no minidump or hold none.
pub(crate) fn strip_thread_list(dump: &mut [u8]) -> Option<String> {
    let rva = usize::try_from(u32_at(dump, 12)?).ok()?;
    let (k, ..) = stream_directory(dump)?
        .into_iter()
        .find(|&(_, t, _, _)| t == THREAD_LIST_STREAM)?;
    let at = rva + k * 12;
    dump.get_mut(at..at + 4)?
        .copy_from_slice(&0u32.to_le_bytes());
    Some(format!("made directory entry {k} (the thread list) unused"))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}

/// The file offset of the dump's captured byte at `va`: from the memory
/// list (type 5) or the full-memory list (type 9).
fn file_offset_of(dump: &[u8], va: u64) -> Option<usize> {
    for (_, kind, _, rva) in stream_directory(dump)? {
        let at = usize::try_from(rva).ok()?;
        match kind {
            5 => {
                let n = usize::try_from(u32_at(dump, at)?).ok()?;
                for k in 0..n.min(1 << 20) {
                    let d = at + 4 + k * 16;
                    let (start, size, data) = (
                        u64_at(dump, d)?,
                        u64::from(u32_at(dump, d + 8)?),
                        u32_at(dump, d + 12)?,
                    );
                    if start <= va && va < start.saturating_add(size) {
                        return usize::try_from(u64::from(data) + (va - start)).ok();
                    }
                }
            }
            9 => {
                let n = u64_at(dump, at)?;
                let mut data = u64_at(dump, at + 8)?;
                for k in 0..usize::try_from(n.min(1 << 20)).ok()? {
                    let d = at + 16 + k * 16;
                    let (start, size) = (u64_at(dump, d)?, u64_at(dump, d + 8)?);
                    if start <= va && va < start.saturating_add(size) {
                        return usize::try_from(data + (va - start)).ok();
                    }
                    data = data.checked_add(size)?;
                }
            }
            _ => {}
        }
    }
    None
}

/// Fix round G5b, the `lower-stack-base` injection: the TEB `StackBase`
/// of thread `thread` set to its stack pointer plus 0x10, hiding every frame
/// above. `width` is the dump's pointer width (8: an x64 `CONTEXT`, `Rsp`
/// at 0x98, `StackBase` at TEB+8; 4: an x86 `CONTEXT`, `Esp` at 0xc4,
/// `StackBase` at TEB+4). `None` when the bytes do not hold the thread, its
/// context or its TEB.
pub(crate) fn lower_stack_base(dump: &mut [u8], thread: u32, width: u8) -> Option<String> {
    let (_, _, _, rva) = stream_directory(dump)?
        .into_iter()
        .find(|&(_, t, _, _)| t == THREAD_LIST_STREAM)?;
    let list = usize::try_from(rva).ok()?;
    let n = usize::try_from(u32_at(dump, list)?).ok()?;
    let entry = (0..n.min(1 << 16))
        .map(|k| list + 4 + k * 48)
        .find(|&e| u32_at(dump, e) == Some(thread))?;
    let teb = u64_at(dump, entry + 16)?;
    let context = usize::try_from(u32_at(dump, entry + 44)?).ok()?;
    let (sp, base_at) = match width {
        8 => (u64_at(dump, context + 0x98)?, teb.checked_add(8)?),
        4 => (
            u64::from(u32_at(dump, context + 0xc4)?),
            teb.checked_add(4)?,
        ),
        _ => return None,
    };
    let lowered = sp.checked_add(0x10)?;
    let at = file_offset_of(dump, base_at)?;
    let was = match width {
        8 => u64_at(dump, at)?,
        _ => u64::from(u32_at(dump, at)?),
    };
    if lowered >= was {
        return None;
    }
    match width {
        8 => dump
            .get_mut(at..at + 8)?
            .copy_from_slice(&lowered.to_le_bytes()),
        _ => dump
            .get_mut(at..at + 4)?
            .copy_from_slice(&u32::try_from(lowered).ok()?.to_le_bytes()),
    }
    Some(format!(
        "lowered thread {thread}'s TEB StackBase from {was:#x} to {lowered:#x} (its stack pointer {sp:#x} + 0x10)"
    ))
}

/// Fix round G5, the `zero-thread-context` injection: every byte of the
/// context of the first listed thread the exception stream does not name
/// zeroed. rdex reads the named thread's registers from the exception
/// stream's own copy, so zeroing its thread-list copy would change nothing
/// it reads (every cdb full-memory witness cell names its first listed
/// thread there). `None` when the bytes are no minidump, hold no such
/// thread, or the context lies outside them.
pub(crate) fn zero_first_thread_context(dump: &mut [u8]) -> Option<String> {
    let directory = stream_directory(dump)?;
    let named = directory
        .iter()
        .find(|&&(_, t, _, _)| t == EXCEPTION_STREAM)
        .and_then(|&(_, _, _, rva)| u32_at(dump, usize::try_from(rva).ok()?));
    let (_, _, size, rva) = directory
        .into_iter()
        .find(|&(_, t, _, _)| t == THREAD_LIST_STREAM)?;
    let list = usize::try_from(rva).ok()?;
    let count = usize::try_from(u32_at(dump, list)?).ok()?;
    // MINIDUMP_THREAD is 48 bytes: ThreadId, …, ThreadContext { DataSize,
    // Rva } at 40. Only the entries the stream's size holds are read.
    let held = (usize::try_from(size).ok()?.saturating_sub(4)) / 48;
    let thread = (0..count.min(held))
        .map(|k| list + 4 + 48 * k)
        .find(|&t| u32_at(dump, t).is_some_and(|id| Some(id) != named))?;
    let id = u32_at(dump, thread)?;
    let len = usize::try_from(u32_at(dump, thread + 40)?).ok()?;
    let at = usize::try_from(u32_at(dump, thread + 44)?).ok()?;
    if len == 0 {
        return None;
    }
    dump.get_mut(at..at.checked_add(len)?)?.fill(0);
    Some(format!("zeroed thread {id}'s context ({len} bytes)"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::corpus::cdb::CdbBlock;

    /// A minidump of two streams (a memory list, then a thread list of one
    /// thread whose context is 16 bytes of 0xaa).
    fn tiny_dump() -> Vec<u8> {
        let mut d = vec![0u8; 0x200];
        d[..4].copy_from_slice(b"MDMP");
        d[8..12].copy_from_slice(&2u32.to_le_bytes());
        d[12..16].copy_from_slice(&0x20u32.to_le_bytes());
        // entry 0: memory list; entry 1: thread list at 0x80, 52 bytes.
        d[0x20..0x24].copy_from_slice(&5u32.to_le_bytes());
        d[0x2c..0x30].copy_from_slice(&3u32.to_le_bytes());
        d[0x30..0x34].copy_from_slice(&52u32.to_le_bytes());
        d[0x34..0x38].copy_from_slice(&0x80u32.to_le_bytes());
        d[0x80..0x84].copy_from_slice(&1u32.to_le_bytes());
        d[0x84..0x88].copy_from_slice(&77u32.to_le_bytes());
        d[0x84 + 40..0x84 + 44].copy_from_slice(&16u32.to_le_bytes());
        d[0x84 + 44..0x84 + 48].copy_from_slice(&0x100u32.to_le_bytes());
        d[0x100..0x110].fill(0xaa);
        d
    }

    /// Fix round G5: the two dump-level injections patch what they name
    /// and nothing else, and refuse bytes that are no minidump.
    #[test]
    fn the_thread_injections_patch_the_dump_bytes() {
        let mut d = tiny_dump();
        let before = d.clone();
        assert!(strip_thread_list(&mut d).unwrap().contains("entry 1"));
        assert_eq!(u32_at(&d, 0x2c), Some(0));
        assert_eq!(d.iter().zip(&before).filter(|(a, b)| a != b).count(), 1);
        assert_eq!(strip_thread_list(&mut d), None, "no thread list left");
        let mut d = tiny_dump();
        assert!(
            zero_first_thread_context(&mut d)
                .unwrap()
                .contains("thread 77")
        );
        assert!(d[0x100..0x110].iter().all(|&b| b == 0));
        assert_eq!(d.iter().zip(&before).filter(|(a, b)| a != b).count(), 16);
        let mut not = vec![0u8; 64];
        assert_eq!(strip_thread_list(&mut not), None);
        assert_eq!(zero_first_thread_context(&mut not), None);
    }

    /// A thread the exception stream names is read from that stream's copy
    /// of its context, so zeroing its thread-list copy changes nothing rdex
    /// reads (every certifying witness cell names its first listed thread
    /// there): the injection zeroes the first thread the exception stream
    /// does not name.
    #[test]
    fn a_lost_context_is_of_a_thread_the_exception_stream_does_not_name() {
        let mut d = vec![0u8; 0x300];
        d[..4].copy_from_slice(b"MDMP");
        d[8..12].copy_from_slice(&2u32.to_le_bytes());
        d[12..16].copy_from_slice(&0x20u32.to_le_bytes());
        // entry 0: exception stream at 0x60 naming thread 77; entry 1: a
        // thread list of two at 0x80 (4 + 2 * 48 bytes).
        d[0x20..0x24].copy_from_slice(&6u32.to_le_bytes());
        d[0x24..0x28].copy_from_slice(&0x20u32.to_le_bytes());
        d[0x28..0x2c].copy_from_slice(&0x60u32.to_le_bytes());
        d[0x60..0x64].copy_from_slice(&77u32.to_le_bytes());
        d[0x2c..0x30].copy_from_slice(&3u32.to_le_bytes());
        d[0x30..0x34].copy_from_slice(&100u32.to_le_bytes());
        d[0x34..0x38].copy_from_slice(&0x80u32.to_le_bytes());
        d[0x80..0x84].copy_from_slice(&2u32.to_le_bytes());
        for (k, (id, at)) in [(77u32, 0x200u32), (78, 0x280)].into_iter().enumerate() {
            let t = 0x84 + 48 * k;
            d[t..t + 4].copy_from_slice(&id.to_le_bytes());
            d[t + 40..t + 44].copy_from_slice(&16u32.to_le_bytes());
            d[t + 44..t + 48].copy_from_slice(&at.to_le_bytes());
            d[at as usize..at as usize + 16].fill(0xaa);
        }
        let said = zero_first_thread_context(&mut d).unwrap();
        assert!(said.contains("thread 78"), "{said}");
        assert!(d[0x280..0x290].iter().all(|&b| b == 0));
        assert!(d[0x200..0x210].iter().all(|&b| b == 0xaa), "77's untouched");
    }

    /// Fix round G5b: `lower-stack-base` finds the thread, its stack
    /// pointer and its TEB's captured bytes through a memory list, and
    /// writes the lowered base there and nowhere else.
    #[test]
    fn the_lower_stack_base_injection_patches_the_teb() {
        let mut d = tiny_dump();
        // A third stream: a memory list (type 5) at 0x140 of one range, the
        // TEB at 0x7000 (bytes at 0x180), StackBase 0x9000 at TEB+8.
        d[8..12].copy_from_slice(&3u32.to_le_bytes());
        d[0x38..0x3c].copy_from_slice(&5u32.to_le_bytes());
        d[0x40..0x44].copy_from_slice(&0x140u32.to_le_bytes());
        d[0x140..0x144].copy_from_slice(&1u32.to_le_bytes());
        d[0x144..0x14c].copy_from_slice(&0x7000u64.to_le_bytes());
        d[0x14c..0x150].copy_from_slice(&0x40u32.to_le_bytes());
        d[0x150..0x154].copy_from_slice(&0x180u32.to_le_bytes());
        d[0x188..0x190].copy_from_slice(&0x9000u64.to_le_bytes());
        // Thread 77: TEB 0x7000, a 0x100-byte context at 0x0 .. moved to
        // 0x1a0 so Rsp (at +0x98) is in the bytes: Rsp 0x8000.
        d.resize(0x400, 0);
        d[0x84 + 16..0x84 + 24].copy_from_slice(&0x7000u64.to_le_bytes());
        d[0x84 + 40..0x84 + 44].copy_from_slice(&0x100u32.to_le_bytes());
        d[0x84 + 44..0x84 + 48].copy_from_slice(&0x200u32.to_le_bytes());
        d[0x298..0x2a0].copy_from_slice(&0x8000u64.to_le_bytes());
        let before = d.clone();
        let done = lower_stack_base(&mut d, 77, 8).unwrap();
        assert!(done.contains("from 0x9000 to 0x8010"), "{done}");
        assert_eq!(u64_at(&d, 0x188), Some(0x8010));
        assert_eq!(d.iter().zip(&before).filter(|(a, b)| a != b).count(), 2);
        assert_eq!(
            lower_stack_base(&mut d.clone(), 78, 8),
            None,
            "no such thread"
        );
        assert_eq!(lower_stack_base(&mut d, 77, 8), None, "already at or below");
    }
    use crate::corpus::dumpfacts::{HeapFact, ModuleFact, Page};
    use crate::corpus::truth::PROCESS_HEAP_ENTRY_BUSY;

    const HEAP: u64 = 0x50_0000;

    type World = (
        Facts,
        Truth,
        Vec<(u64, CdbHeapKind)>,
        BTreeMap<u64, CdbHeap>,
    );

    /// A heap of three back-end blocks (busy, free, busy) as rdex, cdb and
    /// HeapWalk each see it; two writers and two brackets with equal pages.
    fn world() -> World {
        let mut f = Facts {
            sha256: "00".into(),
            view: "native".into(),
            ..Facts::default()
        };
        f.heaps.push(HeapFact {
            width: 64,
            base: HEAP,
            kind: "Nt".into(),
            front_end: "None".into(),
            discovery: "HeapList".into(),
        });
        let blocks = [
            (0x1000u64, 0x40u64, "busy", 0x30u64),
            (0x1040, 0x80, "free", 0x60),
            (0x10c0, 0x20, "busy", 0x8),
        ];
        for (off, size, state, user_size) in blocks {
            f.blocks.push(BlockFact {
                width: 64,
                heap: HEAP,
                address: HEAP + off,
                user: Some(HEAP + off + 0x10),
                user_size: Some(user_size),
                size,
                state: state.into(),
                origin: "backend".into(),
            });
        }
        for p in 0..4u64 {
            f.pages.insert(
                0x7000_0000 + p * PAGE,
                Page {
                    captured: PAGE,
                    zero: false,
                    hash: 0x1111 * (p + 1),
                },
            );
        }
        f.streams.insert(3, 0x100);
        f.streams.insert(4, 0x200);
        f.modules.push(ModuleFact {
            base: 0x40_0000,
            size: 0x1000,
            timestamp: 5,
            checksum: 0,
            debug_id: "ID1".into(),
            debug_file: "w.pdb".into(),
            name: "w.exe".into(),
        });
        let walk: Vec<WalkEntry> = blocks
            .iter()
            .map(|&(off, _, state, user_size)| WalkEntry {
                heap: HEAP,
                data: HEAP + off + 0x10,
                size: user_size,
                overhead: 0,
                flags: if state == "busy" {
                    PROCESS_HEAP_ENTRY_BUSY
                } else {
                    0
                },
            })
            .collect();
        let truth = Truth {
            arch: "x64".into(),
            pointer_bytes: 8,
            pid: 1,
            image_base: 0x40_0000,
            heaps: vec![HEAP],
            walk: walk.clone(),
            walk_after: walk,
            objects: vec![],
            freed: vec![],
            globals: vec![],
            decoys: vec![],
            foreign: vec![],
            arrays: vec![],
            vftables: vec![],
            chains: BTreeMap::new(),
            modules: vec![],
            threads: vec![1],
            threads_after: vec![1],
        };
        let cdb_heap = CdbHeap {
            blocks: blocks
                .iter()
                .map(|&(off, size, state, user_size)| CdbBlock {
                    address: HEAP + off,
                    size,
                    state: if state == "busy" {
                        CdbState::Busy
                    } else {
                        CdbState::Free
                    },
                    origin: CdbOrigin::Backend,
                    requested: (state == "busy").then_some(user_size),
                })
                .collect(),
            ..CdbHeap::default()
        };
        let mut walk_map = BTreeMap::new();
        walk_map.insert(HEAP, cdb_heap);
        (f, truth, vec![(HEAP, CdbHeapKind::Nt)], walk_map)
    }

    #[test]
    fn equal_inputs_compare_clean_and_are_not_vacuous() {
        let (f, truth, listed, walk) = world();
        let t = rdex_vs_truth(&f, &truth);
        assert_eq!(t.differences(), 0, "{t:?}");
        assert_eq!(t.blocks_matched, 3, "the comparison compared: {t:?}");
        let c = rdex_vs_cdb(&f, &listed, &walk);
        assert_eq!(c.differences(), 0, "{c:?}");
        assert_eq!(c.blocks_matched, 3, "{c:?}");
        let w = writers(&[input("a", &f, true), input("b", &f, true)], &f);
        assert_eq!(w.len(), 2);
        assert!(
            w.iter().all(|r| r.differences() == 0 && r.pages == 4),
            "{w:?}"
        );
        let s = stability(&f, &f);
        assert_eq!(
            (s.blocks_differ, s.heaps_differ, s.blocks_compared),
            (0, 0, 3),
            "{s:?}"
        );
    }

    #[test]
    fn a_dropped_block_is_reported_by_every_heap_comparator() {
        let (mut f, truth, listed, walk) = world();
        let base = f.clone();
        assert!(inject(Injection::DropBlock, &mut f, None).is_some());
        assert_eq!(rdex_vs_truth(&f, &truth).missing_in_rdex, 1);
        assert_eq!(rdex_vs_cdb(&f, &listed, &walk).only_cdb, 1);
        assert_eq!(stability(&base, &f).blocks_differ, 1);
    }

    #[test]
    fn a_flipped_state_is_reported_by_every_heap_comparator() {
        let (mut f, truth, listed, walk) = world();
        let base = f.clone();
        assert!(inject(Injection::FlipState, &mut f, None).is_some());
        assert_eq!(rdex_vs_truth(&f, &truth).state_differs, 1);
        let c = rdex_vs_cdb(&f, &listed, &walk);
        assert_eq!(c.state_differs, 1, "{c:?}");
        assert_eq!(c.state_pairs.values().sum::<usize>(), 1);
        assert_eq!(stability(&base, &f).blocks_differ, 1);
    }

    fn input<'a>(label: &str, facts: &'a Facts, full: bool) -> WriterInput<'a> {
        WriterInput {
            label: label.into(),
            facts,
            full,
        }
    }

    /// A zero page is judged by every other full-memory writer, not only
    /// the brackets: one judge that saw the page non-zero while another saw
    /// it otherwise makes it unstable, and a page no full writer captured
    /// whole, or one this writer holds in part, is counted as not judged,
    /// with its reason (DUMP-CORPUS fix round 1, I3).
    #[test]
    fn every_full_memory_writer_judges_a_zero_page() {
        let (f, ..) = world();
        let page = *f.pages.keys().next().unwrap();
        let mut zeroed = f.clone();
        zeroed.pages.get_mut(&page).unwrap().zero = true;
        zeroed.pages.get_mut(&page).unwrap().hash = zero_page_hash();
        // Two full writers agree: suspected.
        let all = [
            input("a", &f, true),
            input("cdb-ma", &f, true),
            input("w", &zeroed, false),
        ];
        let r = writers(&all, &f);
        let w = r.iter().find(|x| x.label == "w").unwrap();
        assert_eq!(
            (w.suspected_fabricated_zero, w.zero_judged),
            (1, 1),
            "{w:?}"
        );
        // The third writer (cdb /ma), not a bracket, saw it otherwise.
        let mut moved = f.clone();
        moved.pages.get_mut(&page).unwrap().hash ^= 1;
        let all = [
            input("a", &f, true),
            input("b", &f, true),
            input("cdb-ma", &moved, true),
            input("w", &zeroed, false),
        ];
        let w = writers(&all, &f)
            .into_iter()
            .find(|x| x.label == "w")
            .unwrap();
        assert_eq!(
            (w.suspected_fabricated_zero, w.zero_unstable),
            (0, 1),
            "{w:?}"
        );
        // Held in part here, or by no full writer whole: not judged, named.
        let mut partial = zeroed.clone();
        partial.pages.get_mut(&page).unwrap().captured = 0x800;
        let all = [input("a", &f, true), input("w", &partial, false)];
        let w = writers(&all, &f)
            .into_iter()
            .find(|x| x.label == "w")
            .unwrap();
        assert_eq!(w.zero_not_judged.get("partial page"), Some(&1), "{w:?}");
        let mut half = f.clone();
        half.pages.get_mut(&page).unwrap().captured = 0x800;
        let all = [input("a", &half, true), input("w", &zeroed, false)];
        let w = writers(&all, &f)
            .into_iter()
            .find(|x| x.label == "w")
            .unwrap();
        assert_eq!(
            w.zero_not_judged.get("no full-memory writer has it whole"),
            Some(&1),
            "{w:?}"
        );
    }

    /// Stack words: a word scrubbed to zero where every full writer agrees
    /// on a non-zero value is counted, a changed one too, and one the full
    /// writers disagree on is unstable.
    #[test]
    fn stack_words_are_compared_with_every_full_memory_writer() {
        let (mut f, ..) = world();
        for (i, a) in (0x9000u64..0x9010).step_by(4).enumerate() {
            f.swords.insert(a, 0x1000 + i as u32);
        }
        let mut w = f.clone();
        *w.swords.get_mut(&0x9000).unwrap() = 0;
        *w.swords.get_mut(&0x9004).unwrap() = 7;
        let mut other = f.clone();
        *other.swords.get_mut(&0x9008).unwrap() = 1;
        let all = [
            input("a", &f, true),
            input("b", &other, true),
            input("w", &w, false),
        ];
        let r = writers(&all, &f)
            .into_iter()
            .find(|x| x.label == "w")
            .unwrap();
        assert_eq!(
            (
                r.stack_words,
                r.stack_scrubbed,
                r.stack_changed,
                r.stack_unstable
            ),
            (4, 1, 1, 1),
            "{r:?}"
        );
    }

    #[test]
    fn a_zeroed_page_is_a_suspected_fabrication_only_when_its_brackets_agree() {
        let (f, ..) = world();
        let mut zeroed = f.clone();
        assert!(inject(Injection::ZeroPage, &mut zeroed, Some(&f)).is_some());
        let w = writers(
            &[input("full", &f, true), input("zeroed", &zeroed, false)],
            &f,
        );
        let r = w.iter().find(|r| r.label == "zeroed").unwrap();
        assert_eq!(r.suspected_fabricated_zero, 1, "{r:?}");
        assert_eq!(r.zero_unstable, 0);
        // The same zero page with full writers that disagree: unstable,
        // not fabricated.
        let mut moved = f.clone();
        let page = *zeroed.pages.iter().find(|(_, p)| p.zero).unwrap().0;
        moved.pages.get_mut(&page).unwrap().hash ^= 1;
        let w = writers(
            &[
                input("full", &f, true),
                input("moved", &moved, true),
                input("zeroed", &zeroed, false),
            ],
            &f,
        );
        let r = w.iter().find(|r| r.label == "zeroed").unwrap();
        assert_eq!(
            (r.suspected_fabricated_zero, r.zero_unstable),
            (0, 1),
            "{r:?}"
        );
    }

    #[test]
    fn a_dropped_stream_and_a_changed_cv_record_are_reported() {
        let (f, ..) = world();
        let mut g = f.clone();
        assert!(inject(Injection::DropStream, &mut g, None).is_some());
        assert!(inject(Injection::ChangeCv, &mut g, None).is_some());
        let w = writers(&[input("a", &f, true), input("b", &g, false)], &f);
        let b = w.iter().find(|r| r.label == "b").unwrap();
        assert_eq!(b.streams_lacking.len(), 1, "{b:?}");
        assert_eq!(b.module_fields_differ.get("debug_id"), Some(&1), "{b:?}");
        let a = w.iter().find(|r| r.label == "a").unwrap();
        assert_eq!(a.streams_only_here.len(), 1, "{a:?}");
    }

    #[test]
    fn missing_pages_and_heaps_are_counted() {
        let (f, truth, listed, walk) = world();
        let mut g = f.clone();
        let first = *g.pages.keys().next().unwrap();
        g.pages.remove(&first);
        let w = writers(&[input("a", &f, true), input("b", &g, false)], &f);
        assert_eq!(w.iter().find(|r| r.label == "b").unwrap().pages_lacking, 1);
        assert_eq!(
            w.iter().find(|r| r.label == "a").unwrap().pages_only_here,
            1
        );
        let mut h = f.clone();
        h.heaps.clear();
        h.blocks.clear();
        assert_eq!(rdex_vs_truth(&h, &truth).heaps_missing, 1);
        assert_eq!(rdex_vs_cdb(&h, &listed, &walk).heaps_only_cdb, 1);
    }

    #[test]
    fn a_heap_cdb_cannot_walk_is_a_named_skip_not_a_pass() {
        let (f, _, _, mut walk) = world();
        walk.get_mut(&HEAP).unwrap().skip = Some("a segment heap".into());
        let c = rdex_vs_cdb(&f, &[(HEAP, CdbHeapKind::Nt)], &walk);
        assert_eq!(c.skipped.get("a segment heap"), Some(&1), "{c:?}");
        assert_eq!(c.heaps_compared, 0);
        assert_eq!(c.blocks_matched, 0);
        let listed_segment = rdex_vs_cdb(&f, &[(HEAP, CdbHeapKind::Segment)], &BTreeMap::new());
        assert_eq!(
            listed_segment.skipped.values().sum::<usize>(),
            1,
            "{listed_segment:?}"
        );
    }

    /// The two vocabulary differences are counted apart, and only those:
    /// the same header block at an address that is no segment's base, or a
    /// marker cdb calls free, are differences.
    #[test]
    fn the_explained_vocabulary_differences_are_counted_apart_and_only_they() {
        use crate::corpus::dumpfacts::SegmentFact;
        let (mut f, _, listed, mut walk) = world();
        f.segments.push(SegmentFact {
            width: 64,
            heap: HEAP,
            base: HEAP,
            first_block: HEAP + 0x1000,
            end: HEAP + 0x10000,
        });
        let cdb = walk.get_mut(&HEAP).unwrap();
        cdb.blocks.push(CdbBlock {
            address: HEAP,
            size: 0x740,
            state: CdbState::Busy,
            origin: CdbOrigin::Backend,
            requested: Some(0x73f),
        });
        f.blocks.push(BlockFact {
            width: 64,
            heap: HEAP,
            address: HEAP + 0x2000,
            user: None,
            user_size: None,
            size: 0x40,
            state: "internal:Marker".into(),
            origin: "backend".into(),
        });
        cdb.blocks.push(CdbBlock {
            address: HEAP + 0x2000,
            size: 0x40,
            state: CdbState::Busy,
            origin: CdbOrigin::Backend,
            requested: Some(0x3d),
        });
        let r = rdex_vs_cdb(&f, &listed, &walk);
        assert_eq!(
            (
                r.headers_only_cdb,
                r.explained_states.values().sum::<usize>(),
                r.differences()
            ),
            (1, 1, 0),
            "{r:?}"
        );
        // Not at a segment base: a difference.
        f.segments[0].base = HEAP + 0x8000;
        assert_eq!(rdex_vs_cdb(&f, &listed, &walk).only_cdb, 1);
        // A marker cdb calls free: a difference.
        let cdb = walk.get_mut(&HEAP).unwrap();
        cdb.blocks.last_mut().unwrap().state = CdbState::Free;
        assert_eq!(rdex_vs_cdb(&f, &listed, &walk).state_differs, 1);
    }

    /// Every injection the comparators without one needed (DUMP-CORPUS fix
    /// A freed object's stale vptr is a vftable of its own destructor chain,
    /// the root included; another class's vftable there is not one
    /// (DUMP-CORPUS fix round 1, I8).
    #[test]
    fn a_stale_vptr_is_on_the_freed_classs_destructor_chain() {
        use crate::corpus::truth::{FreedObject, Vftable};
        let (mut f, mut truth, ..) = world();
        let vt = |class: &str, value: u64| Vftable {
            class: class.into(),
            offset: 0,
            value,
        };
        truth.vftables = vec![vt("Shape", 0x100), vt("Circle", 0x200), vt("Named", 0x300)];
        truth
            .chains
            .insert(("Circle".into(), 0), vec!["Circle".into(), "Shape".into()]);
        truth.freed.push(FreedObject {
            address: HEAP + 0x1050,
            class: "Circle".into(),
            storage: "heap".into(),
            size: 0x18,
        });
        for (word, stale, root, foreign, what) in [
            (0x100, 1, 1, 0, "root:Shape"),
            (0x200, 1, 0, 0, "own"),
            (0x300, 0, 0, 1, "foreign"),
            (0x1234, 0, 0, 0, "data"),
        ] {
            f.words.insert(HEAP + 0x1050, Some(word));
            let r = objects(&f, &truth);
            assert_eq!(
                (r.stale, r.stale_root, r.foreign_vftable),
                (stale, root, foreign),
                "{word:#x}: {r:?}"
            );
            assert_eq!(r.freed_words, vec![format!("Circle@heap: 0={what}")]);
        }
    }

    /// round 1, I4) is made, and reported by its comparator.
    #[test]
    fn every_comparator_reports_its_own_injection() {
        use crate::corpus::truth::{LiveObject, Module, Vfptr};
        let (mut f, mut truth, listed, walk) = world();
        truth.objects.push(LiveObject {
            address: HEAP + 0x1010,
            class: "Circle".into(),
            storage: "heap".into(),
            size: 0x18,
            vfptrs: vec![Vfptr {
                offset: 0,
                value: 0x40_1000,
                rva: 0x1000,
            }],
            state: "live".into(),
            reach: "referenced".into(),
            container: 0,
            index: -1,
            thread: 0,
        });
        truth.modules.push(Module {
            path: "w.exe".into(),
            base: 0x40_0000,
            size: 0x1000,
        });
        f.words.insert(HEAP + 0x1010, Some(0x40_1000));
        f.threads.insert(1);
        f.ranges.push((0x7000_0000, 0x7000_2000));
        f.swords.insert(0x9000, 5);
        // change-word: objects.
        let mut g = f.clone();
        assert!(inject_truth(Injection::ChangeWord, &mut g, &truth).is_some());
        assert_eq!(
            (objects(&f, &truth).changed, objects(&g, &truth).changed),
            (0, 1)
        );
        // drop-module, drop-thread: modules and threads.
        for what in [Injection::DropModule, Injection::DropThread] {
            let mut g = f.clone();
            assert!(
                inject_truth(what, &mut g, &truth).is_some(),
                "{}",
                what.name()
            );
            assert_eq!(
                (process(&f, &truth).missing(), process(&g, &truth).missing()),
                (0, 1)
            );
        }
        // drop-range: pages lacking.
        let mut g = f.clone();
        assert!(inject(Injection::DropRange, &mut g, None).is_some());
        let w = writers(&[input("a", &f, true), input("b", &g, false)], &f);
        assert_eq!(w[1].pages_lacking, 2, "{:?}", w[1]);
        assert_eq!(w[0].pages_only_here, 2, "{:?}", w[0]);
        // drop-heap: a heap HeapWalk and cdb list, gone from rdex.
        let mut g = f.clone();
        assert!(inject(Injection::DropHeap, &mut g, None).is_some());
        assert_eq!(rdex_vs_truth(&g, &truth).heaps_missing, 1);
        assert_eq!(rdex_vs_cdb(&g, &listed, &walk).heaps_only_cdb, 1);
        // zero-stack-word: stack words.
        let mut g = f.clone();
        assert!(inject(Injection::ZeroStackWord, &mut g, Some(&f)).is_some());
        let w = writers(&[input("a", &f, true), input("b", &g, false)], &f);
        assert_eq!(w[1].stack_scrubbed, 1, "{:?}", w[1]);
        // A heap cdb lists and rdex lacks is only cdb's; one rdex walked
        // that cdb does not list is only rdex's.
        assert_eq!(
            rdex_vs_cdb(&f, &[], &BTreeMap::new()).heaps_only_rdex,
            0,
            "no world compared"
        );
    }

    /// HeapWalk arbitrates: a block cdb lost is rdex's, a block rdex lost
    /// is cdb's, a state flipped on one side is the other's.
    #[test]
    fn heapwalk_arbitrates_between_rdex_and_cdb() {
        let (f, truth, _, walk) = world();
        assert_eq!(
            arbitrate(&f, &walk, &truth),
            Arbitration::default(),
            "agreement needs no judge"
        );
        let mut cdb_lost = walk.clone();
        cdb_lost.get_mut(&HEAP).unwrap().blocks.remove(0);
        assert_eq!(arbitrate(&f, &cdb_lost, &truth).rdex_right, 1);
        let mut rdex_lost = f.clone();
        rdex_lost.blocks.remove(0);
        assert_eq!(arbitrate(&rdex_lost, &walk, &truth).cdb_right, 1);
        let mut flipped = f.clone();
        flipped.blocks[0].state = "free".into();
        assert_eq!(arbitrate(&flipped, &walk, &truth).cdb_right, 1);
        let mut cdb_flipped = walk.clone();
        cdb_flipped.get_mut(&HEAP).unwrap().blocks[0].state = CdbState::Free;
        assert_eq!(arbitrate(&f, &cdb_flipped, &truth).rdex_right, 1);
    }

    #[test]
    fn an_unstable_block_is_left_out_and_counted() {
        let (f, mut truth, ..) = world();
        truth.walk_after[0].size += 1;
        let t = rdex_vs_truth(&f, &truth);
        assert_eq!(t.unstable, 1);
        assert_eq!(t.blocks_matched, 2);
        assert_eq!(t.differences(), 0, "{t:?}");
    }
}
