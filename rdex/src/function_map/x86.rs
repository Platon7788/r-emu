//! PE32 discovery: direct-call proposals, immutable rounds and union owners.
//!
//! Storage is linear in present code, charged decodes, relocations and
//! proposals. Owner intervals and compressed instruction runs replace the
//! laboratory's diagnostic per-byte maps. No file count reserves memory.

use std::cell::Cell;
#[cfg(any(test, rdex_x86_validation))]
use std::collections::VecDeque;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;
use std::time::{Duration, Instant};

/// Opt-in diagnostic clock; no instruction-level clock reads.
#[derive(Default)]
struct Profile {
    enabled: bool,
    walk: Duration,
    judge: Duration,
    build: Duration,
    select: Duration,
    /// Sub-phases named by `PARTS`, read only when enabled.
    parts: [Duration; PARTS.len()],
}
const PARTS: [&str; 12] = [
    "sync", "reason", "r4", "viable", "support1", "views", "support2", "best", "residue", "next",
    "order", "data",
];
impl Profile {
    fn clock(&self) -> Option<Instant> {
        self.enabled.then(Instant::now)
    }
    /// Add the time since `clock` to part `name` and restart the clock.
    fn part(&mut self, name: &str, clock: &mut Option<Instant>) {
        if let Some(start) = clock {
            let now = Instant::now();
            if let Some(i) = PARTS.iter().position(|&p| p == name) {
                self.parts[i] += now - *start;
            }
            *start = now;
        }
    }
}

fn elapsed(clock: Option<Instant>) -> Duration {
    clock.map_or(Duration::ZERO, |clock| clock.elapsed())
}

#[cfg(any(test, rdex_x86_validation))]
mod validation;
#[cfg(any(test, rdex_x86_validation))]
use validation::Phase;

mod cache;
use cache::{AddressMap, Decoded, Facts, Offsets};
mod components;
use components::Components;

mod views;
use views::Views;

mod judgement;
use judgement::Judgement;

mod support;
use support::Support;

mod r4;

mod nodes;
#[cfg(test)]
use nodes::NodeRows;
use nodes::Nodes;

mod levels;
mod relations;
use relations::{Graph, Relations};
#[cfg(any(test, rdex_x86_validation))]
fn retained_graph<'c, 'p>(graph: validation::CheckedGraph<'c, 'p>) -> Relations<'c, 'p> {
    graph.into_inner()
}
#[cfg(not(any(test, rdex_x86_validation)))]
fn retained_graph<'c, 'p>(graph: Relations<'c, 'p>) -> Relations<'c, 'p> {
    graph
}

use iced_x86::{
    ConstantOffsets, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register,
};

use super::discovery::Budget;
use super::{Candidate, CandidateReason as Reason, Evidence};
use crate::cancel::{self, Checkpoint, Stride};
use crate::diagnostics::{self, Diagnostics, Refusal};
use crate::limits::{
    MAX_FUNCTION_DECODE_BYTES, MAX_SCOPE_RECORDS_PER_IMAGE, MAX_X86_JUMP_TABLE_ENTRIES,
    MAX_X86_PROMOTION_ROUNDS,
};
use crate::pe_image::PeImage;
use crate::pe_relocations::relocation_blocks;
use crate::pe_seh_x86::{self as seh, pointer};

#[derive(Clone, Default, PartialEq, Eq)]
struct Node {
    table: bool,
    accepted: bool,
    viable: bool,
    /// Lab x86_recall.rs:1768-1789 refreshes accepted non-table nodes from
    /// eligible evidence; :1987-1990 assigns the admissible proposal OR only
    /// when evidence exists. Otherwise retain the previous value (sticky).
    /// S2 stores only DirectCall proposals (call_like=true); cut proposals are
    /// inadmissible, and R2/R3 never publish one. A raw call is not evidence.
    call: bool,
    reason: Option<Reason>,
    rule: Option<&'static str>,
}

#[cfg_attr(any(test, rdex_x86_validation), derive(Clone))]
struct Proposal {
    owner: u32,
    target: u32,
    cut: bool,
}

#[derive(Clone, Copy)]
struct Run {
    lo: u32,
    hi: u32,
    tail: bool,
    weak: bool,
}

/// Sorted instruction starts and flags. Parallel vectors use five bytes per
/// instruction; overlapping instruction runs cannot invalidate a binary search.
#[derive(Default)]
#[cfg_attr(any(test, rdex_x86_validation), derive(Clone))]
struct Instructions {
    starts: Vec<u32>,
    flags: Vec<u8>,
}
#[derive(Default)]
#[cfg_attr(any(test, rdex_x86_validation), derive(Clone))]
struct Body {
    owners: Vec<Run>,
    code: Instructions,
    strong: Instructions,
    bad: Option<u32>,
    bad_rule: Option<&'static str>,
    self_bad: Option<u32>,
    cut: bool,
    bytes: u64,
}
impl Body {
    fn cover(&mut self, lo: u32, hi: u32, tail: bool, weak: bool) {
        if let Some(last) = self.owners.last_mut()
            && last.hi == lo
            && last.tail == tail
            && last.weak == weak
        {
            last.hi = hi;
        } else {
            self.owners.push(Run { lo, hi, tail, weak });
        }
    }
    fn entry(&self, target: u32, flag: u8, _checkpoint: &Checkpoint<'_>) -> bool {
        self.code
            .starts
            .binary_search(&target)
            .is_ok_and(|i| self.code.flags[i] & flag != 0)
    }
    fn bad(&mut self, at: u32, rule: &'static str) {
        if self.bad.is_none() {
            self.bad = Some(at);
            self.bad_rule = Some(rule);
        }
    }
}

/// Independent limits for repeated instruction work and relation-entry visits.
/// Values are calibrated from the complete development maximum, then multiplied
/// by four. No shared decode charge is changed by either guard.
#[cfg_attr(any(test, rdex_x86_validation), derive(Clone))]
struct Work {
    instructions: Cell<u64>,
    relations: Cell<u64>,
    instruction_limit: u64,
    relation_limit: u64,
    cut: Cell<bool>,
    instruction_cut: Cell<bool>,
    relation_cut: Cell<bool>,
    entries_peak: Cell<u64>,
    entry_limit: u64,
    entry_cut: Cell<bool>,
    geometry_peak: Cell<usize>,
    extra_entries: Cell<usize>,
    support_entries: Cell<usize>,
    walk_entries: Cell<usize>,
}
impl Work {
    fn new() -> Self {
        Self {
            instructions: Cell::new(0),
            relations: Cell::new(0),
            instruction_limit: crate::limits::MAX_X86_DISCOVERY_VISITS,
            relation_limit: crate::limits::MAX_X86_RELATION_VISITS,
            cut: Cell::new(false),
            instruction_cut: Cell::new(false),
            relation_cut: Cell::new(false),
            entries_peak: Cell::new(0),
            entry_limit: crate::limits::MAX_X86_RELATION_ENTRIES,
            entry_cut: Cell::new(false),
            geometry_peak: Cell::new(0),
            extra_entries: Cell::new(0),
            support_entries: Cell::new(0),
            walk_entries: Cell::new(0),
        }
    }
    fn entry(&self, used: usize) -> bool {
        if self.cut.get() {
            return false;
        }
        let total = used.saturating_add(self.extra_entries.get());
        if total as u64 >= self.entry_limit {
            self.cut.set(true);
            self.entry_cut.set(true);
            return false;
        }
        self.geometry_peak
            .set(self.geometry_peak.get().max(used.saturating_add(1)));
        self.entries_peak
            .set(self.entries_peak.get().max(total as u64 + 1));
        true
    }
    fn overhead(&self, used: usize) -> bool {
        if !self.extra(used, self.walk_entries.get()) {
            return false;
        }
        self.support_entries.set(used);
        true
    }
    fn walk_storage(&self, used: usize) -> bool {
        if !self.extra(self.support_entries.get(), used) {
            return false;
        }
        self.walk_entries.set(used);
        true
    }
    fn extra(&self, support: usize, walk: usize) -> bool {
        let extra = support.saturating_add(walk);
        let total = self.geometry_peak.get().saturating_add(extra);
        if self.cut.get() || total as u64 >= self.entry_limit {
            self.cut.set(true);
            self.entry_cut.set(true);
            return false;
        }
        self.extra_entries.set(extra);
        self.entries_peak
            .set(self.entries_peak.get().max(total as u64));
        true
    }
    fn instruction(&self) -> bool {
        self.take(
            &self.instructions,
            self.instruction_limit,
            &self.instruction_cut,
        )
    }
    fn relation(&self) -> bool {
        self.take(&self.relations, self.relation_limit, &self.relation_cut)
    }
    fn take(&self, counter: &Cell<u64>, limit: u64, which: &Cell<bool>) -> bool {
        if self.cut.get() {
            return false;
        }
        if counter.get() >= limit {
            self.cut.set(true);
            which.set(true);
            return false;
        }
        counter.set(counter.get() + 1);
        true
    }
}

/// One live bit per present executable byte: the HIGHLOW site. Holes do not
/// allocate SizeOfImage bytes. The round decode memo is a stamp in the decode
/// cache, so no per-round clear of these words is needed.
#[cfg_attr(any(test, rdex_x86_validation), derive(Clone))]
struct Bits {
    runs: Vec<(u32, u32, Vec<u64>)>,
}
impl Bits {
    fn new(image: &PeImage, checkpoint: &Checkpoint<'_>) -> Self {
        let mut runs = Vec::new();
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        for section in image.sections() {
            if !image.is_code_rva(section.rva) {
                continue;
            }
            for (at, bytes) in image
                .image()
                .runs(section.rva as usize..section.end_rva() as usize)
            {
                if stride.tick() {
                    break;
                }
                // Chunk allocation so a large section cannot hide a long fill.
                for offset in (0..bytes.len()).step_by(64 * 1024) {
                    if stride.tick() {
                        break;
                    }
                    let len = (bytes.len() - offset).min(64 * 1024);
                    runs.push((
                        (at + offset) as u32,
                        (at + offset + len) as u32,
                        vec![0; len.div_ceil(64)],
                    ));
                }
            }
        }
        runs.sort_unstable_by_key(|r| r.0);
        Self { runs }
    }
    /// One binary search, then a forward cursor even across sparse chunk edges.
    fn relocation_window(&self, lo: u32, hi: u32) -> u32 {
        let mut i = self.runs.partition_point(|r| r.1 <= lo);
        let mut mask = 0;
        for at in lo..hi {
            while self.runs.get(i).is_some_and(|r| r.1 <= at) {
                i += 1;
            }
            if let Some((start, _, words)) = self.runs.get(i)
                && *start <= at
            {
                let n = (at - start) as usize;
                if words[n / 64] & (1 << (n % 64)) != 0 {
                    mask |= 1 << (at - lo);
                }
            }
        }
        mask
    }
    #[cfg(test)]
    fn get(&self, at: u32) -> bool {
        let i = self.runs.partition_point(|run| run.1 <= at);
        self.runs.get(i).is_some_and(|(lo, _, words)| {
            at >= *lo && {
                let n = (at - lo) as usize;
                words[n / 64] & (1 << (n % 64)) != 0
            }
        })
    }
    fn set(&mut self, at: u32) {
        let i = self.runs.partition_point(|run| run.1 <= at);
        if let Some((lo, hi, words)) = self.runs.get_mut(i)
            && *lo <= at
            && at < *hi
        {
            let n = (at - *lo) as usize;
            words[n / 64] |= 1 << (n % 64);
        }
    }
}

pub(super) struct Output {
    pub accepted: Vec<(u32, u32)>,
    pub candidates: Vec<Candidate>,
    pub diagnostics: Diagnostics,
    pub rules: BTreeMap<u32, &'static str>,
    pub usage: super::X86DiscoveryTrace,
}

struct Engine<'a, 'c, 'p> {
    #[cfg(any(test, rdex_x86_validation))]
    round_profile: validation::RoundProfile,
    #[cfg(any(test, rdex_x86_validation))]
    validation_enabled: bool,
    relations: Option<Relations<'c, 'p>>,
    profile: Profile,
    /// The immutable PE and its readers-layer facts.
    image: &'a PeImage,
    /// Cancellation and deferred destruction shared by the entire map build.
    checkpoint: &'c Checkpoint<'p>,
    /// Polling stride for per-entry loops.
    stride: Stride<'c, 'p>,
    /// The oracle-shared charged-decode and candidate allowances.
    budget: &'a mut Budget,
    /// One provisional decision per table root or DirectCall target.
    nodes: Nodes,
    views: Views,
    decoded: Decoded,
    walk_generation: u32,
    components: Components,
    support: Support,
    judgement: Judgement,
    /// R4 entry membership, charges and immutable verdicts.
    entries: r4::Entries,
    /// Reused dense instruction geometry; duplicate path flags merge at publication.
    walk_geometry: Vec<(u32, u8)>,
    /// Independently proved seed rows, retained before proposal admission.
    root_count: usize,
    #[cfg(rdex_x86_validation)]
    validation_residue: usize,
    /// Completed or locally cut walks, indexed by their root.
    bodies: BTreeMap<u32, Body>,
    /// DirectCall proposing sites; storage is bounded by instruction visits.
    proposals: Vec<Proposal>,
    /// Lowest proposing site for each public evidence row.
    first_sites: BTreeMap<u32, u32>,
    /// Validated HIGHLOW sites, including read-only metadata fields.
    reloc: BTreeSet<u32>,
    /// Whether the image permits promotion in the I386 domain.
    has_reloc: bool,
    /// Only HIGHLOW and round-decode memo bits over present executable bytes.
    bits: Bits,
    /// Immutable data intervals published at the preceding round boundary.
    data: Vec<(u32, u32)>,
    /// All consumed dispatch slots, published as data between rounds.
    table_slots: BTreeSet<u32>,
    /// Slot-address cache shared by overlapping dispatch tables.
    tables: HashMap<u32, Option<u32>>,
    /// Distinct dispatch starts for diagnostics, not the slot cache key.
    tables_seen: BTreeSet<u32>,
    /// Actual immutable slot reads; a negative cache entry is a read too.
    table_slot_reads: u64,
    /// Lazily read typed IAT and delay-IAT intervals.
    iat: Option<Vec<(u32, u32)>>,
    /// EH4 table cache; never aliases a C++ registration-thunk key.
    scope: BTreeMap<u32, seh::ScopeRead>,
    /// One strict FuncInfo record list per metadata table, shared by both routes.
    cxx: BTreeMap<u32, Option<Vec<(u32, u32)>>>,
    /// C++ registration-thunk targets, separate from EH4 metadata tables.
    anchors: BTreeMap<u32, Vec<u32>>,
    /// Memo of the bounded registration-prologue FS:[0] scan.
    fs: BTreeMap<u32, bool>,
    /// Referenced EH4 targets and their first metadata owner.
    eh4: BTreeMap<u32, u32>,
    /// Strong walked EH4 funclets and their lowest registration owner.
    funclets: BTreeMap<u32, u32>,
    /// Shared C++/EH4 record visits, including failed EH4 record reads.
    scope_visits: u64,
    /// Promotion rounds attempted, including the final no-work witness.
    rounds: usize,
    /// Largest dispatch prefix read; censored when the table is cut.
    max_table: usize,
    /// Unique dispatch starts cut by the shared 1024-entry allowance.
    table_cuts: BTreeSet<u32>,
    /// Last judgement counts for support, containment and recheck.
    demotions: [usize; 3],
    /// At most four lowest demotion RVAs for PE0374.
    demoted_examples: BTreeSet<u32>,
    /// Source SCCs resolved by the last containment pass.
    cycles: usize,
    /// Containers removed by the final support recheck.
    residue: usize,
    /// A shared global allowance stopped further discovery rounds.
    capped: bool,
    /// The promotion-round bound was reached without a witness.
    rounds_cut: bool,
    /// Library-only guards; last complete judgement survives a local cut.
    work: Rc<Work>,
    /// Scope records charged by pre-walk scans, split by route.
    scan_scope: [u64; 2],
    /// Referenced tables and anchored thunks sharing an RVA (not a cache key).
    cache_collisions: BTreeSet<u32>,
    /// Instructions which reference each EH4 table, for actionable refusals.
    scope_anchors: BTreeMap<u32, BTreeSet<u32>>,
    /// Peak per-walk fresh decode bytes, in the lab accounting.
    peak_walk: u64,
    /// Peak validated EH4 records in a single table.
    peak_scope_table: u32,
    /// Peak shared SCC work consumption over containment judgements.
    scc_used: u64,
    /// Largest applied 32*(V+E+1) SCC allowance.
    scc_limit: u64,
    /// A shared SCC pass actually refused more work, not just a peak count.
    scc_cut: bool,
    /// A record read was refused at the shared scope allowance.
    scope_cut: bool,
    /// A fresh decoder request was refused at the shared byte allowance.
    decode_cut: bool,
    /// Peak interval/group storage, without expanded owner pairs.
    peak_relation_entries: usize,
    /// Newly charged bytes attributed to each auxiliary decoder.
    auxiliary_bytes: BTreeMap<&'static str, u64>,
    /// Auxiliary instruction visits, including memo hits.
    auxiliary_visits: BTreeMap<&'static str, u64>,
    /// Initial metadata-scan scope visits by valid/refused record category.
    scan_spending: BTreeMap<&'static str, u64>,
    /// Named degraded reads, local cuts and summary accounting.
    diagnostics: Diagnostics,
}

fn decode(image: &PeImage, at: u32) -> Option<(Instruction, ConstantOffsets)> {
    if !image.is_code_rva(at) {
        return None;
    }
    let end = (at as usize).saturating_add(15).min(image.image().len());
    let bytes = image.image().get(at as usize..end)?;
    let mut decoder = Decoder::with_ip(
        32,
        &bytes,
        image.base().saturating_add(u64::from(at)),
        DecoderOptions::NONE,
    );
    let instruction = decoder.decode();
    (!instruction.is_invalid()).then(|| (instruction, decoder.get_constant_offsets(&instruction)))
}
fn near(image: &PeImage, i: &Facts) -> Option<u32> {
    if !matches!(i.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32) {
        return None;
    }
    i.near_branch_target()
        .checked_sub(image.base())
        .and_then(|n| u32::try_from(n).ok())
}
fn data(ranges: &[(u32, u32)], at: u32) -> bool {
    let i = ranges.partition_point(|r| r.0 <= at);
    i > 0 && at < ranges[i - 1].1
}

impl Engine<'_, '_, '_> {
    fn instruction(&mut self, at: u32) -> Option<(Facts, Offsets)> {
        if !self.work.instruction() {
            return None;
        }
        let id = self.decoded.id(at);
        self.charged(id, at)
    }
    /// The memo/budget gate and the shared charge of one instruction whose
    /// work unit was already taken; `id` is the decode entry of `at`.
    fn charged(&mut self, id: usize, at: u32) -> Option<(Facts, Offsets)> {
        let memo = self.decoded.memo(id);
        if !memo && self.budget.left < 15 {
            self.decode_cut = true;
            return None;
        }
        let facts = self.decoded.facts(id, || decode(self.image, at));
        #[cfg(any(test, rdex_x86_validation))]
        if self.validation_enabled {
            let raw = decode(self.image, at);
            assert_eq!(
                facts.len(),
                raw.map_or(0, |(i, _)| i.len()),
                "shadow raw decode length {at:#x}"
            );
            let expected = raw.map_or_else(Facts::invalid, |(i, o)| Facts::from_raw(i, o));
            assert_eq!(facts, expected, "cached decode facts {at:#x}");
        }
        if !memo {
            self.budget.charge(if facts.len() == 0 {
                15
            } else {
                facts.len() as u64
            });
            self.decoded.set_memo(id);
        }
        facts.result()
    }
    fn auxiliary(&mut self, at: u32, stage: &'static str) -> Option<(Facts, Offsets)> {
        let before = self.budget.decoded;
        let result = self.instruction(at);
        let bytes = self.budget.decoded - before;
        self.auxiliary_counts(stage, 1, bytes);
        result
    }
    fn auxiliary_counts(&mut self, stage: &'static str, visits: u64, bytes: u64) {
        *self.auxiliary_bytes.entry(stage).or_default() += bytes;
        *self.auxiliary_visits.entry(stage).or_default() += visits;
    }
    fn cxx_records(&mut self, table: u32) -> Vec<u32> {
        if !self.cxx.contains_key(&table) {
            let mut cut = false;
            let records = seh::func_info(
                self.image,
                &self.reloc,
                table,
                &mut self.scope_visits,
                &mut cut,
                self.checkpoint,
            );
            self.scope_cut |= cut;
            self.capped |= cut && self.scope_visits >= MAX_SCOPE_RECORDS_PER_IMAGE;
            self.cxx.insert(table, records);
        }
        let mut out = Vec::new();
        if let Some(records) = self.cxx.get(&table).and_then(Option::as_ref) {
            for &(_, target) in records {
                if self.stride.tick() {
                    break;
                }
                out.push(target);
            }
        }
        out
    }
    fn scope_records(&mut self, table: u32) -> Vec<u32> {
        if !self.scope.contains_key(&table) {
            let read = seh::eh4(
                self.image,
                &self.reloc,
                table,
                &mut self.scope_visits,
                self.checkpoint,
            );
            self.scope_cut |= read.cut;
            self.peak_scope_table = self.peak_scope_table.max(read.records);
            self.scope.insert(table, read);
        }
        self.scope
            .get(&table)
            .map(|r| r.targets.clone())
            .unwrap_or_default()
    }
    fn facts(&mut self) {
        let mut referenced = BTreeSet::new();
        // Iteration by the next key avoids a duplicate relocation-site vector.
        let mut cursor = None;
        loop {
            let site = match cursor {
                None => self.reloc.first().copied(),
                Some(at) => self
                    .reloc
                    .range((std::ops::Bound::Excluded(at), std::ops::Bound::Unbounded))
                    .next()
                    .copied(),
            };
            let Some(site) = site else { break };
            cursor = Some(site);
            if self.stride.tick() || self.budget.left < 15 || self.work.cut.get() {
                break;
            }
            if !self.image.is_code_rva(site) {
                continue;
            }
            let Some(table) = pointer(self.image, site) else {
                continue;
            };
            if !self.image.sections().iter().any(|s| {
                s.rva <= table && table < s.end_rva() && s.characteristics & 0xa000_0000 == 0
            }) {
                continue;
            }
            for delta in 1..=11 {
                if self.stride.tick() {
                    return;
                }
                let Some(at) = site.checked_sub(delta) else {
                    continue;
                };
                if let Some((_, off)) = self.auxiliary(at, "scan")
                    && off.immediate_size() == 4
                    && off.immediate_offset() as u32 == delta
                {
                    self.scope_anchors.entry(table).or_default().insert(at);
                    referenced.insert(table);
                    break;
                }
            }
        }
        for table in referenced {
            if self.stride.tick() {
                return;
            }
            let before = self.scope_visits;
            self.cxx_records(table);
            self.scan_scope[0] += self.scope_visits - before;
            let category = if self.cxx.get(&table).is_some_and(Option::is_some) {
                "cpp_valid"
            } else {
                "cpp_refused"
            };
            *self.scan_spending.entry(category).or_default() += self.scope_visits - before;
            let before = self.scope_visits;
            let targets = self.scope_records(table);
            self.scan_scope[1] += self.scope_visits - before;
            let valid = self
                .scope
                .get(&table)
                .map_or(0, |read| u64::from(read.records));
            *self.scan_spending.entry("eh4_valid_records").or_default() += valid;
            *self
                .scan_spending
                .entry("eh4_failed_record_reads")
                .or_default() += self.scope_visits - before - valid;
            for target in targets {
                if self.stride.tick() {
                    return;
                }
                self.eh4.entry(target).or_insert(table);
            }
        }
    }
    fn touches_fs(&mut self, start: u32) -> bool {
        if let Some(&yes) = self.fs.get(&start) {
            return yes;
        }
        let mut at = start;
        let mut yes = false;
        for _ in 0..64 {
            if self.stride.tick() {
                break;
            }
            let Some((i, _)) = self.auxiliary(at, "touches_fs") else {
                break;
            };
            if i.segment_prefix() == Register::FS && i.memory_displacement64() == 0 {
                yes = true;
                break;
            }
            if !matches!(
                i.flow_control(),
                FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall
            ) {
                break;
            }
            let Some(next) = at.checked_add(i.len() as u32) else {
                break;
            };
            at = next;
        }
        self.fs.insert(start, yes);
        yes
    }
    fn is_iat(&mut self, slot: u32) -> bool {
        if self.iat.is_none() {
            let mut ranges = Vec::new();
            match crate::loader_written::loader_written_ranges_with(self.image, self.checkpoint) {
                Ok(read) => {
                    for range in read {
                        if self.stride.tick() {
                            break;
                        }
                        if matches!(
                            range.kind,
                            crate::loader_written::LoaderWrittenKind::Iat
                                | crate::loader_written::LoaderWrittenKind::DelayIat
                        ) {
                            ranges.push((range.rva, range.rva.saturating_add(range.len)));
                        }
                    }
                }
                Err(error) => self.diagnostics.push(Refusal::degraded(
                    "x86 IAT evidence",
                    format!("loader_written failed; R4 cannot judge IAT membership: {error}"),
                    diagnostics::FUNCTION_MAP_SOURCE_REFUSED,
                )),
            }
            self.iat = Some(super::discovery::merged_under(ranges, self.checkpoint));
        }
        self.iat.as_ref().is_some_and(|ranges| data(ranges, slot))
    }
    fn anchored(&mut self, at: u32, i: &Facts, off: &Offsets) -> (Vec<u32>, bool) {
        if i.mnemonic() != Mnemonic::Push || off.immediate_size() != 4 {
            return (Vec::new(), false);
        }
        let site = at.saturating_add(off.immediate_offset() as u32);
        if !self.reloc.contains(&site) {
            return (Vec::new(), false);
        }
        let Some(target) = pointer(self.image, site) else {
            return (Vec::new(), false);
        };
        let next = at.saturating_add(i.len() as u32);
        if self.image.is_code_rva(target) && self.touches_fs(next) {
            if let Some(targets) = self.anchors.get(&target) {
                return (targets.clone(), true);
            }
            let mut targets = Vec::new();
            if let Some(thunk) =
                crate::pe_cxx_eh::x86_eh_thunk(&self.image.as_memory(), self.image.base(), target)
            {
                let mov = target.saturating_add(thunk.mov_offset as u32);
                if self.scope.contains_key(&target) {
                    self.cache_collisions.insert(target);
                }
                // Match the oracle's relocation gate and auxiliary decode charge.
                if self.reloc.contains(&mov.saturating_add(1))
                    && self.auxiliary(mov, "anchored_mov").is_some_and(|(i, off)| {
                        i.mnemonic() == Mnemonic::Mov
                            && i.op0_register() == Register::EAX
                            && off.immediate_size() == 4
                            && off.immediate_offset() == 1
                    })
                {
                    targets = self.cxx_records(thunk.func_info_rva);
                }
            }
            self.anchors.insert(target, targets.clone());
            return (targets, true);
        }
        if !self.image.sections().iter().any(|s| {
            s.rva <= target && target < s.end_rva() && s.characteristics & 0xa000_0000 == 0
        }) {
            return (Vec::new(), false);
        }
        let Some((following, offsets)) = self.auxiliary(next, "following") else {
            return (Vec::new(), false);
        };
        let callee = if following.flow_control() == FlowControl::Call {
            near(self.image, &following)
        } else if following.mnemonic() == Mnemonic::Push
            && offsets.immediate_size() == 4
            && self
                .reloc
                .contains(&(next.saturating_add(offsets.immediate_offset() as u32)))
        {
            pointer(
                self.image,
                next.saturating_add(offsets.immediate_offset() as u32),
            )
        } else {
            None
        };
        if callee.is_some_and(|c| self.touches_fs(c)) {
            self.scope_anchors.entry(target).or_default().insert(at);
            if self.anchors.contains_key(&target) {
                self.cache_collisions.insert(target);
            }
            (self.scope_records(target), false)
        } else {
            (Vec::new(), false)
        }
    }
    fn propose(&mut self, owner: u32, target: u32, site: u32) {
        if !self.image.is_code_rva(target) {
            return;
        }
        if !self.nodes.contains_key(&target) && self.nodes.len() >= self.budget.candidate_limit {
            self.capped = true;
            self.budget.candidates_capped = true;
            return;
        }
        let node = self.nodes.get_or_insert(target);
        if node.table {
            return;
        }
        self.first_sites
            .entry(target)
            .and_modify(|old| *old = (*old).min(site))
            .or_insert(site);
        if let Some(&owner) = self.eh4.get(&target) {
            node.reason = Some(Reason::ScopeFunclet { owner });
            node.rule = Some("R2");
            return;
        }
        if let Some((i, _)) = self.auxiliary(target, "R3")
            && i.mnemonic() == Mnemonic::Jmp
            && i.len() == 5
            && let Some(destination) = near(self.image, &i)
        {
            if let Some(node) = self.nodes.get_mut(&target) {
                node.reason = Some(Reason::JumpThunkTarget {
                    target: destination,
                });
                node.rule = Some("R3");
            }
            return;
        }
        self.proposals.push(Proposal {
            owner,
            target,
            cut: false,
        });
    }

    fn walk(&mut self, start: u32, known: &BTreeSet<u32>) -> Body {
        let mut body = Body::default();
        let first_proposal = self.proposals.len();
        // tail-owned, after-call ownership, call-fall history, entry strength.
        let mut pending = vec![(start, false, false, false, true)];
        self.walk_generation += 1;
        let generation = self.walk_generation;
        #[cfg(any(test, rdex_x86_validation))]
        let mut expected_visited = BTreeMap::<u32, u16>::new();
        let mut geometry = std::mem::take(&mut self.walk_geometry);
        geometry.clear();
        let mut local = 0u64;
        while let Some((mut at, mut tail, mut weak, mut after_call, mut strong)) = pending.pop() {
            loop {
                if self.stride.tick() {
                    body.cut = true;
                    break;
                }
                if at != start && self.nodes.get(&at).is_some_and(|n| n.table) {
                    break;
                }
                if data(&self.data, at) || !self.image.is_code_rva(at) {
                    break;
                }
                let index = usize::from(tail) * 8
                    + usize::from(weak) * 4
                    + usize::from(after_call) * 2
                    + usize::from(!strong);
                const DOMINATES: [u16; 16] = [
                    1, 3, 5, 15, 17, 51, 85, 255, 257, 771, 1285, 3855, 4369, 13107, 21845, 65535,
                ];
                let visit = self
                    .decoded
                    .visit(at, generation, DOMINATES[index], 1 << index);
                #[cfg(any(test, rdex_x86_validation))]
                if self.validation_enabled {
                    let seen = expected_visited.entry(at).or_default();
                    let expected = *seen & DOMINATES[index] == 0;
                    assert_eq!(
                        visit.is_some(),
                        expected,
                        "shadow visited generation {at:#x}"
                    );
                    if let Some((fresh, _)) = visit {
                        assert_eq!(fresh, *seen == 0, "shadow fresh visit {at:#x}");
                        *seen |= 1 << index;
                    }
                }
                let Some((fresh, visit_id)) = visit else {
                    break;
                };
                if fresh
                    && (local + 15 > u64::from(MAX_FUNCTION_DECODE_BYTES) || self.budget.left < 15)
                {
                    body.cut = true;
                    if self.budget.left < 15 {
                        self.budget.walks_not_made += 1;
                    } else {
                        self.budget.long_walks += 1;
                    }
                    break;
                }
                // One entry lookup per visit: the visit's id also holds the
                // decode facts and the round memo stamp.
                let decoded = if self.work.instruction() {
                    self.charged(visit_id, at)
                } else {
                    None
                };
                let Some((i, offsets)) = decoded else {
                    // A work refusal is a local cut even where another walk
                    // memoised this address in the same round.
                    if self.work.cut.get() {
                        body.cut = true;
                    } else if self.decoded.memo(visit_id) {
                        if strong {
                            body.bad(at, "R6(a)");
                        }
                    } else {
                        body.cut = true;
                    }
                    break;
                };
                let len = i.len() as u32;
                if fresh {
                    local += u64::from(len);
                }
                let Some(next) = at.checked_add(len) else {
                    body.bad(at, "R6(a)");
                    break;
                };
                let mut inconsistent = false;
                let reloc_lo = at.saturating_sub(3);
                let reloc_mask = self.bits.relocation_window(reloc_lo, next);
                for site in reloc_lo..next {
                    if reloc_mask & (1 << (site - reloc_lo)) == 0 {
                        continue;
                    }
                    if !(site == at.saturating_add(offsets.immediate_offset() as u32)
                        && offsets.immediate_size() == 4)
                        && !(site == at.saturating_add(offsets.displacement_offset() as u32)
                            && offsets.displacement_size() == 4)
                    {
                        inconsistent = true;
                        break;
                    }
                }
                if inconsistent {
                    // S2 proposes only at calls: every call resets the local
                    // R9 region, so it contains no outstanding proposals.
                    if !after_call {
                        body.bad(at, "R9");
                    }
                    break;
                }
                let flags = len as u8 | if weak { 0x20 } else { 0x10 };
                let geometry_index = self.decoded.geometry(visit_id);
                if geometry_index == u32::MAX && geometry.len() == geometry.capacity() {
                    let capacity = geometry.capacity().max(2).saturating_mul(2);
                    if !self.work.walk_storage(capacity) {
                        body.cut = true;
                        break;
                    }
                    geometry.reserve_exact(capacity - geometry.len());
                }
                if geometry_index == u32::MAX {
                    self.decoded.set_geometry(visit_id, geometry.len());
                    geometry.push((at, flags));
                } else {
                    geometry[geometry_index as usize].1 |= flags;
                }
                body.cover(at, next, tail, weak);
                if i.mnemonic() == Mnemonic::Hlt {
                    break;
                }
                let (funclets, cxx) = self.anchored(at, &i, &offsets);
                for target in funclets {
                    if self.stride.tick() {
                        body.cut = true;
                        break;
                    }
                    if !cxx {
                        self.judgement.pending.push(target);
                        self.funclets
                            .entry(target)
                            .and_modify(|old| *old = (*old).min(start))
                            .or_insert(start);
                    }
                    pending.push((target, false, false, false, false));
                }
                match i.flow_control() {
                    FlowControl::Call => {
                        if let Some(target) = near(self.image, &i)
                            .filter(|t| *t != next && self.image.is_code_rva(*t))
                        {
                            self.propose(start, target, at);
                        }
                        weak = true;
                        after_call = true;
                        strong = false;
                        at = next;
                    }
                    FlowControl::IndirectCall => {
                        weak = true;
                        after_call = true;
                        strong = false;
                        at = next;
                    }
                    FlowControl::ConditionalBranch => {
                        if let Some(target) = near(self.image, &i) {
                            pending.push((target, tail, weak, after_call, false));
                        }
                        strong = false;
                        at = next;
                    }
                    FlowControl::UnconditionalBranch => {
                        let Some(target) = near(self.image, &i) else {
                            break;
                        };
                        if i.len() == 5 {
                            if known.contains(&target) {
                                break;
                            }
                            tail = true;
                        }
                        pending.push((target, tail, weak, after_call, false));
                        break;
                    }
                    FlowControl::IndirectBranch => {
                        let site = at.saturating_add(offsets.displacement_offset() as u32);
                        if i.memory_index_scale() == 4
                            && i.memory_index() != Register::None
                            && i.memory_base() == Register::None
                            && offsets.displacement_size() == 4
                            && self.reloc.contains(&site)
                            && let Some(table) = pointer(self.image, site)
                        {
                            self.tables_seen.insert(table);
                            let mut entries = 0;
                            for n in 0..MAX_X86_JUMP_TABLE_ENTRIES {
                                if self.stride.tick() || !self.work.relation() {
                                    body.cut = true;
                                    break;
                                }
                                let Some(slot) = table.checked_add(4 * n as u32) else {
                                    break;
                                };
                                let target = *self.tables.entry(slot).or_insert_with(|| {
                                    self.table_slot_reads += 1;
                                    self.reloc
                                        .contains(&slot)
                                        .then(|| {
                                            pointer(self.image, slot)
                                                .filter(|&at| self.image.is_code_rva(at))
                                        })
                                        .flatten()
                                });
                                let Some(target) = target else {
                                    break;
                                };
                                entries += 1;
                                if self.table_slots.insert(slot) {
                                    self.judgement.data_slots.push(slot);
                                }
                                pending.push((target, false, weak, after_call, false));
                            }
                            self.max_table = self.max_table.max(entries);
                            if entries == MAX_X86_JUMP_TABLE_ENTRIES
                                && table.checked_add(4 * entries as u32).is_some_and(|slot| {
                                    self.reloc.contains(&slot)
                                        && pointer(self.image, slot)
                                            .is_some_and(|r| self.image.is_code_rva(r))
                                })
                            {
                                self.table_cuts.insert(table);
                                body.cut = true;
                            }
                        }
                        break;
                    }
                    FlowControl::Next | FlowControl::XbeginXabortXend => at = next,
                    FlowControl::Return | FlowControl::Interrupt | FlowControl::Exception => break,
                }
            }
            if body.cut {
                break;
            }
        }
        // Immutable bytes give one length per address. OR the path strength
        // flags exactly as the previous BTreeMap did, in the same RVA order.
        geometry.sort_unstable_by_key(|&(at, _)| at);
        let mut kept = 0;
        for index in 0..geometry.len() {
            let (at, flags) = geometry[index];
            if kept != 0 && geometry[kept - 1].0 == at {
                geometry[kept - 1].1 |= flags;
            } else {
                geometry[kept] = (at, flags);
                kept += 1;
            }
        }
        geometry.truncate(kept);
        let mut previous_end = None;
        for &(at, flags) in &geometry {
            if self.stride.tick() {
                body.cut = true;
                break;
            }
            let end = at.saturating_add(u32::from(flags & 15));
            if flags & 0x10 != 0 && body.self_bad.is_none() {
                if previous_end.is_some_and(|old| old > at) {
                    body.self_bad = Some(at);
                }
                previous_end = Some(end);
            }
            body.code.starts.push(at);
            body.code.flags.push(flags);
            if flags & 0x10 != 0 {
                body.strong.starts.push(at);
                body.strong.flags.push(flags);
            }
        }
        self.peak_walk = self.peak_walk.max(local);
        body.bytes = local;
        if body.cut {
            for proposal in &mut self.proposals[first_proposal..] {
                if self.stride.tick() {
                    break;
                }
                proposal.cut = true;
            }
        }
        geometry.clear();
        self.walk_geometry = geometry;
        body
    }

    #[cfg(any(test, rdex_x86_validation))]
    fn state(&mut self) -> Vec<(u32, Node)> {
        #[cfg(any(test, rdex_x86_validation))]
        let clock = self.round_profile.clock();
        let mut out = Vec::new();
        for (&at, node) in &self.nodes {
            if self.stride.tick() {
                break;
            }
            out.push((at, node.clone()));
        }
        #[cfg(any(test, rdex_x86_validation))]
        self.round_profile.finish(Phase::State, clock);
        out
    }

    /// Rejudge proposals against immutable published facts, then resolve support,
    /// containment and support again. A returned address needs its first walk.
    fn judge(&mut self) -> Vec<u32> {
        let mut pc = self.profile.clock();
        #[cfg(any(test, rdex_x86_validation))]
        let clock = self.round_profile.clock();
        if !self
            .support
            .sync(&self.proposals, &self.nodes, &mut self.stride, &self.work)
        {
            return Vec::new();
        }
        self.judgement
            .prepare(&self.nodes, &mut self.support, &mut self.stride);
        #[cfg(any(test, rdex_x86_validation))]
        self.round_profile.finish(Phase::Evidence, clock);
        self.profile.part("sync", &mut pc);
        #[cfg(any(test, rdex_x86_validation))]
        let clock = self.round_profile.clock();
        // Each node's local judgement is independent of every other node's.
        // A node neither dirty nor edited since the last pass already holds
        // what this pass would restore, so only those two journals are read.
        let mut ids = self.nodes.drain(nodes::REASON);
        ids.extend(self.support.take_dirty());
        ids.sort_unstable();
        ids.dedup();
        for id in ids {
            if self.stride.tick() {
                break;
            }
            let at = self.nodes.address(id);
            self.nodes.edit(id, |node| {
                if node.table || matches!(node.reason, Some(Reason::JumpThunkTarget { .. })) {
                    return;
                }
                if !self.support.dirty[id] {
                    let previous_call = node.call;
                    *node = self.judgement.local[id]
                        .as_ref()
                        .expect("unchanged local judgement")
                        .clone();
                    if !self.support.evidence[id] {
                        node.call = previous_call;
                    }
                    return;
                }
                node.reason = self
                    .bodies
                    .get(&at)
                    .and_then(|b| b.self_bad)
                    .map(|at| Reason::BodyInconsistent { at })
                    .or_else(|| {
                        self.eh4
                            .get(&at)
                            .copied()
                            .map(|owner| Reason::ScopeFunclet { owner })
                    })
                    .or_else(|| data(&self.data, at).then_some(Reason::Data))
                    .or_else(|| {
                        self.funclets
                            .get(&at)
                            .copied()
                            .map(|owner| Reason::ScopeFunclet { owner })
                    })
                    .or_else(|| {
                        self.bodies.get(&at).and_then(|b| {
                            b.bad
                                .map(|at| Reason::BodyInconsistent { at })
                                .or_else(|| b.cut.then_some(Reason::NotJudged))
                        })
                    })
                    .or_else(|| {
                        (!self.support.evidence[id] && self.support.rejected[id])
                            .then_some(Reason::NotJudged)
                    });
                node.rule = node.reason.and_then(|reason| match reason {
                    Reason::BodyInconsistent { .. } => self.bodies.get(&at).and_then(|b| {
                        if b.self_bad.is_some() {
                            Some("R6(b)")
                        } else {
                            b.bad_rule
                        }
                    }),
                    other => reason_rule(other),
                });
                node.accepted = node.reason.is_none() && self.support.evidence[id];
                if self.support.evidence[id] {
                    node.call = true;
                }
                self.judgement.local[id] = Some(node.clone());
                self.support.dirty[id] = false;
            });
        }
        // This pass's own edits are exactly the restored or recomputed state.
        self.nodes.drain(nodes::REASON);
        #[cfg(any(test, rdex_x86_validation))]
        self.round_profile.finish(Phase::Reason, clock);
        self.profile.part("reason", &mut pc);
        #[cfg(any(test, rdex_x86_validation))]
        let clock = self.round_profile.clock();
        self.r4();
        #[cfg(any(test, rdex_x86_validation))]
        self.round_profile.finish(Phase::R4, clock);
        self.profile.part("r4", &mut pc);
        #[cfg(any(test, rdex_x86_validation))]
        let clock = self.round_profile.clock();
        self.nodes.set_viable(&mut self.stride);
        #[cfg(any(test, rdex_x86_validation))]
        self.round_profile.finish(Phase::Viable, clock);
        self.profile.part("viable", &mut pc);
        self.demote();
        let mut pc = self.profile.clock();
        #[cfg(any(test, rdex_x86_validation))]
        let phase_clock = self.round_profile.clock();
        self.views
            .refresh(&mut self.nodes, &self.bodies, &mut self.stride);
        let next = self.views.next.iter().copied().collect();
        #[cfg(any(test, rdex_x86_validation))]
        self.round_profile.finish(Phase::Next, phase_clock);
        self.profile.part("next", &mut pc);
        next
    }

    /// Three ordered passes: rooted support, implicit containment/SCC selection,
    /// then support recheck. Complete decisions are frozen on a local work cut.
    fn demote(&mut self) {
        self.demotions = [0; 3];
        self.demoted_examples.clear();
        self.residue = 0;
        // `cycles` is assigned only from a complete selection below; a cut
        // round keeps the last complete value.
        #[cfg(any(test, rdex_x86_validation))]
        let clock = self.round_profile.clock();
        #[cfg(any(test, rdex_x86_validation))]
        self.round_profile.finish(Phase::SupportGraph, clock);
        let mut pc = self.profile.clock();
        #[cfg(any(test, rdex_x86_validation))]
        let clock = self.round_profile.clock();
        self.demotions[0] += self.support.apply(
            &mut self.nodes,
            &mut self.demoted_examples,
            &mut self.stride,
        );
        #[cfg(any(test, rdex_x86_validation))]
        self.round_profile.finish(Phase::Support1, clock);
        self.profile.part("support1", &mut pc);
        #[cfg(any(test, rdex_x86_validation))]
        let phase_clock = self.round_profile.clock();
        if !self
            .views
            .refresh(&mut self.nodes, &self.bodies, &mut self.stride)
        {
            return;
        }
        let mut live = std::mem::take(&mut self.views.live);
        let relation_changes = self.views.relation_changes(&self.nodes, &self.bodies);
        #[cfg(any(test, rdex_x86_validation))]
        self.round_profile.finish(Phase::LiveTables, phase_clock);
        self.profile.part("views", &mut pc);
        let clock = self.profile.clock();
        let mut graph = self
            .relations
            .take()
            .unwrap_or_else(|| Relations::empty(self.work.clone(), self.checkpoint));
        graph.sync_changed(&self.nodes, &self.bodies, &relation_changes);
        let duration = elapsed(clock);
        self.profile.build += duration;
        #[cfg(any(test, rdex_x86_validation))]
        self.round_profile.add(Phase::Relations, duration);
        self.peak_relation_entries = self
            .peak_relation_entries
            .max(self.work.entries_peak.get() as usize);
        if self.work.cut.get() || self.checkpoint.was_cancelled() {
            // A cancelled or locally bounded sync must never publish its prefix.
            graph.release();
            self.relations = None;
            return;
        }
        self.peak_relation_entries = self.peak_relation_entries.max(graph.entries());
        #[cfg(any(test, rdex_x86_validation))]
        let phase_clock = self.round_profile.clock();
        #[cfg(any(test, rdex_x86_validation))]
        if self.round_profile.clock().is_some() {
            self.round_profile.components = graph.component_diagnostic(&live);
        }
        #[cfg(any(test, rdex_x86_validation))]
        self.round_profile.finish(Phase::Diagnostics, phase_clock);
        #[cfg(any(test, rdex_x86_validation))]
        let graph = validation::CheckedGraph::new(graph, &self.nodes, &self.bodies, self.rounds);
        let clock = self.profile.clock();
        let selection = self.components.select(
            &live,
            &graph,
            &self.views.tables,
            &relation_changes,
            self.checkpoint,
        );
        #[cfg(any(test, rdex_x86_validation))]
        if let Some(object) = self.round_profile.components.as_object_mut() {
            object.insert("scc_used".into(), selection.scc_used.into());
            object.insert("scc_limit".into(), selection.scc_limit.into());
        }

        let duration = elapsed(clock);
        self.profile.select += duration;
        #[cfg(any(test, rdex_x86_validation))]
        self.round_profile.add(Phase::Select, duration);
        #[cfg(any(test, rdex_x86_validation))]
        {
            let proof_clock = self.round_profile.clock();
            graph.compare_selection(&selection, &live, &self.views.tables);
            self.round_profile.finish(Phase::Shadow, proof_clock);
        }
        #[cfg(any(test, rdex_x86_validation))]
        let phase_clock = self.round_profile.clock();
        // A locally cut or cancelled selection publishes nothing: not its
        // decisions, not its SCC accounting, not its cycle count. The
        // accounting is published only once the whole pass finished uncut.
        if self.work.cut.get() || self.checkpoint.was_cancelled() {
            self.relations = Some(retained_graph(graph));
            return;
        }
        let accounting = (
            selection.scc_used,
            selection.scc_limit,
            !selection.pending.is_empty() && selection.scc_used == selection.scc_limit,
            selection.cycles,
        );
        let demoted = selection.demoted;
        if !selection.pending.is_empty() {
            self.capped = true;
            for at in selection.pending {
                live.remove(&at);
                if self.stride.tick() {
                    self.relations = Some(retained_graph(graph));
                    return;
                }
                if let Some(n) = self.nodes.get_mut(&at)
                    && !n.table
                {
                    n.accepted = false;
                    n.reason = Some(Reason::NotJudged);
                    n.rule = Some("R7");
                }
            }
        }
        #[cfg(any(test, rdex_x86_validation))]
        self.round_profile
            .finish(Phase::SelectMetadata, phase_clock);
        let mut pc = self.profile.clock();
        #[cfg(any(test, rdex_x86_validation))]
        let phase_clock = self.round_profile.clock();
        for at in demoted.keys() {
            live.remove(at);
        }
        #[cfg(any(test, rdex_x86_validation))]
        self.round_profile.finish(Phase::Survivors, phase_clock);
        #[cfg(any(test, rdex_x86_validation))]
        let phase_clock = self.round_profile.clock();
        for (&target, &owner) in &demoted {
            if self.stride.tick() {
                self.relations = Some(retained_graph(graph));
                return;
            }
            let reason = self.views.best(
                target,
                owner,
                &live,
                || graph.incoming(target),
                |container| graph.cause(container, target),
            );
            if let Some(n) = self.nodes.get_mut(&target) {
                n.accepted = false;
                n.reason = Some(reason);
                n.rule = if matches!(n.reason, Some(Reason::BodyInconsistent { .. })) {
                    Some("R6(b)")
                } else {
                    n.reason.and_then(reason_rule)
                };
                self.demotions[1] += 1;
                self.demoted_examples.insert(target);
                if self.demoted_examples.len() > 4 {
                    self.demoted_examples.pop_last();
                }
            }
        }
        #[cfg(any(test, rdex_x86_validation))]
        self.round_profile.finish(Phase::BestCause, phase_clock);
        self.profile.part("best", &mut pc);
        #[cfg(any(test, rdex_x86_validation))]
        let phase_clock = self.round_profile.clock();
        self.views.live = live;
        #[cfg(any(test, rdex_x86_validation))]
        self.round_profile.finish(Phase::Before, phase_clock);
        #[cfg(any(test, rdex_x86_validation))]
        let clock = self.round_profile.clock();
        self.demotions[2] += self.support.apply(
            &mut self.nodes,
            &mut self.demoted_examples,
            &mut self.stride,
        );
        #[cfg(any(test, rdex_x86_validation))]
        self.round_profile.finish(Phase::Support2, clock);
        self.profile.part("support2", &mut pc);
        #[cfg(any(test, rdex_x86_validation))]
        let phase_clock = self.round_profile.clock();
        // Exactly the owners accepted before support2 and demoted by it.
        // No enumeration of every graph key and no pre-pass full snapshot.
        for &owner in &self.support.demoted {
            if self.stride.tick() {
                self.relations = Some(retained_graph(graph));
                return;
            }
            for target in graph.targets(owner) {
                if self.stride.tick() {
                    self.relations = Some(retained_graph(graph));
                    return;
                }
                self.residue += usize::from(!self.nodes.get(&target).is_some_and(|n| n.accepted));
            }
        }
        #[cfg(any(test, rdex_x86_validation))]
        self.round_profile.finish(Phase::Residue, phase_clock);
        self.profile.part("residue", &mut pc);
        if !self.work.cut.get() && !self.checkpoint.was_cancelled() {
            let (used, limit, cut, cycles) = accounting;
            if u128::from(used) * u128::from(self.scc_limit.max(1))
                >= u128::from(self.scc_used) * u128::from(limit.max(1))
            {
                self.scc_used = used;
                self.scc_limit = limit;
            }
            self.scc_cut |= cut;
            self.cycles = cycles;
        }
        self.relations = Some(retained_graph(graph));
    }
}

#[cfg(test)]
fn containment(
    live: &BTreeSet<u32>,
    graph: &BTreeMap<u32, BTreeSet<u32>>,
    tables: &BTreeSet<u32>,
    checkpoint: &Checkpoint<'_>,
) -> (BTreeMap<u32, u32>, usize, BTreeSet<u32>) {
    let result = relations::select(live, graph, tables, checkpoint);
    let frozen = validation::frozen_selection(live, graph, tables, checkpoint);
    assert_eq!(
        (
            &result.demoted,
            result.cycles,
            &result.pending,
            result.scc_used,
            result.scc_limit
        ),
        (
            &frozen.demoted,
            frozen.cycles,
            &frozen.pending,
            frozen.scc_used,
            frozen.scc_limit
        ),
        "hand graph fixture against frozen 21136b05 selection"
    );

    (result.demoted, result.cycles, result.pending)
}

fn reason_rule(reason: Reason) -> Option<&'static str> {
    match reason {
        Reason::NoRelocations | Reason::MachineNotI386 => None,
        Reason::Unproven | Reason::ProposerDemoted { .. } => Some("support/domain"),
        Reason::InsideBody { .. } | Reason::Data => Some("R1"),
        Reason::ScopeFunclet { .. } => Some("R2"),
        Reason::JumpThunkTarget { .. } => Some("R3"),
        Reason::ImportThunk { .. } => Some("R4"),
        Reason::Overlap { .. } => Some("R5"),
        Reason::BodyInconsistent { .. } => None,
        Reason::NotJudged => Some("R7"),
        Reason::NotInGuardTable => Some("R8"),
    }
}

pub(super) fn discover(
    image: &PeImage,
    known: &BTreeSet<u32>,
    budget: &mut Budget,
    checkpoint: &Checkpoint<'_>,
) -> Output {
    discover_ordered(image, known, budget, checkpoint, false)
}

fn discover_ordered(
    image: &PeImage,
    known: &BTreeSet<u32>,
    budget: &mut Budget,
    checkpoint: &Checkpoint<'_>,
    reverse: bool,
) -> Output {
    discover_with_work(
        image,
        known,
        budget,
        checkpoint,
        reverse,
        Rc::new(Work::new()),
        0,
    )
}

fn discover_with_work(
    image: &PeImage,
    known: &BTreeSet<u32>,
    budget: &mut Budget,
    checkpoint: &Checkpoint<'_>,
    reverse: bool,
    work: Rc<Work>,
    initial_scope: u64,
) -> Output {
    let total_clock = std::env::var_os("RDEX_X86_PROFILE").map(|_| Instant::now());
    let mut stride = checkpoint.stride(cancel::PER_ITEM);
    let mut nodes = Nodes::default();
    for &at in known {
        if stride.tick() {
            break;
        }
        nodes.insert(
            at,
            Node {
                table: true,
                accepted: true,
                ..Node::default()
            },
        );
    }
    let mut reloc = BTreeSet::new();
    let read = relocation_blocks(image);
    let readable = read.is_ok();
    let (blocks, notes) = read.unwrap_or_default();
    let degraded = notes
        .iter()
        .any(|n| Refusal::from(n.clone()).severity >= diagnostics::Severity::Degraded);
    for block in blocks {
        for (kind, offset) in block.entries {
            if stride.tick() {
                break;
            }
            if kind == 3
                && let Some(site) = block.page_rva.checked_add(u32::from(offset))
            {
                reloc.insert(site);
            }
        }
    }
    let has_reloc = readable
        && !degraded
        && !image.relocations_are_stripped()
        && image.data_directory(5).is_some()
        && !reloc.is_empty();
    let mut bits = Bits::new(image, checkpoint);
    for &site in &reloc {
        if stride.tick() {
            break;
        }
        bits.set(site);
    }
    let mut e = Engine {
        #[cfg(any(test, rdex_x86_validation))]
        round_profile: validation::RoundProfile::new(),
        #[cfg(any(test, rdex_x86_validation))]
        validation_enabled: validation::shadow_enabled(),
        relations: None,
        profile: Profile {
            enabled: total_clock.is_some(),
            ..Profile::default()
        },
        image,
        checkpoint,
        stride,
        budget,
        nodes,
        views: Views::default(),
        decoded: Decoded::default(),
        walk_generation: 0,
        components: Components::default(),
        support: Support::default(),
        judgement: Judgement::default(),
        entries: r4::Entries::default(),
        walk_geometry: Vec::new(),
        root_count: known.len(),
        #[cfg(rdex_x86_validation)]
        validation_residue: 0,
        bodies: BTreeMap::new(),
        proposals: Vec::new(),
        first_sites: BTreeMap::new(),
        reloc,
        has_reloc,
        bits,
        data: Vec::new(),
        table_slots: BTreeSet::new(),
        tables: HashMap::new(),
        tables_seen: BTreeSet::new(),
        table_slot_reads: 0,
        iat: None,
        scope: BTreeMap::new(),
        cxx: BTreeMap::new(),
        anchors: BTreeMap::new(),
        fs: BTreeMap::new(),
        eh4: BTreeMap::new(),
        funclets: BTreeMap::new(),
        scope_visits: initial_scope,
        rounds: 0,
        max_table: 0,
        table_cuts: BTreeSet::new(),
        demotions: [0; 3],
        demoted_examples: BTreeSet::new(),
        cycles: 0,
        residue: 0,
        capped: false,
        rounds_cut: false,
        work,
        scan_scope: [0; 2],
        cache_collisions: BTreeSet::new(),
        scope_anchors: BTreeMap::new(),
        peak_walk: 0,
        peak_scope_table: 0,
        scc_used: 0,
        scc_limit: 0,
        scc_cut: false,
        scope_cut: false,
        decode_cut: false,
        peak_relation_entries: 0,
        auxiliary_bytes: BTreeMap::new(),
        auxiliary_visits: BTreeMap::new(),
        scan_spending: BTreeMap::new(),
        diagnostics: Diagnostics::new(),
    };
    e.facts();
    let mut pending = Vec::new();
    for &at in known {
        if e.stride.tick() {
            break;
        }
        pending.push(at);
    }
    let mut converged = false;
    for round in 0..MAX_X86_PROMOTION_ROUNDS {
        if checkpoint.poll() || e.budget.left < 15 || e.work.cut.get() {
            break;
        }
        #[cfg(any(test, rdex_x86_validation))]
        e.round_profile.reset();
        #[cfg(any(test, rdex_x86_validation))]
        let proposals_before = e.proposals.len();
        #[cfg(any(test, rdex_x86_validation))]
        let phase_clock = e.round_profile.clock();
        e.rounds = round + 1;
        if round != 0 {
            // One stamp advance expires the shared per-round decode memo.
            // Slot contents are immutable; keep positive and negative cache
            // entries across rounds, unlike that memo.
            e.decoded.next_round();
        }
        e.nodes.begin();
        #[cfg(any(test, rdex_x86_validation))]
        let before = e.state();
        #[cfg(any(test, rdex_x86_validation))]
        e.round_profile.finish(Phase::RoundBegin, phase_clock);
        #[cfg(any(test, rdex_x86_validation))]
        let phase_clock = e.round_profile.clock();
        e.views.refresh(&mut e.nodes, &e.bodies, &mut e.stride);
        let boundaries = std::mem::take(&mut e.views.boundaries);
        #[cfg(any(test, rdex_x86_validation))]
        e.round_profile.finish(Phase::Boundaries, phase_clock);
        #[cfg(any(test, rdex_x86_validation))]
        let phase_clock = e.round_profile.clock();
        #[cfg(any(test, rdex_x86_validation))]
        e.round_profile.finish(Phase::Settled, phase_clock);
        let had_walks = !pending.is_empty();
        if reverse {
            pending.reverse();
        }
        let clock = e.profile.clock();
        let round_walks = std::mem::take(&mut pending);
        for &at in &round_walks {
            if e.stride.tick() {
                break;
            }
            #[cfg(any(test, rdex_x86_validation))]
            {
                e.round_profile.walks += 1;
            }
            let body = e.walk(at, &boundaries);
            debug_assert!(
                !e.bodies.contains_key(&at),
                "a body is walked once: {at:#x}"
            );
            e.bodies.insert(at, body);
            e.views.body_added(&mut e.nodes, at);
            e.judgement.pending.push(at);
            if e.work.cut.get() {
                break;
            }
        }
        e.views.boundaries = boundaries;
        let duration = elapsed(clock);
        e.profile.walk += duration;
        #[cfg(any(test, rdex_x86_validation))]
        e.round_profile.add(Phase::Walk, duration);
        #[cfg(any(test, rdex_x86_validation))]
        let clock = e.round_profile.clock();
        let mut pc = e.profile.clock();
        // Slots only accumulate, and every new one is journaled for the next
        // judgement: without one, the published intervals are unchanged.
        if !e.judgement.data_slots.is_empty() {
            let mut marks = Vec::new();
            for &slot in &e.table_slots {
                if e.stride.tick() {
                    break;
                }
                marks.push((slot, slot.saturating_add(4)));
            }
            e.data = super::discovery::merged_under(marks, checkpoint);
        }
        #[cfg(any(test, rdex_x86_validation))]
        e.round_profile.finish(Phase::Data, clock);
        e.profile.part("data", &mut pc);
        #[cfg(any(test, rdex_x86_validation))]
        let phase_clock = e.round_profile.clock();
        e.nodes.order();
        #[cfg(any(test, rdex_x86_validation))]
        e.round_profile.finish(Phase::Order, phase_clock);
        e.profile.part("order", &mut pc);

        if !e.work.cut.get() {
            #[cfg(any(test, rdex_x86_validation))]
            let mut shadow_budget = e.budget.clone();
            #[cfg(any(test, rdex_x86_validation))]
            let mut shadow = e.validation_enabled.then(|| e.fork(&mut shadow_budget));
            let clock = e.profile.clock();
            pending = e.judge();
            #[cfg(rdex_x86_validation)]
            {
                e.validation_residue += e.residue;
            }
            #[cfg(any(test, rdex_x86_validation))]
            if let Some(reference) = shadow.as_mut() {
                #[cfg(any(test, rdex_x86_validation))]
                let phase_clock = e.round_profile.clock();
                let expected_next = reference.judge_full();
                validation::compare(&e, reference, &pending, &expected_next);
                #[cfg(any(test, rdex_x86_validation))]
                e.round_profile.finish(Phase::Shadow, phase_clock);
            }
            e.profile.judge += elapsed(clock);
        } else {
            #[cfg(any(test, rdex_x86_validation))]
            if e.validation_enabled {
                validation::skip_round(e.rounds, "walk local cut");
            }
        }
        #[cfg(test)]
        validation::record(&e, &pending);
        if e.work.cut.get() {
            // Freeze the last complete judgement. Only unsettled work is refused.
            // Only a cut needs a frozen rollback set. A body first walked in
            // this round was not settled at its entry, even if it finished.
            let new_walks: BTreeSet<_> = round_walks.into_iter().collect();
            let settled_bodies = e
                .bodies
                .iter()
                .filter_map(|(&at, b)| {
                    (!b.cut
                        && !new_walks.contains(&at)
                        && e.nodes.published(at).is_some_and(|n| n.accepted))
                    .then_some(at)
                })
                .collect();
            e.nodes.rollback(&settled_bodies, &e.eh4, &mut e.stride);
            e.capped = true;
            break;
        }
        #[cfg(any(test, rdex_x86_validation))]
        let phase_clock = e.round_profile.clock();
        #[cfg(any(test, rdex_x86_validation))]
        let after = e.state();
        #[cfg(any(test, rdex_x86_validation))]
        e.round_profile.finish(Phase::After, phase_clock);
        #[cfg(any(test, rdex_x86_validation))]
        if let Some(graph) = &e.relations
            && let Some(object) = e.round_profile.components.as_object_mut()
        {
            object.insert(
                "incoming_from_linear_calls".into(),
                graph.linear_calls.get().into(),
            );
            object.insert(
                "incoming_from_index_calls".into(),
                graph.index_calls.get().into(),
            );
            object.insert("non_call_rebuilds".into(), graph.rebuilds().into());
            object.insert("cycle_events".into(), e.cycles.into());
            object.insert("engine_scc_peak_used".into(), e.scc_used.into());
        }

        #[cfg(any(test, rdex_x86_validation))]
        let phase_clock = e.round_profile.clock();
        let changed = e.nodes.finish();
        #[cfg(any(test, rdex_x86_validation))]
        e.round_profile.finish(Phase::Publish, phase_clock);
        #[cfg(any(test, rdex_x86_validation))]
        e.round_profile.write(
            e.rounds,
            &before,
            &after,
            e.proposals.len() - proposals_before,
        );
        if !had_walks && pending.is_empty() && !changed {
            converged = true;
            break;
        }
        if e.budget.left < 15 || e.capped {
            break;
        }
    }
    e.rounds_cut = e.rounds == MAX_X86_PROMOTION_ROUNDS && !converged;
    for (&at, n) in &mut e.nodes {
        if e.stride.tick() {
            break;
        }
        if !n.table
            && ((e.bodies.get(&at).is_some_and(|b| b.cut) && n.reason.is_none())
                || (n.accepted && !e.bodies.contains_key(&at)))
        {
            n.accepted = false;
            n.reason = Some(Reason::NotJudged);
            n.rule = Some("R7");
        }
    }
    let mut out = Output {
        accepted: Vec::new(),
        candidates: Vec::new(),
        diagnostics: Diagnostics::new(),
        rules: BTreeMap::new(),
        usage: super::X86DiscoveryTrace::default(),
    };
    let mut reasons = BTreeMap::new();
    for (&at, n) in &e.nodes {
        if e.stride.tick() {
            break;
        }
        if n.table {
            continue;
        }
        let site = e.first_sites.get(&at).copied().unwrap_or(at);
        let reason = if n.accepted {
            domain_reason(image.machine(), e.has_reloc)
        } else {
            Some(n.reason.unwrap_or(Reason::NotJudged))
        };
        if let Some(reason) = reason {
            let rule = if n.accepted {
                None
            } else {
                n.rule.or_else(|| reason_rule(reason))
            };
            if let Some(rule) = rule {
                out.rules.insert(at, rule);
            }
            *reasons.entry(reason_label(reason)).or_insert(0usize) += 1;
            out.candidates.push(Candidate {
                start: at,
                evidence: vec![Evidence::DirectCall { site }],
                reason,
            });
        } else {
            out.accepted.push((at, site));
        }
    }
    let usage = &mut out.usage;
    #[cfg(rdex_x86_validation)]
    {
        usage.validation_call_viable = e
            .nodes
            .iter()
            .map(|(&at, n)| (at, (n.call, n.viable)))
            .collect();
        usage.validation_cycles = e.cycles;
        usage.validation_residue = e.validation_residue;
    }
    usage.rules = out.rules.clone();
    usage.scan_scope = e.scan_scope;
    usage.scope_visits = e.scope_visits;
    usage.l1_collisions = e.cache_collisions.len();
    for (name, used, limit, bound) in [
        (
            "instruction_visits",
            e.work.instructions.get(),
            e.work.instruction_limit,
            e.work.instruction_cut.get(),
        ),
        (
            "relation_visits",
            e.work.relations.get(),
            e.work.relation_limit,
            e.work.relation_cut.get(),
        ),
        (
            "relation_entries",
            e.work.entries_peak.get(),
            e.work.entry_limit,
            e.work.entry_cut.get(),
        ),
        (
            "decode_bytes",
            e.budget.decoded,
            e.budget.byte_limit,
            e.decode_cut || e.budget.walks_not_made > 0 || (!converged && e.budget.left < 15),
        ),
        (
            "walk_bytes",
            e.peak_walk,
            u64::from(MAX_FUNCTION_DECODE_BYTES),
            e.budget.long_walks > 0,
        ),
        (
            "candidates_including_roots",
            e.nodes.len() as u64,
            e.budget.candidate_limit as u64,
            e.budget.candidates_capped,
        ),
        (
            "scope_records",
            e.scope_visits,
            MAX_SCOPE_RECORDS_PER_IMAGE,
            e.scope_cut,
        ),
        (
            "eh4_records_per_table",
            u64::from(e.peak_scope_table),
            u64::from(crate::limits::MAX_X86_SCOPE_RECORDS),
            e.peak_scope_table == crate::limits::MAX_X86_SCOPE_RECORDS,
        ),
        (
            "jump_entries_per_table",
            e.max_table as u64,
            MAX_X86_JUMP_TABLE_ENTRIES as u64,
            !e.table_cuts.is_empty(),
        ),
        (
            "promotion_rounds",
            e.rounds as u64,
            MAX_X86_PROMOTION_ROUNDS as u64,
            e.rounds_cut,
        ),
        ("scc_work", e.scc_used, e.scc_limit, e.scc_cut),
    ] {
        usage
            .bounds
            .insert(name, super::DiscoveryBound { used, limit, bound });
    }
    usage.relation_entries = e.peak_relation_entries;
    usage.auxiliary_bytes = e.auxiliary_bytes.clone();
    usage.auxiliary_visits = e.auxiliary_visits.clone();
    usage.scan_spending = e.scan_spending.clone();
    usage.table_slot_reads = e.table_slot_reads;
    e.notes(&out, reasons, converged);
    if let Some(total_clock) = total_clock {
        let p = &e.profile;
        let total = total_clock.elapsed();
        eprintln!(
            "x86 phases: walk={:.6} judge={:.6} relations_build={:.6} select={:.6} other={:.6} total={:.6}",
            p.walk.as_secs_f64(),
            (p.judge - p.build - p.select).as_secs_f64(),
            p.build.as_secs_f64(),
            p.select.as_secs_f64(),
            (total - p.walk - p.judge).as_secs_f64(),
            total.as_secs_f64()
        );
        let parts: Vec<_> = PARTS
            .iter()
            .zip(&p.parts)
            .map(|(name, time)| format!("{name}={:.6}", time.as_secs_f64()))
            .collect();
        eprintln!(
            "x86 parts: {} non_call_rebuilds={}",
            parts.join(" "),
            e.relations.as_ref().map_or(0, Relations::rebuilds)
        );
    }
    out.diagnostics = std::mem::take(&mut e.diagnostics);
    if let Some(graph) = e.relations.take() {
        graph.release();
    }
    // Engine borrows image and budget; release its owned, large collections
    // through the checkpoint rather than retaining borrowed state there.
    checkpoint.release((
        e.bodies,
        e.proposals,
        e.nodes,
        e.bits,
        e.reloc,
        e.first_sites,
        e.data,
        e.table_slots,
        e.tables,
        e.tables_seen,
        e.iat,
        e.scope,
        e.cxx,
        e.anchors,
        e.fs,
        e.eh4,
        e.funclets,
        e.table_cuts,
    ));
    out
}

fn domain_reason(machine: u16, has_reloc: bool) -> Option<Reason> {
    if machine != 0x14c {
        Some(Reason::MachineNotI386)
    } else if !has_reloc {
        Some(Reason::NoRelocations)
    } else {
        None
    }
}

pub(super) fn reason_label(reason: Reason) -> &'static str {
    match reason {
        Reason::Unproven => "Unproven",
        Reason::InsideBody { .. } => "InsideBody",
        Reason::ProposerDemoted { .. } => "ProposerDemoted",
        Reason::ScopeFunclet { .. } => "ScopeFunclet",
        Reason::JumpThunkTarget { .. } => "JumpThunkTarget",
        Reason::ImportThunk { .. } => "ImportThunk",
        Reason::Overlap { .. } => "Overlap",
        Reason::BodyInconsistent { .. } => "BodyInconsistent",
        Reason::NotJudged => "NotJudged",
        Reason::NotInGuardTable => "NotInGuardTable",
        Reason::NoRelocations => "NoRelocations",
        Reason::MachineNotI386 => "MachineNotI386",
        Reason::Data => "Data",
    }
}

impl Engine<'_, '_, '_> {
    fn notes(&mut self, out: &Output, reasons: BTreeMap<&'static str, usize>, converged: bool) {
        if self.budget.long_walks > 0
            || self.budget.walks_not_made > 0
            || self.budget.candidates_capped
            || self.work.cut.get()
            || self.scc_cut
        {
            self.diagnostics.push(Refusal::degraded("function discovery", format!(
                "function discovery reached a ceiling: {} walk(s) cut at MAX_FUNCTION_DECODE_BYTES ({}), {} walk(s) not made or cut at image decode allowance {}; MAX_FUNCTION_CANDIDATES ({}){}; independent work bound reached={}; SCC work {}/{} (32*(V+E+1)), cut={}",
                self.budget.long_walks, MAX_FUNCTION_DECODE_BYTES, self.budget.walks_not_made,
                self.budget.byte_limit, self.budget.candidate_limit,
                if self.budget.candidates_capped { " candidates held (including table roots) and the rest dropped" } else { " not reached" }, self.work.cut.get(),self.scc_used,self.scc_limit,self.scc_cut),
                diagnostics::FUNCTION_DISCOVERY_CEILING));
        }
        let mut walk_bytes = 0u64;
        for body in self.bodies.values() {
            if self.stride.tick() {
                return;
            }
            walk_bytes += body.bytes;
        }
        let work_note = format!(
            "MAX_X86_DISCOVERY_VISITS={}: used {}; MAX_X86_RELATION_VISITS={}: used {}; local cut={}; relation entries {}; scan scope C++/EH4={:?}; total scope {}; L1 collisions={}; table roots={}; MAX_X86_RELATION_ENTRIES={}: peak {}, cut={}; SCC work={}/{}, cut={}",
            self.work.instruction_limit,
            self.work.instructions.get(),
            self.work.relation_limit,
            self.work.relations.get(),
            self.work.cut.get(),
            self.peak_relation_entries,
            self.scan_scope,
            self.scope_visits,
            self.cache_collisions.len(),
            self.root_count,
            self.work.entry_limit,
            self.work.entries_peak.get(),
            self.work.entry_cut.get(),
            self.scc_used,
            self.scc_limit,
            self.scc_cut
        );
        let mut failures = Vec::new();
        let mut records = 0u64;
        let mut reads = 0usize;
        let mut refused = 0usize;
        for (&table, read) in &self.scope {
            if self.stride.tick() {
                return;
            }
            records += u64::from(read.records);
            reads += usize::from(read.records != 0);
            refused += usize::from(read.refused);
            if read.refused && failures.len() < 4 {
                failures.push(format!(
                    "table {table:#x}, anchors {:?}: {}",
                    self.scope_anchors.get(&table),
                    read.failure.unwrap_or("record 0 refused")
                ));
            }
        }
        if reads > 0 {
            self.diagnostics.push(Refusal::note(
                "x86 scope tables",
                format!(
                    "{reads} anchored EH4 table(s), {records} record(s); {} total EH visits",
                    self.scope_visits
                ),
                diagnostics::X86_SCOPE_TABLE_READ,
            ));
        }
        if refused > 0 || self.scope_cut {
            self.diagnostics.push(Refusal::degraded("x86 scope tables",
                format!("{refused} anchor table(s) failed record 0/header; {} records charged, MAX_SCOPE_RECORDS_PER_IMAGE={MAX_SCOPE_RECORDS_PER_IMAGE}; first failures {failures:?}", self.scope_visits), diagnostics::X86_SCOPE_TABLE_REFUSED));
        }
        if !self.table_cuts.is_empty() {
            self.diagnostics.push(Refusal::degraded("x86 jump tables",
                format!("{} table(s) cut at MAX_X86_JUMP_TABLE_ENTRIES={MAX_X86_JUMP_TABLE_ENTRIES}; first {:?}", self.table_cuts.len(), self.table_cuts.first()), diagnostics::X86_JUMP_TABLE_CEILING));
        }
        if self.demotions != [0; 3] || self.cycles != 0 {
            self.diagnostics.push(Refusal::note("x86 discovery",
                format!("final demotions support/containment/recheck={:?}; first {:?}; mutual-containment components {}; residual pass-3 containers {}", self.demotions, self.demoted_examples, self.cycles, self.residue), diagnostics::X86_PROMOTION_DEMOTED));
        }
        if self.rounds_cut {
            self.diagnostics.push(Refusal::degraded("x86 discovery",
                format!("MAX_X86_PROMOTION_ROUNDS={MAX_X86_PROMOTION_ROUNDS} reached without an unchanged round"), diagnostics::X86_PROMOTION_ROUNDS_CEILING));
        }
        if !self.has_reloc {
            self.diagnostics.push(Refusal::degraded("x86 discovery",
                "No usable HIGHLOW relocation directory; no discovered entry is promoted (NoRelocations). A dump needs the directory from capture or its matched file.", diagnostics::X86_DISCOVERY_NO_RELOCATIONS));
        }
        self.diagnostics.push(Refusal::note("x86 discovery", format!(
            "{} rounds; witness={converged}; walk_bytes={walk_bytes}; {} DirectCall proposals; {} DirectCall starts promoted; candidates by reason {:?}; {} byte(s) decoded; {} unique jump tables, {} entry slots followed (maximum read {}), {} table cuts; ceilings: walk={}, image={}, candidates={}, scopes={}, rounds={}, local work={}; order independence is claimed only without cuts; {work_note}",
            self.rounds, self.proposals.len(), out.accepted.len(), reasons, self.budget.decoded,
            self.tables_seen.len(), self.table_slots.len(), self.max_table, self.table_cuts.len(),
            self.budget.long_walks, self.budget.walks_not_made, self.budget.candidates_capped,
            self.scope_cut, self.rounds_cut, self.work.cut.get()), diagnostics::X86_DISCOVERY_SUMMARY));
    }
}

#[cfg(test)]
#[allow(
    dead_code,
    clippy::single_element_loop,
    clippy::useless_vec,
    reason = "The frozen test-only oracle includes unused reporting fields and historical fixture style; its source remains unchanged"
)]
#[path = "../../examples/funcpeval/x86_recall.rs"]
mod oracle;
#[cfg(test)]
mod tests;
