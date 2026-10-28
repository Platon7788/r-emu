//! X86-RECALL S1 laboratory. Compiled by funcpeval, never by the library.
//! Promotion, the serialized Candidate and the x64 path remain untouched.
//! This is Rust descent over rdex's readers, not the design's Python prototype.
//! s3: X86-RECALL S3-L: this file is the frozen `x86_recall.rs` plus the one
//! s3: proposed patch `x86_recall_s3.patch`; every line it adds carries `s3:`.
//! s3: S3-off, S3-fp (fact-set restart), S3-pre (anchor pre-pass) and S3-df
//! s3: (deferred thunk forwarding) are variants of R-inh-sb-ehu.

#[path = "x86_cxx.rs"]
mod cxx;
#[path = "x86_trace.rs"]
mod trace;

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};
use rdex::function_map::{Evidence, FunctionMap};
use rdex::limits::{
    MAX_DISCOVERY_DECODE_BYTES_PER_IMAGE, MAX_FUNCTION_CANDIDATES, MAX_FUNCTION_DECODE_BYTES,
    MAX_SCOPE_RECORDS_PER_IMAGE,
};
use rdex::pe_image::PeImage;
use rdex::pe_seeds::EntryKind;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

// S1 experimental ceilings, not promotion thresholds. The report records cuts
// and measured maxima; S2 must settle registry values before connecting this.
const MAX_ROUNDS: usize = 64;
const MAX_TABLE: usize = 1024;
const MAX_SCOPE: usize = 64;

#[derive(Clone, Copy, Debug)]
pub(super) struct Variant {
    pub name: &'static str,
    pub tail_all: bool,
    pub weak_after_call: bool,
    pub inherit_weak: bool,
    pub path_strength: bool,
    pub weak_boundaries: bool,
    pub cxx_eh: bool,
    pub cxx_site: bool,
    pub s2_scope: bool,
    pub s2_eh: bool,
    pub cxx_unified: bool,
    // Fixture seams: measured variants leave the scan on and start at zero.
    pub cxx_scan_skip: Option<u32>,
    pub cxx_scope_start: u64,
    pub weak_evidence: bool,
    pub memo: bool,
    pub relations: bool,
    pub stop_any: bool,
    pub withhold_cf: bool,
    // Mutation seams: each has a named negative-control test.
    pub follow_jcc: bool,
    pub r9: bool,
    pub mark_data: bool,
    pub demote: bool,
    pub thunk_inheritance: bool,
    pub stop_tail: bool,
    pub reverse: bool,
    pub tail_as_owned: bool,
    pub bytes: Option<u64>,
    pub rounds: usize,
    pub s3_fp: bool,  // s3: restart from scratch while walks find new FuncInfo slots
    pub s3_pre: bool, // s3: read every relocated push-imm32 C++ anchor before round 1
    pub s3_df: bool,  // s3: forward a pointer through a thunk only after a converged round
    pub s3_scan_skip_all: bool, // s3: fixture seam: no table by the code-immediate route
}

impl Default for Variant {
    fn default() -> Self {
        Self {
            name: "C",
            tail_all: false,
            weak_after_call: false,
            inherit_weak: false,
            path_strength: false,
            weak_boundaries: false,
            cxx_eh: true,
            cxx_site: false,
            s2_scope: false,
            s2_eh: false,
            cxx_unified: false,
            cxx_scan_skip: None,
            cxx_scope_start: 0,
            weak_evidence: true,
            memo: true,
            relations: true,
            stop_any: false,
            withhold_cf: false,
            follow_jcc: true,
            r9: true,
            mark_data: true,
            demote: true,
            thunk_inheritance: true,
            stop_tail: true,
            reverse: false,
            tail_as_owned: false,
            bytes: None,
            rounds: MAX_ROUNDS,
            s3_fp: false,            // s3:
            s3_pre: false,           // s3:
            s3_df: false,            // s3:
            s3_scan_skip_all: false, // s3:
        }
    }
}

fn frozen() -> Variant {
    Variant {
        name: "R-inh-sb",
        stop_any: true,
        weak_after_call: true,
        weak_evidence: false,
        inherit_weak: true,
        path_strength: true,
        weak_boundaries: true,
        ..Default::default()
    }
}

pub(super) fn variants() -> Vec<Variant> {
    vec![
        Variant {
            name: "R",
            stop_any: true,
            weak_after_call: true,
            weak_evidence: false,
            ..Default::default()
        },
        Variant {
            name: "R-inh",
            stop_any: true,
            weak_after_call: true,
            weak_evidence: false,
            inherit_weak: true,
            ..Default::default()
        },
        Variant {
            name: "R-inh-s",
            stop_any: true,
            weak_after_call: true,
            weak_evidence: false,
            inherit_weak: true,
            path_strength: true,
            ..Default::default()
        },
        frozen(),
        Variant {
            name: "S2-scope",
            s2_scope: true,
            cxx_eh: false,
            ..frozen()
        },
        Variant {
            name: "R-inh-sb-ehu",
            cxx_site: true,
            cxx_unified: true,
            ..frozen()
        },
        Variant {
            name: "S2-eh",
            s2_scope: true,
            s2_eh: true,
            cxx_site: true,
            cxx_unified: true,
            ..frozen()
        },
        s3_variant("S3-off"), // s3:
        Variant { // s3:
            s3_fp: true,           // s3:
            ..s3_variant("S3-fp")  // s3:
        }, // s3:
        Variant { // s3:
            s3_pre: true,           // s3:
            ..s3_variant("S3-pre")  // s3:
        }, // s3:
        Variant { // s3:
            s3_df: true,           // s3:
            ..s3_variant("S3-df")  // s3:
        }, // s3:
    ]
}

fn s3_variant(name: &'static str) -> Variant { // s3:
    // s3: R-inh-sb-ehu under another name
    Variant { // s3:
        name,              // s3:
        cxx_site: true,    // s3:
        cxx_unified: true, // s3:
        ..frozen()         // s3:
    } // s3:
} // s3:
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) enum Source {
    DirectCall,
    RelocatedPointer,
    CodeImmediate,
    JumpThunkTarget,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) enum Reason {
    InsideBody(u32),
    ScopeFunclet(u32),
    JumpThunkTarget(u32),
    ImportThunk(u32),
    Overlap(u32),
    BodyInconsistent(u32),
    NotJudged,
    NotInGuardTable,
    NoRelocations,
    MachineNotI386,
    ProposerDemoted(u32),
    Data,
}

impl Reason {
    pub fn name(&self) -> &'static str {
        match self {
            Self::InsideBody(_) => "InsideBody",
            Self::ScopeFunclet(_) => "ScopeFunclet",
            Self::JumpThunkTarget(_) => "JumpThunkTarget",
            Self::ImportThunk(_) => "ImportThunk",
            Self::Overlap(_) => "Overlap",
            Self::BodyInconsistent(_) => "BodyInconsistent",
            Self::NotJudged => "NotJudged",
            Self::NotInGuardTable => "NotInGuardTable",
            Self::NoRelocations => "NoRelocations",
            Self::MachineNotI386 => "MachineNotI386",
            Self::ProposerDemoted(_) => "ProposerDemoted",
            Self::Data => "Data",
        }
    }
}

#[derive(Clone, Debug, Default)]
struct Node {
    table: bool,
    sources: BTreeSet<Source>,
    call_like: bool,
    accepted: bool,
    viable: bool,
    reason: Option<Reason>,
}

#[derive(Clone, Debug)]
struct Proposal {
    owner: Option<u32>,
    target: u32,
    site: u32,
    source: Source,
    call_like: bool,
    root: bool,
    valid: bool,
    cut: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Run {
    lo: u32,
    hi: u32,
    tail: bool,
    weak: bool,
    edge: &'static str,
    origin: Option<u32>,
    first_call: Option<u32>,
}

// Invalid site, strong entry path, weak ownership, first call on the path.
type InvalidPath = (u32, bool, bool, Option<u32>);

#[derive(Default)]
struct Walk {
    known_stops: BTreeSet<u32>,
    runs: Vec<Run>,
    provenance: Vec<Run>,
    strong_starts: BTreeSet<u32>,
    weak_starts: BTreeSet<u32>,
    bad: Option<u32>,
    bad_rule: Option<&'static str>,
    invalid_paths: Vec<InvalidPath>,
    self_bad: Option<u32>,
    cut: bool,
    instructions: Vec<(u32, u8)>,
    bytes: u64,
}

impl Walk {
    fn cover(
        &mut self,
        lo: u32,
        hi: u32,
        tail: bool,
        weak: bool,
        path: (&'static str, Option<u32>),
        first_call: Option<u32>,
    ) {
        let (edge, origin) = path;
        if weak {
            self.weak_starts.insert(lo);
        } else {
            self.strong_starts.insert(lo);
        }
        let item = Run {
            lo,
            hi,
            tail,
            weak,
            edge,
            origin,
            first_call,
        };
        if let Some(last) = self.provenance.last_mut()
            && last.hi == lo
            && last.tail == tail
            && last.weak == weak
            && last.edge == edge
            && last.origin == origin
            && last.first_call == first_call
        {
            last.hi = hi;
        } else {
            self.provenance.push(item);
        }
        if let Some(last) = self.runs.last_mut()
            && last.hi == lo
            && last.tail == tail
            && last.weak == weak
            && last.edge == edge
            && last.first_call == first_call
        {
            last.hi = hi;
        } else {
            self.runs.push(Run {
                lo,
                hi,
                tail,
                weak,
                edge,
                origin: None,
                first_call,
            });
        }
    }
}

#[derive(Default)]
struct RelationSpan {
    len: u8,
    // Per-walk ownership is retained. Weakness is unioned within that walk,
    // never across owners; live-owner filtering happens at judgement.
    owners: Vec<(u32, bool)>,
}

/// Geometry is immutable once a walk has finished. Index new walks/targets
/// once, then filter the cached potential edges by this judgement's live
/// owners. This caches no acceptance, support or source-eligibility decision.
#[derive(Default)]
struct Relations {
    nodes: HashSet<u32>,
    walks: HashSet<u32>,
    spans: BTreeMap<u32, RelationSpan>,
    ownership: BTreeMap<(u32, u32), (bool, bool)>,
    alignment: BTreeMap<(u32, u32), Reason>,
    scans: u64,
}
impl Relations {
    fn own(&mut self, owner: u32, target: u32, tail: bool, weak: bool) {
        self.ownership
            .entry((owner, target))
            .and_modify(|v| {
                v.0 &= tail;
                v.1 &= weak;
            })
            .or_insert((tail, weak));
    }
    fn align(&mut self, owner: u32, target: u32, reason: Reason) {
        self.alignment
            .entry((owner, target))
            .and_modify(|old| match (&*old, &reason) {
                (Reason::Overlap(a), Reason::Overlap(b)) if b > a => *old = reason.clone(),
                (Reason::BodyInconsistent(_), Reason::Overlap(_)) => *old = reason.clone(),
                (Reason::BodyInconsistent(a), Reason::BodyInconsistent(b)) if b < a => {
                    *old = reason.clone()
                }
                _ => {}
            })
            .or_insert(reason);
    }
    fn sync(
        &mut self,
        nodes: &BTreeMap<u32, Node>,
        walks: &BTreeMap<u32, Walk>,
        weak_evidence: bool,
        path_strength: bool,
        cp: &mut Checkpoint<'_>,
    ) {
        if self.nodes.len() == nodes.len() && self.walks.len() == walks.len() {
            return;
        }
        let new_nodes: BTreeSet<_> = nodes
            .keys()
            .copied()
            .filter(|at| !self.nodes.contains(at))
            .collect();
        let new_targets: BTreeSet<_> = new_nodes
            .iter()
            .copied()
            .filter(|at| !nodes[at].table)
            .collect();
        for (&owner, walk) in walks
            .iter()
            .filter(|(at, _)| !self.walks.contains(at))
            .collect::<Vec<_>>()
        {
            for run in &walk.runs {
                if cp.tick() {
                    return;
                }
                for (&target, node) in nodes.range(run.lo..run.hi) {
                    if cp.tick() {
                        return;
                    }
                    if target != owner && !node.table {
                        self.own(owner, target, run.tail, run.weak);
                    }
                }
            }
            let strong = if weak_evidence {
                Vec::new()
            } else {
                merge_ranges(
                    walk.runs
                        .iter()
                        .filter(|r| !r.weak)
                        .map(|r| (r.lo, r.hi))
                        .collect(),
                )
            };
            for &(at, len) in &walk.instructions {
                if cp.tick() {
                    return;
                }
                self.scans += 1;
                let evidence = weak_evidence
                    || if path_strength {
                        walk.strong_starts.contains(&at)
                    } else {
                        in_data(&strong, at)
                    };
                if evidence {
                    for (&target, node) in nodes.range(at + 1..at + u32::from(len)) {
                        if target != owner && !node.table {
                            self.align(owner, target, Reason::Overlap(at));
                        }
                    }
                }
                let mut edges = Vec::new();
                if evidence {
                    for (&bad, span) in self.spans.range(at + 1..at + u32::from(len)) {
                        for &(other, usable) in &span.owners {
                            if cp.tick() {
                                return;
                            }
                            // W excludes weak participants on both sides.
                            if !usable {
                                continue;
                            }
                            if !nodes[&other].table {
                                edges.push((owner, other, Reason::BodyInconsistent(bad)));
                            }
                        }
                    }
                }
                if evidence {
                    for (&before, span) in self.spans.range(at.saturating_sub(14)..at) {
                        if before + u32::from(span.len) <= at {
                            continue;
                        }
                        for &(other, usable) in &span.owners {
                            if cp.tick() {
                                return;
                            }
                            if usable && !nodes[&owner].table {
                                edges.push((other, owner, Reason::BodyInconsistent(at)));
                            }
                        }
                    }
                }
                for (q, p, reason) in edges {
                    if cp.tick() {
                        return;
                    }
                    self.align(q, p, reason);
                }
                self.spans
                    .entry(at)
                    .or_insert_with(|| RelationSpan {
                        len,
                        owners: Vec::new(),
                    })
                    .owners
                    .push((owner, evidence));
            }
            self.walks.insert(owner);
        }
        if !new_targets.is_empty() {
            // New starts can lie inside old walks; backfill them in one range
            // join over the old runs, not one whole-body scan per target.
            for (&owner, walk) in walks {
                for run in &walk.runs {
                    if cp.tick() {
                        return;
                    }
                    for &target in new_targets.range(run.lo..run.hi) {
                        if cp.tick() {
                            return;
                        }
                        if target != owner {
                            self.own(owner, target, run.tail, run.weak);
                        }
                    }
                }
            }
            for &target in &new_targets {
                if cp.tick() {
                    return;
                }
                let mut edges = Vec::new();
                for (&at, span) in self.spans.range(target.saturating_sub(14)..target) {
                    if at + u32::from(span.len) <= target {
                        continue;
                    }
                    for &(owner, usable) in &span.owners {
                        if cp.tick() {
                            return;
                        }
                        if usable && owner != target {
                            edges.push((owner, target, Reason::Overlap(at)));
                        }
                    }
                }
                for (q, p, reason) in edges {
                    if cp.tick() {
                        return;
                    }
                    self.align(q, p, reason);
                }
            }
        }
        self.nodes.extend(new_nodes);
    }
}

/// Byte flags over *present executable bytes*: unique decode-window bytes,
/// a reserved slot, earlier-round data and HIGHLOW sites. No allocation
/// proportional to a hostile SizeOfImage; holes/zero fill are not allocated.
struct Bits {
    runs: Vec<(u32, u32, Vec<[u64; 4]>)>,
}
impl Bits {
    fn new(image: &PeImage) -> Self {
        let mut runs = Vec::new();
        for s in image.sections().iter().filter(|s| image.is_code_rva(s.rva)) {
            for (at, bytes) in image
                .image()
                .stretches(s.rva as usize..s.end_rva() as usize)
            {
                runs.push((
                    at as u32,
                    (at + bytes.len()) as u32,
                    vec![[0; 4]; bytes.len().div_ceil(64)],
                ));
            }
        }
        runs.sort_by_key(|r| r.0);
        Self { runs }
    }
    fn get(&self, at: u32, bit: usize) -> bool {
        let i = self.runs.partition_point(|r| r.1 <= at);
        self.runs.get(i).is_some_and(|(lo, _, words)| {
            at >= *lo && {
                let n = (at - lo) as usize;
                words[n / 64][bit] & (1 << (n % 64)) != 0
            }
        })
    }
    fn set(&mut self, at: u32, bit: usize) -> bool {
        let i = self.runs.partition_point(|r| r.1 <= at);
        if let Some((lo, hi, words)) = self.runs.get_mut(i)
            && at >= *lo
            && at < *hi
        {
            let n = (at - *lo) as usize;
            let mask = 1 << (n % 64);
            let fresh = words[n / 64][bit] & mask == 0;
            words[n / 64][bit] |= mask;
            return fresh;
        }
        false
    }
}

/// Every loop spends ticks through this cooperative checkpoint. The laboratory
/// uses a false callback; tests inject cancellation. S2 binds it to ReadOptions'
/// Checkpoint before this algorithm can become a FunctionMap door.
struct Checkpoint<'a> {
    asks: u64,
    ticks: u32,
    cancelled: bool,
    poll: &'a mut dyn FnMut() -> bool,
}
impl Checkpoint<'_> {
    fn tick(&mut self) -> bool {
        self.ticks += 1;
        if self.ticks >= 1024 {
            self.ticks = 0;
            self.asks += 1;
            self.cancelled |= (self.poll)();
        }
        self.cancelled
    }
}

pub(super) struct ResultSet {
    pub accepted: BTreeMap<u32, BTreeSet<Source>>,
    pub refused: BTreeMap<u32, Reason>,
    pub no_relocations_would_accept: BTreeSet<u32>,
    pub jump_demotions: BTreeSet<u32>,
    pub funclets: BTreeMap<u32, &'static str>,
    pub direct_targets: BTreeSet<u32>,
    pub cf: BTreeSet<u32>,
    pub branch_targets: BTreeSet<u32>,
    pub ceilings: BTreeSet<&'static str>,
    pub convergence: Option<usize>,
    pub round_state: Vec<serde_json::Value>,
    pub first_proposers: BTreeMap<u32, (Option<u32>, u32, String)>,
    pub walked: BTreeSet<u32>,
    pub body_failures: BTreeMap<u32, serde_json::Value>,
    pub refusal_instructions: BTreeMap<u32, serde_json::Value>,
    pub weak_data_proposals: Vec<serde_json::Value>,
    pub invalid_paths: BTreeMap<u32, Vec<InvalidPath>>,
    pub rounds: usize,
    pub decoded: u64,
    pub budget: u64,
    pub cut_walks: usize,
    pub capped: bool,
    pub cancelled: bool,
    pub asks: u64,
    pub max_table: usize,
    pub containment_cycles: usize,
    pub support_residue: usize,
    pub unique_bytes: u64,
    pub relation_instruction_scans: u64,
    pub round_bytes: Vec<BTreeMap<&'static str, u64>>,
    pub top_walks: Vec<(u32, u64)>,
    pub inside_edges: BTreeMap<u32, &'static str>,
    pub eh4: BTreeSet<u32>,
    pub cxx_eh: BTreeMap<u32, (u32, u32)>,
    pub cxx_slot_refusals: Vec<(u32, u32, u32)>,
    pub cxx_routes: BTreeMap<(&'static str, u32), (bool, Vec<u32>)>,
    pub cxx_route_status: BTreeMap<(&'static str, u32), &'static str>,
    pub cxx_anchors: BTreeMap<u32, (u32, u32, &'static str, Vec<u32>)>,
    pub scope_records_read: u64,
    pub cxx_forwarded_refusals: Vec<(u32, u32, u32, u32)>,
    pub rule: BTreeMap<u32, &'static str>,
    pub restarts: usize, // s3: S3-fp restarts, each charged to the same budget
    pub s3_tables_seeded: Vec<u32>, // s3: FuncInfo tables the last iteration read before round 1
    pub s3_deferred_unreleased: usize, // s3: S3-df forwards a cut left unreleased
    pub proposals_by_source: BTreeMap<String, usize>, // s3: every proposal made, by source
    pub relation_rows: [usize; 3], // s3: ownership, alignment and span rows
    pub jump_tables: Vec<(u32, u32, u32, usize)>, // s3: F4: table, first owner, jmp site, entries read
}

fn decode(image: &PeImage, at: u32) -> Option<(Instruction, iced_x86::ConstantOffsets)> {
    if !image.is_code_rva(at) {
        return None;
    }
    let end = (at as usize).saturating_add(15).min(image.image().len());
    let bytes = image.image().get(at as usize..end)?;
    let mut d = Decoder::with_ip(
        32,
        &bytes,
        image.base() + u64::from(at),
        DecoderOptions::NONE,
    );
    let i = d.decode();
    (!i.is_invalid()).then(|| (i, d.get_constant_offsets(&i)))
}
fn pointer(image: &PeImage, site: u32) -> Option<u32> {
    let raw = image.image().read_array::<4>(site as usize)?;
    u64::from(u32::from_le_bytes(raw))
        .checked_sub(image.base())
        .and_then(|v| u32::try_from(v).ok())
}
fn near(image: &PeImage, i: &Instruction) -> Option<u32> {
    matches!(i.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32)
        .then(|| {
            i.near_branch_target()
                .checked_sub(image.base())
                .and_then(|v| u32::try_from(v).ok())
        })
        .flatten()
}
fn in_data(ranges: &[(u32, u32)], at: u32) -> bool {
    let i = ranges.partition_point(|&(lo, _)| lo <= at);
    i != 0 && at < ranges[i - 1].1
}

fn merge_ranges(mut ranges: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    ranges.sort_unstable();
    let mut out: Vec<(u32, u32)> = Vec::new();
    for (lo, hi) in ranges {
        if lo >= hi {
            continue;
        }
        if let Some(last) = out.last_mut()
            && lo <= last.1
        {
            last.1 = last.1.max(hi);
        } else {
            out.push((lo, hi));
        }
    }
    out
}

struct Engine<'a, 'p> {
    image: &'a PeImage,
    variant: Variant,
    checkpoint: Checkpoint<'p>,
    nodes: BTreeMap<u32, Node>,
    walks: BTreeMap<u32, Walk>,
    proposals: Vec<Proposal>,
    reloc: BTreeSet<u32>,
    bits: Bits,
    data: Vec<(u32, u32)>,
    consumed: BTreeSet<u32>,
    table_marks: BTreeMap<u32, bool>,
    cf: BTreeSet<u32>,
    has_cf: bool,
    has_reloc: bool,
    funclets: BTreeMap<u32, (u32, &'static str)>,
    scope_cache: HashMap<u32, Vec<(u32, &'static str)>>,
    fs_cache: HashMap<u32, bool>,
    scopes_read: u64,
    left: u64,
    decoded: u64,
    capped: bool,
    ceilings: BTreeSet<&'static str>,
    max_table: usize,
    direct_targets: BTreeSet<u32>,
    jump_refusals: BTreeSet<u32>,
    branch_targets: BTreeSet<u32>,
    memo: HashMap<u32, Option<(Instruction, iced_x86::ConstantOffsets)>>,
    tables: HashMap<u32, Vec<u32>>,
    unique_bytes: u64,
    round_bytes: Vec<BTreeMap<&'static str, u64>>,
    eh4: BTreeMap<u32, u32>,
    cxx_eh: BTreeMap<u32, (u32, u32)>,
    cxx_slots: BTreeMap<u32, (u32, u32)>,
    cxx_validated: BTreeMap<u32, Option<Vec<(u32, u32)>>>,
    cxx_routes: BTreeMap<(&'static str, u32), (bool, Vec<u32>)>,
    cxx_route_status: BTreeMap<(&'static str, u32), &'static str>,
    cxx_cut_tables: BTreeSet<u32>,
    cxx_anchors: BTreeMap<u32, (u32, u32, &'static str, Vec<u32>)>,
    unified_thunks: BTreeMap<u32, u32>,
    unified_proposals: BTreeMap<u32, Vec<usize>>,
    inside_edges: BTreeMap<u32, &'static str>,
    relations: Relations,
    relation_instruction_scans: u64,
    cycle_choices: usize,
    support_residue: usize,
    s3_deferred: Vec<Proposal>, // s3: S3-df: forwarded pointer proposals held back
    s3_release: bool,           // s3: S3-df: the held forwards were released
    s3_jump_tables: BTreeMap<u32, (u32, u32, usize)>, // s3: F4: table -> (owner, jmp site, entries)
}

impl Engine<'_, '_> {
    fn cxx_records(&mut self, table: u32) -> Option<Vec<(u32, u32)>> {
        cxx::records(self.image, &self.reloc, table, &mut || {
            if self.checkpoint.tick() {
                return true;
            }
            if self.scopes_read >= MAX_SCOPE_RECORDS_PER_IMAGE {
                self.capped = true;
                self.ceilings.insert("MAX_SCOPE_RECORDS_PER_IMAGE");
                return true;
            }
            self.scopes_read += 1;
            false
        })
    }

    fn cxx_diagnostic_targets(&self, table: u32) -> Vec<u32> {
        let memory = self.image.as_memory();
        rdex::pe_cxx_eh::read_func_info3(
            &memory,
            self.image.base(),
            table,
            rdex::pe_cxx_eh::Layout::X86Absolute,
        )
        .map(|info| {
            info.unwind_map
                .iter()
                .filter_map(|u| u.action.action_rva())
                .chain(
                    info.try_blocks
                        .iter()
                        .flat_map(|t| t.handlers.iter().map(|h| h.handler_rva)),
                )
                .collect()
        })
        .unwrap_or_default()
    }

    // Only unified variants use this accounting. Keep the frozen reader above
    // literally unchanged, including its checkpoint and scope-limit behavior.
    fn unified_cxx(&mut self, table: u32, route: &'static str) -> Option<Vec<(u32, u32)>> {
        let magic = self
            .image
            .image()
            .read_array::<4>(table as usize)
            .map(u32::from_le_bytes)
            .map(|n| n & 0x1fff_ffff);
        let magic_ok = magic.is_some_and(|n| (0x1993_0520..=0x1993_0522).contains(&n));
        let records = if let Some(records) = self.cxx_validated.get(&table) {
            records.clone()
        } else {
            let mut cut = false;
            let records = cxx::records(self.image, &self.reloc, table, &mut || {
                if self.checkpoint.tick() {
                    cut = true;
                    return true;
                }
                if self.scopes_read >= MAX_SCOPE_RECORDS_PER_IMAGE {
                    cut = true;
                    self.capped = true;
                    self.ceilings.insert("MAX_SCOPE_RECORDS_PER_IMAGE");
                    return true;
                }
                self.scopes_read += 1;
                false
            });
            if cut {
                self.cxx_cut_tables.insert(table);
            }
            self.cxx_validated.insert(table, records.clone());
            records
        };
        let status = if !magic_ok {
            "magic_failed"
        } else if self.cxx_cut_tables.contains(&table) {
            "cut"
        } else if records.is_some() {
            "accepted"
        } else {
            "refused"
        };
        if route == "anchored" || magic_ok {
            let targets = records
                .as_ref()
                .map(|rs| rs.iter().map(|r| r.1).collect())
                .unwrap_or_else(|| {
                    if status == "refused" {
                        self.cxx_diagnostic_targets(table)
                    } else {
                        Vec::new()
                    }
                });
            self.cxx_routes
                .insert((route, table), (records.is_some(), targets));
            self.cxx_route_status.insert((route, table), status);
        }
        if let Some(records) = &records {
            self.record_cxx_slots(table, records);
        }
        records
    }

    fn record_cxx_slots(&mut self, table: u32, records: &[(u32, u32)]) {
        if !self.variant.cxx_unified {
            for &(site, target) in records {
                self.cxx_eh.entry(target).or_insert((table, site));
                self.cxx_slots.insert(site, (table, target));
            }
            return;
        }
        for &(site, target) in records {
            let selected = self.cxx_slots.entry(site).or_insert((table, target));
            *selected = (*selected).min((table, target));
            // Derive the target summary from the same selected slot. Updating
            // only this target avoids rebuilding the whole map per FuncInfo.
            let (table, target) = *selected;
            let chosen = self.cxx_eh.entry(target).or_insert((table, site));
            *chosen = (*chosen).min((table, site));
        }
    }

    // All instruction readers, including proposal/anchor checks, share this
    // round's memo and accounting. Per-walk visited is deliberately separate.
    fn instruction(&mut self, at: u32) -> Option<(Instruction, iced_x86::ConstantOffsets)> {
        if self.variant.memo
            && let Some(value) = self.memo.get(&at)
        {
            return *value;
        }
        if self.left < 15 {
            return None;
        }
        let value = decode(self.image, at);
        let bytes = value.map_or(15, |(i, _)| i.len() as u64);
        {
            self.left -= bytes;
            self.decoded += bytes;
            *self
                .round_bytes
                .last_mut()
                .unwrap()
                .entry("auxiliary")
                .or_default() += bytes;
            for byte in at..at.saturating_add(bytes as u32) {
                if self.bits.set(byte, 0) {
                    self.unique_bytes += 1;
                }
            }
        }
        if self.variant.memo {
            self.memo.insert(at, value);
        }
        value
    }

    // R2 refusal-only scan: relocation operands, never GT or a prologue scan.
    // Trying the four possible operand offsets also admits mov reg,imm32 and
    // prefixed immediates, while checking iced's exact operand offset/width.
    fn eh4_tables(&mut self) {
        let sites: Vec<_> = self
            .reloc
            .iter()
            .copied()
            .filter(|&site| self.image.is_code_rva(site))
            .collect();
        let mut referenced = BTreeSet::new();
        for site in sites {
            if self.checkpoint.tick() || self.left < 15 {
                break;
            }
            let Some(table) = pointer(self.image, site) else {
                continue;
            };
            if !self.image.sections().iter().any(|s| {
                s.rva <= table && table < s.end_rva() && s.characteristics & 0xA000_0000 == 0
            }) {
                continue;
            }
            for delta in 1..=11 {
                let Some(at) = site.checked_sub(delta) else {
                    continue;
                };
                if let Some((_, offsets)) = self.instruction(at)
                    && offsets.immediate_size() == 4
                    && offsets.immediate_offset() as u32 == delta
                {
                    referenced.insert(table);
                    break;
                }
            }
        }
        for table in referenced {
            if self.variant.s3_scan_skip_all { // s3:
                continue; // s3:
            } // s3: fixture seam (EH4 tables too)
            if self.variant.cxx_eh {
                if self.variant.cxx_unified {
                    if self.variant.cxx_scan_skip != Some(table) {
                        self.unified_cxx(table, "code-immediate");
                    }
                } else {
                    let records = self.cxx_records(table).unwrap_or_default();
                    self.record_cxx_slots(table, &records);
                }
            }
            for (at, _) in self.eh4_records(table) {
                self.eh4.entry(at).or_insert(table);
            }
        }
    }

    // s3: S3-pre: each relocated push imm32 in code whose pointer is a C++
    // s3: registration (an EH thunk, FS:[0] after the push) goes through the
    // s3: anchored route before round 1, charged like any instruction read.
    // s3: The operand search is eh4_tables's: the first offset that decodes.
    fn s3_prepass(&mut self) { // s3:
        let image = self.image; // s3:
        let memory = image.as_memory(); // s3:
        let sites: Vec<_> = self // s3:
            .reloc // s3:
            .iter() // s3:
            .copied() // s3:
            .filter(|&site| image.is_code_rva(site)) // s3:
            .collect(); // s3:
        for site in sites { // s3:
            if self.checkpoint.tick() || self.left < 15 { // s3:
                break; // s3:
            } // s3:
            let Some(target) = pointer(image, site).filter(|&t| image.is_code_rva(t)) else { // s3:
                continue; // s3:
            }; // s3:
            for delta in 1..=11 { // s3:
                let Some(at) = site.checked_sub(delta) else { // s3:
                    continue; // s3:
                }; // s3:
                let Some((i, offsets)) = self.instruction(at) else { // s3:
                    continue; // s3:
                }; // s3:
                if offsets.immediate_size() != 4 || offsets.immediate_offset() as u32 != delta { // s3:
                    continue; // s3:
                } // s3:
                if i.mnemonic() == Mnemonic::Push // s3:
                    && self.touches_fs(at + i.len() as u32) // s3:
                    && rdex::pe_cxx_eh::x86_eh_thunk(&memory, image.base(), target).is_some() // s3:
                { // s3:
                    self.anchored(at, &i, &offsets); // s3:
                } // s3:
                break; // s3:
            } // s3:
        } // s3:
    } // s3:
    fn eh4_records(&mut self, table: u32) -> Vec<(u32, &'static str)> {
        if let Some(cached) = self.scope_cache.get(&table) {
            return cached.clone();
        }
        let mut result = Vec::new();
        let Some(section) = self.image.sections().iter().find(|s| {
            s.rva <= table && table < s.end_rva() && s.characteristics & 0xA000_0000 == 0
        }) else {
            return result;
        };
        // The header occupies all sixteen bytes even when the GS cookie is
        // absent (-2). Offsets are signed stack-frame offsets, not pointers.
        if table
            .checked_add(16)
            .is_none_or(|end| end > section.end_rva())
            || self
                .image
                .image()
                .get(table as usize..table as usize + 16)
                .is_none()
        {
            return result;
        }
        for n in 0..MAX_SCOPE {
            if self.checkpoint.tick() || self.scopes_read >= MAX_SCOPE_RECORDS_PER_IMAGE {
                break;
            }
            self.scopes_read += 1;
            let Some(at) = table.checked_add(16 + n as u32 * 12) else {
                break;
            };
            if at.checked_add(12).is_none_or(|end| end > section.end_rva()) {
                break;
            }
            let Some(bytes) = self.image.image().read_array::<12>(at as usize) else {
                break;
            };
            let level = u32::from_le_bytes(bytes[..4].try_into().unwrap());
            if level != 0xffff_fffe && level >= n as u32 {
                break;
            }
            let Some(handler) = pointer(self.image, at + 8).filter(|&r| self.image.is_code_rva(r))
            else {
                break;
            };
            if !self.reloc.contains(&(at + 8)) {
                break;
            }
            let filter = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
            if filter != 0 {
                let Some(filter) =
                    pointer(self.image, at + 4).filter(|&r| self.image.is_code_rva(r))
                else {
                    break;
                };
                if !self.reloc.contains(&(at + 4)) {
                    break;
                }
                result.push((filter, "SEH filter"));
            }
            result.push((
                handler,
                if filter == 0 {
                    "SEH finally"
                } else {
                    "SEH handler"
                },
            ));
        }
        self.scope_cache.insert(table, result.clone());
        result
    }

    fn propose(&mut self, mut p: Proposal) {
        let mut seen = BTreeSet::new();
        loop {
            if !self.image.is_code_rva(p.target) || !seen.insert(p.target) {
                break;
            }
            if !self.nodes.contains_key(&p.target) && self.nodes.len() >= MAX_FUNCTION_CANDIDATES {
                self.capped = true;
                self.ceilings.insert("MAX_FUNCTION_CANDIDATES");
                break;
            }
            if self.nodes.entry(p.target).or_default().table {
                break;
            }
            if let Some(&table) = self.eh4.get(&p.target).or_else(|| {
                (!self.variant.cxx_site)
                    .then(|| self.cxx_eh.get(&p.target))
                    .flatten()
                    .map(|v| &v.0)
            }) {
                let node = self.nodes.get_mut(&p.target).unwrap();
                node.reason = Some(Reason::ScopeFunclet(table));
                node.sources.insert(p.source);
                break;
            }
            // Preserve the refused slot proposal before thunk forwarding can
            // change its target/source. Independent proposals are unaffected.
            if !self.variant.cxx_unified && self.cxx_slot_refusal(&p).is_some() {
                self.proposals.push(p);
                break;
            }
            if let Some((i, _)) = self.instruction(p.target)
                && i.mnemonic() == Mnemonic::Jmp
                && i.len() == 5
                && let Some(target) = near(self.image, &i)
            {
                let node = self.nodes.get_mut(&p.target).unwrap();
                node.reason = Some(Reason::JumpThunkTarget(target));
                node.sources.insert(p.source);
                if self.variant.s2_scope {
                    break;
                }
                if self.variant.cxx_unified {
                    self.unified_thunks.insert(p.target, target);
                    self.unified_proposals
                        .entry(p.target)
                        .or_default()
                        .push(self.proposals.len());
                    self.proposals.push(p.clone());
                }
                let s3_pointer = p.source == Source::RelocatedPointer && p.owner.is_none(); // s3:
                p.target = target;
                p.source = Source::JumpThunkTarget;
                if !self.variant.thunk_inheritance {
                    p.valid = false;
                    p.call_like = false;
                    p.root = false;
                }
                if self.variant.s3_df && !self.s3_release && s3_pointer { // s3:
                    // s3: S3-df holds the forward
                    self.s3_deferred.push(p); // s3:
                    break; // s3:
                } // s3:
                continue;
            }
            if self.variant.cxx_unified {
                self.unified_proposals
                    .entry(p.target)
                    .or_default()
                    .push(self.proposals.len());
            }
            self.proposals.push(p);
            break;
        }
    }

    fn touches_fs(&mut self, at: u32) -> bool {
        if let Some(&yes) = self.fs_cache.get(&at) {
            return yes;
        }
        let mut cursor = at;
        let mut yes = false;
        for _ in 0..64 {
            if self.checkpoint.tick() {
                break;
            }
            let Some((i, _)) = self.instruction(cursor) else {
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
            cursor += i.len() as u32;
        }
        self.fs_cache.insert(at, yes);
        yes
    }

    fn anchored(
        &mut self,
        at: u32,
        i: &Instruction,
        offsets: &iced_x86::ConstantOffsets,
    ) -> Vec<(u32, &'static str)> {
        if (self.variant.s2_scope && !self.variant.s2_eh)
            || i.mnemonic() != Mnemonic::Push
            || offsets.immediate_size() != 4
        {
            return Vec::new();
        }
        let site = at + offsets.immediate_offset() as u32;
        if !self.reloc.contains(&site) {
            return Vec::new();
        }
        let Some(target) = pointer(self.image, site) else {
            return Vec::new();
        };
        let next = at + i.len() as u32;
        // A C++ registration thunk must be pushed in a registration prologue,
        // not merely passed as an arbitrary callback: FS:[0] follows nearby.
        if self.image.is_code_rva(target) && self.touches_fs(next) {
            if let Some(cached) = self.scope_cache.get(&target) {
                return cached.clone();
            }
            let mut result = Vec::new();
            let memory = self.image.as_memory();
            if self.variant.cxx_unified {
                if let Some(t) = rdex::pe_cxx_eh::x86_eh_thunk(&memory, self.image.base(), target) {
                    let mov = target + t.mov_offset as u32;
                    let site = mov + 1;
                    let status = if !self.reloc.contains(&site) {
                        "unrelocated"
                    } else if let Some((i, off)) = self.instruction(mov) {
                        if i.mnemonic() == Mnemonic::Mov
                            && i.op0_register() == Register::EAX
                            && off.immediate_size() == 4
                            && off.immediate_offset() == 1
                        {
                            result = self
                                .unified_cxx(t.func_info_rva, "anchored")
                                .unwrap_or_default()
                                .into_iter()
                                .map(|(_, rva)| (rva, "C++ funclet"))
                                .collect();
                            self.cxx_route_status[&("anchored", t.func_info_rva)]
                        } else {
                            "unrelocated"
                        }
                    } else {
                        "cut"
                    };
                    let targets = if status == "unrelocated" {
                        self.cxx_diagnostic_targets(t.func_info_rva)
                    } else {
                        self.cxx_routes
                            .get(&("anchored", t.func_info_rva))
                            .map(|r| r.1.clone())
                            .unwrap_or_default()
                    };
                    if matches!(status, "unrelocated" | "cut") {
                        self.cxx_routes
                            .insert(("anchored", t.func_info_rva), (false, targets.clone()));
                        self.cxx_route_status
                            .insert(("anchored", t.func_info_rva), status);
                    }
                    self.cxx_anchors
                        .insert(target, (t.func_info_rva, site, status, targets));
                }
            } else if let Some(t) =
                rdex::pe_cxx_eh::x86_eh_thunk(&memory, self.image.base(), target)
                && let Ok(info) = rdex::pe_cxx_eh::read_func_info3(
                    &memory,
                    self.image.base(),
                    t.func_info_rva,
                    rdex::pe_cxx_eh::Layout::X86Absolute,
                )
            {
                for u in info.unwind_map {
                    if let Some(rva) = u.action.action_rva() {
                        result.push((rva, "C++ unwind"));
                    }
                }
                for t in info.try_blocks {
                    for h in t.handlers {
                        result.push((h.handler_rva, "C++ catch"));
                    }
                }
            }
            self.scope_cache.insert(target, result.clone());
            return result;
        }
        let Some(s) = self
            .image
            .sections()
            .iter()
            .find(|s| s.rva <= target && target < s.end_rva())
        else {
            return Vec::new();
        };
        if s.characteristics & 0xA000_0000 != 0 {
            return Vec::new();
        }
        let Some((following, off)) = self.instruction(next) else {
            return Vec::new();
        };
        let callee = if following.flow_control() == FlowControl::Call {
            near(self.image, &following)
        } else if following.mnemonic() == Mnemonic::Push
            && off.immediate_size() == 4
            && self.reloc.contains(&(next + off.immediate_offset() as u32))
        {
            pointer(self.image, next + off.immediate_offset() as u32)
        } else {
            None
        };
        if !callee.is_some_and(|c| self.touches_fs(c)) {
            return Vec::new();
        }
        if let Some(cached) = self.scope_cache.get(&target) {
            return cached.clone();
        }
        self.eh4_records(target)
    }

    fn walk(&mut self, start: u32, known: &BTreeMap<u32, bool>) -> Walk {
        let mut walk = Walk::default();
        let begin_proposals = self.proposals.len();
        let mut pending = vec![(start, false, false, false, true, "fall-through", None, None)];
        // Per-walk visited keeps tail, M-8 weakness, R9 call-fall history and
        // R6 strong-path state separate. A stronger state must propagate.
        let mut visited: HashMap<u32, u16> = HashMap::new();
        let mut decoded = BTreeSet::new();
        let mut local = 0u64;
        let mut local_targets = BTreeSet::new();
        let mut violations = Vec::new();
        while let Some((
            mut at,
            mut tail,
            mut weak,
            mut after_call,
            mut strong,
            mut edge,
            mut origin,
            mut first_call,
        )) = pending.pop()
        {
            let mut segment: Vec<usize> = Vec::new();
            loop {
                if self.checkpoint.tick() {
                    walk.cut = true;
                    break;
                }
                if at != start && self.nodes.get(&at).is_some_and(|n| n.table) {
                    break;
                }
                if in_data(&self.data, at) || !self.image.is_code_rva(at) {
                    break;
                }
                let state_index = (tail as usize) * 8
                    + (weak as usize) * 4
                    + (after_call as usize) * 2
                    + usize::from(!strong);
                let state = 1 << state_index;
                let seen = visited.entry(at).or_default();
                // owned/call-free dominates tail/after-call. Propagate a
                // stronger state when necessary, never a weaker duplicate.
                if *seen
                    & [
                        1, 3, 5, 15, 17, 51, 85, 255, 257, 771, 1285, 3855, 4369, 13107, 21845,
                        65535,
                    ][state_index]
                    != 0
                {
                    break;
                }
                *seen |= state;
                let fresh = decoded.insert(at);
                if fresh && (local + 15 > u64::from(MAX_FUNCTION_DECODE_BYTES) || self.left < 15) {
                    self.ceilings.insert(if self.left < 15 {
                        "global decode bytes"
                    } else {
                        "MAX_FUNCTION_DECODE_BYTES"
                    });
                    walk.cut = true;
                    break;
                }
                let before = self.decoded;
                let Some((i, offsets)) = self.instruction(at) else {
                    // Exhaustion must not overwrite an invalid decode that
                    // actually ran and spent the last available bytes.
                    let ran = self.decoded != before || self.memo.contains_key(&at);
                    if ran {
                        walk.invalid_paths.push((at, strong, weak, first_call));
                    }
                    if !ran {
                        walk.cut = true;
                    } else if strong {
                        walk.bad.get_or_insert(at);
                        walk.bad_rule.get_or_insert("R6(a)");
                    }
                    break;
                };
                let len = i.len() as u32;
                if fresh {
                    local += u64::from(len);
                    walk.instructions.push((at, len as u8));
                }
                let charge = self.decoded - before;
                if charge != 0 {
                    let stats = self.round_bytes.last_mut().unwrap();
                    *stats.entry("auxiliary").or_default() -= charge;
                    *stats
                        .entry(if weak {
                            "weak"
                        } else if tail {
                            "tail"
                        } else {
                            "owned"
                        })
                        .or_default() += charge;
                }
                let next = at + len;
                let mut inconsistent = false;
                for b in at.saturating_sub(3)..next {
                    if !self.bits.get(b, 3) {
                        continue;
                    }
                    let immediate = b == at + offsets.immediate_offset() as u32
                        && offsets.immediate_size() == 4;
                    let displacement = b == at + offsets.displacement_offset() as u32
                        && offsets.displacement_size() == 4;
                    if !immediate && !displacement {
                        inconsistent = true;
                        break;
                    }
                }
                if self.variant.r9 && inconsistent {
                    if fresh {
                        walk.instructions.pop();
                    }
                    violations.push((at, segment.clone()));
                    if !after_call {
                        walk.bad.get_or_insert(at);
                        walk.bad_rule.get_or_insert("R9");
                    }
                    break;
                }
                // Publish only R9-consistent instructions in this walk. Global
                // overlap evidence is reconstructed from live owners at judgement.
                walk.cover(at, next, tail, weak, (edge, origin), first_call);
                if local_targets.contains(&at) {
                    segment.clear();
                }
                if i.mnemonic() == Mnemonic::Hlt {
                    break;
                }
                for (rva, kind) in self.anchored(at, &i, &offsets) {
                    // Site-keyed C++ refusal does not label every proposal of
                    // the handler as a funclet. Keep its charged body walk and
                    // normal ownership: calls inside it still need discovery.
                    if !self.variant.cxx_site || !kind.starts_with("C++ ") {
                        self.funclets
                            .entry(rva)
                            .and_modify(|v| {
                                if start < v.0 {
                                    *v = (start, kind);
                                }
                            })
                            .or_insert((start, kind));
                    }
                    pending.push((rva, false, false, false, false, "funclet", Some(at), None));
                }
                let first = self.proposals.len();
                if !self.variant.s2_scope
                    && offsets.immediate_size() == 4
                    && matches!(i.mnemonic(), Mnemonic::Push | Mnemonic::Mov)
                {
                    let site = at + offsets.immediate_offset() as u32;
                    if self.reloc.contains(&site)
                        && let Some(target) = pointer(self.image, site)
                    {
                        self.propose(Proposal {
                            owner: Some(start),
                            target,
                            site,
                            source: Source::CodeImmediate,
                            call_like: false,
                            root: false,
                            valid: true,
                            cut: false,
                        });
                    }
                }
                match i.flow_control() {
                    FlowControl::Call => {
                        if let Some(target) = near(self.image, &i)
                            .filter(|t| *t != next && self.image.is_code_rva(*t))
                        {
                            self.direct_targets.insert(target);
                            self.propose(Proposal {
                                owner: Some(start),
                                target,
                                site: at,
                                source: Source::DirectCall,
                                call_like: true,
                                root: false,
                                valid: true,
                                cut: false,
                            });
                        }
                        segment.extend(first..self.proposals.len());
                        // Call fall-through starts a local R9 refusal region.
                        segment.clear();
                        first_call.get_or_insert(at);
                        weak = true;
                        after_call = true;
                        strong = false;
                        edge = "weak";
                        origin = Some(at);
                        at = next;
                    }
                    FlowControl::IndirectCall => {
                        segment.clear();
                        first_call.get_or_insert(at);
                        weak = true;
                        after_call = true;
                        strong = false;
                        edge = "weak";
                        origin = Some(at);
                        at = next;
                    }
                    FlowControl::ConditionalBranch => {
                        if let Some(target) = near(self.image, &i) {
                            self.branch_targets.insert(target);
                            local_targets.insert(target);
                            if self.variant.follow_jcc {
                                pending.push((
                                    target,
                                    tail,
                                    self.variant.inherit_weak && weak,
                                    after_call,
                                    false,
                                    "jcc",
                                    Some(at),
                                    first_call,
                                ));
                            }
                        }
                        segment.extend(first..self.proposals.len());
                        strong = false;
                        at = next;
                    }
                    FlowControl::UnconditionalBranch => {
                        let Some(target) = near(self.image, &i) else {
                            break;
                        };
                        self.branch_targets.insert(target);
                        local_targets.insert(target);
                        if i.len() == 5 {
                            if self.variant.stop_tail
                                && known
                                    .get(&target)
                                    .is_some_and(|call| self.variant.stop_any || *call)
                                && (!self.variant.cxx_unified || self.unified_tail_boundary(target))
                            {
                                if self.variant.cxx_unified {
                                    walk.known_stops.insert(target);
                                }
                                break;
                            }
                            tail = true;
                        }
                        pending.push((
                            target,
                            tail,
                            self.variant.inherit_weak && weak,
                            after_call,
                            false,
                            if i.len() == 5 {
                                "jmp rel32"
                            } else {
                                "jmp rel8"
                            },
                            Some(at),
                            first_call,
                        ));
                        break;
                    }
                    FlowControl::IndirectBranch => {
                        let site = at + offsets.displacement_offset() as u32;
                        if i.memory_index_scale() == 4
                            && i.memory_index() != Register::None
                            && i.memory_base() == Register::None
                            && offsets.displacement_size() == 4
                            && self.reloc.contains(&site)
                            && let Some(table) = pointer(self.image, site)
                        {
                            let targets = if let Some(targets) = self.tables.get(&table) {
                                targets.clone()
                            } else {
                                let mut targets = Vec::new();
                                for n in 0..MAX_TABLE {
                                    if self.checkpoint.tick() {
                                        walk.cut = true;
                                        break;
                                    }
                                    let Some(slot) = table.checked_add(4 * n as u32) else {
                                        break;
                                    };
                                    if !self.reloc.contains(&slot) {
                                        break;
                                    }
                                    let Some(target) = pointer(self.image, slot)
                                        .filter(|&t| self.image.is_code_rva(t))
                                    else {
                                        break;
                                    };
                                    targets.push(target);
                                }
                                self.tables.insert(table, targets.clone());
                                targets
                            };
                            let entries = targets.len();
                            self.s3_jump_tables // s3:
                                .entry(table) // s3:
                                .or_insert((start, at, entries)); // s3: F4
                            for (n, target) in targets.into_iter().enumerate() {
                                let slot = table + 4 * n as u32;
                                self.consumed.insert(slot);
                                self.table_marks
                                    .entry(slot)
                                    .and_modify(|strong| *strong |= !weak)
                                    .or_insert(!weak);
                                local_targets.insert(target);
                                pending.push((
                                    target,
                                    false,
                                    self.variant.inherit_weak && weak,
                                    after_call,
                                    false,
                                    "table",
                                    Some(at),
                                    first_call,
                                ));
                            }
                            self.max_table = self.max_table.max(entries);
                            if entries == MAX_TABLE
                                && table.checked_add(4 * entries as u32).is_some_and(|slot| {
                                    self.reloc.contains(&slot)
                                        && pointer(self.image, slot)
                                            .is_some_and(|r| self.image.is_code_rva(r))
                                })
                            {
                                self.ceilings.insert("MAX_TABLE");
                                walk.cut = true;
                            }
                            if entries != 0 && self.variant.mark_data {
                                self.consumed.insert(table);
                            }
                        }
                        break;
                    }
                    FlowControl::Next | FlowControl::XbeginXabortXend => {
                        segment.extend(first..self.proposals.len());
                        at = next;
                    }
                    FlowControl::Return | FlowControl::Interrupt | FlowControl::Exception => break,
                }
            }
            if walk.cut {
                break;
            }
        }
        // A backwards or not-yet-visited branch may reveal the boundary after
        // the violation was seen. Apply local R9 refusals after all arms have
        // been visited; another walk's targets never affect this region.
        for (at, proposals) in violations {
            let boundary = local_targets.range(..=at).next_back().copied().unwrap_or(0);
            for index in proposals {
                if self.proposals[index].site >= boundary {
                    self.proposals[index].valid = false;
                }
            }
        }
        walk.bytes = local;
        walk.instructions.sort_unstable();
        walk.instructions.dedup();
        let strong = if self.variant.weak_evidence {
            Vec::new()
        } else {
            merge_ranges(
                walk.runs
                    .iter()
                    .filter(|r| !r.weak)
                    .map(|r| (r.lo, r.hi))
                    .collect(),
            )
        };
        let mut previous: Option<(u32, u8)> = None;
        for &(at, len) in &walk.instructions {
            if self.checkpoint.tick() {
                walk.cut = true;
                break;
            }
            if !self.variant.weak_evidence
                && !(if self.variant.path_strength {
                    walk.strong_starts.contains(&at)
                } else {
                    in_data(&strong, at)
                })
            {
                continue;
            }
            if previous.is_some_and(|(lo, size)| lo + u32::from(size) > at) {
                walk.self_bad = Some(at);
                break;
            }
            previous = Some((at, len));
        }
        if walk.cut {
            for p in &mut self.proposals[begin_proposals..] {
                p.cut = true;
            }
        }
        walk
    }

    fn relocated(&mut self, map: &FunctionMap) -> anyhow::Result<()> {
        let loader = merge_ranges(
            rdex::loader_written_ranges_for_oracle(self.image)?
                .into_iter()
                .map(|(_, at, len)| (at, at.saturating_add(len)))
                .collect(),
        );
        let mut data: Vec<(u32, u32)> = map
            .data()
            .iter()
            .map(|d| {
                (
                    d.start,
                    d.extent
                        .as_ref()
                        .map_or(d.start.saturating_add(1), |r| r.end),
                )
            })
            .collect();
        for n in 0..16 {
            if let Some((at, len)) = self.image.data_directory(n) {
                data.push((at, at.saturating_add(len)));
            }
        }
        let data = merge_ranges(data);
        let sites: Vec<u32> = self.reloc.iter().copied().collect();
        for site in sites {
            if self.checkpoint.tick() {
                break;
            }
            let Some(s) = self
                .image
                .sections()
                .iter()
                .find(|s| s.rva <= site && site < s.end_rva())
            else {
                continue;
            };
            if s.characteristics & 0xA000_0000 != 0 || in_data(&loader, site) {
                continue;
            }
            let Some(target) = pointer(self.image, site).filter(|t| self.image.is_code_rva(*t))
            else {
                continue;
            };
            let t = self
                .image
                .sections()
                .iter()
                .find(|s| s.rva <= target && target < s.end_rva())
                .unwrap();
            let end = t.rva.saturating_add(if t.virtual_size == 0 {
                t.raw_size
            } else {
                t.virtual_size
            });
            if target >= end
                || in_data(&data, target)
                || (target == t.rva
                    && site.checked_add(4).and_then(|s| pointer(self.image, s)) == Some(end))
            {
                continue;
            }
            self.propose(Proposal {
                owner: None,
                target,
                site,
                source: Source::RelocatedPointer,
                call_like: false,
                root: true,
                valid: true,
                cut: false,
            });
        }
        Ok(())
    }

    // Prospective graph: never filter an edge using last round's final
    // acceptance. The first support pass filters intrinsically refused nodes;
    // containment and the final support pass then make this round's decision.
    fn cxx_slot_refusal(&self, p: &Proposal) -> Option<u32> {
        if !self.variant.cxx_site || p.source != Source::RelocatedPointer {
            return None;
        }
        self.cxx_slots
            .get(&p.site)
            .and_then(|&(table, target)| (target == p.target).then_some(table))
    }

    fn cxx_forwarded_refusal(&self, p: &Proposal) -> Option<u32> {
        if self.variant.cxx_unified && p.source == Source::JumpThunkTarget && p.owner.is_none() {
            self.cxx_slots.get(&p.site).and_then(|&(_, target)| {
                (pointer(self.image, p.site) == Some(target)).then_some(target)
            })
        } else {
            None
        }
    }

    // A snapshot's known start stops being a boundary when its only support
    // was forwarded from a now-refused slot. Independent proposals still count.
    fn unified_tail_boundary(&self, target: u32) -> bool {
        let Some(indices) = self.unified_proposals.get(&target) else {
            return true;
        };
        !indices.iter().any(|&i| {
            self.cxx_slot_refusal(&self.proposals[i]).is_some()
                || self.cxx_forwarded_refusal(&self.proposals[i]).is_some()
        }) || indices.iter().any(|&i| self.admissible(&self.proposals[i]))
    }

    fn admissible(&self, p: &Proposal) -> bool {
        self.cxx_slot_refusal(p).is_none()
            && self.cxx_forwarded_refusal(p).is_none()
            && p.valid
            && !p.cut
            && !(p.source == Source::RelocatedPointer && self.consumed.contains(&p.site))
            && (p.call_like || !self.has_cf || self.cf.contains(&p.target))
            && (p.root || p.owner.is_some())
    }

    fn eligible(&self, p: &Proposal) -> bool {
        self.admissible(p) && (p.root || p.owner.is_some_and(|at| self.nodes[&at].accepted))
    }

    fn refresh_evidence(&mut self) {
        let mut evidence: BTreeMap<u32, (BTreeSet<Source>, bool)> = BTreeMap::new();
        for p in &self.proposals {
            if self.checkpoint.tick() {
                break;
            }
            if self.eligible(p) {
                let value = evidence.entry(p.target).or_default();
                value.0.insert(p.source);
                value.1 |= p.call_like;
            }
        }
        for (&at, node) in &mut self.nodes {
            if self.checkpoint.tick() {
                break;
            }
            if node.accepted && !node.table {
                let (sources, call_like) = evidence.remove(&at).unwrap_or_default();
                node.sources = sources;
                node.call_like = call_like;
            }
        }
    }

    // Compact semantic state, excluding work counters and per-round memos.
    // Source masks avoid allocating a BTreeSet for each witness comparison.
    fn state(&self) -> Vec<(u32, bool, bool, bool, u8, Option<Reason>)> {
        self.nodes
            .iter()
            .map(|(&at, n)| {
                (
                    at,
                    n.accepted,
                    n.viable,
                    n.call_like,
                    n.sources
                        .iter()
                        .fold(0, |mask, source| mask | (1 << *source as u8)),
                    n.reason.clone(),
                )
            })
            .collect()
    }

    /// Edges are materialised by interval/range joins, not all pairs of starts.
    /// Output E is explicitly charged in complexity: overlapping owner runs
    /// can produce more edges than runs. Sorting/dedup is O(E log E).
    fn containment(&mut self) -> Vec<(u32, u32, bool)> {
        let mut ownership: BTreeMap<(u32, u32), (bool, bool)> = BTreeMap::new();
        if self.variant.relations {
            self.relations.sync(
                &self.nodes,
                &self.walks,
                self.variant.weak_evidence,
                self.variant.path_strength,
                &mut self.checkpoint,
            );
            ownership.extend(self.relations.ownership.iter().filter_map(
                |(&(owner, target), &value)| {
                    (self.nodes[&owner].accepted && self.nodes[&target].accepted)
                        .then_some(((owner, target), value))
                },
            ));
        } else {
            for (&owner, walk) in &self.walks {
                if !self.nodes[&owner].accepted {
                    continue;
                }
                for run in &walk.runs {
                    for (&target, node) in self.nodes.range(run.lo..run.hi) {
                        if self.checkpoint.tick() {
                            return Vec::new();
                        }
                        if target == owner || node.table || !node.accepted {
                            continue;
                        }
                        ownership
                            .entry((owner, target))
                            .and_modify(|(tail, weak)| {
                                *tail &= run.tail;
                                *weak &= run.weak;
                            })
                            .or_insert((run.tail, run.weak));
                    }
                }
            }
        }
        let mut edges = Vec::new();
        for ((owner, target), (tail, weak)) in ownership {
            if self.checkpoint.tick() {
                break;
            }
            let node = &self.nodes[&target];
            // Union first, judgement second: owned dominates tail-owned and
            // a call-free path refutes "after-call-only". In particular a
            // mixed owned/tail byte is not a jump-entered demotion (Q-2).
            if tail && !self.variant.tail_as_owned && (node.call_like || self.variant.tail_all) {
                continue;
            }
            if weak
                && ((self.variant.weak_boundaries
                    && !self.walks[&owner].weak_starts.contains(&target))
                    || (self.variant.weak_after_call && node.call_like))
            {
                continue;
            }
            edges.push((owner, target, tail));
        }
        edges
    }

    fn judge(&mut self) -> Vec<u32> {
        let mut evidence: BTreeMap<u32, (BTreeSet<Source>, bool)> = BTreeMap::new();
        let mut rejected = BTreeMap::new();
        let mut origin_refusals = BTreeMap::new();
        for p in &self.proposals {
            if self.checkpoint.tick() {
                break;
            }
            if !self.admissible(p) {
                if self.variant.cxx_unified {
                    if let Some(table) = self.cxx_slot_refusal(p) {
                        origin_refusals
                            .entry(p.target)
                            .or_insert(Reason::ScopeFunclet(table));
                    } else if let Some(origin) = self.cxx_forwarded_refusal(p) {
                        origin_refusals
                            .entry(p.target)
                            .or_insert(Reason::ProposerDemoted(origin));
                    }
                }
                rejected
                    .entry(p.target)
                    .or_insert(if let Some(table) = self.cxx_slot_refusal(p) {
                        Reason::ScopeFunclet(table)
                    } else if let Some(origin) = self.cxx_forwarded_refusal(p) {
                        Reason::ProposerDemoted(origin)
                    } else if !p.valid {
                        Reason::BodyInconsistent(p.site)
                    } else if p.cut {
                        Reason::NotJudged
                    } else if self.consumed.contains(&p.site) {
                        Reason::Data
                    } else if !p.root && p.owner.is_none_or(|at| !self.nodes[&at].accepted) {
                        Reason::ProposerDemoted(p.owner.unwrap_or(p.site))
                    } else {
                        Reason::NotInGuardTable
                    });
                continue;
            }
            let e = evidence.entry(p.target).or_default();
            e.0.insert(p.source);
            e.1 |= p.call_like;
        }
        let addresses: Vec<_> = self.nodes.keys().copied().collect();
        for at in addresses {
            if self.checkpoint.tick() {
                break;
            }
            if self.nodes[&at].table {
                continue;
            }
            // Re-judge original slots and every forwarded edge from current
            // facts. Never attach the slot's ScopeFunclet to the destination.
            if self.variant.cxx_unified {
                if !evidence.contains_key(&at)
                    && let Some(reason) = origin_refusals.get(&at)
                {
                    let n = self.nodes.get_mut(&at).unwrap();
                    n.reason = Some(reason.clone());
                    n.accepted = false;
                    n.viable = false;
                    n.sources.clear();
                    continue;
                }
                if let Some(&target) = self.unified_thunks.get(&at) {
                    let n = self.nodes.get_mut(&at).unwrap();
                    n.reason = Some(Reason::JumpThunkTarget(target));
                    n.accepted = false;
                    continue;
                }
            }
            // R3 belongs to the thunk itself, not its forwarded proposal.
            if matches!(self.nodes[&at].reason, Some(Reason::JumpThunkTarget(_))) {
                continue;
            }
            let self_conflict = self.walks.get(&at).and_then(|w| w.self_bad);
            let reason = if let Some(bad) = self_conflict {
                Some(Reason::BodyInconsistent(bad))
            } else if let Some(&table) = self.eh4.get(&at).or_else(|| {
                (!self.variant.cxx_site)
                    .then(|| self.cxx_eh.get(&at))
                    .flatten()
                    .map(|v| &v.0)
            }) {
                Some(Reason::ScopeFunclet(table))
            } else if in_data(&self.data, at) {
                Some(Reason::Data)
            } else if let Some(&(owner, _)) = self.funclets.get(&at) {
                Some(Reason::ScopeFunclet(owner))
            } else if let Some(w) = self.walks.get(&at) {
                if let Some(bad) = w.bad {
                    Some(Reason::BodyInconsistent(bad))
                } else if w.cut {
                    Some(Reason::NotJudged)
                } else {
                    None
                }
            } else {
                None
            };
            let reason = reason.or_else(|| {
                if evidence.contains_key(&at) {
                    None
                } else {
                    rejected.get(&at).cloned()
                }
            });
            let n = self.nodes.get_mut(&at).unwrap();
            n.reason = reason;
            n.accepted = n.reason.is_none() && evidence.contains_key(&at);
            if let Some((sources, call_like)) = evidence.remove(&at) {
                n.sources = sources;
                n.call_like = call_like;
            }
        }
        // R4's first-instruction check uses the same charged memo. It must not
        // overwrite a specific refusal already produced by another rule.
        let candidates: Vec<_> = self
            .nodes
            .iter()
            .filter_map(|(&at, n)| (!n.table && n.accepted).then_some(at))
            .collect();
        for at in candidates {
            let decoded_before = self.decoded;
            let reason = if let Some((i, _)) = self.instruction(at) {
                if i.mnemonic() == Mnemonic::Jmp
                    && i.op0_kind() == OpKind::Memory
                    && i.memory_base() == Register::None
                    && i.memory_index() == Register::None
                {
                    i.memory_displacement64()
                        .checked_sub(self.image.base())
                        .and_then(|v| u32::try_from(v).ok())
                        .filter(|&slot| map_iat(self.image, slot))
                        .map(Reason::ImportThunk)
                } else {
                    None
                }
            } else if self.decoded != decoded_before
                || self.memo.get(&at).is_some_and(Option::is_none)
            {
                Some(Reason::BodyInconsistent(at))
            } else {
                Some(Reason::NotJudged)
            };
            if let Some(reason) = reason {
                let n = self.nodes.get_mut(&at).unwrap();
                n.accepted = false;
                n.reason = Some(reason);
            }
        }
        for n in self.nodes.values_mut() {
            n.viable = n.accepted;
        }
        if self.variant.demote {
            let (_, cycles, residue) = self.final_demotion();
            self.cycle_choices = cycles;
            self.support_residue += residue;
        }
        self.nodes
            .iter()
            .filter_map(|(&at, n)| (n.accepted && !self.walks.contains_key(&at)).then_some(at))
            .collect()
    }

    fn support(&mut self, edges: &BTreeMap<u32, Vec<u32>>, roots: &BTreeSet<u32>) {
        let allowed: BTreeSet<u32> = self
            .nodes
            .iter()
            .filter_map(|(&at, n)| n.accepted.then_some(at))
            .collect();
        let reached = reachable(&allowed, edges, roots, &mut self.checkpoint);
        let mut proposers: BTreeMap<u32, u32> = BTreeMap::new();
        for (&q, ps) in edges {
            for &p in ps {
                proposers
                    .entry(p)
                    .and_modify(|v| *v = (*v).min(q))
                    .or_insert(q);
            }
        }
        for (&at, n) in &mut self.nodes {
            if self.checkpoint.tick() {
                break;
            }
            if n.accepted && !n.table && !reached.contains(&at) {
                n.accepted = false;
                let proposer = proposers.get(&at).copied().unwrap_or(at);
                n.reason = Some(Reason::ProposerDemoted(proposer));
            }
        }
        self.refresh_evidence();
    }

    fn final_demotion(&mut self) -> (BTreeSet<u32>, usize, usize) {
        let mut proposal_edges: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        let mut roots: BTreeSet<u32> = self
            .nodes
            .iter()
            .filter_map(|(&at, n)| n.table.then_some(at))
            .collect();
        for p in &self.proposals {
            if self.checkpoint.tick() {
                break;
            }
            if !self.admissible(p) {
                continue;
            }
            if p.root {
                roots.insert(p.target);
            } else if let Some(owner) = p.owner {
                proposal_edges.entry(owner).or_default().push(p.target);
            }
        }
        for edges in proposal_edges.values_mut() {
            edges.sort_unstable();
            edges.dedup();
        }
        self.support(&proposal_edges, &roots);
        let edges = self.containment();
        let mut graph: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
        let live: BTreeSet<u32> = self
            .nodes
            .iter()
            .filter_map(|(&at, n)| n.accepted.then_some(at))
            .collect();
        let mut causes = BTreeMap::new();
        for &(q, p, tail) in &edges {
            graph.entry(q).or_default().insert(p);
            causes.insert((q, p), Reason::InsideBody(q));
            if tail {
                self.jump_refusals.insert(p);
            }
        }
        if self.variant.relations {
            for (&(owner, target), reason) in &self.relations.alignment {
                if self.checkpoint.tick() {
                    break;
                }
                if !live.contains(&owner) || !live.contains(&target) {
                    continue;
                }
                graph.entry(owner).or_default().insert(target);
                if matches!(reason, Reason::Overlap(_)) {
                    causes.insert((owner, target), reason.clone());
                } else {
                    causes
                        .entry((owner, target))
                        .or_insert_with(|| reason.clone());
                }
            }
        } else {
            // Intervals carry their actual live owner. R5 blames the candidate in
            // an instruction interior; R6(b) blames only a walk whose instruction
            // starts there, never the aligned walk that supplied the interior.
            let mut instruction_owners: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
            for (&owner, walk) in &self.walks {
                if !live.contains(&owner) {
                    continue;
                }
                let usable = if self.variant.weak_evidence {
                    Vec::new()
                } else {
                    merge_ranges(
                        walk.runs
                            .iter()
                            .filter(|r| !r.weak)
                            .map(|r| (r.lo, r.hi))
                            .collect(),
                    )
                };
                for &(at, _) in &walk.instructions {
                    self.relation_instruction_scans += 1;
                    if self.variant.weak_evidence
                        || if self.variant.path_strength {
                            walk.strong_starts.contains(&at)
                        } else {
                            in_data(&usable, at)
                        }
                    {
                        instruction_owners.entry(at).or_default().push(owner);
                    }
                }
            }
            for (&owner, walk) in &self.walks {
                if !live.contains(&owner) {
                    continue;
                }
                let strong_ranges = if self.variant.weak_evidence {
                    Vec::new()
                } else {
                    merge_ranges(
                        walk.runs
                            .iter()
                            .filter(|r| !r.weak)
                            .map(|r| (r.lo, r.hi))
                            .collect(),
                    )
                };
                for &(at, len) in &walk.instructions {
                    self.relation_instruction_scans += 1;
                    if self.checkpoint.tick() {
                        break;
                    }
                    if !self.variant.weak_evidence
                        && !(if self.variant.path_strength {
                            walk.strong_starts.contains(&at)
                        } else {
                            in_data(&strong_ranges, at)
                        })
                    {
                        continue;
                    }
                    for (&target, n) in self.nodes.range(at + 1..at + u32::from(len)) {
                        if n.accepted && !n.table && target != owner {
                            graph.entry(owner).or_default().insert(target);
                            causes.insert((owner, target), Reason::Overlap(at));
                        }
                    }
                    for (&bad, owners) in instruction_owners.range(at + 1..at + u32::from(len)) {
                        for &other in owners {
                            if self.nodes[&other].table {
                                continue;
                            }
                            if other == owner {
                                // Self-conflict cannot be solved by dropping a
                                // different aligned owner from the graph.
                                causes.insert((owner, other), Reason::BodyInconsistent(bad));
                                graph.entry(owner).or_default().insert(other);
                            } else {
                                graph.entry(owner).or_default().insert(other);
                                causes
                                    .entry((owner, other))
                                    .or_insert(Reason::BodyInconsistent(bad));
                            }
                        }
                    }
                }
            }
        }
        let tables = self
            .nodes
            .iter()
            .filter_map(|(&at, n)| n.table.then_some(at))
            .collect();
        let (demoted, cycles, undecided) = contain(&live, &graph, &tables, &mut self.checkpoint);
        if !undecided.is_empty() {
            self.capped = true;
            self.ceilings
                .insert("containment SCC scan work: 32*(V+E+1)");
            for at in undecided {
                if !self.nodes[&at].table {
                    let n = self.nodes.get_mut(&at).unwrap();
                    n.accepted = false;
                    n.reason = Some(Reason::NotJudged);
                }
            }
        }
        let mut jump = BTreeSet::new();
        let jump_edges: BTreeSet<(u32, u32)> = edges
            .iter()
            .filter_map(|&(q, p, tail)| tail.then_some((q, p)))
            .collect();
        // The graph chooses surviving owners, not reason priority. A lower
        // RVA R1 owner must not hide R5 proved by another surviving owner.
        let kept: BTreeSet<_> = live
            .iter()
            .copied()
            .filter(|at| self.nodes[at].accepted && !demoted.contains_key(at))
            .collect();
        let mut best: BTreeMap<u32, (u8, u32, Reason)> = BTreeMap::new();
        for ((owner, target), reason) in &causes {
            if self.checkpoint.tick() {
                break;
            }
            if !kept.contains(owner) || !demoted.contains_key(target) {
                continue;
            }
            let rank = match reason {
                Reason::Overlap(_) => 0,
                Reason::BodyInconsistent(_) => 1,
                _ => 2,
            };
            best.entry(*target)
                .and_modify(|value| {
                    if (rank, *owner) < (value.0, value.1) {
                        *value = (rank, *owner, reason.clone());
                    }
                })
                .or_insert((rank, *owner, reason.clone()));
        }
        for (at, owner) in demoted {
            let (_, owner, reason) =
                best.remove(&at)
                    .unwrap_or((2, owner, Reason::InsideBody(owner)));
            if jump_edges.contains(&(owner, at)) && matches!(reason, Reason::InsideBody(_)) {
                jump.insert(at);
            }
            let n = self.nodes.get_mut(&at).unwrap();
            n.accepted = false;
            n.reason = Some(reason);
        }
        let before: BTreeSet<u32> = self
            .nodes
            .iter()
            .filter_map(|(&at, n)| n.accepted.then_some(at))
            .collect();
        self.support(&proposal_edges, &roots);
        let residue = edges
            .iter()
            .filter(|&&(q, p, _)| {
                before.contains(&q) && !self.nodes[&q].accepted && !self.nodes[&p].accepted
            })
            .count();
        (jump, cycles, residue)
    }
}

fn map_iat(image: &PeImage, slot: u32) -> bool {
    // Includes delay slots through the existing loader-written reader.
    rdex::loader_written_ranges_for_oracle(image).is_ok_and(|ranges| {
        ranges.iter().any(|&(kind, at, len)| {
            kind.contains("IAT") && at <= slot && slot < at.saturating_add(len)
        })
    })
}

fn reachable(
    allowed: &BTreeSet<u32>,
    graph: &BTreeMap<u32, Vec<u32>>,
    roots: &BTreeSet<u32>,
    checkpoint: &mut Checkpoint<'_>,
) -> BTreeSet<u32> {
    let mut seen = BTreeSet::new();
    let mut todo = VecDeque::new();
    for &r in roots {
        if allowed.contains(&r) && seen.insert(r) {
            todo.push_back(r);
        }
    }
    while let Some(q) = todo.pop_front() {
        if checkpoint.tick() {
            break;
        }
        if let Some(ps) = graph.get(&q) {
            for &p in ps {
                if checkpoint.tick() {
                    break;
                }
                if allowed.contains(&p) && seen.insert(p) {
                    todo.push_back(p);
                }
            }
        }
    }
    seen
}

/// Deterministic containment decision. Zero-indegree nodes are kept and their
/// live children demoted; demoted owners lose their edges. If a cycle remains,
/// iterative SCCs pick a *source* component, then its lowest RVA. Repeat on the
/// remaining graph, including residual cycles (Q-3). No proposal SCC is used.
///
/// Without a work ceiling, K repeated SCC scans cost O(K*(V+E)), K<=V.
/// A single shared 32*(V+E+1) visit budget covers ALL repeated SCC scans,
/// including each scanned edge. Unresolved discovered nodes are NotJudged,
/// never silently kept. Thus repeated scans have O(V+E) visits in total;
/// BTreeMap/BTreeSet operations make the real time bound O((V+E) log V).
/// Removing one node is deliberately NOT offered as a linearity proof (Q-3).
fn contain(
    live: &BTreeSet<u32>,
    graph: &BTreeMap<u32, BTreeSet<u32>>,
    tables: &BTreeSet<u32>,
    checkpoint: &mut Checkpoint<'_>,
) -> (BTreeMap<u32, u32>, usize, BTreeSet<u32>) {
    let mut remaining = live.clone();
    let mut incoming: BTreeMap<u32, usize> = live.iter().map(|&v| (v, 0)).collect();
    for ps in graph.values() {
        for p in ps {
            *incoming.get_mut(p).unwrap() += 1;
        }
    }
    let mut ready: BTreeSet<u32> = incoming
        .iter()
        .filter_map(|(&p, &n)| (n == 0).then_some(p))
        .collect();
    let mut demoted = BTreeMap::new();
    let mut cycles = 0;
    let mut scc_work =
        (live.len() as u64 + graph.values().map(|v| v.len() as u64).sum::<u64>() + 1)
            .saturating_mul(32);
    while !remaining.is_empty() {
        if checkpoint.tick() {
            break;
        }
        let q = if let Some(q) = ready.pop_first() {
            if !remaining.contains(&q) {
                continue;
            }
            q
        } else {
            cycles += 1;
            let Some(q) = source_scc_min(&remaining, graph, checkpoint, &mut scc_work) else {
                break;
            };
            q
        };
        let mut remove = vec![q];
        if let Some(ps) = graph.get(&q) {
            for &p in ps {
                if p != q && remaining.contains(&p) && !tables.contains(&p) {
                    demoted.entry(p).or_insert(q);
                    remove.push(p);
                }
            }
        }
        for p in remove {
            if !remaining.remove(&p) {
                continue;
            }
            ready.remove(&p);
            if let Some(ps) = graph.get(&p) {
                for t in ps {
                    if checkpoint.tick() {
                        break;
                    }
                    let n = incoming.get_mut(t).unwrap();
                    *n -= 1;
                    if *n == 0 && remaining.contains(t) {
                        ready.insert(*t);
                    }
                }
            }
        }
    }
    // A lower-RVA container may become ready after a higher one already
    // demoted the target. The decision is final, but its witness must be the
    // lowest *surviving* owner, not the first processed owner.
    for (&owner, targets) in graph {
        if checkpoint.tick() {
            break;
        }
        if demoted.contains_key(&owner) || remaining.contains(&owner) {
            continue;
        }
        for target in targets {
            if checkpoint.tick() {
                break;
            }
            if let Some(first) = demoted.get_mut(target) {
                *first = (*first).min(owner);
            }
        }
    }
    (demoted, cycles, remaining)
}

fn graph_tick(checkpoint: &mut Checkpoint<'_>, work: &mut u64) -> bool {
    if *work == 0 {
        return true;
    }
    *work -= 1;
    checkpoint.tick()
}

fn source_scc_min(
    live: &BTreeSet<u32>,
    graph: &BTreeMap<u32, BTreeSet<u32>>,
    checkpoint: &mut Checkpoint<'_>,
    work: &mut u64,
) -> Option<u32> {
    // Iterative Kosaraju: hostile chains cannot exhaust the native stack.
    let mut seen = BTreeSet::new();
    let mut order = Vec::new();
    let mut reverse: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for (&q, ps) in graph {
        if graph_tick(checkpoint, work) {
            return None;
        }
        if live.contains(&q) {
            for &p in ps {
                if graph_tick(checkpoint, work) {
                    return None;
                }
                if live.contains(&p) {
                    reverse.entry(p).or_default().push(q);
                }
            }
        }
    }
    for &q in live {
        if seen.contains(&q) {
            continue;
        }
        let mut stack = vec![(q, false)];
        while let Some((at, exit)) = stack.pop() {
            if graph_tick(checkpoint, work) {
                return None;
            }
            if exit {
                order.push(at);
                continue;
            }
            if !seen.insert(at) {
                continue;
            }
            stack.push((at, true));
            if let Some(ps) = graph.get(&at) {
                for &p in ps.iter().rev() {
                    if graph_tick(checkpoint, work) {
                        return None;
                    }
                    if live.contains(&p) && !seen.contains(&p) {
                        stack.push((p, false));
                    }
                }
            }
        }
    }
    let mut components = BTreeMap::new();
    let mut mins = Vec::new();
    for q in order.into_iter().rev() {
        if components.contains_key(&q) {
            continue;
        }
        let id = mins.len();
        let mut min = q;
        let mut stack = vec![q];
        while let Some(at) = stack.pop() {
            if graph_tick(checkpoint, work) {
                return None;
            }
            if components.contains_key(&at) {
                continue;
            }
            components.insert(at, id);
            min = min.min(at);
            if let Some(ps) = reverse.get(&at) {
                for &p in ps {
                    if graph_tick(checkpoint, work) {
                        return None;
                    }
                    if !components.contains_key(&p) {
                        stack.push(p);
                    }
                }
            }
        }
        mins.push(min);
    }
    let mut incoming = vec![false; mins.len()];
    for (&q, ps) in graph {
        if graph_tick(checkpoint, work) {
            return None;
        }
        if let Some(&a) = components.get(&q) {
            for p in ps {
                if graph_tick(checkpoint, work) {
                    return None;
                }
                if let Some(&b) = components.get(p)
                    && a != b
                {
                    incoming[b] = true;
                }
            }
        }
    }
    mins.into_iter()
        .enumerate()
        .filter_map(|(i, min)| (!incoming[i]).then_some(min))
        .min()
}

pub(super) fn run(
    image: &PeImage,
    map: &FunctionMap,
    variant: Variant,
    poll: &mut dyn FnMut() -> bool,
) -> anyhow::Result<ResultSet> {
    run_seeded(image, map, variant, poll, None)
}

// s3: What one iteration hands the next: the one budget's state, the unique
// s3: byte bits, and the FuncInfo tables read before round 1.
#[derive(Default)] // s3:
struct S3Carry { // s3:
    left: Option<u64>,        // s3: decode bytes left in the shared budget
    asks: u64,                // s3:
    ticks: u32,               // s3:
    scopes_read: Option<u64>, // s3: scope records read against the one per-image cap
    bits: Option<Bits>,       // s3:
    tables: BTreeSet<u32>,    // s3: seeded before round 1
    found: BTreeSet<u32>,     // s3: tables of the slots the iteration did not start with
} // s3:
fn run_seeded(
    // s3: the S3-fp fixed point; one iteration for every other variant
    image: &PeImage,                // s3:
    map: &FunctionMap,              // s3:
    variant: Variant,               // s3:
    poll: &mut dyn FnMut() -> bool, // s3:
    seeds: Option<&BTreeSet<u32>>,  // s3:
) -> anyhow::Result<ResultSet> { // s3:
    #[cfg(all(test, feature = "serde"))] // s3: replay the caller's exact cancellation answers
    { // s3:
        let mut polls = Vec::new(); // s3:
        let r = s3_fixed_point( // s3:
            image,   // s3:
            map,     // s3:
            variant, // s3:
            &mut || { // s3:
                let cancelled = poll(); // s3:
                polls.push(cancelled); // s3:
                cancelled // s3:
            }, // s3:
            seeds,   // s3:
        )?; // s3:
        crate::lab_s3::cross_check(image, map, &variant, seeds, &polls, &r); // s3:
        Ok(r) // s3:
    } // s3:
    #[cfg(not(all(test, feature = "serde")))] // s3:
    s3_fixed_point(image, map, variant, poll, seeds) // s3:
} // s3:
fn s3_fixed_point( // s3:
    image: &PeImage,                // s3:
    map: &FunctionMap,              // s3:
    variant: Variant,               // s3:
    poll: &mut dyn FnMut() -> bool, // s3:
    seeds: Option<&BTreeSet<u32>>,  // s3:
) -> anyhow::Result<ResultSet> { // s3:
    let mut carry = S3Carry::default(); // s3:
    let mut r = s3_iteration(image, map, variant, &mut *poll, seeds, &mut carry)?; // s3:
    if !variant.s3_fp { // s3:
        return Ok(r); // s3:
    } // s3:
    // s3: Earlier iterations' work: rounds, decode bytes, unique bytes, states, bytes by round.
    let mut acc: ( // s3:
        usize,                            // s3:
        u64,                              // s3:
        u64,                              // s3:
        Vec<serde_json::Value>,           // s3:
        Vec<BTreeMap<&'static str, u64>>, // s3:
    ) = Default::default(); // s3:
    let mut done: Option<ResultSet> = None; // s3: the last completed iteration
    let mut restarts = 0; // s3:
    loop { // s3:
        let completed = r.convergence.is_some() && !r.capped && !r.cancelled; // s3:
        let fresh = !carry.found.is_subset(&carry.tables); // s3: a slot it did not start with
        for mut state in std::mem::take(&mut r.round_state) { // s3:
            // s3: rounds count on
            state["round"] = serde_json::json!(state["round"].as_u64().unwrap_or(0) + acc.0 as u64); // s3:
            acc.3.push(state); // s3:
        } // s3:
        acc.4.extend(std::mem::take(&mut r.round_bytes)); // s3:
        acc.0 += r.rounds; // s3:
        acc.1 += r.decoded; // s3:
        acc.2 += r.unique_bytes; // s3:
        if completed && fresh { // s3:
            // s3: restart from scratch with the enlarged fact set
            carry.tables.extend(std::mem::take(&mut carry.found)); // s3:
            done = Some(r); // s3:
            restarts += 1; // s3:
            r = s3_iteration(image, map, variant, &mut *poll, seeds, &mut carry)?; // s3:
            continue; // s3:
        } // s3:
        if !completed && let Some(mut last) = done.take() { // s3:
            // s3: publish the last completed iteration
            last.ceilings.extend(r.ceilings.iter().copied()); // s3: the restart's own cut
            last.ceilings // s3:
                .insert("S3 restart cut (PE0370): the last completed iteration is published"); // s3:
            last.capped = true; // s3:
            last.convergence = None; // s3:
            last.cancelled = r.cancelled; // s3:
            last.asks = r.asks; // s3:
            last.scope_records_read = r.scope_records_read; // s3:
            r = last; // s3:
        } else if let Some(at) = r.convergence { // s3:
            r.convergence = Some(at + acc.0 - r.rounds); // s3:
        } // s3:
        r.rounds = acc.0; // s3:
        r.decoded = acc.1; // s3:
        r.unique_bytes = acc.2; // s3:
        r.round_state = acc.3; // s3:
        r.round_bytes = acc.4; // s3:
        r.restarts = restarts; // s3:
        return Ok(r); // s3:
    } // s3:
} // s3:
fn s3_iteration( // s3:
    // s3: the frozen run_seeded, one iteration under a carried budget
    image: &PeImage,
    map: &FunctionMap,
    variant: Variant,
    poll: &mut dyn FnMut() -> bool,
    seeds: Option<&BTreeSet<u32>>,
    carry: &mut S3Carry, // s3:
) -> anyhow::Result<ResultSet> {
    let code: u64 = image
        .sections()
        .iter()
        .filter(|s| image.is_code_rva(s.rva))
        .map(|s| u64::from(s.virtual_size.max(s.raw_size)))
        .sum();
    let budget = variant.bytes.unwrap_or(
        code.saturating_mul(4)
            .saturating_add(1 << 20)
            .min(MAX_DISCOVERY_DECODE_BYTES_PER_IMAGE),
    );
    let cf: BTreeSet<u32> = rdex::pe_load_config::read_guard_cf_function_table(image)?
        .iter()
        .map(|e| e.rva)
        .collect();
    let mut nodes = BTreeMap::new();
    for f in map.functions() {
        if variant.withhold_cf
            && f.evidence
                .iter()
                .all(|e| matches!(e, Evidence::Seed(EntryKind::GuardCfFunction { .. })))
        {
            continue;
        }
        nodes.insert(
            f.start,
            Node {
                table: true,
                accepted: true,
                ..Node::default()
            },
        );
    }
    if let Some(seeds) = seeds {
        nodes = seeds
            .iter()
            .map(|&at| {
                (
                    at,
                    Node {
                        table: true,
                        accepted: true,
                        ..Node::default()
                    },
                )
            })
            .collect();
    }
    let mut reloc = BTreeSet::new();
    let relocation_read = rdex::pe_relocations::relocation_blocks(image);
    let readable_reloc = relocation_read.is_ok();
    let (blocks, notes) = relocation_read.unwrap_or_default();
    for b in blocks {
        for (kind, offset) in b.entries {
            if kind == 3
                && let Some(site) = b.page_rva.checked_add(u32::from(offset))
            {
                reloc.insert(site);
            }
        }
    }
    let has_reloc = readable_reloc
        && !image.relocations_are_stripped()
        && image.data_directory(5).is_some()
        && !reloc.is_empty()
        && !notes
            .iter()
            .any(|n| rdex::Refusal::from(n.clone()).severity >= rdex::Severity::Degraded);
    let mut bits = Bits::new(image);
    for &site in &reloc {
        bits.set(site, 3);
    }
    if let Some(carried) = carry.bits.take() { // s3:
        bits = carried; // s3:
    } // s3: unique bytes count once
    let mut e = Engine {
        image,
        variant,
        checkpoint: Checkpoint {
            asks: 0,
            ticks: 0,
            cancelled: false,
            poll,
        },
        nodes,
        walks: BTreeMap::new(),
        proposals: Vec::new(),
        reloc,
        bits,
        data: Vec::new(),
        consumed: BTreeSet::new(),
        table_marks: BTreeMap::new(),
        has_cf: !cf.is_empty(),
        cf,
        has_reloc,
        funclets: BTreeMap::new(),
        scope_cache: HashMap::new(),
        fs_cache: HashMap::new(),
        scopes_read: 0,
        left: budget,
        decoded: 0,
        capped: false,
        ceilings: BTreeSet::new(),
        max_table: 0,
        direct_targets: BTreeSet::new(),
        jump_refusals: BTreeSet::new(),
        branch_targets: BTreeSet::new(),
        memo: HashMap::new(),
        tables: HashMap::new(),
        unique_bytes: 0,
        round_bytes: vec![BTreeMap::new()],
        eh4: BTreeMap::new(),
        cxx_eh: BTreeMap::new(),
        cxx_slots: BTreeMap::new(),
        cxx_validated: BTreeMap::new(),
        cxx_routes: BTreeMap::new(),
        cxx_route_status: BTreeMap::new(),
        cxx_cut_tables: BTreeSet::new(),
        cxx_anchors: BTreeMap::new(),
        unified_thunks: BTreeMap::new(),
        unified_proposals: BTreeMap::new(),
        inside_edges: BTreeMap::new(),
        relations: Relations::default(),
        relation_instruction_scans: 0,
        cycle_choices: 0,
        support_residue: 0,
        s3_deferred: Vec::new(),         // s3:
        s3_release: false,               // s3:
        s3_jump_tables: BTreeMap::new(), // s3:
    };
    if let Some(left) = carry.left { // s3:
        e.left = left; // s3:
    } // s3: the one budget, never refilled
    e.checkpoint.asks = carry.asks; // s3:
    e.checkpoint.ticks = carry.ticks; // s3:
    if variant.cxx_unified {
        e.scopes_read = variant.cxx_scope_start;
    }
    if let Some(read) = carry.scopes_read { // s3:
        e.scopes_read = read; // s3:
    } // s3: the one scope cap
    if !variant.s2_scope || variant.s2_eh {
        e.eh4_tables();
    }
    for &table in &carry.tables { // s3:
        e.unified_cxx(table, "restart"); // s3:
    } // s3: S3-fp's enlarged fact set
    if variant.s3_pre { // s3:
        e.s3_prepass(); // s3:
    } // s3:
    let s3_start: BTreeSet<u32> = e.cxx_slots.keys().copied().collect(); // s3: the slots it starts with
    if !variant.s2_scope {
        e.relocated(map)?;
    }
    let mut pending: Vec<u32> = e
        .nodes
        .iter()
        .filter_map(|(&at, n)| n.table.then_some(at))
        .collect();
    let mut rounds = 0;
    let mut convergence = None;
    let mut round_state = Vec::new();
    for round in 0..variant.rounds.min(MAX_ROUNDS) {
        if e.checkpoint.cancelled || e.left < 15 {
            break;
        }
        rounds = round + 1;
        if round != 0 {
            e.memo.clear();
            e.tables.clear();
            e.round_bytes.push(BTreeMap::new());
        }
        let before = e.state();
        // Immutable snapshots: no in-round start/data publication.
        let known: BTreeMap<u32, bool> = e
            .nodes
            .iter()
            .filter_map(|(&at, n)| {
                (n.accepted
                    || (n.viable
                        && e.walks.contains_key(&at)
                        && matches!(n.reason, Some(Reason::InsideBody(_) | Reason::Overlap(_)))))
                .then_some((at, n.table || n.call_like))
            })
            .collect();
        if variant.reverse {
            pending.reverse();
        }
        let new_walks = pending.clone();
        for at in std::mem::take(&mut pending) {
            if e.checkpoint.tick() {
                break;
            }
            let walk = e.walk(at, &known);
            e.walks.insert(at, walk);
        }
        if variant.mark_data {
            for &slot in &e.consumed {
                e.data.push((slot, slot.saturating_add(4)));
                for b in slot..slot.saturating_add(4) {
                    e.bits.set(b, 2);
                }
            }
            e.data.sort_unstable();
            let mut merged: Vec<(u32, u32)> = Vec::new();
            for (lo, hi) in e.data.drain(..) {
                if let Some(last) = merged.last_mut()
                    && lo <= last.1
                {
                    last.1 = last.1.max(hi);
                } else {
                    merged.push((lo, hi));
                }
            }
            e.data = merged;
        }
        pending = e.judge();
        if variant.cxx_unified {
            for (&owner, walk) in &e.walks {
                if e.checkpoint.tick() {
                    break;
                }
                if e.nodes[&owner].accepted
                    && walk
                        .known_stops
                        .iter()
                        .any(|&at| !e.unified_tail_boundary(at))
                {
                    pending.push(owner);
                }
            }
        }
        pending.sort_unstable();
        pending.dedup();
        // s3: S3-df: a round that changed nothing releases the held forwards
        // s3: once, and a judgement must see them before a witness.
        let s3_now = variant.s3_df // s3:
            && !e.s3_release // s3:
            && pending.is_empty() // s3:
            && new_walks.is_empty() // s3:
            && before == e.state(); // s3:
        if s3_now { // s3:
            e.s3_release = true; // s3:
            for p in std::mem::take(&mut e.s3_deferred) { // s3:
                e.propose(p); // s3:
            } // s3:
        } // s3:
        let after = e.state();
        let previous: HashMap<_, _> = before.iter().map(|state| (state.0, state)).collect();
        let flips: Vec<_> = after.iter().filter_map(|state| {
            let old = previous.get(&state.0);
            old.is_none_or(|p| *p != state).then(|| serde_json::json!({"rva":state.0,
                "old":old.map(|p|serde_json::json!({"accepted":p.1,"viable":p.2,"call_like":p.3,"sources_mask":p.4,"reason":p.5.as_ref().map(|r|format!("{r:?}"))})),
                "new":{"accepted":state.1,"viable":state.2,"call_like":state.3,"sources_mask":state.4,"reason":state.5.as_ref().map(|r|format!("{r:?}"))}}))
        }).collect();
        let added: Vec<_> = after
            .iter()
            .filter_map(|state| {
                (state.1 && previous.get(&state.0).is_none_or(|v| !v.1)).then_some(state.0)
            })
            .collect();
        let removed: Vec<_> = after
            .iter()
            .filter_map(|state| {
                (!state.1 && previous.get(&state.0).is_some_and(|v| v.1)).then_some(state.0)
            })
            .collect();
        let unchanged = pending.is_empty() && new_walks.is_empty() && before == after && !s3_now; // s3:
        if unchanged {
            convergence = Some(rounds);
        }
        round_state.push(serde_json::json!({"round":rounds,"accepted_added":added,"accepted_removed":removed,"new_walks":new_walks,"flips":flips,"unchanged":unchanged}));
        if unchanged || e.left < 15 || e.capped {
            break;
        }
    }
    if rounds == variant.rounds.min(MAX_ROUNDS) && convergence.is_none() {
        e.capped = true;
        e.ceilings
            .insert("round ceiling without convergence witness");
    }
    // A candidate whose own walk could not finish was not fully judged.
    for (&at, walk) in &e.walks {
        if walk.cut && !e.nodes[&at].table && e.nodes[&at].reason.is_none() {
            let node = e.nodes.get_mut(&at).unwrap();
            node.accepted = false;
            node.reason = Some(Reason::NotJudged);
        }
    }
    for (&at, node) in &mut e.nodes {
        if !node.table && node.accepted && !e.walks.contains_key(&at) {
            node.accepted = false;
            node.reason = Some(Reason::NotJudged);
        }
    }
    let containment_cycles = e.cycle_choices;
    let support_residue = e.support_residue;
    let jump_demotions = e
        .jump_refusals
        .iter()
        .copied()
        .filter(|at| matches!(e.nodes[at].reason, Some(Reason::InsideBody(_))))
        .collect();
    for (&target, n) in &e.nodes {
        if let Some(Reason::InsideBody(owner)) = n.reason
            && let Some(walk) = e.walks.get(&owner)
        {
            let kinds: Vec<_> = walk
                .runs
                .iter()
                .filter(|r| r.lo <= target && target < r.hi)
                .collect();
            let edge = if kinds.iter().all(|r| r.weak) {
                "weak"
            } else {
                kinds
                    .iter()
                    .find(|r| !r.tail && !r.weak)
                    .or_else(|| kinds.first())
                    .map_or("unknown", |r| r.edge)
            };
            e.inside_edges.insert(target, edge);
        }
    }
    let mut accepted = BTreeMap::new();
    let mut refused = BTreeMap::new();
    let mut no_relocations_would_accept = BTreeSet::new();
    for (&at, n) in &e.nodes {
        if n.table {
            continue;
        }
        if n.accepted {
            if image.machine() != 0x14c {
                refused.insert(at, Reason::MachineNotI386);
            } else if !e.has_reloc {
                no_relocations_would_accept.insert(at);
                refused.insert(at, Reason::NoRelocations);
            } else {
                accepted.insert(at, n.sources.clone());
            }
        } else {
            refused.insert(at, n.reason.clone().unwrap_or(Reason::NotJudged));
        }
    }
    let r9_targets: BTreeSet<_> = e
        .proposals
        .iter()
        .filter(|p| !p.valid)
        .map(|p| p.target)
        .collect();
    let refusal_instructions = trace::refusals(image, &e.nodes, &e.walks, &e.relations);
    // Diagnostics only: one record per distinct refused proposal identity at
    // final judgement. A strong read at any overlapping slot dominates weak.
    let weak_only = |at: u32| {
        let mut marked = false;
        for (&slot, &strong) in e.table_marks.range(at.saturating_sub(3)..=at) {
            if at < slot.saturating_add(4) {
                if strong {
                    return false;
                }
                marked = true;
            }
        }
        marked
    };
    let mut weak_data_proposals = BTreeMap::new();
    for p in &e.proposals {
        let stage = if p.valid
            && !p.cut
            && p.source == Source::RelocatedPointer
            && e.consumed.contains(&p.site)
            && (p.site..p.site.saturating_add(4)).all(&weak_only)
        {
            Some("consumed check")
        } else if p.valid
            && !p.cut
            && e.nodes[&p.target].reason == Some(Reason::Data)
            && weak_only(p.target)
        {
            Some("Reason::Data")
        } else {
            None
        };
        if let Some(stage) = stage {
            weak_data_proposals.insert(
                (p.owner, p.target, p.site, p.source),
                serde_json::json!({
                    "owner": p.owner,
                    "target": p.target,
                    "site": p.site,
                    "source": format!("{:?}", p.source),
                    "stage": stage
                }),
            );
        }
    }
    carry.left = Some(e.left); // s3:
    carry.asks = e.checkpoint.asks; // s3:
    carry.ticks = e.checkpoint.ticks; // s3:
    carry.scopes_read = Some(e.scopes_read); // s3:
    carry.found = e // s3:
        .cxx_slots // s3:
        .iter() // s3:
        .filter(|(site, _)| !s3_start.contains(site)) // s3:
        .map(|(_, &(table, _))| table) // s3:
        .collect(); // s3:
    carry.bits = Some(std::mem::replace(&mut e.bits, Bits { runs: Vec::new() })); // s3:
    if !e.s3_deferred.is_empty() { // s3:
        e.ceilings // s3:
            .insert("S3-df: held forwards were never released"); // s3:
    } // s3:
    let s3_seeded = carry.tables.iter().copied().collect(); // s3:
    let mut s3_by_source = BTreeMap::new(); // s3:
    for p in &e.proposals { // s3:
        *s3_by_source.entry(format!("{:?}", p.source)).or_default() += 1; // s3:
    } // s3:
    let s3_rows = [ // s3:
        e.relations.ownership.len(), // s3:
        e.relations.alignment.len(), // s3:
        e.relations.spans.len(),     // s3:
    ]; // s3:
    let s3_tables = e // s3:
        .s3_jump_tables // s3:
        .iter() // s3:
        .map(|(&table, &(owner, at, n))| (table, owner, at, n)) // s3:
        .collect(); // s3:
    Ok(ResultSet {
        restarts: 0, // s3: set by s3_fixed_point
        s3_tables_seeded: s3_seeded, // s3:
        s3_deferred_unreleased: e.s3_deferred.len(), // s3:
        proposals_by_source: s3_by_source, // s3:
        relation_rows: s3_rows, // s3:
        jump_tables: s3_tables, // s3:
        cxx_forwarded_refusals: e.proposals.iter().filter_map(|p| {
            e.cxx_forwarded_refusal(p).map(|origin| (e.cxx_slots[&p.site].0, p.site, origin, p.target))
        }).collect::<BTreeSet<_>>().into_iter().collect(),
        scope_records_read: e.scopes_read,
        cxx_routes: e.cxx_routes.clone(),
        cxx_route_status: e.cxx_route_status.clone(),
        cxx_anchors: e.cxx_anchors.clone(),
        cxx_slot_refusals: e
            .proposals
            .iter()
            .filter_map(|p| e.cxx_slot_refusal(p).map(|table| (table, p.site, e.cxx_slots[&p.site].1)))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
        weak_data_proposals: weak_data_proposals.into_values().collect(),
        refusal_instructions,
        accepted,
        refused,
        no_relocations_would_accept,
        jump_demotions,
        funclets: e
            .funclets
            .iter()
            .map(|(&at, &(_, kind))| (at, kind))
            .collect(),
        direct_targets: e.direct_targets,
        cf: e.cf,
        branch_targets: e.branch_targets,
        ceilings: e.ceilings,
        convergence,
        round_state,
        first_proposers: {
            let mut first = BTreeMap::new();
            for p in &e.proposals { first.entry(p.target).or_insert((p.owner, p.site, format!("{:?}", p.source))); }
            first
        },
        walked: e.walks.keys().copied().collect(),
        invalid_paths: e.walks.iter().filter_map(|(&at,w)| (!w.invalid_paths.is_empty()).then_some((at,w.invalid_paths.clone()))).collect(),
        body_failures: e.nodes.iter().filter_map(|(&at,n)| {
            let Some(Reason::BodyInconsistent(bad)) = n.reason else { return None; };
            let w = e.walks.get(&at);
            Some((at, serde_json::json!({"bad":bad,"own_bad":w.and_then(|w|w.bad),"own_bad_rule":w.and_then(|w|w.bad_rule),"self_conflict":w.and_then(|w|w.self_bad),"paths_at_bad":w.map(|w|w.runs.iter().filter(|r|r.lo<=bad && bad<r.hi).map(|r|serde_json::json!({"edge":r.edge,"weak":r.weak,"first_call":r.first_call,"invalid_relative_first_call":r.first_call.map(|call|i64::from(bad)-i64::from(call))})).collect::<Vec<_>>()),"instruction_neighborhood":w.map(|w|w.instructions.iter().filter(|&&(site,_)| site.abs_diff(bad)<=16).copied().collect::<Vec<_>>())})))
        }).collect(),
        rounds,
        decoded: e.decoded,
        budget,
        cut_walks: e.walks.values().filter(|w| w.cut).count(),
        capped: e.capped,
        cancelled: e.checkpoint.cancelled,
        asks: e.checkpoint.asks,
        max_table: e.max_table,
        containment_cycles,
        support_residue,
        unique_bytes: e.unique_bytes,
        relation_instruction_scans: e.relation_instruction_scans + e.relations.scans,
        round_bytes: e.round_bytes,
        top_walks: {
            let mut v: Vec<_> = e.walks.iter().map(|(&at, w)| (at, w.bytes)).collect();
            v.sort_unstable_by_key(|&(at, bytes)| (std::cmp::Reverse(bytes), at));
            v.truncate(20);
            v
        },
        inside_edges: e.inside_edges,
        eh4: e
            .eh4
            .iter()
            .filter_map(|(&at, &table)| {
                e.nodes
                    .get(&at)
                    .is_some_and(|n| !n.table && n.reason == Some(Reason::ScopeFunclet(table)))
                    .then_some(at)
            })
            .collect(),
        cxx_eh: e.cxx_eh.iter().filter_map(|(&at, &(table, site))| {
            e.nodes.get(&at).is_some_and(|n| !n.table && n.reason == Some(Reason::ScopeFunclet(table))).then_some((at, (table, site)))
        }).collect(),
        rule: e
            .nodes
            .iter()
            .filter_map(|(&at, n)| {
                n.reason.as_ref().map(|r| {
                    (
                        at,
                        match r {
                            Reason::InsideBody(_) | Reason::Data => "R1",
                            Reason::ScopeFunclet(_) => "R2",
                            Reason::JumpThunkTarget(_) => "R3",
                            Reason::ImportThunk(_) => "R4",
                            Reason::Overlap(_) => "R5",
                            Reason::BodyInconsistent(bad) => {
                                if let Some(walk) = e.walks.get(&at) {
                                    if walk.bad == Some(*bad) {
                                        walk.bad_rule.unwrap_or("R6(b)")
                                    } else if r9_targets.contains(&at) {
                                        "R9"
                                    } else {
                                        "R6(b)"
                                    }
                                } else if r9_targets.contains(&at) {
                                    "R9"
                                } else {
                                    "R6(a)"
                                }
                            }
                            Reason::NotJudged => "R7",
                            Reason::NotInGuardTable => "R8",
                            _ => "support/domain",
                        },
                    )
                })
            })
            .collect(),
    })
}

#[cfg(test)] // s3:
#[path = "x86_recall_s3_tests.rs"] // s3:
mod s3_tests; // s3:
#[cfg(test)]
#[path = "x86_recall_tests.rs"]
mod tests; // s3:
