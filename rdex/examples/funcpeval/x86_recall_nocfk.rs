//! X86-RECALL S1 laboratory. Compiled by funcpeval, never by the library.
//! X86-H9 revision (2026-10-31): `x86_recall_fin.rs` with every change marked
//! `h9:`; variant `h9-pre` is `fin-tail` plus the dispatch-table pre-read.
//! X86-NOCF-D2 revision (2026-11-01): `x86_recall_h9.rs` with every change
//! marked `nocf:`; variant `nocf-abdl` is `h9-pre` plus four rules for images
//! without a Guard CF table: (a) register-form dispatch tables with a proven
//! bound, (b) a C++ catch funclet's continuation, (c) EH3 scope records and
//! (l) `lea r32,[disp32]` as code-immediate evidence. The decision oracle
//! since X86-NOCF-D2; `x86_recall_h9.rs` stays the `--mode h9` reference.
//! X86-SHADOW-K revision (2026-11-02): `x86_recall_nocf.rs` with every change
//! marked `nocfk:`; variant `nocf-k` is `nocf-abdl` with a table read cached
//! per (table, the reading dispatch's own cap), so a shared table gives each
//! reader what it would get reading first. The decision oracle and the
//! library's shadow since X86-SHADOW-K; `x86_recall_nocf.rs` stays the
//! `--mode nocf` reference.
//! Promotion, the serialized Candidate and the x64 path remain untouched.
//! This is Rust descent over rdex's readers, not the design's Python prototype.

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
    // fin: scope tables in an executable, non-writable section (anchored walk; immediate scan).
    pub fin_exec_anchor: bool, // fin:
    pub fin_exec_scan: bool, // fin:
    pub fin_funclet_tail: bool, // fin:
    pub fin_funclet_nostop: bool, // fin:
    pub fin_weak_single: bool, // fin:
    pub fin_exec_anchor2: bool, // fin:
    // h9: read every relocated `jmp [disp32 + index*4]` table before the first round.
    pub h9_pre_read: bool, // h9:
    // nocf: (a) register-form tables `mov r32,[disp32+index*4]; jmp r32` with a PROVEN
    // bound (`cmp/sub idx,N; ja/jae`, through a stack spill and reload), consumed at the
    // pre-read and followed by the walk with that bound; an unprovable table is neither.
    pub nocf_reg_bounded: bool, // nocf:
    // nocf: (b) `mov eax,imm32; ret` on a path entered from an anchored C++ funclet proposes
    // nothing; the walk continues at the continuation, owned.
    pub nocf_cont: bool, // nocf:
    pub nocf_eh3: bool, // nocf: (c) EH3 scope tables named by an FS:[0]-registering immediate
    pub nocf_lea: bool, // nocf: (l) lea r32,[disp32] as CodeImmediate evidence
    pub nocfk_cap_key: bool, // nocfk: a table read is cached per (table, the reading dispatch's own cap)
    pub bytes: Option<u64>,
    pub rounds: usize,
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
            fin_exec_anchor: false, // fin:
            fin_exec_scan: false, // fin:
            fin_funclet_tail: false, // fin:
            fin_funclet_nostop: false, // fin:
            fin_weak_single: false, // fin:
            fin_exec_anchor2: false, // fin:
            h9_pre_read: false, // h9:
            nocf_reg_bounded: false, // nocf:
            nocf_cont: false, // nocf:
            nocf_eh3: false, // nocf:
            nocf_lea: false, // nocf:
            nocfk_cap_key: false, // nocfk:
            bytes: None,
            rounds: MAX_ROUNDS,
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
        Variant { // fin:
            name: "fin-anchor", // fin:
            cxx_site: true, // fin:
            cxx_unified: true, // fin:
            fin_exec_anchor: true, // fin:
            ..frozen() // fin:
        }, // fin:
        Variant { // fin:
            name: "fin-both", // fin:
            cxx_site: true, // fin:
            cxx_unified: true, // fin:
            fin_exec_anchor: true, // fin:
            fin_exec_scan: true, // fin:
            ..frozen() // fin:
        }, // fin:
        Variant { // fin:
            name: "fin-tail", // fin:
            cxx_site: true, // fin:
            cxx_unified: true, // fin:
            fin_exec_anchor: true, // fin:
            fin_exec_scan: true, // fin:
            fin_funclet_tail: true, // fin:
            ..frozen() // fin:
        }, // fin:
        Variant { // nocf:
            name: "nocf-abdl", // nocf:
            cxx_site: true, // nocf:
            cxx_unified: true, // nocf:
            fin_exec_anchor: true, // nocf:
            fin_exec_scan: true, // nocf:
            fin_funclet_tail: true, // nocf:
            h9_pre_read: true, // nocf:
            nocf_reg_bounded: true, // nocf:
            nocf_cont: true, // nocf:
            nocf_eh3: true, // nocf:
            nocf_lea: true, // nocf:
            ..frozen() // nocf:
        }, // nocf:
        Variant { // nocfk:
            name: "nocf-k", // nocfk:
            cxx_site: true, cxx_unified: true, fin_exec_anchor: true, fin_exec_scan: true, // nocfk:
            fin_funclet_tail: true, h9_pre_read: true, nocf_reg_bounded: true, nocf_cont: true, // nocfk:
            nocf_eh3: true, nocf_lea: true, nocfk_cap_key: true, // nocfk:
            ..frozen() // nocfk:
        }, // nocfk:
        Variant { // fin:
            name: "fin-tail-nostop", // fin:
            cxx_site: true, // fin:
            cxx_unified: true, // fin:
            fin_exec_anchor: true, // fin:
            fin_exec_scan: true, // fin:
            fin_funclet_tail: true, // fin:
            fin_funclet_nostop: true, // fin:
            ..frozen() // fin:
        }, // fin:
        Variant { // fin:
            name: "fin-weak", // fin:
            cxx_site: true, // fin:
            cxx_unified: true, // fin:
            fin_exec_anchor: true, // fin:
            fin_exec_scan: true, // fin:
            fin_funclet_tail: true, // fin:
            fin_weak_single: true, // fin:
            ..frozen() // fin:
        }, // fin:
        Variant { // fin:
            name: "fin-noweak", // fin:
            cxx_site: true, // fin:
            cxx_unified: true, // fin:
            fin_exec_anchor: true, // fin:
            fin_exec_scan: true, // fin:
            fin_funclet_tail: true, // fin:
            weak_after_call: false, // fin:
            weak_boundaries: false, // fin:
            ..frozen() // fin:
        }, // fin:
        Variant { // fin:
            name: "fin-scan-tail", // fin:
            cxx_site: true, // fin:
            cxx_unified: true, // fin:
            fin_exec_scan: true, // fin:
            fin_funclet_tail: true, // fin:
            ..frozen() // fin:
        }, // fin:
        Variant { // fin:
            name: "fin-a2-tail", // fin:
            cxx_site: true, // fin:
            cxx_unified: true, // fin:
            fin_exec_anchor2: true, // fin:
            fin_funclet_tail: true, // fin:
            ..frozen() // fin:
        }, // fin:
        Variant { // fin:
            name: "fin-a2-scan-tail", // fin:
            cxx_site: true, // fin:
            cxx_unified: true, // fin:
            fin_exec_anchor2: true, // fin:
            fin_exec_scan: true, // fin:
            fin_funclet_tail: true, // fin:
            ..frozen() // fin:
        }, // fin:
        Variant {
            name: "S2-eh",
            s2_scope: true,
            s2_eh: true,
            cxx_site: true,
            cxx_unified: true,
            ..frozen()
        },
    ]
}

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
    pub fin_runs: BTreeMap<u32, Vec<(u32, u32, bool, bool, &'static str)>>, // fin:
    pub fin_funclets: BTreeMap<u32, (u32, &'static str)>, // fin:
    pub fin_proposals: BTreeMap<u32, Vec<(Option<u32>, u32, bool, bool)>>, // fin:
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

// nocf: (a) The register-indirect dispatch `jmp r32` at `jmp_at`, its table site and a
// PROVEN entry count, or None. Shape (clang /Od, index spilled and reloaded):
//   cmp/sub idx,N ; ja/jae default ; mov idx,[spill] ; mov r32,[idx*4+T] ; jmp r32
// The bound is N+1 for `ja` (fall-through idx<=N) and N for `jae` (idx<N). A miss returns
// None (no consume, no follow), which is the h9-pre fall-back. The bound must equal the
// table's own relocated code-pointer run, so it never reads into an adjacent table.
fn nocf_reg_bound(image: &PeImage, reloc: &BTreeSet<u32>, jmp_at: u32) -> Option<(u32, usize)> { // nocf:
    let (jmp, _) = decode(image, jmp_at)?; // nocf:
    if jmp.mnemonic() != Mnemonic::Jmp || jmp.op0_kind() != OpKind::Register { // nocf:
        return None; // nocf:
    } // nocf:
    let jmp_reg = jmp.op0_register(); // nocf:
    let load_at = jmp_at.checked_sub(7)?; // nocf:
    let op = image.image().read_array::<3>(load_at as usize)?; // nocf:
    let sib = op[2]; // nocf:
    let regs = [Register::EAX, Register::ECX, Register::EDX, Register::EBX, Register::ESP, Register::EBP, Register::ESI, Register::EDI]; // nocf:
    if op[0] != 0x8b || op[1] & 0xc7 != 0x04 || sib >> 6 != 2 || sib & 7 != 5 || (sib >> 3) & 7 == 4 // nocf:
        || regs[usize::from((op[1] >> 3) & 7)] != jmp_reg // nocf:
        || !reloc.contains(&(load_at + 3)) // nocf:
    { // nocf:
        return None; // nocf:
    } // nocf:
    let idx = usize::from((sib >> 3) & 7); // nocf: index register number
    let table_site = load_at + 3; // nocf:
    let table = pointer(image, table_site)?; // nocf:
    let img = image.image(); // nocf:
    let rd = |at: u32, n: usize| img.get(at as usize..at as usize + n).map(|c| c.to_vec()); // nocf:
    // Length of `mov idx, r/m32` (opcode 8B) ending at `end`, computed from its own
    // ModRM/SIB/disp (so any base register works), or None. Deterministic: no guessing.
    let mov_reload_start = |end: u32| -> Option<u32> { // nocf:
        for first in 2..=7u32 { // nocf: candidate instruction length
            let Some(at) = end.checked_sub(first) else { continue }; // nocf:
            let Some(b) = rd(at, first as usize) else { continue }; // nocf:
            if b[0] != 0x8b { continue; } // nocf:
            let modrm = b[1]; // nocf:
            if usize::from((modrm >> 3) & 7) != idx || modrm >> 6 == 3 { continue; } // nocf: dest=idx, mem only
            let m = modrm >> 6; // nocf:
            let rm = modrm & 7; // nocf:
            let mut len = 2u32; // nocf: opcode + modrm
            if rm == 4 { len += 1; } // nocf: SIB
            let sib_base = if rm == 4 { b.get(2).map(|v| v & 7) } else { None }; // nocf:
            len += match m { // nocf:
                0 => { if rm == 5 || sib_base == Some(5) { 4 } else { 0 } } // disp32
                1 => 1, // disp8
                2 => 4, // disp32
                _ => 0,
            }; // nocf:
            if len == first { return Some(at); } // nocf: self-consistent length lands on `end`
        } // nocf:
        None // nocf:
    }; // nocf:
    // Guard `cmp/sub R,N ; ja/jae` ends at the reload, or at the load when no spill.
    // When there is a reload `mov idx,[spill]`, the index value is whatever a store
    // `mov [spill],R` wrote: `spill_key` identifies that slot so the store can be found.
    let mut guard_end = load_at; // nocf:
    let mut spill_key: Option<(Register, Register, u32, i64)> = None; // nocf: base,index,scale,disp
    if let Some(reload_at) = mov_reload_start(load_at) // nocf:
        && let Some((reload, _)) = decode(image, reload_at) // nocf:
        && reload.op1_kind() == OpKind::Memory // nocf:
    { // nocf:
        guard_end = reload_at; // nocf:
        spill_key = Some((reload.memory_base(), reload.memory_index(), reload.memory_index_scale(), reload.memory_displacement64() as i64)); // nocf:
    } // nocf:
    // ja/jae ending at guard_end: 77 rel8 / 0F 87 rel32 (ja); 73 rel8 / 0F 83 rel32 (jae).
    let two = guard_end.checked_sub(2).and_then(|a| rd(a, 2)); // nocf:
    let six = guard_end.checked_sub(6).and_then(|a| rd(a, 6)); // nocf:
    let (ja_len, plus_one) = if let Some(b) = &two && b[0] == 0x77 { (2u32, true) } // nocf:
        else if let Some(b) = &two && b[0] == 0x73 { (2, false) } // nocf:
        else if let Some(b) = &six && b[0] == 0x0f && b[1] == 0x87 { (6, true) } // nocf:
        else if let Some(b) = &six && b[0] == 0x0f && b[1] == 0x83 { (6, false) } // nocf:
        else { return None; }; // nocf:
    let cmp_end = guard_end - ja_len; // nocf:
    // The range check is `cmp/sub R,N ; ja`, where R is the index or a register copied
    // from it (`mov R,idx`), and unrelated instructions may sit between the compare and
    // the `ja`. Collect the straight-line window ending at the guard (longest-first, so no
    // spurious short decode), then read it forward: track the registers that hold the index
    // value and take the last `cmp/sub` on one of them. A wrong bound cannot pass, because
    // the table's own relocated run must be exactly that many entries (below).
    let regs = [Register::EAX, Register::ECX, Register::EDX, Register::EBX, Register::ESP, Register::EBP, Register::ESI, Register::EDI]; // nocf:
    let idx_reg = regs[idx]; // nocf:
    // The range check is `cmp/sub R,N ; ja`, where R holds the table index: either
    // `idx_reg` directly, or the register whose value was spilled to the slot the reload
    // reads, or a copy of it. Instructions (even a memory load that re-establishes the
    // index, e.g. `movzx eax,[eax]`) may sit before the compare, and a store/reload may
    // intervene. Collect every straight-line window ending exactly at the guard (forward
    // decode, so unambiguous) and read it forward, newest start first; the right window is
    // the one that yields a compare on an index-holding register (and, with a spill, has
    // reached that spill store). A wrong bound still cannot pass: the table's own relocated
    // run must be exactly that many entries (checked below).
    let dataflow = |window: &[(u32, Instruction)]| -> Option<u64> { // nocf:
        // Seed with idx_reg: in every observed form the compared register is idx_reg or a
        // copy of it. The spill store (when present) re-seeds whatever it stored.
        let mut equiv: BTreeSet<Register> = BTreeSet::from([idx_reg]); // nocf:
        let mut seeded_from_store = spill_key.is_none(); // nocf:
        let mut n: Option<u64> = None; // nocf:
        for (_, i) in window { // nocf:
            if let Some((b, x, sc, d)) = spill_key // nocf: the spill store establishes the index value
                && i.mnemonic() == Mnemonic::Mov && i.op0_kind() == OpKind::Memory && i.op1_kind() == OpKind::Register // nocf:
                && i.memory_base() == b && i.memory_index() == x && i.memory_index_scale() == sc && i.memory_displacement64() as i64 == d // nocf:
            { // nocf:
                equiv = BTreeSet::from([i.op1_register()]); // nocf: only the stored value is the index now
                seeded_from_store = true; // nocf:
                continue; // nocf:
            } // nocf:
            match i.mnemonic() { // nocf:
                Mnemonic::Cmp | Mnemonic::Sub // nocf:
                    if i.op0_kind() == OpKind::Register && equiv.contains(&i.op0_register()) // nocf:
                        && matches!(i.op1_kind(), OpKind::Immediate8 | OpKind::Immediate8to32 | OpKind::Immediate32) => // nocf:
                { // nocf:
                    n = Some(u64::from(i.immediate32())); // nocf: last compare wins
                } // nocf:
                Mnemonic::Mov if i.op0_kind() == OpKind::Register && i.op1_kind() == OpKind::Register => { // nocf:
                    if equiv.contains(&i.op1_register()) { equiv.insert(i.op0_register()); } // nocf: copy carries the value
                    else { equiv.remove(&i.op0_register()); } // nocf: clobbered
                } // nocf:
                // A memory load into an equiv register re-establishes the index value there
                // (it is the byte/word being switched on), so it keeps membership.
                Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx // nocf:
                    if i.op0_kind() == OpKind::Register && i.op1_kind() == OpKind::Memory => {} // nocf:
                _ if i.op0_kind() == OpKind::Register => { equiv.remove(&i.op0_register()); } // nocf: any other write clobbers
                _ => {} // nocf:
            } // nocf:
        } // nocf:
        (seeded_from_store).then_some(n).flatten() // nocf: with a spill, require the store was seen
    }; // nocf:
    let mut n: Option<u64> = None; // nocf:
    for back in (2..=40u32).rev() { // nocf: longest window first (reaches the spill store)
        let Some(start) = cmp_end.checked_sub(back) else { continue }; // nocf:
        let mut at = start; // nocf:
        let mut tiles = true; // nocf:
        let mut seq: Vec<(u32, Instruction)> = Vec::new(); // nocf:
        while at < cmp_end { // nocf:
            let Some((i, _)) = decode(image, at) else { tiles = false; break }; // nocf:
            if i.flow_control() != FlowControl::Next { tiles = false; break; } // nocf:
            let next = at + i.len() as u32; // nocf:
            if next > cmp_end { tiles = false; break; } // nocf: overshoot: wrong start
            seq.push((at, i)); // nocf:
            at = next; // nocf:
        } // nocf:
        if tiles && at == cmp_end // nocf:
            && let Some(v) = dataflow(&seq) // nocf:
        { // nocf:
            n = Some(v); // nocf:
            break; // nocf:
        } // nocf:
    } // nocf:
    let Some(n) = n else { return None; }; // nocf:
    let bound = usize::try_from(if plus_one { n + 1 } else { n }).ok()?; // nocf:
    if bound == 0 || bound > MAX_TABLE { return None; } // nocf:
    let mut run = 0usize; // nocf: clamp to the table's own code-pointer run
    while run < bound { // nocf:
        let Some(slot) = table.checked_add(4 * run as u32) else { break }; // nocf:
        if !reloc.contains(&slot) || pointer(image, slot).filter(|&t| image.is_code_rva(t)).is_none() { break; } // nocf:
        run += 1; // nocf:
    } // nocf:
    (run == bound).then_some((table_site, bound)) // nocf:
} // nocf:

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
    tables: HashMap<(u32, usize), Vec<u32>>, // nocfk: keyed by (table, cap key)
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
        let scan_mask = Self::mask(self.variant.fin_exec_scan); // fin:
        let mut fin_exec_referenced = BTreeSet::new(); // fin:
        let mut nocf_fs = BTreeSet::new(); // nocf: tables named by an FS:[0]-registering immediate
        for site in sites {
            if self.checkpoint.tick() || self.left < 15 {
                break;
            }
            let Some(table) = pointer(self.image, site) else {
                continue;
            };
            if !self.image.sections().iter().any(|s| {
                s.rva <= table && table < s.end_rva() && s.characteristics & scan_mask == 0 // fin:
            }) {
                continue;
            }
            // fin: an executable-section table is read for EH4 records only. // fin:
            let fin_exec = !self.image.sections().iter().any(|s| { // fin:
                s.rva <= table && table < s.end_rva() && s.characteristics & 0xA000_0000 == 0 // fin:
            }); // fin:
            if fin_exec && rdex::pe_cxx_eh::x86_eh_thunk(&self.image.as_memory(), self.image.base(), table).is_some() { // fin:
                continue; // fin: a C++ EH thunk is no scope table
            } // fin:
            for delta in 1..=11 {
                let Some(at) = site.checked_sub(delta) else {
                    continue;
                };
                if let Some((_, offsets)) = self.instruction(at)
                    && offsets.immediate_size() == 4
                    && offsets.immediate_offset() as u32 == delta
                {
                    referenced.insert(table);
                    if fin_exec { fin_exec_referenced.insert(table); } // fin:
                    if self.variant.nocf_eh3 && self.touches_fs(at) { nocf_fs.insert(table); } // nocf:
                    break;
                }
            }
        }
        for table in referenced {
            if self.variant.cxx_eh && !fin_exec_referenced.contains(&table) { // fin:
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
        for table in nocf_fs { // nocf:
            for at in self.nocf_eh3_records(table) { // nocf:
                self.eh4.entry(at).or_insert(table); // nocf:
            } // nocf:
        } // nocf:
    }

    // nocf: EH3 scope records (no header): {previous level, filter, handler}, the
    // first at level -1, each level -1 or below its index, handler and a non-zero
    // filter relocated pointers to code; read in a non-writable section.
    fn nocf_eh3_records(&mut self, table: u32) -> Vec<u32> { // nocf:
        let mut out = Vec::new(); // nocf:
        let Some(section) = self.image.sections().iter().find(|s| s.rva <= table && table < s.end_rva() && s.characteristics & 0x8000_0000 == 0) else { return out }; // nocf:
        let end = section.end_rva(); // nocf:
        for n in 0..MAX_SCOPE as u32 { // nocf:
            if self.checkpoint.tick() || self.scopes_read >= MAX_SCOPE_RECORDS_PER_IMAGE { break; } // nocf:
            self.scopes_read += 1; // nocf:
            let at = table + n * 12; // nocf:
            if at.checked_add(12).is_none_or(|e| e > end) { break; } // nocf:
            let Some(bytes) = self.image.image().read_array::<12>(at as usize) else { break }; // nocf:
            let level = u32::from_le_bytes(bytes[..4].try_into().unwrap()); // nocf:
            if (n == 0 && level != 0xffff_ffff) || (level != 0xffff_ffff && level >= n) { break; } // nocf:
            let Some(handler) = pointer(self.image, at + 8).filter(|&r| self.image.is_code_rva(r)) else { break }; // nocf:
            if !self.reloc.contains(&(at + 8)) { break; } // nocf:
            let filter = u32::from_le_bytes(bytes[4..8].try_into().unwrap()); // nocf:
            if filter != 0 { // nocf:
                let Some(f) = pointer(self.image, at + 4).filter(|&r| self.image.is_code_rva(r)) else { break }; // nocf:
                if !self.reloc.contains(&(at + 4)) { break; } // nocf:
                let _ = f; // nocf: a filter is no handler label (clang outlines filters as functions)
            } // nocf:
            out.push(handler); // nocf:
        } // nocf:
        out // nocf:
    } // nocf:

    // fin: the section characteristics that refuse a scope table: writable // fin:
    // always, executable unless the variant reads tables in code sections. // fin:
    fn mask(exec: bool) -> u32 { // fin:
        if exec { 0x8000_0000 } else { 0xA000_0000 } // fin:
    } // fin:

    fn eh4_records(&mut self, table: u32) -> Vec<(u32, &'static str)> {
        if let Some(cached) = self.scope_cache.get(&table) {
            return cached.clone();
        }
        let mut result = Vec::new();
        let record_mask = Self::mask(self.variant.fin_exec_anchor || self.variant.fin_exec_anchor2 || self.variant.fin_exec_scan); // fin:
        let Some(section) = self.image.sections().iter().find(|s| {
            s.rva <= table && table < s.end_rva() && s.characteristics & record_mask == 0 // fin:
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
        // fin: a code-section read that found no record is not kept, so it never // fin:
        // shadows a C++ EH thunk the anchored walk later meets at that key. // fin:
        if !result.is_empty() || section.characteristics & 0x2000_0000 == 0 { // fin:
            self.scope_cache.insert(table, result.clone());
        } // fin:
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
                p.target = target;
                p.source = Source::JumpThunkTarget;
                if !self.variant.thunk_inheritance {
                    p.valid = false;
                    p.call_like = false;
                    p.root = false;
                }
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
        // fin: a pushed code address that is no C++ EH thunk is read as an // fin:
        // EH4 scope table below (a table may sit in an executable section). // fin:
        let fin_not_thunk = self.variant.fin_exec_anchor2 // fin:
            && rdex::pe_cxx_eh::x86_eh_thunk(&self.image.as_memory(), self.image.base(), target).is_none(); // fin:
        if self.image.is_code_rva(target) && self.touches_fs(next) && !fin_not_thunk { // fin:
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
        if s.characteristics & Self::mask(self.variant.fin_exec_anchor || self.variant.fin_exec_anchor2) != 0 { // fin:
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
        let mut pending = vec![(start, false, false, false, true, "fall-through", None, None, false, false)]; // fin: nocf: tenth field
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
            fin_f, // fin: a path reached from an anchored scope funclet
            nocf_cxx, // nocf: a path reached from an anchored C++ funclet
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
                    pending.push((rva, false, false, false, false, "funclet", Some(at), None, !kind.starts_with("C++ "), kind.starts_with("C++ "))); // fin: SEH scope funclets only; nocf: C++ ones
                }
                let first = self.proposals.len();
                if !self.variant.s2_scope
                    && offsets.immediate_size() == 4
                    && matches!(i.mnemonic(), Mnemonic::Push | Mnemonic::Mov)
                {
                    let site = at + offsets.immediate_offset() as u32;
                    // nocf: a catch funclet returns its continuation in EAX.
                    let nocf_catchret = self.variant.nocf_cont // nocf:
                        && nocf_cxx // nocf:
                        && i.mnemonic() == Mnemonic::Mov // nocf:
                        && i.op0_kind() == OpKind::Register // nocf:
                        && i.op0_register() == Register::EAX // nocf:
                        && self.instruction(next).is_some_and(|(r, _)| r.flow_control() == FlowControl::Return); // nocf:
                    if nocf_catchret // nocf:
                        && self.reloc.contains(&site) // nocf:
                        && let Some(target) = pointer(self.image, site).filter(|&t| self.image.is_code_rva(t)) // nocf:
                    { // nocf:
                        pending.push((target, false, false, false, false, "continuation", Some(at), None, false, false)); // nocf:
                    } else if self.reloc.contains(&site)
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
                // nocf: (l) `lea r32,[disp32]` with a relocated absolute displacement (no base,
                // no index) names an address exactly as `mov r32,imm32` does; it is proposed as
                // the same kind (CodeImmediate) and goes through the same refusal pipeline.
                if self.variant.nocf_lea // nocf:
                    && !self.variant.s2_scope // nocf:
                    && i.mnemonic() == Mnemonic::Lea // nocf:
                    && i.op1_kind() == OpKind::Memory // nocf:
                    && i.memory_base() == Register::None // nocf:
                    && i.memory_index() == Register::None // nocf:
                    && offsets.displacement_size() == 4 // nocf:
                { // nocf:
                    let site = at + offsets.displacement_offset() as u32; // nocf:
                    if self.reloc.contains(&site) // nocf:
                        && let Some(target) = pointer(self.image, site) // nocf:
                    { // nocf:
                        self.propose(Proposal { // nocf:
                            owner: Some(start), // nocf:
                            target, // nocf:
                            site, // nocf:
                            source: Source::CodeImmediate, // nocf:
                            call_like: false, // nocf:
                            root: false, // nocf:
                            valid: true, // nocf:
                            cut: false, // nocf:
                        }); // nocf:
                    } // nocf:
                } // nocf:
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
                                    fin_f, // fin:
                                    nocf_cxx, // nocf:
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
                        // fin: an anchored scope funclet's jump does not tail-call. // fin:
                        let fin_owned = self.variant.fin_funclet_tail && fin_f; // fin:
                        if i.len() == 5 {
                            if self.variant.stop_tail
                                && !(fin_owned && self.variant.fin_funclet_nostop) // fin:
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
                            tail = !fin_owned; // fin:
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
                            fin_f, // fin:
                            nocf_cxx, // nocf:
                        ));
                        break;
                    }
                    FlowControl::IndirectBranch => {
                        let site = at + offsets.displacement_offset() as u32;
                        let ff24 = i.memory_index_scale() == 4
                            && i.memory_index() != Register::None
                            && i.memory_base() == Register::None
                            && offsets.displacement_size() == 4
                            && self.reloc.contains(&site);
                        // nocf: (a) The proven-bound register form takes a separate path:
                        // exactly `bound` entries, the same count the pre-read consumed.
                        let reg_bounded = (!ff24 && self.variant.nocf_reg_bounded && i.op0_kind() == OpKind::Register) // nocf:
                            .then(|| nocf_reg_bound(self.image, &self.reloc, at)) // nocf:
                            .flatten(); // nocf:
                        let table_site = if ff24 { // nocf:
                            Some(site) // nocf:
                        } else if reg_bounded.is_some() { // nocf:
                            reg_bounded.map(|(ts, _)| ts) // nocf:
                        } else { // nocf:
                            None // nocf:
                        }; // nocf:
                        if let Some(site) = table_site // nocf:
                            && let Some(table) = pointer(self.image, site)
                        {
                            let cap = reg_bounded.map_or(MAX_TABLE, |(_, b)| b); // nocf: proven bound
                            let key = (table, if self.variant.nocfk_cap_key { cap } else { 0 }); // nocfk:
                            let targets = if let Some(targets) = self.tables.get(&key) {
                                targets.clone()
                            } else {
                                let mut targets = Vec::new();
                                for n in 0..cap {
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
                                self.tables.insert(key, targets.clone()); // nocfk:
                                targets
                            };
                            let entries = targets.len();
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
                                    fin_f, // fin:
                                    nocf_cxx, // nocf:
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

    // h9: every relocation site in an executable section that is the
    // displacement of `jmp dword [disp32 + index*4]` (FF 24, SIB scale 4, no
    // base, an index) names a table, read as the walk's first read reads one:
    // relocated slots naming code, at most MAX_TABLE. Its slots are consumed
    // before any walk, so a case label is Data from the first judgement.
    fn h9_pre_read(&mut self) { // h9:
        // nocf: (a) The register form: consume exactly the PROVEN bound at the pre-read
        // (invariant: never consume without a proven bound), so a dispatcher the walk never
        // reaches still does not leak its case labels as starts. The walk independently
        // FOLLOWS the same table with the same bound when it does reach the dispatcher, so
        // the case blocks of a walked dispatcher are decoded and their callees found (this
        // is why a1's loss does not return: a1 consumed without following; here a reached
        // dispatcher is always followed). A dead/unreached dispatcher's callees are not
        // discovered, which is correct (dead code).
        if self.variant.nocf_reg_bounded { // nocf:
            let sites: Vec<u32> = self.reloc.iter().copied().collect(); // nocf:
            for site in sites { // nocf:
                if self.checkpoint.tick() { // nocf:
                    break; // nocf:
                } // nocf:
                let Some(load_at) = site.checked_sub(3) else { continue }; // nocf: disp32 at load+3
                if !self.image.is_code_rva(load_at) // nocf:
                    || self.image.image().read_array::<2>(load_at as usize + 7).is_none_or(|b| b[0] != 0xff || b[1] & 0xf8 != 0xe0) // nocf: FF /4 jmp reg follows
                { // nocf:
                    continue; // nocf:
                } // nocf:
                let Some((table_site, bound)) = nocf_reg_bound(self.image, &self.reloc, load_at + 7) else { continue }; // nocf:
                let Some(table) = pointer(self.image, table_site) else { continue }; // nocf:
                for k in 0..bound { // nocf:
                    let slot = table + 4 * k as u32; // nocf:
                    self.consumed.insert(slot); // nocf:
                    self.table_marks.entry(slot).or_insert(false); // nocf:
                } // nocf:
                if self.variant.mark_data { // nocf:
                    self.consumed.insert(table); // nocf:
                } // nocf:
            } // nocf:
        } // nocf:
        let sites: Vec<u32> = self.reloc.iter().copied().collect(); // h9:
        for site in sites { // h9:
            if self.checkpoint.tick() { // h9:
                break; // h9:
            } // h9:
            let Some(jmp) = site.checked_sub(3) else { continue }; // h9:
            if !self.image.is_code_rva(jmp) { // h9:
                continue; // h9:
            } // h9:
            let Some(op) = self.image.image().read_array::<3>(jmp as usize) else { continue }; // h9:
            let sib = op[2]; // h9:
            if op[0] != 0xff || op[1] != 0x24 || sib >> 6 != 2 || sib & 7 != 5 || (sib >> 3) & 7 == 4 { // h9:
                continue; // h9:
            } // h9:
            let Some(table) = pointer(self.image, site) else { continue }; // h9:
            let mut entries = 0; // h9:
            for n in 0..MAX_TABLE { // h9:
                let Some(slot) = table.checked_add(4 * n as u32) else { break }; // h9:
                if !self.reloc.contains(&slot) { // h9:
                    break; // h9:
                } // h9:
                if pointer(self.image, slot).filter(|&t| self.image.is_code_rva(t)).is_none() { // h9:
                    break; // h9:
                } // h9:
                self.consumed.insert(slot); // h9:
                self.table_marks.entry(slot).or_insert(false); // h9:
                entries += 1; // h9:
            } // h9:
            if entries != 0 && self.variant.mark_data { // h9:
                self.consumed.insert(table); // h9:
            } // h9:
        } // h9:
    } // h9:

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
        // fin: the owners whose admissible proposals name each target. // fin:
        let mut fin_owners: BTreeMap<u32, BTreeSet<Option<u32>>> = BTreeMap::new(); // fin:
        if self.variant.fin_weak_single { // fin:
            for p in &self.proposals { // fin:
                if self.admissible(p) { // fin:
                    fin_owners.entry(p.target).or_default().insert(if p.root { None } else { p.owner }); // fin:
                } // fin:
            } // fin:
        } // fin:
        let mut edges = Vec::new();
        for ((owner, target), (tail, weak)) in ownership {
            if self.checkpoint.tick() {
                break;
            }
            let node = &self.nodes[&target];
            // fin: a weakly owned target whose only proposer is its owner. // fin:
            let fin_single = weak && !tail && fin_owners.get(&target).is_some_and(|o| o.len() == 1 && o.contains(&Some(owner))); // fin:
            if fin_single { // fin:
                edges.push((owner, target, tail)); // fin:
                continue; // fin:
            } // fin:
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

fn run_seeded(
    image: &PeImage,
    map: &FunctionMap,
    variant: Variant,
    poll: &mut dyn FnMut() -> bool,
    seeds: Option<&BTreeSet<u32>>,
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
    };
    if variant.cxx_unified {
        e.scopes_read = variant.cxx_scope_start;
    }
    if !variant.s2_scope || variant.s2_eh {
        e.eh4_tables();
    }
    if !variant.s2_scope {
        e.relocated(map)?;
    }
    if variant.h9_pre_read { // h9:
        e.h9_pre_read(); // h9:
    } // h9:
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
        let unchanged = pending.is_empty() && new_walks.is_empty() && before == after;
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
    Ok(ResultSet {
        fin_runs: e.walks.iter().map(|(&at, w)| (at, w.provenance.iter().map(|r| (r.lo, r.hi, r.tail, r.weak, r.edge)).collect())).collect(), // fin:
        fin_funclets: e.funclets.clone(), // fin:
        fin_proposals: { let mut m: BTreeMap<u32, Vec<(Option<u32>, u32, bool, bool)>> = BTreeMap::new(); for p in &e.proposals { m.entry(p.target).or_default().push((p.owner, p.site, p.root, e.admissible(p))); } m }, // fin:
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

#[cfg(test)]
#[path = "x86_recall_tests.rs"]
mod tests;
