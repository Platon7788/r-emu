//! Private validation build: `RUSTFLAGS="--cfg rdex_x86_validation"`.
//! Set `RDEX_X86_PROFILE=1` and `RDEX_X86_ROUND_PROFILE=<new.jsonl>` for the complete round profile.
//! `RDEX_X86_SHADOW=1` checks full round judgement and fresh relation queries.
//! Normal builds compile none of this module or its call sites. Timings are
//! kept outside the comparison runner's deterministic metric rows.
use super::*;
use std::io::Write;
use std::path::PathBuf;

pub(super) mod s3;

/// Tests always validate: no unsafe process environment mutation, even under
/// the parallel test harness. Production validation builds remain opt-in.
pub(super) fn shadow_enabled() -> bool {
    cfg!(test) || std::env::var_os("RDEX_X86_SHADOW").is_some()
}
#[cfg(test)]
#[cfg(rdex_x86_lab)]
pub(super) fn frozen_selection(
    live: &BTreeSet<u32>,
    graph: &BTreeMap<u32, BTreeSet<u32>>,
    tables: &BTreeSet<u32>,
    checkpoint: &Checkpoint<'_>,
) -> frozen::Selection {
    frozen::select(live, graph, tables, checkpoint)
}
#[cfg(test)]
#[cfg(rdex_x86_lab)]
#[derive(Clone)]
pub(super) struct RoundTrace {
    pub round: usize,
    pub pending: Vec<u32>,
    pub nodes: BTreeMap<u32, Node>,
    pub proposals: Vec<(u32, u32, bool)>,
    pub funclets: BTreeMap<u32, u32>,
    pub cycles: usize,
    pub demotions: [usize; 3],
    pub residue: usize,
    pub scc_used: u64,
    pub scc_limit: u64,
    pub scc_cut: bool,
    pub decode_cut: bool,
    pub scope_cut: bool,
    /// Every body's first bad instruction, cut flag and highest covered end.
    pub bodies: BTreeMap<u32, (Option<u32>, bool, u32)>,
    /// Every body's retained instruction rows, `(start, flags)` in order.
    pub rows: BTreeMap<u32, Vec<(u32, u8)>>,
    /// Bytes held by the dispatch cache and the walk stack at the boundary.
    pub dispatch_bytes: usize,
    /// Distinct indirect jumps and dispatch slots cached at the boundary.
    pub jumps: usize,
    pub slots: usize,
    /// Cumulative R4 stride units as the stride counted them, and the R4
    /// passes that took the closed form.
    pub r4_units: (u64, u64),
    /// The walk stack's retained capacity at the boundary, and the largest
    /// capacity any walk reached.
    pub walk_pending: (usize, usize),
    /// Funclet targets handed to judgement, and pushed onto walk stacks.
    pub funclet_pushes: (u64, u64),
    /// Fast-decoder answers for an instruction with a memory operand.
    pub fast_memory: u64,
    /// Bytes held by the work- and decode-bounded structures at the
    /// boundary (`Engine::retained_bytes`), and the decode cache's entries
    /// and pages.
    pub retained: u64,
    pub decode: (usize, usize),
    /// What the retained-bytes ceiling counts at the boundary (C1 part 2).
    pub held: u64,
    /// Its peak so far, growth copies and a sync's staging included (C1b).
    pub peak: u64,
}
#[cfg(test)]
#[cfg(rdex_x86_lab)]
std::thread_local! {
    static TRACE: std::cell::RefCell<Option<Vec<RoundTrace>>> = const { std::cell::RefCell::new(None) };
}
#[cfg(test)]
#[cfg(rdex_x86_lab)]
pub(super) fn capture<T>(run: impl FnOnce() -> T) -> (T, Vec<RoundTrace>) {
    TRACE.with(|trace| {
        assert!(
            trace.replace(Some(Vec::new())).is_none(),
            "nested trace capture"
        )
    });
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            TRACE.with(|trace| {
                trace.take();
            });
        }
    }
    let reset = Reset;
    let out = run();
    let trace = TRACE.with(|trace| trace.take().expect("trace capture"));
    drop(reset);
    (out, trace)
}
/// The bytes a hash table's buckets hold, from its capacity: at most 7/8
/// of its buckets are usable, each a slot and a control byte, and a control
/// group.
#[cfg(test)]
#[cfg(rdex_x86_lab)]
fn table_bytes<V>(map: &AddressMap<V>) -> u64 {
    if map.capacity() == 0 {
        return 0;
    }
    let buckets = (map.capacity() * 8 / 7 + 1).next_power_of_two();
    (buckets * (std::mem::size_of::<(u32, V)>() + 1) + 16) as u64
}
#[cfg(test)]
#[cfg(rdex_x86_lab)]
pub(super) fn record(e: &Engine<'_, '_, '_>, pending: &[u32]) {
    // C1 part 2, at every round boundary of every test: what the ceiling
    // counts is what the structures counted by capacity hold, and the sum
    // is its terms'.
    let held = |kind: Held| e.work.held[kind as usize].get();
    assert_eq!(
        held(Held::Decode),
        e.decoded.held_bytes(),
        "counted decode bytes"
    );
    assert_eq!(held(Held::Bodies), e.bodies.held(), "counted body bytes");
    assert_eq!(
        held(Held::Walk),
        walk_bytes(e.walk_pending.capacity(), e.walk_geometry.capacity()),
        "counted walk bytes"
    );
    assert_eq!(
        held(Held::Proposals),
        proposal_bytes(e.proposals.capacity(), e.proposals.len()),
        "counted proposal bytes"
    );
    assert_eq!(held(Held::Nodes), e.nodes.len() as u64 * NODE_BYTES);
    assert_eq!(
        held(Held::Dispatch),
        e.table_slot_reads * SLOT_BYTES + e.jumps.len() as u64 * JUMP_BYTES + e.eh_bytes
    );
    assert_eq!(
        held(Held::Relocations),
        relocation_bytes(&e.reloc, &e.bits),
        "counted relocation bytes"
    );
    assert_eq!(
        e.work.held_total.get(),
        e.work.held.iter().map(Cell::get).sum::<u64>()
    );
    assert!(e.work.held_total.get() <= e.work.held_limit);
    // C1b part 2: what the per-unit weights stand for, read where the
    // structures have capacities, is at most what they count; a table or
    // vector of a handful of items is a constant of the memory statement.
    use std::mem::size_of;
    const SMALL: u64 = 16 << 10;
    let per_node = e.nodes.retained_bytes()
        + e.support.retained_bytes()
        + e.entries.retained_bytes()
        + (e.judgement.local.capacity() * size_of::<Option<Node>>()
            + e.judgement.pending.capacity() * 4
            + e.first_sites.capacity() * 12
            + e.source_inputs.capacity()
            + e.source_stamps.capacity() * 4
            + e.r3.capacity() * size_of::<Option<R3Row>>()) as u64
        + table_bytes(e.decoded.links_map());
    assert!(
        per_node <= held(Held::Nodes) + held(Held::Proposals) + SMALL,
        "per-node structures hold {per_node} bytes, counted {} and {}",
        held(Held::Nodes),
        held(Held::Proposals)
    );
    let dispatch = table_bytes(&e.tables)
        + table_bytes(&e.jumps)
        + (e.data.capacity() * 8 + e.judgement.data_slots.capacity() * 4) as u64;
    assert!(
        dispatch <= held(Held::Dispatch) + SMALL,
        "dispatch caches hold {dispatch} bytes, counted {}",
        held(Held::Dispatch)
    );
    TRACE.with(|trace| {
        if let Some(trace) = trace.borrow_mut().as_mut() {
            trace.push(RoundTrace {
                round: e.rounds,
                pending: pending.to_vec(),
                nodes: e.nodes.iter().map(|(&at, n)| (at, n.clone())).collect(),
                proposals: e
                    .proposals
                    .iter()
                    .map(|p| (p.owner(&e.nodes), p.target(&e.nodes), p.cut()))
                    .collect(),
                funclets: e.funclets.clone(),
                cycles: e.cycles,
                demotions: e.demotions,
                residue: e.residue,
                scc_used: e.scc_used,
                scc_limit: e.scc_limit,
                scc_cut: e.scc_cut,
                decode_cut: e.decode_cut || e.budget.walks_not_made > 0 || e.budget.left < 15,
                scope_cut: e.scope_cut,
                bodies: e
                    .bodies
                    .iter()
                    .map(|(at, b)| {
                        let end = b.owners.iter().map(|r| r.hi).max().unwrap_or(at);
                        (at, (b.bad, b.cut, end))
                    })
                    .collect(),
                rows: e
                    .bodies
                    .iter()
                    .map(|(at, b)| {
                        (
                            at,
                            b.starts
                                .iter()
                                .copied()
                                .zip(b.flags.iter().copied())
                                .collect(),
                        )
                    })
                    .collect(),
                dispatch_bytes: e.retained_dispatch_bytes(),
                jumps: e.jumps.len(),
                slots: e.tables.len(),
                r4_units: (e.probes.r4.units, e.probes.r4.closed),
                walk_pending: (e.walk_pending.capacity(), e.probes.walk_pending_peak),
                funclet_pushes: (e.probes.funclet_judged, e.probes.funclet_walked),
                fast_memory: e.probes.fast_memory,
                retained: e.retained_bytes(),
                decode: (e.decoded.entries(), e.decoded.pages()),
                held: e.work.held_total.get(),
                peak: e.work.held_peak.get(),
            });
        }
    });
}

pub(super) fn skip_round(round: usize, reason: &str) {
    let count = SKIPPED.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    eprintln!("x86 shadow: round={round} SKIP {reason} skipped_total={count}");
}
static COMPARED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static SKIPPED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[derive(Clone, Copy)]
pub(super) enum Phase {
    Walk,
    Evidence,
    Reason,
    R4,
    Viable,
    SupportGraph,
    Support1,
    Support2,
    Relations,
    Select,
    State,
    Data,
    RoundBegin,
    Boundaries,
    Settled,
    LiveTables,
    Survivors,
    BestCause,
    Before,
    Residue,
    Next,
    Order,
    SelectMetadata,
    Diagnostics,
    After,
    Shadow,
    Publish,
}
const LABELS: [&str; 27] = [
    "walk",
    "evidence",
    "reason",
    "r4",
    "viable",
    "support_graph",
    "support1",
    "support2",
    "relations_sync",
    "select",
    "state_clones",
    "data_marks",
    "round_begin_memo_nodes_snapshot",
    "boundaries",
    "settled_bodies",
    "live_tables",
    "survivors",
    "best_cause",
    "before_support2",
    "residue_keys",
    "next",
    "nodes_order",
    "selection_metadata_pending",
    "component_diagnostic",
    "after_snapshot",
    "shadow_validation",
    "publish_generations",
];
pub(super) struct RoundProfile {
    path: Option<PathBuf>,
    times: [Duration; 27],
    began: Option<Instant>,
    pub walks: usize,
    pub components: serde_json::Value,
}
impl RoundProfile {
    pub fn disabled() -> Self {
        Self {
            path: None,
            times: [Duration::ZERO; 27],
            began: None,
            walks: 0,
            components: serde_json::Value::Null,
        }
    }
    pub fn new() -> Self {
        Self {
            path: std::env::var_os("RDEX_X86_ROUND_PROFILE").map(PathBuf::from),
            times: [Duration::ZERO; 27],
            began: None,
            walks: 0,
            components: serde_json::Value::Null,
        }
    }
    pub fn clock(&self) -> Option<Instant> {
        self.path.as_ref().map(|_| Instant::now())
    }
    pub fn reset(&mut self) {
        self.times.fill(Duration::ZERO);
        self.walks = 0;
        self.began = self.clock();
    }
    pub fn add(&mut self, phase: Phase, time: Duration) {
        self.times[phase as usize] += time;
    }
    pub fn finish(&mut self, phase: Phase, clock: Option<Instant>) {
        self.add(phase, elapsed(clock));
    }
    pub fn write(
        &self,
        round: usize,
        before: &[(u32, Node)],
        after: &[(u32, Node)],
        proposals: usize,
    ) {
        let Some(path) = &self.path else {
            return;
        };
        let (changed_existing, new_nodes, removed) = changes(before, after);
        let times: BTreeMap<_, _> = LABELS
            .iter()
            .zip(&self.times)
            .map(|(&name, time)| (name, time.as_secs_f64()))
            .collect();
        let row = serde_json::json!({"round":round,"nodes_before":before.len(),"nodes":after.len(),
            "changed_existing":changed_existing,"new_nodes":new_nodes,"removed_nodes":removed,
            "changed":changed_existing+new_nodes+removed,"new_walks":self.walks,"new_proposals":proposals,
            "components":self.components,"seconds":times,"round_seconds":elapsed(self.began).as_secs_f64()});
        let mut file = std::io::BufWriter::new(
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .expect("opening explicitly requested round profile"),
        );
        writeln!(file, "{row}").expect("writing round profile");
        file.flush().expect("flushing round profile");
    }
}
/// Compare round-boundary tuples, excluding the immutable table-root bit.
/// Newly admitted addresses are counted separately and also in `changed`.
fn changes(before: &[(u32, Node)], after: &[(u32, Node)]) -> (usize, usize, usize) {
    let (mut a, mut b, mut changed, mut new, mut removed) = (0, 0, 0, 0, 0);
    let tuple = |n: &Node| (n.accepted, n.reason, n.rule, n.call, n.viable);
    while a < before.len() && b < after.len() {
        match before[a].0.cmp(&after[b].0) {
            std::cmp::Ordering::Less => {
                removed += 1;
                a += 1;
            }
            std::cmp::Ordering::Greater => {
                new += 1;
                b += 1;
            }
            std::cmp::Ordering::Equal => {
                changed += usize::from(tuple(&before[a].1) != tuple(&after[b].1));
                a += 1;
                b += 1;
            }
        }
    }
    (changed, new + after.len() - b, removed + before.len() - a)
}
// Full reference from before the dense/delta work, extended with root inputs.
// This path deliberately re-judges every
// node, rebuilds support twice and constructs a fresh containment index each
// round. It starts from an independent copy of the pre-judgement state, so it
// shares neither memo bits nor spending with the production judgement.
impl<'a, 'c, 'p> Engine<'a, 'c, 'p> {
    pub(super) fn fork<'b>(&self, budget: &'b mut Budget) -> Engine<'b, 'c, 'p>
    where
        'a: 'b,
    {
        Engine {
            round_profile: RoundProfile::disabled(),
            validation_enabled: self.validation_enabled,
            proposal_rvas: self.proposal_rvas.clone(),
            walking: self.walking,
            relations: None,
            profile: Profile::default(),
            image: self.image,
            checkpoint: self.checkpoint,
            stride: self.checkpoint.stride(cancel::PER_ITEM),
            budget,
            nodes: self.nodes.clone(),
            views: self.views.clone(),
            decoded: self.decoded.clone(),
            components: Components::default(),
            support: self.support.clone(),
            judgement: self.judgement.clone(),
            entries: self.entries.clone(),
            #[cfg(test)]
            #[cfg(rdex_x86_lab)]
            probes: Probes::default(),
            walk_pending: Vec::new(),
            walk_geometry: Vec::new(),
            walk_r9: R9Events::default(),
            root_count: self.root_count,
            #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
            validation_residue: self.validation_residue,
            bodies: self.bodies.clone(),
            proposals: self.proposals.clone(),
            root_proposals: self.root_proposals.clone(),
            roots_dirty: self.roots_dirty,
            cxx_slots: self.cxx_slots.clone(),
            tail_memo: RefCell::new(self.tail_memo.borrow().clone()),
            has_cf: self.has_cf,
            first_sites: self.first_sites.clone(),
            source_reference: self.source_reference.clone(),
            source_inputs: self.source_inputs.clone(),
            source_stamps: self.source_stamps.clone(),
            source_ticks: self.source_ticks,
            source_clock: self.source_clock,
            source_prefix: self.source_prefix,
            r3: self.r3.clone(),
            reloc: self.reloc.clone(),
            has_reloc: self.has_reloc,
            reloc_refused: self.reloc_refused,
            bits: self.bits.clone(),
            data: self.data.clone(),
            data_generation: self.data_generation,
            data_bytes: self.data_bytes,
            table_slots: self.table_slots.clone(),
            tables: self.tables.clone(),
            jumps: self.jumps.clone(),
            stretch: None,
            tables_seen: self.tables_seen.clone(),
            table_slot_reads: self.table_slot_reads,
            table_lookahead_reads: self.table_lookahead_reads,
            iat: self.iat.clone(),
            scope: self.scope.clone(),
            cxx: self.cxx.clone(),
            anchors: self.anchors.clone(),
            fs: self.fs.clone(),
            eh4: self.eh4.clone(),
            funclets: self.funclets.clone(),
            scope_visits: self.scope_visits,
            rounds: self.rounds,
            max_table: self.max_table,
            table_cuts: self.table_cuts.clone(),
            long_walk_starts: self.long_walk_starts.clone(),
            demotions: self.demotions,
            demoted_examples: self.demoted_examples.clone(),
            cycles: self.cycles,
            residue: self.residue,
            capped: self.capped,
            rounds_cut: self.rounds_cut,
            work: Rc::new((*self.work).clone()),
            scan_scope: self.scan_scope,
            cache_collisions: self.cache_collisions.clone(),
            scope_anchors: self.scope_anchors.clone(),
            eh_bytes: self.eh_bytes,
            peak_walk: self.peak_walk,
            peak_scope_table: self.peak_scope_table,
            scc_used: self.scc_used,
            scc_limit: self.scc_limit,
            scc_cut: self.scc_cut,
            scope_cut: self.scope_cut,
            decode_cut: self.decode_cut,
            peak_relation_entries: self.peak_relation_entries,
            auxiliary_bytes: self.auxiliary_bytes,
            auxiliary_visits: self.auxiliary_visits,
            scan_spending: self.scan_spending.clone(),
            diagnostics: self.diagnostics.clone(),
        }
    }

    pub(super) fn judge_full(&mut self) -> Vec<u32> {
        // A full recomputation needs more relation visits/storage than the
        // incremental engine. Its job is the semantic judgement, including
        // history, even when a production-only allowance is tight. Keep the
        // instruction/shared budget unchanged; remove only representation
        // limits from this test-only fork.
        let work = Rc::get_mut(&mut self.work).expect("independent shadow work");
        work.relation_limit = u64::MAX;
        work.entry_limit = u64::MAX;
        work.held_limit = u64::MAX;
        // The reference reads owned bodies by address, as it always did.
        let bodies = self.bodies.to_map();
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let clock = self.round_profile.clock();
        let mut evidence = BTreeSet::new();
        self.reference_sources(0);
        let mut rejected = BTreeMap::new();
        let mut invalid_targets = BTreeSet::new();
        let mut calls = BTreeSet::new();
        let mut origins = BTreeMap::new();
        for p in &self.root_proposals {
            if self.stride.tick() {
                break;
            }
            if let Some(reason) = self.root_refusal(p) {
                rejected.entry(p.target).or_insert(reason);
                if matches!(
                    reason,
                    Reason::ScopeFunclet { .. } | Reason::ProposerDemoted { .. }
                ) {
                    origins.entry(p.target).or_insert(reason);
                }
            } else {
                evidence.insert(p.target);
            }
        }
        // C1d part 3: the reference reads each proposal's addresses from its
        // own record, never through the ids production reads.
        assert_eq!(self.proposal_rvas.len(), self.proposals.len());
        // X86-REVERSE-KEY: each target's reported refusal is that of its
        // least inadmissible proposal by (round, owner address, position),
        // read from the reference's own record, so the queue order inside a
        // round cannot change it. Root refusals, inserted above, still win.
        let mut refused = BTreeMap::<u32, ((usize, u32, usize), Reason)>::new();
        for (index, (proposal, &(owner, target, round))) in
            self.proposals.iter().zip(&self.proposal_rvas).enumerate()
        {
            if self.stride.tick() {
                break;
            }
            if proposal.invalid() {
                invalid_targets.insert(target);
            }
            if proposal.admissible() {
                evidence.insert(target);
                if proposal.call_like {
                    calls.insert(target);
                }
            } else {
                let key = (round, owner, index);
                if refused.get(&target).is_some_and(|&(kept, _)| kept < key) {
                    continue;
                }
                refused.insert(
                    target,
                    (
                        key,
                        if proposal.invalid() {
                            Reason::BodyInconsistent { at: proposal.site }
                        } else if proposal.cut() {
                            Reason::NotJudged
                        } else if self.table_slots.contains(&proposal.site) {
                            Reason::Data
                        } else if !self.nodes.by_id(proposal.owner_id as usize).accepted {
                            Reason::ProposerDemoted {
                                proposer: proposal.owner(&self.nodes),
                            }
                        } else {
                            Reason::NotInGuardTable
                        },
                    ),
                );
            }
        }
        for (target, (_, reason)) in refused {
            rejected.entry(target).or_insert(reason);
        }
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        self.round_profile.finish(Phase::Evidence, clock);
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let clock = self.round_profile.clock();
        for (id, (&at, node)) in (&mut self.nodes).into_iter().enumerate() {
            if self.stride.tick() {
                break;
            }
            if node.table {
                continue;
            }
            if !evidence.contains(&at)
                && let Some(&reason) = origins.get(&at)
            {
                node.reason = Some(reason);
                node.rule = reason_rule(reason);
                node.accepted = false;
                node.viable = false;
                self.source_reference.clear(at);
                continue;
            }
            if let Some(Some(R3Row {
                decode: Some((_, facts)),
                ..
            })) = self.r3.get(id)
                && facts.mnemonic() == Mnemonic::Jmp
                && facts.len() == 5
                && let Some(target) = facts.near()
            {
                node.reason = Some(Reason::JumpThunkTarget { target });
                node.rule = Some(Rule::R3);
                node.accepted = false;
                continue;
            }
            if matches!(node.reason, Some(Reason::JumpThunkTarget { .. })) {
                continue;
            }
            node.reason = bodies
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
                    bodies.get(&at).and_then(|b| {
                        b.bad
                            .map(|at| Reason::BodyInconsistent { at })
                            .or_else(|| b.cut.then_some(Reason::NotJudged))
                    })
                })
                .or_else(|| {
                    (!evidence.contains(&at))
                        .then(|| rejected.get(&at).copied())
                        .flatten()
                });
            node.rule = node.reason.and_then(|reason| match reason {
                Reason::BodyInconsistent { .. } => bodies
                    .get(&at)
                    .and_then(|b| {
                        if b.self_bad.is_some() {
                            Some(Rule::R6b)
                        } else {
                            b.bad_rule
                        }
                    })
                    .or_else(|| invalid_targets.contains(&at).then_some(Rule::R9)),
                other => reason_rule(other),
            });
            node.accepted = node.reason.is_none() && evidence.contains(&at);
            if evidence.contains(&at) {
                node.call = calls.contains(&at);
            }
        }
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        self.round_profile.finish(Phase::Reason, clock);
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let clock = self.round_profile.clock();
        let mut entries = Vec::new();
        for (&at, node) in &self.nodes {
            if self.stride.tick() {
                break;
            }
            if node.accepted && !node.table {
                entries.push(at);
            }
        }
        for at in entries {
            if self.stride.tick() {
                break;
            }
            let before = self.budget.decoded;
            let reason = if let Some((i, _)) = self.auxiliary(at, Stage::R4) {
                if i.mnemonic() == Mnemonic::Jmp
                    && i.op0_kind() == OpKind::Memory
                    && i.memory_base() == Register::None
                    && i.memory_index() == Register::None
                {
                    i.memory_rva()
                        .filter(|&slot| self.is_iat(slot))
                        .map(|iat_rva| Reason::ImportThunk { iat_rva })
                } else {
                    None
                }
            } else if self.budget.decoded != before || {
                let id = self.decoded.id(at);
                self.decoded.memo(id)
            } {
                Some(Reason::BodyInconsistent { at })
            } else {
                Some(Reason::NotJudged)
            };
            if let Some(reason) = reason
                && let Some(node) = self.nodes.get_mut(&at)
            {
                node.accepted = false;
                node.reason = Some(reason);
                node.rule = if matches!(reason, Reason::BodyInconsistent { .. }) {
                    Some(Rule::R6a)
                } else {
                    reason_rule(reason)
                };
            }
        }
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        self.round_profile.finish(Phase::R4, clock);
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let clock = self.round_profile.clock();
        for node in self.nodes.values_mut() {
            if self.stride.tick() {
                break;
            }
            node.viable = node.accepted;
        }
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        self.round_profile.finish(Phase::Viable, clock);
        self.demote_full();
        let mut next = Vec::new();
        for (&at, node) in &self.nodes {
            if self.stride.tick() {
                break;
            }
            if node.accepted && !bodies.contains_key(&at) {
                next.push(at);
            }
        }
        next
    }

    fn support_full(&mut self, graph: &BTreeMap<u32, BTreeSet<u32>>) -> usize {
        let mut reached = BTreeSet::new();
        let mut queue = VecDeque::new();
        let mut proposers: BTreeMap<u32, u32> = BTreeMap::new();
        for (&at, node) in &self.nodes {
            if self.stride.tick() {
                return 0;
            }
            if node.table {
                reached.insert(at);
                queue.push_back(at);
            }
        }
        for p in &self.root_proposals {
            if self.stride.tick() {
                return 0;
            }
            if self.root_refusal(p).is_none()
                && self.nodes.get(&p.target).is_some_and(|n| n.accepted)
                && reached.insert(p.target)
            {
                queue.push_back(p.target);
            }
        }
        for (&owner, targets) in graph {
            for &target in targets {
                if self.stride.tick() {
                    return 0;
                }
                proposers
                    .entry(target)
                    .and_modify(|old| *old = (*old).min(owner))
                    .or_insert(owner);
            }
        }
        while let Some(owner) = queue.pop_front() {
            if self.stride.tick() {
                return 0;
            }
            if let Some(targets) = graph.get(&owner) {
                for &target in targets {
                    if self.stride.tick() {
                        return 0;
                    }
                    if self.nodes.get(&target).is_some_and(|n| n.accepted) && reached.insert(target)
                    {
                        queue.push_back(target);
                    }
                }
            }
        }
        let mut count = 0;
        for (&at, node) in &mut self.nodes {
            if self.stride.tick() {
                break;
            }
            if node.accepted && !node.table && !reached.contains(&at) {
                node.accepted = false;
                node.reason = Some(Reason::ProposerDemoted {
                    proposer: proposers.get(&at).copied().unwrap_or(at),
                });
                node.rule = Some(Rule::SupportDomain);
                self.demoted_examples.insert(at);
                if self.demoted_examples.len() > 4 {
                    self.demoted_examples.pop_last();
                }
                count += 1;
            }
        }
        // Surviving evidence comes only from surviving, complete proposers.
        let mut calls = BTreeSet::new();
        for (p, &(owner, target, _)) in self.proposals.iter().zip(&self.proposal_rvas) {
            if self.stride.tick() {
                break;
            }
            if p.admissible() && p.call_like && self.nodes.get(&owner).is_some_and(|n| n.accepted) {
                calls.insert(target);
            }
        }
        for (&at, n) in &mut self.nodes {
            if self.stride.tick() {
                break;
            }
            if n.accepted && !n.table {
                n.call = calls.contains(&at);
            }
        }
        count
    }

    fn demote_full(&mut self) {
        self.demotions = [0; 3];
        self.demoted_examples.clear();
        self.residue = 0;
        self.cycles = 0;
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let clock = self.round_profile.clock();
        let mut support: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
        for (p, &(owner, target, _)) in self.proposals.iter().zip(&self.proposal_rvas) {
            if self.stride.tick() {
                return;
            }
            if p.admissible() {
                support.entry(owner).or_default().insert(target);
            }
        }
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        self.round_profile.finish(Phase::SupportGraph, clock);
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let clock = self.round_profile.clock();
        self.demotions[0] += self.support_full(&support);
        self.reference_sources(1);
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        self.round_profile.finish(Phase::Support1, clock);
        let mut live = BTreeSet::new();
        let mut tables = BTreeSet::new();
        for (&at, n) in &self.nodes {
            if self.stride.tick() {
                return;
            }
            if n.accepted {
                live.insert(at);
            }
            if n.table {
                tables.insert(at);
            }
        }
        let clock = self.profile.clock();
        let rows = self.nodes.iter().map(|(&at, n)| (at, n.clone())).collect();
        let graph = frozen::Relations::new(
            &rows,
            &self.bodies.to_map(),
            self.work.clone(),
            self.checkpoint,
        );
        let duration = elapsed(clock);
        self.profile.build += duration;
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        self.round_profile.add(Phase::Relations, duration);
        self.peak_relation_entries = self
            .peak_relation_entries
            .max(self.work.entries_peak.get() as usize);
        if self.work.cut.get() || self.checkpoint.was_cancelled() {
            return;
        }
        self.peak_relation_entries = self.peak_relation_entries.max(graph.entries());
        let clock = self.profile.clock();
        let selection = frozen::select(&live, &graph, &tables, self.checkpoint);
        let duration = elapsed(clock);
        self.profile.select += duration;
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        self.round_profile.add(Phase::Select, duration);
        if u128::from(selection.scc_used) * u128::from(self.scc_limit.max(1))
            >= u128::from(self.scc_used) * u128::from(selection.scc_limit.max(1))
        {
            self.scc_used = selection.scc_used;
            self.scc_limit = selection.scc_limit;
        }
        self.scc_cut |= !selection.pending.is_empty() && selection.scc_used == selection.scc_limit;
        self.cycles = selection.cycles;
        if self.work.cut.get() {
            return;
        }
        let demoted = selection.demoted;
        if !selection.pending.is_empty() {
            self.capped = true;
            for at in selection.pending {
                if self.stride.tick() {
                    return;
                }
                if let Some(n) = self.nodes.get_mut(&at)
                    && !n.table
                {
                    n.accepted = false;
                    n.reason = Some(Reason::NotJudged);
                    n.rule = Some(Rule::R7);
                }
            }
        }
        let survivors: BTreeSet<_> = live
            .iter()
            .filter(|at| {
                !demoted.contains_key(at) && self.nodes.get(at).is_some_and(|n| n.accepted)
            })
            .copied()
            .collect();
        for (&target, &owner) in &demoted {
            if self.stride.tick() {
                return;
            }
            let mut best = None;
            for container in frozen::Graph::incoming_from(&graph, target, &survivors) {
                if self.stride.tick() {
                    return;
                }
                if demoted.contains_key(&container)
                    || !self.nodes.get(&container).is_some_and(|n| n.accepted)
                {
                    continue;
                }
                if let Some(reason) = graph.cause(container, target) {
                    let rank = match reason {
                        Reason::Overlap { .. } => 0,
                        Reason::BodyInconsistent { .. } => 1,
                        _ => 2,
                    };
                    if best
                        .as_ref()
                        .is_none_or(|&(r, o, _)| (rank, container) < (r, o))
                    {
                        best = Some((rank, container, reason));
                    }
                }
            }
            if let Some(n) = self.nodes.get_mut(&target) {
                n.accepted = false;
                n.reason = Some(best.map_or(Reason::InsideBody { owner }, |(_, _, r)| r));
                n.rule = if matches!(n.reason, Some(Reason::BodyInconsistent { .. })) {
                    Some(Rule::R6b)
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
        let mut before = BTreeSet::new();
        for (&at, node) in &self.nodes {
            if self.stride.tick() {
                return;
            }
            if node.accepted {
                before.insert(at);
            }
        }
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let clock = self.round_profile.clock();
        self.demotions[2] += self.support_full(&support);
        self.reference_sources(2);
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        self.round_profile.finish(Phase::Support2, clock);
        for owner in frozen::Graph::keys(&graph) {
            if self.stride.tick() {
                return;
            }
            if before.contains(&owner) && !self.nodes.get(&owner).is_some_and(|n| n.accepted) {
                for target in frozen::Graph::targets(&graph, owner) {
                    if self.stride.tick() {
                        return;
                    }
                    self.residue +=
                        usize::from(!self.nodes.get(&target).is_some_and(|n| n.accepted));
                }
            }
        }
    }
}

pub(super) fn compare(
    actual: &Engine<'_, '_, '_>,
    expected: &Engine<'_, '_, '_>,
    next: &[u32],
    expected_next: &[u32],
) {
    let round = actual.rounds;
    if actual.checkpoint.was_cancelled() {
        skip_round(round, "cancelled");
        return;
    }
    if actual.work.cut.get() {
        // The independent cut contract is checked after production rollback.
        return;
    }
    assert!(
        !expected.work.cut.get(),
        "independent judgement did not complete round {round}"
    );
    // Instruction visits are semantic charge sites. The optimized relation
    // cache and the fresh frozen index intentionally have different local
    // visit/storage totals; verify both against their unchanged allowances.
    assert_eq!(
        actual.work.instructions.get(),
        expected.work.instructions.get(),
        "shadow instruction work round {round}"
    );
    for work in [&actual.work, &expected.work] {
        assert!(work.instructions.get() <= work.instruction_limit);
        assert!(work.relations.get() <= work.relation_limit);
        assert!(work.entries_peak.get() <= work.entry_limit);
        assert!(!work.instruction_cut.get() && !work.relation_cut.get() && !work.entry_cut.get());
    }
    let count = COMPARED.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    let mut addresses: BTreeSet<_> = actual.nodes.keys().copied().collect();
    addresses.extend(expected.nodes.keys().copied());
    for at in addresses {
        let tuple = |n: &Node| (n.accepted, n.reason, n.rule, n.call, n.viable);
        assert_eq!(
            actual.nodes.get(&at).map(tuple),
            expected.nodes.get(&at).map(tuple),
            "shadow node round {round} RVA {at:#x}"
        );
    }
    s3::compare_sites(actual, &expected.source_reference);
    assert_eq!(next, expected_next, "shadow pending round {round}");
    assert_eq!(
        *actual.budget, *expected.budget,
        "shadow shared budget round {round}"
    );
    assert_eq!(
        actual.scope_visits, expected.scope_visits,
        "shadow scope round {round}"
    );
    assert_eq!(
        (
            actual.demotions,
            actual.cycles,
            actual.residue,
            actual.capped,
            actual.scc_used,
            actual.scc_limit,
            actual.scc_cut
        ),
        (
            expected.demotions,
            expected.cycles,
            expected.residue,
            expected.capped,
            expected.scc_used,
            expected.scc_limit,
            expected.scc_cut
        ),
        "shadow judgement accounting round {round}"
    );
    eprintln!(
        "x86 shadow: round={round} nodes={} differences=0 compared_total={count} work_relation_actual={} work_relation_frozen={} work_entries_actual={} work_entries_frozen={}",
        actual.nodes.len(),
        actual.work.relations.get(),
        expected.work.relations.get(),
        actual.work.entries_peak.get(),
        expected.work.entries_peak.get()
    );
}

/// Check the cached graph's actual queries against a freshly constructed index.
/// The reference has independent local accounting. This proof is deliberately
/// below every bound; a cut aborts validation rather than claiming equality.
pub(super) struct CheckedGraph<'c, 'p> {
    actual: Relations<'c, 'p>,
    fresh: Option<frozen::Relations<'c, 'p>>,
    round: usize,
    queries: Cell<usize>,
}
impl<'c, 'p> CheckedGraph<'c, 'p> {
    pub fn new(actual: Relations<'c, 'p>, nodes: &Nodes, bodies: &Bodies, round: usize) -> Self {
        // The frozen code knows the default's limits: a caller's work scale
        // is outside what it can answer, as for the engine's own shadow.
        let fresh = (shadow_enabled() && actual.scc_scale() == 1).then(|| {
            let rows = nodes.iter().map(|(&at, n)| (at, n.clone())).collect();
            frozen::Relations::new(
                &rows,
                &bodies.to_map(),
                Rc::new(Work::new()),
                actual.checkpoint(),
            )
        });
        Self {
            actual,
            fresh,
            round,
            queries: Cell::new(0),
        }
    }
    /// Compare the current selection itself, before the image-level maximum.
    /// A smaller wrong charge must not be hidden by an earlier larger peak.
    pub fn compare_selection(
        &self,
        actual: &relations::Selection,
        live: &BTreeSet<u32>,
        tables: &BTreeSet<u32>,
    ) {
        let Some(fresh) = self.fresh.as_ref() else {
            return;
        };
        if !self.actual.complete() || !fresh.complete() {
            return;
        }
        let expected = frozen::select(live, fresh, tables, self.actual.checkpoint());
        if !self.actual.complete() || !fresh.complete() {
            return;
        }
        assert_eq!(
            (&actual.demoted, actual.cycles, &actual.pending),
            (&expected.demoted, expected.cycles, &expected.pending),
            "shadow selection decisions round {}",
            self.round
        );
        assert_eq!(
            (actual.scc_used, actual.scc_limit),
            (expected.scc_used, expected.scc_limit),
            "shadow selection SCC current round {}",
            self.round
        );
        eprintln!(
            "x86 selection shadow: round={} used={} limit={} differences=0",
            self.round, actual.scc_used, actual.scc_limit
        );
    }
    pub fn into_inner(self) -> Relations<'c, 'p> {
        if self.fresh.is_some() {
            eprintln!(
                "x86 shadow relations: round={} queries={} differences=0",
                self.round,
                self.queries.get()
            );
        }
        self.actual
    }
    pub fn cause(&self, owner: u32, target: u32) -> Option<Reason> {
        let answer = self.actual.cause(owner, target);
        if let Some(fresh) = &self.fresh
            && self.actual.complete()
            && fresh.complete()
        {
            let expected = fresh.cause(owner, target);
            if fresh.complete() {
                assert_eq!(
                    answer, expected,
                    "shadow relation cause round {} owner {owner:#x} target {target:#x}",
                    self.round
                );
                self.queries.set(self.queries.get() + 1);
            }
        }
        answer
    }
}
macro_rules! checked_query {
    ($name:ident($($arg:ident:$kind:ty),*) -> $out:ty) => {
        fn $name(&self,$($arg:$kind),*) -> $out {
            let answer=self.actual.$name($($arg),*);
            if let Some(fresh)=&self.fresh && self.actual.complete() && fresh.complete() {
                let expected=frozen::Graph::$name(fresh,$($arg),*);
                if fresh.complete() {
                    assert_eq!(answer,expected,"shadow relation {} round {} args {:x?}",stringify!($name),self.round,($($arg,)*));
                    self.queries.set(self.queries.get()+1);
                }
            }
            answer
        }
    };
}
impl Graph for CheckedGraph<'_, '_> {
    fn complete(&self) -> bool {
        self.actual.complete()
    }
    fn scc_scale(&self) -> u64 {
        self.actual.scc_scale()
    }
    fn scratch(&self, bytes: u64) -> bool {
        self.actual.scratch(bytes)
    }
    fn components(&self, bytes: u64) -> bool {
        self.actual.components(bytes)
    }
    checked_query!(keys() -> Vec<u32>);
    checked_query!(targets(owner: u32) -> Vec<u32>);
    checked_query!(incoming(target: u32) -> Vec<u32>);
    checked_query!(incoming_from(target: u32, live: &BTreeSet<u32>) -> Vec<u32>);
    checked_query!(targets_among(owner: u32, live: &BTreeSet<u32>) -> Vec<u32>);
    checked_query!(counts(live: &BTreeSet<u32>) -> (BTreeMap<u32, usize>, u64));
}

/// Frozen 21136b05 relations.rs SHA256 e47855c36e203065b407b494d9fc9b5a250905247b03939f970ee251473d9415
/// The pre-delta graph reference, extended with S3 non-call tail ownership.
#[allow(
    dead_code,
    reason = "Independent frozen oracle deliberately retains all original graph paths"
)]
mod frozen {
    use super::*;

    /// Ordered logical adjacency, without requiring a materialized edge matrix.
    pub(in crate::function_map::x86) trait Graph {
        fn keys(&self) -> Vec<u32>;
        fn targets(&self, owner: u32) -> Vec<u32>;
        fn incoming(&self, target: u32) -> Vec<u32>;
        fn incoming_from(&self, target: u32, live: &BTreeSet<u32>) -> Vec<u32> {
            self.incoming(target)
                .into_iter()
                .filter(|at| live.contains(at))
                .collect()
        }
        fn counts(&self, live: &BTreeSet<u32>) -> (BTreeMap<u32, usize>, u64);
        fn targets_among(&self, owner: u32, live: &BTreeSet<u32>) -> Vec<u32> {
            self.targets(owner)
                .into_iter()
                .filter(|at| live.contains(at))
                .collect()
        }
    }
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    impl Graph for BTreeMap<u32, BTreeSet<u32>> {
        fn keys(&self) -> Vec<u32> {
            self.keys().copied().collect()
        }
        fn targets(&self, owner: u32) -> Vec<u32> {
            self.get(&owner).into_iter().flatten().copied().collect()
        }
        fn incoming(&self, target: u32) -> Vec<u32> {
            self.iter()
                .filter_map(|(&owner, targets)| targets.contains(&target).then_some(owner))
                .collect()
        }
        fn counts(&self, live: &BTreeSet<u32>) -> (BTreeMap<u32, usize>, u64) {
            let mut counts: BTreeMap<_, _> = live.iter().map(|&at| (at, 0)).collect();
            let mut edges = 0;
            for targets in self.values() {
                for target in targets {
                    if let Some(n) = counts.get_mut(target) {
                        *n += 1;
                    }
                    edges += 1;
                }
            }
            (counts, edges)
        }
    }
    struct Owner {
        inside: Vec<(u32, u32)>,
        ranges: Vec<(u32, u32)>,
        strong: Instructions,
        conflicts: BTreeSet<u32>,
    }
    /// Indexes are owned; only checkpoint and independent work counters are shared.
    /// `groups[at]` contains owners with a strong instruction at that address.
    /// `back[at]` contains owners whose strong span contains that instruction start.
    /// Neither index contains owner/target pairs.
    pub(in crate::function_map::x86) struct Relations<'c, 'p> {
        owners: BTreeMap<u32, Owner>,
        groups: BTreeMap<u32, Vec<(u32, u8)>>,
        back: BTreeMap<u32, BTreeSet<u32>>,
        ranges: Vec<(u32, u32, u32)>,
        max_hi: Vec<u32>,
        stored_entries: usize,
        nodes: BTreeSet<u32>,
        active: BTreeSet<u32>,
        non_calls: BTreeSet<u32>,
        work: Rc<Work>,
        checkpoint: &'c Checkpoint<'p>,
    }
    fn merged(mut runs: Vec<(u32, u32)>, checkpoint: &Checkpoint<'_>) -> Vec<(u32, u32)> {
        runs.sort_unstable();
        let mut out: Vec<(u32, u32)> = Vec::new();
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        for (lo, hi) in runs {
            if stride.tick() {
                break;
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
    impl<'c, 'p> Relations<'c, 'p> {
        pub(in crate::function_map::x86) fn complete(&self) -> bool {
            !self.work.cut.get() && !self.checkpoint.was_cancelled()
        }
        pub(in crate::function_map::x86) fn empty(
            work: Rc<Work>,
            checkpoint: &'c Checkpoint<'p>,
        ) -> Self {
            Self {
                owners: BTreeMap::new(),
                groups: BTreeMap::new(),
                back: BTreeMap::new(),
                ranges: Vec::new(),
                max_hi: Vec::new(),
                stored_entries: 0,
                nodes: BTreeSet::new(),
                active: BTreeSet::new(),
                non_calls: BTreeSet::new(),
                work,
                checkpoint,
            }
        }
        pub(in crate::function_map::x86) fn new(
            nodes: &BTreeMap<u32, Node>,
            bodies: &BTreeMap<u32, Body>,
            work: Rc<Work>,
            checkpoint: &'c Checkpoint<'p>,
        ) -> Self {
            let mut out = Self::empty(work, checkpoint);
            out.sync(nodes, bodies);
            out
        }
        /// Body geometry is immutable after its walk. Retain it once, and publish
        /// only newly completed geometry. Inactive owners are logical tombstones:
        /// every graph query filters `active`; their storage is still charged.
        /// This permits reactivation without re-copying instruction spans.
        pub(in crate::function_map::x86) fn sync(
            &mut self,
            nodes: &BTreeMap<u32, Node>,
            bodies: &BTreeMap<u32, Body>,
        ) {
            let mut stride = self.checkpoint.stride(cancel::PER_ITEM);
            self.active.clear();
            self.nodes.clear();
            let mut non_calls = BTreeSet::new();
            for (&at, n) in nodes {
                if stride.tick() || !self.work.relation() {
                    return;
                }
                if n.accepted {
                    self.active.insert(at);
                    if !n.table {
                        self.nodes.insert(at);
                        if !n.call {
                            non_calls.insert(at);
                        }
                    }
                }
            }
            // Non-call weak-entry exceptions are outside S2's DirectCall sources.
            // Until their geometry is stable they must invalidate cached geometry.
            if non_calls != self.non_calls {
                self.checkpoint.release((
                    std::mem::take(&mut self.owners),
                    std::mem::take(&mut self.groups),
                    std::mem::take(&mut self.back),
                    std::mem::take(&mut self.ranges),
                    std::mem::take(&mut self.max_hi),
                ));
                self.stored_entries = 0;
                self.non_calls = non_calls;
            }
            let mut added_owners = Vec::new();
            let mut added_starts = BTreeSet::new();
            let mut new_starts = Vec::new();
            let mut added_ranges = Vec::new();
            for (&owner, body) in bodies {
                if stride.tick() || !self.work.relation() {
                    return;
                }
                if !self.active.contains(&owner) || self.owners.contains_key(&owner) {
                    continue;
                }
                added_owners.push(owner);
                let mut owned = Vec::new();
                let mut strong = Vec::new();
                for run in &body.owners {
                    if stride.tick() || !self.work.relation() {
                        return;
                    }
                    if !run.tail {
                        owned.push((run.lo, run.hi));
                    }
                    if !run.weak {
                        strong.push((run.lo, run.hi));
                    }
                }
                let owned = merged(owned, self.checkpoint);
                let strong = merged(strong, self.checkpoint);
                let (mut a, mut b) = (0, 0);
                let mut inside = Vec::new();
                while a < owned.len() && b < strong.len() {
                    if stride.tick() || !self.work.relation() {
                        return;
                    }
                    let lo = owned[a].0.max(strong[b].0);
                    let hi = owned[a].1.min(strong[b].1);
                    if lo < hi {
                        inside.push((lo, hi));
                    }
                    if owned[a].1 < strong[b].1 {
                        a += 1;
                    } else {
                        b += 1;
                    }
                }
                // S2's accepted discoveries are DirectCall targets. Keep the exact
                // weak instruction exception for a non-call node as well.
                for &at in &self.non_calls {
                    if stride.tick() || !self.work.relation() {
                        return;
                    }
                    if body.entry(at, 0x20, self.checkpoint) && data(&owned, at) {
                        inside.push((at, at.saturating_add(1)));
                    }
                    if body.owners.iter().any(|run| {
                        run.tail
                            && run.lo <= at
                            && at < run.hi
                            && (!run.weak || body.entry(at, 0x20, self.checkpoint))
                    }) {
                        inside.push((at, at.saturating_add(1)));
                    }
                }
                let inside = merged(inside, self.checkpoint);
                let mut ranges = inside.clone();
                let mut instructions = Instructions::default();
                for (&at, &flags) in body.strong.starts.iter().zip(&body.strong.flags) {
                    if stride.tick() || !self.work.relation() {
                        return;
                    }
                    if flags & 0x10 == 0 {
                        continue;
                    }
                    let len = flags & 15;
                    instructions.starts.push(at);
                    instructions.flags.push(len);
                    if !self.work.entry(self.stored_entries) {
                        return;
                    }
                    let group = self.groups.entry(at).or_default();
                    if group.is_empty() {
                        new_starts.push(at);
                    }
                    group.push((owner, len));
                    added_starts.insert(at);
                    self.stored_entries += 1;
                    if len > 1 {
                        ranges.push((at + 1, at.saturating_add(u32::from(len))));
                    }
                }
                let ranges = merged(ranges, self.checkpoint);
                for &(lo, hi) in &ranges {
                    if stride.tick() {
                        return;
                    }
                    if !self.work.entry(self.stored_entries) {
                        return;
                    }
                    added_ranges.push((lo, hi, owner));
                    self.stored_entries += 1;
                }
                self.owners.insert(
                    owner,
                    Owner {
                        inside,
                        ranges,
                        strong: instructions,
                        conflicts: BTreeSet::new(),
                    },
                );
            }

            // New starts can expose an overlap in an old owner's span. Conversely,
            // a new owner's spans can contain starts already in the index. Join
            // both directions over at most 14 neighbouring instruction groups.
            for at in &added_starts {
                if stride.tick() || !self.work.relation() {
                    return;
                }
                let g = self.groups.get_mut(at).expect("new instruction group");
                g.sort_unstable();
                g.dedup();
            }
            let mut additions = Vec::new();
            for owner in added_owners {
                if stride.tick() || !self.work.relation() {
                    return;
                }
                for (&at, &len) in self.owners[&owner]
                    .strong
                    .starts
                    .iter()
                    .zip(&self.owners[&owner].strong.flags)
                {
                    if stride.tick() || !self.work.relation() {
                        return;
                    }
                    for (&bad, _) in self
                        .groups
                        .range(at.saturating_add(1)..at.saturating_add(u32::from(len)))
                    {
                        if stride.tick() || !self.work.relation() {
                            return;
                        }
                        // Reserve both the staged pair and its eventual retained
                        // copy before growing this temporary join output.
                        if !self.work.entry(
                            self.stored_entries
                                .saturating_add(additions.len().saturating_mul(2))
                                .saturating_add(1),
                        ) {
                            return;
                        }
                        additions.push((owner, bad));
                    }
                }
            }
            for bad in new_starts {
                if stride.tick() || !self.work.relation() {
                    return;
                }
                for (&at, group) in self.groups.range(bad.saturating_sub(14)..bad) {
                    if stride.tick() || !self.work.relation() {
                        return;
                    }
                    for &(owner, len) in group {
                        if stride.tick() || !self.work.relation() {
                            return;
                        }
                        if bad < at.saturating_add(u32::from(len)) {
                            if !self.work.entry(
                                self.stored_entries
                                    .saturating_add(additions.len().saturating_mul(2))
                                    .saturating_add(1),
                            ) {
                                return;
                            }
                            additions.push((owner, bad));
                        }
                    }
                }
            }
            additions.sort_unstable();
            additions.dedup();
            for (owner, bad) in additions {
                if stride.tick() || !self.work.relation() {
                    return;
                }
                let conflicts = &mut self
                    .owners
                    .get_mut(&owner)
                    .expect("indexed owner")
                    .conflicts;
                if !conflicts.contains(&bad) {
                    if !self.work.entry(self.stored_entries) {
                        return;
                    }
                    self.stored_entries += 1;
                    conflicts.insert(bad);
                    self.back.entry(bad).or_default().insert(owner);
                }
            }
            if !added_ranges.is_empty() {
                self.ranges.extend(added_ranges);
                self.ranges.sort_unstable();
                self.max_hi.clear();
                let mut hi = 0;
                for &(_, end, _) in &self.ranges {
                    if stride.tick() || !self.work.relation() {
                        return;
                    }
                    hi = hi.max(end);
                    self.max_hi.push(hi);
                }
            }
        }
        pub(in crate::function_map::x86) fn release(self) {
            self.checkpoint.release((
                self.owners,
                self.groups,
                self.back,
                self.ranges,
                self.max_hi,
                self.nodes,
                self.active,
                self.non_calls,
            ));
        }
        pub(in crate::function_map::x86) fn entries(&self) -> usize {
            self.stored_entries
        }
        pub(in crate::function_map::x86) fn cause(
            &self,
            owner: u32,
            target: u32,
        ) -> Option<Reason> {
            if !self.active.contains(&owner) {
                return None;
            }
            let geometry = self.owners.get(&owner)?;
            let i = geometry.strong.starts.partition_point(|&at| at < target);
            for n in (0..i).rev() {
                if !self.work.relation() {
                    return None;
                }
                let at = geometry.strong.starts[n];
                if target - at >= 15 {
                    break;
                }
                if target < at + u32::from(geometry.strong.flags[n]) {
                    return Some(Reason::Overlap { instruction: at });
                }
            }
            if data(&geometry.inside, target) {
                return Some(Reason::InsideBody { owner });
            }
            for &bad in &geometry.conflicts {
                if !self.work.relation() {
                    return None;
                }
                if self.groups[&bad]
                    .binary_search_by_key(&target, |&(owner, _)| owner)
                    .is_ok()
                {
                    return Some(Reason::BodyInconsistent { at: bad });
                }
            }
            None
        }
        fn extra(
            &self,
            owner: u32,
            geometry: &Owner,
            within: &BTreeSet<u32>,
            result: &mut BTreeSet<u32>,
        ) {
            let mut stride = self.checkpoint.stride(cancel::PER_ITEM);
            for bad in &geometry.conflicts {
                if stride.tick() || !self.work.relation() {
                    return;
                }
                for &(target, _) in &self.groups[bad] {
                    if stride.tick() || !self.work.relation() {
                        return;
                    }
                    if target != owner && within.contains(&target) {
                        result.insert(target);
                    }
                }
            }
        }
    }
    impl Graph for Relations<'_, '_> {
        fn keys(&self) -> Vec<u32> {
            let mut result = Vec::new();
            let mut stride = self.checkpoint.stride(cancel::PER_ITEM);
            for (&owner, geometry) in &self.owners {
                if !self.active.contains(&owner) {
                    continue;
                }
                if stride.tick() || !self.work.relation() {
                    break;
                }
                let mut any = false;
                for &(lo, hi) in &geometry.ranges {
                    if stride.tick() || !self.work.relation() {
                        return result;
                    }
                    if self.nodes.range(lo..hi).any(|&at| at != owner) {
                        any = true;
                        break;
                    }
                }
                if any || !self.targets(owner).is_empty() {
                    result.push(owner);
                }
            }
            result
        }
        fn targets(&self, owner: u32) -> Vec<u32> {
            self.targets_among(owner, &self.nodes)
        }
        fn targets_among(&self, owner: u32, within: &BTreeSet<u32>) -> Vec<u32> {
            let mut result = BTreeSet::new();
            let mut stride = self.checkpoint.stride(cancel::PER_ITEM);
            if self.active.contains(&owner)
                && let Some(geometry) = self.owners.get(&owner)
            {
                for &(lo, hi) in &geometry.ranges {
                    if stride.tick() || !self.work.relation() {
                        break;
                    }
                    for &at in within.range(lo..hi) {
                        if stride.tick() || !self.work.relation() {
                            break;
                        }
                        if at != owner && self.nodes.contains(&at) {
                            result.insert(at);
                        }
                    }
                }
                self.extra(owner, geometry, within, &mut result);
            }
            result.into_iter().collect()
        }
        fn incoming(&self, target: u32) -> Vec<u32> {
            let mut result = BTreeSet::new();
            let mut stride = self.checkpoint.stride(cancel::PER_ITEM);
            if !self.nodes.contains(&target) {
                return Vec::new();
            }
            let mut i = self.ranges.partition_point(|&(lo, _, _)| lo <= target);
            while i > 0 {
                i -= 1;
                if self.max_hi.get(i).is_none_or(|&hi| hi <= target) {
                    break;
                }
                if stride.tick() || !self.work.relation() {
                    break;
                }
                let (_, hi, owner) = self.ranges[i];
                if owner != target && target < hi && self.active.contains(&owner) {
                    result.insert(owner);
                }
            }
            if let Some(geometry) = self.owners.get(&target) {
                for bad in &geometry.strong.starts {
                    if stride.tick() || !self.work.relation() {
                        break;
                    }
                    if let Some(owners) = self.back.get(bad) {
                        for &owner in owners {
                            if stride.tick() || !self.work.relation() {
                                break;
                            }
                            if owner != target && self.active.contains(&owner) {
                                result.insert(owner);
                            }
                        }
                    }
                }
            }
            result.into_iter().collect()
        }
        fn incoming_from(&self, target: u32, live: &BTreeSet<u32>) -> Vec<u32> {
            if !self.nodes.contains(&target) {
                return Vec::new();
            }
            if live.len().saturating_mul(2) < self.owners.len() {
                let mut out = Vec::new();
                let mut stride = self.checkpoint.stride(cancel::PER_ITEM);
                for &owner in live {
                    if stride.tick() || !self.work.relation() {
                        break;
                    }
                    if owner != target && self.cause(owner, target).is_some() {
                        out.push(owner);
                    }
                }
                out
            } else {
                self.incoming(target)
                    .into_iter()
                    .filter(|at| live.contains(at))
                    .collect()
            }
        }
        fn counts(&self, live: &BTreeSet<u32>) -> (BTreeMap<u32, usize>, u64) {
            let ids: Vec<_> = self.nodes.iter().copied().collect();
            // One cell per node already retained; never a declared file count.
            let mut delta = vec![0i64; ids.len() + 1];
            let mut stride = self.checkpoint.stride(cancel::PER_ITEM);
            for (&owner, geometry) in &self.owners {
                if !self.active.contains(&owner) {
                    continue;
                }
                for &(lo, hi) in &geometry.ranges {
                    if stride.tick() || !self.work.relation() {
                        return (BTreeMap::new(), 0);
                    }
                    let a = ids.partition_point(|&at| at < lo);
                    let b = ids.partition_point(|&at| at < hi);
                    delta[a] += 1;
                    delta[b] -= 1;
                }
                if let Ok(i) = ids.binary_search(&owner)
                    && data(&geometry.ranges, owner)
                {
                    delta[i] -= 1;
                    delta[i + 1] += 1;
                }
                let mut extras = BTreeSet::new();
                self.extra(owner, geometry, &self.nodes, &mut extras);
                for target in extras {
                    if stride.tick() || !self.work.relation() {
                        return (BTreeMap::new(), 0);
                    }
                    if !data(&geometry.ranges, target)
                        && let Ok(i) = ids.binary_search(&target)
                    {
                        delta[i] += 1;
                        delta[i + 1] -= 1;
                    }
                }
            }
            let mut counts = BTreeMap::new();
            let mut current = 0i64;
            let mut edges = 0;
            for (&at, &d) in ids.iter().zip(&delta) {
                if stride.tick() {
                    break;
                }
                current += d;
                counts.insert(at, current as usize);
                edges += current as u64;
            }
            for &at in live {
                if stride.tick() {
                    break;
                }
                counts.entry(at).or_insert(0);
            }
            (counts, edges)
        }
    }

    pub(in crate::function_map::x86) struct Selection {
        pub demoted: BTreeMap<u32, u32>,
        pub cycles: usize,
        pub pending: BTreeSet<u32>,
        pub scc_used: u64,
        pub scc_limit: u64,
    }
    /// Shared SCC accounting is exactly the lab's: roots/order entries poll only;
    /// graph keys, DFS stack operations and edges consume the 32*(V+E+1) allowance.
    fn source<G: Graph>(
        live: &BTreeSet<u32>,
        graph: &G,
        stride: &mut Stride<'_, '_>,
        work: &mut u64,
    ) -> Option<u32> {
        let tick = |stride: &mut Stride<'_, '_>, work: &mut u64| {
            if *work == 0 {
                true
            } else {
                *work -= 1;
                stride.tick()
            }
        };
        for q in graph.keys() {
            if tick(stride, work) {
                return None;
            }
            if live.contains(&q) {
                for _ in graph.targets(q) {
                    if tick(stride, work) {
                        return None;
                    }
                }
            }
        }
        let mut seen = BTreeSet::new();
        let mut order = Vec::new();
        for &root in live {
            if stride.tick() {
                return None;
            }
            if seen.contains(&root) {
                continue;
            }
            let mut stack = vec![(root, false)];
            while let Some((at, exit)) = stack.pop() {
                if tick(stride, work) {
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
                for target in graph.targets(at).into_iter().rev() {
                    if tick(stride, work) {
                        return None;
                    }
                    if live.contains(&target) && !seen.contains(&target) {
                        stack.push((target, false));
                    }
                }
            }
        }
        let mut components = BTreeMap::new();
        let mut minima = Vec::new();
        for root in order.into_iter().rev() {
            if stride.tick() {
                return None;
            }
            if components.contains_key(&root) {
                continue;
            }
            let id = minima.len();
            let mut lowest = root;
            let mut stack = vec![root];
            while let Some(at) = stack.pop() {
                if tick(stride, work) {
                    return None;
                }
                if components.contains_key(&at) {
                    continue;
                }
                components.insert(at, id);
                lowest = lowest.min(at);
                for owner in graph.incoming_from(at, live) {
                    if tick(stride, work) {
                        return None;
                    }
                    if !components.contains_key(&owner) {
                        stack.push(owner);
                    }
                }
            }
            minima.push(lowest);
        }
        let mut incoming = vec![false; minima.len()];
        for q in graph.keys() {
            if tick(stride, work) {
                return None;
            }
            if let Some(&from) = components.get(&q) {
                for target in graph.targets(q) {
                    if tick(stride, work) {
                        return None;
                    }
                    if let Some(&to) = components.get(&target)
                        && from != to
                    {
                        incoming[to] = true;
                    }
                }
            }
        }
        let mut lowest = None;
        for (id, at) in minima.into_iter().enumerate() {
            if stride.tick() {
                return None;
            }
            if !incoming[id] {
                lowest = Some(lowest.map_or(at, |old: u32| old.min(at)));
            }
        }
        lowest
    }
    pub(in crate::function_map::x86) fn select<G: Graph>(
        live: &BTreeSet<u32>,
        graph: &G,
        tables: &BTreeSet<u32>,
        checkpoint: &Checkpoint<'_>,
    ) -> Selection {
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        let mut remaining = BTreeSet::new();
        for &at in live {
            if stride.tick() {
                break;
            }
            remaining.insert(at);
        }
        let (mut incoming, edges) = graph.counts(live);
        let mut ready = BTreeSet::new();
        for (&at, &n) in &incoming {
            if stride.tick() {
                break;
            }
            if n == 0 {
                ready.insert(at);
            }
        }
        let mut demoted = BTreeMap::new();
        let mut cycles = 0;
        let limit = (live.len() as u64 + edges + 1).saturating_mul(32);
        let mut work = limit;
        while !remaining.is_empty() {
            if stride.tick() {
                break;
            }
            let owner = if let Some(at) = ready.pop_first() {
                if !remaining.contains(&at) {
                    continue;
                }
                at
            } else {
                cycles += 1;
                let Some(at) = source(&remaining, graph, &mut stride, &mut work) else {
                    break;
                };
                at
            };
            let mut remove = vec![owner];
            for target in graph.targets_among(owner, &remaining) {
                if stride.tick() {
                    break;
                }
                if target != owner && !tables.contains(&target) {
                    demoted.entry(target).or_insert(owner);
                    remove.push(target);
                }
            }
            // Batch removal avoids revisiting the entire suffix of every removed
            // owner when one surviving interval already disposes of the slide.
            remove.retain(|at| {
                if stride.tick() {
                    return false;
                }
                ready.remove(at);
                remaining.remove(at)
            });
            if remaining.is_empty() {
                break;
            }
            for at in remove {
                for target in graph.targets_among(at, &remaining) {
                    if stride.tick() {
                        break;
                    }
                    if let Some(n) = incoming.get_mut(&target) {
                        *n = n.saturating_sub(1);
                        if *n == 0 {
                            ready.insert(target);
                        }
                    }
                }
            }
        }
        let mut dead = BTreeSet::new();
        let mut survivors = BTreeSet::new();
        for &at in demoted.keys() {
            if stride.tick() {
                break;
            }
            dead.insert(at);
        }
        for &at in live {
            if stride.tick() {
                break;
            }
            if !dead.contains(&at) && !remaining.contains(&at) {
                survivors.insert(at);
            }
        }
        for (&target, first) in &mut demoted {
            if stride.tick() {
                break;
            }
            for owner in graph.incoming_from(target, &survivors) {
                if stride.tick() {
                    break;
                }
                if !dead.contains(&owner) && !remaining.contains(&owner) {
                    *first = (*first).min(owner);
                }
            }
        }
        Selection {
            demoted,
            cycles,
            pending: remaining,
            scc_used: limit - work,
            scc_limit: limit,
        }
    }
}

#[cfg(test)]
#[cfg(rdex_x86_lab)]
mod tests {
    use super::*;
    #[test]
    #[should_panic(expected = "shadow selection SCC current round")]
    fn wrong_current_scc_charge_is_not_hidden_by_an_image_peak() {
        let checkpoint = Checkpoint::never();
        let mut nodes = Nodes::default();
        nodes.insert(
            10,
            Node {
                accepted: true,
                table: true,
                ..Node::default()
            },
        );
        nodes.order();
        let bodies = Bodies::default();
        let work = Rc::new(Work::new());
        let mut actual = Relations::empty(work, &checkpoint);
        actual.sync_changed(&nodes, &bodies, &[10], &mut Decoded::default(), false);
        let checked = CheckedGraph::new(actual, &nodes, &bodies, 1);
        let live = [10].into();
        let tables = [10].into();
        let mut selection = relations::select(&live, &checked, &tables, &checkpoint);
        // This runtime mutation is below any nonzero previous image peak.
        selection.scc_used += 1;
        checked.compare_selection(&selection, &live, &tables);
    }

    #[test]
    fn change_count_separates_admission_removal_and_tuple_change() {
        let before = vec![
            (10, Node::default()),
            (20, Node::default()),
            (40, Node::default()),
        ];
        let after = vec![
            (
                10,
                Node {
                    table: true,
                    ..Node::default()
                },
            ),
            (
                20,
                Node {
                    call: true,
                    ..Node::default()
                },
            ),
            (30, Node::default()),
        ];
        assert_eq!(changes(&before, &after), (1, 1, 1));
        assert_eq!(changes(&[], &after), (0, 3, 0));
        assert_eq!(changes(&before, &[]), (0, 0, 3));
    }
}
