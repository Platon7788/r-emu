//! Private validation build: `RUSTFLAGS="--cfg rdex_x86_validation"`.
//! Set `RDEX_X86_PROFILE=1` and `RDEX_X86_ROUND_PROFILE=<new.jsonl>` for the complete round profile.
//! `RDEX_X86_SHADOW=1` checks full round judgement and fresh relation queries.
//! Normal builds compile none of this module or its call sites. Timings are
//! kept outside the comparison runner's deterministic metric rows.
use super::*;
use std::io::Write;
use std::path::PathBuf;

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
}
const LABELS: [&str; 12] = [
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
];
pub(super) struct RoundProfile {
    path: Option<PathBuf>,
    times: [Duration; 12],
    began: Option<Instant>,
    pub walks: usize,
}
impl RoundProfile {
    pub fn disabled() -> Self {
        Self {
            path: None,
            times: [Duration::ZERO; 12],
            began: None,
            walks: 0,
        }
    }
    pub fn new() -> Self {
        Self {
            path: std::env::var_os("RDEX_X86_ROUND_PROFILE").map(PathBuf::from),
            times: [Duration::ZERO; 12],
            began: None,
            walks: 0,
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
            "seconds":times,"round_seconds":elapsed(self.began).as_secs_f64()});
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
// Frozen before the dense/delta work. This path deliberately re-judges every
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
            relations: None,
            profile: Profile::default(),
            image: self.image,
            checkpoint: self.checkpoint,
            stride: self.checkpoint.stride(cancel::PER_ITEM),
            budget,
            nodes: self.nodes.clone(),
            support: self.support.clone(),
            judgement: self.judgement.clone(),
            walk_geometry: Vec::new(),
            root_count: self.root_count,
            bodies: self.bodies.clone(),
            proposals: self.proposals.clone(),
            first_sites: self.first_sites.clone(),
            reloc: self.reloc.clone(),
            has_reloc: self.has_reloc,
            bits: self.bits.clone(),
            data: self.data.clone(),
            table_slots: self.table_slots.clone(),
            tables: self.tables.clone(),
            tables_seen: self.tables_seen.clone(),
            table_slot_reads: self.table_slot_reads,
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
            peak_walk: self.peak_walk,
            peak_scope_table: self.peak_scope_table,
            scc_used: self.scc_used,
            scc_limit: self.scc_limit,
            scc_cut: self.scc_cut,
            scope_cut: self.scope_cut,
            decode_cut: self.decode_cut,
            peak_relation_entries: self.peak_relation_entries,
            auxiliary_bytes: self.auxiliary_bytes.clone(),
            auxiliary_visits: self.auxiliary_visits.clone(),
            scan_spending: self.scan_spending.clone(),
            diagnostics: self.diagnostics.clone(),
        }
    }

    pub(super) fn judge_full(&mut self) -> Vec<u32> {
        #[cfg(any(test, rdex_x86_validation))]
        let clock = self.round_profile.clock();
        let mut evidence = BTreeSet::new();
        let mut rejected = BTreeMap::new();
        for proposal in &self.proposals {
            if self.stride.tick() {
                break;
            }
            if !proposal.cut {
                evidence.insert(proposal.target);
            } else {
                rejected.entry(proposal.target).or_insert(Reason::NotJudged);
            }
        }
        #[cfg(any(test, rdex_x86_validation))]
        self.round_profile.finish(Phase::Evidence, clock);
        #[cfg(any(test, rdex_x86_validation))]
        let clock = self.round_profile.clock();
        for (&at, node) in &mut self.nodes {
            if self.stride.tick() {
                break;
            }
            if node.table || matches!(node.reason, Some(Reason::JumpThunkTarget { .. })) {
                continue;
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
                    (!evidence.contains(&at))
                        .then(|| rejected.get(&at).copied())
                        .flatten()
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
            node.accepted = node.reason.is_none() && evidence.contains(&at);
            if evidence.contains(&at) {
                node.call = true;
            }
        }
        #[cfg(any(test, rdex_x86_validation))]
        self.round_profile.finish(Phase::Reason, clock);
        #[cfg(any(test, rdex_x86_validation))]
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
            let reason = if let Some((i, _)) = self.auxiliary(at, "R4") {
                if i.mnemonic() == Mnemonic::Jmp
                    && i.op0_kind() == OpKind::Memory
                    && i.memory_base() == Register::None
                    && i.memory_index() == Register::None
                {
                    i.memory_displacement64()
                        .checked_sub(self.image.base())
                        .and_then(|n| u32::try_from(n).ok())
                        .filter(|&slot| self.is_iat(slot))
                        .map(|iat_rva| Reason::ImportThunk { iat_rva })
                } else {
                    None
                }
            } else if self.budget.decoded != before || self.bits.get(at, 1) {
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
                    Some("R6(a)")
                } else {
                    reason_rule(reason)
                };
            }
        }
        #[cfg(any(test, rdex_x86_validation))]
        self.round_profile.finish(Phase::R4, clock);
        #[cfg(any(test, rdex_x86_validation))]
        let clock = self.round_profile.clock();
        for node in self.nodes.values_mut() {
            if self.stride.tick() {
                break;
            }
            node.viable = node.accepted;
        }
        #[cfg(any(test, rdex_x86_validation))]
        self.round_profile.finish(Phase::Viable, clock);
        self.demote_full();
        let mut next = Vec::new();
        for (&at, node) in &self.nodes {
            if self.stride.tick() {
                break;
            }
            if node.accepted && !self.bodies.contains_key(&at) {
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
                node.rule = Some("support/domain");
                self.demoted_examples.insert(at);
                if self.demoted_examples.len() > 4 {
                    self.demoted_examples.pop_last();
                }
                count += 1;
            }
        }
        // Surviving evidence comes only from surviving, complete proposers.
        let mut calls = BTreeSet::new();
        for p in &self.proposals {
            if self.stride.tick() {
                break;
            }
            if !p.cut && self.nodes.get(&p.owner).is_some_and(|n| n.accepted) {
                calls.insert(p.target);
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
        #[cfg(any(test, rdex_x86_validation))]
        let clock = self.round_profile.clock();
        let mut support: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
        for p in &self.proposals {
            if self.stride.tick() {
                return;
            }
            if !p.cut {
                support.entry(p.owner).or_default().insert(p.target);
            }
        }
        #[cfg(any(test, rdex_x86_validation))]
        self.round_profile.finish(Phase::SupportGraph, clock);
        #[cfg(any(test, rdex_x86_validation))]
        let clock = self.round_profile.clock();
        self.demotions[0] += self.support_full(&support);
        #[cfg(any(test, rdex_x86_validation))]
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
        let mut graph = self
            .relations
            .take()
            .unwrap_or_else(|| Relations::empty(self.work.clone(), self.checkpoint));
        graph.sync(&self.nodes, &self.bodies);
        let duration = elapsed(clock);
        self.profile.build += duration;
        #[cfg(any(test, rdex_x86_validation))]
        self.round_profile.add(Phase::Relations, duration);
        self.peak_relation_entries = self
            .peak_relation_entries
            .max(self.work.entries_peak.get() as usize);
        if self.work.cut.get() || self.checkpoint.was_cancelled() {
            self.relations = Some(graph);
            return;
        }
        self.peak_relation_entries = self.peak_relation_entries.max(graph.entries());
        let clock = self.profile.clock();
        let selection = relations::select(&live, &graph, &tables, self.checkpoint);
        let duration = elapsed(clock);
        self.profile.select += duration;
        #[cfg(any(test, rdex_x86_validation))]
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
            self.relations = Some(graph);
            return;
        }
        let demoted = selection.demoted;
        if !selection.pending.is_empty() {
            self.capped = true;
            for at in selection.pending {
                if self.stride.tick() {
                    self.relations = Some(graph);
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
        let survivors: BTreeSet<_> = live
            .iter()
            .filter(|at| {
                !demoted.contains_key(at) && self.nodes.get(at).is_some_and(|n| n.accepted)
            })
            .copied()
            .collect();
        for (&target, &owner) in &demoted {
            if self.stride.tick() {
                self.relations = Some(graph);
                return;
            }
            let mut best = None;
            for container in graph.incoming_from(target, &survivors) {
                if self.stride.tick() {
                    self.relations = Some(graph);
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
        let mut before = BTreeSet::new();
        for (&at, node) in &self.nodes {
            if self.stride.tick() {
                self.relations = Some(graph);
                return;
            }
            if node.accepted {
                before.insert(at);
            }
        }
        #[cfg(any(test, rdex_x86_validation))]
        let clock = self.round_profile.clock();
        self.demotions[2] += self.support_full(&support);
        #[cfg(any(test, rdex_x86_validation))]
        self.round_profile.finish(Phase::Support2, clock);
        for owner in graph.keys() {
            if self.stride.tick() {
                self.relations = Some(graph);
                return;
            }
            if before.contains(&owner) && !self.nodes.get(&owner).is_some_and(|n| n.accepted) {
                for target in graph.targets(owner) {
                    if self.stride.tick() {
                        self.relations = Some(graph);
                        return;
                    }
                    self.residue +=
                        usize::from(!self.nodes.get(&target).is_some_and(|n| n.accepted));
                }
            }
        }
        self.relations = Some(graph);
    }
}

pub(super) fn compare(
    actual: &Engine<'_, '_, '_>,
    expected: &Engine<'_, '_, '_>,
    next: &[u32],
    expected_next: &[u32],
) {
    let round = actual.rounds;
    assert!(
        !actual.work.cut.get() && !expected.work.cut.get(),
        "shadow incomplete at round {round}: a local bound binds"
    );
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
        "x86 shadow: round={round} nodes={} differences=0",
        actual.nodes.len()
    );
}

/// Check the cached graph's actual queries against a freshly constructed index.
/// The reference has independent local accounting. This proof is deliberately
/// below every bound; a cut aborts validation rather than claiming equality.
pub(super) struct CheckedGraph<'c, 'p> {
    actual: Relations<'c, 'p>,
    fresh: Option<Relations<'c, 'p>>,
    round: usize,
    queries: Cell<usize>,
}
impl<'c, 'p> CheckedGraph<'c, 'p> {
    pub fn new(
        actual: Relations<'c, 'p>,
        nodes: &Nodes,
        bodies: &BTreeMap<u32, Body>,
        round: usize,
    ) -> Self {
        let fresh = std::env::var_os("RDEX_X86_SHADOW").map(|_| {
            let mut fresh = Relations::empty(Rc::new(Work::new()), actual.checkpoint());
            fresh.sync(nodes, bodies);
            fresh
        });
        Self {
            actual,
            fresh,
            round,
            queries: Cell::new(0),
        }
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
        if let Some(fresh) = &self.fresh {
            assert_eq!(
                answer,
                fresh.cause(owner, target),
                "shadow relation cause round {} owner {owner:#x} target {target:#x}",
                self.round
            );
            self.queries.set(self.queries.get() + 1);
        }
        answer
    }
}
macro_rules! checked_query {
    ($name:ident($($arg:ident:$kind:ty),*) -> $out:ty) => {
        fn $name(&self,$($arg:$kind),*) -> $out {
            let answer=self.actual.$name($($arg),*);
            if let Some(fresh)=&self.fresh {
                assert_eq!(answer,fresh.$name($($arg),*),"shadow relation {} round {} args {:x?}",stringify!($name),self.round,($($arg,)*));
                self.queries.set(self.queries.get()+1);
            }
            answer
        }
    };
}
impl Graph for CheckedGraph<'_, '_> {
    checked_query!(keys() -> Vec<u32>);
    checked_query!(targets(owner: u32) -> Vec<u32>);
    checked_query!(incoming(target: u32) -> Vec<u32>);
    checked_query!(incoming_from(target: u32, live: &BTreeSet<u32>) -> Vec<u32>);
    checked_query!(targets_among(owner: u32, live: &BTreeSet<u32>) -> Vec<u32>);
    checked_query!(counts(live: &BTreeSet<u32>) -> (BTreeMap<u32, usize>, u64));
}

#[cfg(test)]
mod tests {
    use super::*;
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
