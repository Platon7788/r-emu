//! Full discovery recomputed by the decision laboratory (X86-FINALLY: the
//! revision `x86_recall_fin.rs`, variant `fin-tail`; since X86-H9 the
//! revision `x86_recall_h9.rs`, variant `h9-pre`; since X86-NOCF-D2 the
//! revision `x86_recall_nocf.rs`, variant `nocf-abdl`; since X86-SHADOW-K the
//! revision `x86_recall_nocfk.rs`, variant `nocf-k`), never by the
//! production proposal, support, memo or containment implementation.
//! X86-SHADOW-K: since X86-TABLE-ORDER the library gives every table read
//! the reading dispatch's own cap, which nocf-abdl does not (it keeps the
//! first reader's cap in a round), so the two differed when dispatches with
//! different caps share one table in one round. nocf-k is nocf-abdl with its
//! table cache keyed by (table, cap), the library's rule, so the shadow now
//! runs on that shape too, the fixture
//! `x86_table_order_a_shared_table_takes_each_readers_own_cap_in_both_orders`
//! in both queue orders.
use super::*;
use crate::function_map::x86::oracle;
use crate::function_map::{
    Function, FunctionCode, FunctionMap, FunctionMapFingerprint, Name, NameSource,
};
use serde_json::{Value, json};

pub(in crate::function_map::x86) struct Shadow {
    expected: oracle::ResultSet,
    states: BTreeMap<u32, Value>,
    walked: BTreeSet<u32>,
    checked: usize,
}

fn reason_text(reason: Reason) -> String {
    format!("{reason:?}")
        .replace(" { owner: ", "(")
        .replace(" { proposer: ", "(")
        .replace(" { instruction: ", "(")
        .replace(" { target: ", "(")
        .replace(" { iat_rva: ", "(")
        .replace(" { at: ", "(")
        .replace(" }", ")")
}

impl Shadow {
    pub(in crate::function_map::x86) fn new(
        image: &PeImage,
        roots: &BTreeSet<u32>,
        budget: &Budget,
        metadata: &[super::super::super::DataSymbol],
        scope: u64,
        reverse: bool,
    ) -> Self {
        let map = FunctionMap {
            base: image.base(),
            is_64_bit: false,
            functions: roots
                .iter()
                .map(|&start| Function {
                    start,
                    extent: None,
                    fragments: Vec::new(),
                    name: Name::Synthetic,
                    source: NameSource::Address,
                    aliases: Vec::new(),
                    evidence: vec![Evidence::Seed(crate::pe_seeds::EntryKind::DllMain)],
                    code: FunctionCode::Native,
                })
                .collect(),
            candidates: Vec::new(),
            data: metadata.to_vec(),
            ranges: Vec::new(),
            data_segments: Vec::new(),
            work: 0,
            diagnostics: Diagnostics::new(),
            managed: None,
            fingerprint: FunctionMapFingerprint::UNSET,
            x86_discovery: None,
        };
        let mut variant = oracle::variants()
            .into_iter()
            .find(|v| v.name == "nocf-k")
            .expect("the decision laboratory's nocf-k");
        // X86-NOCF-D2: the whole of `nocf-abdl`, rule (a) (register-form
        // tables with a proven bound, ported by X86-NOCF-D2a) included;
        // X86-SHADOW-K: as `nocf-k`, each table read under its reader's cap.
        variant.bytes = Some(budget.left);
        variant.cxx_scope_start = scope;
        variant.reverse = reverse;
        let expected = oracle::run(image, &map, variant, &mut || false)
            .expect("S3 shadow must recompute successfully");
        assert!(!expected.cancelled);
        let states = expected
            .initial_state
            .iter()
            .map(|state| (state["rva"].as_u64().unwrap() as u32, state.clone()))
            .collect();
        Self {
            expected,
            states,
            walked: BTreeSet::new(),
            checked: 0,
        }
    }

    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    pub(in crate::function_map::x86) fn checked(&self) -> usize {
        self.checked
    }

    pub(in crate::function_map::x86) fn check(
        &mut self,
        round: usize,
        nodes: &[(u32, Node)],
        pending: &[u32],
    ) {
        let expected = self
            .expected
            .round_state
            .get(self.checked)
            .expect("S3 shadow extra production round");
        assert_eq!(round, expected["round"].as_u64().unwrap() as usize);
        for at in expected["new_walks"].as_array().expect("frozen walks") {
            self.walked.insert(at.as_u64().unwrap() as u32);
        }
        for flip in expected["flips"].as_array().expect("frozen transitions") {
            self.states
                .insert(flip["rva"].as_u64().unwrap() as u32, flip["new"].clone());
        }
        let actual: BTreeMap<_, _> = nodes
            .iter()
            .map(|(at, n)| {
                (
                    *at,
                    json!({
                        "accepted":n.accepted,"viable":n.viable,"call_like":n.call,
                        "reason":n.reason.map(reason_text)
                    }),
                )
            })
            .collect();
        let wanted: BTreeMap<_, _> = self.states.iter().map(|(&at, n)| (at, json!({
            "accepted":n["accepted"],"viable":n["viable"],"call_like":n["call_like"],"reason":n["reason"]
        }))).collect();
        assert_eq!(actual, wanted, "S3 shadow round {round}");
        let next: BTreeSet<_> = expected["pending"]
            .as_array()
            .expect("frozen pending")
            .iter()
            .map(|at| at.as_u64().unwrap() as u32)
            .collect();
        assert_eq!(
            pending.iter().copied().collect::<BTreeSet<_>>(),
            next,
            "S3 shadow pending round {round}"
        );
        self.checked += 1;
    }

    pub(in crate::function_map::x86) fn finish(&self, out: &Output) {
        assert_eq!(
            self.checked,
            self.expected.round_state.len(),
            "S3 shadow all rounds"
        );
        let mut accepted = BTreeMap::<u32, BTreeSet<u8>>::new();
        for (at, evidence) in &out.accepted {
            accepted.entry(*at).or_default().extend(source(evidence));
        }
        let wanted: BTreeMap<_, _> = self
            .expected
            .accepted
            .iter()
            .map(|(&at, sources)| {
                (
                    at,
                    sources.iter().map(|s| *s as u8).collect::<BTreeSet<_>>(),
                )
            })
            .collect();
        assert_eq!(accepted, wanted, "S3 shadow final starts/evidence");
        let actual: BTreeMap<_, _> = out
            .candidates
            .iter()
            .map(|c| (c.start, reason_text(c.reason)))
            .collect();
        let wanted: BTreeMap<_, _> = self
            .expected
            .refused
            .iter()
            .map(|(&at, r)| (at, format!("{r:?}")))
            .collect();
        assert_eq!(actual, wanted, "S3 shadow final refusals");
        assert_eq!(out.rules, self.expected.rule, "S3 shadow final rules");
        for c in &out.candidates {
            let actual: BTreeSet<_> = c.evidence.iter().filter_map(source).collect();
            let wanted: BTreeSet<_> = self.expected.node_sources[&c.start]
                .iter()
                .map(|s| *s as u8)
                .collect();
            assert_eq!(actual, wanted, "S3 shadow refusal evidence {:#x}", c.start);
        }
    }
}

fn source(evidence: &Evidence) -> Option<u8> {
    match evidence {
        Evidence::DirectCall { .. } => Some(0),
        Evidence::RelocatedPointer { .. } => Some(1),
        Evidence::CodeImmediate { .. } => Some(2),
        Evidence::JumpThunkTarget { .. } => Some(3),
        _ => None,
    }
}

/// Eager history: scan all proposals at each semantic observation, without
/// consulting publication stamps, dirty bits, ticks, or saved prefixes.
#[derive(Clone, Default)]
pub(in crate::function_map::x86) struct SourceReference {
    sites: BTreeMap<u32, [u32; 3]>,
    roots: BTreeMap<(u32, u32, bool), bool>,
    decisions: BTreeMap<u32, Node>,
    settled: BTreeSet<u32>,
}

/// The last complete independent judgement is the cut oracle. No production
/// publication journal or rollback helper supplies expected decisions.
pub(in crate::function_map::x86) struct CutState {
    completed: SourceReference,
    interrupted: BTreeMap<u32, Node>,
    new_walks: BTreeSet<u32>,
}
impl CutState {
    pub(in crate::function_map::x86) fn new(e: &Engine<'_, '_, '_>, walks: &[u32]) -> Self {
        Self {
            completed: e.source_reference.clone(),
            interrupted: e.nodes.iter().map(|(&at, n)| (at, n.clone())).collect(),
            new_walks: walks.iter().copied().collect(),
        }
    }
    pub(in crate::function_map::x86) fn check(&self, e: &Engine<'_, '_, '_>) {
        assert_eq!(e.nodes.len(), self.interrupted.len(), "S3 cut node count");
        for (&at, actual) in &e.nodes {
            let before = &self.interrupted[&at];
            if let Some(previous) = self.completed.decisions.get(&at).filter(|n| {
                !n.accepted
                    || n.table
                    || (self.completed.settled.contains(&at) && !self.new_walks.contains(&at))
            }) {
                compare_decision(at, actual, previous);
            } else if before.table
                || matches!(before.reason, Some(Reason::JumpThunkTarget { .. }))
                || e.eh4
                    .get(&at)
                    .is_some_and(|&owner| before.reason == Some(Reason::ScopeFunclet { owner }))
            {
                compare_decision(at, actual, before);
            } else {
                // Unjudged frontier entries have no independent complete
                // decision. Their refusal is fixed by the public cut contract;
                // call/viable are not publication decisions for these entries.
                assert_eq!(
                    (actual.accepted, actual.reason, actual.rule),
                    (false, Some(Reason::NotJudged), Some(Rule::R7)),
                    "S3 cut frontier {at:#x}"
                );
                assert_eq!(
                    (actual.call, actual.viable),
                    (before.call, before.viable),
                    "S3 cut frontier flags {at:#x}"
                );
            }
        }
        self.completed.check_cut(e);
    }
}
fn compare_decision(at: u32, actual: &Node, expected: &Node) {
    let tuple = |n: &Node| (n.accepted, n.reason, n.rule, n.call, n.viable);
    assert_eq!(tuple(actual), tuple(expected), "S3 cut rollback {at:#x}");
}

impl SourceReference {
    pub(in crate::function_map::x86) fn clear(&mut self, target: u32) {
        self.sites.insert(target, [u32::MAX; 3]);
    }
    pub(in crate::function_map::x86) fn early(
        &mut self,
        target: u32,
        source: OwnedSource,
        site: u32,
    ) {
        let sites = self.sites.entry(target).or_insert([u32::MAX; 3]);
        sites[source as usize] = sites[source as usize].min(site);
    }
    pub(in crate::function_map::x86) fn check_cut(&self, e: &Engine<'_, '_, '_>) {
        let mut completed = self.clone();
        // Early R2/R3 records precede judgement. New early proposals are
        // therefore part of the reference even when the first judge cuts.
        for p in &e.proposals {
            let at = p.target(&e.nodes);
            let early = e.eh4.contains_key(&at)
                || e.nodes
                    .get(&at)
                    .is_some_and(|n| matches!(n.reason, Some(Reason::JumpThunkTarget { .. })));
            if early && p.admissible() {
                let sites = completed.sites.entry(at).or_insert([u32::MAX; 3]);
                sites[p.source as usize] = sites[p.source as usize].min(p.site);
            }
        }
        for p in &e.root_proposals {
            let early = e.eh4.contains_key(&p.target)
                || e.nodes
                    .get(&p.target)
                    .is_some_and(|n| matches!(n.reason, Some(Reason::JumpThunkTarget { .. })));
            completed
                .roots
                .entry((p.target, p.site, p.forwarded()))
                .or_insert(early);
        }
        compare_sites(e, &completed);
        #[cfg(test)]
        #[cfg(rdex_x86_lab)]
        CUT_CHECKS.with(|n| n.set(n.get() + 1));
    }
}
impl Engine<'_, '_, '_> {
    pub(in crate::function_map::x86) fn reference_round_entry(&mut self) {
        // Entries already present when a round starts have an initial
        // decision, including immutable table seeds before the first judge.
        // Later entries must earn their first completed judgement. Capture
        // these inputs here, before the interrupted judge can change flags.
        for (&at, node) in &self.nodes {
            self.source_reference
                .decisions
                .entry(at)
                .or_insert_with(|| node.clone());
        }
    }
    pub(in crate::function_map::x86) fn remember_reference_decisions(&mut self) {
        assert!(!self.work.cut.get(), "reference judgement must complete");
        self.source_reference.decisions =
            self.nodes.iter().map(|(&at, n)| (at, n.clone())).collect();
        self.source_reference.settled = self
            .bodies
            .iter()
            .filter_map(|(at, b)| (!b.cut).then_some(at))
            .collect();
    }
    pub(in crate::function_map::x86) fn reference_sources(&mut self, phase: u8) {
        let mut evidence = BTreeSet::new();
        let mut calls = BTreeSet::new();
        let mut eligible = BTreeMap::<u32, [u32; 3]>::new();
        for p in &self.proposals {
            if p.admissible() {
                let at = p.target(&self.nodes);
                evidence.insert(at);
                calls.insert(at);
                if phase == 0 || self.nodes.by_id(p.owner_id as usize).accepted {
                    let sites = eligible.entry(at).or_insert([u32::MAX; 3]);
                    sites[p.source as usize] = sites[p.source as usize].min(p.site);
                }
            }
        }
        let mut admitted_roots = BTreeSet::new();
        let mut origins = BTreeSet::new();
        for p in &self.root_proposals {
            let refusal = self.root_refusal(p);
            if refusal.is_none() {
                evidence.insert(p.target);
                admitted_roots.insert(p.target);
            }
            if matches!(
                refusal,
                Some(Reason::ScopeFunclet { .. } | Reason::ProposerDemoted { .. })
            ) {
                origins.insert(p.target);
            }
        }
        if phase == 0 {
            for p in &self.root_proposals {
                let key = (p.target, p.site, p.forwarded());
                let admitted = self.root_refusal(p).is_none();
                let early = self
                    .nodes
                    .get(&p.target)
                    .is_some_and(|n| matches!(n.reason, Some(Reason::JumpThunkTarget { .. })));
                let old = self
                    .source_reference
                    .roots
                    .get(&key)
                    .copied()
                    .unwrap_or(early);
                let origin = origins.contains(&p.target);
                let called = calls.contains(&p.target);
                let any_root = admitted_roots.contains(&p.target);
                let observed = if any_root || called || origin {
                    admitted || (early && (any_root || called || !origin) && old)
                } else {
                    old
                };
                self.source_reference.roots.insert(key, observed);
            }
        }
        for (&at, node) in &self.nodes {
            let early = self.eh4.contains_key(&at)
                || matches!(node.reason, Some(Reason::JumpThunkTarget { .. }));
            let clear = !node.table
                && (phase == 0 || node.accepted)
                && !early
                && (phase != 0 || evidence.contains(&at));
            let publish = clear || (phase == 0 && early);
            let sites = self
                .source_reference
                .sites
                .entry(at)
                .or_insert([u32::MAX; 3]);
            if clear {
                *sites = [u32::MAX; 3];
            }
            if publish && let Some(fresh) = eligible.get(&at) {
                for (site, fresh) in sites.iter_mut().zip(fresh) {
                    *site = (*site).min(*fresh);
                }
            }
        }
    }
    pub(in crate::function_map::x86) fn compare_source_sites(&self) {
        compare_sites(self, &self.source_reference);
    }
}
pub(in crate::function_map::x86) fn compare_sites(
    e: &Engine<'_, '_, '_>,
    expected: &SourceReference,
) {
    // Run the real materializer on a copy, preserving the production state.
    let mut budget = e.budget.clone();
    let mut actual = e.fork(&mut budget);
    actual.materialize_owned_sources();
    for (&at, _) in &actual.nodes {
        let sites = expected.sites.get(&at).copied().unwrap_or([u32::MAX; 3]);
        assert_eq!(
            actual
                .first_sites
                .get(actual.nodes.id(at).unwrap())
                .copied()
                .unwrap_or([u32::MAX; 3]),
            sites,
            "shadow owned evidence sites {at:#x}"
        );
    }
    let roots: BTreeMap<_, _> = actual
        .root_proposals
        .iter()
        .map(|p| ((p.target, p.site, p.forwarded()), p.observed()))
        .collect();
    assert_eq!(roots, expected.roots, "shadow root evidence sites/observed");
}

#[cfg(test)]
#[cfg(rdex_x86_lab)]
std::thread_local! {
    static CUT_CHECKS: Cell<usize> = const { Cell::new(0) };
}
#[cfg(test)]
#[cfg(rdex_x86_lab)]
pub(in crate::function_map::x86) fn cut_checks() -> usize {
    CUT_CHECKS.with(Cell::get)
}
