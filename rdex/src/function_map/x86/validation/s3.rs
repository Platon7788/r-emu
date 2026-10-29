//! Full discovery recomputed by the frozen S3 ehu engine, never by the
//! production proposal, support, memo or containment implementation.
use super::*;
use crate::function_map::{
    Function, FunctionCode, FunctionMap, FunctionMapFingerprint, Name, NameSource,
};
use serde_json::{Value, json};

#[allow(
    dead_code,
    clippy::single_element_loop,
    clippy::useless_vec,
    reason = "Generated frozen oracle retains historical fixtures and reporting fields"
)]
mod oracle {
    include!(concat!(env!("OUT_DIR"), "/x86_evidence_oracle.rs"));
}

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
            .find(|v| v.name == "R-inh-sb-ehu")
            .expect("frozen S3 ehu");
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

/// Independent local-cut contract. The oracle has no library storage/work
/// ceilings: compare its completed rounds until the cut, then prove rollback
/// from the previously published decisions and the retained bodies.
pub(in crate::function_map::x86) struct CutState(BTreeMap<u32, Node>);

#[cfg(test)]
std::thread_local! {
    static CUT_CHECKS: Cell<usize> = const { Cell::new(0) };
}
#[cfg(test)]
pub(in crate::function_map::x86) fn cut_checks() -> usize {
    CUT_CHECKS.with(Cell::get)
}

impl CutState {
    pub(in crate::function_map::x86) fn new(e: &Engine<'_, '_, '_>, new_walks: &[u32]) -> Self {
        let mut expected = BTreeMap::new();
        for (&at, current) in &e.nodes {
            let previous = e.nodes.published(at);
            let settled = !new_walks.contains(&at)
                && e.nodes
                    .id(at)
                    .and_then(|id| e.bodies.get(id))
                    .is_some_and(|body| !body.cut);
            let keep = previous.filter(|old| !old.accepted || old.table || settled);
            let mut node = keep.unwrap_or(current).clone();
            if keep.is_none() && !node.table {
                let origin_refusal = matches!(node.reason, Some(Reason::JumpThunkTarget { .. }))
                    || e.eh4
                        .get(&at)
                        .is_some_and(|&owner| node.reason == Some(Reason::ScopeFunclet { owner }));
                if !origin_refusal {
                    node.accepted = false;
                    node.reason = Some(Reason::NotJudged);
                    node.rule = Some(Rule::R7);
                }
            }
            expected.insert(at, node);
        }
        Self(expected)
    }

    pub(in crate::function_map::x86) fn check(&self, e: &Engine<'_, '_, '_>) {
        let actual: BTreeMap<_, _> = e
            .nodes
            .iter()
            .map(|(&at, node)| (at, node.clone()))
            .collect();
        self.check_nodes(&actual);
        #[cfg(test)]
        CUT_CHECKS.with(|count| count.set(count.get() + 1));
    }

    fn check_nodes(&self, actual: &BTreeMap<u32, Node>) {
        let tuple = |node: &Node| {
            (
                node.accepted,
                node.reason,
                node.rule,
                node.call,
                node.viable,
            )
        };
        assert_eq!(actual.len(), self.0.len(), "S3 cut node count");
        for (&at, expected) in &self.0 {
            assert_eq!(
                tuple(&actual[&at]),
                tuple(expected),
                "S3 cut rollback {at:#x}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[should_panic(expected = "S3 cut rollback")]
    fn local_cut_checker_detects_an_injected_acceptance() {
        let expected = CutState(
            [(
                0x1200,
                Node {
                    reason: Some(Reason::NotJudged),
                    rule: Some(Rule::R7),
                    ..Node::default()
                },
            )]
            .into(),
        );
        let mut actual = expected.0.clone();
        actual.get_mut(&0x1200).unwrap().accepted = true;
        expected.check_nodes(&actual);
    }
}
