//! Stage views depend only on changed Node fields and newly completed bodies.
//! accepted -> live, next and settled; table -> roots; viable/reason/body ->
//! boundaries. Body publication explicitly journals its owner even when no
//! Node bit changed. Separate relation snapshots compare the SAME pre-select
//! stage across rounds, not transient final demotions against local resets.
//! One best witness per target, never retained owner/target pairs. Its epoch
//! covers immutable body publication AND every pre-select relation input flip,
//! including a new body-less candidate: that can change SCC survivors. With
//! identical geometry/inputs the deterministic selection has identical survivors.
//! The cached owner is also rechecked explicitly against current survivors.
use super::*;
#[derive(Clone, Copy, PartialEq, Eq)]
struct RelationInput {
    accepted: bool,
    table: bool,
    call: bool,
    body: bool,
}
#[cfg_attr(any(test, rdex_x86_validation), derive(Clone))]
struct Witness {
    epoch: usize,
    best: Option<(u32, Reason)>,
}
#[derive(Default)]
#[cfg_attr(any(test, rdex_x86_validation), derive(Clone))]
pub(super) struct Views {
    pub live: BTreeSet<u32>,
    pub tables: BTreeSet<u32>,
    pub boundaries: BTreeSet<u32>,
    pub settled: BTreeSet<u32>,
    pub next: BTreeSet<u32>,
    relation_dirty: BTreeSet<u32>,
    inputs: Vec<Option<RelationInput>>,
    epoch: usize,
    witnesses: BTreeMap<u32, Witness>,
}
fn membership(set: &mut BTreeSet<u32>, at: u32, present: bool) {
    if present {
        set.insert(at);
    } else {
        set.remove(&at);
    }
}
impl Views {
    pub fn body_added(&mut self, nodes: &mut Nodes, at: u32) {
        nodes.note(at);
        self.epoch += 1;
    }
    pub fn refresh(
        &mut self,
        nodes: &mut Nodes,
        bodies: &BTreeMap<u32, Body>,
        stride: &mut Stride<'_, '_>,
    ) -> bool {
        for id in nodes.take_changes() {
            if stride.tick() {
                return false;
            }
            let at = nodes.address(id);
            let n = nodes.by_id(id);
            let body = bodies.get(&at);
            membership(&mut self.live, at, n.accepted);
            membership(&mut self.tables, at, n.table);
            membership(&mut self.next, at, n.accepted && body.is_none());
            membership(
                &mut self.settled,
                at,
                n.accepted && body.is_some_and(|b| !b.cut),
            );
            membership(
                &mut self.boundaries,
                at,
                n.accepted
                    || (n.viable
                        && body.is_some()
                        && matches!(
                            n.reason,
                            Some(Reason::InsideBody { .. } | Reason::Overlap { .. })
                        )),
            );
            self.relation_dirty.insert(at);
        }
        true
    }
    pub fn relation_changes(&mut self, nodes: &Nodes, bodies: &BTreeMap<u32, Body>) -> Vec<u32> {
        self.inputs.resize_with(nodes.len(), || None);
        let mut out = Vec::new();
        for at in std::mem::take(&mut self.relation_dirty) {
            let id = nodes.id(at).expect("view candidate");
            let n = nodes.by_id(id);
            let key = RelationInput {
                accepted: n.accepted,
                table: n.table,
                call: n.call,
                body: bodies.contains_key(&at),
            };
            let old = self.inputs[id];
            if old != Some(key) {
                self.epoch += 1;
                self.inputs[id] = Some(key);
                out.push(at);
            }
        }
        out
    }
    pub fn best(
        &mut self,
        target: u32,
        fallback: u32,
        survivors: &BTreeSet<u32>,
        incoming: impl FnOnce() -> Vec<u32>,
        mut cause: impl FnMut(u32) -> Option<Reason>,
    ) -> Reason {
        if self.witnesses.get(&target).is_none_or(|w| {
            w.epoch != self.epoch || w.best.is_some_and(|(owner, _)| !survivors.contains(&owner))
        }) {
            let best = incoming()
                .into_iter()
                .filter(|owner| survivors.contains(owner))
                .filter_map(|owner| cause(owner).map(|reason| (owner, reason)))
                .min_by_key(|&(owner, reason)| {
                    let rank = match reason {
                        Reason::Overlap { .. } => 0,
                        Reason::BodyInconsistent { .. } => 1,
                        _ => 2,
                    };
                    (rank, owner)
                });
            self.witnesses.insert(
                target,
                Witness {
                    epoch: self.epoch,
                    best,
                },
            );
        }
        self.witnesses[&target]
            .best
            .map_or(Reason::InsideBody { owner: fallback }, |(_, reason)| reason)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn new_bodyless_candidate_invalidates_a_witness_when_survivors_change() {
        let mut views = Views::default();
        let mut nodes = Nodes::default();
        let checkpoint = Checkpoint::never();
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        let bodies = BTreeMap::new();
        nodes.insert(
            10,
            Node {
                accepted: true,
                ..Node::default()
            },
        );
        views.refresh(&mut nodes, &bodies, &mut stride);
        views.relation_changes(&nodes, &bodies);
        let first = views.best(
            100,
            10,
            &[10].into(),
            || vec![5, 10],
            |owner| Some(Reason::InsideBody { owner }),
        );
        assert_eq!(first, Reason::InsideBody { owner: 10 });
        // A new target can change SCC survivors even without a new owner body.
        nodes.insert(
            50,
            Node {
                accepted: true,
                ..Node::default()
            },
        );
        views.refresh(&mut nodes, &bodies, &mut stride);
        views.relation_changes(&nodes, &bodies);
        let next = views.best(
            100,
            10,
            &[5, 10].into(),
            || vec![5, 10],
            |owner| Some(Reason::InsideBody { owner }),
        );
        assert_eq!(next, Reason::InsideBody { owner: 5 });
    }
}
