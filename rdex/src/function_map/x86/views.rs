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
#[cfg_attr(all(rdex_x86_lab, any(test, rdex_x86_validation)), derive(Clone))]
struct Witness {
    epoch: usize,
    best: Option<(u32, Reason)>,
}
/// What one node keeps here in every phase (C1b part 2, C1d part 2; the
/// rules are in `x86.rs`): its places in the live and table sets, its two
/// id-set bits (a byte, rounded up), its relation-dirty id, dirty and
/// walked bits and relation input, and its witness.
pub(super) const NODE_BYTES: u64 = 2 * btree_more(4, 0)
    + 1
    + vec_kept(std::mem::size_of::<usize>())
    + 2 * vec_kept(1)
    + vec_kept(std::mem::size_of::<Option<RelationInput>>())
    + btree_more(4, std::mem::size_of::<Witness>());
/// The largest element of the lists above (C1d part 2).
pub(super) const LARGEST_ELEMENT: u64 = {
    let input = std::mem::size_of::<Option<RelationInput>>();
    let id = std::mem::size_of::<usize>();
    (if input > id { input } else { id }) as u64
};
/// What `relation_changes` holds per node beside the kept views (C1d part
/// 2): the relation-dirty list it took, and the changes list it makes.
pub(super) const CHANGES_BYTES: u64 = vec_kept(std::mem::size_of::<usize>()) + CHANGED_BYTES;
/// The changes list `relation_changes` returns, which the sync and the
/// selection read: a u32 per node in a doubling list.
pub(super) const CHANGED_BYTES: u64 = vec_unit(4);
/// The next walks' list (`IdSet::addresses`) while it is made: a u32 per
/// node in a doubling list.
pub(super) const NEXT_BYTES: u64 = vec_unit(4);
/// A set of node ids: one bit per admitted candidate, bounded by the
/// candidate cap. Membership is a bit test; the members in address order
/// are read through the node ids' address order.
#[derive(Default, Clone)]
pub(super) struct IdSet {
    words: Vec<u64>,
}
impl IdSet {
    /// A set of exactly `ids`, for fixtures that hand a walk its snapshot.
    #[cfg(all(test, rdex_x86_lab))]
    pub fn of(ids: &[usize]) -> Self {
        let mut set = Self::default();
        for &id in ids {
            set.set(id, true);
        }
        set
    }
    pub fn contains(&self, id: usize) -> bool {
        self.words
            .get(id / 64)
            .is_some_and(|word| word & (1 << (id % 64)) != 0)
    }
    fn set(&mut self, id: usize, present: bool) {
        if self.words.len() <= id / 64 {
            if !present {
                return;
            }
            self.words.resize(id / 64 + 1, 0);
        }
        if present {
            self.words[id / 64] |= 1 << (id % 64);
        } else {
            self.words[id / 64] &= !(1 << (id % 64));
        }
    }
    /// The members' addresses, ascending: a scan of the words, then a sort
    /// of the members found.
    pub fn addresses(&self, nodes: &Nodes) -> Vec<u32> {
        let mut out = Vec::new();
        for (n, &word) in self.words.iter().enumerate() {
            let mut word = word;
            while word != 0 {
                out.push(nodes.address(n * 64 + word.trailing_zeros() as usize));
                word &= word - 1;
            }
        }
        out.sort_unstable();
        out
    }
}

#[derive(Default)]
#[cfg_attr(all(rdex_x86_lab, any(test, rdex_x86_validation)), derive(Clone))]
pub(super) struct Views {
    pub live: BTreeSet<u32>,
    pub tables: BTreeSet<u32>,
    /// Walk boundaries, by node id.
    pub boundaries: IdSet,
    /// Accepted nodes without a body yet, by node id.
    pub next: IdSet,
    /// Ids journaled since the last relation snapshot, each once (`dirty`).
    relation_dirty: Vec<usize>,
    dirty: Vec<bool>,
    /// Per node id: a body is published (bodies are never removed).
    walked: Vec<bool>,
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
        if let Some(id) = nodes.id(at) {
            if self.walked.len() <= id {
                self.walked.resize(nodes.len(), false);
            }
            self.walked[id] = true;
        }
        nodes.note(at);
        self.epoch += 1;
    }
    fn walked(&self, id: usize) -> bool {
        self.walked.get(id).copied().unwrap_or(false)
    }
    /// `false` when cancelled, or when a table bit changed after admission
    /// (review M3: a local named cut through `work`, not a panic); `site`
    /// names the caller's check. Either way the views are half-refreshed
    /// and must not be read (C1 finding 3).
    pub fn refresh(
        &mut self,
        nodes: &mut Nodes,
        stride: &mut Stride<'_, '_>,
        work: &Work,
        site: Invariant,
    ) -> bool {
        for id in nodes.take_changes() {
            if stride.tick() {
                return false;
            }
            let id = id as usize;
            let at = nodes.address(id);
            if !work.holds(nodes.table_fixed(id), site) {
                return false;
            }
            let n = nodes.by_id(id);
            let body = self.walked(id);
            membership(&mut self.live, at, n.accepted);
            // The table bit is fixed at admission: roots never leave the set.
            if n.table {
                self.tables.insert(at);
            }
            self.next.set(id, n.accepted && !body);
            self.boundaries.set(
                id,
                n.accepted
                    || (n.viable
                        && body
                        && matches!(
                            n.reason,
                            Some(Reason::InsideBody { .. } | Reason::Overlap { .. })
                        )),
            );
            if self.dirty.len() <= id {
                self.dirty.resize(nodes.len(), false);
            }
            if !self.dirty[id] {
                self.dirty[id] = true;
                self.relation_dirty.push(id);
            }
        }
        true
    }
    /// Addresses whose relation inputs changed since the last snapshot. Every
    /// reader is order-independent; the order is ascending for determinism.
    pub fn relation_changes(&mut self, nodes: &Nodes) -> Vec<u32> {
        self.inputs.resize_with(nodes.len(), || None);
        let mut out = Vec::new();
        for id in std::mem::take(&mut self.relation_dirty) {
            self.dirty[id] = false;
            let n = nodes.by_id(id);
            let key = RelationInput {
                accepted: n.accepted,
                table: n.table,
                call: n.call,
                body: self.walked(id),
            };
            let old = self.inputs[id];
            if old != Some(key) {
                self.epoch += 1;
                self.inputs[id] = Some(key);
                out.push(nodes.address(id));
            }
        }
        out.sort_unstable();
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
#[cfg(rdex_x86_lab)]
mod tests {
    use super::*;
    #[test]
    fn new_bodyless_candidate_invalidates_a_witness_when_survivors_change() {
        let mut views = Views::default();
        let mut nodes = Nodes::default();
        let checkpoint = Checkpoint::never();
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        nodes.insert(
            10,
            Node {
                accepted: true,
                ..Node::default()
            },
        );
        views.refresh(
            &mut nodes,
            &mut stride,
            &Work::new(),
            Invariant::TableBitsRoundStart,
        );
        views.relation_changes(&nodes);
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
        views.refresh(
            &mut nodes,
            &mut stride,
            &Work::new(),
            Invariant::TableBitsRoundStart,
        );
        views.relation_changes(&nodes);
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
