//! Append-only proposal adjacency. A proposal is published only after its walk
//! has finalized its cut and invalid flags. No existing proposal is subsequently modified.
use super::*;

/// What one node keeps here in every phase (C1b part 2, C1d part 2; the
/// rules are in `x86.rs`): its outgoing and incoming list headers and, once
/// a list holds anything, its block of at least 4 ids (its further ids are
/// the proposals' `SUPPORT_EDGE_BYTES`);
/// its reported rejected proposal (X86-REVERSE-KEY: the least by round,
/// owner address and walk position) and reason;
/// its evidence, root, invalid-target, dirty and
/// call-input bits; its proposer and demotion address; its dirty id; and
/// per reach pass its input and reached bits and its marked, dirty and
/// queued entries (u32 since C1c lever 4).
pub(super) const NODE_BYTES: u64 = 2
    * (vec_kept(std::mem::size_of::<Vec<u32>>()) + heap_block(4 * std::mem::size_of::<u32>()))
    + vec_kept(std::mem::size_of::<Vec<u32>>())
    + heap_block(4 * std::mem::size_of::<u32>())
    + 5 * vec_kept(1)
    + vec_kept(std::mem::size_of::<Rejected>())
    + vec_kept(std::mem::size_of::<Option<Reason>>())
    + 3 * vec_kept(4)
    + 2 * (2 * vec_kept(1) + 3 * vec_kept(4));
/// The largest element of the lists above (C1d part 2): a list header.
pub(super) const LARGEST_ELEMENT: u64 = std::mem::size_of::<Vec<u32>>() as u64;
/// The dirty ids while the reason pass has taken them (C1d part 2): their
/// list's room, at most two per node.
pub(super) const DIRTY_TAKEN_BYTES: u64 = vec_kept(4);
/// What a support pass holds per node beside the kept state (C1d part 2):
/// the larger of its candidate list (the drained reach journal extended by
/// the reach's dirty ids: its old block and its grown one, at most six ids
/// per node) and, after it, the drained call journal with the recheck list
/// (a usize per node in a doubling list; its ids per proposal are the
/// proposals' `SUPPORT_EDGE_BYTES`).
pub(super) const APPLY_BYTES: u64 = {
    let candidates = 6 * 4;
    let recheck = vec_kept(4) + vec_unit(std::mem::size_of::<usize>());
    if candidates > recheck {
        candidates
    } else {
        recheck
    }
};

#[derive(Clone, Copy)]
pub(super) struct Rejected {
    proposal: usize,
    reason: Option<Reason>,
}
impl Default for Rejected {
    fn default() -> Self {
        Self {
            proposal: usize::MAX,
            reason: None,
        }
    }
}

#[derive(Default)]
#[cfg_attr(all(rdex_x86_lab, any(test, rdex_x86_validation)), derive(Clone))]
pub(super) struct Support {
    /// Targets of each owner, by node id (C1c lever 4: u32 ids).
    pub outgoing: Vec<Vec<u32>>,
    pub evidence: Vec<bool>,
    pub roots: Vec<bool>,
    pub root_reason: Vec<Option<Reason>>,
    rejected: Vec<Rejected>,
    pub invalid: Vec<bool>,
    call_incoming: Vec<Vec<u32>>,
    pub proposer: Vec<u32>,
    pub dirty: Vec<bool>,
    /// Ids whose `dirty` bit went from false to true, each once (C1d: u32
    /// ids, as the journals they are read beside).
    dirty_ids: Vec<u32>,
    pub demoted: Vec<u32>,
    indexed: usize,
    edges: usize,
    /// Incoming owners of each target, unordered and without repeats.
    incoming: Vec<Vec<u32>>,
    new_targets: Vec<usize>,
    reach: [Reach; 2],
    /// Each node's accepted bit at the last call-evidence refresh.
    call_input: Vec<bool>,
    pass: usize,
    /// A cancel stopped `sync` part way (review L7): the adjacency may hold
    /// part of a batch whose proposals are not yet indexed, so nothing reads
    /// it again. Every later `sync` and `apply` refuses.
    poisoned: bool,
}
impl Support {
    pub fn set_root(&mut self, id: usize, admitted: bool, reason: Option<Reason>) {
        if self.roots[id] != admitted || self.root_reason[id] != reason {
            self.roots[id] = admitted;
            self.root_reason[id] = reason;
            self.evidence[id] = admitted || !self.incoming[id].is_empty();
            self.mark_dirty(id);
            self.new_targets.push(id);
        }
    }
    pub fn refusal(&self, id: usize) -> Option<Reason> {
        self.rejected[id].reason
    }
    pub fn has_call_evidence(&self, id: usize) -> bool {
        !self.call_incoming[id].is_empty()
    }
    pub fn has_calls(&self, id: usize) -> bool {
        !self.incoming[id].is_empty()
    }
    pub fn mark_dirty(&mut self, id: usize) {
        if !self.dirty[id] {
            self.dirty[id] = true;
            self.dirty_ids.push(id as u32);
        }
    }
    /// Every id marked dirty since the last call, each once. Bits stay set
    /// until the local reason pass recomputes the node.
    pub fn source_changes(&self) -> &[u32] {
        &self.dirty_ids
    }
    pub fn take_dirty(&mut self) -> Vec<u32> {
        std::mem::take(&mut self.dirty_ids)
    }
    /// The bytes the proposal adjacency holds, from its own capacities.
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    pub fn retained_bytes(&self) -> u64 {
        let lists = |l: &Vec<Vec<u32>>| {
            l.capacity() * std::mem::size_of::<Vec<u32>>()
                + l.iter().map(Vec::capacity).sum::<usize>() * std::mem::size_of::<u32>()
        };
        (lists(&self.outgoing) + lists(&self.incoming) + lists(&self.call_incoming)) as u64
    }
    /// Proposals already indexed: a prefix of the append-only list.
    pub fn indexed(&self) -> usize {
        self.indexed
    }
    /// Whether a cancelled pass left this cache unusable.
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    pub fn poisoned(&self) -> bool {
        self.poisoned || self.reach.iter().any(|r| r.poisoned)
    }
    pub fn sync(
        &mut self,
        proposals: &[Proposal],
        nodes: &Nodes,
        stride: &mut Stride<'_, '_>,
        consumed: &BTreeSet<u32>,
    ) -> bool {
        // Review M3: this storage is bounded by the candidate cap (per node)
        // and the proposals (per edge); its ceiling is stated in limits.rs,
        // not charged to the relation entries.
        // Review L6: proposals are append-only, so the indexed prefix is
        // still there.
        // Review M3: the engine checks this first (`Work::holds`, a named
        // local cut in a release build); here a broken prefix only refuses.
        debug_assert!(
            self.indexed <= proposals.len() || invariant_fired(),
            "proposals are append-only"
        );
        if self.poisoned || self.indexed > proposals.len() {
            return false;
        }
        let old = self.dirty.len();
        self.outgoing.resize_with(nodes.len(), Vec::new);
        self.evidence.resize(nodes.len(), false);
        self.roots.resize(nodes.len(), false);
        self.root_reason.resize(nodes.len(), None);
        self.rejected.resize(nodes.len(), Rejected::default());
        self.invalid.resize(nodes.len(), false);
        self.call_incoming.resize_with(nodes.len(), Vec::new);
        self.proposer.resize(nodes.len(), u32::MAX);
        self.dirty.resize(nodes.len(), true);
        self.dirty_ids
            .extend((old..nodes.len()).map(|id| id as u32));
        self.incoming.resize_with(nodes.len(), Vec::new);
        self.call_input.resize(nodes.len(), false);
        self.new_targets.clear();
        self.pass = 0;
        let mut owners = Vec::new();
        for (offset, p) in proposals[self.indexed..].iter().enumerate() {
            if stride.tick() {
                self.poisoned = true;
                return false;
            }
            let target = p.target_id as usize;
            self.mark_dirty(target);
            self.new_targets.push(target);
            self.invalid[target] |= p.invalid();
            if !p.admissible() {
                // X86-REVERSE-KEY: the reported proposal is the least by
                // (round, owner address, position in the owner's walk), not
                // the first appended, so the queue order inside a round
                // cannot change it. One sync indexes exactly one round's
                // walks (`judge` runs once per round, after them; only the
                // test-only `m7a` probe judges after each walk), so a kept
                // proposal below `indexed` is from an earlier round and stays.
                // Within this batch a lower owner replaces it; an equal owner
                // keeps its earlier position (each owner is walked at most
                // once per round: the queue is sorted and deduplicated). This
                // is exactly the proposal strict order appends first.
                let kept = self.rejected[target].proposal;
                if kept == usize::MAX
                    || (kept >= self.indexed && p.owner(nodes) < proposals[kept].owner(nodes))
                {
                    self.rejected[target].proposal = self.indexed + offset;
                }
                continue;
            }
            if p.call_like {
                let list = &mut self.call_incoming[target];
                if list.last() != Some(&p.owner_id) {
                    list.push(p.owner_id);
                }
            }
            let owner = p.owner_id as usize;
            self.evidence[target] = true;
            self.proposer[target] = self.proposer[target].min(p.owner(nodes));
            self.outgoing[owner].push(p.target_id);
            // Readers only ask whether any owner is reached or accepted, so
            // the list is unordered. One walk's proposals are contiguous, so a
            // repeated owner is the last one. A body replaced after a lost tail
            // boundary can list its owner twice, which no reader can observe.
            let list = &mut self.incoming[target];
            if list.last() != Some(&p.owner_id) {
                list.push(p.owner_id);
            }
            self.edges += 1;
            owners.push(p.owner_id);
        }
        // One entry per proposal of the round, not per node.
        if !levels::sort_dedup_ids_under(&mut owners, stride.checkpoint()) {
            self.poisoned = true;
            return false;
        }
        for owner in owners {
            if stride.tick() {
                self.poisoned = true;
                return false;
            }
            let targets = &mut self.outgoing[owner as usize];
            let before = targets.len();
            targets.sort_unstable();
            targets.dedup();
            self.edges -= before - targets.len();
        }
        let checkpoint = stride.checkpoint();
        if !levels::sort_ids_under(&mut self.new_targets, |id| id as u32, checkpoint)
            || !cancel::dedup_by_key_under(&mut self.new_targets, |&id| id, checkpoint)
        {
            self.poisoned = true;
            return false;
        }
        self.indexed = proposals.len();
        // Guard refusal reads the previous round's accepted owners and the
        // current consumed slots, before local judgement edits either node.
        for id in 0..nodes.len() {
            if stride.tick() {
                self.poisoned = true;
                return false;
            }
            let index = self.rejected[id].proposal;
            if index != usize::MAX {
                let reason = proposals[index].refusal(nodes, consumed);
                if self.rejected[id].reason != reason {
                    self.rejected[id].reason = reason;
                    self.mark_dirty(id);
                }
            }
        }
        true
    }

    /// Two independent delta fixed points, before and after containment. The
    /// dependency of reach(target) is its admission bit and every incoming
    /// owner's reach bit. A changed admission/new edge invalidates its forward
    /// closure, including inactive nodes/cycles. Re-seed that closure from table
    /// roots and unchanged reachable predecessors, then solve it from scratch.
    /// This handles deletion of the last external support to a recursive SCC.
    ///
    /// Only an id edited since this pass last ran, or one whose reach was
    /// recomputed, can be accepted and unreached: every other accepted node was
    /// reached then and still is. Call evidence depends on the node and its
    /// incoming owners' accepted bits, so only an edited id and the targets of
    /// an owner whose accepted bit flipped (or a new target) are refreshed.
    pub fn apply(
        &mut self,
        nodes: &mut Nodes,
        examples: &mut BTreeSet<u32>,
        stride: &mut Stride<'_, '_>,
    ) -> usize {
        // A cancel seen before this pass: its lists are as long as the nodes.
        if self.poisoned || stride.was_cancelled() {
            return 0;
        }
        let pass = self.pass;
        self.pass += 1;
        let changed = nodes.drain(nodes::REACH[pass]);
        let cache = &mut self.reach[pass];
        if !cache.update(
            nodes,
            &self.outgoing,
            &self.incoming,
            &self.roots,
            &self.new_targets,
            &changed,
            stride,
        ) {
            // Cancelled: this pass's journal is drained and its closure
            // part solved, so neither pass reads this support again.
            self.poisoned = true;
            return 0;
        }
        let mut candidates = changed;
        let address = |id: u32| nodes.address(id as usize);
        if !candidates_under(&mut candidates, &cache.dirty, address, stride.checkpoint()) {
            self.poisoned = true;
            return 0;
        }
        let mut count = 0;
        self.demoted.clear();
        // A cancel below leaves the call inputs part refreshed: poisoned.
        for id in candidates {
            if stride.tick() {
                self.poisoned = true;
                return count;
            }
            let id = id as usize;
            let n = nodes.by_id(id);
            if n.accepted && !n.table && !cache.reached[id] {
                let at = nodes.address(id);
                self.demoted.push(at);
                let n = nodes.by_id_mut(id);
                n.accepted = false;
                n.reason = Some(Reason::ProposerDemoted {
                    proposer: if self.proposer[id] == u32::MAX {
                        at
                    } else {
                        self.proposer[id]
                    },
                });
                n.rule = Some(Rule::SupportDomain);
                examples.insert(at);
                if examples.len() > 4 {
                    examples.pop_last();
                }
                count += 1;
            }
        }
        // Evidence is the OR of current accepted owners, independent of the
        // original proposing site and of an owner's cached reachability input.
        let mut recheck = Vec::new();
        for id in nodes.drain(nodes::CALL) {
            if stride.tick() {
                self.poisoned = true;
                return count;
            }
            let id = id as usize;
            recheck.push(id);
            let accepted = nodes.by_id(id).accepted;
            if self.call_input[id] != accepted {
                self.call_input[id] = accepted;
                recheck.extend(self.outgoing[id].iter().map(|&target| target as usize));
            }
        }
        recheck.extend_from_slice(&self.new_targets);
        for id in recheck {
            if stride.tick() {
                self.poisoned = true;
                return count;
            }
            let n = nodes.by_id(id);
            if n.accepted && !n.table {
                let call = self.call_incoming[id]
                    .iter()
                    .any(|&owner| nodes.by_id(owner as usize).accepted);
                if n.call != call {
                    nodes.by_id_mut(id).call = call;
                }
            }
        }
        // This refresh's own edits change no accepted bit.
        nodes.clear(nodes::CALL);
        count
    }
}

#[derive(Default)]
#[cfg_attr(all(rdex_x86_lab, any(test, rdex_x86_validation)), derive(Clone))]
struct Reach {
    input: Vec<bool>,
    reached: Vec<bool>,
    /// The epoch that last marked each id (C1c lever 4: u32 ids and epochs;
    /// an epoch is one update, at most two a round).
    marked: Vec<u32>,
    epoch: u32,
    dirty: Vec<u32>,
    queue: Vec<u32>,
    /// A cancel stopped an update part way.
    poisoned: bool,
}
// The epoch never wraps: at most two updates a round.
const _: () = assert!(2 * MAX_X86_PROMOTION_ROUNDS < u32::MAX as usize);
impl Reach {
    fn mark(&mut self, id: u32) {
        if self.marked[id as usize] != self.epoch {
            self.marked[id as usize] = self.epoch;
            self.dirty.push(id);
        }
    }
    /// `changed` holds every id edited since this pass last ran; any other
    /// id's accepted bit equals its recorded input. False when a cancel
    /// stopped it, or stopped an earlier update: the inputs then hold part
    /// of an update and are never read again (review L7).
    #[allow(clippy::too_many_arguments)] // Parallel adjacency, roots and delta inputs.
    fn update(
        &mut self,
        nodes: &Nodes,
        outgoing: &[Vec<u32>],
        incoming: &[Vec<u32>],
        roots: &[bool],
        targets: &[usize],
        changed: &[u32],
        stride: &mut Stride<'_, '_>,
    ) -> bool {
        if self.poisoned {
            return false;
        }
        let done = self.update_all(nodes, outgoing, incoming, roots, targets, changed, stride);
        self.poisoned = !done;
        done
    }
    #[allow(clippy::too_many_arguments)] // Same inputs as the cancellation wrapper.
    fn update_all(
        &mut self,
        nodes: &Nodes,
        outgoing: &[Vec<u32>],
        incoming: &[Vec<u32>],
        roots: &[bool],
        targets: &[usize],
        changed: &[u32],
        stride: &mut Stride<'_, '_>,
    ) -> bool {
        // Node ids fit u32: they are dense indexes of distinct u32 RVAs.
        let id32 = |id: usize| id as u32;
        let old = self.input.len();
        self.input.resize(nodes.len(), false);
        self.reached.resize(nodes.len(), false);
        self.marked.resize(nodes.len(), 0);
        self.epoch += 1;
        self.dirty.clear();
        for id in old..nodes.len() {
            if stride.tick() {
                return false;
            }
            self.mark(id32(id));
            self.input[id] = nodes.by_id(id).accepted;
        }
        for &id in changed {
            if stride.tick() {
                return false;
            }
            let id = id as usize;
            let input = nodes.by_id(id).accepted;
            if self.input[id] != input {
                self.mark(id32(id));
            }
            self.input[id] = input;
        }
        for &id in targets {
            self.mark(id32(id));
        }
        let mut head = 0;
        while head < self.dirty.len() {
            if stride.tick() {
                return false;
            }
            let id = self.dirty[head] as usize;
            head += 1;
            for &target in &outgoing[id] {
                if stride.tick() {
                    return false;
                }
                self.mark(target);
            }
        }
        for &id in &self.dirty {
            self.reached[id as usize] = false;
        }
        self.queue.clear();
        for &id in &self.dirty {
            if stride.tick() {
                return false;
            }
            let id = id as usize;
            if nodes.by_id(id).table
                || (roots[id] && self.input[id])
                || (self.input[id]
                    && incoming[id].iter().any(|&owner| {
                        self.marked[owner as usize] != self.epoch && self.reached[owner as usize]
                    }))
            {
                self.reached[id] = true;
                self.queue.push(id32(id));
            }
        }
        let mut head = 0;
        while head < self.queue.len() {
            if stride.tick() {
                return false;
            }
            let id = self.queue[head] as usize;
            head += 1;
            for &target in &outgoing[id] {
                if stride.tick() {
                    return false;
                }
                let t = target as usize;
                if self.marked[t] == self.epoch && self.input[t] && !self.reached[t] {
                    self.reached[t] = true;
                    self.queue.push(target);
                }
            }
        }
        true
    }
}

/// The nodes one pass of `apply` reads: `candidates` and `dirty` together, by
/// address, each once; false on a cancel. Both can hold every node, so this
/// is twice the node population. The one piece without an ask is the list's
/// one growth; the copy, the sort and the dedup all ask, and the sort takes
/// no second list.
fn candidates_under(
    candidates: &mut Vec<u32>,
    dirty: &[u32],
    address: impl Fn(u32) -> u32,
    checkpoint: &Checkpoint<'_>,
) -> bool {
    candidates.reserve(dirty.len());
    let mut stride = checkpoint.stride(cancel::PER_ITEM);
    for piece in dirty.chunks(cancel::PER_ITEM as usize) {
        if stride.tick_by(piece.len() as u32) {
            return false;
        }
        candidates.extend_from_slice(piece);
    }
    levels::sort_ids_under(candidates, address, checkpoint)
        && cancel::dedup_by_key_under(candidates, |&id| id, checkpoint)
}

#[cfg(test)]
mod ask_tests {
    use super::*;
    use crate::cancel::{CancelProbe, PER_ITEM};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Fix round 7, review finding 1: a pass's lists are as long as the nodes
    /// and admitted by nobody, so a cancel seen before it makes none. The
    /// stride is long: what stops it is the cancel, not its next ask.
    #[test]
    fn a_pass_after_a_cancel_makes_no_lists() {
        let probe: CancelProbe = Arc::new(|| true);
        let checkpoint = Checkpoint::new(Some(&probe));
        assert!(checkpoint.poll());
        let mut nodes = Nodes::default();
        nodes.insert(0x1000, crate::function_map::x86::Node::default());
        let mut support = Support::default();
        let mut examples = BTreeSet::new();
        let mut stride = checkpoint.stride(1 << 20);
        assert_eq!(support.apply(&mut nodes, &mut examples, &mut stride), 0);
        assert!(support.reach[0].input.is_empty());
    }

    fn address(id: u32) -> u32 {
        0x0040_0000 + id.wrapping_mul(2_654_435_761) % 0x0200_0000 / 4 * 4 + id % 4
    }

    /// A probe that answers true from ask `from` on, and its count.
    fn from_ask(from: usize) -> (CancelProbe, Arc<AtomicUsize>) {
        let asks = Arc::new(AtomicUsize::new(0));
        let seen = asks.clone();
        let probe: CancelProbe = Arc::new(move || seen.fetch_add(1, Ordering::Relaxed) + 1 >= from);
        (probe, asks)
    }

    /// Task X86-DUMP-BOUNDS fix round 6, review finding 2: what `apply` read
    /// from `sort_unstable_by_key` and `dedup`, at the shape the review named
    /// (every node changed and every node dirty), with a probe and without.
    #[test]
    fn the_candidates_are_the_standard_sort_s_at_twice_the_population() {
        let n = 40 * PER_ITEM;
        let all: Vec<u32> = (0..n).map(|i| i.wrapping_mul(7) % n).collect();
        let mut want: Vec<u32> = all.iter().chain(&all).copied().collect();
        want.sort_unstable_by_key(|&id| address(id));
        want.dedup();
        assert_eq!(want.len(), n as usize);
        let (probe, asks) = from_ask(usize::MAX);
        let mut got = all.clone();
        assert!(candidates_under(
            &mut got,
            &all,
            address,
            &Checkpoint::new(Some(&probe))
        ));
        assert_eq!(got, want);
        assert!(asks.load(Ordering::Relaxed) >= 2 * n as usize / PER_ITEM as usize);
        let mut plain = all.clone();
        assert!(candidates_under(
            &mut plain,
            &all,
            address,
            &Checkpoint::never()
        ));
        assert_eq!(plain, want);
    }

    /// Each of the three stops on its own, past its stride: a list too short
    /// for the partition asks once to sort, so the asks before and after
    /// that one are the copy's and the dedup's. A plain `extend_from_slice`
    /// or a plain `dedup` in its place finishes, and goes red here.
    #[test]
    fn the_copy_the_sort_and_the_dedup_of_the_candidates_each_ask() {
        let n = 4 * PER_ITEM;
        let list: Vec<u32> = (0..n).collect();
        let dirty: Vec<u32> = (n..2 * n).collect();
        let (probe, asks) = from_ask(usize::MAX);
        let mut whole = list.clone();
        assert!(candidates_under(
            &mut whole,
            &dirty,
            address,
            &Checkpoint::new(Some(&probe))
        ));
        let total = asks.load(Ordering::Relaxed);
        // Four pieces copied, one sort, eight strides of dedup.
        assert_eq!(total, 4 + 1 + 8);
        for (from, what) in [(2, "copy"), (5, "sort"), (6, "dedup"), (total, "dedup")] {
            let (probe, asks) = from_ask(from);
            let mut got = list.clone();
            assert!(
                !candidates_under(&mut got, &dirty, address, &Checkpoint::new(Some(&probe))),
                "{what} did not stop at ask {from}"
            );
            assert_eq!(asks.load(Ordering::Relaxed), from, "{what}");
        }
    }

    /// Fix round 6, review finding 4: the list of one.
    #[test]
    fn one_candidate_is_one_candidate() {
        let (probe, _) = from_ask(usize::MAX);
        let mut one = vec![5];
        assert!(candidates_under(
            &mut one,
            &[],
            address,
            &Checkpoint::new(Some(&probe))
        ));
        assert_eq!(one, [5]);
        let mut twice = vec![5];
        assert!(candidates_under(
            &mut twice,
            &[5],
            address,
            &Checkpoint::new(Some(&probe))
        ));
        assert_eq!(twice, [5]);
    }
}
