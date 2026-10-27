//! Append-only proposal adjacency. A proposal is published only after its walk
//! has finalized its cut flag. No existing proposal is subsequently modified.
use super::*;

#[derive(Default)]
#[cfg_attr(any(test, rdex_x86_validation), derive(Clone))]
pub(super) struct Support {
    pub outgoing: Vec<Vec<usize>>,
    pub evidence: Vec<bool>,
    pub rejected: Vec<bool>,
    pub proposer: Vec<u32>,
    pub dirty: Vec<bool>,
    /// Ids whose `dirty` bit went from false to true, each once.
    dirty_ids: Vec<usize>,
    pub demoted: Vec<u32>,
    indexed: usize,
    edges: usize,
    /// Incoming owners of each target, unordered and without repeats.
    incoming: Vec<Vec<usize>>,
    new_targets: Vec<usize>,
    reach: [Reach; 2],
    /// Each node's accepted bit at the last call-evidence refresh.
    call_input: Vec<bool>,
    pass: usize,
}
impl Support {
    pub fn mark_dirty(&mut self, id: usize) {
        if !self.dirty[id] {
            self.dirty[id] = true;
            self.dirty_ids.push(id);
        }
    }
    /// Every id marked dirty since the last call, each once. Bits stay set
    /// until the local reason pass recomputes the node.
    pub fn take_dirty(&mut self) -> Vec<usize> {
        std::mem::take(&mut self.dirty_ids)
    }
    pub fn sync(
        &mut self,
        proposals: &[Proposal],
        nodes: &Nodes,
        stride: &mut Stride<'_, '_>,
        work: &Work,
    ) -> bool {
        // Extra persistent storage is charged in retained logical entries,
        // separately from the geometry retained by Relations. This is not a
        // byte-memory ceiling (the pre-existing P3 accounting work is separate).
        let required = nodes
            .len()
            .saturating_mul(16)
            .saturating_add(self.edges.saturating_mul(2))
            .saturating_add((proposals.len() - self.indexed).saturating_mul(2));
        if !work.overhead(required) {
            return false;
        }
        let old = self.dirty.len();
        self.outgoing.resize_with(nodes.len(), Vec::new);
        self.evidence.resize(nodes.len(), false);
        self.rejected.resize(nodes.len(), false);
        self.proposer.resize(nodes.len(), u32::MAX);
        self.dirty.resize(nodes.len(), true);
        self.dirty_ids.extend(old..nodes.len());
        self.incoming.resize_with(nodes.len(), Vec::new);
        self.call_input.resize(nodes.len(), false);
        self.new_targets.clear();
        self.pass = 0;
        let mut owners = Vec::new();
        for p in &proposals[self.indexed..] {
            if stride.tick() {
                return false;
            }
            let target = p.target_id as usize;
            debug_assert_eq!(nodes.id(p.target), Some(target), "proposal target id");
            self.mark_dirty(target);
            self.new_targets.push(target);
            if p.cut {
                self.rejected[target] = true;
                continue;
            }
            let owner = p.owner_id as usize;
            debug_assert_eq!(nodes.id(p.owner), Some(owner), "proposal owner id");
            self.evidence[target] = true;
            self.proposer[target] = self.proposer[target].min(p.owner);
            self.outgoing[owner].push(target);
            // Readers only ask whether any owner is reached or accepted, so
            // the list is unordered. One owner's proposals are contiguous (a
            // body is walked once), so a repeated owner is the last one.
            let list = &mut self.incoming[target];
            if list.last() != Some(&owner) {
                list.push(owner);
            }
            self.edges += 1;
            owners.push(owner);
        }
        owners.sort_unstable();
        owners.dedup();
        for owner in owners {
            if stride.tick() {
                return false;
            }
            let targets = &mut self.outgoing[owner];
            let before = targets.len();
            targets.sort_unstable();
            targets.dedup();
            self.edges -= before - targets.len();
        }
        self.new_targets.sort_unstable();
        self.new_targets.dedup();
        self.indexed = proposals.len();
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
        let pass = self.pass;
        self.pass += 1;
        let changed = nodes.drain(nodes::REACH[pass]);
        let cache = &mut self.reach[pass];
        if !cache.update(
            nodes,
            &self.outgoing,
            &self.incoming,
            &self.new_targets,
            &changed,
            stride,
        ) {
            return 0;
        }
        let mut candidates = changed;
        candidates.extend_from_slice(&cache.dirty);
        candidates.sort_unstable_by_key(|&id| nodes.address(id));
        candidates.dedup();
        let mut count = 0;
        self.demoted.clear();
        for id in candidates {
            if stride.tick() {
                return count;
            }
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
                n.rule = Some("support/domain");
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
                return count;
            }
            recheck.push(id);
            let accepted = nodes.by_id(id).accepted;
            if self.call_input[id] != accepted {
                self.call_input[id] = accepted;
                recheck.extend_from_slice(&self.outgoing[id]);
            }
        }
        recheck.extend_from_slice(&self.new_targets);
        for id in recheck {
            if stride.tick() {
                return count;
            }
            let n = nodes.by_id(id);
            if n.accepted && !n.table {
                let call = self.incoming[id]
                    .iter()
                    .any(|&owner| nodes.by_id(owner).accepted);
                if n.call != call {
                    nodes.by_id_mut(id).call = call;
                }
            }
        }
        // This refresh's own edits change no accepted bit.
        nodes.drain(nodes::CALL);
        count
    }
}

#[derive(Default)]
#[cfg_attr(any(test, rdex_x86_validation), derive(Clone))]
struct Reach {
    input: Vec<bool>,
    reached: Vec<bool>,
    marked: Vec<usize>,
    epoch: usize,
    dirty: Vec<usize>,
    queue: Vec<usize>,
}
impl Reach {
    fn mark(&mut self, id: usize) {
        if self.marked[id] != self.epoch {
            self.marked[id] = self.epoch;
            self.dirty.push(id);
        }
    }
    /// `changed` holds every id edited since this pass last ran; any other
    /// id's accepted bit equals its recorded input.
    fn update(
        &mut self,
        nodes: &Nodes,
        outgoing: &[Vec<usize>],
        incoming: &[Vec<usize>],
        targets: &[usize],
        changed: &[usize],
        stride: &mut Stride<'_, '_>,
    ) -> bool {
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
            self.mark(id);
            self.input[id] = nodes.by_id(id).accepted;
        }
        for &id in changed {
            if stride.tick() {
                return false;
            }
            let input = nodes.by_id(id).accepted;
            if self.input[id] != input {
                self.mark(id);
            }
            self.input[id] = input;
        }
        for &id in targets {
            self.mark(id);
        }
        let mut head = 0;
        while head < self.dirty.len() {
            if stride.tick() {
                return false;
            }
            let id = self.dirty[head];
            head += 1;
            for &target in &outgoing[id] {
                if stride.tick() {
                    return false;
                }
                self.mark(target);
            }
        }
        for &id in &self.dirty {
            self.reached[id] = false;
        }
        self.queue.clear();
        for &id in &self.dirty {
            if stride.tick() {
                return false;
            }
            if nodes.by_id(id).table
                || (self.input[id]
                    && incoming[id]
                        .iter()
                        .any(|&owner| self.marked[owner] != self.epoch && self.reached[owner]))
            {
                self.reached[id] = true;
                self.queue.push(id);
            }
        }
        let mut head = 0;
        while head < self.queue.len() {
            if stride.tick() {
                return false;
            }
            let id = self.queue[head];
            head += 1;
            for &target in &outgoing[id] {
                if stride.tick() {
                    return false;
                }
                if self.marked[target] == self.epoch && self.input[target] && !self.reached[target]
                {
                    self.reached[target] = true;
                    self.queue.push(target);
                }
            }
        }
        true
    }
}
