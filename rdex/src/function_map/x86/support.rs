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
    pub demoted: Vec<u32>,
    indexed: usize,
    edges: usize,
    incoming: Vec<Vec<usize>>,
    new_targets: Vec<usize>,
    reach: [Reach; 2],
    pass: usize,
}
impl Support {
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
        self.outgoing.resize_with(nodes.len(), Vec::new);
        self.evidence.resize(nodes.len(), false);
        self.rejected.resize(nodes.len(), false);
        self.proposer.resize(nodes.len(), u32::MAX);
        self.dirty.resize(nodes.len(), true);
        self.incoming.resize_with(nodes.len(), Vec::new);
        self.new_targets.clear();
        self.pass = 0;
        let mut owners = Vec::new();
        for p in &proposals[self.indexed..] {
            if stride.tick() {
                return false;
            }
            let target = nodes.id(p.target).expect("proposal target admitted");
            self.dirty[target] = true;
            self.new_targets.push(target);
            if p.cut {
                self.rejected[target] = true;
                continue;
            }
            let owner = nodes.id(p.owner).expect("proposal owner admitted");
            self.evidence[target] = true;
            self.proposer[target] = self.proposer[target].min(p.owner);
            self.outgoing[owner].push(target);
            self.incoming[target].push(owner);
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
            targets.sort_unstable_by_key(|&id| nodes.address(id));
            targets.dedup();
            self.edges -= before - targets.len();
        }
        self.new_targets.sort_unstable();
        self.new_targets.dedup();
        for &target in &self.new_targets {
            if stride.tick() {
                return false;
            }
            let owners = &mut self.incoming[target];
            owners.sort_unstable_by_key(|&id| nodes.address(id));
            owners.dedup();
        }
        self.indexed = proposals.len();
        true
    }

    /// Two independent delta fixed points, before and after containment. The
    /// dependency of reach(target) is its admission bit and every incoming
    /// owner's reach bit. A changed admission/new edge invalidates its forward
    /// closure, including inactive nodes/cycles. Re-seed that closure from table
    /// roots and unchanged reachable predecessors, then solve it from scratch.
    /// This handles deletion of the last external support to a recursive SCC.
    pub fn apply(
        &mut self,
        nodes: &mut Nodes,
        examples: &mut BTreeSet<u32>,
        stride: &mut Stride<'_, '_>,
    ) -> usize {
        let cache = &mut self.reach[self.pass];
        self.pass += 1;
        if !cache.update(
            nodes,
            &self.outgoing,
            &self.incoming,
            &self.new_targets,
            stride,
        ) {
            return 0;
        }
        let mut count = 0;
        self.demoted.clear();
        for position in 0..nodes.len() {
            let (id, at) = nodes.row(position);
            let n = nodes.by_id(id);
            if stride.tick() {
                return count;
            }
            if n.accepted && !n.table && !cache.reached[id] {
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
        for id in 0..nodes.len() {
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
    fn update(
        &mut self,
        nodes: &Nodes,
        outgoing: &[Vec<usize>],
        incoming: &[Vec<usize>],
        targets: &[usize],
        stride: &mut Stride<'_, '_>,
    ) -> bool {
        let old = self.input.len();
        self.input.resize(nodes.len(), false);
        self.reached.resize(nodes.len(), false);
        self.marked.resize(nodes.len(), 0);
        self.epoch += 1;
        self.dirty.clear();
        for id in 0..nodes.len() {
            if stride.tick() {
                return false;
            }
            let input = nodes.by_id(id).accepted;
            if id >= old || self.input[id] != input {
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
