//! Implicit containment graph. Range edges and shared instruction groups keep
//! storage linear in owner geometry and instruction visits, even on nop slides.
use super::bodies::BodyRef;
use super::levels::{Chains, Spans};
use super::*;

/// Where the index reads walked bodies from, by start address.
pub(super) trait BodySource {
    fn body(&self, at: u32) -> Option<BodyRef<'_>>;
    /// Every walked start.
    fn starts(&self) -> Vec<u32>;
}
/// Discovery's bodies: the arena, keyed through the node ids.
struct Walked<'a> {
    nodes: &'a Nodes,
    bodies: &'a Bodies,
}
impl BodySource for Walked<'_> {
    fn body(&self, at: u32) -> Option<BodyRef<'_>> {
        self.nodes.id(at).and_then(|id| self.bodies.get(id))
    }
    fn starts(&self) -> Vec<u32> {
        self.bodies.iter().map(|(at, _)| at).collect()
    }
}
#[cfg(test)]
impl BodySource for BTreeMap<u32, Body> {
    fn body(&self, at: u32) -> Option<BodyRef<'_>> {
        self.get(&at).map(Body::view)
    }
    fn starts(&self) -> Vec<u32> {
        self.keys().copied().collect()
    }
}

/// Ordered logical adjacency, without requiring a materialized edge matrix.
pub(super) trait Graph {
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
    /// False once a local work bound or cancellation may have shortened an
    /// answer. A cache built from an incomplete answer must not be kept.
    fn complete(&self) -> bool {
        true
    }
}
#[cfg(test)]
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
    /// Other owners' strong starts inside this owner's strong instructions,
    /// with their decode entry ids.
    conflicts: BTreeMap<u32, u32>,
}
/// Indexes are owned; only checkpoint and independent work counters are shared.
/// `chains` holds, per decode entry, the owners with a strong instruction
/// starting there. `back[at]` contains owners whose strong span contains that
/// instruction start. Neither index contains owner/target pairs.
pub(super) struct Relations<'c, 'p> {
    #[cfg(any(test, rdex_x86_validation))]
    pub(super) linear_calls: Cell<usize>,
    #[cfg(any(test, rdex_x86_validation))]
    pub(super) index_calls: Cell<usize>,
    /// The tests' own decode-entry ids, for graphs built without an engine.
    #[cfg(test)]
    ids: Decoded,
    owners: BTreeMap<u32, Owner>,
    chains: Chains,
    back: BTreeMap<u32, BTreeSet<u32>>,
    spans: Spans,
    stored_entries: usize,
    /// Rows held, by kind: chain, span, conflict, owner record (C1 part 2's
    /// weights). The current index's, zeroed by a rebuild.
    rows: [u64; 4],
    /// Full geometry rebuilds forced by a changed non-call node, cumulative.
    rebuilds: usize,
    /// Reused per-owner run buffers (owned runs; strong runs, then spans).
    scratch: [Vec<(u32, u32)>; 2],
    nodes: BTreeSet<u32>,
    active: BTreeSet<u32>,
    non_calls: BTreeSet<u32>,
    work: Rc<Work>,
    checkpoint: &'c Checkpoint<'p>,
}
/// Sort and join overlapping or touching runs in place.
fn merge_in_place(runs: &mut Vec<(u32, u32)>) {
    runs.sort_unstable();
    let mut kept = 0;
    for i in 0..runs.len() {
        let (lo, hi) = runs[i];
        if kept != 0 && lo <= runs[kept - 1].1 {
            runs[kept - 1].1 = runs[kept - 1].1.max(hi);
        } else {
            runs[kept] = (lo, hi);
            kept += 1;
        }
    }
    runs.truncate(kept);
}
impl<'c, 'p> Relations<'c, 'p> {
    #[cfg(any(test, rdex_x86_validation))]
    pub(super) fn component_diagnostic(&mut self, live: &BTreeSet<u32>) -> serde_json::Value {
        let original = std::mem::replace(&mut self.work, Rc::new(Work::new()));
        let mut parents: BTreeMap<u32, u32> = live.iter().map(|&at| (at, at)).collect();
        fn root(parents: &mut BTreeMap<u32, u32>, mut at: u32) -> u32 {
            let mut top = at;
            while parents[&top] != top {
                top = parents[&top];
            }
            while parents[&at] != at {
                let next = parents[&at];
                parents.insert(at, top);
                at = next;
            }
            top
        }
        let mut edges = 0u64;
        for owner in self.keys() {
            for target in self.targets(owner) {
                if live.contains(&owner) && live.contains(&target) {
                    edges += 1;
                    let a = root(&mut parents, owner);
                    let b = root(&mut parents, target);
                    if a != b {
                        parents.insert(b, a);
                    }
                }
            }
        }
        let mut sizes = BTreeMap::<u32, usize>::new();
        for &at in live {
            let r = root(&mut parents, at);
            *sizes.entry(r).or_default() += 1;
        }
        let complete = !self.work.cut.get() && !self.checkpoint.was_cancelled();
        self.work = original;
        serde_json::json!({"live":live.len(),"edges":edges,"components":sizes.len(),
            "largest_component":sizes.values().copied().max().unwrap_or(0),"complete":complete})
    }
    #[cfg(any(test, rdex_x86_validation))]
    pub(super) fn checkpoint(&self) -> &'c Checkpoint<'p> {
        self.checkpoint
    }
    pub(super) fn empty(work: Rc<Work>, checkpoint: &'c Checkpoint<'p>) -> Self {
        // A new index holds nothing yet (C1 part 2).
        work.hold(Held::Relations, 0);
        Self {
            #[cfg(any(test, rdex_x86_validation))]
            linear_calls: Cell::new(0),
            #[cfg(any(test, rdex_x86_validation))]
            index_calls: Cell::new(0),
            #[cfg(test)]
            ids: Decoded::default(),
            owners: BTreeMap::new(),
            chains: Chains::default(),
            back: BTreeMap::new(),
            spans: Spans::default(),
            stored_entries: 0,
            rows: [0; 4],
            rebuilds: 0,
            scratch: [Vec::new(), Vec::new()],
            nodes: BTreeSet::new(),
            active: BTreeSet::new(),
            non_calls: BTreeSet::new(),
            work,
            checkpoint,
        }
    }
    #[cfg(test)]
    pub(super) fn new(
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
    #[cfg(test)]
    pub(super) fn sync(&mut self, nodes: &impl NodeRows, bodies: &BTreeMap<u32, Body>) {
        let rows: BTreeMap<_, _> = nodes.rows().map(|(&at, n)| (at, n)).collect();
        let changes: Vec<_> = rows.keys().chain(self.active.iter()).copied().collect();
        let mut ids = std::mem::take(&mut self.ids);
        self.sync_diff(|at| rows.get(&at).copied(), bodies, &changes, &mut ids);
        self.ids = ids;
    }
    /// `ids` is the engine's decode cache: every strong instruction start
    /// of a retained body has an entry there, which keys the chains.
    pub(super) fn sync_changed(
        &mut self,
        nodes: &Nodes,
        bodies: &Bodies,
        changes: &[u32],
        ids: &mut Decoded,
    ) {
        self.sync_diff(|at| nodes.get(&at), &Walked { nodes, bodies }, changes, ids);
    }
    fn sync_diff<'n>(
        &mut self,
        node: impl Fn(u32) -> Option<&'n Node>,
        bodies: &impl BodySource,
        changes: &[u32],
        ids: &mut Decoded,
    ) {
        let mut stride = self.checkpoint.stride(cancel::PER_ITEM);
        #[cfg(any(test, rdex_x86_validation))]
        {
            self.linear_calls.set(0);
            self.index_calls.set(0);
        }
        let mut non_calls_changed = false;
        let mut candidates = Vec::new();
        for &at in changes {
            if stride.tick() || !self.work.relation() {
                return;
            }
            let n = node(at);
            let accepted = n.is_some_and(|n| n.accepted);
            let discovery = n.is_some_and(|n| n.accepted && !n.table);
            let non_call = n.is_some_and(|n| n.accepted && !n.table && !n.call);
            for (set, present) in [(&mut self.active, accepted), (&mut self.nodes, discovery)] {
                if present {
                    set.insert(at);
                } else {
                    set.remove(&at);
                }
            }
            non_calls_changed |= if non_call {
                self.non_calls.insert(at)
            } else {
                self.non_calls.remove(&at)
            };
            if accepted && !self.owners.contains_key(&at) && bodies.body(at).is_some() {
                candidates.push(at);
            }
        }
        // Non-call weak-entry exceptions are outside S2's DirectCall sources.
        // Until their geometry is stable they must invalidate cached geometry.
        if non_calls_changed {
            self.checkpoint.release((
                std::mem::take(&mut self.owners),
                self.chains.take(),
                std::mem::take(&mut self.back),
                self.spans.take(),
            ));
            ids.clear_strong();
            self.stored_entries = 0;
            // C1 part 2: the relation term is the rebuilt index's alone.
            self.rows = [0; 4];
            self.work.hold(Held::Relations, 0);
            self.rebuilds += 1;
            candidates = bodies.starts();
            candidates.retain(|at| self.active.contains(at));
        }
        let mut new_rows = Vec::new();
        let mut new_starts = Vec::new();
        let mut added_ranges = Vec::new();
        candidates.sort_unstable();
        candidates.dedup();
        for owner in candidates {
            // Every candidate was chosen for having a body (C1 finding 1:
            // broken, a named local cut, and this sync is not kept).
            let Some(body) = self.work.found(bodies.body(owner), Invariant::OwnerHasBody) else {
                return;
            };
            if stride.tick() || !self.work.relation() {
                return;
            }
            if !self.active.contains(&owner) || self.owners.contains_key(&owner) {
                continue;
            }
            // Review L-g: a self conflict refuses a discovery (R6(b)), so an
            // indexed non-table owner never holds its own strong start inside
            // its own instruction: the lab's self-edge cannot arise.
            debug_assert!(
                body.self_bad.is_none() || node(owner).is_some_and(|n| n.table),
                "an indexed discovery with a self conflict at {owner:#x}"
            );
            // Reused scratch runs: no temporary allocation per owner.
            let [mut owned, mut strong] = std::mem::take(&mut self.scratch);
            owned.clear();
            strong.clear();
            for run in body.owners {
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
            merge_in_place(&mut owned);
            merge_in_place(&mut strong);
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
            // weak instruction exception for a non-call node as well: only a
            // non-call node inside an owned run can qualify, so each run asks
            // the ordered set for its range instead of scanning every node.
            for &(lo, hi) in &owned {
                for &at in self.non_calls.range(lo..hi) {
                    if stride.tick() || !self.work.relation() {
                        return;
                    }
                    if body.entry(at, 0x20) {
                        inside.push((at, at.saturating_add(1)));
                    }
                }
            }
            merge_in_place(&mut inside);
            // `strong` is free again: it collects the spans before merging.
            let mut spans = strong;
            spans.clear();
            spans.extend_from_slice(&inside);
            // C1 part 2: the owner's record, before anything of it is made.
            if !self.hold([0, 0, 0, 1], self.chains.heads_capacity()) {
                return;
            }
            let count = body.strong().count();
            let mut instructions = Instructions {
                starts: Vec::with_capacity(count),
                flags: Vec::with_capacity(count),
            };
            for (at, flags) in body.strong() {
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
                // Linked at once: the joins below read every row of this
                // round, and a start no owner held before is a new start.
                let (id, fresh) = ids.mark_strong(at);
                if !self.hold([1, 0, 0, 0], self.chains.heads_after(id, ids.len())) {
                    return;
                }
                self.chains.link(id, ids.len(), owner, len);
                if fresh {
                    new_starts.push((at, id));
                }
                new_rows.push((at, owner, len));
                self.stored_entries += 1;
                if len > 1 {
                    spans.push((at + 1, at.saturating_add(u32::from(len))));
                }
            }
            merge_in_place(&mut spans);
            let ranges = spans.clone();
            self.scratch = [owned, spans];
            for &(lo, hi) in &ranges {
                if stride.tick() {
                    return;
                }
                if !self.work.entry(self.stored_entries)
                    || !self.hold([0, 1, 0, 0], self.chains.heads_capacity())
                {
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
                    conflicts: BTreeMap::new(),
                },
            );
        }

        // New starts can expose an overlap in an old owner's span. Conversely,
        // a new owner's spans can contain starts already in the index. Join
        // both directions over at most 14 neighbouring instruction starts,
        // each found through the decode cache and its chain, never a search.
        // Every chain step is charged, so a nop slide's long chains stay
        // within the relation-visit bound.
        let mut additions = Vec::new();
        let reserve = |work: &Work, stored: usize, staged: usize| {
            // Reserve both the staged pair and its eventual retained copy
            // before growing this temporary join output.
            work.entry(
                stored
                    .saturating_add(staged.saturating_mul(2))
                    .saturating_add(1),
            )
        };
        for &(at, owner, len) in &new_rows {
            if stride.tick() || !self.work.relation() {
                return;
            }
            let lo = at.saturating_add(1);
            let mut mask = ids.strong_window(lo, at.saturating_add(u32::from(len)));
            while mask != 0 {
                let inner = lo + mask.trailing_zeros();
                mask &= mask - 1;
                // Marking a start makes its entry (`mark_strong`).
                let Some(id) = self.work.found(ids.find(inner), Invariant::InnerStartEntry) else {
                    return;
                };
                if stride.tick() || !self.work.relation() {
                    return;
                }
                if !reserve(&self.work, self.stored_entries, additions.len()) {
                    return;
                }
                additions.push((owner, inner, id as u32));
            }
        }
        for &(bad, bad_id) in &new_starts {
            if stride.tick() || !self.work.relation() {
                return;
            }
            let lo = bad.saturating_sub(14);
            let mut mask = ids.strong_window(lo, bad);
            while mask != 0 {
                let before = lo + mask.trailing_zeros();
                mask &= mask - 1;
                let Some(id) = self
                    .work
                    .found(ids.find(before), Invariant::OuterStartEntry)
                else {
                    return;
                };
                if bad >= before.saturating_add(u32::from(self.chains.len_at(id))) {
                    continue;
                }
                let (work, stored) = (&self.work, self.stored_entries);
                let scanned = self.chains.owners(id, |owner| {
                    if stride.tick() || !work.relation() || !reserve(work, stored, additions.len())
                    {
                        return false;
                    }
                    additions.push((owner, bad, bad_id as u32));
                    true
                });
                if !scanned {
                    return;
                }
            }
        }
        additions.sort_unstable();
        additions.dedup();
        for (owner, bad, bad_id) in additions {
            if stride.tick() || !self.work.relation() {
                return;
            }
            let heads = self.chains.heads_capacity();
            // An addition's owner is a new owner, indexed above, or one
            // found on a chain, which only indexed owners join.
            let Some(geometry) = self
                .work
                .found(self.owners.get_mut(&owner), Invariant::IndexedOwner)
            else {
                return;
            };
            let conflicts = &mut geometry.conflicts;
            if let std::collections::btree_map::Entry::Vacant(slot) = conflicts.entry(bad) {
                if !self.work.entry(self.stored_entries)
                    || !Self::admit(&self.work, &mut self.rows, [0, 0, 1, 0], heads)
                {
                    return;
                }
                self.stored_entries += 1;
                slot.insert(bad_id);
                self.back.entry(bad).or_default().insert(owner);
            }
        }
        added_ranges.sort_unstable();
        self.spans.add(&added_ranges);
    }
    /// Admit `more` rows (chain, span, conflict, owner record) within the
    /// retained-bytes ceiling (C1 part 2), the chain heads then holding
    /// `heads` slots; count them when admitted.
    fn hold(&mut self, more: [u64; 4], heads: usize) -> bool {
        Self::admit(&self.work, &mut self.rows, more, heads)
    }
    fn admit(work: &Work, rows: &mut [u64; 4], more: [u64; 4], heads: usize) -> bool {
        let weights = [CHAIN_BYTES, SPAN_BYTES, CONFLICT_BYTES, OWNER_BYTES];
        let bytes = heads as u64 * 5
            + rows
                .iter()
                .zip(more)
                .zip(weights)
                .map(|((&held, more), weight)| (held + more) * weight)
                .sum::<u64>();
        if !work.hold(Held::Relations, bytes) {
            return false;
        }
        for (held, more) in rows.iter_mut().zip(more) {
            *held += more;
        }
        true
    }
    /// Release the index; what it held is no longer counted.
    pub(super) fn release(mut self) {
        self.work.hold(Held::Relations, 0);
        self.checkpoint.release((
            self.owners,
            self.chains.take(),
            self.back,
            self.spans.take(),
            self.nodes,
            self.active,
            self.non_calls,
        ));
    }
    pub(super) fn entries(&self) -> usize {
        self.stored_entries
    }
    /// Full geometry rebuilds forced by a changed non-call node so far.
    pub(super) fn rebuilds(&self) -> usize {
        self.rebuilds
    }
    pub(super) fn cause(&self, owner: u32, target: u32) -> Option<Reason> {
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
        // The chain at `bad` holds exactly the indexed owners with a strong
        // instruction starting there, so `target` is on it iff its own sorted
        // strong starts hold `bad`: one search per conflict, one unit each,
        // however many owners share that start. A conflict costs one unit and
        // its search one more, as one chain step did.
        let starts = self.owners.get(&target).map(|t| &t.strong.starts);
        for &bad in geometry.conflicts.keys() {
            if !self.work.relation() {
                return None;
            }
            if !self.work.relation() {
                return None;
            }
            if starts.is_some_and(|starts| starts.binary_search(&bad).is_ok()) {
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
        for &id in geometry.conflicts.values() {
            if stride.tick() || !self.work.relation() {
                return;
            }
            let complete = self.chains.owners(id as usize, |other| {
                if stride.tick() || !self.work.relation() {
                    return false;
                }
                // As the lab's conflict edges (and the range targets above),
                // never a table: `within` may hold table roots, the chains
                // hold every indexed owner (review L-g).
                if other != owner && within.contains(&other) && self.nodes.contains(&other) {
                    result.insert(other);
                }
                true
            });
            if !complete {
                return;
            }
        }
    }
}
impl Graph for Relations<'_, '_> {
    fn complete(&self) -> bool {
        !self.work.cut.get() && !self.checkpoint.was_cancelled()
    }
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
        self.spans.covering(target, |owner, hi| {
            if stride.tick() || !self.work.relation() {
                return false;
            }
            if owner != target && target < hi && self.active.contains(&owner) {
                result.insert(owner);
            }
            true
        });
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
            #[cfg(any(test, rdex_x86_validation))]
            self.linear_calls.set(self.linear_calls.get() + 1);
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
            #[cfg(any(test, rdex_x86_validation))]
            self.index_calls.set(self.index_calls.get() + 1);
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

pub(super) struct Selection {
    pub demoted: BTreeMap<u32, u32>,
    pub cycles: usize,
    pub pending: BTreeSet<u32>,
    pub scc_used: u64,
    pub scc_limit: u64,
}
/// Shared SCC accounting is exactly the lab's: roots/order entries poll only;
/// graph keys, DFS stack operations and edges consume the 32*(V+E+1) allowance.
pub(super) fn source<G: Graph>(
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
pub(super) fn select<G: Graph>(
    live: &BTreeSet<u32>,
    graph: &G,
    tables: &BTreeSet<u32>,
    checkpoint: &Checkpoint<'_>,
) -> Selection {
    let counts = graph.counts(live);
    select_counted(live, graph, tables, checkpoint, counts)
}
/// The full pass over counts already taken by its caller; `counts` must be
/// `graph.counts(live)` for this same graph and live set.
pub(super) fn select_counted<G: Graph>(
    live: &BTreeSet<u32>,
    graph: &G,
    tables: &BTreeSet<u32>,
    checkpoint: &Checkpoint<'_>,
    (mut incoming, edges): (BTreeMap<u32, usize>, u64),
) -> Selection {
    let mut stride = checkpoint.stride(cancel::PER_ITEM);
    let mut remaining = BTreeSet::new();
    for &at in live {
        if stride.tick() {
            break;
        }
        remaining.insert(at);
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    /// An accepted call target whose body is one strong instruction.
    fn owner(start: u32, len: u8) -> (Node, Body) {
        let mut body = Body::default();
        body.cover(start, start + u32::from(len), false, false);
        body.strong.starts.push(start);
        body.strong.flags.push(0x10 | len);
        let node = Node {
            accepted: true,
            call: true,
            ..Node::default()
        };
        (node, body)
    }
    /// Review L-g: a table owner whose strong start lies inside another
    /// owner's instruction is never a containment target, even when the set
    /// asked about holds table roots (the lab's conflict edges skip tables).
    #[test]
    fn a_table_owner_is_never_a_conflict_target() {
        let checkpoint = Checkpoint::never();
        let work = Rc::new(Work::new());
        let mut nodes = BTreeMap::new();
        let mut bodies = BTreeMap::new();
        let (mut table, body) = owner(0x2000, 1);
        table.table = true;
        nodes.insert(0x2000, table);
        bodies.insert(0x2000, body);
        let (node, body) = owner(0x1fff, 3);
        nodes.insert(0x1fff, node);
        bodies.insert(0x1fff, body);
        let graph = Relations::new(&nodes, &bodies, work, &checkpoint);
        assert_eq!(graph.owners[&0x1fff].conflicts.len(), 1);
        let live: BTreeSet<u32> = nodes.keys().copied().collect();
        assert!(graph.targets_among(0x1fff, &live).is_empty());
        assert!(graph.targets(0x1fff).is_empty());
    }
    /// Review L3 and finding 5, on the chained index: one start held by
    /// eight owners from one round and a ninth from a later one, and a later
    /// owner whose instruction covers it. The covering owner is joined to
    /// the start once, and cause and targets see every owner there.
    #[test]
    fn a_start_held_across_rounds_is_joined_once_and_seen_by_every_query() {
        let checkpoint = Checkpoint::never();
        let work = Rc::new(Work::new());
        let mut nodes = BTreeMap::new();
        let mut bodies = BTreeMap::new();
        for n in 0..8 {
            let (node, body) = owner(0x2000, 1);
            nodes.insert(0x1000 + n, node);
            bodies.insert(0x1000 + n, body);
        }
        let mut graph = Relations::new(&nodes, &bodies, work.clone(), &checkpoint);
        for (at, start, len) in [(0x1008, 0x2000, 1), (0x1009, 0x1fff, 3)] {
            let (node, body) = owner(start, len);
            nodes.insert(at, node);
            bodies.insert(at, body);
        }
        let before = work.relations.get();
        graph.sync(&nodes, &bodies);
        assert!(!work.cut.get());
        // Review L3 (r6b): the second sync's units, each named. 18 for the
        // changes (10 rows and the 8 owners already active); 4 for each of
        // the two new owners (the owner, its one run, its one overlap step,
        // its one strong instruction); 3 for the first join (two new rows,
        // one marked start inside 0x1fff's instruction); 1 for the second
        // (0x1fff is the one new start, with no marked start before it); 1
        // for the single conflict added. A start held by eight owners and
        // a ninth is joined once.
        assert_eq!(work.relations.get() - before, 18 + 2 * 4 + 3 + 1 + 1);
        let covering = &graph.owners[&0x1009];
        assert_eq!(
            covering.conflicts.keys().copied().collect::<Vec<_>>(),
            [0x2000]
        );
        assert_eq!(graph.back[&0x2000], BTreeSet::from([0x1009]));
        for other in 0x1000..0x1009 {
            assert_eq!(
                graph.cause(0x1009, other),
                Some(Reason::BodyInconsistent { at: 0x2000 })
            );
            assert!(graph.targets(0x1009).contains(&other));
        }
        assert_eq!(graph.cause(0x1009, 0x1009), None);
    }

    /// Review finding 4: `cause` answers a strong start shared by many
    /// owners with one search per conflict, whichever owner is asked about,
    /// at a cost independent of how many owners share the start.
    #[test]
    fn cause_at_a_start_shared_by_many_owners_is_one_search_per_conflict() {
        const SHARED: u32 = 3000;
        let checkpoint = Checkpoint::never();
        let work = Rc::new(Work::new());
        let mut nodes = BTreeMap::new();
        let mut bodies = BTreeMap::new();
        for n in 0..SHARED {
            let (node, body) = owner(0x2000, 1);
            nodes.insert(0x10_0000 + n, node);
            bodies.insert(0x10_0000 + n, body);
        }
        let mut graph = Relations::new(&nodes, &bodies, work.clone(), &checkpoint);
        // A later owner whose 3-byte instruction covers the shared start, and
        // an owner that does not hold it.
        for (at, start, len) in [(0x1000, 0x1fff, 3), (0x1001, 0x3000, 1)] {
            let (node, body) = owner(start, len);
            nodes.insert(at, node);
            bodies.insert(at, body);
        }
        graph.sync(&nodes, &bodies);
        assert!(!work.cut.get());
        let conflicts = graph.owners[&0x1000].conflicts.len() as u64;
        assert_eq!(conflicts, 1);
        // The first linked owner is the last on its chain, the newest first.
        for target in [0x10_0000, 0x10_0000 + SHARED / 2, 0x10_0000 + SHARED - 1] {
            let before = work.relations.get();
            assert_eq!(
                graph.cause(0x1000, target),
                Some(Reason::BodyInconsistent { at: 0x2000 })
            );
            assert!(
                work.relations.get() - before <= 2 * conflicts + 2,
                "{} units for one conflict",
                work.relations.get() - before
            );
        }
        assert_eq!(graph.cause(0x1000, 0x1001), None);
        assert!(graph.targets(0x1000).len() as u32 >= SHARED);
    }
}
