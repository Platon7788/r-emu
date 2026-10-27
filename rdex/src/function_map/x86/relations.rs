//! Implicit containment graph. Range edges and shared instruction groups keep
//! storage linear in owner geometry and instruction visits, even on nop slides.
use super::levels::{Group, Groups, Spans};
use super::*;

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
    conflicts: BTreeSet<u32>,
}
/// Indexes are owned; only checkpoint and independent work counters are shared.
/// `groups` holds, per address, the owners with a strong instruction there.
/// `back[at]` contains owners whose strong span contains that instruction start.
/// Neither index contains owner/target pairs.
pub(super) struct Relations<'c, 'p> {
    #[cfg(any(test, rdex_x86_validation))]
    pub(super) linear_calls: Cell<usize>,
    #[cfg(any(test, rdex_x86_validation))]
    pub(super) index_calls: Cell<usize>,
    owners: BTreeMap<u32, Owner>,
    groups: Groups,
    back: BTreeMap<u32, BTreeSet<u32>>,
    spans: Spans,
    stored_entries: usize,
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
/// First index of `level` at or after `from` whose start is at least `key`,
/// given that every row before `from` starts below `key`. Galloping keeps a
/// sweep over sorted keys proportional to the distance it moves.
fn seek(level: &[Group], from: usize, key: u32) -> usize {
    let mut lo = from;
    let mut step = 1usize;
    while lo + step <= level.len() && level[lo + step - 1].at < key {
        lo += step;
        step *= 2;
    }
    let hi = (lo + step).min(level.len());
    lo + level[lo..hi].partition_point(|g| g.at < key)
}
/// Visit every distinct instruction start in `[lo, hi)` once, in address
/// order, whichever level or levels hold it: a start held by both levels is
/// one visit, so the caller's charges do not depend on how rows are split
/// between them. `cursors` move forward only, so successive calls must not
/// lower `lo`. False once `visit` refuses.
fn starts_in(
    levels: [&[Group]; 2],
    cursors: &mut [usize; 2],
    lo: u32,
    hi: u32,
    mut visit: impl FnMut(u32) -> bool,
) -> bool {
    for (level, cursor) in levels.iter().zip(cursors.iter_mut()) {
        *cursor = seek(level, *cursor, lo);
    }
    let [mut a, mut b] = *cursors;
    let mut last = None;
    loop {
        let x = levels[0].get(a).map(|g| g.at).filter(|&at| at < hi);
        let y = levels[1].get(b).map(|g| g.at).filter(|&at| at < hi);
        let at = match (x, y) {
            (Some(x), Some(y)) if x <= y => {
                a += 1;
                x
            }
            (_, Some(y)) => {
                b += 1;
                y
            }
            (Some(x), None) => {
                a += 1;
                x
            }
            (None, None) => return true,
        };
        if last == Some(at) {
            continue;
        }
        last = Some(at);
        if !visit(at) {
            return false;
        }
    }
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
        Self {
            #[cfg(any(test, rdex_x86_validation))]
            linear_calls: Cell::new(0),
            #[cfg(any(test, rdex_x86_validation))]
            index_calls: Cell::new(0),
            owners: BTreeMap::new(),
            groups: Groups::default(),
            back: BTreeMap::new(),
            spans: Spans::default(),
            stored_entries: 0,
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
        self.sync_diff(|at| rows.get(&at).copied(), bodies, &changes);
    }
    pub(super) fn sync_changed(
        &mut self,
        nodes: &Nodes,
        bodies: &BTreeMap<u32, Body>,
        changes: &[u32],
    ) {
        self.sync_diff(|at| nodes.get(&at), bodies, changes);
    }
    fn sync_diff<'n>(
        &mut self,
        node: impl Fn(u32) -> Option<&'n Node>,
        bodies: &BTreeMap<u32, Body>,
        changes: &[u32],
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
            if accepted && bodies.contains_key(&at) && !self.owners.contains_key(&at) {
                candidates.push(at);
            }
        }
        // Non-call weak-entry exceptions are outside S2's DirectCall sources.
        // Until their geometry is stable they must invalidate cached geometry.
        if non_calls_changed {
            self.checkpoint.release((
                std::mem::take(&mut self.owners),
                self.groups.take(),
                std::mem::take(&mut self.back),
                self.spans.take(),
            ));
            self.stored_entries = 0;
            self.rebuilds += 1;
            candidates = bodies
                .keys()
                .filter(|at| self.active.contains(at))
                .copied()
                .collect();
        }
        let mut new_rows = Vec::new();
        let mut added_ranges = Vec::new();
        candidates.sort_unstable();
        candidates.dedup();
        for owner in candidates {
            let body = &bodies[&owner];
            if stride.tick() || !self.work.relation() {
                return;
            }
            if !self.active.contains(&owner) || self.owners.contains_key(&owner) {
                continue;
            }
            // Reused scratch runs: no temporary allocation per owner.
            let [mut owned, mut strong] = std::mem::take(&mut self.scratch);
            owned.clear();
            strong.clear();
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
                    if body.entry(at, 0x20, self.checkpoint) {
                        inside.push((at, at.saturating_add(1)));
                    }
                }
            }
            merge_in_place(&mut inside);
            // `strong` is free again: it collects the spans before merging.
            let mut spans = strong;
            spans.clear();
            spans.extend_from_slice(&inside);
            let mut instructions = Instructions {
                starts: Vec::with_capacity(body.strong.starts.len()),
                flags: Vec::with_capacity(body.strong.starts.len()),
            };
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
                new_rows.push(Group { at, owner, len });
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
        // both directions over at most 14 neighbouring instruction starts.
        // Both joins sweep sorted keys, so each level is read through one
        // forward cursor instead of one tree or binary search per instruction.
        // Rows arrive as one sorted run per owner: the run-adaptive stable
        // sort merges those runs instead of partitioning from scratch.
        new_rows.sort();
        let mut new_starts = Vec::new();
        let mut cursors = [0usize; 2];
        let mut previous = None;
        for row in &new_rows {
            if previous == Some(row.at) {
                continue;
            }
            previous = Some(row.at);
            if stride.tick() || !self.work.relation() {
                return;
            }
            let mut present = false;
            for (level, cursor) in self.groups.levels().into_iter().zip(&mut cursors) {
                *cursor = seek(level, *cursor, row.at);
                present |= level.get(*cursor).is_some_and(|g| g.at == row.at);
            }
            if !present {
                new_starts.push(row.at);
            }
        }
        self.groups.add(&new_rows);
        let mut additions = Vec::new();
        let mut cursors = [0usize; 2];
        for row in &new_rows {
            if stride.tick() || !self.work.relation() {
                return;
            }
            let (lo, hi) = (
                row.at.saturating_add(1),
                row.at.saturating_add(u32::from(row.len)),
            );
            let work = &self.work;
            let stored = self.stored_entries;
            let joined = starts_in(self.groups.levels(), &mut cursors, lo, hi, |at| {
                if stride.tick() || !work.relation() {
                    return false;
                }
                // Reserve both the staged pair and its eventual retained
                // copy before growing this temporary join output.
                if !work.entry(
                    stored
                        .saturating_add(additions.len().saturating_mul(2))
                        .saturating_add(1),
                ) {
                    return false;
                }
                additions.push((row.owner, at));
                true
            });
            if !joined {
                return;
            }
        }
        let mut cursors = [0usize; 2];
        for &bad in &new_starts {
            if stride.tick() || !self.work.relation() {
                return;
            }
            for (level, cursor) in self.groups.levels().into_iter().zip(&mut cursors) {
                *cursor = seek(level, *cursor, bad.saturating_sub(14));
                for g in level[*cursor..].iter().take_while(|g| g.at < bad) {
                    if stride.tick() || !self.work.relation() {
                        return;
                    }
                    if bad < g.at.saturating_add(u32::from(g.len)) {
                        if !self.work.entry(
                            self.stored_entries
                                .saturating_add(additions.len().saturating_mul(2))
                                .saturating_add(1),
                        ) {
                            return;
                        }
                        additions.push((g.owner, bad));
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
        added_ranges.sort_unstable();
        self.spans.add(&added_ranges);
    }
    pub(super) fn release(mut self) {
        self.checkpoint.release((
            self.owners,
            self.groups.take(),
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
        for &bad in &geometry.conflicts {
            if !self.work.relation() {
                return None;
            }
            if self.groups.contains(bad, target) {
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
            for g in self.groups.group(*bad) {
                if stride.tick() || !self.work.relation() {
                    return;
                }
                if g.owner != owner && within.contains(&g.owner) {
                    result.insert(g.owner);
                }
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
    /// Review L3 and finding 5: both index levels populated, with one
    /// address held by a base of eight rows and by a one-row delta. Queries
    /// see all nine owners; the join visits, and so charges, the address once.
    #[test]
    fn a_start_in_both_levels_is_joined_and_charged_once() {
        let mut groups = Groups::default();
        let base: Vec<Group> = (1..=8)
            .map(|owner| Group {
                at: 0x100,
                owner,
                len: 1,
            })
            .collect();
        groups.add(&base);
        groups.add(&[Group {
            at: 0x100,
            owner: 9,
            len: 1,
        }]);
        let [first, second] = groups.levels();
        assert_eq!((first.len(), second.len()), (8, 1), "both levels populated");
        assert_eq!(
            groups.group(0x100).map(|g| g.owner).collect::<Vec<_>>(),
            (1..=9).collect::<Vec<_>>()
        );
        assert!(groups.contains(0x100, 9) && groups.contains(0x100, 1));
        assert!(!groups.contains(0x100, 10) && !groups.contains(0x101, 9));
        let mut visits = Vec::new();
        let mut cursors = [0; 2];
        assert!(starts_in(
            groups.levels(),
            &mut cursors,
            0xff,
            0x103,
            |at| {
                visits.push(at);
                true
            }
        ));
        assert_eq!(visits, vec![0x100], "one visit for one address");
        // A refusal stops the sweep at once.
        let mut cursors = [0; 2];
        assert!(!starts_in(groups.levels(), &mut cursors, 0, 0x200, |_| {
            false
        }));
    }
}
