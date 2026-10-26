//! Implicit containment graph. Range edges and shared instruction groups keep
//! storage linear in owner geometry and instruction visits, even on nop slides.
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
    conflicts: Vec<u32>,
}
/// Indexes are owned; only checkpoint and independent work counters are shared.
/// `groups[at]` contains owners with a strong instruction at that address.
/// `back[at]` contains owners whose strong span contains that instruction start.
/// Neither index contains owner/target pairs.
pub(super) struct Relations<'c, 'p> {
    owners: BTreeMap<u32, Owner>,
    groups: BTreeMap<u32, Vec<(u32, u8)>>,
    back: BTreeMap<u32, Vec<u32>>,
    ranges: Vec<(u32, u32, u32)>,
    max_hi: Vec<u32>,
    stored_entries: usize,
    nodes: BTreeSet<u32>,
    work: Rc<Work>,
    checkpoint: &'c Checkpoint<'p>,
}
fn merged(mut runs: Vec<(u32, u32)>, checkpoint: &Checkpoint<'_>) -> Vec<(u32, u32)> {
    runs.sort_unstable();
    let mut out: Vec<(u32, u32)> = Vec::new();
    let mut stride = checkpoint.stride(cancel::PER_ITEM);
    for (lo, hi) in runs {
        if stride.tick() {
            break;
        }
        if let Some(last) = out.last_mut()
            && lo <= last.1
        {
            last.1 = last.1.max(hi);
        } else {
            out.push((lo, hi));
        }
    }
    out
}
impl<'c, 'p> Relations<'c, 'p> {
    pub(super) fn new(
        nodes: &BTreeMap<u32, Node>,
        bodies: &BTreeMap<u32, Body>,
        work: Rc<Work>,
        checkpoint: &'c Checkpoint<'p>,
    ) -> Self {
        let mut out = Self {
            owners: BTreeMap::new(),
            groups: BTreeMap::new(),
            back: BTreeMap::new(),
            ranges: Vec::new(),
            max_hi: Vec::new(),
            stored_entries: 0,
            nodes: BTreeSet::new(),
            work,
            checkpoint,
        };
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        for (&at, n) in nodes {
            if stride.tick() {
                return out;
            }
            if n.accepted && !n.table {
                out.nodes.insert(at);
            }
        }
        let mut non_calls = BTreeSet::new();
        for (&at, n) in nodes {
            if stride.tick() {
                return out;
            }
            if n.accepted && !n.table && !n.call {
                non_calls.insert(at);
            }
        }
        for (&owner, body) in bodies {
            if stride.tick() || !out.work.relation() {
                return out;
            }
            if !nodes.get(&owner).is_some_and(|n| n.accepted) {
                continue;
            }
            let mut owned = Vec::new();
            let mut strong = Vec::new();
            for run in &body.owners {
                if stride.tick() || !out.work.relation() {
                    return out;
                }
                if !run.tail {
                    owned.push((run.lo, run.hi));
                }
                if !run.weak {
                    strong.push((run.lo, run.hi));
                }
            }
            let owned = merged(owned, checkpoint);
            let strong = merged(strong, checkpoint);
            let (mut a, mut b) = (0, 0);
            let mut inside = Vec::new();
            while a < owned.len() && b < strong.len() {
                if stride.tick() || !out.work.relation() {
                    return out;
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
            // weak instruction exception for a non-call node as well.
            for &at in &non_calls {
                if stride.tick() || !out.work.relation() {
                    return out;
                }
                if body.entry(at, 0x20, checkpoint) && data(&owned, at) {
                    inside.push((at, at.saturating_add(1)));
                }
            }
            let inside = merged(inside, checkpoint);
            let mut ranges = inside.clone();
            let mut instructions = Instructions::default();
            for (&at, &flags) in body.strong.starts.iter().zip(&body.strong.flags) {
                if stride.tick() || !out.work.relation() {
                    return out;
                }
                if flags & 0x10 == 0 {
                    continue;
                }
                let len = flags & 15;
                instructions.starts.push(at);
                instructions.flags.push(len);
                if !out.work.entry(out.stored_entries) {
                    return out;
                }
                out.groups.entry(at).or_default().push((owner, len));
                out.stored_entries += 1;
                if len > 1 {
                    ranges.push((at + 1, at.saturating_add(u32::from(len))));
                }
            }
            let ranges = merged(ranges, checkpoint);
            for &(lo, hi) in &ranges {
                if stride.tick() {
                    return out;
                }
                if !out.work.entry(out.stored_entries) {
                    return out;
                }
                out.ranges.push((lo, hi, owner));
                out.stored_entries += 1;
            }
            out.owners.insert(
                owner,
                Owner {
                    inside,
                    ranges,
                    strong: instructions,
                    conflicts: Vec::new(),
                },
            );
        }
        for (&owner, geometry) in &mut out.owners {
            for (&at, &len) in geometry.strong.starts.iter().zip(&geometry.strong.flags) {
                if stride.tick() || !out.work.relation() {
                    return out;
                }
                for (&bad, _) in out
                    .groups
                    .range(at.saturating_add(1)..at.saturating_add(u32::from(len)))
                {
                    if stride.tick() || !out.work.relation() {
                        return out;
                    }
                    geometry.conflicts.push(bad);
                }
            }
            geometry.conflicts.sort_unstable();
            geometry.conflicts.dedup();
            for &bad in &geometry.conflicts {
                if stride.tick() {
                    return out;
                }
                if !out.work.entry(out.stored_entries) {
                    return out;
                }
                out.back.entry(bad).or_default().push(owner);
                out.stored_entries += 1;
            }
        }
        out.ranges.sort_unstable();
        let mut hi = 0;
        for &(_, end, _) in &out.ranges {
            if stride.tick() {
                break;
            }
            hi = hi.max(end);
            out.max_hi.push(hi);
        }
        out
    }
    pub(super) fn release(self) {
        self.checkpoint.release((
            self.owners,
            self.groups,
            self.back,
            self.ranges,
            self.max_hi,
            self.nodes,
        ));
    }
    pub(super) fn entries(&self) -> usize {
        self.stored_entries
    }
    pub(super) fn cause(&self, owner: u32, target: u32) -> Option<Reason> {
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
            if self.groups[&bad]
                .binary_search_by_key(&target, |&(owner, _)| owner)
                .is_ok()
            {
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
            for &(target, _) in &self.groups[bad] {
                if stride.tick() || !self.work.relation() {
                    return;
                }
                if target != owner && within.contains(&target) {
                    result.insert(target);
                }
            }
        }
    }
}
impl Graph for Relations<'_, '_> {
    fn keys(&self) -> Vec<u32> {
        let mut result = Vec::new();
        let mut stride = self.checkpoint.stride(cancel::PER_ITEM);
        for (&owner, geometry) in &self.owners {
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
        if let Some(geometry) = self.owners.get(&owner) {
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
        let mut i = self.ranges.partition_point(|&(lo, _, _)| lo <= target);
        while i > 0 {
            i -= 1;
            if self.max_hi.get(i).is_none_or(|&hi| hi <= target) {
                break;
            }
            if stride.tick() || !self.work.relation() {
                break;
            }
            let (_, hi, owner) = self.ranges[i];
            if owner != target && target < hi {
                result.insert(owner);
            }
        }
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
                        if owner != target {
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
fn source<G: Graph>(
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
    let mut stride = checkpoint.stride(cancel::PER_ITEM);
    let mut remaining = BTreeSet::new();
    for &at in live {
        if stride.tick() {
            break;
        }
        remaining.insert(at);
    }
    let (mut incoming, edges) = graph.counts(live);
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
