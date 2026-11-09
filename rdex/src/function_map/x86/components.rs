//! Sparse weak-component plans. Isolated live candidates never enter the
//! adjacency: they have no decisions or SCC cost. Their count still contributes
//! to the ORIGINAL global allowance. Cache storage is at most O(live): a denser
//! graph uses the unchanged full pass, without retaining a partial index.
//! Dependencies: a changed candidate affects its outgoing edges, old incoming
//! owners and current incoming owners. New immutable bodies expose overlaps to
//! that new owner; both directions are covered by the incoming join. Component
//! signatures include all edges and table bits, so merges, removals and ties
//! replace exactly their affected plans. Unchanged components retain the plan.
use super::*;
type Signature = Vec<(u32, bool, Vec<u32>)>;
/// What one live node holds here at the worst instant (C1b part 2; the
/// rules are in `x86.rs`) that the cache does not count when it is made
/// (C1c part 3): its element of the affected, seen and members sets and its
/// rows on the component search's stack (its own, and one per edge, at most
/// one edge per live node while the cache is kept); its plan's place in the
/// merge (a reference, a position and a head in the ready or cyclic set)
/// and its demotion in the merged answer; and (C1d) the lists the update
/// asks the graph for (`relations::ASKED_NODE_BYTES`). Everything the cache
/// keeps, and what a plan holds while it is made, is counted when it is
/// made (`Components::held`, through `Graph::components`), not per node: a
/// dense image keeps none of it.
pub(super) const NODE_BYTES: u64 = 3 * btree_more(4, 0)
    + 3 * vec_unit(4)
    + 2 * vec_unit(8)
    + btree_more(16, 0)
    + btree_more(4, 4)
    + relations::ASKED_NODE_BYTES;
/// A key of `forward` or `reverse` (C1c part 3): its element of the map
/// and its set's first node.
const KEY_BYTES: u64 = btree_more(4, std::mem::size_of::<BTreeSet<u32>>()) + btree_first(4, 0);
/// An edge: its element of its owner's set in `forward` and of its target's
/// in `reverse`.
const EDGE_BYTES: u64 = 2 * btree_more(4, 0);
/// An owner outside `live`: its element of `outside`.
const OUTSIDE_BYTES: u64 = btree_more(4, std::mem::size_of::<usize>());
/// Each map's first node, held once anything is: `forward`, `reverse`,
/// `outside` and `plans`.
const MAPS_BYTES: u64 = 3 * btree_first(4, std::mem::size_of::<BTreeSet<u32>>())
    + btree_first(
        std::mem::size_of::<Signature>(),
        std::mem::size_of::<Plan>(),
    );
/// What the cache's adjacency holds with `keys` keys, `edges` edges and
/// `outside` outside owners.
fn adjacency_bytes(keys: usize, edges: usize, outside: usize) -> u64 {
    let maps = if keys + outside == 0 { 0 } else { MAPS_BYTES };
    keys as u64 * KEY_BYTES + edges as u64 * EDGE_BYTES + outside as u64 * OUTSIDE_BYTES + maps
}
/// What a component's plan keeps (C1c part 3): its element of `plans`, its
/// signature (a 32-byte row per member, and each member's target list as a
/// block), its steps (a doubling list, at most one per member) and its
/// demotions (at most one per member).
fn plan_bytes(members: usize, lists: u64) -> u64 {
    btree_more(
        std::mem::size_of::<Signature>(),
        std::mem::size_of::<Plan>(),
    ) + heap_block(members * std::mem::size_of::<(u32, bool, Vec<u32>)>())
        + lists
        + members as u64 * vec_unit(std::mem::size_of::<Step>())
        + btree_first(4, 4)
        + members as u64 * btree_more(4, 4)
}
/// What making a plan of `members` members and `edges` edges holds beside
/// it, freed once it is made (C1c part 3; C1d: from the component's own
/// edge count, which a locally dense component in a sparse graph makes far
/// more than one per member):
/// - per member: its key in the copied adjacency; its key and first block
///   in the plan's reverse adjacency; its places in the remaining, ready
///   and surviving sets and its count; its row in a removal list; and, in
///   the plan's cycle search, its key, its places in the seen set and the
///   component map, its finish order, its component's lowest start and
///   incoming flag (the search's DFS stacks are counted as they grow,
///   `Held::Selection`);
/// - per edge: its element in the copied adjacency, its row in the reverse
///   adjacency's doubling list, and its row in each of the at most three
///   lists asked for at once (a member's targets, those still remaining and
///   its removal list; or an incoming list and its filtered copy), each at
///   most a member's edges.
fn plan_scratch(members: usize, edges: usize) -> u64 {
    members as u64
        * (KEY_BYTES
            + btree_more(4, std::mem::size_of::<Vec<u32>>())
            + heap_block(16)
            + 4 * btree_more(4, 0)
            + 2 * btree_more(4, std::mem::size_of::<usize>())
            + 4 * vec_unit(4)
            + vec_unit(1))
        + edges as u64 * (btree_more(4, 0) + 4 * vec_unit(4))
        + MAPS_BYTES
}
#[derive(Default)]
pub(super) struct Components {
    forward: BTreeMap<u32, BTreeSet<u32>>,
    reverse: BTreeMap<u32, BTreeSet<u32>>,
    /// E as the full pass counts it (`Graph::counts`): the targets of every
    /// graph key, live or not. Both density tests read this one count.
    edges: usize,
    /// Edge counts of owners outside `live`, which keep no adjacency here.
    /// The containment graph's keys are its active owners, which are the
    /// live ones, so this is empty in discovery; a test graph may differ.
    outside: BTreeMap<u32, usize>,
    valid: bool,
    plans: BTreeMap<Signature, Plan>,
    /// Edges kept in `forward` (and so in `reverse`).
    stored: usize,
    /// What the plans held hold (`Plan::bytes`, summed), the old ones
    /// beside the current ones while a selection replaces them.
    plans_held: u64,
    /// The last complete selection had E > live. A dense round runs the full
    /// pass, whose own `counts` already yields E: no key scan or partial
    /// adjacency is paid to learn that it is still dense. Only the transition
    /// back to E <= live rebuilds the sparse index from the keys.
    dense: bool,
}
#[derive(Clone)]
struct Step {
    owner: u32,
    cycle: bool,
    term: u64,
}
struct Plan {
    steps: Vec<Step>,
    demoted: BTreeMap<u32, u32>,
    cycles: usize,
    /// What it keeps, as counted when it was made (`plan_bytes`).
    bytes: u64,
}
/// One component's adjacency, as its plan reads it. Its cycle search's DFS
/// stacks are counted through the containment graph it was taken from
/// (`outer`, C1d), as a full pass's are.
struct Sparse<'a, G: Graph> {
    forward: &'a BTreeMap<u32, BTreeSet<u32>>,
    reverse: BTreeMap<u32, Vec<u32>>,
    outer: &'a G,
}
impl<'a, G: Graph> Sparse<'a, G> {
    fn new(forward: &'a BTreeMap<u32, BTreeSet<u32>>, outer: &'a G) -> Self {
        let mut reverse = BTreeMap::<u32, Vec<u32>>::new();
        for (&owner, targets) in forward {
            for &target in targets {
                reverse.entry(target).or_default().push(owner);
            }
        }
        Self {
            forward,
            reverse,
            outer,
        }
    }
}
impl<G: Graph> Graph for Sparse<'_, G> {
    fn scratch(&self, bytes: u64) -> bool {
        self.outer.scratch(bytes)
    }
    fn keys(&self) -> Vec<u32> {
        self.forward.keys().copied().collect()
    }
    fn targets(&self, owner: u32) -> Vec<u32> {
        self.forward
            .get(&owner)
            .into_iter()
            .flatten()
            .copied()
            .collect()
    }
    fn incoming(&self, target: u32) -> Vec<u32> {
        self.reverse.get(&target).cloned().unwrap_or_default()
    }
    fn counts(&self, live: &BTreeSet<u32>) -> (BTreeMap<u32, usize>, u64) {
        let mut counts: BTreeMap<_, _> = live.iter().map(|&at| (at, 0)).collect();
        let mut edges = 0;
        for to in self.forward.values() {
            for at in to {
                if let Some(n) = counts.get_mut(at) {
                    *n += 1;
                }
                edges += 1;
            }
        }
        (counts, edges)
    }
}
fn plan<G: Graph>(
    live: &BTreeSet<u32>,
    g: &Sparse<'_, G>,
    tables: &BTreeSet<u32>,
    checkpoint: &Checkpoint<'_>,
) -> Plan {
    let mut remaining = live.clone();
    let (mut incoming, _) = g.counts(live);
    let mut ready: BTreeSet<_> = incoming
        .iter()
        .filter_map(|(&at, &n)| (n == 0).then_some(at))
        .collect();
    let mut steps = Vec::new();
    let mut demoted = BTreeMap::new();
    let mut cycles = 0;
    let mut stride = checkpoint.stride(cancel::PER_ITEM);
    while !remaining.is_empty() && !stride.tick() {
        let (owner, cycle, term) = if let Some(at) = ready.pop_first() {
            if !remaining.contains(&at) {
                continue;
            }
            (at, false, 0)
        } else {
            // Six possible global cycle calls require the full bounded pass.
            // Cache only this fallback marker; never finish an unbounded plan.
            if cycles == 5 {
                cycles = 6;
                break;
            }
            let mut work = u64::MAX;
            let Some(at) = relations::source(&remaining, g, &mut stride, &mut work) else {
                break;
            };
            cycles += 1;
            (at, true, (u64::MAX - work) - 2 * g.forward.len() as u64)
        };
        steps.push(Step { owner, cycle, term });
        let mut remove = vec![owner];
        for target in g.targets_among(owner, &remaining) {
            if target != owner && !tables.contains(&target) {
                demoted.entry(target).or_insert(owner);
                if !s3p2_probe!("m9f") {
                    remove.push(target);
                }
            }
        }
        remove.retain(|at| {
            ready.remove(at);
            remaining.remove(at)
        });
        if remaining.is_empty() {
            break;
        }
        for at in remove {
            for target in g.targets_among(at, &remaining) {
                if let Some(n) = incoming.get_mut(&target) {
                    *n = n.saturating_sub(1);
                    if *n == 0 {
                        ready.insert(target);
                    }
                }
            }
        }
    }
    let survivors: BTreeSet<_> = live
        .iter()
        .filter(|at| !demoted.contains_key(at) && !remaining.contains(at))
        .copied()
        .collect();
    for (&target, owner) in &mut demoted {
        for other in g.incoming_from(target, &survivors) {
            *owner = (*owner).min(other);
        }
    }
    Plan {
        steps,
        demoted,
        cycles,
        bytes: 0,
    }
}
#[cfg(test)]
#[cfg(rdex_x86_lab)]
std::thread_local! {
    /// Under the tests, the selections this thread left to the full pass
    /// after the sparse attempt (C1d2): a test reads it to see that its
    /// input reaches the full pass's per-node sets.
    pub(super) static FALLBACKS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}
/// The one density test: E, counted as `Graph::counts` counts it, exceeds
/// the live candidates. A dense graph runs the unchanged full pass.
fn dense(edges: u64, live: &BTreeSet<u32>) -> bool {
    edges > live.len() as u64
}
impl Components {
    fn clear(&mut self) {
        self.forward.clear();
        self.reverse.clear();
        self.outside.clear();
        self.plans.clear();
        self.edges = 0;
        self.stored = 0;
        self.plans_held = 0;
        self.valid = false;
    }
    /// What the cache holds (C1c part 3): its adjacency and its plans.
    fn held(&self) -> u64 {
        adjacency_bytes(
            self.forward.len() + self.reverse.len(),
            self.stored,
            self.outside.len(),
        ) + self.plans_held
    }
    fn update(
        &mut self,
        live: &BTreeSet<u32>,
        g: &impl Graph,
        changes: &[u32],
        checkpoint: &Checkpoint<'_>,
    ) -> bool {
        let mut affected: BTreeSet<u32> = if self.valid {
            changes.iter().copied().collect()
        } else {
            g.keys().into_iter().collect()
        };
        if self.valid {
            for &at in changes {
                if let Some(owners) = self.reverse.get(&at) {
                    affected.extend(owners);
                }
                affected.extend(g.incoming(at));
            }
        }
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        // Retire every affected owner's old edges first. E only grows while
        // the current edges are added, so whether it crosses the sparse bound
        // does not depend on the order of the affected owners.
        for &owner in &affected {
            if stride.tick() {
                self.clear();
                return false;
            }
            if let Some(old) = self.forward.remove(&owner) {
                self.edges -= old.len();
                self.stored -= old.len();
                for target in old {
                    if let Some(owners) = self.reverse.get_mut(&target) {
                        owners.remove(&owner);
                        if owners.is_empty() {
                            self.reverse.remove(&target);
                        }
                    }
                }
            }
            if let Some(old) = self.outside.remove(&owner) {
                self.edges -= old;
            }
        }
        for owner in affected {
            if stride.tick() {
                self.clear();
                return false;
            }
            // The distinct targets, as the set made of them counts them.
            let mut targets = g.targets(owner);
            targets.sort_unstable();
            targets.dedup();
            self.edges += targets.len();
            if dense(self.edges as u64, live) {
                let complete = g.complete();
                self.clear();
                self.dense = complete;
                return false;
            }
            if targets.is_empty() {
                continue;
            }
            // C1c part 3: the owner's edges within the ceiling, before they
            // are kept: a key, its edges and, at most, a new key per target.
            let n = targets.len();
            let bound = if live.contains(&owner) {
                adjacency_bytes(
                    self.forward.len() + self.reverse.len() + 1 + n,
                    self.stored + n,
                    self.outside.len(),
                )
            } else {
                adjacency_bytes(
                    self.forward.len() + self.reverse.len(),
                    self.stored,
                    self.outside.len() + 1,
                )
            };
            if !g.components(bound + self.plans_held) {
                self.clear();
                return false;
            }
            if !live.contains(&owner) {
                self.outside.insert(owner, n);
                continue;
            }
            let to: BTreeSet<_> = targets.into_iter().collect();
            for &target in &to {
                self.reverse.entry(target).or_default().insert(owner);
            }
            self.stored += to.len();
            self.forward.insert(owner, to);
            g.components(self.held());
        }
        // A relation cut or cancel may have shortened any answer above.
        if !g.complete() || checkpoint.was_cancelled() {
            self.clear();
            return false;
        }
        self.valid = true;
        true
    }
    /// The selection, through the sparse cache when it applies. The plans
    /// it keeps are counted through `g` (`Graph::components`, C1c part 3):
    /// a new one is admitted before it is made, and on return the count is
    /// what is kept.
    pub fn select(
        &mut self,
        live: &BTreeSet<u32>,
        g: &impl Graph,
        tables: &BTreeSet<u32>,
        changes: &[u32],
        checkpoint: &Checkpoint<'_>,
    ) -> relations::Selection {
        // C1d: the full pass runs only once the sparse attempt's own sets,
        // stacks and lists are freed, so the two never hold their per-node
        // scratch at once (the node weight charges the larger, not both).
        let selection = self
            .select_plans(live, g, tables, changes, checkpoint)
            .unwrap_or_else(|| {
                #[cfg(test)]
                #[cfg(rdex_x86_lab)]
                FALLBACKS.with(|n| n.set(n.get() + 1));
                relations::select(live, g, tables, checkpoint)
            });
        // What is kept, a release only (all of it was admitted).
        g.components(self.held());
        selection
    }
    /// The selection through the sparse cache, or `None` where the full
    /// pass decides it (the caller runs it).
    fn select_plans(
        &mut self,
        live: &BTreeSet<u32>,
        g: &impl Graph,
        tables: &BTreeSet<u32>,
        changes: &[u32],
        checkpoint: &Checkpoint<'_>,
    ) -> Option<relations::Selection> {
        if self.dense {
            let counts = g.counts(live);
            if !g.complete() || checkpoint.was_cancelled() {
                self.dense = false;
                return Some(relations::select_counted(
                    live, g, tables, checkpoint, counts,
                ));
            }
            if dense(counts.1, live) {
                return Some(relations::select_counted(
                    live, g, tables, checkpoint, counts,
                ));
            }
            // Sparse again: the index is empty and invalid, so the update
            // below rebuilds it from the keys once.
            self.dense = false;
        }
        if !self.update(live, g, changes, checkpoint) {
            return None;
        }
        let mut seen = BTreeSet::new();
        let mut current = BTreeMap::new();
        let mut old = std::mem::take(&mut self.plans);
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        for &root in self.forward.keys() {
            if seen.contains(&root) {
                continue;
            }
            let mut members = BTreeSet::new();
            let mut stack = vec![root];
            while let Some(at) = stack.pop() {
                if stride.tick() {
                    self.clear();
                    return None;
                }
                if !seen.insert(at) {
                    continue;
                }
                members.insert(at);
                stack.extend(self.forward.get(&at).into_iter().flatten().copied());
                stack.extend(self.reverse.get(&at).into_iter().flatten().copied());
            }
            // C1c part 3: the component's signature and, when it has no
            // plan yet, its plan and what making it holds, within the
            // ceiling before any of it is made; refused, a named cut. C1d:
            // what making it holds follows its edges, counted here.
            let (lists, edge_count) = members.iter().fold((0u64, 0usize), |(lists, n), at| {
                self.forward.get(at).map_or((lists, n), |to| {
                    (
                        lists + heap_block(to.len() * std::mem::size_of::<u32>()),
                        n + to.len(),
                    )
                })
            });
            let bytes = plan_bytes(members.len(), lists);
            if !g.components(self.held() + bytes + plan_scratch(members.len(), edge_count)) {
                self.clear();
                return None;
            }
            let signature: Vec<_> = members
                .iter()
                .map(|&at| {
                    (
                        at,
                        tables.contains(&at),
                        self.forward
                            .get(&at)
                            .into_iter()
                            .flatten()
                            .copied()
                            .collect::<Vec<_>>(),
                    )
                })
                .collect();
            let p = match old.remove(&signature) {
                Some(p) => p,
                None => {
                    let edges: BTreeMap<_, _> = members
                        .iter()
                        .filter_map(|&at| self.forward.get(&at).map(|to| (at, to.clone())))
                        .collect();
                    let mut made = plan(&members, &Sparse::new(&edges, g), tables, checkpoint);
                    made.bytes = bytes;
                    self.plans_held += bytes;
                    made
                }
            };
            current.insert(signature, p);
            // What making it held is freed.
            g.components(self.held());
        }
        // A plan built under cancellation may be a prefix: never store it.
        if checkpoint.was_cancelled() || !g.complete() {
            self.clear();
            return None;
        }
        // The old plans not kept are freed.
        self.plans_held = current.values().map(|p| p.bytes).sum();
        self.plans = current;
        let cycles: usize = self.plans.values().map(|p| p.cycles).sum();
        // One full SCC call costs at most 6(V+E); at most five cannot exhaust
        // 32(V+E+1). Any possibly binding case runs the original ordered pass.
        if cycles > 5 {
            return None;
        }
        let plans: Vec<_> = self.plans.values().collect();
        let mut positions = vec![0usize; plans.len()];
        let mut used = 0u64;
        let mut ready = BTreeSet::new();
        let mut cyclic = BTreeSet::new();
        let mut terms = 0u64;
        for (id, p) in plans.iter().enumerate() {
            if let Some(s) = p.steps.first() {
                if s.cycle {
                    cyclic.insert((s.owner, id));
                    terms += s.term;
                } else {
                    ready.insert((s.owner, id));
                }
            }
        }
        // Merge one head per component. No O(components) rescan per pick.
        while !ready.is_empty() || !cyclic.is_empty() {
            if stride.tick() {
                self.clear();
                return None;
            }
            let id = if let Some((_, id)) = ready.pop_first() {
                id
            } else {
                used += 2 * self.forward.len() as u64 + terms;
                // Unreachable panic: the loop runs while either set is
                // nonempty, and `ready` was found empty just above.
                let (_, id) = cyclic.pop_first().expect("nonempty component heads");
                terms -= plans[id].steps[positions[id]].term;
                id
            };
            positions[id] += 1;
            if let Some(s) = plans[id].steps.get(positions[id]) {
                if s.cycle {
                    cyclic.insert((s.owner, id));
                    terms += s.term;
                } else {
                    ready.insert((s.owner, id));
                }
            }
        }
        let limit = (live.len() as u64 + self.edges as u64 + 1)
            .saturating_mul(32)
            .saturating_mul(g.scc_scale());
        debug_assert!(used < limit);
        Some(relations::Selection {
            demoted: plans
                .iter()
                .flat_map(|p| p.demoted.iter().map(|(&at, &owner)| (at, owner)))
                .collect(),
            cycles,
            pending: BTreeSet::new(),
            scc_used: used,
            scc_limit: limit,
        })
    }
}

#[cfg(test)]
#[cfg(rdex_x86_lab)]
mod tests {
    use super::*;
    fn same(
        live: &BTreeSet<u32>,
        g: &BTreeMap<u32, BTreeSet<u32>>,
        tables: &BTreeSet<u32>,
        cache: &mut Components,
        changes: &[u32],
    ) -> relations::Selection {
        let checkpoint = Checkpoint::never();
        let actual = cache.select(live, g, tables, changes, &checkpoint);
        let expected = validation::frozen_selection(live, g, tables, &checkpoint);
        assert_eq!(
            (
                &actual.demoted,
                actual.cycles,
                &actual.pending,
                actual.scc_used,
                actual.scc_limit
            ),
            (
                &expected.demoted,
                expected.cycles,
                &expected.pending,
                expected.scc_used,
                expected.scc_limit
            )
        );
        actual
    }
    #[test]
    fn ties_and_later_component_merge_keep_global_picks_and_charges() {
        let mut g: BTreeMap<u32, BTreeSet<u32>> = [
            (10, [40].into()),
            (40, [10].into()),
            (20, [30].into()),
            (30, [20].into()),
        ]
        .into();
        let live = [5, 10, 20, 30, 40, 50].into();
        let tables = BTreeSet::new();
        let mut cache = Components::default();
        let first = same(&live, &g, &tables, &mut cache, &[]);
        assert_eq!(first.cycles, 2);
        same(&live, &g, &tables, &mut cache, &[]); // retained component plans
        g.get_mut(&40).unwrap().insert(20);
        same(&live, &g, &tables, &mut cache, &[40, 20]);
        g.get_mut(&20).unwrap().insert(10);
        same(&live, &g, &tables, &mut cache, &[20, 10]);
        // Removal splits the component and invalidates its old predecessor.
        g.get_mut(&40).unwrap().remove(&20);
        same(&live, &g, &tables, &mut cache, &[40, 20]);
    }
    #[test]
    fn sparse_component_replays_match_frozen_global_order_for_256_graphs() {
        let live: BTreeSet<_> = (0..40).collect();
        for seed in 1u64..=256 {
            let mut state = seed;
            let mut g = BTreeMap::<u32, BTreeSet<u32>>::new();
            let mut tables = BTreeSet::new();
            for at in 0..8 {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                if state >> 62 == 0 {
                    tables.insert(at);
                }
                for target in 0..8 {
                    state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                    if at != target && state >> 61 == 0 {
                        g.entry(at).or_default().insert(target);
                    }
                }
            }
            let mut cache = Components::default();
            same(&live, &g, &tables, &mut cache, &[]);
            g.entry(0).or_default().insert(7);
            tables.insert(7);
            same(&live, &g, &tables, &mut cache, &[0, 7]);
            same(&live, &g, &tables, &mut cache, &[]);
        }
    }
    #[test]
    fn large_sparse_ring_and_finished_dags_keep_exact_global_charges() {
        let mut ring = BTreeMap::<u32, BTreeSet<u32>>::new();
        for at in 0..2048 {
            ring.insert(at, [(at + 1) % 2048].into());
        }
        let live = ring.keys().copied().collect();
        let out = same(
            &live,
            &ring,
            &BTreeSet::new(),
            &mut Components::default(),
            &[],
        );
        assert_eq!(out.cycles, 1);
        let mut g = BTreeMap::<u32, BTreeSet<u32>>::new();
        for n in 0..512 {
            g.insert(n * 2, [n * 2 + 1].into());
        }
        for at in 2000..2003 {
            g.insert(at, [2000 + (at + 1 - 2000) % 3].into());
        }
        let live = g
            .iter()
            .flat_map(|(&at, to)| std::iter::once(at).chain(to.iter().copied()))
            .collect();
        let out = same(&live, &g, &BTreeSet::new(), &mut Components::default(), &[]);
        assert_eq!(out.cycles, 1);
        // Both key scans still include every already finished DAG component.
        assert!(out.scc_used > 2 * 512);
    }
    /// A graph whose answers stop after `left` queries, as under a relation
    /// cut. `keys` calls are counted to see a full key scan.
    struct Shortened<'a> {
        g: &'a BTreeMap<u32, BTreeSet<u32>>,
        left: Cell<usize>,
        cut: Cell<bool>,
        keys: Cell<usize>,
    }
    impl<'a> Shortened<'a> {
        fn new(g: &'a BTreeMap<u32, BTreeSet<u32>>, left: usize) -> Self {
            Self {
                g,
                left: Cell::new(left),
                cut: Cell::new(false),
                keys: Cell::new(0),
            }
        }
        fn take(&self) -> bool {
            if self.left.get() == 0 {
                self.cut.set(true);
                return false;
            }
            self.left.set(self.left.get() - 1);
            true
        }
    }
    impl Graph for Shortened<'_> {
        fn keys(&self) -> Vec<u32> {
            self.keys.set(self.keys.get() + 1);
            if self.take() {
                Graph::keys(self.g)
            } else {
                Vec::new()
            }
        }
        fn targets(&self, owner: u32) -> Vec<u32> {
            if self.take() {
                Graph::targets(self.g, owner)
            } else {
                Vec::new()
            }
        }
        fn incoming(&self, target: u32) -> Vec<u32> {
            if self.take() {
                Graph::incoming(self.g, target)
            } else {
                Vec::new()
            }
        }
        fn counts(&self, live: &BTreeSet<u32>) -> (BTreeMap<u32, usize>, u64) {
            if self.take() {
                Graph::counts(self.g, live)
            } else {
                (BTreeMap::new(), 0)
            }
        }
        fn complete(&self) -> bool {
            !self.cut.get()
        }
    }
    fn pairs() -> (BTreeMap<u32, BTreeSet<u32>>, BTreeSet<u32>) {
        let g: BTreeMap<u32, BTreeSet<u32>> = [
            (10, [11].into()),
            (11, [10].into()),
            (20, [21].into()),
            (30, [31].into()),
            (31, [30].into()),
        ]
        .into();
        (g, (5..40).collect())
    }
    /// Ruling r6-3: a relation cut anywhere inside `update` leaves the cache
    /// invalid and empty, whether it started empty or valid.
    #[test]
    fn a_relation_cut_inside_update_never_validates_the_cache() {
        let (g, live) = pairs();
        let tables = BTreeSet::new();
        let checkpoint = Checkpoint::never();
        let mut cuts = 0;
        for left in 0..64 {
            let mut cache = Components::default();
            let graph = Shortened::new(&g, left);
            cache.select(&live, &graph, &tables, &[], &checkpoint);
            if !graph.complete() {
                cuts += 1;
                assert!(!cache.valid && cache.plans.is_empty() && cache.forward.is_empty());
            }
            let mut cache = Components::default();
            same(&live, &g, &tables, &mut cache, &[]);
            assert!(cache.valid);
            let graph = Shortened::new(&g, left);
            cache.select(&live, &graph, &tables, &[10, 20], &checkpoint);
            if !graph.complete() {
                cuts += 1;
                assert!(!cache.valid && cache.plans.is_empty() && cache.forward.is_empty());
            }
        }
        assert!(cuts > 2, "the sweep must cut inside update");
    }
    /// Ruling r6-3: no component plan is stored by a cancelled selection.
    #[test]
    fn a_cancelled_selection_stores_no_component_plan() {
        let (g, live) = pairs();
        let probe: crate::cancel::CancelProbe = std::sync::Arc::new(|| true);
        let checkpoint = Checkpoint::new(Some(&probe));
        assert!(checkpoint.poll());
        let mut cache = Components::default();
        cache.select(&live, &g, &BTreeSet::new(), &[], &checkpoint);
        assert!(!cache.valid && cache.plans.is_empty() && cache.forward.is_empty());
    }
    /// Ruling r6-1: a dense graph is detected from the full pass's own edge
    /// count after the first round, without another key scan.
    #[test]
    fn a_dense_graph_pays_no_key_scan_after_its_first_round() {
        let mut g = BTreeMap::<u32, BTreeSet<u32>>::new();
        g.insert(0, (1..=10).collect());
        g.insert(1, (2..=10).collect());
        let live: BTreeSet<_> = (0..=10).collect();
        let tables = BTreeSet::new();
        let checkpoint = Checkpoint::never();
        let mut cache = Components::default();
        let graph = Shortened::new(&g, usize::MAX);
        for round in 0..4 {
            let actual = cache.select(&live, &graph, &tables, &[1], &checkpoint);
            let expected = validation::frozen_selection(&live, &g, &tables, &checkpoint);
            assert_eq!(
                (
                    &actual.demoted,
                    actual.cycles,
                    actual.scc_used,
                    actual.scc_limit
                ),
                (
                    &expected.demoted,
                    expected.cycles,
                    expected.scc_used,
                    expected.scc_limit
                ),
                "round {round}"
            );
            assert!(cache.dense && !cache.valid);
        }
        assert_eq!(graph.keys.get(), 1, "only the first round scans the keys");
        // Becoming sparse rebuilds the index once and is exact again.
        g.remove(&1);
        g.insert(0, [1].into());
        same(&live, &g, &tables, &mut cache, &[0, 1]);
        assert!(!cache.dense && cache.valid);
    }
    /// Ruling r6-1: the density test sees the final edge count, not a
    /// transient sum that depends on which affected owner comes first.
    #[test]
    fn the_density_test_does_not_depend_on_owner_order() {
        let mut g = BTreeMap::<u32, BTreeSet<u32>>::new();
        g.insert(2, (3..=10).collect());
        let live: BTreeSet<_> = (0..=10).collect();
        let tables = BTreeSet::new();
        let mut cache = Components::default();
        same(&live, &g, &tables, &mut cache, &[]);
        assert!(cache.valid);
        g.remove(&2);
        g.insert(1, (3..=10).collect());
        same(&live, &g, &tables, &mut cache, &[1, 2]);
        assert!(
            cache.valid && !cache.dense,
            "eight edges never exceed eleven nodes"
        );
    }
    /// Review L7: the sparse index's density test and the dense round's
    /// test read one count, E as the full pass counts it, so an owner
    /// outside the live set still counts, and the sparse allowance is the
    /// full pass's.
    #[test]
    fn both_density_tests_read_the_full_pass_edge_count() {
        let mut g = BTreeMap::<u32, BTreeSet<u32>>::new();
        g.insert(2, (3..=10).collect());
        g.insert(20, (3..=6).collect());
        let live: BTreeSet<_> = (0..=10).collect();
        let tables = BTreeSet::new();
        let mut cache = Components::default();
        same(&live, &g, &tables, &mut cache, &[]);
        assert!(
            cache.dense && !cache.valid,
            "twelve edges exceed eleven nodes"
        );
        g.remove(&20);
        same(&live, &g, &tables, &mut cache, &[20]);
        assert!(!cache.dense && cache.valid, "eight edges do not");
        g.insert(20, (3..=4).collect());
        same(&live, &g, &tables, &mut cache, &[20]);
        assert!(!cache.dense && cache.valid && cache.edges == 10);
    }
    /// A graph that admits everything and keeps the most it was asked to
    /// admit for the components cache and for a selection's scratch.
    struct Asked<'a> {
        g: &'a BTreeMap<u32, BTreeSet<u32>>,
        components: Cell<u64>,
        scratch: Cell<u64>,
    }
    impl Graph for Asked<'_> {
        fn keys(&self) -> Vec<u32> {
            Graph::keys(self.g)
        }
        fn targets(&self, owner: u32) -> Vec<u32> {
            Graph::targets(self.g, owner)
        }
        fn incoming(&self, target: u32) -> Vec<u32> {
            Graph::incoming(self.g, target)
        }
        fn counts(&self, live: &BTreeSet<u32>) -> (BTreeMap<u32, usize>, u64) {
            Graph::counts(self.g, live)
        }
        fn scratch(&self, bytes: u64) -> bool {
            self.scratch.set(self.scratch.get().max(bytes));
            true
        }
        fn components(&self, bytes: u64) -> bool {
            self.components.set(self.components.get().max(bytes));
            true
        }
    }
    /// C1d (Codex P2-3): making a plan is admitted for its component's
    /// edges. A complete component of 1,000 members, 999,000 edges, beside
    /// 999,000 isolated live candidates passes the global sparse test (E
    /// at most the live candidates), so the cache plans it; the admission
    /// beyond what the cache then keeps covers every edge's scratch, where
    /// a charge by members would be about a thousandth of it. Its cycle
    /// search's DFS stacks are asked of the containment graph's scratch.
    #[test]
    fn a_dense_component_in_a_sparse_graph_is_charged_for_its_edges() {
        const MEMBERS: u32 = 1000;
        let g: BTreeMap<u32, BTreeSet<u32>> = (0..MEMBERS)
            .map(|at| (at, (0..MEMBERS).filter(|&to| to != at).collect()))
            .collect();
        let edges = u64::from(MEMBERS * (MEMBERS - 1));
        let live: BTreeSet<u32> = (0..MEMBERS + MEMBERS * (MEMBERS - 1)).collect();
        let graph = Asked {
            g: &g,
            components: Cell::new(0),
            scratch: Cell::new(0),
        };
        let mut cache = Components::default();
        cache.select(&live, &graph, &BTreeSet::new(), &[], &Checkpoint::never());
        assert!(
            cache.valid && !cache.dense,
            "E is at most the live candidates"
        );
        assert!(
            graph.scratch.get() > 0,
            "the plan's cycle search asked nothing of the graph's scratch"
        );
        let making = graph.components.get() - cache.held();
        assert!(
            making >= edges * (btree_more(4, 0) + 4 * vec_unit(4)),
            "making the plan of {edges} edges was admitted for {making} bytes"
        );
    }
    #[test]
    fn possibly_binding_allowance_falls_back_and_cuts_in_second_component() {
        let mut g = BTreeMap::<u32, BTreeSet<u32>>::new();
        // Two weak components. The first has one SCC, the second a chain of
        // 120 SCCs. Each SCC costs a new global call; the cut lies in the latter.
        g.insert(10, [11].into());
        g.insert(11, [10].into());
        for n in 0..120 {
            let at = 1000 + 2 * n;
            g.insert(at, [at + 1].into());
            g.insert(at + 1, [at].into());
            if n + 1 < 120 {
                g.get_mut(&(at + 1)).unwrap().insert(at + 2);
            }
        }
        let mut live: BTreeSet<_> = g.keys().copied().collect();
        live.extend(10000..10250);
        let mut cache = Components::default();
        let out = same(&live, &g, &BTreeSet::new(), &mut cache, &[]);
        assert!(!out.pending.is_empty());
        assert!(!out.pending.contains(&10) && !out.pending.contains(&11));
        assert!(out.pending.iter().all(|&at| at >= 1000));
        assert_eq!(out.scc_used, out.scc_limit);
    }
}
