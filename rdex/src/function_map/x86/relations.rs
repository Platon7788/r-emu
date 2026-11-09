//! Implicit containment graph. Range edges and shared instruction groups keep
//! storage linear in owner geometry and instruction visits, even on nop slides.
use super::bodies::BodyRef;
use super::levels::{self, Chains, Pool, Slice, Spans};
use super::*;
use crate::cancel::SharedStride;

/// Where the index reads walked bodies from, by start address.
pub(super) trait BodySource {
    fn body(&self, at: u32) -> Option<BodyRef<'_>>;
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
}
#[cfg(test)]
#[cfg(rdex_x86_lab)]
impl BodySource for BTreeMap<u32, Body> {
    fn body(&self, at: u32) -> Option<BodyRef<'_>> {
        self.get(&at).map(Body::view)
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
    /// What the SCC allowance `32 * (V + E + 1)` is multiplied by: the
    /// caller's work scale (`Work::scaled`), one for a graph without one.
    fn scc_scale(&self) -> u64 {
        1
    }
    /// The selection's scratch now holds `bytes` (C1c part 3: its DFS
    /// stack, one row per logical edge at most): false, a named cut, when
    /// the retained-bytes ceiling refuses it. A graph without a ceiling
    /// admits everything.
    fn scratch(&self, _bytes: u64) -> bool {
        true
    }
    /// The sparse components cache's plans now hold `bytes` (C1c part 3):
    /// false, a named cut, when the ceiling refuses it.
    fn components(&self, _bytes: u64) -> bool {
        true
    }
}
/// Room for one more row on a DFS stack of `source`, within `graph`'s
/// scratch (C1c part 3): a full stack doubles, its old and new blocks held
/// while it is copied. False when refused.
fn stack_room<G: Graph, T>(graph: &G, stack: &mut Vec<T>) -> bool {
    if stack.len() < stack.capacity() {
        return true;
    }
    let size = std::mem::size_of::<T>();
    let capacity = (stack.capacity() * 2).max(16);
    let old = if stack.capacity() == 0 {
        0
    } else {
        heap_block(stack.capacity() * size)
    };
    let new = heap_block(capacity * size);
    if !graph.scratch(old + new) {
        return false;
    }
    stack.reserve_exact(capacity - stack.len());
    graph.scratch(new)
}
#[cfg(test)]
#[cfg(rdex_x86_lab)]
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
/// An owner's geometry: its arrays are slices of the index's pools (C1c
/// lever 3), not blocks of their own.
struct Owner {
    /// Its inside runs and its ranges, in `runs`.
    inside: Slice,
    ranges: Slice,
    /// Its strong instructions' starts, in `starts`, and their lengths at
    /// the same place of `lens`.
    strong: Slice,
    /// Other owners' strong starts inside this owner's strong instructions,
    /// with their decode entry ids.
    conflicts: BTreeMap<u32, u32>,
}
// The index's weights (C1b part 2; the rules are in `x86.rs`).
/// An owner's record in `owners`: the tree's first element, or a further
/// one. Its arrays are counted with the pools, by capacity.
const OWNER_FIRST: u64 = btree_first(4, std::mem::size_of::<Owner>());
const OWNER_MORE: u64 = btree_more(4, std::mem::size_of::<Owner>());
/// A conflict in its owner's `BTreeMap<u32, u32>`: the map's first, or a
/// further one.
const CONFLICT_FIRST: u64 = btree_first(4, 4);
const CONFLICT_MORE: u64 = btree_more(4, 4);
/// A conflict's reverse link in `back`: a new key (its entry, the set's
/// header inline, and the set's first node), in an empty `back` or not; or
/// a further owner in an existing key's set.
const BACK_KEY_FIRST: u64 =
    btree_first(4, std::mem::size_of::<BTreeSet<u32>>()) + btree_first(4, 0);
const BACK_KEY_MORE: u64 = btree_more(4, std::mem::size_of::<BTreeSet<u32>>()) + btree_first(4, 0);
const BACK_OWNER_MORE: u64 = btree_more(4, 0);
/// The chain-head blocks `(first chunk's capacity, further chunks)`: a
/// 4-byte head per slot, each chunk a heap block (C1c part 1).
fn heads_bytes((first, more): (usize, usize)) -> u64 {
    let first = if first == 0 { 0 } else { heap_block(first * 4) };
    first + more as u64 * heap_block(levels::HEAD_CHUNK * 4)
}
/// The containment index's retained-bytes term (C1 part 2, C1b part 2), as
/// running sums, so each charge is constant time.
#[derive(Default, Clone, Copy)]
struct Charge {
    /// The chain-head arrays, and while they grow, their old buffers too.
    heads: u64,
    /// The rows held, by weight.
    rows: u64,
    /// This sync's staging lists, by capacity; zero between syncs.
    staged: u64,
    /// The owners' pools, by capacity, and while one's first block grows,
    /// its old block too (C1c lever 3).
    pools: u64,
    /// The reused per-owner run buffers, by capacity (C1c part 3): kept
    /// across syncs and rebuilds, freed with the index.
    scratch: u64,
}
impl Charge {
    fn total(&self) -> u64 {
        self.heads + self.rows + self.staged + self.pools + self.scratch
    }
    /// Become `next` when the ceiling admits it (a release always is).
    fn set(&mut self, work: &Work, next: Charge) -> bool {
        if !work.hold(Held::Relations, next.total()) {
            return false;
        }
        *self = next;
        true
    }
    /// Count `more` row bytes when the ceiling admits them.
    fn rows(&mut self, work: &Work, more: u64) -> bool {
        self.set(
            work,
            Charge {
                rows: self.rows + more,
                ..*self
            },
        )
    }
    /// Room for one more element in a sync's staging list.
    fn stage<T: Copy + Send + 'static>(
        &mut self,
        work: &Work,
        checkpoint: &Checkpoint<'_>,
        list: &mut Vec<T>,
    ) -> bool {
        self.stage_room(work, checkpoint, list, 1)
    }
    /// Room for `n` more elements in a sync's staging list: a list without
    /// it doubles, or grows to fit them, only once the ceiling admits its
    /// old and new blocks together, then counts the new one alone.
    fn stage_room<T: Copy + Send + 'static>(
        &mut self,
        work: &Work,
        checkpoint: &Checkpoint<'_>,
        list: &mut Vec<T>,
        n: usize,
    ) -> bool {
        self.list_room(work, checkpoint, list, n, |charge| &mut charge.staged)
    }
    /// Room for `n` more runs in a reused per-owner buffer (C1c part 3), as
    /// `stage_room` makes it, counted in `scratch`.
    fn scratch_room<T: Copy + Send + 'static>(
        &mut self,
        work: &Work,
        checkpoint: &Checkpoint<'_>,
        list: &mut Vec<T>,
        n: usize,
    ) -> bool {
        self.list_room(work, checkpoint, list, n, |charge| &mut charge.scratch)
    }
    /// Room for `n` more elements in `list`, counted in the term `term`
    /// names: the list doubles, or grows to fit them, only once the
    /// ceiling admits its old and new blocks together, then counts the new
    /// one alone. The move of a long list asks (`cancel::grow_under`); false
    /// on a named local cut or a cancel.
    fn list_room<T: Copy + Send + 'static>(
        &mut self,
        work: &Work,
        checkpoint: &Checkpoint<'_>,
        list: &mut Vec<T>,
        n: usize,
        term: impl Fn(&mut Charge) -> &mut u64,
    ) -> bool {
        if list.capacity() - list.len() >= n {
            return true;
        }
        let size = std::mem::size_of::<T>();
        let old = if list.capacity() == 0 {
            0
        } else {
            heap_block(list.capacity() * size)
        };
        let capacity = (list.capacity() * 2).max(list.len() + n).max(4);
        let new = heap_block(capacity * size);
        let mut during = *self;
        *term(&mut during) += new;
        if !self.set(work, during) {
            return false;
        }
        if !cancel::grow_under(list, capacity, checkpoint) {
            return false;
        }
        let mut after = *self;
        *term(&mut after) -= old;
        self.set(work, after)
    }
    /// Room for `n` more items in `pool` (C1c lever 3): a new block, or
    /// the first block doubled in place, held with its old block while it
    /// is copied, only once the ceiling admits it.
    fn pool_room<T: Copy>(&mut self, work: &Work, pool: &mut Pool<T>, n: usize) -> bool {
        let Some((capacity, in_place)) = pool.growth(n) else {
            return true;
        };
        let size = std::mem::size_of::<T>();
        let new = heap_block(capacity * size);
        let old = if in_place {
            heap_block(pool.last_capacity() * size)
        } else {
            0
        };
        let during = Charge {
            pools: self.pools + new,
            ..*self
        };
        if !self.set(work, during) {
            return false;
        }
        pool.grow(n);
        self.set(
            work,
            Charge {
                pools: self.pools - old,
                ..*self
            },
        )
    }
}
/// What a pool holds, from its blocks' capacities: each a heap block.
#[cfg(test)]
#[cfg(rdex_x86_lab)]
fn pool_bytes<T: Copy>(pool: &Pool<T>) -> u64 {
    pool.capacities()
        .into_iter()
        .map(|capacity| heap_block(capacity * std::mem::size_of::<T>()))
        .sum()
}
/// Indexes are owned; only checkpoint and independent work counters are shared.
/// `chains` holds, per decode entry, the owners with a strong instruction
/// starting there. `back[at]` contains owners whose strong span contains that
/// instruction start. Neither index contains owner/target pairs.
pub(super) struct Relations<'c, 'p> {
    #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
    pub(super) linear_calls: Cell<usize>,
    #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
    pub(super) index_calls: Cell<usize>,
    /// The tests' own decode-entry ids, for graphs built without an engine.
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    ids: Decoded,
    owners: BTreeMap<u32, Owner>,
    chains: Chains,
    back: BTreeMap<u32, BTreeSet<u32>>,
    spans: Spans,
    stored_entries: usize,
    /// What the ceiling counts for this index (C1 part 2): the current
    /// index's, with (since X86-H9) the owner-run index and every span a
    /// refresh left behind, which stay stored until the index is released.
    charge: Charge,
    /// Syncs in which a non-call node changed, cumulative: until X86-H9 each
    /// rebuilt every owner's geometry, now each refreshes the owners whose
    /// runs hold a changed node.
    rebuilds: usize,
    /// Reused per-owner run buffers (owned runs; strong runs, then spans;
    /// inside runs), counted in `Charge::scratch` (C1c part 3).
    scratch: [Vec<(u32, u32)>; 3],
    /// The owners' arrays (C1c lever 3): inside runs and ranges in `runs`,
    /// strong starts in `starts` and their lengths at the same places in
    /// `lens`.
    runs: Pool<(u32, u32)>,
    starts: Pool<u32>,
    lens: Pool<u8>,
    nodes: BTreeSet<u32>,
    active: BTreeSet<u32>,
    non_calls: BTreeSet<u32>,
    /// X86-H9: every indexed owner's body runs, `(lo, hi, owner)`, made at
    /// the first non-call change (an image without one never holds it) and
    /// kept with each owner indexed after: it names the owners a changed
    /// non-call discovery lies in, whose inside runs alone can change.
    owner_runs: Option<Spans>,
    /// X86-H9: owners whose geometry a non-call change refreshed. `spans`
    /// still holds their old ranges, so a containment lookup reads such an
    /// owner's current ranges before it answers. What a refresh leaves
    /// behind (the old spans, the old pool slices) is not compacted: it is
    /// counted in the relation entries and the retained bytes, so it grows
    /// at most by the refreshed owners' geometry per round and is held to
    /// both ceilings (a refusal is the named local cut), not to the live
    /// index's size, as the full rebuild was.
    refreshed: BTreeSet<u32>,
    work: Rc<Work>,
    checkpoint: &'c Checkpoint<'p>,
    /// One count for every query on the index: a query is short, a pass makes
    /// millions of them, and a pass's own stride counts a query as one tick.
    queries: SharedStride<'c, 'p>,
}
/// A sync's additions in the order they apply, each once; false on a cancel.
fn order_additions(additions: &mut Vec<levels::Span>, checkpoint: &Checkpoint<'_>) -> bool {
    levels::sort_rows_under(additions, checkpoint)
        && cancel::dedup_by_key_under(additions, |&row| row, checkpoint)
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
/// `merge_in_place` of `runs`, whose first `first.len()` rows are a copy of
/// `first` (X86-NOCF-PERF): when `first` and the rows after it are each
/// ascending, one merge replaces the sort. Equal rows are equal tuples, so
/// the merged rows are the sorted rows, and the join is the same loop; any
/// other input takes `merge_in_place` itself.
fn merge_after_sorted(runs: &mut Vec<(u32, u32)>, first: &[(u32, u32)]) {
    let split = first.len();
    if runs.len() < split
        || runs[..split] != *first
        || !first.is_sorted()
        || !runs[split..].is_sorted()
    {
        merge_in_place(runs);
        return;
    }
    // The first run is read from its copy `first`, the second in place.
    // Writes go up from the start: the write index `i + (j - split)` never
    // passes the second run's next unread row `j`, and once the first run
    // is spent the second's remaining rows are already where they belong.
    let (mut i, mut j) = (0, split);
    while i < split {
        let k = i + (j - split);
        if j < runs.len() && runs[j] < first[i] {
            runs[k] = runs[j];
            j += 1;
        } else {
            runs[k] = first[i];
            i += 1;
        }
    }
    debug_assert!(runs.is_sorted());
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
    #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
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
    #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
    pub(super) fn checkpoint(&self) -> &'c Checkpoint<'p> {
        self.checkpoint
    }
    pub(super) fn empty(work: Rc<Work>, checkpoint: &'c Checkpoint<'p>) -> Self {
        // A new index holds nothing yet (C1 part 2).
        work.hold(Held::Relations, 0);
        Self {
            #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
            linear_calls: Cell::new(0),
            #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
            index_calls: Cell::new(0),
            #[cfg(test)]
            #[cfg(rdex_x86_lab)]
            ids: Decoded::default(),
            owners: BTreeMap::new(),
            chains: Chains::default(),
            back: BTreeMap::new(),
            spans: Spans::default(),
            stored_entries: 0,
            charge: Charge::default(),
            rebuilds: 0,
            scratch: [Vec::new(), Vec::new(), Vec::new()],
            runs: Pool::default(),
            starts: Pool::default(),
            lens: Pool::default(),
            nodes: BTreeSet::new(),
            active: BTreeSet::new(),
            non_calls: BTreeSet::new(),
            owner_runs: None,
            refreshed: BTreeSet::new(),
            work,
            checkpoint,
            queries: checkpoint.shared_stride(cancel::PER_ITEM),
        }
    }
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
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
    #[cfg(rdex_x86_lab)]
    pub(super) fn sync(&mut self, nodes: &impl NodeRows, bodies: &BTreeMap<u32, Body>) {
        let rows: BTreeMap<_, _> = nodes.rows().map(|(&at, n)| (at, n)).collect();
        let changes: Vec<_> = rows.keys().chain(self.active.iter()).copied().collect();
        let mut ids = std::mem::take(&mut self.ids);
        // A walk made and decoded these entries in discovery; marking makes
        // none, and the joins read each one's length from it.
        for body in bodies.values() {
            for (at, flags) in body.view().strong() {
                let id = ids.id(at);
                ids.set_len(id, flags & 15);
            }
        }
        self.sync_diff(
            |at| rows.get(&at).copied(),
            bodies,
            &changes,
            &mut ids,
            false,
        );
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
        profiling: bool,
    ) {
        self.sync_diff(
            |at| nodes.get(&at),
            &Walked { nodes, bodies },
            changes,
            ids,
            profiling,
        );
    }
    fn sync_diff<'n>(
        &mut self,
        node: impl Fn(u32) -> Option<&'n Node>,
        bodies: &impl BodySource,
        changes: &[u32],
        ids: &mut Decoded,
        profiling: bool,
    ) {
        self.sync_rows(node, bodies, changes, ids, profiling);
        // C1b part 2: the staging lists were freed with the sync.
        self.charge.set(
            &self.work,
            Charge {
                staged: 0,
                ..self.charge
            },
        );
    }
    fn sync_rows<'n>(
        &mut self,
        node: impl Fn(u32) -> Option<&'n Node>,
        bodies: &impl BodySource,
        changes: &[u32],
        ids: &mut Decoded,
        profiling: bool,
    ) {
        let checkpoint = self.checkpoint;
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        {
            self.linear_calls.set(0);
            self.index_calls.set(0);
        }
        let input_clock = profiling.then(Instant::now);
        let mut refused = 0u64;
        let mut changed_non_calls = Vec::new();
        let mut candidates = Vec::new();
        for &at in changes {
            if stride.tick() || !self.work.relation() {
                return;
            }
            let n = node(at);
            let accepted = n.is_some_and(|n| n.accepted);
            if profiling && !accepted {
                refused += 1;
            }
            let discovery = n.is_some_and(|n| n.accepted && !n.table);
            let non_call = n.is_some_and(|n| n.accepted && !n.table && !n.call);
            for (set, present) in [(&mut self.active, accepted), (&mut self.nodes, discovery)] {
                if present {
                    set.insert(at);
                } else {
                    set.remove(&at);
                }
            }
            let changed = if non_call {
                self.non_calls.insert(at)
            } else {
                self.non_calls.remove(&at)
            };
            if changed {
                if !self
                    .charge
                    .stage(&self.work, checkpoint, &mut changed_non_calls)
                {
                    return;
                }
                changed_non_calls.push(at);
            }
            if accepted && !self.owners.contains_key(&at) && bodies.body(at).is_some() {
                candidates.push(at);
            }
        }
        if let Some(clock) = input_clock {
            eprintln!(
                "x86 relations inputs: changes={} refused={refused} seconds={:.6}",
                changes.len(),
                clock.elapsed().as_secs_f64()
            );
        }
        // Heavy: a sync's lists hold up to its relation entries, and their
        // free at the sync's end, or at a cut, is a stretch without an ask
        // that grows with them. They settle as they go, before `sync_diff`
        // takes them off the count.
        let mut new_rows = checkpoint.heavy_list(Vec::new());
        let mut new_starts = checkpoint.heavy_list(Vec::new());
        let mut added_ranges = checkpoint.heavy_list(Vec::new());
        let mut added_runs = checkpoint.heavy_list(Vec::new());
        // Non-call weak-entry exceptions are outside S2's DirectCall sources:
        // an owner's inside runs read the non-call discoveries its runs hold,
        // and nothing else of the index does. Until X86-H9 a change rebuilt
        // every owner (a linear rebuild per round on an image whose relocated
        // pointers keep publishing, 13 rounds of 19 on an MSVC SQLite build);
        // now only the owners whose runs hold a changed one are refreshed.
        if !changed_non_calls.is_empty() {
            self.rebuilds += 1;
            if !self.refresh_non_call_owners(
                bodies,
                &changed_non_calls,
                &mut stride,
                &mut added_ranges,
            ) {
                return;
            }
        }
        if !levels::sort_dedup_ids_under(&mut candidates, checkpoint) {
            return;
        }
        // C1c part 1: a head for every decode entry, made once per sync
        // before any row links (the cache makes no entry during a sync).
        if !candidates.is_empty() && !self.grow_heads(ids.len()) {
            return;
        }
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
            let Some([owned, strong, inside]) = self.inside_runs(&body, &mut stride) else {
                return;
            };
            // The rows this owner links: its strong instructions (a test
            // fixture's own strong subset may hold a weak one).
            let linked = body
                .strong()
                .filter(|&(_, flags)| flags & 0x10 != 0)
                .count();
            // `strong` is free again: it collects the spans before merging,
            // the inside runs and one per strong instruction.
            let mut spans = strong;
            spans.clear();
            if !self
                .charge
                .scratch_room(&self.work, checkpoint, &mut spans, inside.len() + linked)
            {
                return;
            }
            spans.extend_from_slice(&inside);
            // C1 part 2: the owner's record, before anything of it is made.
            // C1c part 1: its chain rows and their room in the staging lists
            // too, in one charge per owner, so a bound that binds cuts before
            // the owner rather than inside it. C1c lever 3: its inside runs
            // and strong copy go to the pools, whose room is made first.
            let record = if self.owners.is_empty() {
                OWNER_FIRST
            } else {
                OWNER_MORE
            };
            let more = record + linked as u64 * CHAIN_BYTES;
            if (linked != 0 && !self.work.entry(self.stored_entries + linked - 1))
                || !self.charge.rows(&self.work, more)
                || !self
                    .charge
                    .stage_room(&self.work, checkpoint, &mut new_rows, linked)
                || !self
                    .charge
                    .stage_room(&self.work, checkpoint, &mut new_starts, linked)
                || !self
                    .charge
                    .pool_room(&self.work, &mut self.runs, inside.len())
                || !self.charge.pool_room(&self.work, &mut self.starts, linked)
                || !self.charge.pool_room(&self.work, &mut self.lens, linked)
            {
                return;
            }
            let inside_slice = self.runs.push(&inside);
            let strong_start = self.starts.open();
            debug_assert_eq!(strong_start, self.lens.open());
            for (at, flags) in body.strong() {
                if stride.tick() || !self.work.relation() {
                    return;
                }
                if flags & 0x10 == 0 {
                    continue;
                }
                let len = flags & 15;
                self.starts.push_item(at);
                self.lens.push_item(len);
                // Linked at once: the joins below read every row of this
                // round, and a start no owner held before is a new start.
                let Some((id, fresh)) = self
                    .work
                    .found(ids.mark_strong(at), Invariant::StrongStartEntry)
                else {
                    return;
                };
                self.chains.link(id, owner);
                if fresh {
                    new_starts.push((at, id));
                }
                new_rows.push((at, owner, len));
                self.stored_entries += 1;
                if len > 1 {
                    spans.push((at + 1, at.saturating_add(u32::from(len))));
                }
            }
            let strong = self.starts.close(strong_start);
            debug_assert_eq!(strong, self.lens.close(strong_start));
            merge_after_sorted(&mut spans, &inside);
            // Each span is counted before its copy is made (C1b part 2), all
            // of an owner's in one charge (C1c part 1), its range copy in the
            // pool (C1c lever 3).
            let n = spans.len();
            if n != 0
                && (!self.work.entry(self.stored_entries + n - 1)
                    || !self.charge.rows(&self.work, n as u64 * SPAN_BYTES)
                    || !self
                        .charge
                        .stage_room(&self.work, checkpoint, &mut added_ranges, n)
                    || !self.charge.pool_room(&self.work, &mut self.runs, n))
            {
                return;
            }
            for &(lo, hi) in &spans {
                if stride.tick() {
                    return;
                }
                added_ranges.push((lo, hi, owner));
                self.stored_entries += 1;
            }
            let ranges = self.runs.push(&spans);
            self.scratch = [owned, spans, inside];
            if self.owner_runs.is_some() {
                let n = body.owners.len();
                if n != 0
                    && (!self.work.entry(self.stored_entries + n - 1)
                        || !self.charge.rows(&self.work, n as u64 * SPAN_BYTES)
                        || !self
                            .charge
                            .stage_room(&self.work, checkpoint, &mut added_runs, n))
                {
                    return;
                }
                for run in body.owners {
                    added_runs.push((run.lo, run.hi, owner));
                    self.stored_entries += 1;
                }
            }
            self.owners.insert(
                owner,
                Owner {
                    inside: inside_slice,
                    ranges,
                    strong,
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
        let mut additions = checkpoint.heavy_list(Vec::new());
        let reserve = |work: &Work, stored: usize, staged: usize| {
            // Reserve both the staged pair and its eventual retained copy
            // before growing this temporary join output.
            work.entry(
                stored
                    .saturating_add(staged.saturating_mul(2))
                    .saturating_add(1),
            )
        };
        for &(at, owner, len) in new_rows.iter() {
            if stride.tick() || !self.work.relation() {
                return;
            }
            let lo = at.saturating_add(1);
            let mut mask = ids.strong_window(lo, at.saturating_add(u32::from(len)));
            while mask != 0 {
                let inner = lo + mask.trailing_zeros();
                mask &= mask - 1;
                // Only a start with an entry is marked (`mark_strong`).
                let Some(id) = self.work.found(ids.find(inner), Invariant::InnerStartEntry) else {
                    return;
                };
                if stride.tick() || !self.work.relation() {
                    return;
                }
                if !reserve(&self.work, self.stored_entries, additions.len())
                    || !self.charge.stage(&self.work, checkpoint, &mut additions)
                {
                    return;
                }
                additions.push((owner, inner, id as u32));
            }
        }
        for &(bad, bad_id) in new_starts.iter() {
            if stride.tick() || !self.work.relation() {
                return;
            }
            let lo = bad.saturating_sub(14);
            let mut mask = ids.strong_window(lo, bad);
            while mask != 0 {
                let before = lo + mask.trailing_zeros();
                mask &= mask - 1;
                // The instruction's length is its decode entry's (C1c part
                // 1): every marked start was walked, so it was decoded.
                let Some((id, len)) = self.work.found(
                    ids.find(before)
                        .and_then(|id| ids.known(id).map(|facts| (id, facts.len()))),
                    Invariant::OuterStartEntry,
                ) else {
                    return;
                };
                if bad >= before.saturating_add(len as u32) {
                    continue;
                }
                let (work, stored, charge) = (&self.work, self.stored_entries, &mut self.charge);
                let scanned = self.chains.owners(id, |owner| {
                    if stride.tick()
                        || !work.relation()
                        || !reserve(work, stored, additions.len())
                        || !charge.stage(work, checkpoint, &mut additions)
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
        if !order_additions(&mut additions, checkpoint) {
            return;
        }
        for &(owner, bad, bad_id) in additions.iter() {
            if stride.tick() || !self.work.relation() {
                return;
            }
            // An addition's owner is a new owner, indexed above, or one
            // found on a chain, which only indexed owners join.
            let Some(geometry) = self
                .work
                .found(self.owners.get_mut(&owner), Invariant::IndexedOwner)
            else {
                return;
            };
            let conflicts = &mut geometry.conflicts;
            // C1b part 2: what the conflict adds to its owner's map and to
            // `back`, each as its tree's first element or a further one.
            let mine = if conflicts.is_empty() {
                CONFLICT_FIRST
            } else {
                CONFLICT_MORE
            };
            if let std::collections::btree_map::Entry::Vacant(slot) = conflicts.entry(bad) {
                let link = if self.back.contains_key(&bad) {
                    BACK_OWNER_MORE
                } else if self.back.is_empty() {
                    BACK_KEY_FIRST
                } else {
                    BACK_KEY_MORE
                };
                if !self.work.entry(self.stored_entries)
                    || !self.charge.rows(&self.work, mine + link)
                {
                    return;
                }
                self.stored_entries += 1;
                slot.insert(bad_id);
                self.back.entry(bad).or_default().insert(owner);
            }
        }
        // Nothing reads it past here, and the span merges below are the
        // sync's largest lists: they need not stand on top of it. It stays
        // counted until the sync's end, as its room was.
        drop(additions);
        if !levels::sort_rows_under(&mut added_ranges, checkpoint)
            || !self.spans.add(&added_ranges, checkpoint)
        {
            return;
        }
        if let Some(runs) = self.owner_runs.as_mut()
            && levels::sort_rows_under(&mut added_runs, checkpoint)
        {
            // The sync's last work: a cancel here is answered by the next ask.
            runs.add(&added_runs, checkpoint);
        }
    }
    /// X86-H9: after the non-call set changed at `changed`, recompute the
    /// inside runs and ranges of every indexed owner whose body runs hold one
    /// of them (tombstones too, so a reactivated owner answers as a fresh
    /// one would); no other owner's geometry reads the set. The run index is
    /// made at the first call. A refreshed owner's new ranges go to `added`
    /// for `spans`, where its old ones stay, counted, and are filtered by
    /// `incoming`. False on a named local cut or a cancel.
    fn refresh_non_call_owners(
        &mut self,
        bodies: &impl BodySource,
        changed: &[u32],
        stride: &mut Stride<'_, '_>,
        added: &mut Vec<(u32, u32, u32)>,
    ) -> bool {
        let checkpoint = self.checkpoint;
        if self.owner_runs.is_none() {
            let mut rows = checkpoint.heavy_list(Vec::new());
            let owners: Vec<u32> = self.owners.keys().copied().collect();
            for owner in owners {
                let Some(body) = self.work.found(bodies.body(owner), Invariant::OwnerHasBody)
                else {
                    return false;
                };
                let n = body.owners.len();
                if n == 0 {
                    continue;
                }
                if stride.tick()
                    || !self.work.relation()
                    || !self.work.entry(self.stored_entries + n - 1)
                    || !self.charge.rows(&self.work, n as u64 * SPAN_BYTES)
                    || !self.charge.stage_room(&self.work, checkpoint, &mut rows, n)
                {
                    return false;
                }
                for run in body.owners {
                    rows.push((run.lo, run.hi, owner));
                    self.stored_entries += 1;
                }
            }
            let mut runs = Spans::default();
            if !levels::sort_rows_under(&mut rows, checkpoint) || !runs.add(&rows, checkpoint) {
                return false;
            }
            self.owner_runs = Some(runs);
        }
        let mut affected = BTreeSet::new();
        if let Some(runs) = self.owner_runs.as_ref() {
            let work = &self.work;
            for &at in changed {
                if stride.tick() || !work.relation() {
                    return false;
                }
                let mut complete = true;
                runs.covering(at, |owner, hi| {
                    if !work.relation() {
                        complete = false;
                        return false;
                    }
                    if at < hi {
                        affected.insert(owner);
                    }
                    true
                });
                if !complete {
                    return false;
                }
            }
        }
        for owner in affected {
            let Some(body) = self.work.found(bodies.body(owner), Invariant::OwnerHasBody) else {
                return false;
            };
            if stride.tick() || !self.work.relation() {
                return false;
            }
            let Some([owned, mut spans, inside]) = self.inside_runs(&body, stride) else {
                return false;
            };
            spans.clear();
            let linked = body
                .strong()
                .filter(|&(_, flags)| flags & 0x10 != 0)
                .count();
            if !self
                .charge
                .scratch_room(&self.work, checkpoint, &mut spans, inside.len() + linked)
            {
                return false;
            }
            spans.extend_from_slice(&inside);
            for (at, flags) in body.strong() {
                if stride.tick() || !self.work.relation() {
                    return false;
                }
                let len = flags & 15;
                if flags & 0x10 != 0 && len > 1 {
                    spans.push((at + 1, at.saturating_add(u32::from(len))));
                }
            }
            merge_after_sorted(&mut spans, &inside);
            let n = spans.len();
            let mark = if self.refreshed.contains(&owner) {
                0
            } else if self.refreshed.is_empty() {
                BACK_KEY_FIRST
            } else {
                BACK_OWNER_MORE
            };
            if (n != 0
                && (!self.work.entry(self.stored_entries + n - 1)
                    || !self.charge.rows(&self.work, n as u64 * SPAN_BYTES + mark)
                    || !self.charge.stage_room(&self.work, checkpoint, added, n)))
                || (n == 0 && !self.charge.rows(&self.work, mark))
                || !self
                    .charge
                    .pool_room(&self.work, &mut self.runs, inside.len() + n)
            {
                return false;
            }
            let inside_slice = self.runs.push(&inside);
            let ranges = self.runs.push(&spans);
            for &(lo, hi) in &spans {
                added.push((lo, hi, owner));
                self.stored_entries += 1;
            }
            self.scratch = [owned, spans, inside];
            let Some(geometry) = self
                .work
                .found(self.owners.get_mut(&owner), Invariant::IndexedOwner)
            else {
                return false;
            };
            geometry.inside = inside_slice;
            geometry.ranges = ranges;
            self.refreshed.insert(owner);
        }
        true
    }
    /// An owner's inside runs (X86-H9: shared by its indexing and by a
    /// refresh after a non-call change): its owned runs within its strong
    /// runs, and the weak-entry and tail exceptions of the non-call
    /// discoveries its runs hold, merged. The three reused scratch buffers
    /// come back as `[owned, strong, inside]`; `None` is a named local cut.
    fn inside_runs(
        &mut self,
        body: &BodyRef<'_>,
        stride: &mut Stride<'_, '_>,
    ) -> Option<[Vec<(u32, u32)>; 3]> {
        let checkpoint = self.checkpoint;
        // Reused scratch runs: no temporary allocation per owner, and
        // each grown only within the ceiling (C1c part 3).
        let [mut owned, mut strong, mut inside] = std::mem::take(&mut self.scratch);
        owned.clear();
        strong.clear();
        inside.clear();
        let runs = body.owners.len();
        if !self
            .charge
            .scratch_room(&self.work, checkpoint, &mut owned, runs)
            || !self
                .charge
                .scratch_room(&self.work, checkpoint, &mut strong, runs)
        {
            return None;
        }
        for run in body.owners {
            if stride.tick() || !self.work.relation() {
                return None;
            }
            if !run.tail || s3p2_probe!("m3") {
                owned.push((run.lo, run.hi));
            }
            if !run.weak {
                strong.push((run.lo, run.hi));
            }
        }
        merge_in_place(&mut owned);
        merge_in_place(&mut strong);
        // The intersection has at most a run per run of either side.
        if !self.charge.scratch_room(
            &self.work,
            checkpoint,
            &mut inside,
            owned.len() + strong.len(),
        ) {
            return None;
        }
        let (mut a, mut b) = (0, 0);
        while a < owned.len() && b < strong.len() {
            if stride.tick() || !self.work.relation() {
                return None;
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
                    return None;
                }
                if body.entry(at, 0x20) {
                    if !self
                        .charge
                        .scratch_room(&self.work, checkpoint, &mut inside, 1)
                    {
                        return None;
                    }
                    inside.push((at, at.saturating_add(1)));
                }
            }
        }
        // Tail-owned bytes contain non-call discoveries too. Union the
        // strong-path and weak-entry exceptions before publishing spans.
        for run in body
            .owners
            .iter()
            .filter(|run| run.tail && !s3p2_probe!("m9a") && !s3p2_probe!("m9e"))
        {
            for &at in self.non_calls.range(run.lo..run.hi) {
                if stride.tick() || !self.work.relation() {
                    return None;
                }
                if !run.weak || body.entry(at, 0x20) {
                    if !self
                        .charge
                        .scratch_room(&self.work, checkpoint, &mut inside, 1)
                    {
                        return None;
                    }
                    inside.push((at, at.saturating_add(1)));
                }
            }
        }
        if s3p2_probe!("m2") {
            inside.clear();
        }
        merge_in_place(&mut inside);
        Some([owned, strong, inside])
    }
    /// Make a chain head for every decode entry below `bound` (C1c part 1),
    /// within the ceiling: while the first head chunk grows, its old block
    /// is held too. False, and nothing grown, when the ceiling refuses.
    fn grow_heads(&mut self, bound: usize) -> bool {
        let (after, old) = self.chains.head_blocks_after(bound);
        if after == self.chains.head_blocks() {
            // No new block: the heads made within the first block's room.
            self.chains.grow(bound);
            return true;
        }
        let grown = heads_bytes(after);
        let copied = if old == 0 { 0 } else { heap_block(old * 4) };
        let during = Charge {
            heads: grown + copied,
            ..self.charge
        };
        if !self.charge.set(&self.work, during) {
            return false;
        }
        self.chains.grow(bound);
        self.charge.set(
            &self.work,
            Charge {
                heads: grown,
                ..self.charge
            },
        )
    }
    /// Release the index; what it held is no longer counted. A replay goes
    /// on walking after this, so the count comes down only once the reaper
    /// has freed it.
    pub(super) fn release(self) {
        let (work, checkpoint) = (self.work.clone(), self.checkpoint);
        let held = self.charge.total();
        self.hand_over(held);
        checkpoint.settle_frees();
        work.hold(Held::Relations, 0);
    }
    /// What the index holds, as a test wants it: a block the reaper takes.
    #[cfg(test)]
    pub(super) fn hold_rows_for_test(&mut self, bytes: u64) {
        assert!(self.charge.rows(&self.work, bytes));
    }
    /// Free the index's memory but leave what it held counted (X86-FINISH):
    /// the owner zeroes `Held::Relations` itself where the count used to
    /// end, so every count, peak and ceiling answer reads as before while
    /// the bytes are already gone.
    pub(super) fn free_counted(self) {
        self.hand_over(0);
    }
    /// The index to the reaper, weighing `bytes`.
    fn hand_over(mut self, bytes: u64) {
        let parts = (
            self.owners,
            self.chains.take(),
            self.back,
            self.spans.take(),
            self.nodes,
            self.active,
            self.non_calls,
            (self.owner_runs.take(), self.refreshed),
            (self.runs, self.starts, self.lens, self.scratch),
        );
        if bytes == 0 {
            self.checkpoint.release(parts);
        } else {
            self.checkpoint.release_weighed(parts, bytes);
        }
    }
    pub(super) fn entries(&self) -> usize {
        self.stored_entries
    }
    /// Syncs with a changed non-call node so far (each a geometry refresh
    /// since X86-H9, a full rebuild before).
    pub(super) fn rebuilds(&self) -> usize {
        self.rebuilds
    }
    /// One relation visit of a query: asked through `queries`, then charged.
    /// False on a cancel or a named local cut.
    fn visit(&self) -> bool {
        !self.queries.tick() && self.work.relation()
    }
    pub(super) fn cause(&self, owner: u32, target: u32) -> Option<Reason> {
        if !self.active.contains(&owner) {
            return None;
        }
        let geometry = self.owners.get(&owner)?;
        let (starts, lens) = (
            self.starts.get(geometry.strong),
            self.lens.get(geometry.strong),
        );
        let i = starts.partition_point(|&at| at < target);
        for n in (0..i).rev() {
            if !self.visit() {
                return None;
            }
            let at = starts[n];
            if target - at >= 15 {
                break;
            }
            if target < at + u32::from(lens[n]) {
                return Some(Reason::Overlap { instruction: at });
            }
        }
        if data(self.runs.get(geometry.inside), target) {
            return Some(Reason::InsideBody { owner });
        }
        // The chain at `bad` holds exactly the indexed owners with a strong
        // instruction starting there, so `target` is on it iff its own sorted
        // strong starts hold `bad`: one search per conflict, one unit each,
        // however many owners share that start. A conflict costs one unit and
        // its search one more, as one chain step did.
        let starts = self.owners.get(&target).map(|t| self.starts.get(t.strong));
        for &bad in geometry.conflicts.keys() {
            if !self.visit() {
                return None;
            }
            if !self.visit() {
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
        for &id in geometry.conflicts.values() {
            if !self.visit() {
                return;
            }
            let complete = self.chains.owners(id as usize, |other| {
                if !self.visit() {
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
    fn scc_scale(&self) -> u64 {
        self.work.scale
    }
    fn scratch(&self, bytes: u64) -> bool {
        self.work.hold(Held::Selection, bytes)
    }
    fn components(&self, bytes: u64) -> bool {
        self.work.hold(Held::Components, bytes)
    }
    fn keys(&self) -> Vec<u32> {
        let mut result = Vec::new();
        for (&owner, geometry) in &self.owners {
            if !self.active.contains(&owner) {
                continue;
            }
            if !self.visit() {
                break;
            }
            let mut any = false;
            for &(lo, hi) in self.runs.get(geometry.ranges) {
                if !self.visit() {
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
        if self.active.contains(&owner)
            && let Some(geometry) = self.owners.get(&owner)
        {
            for &(lo, hi) in self.runs.get(geometry.ranges) {
                if !self.visit() {
                    break;
                }
                for &at in within.range(lo..hi) {
                    if !self.visit() {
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
        if !self.nodes.contains(&target) {
            return Vec::new();
        }
        self.spans.covering(target, |owner, hi| {
            if !self.visit() {
                return false;
            }
            // X86-H9: a refreshed owner's old spans stay in the levels; its
            // current ranges decide.
            if owner != target
                && target < hi
                && self.active.contains(&owner)
                && (!self.refreshed.contains(&owner)
                    || self
                        .owners
                        .get(&owner)
                        .is_some_and(|g| data(self.runs.get(g.ranges), target)))
            {
                result.insert(owner);
            }
            true
        });
        if let Some(geometry) = self.owners.get(&target) {
            for bad in self.starts.get(geometry.strong) {
                if !self.visit() {
                    break;
                }
                if let Some(owners) = self.back.get(bad) {
                    for &owner in owners {
                        if !self.visit() {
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
            #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
            self.linear_calls.set(self.linear_calls.get() + 1);
            let mut out = Vec::new();
            for &owner in live {
                if !self.visit() {
                    break;
                }
                if owner != target && self.cause(owner, target).is_some() {
                    out.push(owner);
                }
            }
            out
        } else {
            #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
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
        for (&owner, geometry) in &self.owners {
            if !self.active.contains(&owner) {
                continue;
            }
            let ranges = self.runs.get(geometry.ranges);
            for &(lo, hi) in ranges {
                if !self.visit() {
                    return (BTreeMap::new(), 0);
                }
                let a = ids.partition_point(|&at| at < lo);
                let b = ids.partition_point(|&at| at < hi);
                delta[a] += 1;
                delta[b] -= 1;
            }
            if let Ok(i) = ids.binary_search(&owner)
                && data(ranges, owner)
            {
                delta[i] -= 1;
                delta[i + 1] += 1;
            }
            let mut extras = BTreeSet::new();
            self.extra(owner, geometry, &self.nodes, &mut extras);
            for target in extras {
                if !self.visit() {
                    return (BTreeMap::new(), 0);
                }
                if !data(ranges, target)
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
            if self.queries.tick() {
                break;
            }
            current += d;
            counts.insert(at, current as usize);
            edges += current as u64;
        }
        for &at in live {
            if self.queries.tick() {
                break;
            }
            counts.entry(at).or_insert(0);
        }
        (counts, edges)
    }
}

/// The lists a pass asks the graph for, one at a time, per node they can
/// name (C1d part 2): an owner's targets or a target's owners, made as a
/// set and then as a list of its length, and the removal list made from
/// them.
pub(super) const ASKED_NODE_BYTES: u64 = btree_more(4, 0) + 4 + vec_unit(4);
/// What one live node holds in a full containment pass at the worst
/// instant (C1c part 3), counted per node (its DFS stacks are counted as
/// they grow, `Held::Selection`): its id and range difference in `counts`
/// and its count there; its places in the remaining, ready, dead and
/// surviving sets and its demotion; in the cycle search, its key, its
/// place in the seen set, the finish order and the component map, and its
/// component's lowest start and incoming flag; and (C1d) the lists the
/// pass asks for (`ASKED_NODE_BYTES`).
pub(super) const SELECTION_NODE_BYTES: u64 = 4
    + 8
    + btree_more(4, 8)
    + 4 * btree_more(4, 0)
    + btree_more(4, 4)
    + vec_unit(4)
    + btree_more(4, 0)
    + vec_unit(4)
    + btree_more(4, 8)
    + vec_unit(4)
    + 1
    + ASKED_NODE_BYTES;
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
    let found = source_with(live, graph, stride, work);
    // The DFS stacks were freed with the pass.
    graph.scratch(0);
    found
}
/// [`source`]'s pass. Its two DFS stacks are reused across roots and grow
/// within the graph's scratch (C1c part 3); the rows pushed and popped, and
/// so the SCC work charged, are the lab's.
fn source_with<G: Graph>(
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
    let mut stack = Vec::new();
    for &root in live {
        if stride.tick() {
            return None;
        }
        if seen.contains(&root) {
            continue;
        }
        stack.clear();
        if !stack_room(graph, &mut stack) {
            return None;
        }
        stack.push((root, false));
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
                    if !stack_room(graph, &mut stack) {
                        return None;
                    }
                    stack.push((target, false));
                }
            }
        }
    }
    drop(stack);
    graph.scratch(0);
    let mut components = BTreeMap::new();
    let mut minima = Vec::new();
    let mut stack = Vec::new();
    for root in order.into_iter().rev() {
        if stride.tick() {
            return None;
        }
        if components.contains_key(&root) {
            continue;
        }
        let id = minima.len();
        let mut lowest = root;
        stack.clear();
        if !stack_room(graph, &mut stack) {
            return None;
        }
        stack.push(root);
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
                    if !stack_room(graph, &mut stack) {
                        return None;
                    }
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
    let limit = (live.len() as u64 + edges + 1)
        .saturating_mul(32)
        .saturating_mul(graph.scc_scale());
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
mod ask_tests {
    use super::*;
    use crate::cancel::CancelProbe;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Task X86-DUMP-BOUNDS fix round 5: the growth of a long staged list,
    /// the stretch the scaled door measured, asks, and is charged as a plain
    /// doubling is: both blocks while it runs, the new one after.
    #[test]
    fn the_charge_grows_a_long_list_under_asks() {
        let asks = Arc::new(AtomicUsize::new(0));
        let seen = asks.clone();
        let probe: CancelProbe = Arc::new(move || {
            seen.fetch_add(1, Ordering::Relaxed);
            false
        });
        let checkpoint = Checkpoint::new(Some(&probe));
        let work = Work::new();
        let mut charge = Charge::default();
        let n = 1usize << 18;
        let mut list: Vec<(u32, u32)> = Vec::with_capacity(n);
        list.resize(n, (1, 2));
        assert!(charge.stage_room(&work, &checkpoint, &mut list, 1));
        assert_eq!(list.capacity(), 2 * n);
        assert_eq!(charge.staged, heap_block(2 * n * 8) - heap_block(n * 8));
        assert!(asks.load(Ordering::Relaxed) >= 16);
    }

    std::thread_local! {
        static WORK: std::cell::RefCell<Option<Rc<Work>>> = const { std::cell::RefCell::new(None) };
    }

    /// Task X86-DUMP-BOUNDS fix round 6, review finding 1: a released index
    /// stays counted while the reaper is behind it, because a replay goes on
    /// walking after a release. The probe reads the count during the wait.
    #[test]
    fn a_released_index_stays_counted_while_the_reaper_is_behind() {
        let go = Arc::new(std::sync::atomic::AtomicBool::new(false));
        crate::cancel::stall_reaper(go.clone());
        let during = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let (seen, release) = (during.clone(), go.clone());
        let probe: CancelProbe = Arc::new(move || {
            if crate::cancel::asked_by_a_wait() {
                let held = WORK.with_borrow(|work| {
                    work.as_ref().expect("set below").held[Held::Relations as usize].get()
                });
                seen.store(held, Ordering::Relaxed);
                release.store(true, Ordering::Release);
            }
            false
        });
        let checkpoint = Checkpoint::new(Some(&probe));
        let work = Rc::new(Work::new());
        WORK.set(Some(work.clone()));
        let mut graph = Relations::empty(work.clone(), &checkpoint);
        let held = 32 << 20;
        graph.charge.rows = held;
        assert!(work.hold(Held::Relations, held));
        graph.release();
        WORK.set(None);
        assert_eq!(during.load(Ordering::Relaxed), held);
        assert_eq!(work.held[Held::Relations as usize].get(), 0);
    }

    /// Fix round 7, review finding 1: a cancel seen in a growth's wait, the
    /// reaper still holding the old block. The old block stays counted
    /// beside the new one, and what comes next neither allocates nor moves
    /// the count, a release included: the block it would release is not gone.
    #[test]
    fn a_cancel_in_a_growth_s_wait_ends_growth_and_the_count_stands() {
        let go = Arc::new(std::sync::atomic::AtomicBool::new(false));
        crate::cancel::stall_reaper(go.clone());
        let probe: CancelProbe = Arc::new(crate::cancel::asked_by_a_wait);
        let checkpoint = Checkpoint::new(Some(&probe));
        let work = Work::new();
        work.watch(&checkpoint);
        let held = || work.held[Held::Relations as usize].get();
        let mut charge = Charge::default();
        let n = 1usize << 18;
        let mut list: Vec<(u32, u32)> = Vec::with_capacity(n);
        list.resize(n, (1, 2));
        charge.staged = heap_block(n * 8);
        assert!(work.hold(Held::Relations, charge.total()));
        assert!(!charge.stage_room(&work, &checkpoint, &mut list, 1));
        assert!(checkpoint.was_cancelled());
        assert_eq!(list.capacity(), 2 * n);
        let both = heap_block(n * 8) + heap_block(2 * n * 8);
        assert_eq!(held(), both, "the old block is still live");
        let mut next: Vec<(u32, u32)> = Vec::with_capacity(n);
        next.resize(n, (3, 4));
        assert!(!charge.stage_room(&work, &checkpoint, &mut next, 1));
        assert_eq!(next.capacity(), n, "a list grew after the cancel");
        let mut pool = Pool::<u32>::default();
        assert!(!charge.pool_room(&work, &mut pool, 1));
        assert_eq!(pool.capacities().iter().sum::<usize>(), 0);
        assert!(!work.hold(Held::Relations, 0));
        assert_eq!(held(), both);
        go.store(true, Ordering::Release);
    }

    /// Task X86-DUMP-BOUNDS fix round 6, review finding 4: the sync's dedup
    /// answers a cancel on its own. The sorted list is short enough for the
    /// sort to ask once, so a cancel from the second ask on reaches only the
    /// dedup, past its stride; a plain `dedup` here finishes and goes red.
    #[test]
    fn the_dedup_of_a_sync_s_additions_asks_past_its_stride() {
        let asks = Arc::new(AtomicUsize::new(0));
        let seen = asks.clone();
        let probe: CancelProbe = Arc::new(move || seen.fetch_add(1, Ordering::Relaxed) >= 1);
        let checkpoint = Checkpoint::new(Some(&probe));
        let n = 3 * crate::cancel::PER_ITEM;
        let mut additions: Vec<levels::Span> = (0..n).map(|at| (1, at, at)).collect();
        assert!(!order_additions(&mut additions, &checkpoint));
        assert_eq!(asks.load(Ordering::Relaxed), 2);
    }
}

#[cfg(test)]
#[cfg(rdex_x86_lab)]
mod tests {
    use super::*;
    /// X86-NOCF-PERF: the merge of an owner's inside runs with its strong
    /// instruction spans gives exactly `merge_in_place`'s rows, on runs that
    /// overlap, touch, nest and repeat, and on inputs the fast path refuses
    /// (a second run out of order, a prefix that is not `first`).
    #[test]
    fn merge_after_sorted_is_merge_in_place() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = |n: u32| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % u64::from(n)) as u32
        };
        let mut fast_paths = 0;
        for case in 0..4000 {
            let mut inside = Vec::new();
            let mut at = next(8);
            for _ in 0..next(12) {
                let lo = at + next(6);
                let hi = lo + 1 + next(9);
                inside.push((lo, hi));
                at = hi + next(3);
            }
            merge_in_place(&mut inside);
            let mut runs = inside.clone();
            let mut at = next(16);
            // Strong starts strictly ascend, as a body's do.
            for _ in 0..next(24) {
                at += 1 + next(4);
                runs.push((at + 1, at + 1 + next(15)));
            }
            match case % 10 {
                8 if runs.len() > inside.len() + 1 => {
                    let last = runs.len() - 1;
                    runs.swap(inside.len(), last);
                }
                9 if !inside.is_empty() => runs[0].1 += 1,
                _ => {}
            }
            // The cases the merge itself answers (the others fall back).
            let split = inside.len();
            if runs[..split] == *inside && runs[split..].is_sorted() && runs.len() > split {
                fast_paths += 1;
            }
            let mut expected = runs.clone();
            merge_in_place(&mut expected);
            merge_after_sorted(&mut runs, &inside);
            assert_eq!(runs, expected, "case {case}: inside {inside:?}");
        }
        assert!(fast_paths > 2500, "{fast_paths} cases took the merge");
    }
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
        // C1b part 2: the index's term is its chain heads as the arrays
        // hold them, its rows, and no staging once the sync is over.
        // C1c part 1: the heads are their chunks, one 4-byte head each.
        let heads: usize = graph.chains.capacities().iter().sum();
        assert_eq!(graph.charge.heads, heads_bytes(graph.chains.head_blocks()));
        assert_eq!(graph.charge.staged, 0);
        assert!(heads_bytes(graph.chains.head_blocks()) >= (heads * 4) as u64);
        assert_eq!(
            work.held[Held::Relations as usize].get(),
            graph.charge.total()
        );
    }

    /// C1b part 2: each index weight covers its std B-tree, computed here
    /// from the layout: a node is a parent pointer, a 16-bit index and
    /// length, 11 keys and 11 values aligned to 8, and 12 edges when
    /// internal (the larger), in a heap block with at least a 16-byte
    /// header. Every node but the root keeps at least 5 elements, so n
    /// elements take at most 1 + (n - 1) / 5 nodes.
    #[test]
    fn the_index_weights_cover_their_trees() {
        fn node(key: usize, value: usize) -> u64 {
            let leaf = 8 + 2 + 2 + 11 * key + 11 * value;
            (leaf.div_ceil(8) * 8 + 12 * 8 + 16) as u64
        }
        fn covers(name: &str, first: u64, more: u64, key: usize, value: usize) {
            let node = node(key, value);
            for n in 1..=1000u64 {
                let nodes = 1 + (n - 1) / 5;
                assert!(
                    first + (n - 1) * more >= nodes * node,
                    "{name}: {n} elements charged {} bytes, they may hold {}",
                    first + (n - 1) * more,
                    nodes * node
                );
            }
        }
        use std::mem::size_of;
        covers("conflicts", CONFLICT_FIRST, CONFLICT_MORE, 4, 4);
        let set = btree_first(4, 0);
        covers(
            "back",
            BACK_KEY_FIRST - set,
            BACK_KEY_MORE - set,
            4,
            size_of::<BTreeSet<u32>>(),
        );
        covers("a back set", set, BACK_OWNER_MORE, 4, 0);
        // An owner's record: its tree element; its arrays are in the pools
        // (C1c lever 3).
        covers("owners", OWNER_FIRST, OWNER_MORE, 4, size_of::<Owner>());
        // A span: two levels' worth of `(lo, hi, owner)` and a prefix
        // maximum while a merge runs.
        const {
            assert!(SPAN_BYTES >= 2 * (12 + 4));
            assert!(CHAIN_BYTES == size_of::<(u32, u32)>() as u64);
        }
    }
    /// C1c lever 3 and part 3: the index's pools and reused buffers are
    /// counted by their own capacities, and an owner's arrays read back as
    /// they were stored, across pool blocks.
    #[test]
    fn the_pools_and_buffers_are_counted_and_read_back() {
        let checkpoint = Checkpoint::never();
        let work = Rc::new(Work::new());
        let mut nodes = BTreeMap::new();
        let mut bodies = BTreeMap::new();
        // Owners of growing size, so the pools' first blocks double and new
        // blocks follow; each a run of 1-byte strong instructions.
        let mut at = 0x10_0000u32;
        for n in 0..300u32 {
            let len = 1 + n * 5;
            let mut body = Body::default();
            body.cover(at, at + len, false, false);
            for k in 0..len {
                body.strong.starts.push(at + k);
                body.strong.flags.push(0x10 | 1);
            }
            nodes.insert(
                at,
                Node {
                    accepted: true,
                    call: true,
                    ..Node::default()
                },
            );
            bodies.insert(at, body);
            at += len + 16;
        }
        let graph = Relations::new(&nodes, &bodies, work.clone(), &checkpoint);
        assert!(!work.cut.get());
        assert!(graph.starts.capacities().len() > 1);
        assert_eq!(graph.starts.capacities(), graph.lens.capacities());
        let pools = pool_bytes(&graph.runs) + pool_bytes(&graph.starts) + pool_bytes(&graph.lens);
        assert_eq!(graph.charge.pools, pools);
        let scratch: u64 = graph
            .scratch
            .iter()
            .filter(|list| list.capacity() != 0)
            .map(|list| heap_block(list.capacity() * 8))
            .sum();
        assert_eq!(graph.charge.scratch, scratch);
        for (&owner, body) in &bodies {
            let geometry = &graph.owners[&owner];
            assert_eq!(graph.starts.get(geometry.strong), &body.strong.starts[..]);
            assert!(graph.lens.get(geometry.strong).iter().all(|&len| len == 1));
            assert_eq!(
                graph.runs.get(geometry.inside),
                &[(owner, body.owners[0].hi)]
            );
            // Its ranges are its inside runs and no more: 1-byte instructions.
            assert_eq!(
                graph.runs.get(geometry.ranges),
                graph.runs.get(geometry.inside)
            );
        }
        assert_eq!(
            work.held[Held::Relations as usize].get(),
            graph.charge.total()
        );
    }
}
