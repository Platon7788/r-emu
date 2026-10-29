//! Dense, stable node ids. Address order remains the externally visible order.
//! Rows never move: a row is indexed by its id, and a separate id vector keeps
//! address order. New ids are sorted alone and merged into that vector, so a
//! round with k admissions costs O(k log k + N) word moves, never a row move.
use super::*;

/// Independent change journals. Each consumer drains its own: one consumer
/// draining cannot lose an edit that another one still needs.
pub(super) const VIEWS: usize = 0;
pub(super) const PUBLISH: usize = 1;
/// Edited since the last local reason pass restored or recomputed the node.
pub(super) const REASON: usize = 2;
/// Edited since the last viable pass.
pub(super) const VIABLE: usize = 3;
/// Edited since support pass 1 (resp. 2) last read its reach input.
pub(super) const REACH: [usize; 2] = [4, 5];
/// Edited since the last call-evidence refresh of either support pass.
pub(super) const CALL: usize = 6;
/// Edited since R4 last read its entry membership.
pub(super) const R4: usize = 7;
const JOURNALS: usize = 8;
const ALL: u8 = ((1u16 << JOURNALS) - 1) as u8;

/// What one node keeps here in every phase (C1b part 2, C1d part 2; the
/// rules are in `x86.rs`): its row and its journal bits; its address-order
/// id; its id in each journal (a journal holds each id once); its
/// address-index item (a hash item, its table's growth included).
pub(super) const NODE_BYTES: u64 = vec_kept(std::mem::size_of::<Slot>())
    + vec_kept(1)
    + 3 * vec_kept(1)
    + vec_kept(4)
    + JOURNALS as u64 * vec_kept(4)
    + hash_unit(std::mem::size_of::<(u32, usize)>());
/// The largest element of the lists above (C1d part 2).
pub(super) const LARGEST_ELEMENT: u64 = std::mem::size_of::<Slot>() as u64;
/// What `order` holds per node beside the kept order while it merges new
/// ids (C1d part 2): the new ids split off and the merged list, each made
/// at its length (the kept order is not grown: it already held them).
pub(super) const ORDER_BYTES: u64 = 2 * 4;
/// A journal's list while `drain` has handed it over (C1d part 2): its
/// room, at most two ids per node, beside the journal regrowing in its kept
/// term.
pub(super) const DRAINED_BYTES: u64 = vec_kept(4);

/// A node's row (C1c lever 4: 40 bytes, its rule a byte and its generation
/// a round count).
pub(super) struct Slot {
    at: u32,
    node: Node,
    /// Last complete round; also the rollback value on a local work cut.
    published: Option<Node>,
    generation: u32,
}
const _: () = assert!(std::mem::size_of::<Slot>() <= 40);
#[cfg_attr(all(rdex_x86_lab, any(test, rdex_x86_validation)), derive(Clone))]
#[derive(Default)]
pub(super) struct Nodes {
    // Point lookup only; iteration/range queries use the ordered id vector.
    // S3-V lever 4: ids are u32 (dense indexes of distinct u32 RVAs), so an
    // item is half a `(u32, usize)` one, which `NODE_BYTES` still charges.
    index: AddressMap<u32>,
    /// Indexed by id; one byte of journal membership bits per id.
    rows: Vec<Slot>,
    marked: Vec<u8>,
    /// Independent source snapshot edits, one bit per node and decision point.
    source_dirty: [Vec<u64>; 3],
    /// Ids in address order; `order[..sorted]` is sorted, the rest is new.
    /// Ids are u32 (C1c lever 4): dense indexes of distinct u32 RVAs.
    order: Vec<u32>,
    sorted: usize,
    generation: u32,
    journals: [Vec<u32>; JOURNALS],
    /// Once sealed: the table roots are exactly the first ids.
    roots: Option<usize>,
}
#[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
impl Clone for Slot {
    fn clone(&self) -> Self {
        Self {
            at: self.at,
            node: self.node.clone(),
            published: self.published.clone(),
            generation: self.generation,
        }
    }
}
impl Nodes {
    pub fn len(&self) -> usize {
        self.rows.len()
    }
    /// The bytes the vectors hold, from their own capacities, and the
    /// index's buckets (C1b part 2's per-kind test).
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    pub fn retained_bytes(&self) -> u64 {
        use std::mem::size_of;
        let vectors = self.rows.capacity() * size_of::<Slot>()
            + self
                .source_dirty
                .iter()
                .map(|bits| bits.capacity() * size_of::<u64>())
                .sum::<usize>()
            + self.marked.capacity()
            + self.order.capacity() * size_of::<u32>()
            + self
                .journals
                .iter()
                .map(|j| j.capacity() * size_of::<u32>())
                .sum::<usize>();
        let buckets = (self.index.capacity() * 8 / 7 + 1).next_power_of_two();
        (vectors + buckets * (size_of::<(u32, u32)>() + 1)) as u64
    }
    /// The table roots admitted so far are all of them: every later node
    /// is a proposal, never a table.
    pub fn seal_roots(&mut self) {
        self.roots = Some(self.rows.len());
    }
    /// Review L6: a node's table bit is the one it was admitted with. One
    /// comparison per changed node, so it is checked in every build.
    /// Whether node `id`'s table bit is the one it was admitted with: the
    /// table roots are exactly the first ids once sealed (review L6; M3: the
    /// caller cuts on a broken bit, it does not panic).
    pub fn table_fixed(&self, id: usize) -> bool {
        self.roots
            .is_none_or(|roots| self.rows[id].node.table == (id < roots))
    }
    pub fn id(&self, at: u32) -> Option<usize> {
        self.index.get(&at).map(|&id| id as usize)
    }
    pub fn get(&self, at: &u32) -> Option<&Node> {
        self.id(*at).map(|id| self.by_id(id))
    }
    pub fn get_mut(&mut self, at: &u32) -> Option<&mut Node> {
        self.id(*at).map(|id| self.by_id_mut(id))
    }
    pub fn by_id(&self, id: usize) -> &Node {
        &self.rows[id].node
    }
    pub fn by_id_mut(&mut self, id: usize) -> &mut Node {
        self.note_source(id);
        self.note_id(id);
        &mut self.rows[id].node
    }
    pub fn note_source(&mut self, id: usize) {
        for bits in &mut self.source_dirty {
            bits[id / 64] |= 1 << (id % 64);
        }
    }
    pub fn take_source_word(&mut self, phase: usize, word: usize) -> u64 {
        std::mem::take(&mut self.source_dirty[phase][word])
    }
    pub fn source_changed(&self, id: usize) -> bool {
        self.source_dirty[0][id / 64] & (1 << (id % 64)) != 0
    }
    fn note_id(&mut self, id: usize) {
        let marked = self.marked[id];
        if marked == ALL {
            return;
        }
        for (journal, ids) in self.journals.iter_mut().enumerate() {
            if marked & (1 << journal) == 0 {
                ids.push(id as u32);
            }
        }
        self.marked[id] = ALL;
    }
    pub fn note(&mut self, at: u32) {
        if let Some(id) = self.id(at) {
            self.note_id(id);
        }
    }
    /// Every id edited since this journal was last drained, each once: the
    /// journal's own list, handed over (C1d: no list is made per drain).
    pub fn drain(&mut self, journal: usize) -> Vec<u32> {
        let ids = std::mem::take(&mut self.journals[journal]);
        for &id in &ids {
            self.marked[id as usize] &= !(1 << journal);
        }
        ids
    }
    /// Drop this journal's ids, its list kept for the next edits (C1d).
    pub fn clear(&mut self, journal: usize) {
        for &id in &self.journals[journal] {
            self.marked[id as usize] &= !(1 << journal);
        }
        self.journals[journal].clear();
    }
    pub fn take_changes(&mut self) -> Vec<u32> {
        self.drain(VIEWS)
    }
    pub fn edit(&mut self, id: usize, edit: impl FnOnce(&mut Node)) {
        let node = &mut self.rows[id].node;
        let before = node.clone();
        edit(node);
        if *node != before {
            self.note_source(id);
            self.note_id(id);
        }
    }
    pub fn published(&self, at: u32) -> Option<&Node> {
        self.id(at).and_then(|id| self.rows[id].published.as_ref())
    }
    /// viable := accepted. Only an id edited since the last pass can differ.
    pub fn set_viable(&mut self, stride: &mut Stride<'_, '_>) {
        for id in self.drain(VIABLE) {
            if stride.tick() {
                break;
            }
            let id = id as usize;
            let n = self.by_id(id);
            if n.viable != n.accepted {
                let value = n.accepted;
                self.by_id_mut(id).viable = value;
            }
        }
        // This pass's own edits already hold viable == accepted.
        self.clear(VIABLE);
    }
    pub fn address(&self, id: usize) -> u32 {
        self.rows[id].at
    }
    pub fn insert(&mut self, at: u32, node: Node) {
        if let Some(id) = self.id(at) {
            *self.by_id_mut(id) = node;
            return;
        }
        let id = self.rows.len();
        // Unreachable: node ids are dense indexes of distinct u32 RVAs.
        self.index
            .insert(at, u32::try_from(id).expect("candidate-bounded node id"));
        self.rows.push(Slot {
            at,
            node,
            published: None,
            generation: 0,
        });
        self.marked.push(0);
        for bits in &mut self.source_dirty {
            bits.resize((id + 1).div_ceil(64), 0);
        }
        self.note_source(id);
        // Unreachable: node ids are dense indexes of distinct u32 RVAs.
        self.order
            .push(u32::try_from(id).expect("node ids fit u32"));
        self.note_id(id);
    }
    /// New addresses are batched during the walk. Sort only them at
    /// publication and merge them into the ordered ids; ids never change.
    pub fn order(&mut self) {
        if self.sorted == self.order.len() {
            return;
        }
        let rows = &self.rows;
        let at = |id: u32| rows[id as usize].at;
        let mut new = self.order.split_off(self.sorted);
        new.sort_unstable_by_key(|&id| at(id));
        if self.order.last().is_some_and(|&last| at(last) < at(new[0])) {
            self.order.extend(new);
        } else {
            let old = std::mem::take(&mut self.order);
            let mut merged = Vec::with_capacity(old.len() + new.len());
            let (mut a, mut b) = (old.into_iter().peekable(), new.into_iter().peekable());
            while let (Some(&x), Some(&y)) = (a.peek(), b.peek()) {
                if at(x) < at(y) {
                    merged.push(x);
                    a.next();
                } else {
                    merged.push(y);
                    b.next();
                }
            }
            merged.extend(a);
            merged.extend(b);
            self.order = merged;
        }
        self.sorted = self.order.len();
        // Every reader of address order relies on this; validation checks it.
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        assert!(
            self.order
                .windows(2)
                .all(|w| self.rows[w[0] as usize].at < self.rows[w[1] as usize].at),
            "node ids out of address order"
        );
    }
    pub fn begin(&mut self) {
        self.order();
        for &id in &self.journals[PUBLISH] {
            let slot = &mut self.rows[id as usize];
            if slot.published.is_none() {
                slot.published = Some(slot.node.clone());
            }
        }
    }
    /// Independent publication journal: draining stage views cannot lose an
    /// edit needed by convergence or rollback. New nodes remain unpublished
    /// until finish, exactly as in the full scan.
    pub fn finish(&mut self) -> bool {
        self.generation += 1;
        let mut changed = false;
        for id in self.drain(PUBLISH) {
            let slot = &mut self.rows[id as usize];
            if slot.published.as_ref() != Some(&slot.node) {
                slot.published = Some(slot.node.clone());
                slot.generation = self.generation;
                changed = true;
            }
        }
        changed
    }
    pub fn rollback(
        &mut self,
        settled: &BTreeSet<u32>,
        eh4: &BTreeMap<u32, u32>,
        stride: &mut Stride<'_, '_>,
    ) {
        for slot in &mut self.rows {
            if stride.tick() {
                break;
            }
            let at = slot.at;
            let node = &mut slot.node;
            if let Some(old) = slot
                .published
                .as_ref()
                .filter(|old| !old.accepted || old.table || settled.contains(&at))
            {
                *node = old.clone();
            } else if !node.table
                && !matches!(node.reason, Some(Reason::JumpThunkTarget { .. }))
                && !eh4
                    .get(&at)
                    .is_some_and(|&owner| node.reason == Some(Reason::ScopeFunclet { owner }))
            {
                node.accepted = false;
                node.reason = Some(Reason::NotJudged);
                node.rule = Some(Rule::R7);
            }
        }
    }
    #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
    pub fn keys(&self) -> impl Iterator<Item = &u32> {
        self.order.iter().map(|&id| &self.rows[id as usize].at)
    }
    /// Id order, not address order: every caller is per-node independent.
    #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut Node> {
        self.rows.iter_mut().map(|slot| &mut slot.node)
    }
    #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
    pub fn iter(&self) -> impl Iterator<Item = (&u32, &Node)> {
        self.order.iter().map(|&id| {
            let slot = &self.rows[id as usize];
            (&slot.at, &slot.node)
        })
    }
    pub fn ids_in(&self, lo: u32, hi: u32) -> impl Iterator<Item = usize> + '_ {
        let order = &self.order[..self.sorted];
        let begin = order.partition_point(|&id| self.rows[id as usize].at < lo);
        order[begin..]
            .iter()
            .take_while(move |&&id| self.rows[id as usize].at < hi)
            .map(|&id| id as usize)
    }
}
impl<'a> IntoIterator for &'a Nodes {
    type Item = (&'a u32, &'a Node);
    type IntoIter = Box<dyn Iterator<Item = Self::Item> + 'a>;
    fn into_iter(self) -> Self::IntoIter {
        Box::new(self.order.iter().map(|&id| {
            let slot = &self.rows[id as usize];
            (&slot.at, &slot.node)
        }))
    }
}
/// Id order, not address order: every caller is per-node independent. No
/// journal is written; callers use it only after the last round.
impl<'a> IntoIterator for &'a mut Nodes {
    type Item = (&'a u32, &'a mut Node);
    type IntoIter = std::iter::Map<std::slice::IterMut<'a, Slot>, fn(&'a mut Slot) -> Self::Item>;
    fn into_iter(self) -> Self::IntoIter {
        self.rows.iter_mut().map(|slot| (&slot.at, &mut slot.node))
    }
}
#[cfg(test)]
#[cfg(rdex_x86_lab)]
pub(super) trait NodeRows {
    fn rows(&self) -> impl Iterator<Item = (&u32, &Node)>;
}
#[cfg(test)]
#[cfg(rdex_x86_lab)]
impl NodeRows for Nodes {
    fn rows(&self) -> impl Iterator<Item = (&u32, &Node)> {
        self.iter()
    }
}
#[cfg(test)]
#[cfg(rdex_x86_lab)]
impl NodeRows for BTreeMap<u32, Node> {
    fn rows(&self) -> impl Iterator<Item = (&u32, &Node)> {
        self.iter()
    }
}

#[cfg(test)]
#[cfg(rdex_x86_lab)]
mod tests {
    use super::*;
    /// S3-V lever 4, review follow-up: the index's `u32` ids round-trip for
    /// nodes at both ends of the RVA space, `u32::MAX` included, and stay
    /// put across a reorder. An id itself near `u32::MAX` is not built: it
    /// needs 2^32 rows of up to 40 bytes each.
    #[test]
    fn node_ids_round_trip_at_the_ends_of_the_rva_space() {
        let mut nodes = Nodes::default();
        let ats = [u32::MAX, 0, u32::MAX - 1, 0x8000_0000, 1];
        for &at in &ats {
            nodes.insert(at, Node::default());
        }
        nodes.order();
        for (id, &at) in ats.iter().enumerate() {
            assert_eq!(nodes.id(at), Some(id), "{at:#x}");
            assert_eq!(nodes.address(id), at);
        }
        assert_eq!(nodes.id(u32::MAX - 2), None);
        assert_eq!(
            nodes.iter().map(|(&at, _)| at).collect::<Vec<_>>(),
            vec![0, 1, 0x8000_0000, u32::MAX - 1, u32::MAX]
        );
    }
    #[test]
    fn ids_survive_ordering_and_generations_detect_only_boundary_changes() {
        let mut nodes = Nodes::default();
        nodes.insert(40, Node::default());
        nodes.begin();
        let id = nodes.id(40).unwrap();
        nodes.insert(10, Node::default());
        nodes.insert(30, Node::default());
        nodes.order();
        assert_eq!(nodes.address(id), 40);
        assert_eq!(
            nodes.iter().map(|(&at, _)| at).collect::<Vec<_>>(),
            vec![10, 30, 40]
        );
        assert_eq!(nodes.ids_in(20, 41).count(), 2);
        assert!(nodes.finish()); // new admission
        nodes.begin();
        nodes.by_id_mut(id).accepted = true;
        nodes.by_id_mut(id).accepted = false;
        assert!(!nodes.finish()); // a transient change is not a new round
        nodes.begin();
        nodes.by_id_mut(id).viable = true;
        assert!(nodes.finish());
        assert_eq!(nodes.rows[id].generation, 3);
        nodes.insert(50, Node::default());
        nodes.insert(5, Node::default());
        nodes.order();
        assert_eq!(
            nodes.iter().map(|(&at, _)| at).collect::<Vec<_>>(),
            vec![5, 10, 30, 40, 50]
        );
    }
    #[test]
    fn each_journal_sees_every_edit_once_until_it_drains() {
        let mut nodes = Nodes::default();
        nodes.insert(10, Node::default());
        nodes.insert(20, Node::default());
        assert_eq!(nodes.drain(REASON), vec![0, 1]);
        nodes.by_id_mut(1).accepted = true;
        nodes.by_id_mut(1).call = true;
        assert_eq!(nodes.drain(REASON), vec![1]);
        assert!(nodes.drain(REASON).is_empty());
        // Another consumer still sees both admissions and the edit.
        assert_eq!(nodes.drain(CALL), vec![0, 1]);
        assert_eq!(nodes.take_changes(), vec![0, 1]);
    }
}
