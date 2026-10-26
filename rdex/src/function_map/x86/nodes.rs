//! Dense, stable node ids. Address order remains the externally visible order.
use super::*;

pub(super) struct Slot {
    at: u32,
    id: usize,
    node: Node,
    /// Last complete round; also the rollback value on a local work cut.
    published: Option<Node>,
    generation: usize,
}
#[cfg_attr(any(test, rdex_x86_validation), derive(Clone))]
#[derive(Default)]
pub(super) struct Nodes {
    // Point lookup only; iteration/range queries use the ordered dense rows.
    index: AddressMap<usize>,
    rows: Vec<Slot>,
    positions: Vec<usize>,
    admissions: bool,
    generation: usize,
    changes: Vec<usize>,
    changed: Vec<bool>,
    publish: Vec<usize>,
    publishing: Vec<bool>,
}
#[cfg(any(test, rdex_x86_validation))]
impl Clone for Slot {
    fn clone(&self) -> Self {
        Self {
            at: self.at,
            id: self.id,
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
    pub fn id(&self, at: u32) -> Option<usize> {
        self.index.get(&at).copied()
    }
    pub fn get(&self, at: &u32) -> Option<&Node> {
        self.id(*at).map(|id| self.by_id(id))
    }
    pub fn get_mut(&mut self, at: &u32) -> Option<&mut Node> {
        self.id(*at).map(|id| self.by_id_mut(id))
    }
    pub fn by_id(&self, id: usize) -> &Node {
        &self.rows[self.positions[id]].node
    }
    pub fn by_id_mut(&mut self, id: usize) -> &mut Node {
        self.note_id(id);
        &mut self.rows[self.positions[id]].node
    }
    fn note_id(&mut self, id: usize) {
        if !self.changed[id] {
            self.changed[id] = true;
            self.changes.push(id);
        }
        if !self.publishing[id] {
            self.publishing[id] = true;
            self.publish.push(id);
        }
    }
    pub fn note(&mut self, at: u32) {
        if let Some(id) = self.id(at) {
            self.note_id(id);
        }
    }
    pub fn take_changes(&mut self) -> Vec<usize> {
        let ids = std::mem::take(&mut self.changes);
        for &id in &ids {
            self.changed[id] = false;
        }
        ids
    }
    pub fn row(&self, position: usize) -> (usize, u32) {
        let s = &self.rows[position];
        (s.id, s.at)
    }
    pub fn edit(&mut self, id: usize, edit: impl FnOnce(&mut Node)) {
        let node = &mut self.rows[self.positions[id]].node;
        let before = node.clone();
        edit(node);
        if *node != before {
            self.note_id(id);
        }
    }
    pub fn published(&self, at: u32) -> Option<&Node> {
        self.id(at)
            .and_then(|id| self.rows[self.positions[id]].published.as_ref())
    }
    pub fn set_viable(&mut self, stride: &mut Stride<'_, '_>) {
        for id in 0..self.len() {
            if stride.tick() {
                break;
            }
            let n = self.by_id(id);
            if n.viable != n.accepted {
                let value = n.accepted;
                self.by_id_mut(id).viable = value;
            }
        }
    }
    pub fn address(&self, id: usize) -> u32 {
        self.rows[self.positions[id]].at
    }
    pub fn contains_key(&self, at: &u32) -> bool {
        self.index.contains_key(at)
    }
    pub fn insert(&mut self, at: u32, node: Node) {
        if let Some(id) = self.id(at) {
            *self.by_id_mut(id) = node;
            return;
        }
        let id = self.positions.len();
        self.positions.push(self.rows.len());
        self.index.insert(at, id);
        self.rows.push(Slot {
            at,
            id,
            node,
            published: None,
            generation: 0,
        });
        self.changed.push(false);
        self.publishing.push(false);
        self.note_id(id);
        self.admissions = true;
    }
    pub fn get_or_insert(&mut self, at: u32) -> &mut Node {
        if !self.contains_key(&at) {
            self.insert(at, Node::default());
        }
        self.get_mut(&at).expect("just admitted node")
    }
    /// New addresses are batched during the walk. Sort once at publication,
    /// preserving ids through the position array; every subsequent round scan
    /// is contiguous and ordered. No tree lookup per scanned node.
    pub fn order(&mut self) {
        if self.admissions {
            self.rows.sort_unstable_by_key(|s| s.at);
            for (position, slot) in self.rows.iter().enumerate() {
                self.positions[slot.id] = position;
            }
            self.admissions = false;
        }
    }
    pub fn begin(&mut self) {
        self.order();
        for &id in &self.publish {
            let slot = &mut self.rows[self.positions[id]];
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
        for id in std::mem::take(&mut self.publish) {
            self.publishing[id] = false;
            let slot = &mut self.rows[self.positions[id]];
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
                node.rule = Some("R7");
            }
        }
    }
    #[cfg(any(test, rdex_x86_validation))]
    pub fn keys(&self) -> impl Iterator<Item = &u32> {
        self.rows.iter().map(|slot| &slot.at)
    }
    #[cfg(any(test, rdex_x86_validation))]
    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut Node> {
        self.rows.iter_mut().map(|slot| &mut slot.node)
    }
    #[cfg(any(test, rdex_x86_validation))]
    pub fn iter(&self) -> impl Iterator<Item = (&u32, &Node)> {
        self.rows.iter().map(|slot| (&slot.at, &slot.node))
    }
    pub fn ids_in(&self, lo: u32, hi: u32) -> impl Iterator<Item = usize> + '_ {
        let begin = self.rows.partition_point(|slot| slot.at < lo);
        self.rows[begin..]
            .iter()
            .take_while(move |slot| slot.at < hi)
            .map(|slot| slot.id)
    }
}
impl<'a> IntoIterator for &'a Nodes {
    type Item = (&'a u32, &'a Node);
    type IntoIter = std::iter::Map<std::slice::Iter<'a, Slot>, fn(&'a Slot) -> Self::Item>;
    fn into_iter(self) -> Self::IntoIter {
        self.rows.iter().map(|slot| (&slot.at, &slot.node))
    }
}
impl<'a> IntoIterator for &'a mut Nodes {
    type Item = (&'a u32, &'a mut Node);
    type IntoIter = std::iter::Map<std::slice::IterMut<'a, Slot>, fn(&'a mut Slot) -> Self::Item>;
    fn into_iter(self) -> Self::IntoIter {
        self.rows.iter_mut().map(|slot| (&slot.at, &mut slot.node))
    }
}
#[cfg(test)]
pub(super) trait NodeRows {
    fn rows(&self) -> impl Iterator<Item = (&u32, &Node)>;
}
#[cfg(test)]
impl NodeRows for Nodes {
    fn rows(&self) -> impl Iterator<Item = (&u32, &Node)> {
        self.iter()
    }
}
#[cfg(test)]
impl NodeRows for BTreeMap<u32, Node> {
    fn rows(&self) -> impl Iterator<Item = (&u32, &Node)> {
        self.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ids_survive_ordering_and_generations_detect_only_boundary_changes() {
        let mut nodes = Nodes::default();
        nodes.insert(40, Node::default());
        nodes.begin();
        let id = nodes.id(40).unwrap();
        nodes.insert(10, Node::default());
        nodes.order();
        assert_eq!(nodes.address(id), 40);
        assert_eq!(
            nodes.iter().map(|(&at, _)| at).collect::<Vec<_>>(),
            vec![10, 40]
        );
        assert!(nodes.finish()); // new admission
        nodes.begin();
        nodes.by_id_mut(id).accepted = true;
        nodes.by_id_mut(id).accepted = false;
        assert!(!nodes.finish()); // a transient change is not a new round
        nodes.begin();
        nodes.by_id_mut(id).viable = true;
        assert!(nodes.finish());
        assert_eq!(nodes.rows[nodes.positions[id]].generation, 3);
    }
}
