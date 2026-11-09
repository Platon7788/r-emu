//! Streaming source selection over the library's validated relocation sites.
use super::*;

pub(super) struct RelocatedPointers<'a> {
    image: &'a PeImage,
    sites: &'a Sites,
    loader: &'a [(u32, u32)],
    data: &'a [(u32, u32)],
    from: Option<u32>,
    checkpoint: &'a Checkpoint<'a>,
}

impl<'a> RelocatedPointers<'a> {
    /// `loader` and `data` are sorted, merged half-open intervals.
    pub fn new(
        image: &'a PeImage,
        sites: &'a Sites,
        loader: &'a [(u32, u32)],
        data: &'a [(u32, u32)],
        checkpoint: &'a Checkpoint<'a>,
    ) -> Self {
        Self {
            image,
            sites,
            loader,
            data,
            from: Some(0),
            checkpoint,
        }
    }
    pub fn starting_at(mut self, from: u32) -> Self {
        self.from = Some(from);
        self
    }
}

impl Iterator for RelocatedPointers<'_> {
    type Item = (u32, u32);

    fn next(&mut self) -> Option<Self::Item> {
        if self.checkpoint.poll() {
            self.from = None;
            return None;
        }
        let mut stride = self.checkpoint.stride(cancel::PER_ITEM);
        while let Some(site) = self
            .from
            .and_then(|from| self.sites.next_from_checked(from, &mut || stride.tick()))
        {
            self.from = site.checked_add(1);
            if self.checkpoint.poll() {
                self.from = None;
                return None;
            }
            let section = self
                .image
                .sections()
                .iter()
                .find(|s| s.rva <= site && site < s.end_rva());
            let refused = if s3p2_probe!("m6") {
                0x2000_0000
            } else {
                0xa000_0000
            };
            if section.is_none_or(|s| s.characteristics & refused != 0) || data(self.loader, site) {
                continue;
            }
            let Some(target) = pointer(self.image, site)
                .filter(|&target| self.image.is_code_rva(target) && !data(self.data, target))
            else {
                continue;
            };
            let Some(section) = self
                .image
                .sections()
                .iter()
                .find(|s| s.rva <= target && target < s.end_rva())
            else {
                continue;
            };
            let end = section.rva.saturating_add(if section.virtual_size == 0 {
                section.raw_size
            } else {
                section.virtual_size
            });
            if target >= end
                || (target == section.rva
                    && site
                        .checked_add(4)
                        .and_then(|next| pointer(self.image, next))
                        == Some(end))
            {
                continue;
            }
            return Some((site, target));
        }
        self.from = None;
        None
    }
}

/// Ownerless proposals are stored apart from call adjacency: they seed reach
/// without adding an artificial owner or making a table root immutable.
#[derive(Clone, Copy, Debug)]
pub(super) struct Root {
    pub target: u32,
    pub site: u32,
    // The run's aligned start plus four flags. Image RVAs are below 1 GiB;
    // its low two bits equal site's, since a run advances by four bytes.
    // This keeps the original 12-byte record and every retention charge.
    pub(super) meta: u32,
}
const _: () = assert!(std::mem::size_of::<Root>() == 12);
const _: () = assert!(crate::limits::MAX_IMAGE_SIZE <= 1 << 30);
impl Root {
    const FORWARDED: u32 = 1 << 31;
    const OBSERVED: u32 = 1 << 30;
    pub(super) const ADMISSIBLE: u32 = 1;
    const SUSPECT: u32 = 2;
    pub(super) fn new(target: u32, site: u32, run: u32, forwarded: bool) -> Self {
        Self {
            target,
            site,
            meta: (run & 0x3fff_fffc) | if forwarded { Self::FORWARDED } else { 0 },
        }
    }
    #[cfg(all(test, rdex_x86_lab))]
    pub fn review(target: u32, site: u32) -> Self {
        Self::new(target, site, site, false)
    }
    pub(super) fn forwarded(self) -> bool {
        self.meta & Self::FORWARDED != 0
    }
    pub(super) fn observed(self) -> bool {
        self.meta & Self::OBSERVED != 0
    }
    fn admissible(self) -> bool {
        self.meta & Self::ADMISSIBLE != 0
    }
    fn set(&mut self, flag: u32, on: bool) {
        self.meta = (self.meta & !flag) | if on { flag } else { 0 };
    }
    fn run(self) -> u32 {
        (self.meta & 0x3fff_fffc) | (self.site & 3)
    }
    pub(super) fn suspect(self) -> bool {
        self.meta & Self::SUSPECT != 0
    }
    pub fn evidence(self) -> Evidence {
        if self.forwarded() {
            Evidence::JumpThunkTarget { site: self.site }
        } else {
            Evidence::RelocatedPointer { site: self.site }
        }
    }
}

#[cfg(test)]
mod dispatch_label_flags_tests {
    use super::{Root, order_root_sources};

    #[test]
    fn cancellation_after_the_pre_read_does_not_start_a_root_sort() {
        let probe: crate::cancel::CancelProbe = std::sync::Arc::new(|| true);
        let checkpoint = crate::cancel::Checkpoint::new(Some(&probe));
        let mut roots = [
            Root::new(0x1300, 0x3000, 0x3000, false),
            Root::new(0x1200, 0x3004, 0x3000, false),
        ];
        assert!(checkpoint.poll());
        order_root_sources(&mut roots, &checkpoint);
        assert_eq!(
            roots.map(|p| p.target),
            [0x1300, 0x1200],
            "a cancelled pre-read must unwind without sorting its root vector"
        );
    }

    #[test]
    fn flags_preserve_the_unaligned_run_at_the_largest_image_rva() {
        let mut root = Root::new(0x1000, 0x3fff_ffff, 0x3fff_fff3, true);
        root.set(Root::OBSERVED, true);
        root.set(Root::ADMISSIBLE, true);
        root.set(Root::SUSPECT, true);
        assert_eq!(root.run(), 0x3fff_fff3);
        assert!(root.forwarded() && root.observed() && root.admissible() && root.suspect());
        root.set(Root::ADMISSIBLE, false);
        root.set(Root::OBSERVED, false);
        assert_eq!(root.run(), 0x3fff_fff3);
        assert!(root.forwarded() && root.suspect());
        assert!(!root.admissible() && !root.observed());
    }
}

/// A row for every relocated word at most, once a build. A site is proposed
/// once and each of its rows differs in target or `forwarded`, so no two rows
/// share a key. A cancel leaves them unordered, and nothing that cancel
/// reaches publishes.
pub(super) fn order_root_sources(roots: &mut [Root], checkpoint: &Checkpoint<'_>) {
    if !checkpoint.was_cancelled() {
        levels::sort_keyed_under(
            roots,
            9,
            |p, level| match level {
                0..4 => levels::key_byte(p.target, level),
                4..8 => levels::key_byte(p.site, level - 4),
                _ => usize::from(p.forwarded()),
            },
            |rows| rows.sort_unstable_by_key(|p| (p.target, p.site, p.forwarded())),
            checkpoint,
        );
    }
}

/// A start's root verdict is remembered once its scan has read this many
/// roots: a shorter scan costs no more than a memo lookup (review I1).
const TAIL_MEMO_ROOTS: usize = 4;

/// What the walk-time boundary check remembers (review I1), so that many
/// stops cost linear relation work, not stops times proposals or roots, and
/// no check costs more than the scan it replaces. Both maps are empty unless
/// a check meets refused roots; their bytes are part of `Held::Sources`
/// (`root_bytes`).
#[derive(Clone, Default)]
pub(super) struct TailMemo {
    /// Per start whose scan read at least `TAIL_MEMO_ROOTS` roots: whether
    /// every root is inadmissible and one is refused by a C++ slot. Root
    /// admissibility reads the C++ slots, the consumed table slots and the
    /// EH4 keys, so any change to them empties the map
    /// (`forget_tail_roots`); emptying is paid by the scans that filled it.
    /// Otherwise a verdict stays valid across rounds.
    roots: BTreeMap<u32, bool>,
    /// Admissible proposals in `proposals[prefix..scanned]`, per target
    /// that has a root proposal (no other target can lose its boundary).
    /// `prefix` is the indexed prefix they were counted under: a sync that
    /// indexes them starts the count again. A counted proposal that gains a
    /// refusal bit at its walk's end (R9, a cut) is taken off (`lost`).
    pending: BTreeMap<u32, u32>,
    prefix: usize,
    scanned: usize,
}
impl TailMemo {
    /// Proposal `index`, about to gain a refusal bit, no longer counts.
    pub fn lost(&mut self, index: usize, p: &Proposal, nodes: &Nodes) {
        if !p.admissible() || index < self.prefix || index >= self.scanned {
            return;
        }
        let at = nodes.address(p.target_id as usize);
        if let Some(count) = self.pending.get_mut(&at) {
            *count -= 1;
            if *count == 0 {
                self.pending.remove(&at);
            }
        }
    }
    pub fn bytes(&self) -> u64 {
        let tree = |n: usize, value: usize| {
            if n == 0 {
                0
            } else {
                btree_first(4, value) + (n as u64 - 1) * btree_more(4, value)
            }
        };
        tree(self.roots.len(), 1) + tree(self.pending.len(), 4)
    }
}

impl Engine<'_, '_, '_> {
    /// A remembered start loses its tail boundary when all of its source
    /// proposals have become inadmissible through a newly discovered slot.
    pub(super) fn unified_tail_boundary(&self, target: u32) -> bool {
        if self.cxx_slots.is_empty() {
            return true;
        }
        let remembered = self.tail_memo.borrow().roots.get(&target).copied();
        let refused = if let Some(refused) = remembered {
            if self.checkpoint.poll() || !self.work.relation() {
                return true;
            }
            refused
        } else {
            let mut refused = false;
            let mut read = 0;
            let begin = self.root_proposals.partition_point(|p| p.target < target);
            for p in self.root_proposals[begin..]
                .iter()
                .take_while(|p| p.target == target)
            {
                if self.checkpoint.poll() || !self.work.relation() {
                    return true;
                }
                read += 1;
                match self.root_refusal(p) {
                    None => {
                        refused = false;
                        break;
                    }
                    Some(Reason::ScopeFunclet { .. } | Reason::ProposerDemoted { .. }) => {
                        refused = true;
                    }
                    Some(_) => {}
                }
            }
            if read >= TAIL_MEMO_ROOTS {
                self.tail_memo.borrow_mut().roots.insert(target, refused);
                if !self.hold_tail_memo() {
                    return true;
                }
            }
            refused
        };
        !refused
            || self
                .nodes
                .id(target)
                .is_some_and(|id| self.support.has_calls(id))
            || self.unindexed_admissible(target)
    }

    /// Whether a proposal not yet indexed (made by this round's walks) is an
    /// admissible one at `target`. A counted one answers at once; otherwise
    /// the scan resumes where any earlier one stopped and stops at the first
    /// admissible proposal at `target`, so each unindexed proposal is read
    /// once per indexed prefix, and a check reads no more than the scan from
    /// the prefix that it replaces.
    fn unindexed_admissible(&self, target: u32) -> bool {
        let indexed = self.support.indexed();
        let mut changed = false;
        let mut found = false;
        let mut stopped = false;
        {
            let mut memo = self.tail_memo.borrow_mut();
            if memo.prefix != indexed {
                changed |= !memo.pending.is_empty();
                memo.pending = BTreeMap::new();
                memo.prefix = indexed;
                memo.scanned = indexed;
            }
            if memo.pending.get(&target).is_some_and(|&count| count != 0) {
                return true;
            }
            while memo.scanned < self.proposals.len() {
                if self.checkpoint.poll() || !self.work.relation() {
                    stopped = true;
                    break;
                }
                let p = &self.proposals[memo.scanned];
                memo.scanned += 1;
                let at = self.nodes.address(p.target_id as usize);
                if p.admissible() && self.has_root_proposal(at) {
                    let count = memo.pending.entry(at).or_default();
                    changed |= *count == 0;
                    *count += 1;
                    if at == target {
                        found = true;
                        break;
                    }
                }
            }
        }
        if (changed && !self.hold_tail_memo()) || stopped {
            return true;
        }
        found
    }

    /// Charge the memo's bytes with the roots (`Held::Sources`). Refused,
    /// the memo is dropped, its release recorded, and the cut stands.
    fn hold_tail_memo(&self) -> bool {
        if self.work.hold(Held::Sources, self.root_bytes()) {
            return true;
        }
        *self.tail_memo.borrow_mut() = TailMemo::default();
        self.work.hold(Held::Sources, self.root_bytes());
        false
    }

    /// A root's admissibility input changed: no remembered verdict holds.
    pub(super) fn forget_tail_roots(&mut self) {
        let memo = self.tail_memo.get_mut();
        if !memo.roots.is_empty() {
            memo.roots = BTreeMap::new();
            self.work.hold(Held::Sources, self.root_bytes());
        }
    }

    /// Record the memo's bytes after its counts shrank (a release).
    pub(super) fn release_tail_memo(&self) {
        self.work.hold(Held::Sources, self.root_bytes());
    }

    /// Read remembered stops: the rows a spare bit of the retained
    /// instruction rows marks, kept by address since X86-H9. Missing target
    /// geometry alone could also mean an invalid decode.
    pub(super) fn lost_tail_stop(&self, id: usize) -> bool {
        if self.bodies.get(id).is_none() {
            return false;
        }
        // X86-H9: only the rows marked as tail stops, kept by address at the
        // walk, in the order a scan of the rows would meet them; a round's
        // rescan costs a unit per stop, not per row of the body.
        for &at in self.bodies.stop_rows(id) {
            if self.checkpoint.poll() || !self.work.relation() {
                return false;
            }
            // The walk stopped at a five-byte `jmp` with a near target, which
            // includes a prefixed short form (`3E 3E 3E EB rel8`): decode the
            // row again, under the walk's own facts, not as a bare `E9`.
            let end = (at as usize)
                .saturating_add(15)
                .min(self.image.image().len());
            let Some(bytes) = self.image.image().get(at as usize..end) else {
                continue;
            };
            let base = self.image.base();
            let mut decoder = Decoder::with_ip(
                32,
                &bytes,
                base.saturating_add(u64::from(at)),
                DecoderOptions::NONE,
            );
            let i = decoder.decode();
            let facts = Facts::from_raw(i, decoder.get_constant_offsets(&i), base);
            let Some(target) = (facts.mnemonic() == Mnemonic::Jmp && facts.len() == 5)
                .then(|| facts.near())
                .flatten()
            else {
                continue;
            };
            if !self.unified_tail_boundary(target) {
                return true;
            }
        }
        false
    }
    /// Whether `target` has a root proposal. Root proposals are complete
    /// before the first walk, and a start without one never loses its tail
    /// boundary (`unified_tail_boundary`).
    pub(super) fn has_root_proposal(&self, target: u32) -> bool {
        let begin = self.root_proposals.partition_point(|p| p.target < target);
        self.root_proposals
            .get(begin)
            .is_some_and(|p| p.target == target)
    }

    /// Queue every accepted owner holding a remembered stop whose boundary is
    /// now lost. Only bodies marked at their walk (`Bodies::stops`) can hold
    /// one, and only the node ids between the lowest and highest marked are
    /// read: a round costs one unit, one per id in that range and the marked
    /// bodies' stop rows, not one per node (chrome.dll x86 marks one body).
    pub(super) fn schedule_lost_tails(&self, pending: &mut Vec<u32>) {
        if self.checkpoint.poll() || !self.work.relation() {
            return;
        }
        for id in self.bodies.stopped_ids() {
            if self.checkpoint.poll() || !self.work.relation() {
                return;
            }
            if self.bodies.stops(id) && self.nodes.by_id(id).accepted && self.lost_tail_stop(id) {
                pending.push(self.nodes.address(id));
            }
        }
        pending.sort_unstable();
        pending.dedup();
    }
    fn root_bytes(&self) -> u64 {
        exact_block(self.root_proposals.capacity(), std::mem::size_of::<Root>())
            + self.root_proposals.len() as u64 * root_output_bytes()
            + self.tail_memo.borrow().bytes()
    }

    pub(super) fn relocated(&mut self, metadata: &[super::super::DataSymbol]) {
        self.relocated_inner(metadata);
        // The inner walk has dropped its temporary exclusion lists on every
        // exit, including cancellation and source/invariant refusals.
        self.work.hold(Held::Sources, self.root_bytes());
    }

    fn relocated_inner(&mut self, metadata: &[super::super::DataSymbol]) {
        let mut count = 0usize;
        let mut only_iat = true;
        let result = crate::loader_written::visit_ranges_with(
            self.image,
            self.checkpoint,
            &mut |kind, _, _| {
                count += 1;
                only_iat &= matches!(
                    kind,
                    crate::loader_written::LoaderWrittenKind::Iat
                        | crate::loader_written::LoaderWrittenKind::DelayIat
                );
            },
        );
        if let Err(error) = result {
            self.diagnostics.push(Refusal::degraded(
                "x86 relocated pointers",
                format!("loader-written exclusions could not be read: {error}"),
                diagnostics::FUNCTION_MAP_SOURCE_REFUSED,
            ));
            return;
        }
        // Exact-capacity input lists and at most two sort/merge buffers. The
        // reader's count walk constructs no import/export record collection.
        let transient = 4 * (exact_block(count, 8) + exact_block(metadata.len() + 16, 8));
        if !self.work.hold(Held::Sources, transient) {
            return;
        }
        let mut loader = Vec::with_capacity(count);
        let mut filled = 0usize;
        let result = crate::loader_written::visit_ranges_with(
            self.image,
            self.checkpoint,
            &mut |_, at, len| {
                filled += 1;
                if loader.len() < count {
                    loader.push((at, at.saturating_add(len)));
                }
            },
        );
        if result.is_err() {
            self.diagnostics.push(Refusal::degraded(
                "x86 relocated pointers",
                "loader-written exclusion fill did not complete",
                diagnostics::FUNCTION_MAP_SOURCE_REFUSED,
            ));
            return;
        }
        if !self
            .work
            .holds(filled == count, Invariant::RelocatedFillWalk)
        {
            return;
        }
        let mut excluded = Vec::with_capacity(metadata.len() + 16);
        for symbol in metadata {
            if self.stride.tick() {
                return;
            }
            excluded.push((
                symbol.start,
                symbol
                    .extent
                    .as_ref()
                    .map_or(symbol.start.saturating_add(1), |r| r.end),
            ));
        }
        for index in 0..16 {
            if let Some((at, len)) = self.image.data_directory(index) {
                excluded.push((at, at.saturating_add(len)));
            }
        }
        super::super::discovery::merge_in_place_under(&mut loader, self.checkpoint);
        super::super::discovery::merge_in_place_under(&mut excluded, self.checkpoint);
        let mut from = Some(0);
        let mut previous: Option<u32> = None;
        let mut run = 0;
        while let Some((site, target)) = from.and_then(|from| {
            RelocatedPointers::new(self.image, &self.reloc, &loader, &excluded, self.checkpoint)
                .starting_at(from)
                .next()
        }) {
            from = site.checked_add(1);
            if previous.and_then(|p| p.checked_add(4)) != Some(site) {
                run = site;
            }
            previous = Some(site);
            if !self.propose_root(target, site, run, transient) {
                break;
            }
        }
        // R4 needs precisely these intervals when there are no other loader
        // writes. Move the admitted block into its existing cache rather than
        // allocating and sorting a million IAT rows a second time.
        if only_iat
            && self.work.holds(true, Invariant::IatFillWalk)
            && self.hold_eh(crate::loader_written::iat_bytes(loader.capacity()))
        {
            self.iat = Some(loader);
        } else {
            drop(loader);
        }
        drop(excluded);
        // Keep site order through the pre-read for diagnostic run marking.
    }

    fn propose_root(&mut self, mut target: u32, site: u32, run: u32, transient: u64) -> bool {
        let begin = self.root_proposals.len();
        let mut forwarded = false;
        loop {
            if self.stride.tick()
                || !self.image.is_code_rva(target)
                || self.root_proposals[begin..]
                    .iter()
                    .any(|p| p.target == target)
            {
                break;
            }
            let id = if let Some(id) = self.nodes.id(target) {
                id
            } else {
                if self.nodes.len() >= self.budget.candidate_limit {
                    self.capped = true;
                    self.budget.candidates_capped = true;
                    break;
                }
                if !self
                    .work
                    .hold(Held::Nodes, (self.nodes.len() as u64 + 1) * NODE_BYTES)
                {
                    return false;
                }
                self.nodes.insert(target, Node::default());
                self.nodes.len() - 1
            };
            if self.nodes.by_id(id).table {
                break;
            }
            if !self.work.admit(
                (self.proposals.len() + self.root_proposals.len()) as u64,
                self.work.proposal_limit,
                &self.work.proposal_cut,
            ) {
                return false;
            }
            let capacity = grown(self.root_proposals.len(), self.root_proposals.capacity());
            let bytes = exact_block(capacity, std::mem::size_of::<Root>())
                + (self.root_proposals.len() as u64 + 1) * root_output_bytes();
            let old = if capacity == self.root_proposals.capacity() {
                0
            } else {
                exact_block(self.root_proposals.capacity(), std::mem::size_of::<Root>())
            };
            if !self
                .work
                .grow(Held::Sources, transient + bytes + old, transient + bytes)
            {
                return false;
            }
            self.root_proposals
                .reserve_exact(capacity - self.root_proposals.len());
            self.roots_dirty = true;
            self.root_proposals
                .push(Root::new(target, site, run, forwarded));
            self.first_sites.resize(self.nodes.len(), [u32::MAX; 3]);
            self.r3.resize(self.nodes.len(), None);
            if let Some(&owner) = self.eh4.get(&target) {
                self.root_proposals
                    .last_mut()
                    .unwrap()
                    .set(Root::OBSERVED, true);
                let node = self.nodes.by_id_mut(id);
                node.reason = Some(Reason::ScopeFunclet { owner });
                node.rule = Some(Rule::R2);
                break;
            }
            let decoded = self.auxiliary(target, Stage::R3);
            if let Some(entry) = self.decoded.find(target)
                && let Some(facts) = self.decoded.known(entry)
            {
                self.r3[id] = Some(R3Row {
                    chain: 0,
                    eh4: None,
                    decode: Some((entry as u32, facts)),
                });
            }
            if let Some((i, _)) = decoded
                && i.mnemonic() == Mnemonic::Jmp
                && i.len() == 5
                && let Some(destination) = i.near()
            {
                let node = self.nodes.by_id_mut(id);
                node.reason = Some(Reason::JumpThunkTarget {
                    target: destination,
                });
                node.rule = Some(Rule::R3);
                self.root_proposals
                    .last_mut()
                    .unwrap()
                    .set(Root::OBSERVED, true);
                target = destination;
                forwarded = true;
            } else {
                break;
            }
        }
        true
    }

    pub(super) fn root_refusal(&self, p: &Root) -> Option<Reason> {
        // R2 records its source before the oracle constructs a proposal.
        if self.eh4.contains_key(&p.target) {
            return None;
        }
        if let Some(&(table, target)) = self.cxx_slots.get(&p.site) {
            if !p.forwarded() && target == p.target {
                return Some(Reason::ScopeFunclet { owner: table });
            }
            if p.forwarded() && pointer(self.image, p.site) == Some(target) {
                return Some(Reason::ProposerDemoted { proposer: target });
            }
        }
        if !p.forwarded() && self.table_slots.contains(&p.site) {
            return Some(Reason::Data);
        }
        if self.guard_refuses(p.target) {
            // X86-H9: a forwarded root stays admissible at a consumed slot
            // (only a relocated pointer is refused there), but refused by the
            // guard it takes the laboratory's first reason that applies:
            // `Data` for a consumed slot comes before `NotInGuardTable`.
            return Some(if p.forwarded() && self.table_slots.contains(&p.site) {
                Reason::Data
            } else {
                Reason::NotInGuardTable
            });
        }
        None
    }

    pub(super) fn guard_refuses(&self, target: u32) -> bool {
        if !self.has_cf || self.nodes.get(&target).is_some_and(|node| node.table) {
            return false;
        }
        // A completed table-root admission already proved non-membership for
        // every non-table proposal. After a cut, consult the immutable image
        // because admission may have stopped before this CF entry.
        !self.work.cut.get()
            || !crate::pe_load_config::guard_table_contains(
                self.image,
                crate::pe_load_config::GuardTable::CfFunction,
                target,
            )
            .unwrap_or(false)
    }

    pub(super) fn refresh_roots(&mut self) {
        let before = self.profile.refresh_work[2];
        if self.profile.enabled {
            self.profile.refresh_work[2][0] += 1;
        }
        let mut begin = 0;
        while begin < self.root_proposals.len() {
            if self.stride.tick() {
                return;
            }
            let target = self.root_proposals[begin].target;
            let mut end = begin + 1;
            while end < self.root_proposals.len() && self.root_proposals[end].target == target {
                if self.stride.tick() {
                    return;
                }
                end += 1;
            }
            let id = self
                .nodes
                .id(target)
                .expect("a root proposal was admitted as a node");
            // Observation reads node reason and incoming-call presence. Node
            // edits and support changes share the all-source dirty bitmap;
            // the following snapshot consumes it only after this pass.
            if !self.roots_dirty && !self.nodes.source_changed(id) {
                begin = end;
                continue;
            }
            if self.profile.enabled {
                self.profile.refresh_work[2][1] += 1;
            }
            let mut admitted = self.support.roots[id];
            let mut origin = self.support.root_reason[id].filter(|reason| {
                matches!(
                    reason,
                    Reason::ScopeFunclet { .. } | Reason::ProposerDemoted { .. }
                )
            });
            if self.roots_dirty {
                admitted = false;
                let mut reason = None;
                origin = None;
                for index in begin..end {
                    if self.stride.tick() {
                        return;
                    }
                    if self.profile.enabled {
                        self.profile.refresh_work[2][2] += 1;
                    }
                    let refusal = self.root_refusal(&self.root_proposals[index]);
                    self.root_proposals[index].set(Root::ADMISSIBLE, refusal.is_none());
                    admitted |= refusal.is_none();
                    reason = reason.or(refusal);
                    if matches!(
                        refusal,
                        Some(Reason::ScopeFunclet { .. } | Reason::ProposerDemoted { .. })
                    ) {
                        origin = origin.or(refusal);
                    }
                }
                let reason = origin.or(reason);
                if self.support.roots[id] != admitted || self.support.root_reason[id] != reason {
                    self.nodes.note_source(id);
                }
                self.support.set_root(id, admitted, reason);
            }
            let keep_early = matches!(
                self.nodes.by_id(id).reason,
                Some(Reason::JumpThunkTarget { .. })
            ) && (admitted || self.support.has_calls(id) || origin.is_none());
            if admitted || self.support.has_calls(id) || origin.is_some() {
                for index in begin..end {
                    let observed = self.root_proposals[index].admissible()
                        || (keep_early && self.root_proposals[index].observed());
                    self.root_proposals[index].set(Root::OBSERVED, observed);
                }
            }
            begin = end;
        }
        self.roots_dirty = false;
        if self.profile.enabled {
            eprintln!(
                "x86 work call roots: nodes={} proposals={}",
                self.profile.refresh_work[2][1] - before[1],
                self.profile.refresh_work[2][2] - before[2]
            );
        }
    }
}

fn root_output_bytes() -> u64 {
    // Output can retain every root's evidence, in a candidate vector or an
    // accepted row, including both blocks during vector growth.
    vec_unit(std::mem::size_of::<Evidence>())
        + vec_unit(std::mem::size_of::<(u32, Evidence)>())
        + heap_block(std::mem::size_of::<Evidence>())
}
/// Publication epochs let unchanged predicates inherit a completed snapshot.
/// Explicit stamps also retain the processed prefix of a cancelled pass.
#[derive(Clone, Copy, Default)]
pub(super) struct Publication([u8; 4]);
const _: () = assert!(3 * MAX_X86_PROMOTION_ROUNDS < u8::MAX as usize);
impl Publication {
    pub fn observe(&mut self, flags: &mut u8, phase: usize, previous: u8, tick: u8, publish: bool) {
        let bit = 1 << (phase + 3);
        if publish {
            self.0[phase] = tick;
            *flags |= bit;
        } else {
            if *flags & bit != 0 {
                self.0[phase] = self.0[phase].max(previous);
            }
            *flags &= !bit;
        }
    }
    pub fn phase(&self, flags: u8, ticks: &[u8; 4]) -> u8 {
        let mut last = 0;
        let mut phase = SOURCES_UNPUBLISHED;
        for (index, &tick) in ticks.iter().enumerate() {
            let stamp = self.0[index].max(if flags & (1 << (index + 3)) != 0 {
                tick
            } else {
                0
            });
            if stamp > last {
                last = stamp;
                phase = index as u8;
            }
        }
        phase
    }
}

#[cfg(test)]
#[cfg(rdex_x86_lab)]
mod publication_tests {
    use super::*;
    #[test]
    fn lazy_publication_matches_eager_refresh_and_partial_cuts() {
        for seed in 0..100u64 {
            let mut random = seed + 1;
            let mut value = Publication::default();
            let mut flags = 0;
            let mut ticks = [0; 4];
            let mut active = [false; 4];
            let mut eager = SOURCES_UNPUBLISHED;
            let mut tick = 0;
            for _ in 0..64 {
                for phase in 0..3 {
                    tick += 1;
                    random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
                    let publish = random >> 63 != 0;
                    if publish != active[phase] || ticks[phase] == 0 {
                        value.observe(&mut flags, phase, ticks[phase], tick, publish);
                        active[phase] = publish;
                    }
                    ticks[phase] = tick;
                    if publish {
                        eager = phase as u8;
                    }
                    assert_eq!(value.phase(flags, &ticks), eager);
                }
            }
            // Only this node was processed before cancellation: no global advance.
            tick += 1;
            value.observe(&mut flags, 3, ticks[3], tick, true);
            assert_eq!(value.phase(flags, &ticks), 3);
        }
    }
}

#[cfg(test)]
#[cfg(rdex_x86_lab)]
#[path = "root_review_tests.rs"]
mod root_review_tests;
/// The reviews' engine constructor, for the fixture-image tests (review I1).
#[cfg(test)]
#[cfg(rdex_x86_lab)]
pub(super) use root_review_tests::engine as review_engine;

impl Engine<'_, '_, '_> {
    /// Called only during the pre-read, while roots are still in site order.
    /// The source scan already established each contiguous relocated-pointer
    /// run, including pointers whose known target needed no root proposal.
    pub(super) fn mark_dispatch_run(&mut self, table: u32, from: u32) {
        let begin = self.root_proposals.partition_point(|p| p.site < from);
        let Some(first) = self.root_proposals.get(begin) else {
            return;
        };
        let run = first.run();
        if run > table {
            return;
        }
        for p in &mut self.root_proposals[begin..] {
            if p.run() != run || p.suspect() || self.checkpoint.poll() {
                break;
            }
            p.set(Root::SUSPECT, true);
        }
    }
}
