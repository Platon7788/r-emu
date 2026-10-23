//! The arbiter: claims in, a sorted and disjoint tree of items out (task
//! K3b, design D1). The rules are the module doc's (`super`).
//!
//! # What bounds the work (K3b security review)
//!
//! A ceiling bounds the work, not only the result. Every list the arbiter
//! grows has its own ceiling in [`crate::limits`], and reaching one is a
//! `PE0259` naming the count reached with a partial map:
//!
//! * items, at every level: [`MAX_DATA_ITEMS_PER_IMAGE`];
//! * nesting: [`MAX_DATA_NESTING_DEPTH`] levels, so a claim descends at most
//!   that far and no recursion is deeper;
//! * the contested claims of one item and of the map:
//!   [`MAX_DATA_CONTESTED_PER_ITEM`], [`MAX_DATA_CONTESTED_PER_IMAGE`]; a
//!   claim that loses is kept on one winner, not on every item it overlaps;
//! * the proofs of one item: [`MAX_DATA_PROOFS_PER_ITEM`];
//! * the findings: [`MAX_DATA_DIAGNOSTICS_PER_IMAGE`], and a `PE0257`
//!   lists at most [`LISTED`] claims by name;
//! * the work itself: every node visited, moved, merged or compared is a
//!   step, at most [`MAX_DATA_ARBITER_STEPS`] in all; the probe is asked
//!   every [`POLL_STEPS`] steps, and the claims past the budget are not
//!   placed.
//!
//! The moves that could repeat (a contest absorbing an earlier contest's
//! children) merge the smaller map into the larger, so each child moves
//! `O(log n)` times; with the step budget on top, the total is bounded
//! whatever the claims' pattern.

use std::collections::BTreeMap;

use super::references::{AccessGroup, Offset};
use super::sources::{Layout, display_name};
use super::{
    Ceilings, ContestedClaim, DataItem, GlobalType, HeaderStructure, ItemExtent, ItemKind,
    ItemName, PartialReason, PointerTableShape, PointerTarget, ValueOrigin, Width,
};
use crate::cancel::{Cancelled, Checkpoint, PER_ITEM};
use crate::diagnostics::{DATA_CLAIMS_CONTESTED, DATA_MAP_CEILING, Diagnostics, Refusal};
use crate::evidence::{ProofStep, Tier};
#[cfg(doc)]
use crate::limits::{
    MAX_DATA_ARBITER_STEPS, MAX_DATA_CONTESTED_PER_IMAGE, MAX_DATA_CONTESTED_PER_ITEM,
    MAX_DATA_DIAGNOSTICS_PER_IMAGE, MAX_DATA_ITEMS_PER_IMAGE, MAX_DATA_NESTING_DEPTH,
    MAX_DATA_PROOFS_PER_ITEM,
};

/// The claims a `PE0257` names one by one; the rest are counted.
const LISTED: usize = 8;

/// How many steps pass between two asks of the probe.
const POLL_STEPS: u64 = 1 << 16;

/// One source's statement about a range.
#[derive(Debug, Clone)]
pub(super) struct Claim {
    pub(super) start: u32,
    pub(super) end: u32,
    pub(super) extent: ItemExtent,
    pub(super) kind: ItemKind,
    pub(super) name: Option<ItemName>,
    pub(super) tier: Tier,
    pub(super) proofs: Vec<ProofStep>,
}

/// A relocated word: a pointer by the loader's record, absorbed by any item
/// that holds it, an item of its own where none does.
#[derive(Debug, Clone, Copy)]
pub(super) struct Word {
    pub(super) start: u32,
    pub(super) width: u8,
    pub(super) target: PointerTarget,
}

/// A vftable's RTTI meta word (task K3e-R1): the pointer-sized word just
/// before the address point, which holds the address of the vftable's
/// complete object locator.
#[derive(Debug, Clone, Copy)]
pub(super) struct Meta {
    /// The vftable's address point, as an RVA.
    pub(super) vftable: u32,
    /// The complete object locator's VA, which the type recovery read from
    /// the word and proved an RTTI object.
    pub(super) col: u64,
    /// The word's width in bytes.
    pub(super) width: u8,
}

/// The order of confidence: `Proven`, then a run's `Observed`, then
/// `Inferred`, then `Candidate`.
fn rank(tier: &Tier) -> u8 {
    match tier {
        Tier::Proven => 0,
        Tier::Observed { .. } => 1,
        Tier::Inferred => 2,
        Tier::Candidate => 3,
    }
}

/// An item being built: its children in a map until the end, and how many
/// levels lie below it (an upper bound: it never shrinks).
#[derive(Debug)]
struct Node {
    item: DataItem,
    kids: BTreeMap<u32, Node>,
    height: usize,
}

impl Node {
    fn contains(&self, start: u32, end: u32) -> bool {
        self.item.start <= start && end <= self.item.end
    }

    /// A same-tier contest's item: an unknown range whose claims include
    /// `PE0257` rivals.
    fn is_contest(&self) -> bool {
        matches!(self.item.kind, ItemKind::Unknown { .. })
            && self
                .item
                .contested
                .iter()
                .any(|c| c.code == Some(DATA_CLAIMS_CONTESTED))
    }
}

/// `item` (its children dropped) as a contested claim with `code`.
fn contested_item(item: DataItem, code: Option<&'static str>) -> ContestedClaim {
    ContestedClaim {
        start: item.start,
        end: item.end,
        kind: item.kind,
        name: item.name,
        tier: item.tier,
        proofs: item.proofs,
        code,
    }
}

/// `claim` as a contested claim with `code`.
fn contested_of(claim: Claim, code: Option<&'static str>) -> ContestedClaim {
    ContestedClaim {
        start: claim.start,
        end: claim.end,
        kind: claim.kind,
        name: claim.name,
        tier: claim.tier,
        proofs: claim.proofs,
        code,
    }
}

/// Whether an item of kind `parent` holds a claim of kind `child` as its
/// child (design D1: "an IAT slot inside the import address table, a field
/// inside a header structure"; task K3e, the controller's nesting ruling: a
/// relocated word or an accessed field inside a class global, a class
/// array, a CRT table or a pointer table is that item's child).
fn admits(parent: &ItemKind, child: &ItemKind) -> bool {
    matches!(
        (parent, child),
        (
            ItemKind::Structure(HeaderStructure::ImportAddressTable),
            ItemKind::ImportSlot { .. }
        ) | (ItemKind::Structure(_), ItemKind::Structure(_))
    ) || (holds_fields(parent)
        && matches!(child, ItemKind::Pointer { .. } | ItemKind::Unknown { .. }))
}

/// Whether an item of kind `kind` holds the relocated words and the accessed
/// fields inside it as children (task K3e): a class global, a class array,
/// a CRT table, a pointer table.
fn holds_fields(kind: &ItemKind) -> bool {
    matches!(
        kind,
        ItemKind::Global {
            ty: GlobalType::Class { .. } | GlobalType::ClassArray { .. },
        } | ItemKind::CrtTable(_)
            | ItemKind::PointerTable { .. }
    )
}

/// Whether an item of kind `parent` at `tier` **subsumes** a claim of kind
/// `child` inside it (task K3c): a CRT table found by at least two sources
/// (`Inferred` or better) is the same run of function pointers a shape-only
/// pointer-table claim saw, said more exactly. Whatever the claim's tier,
/// the table keeps the bytes and the claim is kept on it as contested (no
/// code: the two agree on the bytes, not on how much they know). A
/// `Candidate` table (the bracket alone) subsumes nothing.
fn subsumes(parent: &ItemKind, tier: &Tier, child: &ItemKind) -> bool {
    matches!(parent, ItemKind::CrtTable(_))
        && rank(tier) <= rank(&Tier::Inferred)
        && matches!(
            child,
            ItemKind::PointerTable {
                shape: PointerTableShape::FnSlice
                    | PointerTableShape::Unknown
                    | PointerTableShape::TlsCallbacks,
                ..
            }
        )
}

/// The kind two claims of the same range agree on, or `None` when they
/// disagree. An unknown kind (bytes an export names and nothing types)
/// agrees with every kind.
fn merge_kind(a: &ItemKind, b: &ItemKind) -> Option<ItemKind> {
    match (a, b) {
        (ItemKind::Unknown { .. }, other) | (other, ItemKind::Unknown { .. }) => {
            Some(other.clone())
        }
        (ItemKind::VTable { class: x }, ItemKind::VTable { class: y }) => match (x, y) {
            (Some(x), Some(y)) if display_name(&x.name) == display_name(&y.name) => {
                // The one an artifact keyed is the richer.
                let richer = if x.key.is_some() || x.id.is_some() {
                    x
                } else {
                    y
                };
                Some(ItemKind::VTable {
                    class: Some(richer.clone()),
                })
            }
            (Some(x), None) | (None, Some(x)) => Some(ItemKind::VTable {
                class: Some(x.clone()),
            }),
            (None, None) => Some(a.clone()),
            _ => None,
        },
        (ItemKind::PointerTable { shape: s, .. }, ItemKind::PointerTable { shape: t, .. })
            if s == t =>
        {
            Some(a.clone())
        }
        // A vtable is a run of function pointers: the shape alone (a slice
        // of function entries, a run of code pointers) says less than it.
        (
            vtable @ ItemKind::VTable { .. },
            ItemKind::PointerTable {
                shape: PointerTableShape::FnSlice | PointerTableShape::Unknown,
                ..
            },
        )
        | (
            ItemKind::PointerTable {
                shape: PointerTableShape::FnSlice | PointerTableShape::Unknown,
                ..
            },
            vtable @ ItemKind::VTable { .. },
        ) => Some(vtable.clone()),
        _ if a == b => Some(a.clone()),
        _ => None,
    }
}

/// One ceiling's counter: how many were kept, how many were not.
#[derive(Debug, Default, Clone, Copy)]
struct Counter {
    kept: u64,
    dropped: u64,
}

/// The work counters and the findings of one arbitration.
struct Ctx {
    ceilings: Ceilings,
    base: u64,
    steps: u64,
    /// The step budget ran out: no claim is placed past it.
    exhausted: bool,
    items: Counter,
    nesting: Counter,
    /// Contested claims kept, and those the image's ceiling turned away.
    contested: Counter,
    /// Contested claims an item's ceiling turned away (`kept` unused).
    contested_on_item: Counter,
    proofs: Counter,
    findings: Counter,
    unplaced: u64,
    diagnostics: Diagnostics,
}

impl Ctx {
    /// Charge `n` steps; `false` once the budget is spent.
    fn step(&mut self, n: usize) -> bool {
        self.steps = self.steps.saturating_add(n as u64);
        if self.steps > self.ceilings.steps {
            self.exhausted = true;
        }
        !self.exhausted
    }

    /// Room for one more item.
    fn room(&mut self) -> bool {
        if self.items.kept < self.ceilings.items as u64 {
            self.items.kept += 1;
            true
        } else {
            self.items.dropped += 1;
            false
        }
    }

    /// Keep `claim` on `item`, under the per-item and the per-image ceiling;
    /// a claim past one is counted against the ceiling that turned it away
    /// (task K3h-d: the two were one count, so a map whose one item reached
    /// its 64 said the image's ceiling of 1 Mi was reached at 200).
    fn contest(&mut self, item: &mut DataItem, claim: ContestedClaim) {
        if item.contested.len() >= self.ceilings.contested_per_item {
            self.contested_on_item.dropped += 1;
        } else if self.contested.kept >= self.ceilings.contested as u64 {
            self.contested.dropped += 1;
        } else {
            self.contested.kept += 1;
            item.contested.push(claim);
        }
    }

    /// Add `proof` to `item` unless it is there, under the per-item ceiling.
    fn prove(&mut self, item: &mut DataItem, proof: ProofStep) {
        self.step(item.proofs.len());
        self.keep_proof(&mut item.proofs, &mut item.repeated_proofs, proof);
    }

    /// Keep `proof` in `proofs` unless it is there; past the per-rule
    /// ceiling (task K3h-g) it is counted in `repeated` under its rule id,
    /// and past the per-item one it is dropped and counted against the
    /// image. The caller charges the steps.
    fn keep_proof(
        &mut self,
        proofs: &mut Vec<ProofStep>,
        repeated: &mut Vec<(&'static str, u64)>,
        proof: ProofStep,
    ) {
        if proofs.contains(&proof) {
            return;
        }
        let rule = proof.rule_id();
        let same = proofs.iter().filter(|p| p.rule_id() == rule).count();
        if same >= self.ceilings.proofs_per_rule {
            match repeated.iter_mut().find(|(r, _)| *r == rule) {
                Some((_, count)) => *count = count.saturating_add(1),
                None => repeated.push((rule, 1)),
            }
        } else if proofs.len() < self.ceilings.proofs_per_item {
            proofs.push(proof);
        } else {
            self.proofs.dropped += 1;
        }
    }

    /// Record a finding, under the ceiling.
    fn say(&mut self, finding: Refusal) {
        if self.findings.kept < self.ceilings.diagnostics as u64 {
            self.findings.kept += 1;
            self.diagnostics.push(finding);
        } else {
            self.findings.dropped += 1;
        }
    }

    /// A node of `claim`, its proofs held to the ceiling.
    fn node(&mut self, mut claim: Claim) -> Node {
        let mut proofs = Vec::new();
        let mut repeated = Vec::new();
        // Not charged to the step budget, as the truncation this replaced
        // was not (the step model the sweep tests pin): each proof costs at
        // most two scans of the `MAX_DATA_PROOFS_PER_ITEM` kept, and the
        // claim's proofs were each charged by the source that made them.
        for proof in std::mem::take(&mut claim.proofs) {
            self.keep_proof(&mut proofs, &mut repeated, proof);
        }
        claim.proofs = proofs;
        Node {
            item: DataItem {
                start: claim.start,
                end: claim.end,
                extent: claim.extent,
                kind: claim.kind,
                name: claim.name,
                tier: claim.tier,
                proofs: claim.proofs,
                repeated_proofs: repeated,
                contested: Vec::new(),
                children: Vec::new(),
                value: ValueOrigin::File,
                current: None,
            },
            kids: BTreeMap::new(),
            height: 0,
        }
    }
}

/// The keys of the nodes of `level` that overlap `[start, end)`, ascending,
/// each a step.
fn overlapping(level: &BTreeMap<u32, Node>, start: u32, end: u32, ctx: &mut Ctx) -> Vec<u32> {
    let mut keys = Vec::new();
    for (key, node) in level.range(..end).rev() {
        if node.item.end > start {
            keys.push(*key);
        } else {
            break;
        }
    }
    keys.reverse();
    ctx.step(keys.len() + 1);
    keys
}

/// Merge `from` into `into`, the smaller into the larger, a step per move.
fn merge_maps(into: &mut BTreeMap<u32, Node>, mut from: BTreeMap<u32, Node>, ctx: &mut Ctx) {
    if from.len() > into.len() {
        std::mem::swap(into, &mut from);
    }
    ctx.step(from.len());
    into.extend(from);
}

/// What the arbitration adds to the map's findings.
pub(super) struct Arbitration {
    pub(super) diagnostics: Diagnostics,
    pub(super) partial: Vec<PartialReason>,
    /// The steps spent (read by the hostile-input test).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) steps: u64,
}

/// The arbiter of one image.
pub(super) struct Arbiter {
    top: BTreeMap<u32, Node>,
    ctx: Ctx,
}

impl Arbiter {
    /// An empty map under `ceilings`, for an image at `base`.
    pub(super) fn new(ceilings: &Ceilings, base: u64) -> Arbiter {
        Arbiter {
            top: BTreeMap::new(),
            ctx: Ctx {
                ceilings: *ceilings,
                base,
                steps: 0,
                exhausted: false,
                items: Counter::default(),
                nesting: Counter::default(),
                contested: Counter::default(),
                contested_on_item: Counter::default(),
                proofs: Counter::default(),
                findings: Counter::default(),
                unplaced: 0,
                diagnostics: Diagnostics::new(),
            },
        }
    }

    /// Place every claim: the best tier first, and within a tier by start,
    /// the longest first, so a container is placed before what it holds.
    pub(super) fn place_all(
        &mut self,
        mut claims: Vec<Claim>,
        checkpoint: &Checkpoint<'_>,
    ) -> Result<(), Cancelled> {
        let claims = ordered_under(
            std::mem::take(&mut claims),
            |c| (rank(&c.tier), c.start, std::cmp::Reverse(c.end)),
            checkpoint,
        )?;
        let mut stride = checkpoint.stride(PER_ITEM);
        let mut next_poll = self.ctx.steps + POLL_STEPS;
        for claim in claims {
            if stride.tick() {
                return Err(Cancelled);
            }
            if self.ctx.steps >= next_poll {
                next_poll = self.ctx.steps + POLL_STEPS;
                checkpoint.check()?;
            }
            if self.ctx.exhausted {
                self.ctx.unplaced += 1;
                continue;
            }
            place_in(&mut self.top, claim, u32::MAX, 0, &mut self.ctx);
        }
        Ok(())
    }

    /// Absorb every relocated word into the item that holds it, or place it
    /// as a pointer where none does.
    pub(super) fn absorb_words(
        &mut self,
        mut words: Vec<Word>,
        checkpoint: &Checkpoint<'_>,
    ) -> Result<(), Cancelled> {
        let words = ordered_under(std::mem::take(&mut words), |w| w.start, checkpoint)?;
        let mut stride = checkpoint.stride(PER_ITEM);
        let mut next_poll = self.ctx.steps + POLL_STEPS;
        for word in words {
            if stride.tick() {
                return Err(Cancelled);
            }
            if self.ctx.steps >= next_poll {
                next_poll = self.ctx.steps + POLL_STEPS;
                checkpoint.check()?;
            }
            if self.ctx.exhausted {
                self.ctx.unplaced += 1;
                continue;
            }
            absorb(&mut self.top, word, u32::MAX, 0, &mut self.ctx);
        }
        Ok(())
    }

    /// Make each vftable's RTTI meta word part of its vtable (task K3e-R1):
    /// the top-level vtable item at the address point grows to start at the
    /// word, and the word is its first child, a pointer whose proof is the
    /// complete object locator it holds (with the relocation that covers
    /// it, where one does). So `items()` stays a disjoint partition, the
    /// child lies inside its parent, and `item_at` on the address point
    /// still finds the vtable. A word another item holds (anything but the
    /// bare pointer a relocation made of it) is left where it is. A step is
    /// charged before each word, and the words past the budget are not
    /// attached.
    pub(super) fn attach_meta_words(
        &mut self,
        mut metas: Vec<Meta>,
        checkpoint: &Checkpoint<'_>,
    ) -> Result<(), Cancelled> {
        let metas = ordered_under(std::mem::take(&mut metas), |m| m.vftable, checkpoint)?;
        let mut stride = checkpoint.stride(PER_ITEM);
        let mut next_poll = self.ctx.steps.saturating_add(POLL_STEPS);
        for meta in metas {
            if stride.tick() {
                return Err(Cancelled);
            }
            if self.ctx.steps >= next_poll {
                next_poll = self.ctx.steps.saturating_add(POLL_STEPS);
                checkpoint.check()?;
            }
            if self.ctx.exhausted || !self.ctx.step(1) {
                self.ctx.unplaced += 1;
                continue;
            }
            attach_meta(&mut self.top, meta, &mut self.ctx);
        }
        Ok(())
    }

    /// Fill the gaps of every data section with unknown items, and hand out
    /// the sorted tree.
    pub(super) fn finish(
        mut self,
        layout: &Layout,
        groups: &[AccessGroup],
        checkpoint: &Checkpoint<'_>,
    ) -> Result<(Vec<DataItem>, Arbitration), Cancelled> {
        // An access group inside a class global, a class array, a CRT table
        // or a pointer table is that item's child (task K3e).
        for group in groups {
            if self.ctx.exhausted {
                break;
            }
            let keys = overlapping(&self.top, group.start, group.end, &mut self.ctx);
            let [key] = keys[..] else { continue };
            let Some(node) = self.top.get_mut(&key) else {
                continue;
            };
            if !node.contains(group.start, group.end)
                || !holds_fields(&node.item.kind)
                || 1 >= self.ctx.ceilings.depth
            {
                continue;
            }
            let (width, proof) = accessed_width(&group.offsets);
            let parent_end = node.item.end;
            let below = place_in(
                &mut node.kids,
                Claim {
                    start: group.start,
                    end: group.end,
                    extent: ItemExtent::AtLeast,
                    kind: ItemKind::Unknown { width },
                    name: None,
                    tier: Tier::Proven,
                    proofs: proof.into_iter().collect(),
                },
                parent_end,
                1,
                &mut self.ctx,
            );
            node.height = node.height.max(below + 1);
        }
        let mut gaps = Vec::new();
        // Asked per item walked and per gap made (task K3h: a Chromium
        // image's data sections held the probe unasked for 78 ms here).
        let mut walk = checkpoint.stride(PER_ITEM);
        for &(start, file_end, end, executable) in &layout.sections {
            checkpoint.check()?;
            if executable {
                continue;
            }
            let mut cursor = start;
            let plain = |from: u32, to: u32, gaps: &mut Vec<Gap>| {
                // Split at the end of the file's bytes.
                let cut = file_end.clamp(from, to);
                if from < cut {
                    gaps.push(Gap::Plain(from, cut, Width::NotAccessed));
                }
                if cut < to {
                    let width = if layout.origin == ValueOrigin::File {
                        Width::ZeroFill
                    } else {
                        Width::NotAccessed
                    };
                    gaps.push(Gap::Plain(cut, to, width));
                }
            };
            // A gap's accessed runs are items of their own (task K3f).
            let add = |from: u32, to: u32, gaps: &mut Vec<Gap>, ctx: &mut Ctx| {
                let mut at = from;
                let first = groups.partition_point(|g| g.start < from);
                for (index, group) in groups[first..]
                    .iter()
                    .enumerate()
                    .take_while(|(_, g)| g.start < to)
                {
                    ctx.step(1);
                    if group.start > at {
                        plain(at, group.start, gaps);
                    }
                    let end = group.end.min(to);
                    gaps.push(Gap::Accessed(first + index, end));
                    at = end;
                }
                if at < to {
                    plain(at, to, gaps);
                }
            };
            for key in overlapping(&self.top, start, end, &mut self.ctx) {
                if walk.tick() {
                    return Err(Cancelled);
                }
                let node = &self.top[&key];
                let node_start = node.item.start;
                let node_end = node.item.end;
                if node_start > cursor {
                    add(cursor, node_start, &mut gaps, &mut self.ctx);
                }
                cursor = cursor.max(node_end);
            }
            if cursor < end {
                add(cursor, end, &mut gaps, &mut self.ctx);
            }
        }
        for gap in gaps {
            if walk.tick() {
                return Err(Cancelled);
            }
            if !self.ctx.room() {
                continue;
            }
            let node = match gap {
                Gap::Plain(start, end, width) => self.ctx.node(Claim {
                    start,
                    end,
                    extent: ItemExtent::Stated,
                    kind: ItemKind::Unknown { width },
                    name: None,
                    tier: Tier::Proven,
                    proofs: Vec::new(),
                }),
                Gap::Accessed(index, end) => accessed(&groups[index], end, &mut self.ctx),
            };
            self.top.insert(node.item.start, node);
        }
        let partial = self.ceilings_reached();
        let mut stride = checkpoint.stride(PER_ITEM);
        let items = into_items(self.top, layout, &mut stride)?;
        Ok((
            items,
            Arbitration {
                diagnostics: self.ctx.diagnostics,
                partial,
                steps: self.ctx.steps,
            },
        ))
    }

    /// A `PE0259` and a partial reason for each ceiling the arbitration
    /// reached, naming the count reached.
    fn ceilings_reached(&mut self) -> Vec<PartialReason> {
        let c = self.ctx.ceilings;
        let rows: [(&'static str, u64, u64, u64, &str); 7] = [
            (
                "MAX_DATA_ITEMS_PER_IMAGE",
                c.items as u64,
                self.ctx.items.kept + self.ctx.items.dropped,
                self.ctx.items.dropped,
                "claims and gaps past it are not in the map",
            ),
            (
                "MAX_DATA_NESTING_DEPTH",
                c.depth as u64,
                c.depth as u64 + self.ctx.nesting.dropped,
                self.ctx.nesting.dropped,
                "claims nested deeper are not in the map",
            ),
            (
                "MAX_DATA_CONTESTED_PER_ITEM",
                c.contested_per_item as u64,
                c.contested_per_item as u64 + self.ctx.contested_on_item.dropped,
                self.ctx.contested_on_item.dropped,
                "contested claims past it on their item are counted, not kept",
            ),
            (
                "MAX_DATA_CONTESTED_PER_IMAGE",
                c.contested as u64,
                self.ctx.contested.kept + self.ctx.contested.dropped,
                self.ctx.contested.dropped,
                "contested claims past it are counted, not kept",
            ),
            (
                "MAX_DATA_PROOFS_PER_ITEM",
                c.proofs_per_item as u64,
                c.proofs_per_item as u64 + self.ctx.proofs.dropped,
                self.ctx.proofs.dropped,
                "proofs past it are not kept on their item",
            ),
            (
                "MAX_DATA_DIAGNOSTICS_PER_IMAGE",
                c.diagnostics as u64,
                self.ctx.findings.kept + self.ctx.findings.dropped,
                self.ctx.findings.dropped,
                "findings past it are counted, not kept",
            ),
            (
                "MAX_DATA_ARBITER_STEPS",
                c.steps,
                self.ctx.steps,
                self.ctx.unplaced,
                "claims past the budget are not placed",
            ),
        ];
        let mut partial = Vec::new();
        for (limit, cap, reached, dropped, what) in rows {
            let hit = if limit == "MAX_DATA_ARBITER_STEPS" {
                self.ctx.exhausted
            } else {
                dropped > 0
            };
            if !hit {
                continue;
            }
            // Ceiling findings are never themselves dropped.
            self.ctx.diagnostics.push(Refusal::degraded(
                "data map ceiling",
                format!(
                    "the data map reached its ceiling {limit} ({cap}): the count reached is {reached}, and the {dropped} {what}"
                ),
                DATA_MAP_CEILING,
            ));
            partial.push(PartialReason::Ceiling {
                limit,
                cap,
                reached,
            });
        }
        partial
    }
}

/// Bytes of a data section no claim covers.
enum Gap {
    /// Not accessed, or the zero fill: one unknown item.
    Plain(u32, u32, Width),
    /// The access group at this index, cut at this end.
    Accessed(usize, u32),
}

/// An accessed item's width: its first offset's summary, `mixed` when the
/// bytes it holds were accessed at more than one width.
fn accessed_width(offsets: &[Offset]) -> (Width, Option<ProofStep>) {
    let Some(first) = offsets.first() else {
        return (Width::NotAccessed, None);
    };
    let Some(bytes) = first.tally.summary() else {
        return (Width::NotAccessed, None);
    };
    let mut widths: Vec<u8> = offsets
        .iter()
        .flat_map(|o| o.tally.widths().iter().map(|w| w.0))
        .collect();
    widths.sort_unstable();
    widths.dedup();
    let mixed = widths.len() > 1 || offsets.iter().any(|o| o.tally.mixed());
    let accesses = offsets
        .iter()
        .fold(0u32, |n, o| n.saturating_add(o.tally.count()));
    (
        Width::Accessed {
            bytes,
            mixed,
            accesses,
        },
        Some(ProofStep::AccessWidth {
            site: first.site,
            bytes,
            accesses: first.tally.count(),
        }),
    )
}

/// The item of an access group, cut at `end`: one item, marked mixed when
/// its bytes were read at more than one width, and never split (VectRE
/// sign-off item 7: children follow the proven fields).
///
/// The accesses prove no field inside a group. A group is formed of the
/// accesses whose extents overlap, so every offset past its first lies
/// inside an earlier, wider read (`mov rbx, [g + 8]` and `mov eax, [g +
/// 12]`, an `/Od` copy of a 16-byte struct's last half): that read says the
/// bytes are read together, and the later offset is no field boundary.
/// Until task K3h each offset was a child of its own, and the padding of
/// `tokenTable`'s elements became a field.
fn accessed(group: &AccessGroup, end: u32, ctx: &mut Ctx) -> Node {
    let offsets: Vec<Offset> = group
        .offsets
        .iter()
        .copied()
        .take_while(|o| o.rva < end)
        .collect();
    ctx.step(offsets.len());
    let (width, proof) = accessed_width(&offsets);
    ctx.node(Claim {
        start: group.start,
        end,
        extent: ItemExtent::AtLeast,
        kind: ItemKind::Unknown { width },
        name: None,
        tier: Tier::Proven,
        proofs: proof.into_iter().collect(),
    })
}

/// `level`'s nodes as items, children and values set, in order.
fn into_items(
    level: BTreeMap<u32, Node>,
    layout: &Layout,
    stride: &mut crate::cancel::Stride<'_, '_>,
) -> Result<Vec<DataItem>, Cancelled> {
    // Sized once (task CANCEL-COLD-GAPS): grown by doubling, the top level's
    // last reallocation copied every item made so far — millions on the
    // Chromium image, the 95–107 ms its map spent between two asks here.
    let mut out = Vec::with_capacity(level.len());
    for (_, node) in level {
        if stride.tick() {
            return Err(Cancelled);
        }
        let mut item = node.item;
        item.value = layout.value_at(item.start);
        item.children = into_items(node.kids, layout, stride)?;
        out.push(item);
    }
    Ok(out)
}

/// A short description of a claim for a `PE0257` message.
fn described(kind: &ItemKind, start: u32, end: u32, base: u64) -> String {
    format!(
        "`{}` at {:#x}..{:#x}",
        kind.name(),
        base + u64::from(start),
        base + u64::from(end)
    )
}

/// Place `claim` in `level`, `depth` levels down (whose items lie below
/// `bound`). Answers the height of the node at this level that now holds
/// the claim (0 when it was not placed).
fn place_in(
    level: &mut BTreeMap<u32, Node>,
    claim: Claim,
    bound: u32,
    depth: usize,
    ctx: &mut Ctx,
) -> usize {
    let keys = overlapping(level, claim.start, claim.end, ctx);
    if keys.is_empty() {
        if ctx.room() {
            let node = ctx.node(claim);
            level.insert(node.item.start, node);
        }
        return 0;
    }
    if let [key] = keys[..] {
        let next_start = level
            .range((std::ops::Bound::Excluded(key), std::ops::Bound::Unbounded))
            .next()
            .map_or(bound, |(k, _)| (*k).min(bound));
        let node = level.get_mut(&key).expect("an overlapping key");
        // A CRT table holds the run a shape-only claim saw inside it.
        if node.contains(claim.start, claim.end)
            && subsumes(&node.item.kind, &node.item.tier, &claim.kind)
        {
            ctx.contest(&mut node.item, contested_of(claim, None));
            return node.height;
        }
        // The same item seen twice: one item, every proof.
        if !node.is_contest()
            && node.item.start == claim.start
            && let Some(kind) = merge_kind(&node.item.kind, &claim.kind)
        {
            let merged = match (node.item.extent, claim.extent) {
                _ if node.item.end == claim.end => Some((
                    node.item.end,
                    if node.item.extent == ItemExtent::Stated || claim.extent == ItemExtent::Stated
                    {
                        ItemExtent::Stated
                    } else {
                        ItemExtent::AtLeast
                    },
                )),
                (ItemExtent::AtLeast, ItemExtent::Stated) if claim.end > node.item.end => {
                    Some((claim.end, ItemExtent::Stated))
                }
                (ItemExtent::Stated, ItemExtent::AtLeast) if claim.end < node.item.end => {
                    Some((node.item.end, ItemExtent::Stated))
                }
                (ItemExtent::AtLeast, ItemExtent::AtLeast) => {
                    Some((node.item.end.max(claim.end), ItemExtent::AtLeast))
                }
                _ => None,
            };
            // Only the last child can end past a grown end.
            let kids_fit = |end: u32| {
                node.kids
                    .values()
                    .next_back()
                    .is_none_or(|k| k.item.end <= end)
            };
            if let Some((end, extent)) = merged
                && end <= next_start
                && kids_fit(end)
            {
                node.item.kind = kind;
                node.item.end = end;
                node.item.extent = extent;
                if rank(&claim.tier) < rank(&node.item.tier) {
                    node.item.tier = claim.tier;
                }
                if node.item.name.is_none() {
                    node.item.name = claim.name;
                }
                let height = node.height;
                for proof in claim.proofs {
                    ctx.prove(&mut node.item, proof);
                }
                return height;
            }
        }
        if node.contains(claim.start, claim.end) && admits(&node.item.kind, &claim.kind) {
            if depth + 1 >= ctx.ceilings.depth {
                ctx.nesting.dropped += 1;
                return 0;
            }
            let end = node.item.end;
            let below = place_in(&mut node.kids, claim, end, depth + 1, ctx);
            node.height = node.height.max(below + 1);
            return node.height;
        }
    }
    // A CRT table placed after the runs it holds: it takes their bytes, and
    // they are kept on it.
    let takes = keys.iter().all(|k| {
        let node = &level[k];
        claim.start <= node.item.start
            && node.item.end <= claim.end
            && subsumes(&claim.kind, &claim.tier, &node.item.kind)
    });
    if takes {
        if !ctx.room() {
            return 0;
        }
        let mut node = ctx.node(claim);
        ctx.step(keys.len());
        for key in keys {
            let old = level.remove(&key).expect("an overlapping key");
            ctx.step(old.kids.len());
            for (_, kid) in old.kids {
                ctx.contest(&mut node.item, contested_item(kid.item, None));
            }
            ctx.contest(&mut node.item, contested_item(old.item, None));
        }
        level.insert(node.item.start, node);
        return 0;
    }
    // A container of what it overlaps: it adopts them, unless that nests
    // them past the depth ceiling.
    let adopts = keys.iter().all(|k| {
        let node = &level[k];
        claim.start <= node.item.start
            && node.item.end <= claim.end
            && admits(&claim.kind, &node.item.kind)
    });
    if adopts {
        let height = 1 + keys.iter().map(|k| level[k].height).max().unwrap_or(0);
        if depth + height >= ctx.ceilings.depth {
            ctx.nesting.dropped += 1;
            return 0;
        }
        if !ctx.room() {
            return 0;
        }
        let mut node = ctx.node(claim);
        node.height = height;
        ctx.step(keys.len());
        for key in keys {
            let kid = level.remove(&key).expect("an overlapping key");
            node.kids.insert(key, kid);
        }
        level.insert(node.item.start, node);
        return height;
    }
    conflict(level, claim, keys, ctx)
}

/// `claim` overlaps the nodes at `keys` and nests with none of them: the
/// better tier wins, and a tie is a contest (`PE0257`).
fn conflict(level: &mut BTreeMap<u32, Node>, claim: Claim, keys: Vec<u32>, ctx: &mut Ctx) -> usize {
    let mine = rank(&claim.tier);
    // A better tier holds some of the bytes: the claim is kept on the first
    // item that beat it (once, not on every item it overlaps).
    if let Some(key) = keys
        .iter()
        .find(|k| rank(&level[*k].item.tier) < mine)
        .copied()
    {
        let node = level.get_mut(&key).expect("an overlapping key");
        ctx.contest(&mut node.item, contested_of(claim, None));
        return 0;
    }
    let removed: Vec<Node> = keys
        .iter()
        .map(|k| level.remove(k).expect("an overlapping key"))
        .collect();
    ctx.step(removed.len());
    let best = removed
        .iter()
        .map(|n| rank(&n.item.tier))
        .min()
        .unwrap_or(u8::MAX);
    if best > mine {
        // The claim beats every item it overlaps: they are kept on it, and
        // the children it holds stay its children.
        let mut node = ctx.node(claim);
        for old in removed {
            node.height = node.height.max(old.height);
            ctx.step(old.kids.len());
            let mut adopted = BTreeMap::new();
            for (key, kid) in old.kids {
                if node.contains(kid.item.start, kid.item.end)
                    && admits(&node.item.kind, &kid.item.kind)
                {
                    adopted.insert(key, kid);
                } else {
                    ctx.contest(&mut node.item, contested_item(kid.item, None));
                }
            }
            merge_maps(&mut node.kids, adopted, ctx);
            ctx.contest(&mut node.item, contested_item(old.item, None));
        }
        let height = node.height;
        level.insert(node.item.start, node);
        return height;
    }
    // Same tier: never a pick. One unknown item covers them all.
    let start = removed
        .iter()
        .map(|n| n.item.start)
        .chain([claim.start])
        .min()
        .unwrap_or(claim.start);
    let end = removed
        .iter()
        .map(|n| n.item.end)
        .chain([claim.end])
        .max()
        .unwrap_or(claim.end);
    let tier = claim.tier.clone();
    let mut contest = ctx.node(Claim {
        start,
        end,
        extent: ItemExtent::Stated,
        kind: ItemKind::Unknown {
            width: Width::NotAccessed,
        },
        name: None,
        tier: tier.clone(),
        proofs: Vec::new(),
    });
    let mut said = Vec::new();
    let mut unsaid = 0usize;
    for old in removed {
        contest.height = contest.height.max(old.height);
        let was_contest = old.is_contest();
        merge_maps(&mut contest.kids, old.kids, ctx);
        if was_contest {
            ctx.step(old.item.contested.len());
            for rival in old.item.contested {
                // Already counted once against the image's ceiling.
                if contest.item.contested.len() < ctx.ceilings.contested_per_item {
                    contest.item.contested.push(rival);
                } else {
                    ctx.contested_on_item.dropped += 1;
                }
            }
        } else {
            if said.len() < LISTED {
                said.push(described(
                    &old.item.kind,
                    old.item.start,
                    old.item.end,
                    ctx.base,
                ));
            } else {
                unsaid += 1;
            }
            let code = (rank(&old.item.tier) == mine).then_some(DATA_CLAIMS_CONTESTED);
            ctx.contest(&mut contest.item, contested_item(old.item, code));
        }
    }
    said.push(described(&claim.kind, claim.start, claim.end, ctx.base));
    let more = if unsaid == 0 {
        String::new()
    } else {
        format!(" and {unsaid} more")
    };
    ctx.say(Refusal::degraded(
        format!("data at {:#x}", ctx.base + u64::from(start)),
        format!(
            "the claims {}{more} overlap at tier {}, and neither nests in the other: the range {:#x}..{:#x} is one contested item of unknown kind, and neither claim is picked",
            said.join(" and "),
            tier.name(),
            ctx.base + u64::from(start),
            ctx.base + u64::from(end)
        ),
        DATA_CLAIMS_CONTESTED,
    ));
    ctx.contest(
        &mut contest.item,
        contested_of(claim, Some(DATA_CLAIMS_CONTESTED)),
    );
    let height = contest.height;
    level.insert(start, contest);
    height
}

/// Attach one meta word to the top-level vtable at its address point (see
/// [`Arbiter::attach_meta_words`]).
fn attach_meta(top: &mut BTreeMap<u32, Node>, meta: Meta, ctx: &mut Ctx) {
    let Some(at) = meta.vftable.checked_sub(u32::from(meta.width)) else {
        return;
    };
    let Some(vtable) = top.get(&meta.vftable) else {
        return;
    };
    if !matches!(vtable.item.kind, ItemKind::VTable { .. })
        || !vtable.kids.is_empty()
        || 1 >= ctx.ceilings.depth
    {
        return;
    }
    // The word is free, or it is the bare pointer its relocation made.
    let keys = overlapping(top, at, meta.vftable, ctx);
    let word = match keys[..] {
        [] => None,
        [key] => {
            let node = &top[&key];
            let bare = node.item.start == at
                && node.item.end == meta.vftable
                && node.kids.is_empty()
                && matches!(node.item.kind, ItemKind::Pointer { .. });
            if !bare {
                return;
            }
            Some(key)
        }
        _ => return,
    };
    let mut child = match word {
        Some(key) => top.remove(&key).expect("an overlapping key"),
        None => {
            if !ctx.room() {
                return;
            }
            let target = match meta
                .col
                .checked_sub(ctx.base)
                .and_then(|rva| u32::try_from(rva).ok())
            {
                Some(rva) => PointerTarget::Data(rva),
                None => PointerTarget::Outside(meta.col),
            };
            ctx.node(Claim {
                start: at,
                end: meta.vftable,
                extent: ItemExtent::Stated,
                kind: ItemKind::Pointer { target },
                name: None,
                tier: Tier::Proven,
                proofs: Vec::new(),
            })
        }
    };
    ctx.prove(&mut child.item, ProofStep::RttiObject { va: meta.col });
    let mut node = top.remove(&meta.vftable).expect("the vtable's key");
    node.item.start = at;
    node.kids.insert(at, child);
    node.height = node.height.max(1);
    top.insert(at, node);
}

/// Absorb a relocated word into the innermost item of `level` that holds
/// it; place it as a pointer where none does.
fn absorb(level: &mut BTreeMap<u32, Node>, word: Word, bound: u32, depth: usize, ctx: &mut Ctx) {
    let end = word.start.saturating_add(u32::from(word.width));
    let keys = overlapping(level, word.start, end, ctx);
    if let [key] = keys[..] {
        let node = level.get_mut(&key).expect("an overlapping key");
        if node.contains(word.start, end) {
            if depth + 1 < ctx.ceilings.depth
                && !overlapping(&node.kids, word.start, end, ctx).is_empty()
            {
                let parent_end = node.item.end;
                absorb(&mut node.kids, word, parent_end, depth + 1, ctx);
                return;
            }
            // A class global, a class array, a CRT table or a pointer table
            // holds the word as a child pointer (task K3e).
            if holds_fields(&node.item.kind) && depth + 1 < ctx.ceilings.depth {
                let parent_end = node.item.end;
                let at = ctx.base + u64::from(word.start);
                let below = place_in(
                    &mut node.kids,
                    Claim {
                        start: word.start,
                        end,
                        extent: ItemExtent::Stated,
                        kind: ItemKind::Pointer {
                            target: word.target,
                        },
                        name: None,
                        tier: Tier::Proven,
                        proofs: vec![ProofStep::Relocation { at }],
                    },
                    parent_end,
                    depth + 1,
                    ctx,
                );
                node.height = node.height.max(below + 1);
                return;
            }
            // The word is the item's own: a typed global exactly one pointer
            // wide, or a pointer, gains the proof.
            let exact = node.item.start == word.start && node.item.end == end;
            if exact
                && matches!(
                    node.item.kind,
                    ItemKind::Global { .. } | ItemKind::Pointer { .. }
                )
            {
                let proof = ProofStep::Relocation {
                    at: ctx.base + u64::from(word.start),
                };
                ctx.prove(&mut node.item, proof);
            }
            return;
        }
    }
    let at = ctx.base + u64::from(word.start);
    place_in(
        level,
        Claim {
            start: word.start,
            end,
            extent: ItemExtent::Stated,
            kind: ItemKind::Pointer {
                target: word.target,
            },
            name: None,
            tier: Tier::Proven,
            proofs: vec![ProofStep::Relocation { at }],
        },
        bound,
        depth,
        ctx,
    );
}

/// How many items [`sorted_under`] sorts, and merges, between two asks of
/// the cancel probe.
const SORT_CHUNK: usize = 1 << 14;

/// `items` sorted by `key`, asking `checkpoint` every [`SORT_CHUNK`] items
/// (task K3h, the census's `sorted_under` of task K2): a bottom-up merge
/// sort, because `slice::sort` is one stretch the probe never sees, and a
/// Chromium image's claims and relocated words are millions. Stable.
pub(super) fn sorted_under<T: Copy, K: Ord>(
    mut items: Vec<T>,
    key: impl Fn(&T) -> K,
    checkpoint: &Checkpoint<'_>,
) -> Result<Vec<T>, Cancelled> {
    for part in items.chunks_mut(SORT_CHUNK) {
        checkpoint.check()?;
        part.sort_by_key(&key);
    }
    // One piece: no merge pass runs, and no buffer is reserved for one.
    if items.len() <= SORT_CHUNK {
        return Ok(items);
    }
    let mut buffer: Vec<T> = Vec::with_capacity(items.len());
    let mut width = SORT_CHUNK;
    // Asked per item merged, every `SORT_CHUNK` items (task
    // CANCEL-COLD-GAPS): asking once per pair of runs left the last pass —
    // two runs of half the input each — one stretch over every item, part
    // of the 75–111 ms the Chromium image's claims went unasked.
    let mut merged = checkpoint.stride(SORT_CHUNK as u32);
    while width < items.len() {
        buffer.clear();
        let mut at = 0;
        while at < items.len() {
            let mid = at.saturating_add(width).min(items.len());
            let end = at.saturating_add(width.saturating_mul(2)).min(items.len());
            let (mut i, mut j) = (at, mid);
            while i < mid || j < end {
                if merged.tick() {
                    return Err(Cancelled);
                }
                if j >= end || (i < mid && key(&items[i]) <= key(&items[j])) {
                    buffer.push(items[i]);
                    i += 1;
                } else {
                    buffer.push(items[j]);
                    j += 1;
                }
            }
            at = end;
        }
        std::mem::swap(&mut items, &mut buffer);
        width = width.saturating_mul(2);
    }
    Ok(items)
}

/// `items` in the order of `key`, through [`sorted_under`] on their indices.
pub(super) fn ordered_under<T: Send + 'static, K: Ord + Copy>(
    items: Vec<T>,
    key: impl Fn(&T) -> K,
    checkpoint: &Checkpoint<'_>,
) -> Result<Vec<T>, Cancelled> {
    // Each pass over the items asks every `SORT_CHUNK` of them (task
    // CANCEL-COLD-GAPS): the gather by sorted index moves millions of claims
    // in random order, which with the sort's last merge held the probe
    // unasked for 75–111 ms on the Chromium image.
    // Each vector is sized once: grown by doubling, a reallocation copies
    // every item so far in one stretch. Once cancelled, what is held goes to
    // the reaper, not freed between the ask and the return: a claim owns its
    // proofs.
    let mut stride = checkpoint.stride(SORT_CHUNK as u32);
    let mut keys = Vec::with_capacity(items.len());
    for index in 0..items.len() {
        if stride.tick() {
            checkpoint.bury(items);
            return Err(Cancelled);
        }
        keys.push((key(&items[index]), index));
    }
    let keys = match sorted_under(keys, |k| *k, checkpoint) {
        Ok(keys) => keys,
        Err(cancelled) => {
            checkpoint.bury(items);
            return Err(cancelled);
        }
    };
    let mut slots: Vec<Option<T>> = Vec::with_capacity(items.len());
    let mut rest = items.into_iter();
    while let Some(item) = rest.next() {
        if stride.tick() {
            checkpoint.bury((slots, rest, item));
            return Err(Cancelled);
        }
        slots.push(Some(item));
    }
    let mut out = Vec::with_capacity(slots.len());
    for (_, index) in keys {
        if stride.tick() {
            checkpoint.bury((slots, out));
            return Err(Cancelled);
        }
        if let Some(item) = slots.get_mut(index).and_then(Option::take) {
            out.push(item);
        }
    }
    Ok(out)
}
