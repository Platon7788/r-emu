//! The arbiter: claims in, a sorted and disjoint tree of items out (task
//! K3b, design D1). The rules are the module doc's (`super`).

use std::collections::BTreeMap;

use super::sources::{Layout, display_name};
use super::{
    ContestedClaim, DataItem, HeaderStructure, ItemExtent, ItemKind, ItemName, PartialReason,
    PointerTableShape, PointerTarget, ValueOrigin, Width,
};
use crate::cancel::{Cancelled, Checkpoint, PER_ITEM};
use crate::diagnostics::{DATA_CLAIMS_CONTESTED, DATA_MAP_CEILING, Diagnostics, Refusal};
use crate::evidence::{ProofStep, Tier};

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

/// An item being built: its children in a map until the end.
#[derive(Debug)]
struct Node {
    item: DataItem,
    kids: BTreeMap<u32, Node>,
}

impl Node {
    fn of(claim: Claim) -> Node {
        Node {
            item: DataItem {
                start: claim.start,
                end: claim.end,
                extent: claim.extent,
                kind: claim.kind,
                name: claim.name,
                tier: claim.tier,
                proofs: claim.proofs,
                contested: Vec::new(),
                children: Vec::new(),
                value: ValueOrigin::File,
            },
            kids: BTreeMap::new(),
        }
    }

    fn contains(&self, start: u32, end: u32) -> bool {
        self.item.start <= start && end <= self.item.end
    }

    /// A same-tier contest's item: an unknown range whose claims are all
    /// `PE0257` rivals.
    fn is_contest(&self) -> bool {
        matches!(self.item.kind, ItemKind::Unknown { .. })
            && !self.item.contested.is_empty()
            && self
                .item
                .contested
                .iter()
                .any(|c| c.code == Some(DATA_CLAIMS_CONTESTED))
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

/// The keys of the nodes of `level` that overlap `[start, end)`, ascending.
fn overlapping(level: &BTreeMap<u32, Node>, start: u32, end: u32) -> Vec<u32> {
    let mut keys = Vec::new();
    for (key, node) in level.range(..end).rev() {
        if node.item.end > start {
            keys.push(*key);
        } else {
            break;
        }
    }
    keys.reverse();
    keys
}

/// Whether an item of kind `parent` holds a claim of kind `child` as its
/// child (design D1: "an IAT slot inside the import address table, a field
/// inside a header structure").
fn admits(parent: &ItemKind, child: &ItemKind) -> bool {
    matches!(
        (parent, child),
        (
            ItemKind::Structure(HeaderStructure::ImportAddressTable),
            ItemKind::ImportSlot { .. }
        ) | (ItemKind::Structure(_), ItemKind::Structure(_))
            | (ItemKind::CrtTable(_), ItemKind::PointerTable { .. })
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

/// The work counters and the findings of one arbitration.
struct Ctx {
    cap: usize,
    count: usize,
    dropped: u64,
    diagnostics: Diagnostics,
}

impl Ctx {
    fn room(&mut self) -> bool {
        if self.count < self.cap {
            self.count += 1;
            true
        } else {
            self.dropped += 1;
            false
        }
    }
}

/// What the arbitration adds to the map's findings.
pub(super) struct Arbitration {
    pub(super) diagnostics: Diagnostics,
    pub(super) partial: Vec<PartialReason>,
}

/// The arbiter of one image.
pub(super) struct Arbiter {
    top: BTreeMap<u32, Node>,
    ctx: Ctx,
    base: u64,
}

impl Arbiter {
    /// An empty map of at most `cap` items, for an image at `base`.
    pub(super) fn new(cap: usize, base: u64) -> Arbiter {
        Arbiter {
            top: BTreeMap::new(),
            ctx: Ctx {
                cap,
                count: 0,
                dropped: 0,
                diagnostics: Diagnostics::new(),
            },
            base,
        }
    }

    /// Place every claim: the best tier first, and within a tier by start,
    /// the longest first, so a container is placed before what it holds.
    pub(super) fn place_all(
        &mut self,
        mut claims: Vec<Claim>,
        checkpoint: &Checkpoint<'_>,
    ) -> Result<(), Cancelled> {
        claims.sort_by(|a, b| {
            (rank(&a.tier), a.start, std::cmp::Reverse(a.end)).cmp(&(
                rank(&b.tier),
                b.start,
                std::cmp::Reverse(b.end),
            ))
        });
        let mut stride = checkpoint.stride(PER_ITEM);
        for claim in claims {
            if stride.tick() {
                return Err(Cancelled);
            }
            place_in(&mut self.top, claim, u32::MAX, &mut self.ctx, self.base);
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
        words.sort_by_key(|w| w.start);
        let mut stride = checkpoint.stride(PER_ITEM);
        for word in words {
            if stride.tick() {
                return Err(Cancelled);
            }
            absorb(&mut self.top, word, u32::MAX, &mut self.ctx, self.base);
        }
        Ok(())
    }

    /// Fill the gaps of every data section with unknown items, and hand out
    /// the sorted tree.
    pub(super) fn finish(
        mut self,
        layout: &Layout,
        checkpoint: &Checkpoint<'_>,
    ) -> Result<(Vec<DataItem>, Arbitration), Cancelled> {
        let mut gaps = Vec::new();
        for &(start, file_end, end, executable) in &layout.sections {
            checkpoint.check()?;
            if executable {
                continue;
            }
            let mut cursor = start;
            let add = |from: u32, to: u32, gaps: &mut Vec<(u32, u32, Width)>| {
                // Split at the end of the file's bytes.
                let cut = file_end.clamp(from, to);
                if from < cut {
                    gaps.push((from, cut, Width::NotAccessed));
                }
                if cut < to {
                    let width = if layout.origin == ValueOrigin::File {
                        Width::ZeroFill
                    } else {
                        Width::NotAccessed
                    };
                    gaps.push((cut, to, width));
                }
            };
            for key in overlapping(&self.top, start, end) {
                let node = &self.top[&key];
                if node.item.start > cursor {
                    add(cursor, node.item.start, &mut gaps);
                }
                cursor = cursor.max(node.item.end);
            }
            if cursor < end {
                add(cursor, end, &mut gaps);
            }
        }
        for (start, end, width) in gaps {
            if !self.ctx.room() {
                continue;
            }
            let node = Node::of(Claim {
                start,
                end,
                extent: ItemExtent::Stated,
                kind: ItemKind::Unknown { width },
                name: None,
                tier: Tier::Proven,
                proofs: Vec::new(),
            });
            self.top.insert(start, node);
        }
        let mut partial = Vec::new();
        if self.ctx.dropped > 0 {
            let reached = self.ctx.cap as u64 + self.ctx.dropped;
            self.ctx.diagnostics.push(Refusal::degraded(
                "data map items",
                format!(
                    "the data map holds at most {} items (MAX_DATA_ITEMS_PER_IMAGE) and reached {reached}: the {} claims and gaps past the ceiling are not in the map",
                    self.ctx.cap, self.ctx.dropped
                ),
                DATA_MAP_CEILING,
            ));
            partial.push(PartialReason::Ceiling {
                limit: "MAX_DATA_ITEMS_PER_IMAGE",
                cap: self.ctx.cap as u64,
                reached,
            });
        }
        let mut stride = checkpoint.stride(PER_ITEM);
        let items = into_items(self.top, layout, &mut stride)?;
        Ok((
            items,
            Arbitration {
                diagnostics: self.ctx.diagnostics,
                partial,
            },
        ))
    }
}

/// `level`'s nodes as items, children and values set, in order.
fn into_items(
    level: BTreeMap<u32, Node>,
    layout: &Layout,
    stride: &mut crate::cancel::Stride<'_, '_>,
) -> Result<Vec<DataItem>, Cancelled> {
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

/// Place `claim` in `level` (whose items lie below `bound`).
fn place_in(level: &mut BTreeMap<u32, Node>, claim: Claim, bound: u32, ctx: &mut Ctx, base: u64) {
    let keys = overlapping(level, claim.start, claim.end);
    if keys.is_empty() {
        if ctx.room() {
            level.insert(claim.start, Node::of(claim));
        }
        return;
    }
    if let [key] = keys[..] {
        let next_start = level
            .range((std::ops::Bound::Excluded(key), std::ops::Bound::Unbounded))
            .next()
            .map_or(bound, |(k, _)| (*k).min(bound));
        let node = level.get_mut(&key).expect("an overlapping key");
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
            if let Some((end, extent)) = merged
                && end <= next_start
                && node.kids.values().all(|k| k.item.end <= end)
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
                for proof in claim.proofs {
                    if !node.item.proofs.contains(&proof) {
                        node.item.proofs.push(proof);
                    }
                }
                return;
            }
        }
        if node.contains(claim.start, claim.end) && admits(&node.item.kind, &claim.kind) {
            let end = node.item.end;
            place_in(&mut node.kids, claim, end, ctx, base);
            return;
        }
    }
    // A container of what it overlaps: it adopts them.
    if keys.iter().all(|k| {
        let node = &level[k];
        claim.start <= node.item.start
            && node.item.end <= claim.end
            && admits(&claim.kind, &node.item.kind)
    }) {
        if !ctx.room() {
            return;
        }
        let mut node = Node::of(claim);
        for key in keys {
            let kid = level.remove(&key).expect("an overlapping key");
            node.kids.insert(key, kid);
        }
        level.insert(node.item.start, node);
        return;
    }
    conflict(level, claim, keys, ctx, base);
}

/// `claim` overlaps the nodes at `keys` and nests with none of them: the
/// better tier wins, and a tie is a contest (`PE0257`).
fn conflict(
    level: &mut BTreeMap<u32, Node>,
    claim: Claim,
    keys: Vec<u32>,
    ctx: &mut Ctx,
    base: u64,
) {
    let mine = rank(&claim.tier);
    let best = keys
        .iter()
        .map(|k| rank(&level[k].item.tier))
        .min()
        .unwrap_or(u8::MAX);
    if best < mine {
        // A better tier holds the bytes: the claim is kept on each item that
        // beat it.
        for key in &keys {
            let node = level.get_mut(key).expect("an overlapping key");
            if rank(&node.item.tier) < mine {
                node.item.contested.push(contested_of(claim.clone(), None));
            }
        }
        return;
    }
    let removed: Vec<Node> = keys
        .iter()
        .map(|k| level.remove(k).expect("an overlapping key"))
        .collect();
    if best > mine {
        // The claim beats every item it overlaps: they are kept on it, and
        // their children it holds stay its children.
        let mut node = Node::of(claim);
        for old in removed {
            for (key, kid) in old.kids {
                if node.contains(kid.item.start, kid.item.end)
                    && admits(&node.item.kind, &kid.item.kind)
                {
                    node.kids.insert(key, kid);
                } else {
                    node.item.contested.push(contested_item(kid.item, None));
                }
            }
            node.item.contested.push(contested_item(old.item, None));
        }
        level.insert(node.item.start, node);
        return;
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
    let mut rivals = Vec::new();
    let mut kids = BTreeMap::new();
    let mut said = Vec::new();
    for old in removed {
        kids.extend(old.kids);
        let contest = matches!(old.item.kind, ItemKind::Unknown { .. })
            && old
                .item
                .contested
                .iter()
                .any(|c| c.code == Some(DATA_CLAIMS_CONTESTED));
        if contest {
            rivals.extend(old.item.contested);
        } else {
            said.push(described(
                &old.item.kind,
                old.item.start,
                old.item.end,
                base,
            ));
            let code = (rank(&old.item.tier) == mine).then_some(DATA_CLAIMS_CONTESTED);
            rivals.push(contested_item(old.item, code));
        }
    }
    said.push(described(&claim.kind, claim.start, claim.end, base));
    let tier = claim.tier.clone();
    ctx.diagnostics.push(Refusal::degraded(
        format!("data at {:#x}", base + u64::from(start)),
        format!(
            "the claims {} overlap at tier {}, and neither nests in the other: the range {:#x}..{:#x} is one contested item of unknown kind, and neither claim is picked",
            said.join(" and "),
            tier.name(),
            base + u64::from(start),
            base + u64::from(end)
        ),
        DATA_CLAIMS_CONTESTED,
    ));
    rivals.push(contested_of(claim, Some(DATA_CLAIMS_CONTESTED)));
    let item = DataItem {
        start,
        end,
        extent: ItemExtent::Stated,
        kind: ItemKind::Unknown {
            width: Width::NotAccessed,
        },
        name: None,
        tier,
        proofs: Vec::new(),
        contested: rivals,
        children: Vec::new(),
        value: ValueOrigin::File,
    };
    level.insert(start, Node { item, kids });
}

/// Absorb a relocated word into the innermost item of `level` that holds
/// it; place it as a pointer where none does.
fn absorb(level: &mut BTreeMap<u32, Node>, word: Word, bound: u32, ctx: &mut Ctx, base: u64) {
    let end = word.start.saturating_add(u32::from(word.width));
    let keys = overlapping(level, word.start, end);
    if let [key] = keys[..] {
        let node = level.get_mut(&key).expect("an overlapping key");
        if node.contains(word.start, end) {
            if !overlapping(&node.kids, word.start, end).is_empty() {
                let parent_end = node.item.end;
                absorb(&mut node.kids, word, parent_end, ctx, base);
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
                    at: base + u64::from(word.start),
                };
                if !node.item.proofs.contains(&proof) {
                    node.item.proofs.push(proof);
                }
            }
            return;
        }
    }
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
            proofs: vec![ProofStep::Relocation {
                at: base + u64::from(word.start),
            }],
        },
        bound,
        ctx,
        base,
    );
}
