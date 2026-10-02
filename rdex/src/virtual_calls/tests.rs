//! Unit tests of the virtual-call index over synthetic [`TypeInfo`]s built
//! as plain data (no crafted binary): a proptest held to a slow, obviously
//! correct oracle that walks the **direct** bases path by path, where the
//! index reads the inverted transitive list; the facade's invariants; and
//! the cancellable batch door.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use proptest::prelude::*;

use super::*;
use crate::diagnostics::Diagnostics;
use crate::rtti::{
    Abi, BaseRef, Class, ClassHierarchy, MsvcHeader, Slot, SymbolSource, TypeDescriptorId, VTable,
    VTableEnd, VTableHeader,
};

/// A small xorshift, so a proptest case is one seed and one size.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next() % n }
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

fn base_ref(base: usize, offset: Option<i64>, is_virtual: bool, depth: u32) -> BaseRef {
    BaseRef {
        base: ClassId(base as u32),
        offset: match (offset, is_virtual) {
            (Some(o), false) => BaseOffset::Fixed(o),
            (resolved, _) => BaseOffset::ThroughVbtable {
                vbtable_offset_in_object: 8,
                index_in_vbtable: 4,
                mdisp: 0,
                resolved_in_complete_object: resolved,
            },
        },
        is_virtual,
        is_public: Some(true),
        is_ambiguous: false,
        is_visible: true,
        priv_or_prot_in_complete_object: false,
        virtual_base_of_contained_object: false,
        raw_attributes: 0,
        depth,
        descriptor_va: None,
    }
}

/// A synthetic image: `n` classes, each deriving from earlier ones (a DAG,
/// repeated bases and diamonds allowed), some virtual bases left
/// unresolved, vtables at some of each class's subobject offsets, some
/// classes with none, some hierarchies degraded, some vtables ambiguous.
fn synthetic(n: usize, seed: u64) -> TypeInfo {
    let mut rng = Rng(seed | 1);
    let mut classes: Vec<Class> = Vec::with_capacity(n);
    let mut all: Vec<Vec<BaseRef>> = Vec::with_capacity(n);
    let mut sizes: Vec<i64> = Vec::with_capacity(n);
    let mut vtables: Vec<VTable> = Vec::new();
    for i in 0..n {
        let mut direct = Vec::new();
        let mut closure = Vec::new();
        let mut at = 16i64;
        if i > 0 {
            for _ in 0..rng.below(3) {
                let b = rng.below(i as u64) as usize;
                let is_virtual = rng.chance(20);
                let offset = if is_virtual && rng.chance(40) {
                    None
                } else {
                    Some(at)
                };
                at += sizes[b];
                direct.push(base_ref(b, offset, is_virtual, 1));
                closure.push(base_ref(b, offset, is_virtual, 1));
                for inner in &all[b] {
                    let composed = match (offset, offset_in_complete(&inner.offset)) {
                        (Some(a), Some(c)) => Some(a + c),
                        _ => None,
                    };
                    let v = is_virtual || inner.is_virtual;
                    closure.push(base_ref(
                        inner.base.0 as usize,
                        composed,
                        v,
                        inner.depth + 1,
                    ));
                }
            }
        }
        sizes.push(at + 16);
        // Vtables at some subobject offsets of the class.
        let mut offsets: Vec<i64> = vec![0];
        offsets.extend(closure.iter().filter_map(|b| offset_in_complete(&b.offset)));
        offsets.sort_unstable();
        offsets.dedup();
        let mut own = Vec::new();
        if !rng.chance(15) {
            for o in offsets {
                if o != 0 && !rng.chance(60) {
                    continue;
                }
                let copies = if rng.chance(8) { 2 } else { 1 };
                // A derived vtable extends its bases' at the same subobject
                // (fix round 1, I1): the run is at least as long as each
                // base's run there, unless the scan cut it, and a cut run's
                // end is never the next header.
                let required = closure
                    .iter()
                    .filter_map(|b| Some((b.base.0 as usize, offset_in_complete(&b.offset)?)))
                    .flat_map(|(b, bo)| {
                        vtables
                            .iter()
                            .filter(move |v: &&VTable| {
                                v.class == Some(ClassId(b as u32)) && v.subobject_offset == o - bo
                            })
                            .map(|v| v.slots.len())
                    })
                    .max()
                    .unwrap_or(0);
                for _ in 0..copies {
                    let id = VTableId(vtables.len() as u32);
                    let cut = rng.chance(10);
                    let len = if cut {
                        rng.below(required as u64 + 1) as usize
                    } else {
                        required + rng.below(3) as usize
                    };
                    let va = 0x1_0000 + 0x100 * u64::from(id.0);
                    vtables.push(VTable {
                        id,
                        va,
                        abi: Abi::Msvc,
                        class: Some(ClassId(i as u32)),
                        for_base: None,
                        subobject_offset: o,
                        constructor_displacement: None,
                        kind: if copies == 2 {
                            VTableKind::Ambiguous
                        } else {
                            VTableKind::Complete
                        },
                        slots: (0..len)
                            .map(|k| Slot {
                                va: 0x40_0000 + 0x10 * (u64::from(id.0) * 8 + k as u64),
                                kind: SlotKind::Code,
                                symbol: None,
                            })
                            .collect(),
                        ended_by: if cut {
                            [
                                VTableEnd::Ceiling { slots: len },
                                VTableEnd::NotCode {
                                    at: va + 0x80,
                                    value: 0,
                                },
                                VTableEnd::ImageBudget { slots: len },
                            ][rng.below(3) as usize]
                                .clone()
                        } else if rng.chance(80) {
                            VTableEnd::NextHeader { at: va + 0x80 }
                        } else {
                            VTableEnd::SectionEnd
                        },
                        header: VTableHeader::Msvc(MsvcHeader {
                            col_va: va - 8,
                            signature: 1,
                            offset: o as u32,
                            cd_offset: 0,
                            type_descriptor_va: 0,
                            class_hierarchy_descriptor_va: 0,
                        }),
                        symbol: None,
                        symbol_source: SymbolSource::None,
                        symbol_va: va,
                        demangled: None,
                        section: ".rdata".into(),
                    });
                    own.push(id);
                }
            }
        }
        classes.push(Class {
            id: ClassId(i as u32),
            abi: Abi::Msvc,
            name: format!("C{i}"),
            raw_name: format!(".?AVC{i}@@"),
            type_descriptor: TypeDescriptorId(0),
            type_descriptor_va: 0,
            bases: direct,
            is_multiple_inheritance: false,
            is_virtual_inheritance: false,
            is_ambiguous_hierarchy: false,
            is_diamond: false,
            has_repeated_base: false,
            raw_hierarchy_flags: Some(0),
            hierarchy_status: if rng.chance(6) {
                HierarchyStatus::Degraded
            } else {
                HierarchyStatus::Complete
            },
            vtables: own,
            rtti_objects: Vec::new(),
        });
        all.push(closure);
    }
    let hierarchy = ClassHierarchy::build(&classes, all);
    TypeInfo {
        image_base: 0x40_0000,
        is_64_bit: true,
        classes,
        vtables,
        type_descriptors: Vec::new(),
        vtts: Vec::new(),
        hierarchy,
        abi_seen: vec![Abi::Msvc],
        sections_scanned: Vec::new(),
        rttiless: Vec::new(),
        diagnostics: Diagnostics::new(),
    }
}

/// The oracle: every class that reaches `receiver` through direct bases,
/// with every offset of the receiver's subobject in it, path by path.
fn oracle_offsets(types: &TypeInfo, receiver: ClassId) -> Vec<(ClassId, Option<i64>)> {
    fn walk(
        types: &TypeInfo,
        at: ClassId,
        receiver: ClassId,
        offset: Option<i64>,
        out: &mut Vec<Option<i64>>,
    ) {
        for b in &types.classes[at.0 as usize].bases {
            let here = match (offset, offset_in_complete(&b.offset)) {
                (Some(a), Some(c)) => Some(a + c),
                _ => None,
            };
            if b.base == receiver {
                out.push(here);
            }
            walk(types, b.base, receiver, here, out);
        }
    }
    let mut out = vec![(receiver, Some(0))];
    for class in &types.classes {
        let mut offsets = Vec::new();
        walk(types, class.id, receiver, Some(0), &mut offsets);
        out.extend(offsets.into_iter().map(|o| (class.id, o)));
    }
    out
}

/// The oracle's candidate set: `(class, vtable)`.
fn oracle_candidates(
    types: &TypeInfo,
    receiver: ClassId,
    vfptr: i64,
    index: usize,
) -> BTreeSet<(ClassId, VTableId)> {
    let mut out = BTreeSet::new();
    for (class, offset) in oracle_offsets(types, receiver) {
        for &vt in &types.classes[class.0 as usize].vtables {
            let vt = &types.vtables[vt.0 as usize];
            let placed = offset.is_none_or(|o| vt.subobject_offset == o + vfptr);
            if placed && vt.slots.len() > index {
                out.insert((class, vt.id));
            }
        }
    }
    out
}

fn receiver(i: usize) -> Receiver {
    Receiver::Class(ClassKey::RttiName(format!(".?AVC{i}@@")))
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    /// Over random hierarchies: the index's candidates are the oracle's,
    /// each really has the slot; `Closed` only when every subclass is known
    /// and placed; the unknown receiver is bounded by its limit.
    #[test]
    fn the_index_is_the_path_by_path_oracle(
        n in 1usize..28,
        seed in any::<u64>(),
        index in 0u32..6,
        vfptr_pick in 0u8..3,
        limit in 0usize..12,
    ) {
        let types = synthetic(n, seed);
        let vfptr = [0u32, 16, 32][vfptr_pick as usize];
        let slot = if vfptr == 0 {
            SlotRef::Primary { index }
        } else {
            SlotRef::AtVfptr { vfptr_offset: vfptr, index }
        };
        // The closed world is the caller's to declare (fix round 1, C1):
        // the same image without it answers alike, every answer open.
        let idx = VirtualCallIndex::builder().module(&types).whole_program().build();
        let open = VirtualCallIndex::build(&types);
        let degraded = types
            .classes
            .iter()
            .any(|c| c.hierarchy_status != HierarchyStatus::Complete);
        for r in 0..n {
            let answer = idx.resolve(&VirtualCallQuery::new(receiver(r), slot));
            let open_answer = open.resolve(&VirtualCallQuery::new(receiver(r), slot));
            prop_assert_eq!(&open_answer.candidates, &answer.candidates);
            prop_assert!(open_answer.completeness.reasons().contains(&OpenReason::OpenWorld));
            prop_assert!(!answer.completeness.reasons().contains(&OpenReason::OpenWorld));
            let receiver_run = types.classes[r].vtables.iter()
                .map(|v| &types.vtables[v.0 as usize])
                .filter(|v| v.subobject_offset == i64::from(vfptr))
                .map(|v| v.slots.len())
                .max();
            let beyond = receiver_run.is_some_and(|len| (index as usize) >= len);
            prop_assert_eq!(
                answer.completeness.reasons().iter().any(|r| matches!(r, OpenReason::SlotBeyondStaticType { .. })),
                beyond
            );
            // Every candidate really has the slot, and its fields agree.
            for c in &answer.candidates {
                let vt = &types.vtables[c.vtable.0 as usize];
                prop_assert_eq!(vt.class, Some(c.class));
                prop_assert!(vt.slots.len() > index as usize);
                prop_assert_eq!(c.slot_value, vt.slots[index as usize].va);
                prop_assert_eq!(c.index, index);
                prop_assert_eq!(c.module, 0);
                prop_assert_eq!(c.proof.last().map(ProofStep::rule_id), Some("vtable.slot"));
                // The tier, by the rule the facade states.
                let unplaced = c.proof.iter().any(|p| p.rule_id() == "layout.unresolved");
                let proven = types.classes[c.class.0 as usize].hierarchy_status == HierarchyStatus::Complete
                    && vt.kind == VTableKind::Complete
                    && !beyond
                    && (matches!(vt.ended_by, VTableEnd::NextHeader { .. })
                        || receiver_run.is_some_and(|len| (index as usize) < len));
                let want = if unplaced {
                    Tier::Candidate
                } else if proven {
                    Tier::Proven
                } else {
                    Tier::Inferred
                };
                prop_assert_eq!(&c.tier, &want, "{:?}", c);
                // The proof opens with how the class was reached, and names an
                // ambiguous vtable as such.
                let first = c.proof.first().map(ProofStep::rule_id);
                if c.class.0 as usize == r {
                    prop_assert_eq!(first, Some("receiver.class"));
                } else {
                    prop_assert_eq!(first, Some("rtti.hierarchy"));
                }
                prop_assert_eq!(
                    c.proof.iter().any(|p| p.rule_id() == "vtable.ambiguous"),
                    !unplaced && vt.kind == VTableKind::Ambiguous
                );
            }
            // The candidates are the oracle's, once each.
            let got: Vec<(ClassId, VTableId)> =
                answer.candidates.iter().map(|c| (c.class, c.vtable)).collect();
            let got_set: BTreeSet<_> = got.iter().copied().collect();
            prop_assert_eq!(got.len(), got_set.len(), "a candidate listed twice");
            let want = oracle_candidates(&types, ClassId(r as u32), i64::from(vfptr), index as usize);
            prop_assert_eq!(&got_set, &want, "receiver C{}", r);
            // `Closed` only when every subclass is known and placed, every
            // placed run reaches the slot or ends at a stated header, and the
            // slot is inside the static type's own run.
            if answer.completeness.is_closed() {
                prop_assert!(!degraded, "closed over a degraded hierarchy");
                prop_assert!(!beyond, "closed past the static type's run");
                for (class, offset) in oracle_offsets(&types, ClassId(r as u32)) {
                    let vts = &types.classes[class.0 as usize].vtables;
                    if vts.is_empty() {
                        continue;
                    }
                    if let Some(o) = offset {
                        prop_assert!(
                            vts.iter().any(|v| types.vtables[v.0 as usize].subobject_offset
                                == o + i64::from(vfptr)),
                            "closed, but C{} has no vtable at {}", class.0, o
                        );
                        for v in vts.iter().map(|v| &types.vtables[v.0 as usize]) {
                            if v.subobject_offset == o + i64::from(vfptr) {
                                prop_assert!(
                                    v.slots.len() > index as usize
                                        || matches!(v.ended_by, VTableEnd::NextHeader { .. }),
                                    "closed, but C{}'s run was cut before the slot", class.0
                                );
                            }
                        }
                    }
                }
            } else {
                prop_assert!(!answer.completeness.reasons().is_empty());
            }
            // Deterministic.
            prop_assert_eq!(&idx.resolve(&VirtualCallQuery::new(receiver(r), slot)), &answer);
        }
        // The unknown receiver: bounded, open, counted, `Candidate`.
        let unknown = idx.resolve(&VirtualCallQuery::new(Receiver::Unknown { limit }, slot));
        let total = types.vtables.iter().filter(|v| v.class.is_some() && v.slots.len() > index as usize).count();
        prop_assert!(unknown.candidates.len() <= limit);
        prop_assert_eq!(unknown.candidates.len(), total.min(limit));
        let unknown_reason = OpenReason::UnknownReceiver { total, truncated: total > limit };
        prop_assert!(unknown.completeness.reasons().contains(&unknown_reason));
        for c in &unknown.candidates {
            prop_assert_eq!(&c.tier, &Tier::Candidate);
            prop_assert!(types.vtables[c.vtable.0 as usize].slots.len() > index as usize);
        }
        // A union is the union of its members.
        if n >= 2 {
            let both = idx.resolve(&VirtualCallQuery::new(
                Receiver::OneOf(vec![
                    ClassKey::RttiName(".?AVC0@@".into()),
                    ClassKey::RttiName(format!(".?AVC{}@@", n - 1)),
                ]),
                slot,
            ));
            let mut want = oracle_candidates(&types, ClassId(0), i64::from(vfptr), index as usize);
            want.extend(oracle_candidates(&types, ClassId(n as u32 - 1), i64::from(vfptr), index as usize));
            let got: BTreeSet<_> = both.candidates.iter().map(|c| (c.class, c.vtable)).collect();
            prop_assert_eq!(got, want);
        }
    }
}

/// A receiver the index does not hold, and one whose key cannot be read,
/// are named, never answered `Closed` with nothing.
#[test]
fn an_unknown_key_is_named() {
    let types = synthetic(6, 7);
    let idx = VirtualCallIndex::builder()
        .module(&types)
        .whole_program()
        .build();
    let missing = idx.resolve(&VirtualCallQuery::new(
        Receiver::Class(ClassKey::RttiName(".?AVNope@@".into())),
        SlotRef::Primary { index: 0 },
    ));
    assert!(missing.candidates.is_empty());
    assert_eq!(
        missing.completeness.reasons(),
        &[OpenReason::ReceiverNotFound {
            key: ".?AVNope@@".into()
        }]
    );
    let unreadable = idx.resolve(&VirtualCallQuery::new(
        Receiver::Class(ClassKey::MangledClass("not a symbol".into())),
        SlotRef::Primary { index: 0 },
    ));
    assert!(matches!(
        unreadable.completeness.reasons(),
        [OpenReason::ReceiverUnreadable { .. }]
    ));
    let by_id = idx.resolve(&VirtualCallQuery::new(
        Receiver::Class(ClassKey::Id(ClassId(types.classes.len() as u32))),
        SlotRef::Primary { index: 0 },
    ));
    assert!(matches!(
        by_id.completeness.reasons(),
        [OpenReason::ReceiverNotFound { .. }]
    ));
    // An id and the class's RTTI name are one receiver in a one-module index.
    let q = |r| VirtualCallQuery::new(r, SlotRef::Primary { index: 0 });
    assert_eq!(
        idx.resolve(&q(Receiver::Class(ClassKey::Id(ClassId(3))))),
        idx.resolve(&q(receiver(3)))
    );
    // An XFG hash is reported unused, not silently dropped.
    assert_eq!(
        idx.resolve(&q(receiver(3)).with_xfg_hash(0x1234)).xfg,
        XfgNarrowing::Unavailable
    );
    assert_eq!(idx.resolve(&q(receiver(3))).xfg, XfgNarrowing::NotAsked);
    // A union of no class is refused by name, never answered `Closed`.
    let none = idx.resolve(&q(Receiver::OneOf(Vec::new())));
    assert!(none.candidates.is_empty());
    assert_eq!(none.completeness.reasons(), &[OpenReason::EmptyReceiverSet]);
    // A key longer than any class name is refused before the demangler,
    // and echoed cut.
    let long = format!(".?AV{}@@", "A".repeat(10_000));
    let refused = idx.resolve(&q(Receiver::Class(ClassKey::RttiName(long))));
    let [OpenReason::ReceiverUnreadable { reason }] = refused.completeness.reasons() else {
        panic!("{refused:?}");
    };
    assert!(reason.len() < 400, "{} bytes echoed", reason.len());
    assert!(reason.contains("more bytes"), "{reason}");
    let not_found = idx.resolve(&q(Receiver::Class(ClassKey::RttiName(format!(
        ".?AV{}@@",
        "B".repeat(1_000)
    )))));
    let [OpenReason::ReceiverNotFound { key }] = not_found.completeness.reasons() else {
        panic!("{not_found:?}");
    };
    assert!(key.len() < 400 && key.contains("more bytes"), "{key}");
}

/// `PersistableClassKey` has no index-local variant: this match is
/// exhaustive inside the crate, so a variant added to it (an id, say) does
/// not compile here until it is decided.
#[test]
fn the_persistable_key_has_no_id() {
    for key in [
        PersistableClassKey::RttiName(".?AVA@@".into()),
        PersistableClassKey::MangledClass("?f@A@@QAEXXZ".into()),
    ] {
        match &key {
            PersistableClassKey::RttiName(_) | PersistableClassKey::MangledClass(_) => {}
        }
        assert_eq!(ClassKey::from(key.clone()).persistable(), Some(key.clone()));
        assert!(key.key_bytes().is_ok());
    }
}

/// The batch door: unchanged without a probe or with one that never says
/// `true`; `Cancelled` — never a part — once it does, from the first ask
/// or the last; complete when the cancel arrives after the last query.
#[test]
fn resolve_all_with_is_unchanged_and_never_partial() {
    let types = synthetic(24, 99);
    let idx = VirtualCallIndex::build(&types);
    let queries: Vec<VirtualCallQuery> = (0..3000)
        .map(|i| {
            VirtualCallQuery::new(
                if i % 7 == 0 {
                    Receiver::Unknown { limit: 5 }
                } else {
                    receiver(i % 24)
                },
                SlotRef::Primary {
                    index: (i % 4) as u32,
                },
            )
        })
        .collect();
    let plain = idx.resolve_all(&queries);
    assert_eq!(plain.len(), queries.len());
    assert_eq!(
        idx.resolve_all_with(&queries, &ReadOptions::new()),
        Ok(plain.clone())
    );
    let asked = Arc::new(AtomicUsize::new(0));
    let seen = asked.clone();
    let never: crate::cancel::CancelProbe = Arc::new(move || {
        seen.fetch_add(1, Ordering::SeqCst);
        false
    });
    assert_eq!(
        idx.resolve_all_with(&queries, &ReadOptions::new().with_cancel(never)),
        Ok(plain.clone())
    );
    let asks = asked.load(Ordering::SeqCst);
    assert!(asks >= 2, "the probe was asked {asks} times");
    for from in [1, asks / 2 + 1, asks] {
        let count = Arc::new(AtomicUsize::new(0));
        let probe: crate::cancel::CancelProbe =
            Arc::new(move || count.fetch_add(1, Ordering::SeqCst) + 1 >= from);
        assert_eq!(
            idx.resolve_all_with(&queries, &ReadOptions::new().with_cancel(probe)),
            Err(Cancelled),
            "true from ask {from} of {asks}"
        );
    }
    // Set during the last ask's work: the door finished, and says so.
    let count = Arc::new(AtomicUsize::new(0));
    let late: crate::cancel::CancelProbe =
        Arc::new(move || count.fetch_add(1, Ordering::SeqCst) + 1 > asks);
    assert_eq!(
        idx.resolve_all_with(&queries, &ReadOptions::new().with_cancel(late)),
        Ok(plain)
    );
}

/// The decoder on hand-assembled thunks: what each shape is told as.
#[test]
fn the_slot_decoder_tells_each_shape() {
    struct Bytes(Vec<(u64, Vec<u8>)>);
    impl Bytes {
        fn code(&self) -> OwnedCode {
            let mut memory = remu64::memory::OwnedMemory::new();
            for (va, bytes) in &self.0 {
                let page = va & !0xfff;
                let _ = memory.map(page, 0x2000, remu64::memory::Permission::ALL);
                memory.write(*va, bytes).expect("write");
            }
            OwnedCode(memory)
        }
    }
    struct OwnedCode(remu64::memory::OwnedMemory);
    let cases: &[(bool, &[u8], VirtualSlotKind, Option<u64>)] = &[
        // x64 `sub rcx, 8; jmp +0x10`
        (
            true,
            &[0x48, 0x83, 0xe9, 0x08, 0xe9, 0x10, 0, 0, 0],
            VirtualSlotKind::AdjustorThunk { this_delta: -8 },
            Some(0x1000 + 9 + 0x10),
        ),
        // x64 `add rcx, -16; jmp`
        (
            true,
            &[0x48, 0x83, 0xc1, 0xf0, 0xe9, 0, 0, 0, 0],
            VirtualSlotKind::AdjustorThunk { this_delta: -16 },
            Some(0x1000 + 9),
        ),
        // x64 `lea rcx, [rcx-24]; jmp`
        (
            true,
            &[0x48, 0x8d, 0x49, 0xe8, 0xe9, 0, 0, 0, 0],
            VirtualSlotKind::AdjustorThunk { this_delta: -24 },
            Some(0x1000 + 9),
        ),
        // x64 vtordisp: `movsxd rax, [rcx-4]; sub rcx, rax; jmp`
        (
            true,
            &[
                0x48, 0x63, 0x41, 0xfc, 0x48, 0x2b, 0xc8, 0xe9, 0x0c, 0, 0, 0,
            ],
            VirtualSlotKind::VtordispThunk {
                vtordisp_offset: 4,
                this_delta: 0,
            },
            Some(0x1000 + 12 + 0x0c),
        ),
        // x64 vtordisp with a constant after it: `...; sub rcx, 8; jmp`
        (
            true,
            &[
                0x48, 0x63, 0x41, 0xfc, 0x48, 0x2b, 0xc8, 0x48, 0x83, 0xe9, 0x08, 0xe9, 0, 0, 0, 0,
            ],
            VirtualSlotKind::VtordispThunk {
                vtordisp_offset: 4,
                this_delta: -8,
            },
            Some(0x1000 + 16),
        ),
        // x86 `sub ecx, [ecx-4]; jmp +2`
        (
            false,
            &[0x2b, 0x49, 0xfc, 0xe9, 0x02, 0, 0, 0],
            VirtualSlotKind::VtordispThunk {
                vtordisp_offset: 4,
                this_delta: 0,
            },
            Some(0x1000 + 8 + 2),
        ),
        // x86 `__stdcall`: `sub dword ptr [esp+4], 4; jmp`
        (
            false,
            &[0x83, 0x6c, 0x24, 0x04, 0x04, 0xe9, 0, 0, 0, 0],
            VirtualSlotKind::AdjustorThunk { this_delta: -4 },
            Some(0x1000 + 10),
        ),
        // x86 `sub ecx, 4; jmp`
        (
            false,
            &[0x83, 0xe9, 0x04, 0xe9, 0, 0, 0, 0],
            VirtualSlotKind::AdjustorThunk { this_delta: -4 },
            Some(0x1000 + 8),
        ),
        // A function: `xor eax, eax; ret`.
        (
            true,
            &[0x33, 0xc0, 0xc3],
            VirtualSlotKind::Function,
            Some(0x1000),
        ),
        // A lone plain jump (a function whose body is a tail call): the slot
        // is the function.
        (
            true,
            &[0xe9, 0x10, 0, 0, 0],
            VirtualSlotKind::Function,
            Some(0x1000),
        ),
        // `sub rcx, 8` followed by something that is not a jump.
        (
            true,
            &[0x48, 0x83, 0xe9, 0x08, 0xc3],
            VirtualSlotKind::Function,
            Some(0x1000),
        ),
        // x64 `jmp [rip+0x100]`: an import stub, no name known.
        (
            true,
            &[0xff, 0x25, 0x00, 0x01, 0, 0],
            VirtualSlotKind::Import {
                iat: 0x1000 + 6 + 0x100,
                name: None,
            },
            None,
        ),
        // x86 `jmp [0x3000]`: an import stub.
        (
            false,
            &[0xff, 0x25, 0x00, 0x30, 0, 0],
            VirtualSlotKind::Import {
                iat: 0x3000,
                name: None,
            },
            None,
        ),
    ];
    for (is_64, bytes, want, target) in cases {
        let owned = Bytes(vec![(0x1000, bytes.to_vec())]).code();
        let code = SlotCode::of_memory(&owned.0, []);
        let (kind, got_target, how) = decode_slot(0x1000, *is_64, &code);
        assert_eq!(&kind, want, "{bytes:02x?}");
        assert_eq!(&got_target, target, "{bytes:02x?}");
        assert_eq!(
            !how.is_empty(),
            !matches!(kind, VirtualSlotKind::Function),
            "{bytes:02x?}"
        );
    }
    // A named import: `_purecall` is PureCall, anything else its name.
    let owned = Bytes(vec![(0x1000, vec![0xff, 0x25, 0x00, 0x30, 0, 0])]).code();
    let purecall = SlotCode::of_memory(&owned.0, [(0x3000, "_purecall".to_string())]);
    assert_eq!(
        decode_slot(0x1000, false, &purecall).0,
        VirtualSlotKind::PureCall
    );
    let named = SlotCode::of_memory(&owned.0, [(0x3000, "?Tick@AActor@@UAEXM@Z".to_string())]);
    assert_eq!(
        decode_slot(0x1000, false, &named).0,
        VirtualSlotKind::Import {
            iat: 0x3000,
            name: Some("?Tick@AActor@@UAEXM@Z".into())
        }
    );
    // Unreadable code is a function at the slot, never a guess.
    let empty = remu64::memory::OwnedMemory::new();
    let code = SlotCode::of_memory(&empty, []);
    assert_eq!(
        decode_slot(0x1000, true, &code),
        (VirtualSlotKind::Function, Some(0x1000), Vec::new())
    );
}

/// The anonymous namespaces anywhere in a class's name reach its key: in a
/// template argument's class, behind a pointer, in a local class's
/// enclosing function's parameters. Two translation units' namespaces are
/// two classes wherever they sit.
#[test]
fn an_anonymous_namespace_anywhere_in_the_name_is_in_the_key() {
    let key = |s: &str| {
        PersistableClassKey::RttiName(s.to_string())
            .key_bytes()
            .unwrap_or_else(|e| panic!("{s}: {e}"))
    };
    for (a, b, where_) in [
        (
            ".?AV?$Box@VImpl@?A0x1@cw@@@cw@@",
            ".?AV?$Box@VImpl@?A0x2@cw@@@cw@@",
            "a template argument's class",
        ),
        (
            ".?AV?$Box@PAVImpl@?A0x1@cw@@@cw@@",
            ".?AV?$Box@PAVImpl@?A0x2@cw@@@cw@@",
            "behind a pointer",
        ),
        (
            ".?AVX@?1??f@@YAXVImpl@?A0x1@@@Z@",
            ".?AVX@?1??f@@YAXVImpl@?A0x2@@@Z@",
            "a local class's function's parameter",
        ),
        (
            ".?AVX@?1??f@@YAPAVImpl@?A0x1@@XZ@",
            ".?AVX@?1??f@@YAPAVImpl@?A0x2@@XZ@",
            "a local class's function's return type",
        ),
        (
            ".?AV?$Box@P6AXVImpl@?A0x1@@@Z@cw@@",
            ".?AV?$Box@P6AXVImpl@?A0x2@@@Z@cw@@",
            "a function pointer's parameter",
        ),
        (
            ".?AV?$Box@$1?g@?A0x1@@3HA@cw@@",
            ".?AV?$Box@$1?g@?A0x2@@3HA@cw@@",
            "a template argument's symbol",
        ),
    ] {
        assert_ne!(key(a), key(b), "{where_}: `{a}` and `{b}`");
    }
}

/// Every refusal and every open reason says what it is, by name.
#[test]
fn every_refusal_and_open_reason_is_a_sentence() {
    let refusals = [
        (
            PersistableClassKey::RttiName("_ZTSN2ns3FooE".into()).key_bytes(),
            "is not an MSVC class name",
        ),
        (
            PersistableClassKey::MangledClass("?f@@YAXXZ".into()).key_bytes(),
            "names no class",
        ),
        (
            PersistableClassKey::MangledClass("?x@@3HA".into()).key_bytes(),
            "names no class",
        ),
    ];
    for (refusal, says) in refusals {
        let text = refusal.expect_err("refused").to_string();
        assert!(text.contains(says), "{text}");
    }
    // A name the demangler gives no structure keeps the text it was given.
    let broken = PersistableClassKey::RttiName(".?AV?$Box@".into())
        .key_bytes()
        .expect_err("refused");
    match &broken {
        ClassKeyRefusal::NoStructure { text, reason } => {
            assert_eq!(text, ".?AV?$Box@");
            assert!(!reason.is_empty());
            assert!(
                broken
                    .to_string()
                    .starts_with("`.?AV?$Box@` has no name structure: ")
            );
        }
        other => panic!("{other:?}"),
    }
    let reasons = [
        (
            OpenReason::MissingModules {
                names: vec!["a.dll".to_string(), "b.dll".to_string()].into(),
            },
            "2 missing (a.dll, b.dll)",
        ),
        (
            OpenReason::UnknownReceiver {
                total: 9,
                truncated: true,
            },
            "9 vtable(s) have the slot, and the list was cut",
        ),
        (
            OpenReason::UnknownReceiver {
                total: 9,
                truncated: false,
            },
            "9 vtable(s) have the slot",
        ),
        (
            OpenReason::ReceiverNotFound { key: "K".into() },
            "receiver's key `K`",
        ),
        (
            OpenReason::ReceiverUnreadable { reason: "R".into() },
            "could not be read: R",
        ),
        (OpenReason::ClassIdAcrossModules, "more than one module"),
        (OpenReason::NoRtti { modules: vec![1] }, "module(s) [1]"),
        (
            OpenReason::IncompleteHierarchy {
                module: 2,
                classes: 3,
            },
            "module 2 has 3 class(es)",
        ),
        (
            OpenReason::UnplacedSubobject {
                module: 0,
                classes: vec![ClassId(1), ClassId(2)],
            },
            "in module 0, 2 class(es)",
        ),
    ];
    for (reason, says) in reasons {
        let text = reason.to_string();
        assert!(text.contains(says), "{text}");
    }
    assert!(
        !OpenReason::UnknownReceiver {
            total: 1,
            truncated: false
        }
        .to_string()
        .contains("cut")
    );
}

/// `SlotCode`'s `Debug` names how many import names it holds (its memory
/// has no `Debug` of its own).
#[test]
fn slot_code_debug_counts_its_import_names() {
    let memory = remu64::memory::OwnedMemory::new();
    let code = SlotCode::of_memory(&memory, [(0x10, "a".to_string()), (0x18, "b".to_string())]);
    assert_eq!(
        format!("{code:?}"),
        "SlotCode { imports: 2, exports: 0, .. }"
    );
    let code = code.with_exports(["??_7A@@6B@".to_string()]);
    assert_eq!(
        format!("{code:?}"),
        "SlotCode { imports: 2, exports: 1, .. }"
    );
}

/// A class with no hierarchy descriptor opens every answer when it has a
/// vtable (its bases are unstated, so it may derive from anything), and
/// not when it has none (a thrown-only type, not polymorphic as far as the
/// image says).
#[test]
fn a_class_without_a_hierarchy_opens_answers_only_when_it_has_vtables() {
    let mut types = synthetic(12, 5);
    for class in &mut types.classes {
        class.hierarchy_status = HierarchyStatus::Complete;
    }
    let with = types
        .classes
        .iter()
        .position(|c| !c.vtables.is_empty())
        .expect("a class with a vtable");
    let without = types.classes.iter().position(|c| c.vtables.is_empty());
    let q = VirtualCallQuery::new(receiver(0), SlotRef::Primary { index: 0 });
    let opened = |types: &TypeInfo| {
        VirtualCallIndex::build(types)
            .resolve(&q)
            .completeness
            .reasons()
            .iter()
            .any(|r| matches!(r, OpenReason::IncompleteHierarchy { .. }))
    };
    assert!(!opened(&types));
    if let Some(without) = without {
        let mut t = types.clone();
        t.classes[without].hierarchy_status = HierarchyStatus::Unknown;
        assert!(!opened(&t), "a class with no vtable and no descriptor");
    }
    let mut t = types.clone();
    t.classes[with].hierarchy_status = HierarchyStatus::Unknown;
    assert!(opened(&t), "a class with a vtable and no descriptor");
}

/// Code near the end of what the memory holds is read as far as it goes:
/// a thunk in the last 16 bytes of a mapping is still told.
#[test]
fn a_thunk_at_the_end_of_a_mapping_is_decoded() {
    let mut memory = remu64::memory::OwnedMemory::new();
    memory
        .map(0x1000, 0x1000, remu64::memory::Permission::ALL)
        .expect("map");
    // x64 `sub rcx, 8; jmp +0` at 16 bytes before the mapping's end.
    memory
        .write(0x1ff0, &[0x48, 0x83, 0xe9, 0x08, 0xe9, 0, 0, 0, 0])
        .expect("write");
    let code = SlotCode::of_memory(&memory, []);
    let (kind, target, _) = decode_slot(0x1ff0, true, &code);
    assert_eq!(kind, VirtualSlotKind::AdjustorThunk { this_delta: -8 });
    assert_eq!(target, Some(0x1ff0 + 9));
    // 8 bytes before the end: the shortest read still reaches a thunk that
    // fits in them (x86 `sub ecx, 4; jmp +0`).
    memory
        .write(0x1ff8, &[0x83, 0xe9, 0x04, 0xe9, 0, 0, 0, 0])
        .expect("write");
    let code = SlotCode::of_memory(&memory, []);
    assert_eq!(
        decode_slot(0x1ff8, false, &code).0,
        VirtualSlotKind::AdjustorThunk { this_delta: -4 }
    );
}

/// The shapes next to each thunk that are not one: each is a function at
/// the slot, never a guessed thunk or stub.
#[test]
fn near_thunks_are_functions() {
    let cases: &[(bool, &[u8], &str)] = &[
        (
            true,
            &[0x48, 0x8d, 0x41, 0xf8, 0xe9, 0, 0, 0, 0],
            "lea rax, [rcx-8]; jmp",
        ),
        (
            true,
            &[0x48, 0x8d, 0x4a, 0xf8, 0xe9, 0, 0, 0, 0],
            "lea rcx, [rdx-8]; jmp",
        ),
        (
            true,
            &[0x48, 0x8d, 0x4c, 0x11, 0xf8, 0xe9, 0, 0, 0, 0],
            "lea rcx, [rcx+rdx-8]; jmp",
        ),
        (
            true,
            &[0x48, 0x63, 0x42, 0xfc, 0x48, 0x2b, 0xc8, 0xe9, 0, 0, 0, 0],
            "movsxd rax, [rdx-4]; sub rcx, rax; jmp",
        ),
        (
            true,
            &[
                0x48, 0x63, 0x44, 0x11, 0xfc, 0x48, 0x2b, 0xc8, 0xe9, 0, 0, 0, 0,
            ],
            "movsxd rax, [rcx+rdx-4]; sub rcx, rax; jmp",
        ),
        (
            true,
            &[0x48, 0x63, 0x41, 0xfc, 0x48, 0x2b, 0xca, 0xe9, 0, 0, 0, 0],
            "movsxd rax, [rcx-4]; sub rcx, rdx; jmp",
        ),
        (
            true,
            &[0x48, 0x2b, 0xc8, 0xe9, 0, 0, 0, 0],
            "sub rcx, rax; jmp",
        ),
        (
            true,
            &[0x48, 0x83, 0xea, 0x08, 0xe9, 0, 0, 0, 0],
            "sub rdx, 8; jmp",
        ),
        (true, &[0xff, 0x21], "jmp [rcx]"),
        (
            true,
            &[0x83, 0x6c, 0x24, 0x04, 0x04, 0xe9, 0, 0, 0, 0],
            "x64: sub dword ptr [rsp+4], 4; jmp",
        ),
        (
            false,
            &[0x2b, 0x4a, 0xfc, 0xe9, 0, 0, 0, 0],
            "sub ecx, [edx-4]; jmp",
        ),
        (
            false,
            &[0x2b, 0x4c, 0x10, 0xfc, 0xe9, 0, 0, 0, 0],
            "sub ecx, [eax+edx-4]; jmp",
        ),
        (
            false,
            &[0x2b, 0x41, 0xfc, 0xe9, 0, 0, 0, 0],
            "sub eax, [ecx-4]; jmp",
        ),
        (false, &[0x2b, 0xc8, 0xe9, 0, 0, 0, 0], "sub ecx, eax; jmp"),
        (
            false,
            &[0x83, 0x6c, 0x24, 0x08, 0x04, 0xe9, 0, 0, 0, 0],
            "sub dword ptr [esp+8], 4; jmp",
        ),
        (
            false,
            &[0x83, 0x6d, 0x04, 0x04, 0xe9, 0, 0, 0, 0],
            "sub dword ptr [ebp+4], 4; jmp",
        ),
        (
            false,
            &[0x83, 0x6c, 0x04, 0x04, 0x04, 0xe9, 0, 0, 0, 0],
            "sub dword ptr [esp+eax+4], 4; jmp",
        ),
        (
            false,
            &[0x66, 0x83, 0x6c, 0x24, 0x04, 0x04, 0xe9, 0, 0, 0, 0],
            "sub word ptr [esp+4], 4; jmp",
        ),
        (
            false,
            &[0x29, 0x44, 0x24, 0x04, 0xe9, 0, 0, 0, 0],
            "sub dword ptr [esp+4], eax; jmp",
        ),
        (
            false,
            &[0xff, 0x24, 0x85, 0, 0x30, 0, 0],
            "jmp [eax*4+0x3000]",
        ),
    ];
    for (is_64, bytes, what) in cases {
        let mut memory = remu64::memory::OwnedMemory::new();
        memory
            .map(0x1000, 0x2000, remu64::memory::Permission::ALL)
            .expect("map");
        memory.write(0x1000, bytes).expect("write");
        let code = SlotCode::of_memory(&memory, []);
        assert_eq!(
            decode_slot(0x1000, *is_64, &code),
            (VirtualSlotKind::Function, Some(0x1000), Vec::new()),
            "{what}"
        );
    }
}

/// The batch door asks its probe as often as the work it did says: a
/// stride of `PER_ITEM` weighed by each query's work (the classes, vtables
/// and candidates it visited), asked before each query and never after the
/// last. The simulation below is `Stride::tick_by`'s rule over the work
/// `resolve_counted` reports; a work count that stops counting shows here
/// as a different number of asks.
#[test]
fn the_batch_door_asks_as_its_work_weighs() {
    let types = synthetic(160, 11);
    let idx = VirtualCallIndex::build(&types);
    let queries: Vec<VirtualCallQuery> = (0..400)
        .map(|i| {
            VirtualCallQuery::new(
                match i % 3 {
                    0 => Receiver::Unknown { limit: 64 },
                    _ => receiver(i % 160),
                },
                SlotRef::Primary {
                    index: (i % 3) as u32,
                },
            )
        })
        .collect();
    let works: Vec<usize> = queries.iter().map(|q| idx.resolve_counted(q).1).collect();
    assert!(works.iter().all(|&w| w >= 1));
    // Every query's work is at least what it visibly did: its candidates
    // (each counted once when pushed) and the entries it looked at.
    for (q, &w) in queries.iter().zip(&works) {
        assert!(w >= idx.resolve(q).candidates.len(), "{q:?}: work {w}");
    }
    let mut expected = 0usize;
    let mut left = crate::cancel::PER_ITEM;
    let mut previous = 1usize;
    for &w in &works {
        let units = u32::try_from(previous).unwrap_or(u32::MAX);
        if left > units {
            left -= units;
        } else {
            left = crate::cancel::PER_ITEM;
            expected += 1;
        }
        previous = w.max(1);
    }
    let asked = Arc::new(AtomicUsize::new(0));
    let seen = asked.clone();
    let probe: crate::cancel::CancelProbe = Arc::new(move || {
        seen.fetch_add(1, Ordering::SeqCst);
        false
    });
    idx.resolve_all_with(&queries, &ReadOptions::new().with_cancel(probe))
        .expect("never cancelled");
    assert!(expected >= 3, "the workload asks {expected} times");
    assert_eq!(asked.load(Ordering::SeqCst), expected);
    // One query's work, by hand: an unknown receiver visits each vtable it
    // returns once and pushes it once.
    let one = VirtualCallQuery::new(
        Receiver::Unknown { limit: 5 },
        SlotRef::Primary { index: 0 },
    );
    let (answer, work) = idx.resolve_counted(&one);
    assert_eq!(work, 2 * answer.candidates.len());
}

/// Fix round 1 (minor): a key is the structure of the **whole** name.
/// Text after a complete name is not ignored: `.?AVFoo@@QAE@XZ` and a
/// member symbol with trailing bytes are refused, never keyed as `Foo`.
#[test]
fn a_name_with_trailing_bytes_has_no_key() {
    let foo = PersistableClassKey::RttiName(".?AVFoo@@".into())
        .key_bytes()
        .expect("a plain class");
    for (key, what) in [
        (
            PersistableClassKey::RttiName(".?AVFoo@@QAE@XZ".into()),
            "an RTTI name with a constructor's tail",
        ),
        (
            PersistableClassKey::RttiName(".?AVFoo@@x".into()),
            "an RTTI name with one byte more",
        ),
        (
            PersistableClassKey::MangledClass("?f@Foo@@QAEXXZgarbage".into()),
            "a member symbol with trailing bytes",
        ),
    ] {
        match key.key_bytes() {
            Ok(bytes) => assert_ne!(bytes, foo, "{what} keyed as Foo"),
            Err(ClassKeyRefusal::NoStructure { .. }) => {}
            Err(other) => panic!("{what}: {other:?}"),
        }
    }
    // The clean spellings still key.
    assert_eq!(
        PersistableClassKey::MangledClass("?f@Foo@@QAEXXZ".into())
            .key_bytes()
            .expect("a member"),
        foo
    );
}

/// Fix round 1 (minor): an incremental-link jump stub (a `jmp rel32` in a
/// table of them) is followed to what it reaches, and an adjustor in front
/// of an import stub is an import.
#[test]
fn stubs_are_followed_and_an_adjustor_before_an_import_is_an_import() {
    let mut memory = remu64::memory::OwnedMemory::new();
    memory
        .map(0x1000, 0x2000, remu64::memory::Permission::ALL)
        .expect("map");
    // An ILT at 0x1000: three `jmp rel32` back to back.
    //   0x1000 -> 0x1100 (a function), 0x1005 -> 0x1200 (an adjustor),
    //   0x100a -> 0x1000 (a stub of the table: two hops, then the limit).
    let rel = |from: u64, to: u64| ((to as i64 - (from as i64 + 5)) as i32).to_le_bytes();
    let mut table = Vec::new();
    for (from, to) in [(0x1000u64, 0x1100u64), (0x1005, 0x1200), (0x100a, 0x1005)] {
        table.push(0xe9);
        table.extend_from_slice(&rel(from, to));
    }
    memory.write(0x1000, &table).expect("table");
    memory.write(0x1100, &[0x33, 0xc0, 0xc3]).expect("function");
    // x64 `sub rcx, 8; jmp +0` at 0x1200: an adjustor to 0x1209.
    memory
        .write(0x1200, &[0x48, 0x83, 0xe9, 0x08, 0xe9, 0, 0, 0, 0])
        .expect("adjustor");
    // x64 `sub rcx, 8; jmp [rip+0x100]` at 0x1300: an adjustor before an
    // import stub.
    memory
        .write(0x1300, &[0x48, 0x83, 0xe9, 0x08, 0xff, 0x25, 0, 1, 0, 0])
        .expect("adjustor to an import");
    let code = SlotCode::of_memory(&memory, [(0x130a + 0x100, "Ext".to_string())]);

    let (kind, target, how) = decode_slot(0x1000, true, &code);
    assert_eq!((kind, target), (VirtualSlotKind::Function, Some(0x1100)));
    assert_eq!(
        how,
        vec![ProofStep::JumpStubFollowed {
            from: 0x1000,
            to: 0x1100
        }]
    );
    let (kind, target, how) = decode_slot(0x1005, true, &code);
    assert_eq!(kind, VirtualSlotKind::AdjustorThunk { this_delta: -8 });
    assert_eq!(target, Some(0x1209));
    assert_eq!(
        how.iter().map(ProofStep::rule_id).collect::<Vec<_>>(),
        ["stub.followed", "thunk.followed"]
    );
    // Two stubs, then the adjustor: still within the limit.
    let (kind, _, how) = decode_slot(0x100a, true, &code);
    assert_eq!(kind, VirtualSlotKind::AdjustorThunk { this_delta: -8 });
    assert_eq!(how.len(), 3);
    let (kind, target, how) = decode_slot(0x1300, true, &code);
    assert_eq!(
        kind,
        VirtualSlotKind::Import {
            iat: 0x130a + 0x100,
            name: Some("Ext".into())
        }
    );
    assert_eq!(target, None);
    assert_eq!(
        how.iter().map(ProofStep::rule_id).collect::<Vec<_>>(),
        ["import.stub"]
    );
}

/// The hop limit: a ring of stubs ends at the last one reached, a function
/// there, never a loop.
#[test]
fn a_ring_of_stubs_stops_at_the_hop_limit() {
    let mut memory = remu64::memory::OwnedMemory::new();
    memory
        .map(0x1000, 0x1000, remu64::memory::Permission::ALL)
        .expect("map");
    // 0x1000 -> 0x1005 -> 0x1000 ...
    memory
        .write(0x1000, &[0xe9, 0, 0, 0, 0, 0xe9, 0xf6, 0xff, 0xff, 0xff])
        .expect("ring");
    let code = SlotCode::of_memory(&memory, []);
    let (kind, _, how) = decode_slot(0x1000, true, &code);
    assert_eq!(kind, VirtualSlotKind::Function);
    assert_eq!(how.len(), MAX_STUB_HOPS);
}

/// Fix round 1, I3: the runtime's own classes, which carry RTTI in a
/// `/GR-` program, are told from the program's: `type_info`, `std::`,
/// `stdext::`, and ConcRT's `Concurrency::` (61 of them in a `/GR- /MT`
/// program with `parallel_for`, measured).
#[test]
fn the_runtimes_own_classes_are_told_from_the_programs() {
    for runtime in [
        ".?AVtype_info@@",
        ".?AVexception@std@@",
        ".?AV_Generic_error_category@std@@",
        ".?AVchecked_array_iterator@stdext@@",
        ".?AVimproper_lock@Concurrency@@",
        ".?AV_Interruption_exception@details@Concurrency@@",
    ] {
        assert!(is_runtime_class(runtime), "{runtime}");
    }
    for program in [
        ".?AVShape@cw@@",
        ".?AVAActor@@",
        ".?AVstd@cw@@",
        ".?AVmy_exception@std_like@@",
    ] {
        assert!(!is_runtime_class(program), "{program}");
    }
}
