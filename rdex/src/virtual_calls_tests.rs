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
                for _ in 0..copies {
                    let id = VTableId(vtables.len() as u32);
                    let len = rng.below(6) as usize;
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
                        ended_by: if rng.chance(50) {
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
        let idx = VirtualCallIndex::build(&types);
        let degraded = types
            .classes
            .iter()
            .any(|c| c.hierarchy_status != HierarchyStatus::Complete);
        for r in 0..n {
            let answer = idx.resolve(&VirtualCallQuery::new(receiver(r), slot));
            // Every candidate really has the slot, and its fields agree.
            for c in &answer.candidates {
                let vt = &types.vtables[c.vtable.0 as usize];
                prop_assert_eq!(vt.class, Some(c.class));
                prop_assert!(vt.slots.len() > index as usize);
                prop_assert_eq!(c.slot_value, vt.slots[index as usize].va);
                prop_assert_eq!(c.index, index);
                prop_assert_eq!(c.module, 0);
                prop_assert_eq!(c.proof.last().map(ProofStep::rule_id), Some("vtable.slot"));
            }
            // The candidates are the oracle's, once each.
            let got: Vec<(ClassId, VTableId)> =
                answer.candidates.iter().map(|c| (c.class, c.vtable)).collect();
            let got_set: BTreeSet<_> = got.iter().copied().collect();
            prop_assert_eq!(got.len(), got_set.len(), "a candidate listed twice");
            let want = oracle_candidates(&types, ClassId(r as u32), i64::from(vfptr), index as usize);
            prop_assert_eq!(&got_set, &want, "receiver C{}", r);
            // `Closed` only when every subclass is known and placed.
            if answer.completeness.is_closed() {
                prop_assert!(!degraded, "closed over a degraded hierarchy");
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
    let idx = VirtualCallIndex::build(&types);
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
        Receiver::Class(ClassKey::Id(ClassId(99))),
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
        // A plain jump (an incremental-link stub): the slot is the function.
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
            how.is_some(),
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
        (VirtualSlotKind::Function, Some(0x1000), None)
    );
}
