//! The data map's unit tests (task K3b): the arbiter's rules on claims made
//! by hand, and one test per code on images laid by hand.

use super::arbiter::{Arbiter, Arbitration, Claim, Word};
use super::sources::Layout;
use super::*;
use crate::cancel::Checkpoint;
use crate::diagnostics::{
    DATA_CLAIMS_CONTESTED, DATA_MAP_CEILING, DATA_MAP_SOURCE_REFUSED, POGO_ABSENT,
    POGO_RANGE_INVALID, RELOCATIONS_STRIPPED, STRING_UNTERMINATED, Severity,
};
use crate::function_map::test_image::{self, CODE, RDATA};

// ===========================================================================
// The arbiter
// ===========================================================================

fn c(start: u32, end: u32, kind: ItemKind, tier: Tier) -> Claim {
    Claim {
        start,
        end,
        extent: ItemExtent::Stated,
        kind,
        name: None,
        tier,
        proofs: vec![ProofStep::RttiObject {
            va: u64::from(start),
        }],
    }
}

fn vtable() -> ItemKind {
    ItemKind::VTable { class: None }
}

fn fn_slice(slots: u32) -> ItemKind {
    ItemKind::PointerTable {
        shape: PointerTableShape::FnSlice,
        slots,
    }
}

fn structure(s: HeaderStructure) -> ItemKind {
    ItemKind::Structure(s)
}

fn slot() -> ItemKind {
    ItemKind::ImportSlot {
        dll: "KERNEL32.dll".into(),
        import: ImportName::Named("Sleep".into()),
        delay: false,
    }
}

fn arbitrate(claims: Vec<Claim>, words: Vec<Word>, cap: usize) -> (Vec<DataItem>, Diagnostics) {
    let checkpoint = Checkpoint::never();
    let mut arbiter = Arbiter::new(
        &Ceilings {
            items: cap,
            ..Ceilings::default()
        },
        0,
    );
    arbiter.place_all(claims, &checkpoint).expect("no probe");
    arbiter.absorb_words(words, &checkpoint).expect("no probe");
    let layout = Layout {
        sections: Vec::new(),
        origin: ValueOrigin::File,
    };
    let (items, arbitration) = arbiter.finish(&layout, &[], &checkpoint).expect("no probe");
    (items, arbitration.diagnostics)
}

fn spans(items: &[DataItem]) -> Vec<(u32, u32, &'static str)> {
    items
        .iter()
        .map(|i| (i.start, i.end, i.kind.name()))
        .collect()
}

#[test]
fn the_better_tier_wins_an_overlap_and_keeps_the_loser_as_contested() {
    let claims = vec![
        c(0x100, 0x110, vtable(), Tier::Proven),
        c(0x108, 0x120, fn_slice(3), Tier::Inferred),
    ];
    let mut reversed = claims.clone();
    reversed.reverse();
    for input in [claims, reversed] {
        let (items, diagnostics) = arbitrate(input, Vec::new(), usize::MAX);
        assert_eq!(spans(&items), vec![(0x100, 0x110, "vtable")]);
        assert_eq!(items[0].contested.len(), 1);
        let loser = &items[0].contested[0];
        assert_eq!((loser.start, loser.end, loser.code), (0x108, 0x120, None));
        assert_eq!(loser.tier, Tier::Inferred);
        assert!(
            diagnostics.is_empty(),
            "a loser is no finding: {diagnostics}"
        );
    }
}

#[test]
fn a_better_claim_placed_later_takes_the_bytes_and_keeps_what_it_beat() {
    // A candidate run, then a relocated word straddling its end: the word is
    // proven, so it wins and the run is kept on it.
    let claims = vec![c(
        0x200,
        0x210,
        ItemKind::PointerTable {
            shape: PointerTableShape::Unknown,
            slots: 2,
        },
        Tier::Candidate,
    )];
    let words = vec![Word {
        start: 0x20c,
        width: 8,
        target: PointerTarget::Data(0x10),
    }];
    let (items, diagnostics) = arbitrate(claims, words, usize::MAX);
    assert_eq!(spans(&items), vec![(0x20c, 0x214, "pointer")]);
    assert_eq!(items[0].contested[0].tier, Tier::Candidate);
    assert!(diagnostics.is_empty());
}

#[test]
fn pe0257_two_incompatible_claims_at_one_tier_are_one_contested_item_never_a_pick() {
    let claims = vec![
        c(0x100, 0x110, vtable(), Tier::Proven),
        c(
            0x108,
            0x118,
            structure(HeaderStructure::LoadConfig),
            Tier::Proven,
        ),
        c(
            0x114,
            0x120,
            structure(HeaderStructure::GuardTable),
            Tier::Proven,
        ),
    ];
    let (items, diagnostics) = arbitrate(claims, Vec::new(), usize::MAX);
    assert_eq!(spans(&items), vec![(0x100, 0x120, "unknown")]);
    let item = &items[0];
    assert_eq!(item.tier, Tier::Proven);
    assert!(item.proofs.is_empty(), "no pick: the item proves no kind");
    let rivals: Vec<_> = item
        .contested
        .iter()
        .map(|r| (r.start, r.end, r.kind.name(), r.code))
        .collect();
    assert_eq!(
        rivals,
        vec![
            (0x100, 0x110, "vtable", Some(DATA_CLAIMS_CONTESTED)),
            (0x108, 0x118, "structure", Some(DATA_CLAIMS_CONTESTED)),
            (0x114, 0x120, "structure", Some(DATA_CLAIMS_CONTESTED)),
        ],
        "every rival is kept, the contest flattened"
    );
    let found = diagnostics.by_code(DATA_CLAIMS_CONTESTED);
    assert_eq!(found.len(), 2, "one finding per contested overlap");
    assert_eq!(found[0].severity, Severity::Degraded);
    assert!(found[0].message.contains("`vtable` at 0x100..0x110"));
    assert!(found[0].message.contains("`structure` at 0x108..0x118"));
}

#[test]
fn claims_that_agree_are_one_item_with_every_proof() {
    let class = ClassRef {
        name: "ns::Foo".into(),
        id: None,
        key: Some(ClassKey::RttiName(".?AVFoo@ns@@".into())),
    };
    let mut export = c(
        0x300,
        0x301,
        ItemKind::VTable {
            class: Some(ClassRef {
                name: "ns::Foo".into(),
                id: None,
                key: None,
            }),
        },
        Tier::Proven,
    );
    export.extent = ItemExtent::AtLeast;
    export.proofs = vec![ProofStep::ExportName {
        name: "??_7Foo@ns@@6B@".into(),
    }];
    let rtti = c(
        0x300,
        0x318,
        ItemKind::VTable {
            class: Some(class.clone()),
        },
        Tier::Proven,
    );
    let mut scan = c(0x300, 0x318, fn_slice(3), Tier::Inferred);
    scan.proofs = vec![ProofStep::PointerTableScan { va: 0x300 }];
    let (items, diagnostics) = arbitrate(vec![export, rtti, scan], Vec::new(), usize::MAX);
    assert_eq!(spans(&items), vec![(0x300, 0x318, "vtable")]);
    let item = &items[0];
    assert_eq!(item.extent, ItemExtent::Stated);
    assert_eq!(item.kind, ItemKind::VTable { class: Some(class) });
    assert!(item.contested.is_empty());
    assert_eq!(item.proofs.len(), 3, "{:?}", item.proofs);
    assert!(diagnostics.is_empty());
}

#[test]
fn import_slots_nest_in_the_import_address_table_and_a_stray_one_does_not() {
    let claims = vec![
        c(0x400, 0x408, slot(), Tier::Proven),
        c(
            0x400,
            0x420,
            structure(HeaderStructure::ImportAddressTable),
            Tier::Proven,
        ),
        c(0x410, 0x418, slot(), Tier::Proven),
        c(0x500, 0x508, slot(), Tier::Proven),
    ];
    let (items, diagnostics) = arbitrate(claims, Vec::new(), usize::MAX);
    assert_eq!(
        spans(&items),
        vec![(0x400, 0x420, "structure"), (0x500, 0x508, "import-slot")]
    );
    assert_eq!(
        spans(&items[0].children),
        vec![(0x400, 0x408, "import-slot"), (0x410, 0x418, "import-slot")]
    );
    assert!(diagnostics.is_empty());
}

#[test]
fn a_container_placed_after_its_contents_adopts_them() {
    let claims = vec![
        c(0x600, 0x608, slot(), Tier::Proven),
        c(
            0x600,
            0x610,
            structure(HeaderStructure::ImportAddressTable),
            Tier::Inferred,
        ),
    ];
    let (items, _) = arbitrate(claims, Vec::new(), usize::MAX);
    assert_eq!(spans(&items), vec![(0x600, 0x610, "structure")]);
    assert_eq!(
        spans(&items[0].children),
        vec![(0x600, 0x608, "import-slot")]
    );
}

#[test]
fn relocated_words_are_absorbed_by_what_holds_them_and_are_pointers_elsewhere() {
    let cookie = ItemKind::Global {
        ty: GlobalType::Header(HeaderGlobal::GuardCheckIcall),
    };
    let claims = vec![
        c(0x100, 0x118, vtable(), Tier::Proven),
        c(0x200, 0x208, cookie, Tier::Proven),
    ];
    let word = |start| Word {
        start,
        width: 8,
        target: PointerTarget::FunctionEntry(0x1000),
    };
    let words = vec![word(0x108), word(0x200), word(0x300)];
    let (items, diagnostics) = arbitrate(claims, words, usize::MAX);
    assert_eq!(
        spans(&items),
        vec![
            (0x100, 0x118, "vtable"),
            (0x200, 0x208, "global"),
            (0x300, 0x308, "pointer")
        ]
    );
    assert!(
        items[0].children.is_empty(),
        "a vtable's slot is the vtable's"
    );
    assert!(
        items[1]
            .proofs
            .contains(&ProofStep::Relocation { at: 0x200 }),
        "a pointer-wide global gains the relocation's proof"
    );
    assert_eq!(
        items[2].kind,
        ItemKind::Pointer {
            target: PointerTarget::FunctionEntry(0x1000)
        }
    );
    assert!(diagnostics.is_empty());
}

/// The tree after the meta words are attached (task K3e-R1), under `ceilings`.
fn arbitrate_with_metas(
    claims: Vec<Claim>,
    words: Vec<Word>,
    metas: Vec<super::arbiter::Meta>,
    ceilings: &Ceilings,
) -> (Vec<DataItem>, Arbitration) {
    let checkpoint = Checkpoint::never();
    let mut arbiter = Arbiter::new(ceilings, 0);
    arbiter.place_all(claims, &checkpoint).expect("no probe");
    arbiter.absorb_words(words, &checkpoint).expect("no probe");
    arbiter
        .attach_meta_words(metas, &checkpoint)
        .expect("no probe");
    let layout = Layout {
        sections: Vec::new(),
        origin: ValueOrigin::File,
    };
    arbiter.finish(&layout, &[], &checkpoint).expect("no probe")
}

fn meta(vftable: u32, col: u64) -> super::arbiter::Meta {
    super::arbiter::Meta {
        vftable,
        col,
        width: 8,
    }
}

/// Task K3e-R1: a vftable's RTTI meta word is its vtable's first child,
/// whether a relocation made it a pointer or no claim held it, and the
/// vtable item starts there: the tree stays sorted and disjoint, the child
/// lies inside its parent, `item_at` on the address point finds the
/// vtable, and `address_point` gives it back.
#[test]
fn a_vftables_meta_word_is_its_vtables_first_child() {
    let claims = vec![
        c(0x108, 0x118, vtable(), Tier::Proven),
        c(0x208, 0x210, vtable(), Tier::Proven),
    ];
    // The first meta word is relocated; the second is no claim's.
    let words = vec![Word {
        start: 0x100,
        width: 8,
        target: PointerTarget::Data(0x400),
    }];
    let (items, arbitration) = arbitrate_with_metas(
        claims,
        words,
        vec![meta(0x108, 0x400), meta(0x208, 0x480)],
        &Ceilings::default(),
    );
    assert_eq!(
        spans(&items),
        vec![(0x100, 0x118, "vtable"), (0x200, 0x210, "vtable")]
    );
    for (item, col, relocated) in [(&items[0], 0x400, true), (&items[1], 0x480, false)] {
        assert_eq!(item.address_point(), Some(item.start + 8));
        let [word] = item.children.as_slice() else {
            panic!("one child: {:?}", item.children);
        };
        assert_eq!((word.start, word.end), (item.start, item.start + 8));
        assert_eq!(
            word.kind,
            ItemKind::Pointer {
                target: PointerTarget::Data(u32::try_from(col).expect("an rva"))
            }
        );
        assert!(word.proofs.contains(&ProofStep::RttiObject { va: col }));
        assert_eq!(
            word.proofs.contains(&ProofStep::Relocation {
                at: u64::from(item.start)
            }),
            relocated
        );
    }
    let map = DataMap {
        base: 0,
        items,
        crt_tables: CrtTables::default(),
        atexit: Vec::new(),
        diagnostics: arbitration.diagnostics,
        status: DataMapStatus::Complete,
    };
    let trail = map.item_at(0x108);
    assert_eq!(trail.len(), 1, "the address point is the vtable's own byte");
    assert_eq!(trail[0].address_point(), Some(0x108));
    assert_eq!(map.item_at(0x100).len(), 2, "the meta word is the child");
}

/// Task K3e-R1: a meta word another item holds stays where it is, and no
/// word is attached past the nesting ceiling or the step budget (charged
/// before each word, the words past it counted unplaced).
#[test]
fn a_meta_word_another_item_holds_or_past_a_ceiling_is_left_alone() {
    let rtti = ItemKind::Rtti(RttiObject::CompleteObjectLocator);
    let claims = vec![
        c(0x0F0, 0x108, rtti, Tier::Proven),
        c(0x108, 0x118, vtable(), Tier::Proven),
    ];
    let (items, _) = arbitrate_with_metas(
        claims,
        Vec::new(),
        vec![meta(0x108, 0x400)],
        &Ceilings::default(),
    );
    assert_eq!(
        spans(&items),
        vec![(0x0F0, 0x108, "rtti"), (0x108, 0x118, "vtable")]
    );
    assert_eq!(items[1].address_point(), Some(0x108));
    assert!(items[1].children.is_empty());

    let flat = Ceilings {
        depth: 1,
        ..Ceilings::default()
    };
    let (items, _) = arbitrate_with_metas(
        vec![c(0x108, 0x118, vtable(), Tier::Proven)],
        Vec::new(),
        vec![meta(0x108, 0x400)],
        &flat,
    );
    assert_eq!(spans(&items), vec![(0x108, 0x118, "vtable")]);

    // One claim and two metas under a budget the claim spends: no word is
    // attached, and the budget is reported.
    let tight = Ceilings {
        steps: 1,
        ..Ceilings::default()
    };
    let (items, arbitration) = arbitrate_with_metas(
        vec![c(0x108, 0x118, vtable(), Tier::Proven)],
        Vec::new(),
        vec![meta(0x108, 0x400), meta(0x208, 0x480)],
        &tight,
    );
    assert!(items.iter().all(|i| i.children.is_empty()), "{items:?}");
    assert!(
        arbitration
            .partial
            .iter()
            .any(|p| matches!(p, PartialReason::Ceiling { limit, .. } if *limit == "MAX_DATA_ARBITER_STEPS")),
        "{:?}",
        arbitration.partial
    );
}

/// Task K3e, the controller's nesting ruling: a relocated word inside a
/// class global, a class array, a CRT table or a pointer table is that
/// item's child pointer, never an item of its own beside it; so is an
/// accessed field. A word nothing claims stays a top-level pointer.
#[test]
fn words_and_fields_inside_a_class_global_a_table_or_an_array_are_its_children() {
    let class = || ClassRef {
        name: "Foo".to_string(),
        id: None,
        key: None,
    };
    let global = ItemKind::Global {
        ty: GlobalType::Class {
            class: class(),
            exactness: ClassExactness::Exact,
        },
    };
    let array = ItemKind::Global {
        ty: GlobalType::ClassArray {
            class: class(),
            count: 2,
            stride: 0x10,
        },
    };
    let claims = vec![
        c(0x100, 0x110, global, Tier::Inferred),
        c(0x200, 0x220, array, Tier::Inferred),
        c(
            0x300,
            0x318,
            ItemKind::CrtTable(CrtTableKind::CxxInit),
            Tier::Proven,
        ),
        c(0x400, 0x410, fn_slice(2), Tier::Inferred),
    ];
    let word = |start| Word {
        start,
        width: 8,
        target: PointerTarget::Data(0x2000),
    };
    let words = [0x100, 0x200, 0x210, 0x308, 0x400, 0x408, 0x500]
        .into_iter()
        .map(word)
        .collect();
    let checkpoint = Checkpoint::never();
    let mut arbiter = Arbiter::new(&Ceilings::default(), 0);
    arbiter.place_all(claims, &checkpoint).expect("no probe");
    arbiter.absorb_words(words, &checkpoint).expect("no probe");
    let field = |start: u32, bytes: u8| super::references::Offset {
        rva: start,
        tally: {
            let mut tally = crate::rtti::code_scan::AccessTally::default();
            tally.add(bytes);
            tally
        },
        site: 0x1000,
    };
    // A field of the global, the vptr word read, and a run outside.
    let groups = vec![
        super::references::AccessGroup {
            start: 0x100,
            end: 0x108,
            offsets: vec![field(0x100, 8)],
        },
        super::references::AccessGroup {
            start: 0x108,
            end: 0x10C,
            offsets: vec![field(0x108, 4)],
        },
    ];
    let layout = Layout {
        sections: Vec::new(),
        origin: ValueOrigin::File,
    };
    let (items, _) = arbiter
        .finish(&layout, &groups, &checkpoint)
        .expect("no probe");
    assert_eq!(
        spans(&items),
        vec![
            (0x100, 0x110, "global"),
            (0x200, 0x220, "global"),
            (0x300, 0x318, "crt-table"),
            (0x400, 0x410, "pointer-table"),
            (0x500, 0x508, "pointer"),
        ]
    );
    assert_eq!(
        spans(&items[0].children),
        vec![(0x100, 0x108, "pointer"), (0x108, 0x10C, "unknown")]
    );
    // The vptr word read by the code is one child: the pointer, with the
    // access width's proof.
    let rules: Vec<&str> = items[0].children[0]
        .proofs
        .iter()
        .map(ProofStep::rule_id)
        .collect();
    assert_eq!(rules, vec!["data.relocation", "data.access-width"]);
    assert_eq!(
        spans(&items[1].children),
        vec![(0x200, 0x208, "pointer"), (0x210, 0x218, "pointer")]
    );
    assert_eq!(spans(&items[2].children), vec![(0x308, 0x310, "pointer")]);
    assert_eq!(
        spans(&items[3].children),
        vec![(0x400, 0x408, "pointer"), (0x408, 0x410, "pointer")]
    );
}

#[test]
fn pe0259_the_item_ceiling_stops_the_map_and_names_the_count() {
    let claims = (0..5)
        .map(|i| c(0x100 + i * 0x10, 0x108 + i * 0x10, vtable(), Tier::Proven))
        .collect();
    let checkpoint = Checkpoint::never();
    let mut arbiter = Arbiter::new(
        &Ceilings {
            items: 3,
            ..Ceilings::default()
        },
        0,
    );
    arbiter.place_all(claims, &checkpoint).expect("no probe");
    let layout = Layout {
        sections: Vec::new(),
        origin: ValueOrigin::File,
    };
    let (items, arbitration) = arbiter.finish(&layout, &[], &checkpoint).expect("no probe");
    assert_eq!(items.len(), 3);
    let found = arbitration.diagnostics.by_code(DATA_MAP_CEILING);
    assert_eq!(found.len(), 1);
    assert!(
        found[0].message.contains("MAX_DATA_ITEMS_PER_IMAGE (3)")
            && found[0].message.contains("count reached is 5"),
        "{}",
        found[0].message
    );
    assert_eq!(
        arbitration.partial,
        vec![PartialReason::Ceiling {
            limit: "MAX_DATA_ITEMS_PER_IMAGE",
            cap: 3,
            reached: 5
        }]
    );
}

/// The deepest nesting of `items`, counting the top level as 1.
fn depth_of(items: &[DataItem]) -> usize {
    items
        .iter()
        .map(|i| 1 + depth_of(&i.children))
        .max()
        .unwrap_or(0)
}

/// The K3b security review's hostile input: claims that overlap in a chain
/// at one tier, nest inside each other, repeat one item with fresh proofs,
/// and span thousands of better items as losers. Every list stays inside
/// its ceiling, the work inside the step budget, and the map says partial.
#[test]
fn hostile_claims_overlapping_nested_and_repeated_stay_inside_every_ceiling() {
    let n: u32 = 20_000;
    let mut claims = Vec::new();
    // A chain at one tier, two kinds that never agree: every claim contests
    // the contest before it.
    for i in 0..n {
        let kind = if i % 2 == 0 {
            vtable()
        } else {
            structure(HeaderStructure::LoadConfig)
        };
        claims.push(c(i * 4, i * 4 + 8, kind, Tier::Inferred));
    }
    // Structures each inside the one before: nesting n deep.
    let nest = 0x1000_0000;
    for i in 0..n {
        claims.push(c(
            nest + i,
            nest + 2 * n - i,
            structure(HeaderStructure::DebugDirectory),
            Tier::Proven,
        ));
    }
    // One item claimed n times, each with a fresh proof of one of nine
    // rules: past eight a rule (task K3h-g), so the per-item ceiling.
    for i in 0..n {
        let mut same = c(0x2000_0000, 0x2000_0008, vtable(), Tier::Proven);
        same.proofs = vec![varied_proof(i)];
        claims.push(same);
    }
    // n small proven items, and n candidates spanning them all.
    let span = 0x3000_0000;
    for i in 0..n {
        claims.push(c(span + i * 8, span + i * 8 + 4, vtable(), Tier::Proven));
    }
    for _ in 0..n {
        claims.push(c(span, span + n * 8, fn_slice(1), Tier::Candidate));
    }
    let ceilings = Ceilings {
        steps: 4_000_000,
        diagnostics: 100,
        ..Ceilings::default()
    };
    let checkpoint = Checkpoint::never();
    let mut arbiter = Arbiter::new(&ceilings, 0);
    arbiter.place_all(claims, &checkpoint).expect("no probe");
    let layout = Layout {
        sections: Vec::new(),
        origin: ValueOrigin::File,
    };
    let (items, arbitration) = arbiter.finish(&layout, &[], &checkpoint).expect("no probe");

    // The work: the budget, overshot by at most one claim's scan.
    assert!(
        arbitration.steps <= ceilings.steps + 4 * u64::from(n),
        "{} steps",
        arbitration.steps
    );
    // The lists.
    let mut all = Vec::new();
    let mut stack: Vec<&DataItem> = items.iter().collect();
    while let Some(item) = stack.pop() {
        stack.extend(item.children.iter());
        all.push(item);
    }
    assert!(all.len() <= ceilings.items);
    assert!(depth_of(&items) <= ceilings.depth, "{}", depth_of(&items));
    for item in &all {
        assert!(item.contested.len() <= ceilings.contested_per_item);
        assert!(item.proofs.len() <= ceilings.proofs_per_item);
    }
    assert!(all.iter().map(|i| i.contested.len()).sum::<usize>() <= ceilings.contested);
    assert!(arbitration.diagnostics.by_code(DATA_CLAIMS_CONTESTED).len() <= ceilings.diagnostics);
    // And it says so: partial, each ceiling by name with the count reached.
    let limits: Vec<&str> = arbitration
        .partial
        .iter()
        .map(|r| match r {
            PartialReason::Ceiling {
                limit,
                reached,
                cap,
            } => {
                // A ceiling reached names a count past its cap (task K3h-d:
                // the two contested ceilings were one row, which named the
                // image's cap of 1 Mi with a count of 200).
                assert!(*reached > *cap && *cap > 0, "{limit}: {reached} of {cap}");
                *limit
            }
            other => panic!("{other:?}"),
        })
        .collect();
    assert!(
        !limits.contains(&"MAX_DATA_CONTESTED_PER_IMAGE"),
        "only the per-item ceiling turned contested claims away: {limits:?}"
    );
    for limit in [
        "MAX_DATA_ARBITER_STEPS",
        "MAX_DATA_NESTING_DEPTH",
        "MAX_DATA_PROOFS_PER_ITEM",
        "MAX_DATA_DIAGNOSTICS_PER_IMAGE",
        "MAX_DATA_CONTESTED_PER_ITEM",
    ] {
        assert!(limits.contains(&limit), "{limit} not reached: {limits:?}");
    }
    assert_eq!(
        arbitration.diagnostics.by_code(DATA_MAP_CEILING).len(),
        limits.len(),
        "one PE0259 per ceiling reached"
    );
}

/// A fresh proof for `i` of one of nine rules, by `i % 9`.
fn varied_proof(i: u32) -> ProofStep {
    let x = u64::from(i);
    match i % 9 {
        0 => ProofStep::RttiObject { va: x },
        1 => ProofStep::Relocation { at: x },
        2 => ProofStep::PointerTableScan { va: x },
        3 => ProofStep::CodeReference {
            site: x,
            address: 0,
        },
        4 => ProofStep::PointerReference { from: x, to: 0 },
        5 => ProofStep::StringTerminator { at: x, unit: 1 },
        6 => ProofStep::AccessWidth {
            site: x,
            bytes: 4,
            accesses: 1,
        },
        7 => ProofStep::JumpTableDispatch { table: 0, site: x },
        _ => ProofStep::CrtBracket { start: i, end: i },
    }
}

/// Task K3h-g: one rule repeated is summarised, not a ceiling. The corpus
/// record of task K3h-d found `MAX_DATA_PROOFS_PER_ITEM` reached on 528
/// modules; every item measured there was a vtable carrying one
/// `vptr.store` proof per function storing it. An item claimed a hundred
/// times with a proof of one rule keeps `MAX_DATA_PROOFS_PER_RULE` of them,
/// counts the other ninety-two under the rule id, and the map is complete;
/// nine rules past eight each still reach the per-item ceiling, which stays
/// the hostile-input bound.
#[test]
fn proofs_of_one_rule_past_eight_are_counted_and_reach_no_ceiling() {
    let store = |i: u32| ProofStep::VptrStore {
        at: 0x1000 + u64::from(i),
        function: Some(0x1000 + u64::from(i)),
        this_offset: Some(0),
    };
    // One claim carrying all its proofs, and one claim a proof: both paths
    // into an item.
    let mut one = c(0x100, 0x108, vtable(), Tier::Proven);
    one.proofs = (0..100).map(store).collect();
    let mut claims = vec![one];
    for i in 0..100 {
        let mut each = c(0x200, 0x208, vtable(), Tier::Proven);
        each.proofs = vec![store(i)];
        claims.push(each);
    }
    let (items, diagnostics) = arbitrate(claims, Vec::new(), 1 << 20);
    assert!(
        diagnostics.by_code(DATA_MAP_CEILING).is_empty(),
        "{diagnostics}"
    );
    for start in [0x100, 0x200] {
        let item = items.iter().find(|i| i.start == start).expect("the vtable");
        let stores = item
            .proofs
            .iter()
            .filter(|p| p.rule_id() == "vptr.store")
            .count();
        assert_eq!(stores, MAX_DATA_PROOFS_PER_RULE, "{:?}", item.proofs);
        assert_eq!(
            item.repeated_proofs,
            vec![("vptr.store", 100 - MAX_DATA_PROOFS_PER_RULE as u64)],
            "the rest counted under the rule"
        );
    }

    // Nine rules, nine proofs each: 72 kept by the rule, past the 64 an
    // item keeps.
    let mut claims = Vec::new();
    for i in 0..81 {
        let mut each = c(0x300, 0x308, vtable(), Tier::Proven);
        each.proofs = vec![varied_proof(i)];
        claims.push(each);
    }
    let (items, diagnostics) = arbitrate(claims, Vec::new(), 1 << 20);
    let item = items.iter().find(|i| i.start == 0x300).expect("the vtable");
    assert_eq!(item.proofs.len(), MAX_DATA_PROOFS_PER_ITEM);
    let ceiling = diagnostics.by_code(DATA_MAP_CEILING);
    assert_eq!(ceiling.len(), 1, "{diagnostics}");
    assert!(
        ceiling[0].message.contains("MAX_DATA_PROOFS_PER_ITEM"),
        "{}",
        ceiling[0].message
    );
}

/// Task K3h-d: the image's ceiling on contested claims is its own row,
/// named with its own cap and the claims it saw, apart from the per-item
/// ceiling (one row named both, with the image's cap and a count below it).
#[test]
fn the_images_contested_ceiling_is_named_apart_from_the_items() {
    // Five items, each contested by one claim of another kind at its tier.
    let mut claims = Vec::new();
    for i in 0..5u32 {
        claims.push(c(i * 0x10, i * 0x10 + 8, vtable(), Tier::Inferred));
        claims.push(c(
            i * 0x10,
            i * 0x10 + 8,
            structure(HeaderStructure::LoadConfig),
            Tier::Inferred,
        ));
    }
    let ceilings = Ceilings {
        contested: 3,
        ..Ceilings::default()
    };
    let checkpoint = Checkpoint::never();
    let mut arbiter = Arbiter::new(&ceilings, 0);
    arbiter.place_all(claims, &checkpoint).expect("no probe");
    let layout = Layout {
        sections: Vec::new(),
        origin: ValueOrigin::File,
    };
    let (items, arbitration) = arbiter.finish(&layout, &[], &checkpoint).expect("no probe");
    let kept: usize = items.iter().map(|i| i.contested.len()).sum();
    assert_eq!(kept, 3, "the image keeps its three");
    let ceilings_reached: Vec<(&str, u64, u64)> = arbitration
        .partial
        .iter()
        .filter_map(|r| match r {
            PartialReason::Ceiling {
                limit,
                cap,
                reached,
            } => Some((*limit, *cap, *reached)),
            _ => None,
        })
        .collect();
    assert_eq!(
        ceilings_reached,
        vec![("MAX_DATA_CONTESTED_PER_IMAGE", 3, 10)],
        "ten contested claims (two per item) met the image's cap of three"
    );
}

#[test]
fn the_gaps_of_a_data_section_are_unknown_and_its_zero_fill_says_so() {
    let checkpoint = Checkpoint::never();
    let mut arbiter = Arbiter::new(&Ceilings::default(), 0);
    arbiter
        .place_all(vec![c(0x1010, 0x1018, vtable(), Tier::Proven)], &checkpoint)
        .expect("no probe");
    let layout = Layout {
        // .rdata: 0x1000..0x1100 file bytes, zero fill to 0x2000; .text is
        // not filled.
        sections: vec![
            (0x1000, 0x1100, 0x2000, false),
            (0x3000, 0x3100, 0x4000, true),
        ],
        origin: ValueOrigin::File,
    };
    let (items, _) = arbiter.finish(&layout, &[], &checkpoint).expect("no probe");
    let got: Vec<_> = items
        .iter()
        .map(|i| (i.start, i.end, i.kind.clone(), i.value))
        .collect();
    let unknown = |width| ItemKind::Unknown { width };
    assert_eq!(
        got,
        vec![
            (
                0x1000,
                0x1010,
                unknown(Width::NotAccessed),
                ValueOrigin::File
            ),
            (0x1010, 0x1018, vtable(), ValueOrigin::File),
            (
                0x1018,
                0x1100,
                unknown(Width::NotAccessed),
                ValueOrigin::File
            ),
            (
                0x1100,
                0x2000,
                unknown(Width::ZeroFill),
                ValueOrigin::ZeroFill
            ),
        ]
    );
}

// ===========================================================================
// One test per code, on images laid by hand
// ===========================================================================

const BASE: u64 = 0x1_4000_0000;

fn put(bytes: &mut Vec<u8>, at: usize, value: &[u8]) {
    if bytes.len() < at + value.len() {
        bytes.resize(at + value.len(), 0);
    }
    bytes[at..at + value.len()].copy_from_slice(value);
}

/// A POGO payload: the signature, then `(rva, size, name)` records.
fn pogo(groups: &[(u32, u32, &str)]) -> Vec<u8> {
    let mut out = b"PGU\0".to_vec();
    for (rva, size, name) in groups {
        out.extend_from_slice(&rva.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    }
    out
}

/// An x64 image: `.text` at 0x1000, `.rdata` at 0x2000 with a TLS directory
/// at 0x2000 (callback array at 0x2048: one callback, its null at 0x2050;
/// `__xl_a` at 0x2040; the index at 0x2060), and, when `groups` is given, a
/// debug directory at 0x2100 whose POGO payload at 0x2200 records them.
fn tls_image(groups: Option<&[(u32, u32, &str)]>, tls_size: u32) -> PeImage {
    PeImage::load(&tls_file(groups, tls_size)).expect("the test image loads")
}

/// [`tls_image`]'s file bytes.
fn tls_file(groups: Option<&[(u32, u32, &str)]>, tls_size: u32) -> Vec<u8> {
    let mut rdata = Vec::new();
    put(&mut rdata, 0x10, &(BASE + 0x2060).to_le_bytes()); // AddressOfIndex
    put(&mut rdata, 0x18, &(BASE + 0x2048).to_le_bytes()); // AddressOfCallBacks
    put(&mut rdata, 0x48, &(BASE + 0x1000).to_le_bytes());
    put(&mut rdata, 0x60, &[0; 8]);
    let mut directories = vec![(9usize, 0x2000u32, tls_size)];
    if let Some(groups) = groups {
        let payload = pogo(groups);
        let mut entry = [0u8; 28];
        entry[12..16].copy_from_slice(&13u32.to_le_bytes());
        entry[16..20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        entry[20..24].copy_from_slice(&0x2200u32.to_le_bytes());
        put(&mut rdata, 0x100, &entry);
        put(&mut rdata, 0x200, &payload);
        directories.push((6, 0x2100, 28));
    }
    rdata.resize(0x300, 0);
    test_image::build_file(
        true,
        &[
            (".text", 0x1000, CODE, vec![0xC3; 0x20]),
            (".rdata", 0x2000, RDATA, rdata),
        ],
        &directories,
        0x1000,
    )
}

const XL: &[(u32, u32, &str)] = &[
    (0x1000, 0x20, ".text$mn"),
    (0x2040, 8, ".CRT$XLA"),
    (0x2048, 8, ".CRT$XLB"),
    (0x2050, 8, ".CRT$XLZ"),
];

fn map_of(image: &PeImage, ceilings: &Ceilings) -> DataMap {
    build(
        &ParsedImage::new(image),
        &DataMapInputs::new(),
        &DataMapOptions::new(),
        ceilings,
        ValueOrigin::File,
        &Checkpoint::never(),
    )
    .expect("no probe")
}

fn codes(map: &DataMap) -> Vec<&'static str> {
    map.diagnostics().iter().map(|d| d.code).collect()
}

#[test]
fn pe0245_and_pe0260_an_image_without_pogo_or_relocations_is_noted_and_whole() {
    let image = tls_image(None, 40);
    let map = map_of(&image, &Ceilings::default());
    let notes = map.diagnostics().notes();
    assert!(
        notes.iter().any(|n| n.code == POGO_ABSENT),
        "{}",
        map.diagnostics()
    );
    assert!(
        notes.iter().any(|n| n.code == RELOCATIONS_STRIPPED),
        "{}",
        map.diagnostics()
    );
    assert_eq!(
        map.status(),
        &DataMapStatus::Complete,
        "notes leave the map whole"
    );
    // Without the linker's brackets the TLS array is the directory's own.
    assert!(map.crt_tables().found.is_empty());
    // Every kind was searched for (task K3c), and none is found.
    assert_eq!(map.crt_tables().not_found.len(), 6);
    assert!(
        map.crt_tables()
            .not_found
            .iter()
            .any(|s| s.kind == CrtTableKind::TlsCallbacks)
    );
    let array = map.innermost_at(0x2048).expect("the array");
    assert_eq!(
        (array.start, array.end, array.kind.name()),
        (0x2048, 0x2058, "pointer-table")
    );
    // The `.rdata` bytes no claim covers are unknown, end to end.
    let mut cursor = 0x2000;
    for item in map.items().iter().filter(|i| i.start >= 0x2000) {
        assert_eq!(item.start, cursor, "the partition of .rdata is total");
        cursor = item.end;
    }
    assert_eq!(cursor, 0x3000);
}

#[test]
fn the_tls_table_is_proven_where_the_pogo_brackets_and_the_tls_directory_agree() {
    let image = tls_image(Some(XL), 40);
    let map = map_of(&image, &Ceilings::default());
    assert!(!codes(&map).contains(&POGO_ABSENT));
    let tables = &map.crt_tables().found;
    assert_eq!(tables.len(), 1);
    let table = &tables[0];
    assert_eq!(
        (table.kind, table.start, table.end, table.tier.clone()),
        (CrtTableKind::TlsCallbacks, 0x2040, 0x2050, Tier::Proven)
    );
    assert_eq!(table.entries.len(), 1);
    assert_eq!(table.entries[0].target, Some(0x1000));
    let path = map.item_at(0x2048);
    assert_eq!(path.len(), 1, "the array is the table's body, not a child");
    assert_eq!(
        (path[0].start, path[0].end, &path[0].kind),
        (
            0x2040,
            0x2058,
            &ItemKind::CrtTable(CrtTableKind::TlsCallbacks)
        )
    );
    assert!(
        path[0]
            .proofs
            .iter()
            .any(|p| p.rule_id() == "data.pogo-group")
    );
    let index = map.innermost_at(0x2060).expect("the TLS index");
    assert_eq!(
        index.kind,
        ItemKind::Global {
            ty: GlobalType::Header(HeaderGlobal::TlsIndex)
        }
    );
    assert_eq!(
        map.innermost_at(0x2000).map(|i| &i.kind),
        Some(&ItemKind::Structure(HeaderStructure::TlsDirectory))
    );
}

#[test]
fn pe0246_a_pogo_group_outside_its_section_or_overlapping_another_is_ignored() {
    let mut groups = XL.to_vec();
    groups.push((0x9000, 8, ".outside"));
    groups.push((0x2100, 0x40, ".big"));
    groups.push((0x2120, 8, ".inside$big"));
    let image = tls_image(Some(&groups), 40);
    let map = map_of(&image, &Ceilings::default());
    let found = map.diagnostics().by_code(POGO_RANGE_INVALID);
    assert_eq!(found.len(), 3, "{}", map.diagnostics());
    assert!(found.iter().any(|f| f.message.contains("`.outside`")));
    assert!(found.iter().all(|f| f.severity == Severity::Degraded));
    // The valid groups still tie the TLS table.
    assert_eq!(map.crt_tables().found.len(), 1);
}

#[test]
fn pe0244_a_refused_source_leaves_a_partial_map_built_from_the_rest() {
    // A TLS directory too small for its layout: the directory is refused.
    let image = tls_image(Some(XL), 8);
    let map = map_of(&image, &Ceilings::default());
    let found = map.diagnostics().by_code(DATA_MAP_SOURCE_REFUSED);
    assert!(
        found.iter().any(|f| f.subject == "the TLS directory"),
        "{}",
        map.diagnostics()
    );
    assert!(matches!(
        map.status(),
        DataMapStatus::Partial(reasons)
            if reasons.contains(&PartialReason::SourceRefused { source: "the TLS directory" })
    ));
    assert!(
        map.items().iter().any(|i| i.start >= 0x2000),
        "the rest is mapped"
    );
}

#[test]
fn pe0259_the_claim_ceiling_names_the_count_reached_and_the_map_is_partial() {
    let image = tls_image(Some(XL), 40);
    let map = map_of(
        &image,
        &Ceilings {
            claims: 2,
            ..Ceilings::default()
        },
    );
    let found = map.diagnostics().by_code(DATA_MAP_CEILING);
    assert_eq!(found.len(), 1, "{}", map.diagnostics());
    assert!(found[0].message.contains("MAX_DATA_CLAIMS_PER_IMAGE"));
    match map.status() {
        DataMapStatus::Partial(reasons) => assert!(reasons.iter().any(|r| matches!(
            r,
            PartialReason::Ceiling {
                limit: "MAX_DATA_CLAIMS_PER_IMAGE",
                cap: 2,
                reached
            } if *reached > 2
        ))),
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_memory_door_refuses_headers_that_are_not_a_pes_with_pe0244() {
    let memory = remu64::memory::OwnedMemory::new();
    let map = data_map_of_memory(
        &memory,
        0x1000_0000,
        &DataMapInputs::new(),
        &DataMapOptions::new(),
    )
    .expect("no probe");
    assert!(map.items().is_empty());
    assert_eq!(codes(&map), vec![DATA_MAP_SOURCE_REFUSED]);
    assert!(matches!(map.status(), DataMapStatus::Partial(_)));
}

// ===========================================================================
// Task K3f: widths from the code's accesses, referenced strings
// ===========================================================================

/// Read-write data.
const DATA: u32 = 0xC000_0040;

/// x64 code at RVA 0x1000, built one RIP-relative instruction at a time.
struct Code(Vec<u8>);

impl Code {
    fn new() -> Self {
        Code(Vec::new())
    }

    /// `opcode`, then the displacement to `target` (an RVA).
    fn rip(&mut self, opcode: &[u8], target: u32) -> &mut Self {
        let after = 0x1000 + self.0.len() + opcode.len() + 4;
        let displacement = (i64::from(target) - after as i64) as i32;
        self.0.extend_from_slice(opcode);
        self.0.extend_from_slice(&displacement.to_le_bytes());
        self
    }

    fn mov_eax(&mut self, target: u32) -> &mut Self {
        self.rip(&[0x8B, 0x05], target)
    }

    fn mov_ax(&mut self, target: u32) -> &mut Self {
        self.rip(&[0x66, 0x8B, 0x05], target)
    }

    fn mov_al(&mut self, target: u32) -> &mut Self {
        self.rip(&[0x8A, 0x05], target)
    }

    fn mov_rax(&mut self, target: u32) -> &mut Self {
        self.rip(&[0x48, 0x8B, 0x05], target)
    }

    fn lea_rcx(&mut self, target: u32) -> &mut Self {
        self.rip(&[0x48, 0x8D, 0x0D], target)
    }

    fn movsd(&mut self, target: u32) -> &mut Self {
        self.rip(&[0xF2, 0x0F, 0x10, 0x05], target)
    }

    fn done(&mut self) -> Vec<u8> {
        let mut code = std::mem::take(&mut self.0);
        code.push(0xC3);
        code
    }
}

fn accessed(bytes: u8, mixed: bool, accesses: u32) -> ItemKind {
    ItemKind::Unknown {
        width: Width::Accessed {
            bytes,
            mixed,
            accesses,
        },
    }
}

fn unknown(width: Width) -> ItemKind {
    ItemKind::Unknown { width }
}

#[test]
fn widths_come_from_the_accesses_one_item_marked_mixed_never_split() {
    let code = Code::new()
        .mov_eax(0x3000)
        .mov_eax(0x3000)
        .mov_ax(0x3002)
        .mov_al(0x3008)
        .mov_eax(0x3008)
        .mov_rax(0x3010)
        .mov_eax(0x3800)
        .done();
    let image = test_image::build(
        true,
        &[
            (".text", 0x1000, CODE, code),
            (".data", 0x3000, DATA, vec![0x11; 0x100]),
        ],
        &[],
        0x1000,
    );
    let map = map_of(&image, &Ceilings::default());
    let got: Vec<_> = map
        .items()
        .iter()
        .filter(|i| i.start >= 0x3000)
        .map(|i| (i.start, i.end, i.kind.clone(), i.value))
        .collect();
    let file = ValueOrigin::File;
    let zero = ValueOrigin::ZeroFill;
    assert_eq!(
        got,
        vec![
            (0x3000, 0x3004, accessed(4, true, 3), file),
            (0x3004, 0x3008, unknown(Width::NotAccessed), file),
            (0x3008, 0x300c, accessed(4, true, 2), file),
            (0x300c, 0x3010, unknown(Width::NotAccessed), file),
            (0x3010, 0x3018, accessed(8, false, 1), file),
            (0x3018, 0x3100, unknown(Width::NotAccessed), file),
            (0x3100, 0x3800, unknown(Width::ZeroFill), zero),
            (0x3800, 0x3804, accessed(4, false, 1), zero),
            (0x3804, 0x4000, unknown(Width::ZeroFill), zero),
        ]
    );
    // The overlapping accesses: one item, marked mixed, with no children:
    // the word read at 0x3002 lies inside the dword read at 0x3000, so the
    // accesses prove no field boundary there (task K3h: an offset inside an
    // earlier, wider read was made a child of its own).
    let mixed = map
        .items()
        .iter()
        .find(|i| i.start == 0x3000)
        .expect("the item at 0x3000");
    assert_eq!(map.item_at(0x3002).len(), 1, "the item, and no child");
    assert!(mixed.children.is_empty(), "{:?}", mixed.children);
    assert_eq!(mixed.extent, ItemExtent::AtLeast);
    assert!(
        mixed
            .proofs
            .iter()
            .any(|p| p.rule_id() == "data.access-width")
    );
    let one_offset = map.items().iter().find(|i| i.start == 0x3008);
    assert!(one_offset.is_some_and(|i| i.children.is_empty()));
    assert_eq!(
        map.status(),
        &DataMapStatus::Complete,
        "{}",
        map.diagnostics()
    );
}

/// Task K3h (x64 `/O2 /MT`): an `Inferred` function slice must be one table
/// by what the code says of it. One whose first slot nothing takes (the
/// tail of `__acrt_initializers`, a struct array, from a null
/// `_initialize` on) or whose later slot the code names on its own
/// (`__dyn_tls_init_callback` and `__dyn_tls_dtor_callback`, two globals)
/// is a candidate; one the code takes, bases an indexed operand at, or a
/// relocated word points at stays inferred.
#[test]
fn a_function_slice_nothing_takes_or_whose_slot_is_named_alone_is_a_candidate() {
    use super::arbiter::Word;
    use super::references::Found;
    let mut claims = vec![
        c(0x2000, 0x2010, fn_slice(2), Tier::Inferred),
        c(0x2100, 0x2110, fn_slice(2), Tier::Inferred),
        c(0x2200, 0x2210, fn_slice(2), Tier::Inferred),
        c(0x2300, 0x2318, fn_slice(3), Tier::Inferred),
        c(0x2400, 0x2410, fn_slice(2), Tier::Proven),
    ];
    let words = [Word {
        start: 0x3000,
        width: 8,
        target: PointerTarget::Data(0x2300),
    }];
    let found = Found {
        starts: vec![0x2000, 0x2200],
        // 0x2208: the second slot of the table at 0x2200, loaded alone.
        named: vec![0x2000, 0x2200, 0x2208, 0x2318],
        ..Found::default()
    };
    super::sources::fn_slices_held_to_their_references(
        &mut claims,
        &words,
        &found,
        &Checkpoint::never(),
    )
    .expect("no probe");
    let tiers: Vec<(u32, Tier)> = claims.iter().map(|c| (c.start, c.tier.clone())).collect();
    assert_eq!(
        tiers,
        vec![
            (0x2000, Tier::Inferred),
            (0x2100, Tier::Candidate),
            (0x2200, Tier::Candidate),
            (0x2300, Tier::Inferred),
            (0x2400, Tier::Proven),
        ]
    );
}

/// Task K3h (the nodebug witness, `/O2 /MT`): a candidate class global
/// stands on its relocated vptr words alone. Where the code writes through
/// one of them, the word is only the object's first value (`g_multi` holds
/// `Left`'s vptr until its initializer stores `Multi`'s), so the candidate
/// is dropped. One whose words the code does not write stays, and so does a
/// claim of a higher tier.
#[test]
fn a_candidate_class_whose_vptr_word_the_code_rewrites_is_dropped() {
    use super::references::Found;
    let class = |name: &str, tier: Tier, word: u32| Claim {
        start: word,
        end: word + 8,
        extent: ItemExtent::AtLeast,
        kind: ItemKind::Global {
            ty: GlobalType::Class {
                class: ClassRef {
                    name: name.to_string(),
                    id: None,
                    key: None,
                },
                exactness: ClassExactness::Exact,
            },
        },
        name: None,
        tier,
        proofs: vec![ProofStep::Relocation {
            at: BASE + u64::from(word),
        }],
    };
    let mut claims = vec![
        class("gw::Left", Tier::Candidate, 0x3060),
        class("gw::Literal", Tier::Candidate, 0x3040),
        class("gw::Multi", Tier::Inferred, 0x3080),
    ];
    let found = Found {
        written: vec![0x3060, 0x3080],
        ..Found::default()
    };
    super::sources::vptr_candidates_the_code_rewrites_dropped(
        &mut claims,
        BASE,
        &found,
        &Checkpoint::never(),
    )
    .expect("no probe");
    let kept: Vec<u32> = claims.iter().map(|c| c.start).collect();
    assert_eq!(kept, vec![0x3040, 0x3080]);
}

/// Task K3h: the code scan says which addresses an instruction writes
/// through (a `mov [X], r`), apart from those it only reads (`mov r, [X]`,
/// `cmp [X], 0`).
#[test]
fn the_data_references_know_a_write_from_a_read() {
    let code = Code::new()
        .rip(&[0x48, 0x89, 0x05], 0x3000) // mov [rip+X], rax
        .mov_rax(0x3010)
        .done();
    let image = test_image::build(
        true,
        &[
            (".text", 0x1000, CODE, code),
            (".data", 0x3000, DATA, vec![0; 0x100]),
        ],
        &[],
        0x1000,
    );
    let parsed = crate::parsed_image::ParsedImage::new(&image);
    let module = crate::rtti::scan::Module::from_parsed_under(
        &parsed,
        &crate::rtti::RecoverOptions::new(),
        &Checkpoint::never(),
    )
    .expect("the module");
    let refs = crate::rtti::code_scan::scan_data_references(&module, 1024, &Checkpoint::never())
        .expect("no probe")
        .refs;
    let written: Vec<(u64, bool)> = refs.iter().map(|(va, r)| (*va - BASE, r.written)).collect();
    assert_eq!(written, vec![(0x3000, true), (0x3010, false)]);
}

/// Task K3h (x64 `/Od /MT`, `tokenTable`, elements 12 to 14): a struct of
/// `{ const char*, int }` copied by halves reads its `int` and padding as a
/// qword at +8 and the padding alone as a dword at +12. The padding is no
/// field of its own: one item, the qword's width, marked mixed.
#[test]
fn an_offset_inside_an_earlier_wider_read_is_no_field_of_its_own() {
    let code = Code::new()
        .mov_rax(0x3008)
        .mov_eax(0x300c)
        .mov_eax(0x300c)
        .done();
    let image = test_image::build(
        true,
        &[
            (".text", 0x1000, CODE, code),
            (".data", 0x3000, DATA, vec![0x11; 0x100]),
        ],
        &[],
        0x1000,
    );
    let map = map_of(&image, &Ceilings::default());
    let item = map
        .items()
        .iter()
        .find(|i| i.start == 0x3008)
        .expect("the item at 0x3008");
    assert_eq!(
        (item.start, item.end, item.kind.clone()),
        (0x3008, 0x3010, accessed(8, true, 3))
    );
    assert!(item.children.is_empty(), "{:?}", item.children);
    assert_eq!(map.innermost_at(0x300c).map(|i| i.start), Some(0x3008));
}

#[test]
fn referenced_strings_narrow_and_wide_are_items_and_unreferenced_ones_are_not() {
    let mut rdata = Vec::new();
    put(&mut rdata, 0x10, b"hello world\0");
    let wide: Vec<u8> = "wide text\0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    put(&mut rdata, 0x40, &wide);
    put(&mut rdata, 0x80, b"orphan text\0");
    put(&mut rdata, 0xa0, b"x\0");
    put(&mut rdata, 0xb0, &1.0f64.to_le_bytes());
    put(&mut rdata, 0xc0, b"\x01\x02ctl\0");
    rdata.resize(0x100, 0);
    let code = Code::new()
        .lea_rcx(0x2010)
        .lea_rcx(0x2040)
        .lea_rcx(0x20a0)
        .movsd(0x20b0)
        .lea_rcx(0x20c0)
        .done();
    let image = test_image::build(
        true,
        &[
            (".text", 0x1000, CODE, code),
            (".rdata", 0x2000, RDATA, rdata),
        ],
        &[],
        0x1000,
    );
    let map = map_of(&image, &Ceilings::default());
    let strings: Vec<_> = map
        .walk()
        .filter(|i| i.kind.name() == "string")
        .map(|i| (i.start, i.end, i.kind.clone(), i.tier.clone()))
        .collect();
    assert_eq!(
        strings,
        vec![
            (
                0x2010,
                0x201c,
                ItemKind::String {
                    encoding: StringEncoding::Narrow,
                    chars: 11
                },
                Tier::Inferred
            ),
            (
                0x2040,
                0x2054,
                ItemKind::String {
                    encoding: StringEncoding::Utf16,
                    chars: 9
                },
                Tier::Inferred
            ),
        ]
    );
    let narrow = map.innermost_at(0x2010).expect("the narrow string");
    let rules: Vec<_> = narrow.proofs.iter().map(ProofStep::rule_id).collect();
    assert_eq!(rules, vec!["data.code-reference", "data.string-terminator"]);
    assert!(narrow.proofs.contains(&ProofStep::StringTerminator {
        at: BASE + 0x201b,
        unit: 1
    }));
    assert_eq!(narrow.type_text().as_deref(), Some("char[12]"));
    // Sign-off item 3: an unreferenced string stays unknown bytes.
    assert_eq!(
        map.innermost_at(0x2080).map(|i| i.kind.name()),
        Some("unknown")
    );
    assert!(!codes(&map).contains(&STRING_UNTERMINATED));
}

/// Task K3h: `[reg*s + disp]` with an absolute `disp` is an array access
/// based at `disp` (x86 `mov ecx, [edx*4 + g_const_table]`): which element
/// it reads is not known, so it is no scalar access of its width at `disp`.
/// A base-free, index-free absolute operand still is.
#[test]
fn an_indexed_absolute_operand_is_no_scalar_access_at_its_displacement() {
    const X86_BASE: u32 = 0x1000_0000;
    let mut code = vec![0x8B, 0x0C, 0x95]; // mov ecx, [edx*4 + disp32]
    code.extend_from_slice(&(X86_BASE + 0x2010).to_le_bytes());
    code.push(0xA1); // mov eax, [disp32]
    code.extend_from_slice(&(X86_BASE + 0x2040).to_le_bytes());
    code.push(0xC3);
    let image = test_image::build(
        false,
        &[
            (".text", 0x1000, CODE, code),
            (".data", 0x2000, DATA, vec![0x11; 0x100]),
        ],
        &[],
        0x1000,
    );
    let map = map_of(&image, &Ceilings::default());
    let got: Vec<(u32, u32, ItemKind)> = map
        .walk()
        .filter(|i| {
            matches!(
                i.kind,
                ItemKind::Unknown {
                    width: Width::Accessed { .. }
                }
            )
        })
        .map(|i| (i.start, i.end, i.kind.clone()))
        .collect();
    assert_eq!(got, vec![(0x2040, 0x2044, accessed(4, false, 1))]);
}

/// Task K3h: only an address taken starts a string. A load through the
/// address (`mov rax, [X]`, `call [X]`) is an access at a width: on a
/// stripped image a pointer word's low bytes read as a short string, and
/// nothing else refuses it.
#[test]
fn a_load_or_call_through_an_address_never_starts_a_string_there() {
    let mut rdata = Vec::new();
    // Words whose low bytes read as two or three characters and a zero.
    put(&mut rdata, 0x10, b"ab\0\0\0\0\0\0");
    put(&mut rdata, 0x20, b"xyz\0\0\0\0\0");
    put(&mut rdata, 0x30, b"loaded\0");
    // Taken: by a `lea`, and by a `mov` of an immediate.
    put(&mut rdata, 0x40, b"taken by lea\0");
    put(&mut rdata, 0x60, b"taken by mov\0");
    rdata.resize(0x100, 0);
    let mut code = Code::new();
    code.mov_rax(0x2010)
        .rip(&[0xFF, 0x15], 0x2020)
        .mov_eax(0x2030)
        .lea_rcx(0x2040);
    // mov rax, BASE + 0x2060
    code.0.extend_from_slice(&[0x48, 0xB8]);
    code.0.extend_from_slice(&(BASE + 0x2060).to_le_bytes());
    let code = code.done();
    let image = test_image::build(
        true,
        &[
            (".text", 0x1000, CODE, code),
            (".rdata", 0x2000, RDATA, rdata),
        ],
        &[],
        0x1000,
    );
    let map = map_of(&image, &Ceilings::default());
    let strings: Vec<(u32, u32)> = map
        .walk()
        .filter(|i| i.kind.name() == "string")
        .map(|i| (i.start, i.end))
        .collect();
    assert_eq!(strings, vec![(0x2040, 0x204d), (0x2060, 0x206d)]);
    // The loaded word is still an accessed width, not lost.
    assert!(matches!(
        map.innermost_at(0x2010).map(|i| &i.kind),
        Some(ItemKind::Unknown {
            width: Width::Accessed { bytes: 8, .. }
        })
    ));
}

/// Task K3h: on an image with no base relocations, an address the code
/// takes (`lea rcx, [__dyn_tls_init_callback]`) may hold a pointer whose low
/// bytes read as two characters and a zero. A "string" inside one aligned
/// word whose value is an address of the image is that pointer, not a
/// string; a short string whose word is not an address stays one.
#[test]
fn a_pointer_word_taken_by_address_is_not_a_string_on_an_image_without_relocations() {
    let mut rdata = Vec::new();
    // 0x1_4000_3a5c: `\:` and a zero, then the rest of the address.
    put(&mut rdata, 0x10, &(BASE + 0x3a5c).to_le_bytes());
    put(&mut rdata, 0x20, b"ok\0");
    rdata.resize(0x100, 0);
    let code = Code::new().lea_rcx(0x2010).lea_rcx(0x2020).done();
    let image = test_image::build(
        true,
        &[
            (".text", 0x1000, CODE, code),
            (".rdata", 0x2000, RDATA, rdata),
            (".data", 0x3000, DATA, vec![0; 0x100]),
        ],
        &[],
        0x1000,
    );
    let map = map_of(&image, &Ceilings::default());
    assert!(codes(&map).contains(&RELOCATIONS_STRIPPED));
    let strings: Vec<(u32, u32)> = map
        .walk()
        .filter(|i| i.kind.name() == "string")
        .map(|i| (i.start, i.end))
        .collect();
    assert_eq!(strings, vec![(0x2020, 0x2023)]);
}

#[test]
fn a_string_a_relocated_word_points_at_is_referenced_and_one_holding_a_word_is_not() {
    let mut rdata = Vec::new();
    put(&mut rdata, 0x10, b"pointed at\0");
    put(&mut rdata, 0x40, b"abcdefghABCDEFGHijklmnop\0");
    // A relocated word inside the second run.
    put(&mut rdata, 0x48, &(BASE + 0x3008).to_le_bytes());
    rdata.resize(0x80, 0);
    let mut data = Vec::new();
    put(&mut data, 0x00, &(BASE + 0x2010).to_le_bytes());
    data.resize(0x10, 0);
    // One block per page, one DIR64 entry and one ABSOLUTE pad each.
    let mut reloc = Vec::new();
    for (page, offset) in [(0x2000u32, 0x48u16), (0x3000, 0)] {
        reloc.extend_from_slice(&page.to_le_bytes());
        reloc.extend_from_slice(&12u32.to_le_bytes());
        reloc.extend_from_slice(&((0xA << 12) | offset).to_le_bytes());
        reloc.extend_from_slice(&0u16.to_le_bytes());
    }
    let reloc_len = reloc.len() as u32;
    let code = Code::new().lea_rcx(0x2040).done();
    let image = test_image::build(
        true,
        &[
            (".text", 0x1000, CODE, code),
            (".rdata", 0x2000, RDATA, rdata),
            (".data", 0x3000, DATA, data),
            (".reloc", 0x4000, RDATA, reloc),
        ],
        &[(5, 0x4000, reloc_len)],
        0x1000,
    );
    assert!(image.is_relocatable());
    let map = map_of(&image, &Ceilings::default());
    let pointed = map.innermost_at(0x2010).expect("the string");
    assert_eq!(pointed.kind.name(), "string", "{pointed:?}");
    assert!(pointed.proofs.contains(&ProofStep::PointerReference {
        from: BASE + 0x3000,
        to: BASE + 0x2010
    }));
    // The relocated pointer to it is a pointer item with its target.
    assert_eq!(
        map.innermost_at(0x3000).map(|i| i.kind.clone()),
        Some(ItemKind::Pointer {
            target: PointerTarget::Data(0x2010)
        })
    );
    assert_ne!(
        map.innermost_at(0x2040).map(|i| i.kind.name()),
        Some("string"),
        "a run holding a relocated word is not a string"
    );
}

#[test]
fn pe0258_a_referenced_run_with_no_terminator_is_refused_and_the_cap_is_a_ceiling() {
    let mut rdata = vec![b'A'; 0x300];
    rdata.push(0);
    rdata.resize(0x380, 0);
    // A run that reaches the end of the section's bytes.
    rdata.extend(std::iter::repeat_n(b'B', 0x80));
    let code = Code::new().lea_rcx(0x2000).lea_rcx(0x2380).done();
    let image = test_image::build(
        true,
        &[
            (".text", 0x1000, CODE, code),
            (".rdata", 0x2000, RDATA, rdata),
        ],
        &[],
        0x1000,
    );
    let map = map_of(
        &image,
        &Ceilings {
            string_bytes: 0x100,
            ..Ceilings::default()
        },
    );
    let found = map.diagnostics().by_code(STRING_UNTERMINATED);
    assert_eq!(found.len(), 2, "{}", map.diagnostics());
    assert!(
        found[0].message.contains("MAX_DATA_STRING_BYTES (256)"),
        "{}",
        found[0].message
    );
    assert!(
        found[1].message.contains("its section's bytes"),
        "{}",
        found[1].message
    );
    assert!(map.walk().all(|i| i.kind.name() != "string"));
    let ceiling = map.diagnostics().by_code(DATA_MAP_CEILING);
    assert_eq!(ceiling.len(), 1, "{}", map.diagnostics());
    assert!(ceiling[0].message.contains("MAX_DATA_STRING_BYTES"));
    // Task K3h-g: the count reached is how far the run went, 0x300 bytes to
    // its terminator, not the cap (it said 256 of 256).
    assert_eq!(
        reached(&map, "MAX_DATA_STRING_BYTES"),
        Some((0x100, 0x300)),
        "{}",
        ceiling[0].message
    );
    assert!(
        ceiling[0]
            .message
            .contains("the longest runs 768 bytes to its terminator"),
        "{}",
        ceiling[0].message
    );
    match map.status() {
        DataMapStatus::Partial(reasons) => assert!(reasons.iter().any(|r| matches!(
            r,
            PartialReason::Ceiling {
                limit: "MAX_DATA_STRING_BYTES",
                cap: 0x100,
                ..
            }
        ))),
        other => panic!("{other:?}"),
    }
}

/// The partial reason of the ceiling `limit`, if the map reached it.
fn reached(map: &DataMap, limit: &str) -> Option<(u64, u64)> {
    match map.status() {
        DataMapStatus::Partial(reasons) => reasons.iter().find_map(|r| match r {
            PartialReason::Ceiling {
                limit: l,
                cap,
                reached,
            } if *l == limit => Some((*cap, *reached)),
            _ => None,
        }),
        _ => None,
    }
}

/// Where [`hostile_zero_fill_file`] lays its pieces.
const HOSTILE_RDATA_AT: u32 = 0x10_0000;
const HOSTILE_DATA_AT: u32 = 0x12_0000;
const HOSTILE_BSS_AT: u32 = 0x20_0000;
const HOSTILE_BSS_SIZE: u32 = 0x1000_0000;

/// One address accessed `hot` times, `spread` accesses spread over a
/// 256 MiB `.bss` 64 KiB apart, and a `run`-byte run of string-looking
/// bytes referenced at every one of its bytes.
fn hostile_zero_fill_file(hot: u32, spread: u32, run: u32) -> Vec<u8> {
    let mut code = Code::new();
    for _ in 0..hot {
        code.mov_eax(HOSTILE_DATA_AT);
    }
    for i in 0..spread {
        code.mov_eax(HOSTILE_BSS_AT + i * 0x1_0000);
    }
    for i in 0..run {
        code.lea_rcx(HOSTILE_RDATA_AT + i);
    }
    let code = code.done();
    assert!(code.len() < (HOSTILE_RDATA_AT - 0x1000) as usize);
    let mut file = test_image::build_file(
        true,
        &[
            (".text", 0x1000, CODE, code),
            (".rdata", HOSTILE_RDATA_AT, RDATA, vec![b'A'; run as usize]),
            (".data", HOSTILE_DATA_AT, DATA, vec![0; 0x10]),
            (".bss", HOSTILE_BSS_AT, 0xC000_0080, vec![0]),
        ],
        &[],
        0x1000,
    );
    // The `.bss` holds no file bytes and is 256 MiB of zero fill.
    let header = test_image::SECTION_TABLE + 3 * 40;
    file[header + 8..header + 12].copy_from_slice(&HOSTILE_BSS_SIZE.to_le_bytes());
    file[header + 16..header + 24].copy_from_slice(&[0; 8]);
    let size_of_image = test_image::OPTIONAL_HEADER + 56;
    file[size_of_image..size_of_image + 4]
        .copy_from_slice(&(HOSTILE_BSS_AT + HOSTILE_BSS_SIZE).to_le_bytes());
    file
}

#[test]
fn hostile_zero_fill_string_runs_and_repeated_references_stay_inside_the_ceilings() {
    // One address accessed 5,000 times, 2,000 accesses spread over a 256 MiB
    // `.bss`, and a 64 KiB run of string-looking bytes referenced at every
    // one of its bytes.
    const DATA_AT: u32 = HOSTILE_DATA_AT;
    const BSS_AT: u32 = HOSTILE_BSS_AT;
    const BSS_SIZE: u32 = HOSTILE_BSS_SIZE;
    let file = hostile_zero_fill_file(5000, 2000, 0x1_0000);
    let image = PeImage::load(&file).expect("the hostile image loads");
    let ceilings = Ceilings {
        references: 3000,
        string_scan: 1 << 20,
        ..Ceilings::default()
    };
    let map = map_of(&image, &ceilings);

    // Every ceiling names the count it reached, and the map is partial.
    let (cap, count) = reached(&map, "MAX_DATA_REFERENCED_ADDRESSES").expect("references");
    assert_eq!(cap, 3000);
    assert!(count > 3000, "{count}");
    let (cap, count) = reached(&map, "MAX_DATA_STRING_SCAN_BYTES").expect("string scan");
    assert_eq!(cap, 1 << 20);
    assert!(count <= 1 << 20, "{count}");
    assert!(reached(&map, "MAX_DATA_STRING_BYTES").is_some());
    let ceilings_said = map.diagnostics().by_code(DATA_MAP_CEILING);
    assert!(
        ceilings_said
            .iter()
            .any(|d| d.message.contains("MAX_DATA_REFERENCED_ADDRESSES (3000)")),
        "{}",
        map.diagnostics()
    );
    // The refusals of the run are listed up to a bound, then counted.
    let unterminated = map.diagnostics().by_code(STRING_UNTERMINATED);
    assert!(unterminated.len() <= 65, "{}", unterminated.len());
    assert!(map.walk().all(|i| i.kind.name() != "string"));

    // One address referenced 5,000 times is one item.
    let hot = map.innermost_at(DATA_AT).expect("the hot address");
    assert_eq!(
        (hot.start, hot.end, hot.kind.clone()),
        (DATA_AT, DATA_AT + 4, accessed(4, false, 5000))
    );
    // The `.bss` costs an item per access and one per gap, not its size.
    let bss: Vec<_> = map.items().iter().filter(|i| i.start >= BSS_AT).collect();
    assert!(bss.len() <= 2 * 2000 + 1, "{}", bss.len());
    assert_eq!(bss.last().map(|i| i.end), Some(BSS_AT + BSS_SIZE));
    assert!(
        bss.iter()
            .all(|i| i.value == ValueOrigin::ZeroFill && i.children.is_empty())
    );
    assert!(map.walk().count() < 20_000, "{}", map.walk().count());
}

/// The x86 SafeSEH handler table the load config states is a pointer table
/// of handler RVAs, proven by the header, not a header structure.
#[test]
fn the_safeseh_handler_table_is_a_proven_pointer_table_of_handler_rvas() {
    const BASE32: u32 = 0x1000_0000;
    let mut rdata = Vec::new();
    // An x86 load config to `SEHandlerCount`: Size, then the table's VA and
    // its count.
    put(&mut rdata, 0x00, &0x48u32.to_le_bytes());
    put(&mut rdata, 0x40, &(BASE32 + 0x2100).to_le_bytes());
    put(&mut rdata, 0x44, &2u32.to_le_bytes());
    put(&mut rdata, 0x100, &0x1000u32.to_le_bytes());
    put(&mut rdata, 0x104, &0x1004u32.to_le_bytes());
    rdata.resize(0x200, 0);
    let image = test_image::build(
        false,
        &[
            (".text", 0x1000, CODE, vec![0xC3; 0x10]),
            (".rdata", 0x2000, RDATA, rdata),
        ],
        &[(10, 0x2000, 0x48)],
        0x1000,
    );
    let map = map_of(&image, &Ceilings::default());
    let table = map.innermost_at(0x2100).expect("the SafeSEH handler table");
    assert_eq!(
        (
            table.start,
            table.end,
            table.kind.clone(),
            table.tier.clone()
        ),
        (
            0x2100,
            0x2108,
            ItemKind::PointerTable {
                shape: PointerTableShape::SafeSehHandlers,
                slots: 2,
            },
            Tier::Proven
        ),
        "{table:?}"
    );
    assert_eq!(table.extent, ItemExtent::Stated);
    assert!(table.proofs.contains(&ProofStep::HeaderStated {
        directory: 10,
        field: "SEHandlerTable".to_string(),
    }));
    assert!(
        map.walk()
            .all(|i| i.kind != ItemKind::Structure(HeaderStructure::GuardTable))
    );
}

// Task K3c: the CRT tables, one test per code.
mod crt;

// Task K3d: the emulation certificates.
mod certificate;

// Task K3e: the classes of the globals and the static atexit registrations.
mod globals;

// Task K3g: the dump door.
mod dump;

// Task K3h-g: the dump door maps the captured image, not the file.
#[cfg(windows)]
mod dump_door;

// Task K3h: the work meter sees every read and decode.
mod meter;

/// Task K3h: the `data_map` fuzz target's seeds from this module's images.
pub(super) fn fuzz_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let mut outside = XL.to_vec();
    outside.push((0x9000, 8, ".outside"));
    outside.push((0x2100, 0x40, ".big"));
    outside.push((0x2120, 8, ".inside$big"));
    vec![
        ("tls-no-pogo", tls_file(None, 40)),
        ("tls-pogo-agrees", tls_file(Some(XL), 40)),
        (
            "tls-pogo-outside-and-overlapping",
            tls_file(Some(&outside), 40),
        ),
        ("tls-directory-too-small", tls_file(Some(XL), 8)),
        // The K3f security review's image, at a size the fuzzer keeps
        // (`-max_len=65536`), and whole.
        (
            "hostile-zero-fill-strings-small",
            hostile_zero_fill_file(400, 200, 0x1800),
        ),
        (
            "hostile-zero-fill-strings",
            hostile_zero_fill_file(5000, 2000, 0x1_0000),
        ),
    ]
}

// Task K3h: the data_map fuzz target's seeds, from the images above.
mod seeds;

// Task K3h-d: the tests the mutation sweep over the K3 lines asked for.
mod sweep;

// Task K3h-d: the sweep over data_map/references.rs.
mod sweep_references;

// Task K3h-d: the sweep over data_map/certificate.rs.
mod sweep_certificate;

// Task K3h-d: the sweep over data_map/sources.rs.
mod sweep_sources;

// Task K3h-d: the sweep over data_map/dump.rs.
mod sweep_dump;

// Task K3h-d: the sweep over data_map/crt.rs.
mod sweep_crt;

// Task K3h-d: the sweep over data_map/arbiter.rs.
mod sweep_arbiter;

// Task K3h-d: the sweep over data_map/globals.rs.
mod sweep_globals;

// Task K3h-d: the sweep over data_map/dump.rs, its later lines.
mod sweep_dump_b;

// Task K3h-d: the sweep over data_map/crt.rs, its later lines.
mod sweep_crt_b;

// Task K3h-d: the sweep over data_map/arbiter.rs, its later lines.
mod sweep_arbiter_b;

// Task K3h-d: the sweep over data_map/globals.rs, part b.
mod sweep_globals_b;

// Task K3h-d: the sweep over data_map/globals.rs, part c.
mod sweep_globals_c;

// Task K3h-d: the sweep's re-measured voids, across the data map's files.
mod sweep_voids;
