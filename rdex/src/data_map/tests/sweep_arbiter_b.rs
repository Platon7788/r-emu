//! Task K3h-d: the tests the mutation sweep over the K3 lines of
//! `data_map/arbiter.rs` asked for (its later lines). The record is
//! `rdex/tests/mutants.recorded`.

#[allow(unused_imports)]
use super::*;

use super::super::arbiter::sorted_under;
use crate::evidence::ObservedEvidence;

/// The arbiter's `SORT_CHUNK` (private to it): how many items one piece of
/// [`sorted_under`] sorts before the merge passes.
const CHUNK: usize = 1 << 14;

/// No sections: the map holds the claims and words alone.
fn no_sections() -> Layout {
    Layout {
        sections: Vec::new(),
        origin: ValueOrigin::File,
    }
}

/// Place `claims`, absorb `words`, finish, under `ceilings`, at `base`.
fn run(
    ceilings: &Ceilings,
    base: u64,
    claims: Vec<Claim>,
    words: Vec<Word>,
) -> (Vec<DataItem>, Arbitration) {
    let checkpoint = Checkpoint::never();
    let mut arbiter = Arbiter::new(ceilings, base);
    arbiter.place_all(claims, &checkpoint).expect("no probe");
    arbiter.absorb_words(words, &checkpoint).expect("no probe");
    arbiter
        .finish(&no_sections(), &[], &checkpoint)
        .expect("no probe")
}

fn at_least(mut claim: Claim) -> Claim {
    claim.extent = ItemExtent::AtLeast;
    claim
}

fn word(start: u32, width: u8) -> Word {
    Word {
        start,
        width,
        target: PointerTarget::Data(0x2000),
    }
}

fn class_global() -> ItemKind {
    ItemKind::Global {
        ty: GlobalType::Class {
            class: ClassRef {
                name: "Foo".to_string(),
                id: None,
                key: None,
            },
            exactness: ClassExactness::Exact,
        },
    }
}

fn load_config() -> ItemKind {
    structure(HeaderStructure::LoadConfig)
}

fn iat() -> ItemKind {
    structure(HeaderStructure::ImportAddressTable)
}

/// The `(limit, cap, reached)` of each ceiling the arbitration reached.
fn ceilings_hit(arbitration: &Arbitration) -> Vec<(&'static str, u64, u64)> {
    arbitration
        .partial
        .iter()
        .filter_map(|p| match p {
            PartialReason::Ceiling {
                limit,
                cap,
                reached,
            } => Some((*limit, *cap, *reached)),
            _ => None,
        })
        .collect()
}

fn rivals(item: &DataItem) -> Vec<(u32, u32, &'static str)> {
    item.contested
        .iter()
        .map(|r| (r.start, r.end, r.kind.name()))
        .collect()
}

/// The same item seen twice (`place_in`'s merge): an `AtLeast` item grows to
/// a longer `Stated` claim and to a longer `AtLeast` one, a `Stated` item
/// is not grown by a longer `AtLeast` claim (that claim loses and is kept
/// contested), a grown item keeps its children and its better tier, and
/// of two claims at one rank the first placed keeps its tier.
#[test]
fn the_same_item_seen_twice_grows_only_where_its_extents_allow() {
    let run_a = Tier::observed(ObservedEvidence::emulation("run-a"));
    let run_b = Tier::observed(ObservedEvidence::emulation("run-b"));
    let claims = vec![
        // AtLeast, then a longer Stated claim: grows, stated.
        at_least(c(0x100, 0x101, vtable(), Tier::Proven)),
        c(0x100, 0x118, vtable(), Tier::Inferred),
        // Stated, then a longer AtLeast claim: not grown.
        c(0x200, 0x210, vtable(), Tier::Proven),
        at_least(c(0x200, 0x220, vtable(), Tier::Inferred)),
        // AtLeast twice: grows to the longer, still AtLeast.
        at_least(c(0x300, 0x301, vtable(), Tier::Proven)),
        at_least(c(0x300, 0x318, vtable(), Tier::Inferred)),
        // An AtLeast table with a slot inside, then the stated table.
        at_least(c(0x400, 0x408, iat(), Tier::Proven)),
        c(0x400, 0x408, slot(), Tier::Proven),
        c(0x400, 0x420, iat(), Tier::Inferred),
        // One rank, two runs: the first placed keeps its tier.
        c(0x500, 0x510, vtable(), run_a.clone()),
        c(0x500, 0x510, vtable(), run_b),
    ];
    let (items, arbitration) = run(&Ceilings::default(), 0, claims, Vec::new());
    assert_eq!(
        spans(&items),
        vec![
            (0x100, 0x118, "vtable"),
            (0x200, 0x210, "vtable"),
            (0x300, 0x318, "vtable"),
            (0x400, 0x420, "structure"),
            (0x500, 0x510, "vtable"),
        ],
        "an AtLeast item grows to a longer claim, a Stated one does not"
    );
    let shape = |i: &DataItem| (i.extent, i.tier.clone(), i.contested.len());
    assert_eq!(
        shape(&items[0]),
        (ItemExtent::Stated, Tier::Proven, 0),
        "AtLeast grown by a Stated claim is Stated, keeps the better tier, contests nothing"
    );
    assert_eq!(
        shape(&items[1]),
        (ItemExtent::Stated, Tier::Proven, 1),
        "a Stated item is not grown by a longer AtLeast claim: the claim is kept contested"
    );
    assert_eq!(rivals(&items[1]), vec![(0x200, 0x220, "vtable")]);
    assert_eq!(
        shape(&items[2]),
        (ItemExtent::AtLeast, Tier::Proven, 0),
        "two AtLeast claims are one AtLeast item to the longer end"
    );
    assert_eq!(
        (shape(&items[3]), spans(&items[3].children)),
        (
            (ItemExtent::Stated, Tier::Proven, 0),
            vec![(0x400, 0x408, "import-slot")]
        ),
        "the grown table keeps its slot as its child (the slot ends inside the grown end)"
    );
    assert_eq!(
        items[4].tier, run_a,
        "of two claims at one rank, the first placed keeps its tier"
    );
    assert!(arbitration.partial.is_empty(), "{:?}", arbitration.partial);
}

/// A container placed after an item that already holds a child: the
/// height it would reach counts that child, so under a nesting ceiling of
/// two levels it is dropped and named, and the item stays on top.
#[test]
fn a_container_that_would_nest_a_child_past_the_ceiling_is_dropped_and_counted() {
    let ceilings = Ceilings {
        depth: 2,
        ..Ceilings::default()
    };
    let claims = vec![
        c(0x400, 0x420, iat(), Tier::Proven),
        c(0x400, 0x408, slot(), Tier::Proven),
        c(0x3F0, 0x430, load_config(), Tier::Inferred),
    ];
    let (items, arbitration) = run(&ceilings, 0, claims, Vec::new());
    assert_eq!(
        spans(&items),
        vec![(0x400, 0x420, "structure")],
        "the container would make the slot a third level: it is not placed"
    );
    assert_eq!(
        spans(&items[0].children),
        vec![(0x400, 0x408, "import-slot")]
    );
    assert_eq!(
        ceilings_hit(&arbitration),
        vec![("MAX_DATA_NESTING_DEPTH", 2, 3)],
        "the one container turned away is counted against the nesting ceiling"
    );
}

/// A CRT table placed after the shape-only run it holds takes the run's
/// bytes, and the run is kept on it, uncoded.
#[test]
fn a_crt_table_placed_after_the_run_it_holds_takes_its_bytes() {
    let claims = vec![
        c(0x308, 0x310, fn_slice(1), Tier::Proven),
        c(
            0x300,
            0x318,
            ItemKind::CrtTable(CrtTableKind::CxxInit),
            Tier::Inferred,
        ),
    ];
    let (items, arbitration) = run(&Ceilings::default(), 0, claims, Vec::new());
    assert_eq!(
        spans(&items),
        vec![(0x300, 0x318, "crt-table")],
        "the table holds the run's bytes"
    );
    assert_eq!(rivals(&items[0]), vec![(0x308, 0x310, "pointer-table")]);
    assert_eq!(items[0].contested[0].code, None, "agreement, not a contest");
    assert!(items[0].children.is_empty());
    assert!(arbitration.diagnostics.is_empty());
}

/// A better claim that beats an item with children keeps as its own
/// children only those it both holds and admits: a slot inside a pointer
/// is no child of the pointer, it is kept contested.
#[test]
fn a_winner_adopts_only_the_losers_children_it_admits() {
    let claims = vec![
        c(0x200, 0x210, iat(), Tier::Inferred),
        c(0x20C, 0x210, slot(), Tier::Inferred),
    ];
    let (items, _) = run(&Ceilings::default(), 0, claims, vec![word(0x20C, 8)]);
    assert_eq!(spans(&items), vec![(0x20C, 0x214, "pointer")]);
    assert!(
        items[0].children.is_empty(),
        "a pointer admits no slot: {:?}",
        items[0].children
    );
    assert_eq!(
        rivals(&items[0]),
        vec![(0x20C, 0x210, "import-slot"), (0x200, 0x210, "structure")],
        "the slot and its table are both kept on the winner"
    );
}

/// Two contests merged by a claim across both: the rivals moved over are
/// held to the per-item ceiling, and every one past it is counted.
#[test]
fn rivals_moved_from_two_contests_stay_under_the_per_item_ceiling_and_are_counted() {
    let ceilings = Ceilings {
        contested_per_item: 2,
        ..Ceilings::default()
    };
    let claims = vec![
        c(0x100, 0x110, vtable(), Tier::Proven),
        c(0x108, 0x118, load_config(), Tier::Proven),
        c(0x118, 0x128, vtable(), Tier::Proven),
        c(0x120, 0x130, load_config(), Tier::Proven),
    ];
    let (items, arbitration) = run(&ceilings, 0, claims, vec![word(0x114, 8)]);
    assert_eq!(spans(&items), vec![(0x100, 0x130, "unknown")]);
    assert_eq!(
        rivals(&items[0]),
        vec![(0x100, 0x110, "vtable"), (0x108, 0x118, "structure")],
        "two rivals kept, the ceiling's"
    );
    assert_eq!(
        ceilings_hit(&arbitration),
        vec![("MAX_DATA_CONTESTED_PER_ITEM", 2, 5)],
        "the second contest's two rivals and the word are counted: 2 kept + 3"
    );
}

/// A `PE0257` names at most eight claims it overlaps and counts the rest:
/// nine items overlapped name eight and say `and 1 more`.
#[test]
fn pe0257_names_eight_claims_and_counts_the_ninth() {
    let claims = (0..9)
        .map(|i| c(0x100 + 8 * i, 0x108 + 8 * i, vtable(), Tier::Proven))
        .collect();
    let (items, arbitration) = run(&Ceilings::default(), 0, claims, vec![word(0x104, 0x48)]);
    assert_eq!(spans(&items), vec![(0x100, 0x14C, "unknown")]);
    let found = arbitration.diagnostics.by_code(DATA_CLAIMS_CONTESTED);
    assert_eq!(found.len(), 1);
    let message = &found[0].message;
    assert_eq!(
        message.matches("`vtable` at").count(),
        8,
        "eight named: {message}"
    );
    assert!(
        message.contains("`pointer` at 0x104..0x14c and 1 more overlap"),
        "the ninth counted after the claim: {message}"
    );
}

/// A meta word is attached only to a vtable at its address point, and only
/// when the word is free or is exactly the bare pointer its relocation
/// made: an RTTI object there, or a pointer that straddles the word, is
/// left where it is.
#[test]
fn a_meta_word_attaches_only_to_a_vtable_over_a_free_or_exact_pointer() {
    let claims = vec![
        c(
            0x100,
            0x108,
            ItemKind::Rtti(RttiKind::CompleteObjectLocator),
            Tier::Proven,
        ),
        c(0x108, 0x118, vtable(), Tier::Proven),
        c(0x208, 0x218, vtable(), Tier::Proven),
        c(0x308, 0x318, load_config(), Tier::Proven),
    ];
    let (items, _) = arbitrate_with_metas(
        claims,
        vec![word(0x1FC, 8)],
        vec![meta(0x108, 0x400), meta(0x208, 0x400), meta(0x308, 0x400)],
        &Ceilings::default(),
    );
    assert_eq!(
        spans(&items),
        vec![
            (0x100, 0x108, "rtti"),
            (0x108, 0x118, "vtable"),
            (0x1FC, 0x204, "pointer"),
            (0x208, 0x218, "vtable"),
            (0x308, 0x318, "structure"),
        ],
        "no item moved: the word is an RTTI object, a straddling pointer, or no vtable's"
    );
    for item in &items {
        assert!(
            item.children.is_empty(),
            "nothing attached to {:#x}: {:?}",
            item.start,
            item.children
        );
    }
}

/// A word inside an item at the nesting ceiling costs one look at the
/// item's level and none below it, and is no child of it.
#[test]
fn a_word_in_an_item_at_the_nesting_ceiling_is_not_looked_for_below_it() {
    let ceilings = Ceilings {
        depth: 1,
        ..Ceilings::default()
    };
    let (items, arbitration) = run(
        &ceilings,
        0,
        vec![c(0x100, 0x110, class_global(), Tier::Inferred)],
        vec![word(0x100, 8)],
    );
    assert_eq!(spans(&items), vec![(0x100, 0x110, "global")]);
    assert!(
        items[0].children.is_empty(),
        "one level only: the word is no child"
    );
    // Steps: the claim's look at an empty level (1), the word's look at the
    // top level finding the global (2). Nothing below a ceiling-level item.
    assert_eq!(arbitration.steps, 3, "no look below the ceiling's level");
    assert!(arbitration.partial.is_empty(), "{:?}", arbitration.partial);
}

/// A word that lands on a pointer field of a class global is absorbed into
/// that field (the innermost item), which gains the relocation's proof and
/// keeps its own tier; at the second of two levels nothing is looked for
/// below it.
#[test]
fn a_word_on_a_field_is_absorbed_by_the_field_and_not_looked_for_below_it() {
    let ceilings = Ceilings {
        depth: 2,
        ..Ceilings::default()
    };
    let field = c(
        0x100,
        0x108,
        ItemKind::Pointer {
            target: PointerTarget::Data(0x2000),
        },
        Tier::Inferred,
    );
    let (items, arbitration) = run(
        &ceilings,
        0,
        vec![c(0x100, 0x110, class_global(), Tier::Inferred), field],
        vec![word(0x100, 8)],
    );
    assert_eq!(spans(&items), vec![(0x100, 0x110, "global")]);
    let [field] = items[0].children.as_slice() else {
        panic!("one field: {:?}", items[0].children);
    };
    assert_eq!((field.start, field.end), (0x100, 0x108));
    assert_eq!(
        field.tier,
        Tier::Inferred,
        "the field absorbs the word; it is not re-placed as a proven claim"
    );
    assert!(
        field.proofs.contains(&ProofStep::Relocation { at: 0x100 }),
        "{:?}",
        field.proofs
    );
    // Steps: global (1); field: top look (2) and its level (1); word: top
    // look (2), the global's children (2), the field's level (2), the proof
    // compared with the field's one (1).
    assert_eq!(arbitration.steps, 11, "no look below the second level");
}

/// A word inside a class global is its child pointer, whose proof is the
/// relocation at the word's VA (base plus RVA).
#[test]
fn a_child_words_relocation_proof_is_at_its_va() {
    let base = 0x1_4000_0000;
    let (items, _) = run(
        &Ceilings::default(),
        base,
        vec![c(0x100, 0x110, class_global(), Tier::Inferred)],
        vec![word(0x100, 8)],
    );
    assert_eq!(spans(&items[0].children), vec![(0x100, 0x108, "pointer")]);
    assert_eq!(
        items[0].children[0].proofs,
        vec![ProofStep::Relocation { at: base + 0x100 }],
        "the relocation is at base + RVA"
    );
}

/// A word is the item's own proof only when the item is exactly the word
/// and is a typed global or a pointer: a wider header global or an exact
/// vtable gains nothing.
#[test]
fn a_word_proves_only_an_exact_global_or_pointer() {
    let header = ItemKind::Global {
        ty: GlobalType::Header(HeaderGlobal::GuardCheckIcall),
    };
    let (items, _) = run(
        &Ceilings::default(),
        0,
        vec![
            c(0x200, 0x210, header, Tier::Proven),
            c(0x300, 0x308, vtable(), Tier::Proven),
        ],
        vec![word(0x200, 8), word(0x300, 8)],
    );
    assert_eq!(
        spans(&items),
        vec![(0x200, 0x210, "global"), (0x300, 0x308, "vtable")]
    );
    for item in &items {
        assert!(
            !item
                .proofs
                .iter()
                .any(|p| matches!(p, ProofStep::Relocation { .. })),
            "{:#x} is not exactly a pointer-wide global: {:?}",
            item.start,
            item.proofs
        );
        assert!(item.children.is_empty());
    }
}

/// The arbiter's phases in another order (claims, a word, more claims):
/// the word made a child of a class global counts in the global's height,
/// so a contest over it and a table that would hold the contest stay
/// inside the nesting ceiling.
#[test]
fn a_word_made_a_child_counts_in_its_parents_height() {
    let ceilings = Ceilings {
        depth: 2,
        ..Ceilings::default()
    };
    let checkpoint = Checkpoint::never();
    let mut arbiter = Arbiter::new(&ceilings, 0);
    arbiter
        .place_all(
            vec![c(0x100, 0x110, class_global(), Tier::Inferred)],
            &checkpoint,
        )
        .expect("no probe");
    arbiter
        .absorb_words(vec![word(0x100, 8)], &checkpoint)
        .expect("no probe");
    arbiter
        .place_all(
            vec![
                c(0x108, 0x118, load_config(), Tier::Inferred),
                c(0x0F0, 0x120, fn_slice(6), Tier::Candidate),
            ],
            &checkpoint,
        )
        .expect("no probe");
    let (items, arbitration) = arbiter
        .finish(&no_sections(), &[], &checkpoint)
        .expect("no probe");
    assert_eq!(depth_of(&items), 2, "two levels: {items:?}");
    assert_eq!(spans(&items), vec![(0x100, 0x118, "unknown")]);
    assert_eq!(spans(&items[0].children), vec![(0x100, 0x108, "pointer")]);
    assert_eq!(
        ceilings_hit(&arbitration),
        vec![("MAX_DATA_NESTING_DEPTH", 2, 3)]
    );
}

/// [`sorted_under`] past one piece: the order of a stable sort (equal keys
/// in the order they came), and one ask of the probe per piece and per
/// piece's worth of items merged (per merged run before task
/// CANCEL-COLD-GAPS), no idle merge pass when the length is a power of the
/// piece.
#[test]
fn the_arbiters_sort_is_stable_past_one_piece_and_asks_once_per_piece() {
    let make = |n: usize| -> Vec<(u32, u32)> {
        (0..n)
            .map(|i| ((n - i) as u32 % 3, i as u32))
            .collect::<Vec<_>>()
    };
    for n in [CHUNK + 1, 2 * CHUNK] {
        let items = make(n);
        let mut want = items.clone();
        want.sort_by_key(|&(k, _)| k);
        let got = sorted_under(items, |&(k, _)| k, &Checkpoint::never()).expect("no probe");
        assert!(got == want, "n = {n}: not the stable sort's order");
    }
    // 2 pieces: two asks, and the one merge of 2 × CHUNK items two more.
    for (n, asks) in [(CHUNK, 1), (2 * CHUNK, 4)] {
        let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = count.clone();
        let probe: crate::cancel::CancelProbe = std::sync::Arc::new(move || {
            seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            false
        });
        let checkpoint = Checkpoint::new(Some(&probe));
        sorted_under(make(n), |&(k, _)| k, &checkpoint).expect("never cancelled");
        assert_eq!(
            count.load(std::sync::atomic::Ordering::Relaxed),
            asks,
            "n = {n}: one ask per piece and per piece's worth of items merged"
        );
    }
}
