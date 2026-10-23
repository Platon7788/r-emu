//! Task K3h-d: the tests the mutation sweep over the K3 lines of
//! `data_map/arbiter.rs` asked for. The record is `rdex/tests/mutants.recorded`.

use super::super::arbiter::sorted_under;
use super::super::references::{AccessGroup, Offset};
#[allow(unused_imports)]
use super::*;
use crate::cancel::CancelProbe;
use crate::rtti::code_scan::AccessTally;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

// ===========================================================================
// Helpers
// ===========================================================================

/// A probe that counts its asks and answers `true` from the `true_from`th.
fn counting_probe(true_from: usize) -> (CancelProbe, Arc<AtomicUsize>) {
    let asked = Arc::new(AtomicUsize::new(0));
    let seen = asked.clone();
    let probe: CancelProbe =
        Arc::new(move || seen.fetch_add(1, Ordering::Relaxed) + 1 >= true_from);
    (probe, asked)
}

/// The empty layout: no section, so `finish` makes no gap.
fn no_sections() -> Layout {
    Layout {
        sections: Vec::new(),
        origin: ValueOrigin::File,
    }
}

/// `claims` placed under `ceilings` and finished without sections or
/// access groups.
fn arbitrate_under(claims: Vec<Claim>, ceilings: &Ceilings) -> (Vec<DataItem>, Arbitration) {
    let checkpoint = Checkpoint::never();
    let mut arbiter = Arbiter::new(ceilings, 0);
    arbiter.place_all(claims, &checkpoint).expect("no probe");
    arbiter
        .finish(&no_sections(), &[], &checkpoint)
        .expect("no probe")
}

/// The ceilings an arbitration reached, as `(limit, cap, reached)`.
fn ceiling_rows(arbitration: &Arbitration) -> Vec<(&'static str, u64, u64)> {
    arbitration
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
        .collect()
}

/// The `PE0259` message naming `limit`.
fn ceiling_message(arbitration: &Arbitration, limit: &str) -> String {
    arbitration
        .diagnostics
        .by_code(DATA_MAP_CEILING)
        .iter()
        .find(|d| d.message.contains(limit))
        .map(|d| d.message.clone())
        .unwrap_or_else(|| panic!("no PE0259 names {limit}: {}", arbitration.diagnostics))
}

fn class(name: &str) -> ClassRef {
    ClassRef {
        name: name.into(),
        id: None,
        key: None,
    }
}

fn vtable_of(class: Option<ClassRef>) -> ItemKind {
    ItemKind::VTable { class }
}

fn with_extent(mut claim: Claim, extent: ItemExtent) -> Claim {
    claim.extent = extent;
    claim
}

// ===========================================================================
// What two claims of one range agree on
// ===========================================================================

/// `Node::is_contest`: an unknown item is a contest only when a `PE0257`
/// rival is kept on it. An unknown claim (an export's bytes nothing types)
/// with no rival agrees with the vtable claimed at the same range.
#[test]
fn an_unknown_item_without_a_pe0257_rival_is_no_contest_and_agrees_with_a_vtable() {
    let unknown = ItemKind::Unknown {
        width: Width::NotAccessed,
    };
    let claims = vec![
        c(0x100, 0x108, unknown, Tier::Proven),
        c(0x100, 0x108, vtable(), Tier::Proven),
    ];
    let (items, arbitration) = arbitrate_under(claims, &Ceilings::default());
    assert_eq!(
        spans(&items),
        vec![(0x100, 0x108, "vtable")],
        "the unknown claim and the vtable are one vtable item"
    );
    assert!(
        items[0].contested.is_empty(),
        "nothing contested: {:?}",
        items[0].contested
    );
    assert!(
        arbitration.diagnostics.is_empty(),
        "no PE0257: {}",
        arbitration.diagnostics
    );
}

/// `merge_kind` on two vtables: two classes by name contest; a class and
/// no class agree on the class, in either order.
#[test]
fn vtables_of_two_classes_contest_and_a_class_agrees_with_no_class() {
    let claims = vec![
        c(0x100, 0x108, vtable_of(Some(class("Foo"))), Tier::Proven),
        c(0x100, 0x108, vtable_of(Some(class("Bar"))), Tier::Proven),
    ];
    let (items, arbitration) = arbitrate_under(claims, &Ceilings::default());
    assert_eq!(
        spans(&items),
        vec![(0x100, 0x108, "unknown")],
        "vtables of Foo and Bar at one range are a contest, never one vtable"
    );
    assert_eq!(
        arbitration.diagnostics.by_code(DATA_CLAIMS_CONTESTED).len(),
        1
    );

    for (first, second) in [(Some(class("Foo")), None), (None, Some(class("Foo")))] {
        let claims = vec![
            c(0x100, 0x108, vtable_of(first.clone()), Tier::Proven),
            c(0x100, 0x108, vtable_of(second.clone()), Tier::Proven),
        ];
        let (items, arbitration) = arbitrate_under(claims, &Ceilings::default());
        assert_eq!(
            items.iter().map(|i| i.kind.clone()).collect::<Vec<_>>(),
            vec![vtable_of(Some(class("Foo")))],
            "a vtable of Foo and a vtable of no class ({first:?} then {second:?}) are one vtable of Foo"
        );
        assert!(
            arbitration.diagnostics.is_empty(),
            "{}",
            arbitration.diagnostics
        );
    }
}

/// `merge_kind` on two pointer tables: one shape agrees whatever the slot
/// counts say (the first claim's kind is kept); two shapes contest.
#[test]
fn pointer_tables_of_one_shape_agree_whatever_their_slots_and_two_shapes_contest() {
    let claims = vec![
        c(0x100, 0x118, fn_slice(2), Tier::Inferred),
        c(0x100, 0x118, fn_slice(3), Tier::Inferred),
    ];
    let (items, arbitration) = arbitrate_under(claims, &Ceilings::default());
    assert_eq!(
        items.iter().map(|i| i.kind.clone()).collect::<Vec<_>>(),
        vec![fn_slice(2)],
        "two function slices of one range are one item, the first claim's kind"
    );
    assert!(
        arbitration.diagnostics.is_empty(),
        "{}",
        arbitration.diagnostics
    );

    let jump = ItemKind::PointerTable {
        shape: PointerTableShape::JumpTable,
        slots: 2,
    };
    let claims = vec![
        c(0x100, 0x118, fn_slice(2), Tier::Inferred),
        c(0x100, 0x118, jump, Tier::Inferred),
    ];
    let (items, arbitration) = arbitrate_under(claims, &Ceilings::default());
    assert_eq!(
        spans(&items),
        vec![(0x100, 0x118, "unknown")],
        "a function slice and a jump table of one range are a contest"
    );
    assert_eq!(
        arbitration.diagnostics.by_code(DATA_CLAIMS_CONTESTED).len(),
        1
    );
}

// ===========================================================================
// How two agreeing claims' extents merge (`place_in`)
// ===========================================================================

/// Equal ends: the merged extent is `Stated` when either claim states it,
/// `AtLeast` only when both are lower bounds.
#[test]
fn one_range_claimed_twice_is_stated_when_either_claim_is_and_at_least_only_when_both_are() {
    use ItemExtent::{AtLeast, Stated};
    for (first, second, merged) in [
        (Stated, AtLeast, Stated),
        (AtLeast, Stated, Stated),
        (AtLeast, AtLeast, AtLeast),
        (Stated, Stated, Stated),
    ] {
        let claims = vec![
            with_extent(c(0x300, 0x318, vtable(), Tier::Proven), first),
            with_extent(c(0x300, 0x318, vtable(), Tier::Proven), second),
        ];
        let (items, _) = arbitrate_under(claims, &Ceilings::default());
        assert_eq!(spans(&items), vec![(0x300, 0x318, "vtable")]);
        assert_eq!(
            items[0].extent, merged,
            "a {first:?} claim then a {second:?} claim of one range merge to {merged:?}"
        );
    }
}

/// Unequal ends: a stated end past a lower bound's grows the item to it; a
/// stated end short of a lower bound's never shrinks it (the shorter claim
/// is kept as contested instead).
#[test]
fn a_stated_end_past_a_lower_bound_grows_the_item_and_one_short_of_it_does_not_shrink_it() {
    // The vtable (an export's lower bound) is placed first, at the better
    // tier; the scan's stated run is longer.
    let claims = vec![
        with_extent(c(0x300, 0x301, vtable(), Tier::Proven), ItemExtent::AtLeast),
        c(0x300, 0x318, fn_slice(3), Tier::Inferred),
    ];
    let (items, _) = arbitrate_under(claims, &Ceilings::default());
    assert_eq!(
        spans(&items),
        vec![(0x300, 0x318, "vtable")],
        "the stated run grows the vtable from its lower bound to 0x318"
    );
    assert_eq!(items[0].extent, ItemExtent::Stated);
    assert!(items[0].contested.is_empty(), "{:?}", items[0].contested);

    let claims = vec![
        with_extent(c(0x300, 0x318, vtable(), Tier::Proven), ItemExtent::AtLeast),
        c(0x300, 0x308, fn_slice(1), Tier::Inferred),
    ];
    let (items, _) = arbitrate_under(claims, &Ceilings::default());
    assert_eq!(
        spans(&items),
        vec![(0x300, 0x318, "vtable")],
        "a stated end short of the lower bound 0x318 does not shrink the item"
    );
    assert_eq!(items[0].extent, ItemExtent::AtLeast);
    let rivals: Vec<(u32, u32)> = items[0]
        .contested
        .iter()
        .map(|r| (r.start, r.end))
        .collect();
    assert_eq!(rivals, vec![(0x300, 0x308)], "the shorter claim loses");
}

// ===========================================================================
// The work: steps, the probe, and what the budget leaves unplaced
// ===========================================================================

/// `Ctx::step`: a budget is spent only when the steps pass it; a claim that
/// costs exactly the budget leaves the map whole.
#[test]
fn a_claim_that_costs_exactly_the_step_budget_does_not_exhaust_it() {
    let ceilings = Ceilings {
        steps: 1,
        ..Ceilings::default()
    };
    // One claim on an empty map: one step, its overlap scan.
    let (items, arbitration) =
        arbitrate_under(vec![c(0x100, 0x108, vtable(), Tier::Proven)], &ceilings);
    assert_eq!(spans(&items), vec![(0x100, 0x108, "vtable")]);
    assert_eq!(arbitration.steps, 1);
    assert!(
        arbitration.partial.is_empty(),
        "one step of a budget of one reaches no ceiling: {:?}",
        arbitration.partial
    );
}

/// `merge_maps`: a contest takes the children of the item it replaces (none
/// is lost), and the move charges the smaller map: the contest's own,
/// empty one.
#[test]
fn a_contest_keeps_the_children_of_what_it_replaces_and_charges_the_smaller_map() {
    let claims = vec![
        c(
            0x100,
            0x120,
            structure(HeaderStructure::ImportAddressTable),
            Tier::Proven,
        ),
        c(0x100, 0x108, slot(), Tier::Proven),
        c(0x110, 0x118, slot(), Tier::Proven),
        // Overlaps the table's end and nests with nothing: a contest.
        c(0x118, 0x128, vtable(), Tier::Proven),
    ];
    let (items, arbitration) = arbitrate_under(claims, &Ceilings::default());
    assert_eq!(spans(&items), vec![(0x100, 0x128, "unknown")]);
    assert_eq!(
        spans(&items[0].children),
        vec![(0x100, 0x108, "import-slot"), (0x110, 0x118, "import-slot")],
        "the contest keeps the table's two slots as its children"
    );
    // The table: 1 (its scan). Each slot: 2 (the scan of the top level,
    // one key) + 1 (the scan of the table's children). The vtable: 2 (the
    // scan, one key) + 1 (the one item removed) + 0 (the move of two
    // children into the contest's empty map charges the smaller, empty map).
    assert_eq!(
        arbitration.steps, 10,
        "moving the table's two children into the contest's empty map costs no step"
    );
}

/// `POLL_STEPS` in `place_all`: the probe is asked once for the sort and
/// then once each time 65,536 more steps are spent, before the next claim.
#[test]
fn place_all_asks_the_probe_once_per_65536_steps_spent() {
    let (probe, asked) = counting_probe(usize::MAX);
    let checkpoint = Checkpoint::new(Some(&probe));
    let ceilings = Ceilings {
        proofs_per_item: 1024,
        proofs_per_rule: 1024,
        ..Ceilings::default()
    };
    let mut arbiter = Arbiter::new(&ceilings, 0);
    // One vtable with 998 proofs, then 200 claims of it again, each with a
    // proof it holds: each costs 2 (the scan) + 998 (the proof compared).
    let mut first = c(0x100, 0x108, vtable(), Tier::Proven);
    first.proofs = (0..998).map(|va| ProofStep::RttiObject { va }).collect();
    let mut claims = vec![first];
    for _ in 0..200 {
        let mut again = c(0x100, 0x108, vtable(), Tier::Proven);
        again.proofs = vec![ProofStep::RttiObject { va: 0 }];
        claims.push(again);
    }
    arbiter
        .place_all(claims, &checkpoint)
        .expect("never cancelled");
    let asks = asked.load(Ordering::Relaxed);
    let (_, arbitration) = arbiter
        .finish(&no_sections(), &[], &checkpoint)
        .expect("never cancelled");
    assert_eq!(arbitration.steps, 1 + 200 * 1000, "the step model");
    // Claim i (from 0) starts at 1 + 1000 (i - 1) steps: the polls fall
    // before claims 67 (66,001 >= 65,536), 133 (132,001 >= 131,537) and 199
    // (198,001 >= 197,537). The sort asks once; 201 claims are under one
    // stride of 1,024.
    assert_eq!(
        asks, 4,
        "place_all asks once for the sort and three times for 200,001 steps"
    );
}

/// `POLL_STEPS` in `absorb_words`: the same schedule, counted from the
/// steps already spent when the words start.
#[test]
fn absorb_words_asks_the_probe_once_per_65536_steps_spent_from_where_it_starts() {
    let (probe, asked) = counting_probe(usize::MAX);
    let checkpoint = Checkpoint::new(Some(&probe));
    let ceilings = Ceilings {
        proofs_per_item: 1024,
        proofs_per_rule: 1024,
        ..Ceilings::default()
    };
    let mut arbiter = Arbiter::new(&ceilings, 0);
    let pointer = ItemKind::Pointer {
        target: PointerTarget::Data(0),
    };
    let mut held = c(0x100, 0x108, pointer, Tier::Proven);
    held.proofs = (0..996).map(|va| ProofStep::RttiObject { va }).collect();
    // Three claims, a step each: the words start at 3 steps.
    let claims = vec![
        held,
        c(0x200, 0x208, vtable(), Tier::Proven),
        c(0x300, 0x308, vtable(), Tier::Proven),
    ];
    arbiter
        .place_all(claims, &checkpoint)
        .expect("never cancelled");
    let before = asked.load(Ordering::Relaxed);
    // 200 relocated words of the pointer: each costs 2 (the top scan) + 1
    // (the scan of its children) + its proofs compared (996 for the first,
    // which adds the relocation, then 997).
    let words = (0..200)
        .map(|_| Word {
            start: 0x100,
            width: 8,
            target: PointerTarget::Data(0),
        })
        .collect();
    arbiter
        .absorb_words(words, &checkpoint)
        .expect("never cancelled");
    let asks = asked.load(Ordering::Relaxed) - before;
    let (_, arbitration) = arbiter
        .finish(&no_sections(), &[], &checkpoint)
        .expect("never cancelled");
    assert_eq!(arbitration.steps, 3 + 999 + 199 * 1000, "the step model");
    // Word j (from 1) starts at 1,000 j + 2 steps, the first poll due at
    // 3 + 65,536: polls before words 66, 132 and 198.
    assert_eq!(
        asks, 4,
        "absorb_words asks once for the sort and three times for 199,999 steps"
    );
}

/// `attach_meta_words` asks the probe for the sort and then only once
/// 65,536 steps have passed: never for two metas.
#[test]
fn attach_meta_words_asks_the_probe_only_for_the_sort_on_a_few_steps() {
    let (probe, asked) = counting_probe(usize::MAX);
    let checkpoint = Checkpoint::new(Some(&probe));
    let mut arbiter = Arbiter::new(&Ceilings::default(), 0);
    let claims = vec![
        c(0x108, 0x118, vtable(), Tier::Proven),
        c(0x208, 0x218, vtable(), Tier::Proven),
    ];
    arbiter
        .place_all(claims, &checkpoint)
        .expect("never cancelled");
    let before = asked.load(Ordering::Relaxed);
    arbiter
        .attach_meta_words(vec![meta(0x108, 0x400), meta(0x208, 0x480)], &checkpoint)
        .expect("never cancelled");
    assert_eq!(
        asked.load(Ordering::Relaxed) - before,
        1,
        "two metas a few steps long: one ask, the sort's"
    );
}

/// `place_all` counts the claims past the budget, and the `PE0259` names
/// how many.
#[test]
fn the_step_budget_names_the_claims_place_all_left_unplaced() {
    let ceilings = Ceilings {
        steps: 1,
        ..Ceilings::default()
    };
    // The first claim spends the budget, the second passes it (and is
    // placed), the last two are not placed.
    let claims = (1..=4)
        .map(|i| c(i * 0x100, i * 0x100 + 8, vtable(), Tier::Proven))
        .collect();
    let (items, arbitration) = arbitrate_under(claims, &ceilings);
    assert_eq!(items.len(), 2);
    let message = ceiling_message(&arbitration, "MAX_DATA_ARBITER_STEPS");
    assert!(
        message.contains("and the 2 claims past the budget are not placed"),
        "two claims were not placed: {message}"
    );
}

/// `absorb_words` counts the words past the budget.
#[test]
fn the_step_budget_names_the_words_absorb_words_left_unplaced() {
    let ceilings = Ceilings {
        steps: 1,
        ..Ceilings::default()
    };
    let checkpoint = Checkpoint::never();
    let mut arbiter = Arbiter::new(&ceilings, 0);
    // The first word costs two steps (its absorb scan and its place scan)
    // and is placed; the other three are not.
    let words = (1..=4)
        .map(|i| Word {
            start: i * 0x100,
            width: 8,
            target: PointerTarget::Data(0),
        })
        .collect();
    arbiter.absorb_words(words, &checkpoint).expect("no probe");
    let (items, arbitration) = arbiter
        .finish(&no_sections(), &[], &checkpoint)
        .expect("no probe");
    assert_eq!(spans(&items), vec![(0x100, 0x108, "pointer")]);
    let message = ceiling_message(&arbitration, "MAX_DATA_ARBITER_STEPS");
    assert!(
        message.contains("and the 3 claims past the budget are not placed"),
        "three words were not placed: {message}"
    );
}

/// `attach_meta_words` counts the metas past the budget.
#[test]
fn the_step_budget_names_the_meta_words_left_unattached() {
    let tight = Ceilings {
        steps: 1,
        ..Ceilings::default()
    };
    let (_, arbitration) = arbitrate_with_metas(
        vec![c(0x108, 0x118, vtable(), Tier::Proven)],
        Vec::new(),
        vec![meta(0x108, 0x400), meta(0x208, 0x480)],
        &tight,
    );
    let message = ceiling_message(&arbitration, "MAX_DATA_ARBITER_STEPS");
    assert!(
        message.contains("and the 2 claims past the budget are not placed"),
        "neither meta word was attached: {message}"
    );
}

// ===========================================================================
// The ceilings' counts
// ===========================================================================

/// `Ctx::node` cuts a claim's proofs at the item's ceiling and counts the
/// rest; the `PE0259` names the count reached, the cap plus the cut.
#[test]
fn proofs_past_the_item_ceiling_are_cut_and_counted_one_by_one() {
    let ceilings = Ceilings {
        proofs_per_item: 2,
        ..Ceilings::default()
    };
    let mut claim = c(0x100, 0x108, vtable(), Tier::Proven);
    claim.proofs = (0..5).map(|va| ProofStep::RttiObject { va }).collect();
    let (items, arbitration) = arbitrate_under(vec![claim], &ceilings);
    assert_eq!(
        items[0].proofs,
        vec![
            ProofStep::RttiObject { va: 0 },
            ProofStep::RttiObject { va: 1 }
        ],
        "the first two proofs are kept"
    );
    assert_eq!(
        ceiling_rows(&arbitration),
        vec![("MAX_DATA_PROOFS_PER_ITEM", 2, 5)],
        "five proofs met a cap of two"
    );
    let message = ceiling_message(&arbitration, "MAX_DATA_PROOFS_PER_ITEM");
    assert!(
        message.contains("and the 3 proofs past it"),
        "three proofs were cut: {message}"
    );
}

/// The nesting ceiling's count reached is the cap plus the claims dropped.
#[test]
fn the_nesting_ceiling_names_its_cap_plus_the_claims_it_turned_away() {
    let ceilings = Ceilings {
        depth: 2,
        ..Ceilings::default()
    };
    let debug = || structure(HeaderStructure::DebugDirectory);
    let claims = vec![
        c(0x100, 0x140, debug(), Tier::Proven),
        c(0x110, 0x130, debug(), Tier::Proven),
        c(0x118, 0x120, debug(), Tier::Proven),
    ];
    let (_, arbitration) = arbitrate_under(claims, &ceilings);
    assert_eq!(
        ceiling_rows(&arbitration),
        vec![("MAX_DATA_NESTING_DEPTH", 2, 3)],
        "a third level met a cap of two"
    );
}

/// The per-item contested ceiling's count reached is the cap plus the
/// claims it turned away.
#[test]
fn the_per_item_contested_ceiling_names_its_cap_plus_the_claims_it_turned_away() {
    let ceilings = Ceilings {
        contested_per_item: 1,
        ..Ceilings::default()
    };
    let claims = vec![
        c(0x100, 0x110, vtable(), Tier::Proven),
        c(
            0x108,
            0x118,
            structure(HeaderStructure::LoadConfig),
            Tier::Inferred,
        ),
        c(
            0x10C,
            0x120,
            structure(HeaderStructure::GuardTable),
            Tier::Inferred,
        ),
    ];
    let (items, arbitration) = arbitrate_under(claims, &ceilings);
    assert_eq!(items[0].contested.len(), 1);
    assert_eq!(
        ceiling_rows(&arbitration),
        vec![("MAX_DATA_CONTESTED_PER_ITEM", 1, 2)],
        "two losers met the vtable's cap of one"
    );
}

/// The findings ceiling's count reached is the findings kept plus dropped.
#[test]
fn the_findings_ceiling_names_the_findings_kept_plus_dropped() {
    let ceilings = Ceilings {
        diagnostics: 1,
        ..Ceilings::default()
    };
    let mut claims = Vec::new();
    for at in [0x100, 0x200] {
        claims.push(c(at, at + 0x10, vtable(), Tier::Proven));
        claims.push(c(
            at + 8,
            at + 0x18,
            structure(HeaderStructure::LoadConfig),
            Tier::Proven,
        ));
    }
    let (_, arbitration) = arbitrate_under(claims, &ceilings);
    assert_eq!(
        arbitration.diagnostics.by_code(DATA_CLAIMS_CONTESTED).len(),
        1
    );
    assert_eq!(
        ceiling_rows(&arbitration),
        vec![("MAX_DATA_DIAGNOSTICS_PER_IMAGE", 1, 2)],
        "two contests met a cap of one finding"
    );
}

// ===========================================================================
// The gaps
// ===========================================================================

/// A section with no file bytes is one zero-fill gap: no empty file-bytes
/// gap before it spends an item of the ceiling.
#[test]
fn a_section_without_file_bytes_is_one_zero_fill_gap_and_no_empty_one() {
    let ceilings = Ceilings {
        items: 1,
        ..Ceilings::default()
    };
    let checkpoint = Checkpoint::never();
    let arbiter = Arbiter::new(&ceilings, 0);
    let layout = Layout {
        sections: vec![(0x1000, 0x1000, 0x2000, false)],
        origin: ValueOrigin::File,
    };
    let (items, arbitration) = arbiter.finish(&layout, &[], &checkpoint).expect("no probe");
    let got: Vec<_> = items
        .iter()
        .map(|i| (i.start, i.end, i.kind.clone()))
        .collect();
    assert_eq!(got, vec![(0x1000, 0x2000, unknown(Width::ZeroFill))]);
    assert!(
        arbitration.partial.is_empty(),
        "one gap under a ceiling of one item: {:?}",
        arbitration.partial
    );
}

/// An access group cut by the item after it keeps only the offsets before
/// the cut: one at the cut belongs to the next item.
#[test]
fn an_access_group_cut_at_an_item_keeps_no_offset_at_the_cut() {
    let checkpoint = Checkpoint::never();
    let mut arbiter = Arbiter::new(&Ceilings::default(), 0);
    arbiter
        .place_all(vec![c(0x1108, 0x1118, vtable(), Tier::Proven)], &checkpoint)
        .expect("no probe");
    let field = |rva: u32, bytes: u8| Offset {
        rva,
        tally: {
            let mut tally = AccessTally::default();
            tally.add(bytes);
            tally
        },
        site: 0x1000,
    };
    let groups = vec![AccessGroup {
        start: 0x1100,
        end: 0x110C,
        offsets: vec![field(0x1100, 8), field(0x1108, 4)],
    }];
    let layout = Layout {
        sections: vec![(0x1000, 0x2000, 0x2000, false)],
        origin: ValueOrigin::File,
    };
    let (items, _) = arbiter
        .finish(&layout, &groups, &checkpoint)
        .expect("no probe");
    assert_eq!(
        spans(&items),
        vec![
            (0x1000, 0x1100, "unknown"),
            (0x1100, 0x1108, "unknown"),
            (0x1108, 0x1118, "vtable"),
            (0x1118, 0x2000, "unknown"),
        ]
    );
    assert_eq!(
        items[1].kind,
        accessed(8, false, 1),
        "the cut item holds the 8-byte read alone, not the 4-byte read at the cut"
    );
}

// ===========================================================================
// The cancellable sort
// ===========================================================================

/// `sorted_under` ends: under one chunk it merges nothing and asks once;
/// past one chunk each merge pass ends at the input's end. A probe that
/// would cancel on its 100th ask is never reached.
#[test]
fn the_cancellable_sort_ends_after_a_bounded_number_of_asks() {
    for len in [3usize, 16_385] {
        let (probe, asked) = counting_probe(100);
        let checkpoint = Checkpoint::new(Some(&probe));
        let items: Vec<u32> = (0..len as u32).rev().collect();
        let sorted = sorted_under(items, |x| *x, &checkpoint)
            .unwrap_or_else(|_| panic!("{len} items: the sort did not end within 100 asks"));
        assert_eq!(sorted, (0..len as u32).collect::<Vec<_>>());
        // 3 items: one chunk's ask. 16,385: two chunks' asks and one merge
        // pass's.
        let expected = if len == 3 { 1 } else { 3 };
        assert_eq!(asked.load(Ordering::Relaxed), expected, "{len} items");
    }
}

/// Task CANCEL-COLD-GAPS: `ordered_under` asks every `SORT_CHUNK` items in
/// each of its own passes over the items (the keys, the slots, the gather
/// in sorted order) as the sort asks per piece and per piece's worth of
/// items merged — before, its passes were one stretch each, and with the
/// sort's last merge they held the probe unasked for 75–111 ms over the
/// Chromium image's claims. 4 pieces of owned items: 4 asks for the pieces,
/// 8 for the two merge passes, 12 for its own three passes. A probe saying
/// `true` from any of those asks cancels the call, and what the pass held
/// is buried for the reaper.
#[test]
fn the_ordered_gather_asks_per_piece_in_each_of_its_passes() {
    use super::super::arbiter::ordered_under;
    const CHUNK: usize = 1 << 14;
    let n = 4 * CHUNK;
    let make = || -> Vec<Vec<u8>> { (0..n).map(|i| vec![(n - i) as u8; 2]).collect() };
    let (probe, asked) = counting_probe(usize::MAX);
    let checkpoint = Checkpoint::new(Some(&probe));
    let ordered = ordered_under(make(), |item| item[0], &checkpoint)
        .unwrap_or_else(|_| panic!("a probe that never says true cancelled the gather"));
    assert!(
        ordered.windows(2).all(|pair| pair[0][0] <= pair[1][0]) && ordered.len() == n,
        "the gather did not answer the items in key order"
    );
    let asks = asked.load(Ordering::Relaxed);
    assert_eq!(
        asks, 24,
        "{n} items: 4 asks for the sort's pieces, 8 for its two merge passes and 12 for the gather's three passes"
    );
    for from in [1, 13, 17, 21, asks] {
        let (probe, _) = counting_probe(from);
        let checkpoint = Checkpoint::new(Some(&probe));
        assert!(
            ordered_under(make(), |item| item[0], &checkpoint).is_err(),
            "a probe saying true from ask {from} of {asks} did not cancel the gather"
        );
        // Fix round 1, M4: what the cancelled pass held went to the reaper,
        // not dropped on the returning thread.
        assert_eq!(
            checkpoint.buried(),
            1,
            "cancelled from ask {from} of {asks}, the gather did not bury what it held"
        );
    }
}
