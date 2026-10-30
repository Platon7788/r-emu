use super::*;
use crate::function_map::test_image;
pub(super) fn image() -> PeImage {
    PeImage::load(&test_image::build_file(
        false,
        &[(".text", 0x1000, test_image::CODE, vec![0xc3; 0x1000])],
        &[],
        0x1000,
    ))
    .unwrap()
}
pub(super) fn engine<'a, 'c, 'p>(
    image: &'a PeImage,
    budget: &'a mut Budget,
    checkpoint: &'c Checkpoint<'p>,
    work: Rc<Work>,
) -> Engine<'a, 'c, 'p> {
    Engine {
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        round_profile: validation::RoundProfile::new(),
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        validation_enabled: false,
        source_reference: validation::s3::SourceReference::default(),
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        proposal_rvas: Vec::new(),
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        walking: 0,
        relations: None,
        profile: Profile {
            enabled: false,
            ..Profile::default()
        },
        image,
        checkpoint,
        stride: checkpoint.stride(1),
        budget,
        nodes: Nodes::default(),
        views: Views::default(),
        decoded: Decoded::default(),
        components: Components::default(),
        support: Support::default(),
        judgement: Judgement::default(),
        entries: r4::Entries::default(),
        #[cfg(test)]
        #[cfg(rdex_x86_lab)]
        probes: Probes::default(),
        walk_pending: Vec::new(),
        walk_geometry: Vec::new(),
        root_count: 0,
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        validation_residue: 0,
        bodies: Bodies::default(),
        proposals: Vec::new(),
        root_proposals: Vec::new(),
        roots_dirty: true,
        cxx_slots: BTreeMap::new(),
        tail_scans: Cell::new([(u32::MAX, 0, 0); 4]),
        has_cf: false,
        first_sites: Vec::new(),
        source_inputs: Vec::new(),
        source_stamps: Vec::new(),
        source_ticks: [0; 4],
        source_clock: 0,
        source_prefix: [0; 4],
        r3: Vec::new(),
        reloc: Sites::default(),
        has_reloc: false,
        reloc_refused: false,
        bits: Bits::new(Vec::new()),
        data: Vec::new(),
        data_generation: 1,
        data_bytes: 0,
        table_slots: BTreeSet::new(),
        tables: AddressMap::default(),
        jumps: AddressMap::default(),
        stretch: None,
        tables_seen: BTreeSet::new(),
        table_slot_reads: 0,
        iat: None,
        scope: BTreeMap::new(),
        cxx: BTreeMap::new(),
        anchors: BTreeMap::new(),
        fs: BTreeMap::new(),
        eh4: BTreeMap::new(),
        funclets: BTreeMap::new(),
        scope_visits: 0,
        rounds: 0,
        max_table: 0,
        table_cuts: BTreeSet::new(),
        demotions: [0; 3],
        demoted_examples: BTreeSet::new(),
        cycles: 0,
        residue: 0,
        capped: false,
        rounds_cut: false,
        work,
        scan_scope: [0; 2],
        cache_collisions: BTreeSet::new(),
        scope_anchors: Vec::new(),
        eh_bytes: 0,
        peak_walk: 0,
        peak_scope_table: 0,
        scc_used: 0,
        scc_limit: 0,
        scc_cut: false,
        scope_cut: false,
        decode_cut: false,
        peak_relation_entries: 0,
        auxiliary_bytes: [0; STAGES.len()],
        auxiliary_visits: [0; STAGES.len()],
        scan_spending: BTreeMap::new(),
        diagnostics: Diagnostics::new(),
    }
}

#[test]
fn root_review_consumed_only_root_dirties_source_snapshot() {
    let image = image();
    let checkpoint = Checkpoint::never();
    let mut budget = Budget::for_image(&image);
    let mut e = engine(&image, &mut budget, &checkpoint, Rc::new(Work::new()));
    e.nodes.insert(0x1200, Node::default());
    assert!(
        e.support
            .sync(&[], &e.nodes, &mut e.stride, &BTreeSet::new())
    );
    e.root_proposals.push(Root {
        target: 0x1200,
        site: 0x3100,
        forwarded: false,
        observed: false,
        admissible: false,
    });
    e.refresh_roots();
    assert!(e.support.roots[0]);
    for phase in 0..3 {
        e.nodes.take_source_word(phase, 0);
    }
    e.table_slots.insert(0x3100);
    e.roots_dirty = true;
    e.refresh_roots();
    assert!(!e.support.roots[0]);
    assert!(
        e.nodes.source_changed(0),
        "withdrawal must refresh the cached source publication"
    );
}
#[test]
fn root_review_relocated_cancel_releases_transient_sources() {
    let image = image();
    let metadata: Vec<_> = (0..64)
        .map(|_| crate::function_map::DataSymbol {
            start: 0x3000,
            extent: None,
            name: "data".into(),
            source: crate::function_map::NameSource::Address,
            kind: crate::function_map::DataKind::ExportedData,
        })
        .collect();
    for stop in 1..12 {
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let probe: crate::cancel::CancelProbe = std::sync::Arc::new(move || {
            calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed) >= stop
        });
        let checkpoint = Checkpoint::new(Some(&probe));
        let mut budget = Budget::for_image(&image);
        let work = Rc::new(Work::new());
        let mut e = engine(&image, &mut budget, &checkpoint, work.clone());
        e.relocated(&metadata);
        assert_eq!(
            work.held[Held::Sources as usize].get(),
            e.root_bytes(),
            "cancel poll {stop}"
        );
    }
}
#[test]
fn root_review_cf_membership_survives_partial_table_root_hold() {
    let mut data = vec![0; 0x400];
    for (at, value) in [
        (0, 0x5cu32),
        (0x50, 0x1000_3100),
        (0x54, 2),
        (0x58, 0x100),
        (0x100, 0x1100),
        (0x104, 0x1200),
    ] {
        data[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    let image = PeImage::load(&test_image::build_file(
        false,
        &[
            (".text", 0x1000, test_image::CODE, vec![0xc3; 0x1000]),
            (".rdata", 0x3000, test_image::RDATA, data),
        ],
        &[(10, 0x3000, 0x5c)],
        0x1000,
    ))
    .unwrap();
    let checkpoint = Checkpoint::never();
    let mut budget = Budget::for_image(&image);
    let work = Rc::new(Work {
        held_limit: NODE_BYTES,
        ..Work::new()
    });
    let mut e = engine(&image, &mut budget, &checkpoint, work.clone());
    e.has_cf = true;
    assert!(work.hold(Held::Nodes, NODE_BYTES));
    e.nodes.insert(
        0x1100,
        Node {
            table: true,
            ..Node::default()
        },
    );
    assert!(!work.hold(Held::Nodes, 2 * NODE_BYTES));
    e.nodes.insert(0x1200, Node::default());
    let p = Root {
        target: 0x1200,
        site: 0x3200,
        forwarded: false,
        observed: false,
        admissible: false,
    };
    assert_eq!(
        e.root_refusal(&p),
        None,
        "membership must not depend on completing table-root admission"
    );
    assert_eq!(
        e.root_refusal(&Root {
            target: 0x1300,
            ..p
        }),
        Some(Reason::NotInGuardTable)
    );
}

#[path = "site_review_tests.rs"]
mod site_review_tests;

#[test]
#[should_panic(expected = "x86 source publication clock exhausted")]
fn source_clock_overflow_is_named() {
    let image = image();
    let checkpoint = Checkpoint::never();
    let mut budget = Budget::for_image(&image);
    let mut e = engine(&image, &mut budget, &checkpoint, Rc::new(Work::new()));
    e.source_clock = u8::MAX;
    e.refresh_owned_sources(0);
}

#[test]
fn root_review_relocated_fill_mismatch_is_a_named_cut_and_releases_sources() {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            INJECT_INVARIANT.with(|slot| slot.set(None));
            INVARIANT_FIRED.with(|slot| slot.set(false));
        }
    }
    let image = image();
    let checkpoint = Checkpoint::never();
    let mut budget = Budget::for_image(&image);
    let work = Rc::new(Work::new());
    let mut e = engine(&image, &mut budget, &checkpoint, work.clone());
    INJECT_INVARIANT.with(|slot| slot.set(Some((Invariant::RelocatedFillWalk, 0))));
    let _reset = Reset;
    e.relocated(&[]);
    assert!(INVARIANT_FIRED.with(Cell::get));
    assert!(work.cut.get());
    assert_eq!(work.held[Held::Sources as usize].get(), e.root_bytes());
}

#[test]
fn replay_review_geometry_replaces_a_cached_relation() {
    let image = image();
    let checkpoint = Checkpoint::never();
    let mut budget = Budget::for_image(&image);
    let work = Rc::new(Work::new());
    let mut e = engine(&image, &mut budget, &checkpoint, work.clone());
    e.nodes.insert(0x1000, Node::default());
    e.walk(0x1000, &views::IdSet::default());
    e.relations = Some(Relations::empty(work, &checkpoint));
    e.walk_inner(0x1000, &views::IdSet::default(), true);
    assert!(
        e.relations.is_none(),
        "replacement geometry must discard cached owner rows"
    );
}

/// Review Important 1: a replayed owner must not traverse every decode page.
/// Clearing the strong marks there was one uncharged, unpolled pass over all
/// pages per queued owner; with the index dropped, the next judgement's
/// rebuild clears them once (`demote`). A mark left by the dropped index
/// survives any number of replays, and each replay stays within its walk.
#[test]
fn replay_review_replays_leave_strong_marks_to_the_next_index_build() {
    let image = image();
    let checkpoint = Checkpoint::never();
    let mut budget = Budget::for_image(&image);
    let work = Rc::new(Work::new());
    let mut e = engine(&image, &mut budget, &checkpoint, work.clone());
    e.nodes.insert(0x1000, Node::default());
    e.walk(0x1000, &views::IdSet::default());
    assert!(
        e.decoded.mark_strong(0x1000).is_some(),
        "the walk decoded 0x1000"
    );
    e.relations = Some(Relations::empty(work.clone(), &checkpoint));
    for _ in 0..3 {
        e.walk_inner(0x1000, &views::IdSet::default(), true);
        assert!(e.relations.is_none());
        assert_eq!(
            e.decoded.strong_window(0x1000, 0x1001),
            1,
            "a replay traversed the decode pages to clear strong marks"
        );
    }
    assert!(!work.cut.get());
}

#[test]
fn replay_review_boundary_scan_obeys_work_and_cancel() {
    for cancelled in [false, true] {
        let image = image();
        let probe: crate::cancel::CancelProbe = std::sync::Arc::new(move || cancelled);
        let checkpoint = Checkpoint::new(Some(&probe));
        let mut budget = Budget::for_image(&image);
        let work = Rc::new(Work {
            relation_limit: 0,
            ..Work::new()
        });
        let mut e = engine(&image, &mut budget, &checkpoint, work.clone());
        e.nodes.insert(
            0x1000,
            Node {
                accepted: true,
                ..Node::default()
            },
        );
        e.nodes.order();
        e.schedule_lost_tails(&mut Vec::new());
        if cancelled {
            assert!(checkpoint.was_cancelled(), "scan must poll cancellation");
        } else {
            assert!(work.relation_cut.get(), "scan must charge bounded work");
        }
    }
}

/// An image whose owner `0x1000` is one `jmp 0x1200`, with `0x1200` a
/// relocated-pointer root at `0x3100`.
fn tail_image() -> PeImage {
    let mut code = vec![0xc3; 0x1000];
    code[..5].copy_from_slice(&[0xe9, 0xfb, 0x01, 0, 0]);
    PeImage::load(&test_image::build_file(
        false,
        &[(".text", 0x1000, test_image::CODE, code)],
        &[],
        0x1000,
    ))
    .unwrap()
}

/// `0x1000` walked with `0x1200` known: the walk stops there, and since
/// `0x1200` has a root proposal the body is marked as holding a losable stop.
/// The slot that refuses that root is recorded only after the walk, so the
/// stop's boundary is lost.
fn marked_owner(e: &mut Engine<'_, '_, '_>) {
    e.nodes.insert(
        0x1000,
        Node {
            accepted: true,
            ..Node::default()
        },
    );
    e.nodes.insert(
        0x1200,
        Node {
            accepted: true,
            ..Node::default()
        },
    );
    assert!(
        e.support
            .sync(&[], &e.nodes, &mut e.stride, &BTreeSet::new())
    );
    e.root_proposals.push(Root {
        target: 0x1200,
        site: 0x3100,
        forwarded: false,
        observed: false,
        admissible: false,
    });
    let known = views::IdSet::of(&[e.nodes.id(0x1200).unwrap()]);
    e.walk(0x1000, &known);
    assert!(
        e.bodies.stops(0),
        "the stop at a root-proposed start is marked"
    );
    e.cxx_slots.insert(0x3100, (0x3000, 0x1200));
}

#[test]
fn replay_review_scheduled_replay_survives_returning_boundary_support() {
    let image = tail_image();
    let checkpoint = Checkpoint::never();
    let mut budget = Budget::for_image(&image);
    let work = Rc::new(Work::new());
    let mut e = engine(&image, &mut budget, &checkpoint, work.clone());
    marked_owner(&mut e);
    assert!(e.lost_tail_stop(0));
    // A queued replay remains a replacement even if the stop's target has
    // regained support before the queue is drained (no lost stop now).
    e.cxx_slots.clear();
    assert!(!e.lost_tail_stop(0));
    e.walk_scheduled(0x1000, &views::IdSet::default());
    assert!(!work.cut.get());
    assert!(!e.bodies.get(0).unwrap().cut);
}

/// Review (final) Important 2: replacement is admitted only for a body
/// marked with a losable stop. Any other walked owner queued again is a
/// judgement defect, and `BodyOnce` still names it.
#[test]
#[should_panic(expected = "x86 discovery invariant")]
fn replay_review_an_unmarked_walked_owner_queued_again_breaks_body_once() {
    let image = image();
    let checkpoint = Checkpoint::never();
    let mut budget = Budget::for_image(&image);
    let mut e = engine(&image, &mut budget, &checkpoint, Rc::new(Work::new()));
    e.nodes.insert(0x1000, Node::default());
    e.walk(0x1000, &views::IdSet::default());
    assert!(!e.bodies.stops(0));
    e.walk_scheduled(0x1000, &views::IdSet::default());
}

/// Review (final) Important 4: every unit of the rescan is charged, not only
/// its entry. Over one marked body the scan costs exactly the entry, the one
/// id in the marked range, the body's one row and the target's one root
/// proposal; every smaller allowance cuts it, and a cancel at any poll stops
/// it before the owner is queued.
#[test]
fn replay_review_rescan_charges_and_polls_every_unit() {
    // Setup charges nothing that depends on the allowance: `base` is the
    // count before the rescan, taken from an unlimited run.
    let scan = |limit: Option<u64>, base: u64, cancel_after: Option<usize>| {
        let image = tail_image();
        let polls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = polls.clone();
        let armed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let gate = armed.clone();
        let probe: crate::cancel::CancelProbe = std::sync::Arc::new(move || {
            if !gate.load(std::sync::atomic::Ordering::SeqCst) {
                return false;
            }
            let n = seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            cancel_after.is_some_and(|after| n >= after)
        });
        let checkpoint = Checkpoint::new(Some(&probe));
        let mut budget = Budget::for_image(&image);
        let work = Rc::new(Work {
            relation_limit: limit.map_or(u64::MAX, |limit| base + limit),
            ..Work::new()
        });
        let mut e = engine(&image, &mut budget, &checkpoint, work.clone());
        marked_owner(&mut e);
        let mut queued = Vec::new();
        let before = work.relations.get();
        assert!(
            limit.is_none() || before == base,
            "setup charged {before}, not {base}"
        );
        armed.store(true, std::sync::atomic::Ordering::SeqCst);
        e.schedule_lost_tails(&mut queued);
        (
            queued,
            work.relations.get() - before,
            before,
            work.relation_cut.get(),
            polls.load(std::sync::atomic::Ordering::SeqCst),
            checkpoint.was_cancelled(),
        )
    };
    let (queued, used, base, cut, polls, _) = scan(None, 0, None);
    assert_eq!((queued, used, cut), (vec![0x1000], 4, false));
    for limit in 0..4 {
        let (queued, _, _, cut, _, _) = scan(Some(limit), base, None);
        assert!(
            cut && queued.is_empty(),
            "allowance {limit} must cut the rescan"
        );
    }
    assert!(
        polls >= 4,
        "the rescan polls cancellation per unit: {polls}"
    );
    for after in 0..4 {
        let (queued, _, _, _, _, cancelled) = scan(None, 0, Some(after));
        assert!(
            cancelled && queued.is_empty(),
            "a cancel at poll {after} must stop the rescan"
        );
    }
}
/// Review (final) Important 3: many stops at one refused start, in one round,
/// scan the round's unindexed proposals once, not once per stop. A proposal
/// made after the scans still restores the boundary.
#[test]
fn replay_review_many_stops_at_one_refused_start_scan_the_round_once() {
    let image = tail_image();
    let checkpoint = Checkpoint::never();
    let mut budget = Budget::for_image(&image);
    let work = Rc::new(Work::new());
    let mut e = engine(&image, &mut budget, &checkpoint, work.clone());
    marked_owner(&mut e);
    let owner = e.nodes.id(0x1000).unwrap() as u32;
    let target = e.nodes.id(0x1200).unwrap() as u32;
    for _ in 0..1000 {
        e.proposals.push(Proposal {
            owner_id: owner,
            target_id: owner,
            ..Proposal::default()
        });
    }
    let before = work.relations.get();
    for _ in 0..100 {
        assert!(!e.unified_tail_boundary(0x1200));
    }
    let used = work.relations.get() - before;
    assert!(
        used <= 1000 + 2 * 100,
        "100 stops cost {used} relation units over 1000 unindexed proposals"
    );
    e.proposals.push(Proposal {
        owner_id: owner,
        target_id: target,
        ..Proposal::default()
    });
    assert!(
        e.unified_tail_boundary(0x1200),
        "a later admissible proposal restores it"
    );
}
