use super::*;

#[test]
fn dispatch_label_marks_union_suffixes_without_crossing_a_pointer_run_gap() {
    let image = image();
    let checkpoint = Checkpoint::never();
    let mut budget = Budget::for_image(&image);
    let mut e = engine(&image, &mut budget, &checkpoint, Rc::new(Work::new()));
    e.root_proposals = [0x3001, 0x3005, 0x3009, 0x300d, 0x4001]
        .into_iter()
        .map(|site| {
            Root::new(
                0x1200,
                site,
                if site < 0x4000 { 0x3001 } else { 0x4001 },
                false,
            )
        })
        .collect();
    e.mark_dispatch_run(0x3001, 0x3009);
    e.mark_dispatch_run(0x3001, 0x3005);
    e.mark_dispatch_run(0x3001, 0x300d);
    e.mark_dispatch_run(0x3501, 0x3501);
    assert_eq!(
        e.root_proposals
            .iter()
            .map(|p| p.suspect())
            .collect::<Vec<_>>(),
        [false, true, true, true, false]
    );
}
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
pub(in crate::function_map::x86) fn engine<'a, 'c, 'p>(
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
        walk_r9: R9Events::default(),
        root_count: 0,
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        validation_residue: 0,
        bodies: Bodies::default(),
        proposals: Vec::new(),
        root_proposals: Vec::new(),
        roots_dirty: true,
        cxx_slots: BTreeMap::new(),
        tail_memo: RefCell::new(TailMemo::default()),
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
        table_lookahead_reads: 0,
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
        long_walk_starts: Vec::new(),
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
        ..Root::review(0, 0)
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
        ..Root::review(0, 0)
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

/// Fix round 7, review finding 1: R4's rows are as long as the nodes and
/// admitted by nobody, so a cancel seen before the pass makes none.
#[test]
fn a_cancelled_r4_makes_no_rows() {
    let image = image();
    let probe: cancel::CancelProbe = std::sync::Arc::new(|| true);
    let checkpoint = Checkpoint::new(Some(&probe));
    assert!(checkpoint.poll());
    let mut budget = Budget::for_image(&image);
    let mut e = engine(&image, &mut budget, &checkpoint, Rc::new(Work::new()));
    e.nodes.insert(0x1000, Node::default());
    e.r4();
    assert_eq!(e.entries.retained_bytes(), 0);
}

/// Fix round 7, review finding 1: a cancel in the wait of a replay's release.
/// The index is still the reaper's, so its count stands, and the replay does
/// not go on to walk: the body it would replace is as it was, not refused.
#[test]
fn a_cancel_in_a_replay_s_release_ends_the_replay() {
    let image = image();
    let go = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    cancel::stall_reaper(go.clone());
    let probe: cancel::CancelProbe = std::sync::Arc::new(cancel::asked_by_a_wait);
    let checkpoint = Checkpoint::new(Some(&probe));
    let mut budget = Budget::for_image(&image);
    let work = Rc::new(Work::new());
    work.watch(&checkpoint);
    let mut e = engine(&image, &mut budget, &checkpoint, work.clone());
    e.nodes.insert(0x1000, Node::default());
    e.walk(0x1000, &views::IdSet::default());
    let mut graph = Relations::empty(work.clone(), &checkpoint);
    graph.hold_rows_for_test(32 << 20);
    e.relations = Some(graph);
    let held: Vec<u64> = work.held.iter().map(Cell::get).collect();
    e.walk_inner(0x1000, &views::IdSet::default(), true);
    assert!(checkpoint.was_cancelled());
    assert_eq!(work.held.iter().map(Cell::get).collect::<Vec<_>>(), held);
    assert!(!e.bodies.get(0).unwrap().cut, "the replay walked on");
    go.store(true, std::sync::atomic::Ordering::Release);
}

std::thread_local! {
    /// The instruction visits [`staged_replay`] left, for its way out.
    static STAGED_VISITS: Cell<u64> = const { Cell::new(0) };
}

/// Task X86-DUMP-BOUNDS fix round 8, as the round loop meets it: a body marked
/// with a losable stop, an index past the reaper's line, the owner queued
/// behind nothing and another address behind it, and a node `Support` has not
/// seen, which a judgement would size its lists for.
fn staged_replay(e: &mut Engine<'_, '_, '_>, queue: Option<&mut Vec<u32>>) {
    let Some(queue) = queue else {
        assert_eq!(e.rounds, 1, "the round ran");
        assert!(e.checkpoint.was_cancelled());
        assert!(!e.bodies.get(0).unwrap().cut, "the replay walked on");
        assert!(e.judgement.pending.is_empty(), "the walk loop went on");
        assert_eq!(
            e.support.evidence.len(),
            2,
            "the round went on to a judgement"
        );
        assert_eq!(e.work.instructions.get(), STAGED_VISITS.get());
        assert!(
            e.work.held[Held::Relations as usize].get() >= 32 << 20,
            "the count came down with the index still the reaper's"
        );
        return;
    };
    marked_owner(e);
    STAGED_VISITS.set(e.work.instructions.get());
    let mut graph = Relations::empty(e.work.clone(), e.checkpoint);
    graph.hold_rows_for_test(32 << 20);
    e.relations = Some(graph);
    e.nodes.insert(0x1300, Node::default());
    queue.extend([0x1000, 0x1200]);
}

/// Review finding 7 of task X86-DUMP-BOUNDS: the same cancel through the round
/// loop itself, scheduling included, and out by the round's exit: the queue
/// stops, nothing is judged, and the output says nothing.
#[test]
fn a_cancel_in_a_replay_s_release_leaves_by_the_round_s_exit() {
    let image = tail_image();
    let go = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    cancel::stall_reaper(go.clone());
    let probe: cancel::CancelProbe = std::sync::Arc::new(cancel::asked_by_a_wait);
    let checkpoint = Checkpoint::new(Some(&probe));
    let mut budget = Budget::for_image(&image);
    let work = Rc::new(Work {
        round_seam: Some(staged_replay),
        ..Work::new()
    });
    let out = discover_with_work(
        &image,
        &BTreeSet::new(),
        &mut budget,
        &checkpoint,
        false,
        work,
        0,
    );
    go.store(true, std::sync::atomic::Ordering::Release);
    assert!(checkpoint.was_cancelled(), "the release never waited");
    assert!(out.accepted.is_empty() && out.candidates.is_empty());
}

/// Task X86-DUMP-BOUNDS fix round 8: `tick` asks only every so often, so a
/// pass entered after a cancel would run on. Cancelled before it, the source
/// refresh makes no list.
#[test]
fn a_cancelled_source_refresh_makes_no_lists() {
    let image = image();
    let probe: cancel::CancelProbe = std::sync::Arc::new(|| true);
    let checkpoint = Checkpoint::new(Some(&probe));
    assert!(checkpoint.poll());
    let mut budget = Budget::for_image(&image);
    let mut e = engine(&image, &mut budget, &checkpoint, Rc::new(Work::new()));
    e.nodes.insert(0x1000, Node::default());
    e.refresh_owned_sources(0);
    assert!(e.source_inputs.is_empty(), "the refresh sized its lists");
}

/// Task X86-DUMP-BOUNDS fix round 8: a cancel at each ask of a judgement. The
/// root rows are long enough for the root refresh to ask, and that is the
/// case at stake: the sync before it stops by itself, and from there the
/// judgement has no answer to read. A refresh that sized no list says the
/// cancel came before it, so `prepare` was not entered either.
#[test]
fn a_cancel_before_prepare_sizes_nothing() {
    const ROOT_ROWS: u32 = 3000;
    let mut in_the_roots = 0;
    for at in 1.. {
        let image = image();
        let asks = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let seen = asks.clone();
        let probe: cancel::CancelProbe = std::sync::Arc::new(move || {
            seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1 >= at
        });
        let checkpoint = Checkpoint::new(Some(&probe));
        let mut budget = Budget::for_image(&image);
        let mut e = engine(&image, &mut budget, &checkpoint, Rc::new(Work::new()));
        e.nodes.insert(0x1000, Node::default());
        e.first_sites.push([u32::MAX; 3]);
        for site in 0..ROOT_ROWS {
            e.root_proposals.push(Root {
                target: 0x1000,
                site: 0x3100 + 4 * site,
                ..Root::review(0, 0)
            });
        }
        let next = e.judge();
        if !checkpoint.was_cancelled() {
            break;
        }
        assert!(next.is_empty(), "a cancelled judgement listed next walks");
        if e.source_inputs.is_empty() {
            assert!(e.judgement.local.is_empty(), "`prepare` sized its list");
            in_the_roots += usize::from(e.support.evidence.len() == 1);
        }
    }
    assert!(
        in_the_roots > 0,
        "no ask landed between the sync and `prepare`"
    );
}

/// Task X86-DUMP-BOUNDS fix round 8: a cancel at R4's first ask, in the middle
/// of a judgement. The selection's refresh is not entered, so what it would
/// take from the views stays there, and neither is the last one, so no next
/// walks are listed although the views hold some. The nodes are table roots,
/// which the judgement leaves accepted, and few enough that the engine's own
/// stride does not ask inside those refreshes and stop them by itself.
#[test]
fn a_cancel_inside_a_judgement_lists_no_next_walks() {
    let image = image();
    let probe: cancel::CancelProbe = std::sync::Arc::new(|| r4::OWN_ASK.get());
    let checkpoint = Checkpoint::new(Some(&probe));
    let mut budget = Budget::for_image(&image);
    let mut e = engine(&image, &mut budget, &checkpoint, Rc::new(Work::new()));
    for n in 0..100 {
        e.nodes.insert(
            0x1000 + n,
            Node {
                accepted: true,
                table: true,
                ..Node::default()
            },
        );
    }
    e.nodes.seal_roots();
    let mut stride = checkpoint.stride(cancel::PER_ITEM);
    assert!(e.views.refresh(
        &mut e.nodes,
        &mut stride,
        &e.work,
        Invariant::TableBitsRoundStart
    ));
    let live = e.views.live.len();
    assert!(live > 0 && !e.views.next.addresses(&e.nodes).is_empty());
    assert!(e.judge().is_empty(), "the next walks were listed");
    assert!(checkpoint.was_cancelled(), "R4's stride never asked");
    assert_eq!(e.views.live.len(), live, "the selection took the views");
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

/// Review (final) M3: the scan's inner loops (the marked ids, the marked
/// body's rows, the stop target's roots) each poll and charge, not only the
/// scan's entry. Over one marked body (`marked_owner`), a cancel at the
/// first, second or third poll after the entry, or an allowance of one, two
/// or three units past it, stops the scan inside that loop before the owner
/// is queued. Without any one inner poll, a cancel at it would be missed
/// and the owner queued.
#[test]
fn replay_review_boundary_scan_obeys_work_and_cancel() {
    for cancelled in [false, true] {
        for inner in 1..4u64 {
            let image = tail_image();
            let polls = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
            let seen = polls.clone();
            let armed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let gate = armed.clone();
            let probe: crate::cancel::CancelProbe = std::sync::Arc::new(move || {
                gate.load(std::sync::atomic::Ordering::SeqCst)
                    && cancelled
                    && seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= inner
            });
            let checkpoint = Checkpoint::new(Some(&probe));
            let mut budget = Budget::for_image(&image);
            let work = Rc::new(Work::new());
            let mut e = engine(&image, &mut budget, &checkpoint, work.clone());
            marked_owner(&mut e);
            let base = work.relations.get();
            let work = Rc::new(Work {
                relation_limit: if cancelled { u64::MAX } else { inner },
                ..Work::new()
            });
            e.work = work.clone();
            let mut queued = Vec::new();
            armed.store(true, std::sync::atomic::Ordering::SeqCst);
            e.schedule_lost_tails(&mut queued);
            assert!(
                queued.is_empty(),
                "stopped at inner unit {inner} (cancel {cancelled}, setup {base})"
            );
            if cancelled {
                assert!(checkpoint.was_cancelled(), "inner poll {inner} was asked");
            } else {
                assert!(work.relation_cut.get(), "inner unit {inner} was charged");
            }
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
        ..Root::review(0, 0)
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

/// Review (final, review3) I1: walk-time boundary checks are linear in a
/// round, not quadratic. One owner makes `CALLS` admissible proposals that
/// target none of the eight starts, then holds `STOPS` five-byte `jmp`s to
/// them in rotation. Every start's only boundary-holding root is refused by
/// a C++ slot, and the first one also has `ROOTS` roots refused as data, so
/// every stop must find its boundary lost. Before the fix each stop rescanned
/// the round's unindexed proposals (a four-entry memo, thrashed by eight
/// starts) and the first start's roots: about `STOPS * (CALLS + ROOTS / 8)`
/// relation visits. The decision (the walk continues through every start) is
/// the same either way.
#[test]
fn replay_review_many_stops_at_many_refused_starts_cost_linear_work() {
    const TARGETS: u32 = 8;
    const ROOTS: u32 = 1500;
    const CALLS: u32 = 1500;
    const STOPS: u32 = 1500;
    let callee = 0x9000u32;
    let target = |k: u32| 0x8000 + (k % TARGETS) * 0x10;
    let mut code = vec![0xc3u8; 0x9000];
    let mut at = 0x1000u32;
    let mut put = |at: &mut u32, bytes: &[u8]| {
        let from = (*at - 0x1000) as usize;
        code[from..from + bytes.len()].copy_from_slice(bytes);
        *at += bytes.len() as u32;
    };
    for _ in 0..CALLS {
        let rel = callee.wrapping_sub(at + 5).to_le_bytes();
        put(&mut at, &[0xe8, rel[0], rel[1], rel[2], rel[3]]);
    }
    for k in 0..STOPS {
        put(&mut at, &[0x74, 0x05]);
        let rel = target(k).wrapping_sub(at + 5).to_le_bytes();
        put(&mut at, &[0xe9, rel[0], rel[1], rel[2], rel[3]]);
    }
    assert!(at < 0x8000);
    let image = PeImage::load(&test_image::build_file(
        false,
        &[(".text", 0x1000, test_image::CODE, code)],
        &[],
        0x1000,
    ))
    .unwrap();
    let checkpoint = Checkpoint::never();
    let mut budget = Budget::for_image(&image);
    let work = Rc::new(Work::new());
    let mut e = engine(&image, &mut budget, &checkpoint, work.clone());
    e.nodes.insert(
        0x1000,
        Node {
            accepted: true,
            ..Node::default()
        },
    );
    let mut known = Vec::new();
    for k in 0..TARGETS {
        e.nodes.insert(
            target(k),
            Node {
                accepted: true,
                ..Node::default()
            },
        );
        known.push(e.nodes.id(target(k)).unwrap());
    }
    assert!(
        e.support
            .sync(&[], &e.nodes, &mut e.stride, &BTreeSet::new())
    );
    for k in 0..TARGETS {
        if k == 0 {
            for n in 0..ROOTS {
                let site = 0x10_0000 + n * 4;
                e.table_slots.insert(site);
                e.root_proposals.push(Root {
                    target: target(k),
                    site,
                    ..Root::review(0, 0)
                });
            }
        }
        let site = 0x20_0000 + k * 4;
        e.cxx_slots.insert(site, (0x3000, target(k)));
        e.root_proposals.push(Root {
            target: target(k),
            site,
            ..Root::review(0, 0)
        });
    }
    e.root_proposals
        .sort_unstable_by_key(|p| (p.target, p.site, p.forwarded()));
    let before = work.relations.get();
    e.walk(0x1000, &views::IdSet::of(&known));
    let used = work.relations.get() - before;
    assert!(!work.cut.get());
    assert!(
        !e.bodies.stops(0),
        "every start lost its boundary, so no stop is remembered"
    );
    eprintln!("{STOPS} stops over {CALLS} proposals and {ROOTS} roots: {used} relation visits");
    assert!(
        used <= 4 * u64::from(STOPS + ROOTS + CALLS),
        "{STOPS} stops cost {used} relation visits over {CALLS} unindexed proposals and {ROOTS} refused roots"
    );
}

/// X86-H9: a round's rescan of a body that holds a tail stop reads its stop
/// rows, not every row: one owner of `ROWS` instructions ends in one
/// five-byte `jmp` to a known start with an admissible root proposal (the
/// boundary holds, so the stop is remembered), and `ROUNDS` rescans cost a
/// few units each. Before the fix each rescan read every row of the body.
#[test]
fn x86_h9_rescanning_a_stopped_body_costs_its_stops_not_its_rows() {
    const ROWS: u32 = 4000;
    const ROUNDS: u64 = 50;
    let target = 0x9000u32;
    let mut code = vec![0xc3u8; 0x9000];
    code[..ROWS as usize].fill(0x90);
    let at = 0x1000 + ROWS;
    let rel = target.wrapping_sub(at + 5).to_le_bytes();
    code[ROWS as usize..ROWS as usize + 5].copy_from_slice(&[0xe9, rel[0], rel[1], rel[2], rel[3]]);
    let image = PeImage::load(&test_image::build_file(
        false,
        &[(".text", 0x1000, test_image::CODE, code)],
        &[],
        0x1000,
    ))
    .unwrap();
    let checkpoint = Checkpoint::never();
    let mut budget = Budget::for_image(&image);
    let work = Rc::new(Work::new());
    let mut e = engine(&image, &mut budget, &checkpoint, work.clone());
    for start in [0x1000, target] {
        e.nodes.insert(
            start,
            Node {
                accepted: true,
                ..Node::default()
            },
        );
    }
    e.root_proposals.push(Root {
        target,
        site: 0x20_0000,
        meta: Root::ADMISSIBLE,
    });
    assert!(
        e.support
            .sync(&[], &e.nodes, &mut e.stride, &BTreeSet::new())
    );
    let known = [e.nodes.id(target).unwrap()];
    e.walk(0x1000, &views::IdSet::of(&known));
    let owner = e.nodes.id(0x1000).unwrap();
    assert!(
        e.bodies.stops(owner),
        "the stop at a root-proposed start is remembered"
    );
    let before = work.relations.get();
    for _ in 0..ROUNDS {
        let mut pending = Vec::new();
        e.schedule_lost_tails(&mut pending);
        assert!(pending.is_empty(), "the boundary holds");
    }
    let used = work.relations.get() - before;
    assert!(!work.cut.get());
    eprintln!("{ROUNDS} rescans of a body of {ROWS} rows: {used} relation visits");
    assert!(
        used <= 8 * ROUNDS,
        "{ROUNDS} rescans of one stop in a body of {ROWS} rows cost {used} relation visits"
    );
}

/// Review3 I-B: R9 can mark a proposal invalid at its walk's end after a
/// check during the walk counted it; the mark takes it off the count, so a
/// later check at the same start finds the boundary lost, as a scan of the
/// statuses would.
#[test]
fn review3_an_r9_invalid_mark_takes_a_counted_proposal_off() {
    let image = image();
    let checkpoint = Checkpoint::never();
    let mut budget = Budget::for_image(&image);
    let mut e = engine(&image, &mut budget, &checkpoint, Rc::new(Work::new()));
    for at in [0x1000, 0x1200] {
        e.nodes.insert(
            at,
            Node {
                accepted: true,
                ..Node::default()
            },
        );
    }
    assert!(
        e.support
            .sync(&[], &e.nodes, &mut e.stride, &BTreeSet::new())
    );
    e.cxx_slots.insert(0x3100, (0x3000, 0x1200));
    e.root_proposals.push(Root::review(0x1200, 0x3100));
    e.proposals.push(Proposal {
        owner_id: e.nodes.id(0x1000).unwrap() as u32,
        target_id: e.nodes.id(0x1200).unwrap() as u32,
        site: 0x1005,
        ..Proposal::default()
    });
    assert!(e.unified_tail_boundary(0x1200), "counted while admissible");
    let mut r9 = R9Events::default();
    r9.violations.push((0x1010, 0, 1));
    assert!(r9.finish(
        &mut e.proposals,
        &mut e.stride,
        e.tail_memo.get_mut(),
        &e.nodes
    ));
    assert!(e.proposals[0].invalid());
    assert!(
        !e.unified_tail_boundary(0x1200),
        "an invalid proposal holds no boundary"
    );
}

/// Review3 I-B: a cut walk's proposals are marked cut at its end; one that a
/// check during that walk counted is taken off the count. Owner `0x1000` is
/// `call 0x1200; jmp 0x1300`: the stop check at `0x1300` reads the call's
/// proposal and counts it at `0x1200`. Cut at its end (an injected
/// `ProposalsAfterWalk`), the walk leaves no count; uncut, it leaves one. A
/// cut makes every later check answer true, so the count is read directly.
#[test]
fn review3_a_cut_walk_takes_its_counted_proposals_off() {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            INJECT_INVARIANT.with(|slot| slot.set(None));
            INVARIANT_FIRED.with(|slot| slot.set(false));
        }
    }
    let mut code = vec![0xc3; 0x1000];
    code[..5].copy_from_slice(&[0xe8, 0xfb, 0x01, 0, 0]);
    code[5..10].copy_from_slice(&[0xe9, 0xf6, 0x02, 0, 0]);
    let image = PeImage::load(&test_image::build_file(
        false,
        &[(".text", 0x1000, test_image::CODE, code)],
        &[],
        0x1000,
    ))
    .unwrap();
    for cut in [false, true] {
        let checkpoint = Checkpoint::never();
        let mut budget = Budget::for_image(&image);
        let mut e = engine(&image, &mut budget, &checkpoint, Rc::new(Work::new()));
        for at in [0x1000, 0x1200, 0x1300] {
            e.nodes.insert(
                at,
                Node {
                    accepted: true,
                    ..Node::default()
                },
            );
        }
        assert!(
            e.support
                .sync(&[], &e.nodes, &mut e.stride, &BTreeSet::new())
        );
        for (target, site) in [(0x1200, 0x3100), (0x1300, 0x3104)] {
            e.cxx_slots.insert(site, (0x3000, target));
            e.root_proposals.push(Root::review(target, site));
        }
        let known = views::IdSet::of(&[e.nodes.id(0x1200).unwrap(), e.nodes.id(0x1300).unwrap()]);
        let _reset = Reset;
        if cut {
            INJECT_INVARIANT.with(|slot| slot.set(Some((Invariant::ProposalsAfterWalk, 0))));
        }
        e.walk(0x1000, &known);
        assert_eq!(e.proposals.len(), 1);
        assert_eq!(e.work.cut.get(), cut);
        assert_eq!(e.proposals[0].cut(), cut);
        let count = e.tail_memo.borrow().pending.get(&0x1200).copied();
        assert_eq!(
            count,
            (!cut).then_some(1),
            "the call counts only while its walk stands (cut: {cut})"
        );
    }
}

/// Review3 m2: the scan of the unindexed proposals and a remembered verdict
/// each poll and charge, as the root scan does: a cancel or a spent
/// allowance there answers that the boundary holds.
#[test]
fn review3_the_unindexed_scan_and_a_remembered_verdict_poll_and_charge() {
    // (roots, proposals, allowance, cancel at poll, checks).
    type Case = (u32, u32, Option<u64>, Option<u64>, usize);
    let cases: [Case; 3] = [
        (1, 3, None, Some(1), 1),
        (1, 3, Some(1), None, 1),
        (4, 0, None, Some(0), 2),
    ];
    for (roots, proposals, limit, cancel, checks) in cases {
        let image = image();
        let polls = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let seen = polls.clone();
        let armed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let gate = armed.clone();
        let probe: crate::cancel::CancelProbe = std::sync::Arc::new(move || {
            gate.load(std::sync::atomic::Ordering::SeqCst)
                && cancel
                    .is_some_and(|at| seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= at)
        });
        let checkpoint = Checkpoint::new(Some(&probe));
        let mut budget = Budget::for_image(&image);
        let mut e = engine(&image, &mut budget, &checkpoint, Rc::new(Work::new()));
        for at in [0x1000, 0x1200] {
            e.nodes.insert(at, Node::default());
        }
        assert!(
            e.support
                .sync(&[], &e.nodes, &mut e.stride, &BTreeSet::new())
        );
        for n in 0..roots {
            e.cxx_slots.insert(0x3100 + 4 * n, (0x3000, 0x1200));
            e.root_proposals.push(Root::review(0x1200, 0x3100 + 4 * n));
        }
        let owner = e.nodes.id(0x1000).unwrap() as u32;
        for _ in 0..proposals {
            e.proposals.push(Proposal {
                owner_id: owner,
                target_id: owner,
                ..Proposal::default()
            });
        }
        for _ in 1..checks {
            assert!(!e.unified_tail_boundary(0x1200), "lost, and remembered");
        }
        let work = Rc::new(Work {
            relation_limit: limit.unwrap_or(u64::MAX),
            ..Work::new()
        });
        e.work = work.clone();
        armed.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(
            e.unified_tail_boundary(0x1200),
            "a stop inside the scan answers that the boundary holds ({roots} roots, {proposals} proposals)"
        );
        if cancel.is_some() {
            assert!(checkpoint.was_cancelled());
        } else {
            assert!(work.relation_cut.get());
        }
    }
}

/// Review3 I-A: no check reads more than the scan it replaces. With the
/// round's first unindexed proposal admissible at the refused start, one
/// check costs its root and that proposal, not the round's other proposals.
#[test]
fn review3_a_check_stops_at_the_first_admissible_proposal_at_its_start() {
    let image = image();
    let checkpoint = Checkpoint::never();
    let mut budget = Budget::for_image(&image);
    let work = Rc::new(Work::new());
    let mut e = engine(&image, &mut budget, &checkpoint, work.clone());
    for at in [0x1000, 0x1200] {
        e.nodes.insert(at, Node::default());
    }
    assert!(
        e.support
            .sync(&[], &e.nodes, &mut e.stride, &BTreeSet::new())
    );
    e.cxx_slots.insert(0x3100, (0x3000, 0x1200));
    e.root_proposals.push(Root::review(0x1200, 0x3100));
    let owner = e.nodes.id(0x1000).unwrap() as u32;
    let target = e.nodes.id(0x1200).unwrap() as u32;
    for n in 0..2000 {
        e.proposals.push(Proposal {
            owner_id: owner,
            target_id: if n == 0 { target } else { owner },
            ..Proposal::default()
        });
    }
    let before = work.relations.get();
    assert!(e.unified_tail_boundary(0x1200));
    assert_eq!(
        work.relations.get() - before,
        2,
        "one root and one proposal"
    );
}
