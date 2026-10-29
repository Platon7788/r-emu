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
