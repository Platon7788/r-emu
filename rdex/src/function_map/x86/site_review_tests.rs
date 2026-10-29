use super::*;

#[test]
#[should_panic(expected = "independent judgement did not complete")]
fn reference_cut_cannot_silently_skip_a_completed_judgement() {
    let image = image();
    let checkpoint = Checkpoint::never();
    let mut budget = Budget::for_image(&image);
    let e = engine(&image, &mut budget, &checkpoint, Rc::new(Work::new()));
    let mut reference_budget = Budget::for_image(&image);
    let reference = e.fork(&mut reference_budget);
    reference.work.cut.set(true);
    validation::compare(&e, &reference, &[], &[]);
}

#[test]
fn cut_reference_detects_each_changed_published_decision() {
    let image = image();
    let checkpoint = Checkpoint::never();
    let mut budget = Budget::for_image(&image);
    let mut e = engine(&image, &mut budget, &checkpoint, Rc::new(Work::new()));
    let expected = Node {
        table: true,
        accepted: true,
        call: true,
        viable: true,
        ..Node::default()
    };
    e.nodes.insert(0x1200, expected.clone());
    e.remember_reference_decisions();
    e.work.cut.set(true);
    let cut = validation::s3::CutState::new(&e, &[]);
    cut.check(&e);
    for field in 0..5 {
        let mut changed = expected.clone();
        match field {
            0 => changed.accepted = false,
            1 => changed.reason = Some(Reason::NotJudged),
            2 => changed.rule = Some(Rule::R7),
            3 => changed.call = false,
            _ => changed.viable = false,
        }
        *e.nodes.get_mut(&0x1200).unwrap() = changed;
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cut.check(&e))).is_err(),
            "cut decision field {field} was not checked"
        );
    }
}

#[test]
fn site_reference_winning_observation_excludes_later_lower_site() {
    let image = image();
    let checkpoint = Checkpoint::never();
    let mut budget = Budget::for_image(&image);
    let mut e = engine(&image, &mut budget, &checkpoint, Rc::new(Work::new()));
    e.nodes.insert(
        0x1100,
        Node {
            accepted: true,
            table: true,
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
    e.first_sites.resize(2, [u32::MAX; 3]);
    let owner_id = e.nodes.id(0x1100).unwrap() as u32;
    let target_id = e.nodes.id(0x1200).unwrap() as u32;
    e.proposals.push(Proposal {
        owner_id,
        target_id,
        site: 0x1180,
        ..Proposal::default()
    });
    e.support
        .sync(&e.proposals, &e.nodes, &mut e.stride, &e.table_slots);
    e.reference_sources(0);
    e.refresh_owned_sources(0);
    e.nodes.get_mut(&0x1200).unwrap().accepted = false;
    e.proposals.push(Proposal {
        owner_id,
        target_id,
        site: 0x1110,
        ..Proposal::default()
    });
    // Phase 1 sees the appended proposal but does not republish this refused target.
    e.reference_sources(1);
    e.refresh_owned_sources(1);
    e.compare_source_sites();
    assert_eq!(e.source_prefix[0], 1);
    assert_eq!(e.source_prefix[1], 2);
    let old = e.source_prefix[0];
    // Runtime mutation: use the latest prefix rather than the winning one.
    e.source_prefix[0] = e.source_prefix[1];
    let caught =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| e.compare_source_sites()));
    e.source_prefix[0] = old;
    assert!(
        caught.is_err(),
        "the independent eager reference must detect the latest-prefix mutation"
    );
}
