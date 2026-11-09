//! S3-P2 generated reach witnesses. Every case varies live RVAs, not padding.
use super::*;
// The frozen laboratory the frozen S3 lab's tests compare with: since
// X86-FINALLY the shadow (`oracle`) is the revision `x86_recall_fin.rs`, so
// the frozen file is included here unchanged, with its historical tests.
#[path = "../../../examples/funcpeval/x86_recall.rs"]
#[allow(
    dead_code,
    clippy::single_element_loop,
    clippy::useless_vec,
    clippy::int_plus_one,
    clippy::duplicate_mod,
    reason = "The frozen laboratory and its tests, included unchanged for the frozen S3 lab's tests"
)]
#[cfg(not(feature = "serde"))]
#[rustfmt::skip]
mod x86_recall;
#[path = "../../../examples/funcpeval/x86_recall_s3.rs"]
#[allow(
    dead_code,
    clippy::single_element_loop,
    clippy::useless_vec,
    clippy::int_plus_one,
    clippy::duplicate_mod,
    reason = "The frozen S3 lab and its tests, included unchanged as the decision oracle; the instrumented copy (`oracle`) loads the same lab modules"
)]
#[cfg(not(feature = "serde"))]
#[rustfmt::skip]
mod frozen_s3;

fn generated(mut case: impl FnMut(u32) -> (Fixture, bool)) {
    let mut images = BTreeSet::new();
    let mut reaches = 0;
    for n in 0..51 {
        let (f, reached) = case(n);
        assert!(images.insert(f.file(true)), "duplicate generated image {n}");
        assert!(reached, "missing reach on image {n}");
        reaches += usize::from(reached);
    }
    assert_eq!((images.len(), reaches), (51, 51));
    eprintln!("distinct images={}, reached={reaches}", images.len());
}

// Removing data-root proposals must kill all 51 witnesses.
#[test]
fn generated_relocated_pointer_reaches() {
    generated(|n| {
        let mut f = Fixture::new();
        let target = 0x1200 + n * 4;
        let site = 0x3100 + n * 4;
        f.put(0x1000, &[0xc3]);
        f.put(target, &[0xc3]);
        f.ptr(site, target);
        let out = f.run(&[0x1000]);
        let reached = out
            .accepted
            .contains(&(target, Evidence::RelocatedPointer { site }));
        (f, reached)
    });
}

// Removing immediate extraction must kill all 51 witnesses.
#[test]
fn generated_code_immediate_reaches() {
    generated(|n| {
        let mut f = Fixture::new();
        let target = 0x1200 + n * 4;
        let at = 0x1000 + n;
        for nop in 0x1000..at {
            f.put(nop, &[0x90]);
        }
        f.push(at, target);
        f.put(at + 5, &[0xc3]);
        f.put(target, &[0xc3]);
        let out = f.run(&[0x1000]);
        let reached = out
            .accepted
            .contains(&(target, Evidence::CodeImmediate { site: at + 1 }));
        (f, reached)
    });
}

// Dropping thunk inheritance or admitting R3 must kill these witnesses.
#[test]
fn generated_jump_thunk_target_reaches() {
    generated(|n| {
        let mut f = Fixture::new();
        let thunk = 0x1200 + n * 5;
        let target = 0x1600 + n * 4;
        f.branch(0x1000, 0xe8, thunk);
        f.put(0x1005, &[0xc3]);
        f.branch(thunk, 0xe9, target);
        f.put(target, &[0xc3]);
        let out = f.run(&[0x1000]);
        let reached = reason(&out, thunk) == Some(Reason::JumpThunkTarget { target })
            && out
                .accepted
                .contains(&(target, Evidence::JumpThunkTarget { site: 0x1000 }));
        (f, reached)
    });
}

// Pre-pass: the metadata scan reads this FuncInfo before any walk, so the
// registration's walk in round two meets slots that were known from round one.
#[test]
fn generated_late_registration_with_precollected_slots_reaches() {
    generated(|n| {
        let mut f = Fixture::cxx();
        let target = 0x1600 + n * 4;
        f.branch(0x1000, 0xe8, 0x1100);
        f.put(0x1005, &[0xc3]);
        f.branch(0x1400, 0xe8, target);
        f.put(0x1405, &[0xc3]);
        f.put(target, &[0xc3]);
        let (out, rounds) = validation::capture(|| f.run(&[0x1000]));
        let reached = rounds.len() >= 2
            && reason(&out, 0x1400) == Some(Reason::ScopeFunclet { owner: 0x3000 })
            && out
                .accepted
                .contains(&(target, Evidence::DirectCall { site: 0x1400 }));
        (f, reached)
    });
}

// Ignoring the origin slot on a forwarded root admits the destination.
#[test]
fn generated_forwarded_slot_refusal_reaches() {
    generated(|n| {
        let mut f = Fixture::cxx();
        let target = 0x1600 + n * 4;
        f.branch(0x1400, 0xe9, target);
        f.put(target, &[0xc3]);
        let out = f.run(&[0x1000, 0x1100]);
        let reached = reason(&out, target) == Some(Reason::ProposerDemoted { proposer: 0x1400 })
            && !accepted(&out).contains(&target);
        (f, reached)
    });
}

/// Match the frozen oracle's scan seam: delay this valid read-only table
/// until the registration is walked, without changing anchored decisions.
fn late_cxx(action: u32) -> Fixture {
    let mut f = Fixture::cxx();
    f.branch(0x1000, 0xe8, 0x1100);
    f.put(0x1005, &[0xc3]);
    f.ptr(0x3034, action);
    f.put(action, &[0xc3]);
    f
}

fn run_late(f: &Fixture) -> Output {
    run_late_roots(f, &[0x1000])
}

fn run_late_roots(f: &Fixture, roots: &[u32]) -> Output {
    let image = f.image(true);
    let mut work = Work::for_image(&image, Budget::for_image(&image).byte_limit);
    work.cxx_scan_skip = Some(0x3000);
    discover_with_work(
        &image,
        &roots.iter().copied().collect(),
        &mut Budget::for_image(&image),
        &Checkpoint::never(),
        false,
        Rc::new(work),
        0,
    )
}

fn assert_oracle_rounds(rounds: &[validation::RoundTrace], expected: &oracle::ResultSet) {
    let mut states: BTreeMap<_, _> = expected
        .initial_state
        .iter()
        .map(|s| (s["rva"].as_u64().unwrap() as u32, s.clone()))
        .collect();
    assert_eq!(rounds.len(), expected.round_state.len());
    for (actual, wanted) in rounds.iter().zip(&expected.round_state) {
        for flip in wanted["flips"].as_array().unwrap() {
            states.insert(flip["rva"].as_u64().unwrap() as u32, flip["new"].clone());
        }
        assert_eq!(actual.nodes.len(), states.len());
        for (&at, node) in &actual.nodes {
            let reason = node.reason.map(|r| {
                format!("{r:?}")
                    .replace(" { owner: ", "(")
                    .replace(" { proposer: ", "(")
                    .replace(" { instruction: ", "(")
                    .replace(" { target: ", "(")
                    .replace(" { iat_rva: ", "(")
                    .replace(" { at: ", "(")
                    .replace(" }", ")")
            });
            let state = &states[&at];
            assert_eq!(
                serde_json::json!([node.accepted, node.viable, node.call, reason]),
                serde_json::json!([
                    state["accepted"],
                    state["viable"],
                    state["call_like"],
                    state["reason"]
                ]),
                "oracle round {} RVA {at:#x}",
                actual.round
            );
        }
        assert_eq!(
            serde_json::json!(actual.pending),
            wanted["pending"],
            "oracle pending round {}",
            actual.round
        );
    }
}

#[test]
fn invalid_tail_target_does_not_invent_a_remembered_stop() {
    let mut f = late_cxx(0x1400);
    f.branch(0x1000, 0xe8, 0x1800);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0x90]);
    f.branch(0x1201, 0xe9, 0x1600);
    f.branch(0x1400, 0xe9, 0x1600);
    f.put(0x1600, &[0x66; 15]);
    f.push(0x1800, 0x1700);
    f.put(0x1805, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
    f.branch(0x1705, 0xe9, 0x1f00);
    f.put(0x1f00, &[0xc3]);
    let roots = &[0x1000, 0x1200];
    let (out, rounds) = validation::capture(|| run_late_roots(&f, roots));
    let image = f.image(true);
    let mut variant = oracle::variants()
        .into_iter()
        .find(|v| v.name == "nocf-k")
        .unwrap();
    variant.cxx_scan_skip = Some(0x3000);
    let expected = oracle::run(&image, &seeds(&image, roots), variant, &mut || false).unwrap();
    assert_eq!(decisions(&out), lab_decisions(&expected));
    for round in &rounds {
        let next = expected
            .round_state
            .get(round.round)
            .map(|r| r["new_walks"].clone())
            .unwrap_or_else(|| serde_json::json!([]));
        assert_eq!(
            serde_json::json!(round.pending),
            next,
            "remembered stops round {}",
            round.round
        );
    }
}
// A late slot (no restart, no pre-pass reads it): the pointer root that
// round one accepted is refused once the registration's walk records the
// slot. Ignoring anchored slots for pointer roots kills every witness.
#[test]
fn generated_late_anchored_slot_withdraws_an_accepted_pointer_root() {
    let mut withdrawn = 0;
    generated(|n| {
        let action = 0x1400 + n * 4;
        let f = late_cxx(action);
        let (out, rounds) = validation::capture(|| run_late(&f));
        let early = rounds
            .first()
            .and_then(|r| r.nodes.get(&action))
            .is_some_and(|node| node.accepted);
        let late = reason(&out, action) == Some(Reason::ScopeFunclet { owner: 0x3000 })
            && !accepted(&out).contains(&action);
        withdrawn += usize::from(early && late);
        (f, early && late)
    });
    assert_eq!(withdrawn, 51);
}

// Tail-boundary loss: a start known at the round's start stops being a
// tail boundary once a walk earlier in that round refuses its only (slot)
// support, so the jumping walk continues through it and proposes its call.
// Keeping every snapshot start a boundary kills every witness.
#[test]
fn generated_tail_boundary_loss_reaches() {
    let mut continued = 0;
    generated(|n| {
        let action = 0x1400 + n * 4;
        let body = 0x1600 + n * 4;
        let callee = 0x1c00 + n * 4;
        let mut f = late_cxx(action);
        // The registration owner follows the jumping owner in RVA order.
        // Otherwise its owned funclet walk masks the lost tail ownership.
        f.branch(0x1000, 0xe8, 0x1800);
        f.push(0x1800, 0x1700);
        f.put(0x1805, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
        f.branch(0x1705, 0xe9, 0x1f00);
        f.put(0x1f00, &[0xc3]);
        f.branch(0x1005, 0xe8, 0x1200);
        f.put(0x100a, &[0xc3]);
        f.put(0x1200, &[0x90]);
        f.branch(0x1201, 0xe9, body);
        f.branch(action, 0xe9, body);
        f.branch(body, 0xe8, callee);
        f.put(body + 5, &[0xc3]);
        f.put(callee, &[0xc3]);
        let (out, rounds) = validation::capture(|| run_late(&f));
        let image = f.image(true);
        let mut variant = oracle::variants()
            .into_iter()
            .find(|v| v.name == "nocf-k")
            .unwrap();
        variant.cxx_scan_skip = Some(0x3000);
        let expected =
            oracle::run(&image, &seeds(&image, &[0x1000]), variant, &mut || false).unwrap();
        assert_eq!(decisions(&out), lab_decisions(&expected));
        assert_oracle_rounds(&rounds, &expected);
        #[cfg(not(feature = "serde"))]
        {
            let mut variant = frozen_s3::variants()
                .into_iter()
                .find(|v| v.name == "R-inh-sb-ehu")
                .unwrap();
            variant.cxx_scan_skip = Some(0x3000);
            let frozen =
                frozen_s3::run(&image, &seeds(&image, &[0x1000]), variant, &mut || false).unwrap();
            assert_eq!(accepted(&out), frozen.accepted.keys().copied().collect());
            let mut states = BTreeMap::from([(
                0x1000u32,
                serde_json::json!({"accepted":true,"viable":false,"call_like":false,"reason":null}),
            )]);
            states.insert(action, serde_json::json!({"accepted":false,"viable":false,"call_like":false,"reason":format!("JumpThunkTarget({body})")}));
            assert_eq!(rounds.len(), frozen.round_state.len());
            for (actual, expected) in rounds.iter().zip(&frozen.round_state) {
                for flip in expected["flips"].as_array().unwrap() {
                    states.insert(flip["rva"].as_u64().unwrap() as u32, flip["new"].clone());
                }
                assert_eq!(actual.nodes.len(), states.len());
                for (&at, node) in &actual.nodes {
                    let reason = node.reason.map(|r| {
                        format!("{r:?}")
                            .replace(" { owner: ", "(")
                            .replace(" { proposer: ", "(")
                            .replace(" { target: ", "(")
                            .replace(" }", ")")
                    });
                    let state = &states[&at];
                    assert_eq!(
                        serde_json::json!([node.accepted, node.viable, node.call, reason]),
                        serde_json::json!([
                            state["accepted"],
                            state["viable"],
                            state["call_like"],
                            state["reason"]
                        ]),
                        "frozen round {} RVA {at:#x}",
                        actual.round
                    );
                }
                let pending = frozen
                    .round_state
                    .get(actual.round)
                    .map(|r| r["new_walks"].clone())
                    .unwrap_or_else(|| serde_json::json!([]));
                assert_eq!(
                    serde_json::json!(actual.pending),
                    pending,
                    "frozen pending round {}",
                    actual.round
                );
            }
        }
        let known = rounds
            .first()
            .and_then(|r| r.nodes.get(&body))
            .is_some_and(|node| node.accepted);
        let through = rounds.iter().any(|r| {
            r.rows
                .get(&0x1200)
                .is_some_and(|rows| rows.iter().any(|&(at, _)| at == body))
                && r.proposals
                    .iter()
                    .any(|&(owner, target, _)| owner == 0x1200 && target == callee)
        });
        let refused = reason(&out, action) == Some(Reason::ScopeFunclet { owner: 0x3000 });
        let reached = known && through && refused;
        if !reached {
            eprintln!(
                "tail witness {n}: known={known} through={through} reason={:?} rounds={:?}",
                reason(&out, action),
                rounds
                    .iter()
                    .map(|r| (r.round, r.rows.get(&0x1200).cloned(), r.pending.clone()))
                    .collect::<Vec<_>>()
            );
        }
        continued += usize::from(reached);
        (f, reached)
    });
    assert_eq!(continued, 51);
}

// F4: cmp bounds one entry; the adjacent pointer is still consumed today.
#[test]
fn generated_f4_adjacent_pointer_overread_reaches() {
    generated(|n| {
        let mut f = Fixture::new();
        let adjacent = 0x1600 + n * 4;
        f.put(0x1000, &[0x83, 0xf8, 0, 0x77, 7, 0xff, 0x24, 0x85]);
        f.ptr(0x1008, 0x3100);
        f.put(0x100c, &[0xc3]);
        f.ptr(0x3100, 0x1400);
        f.ptr(0x3104, adjacent);
        f.put(0x1400, &[0xc3]);
        f.put(adjacent, &[0xc3]);
        let out = f.run(&[0x1000]);
        let reached =
            reason(&out, adjacent) == Some(Reason::Data) && !accepted(&out).contains(&adjacent);
        (f, reached)
    });
}

/// Review (final) M4: `oracle` is the build.rs copy of the lab with its
/// `// s3:` instrumentation; the frozen file itself is compared where it
/// compiles (without `serde`, as in the gate's test step).
#[test]
fn late_slot_decisions_equal_the_instrumented_and_frozen_s3_oracles() {
    let f = late_cxx(0x1400);
    let image = f.image(true);
    let mut variant = oracle::variants()
        .into_iter()
        .find(|v| v.name == "nocf-k")
        .unwrap();
    variant.cxx_scan_skip = Some(0x3000);
    let r = oracle::run(&image, &seeds(&image, &[0x1000]), variant, &mut || false).unwrap();
    let (out, rounds) = validation::capture(|| run_late(&f));
    assert_eq!(decisions(&out), lab_decisions(&r));
    #[cfg(not(feature = "serde"))]
    {
        let mut variant = frozen_s3::variants()
            .into_iter()
            .find(|v| v.name == "R-inh-sb-ehu")
            .unwrap();
        variant.cxx_scan_skip = Some(0x3000);
        let frozen =
            frozen_s3::run(&image, &seeds(&image, &[0x1000]), variant, &mut || false).unwrap();
        assert_eq!(accepted(&out), frozen.accepted.keys().copied().collect());
        assert_frozen_rounds(&rounds, &frozen);
    }
    #[cfg(feature = "serde")]
    let _ = rounds;
}

/// Review (final) M5: a start that is both an EH4 handler and the target of
/// relocated roots, one of them in a C++ action slot that is recorded late.
/// The literal M5 order (an EH4 key learned after its root) cannot occur in
/// either engine: both read every EH4 table before any root (production's
/// `facts` and the lab's `eh4_tables` run before `relocated`; production
/// checks `Invariant::Eh4Fixed` every round). Nor can the EH4 branch of
/// `root_refusal` decide a walk-time stop: an EH4 key is a funclet, never a
/// known start, so the owner's `jmp` to it is walked through, with or
/// without the table. Both cases equal both lab copies.
#[test]
fn m5_an_eh4_handler_with_a_late_slot_refused_root_equals_the_frozen_lab() {
    let action = 0x1400;
    let body = 0x1600;
    let callee = 0x1c00;
    let mut stops = Vec::new();
    for eh4 in [false, true] {
        let mut f = late_cxx(action);
        f.branch(0x1000, 0xe8, 0x1800);
        f.push(0x1800, 0x1700);
        f.put(0x1805, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
        f.branch(0x1705, 0xe9, 0x1f00);
        f.put(0x1f00, &[0xc3]);
        f.branch(0x1005, 0xe8, 0x1200);
        f.put(0x100a, &[0xc3]);
        f.put(0x1200, &[0x90]);
        f.branch(0x1201, 0xe9, action);
        f.branch(action, 0xe9, body);
        f.branch(body, 0xe8, callee);
        f.put(body + 5, &[0xc3]);
        f.put(callee, &[0xc3]);
        if eh4 {
            // An EH4 scope table at 0x3200 whose one record's handler is
            // `action`, referenced by a code immediate no walk reaches.
            f.push(0x1e00, 0x3200);
            f.word(0x3210, 0xffff_fffe);
            f.ptr(0x3218, action);
        }
        stops.push(m5_case(&f, action));
    }
    eprintln!("m5: (stop at {action:#x}, reason) without EH4, with EH4: {stops:?}");
    assert_eq!(
        stops,
        [
            (false, Some(Reason::ScopeFunclet { owner: 0x3000 })),
            (false, Some(Reason::ScopeFunclet { owner: 0x3200 }))
        ]
    );
}

fn m5_case(f: &Fixture, action: u32) -> (bool, Option<Reason>) {
    let (out, rounds) = validation::capture(|| run_late(f));
    let image = f.image(true);
    let mut variant = oracle::variants()
        .into_iter()
        .find(|v| v.name == "nocf-k")
        .unwrap();
    variant.cxx_scan_skip = Some(0x3000);
    let expected = oracle::run(&image, &seeds(&image, &[0x1000]), variant, &mut || false).unwrap();
    assert_eq!(decisions(&out), lab_decisions(&expected));
    assert_oracle_rounds(&rounds, &expected);
    #[cfg(not(feature = "serde"))]
    {
        let mut variant = frozen_s3::variants()
            .into_iter()
            .find(|v| v.name == "R-inh-sb-ehu")
            .unwrap();
        variant.cxx_scan_skip = Some(0x3000);
        let frozen =
            frozen_s3::run(&image, &seeds(&image, &[0x1000]), variant, &mut || false).unwrap();
        // `assert_frozen_rounds` learns a node's state only from the frozen
        // flips, and `action` never flips: its EH4 reason is set before round
        // one. The instrumented copy above compares every state; here the
        // frozen file's accepted set and each round's queued walks.
        assert_eq!(accepted(&out), frozen.accepted.keys().copied().collect());
        assert_eq!(rounds.len(), frozen.round_state.len());
        for actual in &rounds {
            let pending = frozen
                .round_state
                .get(actual.round)
                .map(|r| r["new_walks"].clone())
                .unwrap_or_else(|| serde_json::json!([]));
            assert_eq!(
                serde_json::json!(actual.pending),
                pending,
                "frozen pending round {}",
                actual.round
            );
        }
    }
    // The owner's `jmp action` is its row at 0x1201: a stop there is marked.
    let stop = rounds.iter().any(|r| {
        r.rows.get(&0x1200).is_some_and(|rows| {
            rows.iter()
                .any(|&(at, flags)| at == 0x1201 && flags & STOPPED_TAIL != 0)
        })
    });
    let walked = rounds.iter().any(|r| {
        r.rows
            .get(&0x1200)
            .is_some_and(|rows| rows.iter().any(|&(at, _)| at == action))
    });
    assert!(walked, "the owner walks through {action:#x}");
    (stop, reason(&out, action))
}

/// Review (final) M7: a mutation probe is a compile-time switch, so a shell
/// that still has `RDEX_S3P2_PROBE` set builds mutated lab tests. Every
/// ordinary run (the gate's test step included) runs this test and goes red
/// by name; the probe matrix runs single tests with `--exact`, which never
/// select it.
#[test]
fn no_s3p2_mutation_probe_is_compiled_into_this_test_build() {
    assert_eq!(
        option_env!("RDEX_S3P2_PROBE"),
        None,
        "RDEX_S3P2_PROBE was set when these tests were compiled: unset it and rebuild; only the probe matrix sets it"
    );
}

#[test]
fn m6_writable_pointer_is_not_a_root() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0xc3]);
    f.put(0x1200, &[0xc3]);
    f.ptr(WDATA, 0x1200);
    assert!(!accepted(&f.run(&[0x1000])).contains(&0x1200));
}

#[test]
fn m8_unanchored_funclet_does_not_own_calls() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0xc3]);
    f.push(0x1200, 0x3000); // Reference exists, registration is unreachable.
    f.word(0x3010, 0xffff_fffe);
    f.ptr(0x3018, 0x1400);
    f.branch(0x1400, 0xe8, 0x1600);
    f.put(0x1405, &[0xc3]);
    f.put(0x1600, &[0xc3]);
    assert!(!accepted(&f.run(&[0x1000])).contains(&0x1600));
}

#[test]
fn m5_withholding_cf_seeds_retains_guard_membership() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0xc3]);
    f.put(0x1400, &[0xc3]);
    f.put(0x1600, &[0xc3]);
    f.ptr(0x3100, 0x1600);
    f.word(0x3c00, 0x60);
    f.ptr(0x3c50, 0x3b00);
    f.word(0x3c54, 1);
    f.word(0x3c58, 0x400);
    f.word(0x3b00, 0x1400);
    let mut file = f.file(true);
    let slot = 0x58 + 0x60 + 10 * 8;
    file[slot..slot + 4].copy_from_slice(&0x3c00u32.to_le_bytes());
    file[slot + 4..slot + 8].copy_from_slice(&0x60u32.to_le_bytes());
    let image = PeImage::load(&file).unwrap();
    let mut counts = Vec::new();
    for roots in [BTreeSet::from([0x1000, 0x1400]), BTreeSet::from([0x1000])] {
        let (out, rounds) = validation::capture(|| {
            discover_metadata(
                &image,
                &roots,
                &mut Budget::for_image(&image),
                &Checkpoint::never(),
                &[],
                true,
            )
        });
        assert_eq!(reason(&out, 0x1600), Some(Reason::NotInGuardTable));
        counts.push(usize::from(
            rounds
                .last()
                .unwrap()
                .nodes
                .get(&0x1400)
                .is_some_and(|n| n.accepted),
        ));
    }
    assert_eq!(counts, [1, 0]);
    eprintln!(
        "M5 synthetic CF-only start: normal={}, withheld={}; R8 retained",
        counts[0], counts[1]
    );
}

/// X86-NOCF-D2 rule (c) restates F5: before it the EH3 handler was a
/// relocated false start; since the revision `x86_recall_nocf.rs` an EH3
/// table named by an FS:[0]-registering immediate is read, and its handler
/// is a scope funclet of that table, as an EH4 handler is.
#[test]
fn f5_eh3_finally_handler_is_a_scope_funclet() {
    let mut f = Fixture::new();
    // EH3 scope entry: enclosing level, filter (zero for finally), handler.
    f.push(0x1000, 0x3000);
    f.put(0x1005, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
    f.word(0x3000, u32::MAX);
    f.word(0x3004, 0);
    f.ptr(0x3008, 0x1400);
    f.put(0x1400, &[0xc3]);
    let out = f.run(&[0x1000]);
    assert!(!accepted(&out).contains(&0x1400), "{:?}", out.accepted);
    assert_eq!(
        reason(&out, 0x1400),
        Some(Reason::ScopeFunclet { owner: 0x3000 })
    );
}

/// The `x86_discovery` fuzz seeds, every byte generated here (design §6.4,
/// I-9: synthetic only): the four source/late-slot seeds, then the six
/// hostile shapes the design names.
fn x86_discovery_fuzz_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let mut pointer = Fixture::new();
    pointer.put(0x1000, &[0xc3]);
    pointer.ptr(0x3100, 0x1200);
    pointer.put(0x1200, &[0xc3]);
    let mut immediate = Fixture::new();
    immediate.push(0x1000, 0x1200);
    immediate.put(0x1005, &[0xc3]);
    immediate.put(0x1200, &[0xc3]);
    let mut thunk = Fixture::new();
    thunk.branch(0x1000, 0xe8, 0x1200);
    thunk.put(0x1005, &[0xc3]);
    thunk.branch(0x1200, 0xe9, 0x1400);
    thunk.put(0x1400, &[0xc3]);
    let mut late = late_cxx(0x1400);
    late.branch(0x1400, 0xe9, 0x1600);
    late.branch(0x1600, 0xe8, 0x1c00);
    late.put(0x1605, &[0xc3]);
    late.put(0x1c00, &[0xc3]);
    // A bounded `jmp [table + eax*4]` whose table in `.text` names itself,
    // its dispatcher and the jump; a second whose `.rdata` table names itself.
    let mut table = Fixture::new();
    table.branch(0x1000, 0xe8, 0x1040);
    table.branch(0x1005, 0xe8, 0x1080);
    table.put(0x100a, &[0xc3]);
    table.put(0x1040, &[0x83, 0xf8, 3, 0x77, 7, 0xff, 0x24, 0x85]);
    table.ptr(0x1048, 0x1060);
    table.put(0x104c, &[0xc3]);
    for (k, target) in [0x1060, 0x1040, 0x1045, 0x1060].into_iter().enumerate() {
        table.ptr(0x1060 + 4 * k as u32, target);
    }
    table.put(0x1080, &[0x83, 0xf8, 1, 0x77, 7, 0xff, 0x24, 0x85]);
    table.ptr(0x1088, 0x3100);
    table.put(0x108c, &[0xc3]);
    table.ptr(0x3100, 0x3100);
    table.ptr(0x3104, 0x1080);
    // An anchored EH4 scope table: record 0 is valid, records 1 and 2 name
    // each other as their enclosing level.
    let mut cycle = Fixture::new();
    cycle.push(0x1000, 0x3000);
    cycle.branch(0x1005, 0xe8, 0x1700);
    cycle.put(0x100a, &[0xc3]);
    cycle.put(0x1700, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
    cycle.word(0x3000, 0xffff_fffe);
    for (k, level) in [0xffff_fffe, 2, 1].into_iter().enumerate() {
        let at = 0x3010 + 12 * k as u32;
        cycle.word(at, level);
        cycle.ptr(at + 8, 0x1400 + 4 * k as u32);
        cycle.put(0x1400 + 4 * k as u32, &[0xc3]);
    }
    // Two anchored tables at the end of `.rdata`: one whose second record
    // and one whose sixteen-byte header run past the section.
    let mut off = Fixture::new();
    off.push(0x1000, 0x3fe4);
    off.push(0x1005, 0x3ff8);
    off.branch(0x100a, 0xe8, 0x1700);
    off.put(0x100f, &[0xc3]);
    off.put(0x1700, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
    off.word(0x3ff4, 0xffff_fffe);
    off.ptr(0x3ffc, 0x1400);
    off.put(0x1400, &[0xc3]);
    // An EH4 anchor and a C++ FuncInfo whose tables lie in `.text`.
    let mut code = Fixture::new();
    code.push(0x1000, 0x1800);
    code.branch(0x1005, 0xe8, 0x1600);
    code.branch(0x100a, 0xe8, 0x1100);
    code.put(0x100f, &[0xc3]);
    code.put(0x1600, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
    code.push(0x1100, 0x1200);
    code.put(0x1105, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
    code.put(0x1200, &[0xb8]);
    code.ptr(0x1201, 0x1900);
    code.branch(0x1205, 0xe9, 0x1300);
    code.put(0x1300, &[0xc3]);
    for (at, value) in [(0x1800, 0xffff_fffe), (0x1810, 0xffff_fffe), (0x1814, 0)] {
        code.put(at, &u32::to_le_bytes(value));
    }
    code.ptr(0x1818, 0x1400);
    for (at, value) in [(0x1900, 0x1993_0522), (0x1904, 1), (0x1940, u32::MAX)] {
        code.put(at, &u32::to_le_bytes(value));
    }
    code.ptr(0x1908, 0x1940);
    code.ptr(0x1944, 0x1400);
    code.put(0x1400, &[0xc3]);
    // One MiB of `call $+5`: every call proposes the next instruction.
    let mut stream = Vec::new();
    while stream.len() < 1 << 20 {
        stream.push(0xe8);
        stream.extend([0; 4]);
    }
    stream.truncate(1 << 20);
    let data_rva = 0x1000 + (1 << 20);
    let mut data = vec![0; 0x1000];
    data[..4].copy_from_slice(&(0x1000_0004u32 + data_rva).to_le_bytes());
    let mut relocations = Vec::new();
    relocations.extend(data_rva.to_le_bytes());
    relocations.extend(12u32.to_le_bytes());
    relocations.extend([0x3000u16, 0].iter().flat_map(|s| s.to_le_bytes()));
    let reloc_rva = data_rva + 0x1000;
    let e8 = test_image::build_file(
        false,
        &[
            (".text", 0x1000, test_image::CODE, stream),
            (".rdata", data_rva, test_image::RDATA, data),
            (".reloc", reloc_rva, test_image::RDATA, relocations.clone()),
        ],
        &[(5, reloc_rva, relocations.len() as u32)],
        0x1000,
    );
    // Functions that call themselves, chained into a cycle of 64.
    let mut chain = Fixture::new();
    chain.branch(0x1000, 0xe8, 0x1000);
    chain.branch(0x1005, 0xe8, 0x1100);
    chain.put(0x100a, &[0xc3]);
    for k in 0..64u32 {
        let at = 0x1100 + 0x20 * k;
        let next = if k == 63 { 0x1100 } else { at + 0x20 };
        chain.branch(at, 0xe8, at);
        chain.branch(at + 5, 0xe8, next);
        chain.put(at + 10, &[0xc3]);
    }
    // Task X86-REVIEWFIX (adversarial review Medium 6): a small file whose
    // `.text` declares 64 MiB, almost all of it zero fill the file does not
    // hold, with calls and relocated pointers into that fill: the decode
    // work must follow the bytes present, not the declared size.
    let fill = zero_fill_code_64mib();
    vec![
        ("relocated-pointer", pointer.file(true)),
        ("code-immediate", immediate.file(true)),
        ("thunk-forward", thunk.file(true)),
        ("late-slot-chain", late.file(true)),
        ("self-referencing-jump-table", table.file(true)),
        ("cyclic-enclosing-levels", cycle.file(true)),
        ("scope-off-section", off.file(true)),
        ("anchor-table-in-code", code.file(true)),
        ("e8-stream-one-mib", e8),
        ("call-to-self-chain", chain.file(true)),
        ("zero-fill-code-64mib", fill),
        (
            "zero-fill-reentered-every-round",
            zero_fill_reentered_every_round(),
        ),
        (
            "zero-fill-reentered-by-every-root",
            zero_fill_reentered_by_every_root(),
        ),
    ]
}

/// Where the two X86-BOUNDS-M2 seeds' zero fill starts: `.text` holds
/// 0x400 bytes at 0x1000 and declares 0x1000 + [`M2_FILL_BYTES`], so from
/// here to 0x20000 it is zero fill, 61,440 two-byte `add [eax],al`s, within
/// the decode cache's unbacked allowance (65,536 entries and two per backed
/// byte), so no cache cut ends a run.
const M2_FILL: u32 = 0x2000;
const M2_FILL_BYTES: u32 = 0x1E000;

/// The `zero-fill-reentered-every-round` seed (task X86-BOUNDS-M2,
/// adversarial review C, Medium 2, the review's scenario): a file of a few
/// KB whose code declares 64 MiB, so the shared decode budget is the
/// 256 MiB ceiling. `.text` holds 40 levels, 16 bytes apart: level `k`
/// calls level `k + 1` and `M2_FILL + 2k`, then returns, so each round
/// finds one more level and one more call into the fill. Measured on
/// 9a036086: 41 rounds, 63,362 instruction visits and 129,124 decode bytes,
/// all within the bound production now states: a call into a stretch
/// already walked is not walked again in a later round, and each later round
/// decodes only the fill's call targets again (R4, under the round memo).
fn zero_fill_reentered_every_round() -> Vec<u8> {
    const LEVELS: u32 = 40;
    fn call(code: &mut [u8], site: u32, target: u32) {
        let o = (site - 0x1000) as usize;
        code[o] = 0xe8;
        code[o + 1..o + 5].copy_from_slice(&target.wrapping_sub(site + 5).to_le_bytes());
    }
    let mut code = vec![0xcc; 0x400];
    for k in 0..LEVELS {
        let at = 0x1000 + 16 * k;
        let o = (at - 0x1000) as usize;
        if k + 1 < LEVELS {
            call(&mut code, at, at + 16);
        } else {
            code[o..o + 5].copy_from_slice(&[0x90; 5]);
        }
        call(&mut code, at + 5, M2_FILL + 2 * k);
        code[o + 10] = 0xc3;
    }
    m2_fill_file(code, &[0x1000])
}

/// The `zero-fill-reentered-by-every-root` seed (task X86-BOUNDS-M2): the
/// shape that shows the gap the review named. `.text` holds a `ret` at
/// 0x1000; `.rdata` holds 1,000 relocated pointers into the fill,
/// `M2_FILL + 2k`, each a root whose walk runs through the rest of the fill
/// to `.text2`'s `ret`. Measured on 9a036086, from 8,704 bytes: 60,945,501
/// instruction visits, 245,309,406 relation visits, 60,943,503 relation
/// entries and 1.89 GB retained (40 s of a debug build for one door), where
/// production now states 2,004,480 visits for its 1,536 executable bytes
/// held, and cuts there.
fn zero_fill_reentered_by_every_root() -> Vec<u8> {
    const ROOTS: u32 = 1_000;
    let mut code = vec![0xcc; 0x400];
    code[0] = 0xc3;
    let mut pointers = vec![0x1000];
    pointers.extend((0..ROOTS).map(|k| M2_FILL + 2 * k));
    m2_fill_file(code, &pointers)
}

/// The two X86-BOUNDS-M2 seeds' file: `.text` (`code`, 0x400 bytes, over
/// the fill, see [`M2_FILL`]); `.text2` right after the fill, executable,
/// beginning with `ret` so a walk through the fill ends there, and declaring
/// 64 MiB; `.rdata` past it with a relocated pointer to each of `pointers`,
/// each with its HIGHLOW entry in `.reloc`.
fn m2_fill_file(code: Vec<u8>, pointers: &[u32]) -> Vec<u8> {
    const DECLARED: u32 = 64 << 20;
    let text2 = M2_FILL + M2_FILL_BYTES;
    let mut tail = vec![0xcc; 0x200];
    tail[0] = 0xc3;
    let data_rva = text2 + DECLARED;
    let data: Vec<u8> = pointers
        .iter()
        .flat_map(|&at| (0x1000_0000u32 + at).to_le_bytes())
        .collect();
    let mut relocations = Vec::new();
    let sites = pointers.len() as u32;
    for page in 0..sites.div_ceil(1024) {
        let first = page * 1024;
        let mut entries: Vec<u16> = (first..(first + 1024).min(sites))
            .map(|n| 0x3000 | (4 * (n - first)) as u16)
            .collect();
        if !entries.len().is_multiple_of(2) {
            entries.push(0);
        }
        relocations.extend((data_rva + 0x1000 * page).to_le_bytes());
        relocations.extend((8 + 2 * entries.len() as u32).to_le_bytes());
        relocations.extend(entries.iter().flat_map(|s| s.to_le_bytes()));
    }
    let reloc_rva = data_rva + (data.len() as u32).div_ceil(0x1000) * 0x1000;
    let mut file = test_image::build_file(
        false,
        &[
            (".text", 0x1000, test_image::CODE, code),
            (".text2", text2, test_image::CODE, tail),
            (".rdata", data_rva, test_image::RDATA, data),
            (".reloc", reloc_rva, test_image::RDATA, relocations.clone()),
        ],
        &[(5, reloc_rva, relocations.len() as u32)],
        0x1000,
    );
    // The two code sections' VirtualSize fields: the section table of a
    // PE32 image starts at 0x58 + 0xE0, 40 bytes a header, field +8.
    let table = 0x58 + 0xE0;
    file[table + 8..table + 12].copy_from_slice(&(0x1000 + M2_FILL_BYTES).to_le_bytes());
    file[table + 48..table + 52].copy_from_slice(&DECLARED.to_le_bytes());
    file
}

/// The `zero-fill-code-64mib` seed: `.text` at 0x1000 holds 0x200 bytes
/// (60 `call rel32`s, one per MiB of the fill, then `ret`) and declares
/// 64 MiB; `.rdata` past it holds 64 relocated pointers into the fill, each
/// with its HIGHLOW entry in `.reloc`.
fn zero_fill_code_64mib() -> Vec<u8> {
    const DECLARED: u32 = 64 << 20;
    let mut code = Vec::new();
    for k in 1..=60u32 {
        let at = 0x1000 + code.len() as u32;
        let target = 0x1000 + k * (1 << 20) + 0x40;
        code.push(0xe8);
        code.extend(target.wrapping_sub(at + 5).to_le_bytes());
    }
    code.push(0xc3);
    code.resize(0x200, 0xcc);
    let data_rva = 0x1000 + DECLARED;
    let mut data = Vec::new();
    for k in 0..64u32 {
        data.extend((0x1000_0000u32 + 0x1000 + k * (1 << 20) + 0x80).to_le_bytes());
    }
    let mut relocations = Vec::new();
    relocations.extend(data_rva.to_le_bytes());
    relocations.extend((8 + 2 * 64u32).to_le_bytes());
    for k in 0..64u16 {
        relocations.extend((0x3000u16 | (4 * k)).to_le_bytes());
    }
    let reloc_rva = data_rva + 0x1000;
    let mut file = test_image::build_file(
        false,
        &[
            (".text", 0x1000, test_image::CODE, code),
            (".rdata", data_rva, test_image::RDATA, data),
            (".reloc", reloc_rva, test_image::RDATA, relocations.clone()),
        ],
        &[(5, reloc_rva, relocations.len() as u32)],
        0x1000,
    );
    // `.text`'s VirtualSize: the first section header of a PE32 image
    // (optional header 0xE0 bytes at 0x58), field +8.
    let text = 0x58 + 0xE0;
    file[text + 8..text + 12].copy_from_slice(&DECLARED.to_le_bytes());
    file
}

/// The committed `x86_discovery` seeds are exactly this generator's output.
/// `RDEX_X86_DISCOVERY_SEEDS_BLESS=1` rewrites them.
#[test]
fn x86_discovery_fuzz_seeds_are_the_generators_output() {
    let home =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fuzz_seeds/x86_discovery");
    let bless = std::env::var("RDEX_X86_DISCOVERY_SEEDS_BLESS").as_deref() == Ok("1");
    let seeds = x86_discovery_fuzz_seeds();
    assert_eq!(seeds.len(), 13);
    for (name, bytes) in seeds {
        let path = home.join(name);
        if bless {
            std::fs::create_dir_all(&home).unwrap();
            std::fs::write(&path, &bytes).unwrap();
        }
        let committed = std::fs::read(&path).unwrap_or_default();
        assert!(
            committed == bytes,
            "seed {name} differs from its generator; re-bless with RDEX_X86_DISCOVERY_SEEDS_BLESS=1"
        );
    }
}
#[test]
fn m9h_late_owner_continues_through_a_known_pointer_label() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0x90]);
    f.branch(0x1201, 0xe9, 0x1400);
    f.put(0x1400, &[0xc3]);
    f.ptr(0x3100, 0x1400);
    let image = f.image(true);
    let variant = oracle::variants()
        .into_iter()
        .find(|v| v.name == "nocf-k")
        .unwrap();
    let expected = oracle::run(&image, &seeds(&image, &[0x1000]), variant, &mut || false).unwrap();
    let actual = f.run(&[0x1000]);
    eprintln!(
        "P1 known pointer: library={:?}; frozen={:?}",
        decisions(&actual),
        lab_decisions(&expected)
    );
    assert_eq!(decisions(&actual), lab_decisions(&expected));
}

/// Compare the library's round trace with the frozen S3 lab's: every node's
/// tuple after each round, and the walks each round queued. A node's state
/// before round one is the `old` side of its first flip.
#[cfg(not(feature = "serde"))]
fn assert_frozen_rounds(rounds: &[validation::RoundTrace], frozen: &frozen_s3::ResultSet) {
    let mut states = BTreeMap::new();
    for round in &frozen.round_state {
        for flip in round["flips"].as_array().unwrap() {
            let at = flip["rva"].as_u64().unwrap() as u32;
            if !flip["old"].is_null() {
                states.entry(at).or_insert_with(|| flip["old"].clone());
            }
        }
    }
    assert_eq!(rounds.len(), frozen.round_state.len());
    for (actual, expected) in rounds.iter().zip(&frozen.round_state) {
        for flip in expected["flips"].as_array().unwrap() {
            states.insert(flip["rva"].as_u64().unwrap() as u32, flip["new"].clone());
        }
        for (&at, node) in &actual.nodes {
            let reason = node.reason.map(|r| {
                format!("{r:?}")
                    .replace(" { owner: ", "(")
                    .replace(" { proposer: ", "(")
                    .replace(" { target: ", "(")
                    .replace(" }", ")")
            });
            let Some(state) = states.get(&at) else {
                assert_eq!(
                    (node.accepted, node.viable, node.call, reason),
                    (false, false, false, None),
                    "frozen round {} RVA {at:#x} unseen by the lab",
                    actual.round
                );
                continue;
            };
            assert_eq!(
                serde_json::json!([node.accepted, node.viable, node.call, reason]),
                serde_json::json!([
                    state["accepted"],
                    state["viable"],
                    state["call_like"],
                    state["reason"]
                ]),
                "frozen round {} RVA {at:#x}",
                actual.round
            );
        }
        let pending = frozen
            .round_state
            .get(actual.round)
            .map(|r| r["new_walks"].clone())
            .unwrap_or_else(|| serde_json::json!([]));
        assert_eq!(
            serde_json::json!(actual.pending),
            pending,
            "frozen pending round {}",
            actual.round
        );
    }
}

// Review Important 2: an owner whose remembered stop loses its boundary in
// the round it is refused, and which is accepted only a round later, still
// owes its replay. Owner W (`0x1080`) is forwarded from handler slot `0x306c`
// and tail-jumps to T (`0x1600`), forwarded from action slot `0x3034`. W walks
// before the registration in round two, so it stops at T; the registration's
// walk then records both slots, refusing W and T. Q, called by the
// registration, calls W in round three: W is accepted with no new slot, and
// the frozen lab (every judgement re-examines accepted owners) queues it.
// Scheduling only on a new slot never replays W: round three's queue differs.
#[test]
fn generated_owner_accepted_after_its_lost_boundary_is_replayed() {
    let mut replayed = 0;
    generated(|n| {
        let callee = 0x1c00 + n * 4;
        let q = 0x1e00 + n * 8;
        let mut f = late_cxx(0x1400);
        f.branch(0x1400, 0xe9, 0x1600);
        f.branch(0x1500, 0xe9, 0x1080);
        f.branch(0x1600, 0xe8, callee);
        f.put(0x1605, &[0xc3]);
        f.put(callee, &[0xc3]);
        f.put(0x1080, &[0x90]);
        f.branch(0x1081, 0xe9, 0x1600);
        f.branch(0x110b, 0xe8, q);
        f.put(0x1110, &[0xc3]);
        f.branch(q, 0xe8, 0x1080);
        f.put(q + 5, &[0xc3]);
        let (out, rounds) = validation::capture(|| run_late(&f));
        let image = f.image(true);
        let mut variant = oracle::variants()
            .into_iter()
            .find(|v| v.name == "nocf-k")
            .unwrap();
        variant.cxx_scan_skip = Some(0x3000);
        let expected =
            oracle::run(&image, &seeds(&image, &[0x1000]), variant, &mut || false).unwrap();
        assert_eq!(decisions(&out), lab_decisions(&expected));
        assert_oracle_rounds(&rounds, &expected);
        #[cfg(not(feature = "serde"))]
        {
            let mut variant = frozen_s3::variants()
                .into_iter()
                .find(|v| v.name == "R-inh-sb-ehu")
                .unwrap();
            variant.cxx_scan_skip = Some(0x3000);
            let frozen =
                frozen_s3::run(&image, &seeds(&image, &[0x1000]), variant, &mut || false).unwrap();
            assert_eq!(accepted(&out), frozen.accepted.keys().copied().collect());
            assert_frozen_rounds(&rounds, &frozen);
        }
        // Refused with its stop lost in round two, accepted in round three
        // with no new slot, then replayed through T in round four.
        let state = |round: usize| rounds.get(round).and_then(|r| r.nodes.get(&0x1080));
        let refused = state(1).is_some_and(|node| !node.accepted);
        let later = state(2).is_some_and(|node| node.accepted);
        let queued = rounds.get(2).is_some_and(|r| r.pending == [0x1080]);
        let through = rounds.get(3).is_some_and(|r| {
            r.rows
                .get(&0x1080)
                .is_some_and(|rows| rows.iter().any(|&(at, _)| at == 0x1600))
        });
        let reached = refused && later && queued && through;
        replayed += usize::from(reached);
        (f, reached)
    });
    assert_eq!(replayed, 51);
}

/// Each hostile seed reaches the guarded path it is named for: the table
/// follower, the EH4 reader's refusals, the walk ceiling and the round
/// ceiling, every one named in a diagnostic rather than silent.
#[test]
fn hostile_x86_discovery_seeds_reach_their_shapes() {
    let expect: BTreeMap<&str, &[(&str, &str)]> = BTreeMap::from([
        (
            "self-referencing-jump-table",
            &[("PE0370", "2 unique jump tables, 4 entry slots followed")][..],
        ),
        (
            "cyclic-enclosing-levels",
            &[("PE0371", "1 anchored EH4 table(s), 1 record(s)")][..],
        ),
        (
            "scope-off-section",
            &[
                ("PE0371", "1 anchored EH4 table(s), 1 record(s)"),
                (
                    "PE0372",
                    "table 0x3ff8, anchors Some({4101}): sixteen-byte EH4 header is outside readable section bytes",
                ),
            ][..],
        ),
        ("e8-stream-one-mib", &[("PE0370", "ceilings: walk=1,")][..]),
        (
            "call-to-self-chain",
            &[(
                "PE0375",
                "MAX_X86_PROMOTION_ROUNDS=64 reached without an unchanged round",
            )][..],
        ),
    ]);
    for (name, bytes) in x86_discovery_fuzz_seeds() {
        let map = FunctionMap::of_file(&bytes).unwrap();
        let messages: Vec<_> = map
            .diagnostics
            .iter()
            .filter(|d| d.code.starts_with("PE037"))
            .map(|d| (d.code, d.message.as_str()))
            .collect();
        for &(code, text) in expect.get(name).copied().unwrap_or_default() {
            assert!(
                messages.iter().any(|&(c, m)| c == code && m.contains(text)),
                "seed {name}: no {code} containing {text:?} in {messages:?}"
            );
        }
        if name == "anchor-table-in-code" {
            // X86-FINALLY: the EH4 table in `.text` is read (Windows system
            // DLLs keep theirs there), and it is the only table read: the
            // C++ FuncInfo in `.text` still is not (the C++ reader requires
            // read-only data), and the scan never reads it as EH4 records
            // its first record would not pass.
            assert!(
                messages.iter().any(|&(c, m)| c == "PE0371"
                    && m.starts_with("1 anchored EH4 table(s), 1 record(s);")),
                "seed {name}: {messages:?}"
            );
        }
    }
}

// Review (final) Important 1: the walk stops at any five-byte `jmp` with a
// near target, including a prefixed short one (`3E 3E 3E EB rel8`). The
// rescan must read that stop too, or the owner `0x15e0` never replays
// through the lost boundary `0x1600` and its call is never proposed.
#[test]
fn generated_prefixed_short_jump_stop_is_replayed() {
    let mut replayed = 0;
    generated(|n| {
        let callee = 0x1c00 + n * 4;
        let mut f = late_cxx(0x1400);
        f.branch(0x1000, 0xe8, 0x1800);
        f.push(0x1800, 0x1700);
        f.put(0x1805, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
        f.branch(0x1705, 0xe9, 0x1f00);
        f.put(0x1f00, &[0xc3]);
        f.branch(0x1005, 0xe8, 0x15e0);
        f.put(0x100a, &[0xc3]);
        // nop; ds ds ds jmp short 0x1600: five bytes, as a `jmp rel32` is.
        f.put(0x15e0, &[0x90, 0x3e, 0x3e, 0x3e, 0xeb, 0x1a]);
        f.branch(0x1400, 0xe9, 0x1600);
        f.branch(0x1600, 0xe8, callee);
        f.put(0x1605, &[0xc3]);
        f.put(callee, &[0xc3]);
        let (out, rounds) = validation::capture(|| run_late(&f));
        let image = f.image(true);
        let mut variant = oracle::variants()
            .into_iter()
            .find(|v| v.name == "nocf-k")
            .unwrap();
        variant.cxx_scan_skip = Some(0x3000);
        let expected =
            oracle::run(&image, &seeds(&image, &[0x1000]), variant, &mut || false).unwrap();
        assert_eq!(decisions(&out), lab_decisions(&expected));
        assert_oracle_rounds(&rounds, &expected);
        #[cfg(not(feature = "serde"))]
        {
            let mut variant = frozen_s3::variants()
                .into_iter()
                .find(|v| v.name == "R-inh-sb-ehu")
                .unwrap();
            variant.cxx_scan_skip = Some(0x3000);
            let frozen =
                frozen_s3::run(&image, &seeds(&image, &[0x1000]), variant, &mut || false).unwrap();
            assert_eq!(accepted(&out), frozen.accepted.keys().copied().collect());
            assert_frozen_rounds(&rounds, &frozen);
        }
        let through = rounds.iter().any(|r| {
            r.rows
                .get(&0x15e0)
                .is_some_and(|rows| rows.iter().any(|&(at, _)| at == 0x1600))
                && r.proposals
                    .iter()
                    .any(|&(owner, target, _)| owner == 0x15e0 && target == callee)
        });
        replayed += usize::from(through);
        (f, through)
    });
    assert_eq!(replayed, 51);
}

// Review (final) Important 5: a cut in the round that replays an owner.
fn tail_loss_fixture(callee: u32) -> Fixture {
    let mut f = late_cxx(0x1400);
    f.branch(0x1000, 0xe8, 0x1800);
    f.push(0x1800, 0x1700);
    f.put(0x1805, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
    f.branch(0x1705, 0xe9, 0x1f00);
    f.put(0x1f00, &[0xc3]);
    f.branch(0x1005, 0xe8, 0x1200);
    f.put(0x100a, &[0xc3]);
    f.put(0x1200, &[0x90]);
    f.branch(0x1201, 0xe9, 0x1600);
    f.branch(0x1400, 0xe9, 0x1600);
    f.branch(0x1600, 0xe8, callee);
    f.put(0x1605, &[0xc3]);
    f.put(callee, &[0xc3]);
    f
}

/// The owner `0x1200` replays in round three (its stop at `0x1600` lost its
/// boundary in round two). A cut in that round freezes the last complete
/// judgement: the replaced body was not settled at the round's entry, so the
/// owner is refused `NotJudged` (R7) with its earlier evidence and no
/// evidence from the discarded replay, as every body first walked in that
/// round is. The registration, settled before, stays accepted.
#[test]
fn a_cut_in_a_replay_round_rolls_the_replayed_owner_back_to_not_judged() {
    let f = tail_loss_fixture(0x1c00);
    let run = |cut: Option<usize>| {
        let image = f.image(true);
        let mut work = Work::for_image(&image, Budget::for_image(&image).byte_limit);
        work.cxx_scan_skip = Some(0x3000);
        work.cut_after_source_phase1 = cut;
        let work = Rc::new(work);
        let (out, rounds) = validation::capture(|| {
            discover_with_work(
                &image,
                &[0x1000].into(),
                &mut Budget::for_image(&image),
                &Checkpoint::never(),
                false,
                work.clone(),
                0,
            )
        });
        (out, rounds, work.cut.get())
    };
    let (whole, rounds, cut) = run(None);
    assert!(!cut);
    assert_eq!(
        rounds[1].pending,
        [0x1200, 0x1700, 0x1c00],
        "0x1200 replays"
    );
    assert!(accepted(&whole).contains(&0x1200));
    let (out, _, cut) = run(Some(3));
    assert!(cut);
    let owner = out.candidates.iter().find(|c| c.start == 0x1200).unwrap();
    assert_eq!(owner.reason, Reason::NotJudged);
    assert_eq!(owner.evidence, [Evidence::DirectCall { site: 0x1005 }]);
    assert_eq!(out.rules.get(&0x1200).copied(), Some("R7"));
    for first in [0x1700, 0x1c00] {
        assert_eq!(reason(&out, first), Some(Reason::NotJudged));
    }
    assert_eq!(accepted(&out), BTreeSet::from([0x1800]));
}

/// Review3 I-B: the root verdicts the boundary check remembers (a start's
/// scan read four roots) are dropped whenever an input of root admissibility
/// changes. Each case remembers a verdict for `0x1400`, then lets the
/// production recorder change one input, and the next check must read the
/// new verdict: a C++ action slot (`cxx_records`), a jump-table slot
/// consumed by a walk (`dispatch`), an EH4 handler key (`facts`). Without
/// the matching `forget_tail_roots` call, the stale verdict answers.
fn remembered_root_case(
    f: &Fixture,
    roots: &[(u32, bool)],
    data: &[u32],
    before: bool,
    change: impl FnOnce(&mut Engine<'_, '_, '_>),
    after: bool,
) {
    let target = 0x1400;
    let image = f.image(true);
    let checkpoint = Checkpoint::never();
    let mut budget = Budget::for_image(&image);
    let work = Rc::new(Work::new());
    let mut e = sources::review_engine(&image, &mut budget, &checkpoint, work.clone());
    e.reloc = Sites::over(&image, &checkpoint);
    let (blocks, _) = relocation_blocks(&image).expect("blocks");
    e.reloc
        .fill(blocks, &mut checkpoint.stride(cancel::PER_ITEM));
    e.bits = Bits::new(Bits::chunks(&image, &checkpoint));
    let mut at = 0;
    while let Some(site) = e.reloc.next_from(at) {
        e.bits.set(site);
        at = site + 1;
    }
    e.has_reloc = true;
    // An unrelated slot, so that the check runs at all.
    e.cxx_slots.insert(0x20, (0x5000, 0x7777));
    for &(site, slot) in roots {
        if slot {
            e.cxx_slots.insert(site, (0x5000, target));
        }
        e.root_proposals.push(sources::Root::review(target, site));
    }
    for &site in data {
        e.table_slots.insert(site);
    }
    e.root_proposals
        .sort_unstable_by_key(|p| (p.target, p.site, p.forwarded()));
    assert_eq!(e.unified_tail_boundary(target), before, "before the change");
    assert_eq!(
        e.unified_tail_boundary(target),
        before,
        "the remembered verdict"
    );
    change(&mut e);
    assert!(!work.cut.get());
    assert_eq!(e.unified_tail_boundary(target), after, "after the change");
}

#[test]
fn review3_a_late_cxx_slot_drops_a_remembered_root_verdict() {
    // Three data roots, then the action slot's root: admissible until the
    // FuncInfo at 0x3000 is read, so the boundary holds, then is lost.
    let f = Fixture::cxx();
    remembered_root_case(
        &f,
        &[(0x10, true), (0x14, false), (0x18, false), (0x3034, false)],
        &[0x14, 0x18],
        true,
        |e| {
            e.cxx_records(0x3000);
            assert!(e.cxx_slots.contains_key(&0x3034));
        },
        false,
    );
}

#[test]
fn review3_a_consumed_table_slot_drops_a_remembered_root_verdict() {
    // `cmp eax, 2; ja; jmp [0x3100 + eax * 4]`: the walk reads three slots.
    let mut f = Fixture::new();
    f.put(0x1000, &[0x83, 0xf8, 2, 0x77, 7, 0xff, 0x24, 0x85]);
    f.ptr(0x1008, 0x3100);
    f.put(0x100c, &[0xc3]);
    for slot in [0x3100, 0x3104, 0x3108] {
        f.ptr(slot, 0x1400);
    }
    f.put(0x1400, &[0xc3]);
    remembered_root_case(
        &f,
        &[(0x10, true), (0x14, false), (0x18, false), (0x3100, false)],
        &[0x14, 0x18],
        true,
        |e| {
            e.nodes.insert(0x1000, Node::default());
            e.walk(0x1000, &views::IdSet::default());
            assert!(e.table_slots.contains(&0x3100));
        },
        false,
    );
}

#[test]
fn review3_an_eh4_key_drops_a_remembered_root_verdict() {
    // Every root refused, one by a slot: lost, until the EH4 scope table at
    // 0x3000 (named by a code immediate) makes `0x1400` an EH4 key.
    let mut f = Fixture::new();
    f.push(0x1200, 0x3000);
    f.word(0x3010, 0xffff_fffe);
    f.ptr(0x3018, 0x1400);
    f.put(0x1400, &[0xc3]);
    remembered_root_case(
        &f,
        &[(0x10, true), (0x14, false), (0x18, false), (0x1c, false)],
        &[0x14, 0x18, 0x1c],
        false,
        |e| {
            e.facts();
            assert!(e.eh4.contains_key(&0x1400));
        },
        true,
    );
}
