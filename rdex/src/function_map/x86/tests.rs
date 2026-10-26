//! Synthetic counterparts of the named frozen laboratory fixtures. No corpus
//! bytes or ground-truth decisions enter these tests.
use super::*;
use crate::function_map::{FunctionMap, test_image};

struct Fixture {
    code: Vec<u8>,
    data: Vec<u8>,
    reloc: BTreeSet<u32>,
}
impl Fixture {
    fn new() -> Self {
        let mut f = Self {
            code: vec![0xcc; 0x1000],
            data: vec![0; 0x1000],
            reloc: BTreeSet::new(),
        };
        f.ptr(0x3ff0, 0x3ff4); // Usable directory, with no code proposal.
        f
    }
    fn put(&mut self, at: u32, bytes: &[u8]) {
        self.code[(at - 0x1000) as usize..(at - 0x1000) as usize + bytes.len()]
            .copy_from_slice(bytes);
    }
    fn word(&mut self, at: u32, value: u32) {
        self.data[(at - 0x3000) as usize..(at - 0x3000) as usize + 4]
            .copy_from_slice(&value.to_le_bytes());
    }
    fn branch(&mut self, at: u32, opcode: u8, target: u32) {
        self.put(at, &[opcode]);
        self.put(at + 1, &target.wrapping_sub(at + 5).to_le_bytes());
    }
    fn ptr(&mut self, at: u32, target: u32) {
        let raw = 0x1000_0000 + target;
        if at < 0x2000 {
            self.put(at, &raw.to_le_bytes());
        } else {
            self.word(at, raw);
        }
        self.reloc.insert(at);
    }
    fn push(&mut self, at: u32, target: u32) {
        self.put(at, &[0x68]);
        self.ptr(at + 1, target);
    }
    fn image(&self, relocations: bool) -> PeImage {
        let mut rel = Vec::new();
        if relocations {
            let mut pages: BTreeMap<u32, Vec<u16>> = BTreeMap::new();
            for &at in &self.reloc {
                pages
                    .entry(at & !0xfff)
                    .or_default()
                    .push(0x3000 | (at & 0xfff) as u16);
            }
            for (page, mut slots) in pages {
                if slots.len() % 2 != 0 {
                    slots.push(0);
                }
                rel.extend(page.to_le_bytes());
                rel.extend((8 + slots.len() as u32 * 2).to_le_bytes());
                for slot in slots {
                    rel.extend(slot.to_le_bytes());
                }
            }
        }
        let reloc_rva = 0x3000 + (self.data.len() as u32).div_ceil(0x1000) * 0x1000;
        let mut directories = if relocations {
            vec![(5, reloc_rva, rel.len() as u32)]
        } else {
            Vec::new()
        };
        if self.data[0xd00..0xd04] != [0; 4] {
            directories.extend([(1, 0x3d00, 40), (12, 0x3da0, 8)]);
        }
        test_image::build(
            false,
            &[
                (".text", 0x1000, test_image::CODE, self.code.clone()),
                (".rdata", 0x3000, test_image::RDATA, self.data.clone()),
                (".reloc", reloc_rva, test_image::RDATA, rel.clone()),
            ],
            &directories,
            0x1000,
        )
    }
    fn run(&self, roots: &[u32]) -> Output {
        let image = self.image(true);
        discover(
            &image,
            &roots.iter().copied().collect(),
            &mut Budget::for_image(&image),
            &Checkpoint::never(),
        )
    }
    fn cxx() -> Self {
        let mut f = Self::new();
        f.put(0x1000, &[0xc3]);
        f.push(0x1100, 0x1700);
        f.put(0x1105, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
        f.put(0x1700, &[0xb8]);
        f.ptr(0x1701, 0x3000);
        f.branch(0x1705, 0xe9, 0x1800);
        f.put(0x1800, &[0xc3]);
        for (at, value) in [
            (0x3000, 0x1993_0522),
            (0x3004, 2),
            (0x300c, 1),
            (0x3020, 1),
            (0x3030, u32::MAX),
            (0x3048, 1),
            (0x304c, 1),
        ] {
            f.word(at, value);
        }
        f.ptr(0x3008, 0x3030);
        f.ptr(0x3010, 0x3040);
        f.ptr(0x3034, 0x1400);
        f.ptr(0x3050, 0x3060);
        f.ptr(0x306c, 0x1500);
        f.put(0x1400, &[0xc3]);
        f.put(0x1500, &[0xc3]);
        f
    }
}

fn accepted(out: &Output) -> BTreeSet<u32> {
    out.accepted.iter().map(|p| p.0).collect()
}
fn reason(out: &Output, at: u32) -> Option<Reason> {
    out.candidates
        .iter()
        .find(|c| c.start == at)
        .map(|c| c.reason)
}

/// Lab: taken_arm_call_and_m1.
#[test]
fn taken_arm_call() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0x75, 14, 0xc3]);
    f.branch(0x1010, 0xe8, 0x1200);
    f.put(0x1015, &[0xc3]);
    f.put(0x1200, &[0xc3]);
    assert_eq!(accepted(&f.run(&[0x1000])), BTreeSet::from([0x1200]));
}

/// Lab: tail_then_call_q1_thunk_inheritance_and_m3_m9i (S2 omits forwarding).
#[test]
fn tail_owned_call_and_discovered_thunk() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe9, 0x1300);
    f.branch(0x1100, 0xe8, 0x1300);
    f.put(0x1105, &[0xc3]);
    f.put(0x1300, &[0xc3]);
    assert!(accepted(&f.run(&[0x1000, 0x1100])).contains(&0x1300));
    f.branch(0x1300, 0xe9, 0x1400);
    f.put(0x1400, &[0xc3]);
    let out = f.run(&[0x1000, 0x1100]);
    assert_eq!(
        reason(&out, 0x1300),
        Some(Reason::JumpThunkTarget { target: 0x1400 })
    );
    assert!(!accepted(&out).contains(&0x1400));
}

/// Lab: anchored_finally_owns_a_normal_path_call_into_its_interior.
#[test]
fn anchored_finally_owns_the_interior() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.push(0x1200, 0x3000);
    f.branch(0x1205, 0xe8, 0x1700);
    f.branch(0x120a, 0xe8, 0x1402);
    f.put(0x120f, &[0xc3]);
    f.put(0x1400, &[0x90, 0x90, 0xc3]);
    f.put(0x1700, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
    f.word(0x3010, 0xffff_fffe);
    f.ptr(0x3018, 0x1400);
    assert_eq!(
        reason(&f.run(&[0x1000]), 0x1402),
        Some(Reason::InsideBody { owner: 0x1200 })
    );
}

/// Lab: r2_fix8_eh4_unreached_parent_and_unreferenced_lookalike.
#[test]
fn fact_reference_is_required_for_eh4() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1400);
    f.put(0x1005, &[0xc3]);
    f.put(0x1400, &[0xc3]);
    f.word(0x3010, 0xffff_fffe);
    f.ptr(0x3018, 0x1400);
    assert!(accepted(&f.run(&[0x1000])).contains(&0x1400));
    f.push(0x1200, 0x3000);
    assert_eq!(
        reason(&f.run(&[0x1000]), 0x1400),
        Some(Reason::ScopeFunclet { owner: 0x3000 })
    );
}

/// Lab: s2a_r2_eh_reads_scopes_and_walks_without_reference_proposals.
#[test]
fn cxx_registration_walks_calls_without_reference_proposals() {
    let mut f = Fixture::cxx();
    f.branch(0x1400, 0xe8, 0x1600);
    f.put(0x1405, &[0xc3]);
    f.put(0x1600, &[0xc3]);
    let out = f.run(&[0x1000, 0x1100]);
    assert_eq!(accepted(&out), BTreeSet::from([0x1600]));
    assert!(out.candidates.is_empty());
}

/// Lab: s2a_r2_invalid_anchored_funcinfo_gives_no_evidence.
#[test]
fn strict_funcinfo_rejects_a_late_unrelocated_action() {
    let mut f = Fixture::cxx();
    f.branch(0x1400, 0xe8, 0x1600);
    f.put(0x1405, &[0xc3]);
    f.put(0x1600, &[0xc3]);
    f.reloc.remove(&0x3034);
    assert!(!accepted(&f.run(&[0x1000, 0x1100])).contains(&0x1600));
    let image = f.image(true);
    assert!(
        seh::func_info(
            &image,
            &f.reloc,
            0x3000,
            &mut 0,
            &mut false,
            &Checkpoint::never()
        )
        .is_none()
    );
}

/// Lab: s2a_r3_unrelocated_funcinfo_immediate_is_not_a_record.
#[test]
fn handler_mov_requires_relocation_at_plus_one() {
    let mut f = Fixture::cxx();
    f.branch(0x1400, 0xe8, 0x1600);
    f.put(0x1405, &[0xc3]);
    f.put(0x1600, &[0xc3]);
    f.reloc.remove(&0x1701);
    assert!(!accepted(&f.run(&[0x1000, 0x1100])).contains(&0x1600));
}

/// Lab: r2_fix5_overlap_blames_the_misaligned_decode_only.
#[test]
fn overlap_blames_only_the_misaligned_start() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.branch(0x1005, 0xe8, 0x1201);
    f.put(0x100a, &[0xc3]);
    f.put(0x1200, &[0xb8, 0x90, 0x90, 0x90, 0x90, 0xc3]);
    let out = f.run(&[0x1000]);
    assert!(accepted(&out).contains(&0x1200));
    assert_eq!(
        reason(&out, 0x1201),
        Some(Reason::Overlap {
            instruction: 0x1200
        })
    );
}

/// Lab: r2_fix4_invalid_on_an_arm_is_local_but_strong_entry_is_bad.
#[test]
fn bad_arm_is_local_but_bad_entry_is_inconsistent() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0x75, 0x3e]);
    f.branch(0x1202, 0xe8, 0x1500);
    f.put(0x1207, &[0xc3]);
    f.put(0x1240, &[0x66; 15]);
    f.put(0x1500, &[0xc3]);
    assert!(accepted(&f.run(&[0x1000])).contains(&0x1200));
    f.put(0x1200, &[0x66; 15]);
    assert_eq!(
        reason(&f.run(&[0x1000]), 0x1200),
        Some(Reason::BodyInconsistent { at: 0x1200 })
    );
}

/// Lab: no_relocations_price_is_visible_and_never_promoted.
#[test]
fn no_relocations_is_an_explicit_candidate() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0xc3]);
    let image = f.image(false);
    let map = FunctionMap::of(&image, None);
    assert!(map.function_starting_at(0x1200).is_none());
    assert_eq!(map.candidates()[0].reason, Reason::NoRelocations);
    assert_eq!(map.diagnostics().by_code("PE0376").len(), 1);
}

#[test]
fn machine_guard_precedes_relocation_guard() {
    // PeImage rejects an ARMNT PE32 before discovery. Test the same domain
    // predicate used at publication, including that hostile header value.
    assert_eq!(domain_reason(0x1c4, true), Some(Reason::MachineNotI386));
    assert_eq!(domain_reason(0x1c4, false), Some(Reason::MachineNotI386));
    assert_eq!(domain_reason(0x14c, false), Some(Reason::NoRelocations));
    assert_eq!(domain_reason(0x14c, true), None);
}

/// Lab: budget_and_round_cut_remain_not_judged.
#[test]
fn budget_cut_is_not_judged() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0xc3]);
    let image = f.image(true);
    let out = discover(
        &image,
        &BTreeSet::from([0x1000]),
        &mut Budget::with_limits(20, 100),
        &Checkpoint::never(),
    );
    assert_eq!(reason(&out, 0x1200), Some(Reason::NotJudged));
}

/// Lab: r9_is_local_after_call_and_m9b_g.
#[test]
fn r9_after_call_keeps_earlier_calls() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.branch(0x1200, 0xe8, 0x1300);
    f.ptr(0x1205, 0x1500);
    f.put(0x1300, &[0xc3]);
    f.put(0x1500, &[0xc3]);
    assert_eq!(
        accepted(&f.run(&[0x1000])),
        BTreeSet::from([0x1200, 0x1300])
    );
    f.ptr(0x1200, 0x1500);
    assert_eq!(
        reason(&f.run(&[0x1000]), 0x1200),
        Some(Reason::BodyInconsistent { at: 0x1200 })
    );
}

/// Lab: support_cycles_are_reachability_not_containment_m9j and
/// containment_repeats_scc_and_demoted_owners_do_not_own_m9d_f.
#[test]
fn containment_cycle_keeps_the_lowest_source_component() {
    let live = BTreeSet::from([1, 2, 3, 4]);
    let graph = BTreeMap::from([
        (1, BTreeSet::from([2])),
        (2, BTreeSet::from([1, 3])),
        (3, BTreeSet::from([4])),
        (4, BTreeSet::from([3])),
    ]);
    let (demoted, cycles, pending) =
        containment(&live, &graph, &BTreeSet::new(), &Checkpoint::never());
    assert_eq!(demoted, BTreeMap::from([(2, 1), (4, 3)]));
    assert_eq!(cycles, 2);
    assert!(pending.is_empty());
}

#[test]
fn every_evidence_and_seed_kind_has_an_explicit_tier() {
    use crate::evidence::Tier;
    use crate::function_map::{Function, FunctionCode, Name, NameSource, fingerprint};
    use crate::pe_seeds::EntryKind;
    let mut function = Function {
        start: 0x1000,
        extent: None,
        fragments: Vec::new(),
        name: Name::Synthetic,
        source: NameSource::Address,
        aliases: Vec::new(),
        evidence: Vec::new(),
        code: FunctionCode::Native,
    };
    for evidence in fingerprint::samples::evidence() {
        let expected = match &evidence {
            Evidence::Pdata { .. }
            | Evidence::Fragment { .. }
            | Evidence::VtableSlot { .. }
            | Evidence::MethodDef { .. }
            | Evidence::Seed(_) => Tier::Proven,
            Evidence::DirectCall { .. }
            | Evidence::RelocatedPointer { .. }
            | Evidence::ImportThunk { .. }
            | Evidence::DelayLoadStub { .. } => Tier::Inferred,
        };
        function.evidence = vec![evidence];
        assert_eq!(function.tier(), expected);
    }
    for seed in fingerprint::samples::entry_kinds() {
        let expected = match seed {
            EntryKind::EntryPoint
            | EntryKind::DllMain
            | EntryKind::TlsCallback
            | EntryKind::GuardCfFunction { .. }
            | EntryKind::SeHandler
            | EntryKind::Export { .. }
            | EntryKind::ScopeFilter
            | EntryKind::ScopeHandler
            | EntryKind::CxxFunclet { .. }
            | EntryKind::ExceptionHandler => Tier::Proven,
            EntryKind::GuardEhContinuation
            | EntryKind::GuardAddressTakenIatEntry
            | EntryKind::GuardLongJumpTarget => Tier::Inferred,
        };
        function.evidence = vec![Evidence::Seed(seed)];
        assert_eq!(function.tier(), expected);
    }
    function.evidence = vec![
        Evidence::DirectCall { site: 0x1000 },
        Evidence::Seed(EntryKind::SeHandler),
    ];
    assert_eq!(
        function.tier(),
        Tier::Proven,
        "a table-named thunk remains Proven"
    );
}

#[cfg(feature = "serde")]
#[test]
fn old_shape_map_defaults_candidates_to_unproven() {
    // Literal old wire shape: neither a CandidateReason nor a fingerprint.
    let old = r#"{"base":268435456,"is_64_bit":false,"functions":[],
        "candidates":[{"start":4608,"evidence":[{"DirectCall":{"site":4096}}]}],
        "data":[],"work":0,"diagnostics":{"entries":[]},"managed":null}"#;
    let map: FunctionMap = serde_json::from_str(old).expect("pre-reason map loads");
    assert_eq!(map.candidates()[0].reason, Reason::Unproven);
    assert_eq!(map.candidates()[0].start, 0x1200);
    assert_eq!(
        map,
        serde_json::from_str::<FunctionMap>(&serde_json::to_string(&map).unwrap()).unwrap()
    );
}

/// Lab: r5_cxx_* structural validators; every malformed table is atomic.
#[test]
fn funcinfo_checks_all_records_without_partial_results() {
    for (field, value) in [
        (0x3040, 1),
        (0x3044, 1),
        (0x3044, 2),
        (0x3030, 2),
        (0x3048, 3),
        (0x3030, 0xffff_fffe),
        (0x306c, 0),
    ] {
        let mut f = Fixture::cxx();
        f.word(field, value);
        let image = f.image(true);
        assert!(
            seh::func_info(
                &image,
                &f.reloc,
                0x3000,
                &mut 0,
                &mut false,
                &Checkpoint::never()
            )
            .is_none(),
            "{field:x}"
        );
    }
    let mut f = Fixture::cxx();
    f.word(0x3048, 2); // catchHigh may equal maxState.
    let image = f.image(true);
    let records = seh::func_info(
        &image,
        &f.reloc,
        0x3000,
        &mut 0,
        &mut false,
        &Checkpoint::never(),
    )
    .unwrap();
    assert_eq!(records, vec![(0x3034, 0x1400), (0x306c, 0x1500)]);
    let mut spent = MAX_SCOPE_RECORDS_PER_IMAGE;
    assert!(
        seh::func_info(
            &image,
            &f.reloc,
            0x3000,
            &mut spent,
            &mut false,
            &Checkpoint::never()
        )
        .is_none()
    );
    assert_eq!(spent, MAX_SCOPE_RECORDS_PER_IMAGE);
}

#[test]
fn eh4_bad_level_and_unrelocated_handler_are_not_records() {
    let mut f = Fixture::new();
    f.word(0x3010, 0xffff_fffe);
    f.ptr(0x3018, 0x1400);
    let image = f.image(true);
    let read = seh::eh4(&image, &f.reloc, 0x3000, &mut 0, &Checkpoint::never());
    assert_eq!(read.targets, vec![0x1400]);
    assert_eq!(read.records, 1);
    f.word(0x3010, 0);
    let image = f.image(true);
    assert!(seh::eh4(&image, &f.reloc, 0x3000, &mut 0, &Checkpoint::never()).refused);
    f.word(0x3010, 0xffff_fffe);
    f.reloc.remove(&0x3018);
    let image = f.image(true);
    assert!(seh::eh4(&image, &f.reloc, 0x3000, &mut 0, &Checkpoint::never()).refused);
}

/// Lab: actual_mutual_containment_keeps_lowest_and_names_the_cycle.
#[test]
fn mutually_reaching_called_starts_keep_lowest_and_demote_dependents() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.branch(0x1005, 0xe8, 0x1300);
    f.put(0x100a, &[0xc3]);
    f.put(0x1200, &[0x0f, 0x85]);
    f.put(0x1202, &0xfau32.to_le_bytes());
    f.branch(0x1206, 0xe8, 0x1400);
    f.put(0x120b, &[0xc3]);
    f.put(0x1300, &[0x0f, 0x85]);
    f.put(0x1302, &0xffff_fefau32.to_le_bytes());
    f.branch(0x1306, 0xe8, 0x1500);
    f.put(0x130b, &[0xc3]);
    f.put(0x1400, &[0xc3]);
    f.put(0x1500, &[0xc3]);
    let out = f.run(&[0x1000]);
    assert!(accepted(&out).contains(&0x1200));
    assert_eq!(
        reason(&out, 0x1300),
        Some(Reason::InsideBody { owner: 0x1200 })
    );
    // Both arms are within the kept owner's union walk, so their genuine
    // callees remain supported independently of the demoted entry.
    assert!(accepted(&out).contains(&0x1400));
    assert!(accepted(&out).contains(&0x1500));
}

fn summary_number(out: &Output, name: &str) -> u64 {
    let message = &out.diagnostics.by_code("PE0370")[0].message;
    message
        .split_once(name)
        .unwrap()
        .1
        .split(';')
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

/// Lab: call_discovery_publication_is_immutable_within_a_round.
#[test]
fn known_snapshot_tail_boundary_is_immutable() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1400);
    f.put(0x1005, &[0xc3]);
    f.put(0x1100, &[0x90]);
    f.branch(0x1101, 0xe9, 0x1400);
    f.put(0x1400, &[0x90; 128]);
    f.put(0x1480, &[0xc3]);
    let image = f.image(true);
    let roots = BTreeSet::from([0x1000, 0x1100]);
    let a = discover_ordered(
        &image,
        &roots,
        &mut Budget::for_image(&image),
        &Checkpoint::never(),
        false,
    );
    let b = discover_ordered(
        &image,
        &roots,
        &mut Budget::for_image(&image),
        &Checkpoint::never(),
        true,
    );
    assert_eq!(a.accepted, b.accepted);
    assert_eq!(a.candidates, b.candidates);
    assert_eq!(
        summary_number(&a, "walk_bytes="),
        summary_number(&b, "walk_bytes=")
    );
}

fn table_fixture() -> Fixture {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0xff, 0x24, 0x85]);
    f.ptr(0x1203, 0x1800);
    f.ptr(0x1800, 0x1400);
    f.ptr(0x1804, 0x1420);
    f.branch(0x1400, 0xe8, 0x1500);
    f.put(0x1405, &[0xc3]);
    f.put(0x1420, &[0xc3]);
    f.put(0x1500, &[0xc3]);
    f
}

/// Lab: resolved_text_table_is_immutable_within_a_round_in_both_walk_orders.
#[test]
fn table_data_is_published_between_rounds_only() {
    let mut f = table_fixture();
    f.branch(0x17fb, 0xe8, 0x1500);
    let image = f.image(true);
    let roots = BTreeSet::from([0x1200, 0x17fb]);
    let mut ab = Budget::for_image(&image);
    let mut bb = Budget::for_image(&image);
    let a = discover_ordered(&image, &roots, &mut ab, &Checkpoint::never(), false);
    let b = discover_ordered(&image, &roots, &mut bb, &Checkpoint::never(), true);
    assert_eq!(a.accepted, b.accepted);
    assert_eq!(a.candidates, b.candidates);
    assert_eq!(ab.decoded, bb.decoded);
}

/// Lab: a_proposal_into_resolved_text_table_is_data_not_code, adapted to
/// S2's sole proposal source, a direct call instead of an immediate.
#[test]
fn a_direct_call_into_a_resolved_table_is_data() {
    let mut f = table_fixture();
    f.branch(0x1000, 0xe8, 0x1800);
    assert_eq!(
        reason(&f.run(&[0x1000, 0x1200]), 0x1800),
        Some(Reason::Data)
    );
}

/// Lab: known_direct_call_tail_stop_bounds_repeated_work_and_m10.
#[test]
fn known_direct_call_tail_stop_bounds_walk_work() {
    let mut f = Fixture::new();
    for (at, target) in [(0x1000, 0x1200), (0x1005, 0x1300), (0x100a, 0x1400)] {
        f.branch(at, 0xe8, target);
    }
    f.put(0x100f, &[0xc3]);
    for at in [0x1200, 0x1300] {
        f.put(at, &[0x90]);
        f.branch(at + 1, 0xe9, 0x1400);
    }
    f.put(0x1400, &[0x90; 0x200]);
    f.put(0x1600, &[0xc3]);
    let out = f.run(&[0x1000]);
    assert_eq!(accepted(&out), BTreeSet::from([0x1200, 0x1300, 0x1400]));
    assert_eq!(summary_number(&out, "walk_bytes="), 16 + 6 + 6 + 513);
}

/// Lab: real_recursive_pair_lives_with_a_table_proposer_and_dies_with_garbage.
#[test]
fn unsupported_recursive_pair_cannot_support_itself() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.branch(0x1200, 0xe8, 0x1400);
    f.put(0x1205, &[0xc3]);
    f.branch(0x1400, 0xe8, 0x1500);
    f.put(0x1405, &[0xc3]);
    f.branch(0x1500, 0xe8, 0x1400);
    f.put(0x1505, &[0xc3]);
    assert!(accepted(&f.run(&[0x1000])).is_superset(&BTreeSet::from([0x1400, 0x1500])));
    f.branch(0x1005, 0xe8, 0x1100);
    f.put(0x100a, &[0xc3]);
    f.branch(0x1100, 0xe8, 0x1150);
    f.put(0x1105, &[0xc3]);
    f.branch(0x1150, 0xe8, 0x11ff);
    f.put(0x1155, &[0xc3]);
    f.put(0x11ff, &[0xb8]);
    let out = f.run(&[0x1000]);
    assert!(matches!(
        reason(&out, 0x1400),
        Some(Reason::ProposerDemoted { .. })
    ));
    assert!(matches!(
        reason(&out, 0x1500),
        Some(Reason::ProposerDemoted { .. })
    ));
}

#[test]
fn scope_reader_stops_at_64_records_and_charges_each_visit() {
    let mut f = Fixture::new();
    for n in 0..65 {
        f.word(0x3010 + n * 12, 0xffff_fffe);
        f.ptr(0x3018 + n * 12, 0x1400);
    }
    let image = f.image(true);
    let mut visits = 0;
    let read = seh::eh4(&image, &f.reloc, 0x3000, &mut visits, &Checkpoint::never());
    assert_eq!(read.records, 64);
    assert_eq!(visits, 64);
    let mut visits = MAX_SCOPE_RECORDS_PER_IMAGE - 1;
    let read = seh::eh4(&image, &f.reloc, 0x3000, &mut visits, &Checkpoint::never());
    assert_eq!(read.records, 1);
    assert!(read.cut);
    assert_eq!(visits, MAX_SCOPE_RECORDS_PER_IMAGE);
}

#[test]
fn unsupported_machine_header_is_refused_before_discovery() {
    let mut bytes = test_image::build_file(
        false,
        &[(".text", 0x1000, test_image::CODE, vec![0xc3])],
        &[],
        0x1000,
    );
    bytes[0x44..0x46].copy_from_slice(&0x1c4u16.to_le_bytes());
    assert!(PeImage::load(&bytes).is_err());
    let machine = u16::from_le_bytes([bytes[0x44], bytes[0x45]]);
    assert_eq!(domain_reason(machine, true), Some(Reason::MachineNotI386));
}

#[test]
fn an_unseeded_iat_thunk_has_the_r4_reason() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0xff, 0x25]);
    f.ptr(0x1202, 0x3da0);
    for (at, value) in [
        (0x3d00, 0x3d80),
        (0x3d0c, 0x3d50),
        (0x3d10, 0x3da0),
        (0x3d80, 0x8000_0001),
        (0x3da0, 0x8000_0001),
    ] {
        f.word(at, value);
    }
    f.data[0xd50..0xd5d].copy_from_slice(b"kernel32.dll\0");
    assert_eq!(
        reason(&f.run(&[0x1000]), 0x1200),
        Some(Reason::ImportThunk { iat_rva: 0x3da0 })
    );
}

#[test]
fn an_oversized_jump_table_is_cut_at_the_frozen_limit() {
    let mut f = Fixture::new();
    f.data.resize(0x2000, 0);
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0xff, 0x24, 0x85]);
    f.ptr(0x1203, 0x3000);
    f.put(0x1400, &[0xc3]);
    for n in 0..1025 {
        f.ptr(0x3000 + n * 4, 0x1400);
    }
    let out = f.run(&[0x1000]);
    assert_eq!(reason(&out, 0x1200), Some(Reason::NotJudged));
    assert_eq!(out.diagnostics.by_code("PE0373").len(), 1);
    assert!(
        out.diagnostics.by_code("PE0370")[0]
            .message
            .contains("maximum read 1024")
    );
}

#[test]
fn a_call_chain_reaching_the_round_limit_is_named() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1100);
    f.put(0x1005, &[0xc3]);
    for n in 0..70 {
        let at = 0x1100 + n * 16;
        f.branch(at, 0xe8, at + 16);
        f.put(at + 5, &[0xc3]);
    }
    f.put(0x1100 + 70 * 16, &[0xc3]);
    let out = f.run(&[0x1000]);
    assert_eq!(out.diagnostics.by_code("PE0375").len(), 1);
    assert!(out.candidates.iter().any(|c| c.reason == Reason::NotJudged));
}

#[test]
fn packed_ownership_union_has_four_distinct_states() {
    let image = Fixture::new().image(true);
    let mut bits = Bits::new(&image, &Checkpoint::never());
    assert!(!bits.get(0x1000, 0) && !bits.get(0x1000, 1));
    bits.owner(0x1000, true);
    assert!(bits.get(0x1000, 0) && !bits.get(0x1000, 1));
    bits.owner(0x1000, false);
    assert!(!bits.get(0x1000, 0) && bits.get(0x1000, 1));
    bits.owner(0x1000, true);
    assert!(!bits.get(0x1000, 0) && bits.get(0x1000, 1));
    bits.set(0x1000, 0);
    bits.owner(0x1000, false);
    assert!(bits.get(0x1000, 0) && bits.get(0x1000, 1));
}

/// Lab: jump_table_consumption_late_owner_and_permutation_m7.
#[test]
fn jump_tables_in_code_or_data_follow_cases_without_proposing_labels() {
    for table in [0x1800, 0x3000] {
        let mut f = table_fixture();
        f.ptr(0x1203, table);
        f.ptr(table, 0x1400);
        f.ptr(table + 4, 0x1420);
        let out = f.run(&[0x1000]);
        assert_eq!(accepted(&out), BTreeSet::from([0x1200, 0x1500]));
        assert!(reason(&out, 0x1400).is_none() && reason(&out, 0x1420).is_none());
    }
}

/// Lab: r4_weak_edges_cannot_manufacture_strong_conflicts and
/// r4_table_edges_inherit_the_source_weakness.
#[test]
fn weak_branches_and_tables_do_not_create_strong_decode_conflicts() {
    for branch in [0x75, 0xeb, 0xe9, 0xff] {
        let mut f = Fixture::new();
        f.branch(0x1000, 0xe8, 0x1200);
        f.put(0x1005, &[0xc3]);
        f.branch(0x1200, 0xe8, 0x1500);
        f.put(0x1500, &[0xeb, 0xfe]);
        match branch {
            0xe9 => f.branch(0x1205, branch, 0x1240),
            0xff => {
                f.put(0x1205, &[0xff, 0x24, 0x85]);
                f.ptr(0x1208, 0x3000);
                f.ptr(0x3000, 0x1240);
            }
            _ => f.put(0x1205, &[branch, 0x39]),
        }
        if branch != 0xff {
            f.put(0x120a, &[0xc3]);
        }
        f.put(0x1240, &[0x75, 1, 0xb8, 0x90, 0x90, 0x90, 0x90, 0xc3]);
        assert!(accepted(&f.run(&[0x1000])).contains(&0x1200), "{branch:x}");
    }
}

/// Lab: r4_strong_branch_still_dominates_weak_fallthrough.
#[test]
fn strong_branch_ownership_dominates_weak_fallthrough() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0x75, 5]);
    f.branch(0x1002, 0xe8, 0x1300);
    f.put(0x1007, &[0xc3]);
    f.branch(0x1100, 0xe8, 0x1007);
    f.put(0x1105, &[0xc3]);
    f.put(0x1300, &[0xeb, 0xfe]);
    assert_eq!(
        reason(&f.run(&[0x1000, 0x1100]), 0x1007),
        Some(Reason::InsideBody { owner: 0x1000 })
    );
}

/// Lab: r7_strength_is_a_decoded_start_not_a_covered_byte.
#[test]
fn strength_belongs_to_instruction_starts_not_covered_bytes() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0x75, 14]);
    f.branch(0x1202, 0xe8, 0x1500);
    f.put(0x1500, &[0xeb, 0xfe]);
    f.put(0x1207, &[0xe3, 9, 0xc3]);
    f.put(0x1210, &[0x89, 0x45, 0xe4, 0x83, 0xc0, 1, 0xc3]);
    assert!(accepted(&f.run(&[0x1000])).contains(&0x1200));
    f.put(0x1202, &[0xe3, 14, 0xc3]);
    assert!(matches!(
        reason(&f.run(&[0x1000]), 0x1200),
        Some(Reason::BodyInconsistent { .. })
    ));
}

/// Lab: s2a_cross_owner_weak_start_is_not_strong_conflict_evidence.
#[test]
fn cross_owner_weak_decode_cannot_borrow_strong_byte_coverage() {
    let mut f = Fixture::new();
    for (root, target) in [(0x1000, 0x1200), (0x1100, 0x1400)] {
        f.branch(root, 0xe8, target);
        f.put(root + 5, &[0xc3]);
    }
    f.put(0x1200, &[0x90; 16]);
    f.put(0x1210, &[0x89, 0x45, 0xe4, 0x83, 0xc0, 1, 0xc3]);
    f.put(0x1400, &[0x75, 14]);
    f.branch(0x1402, 0xe8, 0x1500);
    f.put(0x1407, &[0x0f, 0x84]);
    f.put(0x1409, &(0x1212i32 - 0x140d).to_le_bytes());
    f.put(0x140d, &[0xc3]);
    f.branch(0x1410, 0xe9, 0x1210);
    f.put(0x1500, &[0xeb, 0xfe]);
    assert!(accepted(&f.run(&[0x1000, 0x1100])).is_superset(&BTreeSet::from([0x1200, 0x1400])));
}

/// Lab: late_owner_demotes_an_early_start_and_m9d, using S2 DirectCall.
#[test]
fn a_later_owner_demotes_a_called_start_reached_by_jcc() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1400);
    f.branch(0x1005, 0xe8, 0x1100);
    f.put(0x100a, &[0xc3]);
    f.branch(0x1100, 0xe8, 0x1200);
    f.put(0x1105, &[0xc3]);
    f.put(0x1200, &[0x0f, 0x85]);
    f.put(0x1202, &(0x1400i32 - 0x1206).to_le_bytes());
    f.put(0x1206, &[0xc3]);
    f.put(0x1400, &[0xc3]);
    assert_eq!(
        reason(&f.run(&[0x1000]), 0x1400),
        Some(Reason::InsideBody { owner: 0x1200 })
    );
}

/// Lab: cooperative_cancellation_is_visible. No timing or ask ratchet.
#[test]
fn a_cancelled_discovery_obeys_the_shared_checkpoint() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let mut f = Fixture::new();
    f.put(0x1000, &[0x90; 0x800]);
    let image = f.image(true);
    let asks = Arc::new(AtomicUsize::new(0));
    let calls = asks.clone();
    let probe: crate::cancel::CancelProbe =
        Arc::new(move || calls.fetch_add(1, Ordering::Relaxed) > 0);
    let checkpoint = Checkpoint::new(Some(&probe));
    let _ = discover(
        &image,
        &BTreeSet::from([0x1000]),
        &mut Budget::for_image(&image),
        &checkpoint,
    );
    assert!(checkpoint.was_cancelled());
    assert!(asks.load(Ordering::Relaxed) >= 2);
}

#[test]
fn sparse_code_bitmaps_do_not_allocate_declared_virtual_size() {
    let mut file = test_image::build_file(
        false,
        &[(".text", 0x1000, test_image::CODE, vec![0xc3])],
        &[],
        0x1000,
    );
    file[0x138 + 8..0x138 + 12].copy_from_slice(&0x1000_0000u32.to_le_bytes());
    file[0x58 + 56..0x58 + 60].copy_from_slice(&0x1000_2000u32.to_le_bytes());
    let image = PeImage::load(&file).unwrap();
    let bits = Bits::new(&image, &Checkpoint::never());
    let words: usize = bits.runs.iter().map(|r| r.2.len()).sum();
    assert!(
        words <= file.len().div_ceil(64),
        "only present bytes get bitmap words"
    );
}

#[test]
fn dense_owner_relations_stop_without_promoting_an_unjudged_map() {
    let mut f = Fixture::new();
    for n in 0..100 {
        f.branch(0x1000 + n * 5, 0xe8, 0x1300 + n);
    }
    f.put(0x1000 + 500, &[0xc3]);
    f.put(0x1300, &[0x90; 100]);
    f.put(0x1364, &[0xc3]);
    let image = f.image(true);
    let out = discover(
        &image,
        &BTreeSet::from([0x1000]),
        &mut Budget::with_limits(800, 1000),
        &Checkpoint::never(),
    );
    assert!(out.accepted.is_empty());
    assert_eq!(out.candidates.len(), 100);
    assert!(out.candidates.iter().all(|c| c.reason == Reason::NotJudged));
    assert!(
        out.diagnostics.by_code("PE0370")[0]
            .message
            .contains("relation storage=true")
    );
    assert!(
        out.diagnostics.by_code("PE0115")[0]
            .message
            .contains("relation storage bound reached=true")
    );
}

/// Lab: hlt_terminates_the_walk.
#[test]
fn hlt_does_not_offer_the_call_after_it() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0xf4]);
    f.branch(0x1001, 0xe8, 0x1300);
    f.put(0x1300, &[0xc3]);
    let image = f.image(true);
    let mut budget = Budget::for_image(&image);
    let out = discover(
        &image,
        &BTreeSet::from([0x1000]),
        &mut budget,
        &Checkpoint::never(),
    );
    assert_eq!(budget.decoded, 1);
    assert!(out.accepted.is_empty() && out.candidates.is_empty());
}

/// Lab: stronger_path_reuses_the_same_walk_decode_and_budget.
#[test]
fn stronger_path_reuses_a_charged_instruction() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0x75, 14]);
    f.branch(0x1002, 0xe8, 0x1300);
    f.put(0x1007, &[0xeb, 0x17]);
    f.put(0x1010, &[0x90, 0xeb, 0x0d]);
    f.put(0x1020, &[0xc3]);
    f.put(0x1300, &[0xc3]);
    let image = f.image(true);
    let mut budget = Budget::with_limits(29, 100);
    let out = discover(
        &image,
        &BTreeSet::from([0x1000]),
        &mut budget,
        &Checkpoint::never(),
    );
    assert!(accepted(&out).contains(&0x1300));
    assert_eq!(budget.decoded, 15);
}

/// Lab: r2_fix7_invalid_last_decode_keeps_its_rule_instead_of_budget_reason.
#[test]
fn an_invalid_last_decode_keeps_its_specific_refusal() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0x90]);
    f.put(0x1201, &[0x66; 15]);
    let image = f.image(true);
    let mut budget = Budget::with_limits(23, 100);
    let out = discover(
        &image,
        &BTreeSet::from([0x1000]),
        &mut budget,
        &Checkpoint::never(),
    );
    assert_eq!(budget.decoded, 23);
    assert_eq!(
        reason(&out, 0x1200),
        Some(Reason::BodyInconsistent { at: 0x1201 })
    );
}

/// Lab: r3_invalid_decode_after_call_is_local_but_branch_conflict_is_separate.
#[test]
fn an_invalid_after_call_decode_keeps_the_entry_and_prior_calls() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.branch(0x1200, 0xe8, 0x1400);
    f.put(0x1205, &[0x66; 15]);
    f.put(0x1400, &[0xc3]);
    assert_eq!(
        accepted(&f.run(&[0x1000])),
        BTreeSet::from([0x1200, 0x1400])
    );
}

/// Lab: a_decode_refused_by_r9_cannot_supply_overlap_evidence_against_a_real_start.
#[test]
fn a_decode_refused_by_r9_supplies_no_overlap_witness() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1300);
    f.put(0x1005, &[0xc3]);
    f.branch(0x12fa, 0xe8, 0x1400);
    f.put(0x12ff, &[0x66]);
    f.put(0x1300, &[0xb8]);
    f.ptr(0x1301, 0x3200);
    f.put(0x1305, &[0xc3]);
    f.put(0x1400, &[0xc3]);
    assert!(accepted(&f.run(&[0x1000, 0x12fa])).contains(&0x1300));
}

/// Lab: containment_reason_uses_lowest_surviving_owner_even_if_it_is_decided_later.
#[test]
fn containment_witness_is_the_lowest_surviving_owner() {
    let live = BTreeSet::from([2, 3, 4, 5, 6]);
    let graph = BTreeMap::from([
        (4, BTreeSet::from([5])),
        (5, BTreeSet::from([2])),
        (2, BTreeSet::from([6])),
        (3, BTreeSet::from([6])),
    ]);
    let (demoted, _, pending) = containment(&live, &graph, &BTreeSet::new(), &Checkpoint::never());
    assert!(pending.is_empty());
    assert_eq!(demoted.get(&6), Some(&2));
}

/// Lab: w_excludes_weak_instructions_from_overlap_evidence.
#[test]
fn weak_instructions_do_not_supply_cross_owner_overlap() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1300);
    f.put(0x1005, &[0xb8, 0x90, 0x90, 0x90, 0x90, 0xc3]);
    f.branch(0x1100, 0xe8, 0x1006);
    f.put(0x1105, &[0xc3]);
    f.put(0x1300, &[0xc3]);
    assert!(accepted(&f.run(&[0x1000, 0x1100])).contains(&0x1006));
}

/// Lab: r2_fix5_overlap_beats_insidebody_from_another_live_owner.
#[test]
fn overlap_beats_containment_from_a_different_surviving_owner() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0x0f, 0x85]);
    f.put(0x1002, &(0x1201i32 - 0x1006).to_le_bytes());
    f.branch(0x1006, 0xe8, 0x1200);
    f.branch(0x100b, 0xe8, 0x1201);
    f.put(0x1010, &[0xc3]);
    f.put(0x1200, &[0xb8, 0x90, 0x90, 0x90, 0x90, 0xc3]);
    assert_eq!(
        reason(&f.run(&[0x1000]), 0x1201),
        Some(Reason::Overlap {
            instruction: 0x1200
        })
    );
}
