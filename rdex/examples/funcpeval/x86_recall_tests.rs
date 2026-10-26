use super::*;

fn r4_variant(name: &str) -> Variant {
    variants().into_iter().find(|v| v.name == name).unwrap()
}

#[test]
fn r4_weak_edges_cannot_manufacture_strong_conflicts() {
    for branch in [0x75, 0xeb, 0xe9] {
        let mut f = Fixture::new();
        f.branch(0x1000, 0xe8, 0x1200);
        f.put(0x1005, &[0xc3]);
        f.branch(0x1200, 0xe8, 0x1500);
        f.put(0x1500, &[0xeb, 0xfe]); // no ret
        if branch == 0xe9 {
            f.branch(0x1205, branch, 0x1220);
        } else {
            f.put(0x1205, &[branch, 0x19]);
        }
        f.put(0x120a, &[0xc3]);
        // Two incompatible decodes both reached from the weak edge.
        f.put(0x1220, &[0x75, 1, 0xb8, 0x90, 0x90, 0x90, 0x90, 0xc3]);
        let r = f.run(&[0x1000], r4_variant("R"));
        assert!(matches!(
            r.refused.get(&0x1200),
            Some(Reason::BodyInconsistent(_))
        ));
        for name in ["R-inh"] {
            let r = f.run(&[0x1000], r4_variant(name));
            assert!(
                r.accepted.contains_key(&0x1200),
                "{name}/{branch:x}: {:?}",
                r.refused
            );
            assert!(r.convergence.is_some());
        }
    }
}

#[test]
fn r4_strong_branch_still_dominates_weak_fallthrough() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0x75, 5]);
    f.branch(0x1002, 0xe8, 0x1300);
    f.put(0x1007, &[0xc3]);
    f.branch(0x1100, 0xe8, 0x1007);
    f.put(0x1105, &[0xc3]);
    f.put(0x1300, &[0xeb, 0xfe]);
    for name in ["R-inh"] {
        assert!(
            !f.run(&[0x1000, 0x1100], r4_variant(name))
                .accepted
                .contains_key(&0x1007)
        );
    }
}

#[test]
fn r4_table_edges_inherit_the_source_weakness() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.branch(0x1200, 0xe8, 0x1500);
    f.put(0x1500, &[0xeb, 0xfe]);
    f.put(0x1205, &[0xff, 0x24, 0x85]);
    f.ptr(0x1208, 0x3000);
    f.ptr(0x3000, 0x1240);
    f.put(0x1240, &[0x75, 1, 0xb8, 0x90, 0x90, 0x90, 0x90, 0xc3]);
    let r = f.run(&[0x1000], r4_variant("R"));
    assert!(matches!(
        r.refused.get(&0x1200),
        Some(Reason::BodyInconsistent(_))
    ));
    for name in ["R-inh"] {
        let r = f.run(&[0x1000], r4_variant(name));
        assert!(r.accepted.contains_key(&0x1200), "{name}: {:?}", r.refused);
    }
}

fn cxx_fixture(magic: u32) -> Fixture {
    let mut f = Fixture::new();
    f.put(0x1000, &[0xc3]);
    f.put(0x1400, &[0xc3]);
    f.put(0x1500, &[0xc3]);
    for (at, value) in [
        (0x3000, magic),
        (0x3004, 2),
        (0x300c, 1),
        (0x3030, u32::MAX),
        (0x3038, 0),
        (0x3040, 0),
        (0x3044, 0),
        (0x3048, 1),
        (0x304c, 1),
        (0x3020, 1),
    ] {
        f.data[(at - 0x3000)..(at - 0x3000 + 4)].copy_from_slice(&value.to_le_bytes());
    }
    f.ptr(0x3008, 0x3030);
    f.ptr(0x3010, 0x3040);
    f.ptr(0x3034, 0x1400);
    f.ptr(0x3050, 0x3060);
    f.ptr(0x306c, 0x1500);
    f.ptr(0x3080, 0x3000); // data reference alone is not a code anchor
    f
}

#[test]
fn r6_eh4_weak_anchor_keeps_funclet_strong() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.branch(0x1200, 0xe8, 0x1500);
    f.immediate(0x1205, 0x3000);
    f.branch(0x120a, 0xe8, 0x1700);
    f.put(0x120f, &[0xc3]);
    f.put(0x1500, &[0xeb, 0xfe]);
    f.put(0x1700, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
    f.data[16..20].copy_from_slice(&0xffff_fffeu32.to_le_bytes());
    f.ptr(0x3018, 0x1400);
    // The relocated structural anchor supplies strong conflict evidence.
    f.put(0x1400, &[0x75, 1, 0xb8, 0x90, 0x90, 0x90, 0x90, 0xc3]);
    let r = f.run(&[0x1000], r4_variant("R"));
    assert!(matches!(
        r.refused.get(&0x1200),
        Some(Reason::BodyInconsistent(_))
    ));
    let inherited = f.run(&[0x1000], r4_variant("R-inh"));
    assert_eq!(inherited.funclets.get(&0x1400), Some(&"SEH finally"));
    assert!(matches!(
        inherited.refused.get(&0x1200),
        Some(Reason::BodyInconsistent(_))
    ));
    assert!(inherited.convergence.is_some());
}

#[test]
fn r6_cryptor_weak_jcc_cannot_swallow_a_relocated_start() {
    for relations in [false, true] {
        for random in [false, true] {
            let mut f = Fixture::new();
            f.branch(0x1000, 0xe8, 0x1200);
            f.put(0x1005, &[0xc3]);
            f.put(0x1200, &[0x6a, 7]);
            f.branch(0x1202, 0xe8, 0x1500);
            f.put(0x1500, &[0xeb, 0xfe]); // non-returning callee
            // 79 E8 = jns 0x11f1, swallowing the next function's E8.
            f.put(0x1207, &[if random { 0x79 } else { 0xcc }]);
            f.branch(0x1208, 0xe8, 0x1400);
            f.put(0x120d, &[0xc3]);
            f.put(0x1400, &[0xc3]);
            f.ptr(0x3000, 0x1208);
            let old = f.run(
                &[0x1000],
                Variant {
                    relations,
                    ..r4_variant("R-inh")
                },
            );
            assert_eq!(old.accepted.contains_key(&0x1208), !random);
            if random {
                assert_eq!(old.refused.get(&0x1208), Some(&Reason::InsideBody(0x1200)));
                assert!(
                    old.refusal_instructions[&0x1208]["covering"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|v| {
                            v["address"] == 0x1207 && v["bytes"] == "79e8" && v["weak"] == true
                        }),
                    "the diagnostic must name the charged swallowing instruction"
                );
            }
            let fixed = f.run(
                &[0x1000],
                Variant {
                    relations,
                    ..r4_variant("R-inh-sb")
                },
            );
            assert!(
                fixed.accepted.contains_key(&0x1208),
                "relocated entry lost: {:?}",
                fixed.refused
            );
            assert!(
                fixed.accepted.contains_key(&0x1400),
                "callee must retain support"
            );
            assert!(fixed.convergence.is_some());
            // Strong ownership still refuses this same relocated proposal.
            f.put(0x1200, &[0x90; 8]);
            let strong = f.run(
                &[0x1000],
                Variant {
                    relations,
                    ..r4_variant("R-inh-sb")
                },
            );
            assert_eq!(
                strong.refused.get(&0x1208),
                Some(&Reason::InsideBody(0x1200))
            );
        }
    }
}

#[test]
fn r6_instruction_trace_keeps_decode_paths_separate() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0x89, 0x45, 0xe4, 0x83]);
    let image = f.image(true);
    let walk = Walk {
        instructions: vec![(0x1000, 3), (0x1002, 2)],
        runs: vec![
            Run {
                lo: 0x1000,
                hi: 0x1003,
                tail: false,
                weak: false,
                edge: "jcc",
                origin: None,
                first_call: None,
            },
            Run {
                lo: 0x1002,
                hi: 0x1004,
                tail: false,
                weak: true,
                edge: "weak",
                origin: None,
                first_call: Some(0xff0),
            },
        ],
        ..Default::default()
    };
    let nodes = BTreeMap::from([(
        0x1000,
        Node {
            reason: Some(Reason::BodyInconsistent(0x1002)),
            ..Default::default()
        },
    )]);
    let proof = trace::refusals(
        &image,
        &nodes,
        &BTreeMap::from([(0x1000, walk)]),
        &Relations::default(),
    );
    let covering = proof[&0x1000]["covering"].as_array().unwrap();
    assert_eq!(
        covering.len(),
        2,
        "the weak E4 83 start must not borrow the strong MOV's byte interval"
    );
    assert!(
        covering
            .iter()
            .filter(|w| w["weak"] == false)
            .all(|w| w["address"] == 0x1000)
    );
}

fn cxx_defect(field: usize, value: u32) {
    let mut f = cxx_fixture(0x1993_0522);
    // Keep an independent proposal when the malformed handler pointer is zero.
    f.ptr(0x3084, 0x1500);
    f.immediate(0x1200, 0x3000);
    f.put(0x1205, &[0xc3]);
    let valid = f.run(&[0x1000], r4_variant("R-inh"));
    assert_eq!(
        valid.cxx_eh.len(),
        2,
        "valid table must refuse both funclets"
    );
    f.data[field..field + 4].copy_from_slice(&value.to_le_bytes());
    let invalid = f.run(&[0x1000], r4_variant("R-inh"));
    assert!(
        invalid.cxx_eh.is_empty(),
        "malformed table must publish no partial refusals"
    );
    for target in [0x1400, 0x1500] {
        assert!(
            invalid.accepted.contains_key(&target),
            "{target:x}: {:?}",
            invalid.refused
        );
    }
}

#[test]
fn r5_cxx_try_low_must_not_exceed_high() {
    cxx_defect(0x40, 1);
}

#[test]
fn r5_cxx_try_high_must_be_below_catch_high() {
    cxx_defect(0x48, 0);
}

#[test]
fn r5_cxx_catch_high_can_equal_max_state() {
    let mut f = cxx_fixture(0x1993_0522);
    f.immediate(0x1200, 0x3000);
    f.put(0x1205, &[0xc3]);
    f.data[0x48..0x4c].copy_from_slice(&2u32.to_le_bytes());
    let valid = f.run(&[0x1000], r4_variant("R-inh"));
    assert_eq!(valid.cxx_eh.len(), 2);
}

#[test]
fn r5_cxx_catch_high_must_not_exceed_max_state() {
    cxx_defect(0x48, 3);
}

#[test]
fn r5_cxx_unwind_to_state_must_not_be_below_minus_one() {
    cxx_defect(0x38, (-2i32) as u32);
}

#[test]
fn r5_cxx_null_handler_invalidates_the_whole_funcinfo() {
    cxx_defect(0x6c, 0);
}

#[test]
fn r4_cxx_eh_requires_a_code_reference_even_for_unreached_parent() {
    for magic in 0x1993_0520..=0x1993_0522 {
        let mut f = cxx_fixture(magic);
        let lookalike = f.run(&[0x1000], Variant::default());
        assert!(lookalike.accepted.contains_key(&0x1400));
        assert!(lookalike.accepted.contains_key(&0x1500));
        // An unreachable __ehhandler$-style mov eax,offset FuncInfo.
        f.put(0x1200, &[0xb8]);
        f.ptr(0x1201, 0x3000);
        f.put(0x1205, &[0xc3]);
        let anchored = f.run(&[0x1000], Variant::default());
        for at in [0x1400, 0x1500] {
            assert_eq!(
                anchored.refused.get(&at),
                Some(&Reason::ScopeFunclet(0x3000))
            );
            assert!(!anchored.walked.contains(&at));
        }
        assert!(!anchored.walked.contains(&0x1200));
        assert_eq!(anchored.cxx_eh.len(), 2);
    }
}

#[test]
fn r4_cxx_eh_rejects_bad_structure_without_partial_refusals() {
    for defect in 0..7 {
        let mut f = cxx_fixture(0x1993_0522);
        f.immediate(0x1200, 0x3000);
        f.put(0x1205, &[0xc3]);
        match defect {
            0 => f.data[0x38..0x3c].copy_from_slice(&2u32.to_le_bytes()), // toState >= maxState
            1 => {
                f.reloc.remove(&0x3008);
            }
            2 => {
                f.reloc.remove(&0x306c);
            }
            3 => f.data[4..8].copy_from_slice(&(rdex::limits::MAX_CXX_EH_STATES + 1).to_le_bytes()),
            4 => f.ptr(0x3008, 0x1000), // map in code
            5 => f.data[0x4c..0x50]
                .copy_from_slice(&(rdex::limits::MAX_CXX_EH_HANDLERS + 1).to_le_bytes()),
            6 => f.ptr(0x3010, 0x3ff8), // map exceeds section
            _ => unreachable!(),
        }
        let r = f.run(&[0x1000], Variant::default());
        assert!(r.cxx_eh.is_empty(), "partial table accepted: {defect}");
        assert!(
            r.accepted.contains_key(&0x1400),
            "{defect}: {:?}",
            r.refused
        );
    }
}

#[test]
fn r3_support_dependent_container_reaches_a_witness() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.immediate(0x1200, 0x1240);
    f.put(0x1205, &[0xc3]);
    f.put(0x1240, &[0xeb, 0xbe]);
    let r = f.run(&[0x1000], Variant::default());
    assert!(
        r.convergence.is_some(),
        "support/containment cycle: {:?}",
        r.round_state
    );
}

#[test]
fn r3_round_ceiling_without_a_witness_is_a_failure() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0xc3]);
    f.ptr(0x3000, 0x1200);
    f.put(0x1200, &[0x66; 15]);
    let r = f.run(
        &[0x1000],
        Variant {
            rounds: 1,
            ..Default::default()
        },
    );
    assert!(r.convergence.is_none());
    assert!(r.capped, "an empty walk queue is not a fixed-point witness");
    assert!(
        r.ceilings
            .contains("round ceiling without convergence witness")
    );
}

#[test]
fn r3_witness_requires_a_round_without_new_walks() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0xc3]);
    let r = f.run(&[0x1000], Variant::default());
    let round = r.convergence.expect("must converge");
    assert!(
        r.round_state[round - 1]["new_walks"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn r3_invalid_decode_after_call_is_local_but_branch_conflict_is_separate() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.branch(0x1200, 0xe8, 0x1400);
    f.put(0x1205, &[0x66; 15]);
    f.put(0x1400, &[0xc3]);
    let w = Variant {
        weak_after_call: true,
        weak_evidence: false,
        ..Default::default()
    };
    let r = f.run(&[0x1000], w);
    assert!(r.accepted.contains_key(&0x1200));
    assert_eq!(
        r.invalid_paths[&0x1200],
        vec![(0x1205, false, true, Some(0x1200))]
    );
    // A branch target is explicitly not the M-8 fall-through-only region.
    // R9's crossed-call state remains true, independently of that distinction.
    f.put(0x1205, &[0x75, 1, 0xb8, 0x90, 0x90, 0x90, 0x90, 0xc3]);
    let r = f.run(&[0x1000], w);
    assert!(r.accepted.contains_key(&0x1200));
}

#[test]
fn r3_post_call_branch_is_not_fall_through_only_ownership() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.branch(0x1005, 0xe8, 0x1240);
    f.put(0x100a, &[0xc3]);
    f.branch(0x1200, 0xe8, 0x1500);
    f.put(0x1205, &[0x75, 0x39, 0xc3]);
    f.put(0x1240, &[0xc3]);
    f.put(0x1500, &[0xc3]);
    let r = f.run(
        &[0x1000],
        Variant {
            weak_after_call: true,
            weak_evidence: false,
            ..Default::default()
        },
    );
    assert!(r.accepted.contains_key(&0x1200));
    assert_eq!(
        r.refused.get(&0x1240),
        Some(&Reason::InsideBody(0x1200)),
        "M-8 and R9 have distinct path scopes"
    );
}

#[test]
fn r3_dead_proposer_does_not_lend_call_like_evidence_to_a_root() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1100, &[0x90]);
    f.branch(0x1101, 0xe9, 0x1300);
    f.ptr(0x3000, 0x1300);
    f.put(0x1300, &[0xc3]);
    f.branch(0x1200, 0xe8, 0x1300);
    f.put(0x1205, &[0x75, 1, 0xb8, 0x90, 0x90, 0x90, 0x90, 0xc3]);
    let r = f.run(&[0x1000, 0x1100], Variant::default());
    assert!(matches!(
        r.refused.get(&0x1200),
        Some(Reason::BodyInconsistent(_))
    ));
    assert_eq!(r.refused.get(&0x1300), Some(&Reason::InsideBody(0x1100)));
}

// Synthetic PE32 only. No byte or seed comes from a development/held-out image.
struct Fixture {
    code: Vec<u8>,
    data: Vec<u8>,
    reloc: BTreeSet<u32>,
}
impl Fixture {
    fn new() -> Self {
        let mut s = Self {
            code: vec![0xcc; 0x1000],
            data: vec![0; 0x1000],
            reloc: BTreeSet::new(),
        };
        s.ptr(0x3ff0, 0);
        s
    }
    fn put(&mut self, at: u32, bytes: &[u8]) {
        let n = (at - 0x1000) as usize;
        self.code[n..n + bytes.len()].copy_from_slice(bytes);
    }
    fn branch(&mut self, at: u32, opcode: u8, target: u32) {
        self.put(at, &[opcode]);
        self.put(at + 1, &(target.wrapping_sub(at + 5) as i32).to_le_bytes());
    }
    fn ptr(&mut self, site: u32, target: u32) {
        let bytes = (0x1000_0000u32 + target).to_le_bytes();
        if site < 0x2000 {
            self.put(site, &bytes);
        } else {
            let at = (site - 0x3000) as usize;
            self.data[at..at + 4].copy_from_slice(&bytes);
        }
        self.reloc.insert(site);
    }
    fn immediate(&mut self, at: u32, target: u32) {
        self.put(at, &[0x68]);
        self.ptr(at + 1, target);
    }
    fn image(&self, relocations: bool) -> PeImage {
        let mut rel = Vec::new();
        if relocations {
            let mut pages: BTreeMap<u32, Vec<u16>> = BTreeMap::new();
            for &site in &self.reloc {
                pages
                    .entry(site & !0xfff)
                    .or_default()
                    .push(0x3000 | (site & 0xfff) as u16);
            }
            for (page, mut entries) in pages {
                if entries.len() % 2 != 0 {
                    entries.push(0);
                }
                rel.extend(page.to_le_bytes());
                rel.extend((8 + entries.len() as u32 * 2).to_le_bytes());
                for entry in entries {
                    rel.extend(entry.to_le_bytes());
                }
            }
        }
        let mut file = vec![0u8; 0x400];
        file[..2].copy_from_slice(b"MZ");
        file[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        file[0x40..0x44].copy_from_slice(b"PE\0\0");
        file[0x44..0x46].copy_from_slice(&0x14cu16.to_le_bytes());
        file[0x46..0x48].copy_from_slice(&3u16.to_le_bytes());
        file[0x54..0x56].copy_from_slice(&0xe0u16.to_le_bytes());
        file[0x56..0x58].copy_from_slice(&0x22u16.to_le_bytes());
        let o = 0x58;
        file[o..o + 2].copy_from_slice(&0x10bu16.to_le_bytes());
        for (offset, value) in [
            (16, 0x1000u32),
            (28, 0x1000_0000),
            (32, 0x1000),
            (36, 0x200),
            (56, 0x5000),
            (60, 0x400),
            (92, 16),
        ] {
            file[o + offset..o + offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        if relocations {
            let d = o + 96 + 5 * 8;
            file[d..d + 4].copy_from_slice(&0x4000u32.to_le_bytes());
            file[d + 4..d + 8].copy_from_slice(&(rel.len() as u32).to_le_bytes());
        }
        if self.data[0xd00..0xd04] != [0; 4] {
            for (directory, rva, size) in [(1, 0x3d00u32, 40u32), (12, 0x3da0, 8)] {
                let d = o + 96 + directory * 8;
                file[d..d + 4].copy_from_slice(&rva.to_le_bytes());
                file[d + 4..d + 8].copy_from_slice(&size.to_le_bytes());
            }
        }
        for (n, (name, rva, flags, data)) in [
            (".text", 0x1000u32, 0x6000_0020u32, self.code.clone()),
            (".rdata", 0x3000, 0x4000_0040, self.data.clone()),
            (".reloc", 0x4000, 0x4000_0040, rel),
        ]
        .into_iter()
        .enumerate()
        {
            let h = o + 0xe0 + n * 40;
            let raw = file.len();
            let size = data.len().max(1).div_ceil(0x200) * 0x200;
            file[h..h + name.len()].copy_from_slice(name.as_bytes());
            for (offset, value) in [
                (8, data.len().max(1) as u32),
                (12, rva),
                (16, size as u32),
                (20, raw as u32),
                (36, flags),
            ] {
                file[h + offset..h + offset + 4].copy_from_slice(&value.to_le_bytes());
            }
            file.resize(raw + size, 0);
            file[raw..raw + data.len()].copy_from_slice(&data);
        }
        PeImage::load(&file).unwrap()
    }
    fn run(&self, roots: &[u32], v: Variant) -> ResultSet {
        let image = self.image(true);
        let map = FunctionMap::of(&image, None);
        run_seeded(
            &image,
            &map,
            v,
            &mut || false,
            Some(&roots.iter().copied().collect()),
        )
        .unwrap()
    }
}

#[test]
fn taken_arm_call_and_m1() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0x75, 0x0e, 0xc3]);
    f.branch(0x1010, 0xe8, 0x1200);
    f.put(0x1015, &[0xc3]);
    f.put(0x1200, &[0xc3]);
    assert!(
        f.run(&[0x1000], Variant::default())
            .accepted
            .contains_key(&0x1200)
    );
    assert!(
        !f.run(
            &[0x1000],
            Variant {
                follow_jcc: false,
                ..Variant::default()
            }
        )
        .accepted
        .contains_key(&0x1200),
        "M1 must lose the taken-arm call"
    );
}

#[test]
fn tail_then_call_q1_thunk_inheritance_and_m3_m9i() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.branch(0x1100, 0xe9, 0x1200);
    f.branch(0x1200, 0xe9, 0x1300);
    f.put(0x1300, &[0xc3]);
    let good = f.run(&[0x1000, 0x1100], Variant::default());
    assert_eq!(
        good.accepted.get(&0x1300),
        Some(&BTreeSet::from([Source::JumpThunkTarget]))
    );
    assert_eq!(
        good.refused.get(&0x1200),
        Some(&Reason::JumpThunkTarget(0x1300))
    );
    assert!(
        !f.run(
            &[0x1000, 0x1100],
            Variant {
                tail_as_owned: true,
                ..Variant::default()
            }
        )
        .accepted
        .contains_key(&0x1300),
        "M3 must refute a tail-first call destination"
    );
    assert!(
        !f.run(
            &[0x1000, 0x1100],
            Variant {
                thunk_inheritance: false,
                ..Variant::default()
            }
        )
        .accepted
        .contains_key(&0x1300),
        "M9(i) must orphan the destination"
    );
}

#[test]
fn q2_callback_and_missed_anchor_label_are_the_same_structural_tradeoff() {
    // The callback and the catch continuation after an R2 miss deliberately
    // share bytes. One rule cannot claim incompatible expected outcomes.
    let mut f = Fixture::new();
    f.ptr(0x3000, 0x1300);
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0x90]);
    f.branch(0x1201, 0xe9, 0x1300);
    f.put(0x1300, &[0xc3]);
    for _meaning in ["callback-only", "catch continuation with missed R2 anchor"] {
        let narrow = f.run(&[0x1000], Variant::default());
        assert!(!narrow.accepted.contains_key(&0x1300));
        assert!(narrow.jump_demotions.contains(&0x1300));
        let any = f.run(
            &[0x1000],
            Variant {
                stop_any: true,
                ..Variant::default()
            },
        );
        assert!(
            any.accepted.contains_key(&0x1300),
            "M9(h) preserves callback and also the false label"
        );
    }
}

fn table_fixture(in_code: bool) -> Fixture {
    let mut f = Fixture::new();
    let table = if in_code { 0x1800 } else { 0x3000 };
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0xff, 0x24, 0x85]);
    f.ptr(0x1203, table);
    f.ptr(table, 0x1400);
    f.ptr(table + 4, 0x1420);
    f.branch(0x1400, 0xe8, 0x1500);
    f.put(0x1405, &[0xc3]);
    f.put(0x1420, &[0xc3]);
    f.put(0x1500, &[0xc3]);
    f
}

#[test]
fn jump_table_consumption_late_owner_and_permutation_m7() {
    for in_code in [false, true] {
        let f = table_fixture(in_code);
        let a = f.run(&[0x1000], Variant::default());
        let b = f.run(
            &[0x1000],
            Variant {
                reverse: true,
                ..Variant::default()
            },
        );
        assert!(a.accepted.contains_key(&0x1200));
        assert!(a.accepted.contains_key(&0x1500));
        assert!(!a.accepted.contains_key(&0x1400));
        assert!(!a.accepted.contains_key(&0x1420));
        assert_eq!(a.accepted, b.accepted);
        assert_eq!(a.refused, b.refused);
        assert_eq!(a.decoded, b.decoded);
        assert_eq!(a.max_table, 2);
    }
}

#[test]
fn no_relocations_price_is_visible_and_never_promoted() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0xc3]);
    let image = f.image(false);
    let map = FunctionMap::of(&image, None);
    let r = run(&image, &map, Variant::default(), &mut || false).unwrap();
    assert!(r.accepted.is_empty());
    assert_eq!(r.refused[&0x1200], Reason::NoRelocations);
    assert!(r.no_relocations_would_accept.contains(&0x1200));
}

#[test]
fn budget_and_round_cut_remain_not_judged() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0xc3]);
    for v in [
        Variant {
            bytes: Some(20),
            ..Variant::default()
        },
        Variant {
            rounds: 1,
            ..Variant::default()
        },
    ] {
        let r = f.run(&[0x1000], v);
        assert!(r.accepted.is_empty());
        assert_eq!(r.refused[&0x1200], Reason::NotJudged);
    }
}

#[test]
fn r9_is_local_after_call_and_m9b_g() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1300);
    // A false relocated immediate is followed by data with a relocation at
    // an opcode, after the call's fall-through. Only this segment is refused.
    f.immediate(0x1005, 0x1400);
    f.ptr(0x100a, 0x1500);
    for at in [0x1300, 0x1400, 0x1500] {
        f.put(at, &[0xc3]);
    }
    f.branch(0x1100, 0xe8, 0x1000);
    f.put(0x1105, &[0xc3]);
    let r = f.run(&[0x1100], Variant::default());
    assert!(r.accepted.contains_key(&0x1300));
    assert!(!r.accepted.contains_key(&0x1400));
    let broken = f.run(
        &[0x1100],
        Variant {
            r9: false,
            ..Variant::default()
        },
    );
    assert!(
        broken.accepted.contains_key(&0x1400),
        "M9(b): removing R9 exposes the data-derived pointer"
    );
}

#[test]
fn anchored_finally_owns_a_normal_path_call_into_its_interior() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0x6a, 0xfe]);
    f.immediate(0x1202, 0x3000);
    f.branch(0x1207, 0xe8, 0x1700);
    f.branch(0x120c, 0xe8, 0x1402);
    f.put(0x1211, &[0xc3]);
    f.put(0x1400, &[0x90, 0x90, 0xc3]);
    f.put(0x1700, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
    f.data[16..20].copy_from_slice(&0xffff_fffeu32.to_le_bytes());
    f.ptr(0x3018, 0x1400);
    let r = f.run(&[0x1000], Variant::default());
    assert!(r.accepted.contains_key(&0x1200));
    assert_eq!(r.funclets.get(&0x1400), Some(&"SEH finally"));
    assert!(!r.accepted.contains_key(&0x1402));
}

#[test]
fn late_owner_demotes_an_early_start_and_m9d() {
    let mut f = Fixture::new();
    f.immediate(0x1000, 0x1400);
    f.branch(0x1005, 0xe8, 0x1100);
    f.put(0x100a, &[0xc3]);
    f.branch(0x1100, 0xe8, 0x1200);
    f.put(0x1105, &[0xc3]);
    f.put(0x1200, &[0x0f, 0x85]);
    f.put(0x1202, &(0x1400i32 - 0x1206).to_le_bytes());
    f.put(0x1206, &[0xc3]);
    f.put(0x1400, &[0xc3]);
    let r = f.run(&[0x1000], Variant::default());
    assert!(!r.accepted.contains_key(&0x1400));
    assert_eq!(r.refused.get(&0x1400), Some(&Reason::InsideBody(0x1200)));
    assert!(
        f.run(
            &[0x1000],
            Variant {
                demote: false,
                ..Variant::default()
            }
        )
        .accepted
        .contains_key(&0x1400)
    );
}

#[test]
fn actual_mutual_containment_keeps_lowest_and_names_the_cycle() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.branch(0x1005, 0xe8, 0x1300);
    f.put(0x100a, &[0xc3]);
    for (at, target) in [(0x1200u32, 0x1300u32), (0x1300, 0x1200)] {
        f.put(at, &[0x0f, 0x85]);
        f.put(at + 2, &(target.wrapping_sub(at + 6) as i32).to_le_bytes());
        f.put(at + 6, &[0xc3]);
    }
    let r = f.run(&[0x1000], Variant::default());
    assert!(r.accepted.contains_key(&0x1200));
    assert!(!r.accepted.contains_key(&0x1300));
    assert_eq!(r.containment_cycles, 1);
}

#[test]
fn resolved_text_table_is_immutable_within_a_round_in_both_walk_orders() {
    let mut f = table_fixture(true);
    f.branch(0x17fb, 0xe8, 0x1500); // the call fall-through is the .text table
    let a = f.run(&[0x1200, 0x17fb], Variant::default());
    let b = f.run(
        &[0x1200, 0x17fb],
        Variant {
            reverse: true,
            ..Variant::default()
        },
    );
    assert_eq!(a.accepted, b.accepted);
    assert_eq!(a.refused, b.refused);
    assert_eq!(a.decoded, b.decoded);
    assert!(a.accepted.contains_key(&0x1500));
}

#[test]
fn call_discovery_publication_is_immutable_within_a_round() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1400);
    f.put(0x1005, &[0xc3]);
    f.put(0x1100, &[0x90]);
    f.branch(0x1101, 0xe9, 0x1400);
    f.put(0x1400, &vec![0x90; 128]);
    f.put(0x1480, &[0xc3]);
    let a = f.run(&[0x1000, 0x1100], Variant::default());
    let b = f.run(
        &[0x1000, 0x1100],
        Variant {
            reverse: true,
            ..Variant::default()
        },
    );
    assert_eq!(a.accepted, b.accepted);
    assert_eq!(a.refused, b.refused);
    assert_eq!(a.decoded, b.decoded);
}

#[test]
fn a_proposal_into_resolved_text_table_is_data_not_code() {
    let mut f = table_fixture(true);
    f.immediate(0x1100, 0x1800);
    f.put(0x1105, &[0xc3]);
    let r = f.run(&[0x1000, 0x1100], Variant::default());
    assert_eq!(r.refused.get(&0x1800), Some(&Reason::Data));
}

#[test]
fn known_direct_call_tail_stop_bounds_repeated_work_and_m10() {
    let mut f = Fixture::new();
    for (at, target) in [(0x1000, 0x1200), (0x1005, 0x1300), (0x100a, 0x1400)] {
        f.branch(at, 0xe8, target);
    }
    f.put(0x100f, &[0xc3]);
    for at in [0x1200, 0x1300] {
        f.put(at, &[0x90]);
        f.branch(at + 1, 0xe9, 0x1400);
    }
    f.put(0x1400, &vec![0x90; 0x200]);
    f.put(0x1600, &[0xc3]);
    let a = f.run(&[0x1000], Variant::default());
    let b = f.run(
        &[0x1000],
        Variant {
            stop_tail: false,
            ..Variant::default()
        },
    );
    assert_eq!(a.accepted, b.accepted);
    assert!(a.decoded < 700);
    assert!(
        b.top_walks.iter().map(|w| w.1).sum::<u64>()
            > a.top_walks.iter().map(|w| w.1).sum::<u64>() + 1000,
        "M10 should decode the large destination twice more"
    );
}

#[test]
fn after_call_only_ownership_is_a_measured_variant() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1300);
    f.put(0x1005, &[0xc3]);
    f.branch(0x1100, 0xe8, 0x1005);
    f.put(0x1105, &[0xc3]);
    f.put(0x1300, &[0xc3]);
    assert!(
        !f.run(&[0x1000, 0x1100], Variant::default())
            .accepted
            .contains_key(&0x1005)
    );
    assert!(
        f.run(
            &[0x1000, 0x1100],
            Variant {
                weak_after_call: true,
                ..Variant::default()
            }
        )
        .accepted
        .contains_key(&0x1005)
    );
}

#[test]
fn stronger_path_reuses_the_same_walk_decode_and_budget() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0x75, 0x0e]);
    f.branch(0x1002, 0xe8, 0x1300);
    f.put(0x1007, &[0xeb, 0x17]);
    f.put(0x1010, &[0x90, 0xeb, 0x0d]);
    f.put(0x1020, &[0xc3]);
    f.put(0x1300, &[0xc3]);
    let r = f.run(
        &[0x1000],
        Variant {
            bytes: Some(29),
            ..Variant::default()
        },
    );
    assert!(r.accepted.contains_key(&0x1300));
    assert_eq!(r.decoded, 15);
    assert_eq!(r.cut_walks, 0);
}

#[test]
fn hlt_terminates_the_walk() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0xf4]);
    f.branch(0x1001, 0xe8, 0x1300);
    f.put(0x1300, &[0xc3]);
    let r = f.run(&[0x1000], Variant::default());
    assert_eq!(r.decoded, 1);
    assert!(r.accepted.is_empty());
    assert!(!r.refused.contains_key(&0x1300));
}

#[test]
fn owned_dominates_tail_before_counting_jump_entered_demotions() {
    let mut f = Fixture::new();
    f.ptr(0x3000, 0x1400);
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0x0f, 0x85]);
    f.put(0x1202, &(0x1400i32 - 0x1206).to_le_bytes());
    f.branch(0x1206, 0xe9, 0x1400);
    f.put(0x1400, &[0xc3]);
    let r = f.run(&[0x1000], Variant::default());
    assert_eq!(r.refused.get(&0x1400), Some(&Reason::InsideBody(0x1200)));
    assert!(!r.jump_demotions.contains(&0x1400));
}

#[test]
fn a_decode_refused_by_r9_cannot_supply_overlap_evidence_against_a_real_start() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1300);
    f.put(0x1005, &[0xc3]);
    f.branch(0x12fa, 0xe8, 0x1400);
    f.put(0x12ff, &[0x66]);
    f.put(0x1300, &[0xb8]);
    f.ptr(0x1301, 0x3200);
    f.put(0x1305, &[0xc3]);
    f.put(0x1400, &[0xc3]);
    let r = f.run(&[0x1000, 0x12fa], Variant::default());
    assert!(
        r.accepted.contains_key(&0x1300),
        "the rejected 66 b8 imm16 decode is not an instruction boundary witness"
    );
}

#[test]
fn containment_reason_uses_lowest_surviving_owner_even_if_it_is_decided_later() {
    let live = BTreeSet::from([2, 3, 4, 5, 6]);
    let graph = BTreeMap::from([
        (4, BTreeSet::from([5])),
        (5, BTreeSet::from([2])),
        (2, BTreeSet::from([6])),
        (3, BTreeSet::from([6])),
    ]);
    let mut poll = || false;
    let mut cp = Checkpoint {
        asks: 0,
        ticks: 0,
        cancelled: false,
        poll: &mut poll,
    };
    let (demoted, _, unjudged) = contain(&live, &graph, &BTreeSet::new(), &mut cp);
    assert!(unjudged.is_empty());
    assert_eq!(demoted.get(&6), Some(&2));
}

#[test]
fn containment_repeats_scc_and_demoted_owners_do_not_own_m9d_f() {
    let live = BTreeSet::from([1, 2, 3, 4, 5]);
    // One SCC contains a residual 3<->4 cycle after 1 removes 2.
    let graph = BTreeMap::from([
        (1, BTreeSet::from([2])),
        (2, BTreeSet::from([1, 3])),
        (3, BTreeSet::from([4])),
        (4, BTreeSet::from([2, 3, 5])),
    ]);
    let mut poll = || false;
    let mut cp = Checkpoint {
        asks: 0,
        ticks: 0,
        cancelled: false,
        poll: &mut poll,
    };
    let (d, cycles, unjudged) = contain(&live, &graph, &BTreeSet::new(), &mut cp);
    assert!(unjudged.is_empty());
    assert_eq!(d, BTreeMap::from([(2, 1), (4, 3)]));
    assert_eq!(cycles, 2);
    // 5 survives: its only owner 4 was demoted. Proposal cycles are not here.
    assert!(!d.contains_key(&5));
}

#[test]
fn support_cycles_are_reachability_not_containment_m9j() {
    let allowed = BTreeSet::from([1, 2, 3, 4]);
    let graph = BTreeMap::from([(1, vec![2]), (2, vec![3]), (3, vec![2])]);
    let mut poll = || false;
    let mut cp = Checkpoint {
        asks: 0,
        ticks: 0,
        cancelled: false,
        poll: &mut poll,
    };
    assert_eq!(
        reachable(&allowed, &graph, &BTreeSet::from([1]), &mut cp),
        BTreeSet::from([1, 2, 3])
    );
    assert!(
        reachable(&allowed, &graph, &BTreeSet::from([4]), &mut cp)
            .is_disjoint(&BTreeSet::from([2, 3]))
    );
}

#[test]
fn real_recursive_pair_lives_with_a_table_proposer_and_dies_with_garbage() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.branch(0x1200, 0xe8, 0x1400);
    f.put(0x1205, &[0xc3]);
    f.branch(0x1400, 0xe8, 0x1500);
    f.put(0x1405, &[0xc3]);
    f.branch(0x1500, 0xe8, 0x1400);
    f.put(0x1505, &[0xc3]);
    let supported = f.run(&[0x1000], Variant::default());
    assert!(supported.accepted.contains_key(&0x1400));
    assert!(supported.accepted.contains_key(&0x1500));
    // A later enclosing owner demotes 1200 after the recursive pair has
    // actually been proposed/walked. Invalid-after-call is not R6(a).
    f.branch(0x1005, 0xe8, 0x1100);
    f.put(0x100a, &[0xc3]);
    f.branch(0x1100, 0xe8, 0x11ff);
    f.put(0x1105, &[0xc3]);
    f.put(0x11ff, &[0xb8]); // 1200's call is inside mov imm32

    let garbage = f.run(&[0x1000], Variant::default());
    assert!(!garbage.accepted.contains_key(&0x1200));
    assert!(matches!(
        garbage.refused.get(&0x1400),
        Some(Reason::ProposerDemoted(_))
    ));
    assert!(matches!(
        garbage.refused.get(&0x1500),
        Some(Reason::ProposerDemoted(_))
    ));
}

#[test]
fn cooperative_cancellation_is_visible() {
    let mut f = Fixture::new();
    f.code.fill(0x90);
    let image = f.image(true);
    let map = FunctionMap::of(&image, None);
    let r = run(&image, &map, Variant::default(), &mut || true).unwrap();
    assert!(r.cancelled);
    assert!(r.asks > 0);
    assert!(r.accepted.is_empty());
}

#[test]
fn r2_fix1_round_zero_never_walks_a_refused_proposal() {
    let mut f = Fixture::new();
    f.ptr(0x3000, 0x1040);
    f.put(0x1000, &[0x75, 0x3e, 0xc3]);
    f.put(0x1040, &[0xc3]);
    let r = f.run(&[0x1000], Variant::default());
    assert_eq!(r.refused.get(&0x1040), Some(&Reason::InsideBody(0x1000)));
    assert!(!r.top_walks.iter().any(|w| w.0 == 0x1040));
}

#[test]
fn r2_fix2_round_memo_preserves_union_under_permutation() {
    let mut f = Fixture::new();
    for at in [0x1000u32, 0x1100] {
        f.put(at, &[0x0f, 0x85]);
        f.put(at + 2, &(0x1400i32 - (at + 6) as i32).to_le_bytes());
        f.put(at + 6, &[0xc3]);
    }
    f.put(0x1400, &[0x90; 200]);
    f.put(0x14c8, &[0xc3]);
    let a = f.run(&[0x1000, 0x1100], Variant::default());
    for reverse in [false, true] {
        let b = f.run(
            &[0x1000, 0x1100],
            Variant {
                memo: false,
                reverse,
                ..Default::default()
            },
        );
        let c = f.run(
            &[0x1000, 0x1100],
            Variant {
                reverse,
                ..Default::default()
            },
        );
        assert_eq!(a.accepted, b.accepted);
        assert_eq!(a.refused, b.refused);
        assert_eq!(a.accepted, c.accepted);
        assert_eq!(a.refused, c.refused);
        assert_eq!(a.decoded, c.decoded);
        assert!(a.decoded + 150 < b.decoded);
    }
}

#[test]
fn r2_fix3_dead_owner_releases_an_unwalked_start() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.branch(0x1005, 0xe8, 0x1100);
    f.put(0x100a, &[0xc3]);
    f.branch(0x1100, 0xe8, 0x1150);
    f.put(0x1105, &[0xc3]);
    // The proposal arrives after 1200 has already claimed the target, but
    // before 11ff's later walk refutes 1200. Thus 1240 is still unwalked.
    f.immediate(0x1150, 0x1240);
    f.branch(0x1155, 0xe8, 0x11ff);
    f.put(0x115a, &[0xc3]);
    f.put(0x11ff, &[0xb8, 0x75, 0x3e, 0xc3, 0x90, 0xc3]);
    f.branch(0x1240, 0xe8, 0x1500);
    f.put(0x1245, &[0xc3]);
    f.put(0x1500, &[0xc3]);
    let a = f.run(&[0x1000], Variant::default());
    assert!(!a.accepted.contains_key(&0x1200));
    assert!(
        a.accepted.contains_key(&0x1240),
        "unwalked candidate must be judged again"
    );
    assert!(
        a.accepted.contains_key(&0x1500),
        "revived owner must actually be walked"
    );
}

#[test]
fn r2_fix4_invalid_on_an_arm_is_local_but_strong_entry_is_bad() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0x75, 0x3e]);
    f.branch(0x1202, 0xe8, 0x1500);
    f.put(0x1207, &[0xc3]);
    f.put(0x1240, &[0x66; 15]);
    f.put(0x1500, &[0xc3]);
    let a = f.run(&[0x1000], Variant::default());
    assert!(a.accepted.contains_key(&0x1200));
    assert!(a.accepted.contains_key(&0x1500));
    f.put(0x1200, &[0x66; 15]);
    let invalid = f.run(&[0x1000], Variant::default());
    assert_eq!(invalid.rule.get(&0x1200), Some(&"R6(a)"));
    assert!(matches!(
        invalid.refused.get(&0x1200),
        Some(Reason::BodyInconsistent(0x1200))
    ));
}

#[test]
fn r2_fix5_overlap_blames_the_misaligned_decode_only() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.branch(0x1005, 0xe8, 0x1201);
    f.put(0x100a, &[0xc3]);
    f.put(0x1200, &[0xb8, 0x90, 0x90, 0x90, 0x90, 0xc3]);
    let a = f.run(&[0x1000], Variant::default());
    assert!(a.accepted.contains_key(&0x1200));
    assert_eq!(a.refused.get(&0x1201), Some(&Reason::Overlap(0x1200)));
    let b = f.run(
        &[0x1000],
        Variant {
            reverse: true,
            ..Default::default()
        },
    );
    assert_eq!(a.accepted, b.accepted);
    assert_eq!(a.refused, b.refused);
}

#[test]
fn r2_fix6_r9_resets_at_a_branch_target_discovered_later() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0x75, 0x2e]);
    f.branch(0x1002, 0xe8, 0x1300);
    f.immediate(0x1007, 0x1400);
    f.immediate(0x100c, 0x1500);
    f.ptr(0x1011, 0x1600);
    f.put(0x1030, &[0xeb, 0xda]); // backwards edge to 100c
    for at in [0x1300, 0x1400, 0x1500, 0x1600] {
        f.put(at, &[0xc3]);
    }
    let a = f.run(&[0x1000], Variant::default());
    assert!(a.accepted.contains_key(&0x1400));
    assert!(!a.accepted.contains_key(&0x1500));
}

#[test]
fn r2_fix7_auxiliary_decodes_are_charged_and_reason_is_specific() {
    let mut f = Fixture::new();
    f.ptr(0x3000, 0x1200);
    f.branch(0x1200, 0xe9, 0x1300);
    f.put(0x1300, &[0xc3]);
    f.put(0x1000, &[0xc3]);
    let a = f.run(&[0x1000], Variant::default());
    assert_eq!(
        a.refused.get(&0x1200),
        Some(&Reason::JumpThunkTarget(0x1300))
    );
    assert!(
        a.round_bytes
            .iter()
            .map(|r| r.get("auxiliary").copied().unwrap_or(0))
            .sum::<u64>()
            >= 6
    );
    assert_eq!(
        a.decoded,
        a.round_bytes.iter().flat_map(|r| r.values()).sum::<u64>()
    );
    let b = f.run(
        &[0x1000],
        Variant {
            bytes: Some(14),
            ..Default::default()
        },
    );
    assert_eq!(b.rounds, 0);
}

#[test]
fn r2_fix8_eh4_unreached_parent_and_unreferenced_lookalike() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0xc3]);
    f.put(0x1400, &[0xc3]);
    f.data[16..20].copy_from_slice(&0xffff_fffeu32.to_le_bytes());
    f.ptr(0x3018, 0x1400);
    let no_ref = f.run(&[0x1000], Variant::default());
    assert!(no_ref.accepted.contains_key(&0x1400));
    f.immediate(0x1200, 0x3000);
    f.put(0x1205, &[0xc3]);
    let anchored = f.run(&[0x1000], Variant::default());
    assert_eq!(
        anchored.refused.get(&0x1400),
        Some(&Reason::ScopeFunclet(0x3000))
    );
    assert!(
        !anchored
            .top_walks
            .iter()
            .any(|w| w.0 == 0x1200 || w.0 == 0x1400)
    );
    assert_eq!(anchored.rule.get(&0x1400), Some(&"R2"));
}

#[test]
fn m8_branch_entry_into_after_call_code_is_strong() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0x75, 5]);
    f.branch(0x1002, 0xe8, 0x1300);
    f.put(0x1007, &[0xc3]);
    f.branch(0x1100, 0xe8, 0x1007);
    f.put(0x1105, &[0xc3]);
    f.put(0x1300, &[0xc3]);
    for weak_evidence in [true, false] {
        let a = f.run(
            &[0x1000, 0x1100],
            Variant {
                weak_after_call: true,
                weak_evidence,
                ..Default::default()
            },
        );
        assert!(
            !a.accepted.contains_key(&0x1007),
            "a branch entry defeats after-call-only ownership"
        );
    }
}

#[test]
fn w_excludes_weak_instructions_from_overlap_evidence() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1300);
    f.put(0x1005, &[0xb8, 0x90, 0x90, 0x90, 0x90, 0xc3]);
    f.branch(0x1100, 0xe8, 0x1006);
    f.put(0x1105, &[0xc3]);
    f.put(0x1300, &[0xc3]);
    let m = f.run(
        &[0x1000, 0x1100],
        Variant {
            weak_after_call: true,
            ..Default::default()
        },
    );
    assert_eq!(m.refused.get(&0x1006), Some(&Reason::Overlap(0x1005)));
    let w = f.run(
        &[0x1000, 0x1100],
        Variant {
            weak_after_call: true,
            weak_evidence: false,
            ..Default::default()
        },
    );
    assert!(w.accepted.contains_key(&0x1006));
}

#[test]
fn r2_fix7_invalid_last_decode_keeps_its_rule_instead_of_budget_reason() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0x90]);
    f.put(0x1201, &[0x66; 15]);
    let r = f.run(
        &[0x1000],
        Variant {
            bytes: Some(23),
            ..Default::default()
        },
    );
    assert_eq!(r.decoded, 23);
    assert_eq!(
        r.refused.get(&0x1200),
        Some(&Reason::BodyInconsistent(0x1201))
    );
    assert_eq!(r.rule.get(&0x1200), Some(&"R6(a)"));
}

#[test]
fn r2_fix5_overlap_beats_insidebody_from_another_live_owner() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0x0f, 0x85]);
    f.put(0x1002, &(0x1201i32 - 0x1006).to_le_bytes());
    f.branch(0x1006, 0xe8, 0x1200);
    f.branch(0x100b, 0xe8, 0x1201);
    f.put(0x1010, &[0xc3]);
    f.put(0x1200, &[0xb8, 0x90, 0x90, 0x90, 0x90, 0xc3]);
    let r = f.run(&[0x1000], Variant::default());
    assert!(r.accepted.contains_key(&0x1200));
    assert_eq!(r.refused.get(&0x1201), Some(&Reason::Overlap(0x1200)));
}

#[test]
fn relation_memo_matches_uncached_live_geometry_and_avoids_rescans() {
    for in_code in [false, true] {
        let mut f = table_fixture(in_code);
        f.put(0x1100, &[0x75, 5]);
        f.branch(0x1102, 0xe8, 0x1600);
        f.put(0x1107, &[0xb8, 0x90, 0x90, 0x90, 0x90, 0xc3]);
        f.branch(0x1600, 0xe8, 0x1108);
        f.put(0x1605, &[0xc3]);
        for variant in variants().into_iter().filter(|v| !v.withhold_cf) {
            for reverse in [false, true] {
                let cached = f.run(&[0x1000, 0x1100], Variant { reverse, ..variant });
                let old = f.run(
                    &[0x1000, 0x1100],
                    Variant {
                        relations: false,
                        reverse,
                        ..variant
                    },
                );
                assert_eq!(cached.accepted, old.accepted);
                assert_eq!(cached.refused, old.refused);
                assert_eq!(cached.decoded, old.decoded);
                assert_eq!(cached.unique_bytes, old.unique_bytes);
                assert_eq!(cached.round_bytes, old.round_bytes);
                assert_eq!(cached.jump_demotions, old.jump_demotions);
                assert_eq!(cached.rule, old.rule);
                assert!(cached.relation_instruction_scans < old.relation_instruction_scans);
            }
        }
    }
}

#[test]
fn w_weak_decode_cannot_refute_its_own_start_through_a_conflict() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.branch(0x1100, 0xe8, 0x1206);
    f.put(0x1105, &[0xc3]);
    f.branch(0x1200, 0xe8, 0x1300);
    f.put(0x1205, &[0x66, 0xb8, 0x90, 0x90, 0x90, 0x90, 0xc3]);
    f.put(0x1300, &[0xc3]);
    let m = f.run(
        &[0x1000, 0x1100],
        Variant {
            weak_after_call: true,
            ..Default::default()
        },
    );
    assert!(m.accepted.contains_key(&0x1200));
    assert!(!m.accepted.contains_key(&0x1206));
    let w = f.run(
        &[0x1000, 0x1100],
        Variant {
            weak_after_call: true,
            weak_evidence: false,
            ..Default::default()
        },
    );
    assert!(w.accepted.contains_key(&0x1206));
    assert!(
        w.accepted.contains_key(&0x1200),
        "weak decode at 1209 is not evidence against its owner"
    );
    assert!(w.accepted.contains_key(&0x1300));
}

#[test]
fn r7_strength_is_a_decoded_start_not_a_covered_byte() {
    for relations in [false, true] {
        let mut f = Fixture::new();
        f.branch(0x1000, 0xe8, 0x1200);
        f.put(0x1005, &[0xc3]);
        f.put(0x1200, &[0x75, 0x0e]); // strong branch to MOV
        f.branch(0x1202, 0xe8, 0x1500);
        f.put(0x1500, &[0xeb, 0xfe]);
        f.put(0x1207, &[0xe3, 9, 0xc3]); // weak JECXZ into MOV
        f.put(0x1210, &[0x89, 0x45, 0xe4, 0x83, 0xc0, 1, 0xc3]);
        let old = f.run(
            &[0x1000],
            Variant {
                relations,
                ..r4_variant("R-inh")
            },
        );
        assert!(matches!(
            old.refused.get(&0x1200),
            Some(Reason::BodyInconsistent(0x1212))
        ));
        let fixed = f.run(
            &[0x1000],
            Variant {
                relations,
                ..r4_variant("R-inh-s")
            },
        );
        assert!(fixed.accepted.contains_key(&0x1200), "{:?}", fixed.refused);
        // Two genuinely strong overlapping decodes must still conflict.
        f.put(0x1202, &[0xe3, 0x0e, 0xc3]);
        let strong = f.run(
            &[0x1000],
            Variant {
                relations,
                ..r4_variant("R-inh-s")
            },
        );
        assert!(matches!(
            strong.refused.get(&0x1200),
            Some(Reason::BodyInconsistent(_))
        ));
    }
}

#[test]
fn r7_a_weak_instruction_start_stays_refused() {
    for relations in [false, true] {
        for own in [false, true] {
            let mut f = Fixture::new();
            f.branch(0x1000, 0xe8, 0x1200);
            f.put(0x1005, &[0xc3]);
            f.branch(0x1200, 0xe8, 0x1500);
            f.put(0x1500, &[0xeb, 0xfe]);
            f.put(0x1210, &[0xc3]);
            if own {
                f.immediate(0x1205, 0x1210);
                f.put(0x120a, &[0x90; 6]);
            } else {
                f.put(0x1205, &[0x90; 11]);
                f.ptr(0x3000, 0x1210);
            }
            let r = f.run(
                &[0x1000],
                Variant {
                    relations,
                    ..r4_variant("R-inh-sb")
                },
            );
            assert_eq!(
                r.refused.get(&0x1210),
                Some(&Reason::InsideBody(0x1200)),
                "own={own}: {:?}",
                r.refused
            );
        }
    }
}

#[test]
fn r7_provenance_does_not_split_measured_runs() {
    let mut walk = Walk::default();
    walk.cover(
        0x1000,
        0x1002,
        false,
        true,
        ("jcc", Some(0x900)),
        Some(0x800),
    );
    walk.cover(
        0x1002,
        0x1004,
        false,
        true,
        ("jcc", Some(0x902)),
        Some(0x800),
    );
    assert_eq!(
        walk.runs.len(),
        1,
        "diagnostic origin must not change geometry or ticks"
    );
    assert_eq!((walk.runs[0].lo, walk.runs[0].hi), (0x1000, 0x1004));
}

#[test]
fn r7_weak_table_marks_are_measured_without_changing_refusals() {
    for name in ["R-inh", "R-inh-sb"] {
        let mut f = Fixture::new();
        f.branch(0x1000, 0xe8, 0x1200);
        f.put(0x1005, &[0xc3]);
        f.branch(0x1200, 0xe8, 0x1500);
        f.put(0x1500, &[0xeb, 0xfe]);
        f.put(0x1205, &[0xff, 0x24, 0x85]);
        f.ptr(0x1208, 0x3000);
        f.ptr(0x3000, 0x1400);
        f.put(0x1400, &[0xc3]);
        let weak = f.run(&[0x1000], r4_variant(name));
        assert_eq!(weak.refused.get(&0x1400), Some(&Reason::Data));
        assert!(weak.weak_data_proposals.iter().any(|p| p["site"] == 0x3000
            && p["target"] == 0x1400
            && p["stage"] == "consumed check"));
        let strong = f.run(&[0x1000, 0x1205], r4_variant(name));
        assert_eq!(strong.refused.get(&0x1400), Some(&Reason::Data));
        assert!(
            strong
                .weak_data_proposals
                .iter()
                .all(|p| p["site"] != 0x3000),
            "a strong table read must dominate weak marks"
        );
    }
}

#[test]
fn s2a_cross_owner_weak_start_is_not_strong_conflict_evidence() {
    // B also covers the byte through an aligned strong decode. That must not
    // turn B's separate, weak-only decode at 1212 into evidence against A.
    let mut a = Walk::default();
    a.cover(0x1210, 0x1213, false, false, ("jcc", None), None);
    a.instructions.push((0x1210, 3));
    let mut b = Walk::default();
    b.cover(0x1210, 0x1213, false, false, ("jcc", None), None);
    b.cover(
        0x1212,
        0x1214,
        false,
        true,
        ("jcc", Some(0x1405)),
        Some(0x1400),
    );
    b.instructions.extend([(0x1210, 3), (0x1212, 2)]);
    let walks = BTreeMap::from([(0x1200, a), (0x1400, b)]);
    let nodes = BTreeMap::from([(0x1200, Node::default()), (0x1400, Node::default())]);
    let mut relations = Relations::default();
    let mut poll = || false;
    let mut cp = Checkpoint {
        asks: 0,
        ticks: 0,
        cancelled: false,
        poll: &mut poll,
    };
    relations.sync(
        &nodes,
        &walks,
        false,
        r4_variant("R-inh-s").path_strength,
        &mut cp,
    );
    assert!(
        !relations.alignment.contains_key(&(0x1200, 0x1400)),
        "weak B must not be demoted by A: {:?}",
        relations.alignment
    );
    for cached in [false, true] {
        let mut f = Fixture::new();
        f.branch(0x1000, 0xe8, 0x1200);
        f.branch(0x1100, 0xe8, 0x1400);
        f.put(0x1005, &[0xc3]);
        f.put(0x1105, &[0xc3]);
        f.put(0x1200, &[0x90; 16]);
        f.put(0x1210, &[0x89, 0x45, 0xe4, 0x83, 0xc0, 1, 0xc3]);
        f.put(0x1400, &[0x75, 0x0e]);
        f.branch(0x1402, 0xe8, 0x1500);
        // Use near Jcc for the weak cross-owner edge, without overlapping
        // branch encodings in B's own entry block.
        f.put(0x1407, &[0x0f, 0x84]);
        f.put(0x1409, &(0x1212i32 - 0x140d).to_le_bytes());
        f.put(0x140d, &[0xc3]);
        f.branch(0x1410, 0xe9, 0x1210);
        f.put(0x1500, &[0xeb, 0xfe]);
        let r = f.run(
            &[0x1000, 0x1100],
            Variant {
                relations: cached,
                ..r4_variant("R-inh-s")
            },
        );
        assert!(r.accepted.contains_key(&0x1200), "{:?}", r.refused);
        assert!(r.accepted.contains_key(&0x1400), "{:?}", r.refused);
    }
}

#[test]
fn s2a_cxx_handler_slot_does_not_refuse_an_independent_strong_call() {
    for relations in [false, true] {
        let mut f = cxx_fixture(0x1993_0522);
        f.immediate(0x1700, 0x3000);
        f.put(0x1705, &[0xc3]);
        f.branch(0x1000, 0xe8, 0x1400);
        f.put(0x1005, &[0xc3]);
        let r = f.run(
            &[0x1000],
            Variant {
                cxx_site: true,
                relations,
                ..r4_variant("R-inh-sb")
            },
        );
        assert_eq!(
            r.accepted.get(&0x1400),
            Some(&BTreeSet::from([Source::DirectCall])),
            "{:?}",
            r.refused
        );
        assert_eq!(r.refused.get(&0x1500), Some(&Reason::ScopeFunclet(0x3000)));
    }
}

#[test]
fn s2a_scope_proposes_only_direct_calls_and_does_not_read_scope_tables() {
    for relations in [false, true] {
        let mut f = Fixture::new();
        f.immediate(0x1000, 0x1600);
        f.branch(0x1005, 0xe8, 0x1200);
        f.branch(0x100a, 0xe8, 0x1800);
        f.put(0x100f, &[0xc3]);
        f.ptr(0x3000, 0x1700);
        f.branch(0x1800, 0xe9, 0x1900);
        for at in [0x1200, 0x1600, 0x1700, 0x1900] {
            f.put(at, &[0xc3]);
        }
        let full = f.run(
            &[0x1000],
            Variant {
                relations,
                ..frozen()
            },
        );
        for at in [0x1200, 0x1600, 0x1700, 0x1900] {
            assert!(full.accepted.contains_key(&at));
        }
        let scope = f.run(
            &[0x1000],
            Variant {
                relations,
                ..r4_variant("S2-scope")
            },
        );
        assert_eq!(
            scope.accepted,
            BTreeMap::from([(0x1200, BTreeSet::from([Source::DirectCall]))])
        );
        assert_eq!(
            scope.refused.get(&0x1800),
            Some(&Reason::JumpThunkTarget(0x1900))
        );
        assert!(!scope.first_proposers.contains_key(&0x1600));
        assert!(!scope.first_proposers.contains_key(&0x1700));
        assert!(!scope.first_proposers.contains_key(&0x1900));
        // Unreached, structurally valid EH4 table must not hide a called target.
        let mut f = Fixture::new();
        f.branch(0x1000, 0xe8, 0x1400);
        f.put(0x1005, &[0xc3]);
        f.immediate(0x1200, 0x3000);
        f.put(0x1205, &[0xc3]);
        f.put(0x1400, &[0xc3]);
        f.data[16..20].copy_from_slice(&0xffff_fffeu32.to_le_bytes());
        f.ptr(0x3018, 0x1400);
        let scope = f.run(
            &[0x1000],
            Variant {
                relations,
                ..r4_variant("S2-scope")
            },
        );
        assert!(scope.accepted.contains_key(&0x1400));
        assert!(scope.eh4.is_empty() && scope.cxx_eh.is_empty() && scope.funclets.is_empty());
    }
}

#[test]
fn s2a_cxx_slot_refusal_precedes_thunk_forwarding() {
    let mut f = cxx_fixture(0x1993_0522);
    f.immediate(0x1700, 0x3000);
    f.put(0x1705, &[0xc3]);
    f.branch(0x1400, 0xe9, 0x1600);
    f.put(0x1600, &[0xc3]);
    let r = f.run(&[0x1000], r4_variant("R-inh-sb-ehu"));
    assert_eq!(r.refused.get(&0x1400), Some(&Reason::ScopeFunclet(0x3000)));
    assert!(!r.accepted.contains_key(&0x1600));
    // A separate call still forwards through the thunk by R3.
    f.branch(0x1000, 0xe8, 0x1400);
    f.put(0x1005, &[0xc3]);
    let r = f.run(&[0x1000], r4_variant("R-inh-sb-ehu"));
    assert_eq!(
        r.accepted.get(&0x1600),
        Some(&BTreeSet::from([Source::JumpThunkTarget]))
    );
}

#[test]
fn s2a_cxx_registration_preserves_walked_calls_and_r1_ownership() {
    for relations in [false, true] {
        let mut f = cxx_fixture(0x1993_0522);
        f.immediate(0x1100, 0x1700);
        f.put(0x1105, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
        f.put(0x1700, &[0xb8]);
        f.ptr(0x1701, 0x3000);
        f.branch(0x1705, 0xe9, 0x1800);
        f.put(0x1800, &[0xc3]);
        f.branch(0x1000, 0xe8, 0x1400);
        f.put(0x1005, &[0xc3]);
        f.branch(0x1400, 0xe8, 0x1600);
        f.put(0x1405, &[0xc3]);
        f.put(0x1600, &[0xc3]);
        let v = Variant {
            relations,
            ..r4_variant("R-inh-sb-ehu")
        };
        f.put(0x1000, &[0xc3]);
        let registered_only = f.run(&[0x1000, 0x1100], v);
        assert!(
            registered_only.accepted.contains_key(&0x1600),
            "a call found only by the registered handler walk must survive: {:?}",
            registered_only.refused
        );
        f.branch(0x1000, 0xe8, 0x1400);
        let called = f.run(&[0x1000, 0x1100], v);
        assert!(
            called.accepted.contains_key(&0x1600),
            "FuncInfo body calls must still be traversed: {:?}",
            called.refused
        );
        assert_eq!(
            called.refused.get(&0x1400),
            Some(&Reason::InsideBody(0x1100)),
            "the independent proposal is judged by R1, not a target-global EH refusal"
        );
        assert!(!called.funclets.contains_key(&0x1400));
        assert!(called.cxx_slot_refusals.contains(&(0x3000, 0x3034, 0x1400)));
        // All handler slots remain separately refused. An independent data
        // reference is still subject to the same ordinary body-ownership rule.
        f.put(0x1000, &[0xc3]);
        f.ptr(0x306c, 0x1400);
        f.ptr(0x3100, 0x1400);
        let pointed = f.run(&[0x1000, 0x1100], v);
        assert_eq!(
            pointed.refused.get(&0x1400),
            Some(&Reason::InsideBody(0x1100))
        );
        assert!(pointed.accepted.contains_key(&0x1600));
        for site in [0x3034, 0x306c] {
            assert!(pointed.cxx_slot_refusals.contains(&(0x3000, site, 0x1400)));
        }
    }
}

#[test]
fn s2a_an_independent_data_slot_is_judged_separately_from_all_handler_slots() {
    let mut f = cxx_fixture(0x1993_0522);
    f.immediate(0x1700, 0x3000);
    f.put(0x1705, &[0xc3]);
    f.ptr(0x306c, 0x1400);
    f.ptr(0x3100, 0x1400);
    let r = f.run(&[0x1000], r4_variant("R-inh-sb-ehu"));
    assert_eq!(
        r.accepted.get(&0x1400),
        Some(&BTreeSet::from([Source::RelocatedPointer]))
    );
    for site in [0x3034, 0x306c] {
        assert!(r.cxx_slot_refusals.contains(&(0x3000, site, 0x1400)));
    }
}

fn anchored_only_cxx_fixture() -> Fixture {
    let mut f = cxx_fixture(0x1993_0522);
    f.immediate(0x1100, 0x1700);
    f.put(0x1105, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
    f.put(0x1700, &[0xb8]);
    f.ptr(0x1701, 0x3000);
    // Tests may suppress the scan route while keeping the same valid image.
    f.branch(0x1705, 0xe9, 0x1800);
    f.put(0x1800, &[0xc3]);
    f
}

#[test]
fn s2a_r2_invalid_anchored_funcinfo_gives_no_evidence() {
    let mut f = anchored_only_cxx_fixture();
    f.reloc.remove(&0x3034);
    f.branch(0x1400, 0xe8, 0x1600);
    f.put(0x1405, &[0xc3]);
    f.put(0x1600, &[0xc3]);
    let v = r4_variant("R-inh-sb-ehu");
    let r = f.run(&[0x1000, 0x1100], v);
    assert_eq!(
        r.cxx_route_status.get(&("anchored", 0x3000)).copied(),
        Some("refused")
    );
    assert!(
        !r.first_proposers.contains_key(&0x1600),
        "invalid metadata must not walk the unproposed handler"
    );
    assert!(r.cxx_slot_refusals.is_empty());
    // An independent call can still reach the same body normally.
    f.branch(0x1000, 0xe8, 0x1400);
    f.put(0x1005, &[0xc3]);
    let r = f.run(&[0x1000, 0x1100], v);
    assert!(r.accepted.contains_key(&0x1400), "{:?}", r.refused);
    assert!(r.accepted.contains_key(&0x1600));
}

#[test]
fn s2a_r2_valid_anchored_only_funcinfo_refuses_its_slot() {
    let f = anchored_only_cxx_fixture();
    let r = f.run(
        &[0x1000, 0x1100],
        Variant {
            cxx_scan_skip: Some(0x3000),
            ..r4_variant("R-inh-sb-ehu")
        },
    );
    assert!(r.cxx_slot_refusals.contains(&(0x3000, 0x3034, 0x1400)));
    assert!(r.cxx_slot_refusals.contains(&(0x3000, 0x306c, 0x1500)));
}

#[test]
fn s2a_r2_walked_registration_respects_scope_gate() {
    let mut f = anchored_only_cxx_fixture();
    // A second walked root registers EH4 through a handler touching FS:[0].
    f.immediate(0x1200, 0x3200);
    f.branch(0x1205, 0xe8, 0x1800);
    f.put(0x120a, &[0xc3]);
    f.put(0x1800, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
    f.data[0x210..0x214].copy_from_slice(&0xffff_fffeu32.to_le_bytes());
    f.ptr(0x3218, 0x1900);
    f.branch(0x1400, 0xe8, 0x1600);
    f.put(0x1405, &[0xc3]);
    f.branch(0x1900, 0xe8, 0x1a00);
    f.put(0x1905, &[0xc3]);
    f.put(0x1600, &[0xc3]);
    f.put(0x1a00, &[0xc3]);
    let r = f.run(&[0x1000, 0x1100, 0x1200], r4_variant("S2-scope"));
    assert!(r.funclets.is_empty());
    assert!(!r.first_proposers.contains_key(&0x1600));
    assert!(!r.first_proposers.contains_key(&0x1a00));
}

#[test]
fn s2a_r2_eh_reads_scopes_and_walks_without_reference_proposals() {
    let mut f = anchored_only_cxx_fixture();
    f.branch(0x1400, 0xe8, 0x1600);
    f.put(0x1405, &[0xc3]);
    f.put(0x1600, &[0xc3]);
    let r = f.run(&[0x1000, 0x1100], r4_variant("S2-eh"));
    assert!(r.accepted.contains_key(&0x1600), "{:?}", r.refused);
    assert!(r.cxx_slot_refusals.is_empty());
    assert!(r.first_proposers.values().all(|p| p.2 == "DirectCall"));
    // The fact scan remains even for an unreachable scope anchor.
    f.immediate(0x1b00, 0x3200);
    f.data[0x210..0x214].copy_from_slice(&0xffff_fffeu32.to_le_bytes());
    f.ptr(0x3218, 0x1900);
    f.branch(0x1000, 0xe8, 0x1900);
    f.put(0x1005, &[0xc3]);
    f.put(0x1900, &[0xc3]);
    let r = f.run(&[0x1000, 0x1100], r4_variant("S2-eh"));
    assert_eq!(r.refused.get(&0x1900), Some(&Reason::ScopeFunclet(0x3200)));
    assert!(r.cxx_slot_refusals.is_empty());
}

#[test]
fn s2a_r2_shared_slot_selects_the_same_lowest_table_in_both_maps() {
    let mut f = cxx_fixture(0x1993_0522);
    let header = f.data[..36].to_vec();
    f.data[0x100..0x124].copy_from_slice(&header);
    f.ptr(0x3108, 0x3030);
    f.ptr(0x3110, 0x3040);
    f.immediate(0x1700, 0x3000);
    f.immediate(0x1710, 0x3100);
    let r = f.run(&[0x1000], r4_variant("R-inh-sb-ehu"));
    assert!(r.cxx_slot_refusals.contains(&(0x3000, 0x3034, 0x1400)));
    assert!(!r.cxx_slot_refusals.iter().any(|p| p.0 == 0x3100));
    assert_eq!(r.cxx_eh.get(&0x1400), Some(&(0x3000, 0x3034)));
}

#[test]
fn s2a_r2_late_anchored_slot_refuses_forwarded_relocation() {
    let mut f = anchored_only_cxx_fixture();
    f.branch(0x1400, 0xe9, 0x1600);
    f.put(0x1600, &[0xc3]);
    let r = f.run(
        &[0x1000, 0x1100],
        Variant {
            cxx_scan_skip: Some(0x3000),
            ..r4_variant("R-inh-sb-ehu")
        },
    );
    assert!(
        r.cxx_slot_refusals.contains(&(0x3000, 0x3034, 0x1400)),
        "registration found after RP forwarding must retain the original slot"
    );
    assert!(!r.accepted.contains_key(&0x1600));
}

#[test]
fn s2a_r3_frozen_keeps_first_read_site_not_lowest_site() {
    let mut f = cxx_fixture(0x1993_0522);
    f.ptr(0x3008, 0x3080);
    f.data[0x80..0x84].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
    f.data[0x88..0x8c].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
    f.ptr(0x3084, 0x1400);
    f.ptr(0x306c, 0x1400);
    f.immediate(0x1700, 0x3000);
    for name in ["R", "R-inh-sb"] {
        let r = f.run(&[0x1000], r4_variant(name));
        assert_eq!(r.cxx_eh.get(&0x1400), Some(&(0x3000, 0x3084)));
    }
}

fn s2a_r3_route_decisions(thunk: bool) {
    for delayed in [false, true] {
        for reverse in [false, true] {
            let mut f = anchored_only_cxx_fixture();
            f.ptr(0x1701, 0x3000);
            if thunk {
                f.branch(0x1400, 0xe9, 0x1600);
            } else {
                f.branch(0x1400, 0xe8, 0x1600);
                f.put(0x1405, &[0xc3]);
            }
            f.branch(0x1600, 0xe8, 0x1900);
            f.put(0x1605, &[0xc3]);
            f.put(0x1900, &[0xc3]);
            f.ptr(0x3300, 0x1c00);
            f.put(0x1c00, &[0xc3]);
            if delayed {
                f.branch(0x1000, 0xe8, 0x1100);
                f.put(0x1005, &[0xc3]);
            }
            let roots: &[u32] = if delayed {
                &[0x1000]
            } else {
                &[0x1000, 0x1100]
            };
            let v = Variant {
                reverse,
                ..r4_variant("R-inh-sb-ehu")
            };
            let scan = f.run(roots, v);
            let anchor = f.run(
                roots,
                Variant {
                    cxx_scan_skip: Some(0x3000),
                    ..v
                },
            );
            assert_eq!(
                anchor.accepted, scan.accepted,
                "accepted thunk={thunk} delayed={delayed} reverse={reverse}"
            );
            assert_eq!(
                anchor.refused, scan.refused,
                "refused thunk={thunk} delayed={delayed} reverse={reverse}"
            );
            assert_eq!(
                anchor.rule, scan.rule,
                "rules thunk={thunk} delayed={delayed} reverse={reverse}"
            );
            if thunk {
                assert_eq!(
                    anchor.refused.get(&0x1400),
                    Some(&Reason::ScopeFunclet(0x3000))
                );
                assert_eq!(
                    anchor.refused.get(&0x1600),
                    Some(&Reason::ProposerDemoted(0x1400))
                );
            }
        }
    }
}

#[test]
fn s2a_r3_thunk_routes_have_identical_decisions() {
    s2a_r3_route_decisions(true);
}
#[test]
fn s2a_r3_plain_slot_routes_have_identical_decisions() {
    s2a_r3_route_decisions(false);
}

#[test]
fn s2a_r3_unrelocated_funcinfo_immediate_is_not_a_record() {
    let mut f = anchored_only_cxx_fixture();
    f.reloc.remove(&0x1701);
    let r = f.run(&[0x1000, 0x1100], r4_variant("R-inh-sb-ehu"));
    assert!(!r.cxx_routes.values().any(|(accepted, _)| *accepted));
    assert_eq!(r.cxx_anchors[&0x1700].2, "unrelocated");
}

#[test]
fn s2a_r3_lower_table_arrives_after_higher_shared_slot() {
    let mut f = anchored_only_cxx_fixture();
    let header = f.data[..36].to_vec();
    f.data[0x100..0x124].copy_from_slice(&header);
    f.ptr(0x3108, 0x3030);
    f.ptr(0x3110, 0x3040);
    f.immediate(0x1b00, 0x3100);
    let r = f.run(
        &[0x1000, 0x1100],
        Variant {
            cxx_scan_skip: Some(0x3000),
            ..r4_variant("R-inh-sb-ehu")
        },
    );
    assert!(!r.cxx_routes.contains_key(&("code-immediate", 0x3000)));
    assert!(r.cxx_routes[&("code-immediate", 0x3100)].0);
    assert!(r.cxx_routes[&("anchored", 0x3000)].0);
    assert!(r.cxx_slot_refusals.contains(&(0x3000, 0x3034, 0x1400)));
    assert!(!r.cxx_slot_refusals.iter().any(|p| p.0 == 0x3100));
    assert_eq!(r.cxx_eh.get(&0x1400), Some(&(0x3000, 0x3034)));
    assert_eq!(r.refused.get(&0x1400), Some(&Reason::ScopeFunclet(0x3000)));
}

#[test]
fn s2a_r3_scope_cut_and_bad_magic_are_distinct_from_strict_refusal() {
    let mut f = anchored_only_cxx_fixture();
    let r = f.run(
        &[0x1000, 0x1100],
        Variant {
            cxx_scope_start: MAX_SCOPE_RECORDS_PER_IMAGE - 1,
            cxx_scan_skip: Some(0x3000),
            ..r4_variant("R-inh-sb-ehu")
        },
    );
    assert_eq!(
        r.cxx_route_status.get(&("anchored", 0x3000)).copied(),
        Some("cut")
    );
    assert!(r.cxx_slot_refusals.is_empty());
    f.data[..4].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    let r = f.run(&[0x1000, 0x1100], r4_variant("R-inh-sb-ehu"));
    assert_eq!(
        r.cxx_route_status.get(&("anchored", 0x3000)).copied(),
        Some("magic_failed")
    );
    assert!(!r.cxx_routes[&("anchored", 0x3000)].0);
}

#[test]
fn s2a_r3_later_fact_rewalks_an_old_tail_stop() {
    for reverse in [false, true] {
        let mut f = anchored_only_cxx_fixture();
        f.branch(0x1000, 0xe8, 0x1200);
        f.branch(0x1005, 0xe8, 0x1d00);
        f.put(0x100a, &[0xc3]);
        f.put(0x1200, &[0x90]);
        f.branch(0x1201, 0xe9, 0x1600);
        f.branch(0x1d00, 0xe8, 0x1100);
        f.put(0x1d05, &[0xc3]);
        f.branch(0x1400, 0xe9, 0x1600);
        f.branch(0x1600, 0xe8, 0x1900);
        f.put(0x1605, &[0xc3]);
        f.put(0x1900, &[0xc3]);
        let v = Variant {
            reverse,
            ..r4_variant("R-inh-sb-ehu")
        };
        let scan = f.run(&[0x1000], v);
        let anchor = f.run(
            &[0x1000],
            Variant {
                cxx_scan_skip: Some(0x3000),
                ..v
            },
        );
        assert_eq!(anchor.accepted, scan.accepted);
        assert_eq!(anchor.refused, scan.refused);
        assert_eq!(anchor.rule, scan.rule);
        let walks = anchor
            .round_state
            .iter()
            .flat_map(|r| r["new_walks"].as_array().unwrap())
            .filter(|at| at.as_u64() == Some(0x1200))
            .count();
        assert!(
            walks >= 2,
            "a known stop whose sole origin was refused must be rewalked"
        );
    }
}
