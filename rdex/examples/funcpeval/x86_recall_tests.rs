use super::*;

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
            bytes: Some(5),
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
        b.decoded > a.decoded + 1000,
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
            bytes: Some(14),
            ..Variant::default()
        },
    );
    assert!(r.accepted.contains_key(&0x1300));
    assert_eq!(r.decoded, 14);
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
    f.put(0x1205, &[0x66; 15]); // invalid decode makes 1200 a garbage proposer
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
