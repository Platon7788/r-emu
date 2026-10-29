//! Fixed, replayable small-image differential cases; no corpus inputs.
use super::*;

const CLASSES: [&str; 10] = [
    "calls",
    "jumps",
    "jcc",
    "tables",
    "eh4",
    "funcinfo",
    "nops",
    "code_data",
    "no_reloc",
    "late_bad_body",
];

fn random(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut x = *state;
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn compare(
    image: &PeImage,
    roots: &[u32],
    seed: u64,
    differences: &mut Vec<serde_json::Value>,
) -> Output {
    let (out, trace) = validation::capture(|| {
        discover_s2(
            image,
            &roots.iter().copied().collect(),
            &mut Budget::for_image(image),
            &Checkpoint::never(),
        )
    });
    let expected = lab(image, roots, None, 0);
    assert_eq!(decisions(&out), lab_decisions(&expected), "seed {seed:#x}");
    for mut diff in round_observable_differences(&trace, &expected) {
        diff["seed"] = seed.into();
        differences.push(diff);
    }
    assert!(
        expected
            .accepted
            .values()
            .all(|sources| sources.len() == 1 && sources.contains(&oracle::Source::DirectCall)),
        "source seed {seed:#x}"
    );
    assert_eq!(
        out.usage.bounds["decode_bytes"].used, expected.decoded,
        "decode seed {seed:#x}"
    );
    assert_eq!(
        out.usage.scope_visits, expected.scope_records_read,
        "scope seed {seed:#x}"
    );
    assert_eq!(
        out.usage.bounds["promotion_rounds"].used, expected.rounds as u64,
        "round seed {seed:#x}"
    );
    out
}

#[test]
fn seeded_small_images_match_frozen_lab() {
    // The first 512 numbered seeds are always exercised. Optional expansion
    // adds another stream; it cannot replace the fixed list or reduce coverage.
    let extra_seed = std::env::var("RDEX_X86_SYNTH_SEED")
        .ok()
        .map(|v| v.parse::<u64>().expect("decimal synthetic seed"));
    let extra_iters = std::env::var("RDEX_X86_SYNTH_ITERS")
        .ok()
        .map(|v| v.parse::<usize>().expect("synthetic iteration count"))
        .unwrap_or(512)
        .max(512);
    let mut seeds: Vec<u64> = (0..512).collect();
    if let Some(mut state) = extra_seed {
        seeds.extend((0..extra_iters).map(|_| random(&mut state)));
    }
    let mut differences = Vec::new();
    let mut reached = [0usize; 10];
    let mut reloc_present = 0;
    for (iteration, seed) in seeds.iter().copied().enumerate() {
        let mut state = seed;
        let target = 0x1500 + (random(&mut state) as u32 % 8) * 0x10;
        let class = iteration % CLASSES.len();
        let mut f = Fixture::new();
        let mut roots = vec![0x1000];
        match class {
            0 | 8 => {
                let depth = 2 + random(&mut state) as u32 % 6;
                f.branch(0x1000, 0xe8, 0x1100);
                f.put(0x1005, &[0xc3]);
                for n in 0..depth {
                    let at = 0x1100 + n * 0x20;
                    f.branch(at, 0xe8, if n + 1 == depth { target } else { at + 0x20 });
                    f.put(at + 5, &[0xc3]);
                }
                f.put(target, &[0xc3]);
            }
            1 => {
                f.branch(0x1000, 0xe9, 0x1200);
                f.branch(0x1200, 0xe8, target);
                f.put(0x1205, &[0xc3]);
                f.put(target, &[0xc3]);
            }
            2 => {
                f.put(0x1000, &[0x75, 14]);
                f.branch(0x1002, 0xe8, target);
                f.put(0x1007, &[0xc3]);
                f.branch(0x1010, 0xe8, target + 0x100);
                f.put(0x1015, &[0xc3]);
                f.put(target, &[0xc3]);
                f.put(target + 0x100, &[0xc3]);
            }
            3 | 7 => {
                f = table_fixture();
                let count = 2 + random(&mut state) as u32 % 8;
                for n in 0..count {
                    f.ptr(0x1800 + n * 4, 0x1400);
                }
                f.branch(0x1400, 0xe8, target);
                f.put(target, &[0xc3]);
                if class == 7 {
                    f.branch(0x1000, 0xe8, 0x1800);
                    f.branch(0x1005, 0xe8, 0x1100);
                    f.put(0x100a, &[0xc3]);
                    f.branch(0x1100, 0xe8, 0x1200);
                    f.put(0x1105, &[0xc3]);
                }
            }
            4 => {
                f.branch(0x1000, 0xe8, target);
                f.put(0x1005, &[0xc3]);
                f.put(target, &[0xc3]);
                f.push(0x1200, 0x3000);
                f.word(0x3010, u32::MAX - 1);
                f.ptr(0x3018, target);
            }
            5 => {
                f = Fixture::cxx();
                roots.push(0x1100);
                // This target lies beyond the two anchored FuncInfo labels.
                f.branch(0x1400, 0xe8, target + 0x100);
                f.put(0x1405, &[0xc3]);
                f.put(target + 0x100, &[0xc3]);
            }
            6 => {
                let length = 2 + random(&mut state) as usize % 64;
                f.branch(0x1000, 0xe8, 0x1200);
                f.branch(0x1005, 0xe8, 0x1201);
                f.put(0x100a, &[0xc3]);
                f.put(0x1200, &vec![0x90; length]);
                f.put(0x1200 + length as u32, &[0xc3]);
            }
            9 => {
                f.branch(0x1000, 0xe8, 0x1200);
                f.branch(0x1005, 0xe8, target);
                f.put(0x100a, &[0xc3]);
                // R4 sees a valid entry; the next body walk reaches an
                // invalid strong instruction before a call weakens it.
                let length = 1 + random(&mut state) as usize % 16;
                f.put(0x1200, &vec![0x90; length]);
                f.put(0x1200 + length as u32, &[0x0f, 0x04]);
                f.put(target, &[0xc3]);
            }
            _ => unreachable!(),
        }
        let out = compare(&f.image(class != 8), &roots, seed, &mut differences);
        let starts = accepted(&out);
        let hit = match class {
            0 | 1 => starts.contains(&target),
            2 => starts.contains(&target) && starts.contains(&(target + 0x100)),
            3 => starts.contains(&target) && out.usage.table_slot_reads >= 2,
            4 => {
                matches!(reason(&out, target), Some(Reason::ScopeFunclet { .. }))
                    && out.usage.scope_visits > 0
            }
            5 => starts.contains(&(target + 0x100)) && out.usage.scope_visits > 0,
            6 => {
                starts.contains(&0x1200)
                    && matches!(reason(&out, 0x1201), Some(Reason::InsideBody { .. }))
            }
            7 => reason(&out, 0x1800) == Some(Reason::Data) && out.usage.table_slot_reads >= 2,
            8 => {
                starts.is_empty()
                    && out
                        .candidates
                        .iter()
                        .any(|c| c.reason == Reason::NoRelocations)
            }
            9 => {
                matches!(reason(&out, 0x1200), Some(Reason::BodyInconsistent { .. }))
                    && starts.contains(&target)
            }
            _ => false,
        };
        assert!(
            hit,
            "generated class {} did not reach its observable seed {seed:#x}",
            CLASSES[class]
        );
        reached[class] += 1;
        reloc_present += usize::from(class != 8);
    }
    assert!(reached.iter().all(|&count| count > 0));
    assert!(reloc_present > 0 && reached[8] > 0);
    eprintln!(
        "synthetic seeds={} reach={:?} reloc_present={reloc_present}",
        seeds.len(),
        CLASSES.into_iter().zip(reached).collect::<BTreeMap<_, _>>()
    );
    eprintln!(
        "x86 synthetic report: {}",
        serde_json::json!({"suite":"original","seeds":seeds.len(),"reach":CLASSES.into_iter().zip(reached).collect::<BTreeMap<_,_>>(),"differences":differences})
    );
    assert!(
        differences.is_empty(),
        "strict library/lab original synthetic mismatch count={}",
        differences.len()
    );
}

/// Relocate all code together, including absolute code pointers and reloc sites.
/// All 51 variants change reachable addresses, not unreachable padding bytes.
fn translated(mut f: Fixture, delta: u32) -> Fixture {
    let original = f.code.clone();
    let mut code = vec![0xcc; original.len() + delta as usize];
    code[delta as usize..].copy_from_slice(&original);
    f.code = code;
    let reloc = std::mem::take(&mut f.reloc);
    for site in reloc {
        let site = if site < 0x3000 { site + delta } else { site };
        let bytes = if site < 0x3000 {
            &mut f.code[(site - 0x1000) as usize..][..4]
        } else {
            &mut f.data[(site - 0x3000) as usize..][..4]
        };
        let value = u32::from_le_bytes(bytes.try_into().unwrap());
        if (0x1000_1000..0x1000_2000).contains(&value) {
            bytes.copy_from_slice(&(value + delta).to_le_bytes());
        }
        f.reloc.insert(site);
    }
    f
}

const TRANSITIONS: [&str; 14] = [
    "proposer_removed",
    "recursion_supported",
    "recursion_unsupported",
    "scc_tie",
    "funclet_owner_decreases",
    "cut_proposal",
    "r3",
    "r4",
    "scc_bound",
    "decode_bound",
    "scope_bound",
    "sticky_call_after_support_loss",
    "shared_strong_start",
    "fast_memory_forms",
];

/// Unprefixed instructions with a memory operand, every one answered by the
/// fast decoder: ModRM with and without SIB, disp8 and disp32, imm8 and
/// imm32, the G and E forms of `mov`, and 0F forms.
const FAST_MEMORY_FORMS: [&[u8]; 16] = [
    &[0x8b, 0x45, 0x08],
    &[0x8b, 0x4c, 0x24, 0x04],
    &[0x89, 0x44, 0x24, 0x08],
    &[0x8d, 0x4c, 0x24, 0x10],
    &[0xff, 0x75, 0x0c],
    &[0xc7, 0x45, 0xfc, 0x01, 0x00, 0x00, 0x00],
    &[0x0f, 0xb6, 0x45, 0x08],
    &[0x83, 0x7d, 0x08, 0x00],
    &[0x8b, 0x04, 0x8d, 0x00, 0x10, 0x00, 0x00],
    &[0x8b, 0x84, 0x24, 0x00, 0x01, 0x00, 0x00],
    &[0x03, 0x06],
    &[0xf7, 0x46, 0x04, 0x01, 0x00, 0x00, 0x00],
    &[0x0f, 0xaf, 0x47, 0x08],
    &[0xc6, 0x00, 0x01],
    &[0xfe, 0x40, 0x01],
    &[0xd1, 0x66, 0x04],
];

#[test]
fn seeded_delta_transitions_match_frozen_lab() {
    let mut differences = Vec::new();
    let mut tallies = BTreeMap::new();
    let mut distinct = BTreeMap::new();
    for (class, name) in TRANSITIONS.into_iter().enumerate() {
        let mut images = BTreeSet::new();
        let mut reached = 0;
        for seed in 0..51u32 {
            let mut f = Fixture::new();
            let mut roots = vec![0x1000];
            let mut bytes = None;
            let mut scope = 0;
            let mut memory_forms = 0;
            match class {
                0..=2 | 11 => {
                    f.branch(0x1000, 0xe8, 0x1200);
                    f.put(0x1005, &[0xc3]);
                    f.branch(0x1200, 0xe8, 0x1400);
                    f.put(0x1205, &[0xc3]);
                    f.branch(0x1400, 0xe8, 0x1500);
                    f.put(0x1405, &[0xc3]);
                    f.branch(0x1500, 0xe8, 0x1400);
                    f.put(0x1505, &[0xc3]);
                    if class != 1 {
                        f.branch(0x1005, 0xe8, 0x1100);
                        f.put(0x100a, &[0xc3]);
                        f.branch(0x1100, 0xe8, 0x1150);
                        f.put(0x1105, &[0xc3]);
                        f.branch(0x1150, 0xe8, 0x11ff);
                        f.put(0x1155, &[0xc3]);
                        f.put(0x11ff, &[0xb8]);
                    }
                }
                3 | 8 => {
                    let pairs = if class == 8 { 25 } else { 1 };
                    for n in 0..pairs {
                        let at = 0x1400 + 16 * n;
                        f.branch(0x1000 + 10 * n, 0xe8, at);
                        f.branch(0x1005 + 10 * n, 0xe8, at + 8);
                        f.put(at, &[0x75, 6, 0xc3]);
                        f.put(at + 8, &[0x75, 0xf6, 0xc3]);
                    }
                    f.put(0x1000 + 10 * pairs, &[0xc3]);
                }
                4 => {
                    // Higher owner is discovered first. A delayed smaller owner
                    // then replaces its funclet witness in a later round.
                    f.branch(0x1000, 0xe8, 0x1300);
                    f.branch(0x1005, 0xe8, 0x1100);
                    f.put(0x100a, &[0xc3]);
                    f.branch(0x1100, 0xe8, 0x1200);
                    f.put(0x1105, &[0xc3]);
                    for owner in [0x1200, 0x1300] {
                        f.push(owner, 0x3000);
                        f.branch(owner + 5, 0xe8, 0x1700);
                        f.put(owner + 10, &[0xc3]);
                    }
                    f.put(0x1700, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
                    f.word(0x3010, u32::MAX - 1);
                    f.ptr(0x3018, 0x1400);
                    f.put(0x1400, &[0xc3]);
                }
                5 | 9 => {
                    f.branch(0x1000, 0xe8, 0x1200);
                    f.put(0x1005, &[0x90, 0xc3]);
                    f.put(0x1200, &[0xc3]);
                    bytes = Some(20);
                }
                6 => {
                    f.branch(0x1000, 0xe8, 0x1200);
                    f.put(0x1005, &[0xc3]);
                    f.branch(0x1200, 0xe9, 0x1400);
                    f.put(0x1400, &[0xc3]);
                }
                7 => {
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
                }
                10 => {
                    f.push(0x1000, 0x3000);
                    f.branch(0x1005, 0xe8, 0x1700);
                    f.branch(0x100a, 0xe8, 0x1200);
                    f.put(0x100f, &[0xc3]);
                    f.put(0x1700, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
                    f.put(0x1200, &[0xc3]);
                    f.word(0x3010, u32::MAX - 1);
                    f.ptr(0x3018, 0x1400);
                    f.put(0x1400, &[0xc3]);
                    scope = MAX_SCOPE_RECORDS_PER_IMAGE;
                }
                12 => {
                    // Review finding 5: two call targets, 0x11fe and 0x11ff,
                    // reach the same strong starts 0x1201.. through
                    // `cmp al, 0xb8`; a table root at 0x1200 decodes `mov
                    // eax, imm32` there, covering them. Only the owner
                    // chains at 0x1201.. join that root to both targets,
                    // and the second target is the newer row on each chain.
                    f.branch(0x1000, 0xe8, 0x11fe);
                    f.branch(0x1005, 0xe8, 0x11ff);
                    f.put(0x100a, &[0xc3]);
                    f.put(0x11fe, &[0x90, 0x3c, 0xb8, 0x90, 0x90, 0x90, 0x90, 0xc3]);
                    roots.push(0x1200);
                }
                13 => {
                    // Review M2: a new fast path, the table-driven decoder,
                    // on memory forms no other class decodes.
                    let mut state = u64::from(seed);
                    for (n, at) in [0x1200u32, 0x1300].into_iter().enumerate() {
                        f.branch(0x1000 + 5 * n as u32, 0xe8, at);
                        let mut cursor = at;
                        for _ in 0..4 + random(&mut state) % 9 {
                            let form = FAST_MEMORY_FORMS
                                [random(&mut state) as usize % FAST_MEMORY_FORMS.len()];
                            f.put(cursor, form);
                            cursor += form.len() as u32;
                            memory_forms += 1;
                        }
                        f.put(cursor, &[0xc3]);
                    }
                    f.put(0x100a, &[0xc3]);
                }
                _ => unreachable!(),
            }
            let delta = seed * 16;
            let f = translated(f, delta);
            let roots: Vec<_> = roots.into_iter().map(|at| at + delta).collect();
            assert!(
                images.insert(f.file(true)),
                "distinct reachable image {name}/{seed}"
            );
            let image = f.image(true);
            let (out, trace) = validation::capture(|| {
                let mut budget = bytes.map_or_else(
                    || Budget::for_image(&image),
                    |b| Budget::with_limits(b, crate::limits::MAX_FUNCTION_CANDIDATES),
                );
                // Production limits for the image's own budget (see
                // `compare_lab_image`).
                let mut work = if bytes.is_none() {
                    Work::for_image(&image, budget.byte_limit)
                } else {
                    Work::new()
                };
                work.s2_sources = true;
                discover_with_work(
                    &image,
                    &roots.iter().copied().collect(),
                    &mut budget,
                    &Checkpoint::never(),
                    false,
                    Rc::new(work),
                    scope,
                )
            });
            let expected = lab(&image, &roots, bytes, scope);
            assert_eq!(decisions(&out), lab_decisions(&expected), "{name}/{seed}");
            assert_eq!(
                out.usage.bounds["decode_bytes"].used, expected.decoded,
                "decode {name}/{seed}"
            );
            assert_eq!(
                out.usage.scope_visits, expected.scope_records_read,
                "scope {name}/{seed}"
            );
            assert_eq!(
                out.usage.bounds["promotion_rounds"].used, expected.rounds as u64,
                "rounds {name}/{seed}"
            );
            for mut diff in round_observable_differences(&trace, &expected) {
                diff["class"] = name.into();
                diff["seed"] = seed.into();
                differences.push(diff);
            }
            let at = |n: u32| n + delta;
            let hit = match class {
                0 | 2 | 11 => trace.windows(2).any(|r| {
                    r[0].nodes
                        .get(&at(0x1400))
                        .is_some_and(|n| n.accepted && n.call)
                        && r[1].nodes.get(&at(0x1400)).is_some_and(|n| {
                            n.call && matches!(n.reason, Some(Reason::ProposerDemoted { .. }))
                        })
                }),
                1 => trace.iter().any(|r| {
                    r.proposals
                        .iter()
                        .any(|&(a, b, c)| a == at(0x1400) && b == at(0x1500) && !c)
                        && r.proposals
                            .iter()
                            .any(|&(a, b, c)| a == at(0x1500) && b == at(0x1400) && !c)
                        && r.nodes.get(&at(0x1400)).is_some_and(|n| n.accepted)
                }),
                3 => trace.iter().any(|r| {
                    r.cycles > 0
                        && r.nodes.get(&at(0x1400)).is_some_and(|n| n.accepted)
                        && r.nodes.get(&at(0x1408)).is_some_and(|n| {
                            n.reason == Some(Reason::InsideBody { owner: at(0x1400) })
                        })
                }),
                4 => trace.windows(2).any(|r| {
                    r[0].funclets.get(&at(0x1400)) == Some(&at(0x1300))
                        && r[1].funclets.get(&at(0x1400)) == Some(&at(0x1200))
                }),
                5 => trace.iter().any(|r| r.proposals.iter().any(|p| p.2)),
                6 => trace.iter().any(|r| {
                    r.nodes
                        .get(&at(0x1200))
                        .is_some_and(|n| matches!(n.reason, Some(Reason::JumpThunkTarget { .. })))
                }),
                7 => trace.iter().any(|r| {
                    r.nodes
                        .get(&at(0x1200))
                        .is_some_and(|n| matches!(n.reason, Some(Reason::ImportThunk { .. })))
                }),
                8 => trace
                    .iter()
                    .any(|r| r.scc_cut && r.scc_used == r.scc_limit && r.cycles > 0),
                9 => trace.iter().any(|r| r.decode_cut),
                10 => trace.iter().any(|r| r.scope_cut),
                12 => [0x11fe, 0x11ff].into_iter().all(|start| {
                    reason(&out, at(start)) == Some(Reason::BodyInconsistent { at: at(0x1201) })
                }),
                // Every placed form was decoded by the fast path.
                13 => trace.last().is_some_and(|r| {
                    r.fast_memory >= memory_forms && accepted(&out).contains(&at(0x1200))
                }),
                _ => false,
            };
            assert!(
                hit,
                "transition {name}/{seed} was not observed in {} rounds",
                trace.len()
            );
            reached += 1;
        }
        assert!(images.len() >= 30);
        tallies.insert(name, reached);
        distinct.insert(name, images.len());
    }
    eprintln!(
        "delta synthetic seeds={} transition_reach={tallies:?} distinct_images={distinct:?}",
        TRANSITIONS.len() * 51
    );
    eprintln!(
        "x86 synthetic report: {}",
        serde_json::json!({"suite":"transitions","seeds":TRANSITIONS.len()*51,"reach":tallies,"distinct_images":distinct,"differences":differences})
    );
    assert!(
        differences.is_empty(),
        "strict library/lab transition mismatch count={}",
        differences.len()
    );
}
