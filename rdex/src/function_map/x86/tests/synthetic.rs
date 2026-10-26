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

fn compare(image: &PeImage, roots: &[u32], seed: u64) -> Output {
    let out = discover(
        image,
        &roots.iter().copied().collect(),
        &mut Budget::for_image(image),
        &Checkpoint::never(),
    );
    let expected = lab(image, roots, None, 0);
    assert_eq!(decisions(&out), lab_decisions(&expected), "seed {seed:#x}");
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
        let out = compare(&f.image(class != 8), &roots, seed);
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
}
