//! The fuzz findings, replayed as gate tests (task FUZZ).
//!
//! Every input a fuzz target under `rdex/fuzz/` ever failed on is committed
//! under `tests/fuzz_regressions/<target>/`, one file per finding, named for
//! what it found; the target's committed seeds are under
//! `tests/fuzz_seeds/<target>/`. This test runs each of them through the
//! target's own oracle — the code in `tests/fuzz_oracles/`, which the fuzz
//! target runs on every input — so a finding, once fixed, stays fixed on
//! every `cargo test`, with no fuzzer and no nightly toolchain.
//!
//! The fuzzer itself is not a gate step: it is open-ended. It runs off-line,
//! `cargo xtask fuzz <target> --time <seconds>`.
//!
//! **The two builds differ, on purpose** (task FUZZ fix round 1, review
//! N1). The fuzz targets build rdex with `default-features = false`: one
//! thread, so an input's peak heap and its CPU time are its own and the
//! same on every run, which is what an in-loop bound needs. This replay
//! builds rdex as `cargo test` does, with the default features — the shape
//! consumers link, and the one the gate runs — where `parallel` sends the
//! RTTI section sweep that `pointer_tables` uses through rayon; the
//! counting allocator is the process's, so every worker's allocations are
//! in the measure. Same code, the shape a consumer runs: the right one for
//! the gate. The CPU bounds read the work wherever it ran (task
//! ORACLE-CPU, `fuzz_oracles::work`, "Whose CPU counts"): the calling
//! thread, rayon's workers and any other thread of the process, less the
//! test threads that have measured. Until then they read the calling
//! thread's clock, which in this build missed the workers' share of the
//! RTTI sweep, and the image oracle's limits, calibrated on it, were red in
//! the one-thread build on three inputs that were green here. `demangle`'s
//! reads the process clock, its work being on a helper thread. Every CPU
//! reading holds `thread_clock::process_cpu_exclusive`, so that no other
//! process-CPU reading or burn overlaps it. The fuzzer's shape is replayed
//! by the gate too (the `clippy-no-pdb` step's first follow-up):
//! `cargo test -p rdex --no-default-features --features serde --test fuzz_regressions`.

mod fuzz_oracles;
mod host_files;

use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[global_allocator]
static ALLOCATOR: fuzz_oracles::alloc::Counting = fuzz_oracles::alloc::Counting;

/// One replay at a time: the allocator's counters are the process's. The
/// lock does not cover what libtest runs on a test's thread after the test
/// returns; the allocator's attribution does (`fuzz_oracles::alloc`, "Whose
/// allocations count").
static SERIAL: Mutex<()> = Mutex::new(());

/// The lock, and the check that the counting allocator is this binary's.
/// The check is a measurement, so from here on this test's thread is one
/// that has measured, and what it allocates after it releases the lock is
/// kept out of the next test's measurement — whether or not the test
/// measures anything itself. The same holds for CPU: the thread enrols as
/// one that measures, so its cycles after it releases the lock are kept out
/// of the next test's (`fuzz_oracles::work`, "Whose CPU counts").
fn serial() -> std::sync::MutexGuard<'static, ()> {
    let guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    fuzz_oracles::work::enrol();
    fuzz_oracles::alloc::assert_installed("fuzz replay");
    guard
}

/// The allocator's attribution, pinned (task FUZZREG-FLAKE). Inside one
/// measurement:
///
/// * a thread that measured earlier allocates 8 MiB, as a finished test's
///   thread copies its captured output: excluded;
/// * a thread that never measured allocates 1 MiB, as a rayon worker or the
///   demangle helper does for the measured call: counted;
/// * the measuring thread drops the 8 MiB, as libtest's main thread drops
///   the copy, then allocates 2 MiB of its own: the drop does not lower the
///   count, so the 2 MiB are in the peak.
///
/// The peak is 3 MiB and the channels' few hundred bytes: the 8 MiB counted
/// would put it above 11 MiB, and the drop counted would hide the 2 MiB and
/// leave it at 1 MiB. The 3 MiB floor is exact, not a margin: nothing
/// released during the measurement lowers the count below where it began
/// (task ALLOC-FLOOR, pinned by the test after this one), so the helper's
/// 1 MiB and the 2 MiB, both alive at once, are in the peak on any host.
/// Before that rule the peak came in 55 and then 109 bytes under it, on a
/// shared host, when a thread that never measured freed bytes it had
/// allocated earlier.
#[test]
fn the_measure_counts_its_helpers_and_not_a_finished_measurer() {
    use std::hint::black_box;
    use std::sync::mpsc::channel;
    const MIB: usize = 1 << 20;
    let _serial = serial();
    fuzz_oracles::alloc::assert_installed("attribution");
    let (ready_tx, ready_rx) = channel::<()>();
    let (go_tx, go_rx) = channel::<()>();
    let (copy_tx, copy_rx) = channel::<Vec<u8>>();
    let finished = std::thread::spawn(move || {
        let _ = fuzz_oracles::alloc::measure(|| ());
        ready_tx.send(()).expect("the test waits");
        go_rx.recv().expect("the test says go");
        copy_tx
            .send(black_box(vec![1u8; 8 * MIB]))
            .expect("the test receives");
    });
    ready_rx.recv().expect("the finished measurer is ready");
    let ((), usage) = fuzz_oracles::alloc::measure(|| {
        go_tx.send(()).expect("the finished measurer waits");
        let copy = copy_rx.recv().expect("the copy arrives");
        let helped = std::thread::spawn(|| black_box(vec![1u8; MIB]))
            .join()
            .expect("the helper allocates");
        drop(copy);
        let own = black_box(vec![1u8; 2 * MIB]);
        drop((own, helped));
    });
    finished.join().expect("the finished measurer ends");
    eprintln!("attribution: {usage:?}");
    assert!(
        usage.excluded >= 8 * MIB,
        "the finished measurer's 8 MiB were not excluded: {usage:?}"
    );
    assert!(
        (3 * MIB..3 * MIB + (64 << 10)).contains(&usage.peak),
        "the peak is not the helper's 1 MiB and the measuring thread's 2 MiB: {usage:?}"
    );
}

/// The fourth rule of the allocator's attribution, pinned (task
/// ALLOC-FLOOR): a thread that never measured allocates 1 MiB before the
/// measurement and frees it during it, while the measuring thread holds
/// 1 MiB of its own and before it allocates 2 MiB more. The free is the
/// release of a block counted before the measurement began, so it does not
/// lower the count: the peak is the measuring thread's 3 MiB, and the
/// foreign 1 MiB is in `earlier_released`. Counted as a release, it would
/// put the peak at 2 MiB, under the old rule (a count that a release could
/// take below where the measurement began) and under one that let any
/// release lower the count while it held as much.
#[test]
fn a_release_of_a_block_counted_before_the_measurement_does_not_lower_it() {
    use std::hint::black_box;
    use std::sync::mpsc::channel;
    const MIB: usize = 1 << 20;
    let _serial = serial();
    let (held_tx, held_rx) = channel::<()>();
    let (free_tx, free_rx) = channel::<()>();
    let (freed_tx, freed_rx) = channel::<()>();
    let earlier = std::thread::spawn(move || {
        let block = black_box(vec![1u8; MIB]);
        held_tx.send(()).expect("the test waits");
        free_rx.recv().expect("the test says free");
        drop(block);
        freed_tx.send(()).expect("the test waits");
    });
    held_rx.recv().expect("the block is held");
    let ((), usage) = fuzz_oracles::alloc::measure(|| {
        let first = black_box(vec![1u8; MIB]);
        free_tx.send(()).expect("the thread waits");
        freed_rx.recv().expect("the block is freed");
        drop((first, black_box(vec![1u8; 2 * MIB])));
    });
    earlier.join().expect("the thread ends");
    assert!(
        (3 * MIB..3 * MIB + (64 << 10)).contains(&usage.peak),
        "the peak is not the measuring thread's 3 MiB: a release of a block counted before the measurement lowered it: {usage:?}"
    );
    assert!(
        usage.earlier_released >= MIB,
        "the 1 MiB counted before the measurement and freed during it is not in earlier_released: {usage:?}"
    );
}

/// Review D LOW-2, the wrap boundary with the number space reduced to two:
/// the first measurement takes the next number, the second the last, and
/// the third is refused instead of wrapping to a number blocks counted
/// earlier may carry. The numbers taken stay unique, so the binary's later
/// measurements are untouched.
#[test]
fn a_measurement_past_the_last_number_is_refused_not_wrapped() {
    let _serial = serial();
    let limit = fuzz_oracles::alloc::limit_measurements(2);
    for _ in 0..2 {
        let ((), usage) =
            fuzz_oracles::alloc::measure(|| drop(std::hint::black_box(vec![1u8; 64])));
        assert!(usage.total >= 64, "{usage:?}");
    }
    let third = std::panic::catch_unwind(|| fuzz_oracles::alloc::measure(|| ()));
    let why =
        third.expect_err("a measurement past the last number wrapped instead of being refused");
    let why = why
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| why.downcast_ref::<&str>().copied())
        .unwrap_or_default();
    assert!(why.contains("last measurement number"), "{why}");
    drop(limit);
    let ((), usage) = fuzz_oracles::alloc::measure(|| drop(std::hint::black_box(vec![1u8; 64])));
    assert!(usage.total >= 64, "{usage:?}");
}

/// Burns this thread's CPU until its own clock has read `cpu`; what it read.
fn burn(cpu: std::time::Duration) -> std::time::Duration {
    let clock = fuzz_oracles::thread_clock::Stopwatch::start();
    let mut spin = 1u64;
    while clock.cpu() < cpu {
        for _ in 0..10_000 {
            spin = std::hint::black_box(spin.wrapping_mul(6364136223846793005).wrapping_add(1));
        }
    }
    clock.cpu()
}

/// The work clock's attribution, pinned (task ORACLE-CPU), as the
/// allocator's is above: inside one `work::timed`,
///
/// * a thread that never measured burns 200 ms, as a rayon worker does for
///   the measured call: counted, though the measuring thread only waits;
/// * a thread that has measured (enrolled, as the replay's lock enrols every
///   test thread) burns 200 ms at the same time, as a finished test's
///   thread runs libtest's post-test copy: kept out.
///
/// The calling thread's clock, which the oracles read until this task,
/// reads almost nothing here; the process's clock reads both burns.
#[test]
fn the_work_clock_counts_its_helpers_and_not_a_finished_measurer() {
    use std::sync::mpsc::channel;
    use std::time::Duration;
    const BURN: Duration = Duration::from_millis(200);
    let _serial = serial();
    let (ready_tx, ready_rx) = channel::<()>();
    let (go_tx, go_rx) = channel::<()>();
    let (burnt_tx, burnt_rx) = channel::<Duration>();
    let finished = std::thread::spawn(move || {
        fuzz_oracles::work::enrol();
        ready_tx.send(()).expect("the test waits");
        go_rx.recv().expect("the test says go");
        burnt_tx.send(burn(BURN)).expect("the test receives");
    });
    ready_rx.recv().expect("the finished measurer is enrolled");
    let ((helper, kept_out), cpu) = fuzz_oracles::work::timed(|| {
        go_tx.send(()).expect("the finished measurer waits");
        let helper = std::thread::spawn(|| burn(BURN))
            .join()
            .expect("the helper burns");
        let kept_out = burnt_rx.recv().expect("the finished measurer burns");
        (helper, kept_out)
    });
    finished.join().expect("the finished measurer ends");
    eprintln!("work clock: {cpu:?}, the helper's {helper:?}, the finished measurer's {kept_out:?}");
    assert!(
        cpu >= helper.mul_f64(0.9),
        "the work clock read {cpu:?} where a helper thread burned {helper:?} for the measured call: it does not count the threads the work ran on"
    );
    assert!(
        cpu < helper + kept_out / 2,
        "the work clock read {cpu:?}: the helper's {helper:?} and much of the {kept_out:?} a thread that had measured burned meanwhile, which it should keep out"
    );
}

/// The files of `dir`, sorted; none when it does not exist.
fn inputs_in(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    files.sort();
    files
}

/// The committed regressions and seeds of `target`, each through `check`;
/// `(regressions, seeds)` replayed. Every failure is collected and named.
fn replay(target: &str, check: impl Fn(&[u8]) -> Result<String, String>) -> (usize, usize) {
    let _serial = serial();
    assert!(
        fuzz_oracles::alloc::is_installed(),
        "the counting allocator is not this binary's: every memory bound would pass"
    );
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let regressions = inputs_in(&crate_dir.join("tests/fuzz_regressions").join(target));
    let seeds = inputs_in(&crate_dir.join("tests/fuzz_seeds").join(target));
    let mut failed = Vec::new();
    for path in regressions.iter().chain(&seeds) {
        let bytes =
            std::fs::read(path).unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
        let name = path
            .strip_prefix(crate_dir)
            .unwrap_or(path)
            .display()
            .to_string();
        // A panic in the reader is a finding too: caught, so every input is
        // replayed and every failure named, not only the first.
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| check(&bytes))) {
            Ok(Ok(summary)) => eprintln!("{name}: {summary}"),
            Ok(Err(finding)) => failed.push(format!("{name}: {finding}")),
            Err(panic) => failed.push(format!(
                "{name}: panicked: {}",
                panic
                    .downcast_ref::<String>()
                    .map(String::as_str)
                    .or_else(|| panic.downcast_ref::<&str>().copied())
                    .unwrap_or("(not a string)")
            )),
        }
    }
    assert!(
        failed.is_empty(),
        "{} of the {} committed input(s) of the `{target}` target fail its oracle:\n{}",
        failed.len(),
        regressions.len() + seeds.len(),
        failed.join("\n")
    );
    (regressions.len(), seeds.len())
}

#[test]
fn every_clr_metadata_finding_and_seed_holds_to_its_oracle() {
    let (regressions, seeds) = replay("clr_metadata", |root| {
        fuzz_oracles::clr::check(root).map(|c| {
            format!(
                "{} rows, {} values, {} copied, refusals {:?}; peak {} B, {} B in {} allocations",
                c.reading.rows,
                c.reading.values,
                c.reading.copied,
                c.reading.refusals,
                c.usage.peak,
                c.usage.total,
                c.usage.calls
            )
        })
    });
    assert!(
        seeds > 0,
        "no seed of the clr_metadata target was found under rdex/tests/fuzz_seeds/clr_metadata: the replay replayed nothing"
    );
    eprintln!("clr_metadata: {regressions} regression(s) and {seeds} seed(s) replayed");
}

#[test]
fn every_pointer_tables_finding_and_seed_holds_to_its_oracle() {
    use fuzz_oracles::pdata::{PdataInput, check};
    let (regressions, seeds) = replay("pointer_tables", |bytes| {
        // As libFuzzer hands them to the target: bytes the input cannot be
        // decoded from are skipped there, so they are here.
        let Some(input) = PdataInput::from_bytes(bytes) else {
            return Ok("not an input".to_string());
        };
        check(&input).and_then(|mut c| {
            // Apply 10x only without rayon: the process clock charges worker
            // spin, which varies with worker wake-up and host state rather
            // than this input's work.
            // Under load, default workers put 13/28 inputs below 10x (least
            // of five); without rayon all passed, worst 10.10x. The parallel
            // shape keeps the existing oracle limit and prints its reading.
            // Keep one reading at 10x; otherwise judge the least of up to five.
            let mut readings = 1;
            while !cfg!(feature = "parallel") && c.cpu * 10 > c.cpu_limit && readings < 5 {
                let next = check(&input)?;
                readings += 1;
                if next.cpu < c.cpu {
                    c = next;
                }
            }
            if !cfg!(feature = "parallel") && c.cpu * 10 > c.cpu_limit {
                return Err(format!(
                    "CPU headroom below 10x: {:?} used of {:?} (least of {readings} readings)",
                    c.cpu, c.cpu_limit,
                ));
            }
            Ok(format!(
                "{} entries, decoded {:?}, {} asks{}; peak {} of {} B; cpu {:?} of {:?} (least of {readings} readings)",
                c.entries,
                c.decoded.iter().map(|(_, d)| *d).collect::<Vec<_>>(),
                c.asks,
                if c.cancelled { ", cancelled" } else { "" },
                c.usage.peak,
                c.peak_limit,
                c.cpu,
                c.cpu_limit
            ))
        })
    });
    assert!(
        seeds > 0,
        "no seed of the pointer_tables target was found under rdex/tests/fuzz_seeds/pointer_tables: the replay replayed nothing"
    );
    eprintln!("pointer_tables: {regressions} regression(s) and {seeds} seed(s) replayed");
}

/// Copying a unit's ranges into every output site must exceed linear heap growth.
/// The inputs vary R only, with S near 510, so this pins the slope in R at that
/// S; it does not separate S + R from S x R growth in S.
#[test]
fn pointer_tables_many_fragment_peak_grows_with_sites_plus_ranges() {
    use fuzz_oracles::pdata::{PdataInput, build};
    use rdex::pe_image::PeImage;
    use rdex::pointer_tables::{FunctionExtent, TableShape, pointer_tables_with_diagnostics};
    let _serial = serial();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let scan = |size, expected_sites, expected_ranges| {
        let path = root.join(format!(
            "tests/fuzz_regressions/pointer_tables/sxr-1-r{size}.bin"
        ));
        let input = PdataInput::from_bytes(&std::fs::read(path).unwrap()).unwrap();
        let built = build(&input);
        let image = PeImage::load(&built.file).unwrap();
        let functions = rdex::read_pe_exception_directory(&image).unwrap();
        let (answer, usage) = fuzz_oracles::alloc::measure(|| {
            pointer_tables_with_diagnostics(&image, None, &functions).unwrap()
        });
        let mut sites = 0;
        let mut range_counts = std::collections::BTreeMap::new();
        for table in &answer.0 {
            if let TableShape::JumpTable { sites: found, .. } = &table.shape {
                for site in found {
                    let FunctionExtent::Pdata { ranges } = &site.function else {
                        panic!("the peak pin lost its pdata extent");
                    };
                    *range_counts.entry(ranges.len()).or_insert(0) += 1;
                    sites += 1;
                }
            }
        }
        eprintln!("sxr-1-r{size}: {sites} sites, range counts {range_counts:?}");
        assert_eq!(
            sites, expected_sites,
            "the peak pin lost accepted dispatches"
        );
        assert_eq!(
            range_counts,
            std::collections::BTreeMap::from([(expected_ranges, expected_sites)])
        );
        usage.peak
    };
    // Warm the process-global rayon pool before either charged scan.
    scan(128, 508, 127);
    let small = scan(128, 508, 127);
    let large = scan(512, 511, 511);
    eprintln!(
        "sxr-1-r128/r512 peak: {small}/{large} B, ratio {:.3}, bound 2.0",
        large as f64 / small as f64
    );
    // Measured shared peaks: 989,772 / 1,340,028 B (1.354x). These sxr
    // sizes retain (S,R) = (508,127) / (511,511): S+R grows 1.61x,
    // while S*R grows 4.05x. A 2x peak bound allows the linear case.
    assert!(
        large <= small * 2,
        "per-site range copies exceeded linear peak growth: {small}/{large} B"
    );
}

/// Captured on 7b5485bb before the extent representation changed. Include
/// diagnostics, all table fields and range order, not allocator/CPU readings.
#[test]
fn pointer_tables_outputs_match_the_pre_sharing_implementation() {
    use fuzz_oracles::pdata::{Block, Entry, PdataInput, Unwind, build};
    use rdex::pe_image::PeImage;
    use rdex::pointer_tables::pointer_tables_with_diagnostics;
    use sha2::{Digest, Sha256};
    let _serial = serial();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut inputs = Vec::new();
    for folder in ["fuzz_regressions", "fuzz_seeds"] {
        for path in inputs_in(&root.join("tests").join(folder).join("pointer_tables")) {
            let input = PdataInput::from_bytes(&std::fs::read(&path).unwrap()).unwrap();
            inputs.push((
                format!("{folder}/{}", path.file_name().unwrap().to_str().unwrap()),
                input,
            ));
        }
    }
    // Fixed PRNG: disjoint, nested and overlapping fragments and invalid
    // targets. These original units produce no qualifying JumpTable sites;
    // random-sharing below supplies multiple dispatches per shared unit.
    let mut random = 0x8f70_398a_c241_693du64;
    let mut next = || {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        random
    };
    for case in 0..32 {
        let sites = 64 + next() as usize % 192;
        let fragments = 64 + next() as usize % 192;
        let mut entries = vec![Entry {
            begin: 0,
            len: 32,
            unwind: Unwind::Own,
        }];
        for i in 1..fragments {
            entries.push(Entry {
                begin: (32 * i) as u16,
                len: (32 + next() % 65) as u16,
                unwind: Unwind::IndirectTo(0),
            });
        }
        let input = PdataInput {
            text_units: 1023,
            full_text: true,
            blocks: (0..sites)
                .map(|_| Block::Switch {
                    bound: (next() % 8) as u8,
                    bad: if next() % 4 == 0 { 0 } else { 255 },
                    bad_target: (next() % 16385) as u32,
                })
                .collect(),
            entries,
            unsorted: false,
            memory_door: false,
            guard_cf: None,
            caller_ranges: Vec::new(),
            r8: false,
            cancel_at: 0,
        };
        inputs.push((format!("random-{case:02}"), input));
    }
    // Keep the original 120 answers, including the hostile overlapping
    // units above. Add disjoint fragments that decode complete switches:
    // their last slot is invalid, so each accepted table retains a prefix.
    for case in 0..32 {
        let fragments = 64 + next() as usize % 192;
        let input = PdataInput {
            text_units: 0,
            full_text: false,
            blocks: (0..fragments)
                .map(|_| Block::Switch {
                    bound: [7, 15, 31][next() as usize % 3],
                    bad: 255,
                    bad_target: 0,
                })
                .collect(),
            entries: (0..fragments)
                .map(|i| Entry {
                    begin: (32 * i) as u16,
                    len: 31,
                    unwind: if i == 0 {
                        Unwind::Own
                    } else {
                        Unwind::IndirectTo(0)
                    },
                })
                .collect(),
            unsorted: false,
            memory_door: false,
            guard_cf: None,
            caller_ranges: Vec::new(),
            r8: false,
            cancel_at: 0,
        };
        inputs.push((format!("random-sharing-{case:02}"), input));
    }
    let mut actual = String::new();
    let mut many_fragment_sites = 0;
    for (name, input) in inputs {
        let built = build(&input);
        let image = PeImage::load(&built.file).unwrap();
        let pdata = rdex::read_pe_exception_directory(&image).unwrap_or_default();
        for (door, functions) in [("empty", &[][..]), ("pdata", &pdata[..])] {
            let answer = pointer_tables_with_diagnostics(&image, None, functions);
            if name.starts_with("random-") {
                use rdex::pointer_tables::{FunctionExtent, TableShape};
                if let Ok((tables, _)) = &answer {
                    for table in tables {
                        if let TableShape::JumpTable { sites, .. } = &table.shape {
                            many_fragment_sites += sites.iter().filter(|site| {
                                matches!(&site.function, FunctionExtent::Pdata { ranges } if ranges.len() >= 64)
                            }).count();
                        }
                    }
                }
            }
            #[cfg(feature = "serde")]
            if let Ok((tables, _)) = &answer {
                use rdex::pointer_tables::{FunctionExtent, PtrTable, TableShape};
                let json = serde_json::to_string(tables).unwrap();
                let decoded: Vec<PtrTable> = serde_json::from_str(&json).unwrap();
                assert_eq!(&decoded, tables);
                for table in tables {
                    if let TableShape::JumpTable { sites, .. } = &table.shape {
                        for site in sites {
                            if let FunctionExtent::Pdata { ranges } = &site.function {
                                assert_eq!(
                                    serde_json::to_value(ranges).unwrap(),
                                    serde_json::to_value(ranges.as_slice()).unwrap()
                                );
                            }
                        }
                    }
                }
            }
            let digest = Sha256::digest(format!("{answer:?}").as_bytes());
            let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
            actual.push_str(&format!("{hex} {name} {door}\n"));
        }
    }
    eprintln!("random units: {many_fragment_sites} JumpTable sites with at least 64 ranges");
    // Measured on both 7b5485bb and the shared implementation: the 32
    // random-sharing units yield 10,026 sites across the two doors, each
    // with at least 64 ranges. Refusal-only coverage must fail this floor.
    assert!(
        many_fragment_sites >= 10_026,
        "random units lost many-fragment JumpTable coverage: {many_fragment_sites} sites"
    );
    let authority = root.join("tests/pointer_tables_outputs.expected");
    if std::env::var("RDEX_POINTER_TABLES_OUTPUTS_BLESS").as_deref() == Ok("1") {
        std::fs::write(&authority, &actual).unwrap();
    }
    let expected = std::fs::read_to_string(&authority).unwrap();
    let actual: Vec<_> = actual.lines().collect();
    let expected: Vec<_> = expected.lines().collect();
    for line in 0..actual.len().max(expected.len()) {
        let got = actual.get(line);
        let want = expected.get(line);
        let input = got.or(want).unwrap();
        assert_eq!(
            got,
            want,
            "pointer-table output moved at input {} (line {}); review the change, then set RDEX_POINTER_TABLES_OUTPUTS_BLESS=1 to bless",
            input.split_once(' ').map_or(*input, |(_, name)| name),
            line + 1
        );
    }
}

/// The seeds of the `pointer_tables` fuzz target, written to
/// `rdex/tests/fuzz_seeds/pointer_tables/` as the shapes R13 and its three review
/// rounds were made of ([`fuzz_oracles::pdata::seeds`]), each through
/// `PdataInput::to_bytes`. Run by hand after a change to the recipe:
/// `cargo test -p rdex --test fuzz_regressions bless_the_pointer_tables_fuzz_seeds -- --ignored --nocapture`.
#[test]
#[ignore = "writes rdex/tests/fuzz_seeds/pointer_tables; run by hand after a change to the seed recipe"]
fn bless_the_pointer_tables_fuzz_seeds() {
    use fuzz_oracles::pdata::{PdataInput, check, seeds};
    let _serial = serial();
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fuzz_seeds/pointer_tables");
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("creating {}: {e}", dir.display()));
    let mut total = 0;
    for (name, input) in seeds() {
        let bytes = input.to_bytes();
        assert_eq!(
            PdataInput::from_bytes(&bytes).as_ref(),
            Some(&input),
            "{name}: to_bytes is not the inverse of the decoding"
        );
        let checked =
            check(&input).unwrap_or_else(|f| panic!("the seed {name} fails the oracle: {f}"));
        let path = dir.join(format!("{name}.bin"));
        std::fs::write(&path, &bytes).unwrap_or_else(|e| panic!("writing {}: {e}", path.display()));
        total += bytes.len();
        eprintln!(
            "{name}: {} bytes, {} entries, decoded {:?}, {} asks",
            bytes.len(),
            checked.entries,
            checked.decoded,
            checked.asks
        );
    }
    eprintln!("{total} bytes of seeds");
}

/// The image doors (task FUZZ-F1): each finding and seed through
/// `fuzz_oracles::image::check`, whose bound follows the bytes the loader
/// copies. Two findings are files of 1.5 KB that declare a `SizeOfImage` of
/// 1 GiB: before FUZZ-F1 the load held 1 GiB and type recovery from memory
/// 3 GiB. The third, found by the oracle under `cargo fuzz`, is mapped at
/// `ImageBase` 0xffff_ffff_ffff_ff7f with a `SizeOfImage` of 0x5000: its end
/// is past the address space, and the arithmetic of a region, then of the
/// RTTI scan, overflowed; the loader refuses it now. Round 1 added four:
/// export names and a Guard CF table read from zero fill (18 MB each), a
/// relocation block reaching 64 MiB into zero fill (134 MB, 403 MB moved),
/// and a CPU bound under which the 1 GiB findings took seconds.
/// Task R25.4 (found by task RTTI-CPU) added ten,
/// `export-names-over-interior-zero-fill-*`: name tables that run through zero fill *inside* them, each
/// position walked (16–33 K names, 55–122 ms under this debug replay; the
/// `983k-names` input 2 s and 39.5 MB), now one note a run.
#[test]
fn every_pe_image_finding_and_seed_holds_to_its_oracle() {
    let (regressions, seeds) = replay("pe_image", |bytes| {
        fuzz_oracles::image::check(bytes).map(|c| {
            format!(
                "SizeOfImage {:#x}, {} bytes copied in pages; CPU {}; peaks {}",
                c.size_of_image,
                c.present_pages,
                fuzz_oracles::image::cpu_margins(bytes, &c),
                c.doors
                    .iter()
                    .map(|(door, d)| format!("{door} {} B {:?}", d.usage.peak, d.cpu))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })
    });
    assert!(
        regressions >= 8 && seeds > 0,
        "the pe_image target replayed {regressions} regression(s) and {seeds} seed(s) from rdex/tests/fuzz_regressions/pe_image and rdex/tests/fuzz_seeds/pe_image: the findings of task FUZZ-F1 are six, and a replay of nothing proves nothing"
    );
    eprintln!("pe_image: {regressions} regression(s) and {seeds} seed(s) replayed");
}

#[test]
fn every_x86_discovery_finding_and_seed_holds_to_its_oracle() {
    let home = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fuzz_seeds/x86_discovery");
    for name in [
        "self-referencing-jump-table",
        "cyclic-enclosing-levels",
        "scope-off-section",
        "anchor-table-in-code",
        "e8-stream-one-mib",
        "call-to-self-chain",
        "zero-fill-code-64mib",
        "zero-fill-reentered-every-round",
        "zero-fill-reentered-by-every-root",
        // Task X86-TAILS: the four slow units (over 2 s) of X86-D-CHECKS'
        // 1,800 s x 4 run, mutants of the seed above. Each is cut at the
        // instruction-visit bound for its 1,536 executable bytes (2,004,480)
        // and stays inside every bound of the oracle: 1.9-2.4 s of debug CPU
        // against 4.17-4.33 s, peak 12.8-13.4 MiB against 68.3-72.1 MiB.
        "zero-fill-roots-slow-unit-1d2ebc1d",
        "zero-fill-roots-slow-unit-4cafdc81",
        "zero-fill-roots-slow-unit-899b1d50",
        "zero-fill-roots-slow-unit-c0d557c0",
    ] {
        assert!(home.join(name).is_file(), "missing hostile seed: {name}");
    }
    let (regressions, seeds) = replay("x86_discovery", |bytes| {
        fuzz_oracles::x86_discovery::check(bytes).map(|c| format!("{c:?}"))
    });
    assert!(
        seeds >= 17,
        "x86 discovery must replay its source, late-slot chain, nine hostile seeds and four slow units"
    );
    let _serial = serial();
    for seed in inputs_in(&home) {
        let bytes = std::fs::read(&seed).unwrap();
        let checked = fuzz_oracles::x86_discovery::check(&bytes).unwrap();
        assert!(
            !checked.skipped && checked.allowance > 0,
            "seed did not reach PE32 discovery: {}",
            seed.display()
        );
        eprintln!(
            "x86_discovery seed {}: {} bytes, {} executable bytes held, {} instruction visits, {} relation visits, decoded {} of {}, peak {}, allocated {}, cpu {:?}",
            seed.file_name().unwrap().to_string_lossy(),
            bytes.len(),
            checked.present,
            checked.visits,
            checked.relation_visits,
            checked.decoded,
            checked.allowance,
            checked.peak,
            checked.allocated,
            checked.cpu
        );
    }
    eprintln!("x86_discovery: {regressions} regressions and {seeds} seeds");
}

/// Fallback A+: every hostile seed at the largest work scale a caller may
/// ask. The work bounds hold at the scale, what is not work keeps its limit,
/// and the retained-bytes ceiling holds memory.
#[test]
fn every_x86_discovery_seed_holds_at_the_maximum_work_scale() {
    let home = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fuzz_seeds/x86_discovery");
    let _serial = serial();
    let mut reached = 0;
    for seed in inputs_in(&home) {
        let bytes = std::fs::read(&seed).unwrap();
        let name = seed.file_name().unwrap().to_string_lossy().into_owned();
        let cpu =
            fuzz_oracles::x86_discovery::check_at_scale(&bytes, rdex::limits::MAX_X86_WORK_SCALE)
                .unwrap_or_else(|why| panic!("seed {name}: {why}"));
        eprintln!("x86_discovery at the maximum scale, seed {name}: cpu {cpu:?}");
        reached += usize::from(cpu.is_some());
    }
    assert!(reached >= 17, "only {reached} seeds reached discovery");
}

#[test]
fn x86_discovery_oracle_accepts_refused_and_relocation_free_inputs() {
    let _serial = serial();
    fuzz_oracles::x86_discovery::check(&[]).unwrap();
    let mut fixture = fuzz_oracles::pe_fixture::Fixture::x86()
        .section(fuzz_oracles::pe_fixture::Section::text(vec![0xc3]));
    fixture.entry_point = 0x1000;
    fuzz_oracles::x86_discovery::check(&fixture.build()).unwrap();
}

/// Task K3h: the `data_map` target's findings and seeds — the images the
/// data map's own hostile and per-code tests lay
/// (`data_map::tests::seeds`) — each through `fuzz_oracles::data_map`: the
/// work the independent meter counted, the peak heap and the work's CPU,
/// each held to its bound. The first run (`cargo xtask fuzz data_map --time
/// 600`, 2026-10-10, four workers, about 56,500 executions) found no input
/// over a bound; libFuzzer named five `timeout-*` inputs (10 s) and 22 slow
/// units (2 s), and none reproduced alone: 0 to 121 ms each in the fuzz
/// build. The five are committed as `unreproduced-timeout-*` regressions.
#[test]
fn every_data_map_finding_and_seed_holds_to_its_oracle() {
    let (regressions, seeds) = replay("data_map", |bytes| {
        fuzz_oracles::data_map::check(bytes).map(|c| fuzz_oracles::data_map::summary(&c))
    });
    assert!(
        seeds >= 20,
        "the data_map target replayed {seeds} seed(s) from rdex/tests/fuzz_seeds/data_map: a replay of nothing proves nothing"
    );
    eprintln!("data_map: {regressions} regression(s) and {seeds} seed(s) replayed");
}

/// Task R22 S4: the `crt_helpers` target's findings and seeds — synthetic
/// images the CRT helper tests lay (`crt_helpers::certificate::tests`, the
/// bodies each written here, never a CRT's bytes) — each through
/// `fuzz_oracles::crt_helpers` on the named and the blind pass: the
/// emulated instructions within the per-image budget and one certificate's
/// overshoot, each anchor shape within its cap, the reads, decodes, peak
/// heap and CPU within their linear bounds. The seeds hold both kinds of
/// answer: some answer a helper, and the hostile ones go partial.
#[test]
fn every_crt_helpers_finding_and_seed_holds_to_its_oracle() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let answered = AtomicUsize::new(0);
    let partial = AtomicUsize::new(0);
    let (regressions, seeds) = replay("crt_helpers", |bytes| {
        let checked = fuzz_oracles::crt_helpers::check(bytes)?;
        for (_, door) in &checked.doors {
            if door.answered.0 > 0 {
                answered.fetch_add(1, Ordering::Relaxed);
            }
            if door.answered.2 > 0 {
                partial.fetch_add(1, Ordering::Relaxed);
            }
        }
        Ok(fuzz_oracles::crt_helpers::summary(&checked))
    });
    assert!(
        seeds >= 8,
        "the crt_helpers target replayed {seeds} seed(s) from rdex/tests/fuzz_seeds/crt_helpers: a replay of nothing proves nothing"
    );
    let (answered, partial) = (answered.into_inner(), partial.into_inner());
    assert!(
        answered > 0 && partial > 0,
        "the crt_helpers seeds answered a helper on {answered} pass(es) and went partial on {partial}: a seed set that never answers, or never reaches a ceiling, does not reach the bounds it is replayed for"
    );
    eprintln!("crt_helpers: {regressions} regression(s) and {seeds} seed(s) replayed");
}

/// The `pe_image` seeds and the two findings of task
/// FUZZ-F1, written from the fixture builder
/// (`fuzz_oracles::image::seeds`). Run by hand after a change to either:
/// `cargo test -p rdex --test fuzz_regressions bless_the_pe_image_inputs -- --ignored --nocapture`.
#[test]
#[ignore = "writes rdex/tests/fuzz_seeds/pe_image and rdex/tests/fuzz_regressions/pe_image; run by hand after a change to the recipe"]
fn bless_the_pe_image_inputs() {
    use fuzz_oracles::pe_fixture::{
        DIRECTORY_BASERELOC, Fixture, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_MEM_READ,
        LOAD_CONFIG_64_THROUGH_GUARD_FLAGS, LoadConfig, PREFERRED_BASE_64, RELOC_RVA, Section,
        TEXT_RVA, build_load_config_blob,
    };
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let write = |dir: &str, name: &str, bytes: &[u8]| {
        let dir = crate_dir.join(dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("creating {}: {e}", dir.display()));
        let path = dir.join(format!("{name}.bin"));
        std::fs::write(&path, bytes).unwrap_or_else(|e| panic!("writing {}: {e}", path.display()));
        eprintln!("{}: {} bytes", path.display(), bytes.len());
    };
    for (name, bytes) in fuzz_oracles::image::seeds() {
        write("tests/fuzz_seeds/pe_image", name, &bytes);
    }
    const GIB: u32 = 1 << 30;
    // `PeImage::load` sized its buffer by SizeOfImage; `from_mapped_memory`
    // by the SizeOfImage in the mapped headers.
    write(
        "tests/fuzz_regressions/pe_image",
        "size-of-image-1gib-one-small-section",
        &Fixture::x64()
            .size_of_image(GIB)
            .section(Section::text(vec![0xC3; 16]))
            .build(),
    );
    // And the module view of type recovery from memory sized each section
    // by its mapped extent: this one's is the whole image.
    let mut data = Section::data(vec![0x11; 16]);
    data.rva = TEXT_RVA;
    data.virtual_size = GIB - TEXT_RVA;
    write(
        "tests/fuzz_regressions/pe_image",
        "size-of-image-1gib-section-claims-the-image",
        &Fixture::x64().size_of_image(GIB).section(data).build(),
    );
    // Round 1: a relocation block whose SizeOfBlock reaches 64 MiB into the
    // zero fill of its section — the walk read 32 M entries from it.
    let mut block = Vec::new();
    block.extend_from_slice(&0x1000u32.to_le_bytes());
    block.extend_from_slice(&0x0400_0000u32.to_le_bytes());
    block.extend_from_slice(&0xA000u16.to_le_bytes());
    let mut reloc = Section::new(
        ".reloc",
        RELOC_RVA,
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        block,
    );
    reloc.virtual_size = 0x0400_0000;
    write(
        "tests/fuzz_regressions/pe_image",
        "relocation-block-reaches-into-zero-fill",
        &Fixture::x64()
            .size_of_image(RELOC_RVA + 0x0400_0000)
            .section(Section::text(vec![0xC3; 16]))
            .section(reloc)
            .directory(DIRECTORY_BASERELOC, RELOC_RVA, 0x0400_0000)
            .build(),
    );
    // Round 1: a Guard CF function table of a million 5-byte entries,
    // declared at an address in the zero fill of its section.
    let config = LoadConfig {
        size: LOAD_CONFIG_64_THROUGH_GUARD_FLAGS,
        security_cookie: 0,
        se_handler_table: (0, 0),
        guard_cf_check_function_pointer: 0,
        guard_cf_function_table: (PREFERRED_BASE_64 + 0x3000, 1_000_000),
        guard_flags: 1 << 28,
    };
    let mut guard = Fixture::x64()
        .size_of_image(0x0060_2000)
        .load_config(&build_load_config_blob(true, &config));
    guard
        .sections
        .last_mut()
        .expect("the load config section")
        .virtual_size = 0x0060_0000;
    write(
        "tests/fuzz_regressions/pe_image",
        "guard-cf-table-in-zero-fill",
        &guard.build(),
    );
    // Fix round 1, addendum 3: sections that all map one raw range of the
    // file, and sections whose raw ranges overlap.
    write(
        "tests/fuzz_regressions/pe_image",
        "sections-alias-one-raw-range",
        &fuzz_oracles::image::aliasing_image(4096, 0x1000, 0),
    );
    write(
        "tests/fuzz_regressions/pe_image",
        "sections-overlap-raw-ranges",
        &fuzz_oracles::image::aliasing_image(256, 0x10000, 0x200),
    );
    // Fix round 2, C1: the review's input — 16 sections over one blob of 126
    // pages, and a DIR64 entry every 16 bytes of every page of every section
    // (516,096): moving it split a shared run at every site.
    write(
        "tests/fuzz_regressions/pe_image",
        "relocations-over-shared-sections",
        &fuzz_oracles::image::relocated_aliasing_image(16, 126, 256),
    );
    // Fix round 3, IMP-1: the same, a DIR64 entry every 8 bytes (1,032,192
    // sites, 2.6 MB): about 34 bytes a site at the moved load's peak.
    write(
        "tests/fuzz_regressions/pe_image",
        "relocations-dense-over-shared-sections",
        &fuzz_oracles::image::relocated_aliasing_image(16, 126, 512),
    );
    // Fix round 3, IMP-2: 4,000 sections over one 256 KiB blob that is one
    // page repeated (423 KB): the page reader kept a run per mapped page.
    write(
        "tests/fuzz_regressions/pe_image",
        "sections-alias-one-page-repeated",
        &fuzz_oracles::image::aliasing_image_of_one_page(4000, 0x40000),
    );
    // Round 1: a PE32 of 1 GiB whose code is one `ret` at its entry point —
    // the x86 call walk kept a bit for every byte of SizeOfImage.
    let mut pe32 = Fixture::x86()
        .size_of_image(GIB)
        .section(Section::text(vec![0xC3; 16]));
    pe32.entry_point = TEXT_RVA;
    write(
        "tests/function_map_regressions",
        "pe32-1gib-x86-walk",
        &pe32.build(),
    );
}

/// The x86 call walk's coverage over a PE32 that declares 1 GiB (task FUZZ-F1
/// round 1): `FunctionMap::of` holds what the image holds, not a bit per
/// byte of `SizeOfImage` (128 MiB before round 1). The bound is the image
/// oracle's, `4 × the bytes the loader copies (in pages) + 8 MiB`.
#[test]
fn the_x86_call_walk_holds_what_the_image_holds() {
    let _serial = serial();
    fuzz_oracles::alloc::assert_installed("function map");
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/function_map_regressions/pe32-1gib-x86-walk.bin");
    let file = std::fs::read(&path).unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
    let image = rdex::pe_image::PeImage::load(&file).expect("the input loads");
    assert!(!image.is_64_bit(), "the input is a PE32");
    let (map, usage) =
        fuzz_oracles::alloc::measure(|| rdex::function_map::FunctionMap::of(&image, None));
    let bound = fuzz_oracles::image::bound(&file);
    assert!(
        !map.functions().is_empty(),
        "the map finds the entry point: the walk ran"
    );
    assert!(
        usage.peak as u64 <= bound,
        "FunctionMap::of over a PE32 of {} bytes declaring SizeOfImage {:#x} held {} bytes at its peak, above the bound of {bound}",
        file.len(),
        image.size_of_image(),
        usage.peak
    );
}

/// A secondary target's oracle (`fuzz_oracles::secondary`).
type SecondaryOracle = fn(&[u8]) -> Result<fuzz_oracles::alloc::Usage, String>;

/// The three secondary targets (`pe_relocations`, `minidump_streams`,
/// `demangle`): each finding and seed through its no-panic, bounded-memory
/// oracle in `fuzz_oracles::secondary`.
#[test]
fn every_secondary_target_finding_and_seed_holds_to_its_oracle() {
    use fuzz_oracles::secondary::{demangle, relocations, streams};
    let targets: [(&str, SecondaryOracle); 3] = [
        ("pe_relocations", relocations),
        ("minidump_streams", streams),
        ("demangle", demangle),
    ];
    for (target, oracle) in targets {
        let (regressions, seeds) = replay(target, |bytes| {
            oracle(bytes).map(|u| {
                format!(
                    "peak {} B, {} B in {} allocations, {} B of other threads excluded",
                    u.peak, u.total, u.calls, u.excluded
                )
            })
        });
        assert!(
            seeds > 0,
            "no seed of the {target} target was found under rdex/tests/fuzz_seeds/{target}: the replay replayed nothing"
        );
        eprintln!("{target}: {regressions} regression(s) and {seeds} seed(s) replayed");
    }
}

/// `frame_facts` (task FACADE4): each finding and seed through
/// `fuzz_oracles::frame::frame_facts`. The seeds hold both answers — facts
/// that agree with `virtual_unwind` and refusals by code — so a replay that
/// answered nothing, or refused everything, is red; and the committed seeds
/// are the ones the oracle's `seeds()` builds.
#[test]
fn every_frame_facts_finding_and_seed_holds_to_its_oracle() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let agreed = AtomicUsize::new(0);
    let refused = AtomicUsize::new(0);
    let unwinder_refused = AtomicUsize::new(0);
    let (regressions, seeds) = replay("frame_facts", |bytes| {
        fuzz_oracles::frame::frame_facts(bytes).map(|(usage, reached)| {
            if reached.contains("agreed") {
                agreed.fetch_add(1, Ordering::Relaxed);
            }
            if reached.contains("unwinder refused") {
                unwinder_refused.fetch_add(1, Ordering::Relaxed);
            }
            if reached.starts_with("refused") {
                refused.fetch_add(1, Ordering::Relaxed);
            }
            format!("{reached}; peak {} B", usage.peak)
        })
    });
    let committed = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fuzz_seeds/frame_facts");
    for (name, bytes) in fuzz_oracles::frame::seeds() {
        let on_disk = std::fs::read(committed.join(name)).unwrap_or_else(|error| {
            panic!(
                "the seed {name} is not committed ({error}); bless_the_frame_facts_seeds writes it"
            )
        });
        assert_eq!(
            on_disk, bytes,
            "the committed seed {name} is not what seeds() builds"
        );
    }
    assert!(seeds >= fuzz_oracles::frame::seeds().len());
    assert!(
        agreed.load(Ordering::Relaxed) >= 3 && refused.load(Ordering::Relaxed) >= 5,
        "{} agreed, {} refused",
        agreed.load(Ordering::Relaxed),
        refused.load(Ordering::Relaxed)
    );
    // Review M3: facts answered where rdex's own unwinder refuses the same
    // bytes are two readers disagreeing; on the committed inputs, none.
    assert_eq!(
        unwinder_refused.load(Ordering::Relaxed),
        0,
        "committed inputs whose facts were answered and whose unwind was refused"
    );
    eprintln!("frame_facts: {regressions} regression(s) and {seeds} seed(s) replayed");
}

/// `x86_call_stack` (task x86-call-stack 1.4): each finding and seed
/// through `fuzz_oracles::stack32::x86_call_stack`. The seeds hold both
/// answers — callers found from the code's stack height, and heights it
/// could not prove left to the chain — and are the ones `seeds()` builds.
#[test]
fn every_x86_call_stack_finding_and_seed_holds_to_its_oracle() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let proven = AtomicUsize::new(0);
    let chained = AtomicUsize::new(0);
    let (regressions, seeds) = replay("x86_call_stack", |bytes| {
        fuzz_oracles::stack32::x86_call_stack(bytes).map(|(usage, reached)| {
            if reached.contains("StackHeight") {
                proven.fetch_add(1, Ordering::Relaxed);
            }
            if reached.contains("FramePointerChain") {
                chained.fetch_add(1, Ordering::Relaxed);
            }
            format!("{reached}; peak {} B", usage.peak)
        })
    });
    let committed = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fuzz_seeds/x86_call_stack");
    for (name, bytes) in fuzz_oracles::stack32::seeds() {
        let on_disk = std::fs::read(committed.join(name)).unwrap_or_else(|error| {
            panic!(
                "the seed {name} is not committed ({error}); bless_the_x86_call_stack_seeds writes it"
            )
        });
        assert_eq!(
            on_disk, bytes,
            "the committed seed {name} is not what seeds() builds"
        );
    }
    assert!(seeds >= fuzz_oracles::stack32::seeds().len());
    // The seed named `unknown-height-falls-back-to-the-chain` now ends in
    // stack-height frames: the forward step proves from F2's `leave; ret`
    // what the entry analysis cannot. One chain frame remains.
    assert!(
        proven.load(Ordering::Relaxed) >= 4 && chained.load(Ordering::Relaxed) >= 1,
        "{} with a stack-height frame, {} with a chain frame",
        proven.load(Ordering::Relaxed),
        chained.load(Ordering::Relaxed)
    );
    eprintln!("x86_call_stack: {regressions} regression(s) and {seeds} seed(s) replayed");
}

/// Writes `fuzz_oracles::stack32::seeds()` to `tests/fuzz_seeds/x86_call_stack`.
#[test]
#[ignore = "writes the committed seeds"]
fn bless_the_x86_call_stack_seeds() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fuzz_seeds/x86_call_stack");
    std::fs::create_dir_all(&dir).unwrap();
    for (name, bytes) in fuzz_oracles::stack32::seeds() {
        std::fs::write(dir.join(name), bytes).unwrap();
    }
}

/// `mapped_sections` (task FACADE4 fix round 1, review M6): each finding and
/// seed through `fuzz_oracles::sections::mapped_sections`. The seeds hold
/// both answers — tables read and tables refused by code.
#[test]
fn every_mapped_sections_finding_and_seed_holds_to_its_oracle() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let answered = AtomicUsize::new(0);
    let refused = AtomicUsize::new(0);
    let (regressions, seeds) = replay("mapped_sections", |bytes| {
        fuzz_oracles::sections::mapped_sections(bytes).map(|(usage, reached)| {
            if reached.starts_with("refused") {
                refused.fetch_add(1, Ordering::Relaxed);
            } else {
                answered.fetch_add(1, Ordering::Relaxed);
            }
            format!("{reached}; peak {} B", usage.peak)
        })
    });
    assert!(
        answered.load(Ordering::Relaxed) >= 1 && refused.load(Ordering::Relaxed) >= 3,
        "{} answered, {} refused",
        answered.load(Ordering::Relaxed),
        refused.load(Ordering::Relaxed)
    );
    eprintln!("mapped_sections: {regressions} regression(s) and {seeds} seed(s) replayed");
}

/// Task FACADE4, off-line: every input of a saved `frame_facts` corpus or
/// artifacts directory (`RDEX_FUZZ_CORPUS=<dir>`, one input per file)
/// through the `frame_facts` oracle.
#[test]
#[ignore = "off-line: RDEX_FUZZ_CORPUS=<dir> names a saved frame_facts corpus"]
fn every_saved_frame_facts_corpus_input_holds_to_its_oracle() {
    let dir = std::env::var_os("RDEX_FUZZ_CORPUS").expect("RDEX_FUZZ_CORPUS names the corpus");
    let mut inputs = 0usize;
    let mut findings = Vec::new();
    let mut reached: std::collections::BTreeMap<String, usize> = Default::default();
    let mut unwinder_refused = 0usize;
    for path in inputs_in(Path::new(&dir)) {
        let bytes = std::fs::read(&path).unwrap();
        inputs += 1;
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        match std::panic::catch_unwind(|| fuzz_oracles::frame::frame_facts(&bytes)) {
            Ok(Ok((_, what))) => {
                unwinder_refused += usize::from(what.contains("unwinder refused"));
                let class = what.split([':', ',']).next().unwrap_or("").to_string();
                *reached.entry(class).or_default() += 1;
            }
            Ok(Err(finding)) => findings.push(format!(
                "{}: {}",
                path.display(),
                finding.lines().next().unwrap_or("")
            )),
            Err(_) => findings.push(format!("{}: panicked", path.display())),
        }
    }
    eprintln!(
        "frame_facts corpus: {inputs} inputs, {} findings, reached {reached:?}, {unwinder_refused} answered where rdex's unwinder refused",
        findings.len()
    );
    assert!(inputs > 0, "the corpus is empty");
    // Review M3: capped, not merely counted — one input in a hundred.
    assert!(
        unwinder_refused <= inputs / 100,
        "{unwinder_refused} of {inputs} inputs answered where rdex's unwinder refused, above 1 in 100"
    );
    assert!(
        findings.is_empty(),
        "{}",
        findings
            .iter()
            .take(30)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// Writes `fuzz_oracles::frame::seeds()` under
/// `tests/fuzz_seeds/frame_facts/`: run by hand after a deliberate change.
#[test]
#[ignore = "writes the committed seeds: cargo test -p rdex --test fuzz_regressions bless_the_frame_facts_seeds -- --ignored"]
fn bless_the_frame_facts_seeds() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fuzz_seeds/frame_facts");
    std::fs::create_dir_all(&dir).unwrap();
    for (name, bytes) in fuzz_oracles::frame::seeds() {
        std::fs::write(dir.join(name), bytes).unwrap();
    }
}

/// `dump_folder_manifest` (task ARCH-AUDIT-2a2): each finding and seed
/// through `fuzz_oracles::dump_folder::dump_folder_manifest`, over the
/// oracle's fixed folder. The seeds hold both answers: five synthetic
/// manifests open and eight are refused by code — so a replay that opened
/// nothing, or refused everything, is red.
#[test]
fn every_dump_folder_manifest_finding_and_seed_holds_to_its_oracle() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let opened = AtomicUsize::new(0);
    let refused = AtomicUsize::new(0);
    let (regressions, seeds) = replay("dump_folder_manifest", |bytes| {
        let outcome = fuzz_oracles::dump_folder::dump_folder_manifest(bytes)?;
        let tally = if outcome.answer.starts_with("opened") {
            &opened
        } else {
            &refused
        };
        tally.fetch_add(1, Ordering::Relaxed);
        Ok(format!(
            "{}: peak {} B, {} B in {} allocations, {:?} CPU",
            outcome.answer,
            outcome.usage.peak,
            outcome.usage.total,
            outcome.usage.calls,
            outcome.cpu
        ))
    });
    let (opened, refused) = (opened.into_inner(), refused.into_inner());
    assert!(
        seeds >= 13,
        "{seeds} seed(s) of dump_folder_manifest under rdex/tests/fuzz_seeds/dump_folder_manifest; the synthetic recipe makes thirteen"
    );
    assert!(
        opened >= 5 && refused >= 8,
        "dump_folder_manifest: {opened} input(s) opened and {refused} refused; five synthetic seeds open and eight are refused, so fewer means the fixed folder or the seeds moved"
    );
    eprintln!(
        "dump_folder_manifest: {regressions} regression(s) and {seeds} seed(s) replayed, {opened} opened, {refused} refused"
    );
}

/// `rdex/tests/fuzz_seeds/dump_folder_manifest/`: the synthetic manifests of
/// `fuzz_oracles::dump_folder::seed_manifests`, every value invented (the
/// owner's ruling of 2026-10-19: no manifest of a real capture is tracked).
/// Run by hand after a change to the recipe:
/// `cargo test -p rdex --test fuzz_regressions bless_the_dump_folder_manifest_seeds -- --ignored --nocapture`.
#[test]
#[ignore = "writes rdex/tests/fuzz_seeds/dump_folder_manifest; run by hand after a change to the seed recipe"]
fn bless_the_dump_folder_manifest_seeds() {
    let _serial = serial();
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fuzz_seeds/dump_folder_manifest");
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("creating {}: {e}", dir.display()));
    for (name, bytes) in fuzz_oracles::dump_folder::seed_manifests() {
        let path = dir.join(name);
        std::fs::write(&path, &bytes).unwrap_or_else(|e| panic!("writing {}: {e}", path.display()));
        eprintln!("{name}: {} bytes", bytes.len());
    }
}

/// `pe_resources` (task R40): each finding and seed through
/// `fuzz_oracles::resources::resources`, and the committed seeds are the
/// synthetic recipe's, byte for byte — so a seed nobody can rebuild is red.
#[test]
fn every_pe_resources_finding_and_seed_holds_to_its_oracle() {
    let (regressions, seeds) = replay("pe_resources", |bytes| {
        let (usage, cpu) = {
            let start = std::time::Instant::now();
            let usage = fuzz_oracles::resources::resources(bytes)?;
            (usage, start.elapsed())
        };
        Ok(format!(
            "peak {} B, {} B in {} allocations, {cpu:?} wall",
            usage.peak, usage.total, usage.calls
        ))
    });
    let recipe = fuzz_oracles::resources::seeds();
    assert_eq!(
        seeds,
        recipe.len(),
        "rdex/tests/fuzz_seeds/pe_resources holds {seeds} seed(s) and the recipe makes {}: bless them again",
        recipe.len()
    );
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fuzz_seeds/pe_resources");
    // What each seed reaches: an answer, or the refusal it was built for.
    let expected = [
        ("two_languages_two_translations", "listed 2"),
        ("no_var_file_info", "NoVarFileInfo"),
        ("translation_odd_length", "version PE0303"),
        ("cyclic_directory", "tree PE0292"),
        ("entry_past_the_directory", "tree PE0291"),
        ("version_data_unreadable", "version PE0298"),
        ("version_truncated", "version PE0300"),
        ("version_length_lies", "version PE0301"),
        ("name_ceiling", "tree PE0299"),
    ];
    for (name, bytes) in recipe {
        let path = dir.join(name);
        let committed =
            std::fs::read(&path).unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
        assert!(
            committed == bytes,
            "{} is not the recipe's: bless the seeds again",
            path.display()
        );
        let reached = fuzz_oracles::resources::outcome(&bytes);
        let wanted = expected
            .iter()
            .find(|(seed, _)| *seed == name)
            .map(|(_, what)| *what);
        assert_eq!(Some(reached.as_str()), wanted, "{name}");
    }
    eprintln!("pe_resources: {regressions} regression(s) and {seeds} seed(s) replayed");
}

/// `rdex/tests/fuzz_seeds/pe_resources/`: `fuzz_oracles::resources::seeds`,
/// every byte synthetic. Run by hand after a change to the recipe:
/// `cargo test -p rdex --test fuzz_regressions bless_the_pe_resources_seeds -- --ignored --nocapture`.
#[test]
#[ignore = "writes rdex/tests/fuzz_seeds/pe_resources; run by hand after a change to the seed recipe"]
fn bless_the_pe_resources_seeds() {
    let _serial = serial();
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fuzz_seeds/pe_resources");
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("creating {}: {e}", dir.display()));
    for (name, bytes) in fuzz_oracles::resources::seeds() {
        let path = dir.join(name);
        std::fs::write(&path, &bytes).unwrap_or_else(|e| panic!("writing {}: {e}", path.display()));
        eprintln!("{name}: {} bytes", bytes.len());
    }
}

/// Task DEMANGLE-SIG, off-line: every input of a saved `demangle` fuzz
/// corpus (`RDEX_FUZZ_CORPUS=<dir>`, one input per file; the undname fork's
/// run of task DEMANGLE-UNDNAME kept its corpus in `D:\wund\fuzz\corpus`)
/// through the `demangle` oracle, which now builds the MSVC structure too.
#[test]
#[ignore = "off-line: RDEX_FUZZ_CORPUS=<dir> names a saved demangle corpus"]
fn every_saved_demangle_corpus_input_holds_to_its_oracle() {
    let _serial = serial();
    let dir = std::env::var_os("RDEX_FUZZ_CORPUS").expect("RDEX_FUZZ_CORPUS names the corpus");
    let mut inputs = 0usize;
    let mut findings = Vec::new();
    let mut unread = host_files::HostFiles::new();
    for entry in std::fs::read_dir(&dir)
        .expect("the corpus directory")
        .flatten()
    {
        let Some(bytes) = unread.read(entry.path()) else {
            continue;
        };
        inputs += 1;
        if let Err(finding) = fuzz_oracles::secondary::demangle(&bytes) {
            findings.push(format!("{}: {finding}", entry.path().display()));
        }
    }
    eprintln!(
        "demangle corpus: {inputs} inputs ({}), {} findings",
        unread.summary(),
        findings.len()
    );
    assert!(inputs > 0, "the corpus is empty; {}", unread.report());
    assert!(findings.is_empty(), "{}", findings.join("\n"));
}

/// Task K1 fix round 1, off-line: the heap branch of `minidump_streams`
/// measured as the other secondary targets' `*_WORK` were (task FUZZ fix
/// round 1): the debug build's CPU over the committed inputs and a saved
/// corpus's heap inputs (`RDEX_FUZZ_CORPUS=<dir>`, selector 6), the most
/// per byte and the most any input under 4 KiB took, three runs each, the
/// least of the three kept. `HEAP_WORK` is about ten times each.
#[test]
#[ignore = "off-line: RDEX_FUZZ_CORPUS=<dir> names a saved minidump_streams corpus"]
fn measure_the_heap_work() {
    let _serial = serial();
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = inputs_in(&crate_dir.join("tests/fuzz_regressions/minidump_streams"));
    files.extend(inputs_in(
        &crate_dir.join("tests/fuzz_seeds/minidump_streams"),
    ));
    if let Some(dir) = std::env::var_os("RDEX_FUZZ_CORPUS") {
        files.extend(inputs_in(Path::new(&dir)));
    }
    let mut inputs = 0usize;
    let mut per_byte_ns = 0f64;
    let mut small_max = std::time::Duration::ZERO;
    let mut unread = host_files::HostFiles::new();
    for path in files {
        let Some(bytes) = unread.read(&path) else {
            continue;
        };
        let Some((&which, stream)) = bytes.split_first() else {
            continue;
        };
        if which % 7 != 6 {
            continue;
        }
        inputs += 1;
        let (n, cpu) = (0..3)
            .map(|_| fuzz_oracles::secondary::heap_cpu(stream))
            .min_by_key(|&(_, cpu)| cpu)
            .expect("three runs");
        if n >= 4096 {
            per_byte_ns = per_byte_ns.max(cpu.as_nanos() as f64 / n as f64);
        } else {
            small_max = small_max.max(cpu);
        }
    }
    eprintln!(
        "heap inputs: {inputs} ({}); most per byte (inputs of 4 KiB or more): {per_byte_ns:.0} ns; most for an input under 4 KiB: {small_max:?}",
        unread.summary()
    );
    assert!(inputs > 0, "no heap input was found; {}", unread.report());
}

/// The bytes of the stream `want` in a metadata root, by its header.
fn stream_of<'a>(root: &'a [u8], want: &str) -> Option<&'a [u8]> {
    let u32_at = |at: usize| Some(u32::from_le_bytes(root.get(at..at + 4)?.try_into().ok()?));
    let version_len = u32_at(12)? as usize;
    let mut at = 16 + version_len + 2;
    let count = u16::from_le_bytes(root.get(at..at + 2)?.try_into().ok()?);
    at += 2;
    for _ in 0..count {
        let (offset, size) = (u32_at(at)? as usize, u32_at(at + 4)? as usize);
        let name_end = at + 8 + root.get(at + 8..)?.iter().position(|&b| b == 0)?;
        if root.get(at + 8..name_end)? == want.as_bytes() {
            return root.get(offset..offset.checked_add(size)?);
        }
        at = (name_end + 1).next_multiple_of(4);
    }
    None
}

/// What findings 2–6 of the `clr_metadata` target changed in rdex's answer,
/// asserted on their committed inputs without the host (task FUZZ fix
/// round 1, review M1): the in-loop oracle passes those inputs before and
/// after each fix, and the batch leg against SRM needs the .NET helper, so
/// without this a revert was seen only by the strict host run. Each pin
/// reads the answer the fix gave and would be red on the answer before it.
#[test]
fn each_clr_metadata_finding_keeps_its_fix_without_the_host() {
    use rdex::clr_metadata::attributes::AttrError;
    use rdex::clr_metadata::interop::{ClrReadLimits, InteropDeparture, read_interop};
    use rdex::clr_metadata::{ClrMetadataError, read_managed_image};
    let _serial = serial();
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fuzz_regressions/clr_metadata");
    let root = |name: &str| {
        let path = dir.join(format!("{name}.root"));
        std::fs::read(&path).unwrap_or_else(|e| panic!("reading {}: {e}", path.display()))
    };
    let image = |root: &[u8]| read_managed_image(&fuzz_oracles::clr::wrap(root));
    let interop = |root: &[u8]| {
        read_interop(&fuzz_oracles::clr::wrap(root), &ClrReadLimits::new())
            .expect("the interop read is not refused")
            .expect("managed")
    };

    // Finding 2: `#Strings` offset 0 is read like any offset. The heap's
    // first byte is `Z`, so a nil namespace is the bytes up to the first
    // terminator, as SRM reads it, not "".
    let r = root("strings-heap-first-byte-not-zero");
    let strings = stream_of(&r, "#Strings").expect("a #Strings stream");
    let at_zero: Vec<u8> = strings.iter().take_while(|&&b| b != 0).copied().collect();
    let at_zero = String::from_utf8(at_zero).expect("ASCII");
    assert_eq!(
        at_zero, "Z<Module>",
        "the committed input is the one the finding was"
    );
    let read = image(&r).expect("read").expect("managed");
    let module = read
        .types
        .iter()
        .find(|t| t.name == "<Module>")
        .expect("<Module>");
    assert_eq!(module.namespace, at_zero, "finding 2: the name at offset 0");

    // Finding 3: an indirection table or ENCMap in `#~` is refused by name.
    for (name, table) in [
        ("indirection-table-listed-in-compressed-stream", 0x13u8),
        ("enc-map-listed-in-compressed-stream", 0x1F),
    ] {
        assert_eq!(
            image(&root(name)).map(|_| ()),
            Err(ClrMetadataError::TableNotAllowedInCompressedStream { table }),
            "finding 3: {name}"
        );
    }

    // Finding 4: a blob with no compressed length, or at the heap's end, is
    // the empty blob, and the image is read.
    for name in [
        "blob-length-no-compressed-integer",
        "blob-offset-at-the-heap-end",
    ] {
        let read = image(&root(name));
        assert!(
            matches!(read, Ok(Some(_))),
            "finding 4: {name} is read, not refused: {:?}",
            read.map(|_| ())
        );
    }

    // Finding 5: an ImplMap scope past the ModuleRef table is withheld.
    let tables = interop(&root("implmap-scope-past-the-module-refs"));
    let departure = tables
        .departures
        .iter()
        .find(|d| matches!(d, InteropDeparture::ImportScopeOutOfRange { .. }))
        .expect("finding 5: ImportScopeOutOfRange is recorded");
    let InteropDeparture::ImportScopeOutOfRange { row, .. } = *departure else {
        unreachable!()
    };
    let member = tables
        .impl_maps
        .iter()
        .find(|m| m.token == row)
        .expect("the row stays in its table")
        .member;
    assert_eq!(
        tables.import_of(member),
        rdex::clr_metadata::interop::InteropEntry::Withheld(departure),
        "finding 5: its lookup is withheld"
    );

    // Finding 6: one Constant value past `#Blob`, or one ImplMap name past
    // `#Strings`, costs its row, not the read.
    let tables = interop(&root("constant-value-past-the-blob-heap"));
    let unreadable = tables
        .constants
        .iter()
        .find(|c| c.value_not_in_heap.is_some())
        .expect("finding 6: the constant is read, marked");
    assert!(
        matches!(unreadable.decode(), Err(AttrError::ValueNotInHeap { .. })),
        "finding 6: its decode refuses"
    );
    let tables = interop(&root("implmap-name-past-the-strings-heap"));
    assert!(
        tables
            .departures
            .iter()
            .any(|d| matches!(d, InteropDeparture::ImportNameNotInHeap { .. })),
        "finding 6: ImportNameNotInHeap is recorded and the read answers"
    );

    // Fix round 1, review M2: a ModuleRef name past `#Strings` costs the
    // imports from it, not the read (the input is the hostile image with
    // "hostile.dll"'s ModuleRef name moved to 0xFFF0; SRM refuses that
    // ModuleRef's name and both imports from it, measured by the batch leg).
    let tables = interop(&root("moduleref-name-past-the-strings-heap"));
    let module = tables
        .module_refs
        .first()
        .expect("the ModuleRef row is kept");
    assert_eq!(
        module.name_not_in_heap,
        Some(0xFFF0),
        "M2: the row is marked"
    );
    let withheld_imports = tables
        .departures
        .iter()
        .filter(|d| matches!(d, InteropDeparture::ImportModuleNameNotInHeap { .. }))
        .count();
    assert_eq!(withheld_imports, 2, "M2: both imports from it are withheld");
}

/// Addendum 3 of task FUZZ-F1 fix round 1: 65,535 sections that all map one
/// raw range of the file, each at its own RVA — 768 MiB of image from a
/// 2.6 MB file. The load holds the file once, not once per section: held to
/// the image oracle's file bound, `8 × file + 256 × sections + 8 MiB`.
/// The 65,535-section inputs of fix rounds 1 and 2 through every door of the
/// image oracle, held to its bound, which follows the file (task FUZZ-F1
/// fix round 2, I2 and I3): sections that all map one 12 KiB raw range, and
/// sections whose raw data is all past the end of the file.
#[test]
fn sixty_five_thousand_aliasing_sections_hold_to_the_oracle() {
    let _serial = serial();
    let file = fuzz_oracles::image::aliasing_image(u16::MAX, 0x3000, 0);
    report_every_door("65,535 aliasing sections", &file);
}

/// Fix round 3, IMP-2: 65,535 sections whose raw ranges overlap, each 0x200
/// bytes on from the last (a 36 MB file): the review's near miss, 311.2 MB
/// against a bound of 314.7 MB.
#[test]
fn sixty_five_thousand_overlapping_sections_hold_to_the_oracle() {
    let _serial = serial();
    let file = fuzz_oracles::image::aliasing_image(u16::MAX, 0x3000, 0x200);
    report_every_door("65,535 overlapping sections", &file);
}

/// Fix round 3, IMP-1: 64 sections over one blob of 126 pages, a DIR64 entry
/// every 8 bytes (4,128,768 sites, 8.9 MB): 141.5 MB at the moved load's peak
/// against 79.1 MB.
#[test]
fn four_million_relocation_sites_hold_to_the_oracle() {
    let _serial = serial();
    let file = fuzz_oracles::image::relocated_aliasing_image(64, 126, 512);
    report_every_door("4,128,768 relocation sites", &file);
}

/// See [`sixty_five_thousand_aliasing_sections_hold_to_the_oracle`].
#[test]
fn sixty_five_thousand_truncated_sections_hold_to_the_oracle() {
    let _serial = serial();
    let file = fuzz_oracles::image::truncated_sections_image(u16::MAX);
    report_every_door("65,535 truncated sections", &file);
}

/// `check(file)`, every door's peak and CPU printed, `Ok` required.
fn report_every_door(name: &str, file: &[u8]) {
    let clock = std::time::Instant::now();
    let checked = fuzz_oracles::image::check(file);
    eprintln!(
        "{name}: a file of {} bytes, {:?} in all",
        file.len(),
        clock.elapsed()
    );
    match checked {
        Ok(checked) => {
            eprintln!(
                "  CPU: {}",
                fuzz_oracles::image::cpu_margins(file, &checked)
            );
            for (door, d) in &checked.doors {
                eprintln!("  {door}: peak {} B, {:?}", d.usage.peak, d.cpu);
            }
        }
        Err(finding) => panic!("{name}: {finding}"),
    }
}

#[test]
fn sections_aliasing_one_raw_range_hold_the_file_once() {
    let _serial = serial();
    fuzz_oracles::alloc::assert_installed("aliasing sections");
    let file = fuzz_oracles::image::aliasing_image(u16::MAX, 0x3000, 0);
    let (image, usage) = fuzz_oracles::alloc::measure(|| rdex::PeImage::load(&file));
    let image = image.expect("the aliasing image loads");
    let bound = fuzz_oracles::image::bound(&file);
    eprintln!(
        "65,535 aliasing sections: a file of {} bytes, SizeOfImage {:#x}, load peak {} bytes (bound {bound})",
        file.len(),
        image.size_of_image(),
        usage.peak
    );
    assert!(
        usage.peak as u64 <= bound,
        "PeImage::load of {} sections over one raw range of a {}-byte file held {} bytes at its peak, above the bound of {bound}: a copy of the range per section",
        image.sections().len(),
        file.len(),
        usage.peak
    );
}

/// The dump side of addendum 3: a module in memory whose 4,096 section
/// headers all claim the same captured 16 KiB. Type recovery from memory
/// reads what the memory holds once, not once per section: held to
/// `4 × the bytes the memory holds + 256 × sections + 8 MiB`.
#[test]
fn a_dump_modules_sections_aliasing_one_region_are_read_once() {
    use remu64::Permission;
    use remu64::memory::{MemoryTrait, OwnedMemory};
    let _serial = serial();
    fuzz_oracles::alloc::assert_installed("aliasing dump sections");
    const SECTIONS: u16 = 4096;
    let mut file = fuzz_oracles::image::aliasing_image(SECTIONS, 0x4000, 0);
    let table = 0x40 + 4 + 20 + 240;
    let first_rva = u32::from_le_bytes(file[table + 12..table + 16].try_into().unwrap());
    for i in 0..usize::from(SECTIONS) {
        let at = table + 40 * i + 12;
        file[at..at + 4].copy_from_slice(&first_rva.to_le_bytes());
    }
    let headers = u32::from_le_bytes(file[0x44 + 20 + 60..0x44 + 20 + 64].try_into().unwrap());
    let base = 0x1_4000_0000u64;
    let mut memory = OwnedMemory::new();
    let header_span = (headers as usize).next_multiple_of(0x1000);
    memory.map(base, header_span, Permission::READ).unwrap();
    memory.write_code(base, &file[..headers as usize]).unwrap();
    memory
        .map(base + u64::from(first_rva), 0x4000, Permission::READ)
        .unwrap();
    memory
        .write_code(base + u64::from(first_rva), &file[headers as usize..])
        .unwrap();
    let held = (header_span + 0x4000) as u64;
    let bound = 4 * held + 256 * u64::from(SECTIONS) + fuzz_oracles::image::BASE;
    let (types, usage) = fuzz_oracles::alloc::measure(|| {
        rdex::rtti::recover_types_from_memory(&memory, base, None).map(|t| t.classes.len())
    });
    eprintln!(
        "4,096 dump sections over one region: recover_types_from_memory peak {} bytes (bound {bound}), {types:?}",
        usage.peak
    );
    assert!(
        usage.peak as u64 <= bound,
        "type recovery from memory over {SECTIONS} sections aliasing one 16 KiB region held {} bytes at its peak, above the bound of {bound}: a copy of the region per section",
        usage.peak
    );
}

/// The image oracle's CPU slope, measured rather than assumed (task FUZZ-F1
/// fix round 1, M5): every door of `fuzz_oracles::image::check` over
/// inputs from a few KiB to tens of MiB present — images of `n` sections of
/// distinct raw data (`aliasing_image` with a step of the raw size), the
/// two aliasing regressions, and System32 DLLs — each run three times, the
/// fastest kept; then a least-squares line through the inputs of at least
/// 1 MiB present, whose slope is what a byte costs once the fixed cost no
/// longer dominates. Run by hand:
/// `cargo test -p rdex --test fuzz_regressions calibrate_the_image_cpu_slope -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, several seconds of CPU; run by hand when the doors change"]
fn calibrate_the_image_cpu_slope() {
    let _serial = serial();
    // (name, whether it is a real DLL, the file)
    let mut inputs: Vec<(String, bool, Vec<u8>)> = Vec::new();
    for (sections, raw) in [
        (4u16, 0x1000u32),
        (4, 0x4000),
        (16, 0x4000),
        (16, 0x10000),
        (64, 0x10000),
        (64, 0x40000),
        (256, 0x40000),
    ] {
        inputs.push((
            format!("{sections} sections of {raw:#x}"),
            false,
            fuzz_oracles::image::aliasing_image(sections, raw, raw),
        ));
    }
    inputs.push((
        "sections-alias-one-raw-range".into(),
        false,
        fuzz_oracles::image::aliasing_image(4096, 0x1000, 0),
    ));
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    for dll in [
        "wintrust.dll",
        "dbghelp.dll",
        "ntdll.dll",
        "kernelbase.dll",
        "combase.dll",
        "windows.storage.dll",
        "mshtml.dll",
    ] {
        match host_files::read(format!("{root}\\System32\\{dll}")) {
            Ok(file) => inputs.push((dll.to_string(), true, file)),
            Err(failure) if failure.is_absent() => eprintln!("not measured: {failure}"),
            Err(failure) => panic!("this host cannot read {failure}"),
        }
    }
    // (present, cpu in ns) per family: synthetic, real.
    let mut points: [Vec<(f64, f64)>; 2] = [Vec::new(), Vec::new()];
    let mut worst_per_byte = 0f64;
    for (name, real, file) in &inputs {
        let mut best: Option<(u64, std::time::Duration)> = None;
        for _ in 0..3 {
            let checked = fuzz_oracles::image::check(file)
                .unwrap_or_else(|finding| panic!("{name}: {finding}"));
            let cpu: std::time::Duration = checked.doors.iter().map(|(_, d)| d.cpu).sum();
            if best.is_none_or(|(_, b)| cpu < b) {
                best = Some((checked.present_pages, cpu));
            }
        }
        let (present, cpu) = best.expect("three runs");
        eprintln!(
            "{name:<34} present {present:>10} B  cpu {:>9.3} ms  {:>8.1} ns/B",
            cpu.as_secs_f64() * 1e3,
            cpu.as_nanos() as f64 / present.max(1) as f64
        );
        if present >= 1 << 20 {
            points[usize::from(*real)].push((present as f64, cpu.as_nanos() as f64));
            worst_per_byte = worst_per_byte.max(cpu.as_nanos() as f64 / present as f64);
        }
    }
    for (family, points) in ["synthetic", "real DLLs"].iter().zip(&points) {
        let n = points.len() as f64;
        assert!(
            n >= 3.0,
            "only {n} {family} inputs of at least 1 MiB present"
        );
        let (sx, sy) = points
            .iter()
            .fold((0.0, 0.0), |(a, b), (x, y)| (a + x, b + y));
        let (mx, my) = (sx / n, sy / n);
        let sxx: f64 = points.iter().map(|(x, _)| (x - mx) * (x - mx)).sum();
        let sxy: f64 = points.iter().map(|(x, y)| (x - mx) * (y - my)).sum();
        let syy: f64 = points.iter().map(|(_, y)| (y - my) * (y - my)).sum();
        let slope = sxy / sxx;
        let intercept = my - slope * mx;
        let r2 = sxy * sxy / (sxx * syy);
        eprintln!(
            "{family}: fit over {n} inputs of at least 1 MiB present: {slope:.1} ns per byte present, intercept {:.2} ms, r^2 {r2:.3}",
            intercept / 1e6
        );
    }
    eprintln!(
        "the most any input of at least 1 MiB present cost: {worst_per_byte:.1} ns per byte present; the oracle allows {} ns",
        fuzz_oracles::image::WORK.per_unit.as_nanos()
    );
}

/// Every door's CPU on the work clock (`fuzz_oracles::work`, task
/// ORACLE-CPU), the fastest of three runs, door by door, over the committed
/// `pe_image` inputs, the three 65,535-section regressions and the
/// calibration's inputs: what the image oracle's CPU limits are taken from.
/// It judges nothing, so it measures what a limit would refuse. One line per
/// door, tab-separated, for a script: `door-cpu`, the input, its length, its
/// present bytes, its sections, the door, nanoseconds. Run by hand, once in
/// each shape:
/// `cargo test -p rdex --test fuzz_regressions measure_the_image_doors -- --ignored --nocapture`
/// and the same with `--no-default-features`.
#[test]
#[ignore = "a measurement, minutes of CPU; run by hand when the doors change"]
fn measure_the_image_doors() {
    let _serial = serial();
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut inputs: Vec<(String, Vec<u8>)> = Vec::new();
    for dir in [
        "tests/fuzz_regressions/pe_image",
        "tests/fuzz_seeds/pe_image",
    ] {
        for path in inputs_in(&crate_dir.join(dir)) {
            let bytes = std::fs::read(&path).expect("a committed input reads");
            let name = path.file_name().expect("a file").to_string_lossy();
            inputs.push((name.into_owned(), bytes));
        }
    }
    inputs.push((
        "65,535 aliasing sections".into(),
        fuzz_oracles::image::aliasing_image(u16::MAX, 0x3000, 0),
    ));
    inputs.push((
        "65,535 overlapping sections".into(),
        fuzz_oracles::image::aliasing_image(u16::MAX, 0x3000, 0x200),
    ));
    inputs.push((
        "65,535 truncated sections".into(),
        fuzz_oracles::image::truncated_sections_image(u16::MAX),
    ));
    for (sections, raw) in [(4u16, 0x4000u32), (64, 0x10000), (256, 0x40000)] {
        inputs.push((
            format!("{sections} sections of {raw:#x}"),
            fuzz_oracles::image::aliasing_image(sections, raw, raw),
        ));
    }
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    for dll in ["dbghelp.dll", "ntdll.dll", "kernelbase.dll", "combase.dll"] {
        match host_files::read(format!("{root}\\System32\\{dll}")) {
            Ok(file) => inputs.push((dll.to_string(), file)),
            Err(failure) if failure.is_absent() => eprintln!("not measured: {failure}"),
            Err(failure) => panic!("this host cannot read {failure}"),
        }
    }
    for (name, file) in &inputs {
        let present = fuzz_oracles::image::present_pages(file);
        let sections = fuzz_oracles::image::section_count(file);
        let mut fastest: Vec<(&'static str, std::time::Duration)> = Vec::new();
        for _ in 0..3 {
            let (doors, _) = fuzz_oracles::image::run_doors(file);
            for (door, d) in doors {
                match fastest.iter_mut().find(|(n, _)| *n == door) {
                    Some((_, best)) => *best = (*best).min(d.cpu),
                    None => fastest.push((door, d.cpu)),
                }
            }
        }
        for (door, cpu) in fastest {
            eprintln!(
                "door-cpu\t{name}\t{}\t{present}\t{sections}\t{door}\t{}",
                file.len(),
                cpu.as_nanos()
            );
        }
    }
}

/// The aliasing factor of real images, for task ALIAS-CAP (fix round 2, the
/// controller's request): for every DLL under System32 and SysWOW64 that
/// loads, the bytes of address space the loader fills from the file
/// (`SparseImage::bytes_present`, which counts a raw range once per section
/// that maps it) over the file's length; the maximum and the 99th
/// percentile. A measurement only: nothing is capped by it. Run by hand:
/// `cargo test -p rdex --test fuzz_regressions measure_the_aliasing_factor -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement over the host's DLLs; run by hand"]
fn measure_the_aliasing_factor() {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    let mut pending: Vec<std::path::PathBuf> = ["System32", "SysWOW64"]
        .iter()
        .map(|dir| Path::new(&root).join(dir))
        .collect();
    let mut factors: Vec<(f64, String)> = Vec::new();
    let (mut read, mut refused) = (0usize, 0usize);
    let mut unread = host_files::HostFiles::new();
    while let Some(dir) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
                continue;
            }
            if !path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("dll"))
            {
                continue;
            }
            let Some(file) = unread.read(&path) else {
                continue;
            };
            read += 1;
            let Ok(image) = rdex::PeImage::load(&file) else {
                refused += 1;
                continue;
            };
            let factor = image.image().bytes_present() as f64 / file.len().max(1) as f64;
            factors.push((factor, path.display().to_string()));
        }
    }
    factors.sort_by(|a, b| a.0.total_cmp(&b.0));
    let n = factors.len();
    assert!(n > 1000, "only {n} DLLs loaded; {}", unread.report());
    let p99 = &factors[(n * 99 / 100).min(n - 1)];
    let median = &factors[n / 2];
    let max = &factors[n - 1];
    eprintln!(
        "aliasing factor over {n} DLLs ({read} read, {}, {refused} refused): median {:.6}, p99 {:.6} ({}), max {:.6} ({}); {} above 1",
        unread.summary(),
        median.0,
        p99.0,
        p99.1,
        max.0,
        max.1,
        factors.iter().filter(|(f, _)| *f > 1.0).count()
    );
    for (factor, path) in factors.iter().rev().take(8) {
        eprintln!("  {factor:.6}  {path}");
    }
}

/// Task ARCH-AUDIT-3c (E3, the work bound): a hostile delay-load directory
/// of many descriptors over one long name table — 2,048 descriptors × 1,024
/// slots, 2,097,152 slots declared in 72 KiB of tables. The rebuild bounded
/// each descriptor's table by `MAX_IAT_SLOTS` alone, so its work and its
/// memory were descriptors × slots; it now reads the directory through the
/// import walk, whose ceiling is on the **directory's** slots, so both are
/// linear in what one directory may hold. Held by the fuzz oracles' two
/// measures, the counting allocator's peak and the work's CPU time; the
/// rebuild reaches no work meter (`rdex`'s meter is wired to `data_map` and
/// the code scan only).
///
/// The peak bound is 128 bytes per slot the directory may hold
/// (`MAX_IAT_SLOTS`) plus 8 MiB; the CPU bound is 2.5 µs per such slot plus
/// 100 ms. Measured 2026-10-13 in the debug test build: at the base
/// (`7aa71dcf`) 402.9 MB and 6.14 s, the whole input read and answered;
/// now 70.3 MB and 0.74 s, refused at the ceiling — both bounds sit between
/// the two, the CPU one 3.7 times above the measurement.
#[test]
fn a_delay_directory_of_many_descriptors_over_one_table_is_bounded_per_directory() {
    use fuzz_oracles::pe_fixture::{DIRECTORY_DELAY_IMPORT, Fixture};
    use rdex::limits::MAX_IAT_SLOTS;
    use rdex::pe_imports_rebuild::rebuild_delay_imports_from_memory_typed;
    use remu64::memory::{MemoryTrait, OwnedMemory};
    const DESCRIPTORS: u32 = 2048;
    const SLOTS: u32 = 1024;
    const BASE: u64 = 0x0005_0000_0000;
    let _serial = serial();
    fuzz_oracles::alloc::assert_installed("imports rebuild");

    // The name table (also the IAT): ordinals, then the terminator; one
    // library name; the descriptors, then theirs.
    let (table, name, directory) = (0x1000u32, 0x0F00u32, 0x4000u32);
    let mut thunks: Vec<u8> = (0..SLOTS)
        .flat_map(|i| ((1u64 << 63) | u64::from(i + 1)).to_le_bytes())
        .collect();
    thunks.extend_from_slice(&[0; 8]);
    let mut descriptor = [0u8; 32];
    for (at, value) in [(0, 1u32), (4, name), (12, table), (16, table)] {
        descriptor[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    let chain: Vec<u8> = (0..DESCRIPTORS).flat_map(|_| descriptor).collect();
    let size_of_image = (directory + chain.len() as u32 + 32).next_multiple_of(0x1000);
    let file = Fixture::x64()
        .image_base(BASE)
        .size_of_image(size_of_image)
        .directory(DIRECTORY_DELAY_IMPORT, directory, 32)
        .build();
    let mut memory: OwnedMemory = OwnedMemory::new();
    memory
        .map(
            BASE,
            size_of_image as usize,
            remu64::Permission::READ | remu64::Permission::WRITE,
        )
        .expect("map the module");
    for (rva, bytes) in [
        (0u32, &file[..0x400]),
        (name, b"hostile.dll\0".as_slice()),
        (table, &thunks),
        (directory, &chain),
    ] {
        memory
            .write(BASE + u64::from(rva), bytes)
            .expect("write inside the module");
    }

    let exports_of = |_: u64| None;
    let ((rebuilt, usage), cpu) = fuzz_oracles::work::timed(|| {
        fuzz_oracles::alloc::measure(|| {
            rebuild_delay_imports_from_memory_typed(&memory, BASE, &[], &exports_of)
        })
    });
    let declared = u64::from(DESCRIPTORS) * u64::from(SLOTS);
    eprintln!(
        "{DESCRIPTORS} descriptors × {SLOTS} slots ({declared} declared): peak {} bytes, {cpu:?}; {}",
        usage.peak,
        match &rebuilt {
            Ok(rebuilt) => format!("{} imports", rebuilt.imports.len()),
            Err(error) => error.to_string(),
        }
    );
    assert!(
        declared > u64::from(MAX_IAT_SLOTS),
        "the input declares more slots than one directory may hold"
    );
    assert!(
        rebuilt.is_err(),
        "a directory of {declared} slots, above MAX_IAT_SLOTS ({MAX_IAT_SLOTS}), is refused"
    );
    let bound = 128 * u64::from(MAX_IAT_SLOTS) + (8 << 20);
    assert!(
        usage.peak as u64 <= bound,
        "the rebuild held {} bytes at its peak over a directory of {DESCRIPTORS} descriptors × {SLOTS} slots, above the bound of {bound} (128 bytes per slot one directory may hold, plus 8 MiB): work per descriptor, not per directory",
        usage.peak
    );
    fuzz_oracles::work::hold(
        "imports rebuild",
        "slots one directory may hold",
        cpu,
        u64::from(MAX_IAT_SLOTS),
        fuzz_oracles::work::Linear {
            per_unit: std::time::Duration::from_nanos(2_500),
            base: std::time::Duration::from_millis(100),
        },
    )
    .unwrap_or_else(|finding| panic!("{finding}"));
}

/// A saved `x86_discovery` corpus (`RDEX_X86_DISCOVERY_CORPUS=<dir>`), every
/// input through the oracle, with the largest allocation volume per input
/// byte printed: the measurement the oracle's volume slope is set from.
#[test]
fn every_x86_discovery_corpus_input_holds_to_its_oracle() {
    let Some(dir) = std::env::var_os("RDEX_X86_DISCOVERY_CORPUS") else {
        return;
    };
    let _serial = serial();
    let (mut inputs, mut reached, mut most) = (0usize, 0usize, 0usize);
    let mut worst = (0f64, String::new());
    // Task X86-REVIEWFIX (Medium 6): the decode work per input byte, reported
    // (since task X86-BOUNDS-M2 the oracle holds it to the bound production
    // states, not to a measured slope).
    let (mut most_decoded, mut decode_worst) = (0u64, (0f64, String::new()));
    for input in inputs_in(Path::new(&dir)) {
        let bytes = std::fs::read(&input).unwrap();
        let checked = fuzz_oracles::x86_discovery::check(&bytes)
            .unwrap_or_else(|finding| panic!("{}: {finding}", input.display()));
        inputs += 1;
        reached += usize::from(!checked.skipped);
        most = most.max(checked.allocated);
        most_decoded = most_decoded.max(checked.decoded);
        // Per byte over inputs of 4 KiB and more, where the base is not most of it.
        let per_byte = checked.allocated as f64 / bytes.len().max(1) as f64;
        if bytes.len() >= 4096 && per_byte > worst.0 {
            worst = (per_byte, input.display().to_string());
        }
        let decoded_per_byte = checked.decoded as f64 / bytes.len().max(1) as f64;
        if bytes.len() >= 4096 && decoded_per_byte > decode_worst.0 {
            decode_worst = (decoded_per_byte, input.display().to_string());
        }
    }
    eprintln!(
        "x86_discovery corpus: {inputs} inputs, {reached} reached discovery, largest volume {most} bytes, largest {:.1} bytes per input byte at 4 KiB and more ({})",
        worst.0, worst.1
    );
    eprintln!(
        "x86_discovery corpus: largest decode {most_decoded} bytes, largest {:.2} decoded bytes per input byte at 4 KiB and more ({})",
        decode_worst.0, decode_worst.1
    );
}

/// Task IMPNAME: an x86 image whose one import descriptor lists `slots`
/// imports, each a 4-byte lookup entry, and one string of
/// `MAX_IMPORT_NAME_LENGTH` (4,096) bytes. With `long` = [`LongName::Import`]
/// every lookup entry names that string as its hint/name entry; with
/// [`LongName::Library`] the entries stay ordinals and the descriptor names
/// the string as its library. Built here, never committed: 2^20 slots is an
/// 8 MiB file.
fn many_imports_of_one_long_string(slots: u32, long: LongName) -> Vec<u8> {
    use fuzz_oracles::pe_fixture::*;
    let (mut imports, iat) = bulk_import_section(RDATA_RVA, 1, slots, 4, |_, _| 0);
    let hint = RDATA_RVA + imports.len() as u32;
    imports.extend([0, 0]);
    imports.extend(std::iter::repeat_n(
        b'a',
        rdex::limits::MAX_IMPORT_NAME_LENGTH,
    ));
    imports.push(0);
    match long {
        // The lookup table starts after the descriptor and the terminator.
        LongName::Import => {
            for index in 0..slots {
                write32(&mut imports, 40 + index as usize * 4, hint);
            }
        }
        LongName::Library => write32(&mut imports, 12, hint + 2),
    }
    let end = (RDATA_RVA + imports.len() as u32).next_multiple_of(0x1000);
    let mut text = vec![0xcc; 0x1000];
    text[0] = 0xc3;
    Fixture {
        entry_point: TEXT_RVA,
        size_of_image: end,
        ..Fixture::x86()
    }
    .section(Section::text(text))
    .section(Section::rdata(imports))
    .directory(DIRECTORY_IMPORT, RDATA_RVA, 40)
    .directory(DIRECTORY_IAT, iat, (slots + 1) * 4)
    .build()
}

/// Which name of [`many_imports_of_one_long_string`] is the long one.
#[derive(Debug, Clone, Copy)]
enum LongName {
    Import,
    Library,
}

/// Task IMPNAME (review P3-2 of task X86-RECALL C1e2): a million imports
/// that each name one 4,096-byte string, the import's own name or its
/// library's, from an 8 MiB file. Each import held its own copy of the
/// string, and the function map an `__imp_` name per IAT slot made from it:
/// `FunctionMap::of` held 8.8 GB on the first input (9.2 GB of process
/// peak in the C1e2 measurement).
///
/// The bound: the map's peak heap is at most 16 bytes per byte of the file
/// plus 64 MiB, and the import directory is refused naming
/// `MAX_IMPORT_NAME_BYTES`. Measured 2026-10-30 in the debug test build, the
/// counting allocator's peak of `FunctionMap::of`: before the ceiling
/// 8,775,119,363 bytes (the long name) and 13,067,989,507 (the long library
/// name, whose `__imp_LIBRARY#n` names grew to twice their length); with it
/// 68,038,756 and 68,031,088 (the walk refused at its 16,353rd and its
/// 16,385th import),
/// the bound being 201,482,240.
#[test]
fn a_million_imports_of_one_long_string_are_bounded_by_the_file() {
    const SLOTS: u32 = 1 << 20;
    let _serial = serial();
    fuzz_oracles::alloc::assert_installed("imports of one long string");
    for long in [LongName::Import, LongName::Library] {
        let file = many_imports_of_one_long_string(SLOTS, long);
        let image = rdex::PeImage::load(&file).expect("the fixture loads");
        let (read, walk) = fuzz_oracles::alloc::measure(|| {
            rdex::pe_imports::read_pe_imports_with_diagnostics(&image)
                .map(|(imports, _)| {
                    let names: usize = imports
                        .iter()
                        .map(|import| match &import.name {
                            rdex::pe_imports::ImportName::Named(name) => name.len(),
                            rdex::pe_imports::ImportName::Ordinal(_) => 0,
                        })
                        .sum();
                    let libraries: usize = imports.iter().map(|i| i.library.len()).sum();
                    (imports.len(), names, libraries)
                })
                .map_err(|error| error.to_string())
        });
        let (data, map) = fuzz_oracles::alloc::measure(|| {
            let map = rdex::function_map::FunctionMap::of(&image, None);
            let names: usize = map.data().iter().map(|d| d.name.len()).sum();
            let said: Vec<String> = map
                .diagnostics()
                .entries
                .iter()
                .map(ToString::to_string)
                .filter(|entry| entry.contains("MAX_IMPORT_NAME_BYTES"))
                .collect();
            (map.data().len(), names, said)
        });
        eprintln!(
            "{long:?}: {} file bytes; the import walk peaked at {} bytes, {} allocated, answering {} (imports, name bytes, library bytes; the first 300 characters); FunctionMap::of peaked at {} bytes, {} allocated, {} data symbols holding {} name bytes; the map's diagnostics naming the ceiling, by code: {:?}",
            file.len(),
            walk.peak,
            walk.total,
            format!("{read:?}").chars().take(300).collect::<String>(),
            map.peak,
            map.total,
            data.0,
            data.1,
            data.2
                .iter()
                .map(|entry| entry.split(':').next().unwrap_or_default())
                .collect::<Vec<_>>()
        );
        let bound = 16 * file.len() as u64 + (64 << 20);
        assert!(
            map.peak as u64 <= bound,
            "{long:?}: FunctionMap::of held {} bytes at its peak over a {}-byte file of {SLOTS} imports of one 4,096-byte string, above the bound of {bound} (16 bytes per byte of the file, plus 64 MiB)",
            map.peak,
            file.len()
        );
        // Refused by name, not dropped: the reader says the ceiling, and the
        // map says it was built without the import directory.
        let refusal = read.expect_err("the walk is refused at MAX_IMPORT_NAME_BYTES");
        assert!(
            refusal.contains("MAX_IMPORT_NAME_BYTES"),
            "{long:?}: the refusal does not name its ceiling: {refusal}"
        );
        let built_without = data
            .2
            .iter()
            .filter(|entry| entry.contains("the import directory was refused by its reader"))
            .count();
        assert_eq!(
            built_without, 1,
            "{long:?}: the map does not say once that it was built without the import directory: {:?}",
            data.2
        );
    }
}

/// Task IMPNAME, the ceiling's edge: imports by ordinal of one library
/// whose name is 4,096 bytes copy 4,096 bytes each, so 16,384 of them copy
/// exactly `MAX_IMPORT_NAME_BYTES` and are read, and 2,049 are refused
/// naming it.
#[test]
fn the_import_name_bytes_ceiling_reads_its_edge_and_refuses_one_past() {
    use rdex::limits::{MAX_IMPORT_NAME_BYTES, MAX_IMPORT_NAME_LENGTH};
    use rdex::pe_imports::{PeImportsError, read_pe_imports_typed};
    // The lock, though nothing here is measured: the walks allocate tens of
    // megabytes, which a measurement running beside them would count.
    let _serial = serial();
    let at_edge = (MAX_IMPORT_NAME_BYTES / MAX_IMPORT_NAME_LENGTH) as u32;
    let file = many_imports_of_one_long_string(at_edge, LongName::Library);
    let image = rdex::PeImage::load(&file).expect("the fixture loads");
    let imports = read_pe_imports_typed(&image).expect("the walk at the ceiling is read");
    assert_eq!(imports.len(), at_edge as usize);
    let file = many_imports_of_one_long_string(at_edge + 1, LongName::Library);
    let image = rdex::PeImage::load(&file).expect("the fixture loads");
    let refusal = read_pe_imports_typed(&image).expect_err("one past the ceiling is refused");
    assert!(
        matches!(
            &refusal,
            PeImportsError::NameBytesAboveCeiling { which, cap, .. }
                if which == "import" && *cap == MAX_IMPORT_NAME_BYTES
        ),
        "{refusal:?}"
    );
}

/// The name bytes real import walks copy, for task IMPNAME: for every DLL
/// and EXE under System32 and SysWOW64 (and the files of
/// `RDEX_IMPORT_NAME_BYTES_EXTRA`, a directory, when it is set) that loads,
/// the bytes of the import list's names and library names, each counted
/// once per import that holds it (the library names of notes left out),
/// for the import and the delay-load walk;
/// the largest, and the largest per byte of the file. A measurement only.
/// Run by hand:
/// `cargo test -p rdex --test fuzz_regressions measure_the_import_name_bytes -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement over the host's images; run by hand"]
fn measure_the_import_name_bytes() {
    use rdex::pe_imports::{ImportName, PeImport};
    let _serial = serial();
    let root = std::env::var("SystemRoot").expect("a Windows host names its SystemRoot");
    let mut pending: Vec<PathBuf> = ["System32", "SysWOW64"]
        .iter()
        .map(|dir| Path::new(&root).join(dir))
        .collect();
    pending.extend(std::env::var_os("RDEX_IMPORT_NAME_BYTES_EXTRA").map(PathBuf::from));
    let copied = |imports: &[PeImport]| -> u64 {
        imports
            .iter()
            .map(|import| {
                let name = match &import.name {
                    ImportName::Named(name) => name.len(),
                    ImportName::Ordinal(_) => 0,
                };
                (name + import.library.len()) as u64
            })
            .sum()
    };
    let (mut read, mut loaded) = (0usize, 0usize);
    let mut most = [(0u64, 0usize, String::new()), (0u64, 0usize, String::new())];
    let mut most_per_byte = (0f64, String::new());
    let mut unread = host_files::HostFiles::new();
    while let Some(dir) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
                continue;
            }
            if !path
                .extension()
                .is_some_and(|e| ["dll", "exe"].iter().any(|x| e.eq_ignore_ascii_case(x)))
            {
                continue;
            }
            let Some(file) = unread.read(&path) else {
                continue;
            };
            read += 1;
            let Ok(image) = rdex::PeImage::load(&file) else {
                continue;
            };
            loaded += 1;
            let walks = [
                rdex::pe_imports::read_pe_imports_typed(&image).ok(),
                rdex::pe_imports::read_pe_delay_imports_typed(&image).ok(),
            ];
            let mut total = 0;
            for (k, imports) in walks.iter().enumerate() {
                let Some(imports) = imports else { continue };
                let bytes = copied(imports);
                total += bytes;
                if bytes > most[k].0 {
                    most[k] = (bytes, imports.len(), path.display().to_string());
                }
            }
            let per_byte = total as f64 / file.len().max(1) as f64;
            if per_byte > most_per_byte.0 {
                most_per_byte = (per_byte, path.display().to_string());
            }
        }
    }
    assert!(
        loaded > 1000,
        "only {loaded} images loaded; {}",
        unread.report()
    );
    eprintln!(
        "{read} images read, {loaded} loaded; the most name bytes one import walk copied: {} over {} imports ({}); one delay-load walk: {} over {} imports ({}); the most per byte of the file, both walks: {:.4} ({})",
        most[0].0,
        most[0].1,
        most[0].2,
        most[1].0,
        most[1].1,
        most[1].2,
        most_per_byte.0,
        most_per_byte.1
    );
}

/// Task IMPNAME2: an exporter whose one address carries `names` export
/// names of `MAX_EXPORT_NAME_LENGTH` (4,096) bytes each, and an importer
/// whose data section holds `slots` 64-bit slots, every one that address,
/// both mapped into one memory with the module list a dump would give the
/// rebuild. Built here, never committed.
struct ManySlotsOfOneLongNamedExport {
    memory: remu64::memory::OwnedMemory<{ remu64::DEFAULT_PAGE_SIZE }>,
    modules: Vec<rdex::process_trait::ModuleInfo>,
}

const IMPNAME2_EXPORTER: u64 = 0x0002_0000_0000;
const IMPNAME2_IMPORTER: u64 = 0x0003_0000_0000;

fn many_slots_of_one_long_named_export(slots: u32, names: usize) -> ManySlotsOfOneLongNamedExport {
    use fuzz_oracles::pe_fixture::*;
    let length = rdex::limits::MAX_EXPORT_NAME_LENGTH;
    let entries: Vec<(Option<&'static str>, Exported)> = (0..names)
        .map(|index| {
            // Sorted, as a name table is: a common prefix, then the index.
            let name = format!("{}{index:04}", "a".repeat(length - 4));
            let name: &'static str = Box::leak(name.into_boxed_str());
            (Some(name), Exported::Rva(0x1000))
        })
        .collect();
    let blob = build_export_blob(DATA_RVA, "exporter.dll", 1, &entries);
    let end = (DATA_RVA + blob.bytes.len() as u32).next_multiple_of(0x1000);
    let exporter = Fixture {
        size_of_image: end,
        ..Fixture::x64()
    }
    .image_base(IMPNAME2_EXPORTER)
    .section(Section::text(vec![0xc3; 0x40]))
    .exports(&blob)
    .build();
    let value = (IMPNAME2_EXPORTER + 0x1000).to_le_bytes();
    let data: Vec<u8> = (0..slots).flat_map(|_| value).collect();
    let end = (DATA_RVA + data.len() as u32).next_multiple_of(0x1000);
    let importer = Fixture {
        size_of_image: end,
        ..Fixture::x64()
    }
    .image_base(IMPNAME2_IMPORTER)
    .section(Section::text(vec![0xc3; 0x40]))
    .section(Section::data(data))
    .directory(DIRECTORY_IAT, DATA_RVA, 0)
    .build();
    let mut memory = remu64::memory::OwnedMemory::new();
    let mut modules = Vec::new();
    for (file, base, name) in [
        (exporter, IMPNAME2_EXPORTER, "EXPORTER.dll"),
        (importer, IMPNAME2_IMPORTER, "importer.dll"),
    ] {
        let image = rdex::PeImage::load_at(&file, base).expect("the fixture loads");
        image.map_into(&mut memory).expect("the fixture maps");
        modules.push(rdex::process_trait::ModuleInfo {
            name: name.to_string(),
            base_address: image.base(),
            size: image.size_of_image(),
            path: None,
        });
    }
    ManySlotsOfOneLongNamedExport { memory, modules }
}

/// Task IMPNAME2 (IMPNAME's follow-up): `pe_imports_rebuild` resolves each
/// IAT slot through the exporter's table and copied, per slot, the library
/// name, the export's name and every alias at its address. Sixteen
/// 4,096-byte names at one address and 16,384 slots naming it (a 128 KiB
/// IAT) were a gigabyte of copies, and `find_iat_candidates` made the same
/// copies only to keep each slot's RVA.
///
/// The bound: the rebuild holds at most `MAX_IMPORT_NAME_BYTES` of names
/// (refused past it by name; the one module here is past it alone, so
/// it copies nothing) and peaks under `MAX_IMPORT_NAME_BYTES` + 16 MiB;
/// the candidate scan copies no name and peaks under 16 MiB. Measured
/// 2026-10-30: 524,672 and 3,474,168 bytes. Not run at `MAX_IAT_SLOTS`:
/// before the bound that size held 64 GiB.
#[test]
fn many_slots_of_one_long_named_export_are_bounded() {
    use rdex::limits::MAX_IMPORT_NAME_BYTES;
    use rdex::pe_imports_rebuild::{
        PeImportsRebuildError, find_iat_candidates_typed, rebuild_imports_from_memory_typed,
    };
    const SLOTS: u32 = 1 << 14;
    const NAMES: usize = 16;
    let _serial = serial();
    fuzz_oracles::alloc::assert_installed("imports rebuild of one long-named export");
    let fixture = many_slots_of_one_long_named_export(SLOTS, NAMES);
    let memory = &fixture.memory;
    let exports_of = |base: u64| rdex::read_pe_exports_from_memory(memory, base).ok();
    let iat = (fuzz_oracles::pe_fixture::DATA_RVA, SLOTS * 8);
    let (rebuilt, rebuild) = fuzz_oracles::alloc::measure(|| {
        rebuild_imports_from_memory_typed(
            memory,
            IMPNAME2_IMPORTER,
            iat,
            &fixture.modules,
            &exports_of,
        )
        .map(|rebuilt| (rebuilt.imports.len(), rebuilt.aliases.len()))
    });
    let (found, scan) = fuzz_oracles::alloc::measure(|| {
        find_iat_candidates_typed(memory, IMPNAME2_IMPORTER, &fixture.modules, &exports_of)
            .map_err(|error| error.to_string())
    });
    eprintln!(
        "{SLOTS} slots of one export with {NAMES} names of 4,096 bytes: the rebuild peaked at {} bytes, {} allocated, answering {:?}; the candidate scan peaked at {} bytes, {} allocated, answering {:?}",
        rebuild.peak,
        rebuild.total,
        rebuilt
            .as_ref()
            .map_err(|e| e.to_string().chars().take(400).collect::<String>()),
        scan.peak,
        scan.total,
        found
    );
    let bound = MAX_IMPORT_NAME_BYTES + (16 << 20);
    assert!(
        rebuild.peak <= bound,
        "the rebuild held {} bytes at its peak, above the bound of {bound}",
        rebuild.peak
    );
    let scan_bound = 16 << 20;
    assert!(
        scan.peak <= scan_bound,
        "the candidate scan held {} bytes at its peak, above the bound of {scan_bound}",
        scan.peak
    );
    // Every slot: the library's file name and the sixteen names.
    let expected = u64::from(SLOTS) * ("EXPORTER.dll".len() + NAMES * 4096) as u64;
    let refusal = rebuilt.expect_err("past the ceiling the rebuild is refused");
    assert!(
        matches!(
            refusal,
            PeImportsRebuildError::NameBytesAboveCeiling { base, bytes, cap }
                if base == IMPNAME2_IMPORTER && bytes == expected && cap == MAX_IMPORT_NAME_BYTES
        ),
        "{refusal:?}"
    );
    assert_eq!(
        found.expect("the scan answers"),
        vec![(
            IMPNAME2_IMPORTER + u64::from(fuzz_oracles::pe_fixture::DATA_RVA),
            SLOTS
        )]
    );
}

/// The name bytes a rebuild copies per slot on real exporters, for task
/// IMPNAME2: over every DLL under System32 and SysWOW64 that loads, the
/// most bytes of export names at one address (what a slot resolving there
/// copies besides the library's file name). A measurement only.
/// Run by hand:
/// `cargo test -p rdex --test fuzz_regressions measure_the_rebuild_name_bytes_per_slot -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement over the host's images; run by hand"]
fn measure_the_rebuild_name_bytes_per_slot() {
    use std::collections::BTreeMap;
    let _serial = serial();
    let root = std::env::var("SystemRoot").expect("a Windows host names its SystemRoot");
    let mut pending: Vec<PathBuf> = ["System32", "SysWOW64"]
        .iter()
        .map(|dir| Path::new(&root).join(dir))
        .collect();
    let (mut read, mut loaded, mut exporters) = (0usize, 0usize, 0usize);
    let mut most_at_one = (0u64, 0usize, String::new());
    let mut unread = host_files::HostFiles::new();
    while let Some(dir) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
                continue;
            }
            if !path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("dll"))
            {
                continue;
            }
            let Some(file) = unread.read(&path) else {
                continue;
            };
            read += 1;
            let Ok(image) = rdex::PeImage::load(&file) else {
                continue;
            };
            loaded += 1;
            let Ok(exports) = rdex::read_pe_exports(&image) else {
                continue;
            };
            if exports.is_empty() {
                continue;
            }
            exporters += 1;
            let mut at: BTreeMap<u32, (u64, usize)> = BTreeMap::new();
            for export in &exports {
                if let rdex::pe_exports::PeExportTarget::Address { rva } = export.target {
                    let entry = at.entry(rva).or_default();
                    for name in export.names() {
                        entry.0 += name.len() as u64;
                        entry.1 += 1;
                    }
                }
            }
            if let Some(&(bytes, names)) = at.values().max()
                && bytes > most_at_one.0
            {
                most_at_one = (bytes, names, path.display().to_string());
            }
        }
    }
    assert!(
        loaded > 1000,
        "only {loaded} images loaded; {}",
        unread.report()
    );
    eprintln!(
        "{read} DLLs read, {loaded} loaded, {exporters} export something; the most export-name bytes at one address: {} over {} names ({})",
        most_at_one.0, most_at_one.1, most_at_one.2
    );
}
