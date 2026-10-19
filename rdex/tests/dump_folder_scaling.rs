//! Task ARCH-AUDIT-2a2, fix round 1, review I2: `DumpFolder::load`'s work
//! is linear in what the manifest declares.
//!
//! The review found three quadratic paths, each driven by a count the
//! manifest declares, none of which the fuzz oracle could reach (its inputs
//! are 64 KiB at most):
//!
//! * the duplicate-thread check, `Vec::contains` per thread;
//! * the module extents, a sorted `Vec` with an insert per module, which
//!   moved every later extent when bases arrived in descending order;
//! * the observation lookup, a binary search over an unsorted `Vec` with a
//!   `contains` behind it.
//!
//! Its probe: n skipped modules at descending bases and 2n observations at
//! bases no module has, `load_with_manifest_bytes` over an empty folder, a
//! debug build: 0.097 s at n = 2,048 and 13.76 s at n = 32,768 (a 5 MB
//! manifest), four times per doubling. This test is that probe, plus n
//! threads, judged two ways:
//!
//! * **The doubling ratio.** least(2n) / least(n) of this thread's CPU
//!   cycles, each the least of five runs after a warm-up run (FLAKE-BUDGET's
//!   method: the least of several is the reading the host's other load
//!   moved least). Linear work doubles; quadratic work quadruples. The bound
//!   is 3.
//! * **The 5 MB manifest** of the review's last row is refused in under 3 s
//!   of this thread's CPU in the debug build.
//!
//! It runs inside the gate's suite, which holds the host lock; on its own,
//! `cargo xtask host-lock -- cargo test -p rdex --test dump_folder_scaling -- --nocapture`.

#[path = "dump_folder_fixture/mod.rs"]
mod fixture;
#[path = "thread_clock/mod.rs"]
mod thread_clock;

use std::fmt::Write;
use std::path::Path;
use std::time::Duration;

use rdex::cancel::ReadOptions;
use rdex::dump_folder::{DumpFolder, DumpFolderRefusal};

/// The review's manifest, with threads: `n` skipped modules at descending
/// bases, `2n` observations at bases no module has, `n` threads.
fn manifest(n: u64) -> Vec<u8> {
    let mut modules = String::new();
    for i in 0..n {
        let base = 0x7000_0000_0000 - 0x10_0000 * i;
        if i > 0 {
            modules.push(',');
        }
        write!(
            modules,
            r#"{{"name":"m{i}.dll","base":"{base:#x}","size":4096,"status":"skipped","skip_reason":"r"}}"#
        )
        .unwrap();
    }
    let mut observations = String::new();
    for i in 0..2 * n {
        let base = 0x1000_0000_0000 + 0x10_0000 * i;
        if i > 0 {
            observations.push(',');
        }
        write!(
            observations,
            r#"{{"name":"o{i}.dll","base":"{base:#x}","size":4096}}"#
        )
        .unwrap();
    }
    let mut threads = String::new();
    for i in 0..n {
        if i > 0 {
            threads.push(',');
        }
        write!(threads, r#"{{"tid":{},"teb":"0x0"}}"#, i + 1).unwrap();
    }
    format!(
        r#"{{"schema_version":2,"process":{{"pid":1,"bitness":64}},"modules":[{modules}],"module_observations":[{observations}],"threads":[{threads}],"regions":[]}}"#
    )
    .into_bytes()
}

/// This thread's CPU cycles for one `load` of `bytes` over `folder`, and
/// the refusal (the folder is empty: nothing is captured).
fn one_load(folder: &Path, bytes: &[u8]) -> (u64, DumpFolderRefusal) {
    let before = thread_clock::thread_cycles().expect("this host counts thread cycles");
    let answer = DumpFolder::load_with_manifest_bytes(folder, bytes, &ReadOptions::new());
    let after = thread_clock::thread_cycles().expect("this host counts thread cycles");
    let Err(refusal) = answer else {
        panic!("an empty folder captures nothing, and this one opened");
    };
    (after - before, refusal)
}

/// The least of `runs` loads, after one warm-up load that is not judged.
fn least(folder: &Path, bytes: &[u8], runs: usize) -> u64 {
    let _ = one_load(folder, bytes);
    (0..runs)
        .map(|_| one_load(folder, bytes).0)
        .min()
        .expect("at least one run")
}

#[test]
fn load_is_linear_in_the_declared_counts_and_a_5_mb_manifest_is_refused_fast() {
    if thread_clock::thread_cycles().is_none() {
        eprintln!("skipping: this host does not count thread cycles");
        return;
    }
    let folder = fixture::dir("scaling");
    let (n, twice) = (8_192, 16_384);
    let (small, large) = (manifest(n), manifest(twice));
    let (a, b) = (least(&folder, &small, 5), least(&folder, &large, 5));
    let ratio = b as f64 / a as f64;
    eprintln!(
        "load: n = {n} ({} bytes) least {a} cycles; n = {twice} ({} bytes) least {b} cycles; ratio {ratio:.2}",
        small.len(),
        large.len()
    );
    assert!(
        ratio <= 3.0,
        "doubling the declared counts multiplied load's CPU by {ratio:.2} (least of five each, after a warm-up): linear work doubles, quadratic work quadruples, and the bound is 3"
    );

    // The review's 5 MB row: refused, fast.
    let five = manifest(32_768);
    assert!(five.len() > 5_000_000, "{} bytes", five.len());
    let rate = thread_clock::cycle_rate().expect("the cycle counter's rate");
    let (cycles, refusal) = one_load(&folder, &five);
    let cpu = Duration::from_secs_f64(cycles as f64 / rate);
    eprintln!(
        "a {}-byte manifest: {cpu:?} of this thread's CPU, then {refusal}",
        five.len()
    );
    assert_eq!(refusal.code(), "PE0280", "{refusal}");
    assert!(
        cpu < Duration::from_secs(3),
        "a {}-byte manifest took {cpu:?} of this thread's CPU to be refused; the bound is 3 s (the review measured 13.76 s with the quadratic paths)",
        five.len()
    );
}
