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
//! Fix round 2 (review N1) adds a folder whose files are present, so `load`
//! builds its pieces: overlapping region rows over one file, which were
//! quadratic while claimed extents were never merged (3.86 per doubling
//! before the fix, 2.04 after, under the host lock).
//!
//! It runs inside the gate's suite, which holds the host lock; on its own,
//! `cargo xtask host-lock -- cargo test -p rdex --test dump_folder_scaling -- --nocapture`.

#[path = "fuzz_oracles/alloc.rs"]
mod alloc;
#[path = "dump_folder_fixture/mod.rs"]
mod fixture;
#[path = "thread_clock/mod.rs"]
mod thread_clock;

#[global_allocator]
static ALLOCATOR: alloc::Counting = alloc::Counting;
// Allocation counters belong to the binary. Keep the other scaling loads
// out of the Memory64 measurement, including in api_census child runs.
static LOAD_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

use std::fmt::Write;
use std::path::Path;
use std::time::Duration;

use rdex::cancel::ReadOptions;
use rdex::dump_folder::{DumpFolder, DumpFolderRefusal};

/// One shared hostile digest must not be copied once per contributing
/// range. The input is about 100 KiB; the old loop copies 32 MiB.
#[test]
fn memory64_shared_digest_costs_linear_allocations() {
    let _guard = LOAD_LOCK.lock().unwrap();
    alloc::assert_installed("memory64_scaling");
    let folder = fixture::dir("memory64-scaling");
    let mut v = fixture::memory64();
    v.manifest["modules"] = serde_json::json!([]);
    v.manifest["regions"] = serde_json::json!([
        {"base":0x400000, "size":1024, "state":"commit", "protect":4}
    ]);
    v.manifest["artifacts"][0]["sha256"] = serde_json::json!("0".repeat(32_768));
    v.manifest["memory64_ranges"] = serde_json::Value::Array(
        (0..1024)
            .map(|i| {
                serde_json::json!({"file":"state.bin", "base":0x400000 + i,
            "size":1, "file_offset":64 + i})
            })
            .collect(),
    );
    v.write(&folder);
    let bytes = std::fs::read(folder.join("dump_manifest.json")).unwrap();
    let (_, usage) = alloc::measure(|| {
        DumpFolder::load_with_manifest_bytes(&folder, &bytes, &ReadOptions::new())
    });
    eprintln!(
        "Memory64 shared digest: input {}, total {}",
        bytes.len(),
        usage.total
    );
    assert!(
        usage.total <= 192 * bytes.len() + 1024 * 1024,
        "a shared digest must cost O(input), not ranges times digest: {}",
        usage.total
    );
    v.manifest["artifacts"][0]["sha256"] = serde_json::json!("0".repeat(64));
    v.write(&folder);
    let bytes = std::fs::read(folder.join("dump_manifest.json")).unwrap();
    let (answer, copies) = alloc::allocations_of(64, || {
        DumpFolder::load_with_manifest_bytes(&folder, &bytes, &ReadOptions::new())
    });
    answer.unwrap();
    v.manifest["artifacts"][0]["sha256"] = serde_json::Value::Null;
    v.write(&folder);
    let bytes = std::fs::read(folder.join("dump_manifest.json")).unwrap();
    let (answer, without_digest) = alloc::allocations_of(64, || {
        DumpFolder::load_with_manifest_bytes(&folder, &bytes, &ReadOptions::new())
    });
    answer.unwrap();
    let digest_copies = copies.saturating_sub(without_digest);
    eprintln!(
        "Memory64 1024 ranges: {copies} allocations of 64 bytes, {without_digest} without digest; digest adds {digest_copies}"
    );
    assert!(
        digest_copies < 8,
        "a digest must be shared once per container, not cloned per range: {digest_copies}"
    );
}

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

/// Fix round 2, review N1: a passport-dialect v2 folder over one file,
/// `f.bin`, of `2n` bytes: one row at `AT` with `n` one-byte holes (odd
/// offsets), so `n + 1` pieces, then `n` rows at `AT + k`, each to the end
/// of the same file, so each piece overlaps every extent claimed before it
/// unless the claims are merged. Written once per `n`; the files are
/// present, so `load` builds every piece.
fn overlapping_rows(n: u64) -> std::path::PathBuf {
    const AT: u64 = 0x2000_0000;
    let folder = fixture::dir(&format!("scaling-rows-{n}"));
    fixture::write(&folder.join("f.bin"), &vec![0x5Au8; 2 * n as usize]);
    let mut rows = String::new();
    let mut holes = String::new();
    for i in 0..n {
        if i > 0 {
            holes.push(',');
        }
        write!(holes, r#"{{"offset":{},"size":1}}"#, 2 * i + 1).unwrap();
    }
    write!(
        rows,
        r#"{{"base":"{AT:#x}","size":{},"protect":4,"type":"private","file":"f.bin","holes":[{holes}]}}"#,
        2 * n
    )
    .unwrap();
    for k in 1..=n {
        write!(
            rows,
            r#",{{"base":"{:#x}","size":{},"protect":4,"type":"private","file":"f.bin"}}"#,
            AT + k,
            2 * n - k
        )
        .unwrap();
    }
    fixture::write(
        &folder.join("dump_manifest.json"),
        format!(
            r#"{{"schema_version":2,"process":{{"name":"app.exe","bitness":64}},"modules":[],"regions":[{rows}]}}"#
        )
        .as_bytes(),
    );
    folder
}

/// This thread's CPU cycles for one `load` of `folder`, which opens.
fn one_open(folder: &Path) -> u64 {
    let before = thread_clock::thread_cycles().expect("this host counts thread cycles");
    let answer = DumpFolder::load(folder, &ReadOptions::new());
    let after = thread_clock::thread_cycles().expect("this host counts thread cycles");
    if let Err(refusal) = answer {
        panic!("{} is refused: {refusal}", folder.display());
    }
    after - before
}

/// The least of `runs` opens, after one warm-up open that is not judged.
fn least_open(folder: &Path, runs: usize) -> u64 {
    let _ = one_open(folder);
    (0..runs)
        .map(|_| one_open(folder))
        .min()
        .expect("at least one run")
}

/// Fix round 2, review N1: overlapping region rows over present files cost
/// `load` time linear in the rows and holes. The claimed extents are merged,
/// so a piece over `k` claimed extents consumes them once; before the fix
/// each of the `n` rows walked the `n + 1` extents of the first, and the
/// review measured 11 s at n = 8,192 in the debug build, four times per
/// doubling. The same judgement as above: least(2n) / least(n) of this
/// thread's cycles, the least of five after a warm-up, bound 3.
#[test]
fn overlapping_rows_over_present_files_cost_load_linear_time() {
    let _guard = LOAD_LOCK.lock().unwrap();
    if thread_clock::thread_cycles().is_none() {
        eprintln!("skipping: this host does not count thread cycles");
        return;
    }
    let (n, twice) = (4_096, 8_192);
    let (small, large) = (overlapping_rows(n), overlapping_rows(twice));
    let (a, b) = (least_open(&small, 5), least_open(&large, 5));
    let ratio = b as f64 / a as f64;
    eprintln!(
        "overlapping rows: n = {n} least {a} cycles; n = {twice} least {b} cycles; ratio {ratio:.2}"
    );
    assert!(
        ratio <= 3.0,
        "doubling the overlapping rows and holes multiplied load's CPU by {ratio:.2} (least of five each, after a warm-up): linear work doubles, quadratic work quadruples, and the bound is 3"
    );
}

#[test]
fn load_is_linear_in_the_declared_counts_and_a_5_mb_manifest_is_refused_fast() {
    let _guard = LOAD_LOCK.lock().unwrap();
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
    // The least of three, FLAKE-BUDGET's method as for the ratios above. A
    // single load read 3.85 s on 2026-11-16, run beside the other suites
    // inside api_census on a host compiling other projects, where alone it
    // reads 1.8–2.2 s. The quadratic paths this bound exists for cost 13.76 s,
    // so no least-of-three can hide them.
    let (refusal, cycles) = {
        let (first, refusal) = one_load(&folder, &five);
        let rest = (0..2).map(|_| one_load(&folder, &five).0);
        (refusal, rest.fold(first, u64::min))
    };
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

/// Lookups of a base alone need no owned ModuleInfo, even when deciding
/// whether a bare name is ambiguous requires visiting several modules.
#[test]
fn snapshot_base_lookup_does_not_allocate_per_module() {
    use rdex::{DiskImageOptions, ProcessTrait, origin::OriginSet, teb_worlds::TebWidth};

    let _guard = LOAD_LOCK.lock().unwrap();
    alloc::assert_installed("snapshot_base_lookup");
    let folder = fixture::dir("bare-module-name");
    let mut v = fixture::V2::new(32, false);
    let base = 0x1040_0000;
    for (i, (name, path)) in [
        ("Unique.dLl", r"C:\first\Unique.dLl"),
        ("Twin.DLL", r"C:\first\Twin.DLL"),
        ("Twin.DLL", r"C:\second\Twin.DLL"),
    ]
    .into_iter()
    .enumerate()
    {
        let address = base + 0x10000 * i as u64;
        let idx = v.module(name, address, fixture::image(false, address, true), 0);
        v.manifest["modules"][idx]["disk_path"] = serde_json::json!(path);
    }
    let teb = 0x3f0000_u32;
    let tid = 13_u32;
    let mut page = vec![0; 0x1000];
    page[0x18..0x1c].copy_from_slice(&teb.to_le_bytes());
    page[0x24..0x28].copy_from_slice(&tid.to_le_bytes());
    v.thread(tid, u64::from(teb), None);
    v.row(
        u64::from(teb),
        0x1000,
        "commit",
        "private",
        4,
        u64::from(teb),
        Some(page),
    );
    v.write(&folder);
    let snapshot = DumpFolder::load(&folder, &ReadOptions::new())
        .unwrap()
        .into_snapshot(&DiskImageOptions::searching().nt_symbol_path(false))
        .unwrap();
    let source = snapshot
        .call_source(tid, TebWidth::Bits32, OriginSet::CURRENT)
        .unwrap();
    let cases = [
        ("uNIQUE", Some(base)),
        ("TwIn", None),
        (r"c:\SECOND\twin.dll", Some(base + 0x20000)),
        ("missing", None),
        ("", None),
    ];
    let (_, usage) = alloc::measure(|| {
        for _ in 0..64 {
            for (name, expected) in cases {
                assert_eq!(
                    source.get_module_base_address(std::hint::black_box(name)),
                    expected
                );
            }
        }
    });
    // The allocator also observes the libtest controller. Allow incidental
    // traffic but not even one allocation per repeated group of five lookups.
    assert!(usage.calls < 64, "lookup allocation calls: {}", usage.calls);
    eprintln!(
        "320 base lookups; observed allocation calls: {}",
        usage.calls
    );
}
