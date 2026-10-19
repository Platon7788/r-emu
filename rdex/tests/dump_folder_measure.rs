//! Task ARCH-AUDIT-2a2, VectRE's A2 and design §7.6 (M1–M3): what an open
//! costs, measured, without thresholds. Off-line (`#[ignore]`), run in
//! release under the host lock:
//!
//! `cargo xtask host-lock -- cargo test --release -p rdex --test dump_folder_measure -- --ignored --nocapture --test-threads=1`
//!
//! * **M1/M2:** per round and per folder, `DumpFolder::load` (the manifest's
//!   parse, the plan, every file's stat and the header reads), `into_parts`
//!   (the pieces mapped), `from_parts`, then the heap's peak over the three
//!   (a counting allocator) and the private bytes the live snapshot holds
//!   (`PrivateUsage`, before and after).
//! * **M3:** `key()` on a fresh snapshot each round (its digest cache is the
//!   snapshot's). Parallel on or off is the build: the default features
//!   hash the member files on rayon's pool; `--no-default-features
//!   --features serde` hashes them on one thread.
//! * The rounds interleave the folders, so a host that slows down slows
//!   every folder alike. The first round of a folder in the process is not a
//!   cold open: the OS file cache is the machine's, and it is not purged.
//! * `RDEX_MEASURE_SYNTH=1` adds a synthetic v2 folder of `RDEX_MEASURE_ROWS`
//!   (default 100,000) one-page committed rows, each with its own file,
//!   written under the host's temp directory and deleted after.
//!
//! The folders: `RDEX_MEASURE_FOLDERS` (`;`-separated), else the local
//! corpus's folders its taxonomy tags `measure` (see `dump_folder_local`;
//! on this host a v1 folder of 1.2 GB and the largest v2 folder, 2.7 GB).

use std::alloc::{GlobalAlloc, Layout, System};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rdex::cancel::ReadOptions;
use rdex::dump_folder::DumpFolder;
use rdex::process_snapshot::ProcessSnapshot;

#[path = "dump_folder_local/mod.rs"]
mod dump_folder_local;
#[path = "dump_folder_fixture/mod.rs"]
mod fixture;

struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call forwards to `System` with the same layout; the counters
// are bookkeeping only.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded as received.
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(live, Ordering::Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: forwarded as received.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

#[repr(C)]
#[derive(Default)]
struct MemoryCounters {
    cb: u32,
    page_faults: u32,
    peak_working_set: usize,
    working_set: usize,
    quota_peak_paged: usize,
    quota_paged: usize,
    quota_peak_non_paged: usize,
    quota_non_paged: usize,
    pagefile: usize,
    peak_pagefile: usize,
    private: usize,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> isize;
    fn K32GetProcessMemoryInfo(process: isize, counters: *mut MemoryCounters, cb: u32) -> i32;
}

/// This process's private bytes now.
fn private_now() -> usize {
    let mut c = MemoryCounters {
        cb: std::mem::size_of::<MemoryCounters>() as u32,
        ..MemoryCounters::default()
    };
    // SAFETY: the current-process pseudo-handle needs no closing; `c` is a
    // live PROCESS_MEMORY_COUNTERS_EX whose `cb` names its size.
    let ok = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut c, c.cb) };
    assert_ne!(ok, 0, "K32GetProcessMemoryInfo failed");
    c.private
}

fn mib(b: usize) -> f64 {
    b as f64 / 1048576.0
}

struct Round {
    load: Duration,
    parts: Duration,
    from_parts: Duration,
    key: Duration,
    heap_peak: usize,
    load_peak: usize,
    load_live: usize,
    private_growth: isize,
    read: u64,
    modules: usize,
}

fn round(folder: &Path) -> Round {
    let options = ReadOptions::new();
    let private_before = private_now();
    PEAK.store(LIVE.load(Ordering::Relaxed), Ordering::Relaxed);
    let heap_before = LIVE.load(Ordering::Relaxed);
    let t = Instant::now();
    let loaded = DumpFolder::load(folder, &options).expect("the folder opens");
    let load = t.elapsed();
    // M1's "parsed output": what the loaded folder holds once `load` has
    // returned, against the peak `load` reached on the way.
    let load_peak = PEAK.load(Ordering::Relaxed) - heap_before;
    let load_live = LIVE.load(Ordering::Relaxed) - heap_before;
    let read = loaded.bytes_read_for_oracle();
    let t = Instant::now();
    let parts = loaded.into_parts().expect("the parts");
    let parts_time = t.elapsed();
    let t = Instant::now();
    let snapshot = ProcessSnapshot::from_parts(parts).expect("the snapshot");
    let from_parts = t.elapsed();
    let heap_peak = PEAK.load(Ordering::Relaxed) - heap_before;
    let private_growth = private_now() as isize - private_before as isize;
    let t = Instant::now();
    let key = snapshot.key(&options).expect("the key");
    let key_time = t.elapsed();
    assert!(key.is_some(), "a folder's snapshot has a key");
    Round {
        load,
        parts: parts_time,
        from_parts,
        key: key_time,
        heap_peak,
        load_peak,
        load_live,
        private_growth,
        read,
        modules: snapshot.modules().len(),
    }
}

fn folders() -> Vec<PathBuf> {
    if let Some(list) = std::env::var_os("RDEX_MEASURE_FOLDERS") {
        return list
            .to_string_lossy()
            .split(';')
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .collect();
    }
    // An off-line measurement: no strict gate, a missing corpus is a panic.
    let local = dump_folder_local::local(true, "the open's measurement")
        .expect("the local corpus, or RDEX_MEASURE_FOLDERS");
    local
        .tagged("measure")
        .into_iter()
        .map(|f| local.root.join(f))
        .collect()
}

/// A v2 folder of `rows` one-page committed rows, each with a file.
fn synthetic(rows: usize) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rdex-measure-rows-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the synthetic folder");
    let mut v2 = fixture::V2::new(64, false);
    v2.module(
        "main.bin",
        0x1_4000_0000,
        fixture::image(true, 0x1_4000_0000, true),
        0,
    );
    for i in 0..rows as u64 {
        // Every other page, so no two rows touch: one piece each.
        let base = 0x10_0000_0000 + 0x2000 * i;
        v2.row(
            base,
            0x1000,
            "commit",
            "private",
            0x04,
            base,
            Some(vec![(i % 251) as u8; 0x1000]),
        );
    }
    v2.write(&dir);
    dir
}

#[test]
#[ignore = "measure: real dump folders, release, under cargo xtask host-lock"]
fn measure_the_open() {
    let rounds: usize = std::env::var("RDEX_MEASURE_ROUNDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(3);
    let mut list = folders();
    let synth = std::env::var("RDEX_MEASURE_SYNTH").as_deref() == Ok("1");
    let mut synth_dir = None;
    if synth {
        let rows: usize = std::env::var("RDEX_MEASURE_ROWS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(100_000);
        let t = Instant::now();
        let dir = synthetic(rows);
        eprintln!(
            "synthetic: {rows} rows written in {:.1} s",
            t.elapsed().as_secs_f64()
        );
        list.push(dir.clone());
        synth_dir = Some(dir);
    }
    eprintln!(
        "build: {}",
        if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        }
    );
    eprintln!(
        "folder\tround\tload s\tmap s\tfrom_parts s\topen s\tkey s\theap peak MiB\tload peak MiB\tload live MiB\tprivate +MiB\tread MiB\tmodules"
    );
    for r in 1..=rounds {
        for folder in &list {
            let x = round(folder);
            let name = folder
                .file_name()
                .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
            eprintln!(
                "{name}\t{r}\t{:.3}\t{:.3}\t{:.3}\t{:.3}\t{:.3}\t{:.1}\t{:.1}\t{:.1}\t{:.1}\t{:.1}\t{}",
                x.load.as_secs_f64(),
                x.parts.as_secs_f64(),
                x.from_parts.as_secs_f64(),
                (x.load + x.parts + x.from_parts).as_secs_f64(),
                x.key.as_secs_f64(),
                mib(x.heap_peak),
                mib(x.load_peak),
                mib(x.load_live),
                x.private_growth as f64 / 1048576.0,
                x.read as f64 / 1048576.0,
                x.modules
            );
        }
    }
    if let Some(dir) = synth_dir {
        std::fs::remove_dir_all(&dir).expect("removing the synthetic folder");
    }
}
