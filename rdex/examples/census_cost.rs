//! `cargo run -p rdex --release --example census_cost -- <dump.dmp> [--rounds N]`
//!
//! Task K2: the cost of [`rdex::objects::census_of_dump`] alone, **counts
//! and times only** (no address is printed). The dump is loaded once (the
//! native view of a WOW64 dump when the presented one is refused, as
//! `corpus_facts` does). Each round walks the heaps, then runs the census
//! over that walk, each timed apart, so the census's figure never holds the
//! walk; `--rounds` (5 by default) rounds after one untimed warm-up, and
//! the median of each is printed.
//!
//! Memory is the process's working set from `K32GetProcessMemoryInfo`
//! (Windows only): before the first census and the peak after the last. The
//! peak includes the dump's mapped pages the walk and census touched, and
//! the walk's own result; the line says so rather than subtracting a guess.
//! Run one dump per process: the peak is the process's, and monotone.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use rdex::MinidumpLoader;
use rdex::dump_heap::{HeapWalkOptions, walk_dump_heaps};
use rdex::objects::{CensusOptions, census_of_dump};

#[cfg(windows)]
mod memory {
    #[repr(C)]
    #[derive(Default)]
    struct ProcessMemoryCounters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut std::ffi::c_void;
        fn K32GetProcessMemoryInfo(
            process: *mut std::ffi::c_void,
            counters: *mut ProcessMemoryCounters,
            cb: u32,
        ) -> i32;
    }

    /// `(working set, peak working set, peak private bytes)` in bytes.
    pub fn now() -> Option<(u64, u64, u64)> {
        let mut c = ProcessMemoryCounters {
            cb: std::mem::size_of::<ProcessMemoryCounters>() as u32,
            ..Default::default()
        };
        // SAFETY: the pseudo-handle of the current process is always valid;
        // `c` is a live, writable PROCESS_MEMORY_COUNTERS whose `cb` names
        // its size, which is all the call writes.
        let ok = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut c, c.cb) };
        (ok != 0).then_some((
            c.working_set_size as u64,
            c.peak_working_set_size as u64,
            c.peak_pagefile_usage as u64,
        ))
    }
}

#[cfg(not(windows))]
mod memory {
    pub fn now() -> Option<(u64, u64, u64)> {
        None
    }
}

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort_unstable();
    v[v.len() / 2]
}

fn main() {
    let mut rounds = 5usize;
    let mut paths = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--rounds" {
            rounds = args.next().and_then(|n| n.parse().ok()).unwrap_or(5).max(1);
        } else {
            paths.push(arg);
        }
    }
    let mib = |b: u64| b as f64 / (1024.0 * 1024.0);
    for path in paths {
        let name = std::path::Path::new(&path)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        let (loader, view) = match MinidumpLoader::load(&path).map(|loader| {
            loader.with_disk_images(rdex::minidump_modules::DiskImageOptions::searching())
        }) {
            Ok(l) => (l, "presented"),
            Err(_) => match MinidumpLoader::load_native_view_of_wow64(&path).map(|loader| {
                loader.with_disk_images(rdex::minidump_modules::DiskImageOptions::searching())
            }) {
                Ok(l) => (l, "native-of-wow64"),
                Err(e) => {
                    println!("{name}: not loaded: {e}");
                    continue;
                }
            },
        };
        let options = CensusOptions::new();
        // Warm-up: the page cache and the mapping, untimed.
        let heaps = walk_dump_heaps(&loader, &HeapWalkOptions::new()).expect("no probe");
        drop(census_of_dump(&loader, &heaps, &options).expect("no probe"));
        drop(heaps);
        let before = memory::now();
        let mut walks = Vec::new();
        let mut censuses = Vec::new();
        let mut last = None;
        for _ in 0..rounds {
            let t = Instant::now();
            let heaps = walk_dump_heaps(&loader, &HeapWalkOptions::new()).expect("no probe");
            walks.push(t.elapsed());
            let t = Instant::now();
            let census = census_of_dump(&loader, &heaps, &options).expect("no probe");
            censuses.push(t.elapsed());
            last = Some(census);
        }
        let after = memory::now();
        let census = last.expect("one round at least");
        let mut by_location: BTreeMap<&str, usize> = BTreeMap::new();
        let mut by_state: BTreeMap<&str, usize> = BTreeMap::new();
        for o in &census.objects {
            *by_location.entry(o.location.name()).or_default() += 1;
            *by_state.entry(o.state.name()).or_default() += 1;
        }
        let mut refusals: BTreeMap<&str, usize> = BTreeMap::new();
        for r in &census.refusals {
            *refusals.entry(r.code).or_default() += 1;
        }
        let captured: u64 = loader
            .captured_regions()
            .map(|r| r.bytes().len() as u64)
            .sum();
        let census_ms = median(censuses.clone()).as_secs_f64() * 1e3;
        println!(
            "{name} ({view}): dump {:.1} MiB, captured {:.1} MiB; census median {census_ms:.1} ms over {rounds} (min {:.1}, max {:.1}), {:.1} MiB/s of captured memory; heap walk median {:.1} ms",
            mib(size),
            mib(captured),
            censuses.iter().min().unwrap().as_secs_f64() * 1e3,
            censuses.iter().max().unwrap().as_secs_f64() * 1e3,
            mib(captured) / (census_ms / 1e3),
            median(walks).as_secs_f64() * 1e3,
        );
        println!(
            "  census: status {}, {} candidate words, {} unverified, {} objects, by location {by_location:?}, by state {by_state:?}, refusals {refusals:?}, deleting-destructor search {} steps",
            census.status.name(),
            census.candidates,
            census.unverified,
            census.objects.len(),
            census.seed_steps
        );
        match (before, after) {
            (Some((ws, peak0, _)), Some((_, peak, private))) => println!(
                "  memory: working set {:.1} MiB before the timed rounds (peak {:.1} MiB after the warm-up), peak {:.1} MiB after them, peak private {:.1} MiB",
                mib(ws),
                mib(peak0),
                mib(peak),
                mib(private)
            ),
            _ => println!("  memory: not measured on this host"),
        }
    }
}
