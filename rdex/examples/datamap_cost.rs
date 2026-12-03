//! `cargo run -p rdex --release --example datamap_cost -- <dump.dmp> --door <door> [--module <name>]... [--top N] [--rounds N]`
//!
//! Task K3h: the cost of the data map on a dump's modules, **counts and
//! times only** (no address is printed; module names are printed, so the
//! output is for the measuring host and not for committed text). The dump
//! is loaded once (the native view of a WOW64 dump when the presented one is
//! refused, as `corpus_facts` does). `--door` picks what is timed:
//!
//! * `list`: the module set, largest first, with each module's size and
//!   whether this host has its file (the disk-image search), untimed;
//! * `dump`: [`data_map_of_dump_module`] with no census;
//! * `dump-census`: the heap walk and [`census_of_dump`] once (each timed),
//!   then [`data_map_of_dump_module`] with that census, so the join's cost
//!   is the difference from `dump`;
//! * `memory`: [`data_map_of_memory`] over the module as the dump holds it
//!   (no file is read);
//! * `file`: [`data_map`] over the module's file, as the disk-image search
//!   finds it on this host (the search and the load untimed); a module whose
//!   file this host lacks is said so and skipped;
//! * `pe`: [`data_map`] over a PE file given in place of the dump (no dump
//!   is read, `--module` and `--top` do not apply).
//!
//! The modules are those named by `--module` (a file name, matched without
//! case against the end of the module's label) and the `--top N` largest.
//! Each door runs `--rounds` times (3 by default, no warm-up) per module and
//! the median, min and max are printed, with the last map's items per kind
//! and per tier (every level), its status (`complete`, or `partial` with
//! each ceiling by name, cap and count reached, and each refused source),
//! and its diagnostics by code.
//!
//! Memory is the process's from `K32GetProcessMemoryInfo` (Windows only):
//! the working set before the first timed run and the peak working set and
//! peak private bytes after the last. The peak counts the dump's mapped
//! pages the door touched; it is the process's and monotone, so for a
//! module's own peak run one module per process.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use rdex::MinidumpLoader;
use rdex::data_map::{
    DataMap, DataMapInputs, DataMapOptions, DataMapStatus, PartialReason, data_map,
    data_map_of_dump_module, data_map_of_memory,
};
use rdex::dump_heap::{HeapWalkOptions, walk_dump_heaps};
use rdex::objects::{Census, CensusOptions, census_of_dump};
use rdex::parsed_image::ParsedImage;
use rdex::process_trait::ProcessTrait;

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

fn mib(b: u64) -> f64 {
    b as f64 / (1024.0 * 1024.0)
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1e3
}

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort_unstable();
    v[v.len() / 2]
}

/// The last map's counts, as one block of lines.
fn describe(map: &DataMap) -> String {
    let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
    let mut tiers: BTreeMap<&str, usize> = BTreeMap::new();
    let mut all = 0usize;
    for item in map.walk() {
        all += 1;
        *kinds.entry(item.kind.name()).or_default() += 1;
        *tiers.entry(item.tier.name()).or_default() += 1;
    }
    let status = match map.status() {
        DataMapStatus::Complete => "complete".to_string(),
        DataMapStatus::Partial(reasons) => {
            let reasons: Vec<String> = reasons
                .iter()
                .map(|r| match r {
                    PartialReason::Ceiling {
                        limit,
                        cap,
                        reached,
                        ..
                    } => format!("ceiling {limit} (cap {cap}, reached {reached})"),
                    PartialReason::SourceRefused { source, .. } => {
                        format!("source refused: {source}")
                    }
                    other => format!("{other:?}"),
                })
                .collect();
            format!("partial [{}]", reasons.join("; "))
        }
        other => format!("{other:?}"),
    };
    let mut codes: BTreeMap<&str, usize> = BTreeMap::new();
    for d in map.diagnostics().iter() {
        *codes.entry(d.code).or_default() += 1;
    }
    let mut tables: BTreeMap<String, usize> = BTreeMap::new();
    for t in &map.crt_tables().found {
        *tables
            .entry(format!("{:?} {}", t.kind, t.tier.name()))
            .or_default() += 1;
    }
    format!(
        "  items: {} top-level, {all} at every level; by kind {kinds:?}; by tier {tiers:?}\n  status: {status}; crt tables {} {tables:?}, atexit {}; diagnostics {codes:?}",
        map.items().len(),
        map.crt_tables().found.len(),
        map.atexit().len(),
    )
}

/// `--door pe`: [`data_map`] over a PE file given by path (no dump).
fn pe_file(path: &str, rounds: usize) {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            println!("{path}: not read: {e}");
            return;
        }
    };
    let image = match rdex::pe_image::PeImage::load(&bytes) {
        Ok(i) => i,
        Err(e) => {
            println!("{path}: not loaded as a PE file: {e:#}");
            return;
        }
    };
    let options = DataMapOptions::new();
    let before = memory::now();
    let mut times = Vec::new();
    let mut last = None;
    for _ in 0..rounds {
        let t = Instant::now();
        let map =
            data_map(&ParsedImage::new(&image), &DataMapInputs::new(), &options).expect("no probe");
        times.push(t.elapsed());
        last = Some(map);
    }
    let after = memory::now();
    let map = last.expect("one round at least");
    println!(
        "{path} ({:.1} MiB file, {:.1} MiB image): pe median {:.0} ms over {rounds} (min {:.0}, max {:.0})",
        mib(bytes.len() as u64),
        mib(image.image().len() as u64),
        ms(median(times.clone())),
        ms(*times.iter().min().unwrap()),
        ms(*times.iter().max().unwrap()),
    );
    println!("{}", describe(&map));
    if let (Some((ws, _, _)), Some((_, peak, private))) = (before, after) {
        println!(
            "  memory: working set {:.0} MiB before, peak {:.0} MiB after, peak private {:.0} MiB",
            mib(ws),
            mib(peak),
            mib(private)
        );
    }
}

fn main() {
    let mut rounds = 3usize;
    let mut door = String::from("list");
    let mut wanted: Vec<String> = Vec::new();
    let mut top = 0usize;
    let mut path = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--rounds" => rounds = args.next().and_then(|n| n.parse().ok()).unwrap_or(3).max(1),
            "--door" => door = args.next().unwrap_or_default(),
            "--module" => wanted.extend(args.next()),
            "--top" => top = args.next().and_then(|n| n.parse().ok()).unwrap_or(0),
            _ => path = Some(arg),
        }
    }
    let Some(path) = path else {
        eprintln!("datamap_cost: a dump path is required");
        std::process::exit(2);
    };
    let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    if door == "pe" {
        pe_file(&path, rounds);
        return;
    }
    let t = Instant::now();
    let (loader, view) = match MinidumpLoader::load(&path).map(|loader| {
        loader.with_disk_images(rdex::minidump_modules::DiskImageOptions::searching())
    }) {
        Ok(l) => (l, "presented"),
        Err(_) => match MinidumpLoader::load_native_view_of_wow64(&path).map(|loader| {
            loader.with_disk_images(rdex::minidump_modules::DiskImageOptions::searching())
        }) {
            Ok(l) => (l, "native-of-wow64"),
            Err(e) => {
                println!("not loaded: {e}");
                std::process::exit(1);
            }
        },
    };
    let set = loader.module_set().expect("the module set");
    let load_ms = ms(t.elapsed());
    let captured: u64 = loader
        .captured_regions()
        .map(|r| r.bytes().len() as u64)
        .sum();
    println!(
        "dump ({view}): {:.1} MiB, captured {:.1} MiB, {} modules; load and module set {load_ms:.0} ms; door {door}, {rounds} round(s)",
        mib(size),
        mib(captured),
        set.modules.len()
    );
    let mut by_size: Vec<_> = set.modules.iter().collect();
    by_size.sort_by_key(|m| std::cmp::Reverse(m.size));
    if door == "list" {
        #[expect(
            deprecated,
            reason = "the deprecated old view, held to what it answered (task ARCH-AUDIT-2a1)"
        )]
        let memory = loader.memory_with_disk_images();
        for m in &by_size {
            let file = memory.disk_image(m.base).map(|i| i.image().len());
            println!(
                "  {:>10.1} MiB  {:<40} file on this host: {}",
                mib(m.size),
                m.label(),
                file.map_or("no".to_string(), |n| format!(
                    "yes ({:.1} MiB mapped)",
                    mib(n as u64)
                ))
            );
        }
        return;
    }
    let mut chosen: Vec<_> = by_size.iter().take(top).copied().collect();
    for name in &wanted {
        let name = name.to_ascii_lowercase();
        match set
            .modules
            .iter()
            .find(|m| m.label().to_ascii_lowercase().ends_with(&name))
        {
            Some(m) if !chosen.iter().any(|c| c.base == m.base) => chosen.push(m),
            Some(_) => {}
            None => println!("{name}: no such module in the dump"),
        }
    }
    let census: Option<Census> = (door == "dump-census").then(|| {
        let t = Instant::now();
        let heaps = walk_dump_heaps(&loader, &HeapWalkOptions::new()).expect("no probe");
        let walk = t.elapsed();
        let t = Instant::now();
        let census = census_of_dump(&loader, &heaps, &CensusOptions::new()).expect("no probe");
        println!(
            "census: heap walk {:.0} ms, census {:.0} ms, {} objects, status {}",
            ms(walk),
            ms(t.elapsed()),
            census.objects.len(),
            census.status.name()
        );
        census
    });
    let options = DataMapOptions::new();
    for module in chosen {
        let label = module.label();
        let before = memory::now();
        let mut times = Vec::new();
        let mut last = None;
        match door.as_str() {
            "memory" => {
                let vm = loader.create_memory().expect("the dump's memory");
                for _ in 0..rounds {
                    let t = Instant::now();
                    let map =
                        data_map_of_memory(&*vm, module.base, &DataMapInputs::new(), &options)
                            .expect("no probe");
                    times.push(t.elapsed());
                    last = Some(map);
                }
            }
            "dump" | "dump-census" => {
                for _ in 0..rounds {
                    let t = Instant::now();
                    let map = data_map_of_dump_module(&loader, module, census.as_ref(), &options)
                        .expect("no probe");
                    times.push(t.elapsed());
                    last = Some(map);
                }
            }
            "file" => {
                #[expect(
                    deprecated,
                    reason = "the deprecated old view, held to what it answered (task ARCH-AUDIT-2a1)"
                )]
                let memory = loader.memory_with_disk_images();
                let Some(image) = memory.disk_image(module.base) else {
                    println!("{label}: this host has no file for it; skipped");
                    continue;
                };
                for _ in 0..rounds {
                    let t = Instant::now();
                    let map = data_map(&ParsedImage::new(image), &DataMapInputs::new(), &options)
                        .expect("no probe");
                    times.push(t.elapsed());
                    last = Some(map);
                }
            }
            other => {
                eprintln!(
                    "datamap_cost: --door {other}: one of list, dump, dump-census, memory, file"
                );
                std::process::exit(2);
            }
        }
        let after = memory::now();
        let map = last.expect("one round at least");
        println!(
            "{label} ({:.1} MiB): {door} median {:.0} ms over {rounds} (min {:.0}, max {:.0})",
            mib(module.size),
            ms(median(times.clone())),
            ms(*times.iter().min().unwrap()),
            ms(*times.iter().max().unwrap()),
        );
        println!("{}", describe(&map));
        match (before, after) {
            (Some((ws, _, _)), Some((_, peak, private))) => println!(
                "  memory: working set {:.0} MiB before, peak {:.0} MiB after, peak private {:.0} MiB",
                mib(ws),
                mib(peak),
                mib(private)
            ),
            _ => println!("  memory: not measured on this host"),
        }
    }
}
