//! `cargo run -p rdex --release --example heap_census -- <dump.dmp>... [--rounds N]`
//!
//! Task K1: `rdex::dump_heap` over dumps, **counts only** — no address and
//! no byte of the dump is printed, so the output of a real target's dump
//! can be pasted into a report. Per world: heaps by kind, front end and
//! discovery; blocks by state, origin and proof; gaps by kind; refusals by
//! reason; and the cost of the walk per MiB of heap walked (the median of
//! `--rounds` walks, 5 by default, after one untimed warm-up).

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use rdex::MinidumpLoader;
use rdex::dump_heap::{DumpHeaps, HeapGapKind, HeapWalkOptions, HeapWidth, walk_dump_heaps};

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
    for path in paths {
        let name = std::path::Path::new(&path)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let loader = match MinidumpLoader::load(&path) {
            Ok(loader) => loader,
            Err(error) => {
                println!("== {name}: refused by the loader: {error}");
                continue;
            }
        };
        let walk = || walk_dump_heaps(&loader, &HeapWalkOptions::new()).expect("no probe");
        let heaps = walk();
        let mut times: Vec<Duration> = (0..rounds)
            .map(|_| {
                let started = Instant::now();
                let result = walk();
                let elapsed = started.elapsed();
                drop(result);
                elapsed
            })
            .collect();
        times.sort();
        let median = times[times.len() / 2];
        println!("== {name}");
        report(&heaps, median);
    }
}

fn report(heaps: &DumpHeaps, median: Duration) {
    println!(
        "  {} heaps, {} blocks",
        heaps.heaps.len(),
        heaps.blocks().count()
    );
    let mut heap_bytes = 0u64;
    for width in [HeapWidth::Bits32, HeapWidth::Bits64] {
        let mine: Vec<_> = heaps.heaps.iter().filter(|h| h.width == width).collect();
        let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
        let mut states: BTreeMap<String, usize> = BTreeMap::new();
        let mut gaps: BTreeMap<String, (usize, u64)> = BTreeMap::new();
        let mut refusals: BTreeMap<String, usize> = BTreeMap::new();
        let mut segments = 0usize;
        for heap in &mine {
            *kinds
                .entry(format!(
                    "{:?}/{:?}/{:?}/{}",
                    heap.kind,
                    heap.front_end,
                    heap.discovery,
                    heap.layout.map_or("no layout", |l| l.name())
                ))
                .or_default() += 1;
            segments += heap.segments.len();
            for block in &heap.blocks {
                *states
                    .entry(format!(
                        "{:?} {:?} {:?}",
                        block.state,
                        origin(block.origin),
                        block.proof
                    ))
                    .or_default() += 1;
                // Back-end and virtual blocks tile the heap; LFH and VS blocks sit
                // inside a container already counted.
                if !matches!(
                    block.origin,
                    rdex::dump_heap::BlockOrigin::Lfh { .. }
                        | rdex::dump_heap::BlockOrigin::Vs { .. }
                ) {
                    heap_bytes += block.block_size;
                }
            }
            for gap in &heap.gaps {
                let key = match gap.kind {
                    HeapGapKind::Uncommitted => "uncommitted".to_string(),
                    HeapGapKind::NotCaptured => "not captured".to_string(),
                    HeapGapKind::Unwalkable(reason) => format!("unwalkable: {reason:?}"),
                    other => format!("{other:?}"),
                };
                let entry = gaps.entry(key).or_default();
                entry.0 += 1;
                entry.1 += gap.end - gap.start;
            }
            for refusal in &heap.refusals {
                *refusals.entry(format!("{:?}", refusal.reason)).or_default() += 1;
            }
        }
        println!("  {width:?}: {} heaps, {segments} segments", mine.len());
        for (kind, n) in &kinds {
            println!("    heap {kind}: {n}");
        }
        for (state, n) in &states {
            println!("    blocks {state}: {n}");
        }
        for (gap, (n, bytes)) in &gaps {
            println!("    gaps {gap}: {n} ({} KiB)", bytes / 1024);
        }
        for (reason, n) in &refusals {
            println!("    refusals {reason}: {n}");
        }
        for (w, refusal) in &heaps.refusals {
            if *w == width {
                println!("    dump-level refusal: {:?}", refusal.reason);
            }
        }
    }
    let mib = heap_bytes as f64 / (1024.0 * 1024.0);
    println!(
        "  walk: median {median:?}; {mib:.1} MiB of heap blocks; {:.3} ms per MiB",
        median.as_secs_f64() * 1000.0 / mib.max(1e-9)
    );
}

fn origin(origin: rdex::dump_heap::BlockOrigin) -> &'static str {
    match origin {
        rdex::dump_heap::BlockOrigin::Backend { .. } => "Backend",
        rdex::dump_heap::BlockOrigin::Lfh { .. } => "Lfh",
        rdex::dump_heap::BlockOrigin::VirtualAlloc => "VirtualAlloc",
        _ => "Other",
    }
}
