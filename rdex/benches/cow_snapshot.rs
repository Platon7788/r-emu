//! What a `CowMemory` clone costs, and what per-thread clones buy — task
//! COWSNAP.
//!
//!     cargo bench -p rdex --bench cow_snapshot
//!
//! Since COWSNAP a `CowMemory` clone shares its overlay (the page map and every
//! page behind `Arc`s) and copies a page only when a clone writes it. VectRE was
//! told (HANDOFF, task R5) to give each reader thread its own `cow.clone()` so
//! that threads stop writing one shared last-hit hint; this measures both
//! halves of that advice on VectRE's own shape, `CowMemory<VmMemory>` over a
//! minidump view, with the shape `region_lookup.rs` uses (same synthetic dump,
//! same read patterns, same interleaved rounds, same allocation counter).
//!
//! # What is measured
//!
//! - **Clone.** ns and allocations per `clone()` of a `CowMemory<VmMemory>`
//!   whose overlay holds 0, 1,024 or 10,000 written pages, beside `before`: a
//!   **reconstruction** of the old clone, not the old code run — a deep copy
//!   of the same overlay regions (a `BTreeMap<u64, MemoryRegion>` clone plus a
//!   512-byte buffer), which is what `Clone` copied at `850c158`.
//!   Also the first write into a fresh clone, which is where the sharing is
//!   paid for: the page map's pointers and the one page written (copied from
//!   the source when the overlay holds it, as at 10,000 pages; brought in
//!   from the base when it does not, as at 0 and 1,024).
//! - **Reads, 1 and N threads, over a populated overlay.** `shared`: every
//!   thread reads one `&CowMemory` (one hint, written by all). Per-thread
//!   clones, made before the timed reads, in two layouts: `adjacent`, side by
//!   side in one `Vec`, and `128-aligned`, each in its own box on cache lines
//!   of its own, which separates false sharing between neighbouring clones'
//!   hints from anything the clones themselves cost. `shared / ...` above 1
//!   means the clones are faster.
//!
//! Not a gate step. `cow_snapshot.recorded` beside this file carries the
//! dated figures, and what in them is a claim.

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::hint::black_box;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::time::Instant;

use rdex::minidump_memory::MinidumpMemory;
use rdex::process_trait::VmMemory;
use remu64::EmulatorError;
use remu64::memory::{CowMemory, MemoryRegion, MemoryTrait};

// ---------------------------------------------------------------------------
// Allocation counting, as in `region_lookup.rs`.
// ---------------------------------------------------------------------------

struct Counting;

static ALLOCATIONS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);

// The forwarding `unsafe` a `GlobalAlloc` requires: each body only counts and
// then calls `System` with the arguments it was given, so `System`'s own
// contract is the one upheld. The bench crate is separate from rdex and not
// under its `deny(unsafe_code)`.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(new_size as u64, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn counters() -> (u64, u64) {
    (
        ALLOCATIONS.load(Ordering::SeqCst),
        BYTES.load(Ordering::SeqCst),
    )
}

// ---------------------------------------------------------------------------
// The synthetic dump — the layout, dump and read patterns of
// `region_lookup.rs`, repeated so the two benches stay independent files.
// ---------------------------------------------------------------------------

const PAGE: u64 = 0x1000;
const READS: usize = 10_000_000;
const READ_LEN: usize = 16;
const ROUNDS: usize = 5;

struct SplitMix(u64);

impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

struct Layout64 {
    regions: Vec<(u64, u64)>,
    gaps: Vec<u64>,
}

fn layout(count: usize, seed: u64) -> Layout64 {
    let mut rng = SplitMix(seed);
    let mut regions = Vec::with_capacity(count);
    let mut gaps = Vec::with_capacity(count);
    let mut address = 0x0000_0000_1000_0000u64;
    for _ in 0..count {
        let pages = match rng.below(10) {
            0..=6 => 1,
            7..=8 => 2,
            _ => 3 + rng.below(6),
        };
        let size = pages * PAGE;
        regions.push((address, size));
        let gap = if rng.below(5) == 0 {
            0
        } else {
            (1 + rng.below(16)) * PAGE
        };
        gaps.push(gap);
        address += size + gap;
    }
    Layout64 { regions, gaps }
}

fn write_dump(layout: &Layout64, path: &PathBuf) {
    const HEADER: u64 = 32;
    const DIRECTORY_ENTRY: u64 = 12;
    let count = layout.regions.len() as u64;
    let stream_rva = HEADER + DIRECTORY_ENTRY;
    let stream_size = 16 + 16 * count;
    let data_rva = stream_rva + stream_size;
    let total: u64 = layout.regions.iter().map(|&(_, size)| size).sum();

    let mut out = Vec::with_capacity((data_rva + total) as usize);
    out.extend_from_slice(&0x504d_444du32.to_le_bytes()); // MDMP
    out.extend_from_slice(&42899u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes()); // streams
    out.extend_from_slice(&(HEADER as u32).to_le_bytes()); // directory rva
    out.extend_from_slice(&0u32.to_le_bytes()); // checksum
    out.extend_from_slice(&0u32.to_le_bytes()); // time
    out.extend_from_slice(&0u64.to_le_bytes()); // flags
    out.extend_from_slice(&9u32.to_le_bytes()); // Memory64ListStream
    out.extend_from_slice(&(stream_size as u32).to_le_bytes());
    out.extend_from_slice(&(stream_rva as u32).to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&data_rva.to_le_bytes());
    for &(base, size) in &layout.regions {
        out.extend_from_slice(&base.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
    }
    let mut rng = SplitMix(0x5EED ^ count);
    while (out.len() as u64) < data_rva + total {
        out.extend_from_slice(&rng.next().to_le_bytes());
    }
    std::fs::write(path, &out).expect("the synthetic dump is written");
}

fn random_reads(layout: &Layout64, seed: u64) -> Vec<u64> {
    let mut rng = SplitMix(seed);
    let n = layout.regions.len() as u64;
    let gapped: Vec<usize> = (0..layout.gaps.len())
        .filter(|&i| layout.gaps[i] > 0)
        .collect();
    (0..READS)
        .map(|_| {
            let roll = rng.below(100);
            if roll < 90 {
                let (base, size) = layout.regions[rng.below(n) as usize];
                base + rng.below(size - READ_LEN as u64 + 1)
            } else if roll < 95 {
                let (base, size) = layout.regions[rng.below(n) as usize];
                base + size - 8
            } else {
                let i = gapped[rng.below(gapped.len() as u64) as usize];
                let (base, size) = layout.regions[i];
                base + size + rng.below(layout.gaps[i] - READ_LEN as u64 + 1)
            }
        })
        .collect()
}

fn sequential_reads(layout: &Layout64) -> Vec<u64> {
    let mut out = Vec::with_capacity(READS);
    'outer: loop {
        for &(base, size) in &layout.regions {
            let mut address = base;
            while address + READ_LEN as u64 <= base + size {
                out.push(address);
                if out.len() == READS {
                    break 'outer;
                }
                address += READ_LEN as u64;
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// The measurement.
// ---------------------------------------------------------------------------

type Cow = CowMemory<VmMemory>;

/// A clone on cache lines of its own: 128 bytes, the i7-11700's line pair
/// that the adjacent-line prefetcher fetches together.
#[repr(align(128))]
struct Padded(Cow);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Outcome {
    checksum: u64,
    faults: u64,
}

fn read_all(memory: &Cow, addresses: &[u64]) -> Outcome {
    let mut buf = [0u8; READ_LEN];
    let mut checksum = 0u64;
    let mut faults = 0u64;
    for &address in addresses {
        match memory.read(black_box(address), &mut buf) {
            Ok(()) => {
                checksum = checksum
                    .rotate_left(5)
                    .wrapping_add(u64::from_le_bytes(buf[..8].try_into().unwrap()))
                    .wrapping_add(u64::from_le_bytes(buf[8..].try_into().unwrap()));
            }
            Err(EmulatorError::UnmappedMemory { address, size, .. }) => {
                faults += 1;
                checksum = checksum.rotate_left(7) ^ address ^ (size as u64) << 56;
            }
            Err(other) => panic!("a read of {address:#x} failed unexpectedly: {other}"),
        }
    }
    Outcome { checksum, faults }
}

/// `threads` threads started together, thread `i` reading all of `addresses`
/// from `memories[i]` starting `i/threads` of the way in — `region_lookup.rs`'s
/// `timed`, with the memory chosen per thread. Wall ns, and the allocations
/// made while the reads ran.
fn timed(memories: &[&Cow], addresses: &[u64]) -> (u128, u64) {
    let threads = memories.len();
    let start = Barrier::new(threads + 1);
    let end = Barrier::new(threads + 1);
    std::thread::scope(|scope| {
        for (i, &memory) in memories.iter().enumerate() {
            let (start, end) = (&start, &end);
            let (tail, head) = addresses.split_at(addresses.len() * i / threads);
            scope.spawn(move || {
                start.wait();
                black_box(read_all(memory, head));
                black_box(read_all(memory, tail));
                end.wait();
            });
        }
        start.wait();
        let (allocations, _) = counters();
        let clock = Instant::now();
        end.wait();
        let elapsed = clock.elapsed().as_nanos();
        (elapsed, counters().0 - allocations)
    })
}

fn fastest(values: &[f64]) -> f64 {
    values.iter().copied().fold(f64::INFINITY, f64::min)
}

fn physical_cores() -> usize {
    if let Ok(value) = std::env::var("RDEX_REGION_BENCH_THREADS") {
        return value
            .parse()
            .expect("RDEX_REGION_BENCH_THREADS is a number");
    }
    (std::thread::available_parallelism().map_or(2, |n| n.get()) / 2).max(1)
}

/// A dump of `count` regions, as a `VmMemory`, and its layout. The dump file
/// stays mapped, and the view leaked, for the rest of the run.
fn dump(count: usize) -> (VmMemory, Layout64) {
    let layout = layout(count, 0xD0_0000 + count as u64);
    let path = std::env::temp_dir().join(format!("rdex-cow-snapshot-{count}.dmp"));
    write_dump(&layout, &path);
    let dump: &'static minidump::MmapMinidump = Box::leak(Box::new(
        minidump::Minidump::read_path(&path).expect("the dump parses"),
    ));
    let memory: VmMemory = Arc::new(MinidumpMemory::new(dump));
    (memory, layout)
}

/// A `CowMemory` over `memory` with one byte written into the first page of
/// `pages` distinct regions, spread evenly.
fn populated(memory: &VmMemory, layout: &Layout64, pages: usize) -> Cow {
    let mut cow = CowMemory::new(memory.clone());
    let step = layout.regions.len() / pages.max(1);
    for i in 0..pages {
        cow.write(layout.regions[i * step].0, &[0xCC])
            .expect("the overlay takes a write to a captured page");
    }
    assert_eq!(cow.overlay_regions().count(), pages);
    cow
}

/// The clone rows: ns and allocations per clone, beside the deep copy the old
/// `Clone` made, and the first write into a fresh clone.
fn clone_rows(memory: &VmMemory, layout: &Layout64) {
    println!("\nclone ({} regions in the dump)", layout.regions.len());
    for pages in [0usize, 1_024, 10_000] {
        let cow = populated(memory, layout, pages);
        // `before`: what `Clone` copied at 850c158 — every overlay region's
        // bytes into a fresh map, and the 512-byte filter.
        let deep: BTreeMap<u64, MemoryRegion> = cow
            .overlay_regions()
            .map(|region| (region.address, region.clone()))
            .collect();
        let filter = vec![0u64; 64];
        let target = layout.regions[layout.regions.len() / 2].0 + 0x40;

        let clones = if pages == 0 { 100_000 } else { 1_000 };
        let deeps = if pages == 0 { 100_000 } else { 20 };
        let writes = if pages == 0 { 10_000 } else { 200 };
        let (mut shipped, mut before, mut first_write) = (vec![], vec![], vec![]);
        let (mut shipped_cost, mut before_cost, mut write_cost) = ((0, 0), (0, 0), (0, 0));
        for _ in 0..ROUNDS {
            let (a0, b0) = counters();
            let clock = Instant::now();
            for _ in 0..clones {
                drop(black_box(cow.clone()));
            }
            shipped.push(clock.elapsed().as_nanos() as f64 / clones as f64);
            let (a1, b1) = counters();
            shipped_cost = ((a1 - a0) / clones, (b1 - b0) / clones);

            let clock = Instant::now();
            for _ in 0..deeps {
                drop(black_box((deep.clone(), filter.clone())));
            }
            before.push(clock.elapsed().as_nanos() as f64 / deeps as f64);
            let (a2, b2) = counters();
            before_cost = ((a2 - a1) / deeps, (b2 - b1) / deeps);

            // A clone and its first write, minus the clone alone: what the
            // sharing costs when it is paid.
            let clock = Instant::now();
            for _ in 0..writes {
                let mut clone = cow.clone();
                clone
                    .write(black_box(target), &[0xAB])
                    .expect("the write lands");
                drop(black_box(clone));
            }
            first_write.push(clock.elapsed().as_nanos() as f64 / writes as f64);
            let (a3, b3) = counters();
            write_cost = ((a3 - a2) / writes, (b3 - b2) / writes);
        }
        let (s, b, w) = (fastest(&shipped), fastest(&before), fastest(&first_write));
        println!(
            "  {pages:>6} pages  shipped clone {s:10.1} ns ({} allocs, {} B) | before (deep copy) {b:12.1} ns ({} allocs, {} B) | before/shipped {:10.0}x | clone + first write {w:10.1} ns ({} allocs, {} B)",
            shipped_cost.0,
            shipped_cost.1,
            before_cost.0,
            before_cost.1,
            b / s,
            write_cost.0,
            write_cost.1,
        );
    }
}

fn main() {
    let threads = physical_cores();
    println!(
        "cow_snapshot: {READS} reads of {READ_LEN} bytes per thread per configuration, {ROUNDS} interleaved rounds, fastest reported; N = {threads} threads"
    );

    let (memory, layout10k) = dump(10_000);
    clone_rows(&memory, &layout10k);

    for (count, pages) in [(1_000usize, 512usize), (10_000, 1_024)] {
        let (memory, layout) = if count == 10_000 {
            (memory.clone(), layout(count, 0xD0_0000 + count as u64))
        } else {
            dump(count)
        };
        let shared = populated(&memory, &layout, pages);
        println!(
            "\nreads: {count} regions, {pages} overlay pages written ({}% of regions)",
            pages * 100 / count
        );
        for (pattern, addresses) in [
            ("random", random_reads(&layout, 0xAD_D2E5 + count as u64)),
            ("sequential", sequential_reads(&layout)),
        ] {
            // A clone answers every read exactly as the memory it was cloned
            // from, before anything is timed.
            let reference = read_all(&shared, &addresses);
            assert_eq!(
                read_all(&shared.clone(), &addresses),
                reference,
                "a clone reads differently from its source"
            );
            for &n in &[1usize, threads] {
                // Two shapes of per-thread clone: side by side in one `Vec`
                // (a `CowMemory<VmMemory>` is not a multiple of a cache line,
                // so neighbours share the line at each boundary, and each
                // thread's hint is written on it), and each in its own
                // 128-byte-aligned box, so no two share a line or an
                // adjacent-line prefetch pair (review finding 3).
                let clones: Vec<Cow> = (0..n).map(|_| shared.clone()).collect();
                let padded: Vec<Box<Padded>> =
                    (0..n).map(|_| Box::new(Padded(shared.clone()))).collect();
                let one: Vec<&Cow> = vec![&shared; n];
                let own: Vec<&Cow> = clones.iter().collect();
                let own_padded: Vec<&Cow> = padded.iter().map(|p| &p.0).collect();
                let (mut a, mut b, mut c) = (vec![], vec![], vec![]);
                let (mut allocs_a, mut allocs_b, mut allocs_c) = (0, 0, 0);
                for _ in 0..ROUNDS {
                    let (ns, allocs) = timed(&one, &addresses);
                    a.push(ns as f64 / READS as f64);
                    allocs_a += allocs;
                    let (ns, allocs) = timed(&own, &addresses);
                    b.push(ns as f64 / READS as f64);
                    allocs_b += allocs;
                    let (ns, allocs) = timed(&own_padded, &addresses);
                    c.push(ns as f64 / READS as f64);
                    allocs_c += allocs;
                }
                let per_read = |allocs: u64| allocs as f64 / (ROUNDS * READS * n) as f64;
                println!(
                    "  {pattern:<10} {n:>2} thr  shared {:7.1} ns ({:.3} alloc/read) | clones, adjacent {:7.1} ns ({:.3}) | clones, 128-aligned {:7.1} ns ({:.3}) | shared/adjacent {:5.2} | shared/aligned {:5.2}",
                    fastest(&a),
                    per_read(allocs_a),
                    fastest(&b),
                    per_read(allocs_b),
                    fastest(&c),
                    per_read(allocs_c),
                    fastest(&a) / fastest(&b),
                    fastest(&a) / fastest(&c),
                );
            }
        }
    }
}
