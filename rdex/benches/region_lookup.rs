//! Region lookup in a minidump's memory, measured — VectRE's request R5.
//!
//! VectRE reads dump code through copy-on-write pages, so **every** byte it
//! decodes goes through `MinidumpMemory::find_region`, and a full-process dump
//! has 10^4 to 10^5 regions. The request (VectRE
//! `docs/handoff/2026-09-23-remu64-requests.md`, R5) is O(log n) and no
//! allocation per read, shown by 10^7 random `read(addr, 16)` over a dump with
//! 10^5 regions, before and after. This file is that measurement.
//!
//!     cargo bench -p rdex --bench region_lookup
//!
//! Not criterion, and on purpose: the question has a fixed shape (10^7 reads,
//! N threads started together, an allocation count over exactly the reads),
//! and the before/after pair has to be taken **interleaved in one run of one
//! build**, round by round, so that whatever the host is doing lands on both
//! sides alike. The figures go into `region_lookup.recorded` beside this file,
//! dated and with the host named, the way `readers.recorded` carries its own.
//! Not a gate step.
//!
//! # What is compared
//!
//! - `before` — a verbatim copy of `find_region` as it stood at `c3155cd`
//!   (a `BTreeMap` range search behind one `AtomicU64` last-hit hint that every
//!   reader of the memory loads and, on a hint miss, stores), over the same
//!   regions. A copy because the shipped type can only be one of the two in a
//!   single build; the run checks that it answers every read exactly as the
//!   shipped type does before it times anything. Its `BTreeMap` is built by
//!   bulk `collect()`, which packs nodes denser than the ascending `insert`
//!   loop `new` used at c3155cd, so `before` is if anything a little faster
//!   here than it was in rdex: the ratios are conservative.
//! - `shipped` — `rdex::MinidumpMemory` as it is in this tree: since task R5
//!   a sorted vector of regions and a binary search, behind a last-hit hint
//!   kept per thread instead of in the view.
//! - `btree, no hint` — the old tree with the hint taken out, kept so the
//!   record separates what the shared hint cost from what the tree cost.
//! - `vec, no hint` — the shipped vector with no hint at all, the lookup task
//!   R5 shipped first; kept because it is what showed the hint was worth
//!   keeping (it lost about a fifth to `before` on sequential reads), just not
//!   where every thread writes it.
//!
//! Each over three paths: the memory read directly; `CowMemory<VmMemory>` over
//! it with an empty overlay (VectRE's path, `VmMemory` being
//! `Arc<dyn MemoryTrait + Send + Sync>`); and the same with 1,024 pages written
//! into the overlay.
//!
//! # The workload
//!
//! A synthetic `Memory64ListStream` dump written to `%TEMP%`, built from a
//! seeded SplitMix64 so every run reads the same layout: region sizes 70% one
//! page, 20% two, 10% three to eight; the gap after each region 20% none (so a
//! read can straddle into the next region and succeed), otherwise one to
//! sixteen pages. The reads: 90% sixteen bytes wholly inside a uniformly chosen
//! region, 5% starting eight bytes before a region's end (a straddle, which
//! succeeds or faults depending on the gap), 5% in a gap (a miss). Uniform over
//! regions is the worst case for a last-hit hint; the `sequential` pattern —
//! 16-byte reads walking forward through the regions, the shape of a
//! disassembler — is its best, and is measured beside it so that removing the
//! hint cannot be judged on the case that favours removing it alone.

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::hint::black_box;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::time::Instant;

use rdex::minidump_memory::MinidumpMemory;
use rdex::process_trait::VmMemory;
use remu64::memory::{CowMemory, MemoryRegionMut, MemoryRegionRef, MemoryTrait};
use remu64::{AccessKind, EmulatorError, Permission, Result};

// ---------------------------------------------------------------------------
// Allocation counting: the claim "no allocation per read" is measured here.
// ---------------------------------------------------------------------------

/// Every `alloc`, `alloc_zeroed` and `realloc` the process makes, counted.
/// Only the difference across the timed reads is reported, and the reads run
/// between two barriers the main thread also waits on, so thread start-up and
/// exit fall outside it.
struct Counting;

static ALLOCATIONS: AtomicU64 = AtomicU64::new(0);

// The forwarding `unsafe` a `GlobalAlloc` requires: the trait and its methods
// are `unsafe` by definition, and each body only counts and then calls
// `System` with the arguments it was given, so `System`'s own contract is the
// one upheld. The bench crate is separate from rdex and not under its
// `deny(unsafe_code)`.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

// ---------------------------------------------------------------------------
// The synthetic dump.
// ---------------------------------------------------------------------------

const PAGE: u64 = 0x1000;
const READS: usize = 10_000_000;
const READ_LEN: usize = 16;
const OVERLAY_PAGES: usize = 1024;
/// Rounds per configuration, interleaved across the shapes; the fastest round
/// is reported (see [`fastest`]).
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

/// `(base, size)` of every region, ascending, and the gap after each.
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

/// A minidump holding one `Memory64ListStream` and nothing else, the region
/// bytes SplitMix64 output so a wrong region reads back wrong bytes.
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

/// 10^7 read addresses in the random pattern: 90% inside, 5% straddling a
/// region's end, 5% in a gap.
fn random_reads(layout: &Layout64, seed: u64) -> Vec<u64> {
    let mut rng = SplitMix(seed);
    let n = layout.regions.len() as u64;
    // The misses need a gap to land in; the regions with one.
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

/// 10^7 read addresses walking forward through the regions sixteen bytes at a
/// time, wrapping at the end — the hint's best case.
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
// The shapes compared beside the shipped type.
// ---------------------------------------------------------------------------

const NO_REGION: u64 = u64::MAX;

/// `find_region` exactly as `c3155cd` shipped it — the "before".
struct Before {
    regions: BTreeMap<u64, MemoryRegionRef<'static>>,
    last_hit: AtomicU64,
}

/// The same tree, no hint.
struct BTreeNoHint {
    regions: BTreeMap<u64, MemoryRegionRef<'static>>,
}

impl MemoryTrait for Before {
    fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        let hint = self.last_hit.load(Ordering::Relaxed);
        if hint != NO_REGION
            && let Some(region) = self.regions.get(&hint)
            && region.contains(addr)
        {
            return Some(region.clone());
        }
        let (start, region) = self.regions.range(..=addr).next_back()?;
        if !region.contains(addr) {
            return None;
        }
        self.last_hit.store(*start, Ordering::Relaxed);
        Some(region.clone())
    }
    fn find_region_mut(&mut self, _addr: u64) -> Option<MemoryRegionMut<'_>> {
        None
    }
    fn permissions(&self, addr: u64) -> Result<Permission> {
        permissions_of(self, addr)
    }
    fn map(&mut self, _: u64, _: usize, _: Permission) -> Result<()> {
        refuse()
    }
    fn unmap(&mut self, _: u64, _: usize) -> Result<()> {
        refuse()
    }
    fn protect(&mut self, _: u64, _: usize, _: Permission) -> Result<()> {
        refuse()
    }
}

/// The shipped sorted vector with no hint at all — the lookup this task first
/// shipped, kept so the record shows what the per-thread hint adds on top.
struct VecNoHint {
    starts: Vec<u64>,
    regions: Vec<MemoryRegionRef<'static>>,
}

impl MemoryTrait for VecNoHint {
    fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        let index = self
            .starts
            .partition_point(|&start| start <= addr)
            .checked_sub(1)?;
        let region = &self.regions[index];
        region.contains(addr).then(|| region.clone())
    }
    fn find_region_mut(&mut self, _addr: u64) -> Option<MemoryRegionMut<'_>> {
        None
    }
    fn permissions(&self, addr: u64) -> Result<Permission> {
        permissions_of(self, addr)
    }
    fn map(&mut self, _: u64, _: usize, _: Permission) -> Result<()> {
        refuse()
    }
    fn unmap(&mut self, _: u64, _: usize) -> Result<()> {
        refuse()
    }
    fn protect(&mut self, _: u64, _: usize, _: Permission) -> Result<()> {
        refuse()
    }
}

impl MemoryTrait for BTreeNoHint {
    fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        let (_, region) = self.regions.range(..=addr).next_back()?;
        region.contains(addr).then(|| region.clone())
    }
    fn find_region_mut(&mut self, _addr: u64) -> Option<MemoryRegionMut<'_>> {
        None
    }
    fn permissions(&self, addr: u64) -> Result<Permission> {
        permissions_of(self, addr)
    }
    fn map(&mut self, _: u64, _: usize, _: Permission) -> Result<()> {
        refuse()
    }
    fn unmap(&mut self, _: u64, _: usize) -> Result<()> {
        refuse()
    }
    fn protect(&mut self, _: u64, _: usize, _: Permission) -> Result<()> {
        refuse()
    }
}

fn permissions_of(memory: &dyn MemoryTrait, addr: u64) -> Result<Permission> {
    memory
        .find_region(addr)
        .map(|region| region.permissions)
        .ok_or(EmulatorError::UnmappedMemory {
            address: addr,
            size: 1,
            kind: AccessKind::Read,
        })
}

fn refuse() -> Result<()> {
    Err(EmulatorError::InvalidArgument("read-only".into()))
}

// ---------------------------------------------------------------------------
// The measurement.
// ---------------------------------------------------------------------------

/// What one pass over the reads saw — equal across shapes or the run stops.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Outcome {
    checksum: u64,
    faults: u64,
}

fn read_all<M: MemoryTrait + ?Sized>(memory: &M, addresses: &[u64]) -> Outcome {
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

/// Time `threads` threads started together, **each** reading all of
/// `addresses` — thread `i` starting `i/threads` of the way in and wrapping,
/// so no two walk the same address at the same moment. Every thread does the
/// full 10^7, which keeps a run long enough that one thread scheduled late
/// cannot dominate the wall time (splitting the reads between threads made
/// the sequential pattern's 8-thread runs 25 ms long, and the first trial
/// measured scheduling, not memory). Returns wall nanoseconds and the
/// allocations made while the reads ran.
fn timed<M: MemoryTrait + Sync + ?Sized>(
    memory: &M,
    addresses: &[u64],
    threads: usize,
) -> (u128, u64) {
    let start = Barrier::new(threads + 1);
    let end = Barrier::new(threads + 1);
    std::thread::scope(|scope| {
        for i in 0..threads {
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
        let allocations = ALLOCATIONS.load(Ordering::SeqCst);
        let clock = Instant::now();
        end.wait();
        let elapsed = clock.elapsed().as_nanos();
        (elapsed, ALLOCATIONS.load(Ordering::SeqCst) - allocations)
    })
}

/// One shape over every path, the memories built once.
struct Paths {
    name: &'static str,
    direct: Arc<dyn MemoryTrait + Send + Sync>,
    cow_empty: CowMemory<VmMemory>,
    cow_populated: CowMemory<VmMemory>,
}

fn paths(name: &'static str, memory: VmMemory, dirty: &[u64]) -> Paths {
    let cow_empty = CowMemory::new(memory.clone());
    let mut cow_populated = CowMemory::new(memory.clone());
    for &page in dirty {
        cow_populated
            .write(page, &[0xCC])
            .expect("the overlay takes a write to a captured page");
    }
    Paths {
        name,
        direct: memory,
        cow_empty,
        cow_populated,
    }
}

fn physical_cores() -> usize {
    if let Ok(value) = std::env::var("RDEX_REGION_BENCH_THREADS") {
        return value
            .parse()
            .expect("RDEX_REGION_BENCH_THREADS is a number");
    }
    // Two hardware threads per core is this host's shape (i7-11700: 8 / 16);
    // the variable above is the override for a host that is not.
    (std::thread::available_parallelism().map_or(2, |n| n.get()) / 2).max(1)
}

/// The fastest of the rounds. On a host that is not idle, other work only ever
/// adds time to a round, never removes it, so the least-disturbed round is the
/// closest to what the code costs; a median still carries the load of the
/// middle round. The first run of this bench took medians on a host with
/// sixteen `rustc` of other sessions running and read two identical lookups
/// 40% apart.
fn fastest(values: Vec<f64>) -> f64 {
    values.into_iter().fold(f64::INFINITY, f64::min)
}

fn main() {
    // `cargo bench` passes `--bench`; a filter argument, if given, picks the
    // region counts to run (`1000`, `10000`, `100000`).
    let filter: Vec<usize> = std::env::args()
        .skip(1)
        .filter_map(|argument| argument.parse().ok())
        .collect();
    let threads = physical_cores();
    println!(
        "region_lookup: {READS} reads of {READ_LEN} bytes per configuration, {ROUNDS} interleaved rounds, fastest reported; N = {threads} threads"
    );

    for count in [1_000usize, 10_000, 100_000] {
        if !filter.is_empty() && !filter.contains(&count) {
            continue;
        }
        let layout = layout(count, 0xD0_0000 + count as u64);
        let path = std::env::temp_dir().join(format!("rdex-region-lookup-{count}.dmp"));
        write_dump(&layout, &path);
        let dump: &'static minidump::MmapMinidump = Box::leak(Box::new(
            minidump::Minidump::read_path(&path).expect("the dump parses"),
        ));
        let shipped: &'static MinidumpMemory<'static> =
            Box::leak(Box::new(MinidumpMemory::new(dump)));
        assert_eq!(
            shipped.region_count(),
            count,
            "every synthetic region is kept"
        );
        let all: Vec<MemoryRegionRef<'static>> = shipped.regions().cloned().collect();
        let tree: BTreeMap<u64, MemoryRegionRef<'static>> = all
            .iter()
            .map(|region| (region.address, region.clone()))
            .collect();

        let mut rng = SplitMix(0xD1_27 + count as u64);
        let dirty: Vec<u64> = (0..OVERLAY_PAGES)
            .map(|_| layout.regions[rng.below(count as u64) as usize].0)
            .collect();

        let shapes = [
            paths(
                "before",
                Arc::new(Before {
                    regions: tree.clone(),
                    last_hit: AtomicU64::new(NO_REGION),
                }),
                &dirty,
            ),
            // Its own view, owned by the `Arc` as `create_memory` owns one,
            // so it stands behind `VmMemory` exactly as `before` does.
            paths("shipped", Arc::new(MinidumpMemory::new(dump)), &dirty),
            paths(
                "btree, no hint",
                Arc::new(BTreeNoHint { regions: tree }),
                &dirty,
            ),
            paths(
                "vec, no hint",
                Arc::new(VecNoHint {
                    starts: all.iter().map(|region| region.address).collect(),
                    regions: all.clone(),
                }),
                &dirty,
            ),
        ];

        let total_bytes: u64 = layout.regions.iter().map(|&(_, size)| size).sum();
        println!("\nregions: {count} ({} MiB captured)", total_bytes >> 20);
        for (pattern, addresses) in [
            ("random", random_reads(&layout, 0xAD_D2E5 + count as u64)),
            ("sequential", sequential_reads(&layout)),
        ] {
            // Every shape answers every read alike, on every path, before
            // anything is timed.
            let reference = read_all(&*shapes[0].direct, &addresses);
            for shape in &shapes {
                for (label, outcome) in [
                    ("direct", read_all(&*shape.direct, &addresses)),
                    ("cow", read_all(&shape.cow_empty, &addresses)),
                ] {
                    assert_eq!(
                        outcome, reference,
                        "{} ({label}) reads differently from before",
                        shape.name
                    );
                }
            }
            let populated = read_all(&shapes[0].cow_populated, &addresses);
            for shape in &shapes {
                assert_eq!(
                    read_all(&shape.cow_populated, &addresses),
                    populated,
                    "{} (cow, populated) reads differently from before",
                    shape.name
                );
            }
            println!(
                "  pattern: {pattern} ({} faults of {READS})",
                reference.faults
            );

            for &n in &[1usize, threads] {
                // `MinidumpMemory` called as its concrete type, no `dyn`:
                // the one row that says what the virtual call costs.
                let mut samples = Vec::new();
                let mut allocations = 0;
                for _ in 0..ROUNDS {
                    let (ns, allocs) = timed(shipped, &addresses, n);
                    samples.push(ns as f64 / READS as f64);
                    allocations += allocs;
                }
                println!(
                    "    {n:>2} thr  {:<15} shipped {:7.1} ns ({:.3} alloc/read)",
                    "static",
                    fastest(samples),
                    allocations as f64 / (ROUNDS * READS * n) as f64
                );
                for path in ["direct", "cow empty", "cow 1024 pages"] {
                    let mut samples: Vec<Vec<f64>> = vec![Vec::new(); shapes.len()];
                    let mut allocations = vec![0u64; shapes.len()];
                    for _ in 0..ROUNDS {
                        for (i, shape) in shapes.iter().enumerate() {
                            let (ns, allocs) = match path {
                                "direct" => timed(&*shape.direct, &addresses, n),
                                "cow empty" => timed(&shape.cow_empty, &addresses, n),
                                _ => timed(&shape.cow_populated, &addresses, n),
                            };
                            // Per-read cost as each thread paid it: every
                            // thread made all the reads, so wall time over
                            // reads. Equal to the 1-thread figure when the
                            // threads do not slow each other down.
                            samples[i].push(ns as f64 / READS as f64);
                            allocations[i] += allocs;
                        }
                    }
                    let cells: Vec<String> = shapes
                        .iter()
                        .zip(samples)
                        .zip(&allocations)
                        .map(|((shape, s), &a)| {
                            format!(
                                "{} {:7.1} ns ({:.3} alloc/read)",
                                shape.name,
                                fastest(s),
                                a as f64 / (ROUNDS * READS * n) as f64
                            )
                        })
                        .collect();
                    println!("    {n:>2} thr  {path:<15} {}", cells.join(" | "));
                }
            }
        }
        let _ = std::fs::remove_file(&path);
    }
}
