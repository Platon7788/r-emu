//! What a `PeImage` costs in memory and time, measured — task FUZZ-F1.
//!
//!     cargo bench -p rdex --bench image_memory
//!
//! Not criterion, and not a gate step: the questions are process-wide
//! memory figures (commit charge and working set, which only the operating
//! system can report, and only as a process's peak), so every scenario runs
//! in a child process of its own — this binary started again with
//! `--child <scenario>` — and prints one line. The parent prints the lines.
//! `benches/image_memory.recorded` carries the dated figures.
//!
//! # What each line reports
//!
//! * `commit` — `PeakPagefileUsage` minus `PagefileUsage` just before the
//!   call (`GetProcessMemoryInfo`): the commit charge the call took at its
//!   peak. Windows only; `-` elsewhere.
//! * `ws` — `PeakWorkingSetSize` minus `WorkingSetSize` just before the
//!   call: the physical pages the call touched at its peak.
//! * `heap` — the peak bytes held above the start of the call, from the
//!   counting allocator below (the one the fuzz oracles use, in miniature):
//!   what `vec!`, `Box` and every other Rust allocation asked for.
//! * `ms` — wall time of the call.
//!
//! A large `vec![0u8; n]` is `alloc_zeroed`, which on Windows is
//! `HeapAlloc(HEAP_ZERO_MEMORY)`, and a block that size comes from
//! `VirtualAlloc(MEM_COMMIT)`: demand-zero pages. `ws` then stays near the
//! bytes written while `commit` is the whole block — which is why both are
//! measured, and why `heap` alone would not say which.
//!
//! # Scenarios
//!
//! * `hostile-load` — `PeImage::load` of a 1.5 KB file declaring
//!   `SizeOfImage` = 1 GiB (`MAX_IMAGE_SIZE`) with one 16-byte `.text`.
//! * `hostile-bss-load` — the same, its one section (`.data`, 16 bytes of
//!   raw data) declaring a `VirtualSize` of the whole image.
//! * `hostile-mapped` — `PeImage::from_mapped_memory` over a memory that
//!   holds that file's header page and its section's first page, the
//!   header declaring 1 GiB (a dump module's header).
//! * `hostile-rtti-memory` — `rtti::recover_types_from_memory` over the
//!   same memory: the section header claims the whole image.
//! * `hostile-rtti-file` — `rtti::recover_types` over the `hostile-bss-load`
//!   image, loaded before the measurement.
//! * `real <path>` — `PeImage::load` of a real file, read before the
//!   measurement.
//! * `speed <rounds> <path>...` — `PeImage::load` of each file, `rounds`
//!   times interleaved, fastest and median per file.
//! * `survey <dir>...` — `SizeOfImage` over the file size and over the
//!   bytes present (the headers and each section's raw data as the loader
//!   copies it) of every PE directly in each directory, read with `object`
//!   rather than loaded: the maximum of each ratio and a histogram.

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rdex::pe_image::PeImage;
use remu64::Permission;
use remu64::memory::{MemoryTrait, OwnedMemory};

#[path = "../tests/pe_fixture/mod.rs"]
mod pe_fixture;

// ---------------------------------------------------------------------------
// The counting allocator.
// ---------------------------------------------------------------------------

struct Counting;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn grew(by: usize) {
    let now = CURRENT.fetch_add(by, Ordering::Relaxed) + by;
    PEAK.fetch_max(now, Ordering::Relaxed);
}

// SAFETY: every call is forwarded to `System` with the arguments it was
// given and its answer returned unchanged; the counters only observe sizes.
// The bench crate is separate from rdex and not under its lints.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            grew(layout.size());
        }
        p
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc_zeroed(layout) };
        if !p.is_null() {
            grew(layout.size());
        }
        p
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let p = unsafe { System.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            if new_size >= layout.size() {
                grew(new_size - layout.size());
            } else {
                CURRENT.fetch_sub(layout.size() - new_size, Ordering::Relaxed);
            }
        }
        p
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

// ---------------------------------------------------------------------------
// The process's memory, from the operating system.
// ---------------------------------------------------------------------------

/// `(PagefileUsage, PeakPagefileUsage, WorkingSetSize, PeakWorkingSetSize)`.
#[cfg(windows)]
fn process_memory() -> Option<(usize, usize, usize, usize)> {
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
        fn GetCurrentProcess() -> isize;
        fn K32GetProcessMemoryInfo(
            process: isize,
            counters: *mut ProcessMemoryCounters,
            cb: u32,
        ) -> i32;
    }
    let mut counters = ProcessMemoryCounters {
        cb: size_of::<ProcessMemoryCounters>() as u32,
        ..Default::default()
    };
    // SAFETY: `counters` is a live, writable PROCESS_MEMORY_COUNTERS whose
    // `cb` is its size; the pseudo-handle needs no closing.
    let ok = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb) };
    (ok != 0).then_some((
        counters.pagefile_usage,
        counters.peak_pagefile_usage,
        counters.working_set_size,
        counters.peak_working_set_size,
    ))
}

#[cfg(not(windows))]
fn process_memory() -> Option<(usize, usize, usize, usize)> {
    None
}

/// What one call cost.
struct Cost {
    commit: Option<usize>,
    ws: Option<usize>,
    heap: usize,
    wall: Duration,
}

fn measure<T>(f: impl FnOnce() -> T) -> (T, Cost) {
    let before = process_memory();
    let start = CURRENT.load(Ordering::Relaxed);
    PEAK.store(start, Ordering::Relaxed);
    let clock = Instant::now();
    let out = black_box(f());
    let wall = clock.elapsed();
    let heap = PEAK.load(Ordering::Relaxed).saturating_sub(start);
    let after = process_memory();
    let (commit, ws) = match (before, after) {
        (Some((c0, _, w0, _)), Some((_, pc, _, pw))) => {
            (Some(pc.saturating_sub(c0)), Some(pw.saturating_sub(w0)))
        }
        _ => (None, None),
    };
    (
        out,
        Cost {
            commit,
            ws,
            heap,
            wall,
        },
    )
}

fn mib(bytes: usize) -> String {
    format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
}

fn line(name: &str, outcome: &str, cost: &Cost) -> String {
    let opt = |v: Option<usize>| v.map_or("-".to_string(), mib);
    format!(
        "{name:<22} commit {:>11}  ws {:>10}  heap {:>11}  {:>9.3} ms  {outcome}",
        opt(cost.commit),
        opt(cost.ws),
        mib(cost.heap),
        cost.wall.as_secs_f64() * 1000.0
    )
}

// ---------------------------------------------------------------------------
// The hostile inputs.
// ---------------------------------------------------------------------------

/// `MAX_IMAGE_SIZE`, which the loader accepts.
const GIB: u32 = 1 << 30;
const BASE: u64 = pe_fixture::PREFERRED_BASE_64;

/// A 1.5 KB file declaring `SizeOfImage` = 1 GiB: 16 bytes of `.text`, or
/// (`bss`) a `.data` of 16 raw bytes whose `VirtualSize` is the whole
/// image past the headers.
fn hostile_file(bss: bool) -> Vec<u8> {
    use pe_fixture::{Fixture, Section};
    let section = if bss {
        let mut data = Section::data(vec![0x11; 16]);
        data.rva = pe_fixture::TEXT_RVA;
        data.virtual_size = GIB - pe_fixture::TEXT_RVA;
        data
    } else {
        Section::text(vec![0xC3; 16])
    };
    Fixture::x64().size_of_image(GIB).section(section).build()
}

/// The hostile file as a dump would hold it: the header page and the
/// section's first page, nothing else.
fn hostile_memory(bss: bool) -> OwnedMemory {
    let file = hostile_file(bss);
    let mut memory = OwnedMemory::new();
    let header = pe_fixture::SIZE_OF_HEADERS as usize;
    memory.map(BASE, 0x1000, Permission::READ).expect("map");
    memory.write_code(BASE, &file[..header]).expect("write");
    let rva = u64::from(pe_fixture::TEXT_RVA);
    memory
        .map(BASE + rva, 0x1000, Permission::READ)
        .expect("map");
    memory
        .write_code(BASE + rva, &file[header..header + 0x200])
        .expect("write");
    memory
}

fn outcome<T, E: std::fmt::Display>(result: &Result<T, E>) -> String {
    match result {
        Ok(_) => "loaded".to_string(),
        Err(error) => {
            let text = error.to_string();
            format!("refused: {}", text.chars().take(90).collect::<String>())
        }
    }
}

// ---------------------------------------------------------------------------
// The survey.
// ---------------------------------------------------------------------------

/// `(SizeOfImage, file length, bytes present)` of a PE file, or `None`.
fn geometry(file: &[u8]) -> Option<(u64, u64, u64)> {
    use object::LittleEndian as LE;
    use object::read::pe::{ImageNtHeaders, ImageOptionalHeader};
    fn typed<Nt: ImageNtHeaders>(file: &[u8]) -> Option<(u64, u64, u64)> {
        let dos = object::pe::ImageDosHeader::parse(file).ok()?;
        let mut offset = u64::from(dos.nt_headers_offset());
        let (nt, _) = Nt::parse(file, &mut offset).ok()?;
        let optional = nt.optional_header();
        let size_of_image = u64::from(optional.size_of_image());
        let alignment = u64::from(optional.section_alignment().max(1));
        let mut present = u64::from(optional.size_of_headers()).min(file.len() as u64);
        for section in nt.sections(file, offset).ok()?.iter() {
            let raw = u64::from(section.size_of_raw_data.get(LE));
            let pointer = u64::from(section.pointer_to_raw_data.get(LE));
            let virtual_size = u64::from(section.virtual_size.get(LE));
            let declared = if virtual_size == 0 { raw } else { virtual_size };
            let mapped = declared.next_multiple_of(alignment);
            let copied = raw
                .next_multiple_of(512)
                .min(mapped)
                .min((file.len() as u64).saturating_sub(pointer));
            if raw > 0 {
                present += copied;
            }
        }
        Some((size_of_image, file.len() as u64, present))
    }
    match object::read::pe::optional_header_magic(file).ok()? {
        object::pe::IMAGE_NT_OPTIONAL_HDR64_MAGIC => typed::<object::pe::ImageNtHeaders64>(file),
        object::pe::IMAGE_NT_OPTIONAL_HDR32_MAGIC => typed::<object::pe::ImageNtHeaders32>(file),
        _ => None,
    }
}

fn survey(dirs: &[String]) {
    const EDGES: [f64; 11] = [
        1.0, 1.01, 1.05, 1.1, 1.25, 1.5, 2.0, 4.0, 16.0, 256.0, 65536.0,
    ];
    let mut by_file: Vec<(f64, String)> = Vec::new();
    let mut by_present: Vec<(f64, String)> = Vec::new();
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            eprintln!("{dir}: not readable");
            continue;
        };
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            let is_pe = path.extension().is_some_and(|e| {
                let e = e.to_ascii_lowercase();
                e == "dll" || e == "exe" || e == "sys" || e == "ocx" || e == "cpl" || e == "drv"
            });
            if !is_pe || !path.is_file() {
                continue;
            }
            let Ok(file) = std::fs::read(&path) else {
                continue;
            };
            let Some((image, len, present)) = geometry(&file) else {
                continue;
            };
            let name = path.display().to_string();
            by_file.push((image as f64 / len.max(1) as f64, name.clone()));
            by_present.push((image as f64 / present.max(1) as f64, name));
        }
    }
    for (what, ratios) in [
        ("file size", &mut by_file),
        ("bytes present", &mut by_present),
    ] {
        ratios.sort_by(|a, b| a.0.total_cmp(&b.0));
        println!(
            "SizeOfImage / {what}: {} images, median {:.3}, max {:.1} ({})",
            ratios.len(),
            ratios.get(ratios.len() / 2).map_or(0.0, |r| r.0),
            ratios.last().map_or(0.0, |r| r.0),
            ratios.last().map_or("", |r| r.1.as_str())
        );
        let mut low = 0.0;
        for edge in EDGES.iter().copied().chain([f64::INFINITY]) {
            let n = ratios.iter().filter(|r| r.0 >= low && r.0 < edge).count();
            println!("  [{low:>7}, {edge:>7}): {n}");
            low = edge;
        }
        for (ratio, name) in ratios.iter().rev().take(5) {
            println!("  top: {ratio:.1}  {name}");
        }
    }
}

// ---------------------------------------------------------------------------
// The scenarios.
// ---------------------------------------------------------------------------

/// `file` loaded at its preferred base plus 256 MiB (a PE32) or 4 GiB (a
/// PE32+): every relocation site written.
fn moved(file: &[u8]) -> anyhow::Result<PeImage> {
    // The load that reads the preferred base is dropped before the moved
    // one: the two together are not what a moved load costs.
    let (preferred, is_64_bit) = {
        let image = PeImage::load(file)?;
        (image.preferred_base(), image.is_64_bit())
    };
    let delta = if is_64_bit { 1 << 32 } else { 0x1000_0000 };
    PeImage::load_at(file, preferred + delta)
}

/// ASCII runs of four or more printable bytes in `bytes`.
fn strings_in(bytes: &[u8]) -> usize {
    let mut count = 0;
    let mut run = 0usize;
    for &byte in bytes {
        if (0x20..0x7f).contains(&byte) {
            run += 1;
        } else {
            if run >= 4 {
                count += 1;
            }
            run = 0;
        }
    }
    count + usize::from(run >= 4)
}

/// The same count, walking the image as chunks: a run carries across held
/// pieces that touch and ends at anything else.
fn strings_by_chunks(image: &PeImage) -> usize {
    use rdex::byte_source::{ByteSource, Chunk};
    let mut count = 0;
    let mut run = 0usize;
    for chunk in image.chunks(0, image.size_of_image()) {
        match chunk {
            Chunk::Held(bytes) => {
                for &byte in bytes.iter() {
                    if (0x20..0x7f).contains(&byte) {
                        run += 1;
                    } else {
                        if run >= 4 {
                            count += 1;
                        }
                        run = 0;
                    }
                }
            }
            _ => {
                if run >= 4 {
                    count += 1;
                }
                run = 0;
            }
        }
    }
    count + usize::from(run >= 4)
}

fn child(args: &[String]) {
    let scenario = args.first().map(String::as_str).unwrap_or("");
    match scenario {
        "hostile-load" | "hostile-bss-load" => {
            let file = hostile_file(scenario == "hostile-bss-load");
            let (result, cost) = measure(|| PeImage::load(&file));
            let name = format!("{scenario} ({} B)", file.len());
            println!("{}", line(&name, &outcome(&result), &cost));
        }
        "hostile-mapped" => {
            let memory = hostile_memory(true);
            let (result, cost) = measure(|| PeImage::from_mapped_memory(&memory, BASE));
            println!("{}", line(scenario, &outcome(&result), &cost));
        }
        "hostile-rtti-memory" => {
            let memory = hostile_memory(true);
            let (result, cost) =
                measure(|| rdex::rtti::recover_types_from_memory(&memory, BASE, None));
            println!("{}", line(scenario, &outcome(&result), &cost));
        }
        "hostile-rtti-file" => {
            let image = PeImage::load(&hostile_file(true)).expect("the hostile image loads");
            let (result, cost) = measure(|| rdex::rtti::recover_types(&image, None));
            println!("{}", line(scenario, &outcome(&result), &cost));
        }
        "real" => {
            let path = PathBuf::from(&args[1]);
            let file = std::fs::read(&path).expect("reading the file");
            let (result, cost) = measure(|| PeImage::load(&file));
            let size = result.as_ref().map_or(0, |image| image.size_of_image());
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            let outcome = format!(
                "{} (file {}, SizeOfImage {})",
                outcome(&result),
                mib(file.len()),
                mib(size as usize)
            );
            println!("{}", line(&name, &outcome, &cost));
        }
        "speed" => {
            let rounds: usize = args[1].parse().expect("rounds");
            let files: Vec<(String, Vec<u8>)> = args[2..]
                .iter()
                .map(|p| {
                    let name = Path::new(p)
                        .file_name()
                        .unwrap()
                        .to_string_lossy()
                        .into_owned();
                    (name, std::fs::read(p).expect("reading the file"))
                })
                .collect();
            let mut times: Vec<Vec<Duration>> = vec![Vec::new(); files.len()];
            for _ in 0..rounds {
                for (index, (_, file)) in files.iter().enumerate() {
                    let clock = Instant::now();
                    let image = black_box(PeImage::load(file).expect("loads"));
                    times[index].push(clock.elapsed());
                    drop(image);
                }
            }
            for ((name, _), mut t) in files.iter().zip(times) {
                t.sort();
                println!(
                    "{name:<16} fastest {:>8.3} ms  median {:>8.3} ms  ({rounds} rounds)",
                    t[0].as_secs_f64() * 1000.0,
                    t[t.len() / 2].as_secs_f64() * 1000.0
                );
            }
        }
        "survey" => survey(&args[1..]),
        "moved" => {
            // Task FUZZ-F1 fix round 2, C1: the load of an image moved away
            // from its preferred base, and what its storage holds.
            let path = PathBuf::from(&args[1]);
            let file = std::fs::read(&path).expect("reading the file");
            let (result, cost) = measure(|| moved(&file));
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            let outcome = match &result {
                Ok(image) => format!(
                    "moved: {} runs, {} patches, {} relocation sites",
                    image.image().run_count(),
                    image.image().patch_count(),
                    image.relocations().len()
                ),
                Err(error) => format!("refused: {error}"),
            };
            println!("{}", line(&format!("{name} moved"), &outcome, &cost));
        }
        "strings" | "strings-moved" => {
            // Task FUZZ-F1 fix round 1: a whole-image strings scan (ASCII
            // runs of four or more) through `ByteSource::chunks` against the
            // same scan over the flat buffer, `rounds` times interleaved.
            // `strings-moved` scans the image moved away from its preferred
            // base (fix round 2, C1): its relocation sites are patches the
            // chunks carry.
            let rounds: usize = args[1].parse().expect("rounds");
            for path in &args[2..] {
                let file = std::fs::read(path).expect("reading the file");
                let image = if scenario == "strings-moved" {
                    moved(&file).expect("moves")
                } else {
                    PeImage::load(&file).expect("loads")
                };
                let name = Path::new(path)
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                let (mut flat_t, mut chunk_t) = (Vec::new(), Vec::new());
                let (mut flat_n, mut chunk_n) = (0, 0);
                for _ in 0..rounds {
                    // The flat buffer is built outside the clock: the old
                    // image was one, so the old scan paid only the scan.
                    let flat = image.image().to_flat();
                    let clock = Instant::now();
                    flat_n = black_box(strings_in(&flat));
                    flat_t.push(clock.elapsed());
                    drop(flat);
                    let clock = Instant::now();
                    chunk_n = black_box(strings_by_chunks(&image));
                    chunk_t.push(clock.elapsed());
                }
                assert_eq!(flat_n, chunk_n, "{name}: the two scans disagree");
                flat_t.sort();
                chunk_t.sort();
                println!(
                    "{name:<16} {flat_n} strings; flat scan fastest {:>8.3} ms median {:>8.3} ms; chunks fastest {:>8.3} ms median {:>8.3} ms",
                    flat_t[0].as_secs_f64() * 1000.0,
                    flat_t[rounds / 2].as_secs_f64() * 1000.0,
                    chunk_t[0].as_secs_f64() * 1000.0,
                    chunk_t[rounds / 2].as_secs_f64() * 1000.0,
                );
            }
        }
        other => panic!("unknown scenario `{other}`"),
    }
}

fn main() {
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--bench")
        .collect();
    if args.first().map(String::as_str) == Some("--child") {
        child(&args[1..]);
        return;
    }
    let me = std::env::current_exe().expect("this binary's path");
    let run = |scenario: &[&str]| {
        let status = std::process::Command::new(&me)
            .arg("--child")
            .args(scenario)
            .status()
            .expect("starting a child");
        if !status.success() {
            println!("{}: the child failed ({status})", scenario.join(" "));
        }
    };
    if !args.is_empty() {
        let scenario: Vec<&str> = args.iter().map(String::as_str).collect();
        run(&scenario);
        return;
    }
    for scenario in [
        "hostile-load",
        "hostile-bss-load",
        "hostile-mapped",
        "hostile-rtti-memory",
        "hostile-rtti-file",
    ] {
        run(&[scenario]);
    }
    let reals = [
        "C:/Windows/System32/mshtml.dll",
        "C:/Program Files (x86)/Microsoft/EdgeCore/153.0.4234.48/msedge.dll",
        "C:/Windows/System32/kernelbase.dll",
    ];
    for path in reals {
        run(&["real", path]);
    }
}
