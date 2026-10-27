//! Task X86-RECALL C1c part 3: the bytes x86 discovery's retained-bytes
//! ceiling counts are at least what it holds. A counting global allocator
//! sees every live heap byte of this process; the discovery's probe
//! (`rdex::function_map::x86_counted_bytes_probe`) is told, on the building
//! thread, the counted bytes and their peak when discovery starts and at
//! every round boundary. From the start on, what the allocator sees live
//! beyond what it saw then, and its peak, must be at most the counted bytes
//! and the counted peak plus `UNCOUNTED`, the memory statement's constant
//! term (`rdex/src/limits.rs`): what x86 discovery holds without counting it
//! because it does not grow with the input.
//!
//! This replaces the weight tests that compare a weight with its own
//! derivation (C1b's, kept as documentation): here a weight that is too
//! small fails against the allocator, whatever its derivation said.
//!
//! The inputs: every in-tree x86 image, a synthetic one whose discovery
//! holds mostly nodes, and, while they are on this host, a few of its 32-bit
//! system DLLs (only their memory is looked at here).

mod host_files;
mod pe_fixture;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};

use rdex::function_map::{FunctionMap, x86_counted_bytes_probe};
use rdex::pe_image::PeImage;

/// What x86 discovery holds without counting it, as `rdex/src/limits.rs`
/// states it (`X86_UNCOUNTED_BYTES`): the transient copies of one scope
/// table's or FuncInfo's records, the IAT intervals, the walk stack kept
/// between walks, hash tables under 32 buckets and vectors under their
/// first growth.
const UNCOUNTED: u64 = 24 << 20;

/// Live heap bytes, and their peak since the last reset.
static LIVE: AtomicU64 = AtomicU64::new(0);
static PEAK: AtomicU64 = AtomicU64::new(0);

struct Counting;

fn grew(live: u64) {
    PEAK.fetch_max(live, Ordering::Relaxed);
}

// SAFETY: every method forwards to `System` with the same arguments and
// returns what it returns; the counters are atomics and allocate nothing.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract for `alloc`, passed on.
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            let size = layout.size() as u64;
            grew(LIVE.fetch_add(size, Ordering::Relaxed) + size);
        }
        p
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as `alloc`.
        let p = unsafe { System.alloc_zeroed(layout) };
        if !p.is_null() {
            let size = layout.size() as u64;
            grew(LIVE.fetch_add(size, Ordering::Relaxed) + size);
        }
        p
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller's contract for `dealloc`, passed on.
        unsafe { System.dealloc(ptr, layout) };
        LIVE.fetch_sub(layout.size() as u64, Ordering::Relaxed);
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // The old block and the new one are both held while it copies.
        grew(LIVE.load(Ordering::Relaxed) + new_size as u64);
        // SAFETY: the caller's contract for `realloc`, passed on.
        let p = unsafe { System.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            LIVE.fetch_add(new_size as u64, Ordering::Relaxed);
            LIVE.fetch_sub(layout.size() as u64, Ordering::Relaxed);
        }
        p
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// The live bytes when discovery started.
static BASE: AtomicU64 = AtomicU64::new(0);
static STARTED: AtomicBool = AtomicBool::new(false);
/// Boundaries seen, and the most the live bytes and their peak exceeded
/// the counted bytes and their peak (negative: fell short of them).
static BOUNDARIES: AtomicU64 = AtomicU64::new(0);
static LIVE_OVER: AtomicI64 = AtomicI64::new(i64::MIN);
static PEAK_OVER: AtomicI64 = AtomicI64::new(i64::MIN);
static COUNTED_PEAK: AtomicU64 = AtomicU64::new(0);
/// At the last boundary: the live bytes, and the count by kind.
static LAST_LIVE: AtomicU64 = AtomicU64::new(0);
static LAST_KINDS: [AtomicU64; 10] = [const { AtomicU64::new(0) }; 10];

fn probe(held: u64, peak: u64, kinds: &[u64]) {
    if !STARTED.swap(true, Ordering::Relaxed) {
        let live = LIVE.load(Ordering::Relaxed);
        BASE.store(live, Ordering::Relaxed);
        PEAK.store(live, Ordering::Relaxed);
        return;
    }
    let base = BASE.load(Ordering::Relaxed);
    let live = LIVE.load(Ordering::Relaxed).saturating_sub(base);
    let live_peak = PEAK.load(Ordering::Relaxed).saturating_sub(base);
    BOUNDARIES.fetch_add(1, Ordering::Relaxed);
    LIVE_OVER.fetch_max(live as i64 - held as i64, Ordering::Relaxed);
    PEAK_OVER.fetch_max(live_peak as i64 - peak as i64, Ordering::Relaxed);
    COUNTED_PEAK.fetch_max(peak, Ordering::Relaxed);
    LAST_LIVE.store(live, Ordering::Relaxed);
    for (last, &kind) in LAST_KINDS.iter().zip(kinds) {
        last.store(kind, Ordering::Relaxed);
    }
}

/// One build at a time: the counters are the process's.
static ONE: Mutex<()> = Mutex::new(());

/// Build `bytes`' map under the probe; the boundaries seen, the most live
/// bytes over the counted ones, the most peak over the counted peak, and
/// the counted peak.
fn measure(bytes: &[u8]) -> (u64, i64, i64, u64) {
    let _one = ONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let image = PeImage::load(bytes).expect("an in-tree or system PE32");
    STARTED.store(false, Ordering::Relaxed);
    BOUNDARIES.store(0, Ordering::Relaxed);
    LIVE_OVER.store(i64::MIN, Ordering::Relaxed);
    PEAK_OVER.store(i64::MIN, Ordering::Relaxed);
    COUNTED_PEAK.store(0, Ordering::Relaxed);
    x86_counted_bytes_probe(Some(probe));
    let map = FunctionMap::of(&image, None);
    x86_counted_bytes_probe(None);
    FUNCTIONS.store(map.functions().len() as u64, Ordering::Relaxed);
    drop(map);
    (
        BOUNDARIES.load(Ordering::Relaxed),
        LIVE_OVER.load(Ordering::Relaxed),
        PEAK_OVER.load(Ordering::Relaxed),
        COUNTED_PEAK.load(Ordering::Relaxed),
    )
}

/// The functions of the last map `measure` built.
static FUNCTIONS: AtomicU64 = AtomicU64::new(0);

/// The synthetic image's uncounted allowance: it has no scope table, no
/// FuncInfo and no import, and its walks are of at most 501 instructions,
/// so of `UNCOUNTED`'s terms only the small tables and vectors are left.
/// At `UNCOUNTED` itself a node weight would have to fall below about 10
/// bytes to show (measured: a weight of 0 exceeds it by 0.98 MB); at this
/// one, below what a node holds at the peak.
const SYNTHETIC_UNCOUNTED: u64 = 1 << 20;

/// Measure `bytes` and hold what x86 discovery held to what it counted,
/// beyond `allowed` bytes held uncounted.
fn check(name: &str, bytes: &[u8], allowed: u64) {
    let (boundaries, live_over, peak_over, counted) = measure(bytes);
    let kinds: Vec<u64> = LAST_KINDS
        .iter()
        .map(|k| k.load(Ordering::Relaxed))
        .collect();
    println!(
        "{name}: {boundaries} boundaries, {} functions, counted peak {counted}, live over counted {live_over}, peak over counted peak {peak_over}, uncounted allowance {allowed}; at the last boundary live {} and by kind {kinds:?}",
        FUNCTIONS.load(Ordering::Relaxed),
        LAST_LIVE.load(Ordering::Relaxed)
    );
    assert!(boundaries >= 2, "{name}: a start and a round");
    assert!(
        live_over <= allowed as i64,
        "{name}: at a round boundary x86 discovery held {live_over} bytes more than it counted, beyond the {allowed} allowed uncounted"
    );
    assert!(
        peak_over <= allowed as i64,
        "{name}: x86 discovery's live peak exceeded its counted peak by {peak_over} bytes, beyond the {allowed} allowed uncounted"
    );
}

const REPO: &[&str] = &[
    "tests/class_witness/bin/exports-x86-gr-o2.bin",
    "tests/class_witness/bin/exports-x86-nogr-o2.bin",
    "tests/class_witness/bin/exports-x86-nogr-od.bin",
    "tests/class_witness/bin/globals-x86-nogr-o2-md.bin",
    "tests/class_witness/bin/witness-x86-gr-o2.bin",
    "tests/class_witness/bin/witness-x86-nogr-o2.bin",
    "tests/class_witness/bin/witness-x86-nogr-od.bin",
];
const SYSWOW64: &[&str] = &["kernel32.dll", "user32.dll", "msvcrt.dll", "shlwapi.dll"];

/// The synthetic image's shape: its entry calls `MIDS` functions, each of
/// which calls `LEAVES` functions of its own.
const MIDS: u32 = 200;
const LEAVES: u32 = 500;

fn put(text: &mut [u8], at: u32, bytes: &[u8]) {
    let at = (at - pe_fixture::TEXT_RVA) as usize;
    text[at..at + bytes.len()].copy_from_slice(bytes);
}

fn call(text: &mut [u8], at: u32, target: u32) {
    put(text, at, &[0xe8]);
    put(text, at + 1, &target.wrapping_sub(at + 5).to_le_bytes());
}

/// A PE32 whose discovery holds mostly nodes: `MIDS * LEAVES` leaves
/// (`xor eax, eax; ret`, 16 bytes apart), each a node of one short body, so
/// that a node weight below what a node holds shows here, where the other
/// kinds' margins on a real image cover it. The entry's first instruction
/// carries the one relocation site x86 discovery needs to run.
fn many_nodes() -> Vec<u8> {
    use pe_fixture::{
        DIRECTORY_BASERELOC, Fixture, IMAGE_REL_BASED_HIGHLOW, IMAGE_SCN_CNT_INITIALIZED_DATA,
        IMAGE_SCN_MEM_READ, PREFERRED_BASE_32, Section, TEXT_RVA,
    };
    const MID_RVA: u32 = TEXT_RVA + 0x1000;
    const MID_STRIDE: u32 = 0x1000;
    const LEAF_RVA: u32 = MID_RVA + MIDS * MID_STRIDE;
    let end = LEAF_RVA + MIDS * LEAVES * 16;
    let mut text = vec![0xcc_u8; (end - TEXT_RVA) as usize];
    let entry = PREFERRED_BASE_32 as u32 + TEXT_RVA;
    put(&mut text, TEXT_RVA, &[0xb8]);
    put(&mut text, TEXT_RVA + 1, &entry.to_le_bytes());
    for mid in 0..MIDS {
        let at = MID_RVA + mid * MID_STRIDE;
        call(&mut text, TEXT_RVA + 5 + 5 * mid, at);
        for leaf in 0..LEAVES {
            let target = LEAF_RVA + (mid * LEAVES + leaf) * 16;
            call(&mut text, at + 5 * leaf, target);
            put(&mut text, target, &[0x31, 0xc0, 0xc3]);
        }
        put(&mut text, at + 5 * LEAVES, &[0xc3]);
    }
    put(&mut text, TEXT_RVA + 5 + 5 * MIDS, &[0xc3]);
    let reloc_rva = end.next_multiple_of(0x1000);
    let mut block = TEXT_RVA.to_le_bytes().to_vec();
    block.extend(12u32.to_le_bytes());
    block.extend(((IMAGE_REL_BASED_HIGHLOW << 12) | 1).to_le_bytes());
    block.extend(0u16.to_le_bytes());
    Fixture {
        entry_point: TEXT_RVA,
        size_of_image: reloc_rva + 0x1000,
        ..Fixture::x86()
    }
    .section(Section::text(text))
    .section(Section::new(
        ".reloc",
        reloc_rva,
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        block,
    ))
    .directory(DIRECTORY_BASERELOC, reloc_rva, 12)
    .build()
}

#[test]
fn the_counted_bytes_cover_what_x86_discovery_holds() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let windows = std::env::var_os("SystemRoot")
        .map_or_else(|| std::path::PathBuf::from(r"C:\Windows"), Into::into);
    let mut inputs: Vec<(String, std::path::PathBuf)> = REPO
        .iter()
        .map(|path| (format!("repo:{path}"), root.join(path)))
        .collect();
    inputs.extend(SYSWOW64.iter().map(|file| {
        (
            format!("syswow64:{file}"),
            windows.join("SysWOW64").join(file),
        )
    }));
    // Any further inputs a caller names, one path per line of the file
    // RDEX_X86_COUNTED_INPUTS names (a development row, say).
    if let Some(list) = std::env::var_os("RDEX_X86_COUNTED_INPUTS") {
        let list = std::fs::read_to_string(&list).expect("the inputs list is readable");
        inputs.extend(
            list.lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| (format!("listed:{}", l.trim()), l.trim().into())),
        );
    }
    let mut measured = 0;
    for (name, path) in &inputs {
        let bytes = match host_files::read(path) {
            Ok(bytes) => bytes,
            Err(failure) if failure.is_absent() && !name.starts_with("repo:") => {
                println!("{name}: absent on this host");
                continue;
            }
            Err(failure) => panic!("{name}: {failure}"),
        };
        check(name, &bytes, UNCOUNTED);
        measured += 1;
    }
    assert!(measured >= REPO.len(), "every in-tree input is measured");
    check("synthetic:many-nodes", &many_nodes(), SYNTHETIC_UNCOUNTED);
    assert!(
        FUNCTIONS.load(Ordering::Relaxed) > u64::from(MIDS * LEAVES),
        "the synthetic image's leaves are functions"
    );
}
