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
//! small fails against the allocator, whatever its derivation said, on an
//! input where its kind is most of what discovery holds.
//!
//! What it does not establish (C1d part 3):
//! - **Admission order.** It compares sizes, not the order of an admission
//!   and the allocation it admits: a structure made a moment before it is
//!   admitted, and admitted at once, holds the same bytes at every boundary
//!   and at the peak. That order is pinned by tests in the crate that watch
//!   the event itself (`the_relocation_read_is_admitted_before_it_is_made`).
//! - **Every instant.** It compares the live bytes with the counted ones at
//!   the boundaries (discovery's start, the relocation facts made, the
//!   metadata scan done, every round), and each interval's live peak with
//!   that interval's counted peak (C1d), not with the count of the same
//!   instant: inside an interval, a shortfall at one instant is covered by
//!   a larger count at another.
//! - **One kind alone, on a real input.** The sums are compared, so one
//!   kind's surplus covers another's shortfall. Each synthetic input below
//!   is made so that one kind is most of what discovery holds, with an
//!   allowance of 1 MiB: there a halved weight of that kind goes red. A
//!   kind's weight is held to the allocator only on the input that makes
//!   it dominant.
//!
//! - **The node weight's margin** (C1d2). The node weight charges its kept
//!   lists at twice their elements and its phases as disjoint in time, so
//!   on a node-dominated input it stays far above what is live, and the
//!   allocator check alone could not see it halved. There the nodes are
//!   also held to the margin the weight's derivation states, 1.5 times the
//!   live bytes the other kinds leave uncovered (`check_node_margin`), at
//!   the round boundaries.
//!
//! - **A slow reaper, unless it is asked for.** A build with no probe frees
//!   inline. `a_stalled_reaper_leaves_nothing_off_the_count` is the one
//!   that builds with a probe and holds the reaper back, so what the count
//!   let go of and the reaper has not freed shows in the live bytes.
//!   `a_cancel_in_a_wait_ends_allocation` holds it back through a cancel, and
//!   `a_cancel_in_a_cut_sync_s_release_ends_allocation` through one in a
//!   locally cut sync's release. No input here replays with an index past the
//!   reaper's line, so a wait in a replay's release is held by the crate's
//!   `a_cancel_in_a_replay_s_release_leaves_by_the_round_s_exit`: a staged
//!   state through the real round loop, on the counts, not the allocator.
//!
//! The inputs: every in-tree x86 image; while they are on this host, a few
//! of its 32-bit system DLLs (only their memory is looked at here; an
//! absent one is a skip, and a failure under
//! `RDEX_REQUIRE_X86_COUNTED_BYTES_HOST=1`, which the gate sets); and
//! seven synthetic images, each dominated by one kind: nodes walked (calls
//! to many leaves), the same with six containment cycles beside the leaves
//! (so the selection runs the full pass over every node), nodes alone
//! (calls to jump thunks, never walked) at two counts, one just past a
//! doubling of every list a node keeps, the decode cache (one long
//! straight-line body), the containment index (many owners sharing one run
//! of instructions) and the EH caches (many anchoring pushes).

mod host_files;
mod pe_fixture;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rdex::ParsedImage;
use rdex::function_map::{FunctionMap, FunctionMapOptions, x86_counted_bytes_probe};
use rdex::pe_image::PeImage;
use rdex::pe_imports::PeImport;

/// What x86 discovery holds without counting it, as `rdex/src/limits.rs`
/// states it (`X86_UNCOUNTED_BYTES`): the bounded export address read,
/// the count-only import walk's string page,
/// the targets of one FuncInfo handed to a walk step,
/// the chain arena's slack, the walk stack kept between walks, the R9
/// journal's reused lists beyond their charged room, hash tables
/// under 32 buckets and vectors under their first growth.
const UNCOUNTED: u64 = 4 << 20;

/// Live heap bytes, and their peak since the last reset.
static LIVE: AtomicU64 = AtomicU64::new(0);
static PEAK: AtomicU64 = AtomicU64::new(0);
static ALLOCATED: AtomicU64 = AtomicU64::new(0);
static ALLOCATED_BASE: AtomicU64 = AtomicU64::new(0);
static LAST_ALLOCATED: AtomicU64 = AtomicU64::new(0);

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
            ALLOCATED.fetch_add(size, Ordering::Relaxed);
            grew(LIVE.fetch_add(size, Ordering::Relaxed) + size);
        }
        p
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as `alloc`.
        let p = unsafe { System.alloc_zeroed(layout) };
        if !p.is_null() {
            let size = layout.size() as u64;
            ALLOCATED.fetch_add(size, Ordering::Relaxed);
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
            ALLOCATED.fetch_add(new_size as u64, Ordering::Relaxed);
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
static LAST_KINDS: [AtomicU64; 12] = [const { AtomicU64::new(0) }; 12];
/// The live peak over the run.
static LIVE_PEAK: AtomicU64 = AtomicU64::new(0);
/// The most, over the round boundaries, that the node weight's stated
/// margin was short (C1d2): the nodes' share of what is live, taken as all
/// the live bytes the other kinds' counts do not cover, times
/// `NODE_MARGIN`, less what the nodes are counted at.
static NODE_MARGIN_SHORT: AtomicI64 = AtomicI64::new(i64::MIN);
/// The node weight's stated margin over the measured figure (C1d part 2,
/// `function_map/x86.rs`): at least 1.5 times it, as halves.
const NODE_MARGIN_HALVES: i64 = 3;
/// The index of `nodes` in [`KINDS`].
const NODES: usize = 6;

/// The probe: `held` counted now, `peak` the counted peak since the last
/// boundary (C1d part 3), `kinds` the count by kind. The live peak is read,
/// and restarted, per interval too, so each interval's live peak is held to
/// that interval's counted peak, never to a larger count made elsewhere in
/// the run.
fn probe(held: u64, peak: u64, kinds: &[u64]) {
    let now = LIVE.load(Ordering::Relaxed);
    if !STARTED.swap(true, Ordering::Relaxed) {
        BASE.store(now, Ordering::Relaxed);
        PEAK.store(now, Ordering::Relaxed);
        ALLOCATED_BASE.store(ALLOCATED.load(Ordering::Relaxed), Ordering::Relaxed);
        return;
    }
    LAST_ALLOCATED.store(
        ALLOCATED.load(Ordering::Relaxed) - ALLOCATED_BASE.load(Ordering::Relaxed),
        Ordering::Relaxed,
    );
    let base = BASE.load(Ordering::Relaxed);
    let live = now.saturating_sub(base);
    let live_peak = PEAK.swap(now, Ordering::Relaxed).saturating_sub(base);
    BOUNDARIES.fetch_add(1, Ordering::Relaxed);
    LIVE_OVER.fetch_max(live as i64 - held as i64, Ordering::Relaxed);
    PEAK_OVER.fetch_max(live_peak as i64 - peak as i64, Ordering::Relaxed);
    COUNTED_PEAK.fetch_max(peak, Ordering::Relaxed);
    LIVE_PEAK.fetch_max(live_peak, Ordering::Relaxed);
    LAST_LIVE.store(live, Ordering::Relaxed);
    let nodes = kinds.get(NODES).copied().unwrap_or(0) as i64;
    let others = held as i64 - nodes;
    NODE_MARGIN_SHORT.fetch_max(
        (NODE_MARGIN_HALVES * (live as i64 - others) - 2 * nodes) / 2,
        Ordering::Relaxed,
    );
    for (last, &kind) in LAST_KINDS.iter().zip(kinds) {
        last.store(kind, Ordering::Relaxed);
    }
}

/// One test at a time, from its first allocation to its last: the counters
/// are the process's, so a test building its input on another thread would
/// be seen as discovery's.
static ONE: Mutex<()> = Mutex::new(());
fn alone() -> std::sync::MutexGuard<'static, ()> {
    ONE.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Build `bytes`' map under the probe (the caller holds [`alone`]); the
/// boundaries seen, the most live bytes over the counted ones, the most
/// peak over the counted peak, and the counted peak.
fn measure(bytes: &[u8], build: fn(&PeImage) -> FunctionMap) -> (u64, i64, i64, u64) {
    let image = PeImage::load(bytes).expect("an in-tree, synthetic or system PE32");
    STARTED.store(false, Ordering::Relaxed);
    BOUNDARIES.store(0, Ordering::Relaxed);
    LIVE_OVER.store(i64::MIN, Ordering::Relaxed);
    PEAK_OVER.store(i64::MIN, Ordering::Relaxed);
    COUNTED_PEAK.store(0, Ordering::Relaxed);
    LIVE_PEAK.store(0, Ordering::Relaxed);
    NODE_MARGIN_SHORT.store(i64::MIN, Ordering::Relaxed);
    x86_counted_bytes_probe(Some(probe));
    let map = build(&image);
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

/// A synthetic image's uncounted allowance: none has a scope table that
/// reads, a FuncInfo or an import, and their walk stacks stay small, so of
/// `UNCOUNTED`'s terms only the small tables and vectors are left. At
/// `UNCOUNTED` itself a weight would have to be far below what its kind
/// holds to show; at this one, a halved weight of the dominant kind shows.
const SYNTHETIC_UNCOUNTED: u64 = 1 << 20;

/// The counted kinds, in `Held`'s order (`function_map/x86.rs`).
const KINDS: [&str; 12] = [
    "decode",
    "bodies",
    "walk",
    "proposals",
    "relations",
    "dispatch",
    "nodes",
    "relocations",
    "selection",
    "components",
    "sources",
    "source rollback",
];

/// Measure `bytes` and hold what x86 discovery held to what it counted,
/// beyond `allowed` bytes held uncounted; the counts by kind at the last
/// boundary.
fn check(name: &str, bytes: &[u8], allowed: u64) -> [u64; 12] {
    check_built(name, bytes, allowed, |image| FunctionMap::of(image, None))
}

/// [`check`], the map built by `build`.
fn check_built(
    name: &str,
    bytes: &[u8],
    allowed: u64,
    build: fn(&PeImage) -> FunctionMap,
) -> [u64; 12] {
    let (boundaries, live_over, peak_over, counted) = measure(bytes, build);
    let kinds: [u64; 12] = std::array::from_fn(|k| LAST_KINDS[k].load(Ordering::Relaxed));
    println!(
        "{name}: {boundaries} boundaries, {} functions, counted peak {counted}, live peak {}, live over counted {live_over}, peak over counted peak {peak_over}, uncounted allowance {allowed}; at the last boundary live {} and by kind {kinds:?}",
        FUNCTIONS.load(Ordering::Relaxed),
        LIVE_PEAK.load(Ordering::Relaxed),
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
    kinds
}

/// [`check`] a synthetic image with the synthetic allowance, and require
/// that `kind` is the largest counted kind at its last boundary: the kind
/// whose weight this input holds to the allocator.
fn check_dominated(name: &str, bytes: &[u8], kind: &str) {
    let kinds = check(name, bytes, SYNTHETIC_UNCOUNTED);
    let (largest, _) = kinds
        .iter()
        .enumerate()
        .max_by_key(|&(_, &bytes)| bytes)
        .expect("twelve kinds");
    assert_eq!(
        KINDS[largest], kind,
        "{name}: {kind} is not the largest counted kind ({kinds:?})"
    );
}

/// After [`check_dominated`] on a node-dominated input: the node weight
/// keeps its stated margin (C1d2). At every round boundary the nodes are
/// counted at least 1.5 times the live bytes the other kinds' counts leave
/// uncovered (all of which this charges to the nodes), within the
/// synthetic allowance. The allocator check alone holds the weight only to
/// what is live; this holds it to the margin its derivation states, so a
/// weight cut by half goes red here where the live bytes cannot see it.
fn check_node_margin(name: &str) {
    let short = NODE_MARGIN_SHORT.load(Ordering::Relaxed);
    println!("{name}: node margin short by {short} bytes at most");
    assert!(
        short <= SYNTHETIC_UNCOUNTED as i64,
        "{name}: the nodes are counted {short} bytes under 1.5 times the live bytes the other kinds leave uncovered, beyond the {SYNTHETIC_UNCOUNTED} allowed"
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

/// The gate's strict variable for the host inputs: set, an absent
/// [`SYSWOW64`] DLL (or an absent file `RDEX_X86_COUNTED_INPUTS` lists) is
/// a failure naming it rather than a skip.
const STRICT: &str = "RDEX_REQUIRE_X86_COUNTED_BYTES_HOST";

/// The many-nodes image's shape: its entry calls `MIDS` functions, each of
/// which calls `LEAVES` functions of its own.
const MIDS: u32 = 200;
const LEAVES: u32 = 500;

fn put(text: &mut [u8], at: u32, bytes: &[u8]) {
    let at = (at - pe_fixture::TEXT_RVA) as usize;
    text[at..at + bytes.len()].copy_from_slice(bytes);
}

/// A `call rel32` (`0xe8`) or `jmp rel32` (`0xe9`) at `at` to `target`.
fn branch(text: &mut [u8], opcode: u8, at: u32, target: u32) {
    put(text, at, &[opcode]);
    put(text, at + 1, &target.wrapping_sub(at + 5).to_le_bytes());
}

fn call(text: &mut [u8], at: u32, target: u32) {
    branch(text, 0xe8, at, target);
}

/// A PE32 whose discovery holds mostly nodes: `MIDS * LEAVES` leaves
/// (`xor eax, eax; ret`, 16 bytes apart), each a node of one short body, so
/// that a node weight below what a node holds shows here, where the other
/// kinds' margins on a real image cover it. The entry's first instruction
/// carries the one relocation site x86 discovery needs to run.
fn many_nodes() -> Vec<u8> {
    many_nodes_with(0)
}

/// [`many_nodes`] with `cycles` more pairs called by the last mid, each two
/// functions one byte apart whose bodies hold each other's start
/// (`nop; nop; jz -4; ret`, called at its first and its second byte): a
/// containment cycle of two. Past five cycles the sparse components cache
/// leaves the selection to the full containment pass (`components.rs`),
/// which then runs over every live node: the node weight's `select` phase,
/// with nodes still most of what discovery holds (C1d2).
fn many_nodes_with(cycles: u32) -> Vec<u8> {
    use pe_fixture::{
        DIRECTORY_BASERELOC, Fixture, IMAGE_REL_BASED_HIGHLOW, IMAGE_SCN_CNT_INITIALIZED_DATA,
        IMAGE_SCN_MEM_READ, PREFERRED_BASE_32, Section, TEXT_RVA,
    };
    const MID_RVA: u32 = TEXT_RVA + 0x1000;
    const MID_STRIDE: u32 = 0x1000;
    const LEAF_RVA: u32 = MID_RVA + MIDS * MID_STRIDE;
    let pairs = LEAF_RVA + MIDS * LEAVES * 16;
    let end = pairs + cycles * 16;
    let mut text = vec![0xcc_u8; (end - TEXT_RVA) as usize];
    // The last mid calls the pairs after its leaves: they are proposed in
    // the round the leaves are, so the selection that meets the cycles has
    // every leaf live.
    let last = MID_RVA + (MIDS - 1) * MID_STRIDE + 5 * LEAVES;
    for n in 0..cycles {
        let at = pairs + 16 * n;
        put(&mut text, at, &[0x90, 0x90, 0x74, 0xfc, 0xc3]);
        call(&mut text, last + 10 * n, at);
        call(&mut text, last + 10 * n + 5, at + 1);
    }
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
        let pair_calls = if mid == MIDS - 1 { 2 * cycles } else { 0 };
        put(&mut text, at + 5 * (LEAVES + pair_calls), &[0xc3]);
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

/// A PE32 of `text` at `TEXT_RVA` (its entry there), `rdata` in a
/// read-only section after it, and a relocation directory of the HIGHLOW
/// `sites`, in blocks of one page each (C1d part 2).
fn image(text: Vec<u8>, rdata: &[u8], sites: &[u32]) -> Vec<u8> {
    use pe_fixture::{
        DIRECTORY_BASERELOC, Fixture, IMAGE_REL_BASED_HIGHLOW, IMAGE_SCN_CNT_INITIALIZED_DATA,
        IMAGE_SCN_MEM_READ, Section, TEXT_RVA,
    };
    let rdata_rva = (TEXT_RVA + text.len() as u32).next_multiple_of(0x1000);
    let reloc_rva = (rdata_rva + rdata.len().max(1) as u32).next_multiple_of(0x1000);
    let mut blocks = Vec::new();
    let mut sites = sites.to_vec();
    sites.sort_unstable();
    for page in sites.chunk_by(|a, b| a & !0xfff == b & !0xfff) {
        let entries = page.len().next_multiple_of(2);
        blocks.extend((page[0] & !0xfff).to_le_bytes());
        blocks.extend((8 + 2 * entries as u32).to_le_bytes());
        for &site in page {
            blocks.extend(((IMAGE_REL_BASED_HIGHLOW << 12) | (site & 0xfff) as u16).to_le_bytes());
        }
        if page.len() % 2 == 1 {
            blocks.extend(0u16.to_le_bytes());
        }
    }
    let size = blocks.len() as u32;
    Fixture {
        entry_point: TEXT_RVA,
        size_of_image: (reloc_rva + size).next_multiple_of(0x1000),
        ..Fixture::x86()
    }
    .section(Section::text(text))
    .section(Section::new(
        ".rdata",
        rdata_rva,
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        if rdata.is_empty() {
            vec![0]
        } else {
            rdata.to_vec()
        },
    ))
    .section(Section::new(
        ".reloc",
        reloc_rva,
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        blocks,
    ))
    .directory(DIRECTORY_BASERELOC, reloc_rva, size)
    .build()
}

/// `mov eax, imm32` at `TEXT_RVA` naming the entry's own address: the one
/// relocation site a synthetic image needs for x86 discovery to run.
fn anchor_entry(text: &mut [u8]) -> u32 {
    use pe_fixture::{PREFERRED_BASE_32, TEXT_RVA};
    put(text, TEXT_RVA, &[0xb8]);
    put(
        text,
        TEXT_RVA + 1,
        &(PREFERRED_BASE_32 as u32 + TEXT_RVA).to_le_bytes(),
    );
    TEXT_RVA + 1
}

/// Nodes alone (C1d part 2): the entry calls `THUNKS` distinct `jmp rel32`
/// thunks. Each target is a node, refused as a jump thunk (R3) before any
/// proposal is stored and never walked, so it holds a node and two decode
/// entries; the entry's body holds a call instruction for it. Every other
/// kind is a small share.
const THUNKS: u32 = 100_000;
/// C1d2: just past a power of two, so every list kept per node has just
/// doubled and holds twice its elements, the worst the node weight's kept
/// term (`vec_kept`) charges for.
const THUNKS_PAST_DOUBLING: u32 = (1 << 17) + 64;
fn many_thunks() -> Vec<u8> {
    many_thunks_of(THUNKS)
}
fn many_thunks_of(count: u32) -> Vec<u8> {
    use pe_fixture::TEXT_RVA;
    let calls = TEXT_RVA + 5;
    let ret = calls + 5 * count;
    let thunks = (ret + 1).next_multiple_of(16);
    let end = thunks + 5 * count;
    let mut text = vec![0xcc_u8; (end - TEXT_RVA) as usize];
    let site = anchor_entry(&mut text);
    for n in 0..count {
        call(&mut text, calls + 5 * n, thunks + 5 * n);
        branch(&mut text, 0xe9, thunks + 5 * n, ret);
    }
    put(&mut text, ret, &[0xc3]);
    image(text, &[], &[site])
}

/// The decode cache (C1d part 2): one straight-line body of `STRAIGHT`
/// one-byte instructions (`inc eax` and `dec eax` in turn), a node and an
/// entry each.
const STRAIGHT: u32 = 900_000;
fn straight_line() -> Vec<u8> {
    use pe_fixture::TEXT_RVA;
    let mut text = vec![0xcc_u8; 5 + STRAIGHT as usize + 1];
    let site = anchor_entry(&mut text);
    for n in 0..STRAIGHT {
        put(
            &mut text,
            TEXT_RVA + 5 + n,
            &[if n % 2 == 0 { 0x40 } else { 0x48 }],
        );
    }
    put(&mut text, TEXT_RVA + 5 + STRAIGHT, &[0xc3]);
    image(text, &[], &[site])
}

/// The containment index (C1d part 2): the entry calls `OWNERS` targets
/// `RUN / OWNERS` bytes apart in one run of `RUN` one-byte instructions
/// ending in `ret`, so each owner's body is a suffix of the run, sharing its
/// strong instructions with every owner before it: about `OWNERS * RUN / 2`
/// chain rows. `PADDING` bytes of `int3` raise the image's decode budget,
/// which the relation-entry and visit limits follow, above what that needs.
const OWNERS: u32 = 500;
const RUN: u32 = 4000;
const PADDING: u32 = 8 << 20;
fn shared_run() -> Vec<u8> {
    use pe_fixture::TEXT_RVA;
    let run = (TEXT_RVA + 5 + 5 * OWNERS + 1).next_multiple_of(16);
    let mut text = vec![0xcc_u8; (run + RUN + 1 - TEXT_RVA + PADDING) as usize];
    let site = anchor_entry(&mut text);
    for n in 0..OWNERS {
        call(&mut text, TEXT_RVA + 5 + 5 * n, run + n * (RUN / OWNERS));
    }
    put(&mut text, TEXT_RVA + 5 + 5 * OWNERS, &[0xc3]);
    for n in 0..RUN {
        put(&mut text, run + n, &[if n % 2 == 0 { 0x40 } else { 0x48 }]);
    }
    put(&mut text, run + RUN, &[0xc3]);
    image(text, &[], &[site])
}

/// The EH caches (C1d part 2): after the entry's `ret`, `ANCHORS`
/// `push imm32` instructions whose relocated immediates all name one table
/// in a read-only section: the metadata scan records a scope anchor for
/// each. Just past 2^18, so the anchor lists' last doubling, their most
/// at once, comes near the scan's end and its count.
const ANCHORS: u32 = 270_000;
fn many_anchors() -> Vec<u8> {
    use pe_fixture::{PREFERRED_BASE_32, TEXT_RVA};
    let pushes = TEXT_RVA + 1;
    let mut text = vec![0xcc_u8; (1 + 5 * ANCHORS) as usize];
    put(&mut text, TEXT_RVA, &[0xc3]);
    let table_rva = (TEXT_RVA + text.len() as u32).next_multiple_of(0x1000);
    let table = PREFERRED_BASE_32 as u32 + table_rva;
    let mut sites = Vec::with_capacity(ANCHORS as usize);
    for n in 0..ANCHORS {
        let at = pushes + 5 * n;
        put(&mut text, at, &[0x68]);
        put(&mut text, at + 1, &table.to_le_bytes());
        sites.push(at + 1);
    }
    image(text, &[0; 64], &sites)
}

#[test]
fn the_counted_bytes_cover_what_x86_discovery_holds() {
    let _alone = alone();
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
    let mut absent = Vec::new();
    for (name, path) in &inputs {
        let bytes = match host_files::read(path) {
            Ok(bytes) => bytes,
            Err(failure) if failure.is_absent() && !name.starts_with("repo:") => {
                println!("{name}: absent on this host");
                absent.push(name.as_str());
                continue;
            }
            Err(failure) => panic!("{name}: {failure}"),
        };
        check(name, &bytes, UNCOUNTED);
        measured += 1;
    }
    // Adversarial review Low 4: an absent host input is a skip, and under
    // the gate's strict variable a failure naming it, so the comparison
    // cannot lose its real DLLs and stay green.
    if std::env::var(STRICT).as_deref() == Ok("1") {
        assert!(
            absent.is_empty(),
            "{STRICT}=1, but {} host input(s) are absent, so x86 discovery's counted bytes were not compared with the allocator on them: {}",
            absent.len(),
            absent.join(", ")
        );
    }
    assert!(measured >= REPO.len(), "every in-tree input is measured");
    check_dominated("synthetic:many-nodes", &many_nodes(), "nodes");
    check_node_margin("synthetic:many-nodes");
    assert!(
        FUNCTIONS.load(Ordering::Relaxed) > u64::from(MIDS * LEAVES),
        "the synthetic image's leaves are functions"
    );
}

/// C1d part 2: a node-only input, the nodes' weight held to the allocator
/// where nodes are almost all discovery holds.
#[test]
fn the_node_weight_covers_nodes_alone() {
    let _alone = alone();
    check_dominated("synthetic:node-only", &many_thunks(), "nodes");
    check_node_margin("synthetic:node-only");
    assert!(
        FUNCTIONS.load(Ordering::Relaxed) <= 2,
        "the thunks' targets are refused, not functions"
    );
}

/// C1d2 (opus P3-1): many nodes and a full containment pass over all of
/// them, the input that exercises the node weight's largest phase
/// (`select`). The phases are charged as disjoint in time, kept + growth +
/// the largest phase, not their sum; with nodes most of what discovery
/// holds, the live peak of the round whose selection runs the full pass
/// staying within that round's counted peak (and the 1 MiB allowance) is
/// that disjointness, measured. `six_containment_cycles_leave_the_selection_to_the_full_pass`
/// in the crate pins that six cycles take the full pass.
#[test]
fn the_node_weight_covers_a_full_selection_pass() {
    let _alone = alone();
    check_dominated(
        "synthetic:nodes-selected",
        &many_nodes_with(SELECTION_CYCLES),
        "nodes",
    );
    check_node_margin("synthetic:nodes-selected");
    assert!(
        FUNCTIONS.load(Ordering::Relaxed) > u64::from(MIDS * LEAVES),
        "the synthetic image's leaves are functions"
    );
}
/// The containment cycles that move the selection to the full pass: one
/// more than the sparse cache plans (`components.rs`).
const SELECTION_CYCLES: u32 = 6;

/// C1d2: nodes alone, past a doubling of every list a node keeps: where
/// the kept term's factor of two is reached, not assumed.
#[test]
fn the_node_weight_covers_nodes_alone_past_a_doubling() {
    let _alone = alone();
    check_dominated(
        "synthetic:node-only-doubled",
        &many_thunks_of(THUNKS_PAST_DOUBLING),
        "nodes",
    );
    check_node_margin("synthetic:node-only-doubled");
}

/// C1d part 2: a decode-heavy input, the decode cache's weights held to
/// the allocator.
#[test]
fn the_decode_cache_is_counted_on_a_long_body() {
    let _alone = alone();
    check_dominated("synthetic:decode-heavy", &straight_line(), "decode");
}

/// C1d part 2: a relation-heavy input, the containment index's weights
/// held to the allocator.
#[test]
fn the_containment_index_is_counted_on_shared_instructions() {
    let _alone = alone();
    check_dominated("synthetic:relation-heavy", &shared_run(), "relations");
}

/// The reaper of [`a_stalled_reaper_leaves_nothing_off_the_count`], stopped
/// until this turns true; `None` while it runs.
static STALL: Mutex<Option<Arc<AtomicBool>>> = Mutex::new(None);
/// Asks by a wait on that reaper, as the probe saw them.
static WAITS: AtomicU64 = AtomicU64::new(0);

fn stall_the_reaper() {
    let go = Arc::new(AtomicBool::new(false));
    rdex::cancel::stall_reaper(go.clone());
    *STALL.lock().expect("no test panics holding it") = Some(go);
}

/// The worst reaper that still ends: it frees nothing until the build stops
/// to wait for it, frees all it holds, and stops again.
fn reaper_only_when_waited_for() -> bool {
    let mut stall = STALL.lock().expect("no test panics holding it");
    if rdex::cancel::asked_by_a_wait() {
        WAITS.fetch_add(1, Ordering::Relaxed);
        if let Some(go) = stall.take() {
            go.store(true, Ordering::Release);
        }
    } else if stall.is_none() && rdex::cancel::reaper_backlog() == 0 {
        drop(stall);
        stall_the_reaper();
    }
    false
}

fn built_with_a_probe(image: &PeImage) -> FunctionMap {
    let options = FunctionMapOptions::new().with_cancel(Arc::new(reaper_only_when_waited_for));
    FunctionMap::of_with(image, None, &options).expect("a probe that never cancels")
}

/// Task X86-DUMP-BOUNDS fix round 6, review finding 1: freed later is not
/// freed. Blocks a build with a probe hands to the reaper must stay in the
/// count until they are gone, so with the reaper held back the live bytes are
/// the place to see one that left early. `check_built` holds each interval's
/// live peak to its counted peak at the same allowance as a build that frees
/// inline; the waits say the reaper was in the way, so the pass is not an
/// input that never needed it.
#[test]
fn a_stalled_reaper_leaves_nothing_off_the_count() {
    let _alone = alone();
    let bytes = shared_run();
    WAITS.store(0, Ordering::Relaxed);
    stall_the_reaper();
    let held = std::panic::catch_unwind(|| {
        check_built(
            "synthetic:stalled-reaper",
            &bytes,
            SYNTHETIC_UNCOUNTED,
            built_with_a_probe,
        )
    });
    if let Some(go) = STALL.lock().expect("no test panics holding it").take() {
        go.store(true, Ordering::Release);
    }
    while rdex::cancel::reaper_backlog() > 0 {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    if let Err(panic) = held {
        std::panic::resume_unwind(panic);
    }
    let waits = WAITS.load(Ordering::Relaxed);
    println!("stalled reaper: {waits} asks by a wait");
    assert!(waits > 0, "nothing ever waited for the reaper");
}

/// The wait ask at which [`cancels_in_a_wait`] says true.
static CANCEL_AT: AtomicU64 = AtomicU64::new(0);
/// What the allocator had handed out when it did.
static ALLOCATED_AT_CANCEL: AtomicU64 = AtomicU64::new(0);

/// [`reaper_only_when_waited_for`], ending in a cancel at the wait ask
/// [`CANCEL_AT`], the reaper held back: what that wait waited for stays queued
/// for the rest of the call.
fn cancels_in_a_wait() -> bool {
    let waited = rdex::cancel::asked_by_a_wait();
    if waited && WAITS.load(Ordering::Relaxed) + 1 == CANCEL_AT.load(Ordering::Relaxed) {
        ALLOCATED_AT_CANCEL.store(ALLOCATED.load(Ordering::Relaxed), Ordering::Relaxed);
        return true;
    }
    reaper_only_when_waited_for()
}

/// Let the reaper go, and wait until it has freed all it holds.
fn free_the_reaper() {
    if let Some(go) = STALL.lock().expect("no test panics holding it").take() {
        go.store(true, Ordering::Release);
    }
    while rdex::cancel::reaper_backlog() > 0 {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

/// What the door may still allocate after the cancel: its way out, the
/// output's empty lists, the trace and the diagnostics' text, the graveyard's
/// boxes, and a pass of queries as far as its next ask. No list of the build
/// is among them. Measured: at most 24,128 bytes, at every ask of three shapes.
const AFTER_A_CANCEL: u64 = 32 << 10;

/// Task X86-DUMP-BOUNDS fix round 7, review finding 1: a cancel seen in a wait
/// ends allocation, wherever in a build the wait is. The reaper is held back,
/// so what the wait gave up on is live, and the allocator, not the count, says
/// what came after: at the first wait, the middle one and the last of a
/// build's, the bytes handed out from the cancel to the door's return.
#[test]
fn a_cancel_in_a_wait_ends_allocation() {
    let _alone = alone();
    let bytes = shared_run();
    let image = PeImage::load(&bytes).expect("a synthetic PE32");
    WAITS.store(0, Ordering::Relaxed);
    stall_the_reaper();
    let map = built_with_a_probe(&image);
    free_the_reaper();
    drop(map);
    let waits = WAITS.load(Ordering::Relaxed);
    assert!(waits > 2, "{waits} wait asks: this input does not wait");
    for at in [1, waits / 2, waits] {
        WAITS.store(0, Ordering::Relaxed);
        CANCEL_AT.store(at, Ordering::Relaxed);
        ALLOCATED_AT_CANCEL.store(0, Ordering::Relaxed);
        stall_the_reaper();
        let options = FunctionMapOptions::new().with_cancel(Arc::new(cancels_in_a_wait));
        let answer = FunctionMap::of_with(&image, None, &options);
        let handed_out = ALLOCATED.load(Ordering::Relaxed);
        free_the_reaper();
        let cancelled_at = ALLOCATED_AT_CANCEL.load(Ordering::Relaxed);
        // The asks of a wait can differ from the first run's: a wait's length
        // is the host's. One that came too late to reach `at` is a finished
        // build, and says nothing.
        if cancelled_at == 0 {
            assert!(answer.is_ok());
            println!("wait ask {at} of {waits}: not reached");
            continue;
        }
        assert!(answer.is_err(), "a cancelled build returned a map");
        let after = handed_out - cancelled_at;
        println!("wait ask {at} of {waits}: {after} bytes handed out after the cancel");
        assert!(
            after <= AFTER_A_CANCEL,
            "{after} bytes handed out after a cancel at wait ask {at} of {waits}, past the {AFTER_A_CANCEL} of the way out"
        );
    }
    CANCEL_AT.store(0, Ordering::Relaxed);
}

/// The ask at which [`cancels_at_an_ask`] says true; asks so far.
static ASK_AT: AtomicU64 = AtomicU64::new(0);
static ASKS: AtomicU64 = AtomicU64::new(0);
/// What was live when it did, and the peak is measured from there.
static LIVE_AT_CANCEL: AtomicU64 = AtomicU64::new(0);

fn cancels_at_an_ask() -> bool {
    // How many of those there are is the host's; the work's asks are the input's.
    if rdex::cancel::asked_by_a_wait() {
        return false;
    }
    if ASKS.fetch_add(1, Ordering::Relaxed) + 1 == ASK_AT.load(Ordering::Relaxed) {
        let live = LIVE.load(Ordering::Relaxed);
        LIVE_AT_CANCEL.store(live, Ordering::Relaxed);
        PEAK.store(live, Ordering::Relaxed);
        return true;
    }
    false
}

/// Fix round 7, review finding 1: the same at an ordinary ask, across a
/// build, for no phase after a cancel has any growth of its own: not the
/// round's judgement, not the sources' last refresh, whose lists are as long
/// as the nodes. Here the measure is what the live bytes rise by, not what is
/// handed out: an ordinary ask can land inside a pass of relation queries,
/// which makes and frees a list a query. This samples a large build; the
/// every-ask sweeps are `a_cancel_in_the_data_merge_ends_allocation` and,
/// every eighth, `a_cancel_in_a_relation_query_ends_the_pass`.
#[test]
fn a_cancel_at_any_ask_ends_allocation() {
    let _alone = alone();
    for (name, bytes) in [
        ("relation-heavy", shared_run()),
        ("node-only", many_thunks_of(THUNKS_PAST_DOUBLING)),
    ] {
        let image = PeImage::load(&bytes).expect("a synthetic PE32");
        ASK_AT.store(0, Ordering::Relaxed);
        ASKS.store(0, Ordering::Relaxed);
        let options = FunctionMapOptions::new().with_cancel(Arc::new(cancels_at_an_ask));
        FunctionMap::of_with(&image, None, &options).expect("a probe that never cancels");
        let asks = ASKS.load(Ordering::Relaxed);
        let mut worst = (0, 0);
        for step in 1..=24 {
            let at = (asks * step / 24).max(1);
            ASK_AT.store(at, Ordering::Relaxed);
            ASKS.store(0, Ordering::Relaxed);
            let answer = FunctionMap::of_with(&image, None, &options);
            let rise = PEAK.load(Ordering::Relaxed) - LIVE_AT_CANCEL.load(Ordering::Relaxed);
            assert!(answer.is_err(), "{name}: ask {at} of {asks} did not cancel");
            drop(answer);
            worst = worst.max((rise, at));
        }
        ASK_AT.store(0, Ordering::Relaxed);
        println!(
            "{name}: live bytes rose at most {} after a cancel, at ask {} of {asks}",
            worst.0, worst.1
        );
        assert!(
            worst.0 <= AFTER_A_CANCEL,
            "{name}: live bytes rose {} after a cancel at ask {} of {asks}, past the {AFTER_A_CANCEL} of the way out",
            worst.0,
            worst.1
        );
    }
    while rdex::cancel::reaper_backlog() > 0 {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

/// `count` calls to jump thunks, as [`many_thunks_of`], ending in a relocated
/// `jmp [eax*4 + table]` over a table of four relocated code pointers: its
/// slots are read before the first round, so that round's data merge runs
/// with the thunks' nodes new and unordered, and `Support` not yet sized for
/// them.
fn thunks_and_a_table(count: u32) -> Vec<u8> {
    use pe_fixture::{PREFERRED_BASE_32, TEXT_RVA};
    let calls = TEXT_RVA + 5;
    let jump = calls + 5 * count;
    let ret = jump + 7;
    let thunks = (ret + 1).next_multiple_of(16);
    let end = thunks + 5 * count;
    let mut text = vec![0xcc_u8; (end - TEXT_RVA) as usize];
    let site = anchor_entry(&mut text);
    for n in 0..count {
        call(&mut text, calls + 5 * n, thunks + 5 * n);
        branch(&mut text, 0xe9, thunks + 5 * n, ret);
    }
    let table = end.next_multiple_of(0x1000);
    let base = PREFERRED_BASE_32 as u32;
    put(&mut text, jump, &[0xff, 0x24, 0x85]);
    put(&mut text, jump + 3, &(base + table).to_le_bytes());
    put(&mut text, ret, &[0xc3]);
    let mut rdata = Vec::new();
    let mut sites = vec![site, jump + 3];
    for slot in 0..4 {
        rdata.extend((base + ret).to_le_bytes());
        sites.push(table + 4 * slot);
    }
    rdata.extend([0; 16]);
    image(text, &rdata, &sites)
}

/// Task X86-DUMP-BOUNDS fix round 8, review finding 1: a cancel inside the
/// round's data merge, which asks at least once for each round that found
/// slots. Which ask that is, is the source's, so every ask of the build is
/// tried: past the merge the node order and `Support`'s lists, as long as the
/// nodes, are `THUNKS_BESIDE_A_TABLE * 113` bytes and more, well past what the
/// way out may make, and an ask here goes red if it lets them be made.
#[test]
fn a_cancel_in_the_data_merge_ends_allocation() {
    const THUNKS_BESIDE_A_TABLE: u32 = 2048;
    let _alone = alone();
    let bytes = thunks_and_a_table(THUNKS_BESIDE_A_TABLE);
    let image = PeImage::load(&bytes).expect("a synthetic PE32");
    ASK_AT.store(0, Ordering::Relaxed);
    ASKS.store(0, Ordering::Relaxed);
    let options = FunctionMapOptions::new()
        .with_cancel(Arc::new(cancels_at_an_ask))
        .with_x86_discovery_trace();
    let map = FunctionMap::of_with(&image, None, &options).expect("a probe that never cancels");
    let trace = map.x86_discovery_trace().expect("the trace was asked for");
    assert_eq!(trace.table_slot_reads, 5, "the table was not read");
    drop(map);
    let asks = ASKS.load(Ordering::Relaxed);
    let mut worst = (0, 0);
    for at in 1..=asks {
        ASK_AT.store(at, Ordering::Relaxed);
        ASKS.store(0, Ordering::Relaxed);
        let answer = FunctionMap::of_with(&image, None, &options);
        let rise = PEAK.load(Ordering::Relaxed) - LIVE_AT_CANCEL.load(Ordering::Relaxed);
        assert!(answer.is_err(), "ask {at} of {asks} did not cancel");
        drop(answer);
        worst = worst.max((rise, at));
    }
    ASK_AT.store(0, Ordering::Relaxed);
    println!(
        "every ask of {asks}: live bytes rose at most {} after a cancel, at ask {}",
        worst.0, worst.1
    );
    assert!(
        worst.0 <= AFTER_A_CANCEL,
        "live bytes rose {} after a cancel at ask {} of {asks}, past the {AFTER_A_CANCEL} of the way out",
        worst.0,
        worst.1
    );
    while rdex::cancel::reaper_backlog() > 0 {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

/// `RUNS` runs of `RUN_LEN` one-byte instructions ending in `ret`, the entry
/// calling `RUN_OWNERS` places in each: every owner's body is a suffix of its
/// run, so the second round's sync passes the relation-entry limit, a local
/// cut, with an index past the reaper's line and `RUNS * RUN_OWNERS` walks in
/// the round.
const RUNS: u32 = 1024;
const RUN_OWNERS: u32 = 16;
const RUN_LEN: u32 = 256;
fn runs_past_the_entry_limit() -> Vec<u8> {
    use pe_fixture::TEXT_RVA;
    let owners = RUNS * RUN_OWNERS;
    let first = (TEXT_RVA + 5 + 5 * owners + 1).next_multiple_of(16);
    let mut text = vec![0xcc_u8; (first + RUNS * (RUN_LEN + 1) - TEXT_RVA) as usize];
    let site = anchor_entry(&mut text);
    for r in 0..RUNS {
        let run = first + r * (RUN_LEN + 1);
        for n in 0..RUN_OWNERS {
            let at = TEXT_RVA + 5 + 5 * (r * RUN_OWNERS + n);
            call(&mut text, at, run + n * (RUN_LEN / RUN_OWNERS));
        }
        for n in 0..RUN_LEN {
            put(&mut text, run + n, &[if n % 2 == 0 { 0x40 } else { 0x48 }]);
        }
        put(&mut text, run + RUN_LEN, &[0xc3]);
    }
    put(&mut text, TEXT_RVA + 5 + 5 * owners, &[0xc3]);
    image(text, &[], &[site])
}

/// Task X86-DUMP-BOUNDS fix round 8, review finding 1: a cancel in the wait
/// of the release a locally cut sync ends in. The cut stands, but nothing of a
/// cancelled build is kept, so the round's rollback, whose lists are as long
/// as the round and the bodies, is not made while the reaper holds the index.
/// That release is the build's last wait; a wait's asks are the host's, so the
/// last few are tried and at least one must land.
///
/// How many asks a wait makes is the host's too, from one build to the next:
/// a build that asks fewer times than the one that was counted reaches none of
/// the last four. Measured 2026-12-09: one run in thirty, alone on an idle
/// host, and the gate's re-run of this binary under load hit it. So the count
/// is taken again and the last four tried again, up to [`RECOUNTS`] times, and
/// at least one must land in one of them. Every cancel that lands is still
/// held to [`AFTER_A_CANCEL`].
#[test]
fn a_cancel_in_a_cut_sync_s_release_ends_allocation() {
    let _alone = alone();
    let bytes = runs_past_the_entry_limit();
    let image = PeImage::load(&bytes).expect("a synthetic PE32");
    let mut landed = 0;
    for recount in 1..=RECOUNTS {
        landed += cancels_in_the_last_waits(&image);
        if landed > 0 {
            println!("landed on count {recount} of {RECOUNTS}");
            break;
        }
    }
    CANCEL_AT.store(0, Ordering::Relaxed);
    assert!(
        landed > 0,
        "no wait ask of the last four was reached in {RECOUNTS} counts"
    );
}

/// How many times [`a_cancel_in_a_cut_sync_s_release_ends_allocation`] counts
/// the asks again before it calls the last wait unreachable.
const RECOUNTS: u32 = 4;

/// Count the wait asks of one build, then cancel at each of the last four in
/// turn; how many of those cancels landed.
fn cancels_in_the_last_waits(image: &PeImage) -> u32 {
    WAITS.store(0, Ordering::Relaxed);
    stall_the_reaper();
    let options = FunctionMapOptions::new()
        .with_cancel(Arc::new(reaper_only_when_waited_for))
        .with_x86_discovery_trace();
    let map = FunctionMap::of_with(image, None, &options).expect("a probe that never cancels");
    free_the_reaper();
    let trace = map.x86_discovery_trace().expect("the trace was asked for");
    assert!(
        trace.bounds["relation_entries"].bound,
        "this input no longer cuts the sync"
    );
    drop(map);
    let waits = WAITS.load(Ordering::Relaxed);
    let mut landed = 0;
    for at in waits.saturating_sub(3).max(1)..=waits {
        WAITS.store(0, Ordering::Relaxed);
        CANCEL_AT.store(at, Ordering::Relaxed);
        ALLOCATED_AT_CANCEL.store(0, Ordering::Relaxed);
        stall_the_reaper();
        let options = FunctionMapOptions::new().with_cancel(Arc::new(cancels_in_a_wait));
        let answer = FunctionMap::of_with(image, None, &options);
        let handed_out = ALLOCATED.load(Ordering::Relaxed);
        free_the_reaper();
        let cancelled_at = ALLOCATED_AT_CANCEL.load(Ordering::Relaxed);
        if cancelled_at == 0 {
            assert!(answer.is_ok());
            continue;
        }
        landed += 1;
        assert!(answer.is_err(), "a cancelled build returned a map");
        let after = handed_out - cancelled_at;
        println!("wait ask {at} of {waits}: {after} bytes handed out after the cancel");
        assert!(
            after <= AFTER_A_CANCEL,
            "{after} bytes handed out after a cancel at wait ask {at} of {waits}, past the {AFTER_A_CANCEL} of the way out"
        );
    }
    landed
}

/// `QUERY_RUNS` runs of 64 one-byte instructions ending in `ret`, the entry
/// calling 16 places in each: containment demotes most owners, so the witness
/// pass makes a query for each of a couple of thousand targets.
const QUERY_RUNS: u32 = 128;
fn runs_of_queries() -> Vec<u8> {
    use pe_fixture::TEXT_RVA;
    let owners = QUERY_RUNS * 16;
    let first = (TEXT_RVA + 5 + 5 * owners + 1).next_multiple_of(16);
    let mut text = vec![0xcc_u8; (first + QUERY_RUNS * 65 - TEXT_RVA) as usize];
    let site = anchor_entry(&mut text);
    for r in 0..QUERY_RUNS {
        let run = first + r * 65;
        for n in 0..16 {
            call(&mut text, TEXT_RVA + 5 + 5 * (r * 16 + n), run + n * 4);
        }
        for n in 0..64 {
            put(&mut text, run + n, &[if n % 2 == 0 { 0x40 } else { 0x48 }]);
        }
        put(&mut text, run + 64, &[0xc3]);
    }
    put(&mut text, TEXT_RVA + 5 + 5 * owners, &[0xc3]);
    image(text, &[], &[site])
}

/// Task X86-DUMP-BOUNDS fix round 8: a cancel seen by a relation query, whose
/// count is its own. The pass of queries stops at its next target, not at its
/// own next ask, up to 1,024 targets on, each a witness kept and a list made.
/// Every eighth ask of the build, so the asks of that pass are met many times.
#[test]
fn a_cancel_in_a_relation_query_ends_the_pass() {
    let _alone = alone();
    let bytes = runs_of_queries();
    let image = PeImage::load(&bytes).expect("a synthetic PE32");
    ASK_AT.store(0, Ordering::Relaxed);
    ASKS.store(0, Ordering::Relaxed);
    let options = FunctionMapOptions::new().with_cancel(Arc::new(cancels_at_an_ask));
    FunctionMap::of_with(&image, None, &options).expect("a probe that never cancels");
    let asks = ASKS.load(Ordering::Relaxed);
    let mut worst = (0, 0);
    for at in (1..=asks).step_by(8) {
        ASK_AT.store(at, Ordering::Relaxed);
        ASKS.store(0, Ordering::Relaxed);
        let answer = FunctionMap::of_with(&image, None, &options);
        let rise = PEAK.load(Ordering::Relaxed) - LIVE_AT_CANCEL.load(Ordering::Relaxed);
        assert!(answer.is_err(), "ask {at} of {asks} did not cancel");
        drop(answer);
        worst = worst.max((rise, at));
    }
    ASK_AT.store(0, Ordering::Relaxed);
    println!(
        "every eighth ask of {asks}: live bytes rose at most {} after a cancel, at ask {}",
        worst.0, worst.1
    );
    assert!(
        worst.0 <= AFTER_A_CANCEL,
        "live bytes rose {} after a cancel at ask {} of {asks}, past the {AFTER_A_CANCEL} of the way out",
        worst.0,
        worst.1
    );
    while rdex::cancel::reaper_backlog() > 0 {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

/// The test binary again, running only `test` with `RDEX_COUNTED_CHILD` set:
/// an abort there is the child's exit, seen here.
fn in_a_child(test: &str) -> Option<std::process::Output> {
    if std::env::var_os("RDEX_COUNTED_CHILD").is_some() {
        return None;
    }
    let exe = std::env::current_exe().expect("the running test binary");
    let output = std::process::Command::new(exe)
        .args([test, "--exact", "--nocapture"])
        .env("RDEX_COUNTED_CHILD", "1")
        .output()
        .expect("the child starts");
    Some(output)
}

fn panics_from_a_wait_on() -> bool {
    static SEEN: AtomicBool = AtomicBool::new(false);
    if rdex::cancel::asked_by_a_wait() || SEEN.load(Ordering::Relaxed) {
        SEEN.store(true, Ordering::Relaxed);
        std::panic::resume_unwind(Box::new("the probe panics"));
    }
    false
}

/// Task X86-DUMP-BOUNDS fix round 7, review finding 3, through the public
/// door and in a child, so that an abort shows: a probe that panics in a wait
/// and at every ask after it, the reaper held back. The panic reaches the
/// caller's `catch_unwind`, nothing asks while the build's lists go, and the
/// thread's next build is an ordinary one.
#[test]
fn a_panicking_probe_reaches_the_caller_through_a_build() {
    const TOLD: &str = "the caller caught it";
    if let Some(child) = in_a_child("a_panicking_probe_reaches_the_caller_through_a_build") {
        let told = String::from_utf8_lossy(&child.stdout);
        assert!(
            child.status.success() && told.contains(TOLD),
            "{:?}: {told}{}",
            child.status,
            String::from_utf8_lossy(&child.stderr)
        );
        return;
    }
    let _alone = alone();
    let bytes = shared_run();
    let image = PeImage::load(&bytes).expect("a synthetic PE32");
    let plain = FunctionMap::of(&image, None).functions().len();
    stall_the_reaper();
    let options = FunctionMapOptions::new().with_cancel(Arc::new(panics_from_a_wait_on));
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        FunctionMap::of_with(&image, None, &options).map(|map| map.functions().len())
    }));
    assert!(caught.is_err(), "the probe never panicked");
    assert!(!rdex::cancel::asked_by_a_wait());
    free_the_reaper();
    let options = FunctionMapOptions::new().with_cancel(Arc::new(|| false));
    let again = FunctionMap::of_with(&image, None, &options).expect("a probe that never cancels");
    assert_eq!(again.functions().len(), plain);
    println!("{TOLD}");
}

/// C1d part 2: an EH-heavy input, the scope anchors' weight held to the
/// allocator.
#[test]
fn the_eh_caches_are_counted_on_many_anchors() {
    let _alone = alone();
    check_dominated("synthetic:eh-heavy", &many_anchors(), "dispatch");
}

/// A million references to one long name must retain intervals, not a
/// million copies of the name. The probe starts after image loading. The
/// name is 56 bytes (task IMPNAME): with the library's 8 that is 64 a slot,
/// exactly what `MAX_IMPORT_NAME_BYTES` allows each of `MAX_IAT_SLOTS`
/// slots, so the count-only walk reads the directory as the full walk
/// does; a name of 4,096 bytes, as this input had before, refuses both.
#[test]
fn a_million_long_named_imports_hold_only_intervals() {
    use pe_fixture::*;
    let _alone = alone();
    const SLOTS: u32 = 1 << 20;
    let (mut imports, iat) = bulk_import_section(RDATA_RVA, 1, SLOTS, 4, |_, _| 0);
    let hint = RDATA_RVA + imports.len() as u32;
    imports.extend([0, 0]);
    imports.extend(std::iter::repeat_n(b'a', 56));
    imports.push(0);
    for index in 0..SLOTS {
        write32(&mut imports, 40 + index as usize * 4, hint);
    }
    let mut text = vec![0xcc; 0x1000];
    // A direct call proposes an unseeded import thunk, triggering R4's IAT read.
    text[..6].copy_from_slice(&[0xe8, 0xfb, 1, 0, 0, 0xc3]);
    text[0x200..0x202].copy_from_slice(&[0xff, 0x25]);
    write32(&mut text, 0x202, PREFERRED_BASE_32 as u32 + iat);
    let end = (RDATA_RVA + imports.len() as u32).next_multiple_of(0x1000);
    let mut reloc = TEXT_RVA.to_le_bytes().to_vec();
    reloc.extend(12u32.to_le_bytes());
    reloc.extend(((IMAGE_REL_BASED_HIGHLOW << 12) | 0x202).to_le_bytes());
    reloc.extend(0u16.to_le_bytes());
    let bytes = Fixture {
        entry_point: TEXT_RVA,
        size_of_image: end + 0x1000,
        ..Fixture::x86()
    }
    .section(Section::text(text))
    .section(Section::rdata(imports))
    .section(Section::new(
        ".reloc",
        end,
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        reloc,
    ))
    .directory(DIRECTORY_IMPORT, RDATA_RVA, 40)
    .directory(DIRECTORY_IAT, iat, (SLOTS + 1) * 4)
    .directory(DIRECTORY_BASERELOC, end, 12)
    .build();
    // C1e2: the map's own import table is handed in empty. Read by the
    // public import reader, it would hold a name per slot and the map a
    // `__imp_` data name per slot, outside the probe's boundaries (with
    // 4,096-byte names, about 9 GB of process peak before task IMPNAME,
    // `fuzz_regressions::a_million_imports_of_one_long_string_are_bounded_by_the_file`).
    // x86 discovery reads the IAT from the image itself (R4,
    // `loader_written`), so what is measured here is unchanged.
    check_built(
        "synthetic:long-named-iat",
        &bytes,
        SYNTHETIC_UNCOUNTED,
        |image| {
            FunctionMap::of_parsed(
                &ParsedImage::new(image).with_imports(Vec::<PeImport>::new(), Vec::new()),
                None,
            )
        },
    );
    let dispatch = LAST_KINDS[5].load(Ordering::Relaxed);
    assert!(
        dispatch >= u64::from(SLOTS) * 8,
        "R4 did not retain the IAT rows: {dispatch}"
    );
    let peak = LIVE_PEAK.load(Ordering::Relaxed);
    let allocated = LAST_ALLOCATED.load(Ordering::Relaxed);
    println!("long-named IAT: peak {peak}, total allocated {allocated}");
    assert!(
        allocated <= u64::from(SLOTS) * 8 * 6 + SYNTHETIC_UNCOUNTED,
        "per-slot name allocation: {allocated} bytes"
    );
    assert!(
        peak <= u64::from(SLOTS) * 8 * 3 + SYNTHETIC_UNCOUNTED,
        "{SLOTS} long named imports used {peak} bytes"
    );
}
