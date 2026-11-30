//!
//! The heap walker against the host OS (task K1): `rdex::dump_heap` over a
//! full-memory dump of a witness process must equal the witness's own
//! `HeapWalk` at the same point, block for block — address, the program's
//! size, the block's size (HeapWalk's `cbOverhead`, a byte), busy or free —
//! and every heap `GetProcessHeaps` names must be on the heap list rdex
//! found, with no dump-level refusal for the leg's world.
//!
//! The witness (`tests/heap_witness/heap_witness.c`) is compiled at test
//! time by the host's `cl.exe`, once for x64 and once for x86 (a WOW64
//! process, dumped by a 32-bit writer: the view rdex presents; and dumped
//! by the 64-bit witness: the native view). It builds
//! private heaps with and without the LFH, a fixed-size heap, an executable
//! heap and an empty one, allocates many sizes (LFH-eligible ones among
//! them), frees every third block, makes a block above the virtual
//! threshold, walks every heap with `HeapWalk` into static storage, and has
//! a writer process write the dump before it formats a byte of the walk.
//!
//! A segment heap's free blocks are not compared: `HeapWalk` lists a
//! segment heap's busy blocks only, and `HeapSummary` gives totals, not
//! blocks, so there is nothing on this host to hold them to; they carry no
//! program range (`HeapBlock`'s table) for that reason.
//!
//! Skipped on a host that is not Windows x64 or has no MSVC; with
//! `RDEX_REQUIRE_HEAP_ORACLE=1` the skip is a failure.

mod host_files;

#[path = "shared_tmp/run_directory.rs"]
mod run_directory;
/// Builds two builders can share, and run directories of this process (task
/// FLAKE-ROOT).
mod shared_tmp;

/// The witness cache's root under `CARGO_TARGET_TMPDIR`: a name the in-place
/// builds before `shared_tmp` never used, so nothing they left is found here.
const HEAP_WITNESS_CACHE: &str = "heap-witness-staged";

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(feature = "pdb-symbols")]
mod symbol_store;

use rdex::MinidumpLoader;
use rdex::dump_heap::{
    BlockOrigin, BlockProof, BlockState, Discovery, HeapBlock, HeapWalkOptions, HeapWidth,
    walk_dump_heaps,
};
use sha2::{Digest, Sha256};

const STRICT: &str = "RDEX_REQUIRE_HEAP_ORACLE";

fn skip(reason: &str) {
    if std::env::var(STRICT).as_deref() == Ok("1") {
        panic!("{STRICT}=1 but the heap oracle cannot run on this host: {reason}");
    }
    eprintln!("skipping the heap oracle: {reason}");
}

/// HeapWalk's flags.
const PROCESS_HEAP_REGION: u64 = 0x1;
const PROCESS_HEAP_UNCOMMITTED_RANGE: u64 = 0x2;
const PROCESS_HEAP_ENTRY_BUSY: u64 = 0x4;

/// One `HeapWalk` entry.
#[derive(Debug, Clone, Copy)]
struct WalkEntry {
    heap: u64,
    data: u64,
    size: u64,
    overhead: u64,
    flags: u64,
}

struct Witness {
    heaps: Vec<u64>,
    entries: Vec<WalkEntry>,
    /// `(pointer, size, _block_use)` of every debug CRT block the witness
    /// made (a `/MDd` build).
    crt: Vec<(u64, u64, u32)>,
    /// `(heap, data, size, flags)` of the walk taken again after the dump.
    after: BTreeSet<(u64, u64, u64, u64)>,
}

fn parse(tsv: &str) -> Witness {
    let mut heaps = Vec::new();
    let mut entries = Vec::new();
    let mut crt = Vec::new();
    let mut after = BTreeSet::new();
    let mut done = false;
    let hex = |s: &str| u64::from_str_radix(s, 16).unwrap_or_else(|_| panic!("hex field {s:?}"));
    for line in tsv.lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        match fields[0] {
            "heap" => heaps.push(hex(fields[1])),
            "entry" => entries.push(WalkEntry {
                heap: hex(fields[1]),
                data: hex(fields[2]),
                size: hex(fields[3]),
                overhead: hex(fields[4]),
                flags: hex(fields[6]),
            }),
            "crt" => crt.push((hex(fields[1]), hex(fields[2]), hex(fields[3]) as u32)),
            "after" => {
                after.insert((
                    hex(fields[1]),
                    hex(fields[2]),
                    hex(fields[3]),
                    hex(fields[4]),
                ));
            }
            "done" => done = true,
            _ => {}
        }
    }
    assert!(
        done,
        "the witness's walk file has no `done` line: it was cut short"
    );
    Witness {
        heaps,
        entries,
        crt,
        after,
    }
}

/// Build the witness for `target` with the host's `cl.exe`, cached by the
/// source's hash.
fn build(
    target: &str,
    label: &str,
    segment_heap: bool,
    debug_crt: bool,
) -> Result<PathBuf, String> {
    build_in(
        &Path::new(env!("CARGO_TARGET_TMPDIR")).join(HEAP_WITNESS_CACHE),
        target,
        label,
        segment_heap,
        debug_crt,
    )
}

/// [`build`] with the cache's root as an argument, so a test can race
/// builders on a cold cache of its own.
fn build_in(
    root: &Path,
    target: &str,
    label: &str,
    segment_heap: bool,
    debug_crt: bool,
) -> Result<PathBuf, String> {
    let tool = cc::windows_registry::find_tool(target, "cl.exe")
        .ok_or_else(|| format!("no cl.exe for {target}"))?;
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/heap_witness/heap_witness.c");
    let bytes = std::fs::read(&source).map_err(|e| format!("reading {}: {e}", source.display()))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    hasher.update(tool.path().to_string_lossy().as_bytes());
    hasher.update([u8::from(segment_heap), u8::from(debug_crt)]);
    let manifest =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/heap_witness/segment_heap.manifest");
    if segment_heap {
        hasher.update(
            std::fs::read(&manifest).map_err(|e| format!("reading {}: {e}", manifest.display()))?,
        );
    }
    let digest = hasher.finalize();
    let key: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
    let cache = root.join(format!("{label}-{key}"));
    if cache.join("heap_witness.exe").is_file() {
        return Ok(cache.join("heap_witness.exe"));
    }
    // Built in a directory of this builder's own and published whole
    // (task FLAKE-ROOT): see `shared_tmp`.
    let directory = shared_tmp::staging(&cache)?;
    let exe = directory.join("heap_witness.exe");
    let mut command = Command::new(tool.path());
    for (k, v) in tool.get_envs() {
        command.env(k, v);
    }
    command.current_dir(&directory);
    command.args([
        "/nologo",
        "/W3",
        if debug_crt { "/MDd" } else { "/MD" },
        "/O1",
    ]);
    command.arg(format!("/Fo{}\\", directory.display()));
    command.arg(format!("/Fe{}", exe.display()));
    command.arg(&source);
    if segment_heap {
        // The segment heap, opted into by the application manifest
        // (`heapType` `SegmentHeap`), embedded as resource 1 of type 24
        // through `rc.exe` (the linker's `/MANIFESTINPUT` goes through
        // `mt.exe`, which fails silently on this host).
        let rc_file = directory.join("segment_heap.rc");
        let quoted = manifest.display().to_string().replace('\\', "\\\\");
        std::fs::write(&rc_file, format!("1 24 \"{quoted}\"\n")).map_err(|e| e.to_string())?;
        let res = directory.join("segment_heap.res");
        let mut rc = Command::new("rc.exe");
        for (k, v) in tool.get_envs() {
            rc.env(k, v);
        }
        let status = rc
            .arg("/nologo")
            .arg(format!("/fo{}", res.display()))
            .arg(&rc_file)
            .status()
            .map_err(|e| format!("running rc.exe: {e}"))?;
        if !status.success() {
            return Err(format!("rc.exe exited {status}"));
        }
        command.arg(&res);
        command.args(["/link", "/MANIFEST:NO"]);
    }
    let output = command
        .output()
        .map_err(|e| format!("running cl.exe: {e}"))?;
    if !output.status.success() || !exe.is_file() {
        panic!(
            "the heap witness did not build for {target}: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    shared_tmp::publish(&directory, &cache, "heap_witness.exe")
}

/// Run the witness: its walk and its dump, written by `writer` when given
/// (another build of the witness), else by a copy of the witness itself.
fn run(exe: &Path, label: &str, writer: Option<&Path>) -> (Witness, PathBuf) {
    // This process's own directory (task FLAKE-ROOT; see peb_teb_host_oracle's
    // `two_processes_of_this_binary_at_once_each_get_their_own_legs`).
    let directory = crate::run_directory::process_directory("heap-oracle-").join(label);
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).expect("creating the run directory");
    let tsv = directory.join("walk.tsv");
    let dmp = directory.join("witness.dmp");
    let mut command = Command::new(exe);
    command.arg(&tsv).arg(&dmp);
    if let Some(writer) = writer {
        command.arg(writer);
    }
    let status = command.status().expect("running the heap witness");
    assert!(status.success(), "the heap witness exited {status}");
    let witness = parse(&std::fs::read_to_string(&tsv).expect("reading the walk"));
    (witness, dmp)
}

/// Which fields `block`'s proof establishes, as `HeapBlock`'s doc table
/// says: `(user_address and user_size are Some)`, or `None` for a
/// combination the table has no row for.
fn established(block: &HeapBlock) -> Option<bool> {
    let internal = matches!(block.state, BlockState::Internal(_));
    let free = block.state == BlockState::Free;
    Some(match block.proof {
        BlockProof::HeaderChecksum => !internal,
        BlockProof::LfhBitmap => !internal,
        BlockProof::VirtualAllocList | BlockProof::LargeAllocTree => {
            block.state == BlockState::Busy
        }
        BlockProof::VsChunkHeader | BlockProof::SegmentLfhBitmap => !internal && !free,
        BlockProof::PageRangeDescriptor => !internal,
        _ => return None,
    })
}

/// How the dump was written, so the comparison knows what it may expect of
/// the other world.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Writer {
    /// The witness's own width.
    Same,
    /// A 64-bit writer of a 32-bit witness: the native view of WOW64.
    Native64,
}

/// Compare rdex's walk of the dump with the witness's `HeapWalk`, and
/// return the number of differences (printing up to a few of each kind).
fn compare(label: &str, width: HeapWidth, witness: &Witness, dump: &Path, writer: Writer) -> usize {
    let loader = match writer {
        Writer::Same => MinidumpLoader::load(dump),
        Writer::Native64 => MinidumpLoader::load_native_view_of_wow64(dump),
    }
    .expect("loading the witness dump");
    let started = std::time::Instant::now();
    let heaps = walk_dump_heaps(&loader, &HeapWalkOptions::new()).expect("no probe, no cancel");
    let elapsed = started.elapsed();
    // The build gate's input: the dump records this host's ntdll as build
    // 26100 with a timestamp (dbghelp writes 6.2 for its major and minor,
    // other writers 10.0).
    let ntdlls: Vec<_> = rdex::dump_heap::module_identities(&loader)
        .into_iter()
        .filter(|(path, ..)| path.to_ascii_lowercase().ends_with("ntdll.dll"))
        .collect();
    assert!(!ntdlls.is_empty(), "{label}: the dump lists no ntdll");
    for (path, version, timestamp) in &ntdlls {
        assert!(
            matches!(version, Some([6 | 10, 0 | 2, 26100, _])) && timestamp.is_some(),
            "{label}: {path}: version {version:?}, timestamp {timestamp:?}"
        );
    }
    let mut differences = 0usize;
    let mut report = |what: &str, detail: String| {
        differences += 1;
        if differences <= 40 || std::env::var_os("K1_ALL").is_some() {
            eprintln!("{label}: {what}: {detail}");
        }
    };
    // Every block of every heap (both worlds): the fields its proof
    // establishes, and only those, are there.
    let mut checked_fields = 0usize;
    for (heap, block) in heaps.blocks() {
        let has = block.user_address.is_some() && block.user_size.is_some();
        let none = block.user_address.is_none() && block.user_size.is_none();
        match established(block) {
            Some(true) if has => checked_fields += 1,
            Some(false) if none => checked_fields += 1,
            other => report(
                "fields not what the proof establishes",
                format!("heap {:#x}: {block:?} (expected {other:?})", heap.base),
            ),
        }
    }
    let ours: BTreeMap<u64, &rdex::dump_heap::Heap> = heaps
        .heaps
        .iter()
        .filter(|heap| heap.width == width)
        .map(|heap| (heap.base, heap))
        .collect();
    let mut compared_blocks = 0usize;
    let mut busy = 0usize;
    let mut free = 0usize;
    let mut overheads = 0usize;
    let mut spacings = 0usize;
    let mut uncommitted = 0usize;
    let mut unstable = 0usize;
    for &handle in &witness.heaps {
        let Some(heap) = ours.get(&handle) else {
            report("heap missing", format!("{handle:#x}"));
            continue;
        };
        // Every heap GetProcessHeaps names is on the heap list rdex found.
        if heap.discovery != Discovery::HeapList {
            report(
                "heap not found on the heap list",
                format!("{handle:#x} ({:?})", heap.discovery),
            );
        }
        for refusal in &heap.refusals {
            report("refusal", format!("heap {handle:#x}: {refusal}"));
        }
        // A block whose entry is not the same in the walk taken after the
        // dump changed while the dump was written (another thread; the LFH
        // takes no heap lock): unstable, left out of the comparison and
        // counted.
        let is_block = |e: &&WalkEntry| {
            e.heap == handle
                && e.flags & (PROCESS_HEAP_REGION | PROCESS_HEAP_UNCOMMITTED_RANGE) == 0
        };
        let before: BTreeSet<u64> = witness
            .entries
            .iter()
            .filter(is_block)
            .map(|e| e.data)
            .collect();
        let mut moved: BTreeSet<u64> = witness
            .entries
            .iter()
            .filter(is_block)
            .filter(|e| !witness.after.contains(&(e.heap, e.data, e.size, e.flags)))
            .map(|e| e.data)
            .collect();
        moved.extend(
            witness
                .after
                .iter()
                .filter(|&&(h, data, _, flags)| {
                    h == handle
                        && flags & (PROCESS_HEAP_REGION | PROCESS_HEAP_UNCOMMITTED_RANGE) == 0
                        && !before.contains(&data)
                })
                .map(|&(_, data, _, _)| data),
        );
        unstable += moved.len();
        let theirs: BTreeMap<u64, &WalkEntry> = witness
            .entries
            .iter()
            .filter(is_block)
            .filter(|e| !moved.contains(&e.data))
            .map(|e| (e.data, e))
            .collect();
        // HeapWalk lists an NT heap's busy and free blocks, and a segment
        // heap's busy blocks only: neither it nor HeapSummary (totals, no
        // blocks) names a segment heap's free block, so those are proven by
        // the heap's own records alone and carry no program range.
        let mine: BTreeMap<u64, &HeapBlock> = heap
            .blocks
            .iter()
            .filter(|b| match heap.kind {
                rdex::dump_heap::HeapKind::Segment => b.state == BlockState::Busy,
                _ => matches!(b.state, BlockState::Busy | BlockState::Free),
            })
            .filter_map(|b| b.user_address.map(|user| (user, b)))
            .collect();
        for (&data, entry) in &theirs {
            let is_busy = entry.flags & PROCESS_HEAP_ENTRY_BUSY != 0;
            match mine.get(&data) {
                None => report(
                    "block missing",
                    format!(
                        "heap {handle:#x} data {data:#x} size {:#x} overhead {:#x} flags {:#x}",
                        entry.size, entry.overhead, entry.flags
                    ),
                ),
                Some(block) => {
                    compared_blocks += 1;
                    let state_ok = (block.state == BlockState::Busy) == is_busy;
                    // `cbOverhead` is a byte: the block's size less the
                    // program's, less (for a VS chunk) the chunk header
                    // HeapWalk does not count, modulo 256 (measured).
                    let header = if matches!(block.origin, BlockOrigin::Vs { .. }) {
                        16
                    } else {
                        0
                    };
                    let overhead = block
                        .block_size
                        .wrapping_sub(block.user_size.unwrap_or(0))
                        .wrapping_sub(header)
                        & 0xff;
                    if !state_ok || block.user_size != Some(entry.size) {
                        report(
                            "block differs",
                            format!(
                                "heap {handle:#x} data {data:#x}: HeapWalk size {:#x} overhead {:#x} flags {:#x}; rdex {block:?}",
                                entry.size, entry.overhead, entry.flags
                            ),
                        );
                    } else if overhead != entry.overhead {
                        report(
                            "block size differs",
                            format!(
                                "heap {handle:#x} data {data:#x}: HeapWalk overhead {:#x}; rdex {block:?}",
                                entry.overhead
                            ),
                        );
                    } else {
                        overheads += 1;
                        if is_busy {
                            busy += 1;
                        } else {
                            free += 1;
                        }
                    }
                }
            }
        }
        for (&data, block) in &mine {
            if !theirs.contains_key(&data) && !moved.contains(&data) {
                report("block extra", format!("heap {handle:#x}: {block:?}"));
            }
        }
        // The block size against HeapWalk's own positions (K1 fix round 2;
        // `cbOverhead` is a byte, so the comparison above is modulo 256):
        // for two back-end blocks HeapWalk lists one after the other, the
        // block after the first in rdex's walk (its address the first's
        // address plus its `block_size`) is the one HeapWalk lists next,
        // unless it is a block HeapWalk does not list (internal). A walk
        // whose `block_size` were off would put its next block elsewhere.
        let backend: Vec<&HeapBlock> = heap
            .blocks
            .iter()
            .filter(|b| matches!(b.origin, BlockOrigin::Backend { .. }))
            .collect();
        let position: BTreeMap<u64, usize> = backend
            .iter()
            .enumerate()
            .filter_map(|(i, b)| b.user_address.map(|user| (user, i)))
            .collect();
        let mut previous: Option<usize> = None;
        for entry in witness.entries.iter().filter(|e| e.heap == handle) {
            let listed = entry.flags & (PROCESS_HEAP_REGION | PROCESS_HEAP_UNCOMMITTED_RANGE) == 0
                && !moved.contains(&entry.data);
            let here = position.get(&entry.data).copied().filter(|_| listed);
            if let (Some(i), Some(_)) = (previous, here) {
                let (first, next) = (backend[i], backend.get(i + 1));
                match next {
                    Some(next) if matches!(next.state, BlockState::Internal(_)) => {}
                    Some(next)
                        if next.user_address == Some(entry.data)
                            && first.address + first.block_size == next.address =>
                    {
                        spacings += 1;
                    }
                    other => report(
                        "block size differs from HeapWalk's spacing",
                        format!(
                            "heap {handle:#x}: rdex {first:?} is followed by {other:?}; HeapWalk's next entry is at {:#x}",
                            entry.data
                        ),
                    ),
                }
            }
            previous = here;
        }
        // Every uncommitted range HeapWalk names is a gap the heap names.
        for entry in witness.entries.iter().filter(|e| {
            e.heap == handle && e.flags & PROCESS_HEAP_UNCOMMITTED_RANGE != 0 && e.size != 0
        }) {
            let named = heap.gaps.iter().any(|gap| {
                gap.kind == rdex::dump_heap::HeapGapKind::Uncommitted
                    && gap.start == entry.data
                    && gap.end - gap.start == entry.size
            });
            if named {
                uncommitted += 1;
            } else {
                report(
                    "uncommitted range missing",
                    format!(
                        "heap {handle:#x} at {:#x} size {:#x}",
                        entry.data, entry.size
                    ),
                );
            }
        }
    }
    // The debug CRT blocks the witness made.
    let crt: BTreeMap<u64, (&rdex::dump_heap::Heap, &rdex::dump_heap::CrtDebugBlock)> = heaps
        .heaps
        .iter()
        .filter(|h| h.width == width)
        .flat_map(|h| h.crt_debug_blocks.iter().map(move |c| (h, c)))
        .map(|(h, c)| (c.user_address, (h, c)))
        .collect();
    let mut crt_matched = 0usize;
    for &(pointer, size, block_use) in &witness.crt {
        let expected_use = match block_use & 0xffff {
            1 => rdex::dump_heap::CrtBlockUse::Normal,
            4 => rdex::dump_heap::CrtBlockUse::Client,
            other => panic!("the witness records no block use {other}"),
        };
        match crt.get(&pointer) {
            Some((h, c))
                if c.user_size == size
                    && c.block_use == expected_use
                    && u32::from(c.subtype) == block_use >> 16
                    // One allocation, one heap block: the link both ways.
                    && heaps.block_of(c).is_some_and(|(_, b)| {
                        b.address == c.block && h.crt_debug_block(b) == Some(*c)
                    }) =>
            {
                crt_matched += 1;
            }
            other => {
                differences += 1;
                eprintln!(
                    "{label}: CRT block {pointer:#x} of {size:#x} (use {block_use:#x}): rdex {:?}",
                    other.map(|(_, c)| c)
                );
            }
        }
    }
    if !witness.crt.is_empty() {
        eprintln!(
            "{label}: {crt_matched} of {} debug CRT blocks refined to what malloc returned ({} recognised in all)",
            witness.crt.len(),
            crt.len()
        );
    }
    let listed: BTreeSet<u64> = witness.heaps.iter().copied().collect();
    for heap in heaps.heaps.iter().filter(|h| h.width == width) {
        if !listed.contains(&heap.base) {
            if heap.discovery == Discovery::HeapList {
                differences += 1;
            }
            eprintln!(
                "{label}: rdex heap {:#x} not in GetProcessHeaps ({:?}, {} blocks)",
                heap.base,
                heap.discovery,
                heap.blocks.len()
            );
        }
    }
    // A 32-bit writer does not list the 64-bit ntdll identity. Its PEB64
    // process heap must therefore be refused, never scanned using the x86
    // ntdll's unrelated layout. A native64 writer supplies both identities.
    if width == HeapWidth::Bits32 {
        let of64 = |d: Discovery| {
            heaps
                .heaps
                .iter()
                .filter(|h| h.width == HeapWidth::Bits64 && h.discovery == d)
                .count()
        };
        let (listed64, scanned, from_peb) = (
            of64(Discovery::HeapList),
            of64(Discovery::SignatureScan),
            of64(Discovery::ProcessHeap),
        );
        let expected = match writer {
            Writer::Same => {
                scanned == 0
                    && from_peb == 1
                    && listed64 == 0
                    && heaps
                        .heaps
                        .iter()
                        .filter(|h| h.width == HeapWidth::Bits64)
                        .all(|h| h.blocks.is_empty() && h.layout.is_none())
                    && heaps.refusals.iter().any(|(w, r)| {
                        *w == HeapWidth::Bits64
                            && r.ntdll_size_of_image().is_none()
                            && matches!(
                                r.reason,
                                rdex::dump_heap::HeapRefusalReason::UnknownLayout {
                                    ntdll_timestamp: None,
                                    ..
                                }
                            )
                    })
            }
            Writer::Native64 => listed64 > 0 && from_peb == 0,
        };
        if !expected {
            differences += 1;
            eprintln!(
                "{label}: 64-bit heaps: {listed64} listed, {from_peb} from PEB64, {scanned} by scan"
            );
        }
    }
    for (w, refusal) in &heaps.refusals {
        eprintln!("{label}: dump-level refusal ({w:?}): {refusal}");
        // A refusal about the leg's own world is a difference: its heap
        // list must be found.
        if *w == width {
            differences += 1;
        }
    }
    // A handful may move while the dump is written; more would make the
    // comparison a sample rather than the walk.
    if unstable > 16 {
        differences += 1;
        eprintln!("{label}: {unstable} blocks changed between the walk and the dump, more than 16");
    }
    eprintln!(
        "{label}: {} heaps listed by HeapWalk, {} blocks compared ({busy} busy, {free} free; {overheads} with HeapWalk's overhead, {spacings} back-end sizes with its spacing), {uncommitted} uncommitted ranges, {unstable} unstable left out, {checked_fields} blocks' fields held to their proof, {differences} differences; walk took {elapsed:?}",
        witness.heaps.len(),
        compared_blocks
    );
    differences
}

fn leg(
    target: &str,
    label: &str,
    width: HeapWidth,
    segment_heap: bool,
    debug_crt: bool,
    writer: Writer,
) {
    if !cfg!(all(windows, target_arch = "x86_64")) {
        skip("not a Windows x86-64 host");
        return;
    }
    let exe = match build(target, label, segment_heap, debug_crt) {
        Ok(exe) => exe,
        Err(reason) => {
            skip(&reason);
            return;
        }
    };
    let writer_exe = match writer {
        Writer::Same => None,
        Writer::Native64 => match build("x86_64-pc-windows-msvc", "x64", false, false) {
            Ok(exe) => Some(exe),
            Err(reason) => {
                skip(&reason);
                return;
            }
        },
    };
    let (witness, dump) = run(&exe, label, writer_exe.as_deref());
    let differences = compare(label, width, &witness, &dump, writer);
    assert_eq!(
        differences, 0,
        "{label}: rdex's heap walk differs from HeapWalk (see above)"
    );
}

/// Builders that meet on a cold cache each get a whole witness (task
/// FLAKE-ROOT). Two tests of this binary build the x64 witness — its own leg
/// and the 64-bit writer of the WOW64 leg — on libtest's threads, and on the
/// first run after the source changed (in the gate, `api_census`'s re-run of
/// this binary) both found the cache empty and linked into one path: the
/// 2026-10-09 gate's `LNK1104`, reproduced in 1 of 12 cold runs. Here four
/// builders start together on a cache of their own; each must come back
/// with a witness that runs.
#[test]
fn builders_that_meet_on_a_cold_cache_each_get_a_whole_witness() {
    if !cfg!(all(windows, target_arch = "x86_64")) {
        skip("not a Windows x86-64 host");
        return;
    }
    if cc::windows_registry::find_tool("x86_64-pc-windows-msvc", "cl.exe").is_none() {
        skip("no cl.exe for x86_64-pc-windows-msvc");
        return;
    }
    let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("heap-witness-race-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    const BUILDERS: usize = 4;
    let start = std::sync::Barrier::new(BUILDERS);
    let answers: Vec<std::thread::Result<Result<PathBuf, String>>> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..BUILDERS)
            .map(|_| {
                s.spawn(|| {
                    start.wait();
                    build_in(&root, "x86_64-pc-windows-msvc", "x64", false, false)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join()).collect()
    });
    let mut failures = Vec::new();
    for (index, answer) in answers.into_iter().enumerate() {
        match answer {
            Ok(Ok(exe)) => {
                // Run with no arguments: the witness answers its usage
                // error (2), which only a whole executable can do.
                match Command::new(&exe).output() {
                    Ok(out) if out.status.code() == Some(2) => {}
                    other => failures.push(format!(
                        "builder {index}: {} did not run as a whole witness: {other:?}",
                        exe.display()
                    )),
                }
            }
            Ok(Err(why)) => failures.push(format!("builder {index}: {why}")),
            Err(panic) => failures.push(format!(
                "builder {index} panicked: {}",
                panic
                    .downcast_ref::<String>()
                    .cloned()
                    .unwrap_or_default()
                    .lines()
                    .filter(|line| line.contains("LNK") || line.contains("did not build"))
                    .collect::<Vec<_>>()
                    .join(" | ")
            )),
        }
    }
    let _ = std::fs::remove_dir_all(&root);
    assert!(
        failures.is_empty(),
        "{BUILDERS} builders on a cold cache:\n{}",
        failures.join("\n")
    );
}

/// The walker's layout tables against this host's own `ntdll` PDBs (x64
/// `System32`, x86 `SysWOW64`), field by field: a monthly update that moves
/// a field the walker reads is caught here, by name, before a dump of that
/// build is walked (the walker itself refuses it as `UnknownLayout`).
#[test]
#[cfg(feature = "pdb-symbols")]
fn the_heap_layout_tables_are_this_hosts_ntdll_pdbs() {
    use pdb::FallibleIterator;
    use std::collections::HashMap;
    if !cfg!(all(windows, target_arch = "x86_64")) {
        skip("not a Windows x86-64 host");
        return;
    }
    for (path, width) in [
        ("C:\\Windows\\System32\\ntdll.dll", HeapWidth::Bits64),
        ("C:\\Windows\\SysWOW64\\ntdll.dll", HeapWidth::Bits32),
    ] {
        let bytes = crate::host_files::read_or_panic(path);
        let image = rdex::PeImage::load(&bytes).expect("ntdll parses");
        let pdb_path = match symbol_store::store_pdb(&image) {
            Ok(p) => p,
            Err(reason) => {
                skip(&reason);
                continue;
            }
        };
        let mut pdb =
            pdb::PDB::open(std::fs::File::open(&pdb_path).expect("open pdb")).expect("pdb");
        let tpi = pdb.type_information().expect("types");
        let mut finder = tpi.finder();
        let mut iter = tpi.iter();
        let mut full: HashMap<String, pdb::TypeIndex> = HashMap::new();
        while let Ok(Some(t)) = iter.next() {
            finder.update(&iter);
            match t.parse() {
                Ok(pdb::TypeData::Class(c)) if !c.properties.forward_reference() => {
                    full.insert(c.name.to_string().into_owned(), t.index());
                }
                Ok(pdb::TypeData::Union(u)) if !u.properties.forward_reference() => {
                    full.insert(u.name.to_string().into_owned(), t.index());
                }
                _ => {}
            }
        }
        let mut checked = 0;
        let pe = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
        let stamp = u32::from_le_bytes(bytes[pe + 8..pe + 12].try_into().unwrap());
        let size = u32::from_le_bytes(bytes[pe + 24 + 56..pe + 24 + 60].try_into().unwrap());
        let fields = rdex::dump_heap::layout_fields_for_ntdll(width, stamp, size)
            .expect("this host ntdll identity has a measured layout");
        for (structure, field, offset) in fields {
            let index = *full
                .get(structure)
                .unwrap_or_else(|| panic!("{path}: the PDB has no {structure}"));
            let (size, fields) = match finder.find(index).and_then(|t| t.parse()) {
                Ok(pdb::TypeData::Class(c)) => (c.size, c.fields),
                Ok(pdb::TypeData::Union(u)) => (u.size, Some(u.fields)),
                _ => panic!("{structure} is not a class or a union"),
            };
            let found = if field == "sizeof" {
                Some(size)
            } else {
                let mut list = fields;
                let mut found = None;
                while let Some(at) = list {
                    let Ok(pdb::TypeData::FieldList(f)) = finder.find(at).and_then(|t| t.parse())
                    else {
                        break;
                    };
                    for member in &f.fields {
                        if let pdb::TypeData::Member(m) = member
                            && m.name.to_string() == field
                        {
                            found = Some(m.offset);
                            break;
                        }
                    }
                    if found.is_some() {
                        break;
                    }
                    list = f.continuation;
                }
                found
            };
            assert_eq!(
                found,
                Some(offset),
                "{path}: {structure}.{field} is at {found:x?} in the host's PDB, the walker's table says {offset:#x}"
            );
            checked += 1;
        }
        // Not vacuous: every field the walker reads at this width.
        let floor = if width == HeapWidth::Bits64 { 63 } else { 39 };
        assert!(
            checked >= floor,
            "{path}: only {checked} layout fields were compared, fewer than the {floor} the walker reads"
        );
        eprintln!(
            "{path}: {checked} layout fields equal the host's PDB ({})",
            pdb_path.display()
        );
    }
}

#[test]
fn the_x64_witness_heaps_equal_heapwalk_block_for_block() {
    leg(
        "x86_64-pc-windows-msvc",
        "x64",
        HeapWidth::Bits64,
        false,
        false,
        Writer::Same,
    );
}

#[test]
fn the_wow64_x86_witness_heaps_equal_heapwalk_block_for_block() {
    leg(
        "i686-pc-windows-msvc",
        "x86",
        HeapWidth::Bits32,
        false,
        false,
        Writer::Same,
    );
}

/// The x86 witness dumped by the 64-bit witness: the native view of a
/// WOW64 process, as a 64-bit writer takes it (an owner's dump's shape: its
/// thread list carries TEB64s, its module list both `ntdll`s), loaded with
/// `MinidumpLoader::load_native_view_of_wow64`. Both worlds' heap lists are
/// captured, so every heap of both is `HeapList` (task K1 fix round 1, I5).
#[test]
fn the_wow64_x86_witness_dumped_by_a_64_bit_writer_equals_heapwalk() {
    leg(
        "i686-pc-windows-msvc",
        "x86-native",
        HeapWidth::Bits32,
        false,
        false,
        Writer::Native64,
    );
}

/// The same witness built with the segment-heap manifest: its process heap
/// and its growable private heaps are segment heaps (its no-serialize and
/// fixed-size heaps stay NT heaps). HeapWalk lists a segment heap's busy
/// blocks only, so that is what is compared for one.
#[test]
fn the_x64_segment_heap_witness_heaps_equal_heapwalk_block_for_block() {
    leg(
        "x86_64-pc-windows-msvc",
        "x64-segment",
        HeapWidth::Bits64,
        true,
        false,
        Writer::Same,
    );
}

/// The witness built with the debug CRT (`/MDd`), x64 and WOW64 x86: every
/// `malloc`, `calloc` and `_malloc_dbg` block it recorded is a CRT debug
/// block of rdex's walk with the same user pointer, size and use, besides
/// the heap blocks equalling HeapWalk's as in the other legs.
#[test]
fn the_debug_crt_heap_blocks_are_refined_to_what_malloc_returned() {
    leg(
        "x86_64-pc-windows-msvc",
        "x64-debug-crt",
        HeapWidth::Bits64,
        false,
        true,
        Writer::Same,
    );
    leg(
        "i686-pc-windows-msvc",
        "x86-debug-crt",
        HeapWidth::Bits32,
        false,
        true,
        Writer::Same,
    );
}

/// The witness with its object set (`objects.cpp`, `/DRDEX_WITNESS_OBJECTS`)
/// as `cargo xtask dump-corpus` builds it, so the gate compiles the C++ the
/// corpus's truth comes from (task DUMP-CORPUS fix round 1). Cached by the
/// three sources' hash.
fn build_objects(target: &str, label: &str) -> Result<PathBuf, String> {
    let tool = cc::windows_registry::find_tool(target, "cl.exe")
        .ok_or_else(|| format!("no cl.exe for {target}"))?;
    let dir_src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/heap_witness");
    let sources = ["heap_witness.c", "objects.cpp", "objects.h"];
    let mut hasher = Sha256::new();
    for s in sources {
        let p = dir_src.join(s);
        hasher.update(std::fs::read(&p).map_err(|e| format!("reading {}: {e}", p.display()))?);
    }
    hasher.update(tool.path().to_string_lossy().as_bytes());
    let digest = hasher.finalize();
    let key: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
    let cache = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(HEAP_WITNESS_CACHE)
        .join(format!("{label}-objects-{key}"));
    if cache.join("heap_witness.exe").is_file() {
        return Ok(cache.join("heap_witness.exe"));
    }
    let directory = shared_tmp::staging(&cache)?;
    let exe = directory.join("heap_witness.exe");
    let mut command = Command::new(tool.path());
    for (k, v) in tool.get_envs() {
        command.env(k, v);
    }
    let output = command
        .current_dir(&directory)
        .args([
            "/nologo",
            "/W3",
            "/MD",
            "/O1",
            "/EHsc",
            "/DRDEX_WITNESS_OBJECTS",
        ])
        .arg(format!("/Fo{}\\", directory.display()))
        .arg(format!("/Fe{}", exe.display()))
        .arg(dir_src.join("heap_witness.c"))
        .arg(dir_src.join("objects.cpp"))
        .output()
        .map_err(|e| format!("running cl.exe: {e}"))?;
    if !output.status.success() || !exe.is_file() {
        panic!(
            "the object witness did not build for {target}: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    shared_tmp::publish(&directory, &cache, "heap_witness.exe")
}

/// The object witness builds for x64 and x86, parks, and on release writes
/// a truth that names its objects, freed objects, vftables with their
/// destructor chains, and ends with `done`.
#[test]
fn the_object_witness_builds_parks_and_writes_its_truth() {
    use std::io::{BufRead, Write};
    if !cfg!(all(windows, target_arch = "x86_64")) {
        skip("not a Windows x86-64 host");
        return;
    }
    for (target, label) in [
        ("x86_64-pc-windows-msvc", "x64"),
        ("i686-pc-windows-msvc", "x86"),
    ] {
        let exe = match build_objects(target, label) {
            Ok(exe) => exe,
            Err(reason) => {
                skip(&reason);
                return;
            }
        };
        let dir = crate::run_directory::process_directory("heap-oracle-")
            .join(format!("{label}-objects"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let truth = dir.join("truth.json");
        let mut child = Command::new(&exe)
            .arg("--park")
            .arg(&truth)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("starting the object witness");
        let mut line = String::new();
        std::io::BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert!(line.starts_with("parked\t"), "{label}: {line:?}");
        child.stdin.take().unwrap().write_all(b"\n").unwrap();
        let status = child.wait().unwrap();
        assert!(status.success(), "{label}: the witness exited {status}");
        let text = std::fs::read_to_string(&truth).expect("the truth");
        for want in [
            "\"objects\":[",
            "\"freed\":[",
            "\"chain\":[",
            "\"class\":\"Shape\"",
            "\"done\":",
        ] {
            assert!(text.contains(want), "{label}: the truth has no {want}");
        }
    }
}
