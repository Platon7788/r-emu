//! The heap walker against the host OS (task K1): `rdex::dump_heap` over a
//! full-memory dump of a witness process must equal the witness's own
//! `HeapWalk` at the same point, block for block — address, size, busy or
//! free.
//!
//! The witness (`tests/heap_witness/heap_witness.c`) is compiled at test
//! time by the host's `cl.exe`, once for x64 and once for x86 (a WOW64
//! process, dumped by a 32-bit writer: the view rdex presents). It builds
//! private heaps with and without the LFH, a fixed-size heap, an executable
//! heap and an empty one, allocates many sizes (LFH-eligible ones among
//! them), frees every third block, makes a block above the virtual
//! threshold, walks every heap with `HeapWalk` into static storage, and has
//! a second copy of itself write the dump before it formats a byte of the
//! walk.
//!
//! Skipped on a host that is not Windows x64 or has no MSVC; with
//! `RDEX_REQUIRE_HEAP_ORACLE=1` the skip is a failure.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(feature = "pdb-symbols")]
mod symbol_store;

use rdex::MinidumpLoader;
use rdex::cancel::ReadOptions;
use rdex::dump_heap::{BlockState, HeapWidth, walk_dump_heaps};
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
    let directory = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("heap-witness")
        .join(format!("{label}-{key}"));
    let exe = directory.join("heap_witness.exe");
    if exe.is_file() {
        return Ok(exe);
    }
    std::fs::create_dir_all(&directory).map_err(|e| e.to_string())?;
    let mut command = Command::new(tool.path());
    for (k, v) in tool.env() {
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
        for (k, v) in tool.env() {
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
    Ok(exe)
}

/// Run the witness: its walk and its dump.
fn run(exe: &Path, label: &str) -> (Witness, PathBuf) {
    let directory = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("heap-oracle")
        .join(label);
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).expect("creating the run directory");
    let tsv = directory.join("walk.tsv");
    let dmp = directory.join("witness.dmp");
    let status = Command::new(exe)
        .arg(&tsv)
        .arg(&dmp)
        .status()
        .expect("running the heap witness");
    assert!(status.success(), "the heap witness exited {status}");
    let witness = parse(&std::fs::read_to_string(&tsv).expect("reading the walk"));
    (witness, dmp)
}

/// Compare rdex's walk of the dump with the witness's `HeapWalk`, and
/// return the number of differences (printing up to a few of each kind).
fn compare(label: &str, width: HeapWidth, witness: &Witness, dump: &Path) -> usize {
    let loader = MinidumpLoader::load(dump).expect("loading the witness dump");
    let started = std::time::Instant::now();
    let heaps = walk_dump_heaps(&loader, &ReadOptions::new()).expect("no probe, no cancel");
    let elapsed = started.elapsed();
    let mut differences = 0usize;
    let mut report = |what: &str, detail: String| {
        differences += 1;
        if differences <= 40 || std::env::var_os("K1_ALL").is_some() {
            eprintln!("{label}: {what}: {detail}");
        }
    };
    let ours: BTreeMap<u64, &rdex::dump_heap::Heap> = heaps
        .heaps
        .iter()
        .filter(|heap| heap.width == width)
        .map(|heap| (heap.base, heap))
        .collect();
    let mut compared_blocks = 0usize;
    let mut busy = 0usize;
    let mut free = 0usize;
    let mut uncommitted = 0usize;
    let mut unstable = 0usize;
    for &handle in &witness.heaps {
        let Some(heap) = ours.get(&handle) else {
            report("heap missing", format!("{handle:#x}"));
            continue;
        };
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
        let mine: BTreeMap<u64, &rdex::dump_heap::HeapBlock> = heap
            .blocks
            .iter()
            .filter(|b| match heap.kind {
                // HeapWalk lists only the busy blocks of a segment heap.
                rdex::dump_heap::HeapKind::Segment => b.state == BlockState::Busy,
                _ => matches!(b.state, BlockState::Busy | BlockState::Free),
            })
            .map(|b| (b.user_address, b))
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
                    if !state_ok || block.user_size != entry.size {
                        report(
                            "block differs",
                            format!(
                                "heap {handle:#x} data {data:#x}: HeapWalk size {:#x} overhead {:#x} flags {:#x}; rdex {block:?}",
                                entry.size, entry.overhead, entry.flags
                            ),
                        );
                    } else if is_busy {
                        busy += 1;
                    } else {
                        free += 1;
                    }
                }
            }
        }
        for (&data, block) in &mine {
            if !theirs.contains_key(&data) && !moved.contains(&data) {
                report("block extra", format!("heap {handle:#x}: {block:?}"));
            }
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
    let crt: BTreeMap<u64, &rdex::dump_heap::CrtDebugBlock> = heaps
        .heaps
        .iter()
        .filter(|h| h.width == width)
        .flat_map(|h| h.crt_debug_blocks.iter())
        .map(|c| (c.user_address, c))
        .collect();
    let mut crt_matched = 0usize;
    for &(pointer, size, block_use) in &witness.crt {
        let expected_use = match block_use & 0xffff {
            1 => rdex::dump_heap::CrtBlockUse::Normal,
            4 => rdex::dump_heap::CrtBlockUse::Client,
            other => panic!("the witness records no block use {other}"),
        };
        match crt.get(&pointer) {
            Some(c)
                if c.user_size == size
                    && c.block_use == expected_use
                    && u32::from(c.subtype) == block_use >> 16 =>
            {
                crt_matched += 1;
            }
            other => {
                differences += 1;
                eprintln!(
                    "{label}: CRT block {pointer:#x} of {size:#x} (use {block_use:#x}): rdex {other:?}"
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
            if heap.discovery == rdex::dump_heap::Discovery::HeapList {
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
    // A WOW64 dump written by a 32-bit writer carries no 64-bit heap list:
    // its 64-bit heaps come from PEB64.ProcessHeap and from the scan of
    // region starts (measured: one of each on this host).
    if width == HeapWidth::Bits32 {
        let scanned = heaps
            .heaps
            .iter()
            .filter(|h| {
                h.width == HeapWidth::Bits64
                    && h.discovery == rdex::dump_heap::Discovery::SignatureScan
            })
            .count();
        let from_peb = heaps
            .heaps
            .iter()
            .filter(|h| {
                h.width == HeapWidth::Bits64
                    && h.discovery == rdex::dump_heap::Discovery::ProcessHeap
            })
            .count();
        if scanned == 0 || from_peb != 1 {
            differences += 1;
            eprintln!(
                "{label}: 64-bit heaps: {from_peb} from PEB64, {scanned} by scan (expected 1 and at least 1)"
            );
        }
    }
    for (w, refusal) in &heaps.refusals {
        eprintln!("{label}: dump-level refusal ({w:?}): {refusal}");
    }
    // A handful may move while the dump is written; more would make the
    // comparison a sample rather than the walk.
    if unstable > 16 {
        differences += 1;
        eprintln!("{label}: {unstable} blocks changed between the walk and the dump, more than 16");
    }
    eprintln!(
        "{label}: {} heaps listed by HeapWalk, {} blocks compared ({busy} busy, {free} free), {uncommitted} uncommitted ranges, {unstable} unstable left out, {differences} differences; walk took {elapsed:?}",
        witness.heaps.len(),
        compared_blocks
    );
    differences
}

fn leg(target: &str, label: &str, width: HeapWidth, segment_heap: bool, debug_crt: bool) {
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
    let (witness, dump) = run(&exe, label);
    let differences = compare(label, width, &witness, &dump);
    assert_eq!(
        differences, 0,
        "{label}: rdex's heap walk differs from HeapWalk (see above)"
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
        let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("reading {path}: {e}"));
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
        for (structure, field, offset) in rdex::dump_heap::layout_fields(width) {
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
    );
    leg(
        "i686-pc-windows-msvc",
        "x86-debug-crt",
        HeapWidth::Bits32,
        false,
        true,
    );
}
