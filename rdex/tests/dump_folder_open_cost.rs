//! Task ARCH-AUDIT-2a2, VectRE's A2: an open is lazy. `DumpFolder::load`
//! and the snapshot made of its parts read the manifests and the headers
//! the plan needs, and map every other byte; only `key()` may read
//! everything.
//!
//! **The count is the operating system's, not rdex's.** Each open is
//! measured by the process's `ReadTransferCount` (`GetProcessIoCounters`),
//! the bytes every `ReadFile` of this process moved, so a read rdex does
//! not count itself is counted here; the pages a mapping faults in are
//! paging I/O and are not in it, which is the point: a mapped byte is not
//! read at open. One test in its own binary, so no other test's reads land
//! inside a measurement. The disk-image search is not run (`from_parts`
//! without `.files`): it reads the host's files at the paths the folder
//! recorded, which is the snapshot's choice, not the folder's.
//!
//! **Floor:** the measurement sees at least the manifests' bytes (a counter
//! that saw nothing proves nothing). **Caps:** the manifests, plus 16 KiB
//! for each module file (its header page, more of the section table when
//! it needs it, the CodeView record, the `.idata2` or appendix tail the
//! plan checks), plus 64 KiB; and the read *operations* (`ReadOperationCount`):
//! one per 64 KiB of the manifests, 16 per module file, plus 32. A region
//! file is mapped, never read, so it has no share of either cap: an open
//! that touched each of the largest folder's 9,454 region files once would be red on
//! the operations however few bytes it read (fix round 1, review I3: a
//! 512-byte read per region file passed the old byte-only cap). A
//! synthetic folder whose region file is 32 MiB proves the cap is not met
//! by the folder being small.
//! A Memory64 container supplies a header read at each embedded module
//! base. Those headers receive the same allowance as module files;
//! container ranges and region files receive none.
//!
//! **Measured** 2026-10-19 on the 21 local corpus folders that open: beyond
//! the manifests, 2.0–11.2 KiB and 9.0–11.1 read operations per module file
//! (the most bytes, a v1 folder, 927 KB over 83 files), so the caps are
//! about 1.4 times the most. rdex's own count (`bytes_read_for_oracle`) and the
//! system's differ by 23 bytes on a v2 folder and none on a v1 one: the
//! `.capture-owner` file, read by the release check. Held too: the system's
//! count is never below rdex's, and at most [`UNCOUNTED`] above it.

#[path = "dump_folder_local/mod.rs"]
mod dump_folder_local;
#[path = "dump_folder_fixture/mod.rs"]
mod fixture;

use std::path::Path;

use rdex::cancel::ReadOptions;
use rdex::dump_folder::DumpFolder;
use rdex::process_snapshot::ProcessSnapshot;

use fixture::{V1, V2, dir, image, v1_module};

#[repr(C)]
#[derive(Default)]
struct IoCounters {
    read_operations: u64,
    write_operations: u64,
    other_operations: u64,
    read_transfer: u64,
    write_transfer: u64,
    other_transfer: u64,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> isize;
    fn GetProcessIoCounters(process: isize, counters: *mut IoCounters) -> i32;
}

/// The read operations and the bytes this process's reads have moved so
/// far.
fn read_counters() -> (u64, u64) {
    let mut counters = IoCounters::default();
    // SAFETY: the pseudo-handle of the current process needs no closing,
    // and `counters` is a live, writable IO_COUNTERS (six u64, the layout
    // the call writes).
    let ok = unsafe { GetProcessIoCounters(GetCurrentProcess(), &mut counters) };
    assert_ne!(ok, 0, "GetProcessIoCounters failed");
    (counters.read_operations, counters.read_transfer)
}

const SLACK: u64 = 64 * 1024;
const PER_MODULE_FILE: u64 = 16 * 1024;
/// What an open may read that rdex does not count: `.capture-owner`.
const UNCOUNTED: u64 = 4096;
/// The read operations an open may make: one per 64 KiB of the manifests
/// (the reader's buffer), [`OPS_PER_MODULE_FILE`] per module file, and
/// [`OPS_SLACK`]. A region file is mapped, never read, so it has no share.
const OPS_PER_MODULE_FILE: u64 = 16;
const OPS_SLACK: u64 = 32;

struct Open {
    read: u64,
    ops: u64,
    counted: u64,
    modules: usize,
    module_files: u64,
    embedded_headers: u64,
    region_files: u64,
    manifests: u64,
}

fn file_len(path: &Path) -> u64 {
    std::fs::metadata(path).map_or(0, |m| m.len())
}

/// One open: `load`, then `from_parts`, measured.
fn open(folder: &Path) -> Open {
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(folder.join("dump_manifest.json")).unwrap()).unwrap();
    let has_memory64 = manifest["memory64_ranges"]
        .as_array()
        .is_some_and(|r| !r.is_empty());
    let options = ReadOptions::new();
    let (ops_before, before) = read_counters();
    let loaded =
        DumpFolder::load(folder, &options).unwrap_or_else(|r| panic!("{}: {r}", folder.display()));
    let counted = loaded.bytes_read_for_oracle();
    let pieces = loaded.pieces_for_oracle();
    let embedded_headers = loaded
        .passport()
        .modules
        .iter()
        .filter(|module| {
            let at = pieces.partition_point(|piece| piece.0 <= module.base);
            let mapped = at
                .checked_sub(1)
                .and_then(|i| pieces.get(i))
                .is_some_and(|piece| module.base - piece.0 < piece.1);
            has_memory64 && module.in_snapshot && module.captured_file.is_none() && mapped
        })
        .count() as u64;
    let module_files = loaded
        .passport()
        .modules
        .iter()
        .map(|m| u64::from(m.captured_file.is_some()) + u64::from(m.analysis_file.is_some()))
        .sum();
    let region_files = loaded
        .passport()
        .regions
        .iter()
        .filter(|r| r.file.is_some())
        .count() as u64;
    let parts = loaded
        .into_parts()
        .unwrap_or_else(|r| panic!("{}: {r}", folder.display()));
    let snapshot =
        ProcessSnapshot::from_parts(parts).unwrap_or_else(|r| panic!("{}: {r}", folder.display()));
    let (ops_after, after) = read_counters();
    Open {
        read: after - before,
        ops: ops_after - ops_before,
        counted,
        modules: snapshot.modules().len(),
        module_files,
        embedded_headers,
        region_files,
        manifests: file_len(&folder.join("dump_manifest.json"))
            + file_len(&folder.join("regions_manifest.json")),
    }
}

/// `Err` naming the folder when `o` is past the floor or the cap.
fn held(name: &str, o: &Open) -> Result<String, String> {
    let header_sources = o.module_files + o.embedded_headers;
    let cap = o.manifests + PER_MODULE_FILE * header_sources + SLACK;
    let ops_cap = o.manifests / (64 * 1024) + OPS_PER_MODULE_FILE * header_sources + OPS_SLACK;
    let line = format!(
        "{name}: read {} bytes in {} operations (rdex counted {} bytes), manifests {}, {} module(s), {} module file(s), {} embedded header(s), {} region file(s), cap {cap} bytes and {ops_cap} operations",
        o.read,
        o.ops,
        o.counted,
        o.manifests,
        o.modules,
        o.module_files,
        o.embedded_headers,
        o.region_files
    );
    if o.ops > ops_cap {
        return Err(format!(
            "{line}: above the operations cap, so the open reads files it should map (a region file has no share of it)"
        ));
    }
    if o.read < o.manifests {
        return Err(format!(
            "{line}: below the floor of the manifests' bytes, so the counter did not see the open"
        ));
    }
    if o.read > cap {
        return Err(format!(
            "{line}: above the cap, so the open read bytes it maps"
        ));
    }
    if o.read < o.counted || o.read - o.counted > UNCOUNTED {
        return Err(format!(
            "{line}: the system's count and rdex's differ by more than the {UNCOUNTED} bytes of .capture-owner, so bytes_read_for_oracle does not count what the open reads"
        ));
    }
    Ok(line)
}

/// The local corpus (see `dump_folder_local`), or a skip that
/// `RDEX_REQUIRE_DUMP_FOLDER_CORPUS=1` turns into a failure.
fn corpus() -> Option<dump_folder_local::Local> {
    let required = std::env::var("RDEX_REQUIRE_DUMP_FOLDER_CORPUS").as_deref() == Ok("1");
    dump_folder_local::local(required, "the open cost on the corpus")
}

#[test]
fn an_open_reads_the_manifests_and_headers_and_maps_the_rest() {
    let mut failed = Vec::new();
    let mut lines = Vec::new();
    let big = vec![0x5Au8; 32 << 20];

    // Synthetic: a v1 and a v2 folder, each with a 32 MiB region file.
    let v1_dir = dir("open-cost-v1");
    V1::new(64, 0x1_8000_0000)
        .module(
            "main.bin",
            v1_module(image(true, 0x1_8000_0000, true), 0x11),
        )
        .region(0x2000_0000, big.clone(), "RW", "DataMemoryWritable")
        .write(&v1_dir);
    let v2_dir = dir("open-cost-v2");
    let mut v2 = V2::new(64, false);
    v2.module(
        "main.bin",
        0x1_4000_0000,
        image(true, 0x1_4000_0000, true),
        0x200,
    );
    v2.row(
        0x3000_0000,
        big.len() as u64,
        "commit",
        "private",
        0x04,
        0x3000_0000,
        Some(big),
    );
    v2.write(&v2_dir);
    let m64_dir = dir("open-cost-memory64");
    fixture::memory64().write(&m64_dir);
    for (name, folder) in [
        ("synthetic v1", &v1_dir),
        ("synthetic v2", &v2_dir),
        ("synthetic Memory64", &m64_dir),
    ] {
        let o = open(folder);
        match held(name, &o) {
            Ok(line) => lines.push(line),
            Err(e) => failed.push(e),
        }
    }

    let mut corpus_opened = 0;
    if let Some(local) = corpus() {
        for name in local.opens() {
            let folder = local.root.join(name);
            // A warm-up open, unmeasured, so every measured open meets the
            // same file cache.
            if let Err(e) = DumpFolder::load(&folder, &ReadOptions::new()) {
                failed.push(format!("{name}: the taxonomy says it opens: {e}"));
                continue;
            }
            let o = open(&folder);
            corpus_opened += 1;
            match held(name, &o) {
                Ok(line) => lines.push(line),
                Err(e) => failed.push(e),
            }
        }
        assert!(
            corpus_opened >= 21,
            "{corpus_opened} corpus folder(s) opened; the corpus's 21 that open are the floor"
        );
    }
    for line in &lines {
        eprintln!("{line}");
    }
    assert!(
        failed.is_empty(),
        "{} open(s) outside the floor or the cap:\n{}",
        failed.len(),
        failed.join("\n")
    );
}
