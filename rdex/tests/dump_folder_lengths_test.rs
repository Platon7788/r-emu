//! Task R42: a module file whose manifest size differs from its length.
//! The module's own PE header decides which of the two is right (the
//! owner's rule, in the spirit of `PE0284`: the header beats the passport).
//!
//! * (a) The header's mapped extent equals the file's length: the whole file
//!   is served, and `PE0283` is a note naming the manifest's defect with the
//!   file's, the manifest's and the header's numbers.
//! * (b) The header agrees with the manifest: the manifest's size governs,
//!   and the note names the file's length. A file shorter than both is
//!   still `Degraded`: the bytes past its end are `Absent`.
//! * (c) The header agrees with neither, or there is no readable header:
//!   the shorter governs, `PE0283` `Degraded` as before. A region never
//!   consults a header, even when its bytes are a PE's.
//!
//! The mapped extent is `SizeOfImage` as the producer wrote it, which in v1
//! (and the passport dialect) is the restored `SizeOfImage` plus the
//! `.idata2` appendix. Synthetic folders only; every value is invented.

#[path = "dump_folder_fixture/mod.rs"]
mod fixture;

use std::path::Path;

use rdex::DiskImageOptions;
use rdex::cancel::ReadOptions;
use rdex::diagnostics::Severity;
use rdex::dump_folder::DumpFolder;
use rdex::origin::OriginSet;
use rdex::process_snapshot::{ProcessSnapshot, SnapshotKey};
use remu64::memory::MemoryTrait;
use serde_json::json;

use fixture::{IDATA2, SIZE, V1, V2, dir, image, passport, v1_module};

const BASE: u64 = 0x1000_0000;

/// What a module file of a folder gave: the bytes its pieces map, its
/// `PE0283` findings, and the snapshot.
struct Opened {
    mapped: u64,
    lengths: Vec<(Severity, String)>,
    snapshot: ProcessSnapshot,
}

fn open(root: &Path, file: &str) -> Opened {
    let loaded = DumpFolder::load(root, &ReadOptions::new()).expect("the folder loads");
    let mapped = loaded
        .pieces_for_oracle()
        .iter()
        .filter(|(_, _, path, _)| path.ends_with(file))
        .map(|(_, len, _, _)| len)
        .sum();
    let lengths = loaded
        .diagnostics()
        .by_code("PE0283")
        .iter()
        .map(|r| (r.severity, r.message.clone()))
        .collect();
    let snapshot = loaded
        .into_snapshot(&DiskImageOptions::new().nt_symbol_path(false))
        .expect("the snapshot");
    Opened {
        mapped,
        lengths,
        snapshot,
    }
}

fn key(s: &ProcessSnapshot) -> SnapshotKey {
    s.key(&ReadOptions::new())
        .expect("the files read")
        .expect("a folder has a key")
}

fn byte(s: &ProcessSnapshot, addr: u64) -> Option<u8> {
    let mut buf = [0u8; 1];
    s.memory(OriginSet::CURRENT)
        .read(addr, &mut buf)
        .ok()
        .map(|()| buf[0])
}

/// The appendix of the module at `BASE`, as `(rva, len, every byte)`.
fn appendix(s: &ProcessSnapshot) -> Option<(u32, usize, Vec<u8>)> {
    let (rva, bytes) = s.module_at(BASE)?.producer_appendix()?;
    let mut distinct = bytes.to_vec();
    distinct.sort_unstable();
    distinct.dedup();
    Some((rva, bytes.len(), distinct))
}

const FILE_GOVERNS: &str = "a module's file length differs from its declared size, and its PE header's mapped extent is the file length: the header wins, the whole file is served, and the declared size is the producer's defect";
const DECLARED_GOVERNS_LONGER: &str = "a module's file length differs from its declared size, and its PE header's mapped extent is the declared size: the declared size governs, and the file's bytes past it are not served";
const DECLARED_GOVERNS_SHORTER: &str = "a module's file length differs from its declared size, and its PE header's mapped extent is the declared size: the declared size governs, and the bytes past the file's end are Absent";
const SHORTER_GOVERNS: &str = "a module's file length differs from its declared size: the shorter governs, and the rest is Absent";

fn finding(reason: &str, example: &str) -> String {
    format!("{reason} (1: {example})")
}

/// The v1 module file of the fixture: the image (`SIZE`) and its `.idata2`
/// appendix (`IDATA2` bytes of `0x1D`); `SizeOfImage` as written is
/// `SIZE + IDATA2`, the file's length.
fn v1_file() -> Vec<u8> {
    v1_module(image(false, BASE, true), 0x1D)
}

/// (a), v1, the appendix variant: the manifest's `bytes` is short, the
/// header's `SizeOfImage` as written (the restored one plus the appendix) is
/// the file's length. The image is mapped to the restored `SizeOfImage`,
/// the appendix is kept whole off the address space, and the finding is a
/// note.
#[test]
fn v1_a_the_header_matches_the_file_so_the_whole_file_is_served() {
    let root = dir("lengths-v1-a");
    let file = v1_file();
    let len = file.len() as u64;
    assert_eq!(len, u64::from(SIZE + IDATA2));
    V1::new(32, BASE)
        .module("main.bin", file)
        .declare("main.bin", 0x2000)
        .write(&root);
    let o = open(&root, "main.bin");
    assert_eq!(
        o.mapped,
        u64::from(SIZE),
        "the image to its restored SizeOfImage"
    );
    assert_eq!(
        byte(&o.snapshot, BASE + 0x3000),
        Some(0x44),
        ".data, past the declared 0x2000"
    );
    assert_eq!(
        appendix(&o.snapshot),
        Some((SIZE, IDATA2 as usize, vec![0x1D])),
        "the appendix whole"
    );
    assert_eq!(
        o.lengths,
        vec![(
            Severity::Note,
            finding(
                FILE_GOVERNS,
                &format!("main.bin: file {len}, declared 8192, header {len}")
            )
        )]
    );
    // The key's member is the whole file, as before (its size is the file's
    // length, its bytes hashed whole).
    let k = key(&o.snapshot);
    assert_eq!((k.files, k.bytes), (1, len));
}

/// (a), v1, no appendix: a module file whose `SizeOfImage` is its length.
#[test]
fn v1_a_without_an_appendix() {
    let root = dir("lengths-v1-a-plain");
    let file = image(false, BASE, true);
    let len = file.len() as u64;
    V1::new(32, BASE)
        .module("main.bin", file)
        .declare("main.bin", 0x1000)
        .write(&root);
    let o = open(&root, "main.bin");
    assert_eq!(o.mapped, len);
    assert_eq!(byte(&o.snapshot, BASE + 0x3000), Some(0x44));
    assert_eq!(appendix(&o.snapshot), None);
    assert_eq!(
        o.lengths,
        vec![(
            Severity::Note,
            finding(
                FILE_GOVERNS,
                &format!("main.bin: file {len}, declared 4096, header {len}")
            )
        )]
    );
}

/// (b), v1, a longer file: the header and the manifest agree on
/// `SIZE + IDATA2`, the file holds a page more. The manifest's size governs:
/// the appendix ends where both say, not at the file's end.
#[test]
fn v1_b_the_header_matches_the_manifest_and_the_file_is_longer() {
    let root = dir("lengths-v1-b-longer");
    let mut file = v1_file();
    let declared = file.len() as u64;
    file.extend(std::iter::repeat_n(0xEE, 0x1000));
    let len = file.len() as u64;
    V1::new(32, BASE)
        .module("main.bin", file)
        .declare("main.bin", declared)
        .write(&root);
    let o = open(&root, "main.bin");
    assert_eq!(o.mapped, u64::from(SIZE));
    assert_eq!(
        appendix(&o.snapshot),
        Some((SIZE, IDATA2 as usize, vec![0x1D])),
        "the appendix to the declared size, no byte past it"
    );
    assert_eq!(
        o.lengths,
        vec![(
            Severity::Note,
            finding(
                DECLARED_GOVERNS_LONGER,
                &format!("main.bin: file {len}, declared {declared}, header {declared}")
            )
        )]
    );
}

/// (b), v1, a shorter file: the header and the manifest agree, the file ends
/// early. The bytes past its end are `Absent`, and the finding is
/// `Degraded`.
#[test]
fn v1_b_the_header_matches_the_manifest_and_the_file_is_shorter() {
    let root = dir("lengths-v1-b-shorter");
    let mut file = v1_file();
    let declared = file.len() as u64;
    file.truncate(0x3000);
    V1::new(32, BASE)
        .module("main.bin", file)
        .declare("main.bin", declared)
        .write(&root);
    let o = open(&root, "main.bin");
    assert_eq!(o.mapped, 0x3000, "never more than the file holds");
    assert_eq!(byte(&o.snapshot, BASE + 0x3000), None);
    assert_eq!(appendix(&o.snapshot), None);
    assert_eq!(
        o.lengths,
        vec![(
            Severity::Degraded,
            finding(
                DECLARED_GOVERNS_SHORTER,
                &format!("main.bin: file 12288, declared {declared}, header {declared}")
            )
        )]
    );
}

/// (c), v1: the header agrees with neither the file nor the manifest, so the
/// shorter governs as before. Unchanged by R42, so green before it too.
#[test]
fn v1_c_the_header_matches_neither_so_the_shorter_governs() {
    let root = dir("lengths-v1-c");
    let mut file = v1_file();
    file.truncate(0x4800);
    V1::new(32, BASE)
        .module("main.bin", file)
        .declare("main.bin", 0x2000)
        .write(&root);
    let o = open(&root, "main.bin");
    assert_eq!(o.mapped, 0x2000);
    assert_eq!(byte(&o.snapshot, BASE + 0x2000), None);
    assert_eq!(
        o.lengths,
        vec![(
            Severity::Degraded,
            finding(SHORTER_GOVERNS, "main.bin: file 18432, declared 8192")
        )]
    );
}

/// (c), a region: no header is consulted, even when the region's bytes are
/// a PE image whose `SizeOfImage` is the file's length.
#[test]
fn c_a_region_never_consults_a_header() {
    let root = dir("lengths-region");
    let at = 0x2000_0000u64;
    let mut folder = V1::new(32, BASE).module("main.bin", v1_file()).region(
        at,
        image(false, at, true),
        "R",
        "DataMemoryReadOnly",
    );
    folder.regions["regions"][0]["size"] = json!(0x2000);
    let file = folder.regions["regions"][0]["file"]
        .as_str()
        .unwrap()
        .to_string();
    folder.write(&root);
    let o = open(&root, &file);
    assert_eq!(o.mapped, 0x2000);
    assert_eq!(
        o.lengths,
        vec![(
            Severity::Degraded,
            finding(
                "a region's file length differs from its declared size: the shorter governs, and the rest is Absent",
                &format!("{file}: file 16384, declared 8192")
            )
        )]
    );
}

/// A v2 folder of one module, `captured` at `BASE`, with the manifest's
/// `size` and `file_size` (and the module's `MEM_IMAGE` row) set; the
/// captured file's name.
fn v2(root: &Path, captured: Vec<u8>, size: u64, file_size: u64, wipe_header: bool) -> String {
    let mut folder = V2::new(32, false);
    folder.module("main.bin", BASE, captured, 0);
    let m = &mut folder.manifest["modules"][0];
    m["size"] = json!(size);
    m["original_header_size"] = json!(size);
    m["derived_image_size"] = json!(size);
    m["file_size"] = json!(file_size);
    let file = m["capture_file"].as_str().unwrap().to_string();
    folder.manifest["regions"][0]["size"] = json!(size);
    if wipe_header {
        let captured = folder
            .files
            .iter_mut()
            .find(|(name, _)| *name == file)
            .unwrap();
        captured.1[..2].copy_from_slice(b"XX");
    }
    folder.write(root);
    file
}

/// (a), v2 (vex0r): `file_size` is short, the captured header's
/// `SizeOfImage` is the file's length: the whole file is mapped.
#[test]
fn v2_a_the_header_matches_the_file_so_the_whole_file_is_served() {
    let root = dir("lengths-v2-a");
    let file = v2(
        &root,
        image(false, BASE, true),
        u64::from(SIZE),
        0x2000,
        false,
    );
    let o = open(&root, &file);
    assert_eq!(o.mapped, u64::from(SIZE));
    assert_eq!(byte(&o.snapshot, BASE + 0x3000), Some(0x44));
    assert_eq!(
        o.lengths,
        vec![(
            Severity::Note,
            finding(
                FILE_GOVERNS,
                &format!("{file}: file 16384, declared 8192, header 16384")
            )
        )]
    );
}

/// (b), v2 (vex0r), a longer file: the header and `file_size` agree on
/// `SIZE`; the captured file holds a page more, which is not served.
#[test]
fn v2_b_the_header_matches_the_manifest_and_the_file_is_longer() {
    let root = dir("lengths-v2-b-longer");
    let mut captured = image(false, BASE, true);
    captured.extend(std::iter::repeat_n(0xEE, 0x1000));
    let file = v2(&root, captured, u64::from(SIZE), u64::from(SIZE), false);
    let o = open(&root, &file);
    assert_eq!(o.mapped, u64::from(SIZE));
    assert_eq!(byte(&o.snapshot, BASE + u64::from(SIZE)), None);
    assert_eq!(
        o.lengths,
        vec![(
            Severity::Note,
            finding(
                DECLARED_GOVERNS_LONGER,
                &format!("{file}: file 20480, declared 16384, header 16384")
            )
        )]
    );
}

/// (b), v2 (vex0r), a shorter file: `Degraded`, the bytes past its end
/// `Absent`.
#[test]
fn v2_b_the_header_matches_the_manifest_and_the_file_is_shorter() {
    let root = dir("lengths-v2-b-shorter");
    let mut captured = image(false, BASE, true);
    captured.truncate(0x3000);
    let file = v2(&root, captured, u64::from(SIZE), u64::from(SIZE), false);
    let o = open(&root, &file);
    assert_eq!(o.mapped, 0x3000);
    assert_eq!(byte(&o.snapshot, BASE + 0x3000), None);
    assert_eq!(
        o.lengths,
        vec![(
            Severity::Degraded,
            finding(
                DECLARED_GOVERNS_SHORTER,
                &format!("{file}: file 12288, declared 16384, header 16384")
            )
        )]
    );
}

/// (c), v2 (vex0r): a captured file with no readable header (its `MZ`
/// wiped): the shorter governs, as before.
#[test]
fn v2_c_no_readable_header_so_the_shorter_governs() {
    let root = dir("lengths-v2-c");
    let file = v2(
        &root,
        image(false, BASE, true),
        u64::from(SIZE),
        0x2000,
        true,
    );
    let o = open(&root, &file);
    assert_eq!(o.mapped, 0x2000);
    assert_eq!(
        o.lengths,
        vec![(
            Severity::Degraded,
            finding(
                SHORTER_GOVERNS,
                &format!("{file}: file 16384, declared 8192")
            )
        )]
    );
}

/// (a), the passport dialect, the appendix variant: the module's file is
/// the v1 shape (`SizeOfImage` as written covers the `.idata2` appendix),
/// `size` is the restored `SizeOfImage`, `file_size` is short. The image is
/// mapped to `size` and the appendix past it is kept.
#[test]
fn passport_a_the_header_matches_the_file_so_the_appendix_is_kept() {
    let root = dir("lengths-passport-a");
    let file = v1_file();
    let len = file.len() as u64;
    passport(
        &root,
        "main.bin",
        BASE,
        &file,
        u64::from(SIZE),
        Some(0x2000),
    );
    let o = open(&root, "main.bin");
    assert_eq!(o.mapped, u64::from(SIZE));
    assert_eq!(byte(&o.snapshot, BASE + 0x3000), Some(0x44));
    assert_eq!(
        appendix(&o.snapshot),
        Some((SIZE, IDATA2 as usize, vec![0x1D]))
    );
    assert_eq!(
        o.lengths,
        vec![(
            Severity::Note,
            finding(
                FILE_GOVERNS,
                &format!("main.bin: file {len}, declared 8192, header {len}")
            )
        )]
    );
}

/// (b), the passport dialect: the header and `file_size` agree, the file
/// holds a page more; the appendix ends where both say.
#[test]
fn passport_b_the_header_matches_the_manifest_and_the_file_is_longer() {
    let root = dir("lengths-passport-b");
    let mut file = v1_file();
    let declared = file.len() as u64;
    file.extend(std::iter::repeat_n(0xEE, 0x1000));
    let len = file.len() as u64;
    passport(
        &root,
        "main.bin",
        BASE,
        &file,
        u64::from(SIZE),
        Some(declared),
    );
    let o = open(&root, "main.bin");
    assert_eq!(o.mapped, u64::from(SIZE));
    assert_eq!(
        appendix(&o.snapshot),
        Some((SIZE, IDATA2 as usize, vec![0x1D]))
    );
    assert_eq!(
        o.lengths,
        vec![(
            Severity::Note,
            finding(
                DECLARED_GOVERNS_LONGER,
                &format!("main.bin: file {len}, declared {declared}, header {declared}")
            )
        )]
    );
}
