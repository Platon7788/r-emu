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
    /// Every finding, as `(code, severity, message)`.
    all: Vec<(&'static str, Severity, String)>,
    snapshot: ProcessSnapshot,
}

impl Opened {
    fn coded(&self, code: &str) -> Vec<(Severity, String)> {
        self.all
            .iter()
            .filter(|(c, _, _)| *c == code)
            .map(|(_, s, m)| (*s, m.clone()))
            .collect()
    }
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
    let all = loaded
        .diagnostics()
        .iter()
        .map(|r| (r.code, r.severity, r.message.clone()))
        .collect();
    let snapshot = loaded
        .into_snapshot(&DiskImageOptions::searching().nt_symbol_path(false))
        .expect("the snapshot");
    Opened {
        mapped,
        lengths,
        all,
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
const ZERO_TAIL: &str = "a module's file length differs from its declared size, and its PE header's mapped extent is the file length, but every byte past the declared size is zero: that tail is taken as not captured, so the shorter governs, and the rest is Absent";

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
    // Under (c) the appendix runs to the file's end, as before R42 (review
    // probe P5): 0x800 bytes from the restored SizeOfImage.
    assert_eq!(appendix(&o.snapshot), Some((SIZE, 0x800, vec![0x1D])));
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

// ---------------------------------------------------------------------------
// Fix round 1 (review R42): the zero tail (I1), a region in the tail (I2),
// the rest of the grid (I3), one `.idata2` definition (M1), the passport's
// `size` (M4), the order of two entries of one file (M5).
// ---------------------------------------------------------------------------

/// I1, v1: (a) with every byte past the declared size zero. The tail is taken
/// as not captured: the shorter governs, `Degraded`, and no zero is served.
/// (The `.data` section's bytes end at 0x3200; the image is zero from there
/// to its `SizeOfImage`, the file's length.)
#[test]
fn i1_v1_an_all_zero_tail_is_not_taken_as_captured() {
    let root = dir("lengths-i1-v1");
    let file = image(false, BASE, true);
    assert!(file[0x3200..].iter().all(|&b| b == 0));
    let len = file.len() as u64;
    V1::new(32, BASE)
        .module("main.bin", file)
        .declare("main.bin", 0x3200)
        .write(&root);
    let o = open(&root, "main.bin");
    assert_eq!(o.mapped, 0x3200);
    assert_eq!(
        byte(&o.snapshot, BASE + 0x3200),
        None,
        "Absent, never zeros"
    );
    assert_eq!(
        o.lengths,
        vec![(
            Severity::Degraded,
            finding(
                ZERO_TAIL,
                &format!("main.bin: file {len}, declared 12800, header {len}")
            )
        )]
    );
}

/// I1, v2: the same, and one nonzero byte in the tail serves it whole.
#[test]
fn i1_v2_an_all_zero_tail_falls_back_and_a_nonzero_tail_is_served() {
    let root = dir("lengths-i1-v2-zero");
    let file = v2(
        &root,
        image(false, BASE, true),
        u64::from(SIZE),
        0x3200,
        false,
    );
    let o = open(&root, &file);
    assert_eq!(o.mapped, 0x3200);
    assert_eq!(
        o.lengths,
        vec![(
            Severity::Degraded,
            finding(
                ZERO_TAIL,
                &format!("{file}: file 16384, declared 12800, header 16384")
            )
        )]
    );
    let root = dir("lengths-i1-v2-nonzero");
    let mut captured = image(false, BASE, true);
    captured[0x3FFF] = 0x01;
    let file = v2(&root, captured, u64::from(SIZE), 0x3200, false);
    let o = open(&root, &file);
    assert_eq!(o.mapped, u64::from(SIZE));
    assert_eq!(byte(&o.snapshot, BASE + 0x3FFF), Some(0x01));
    assert_eq!(
        o.lengths,
        vec![(
            Severity::Note,
            finding(
                FILE_GOVERNS,
                &format!("{file}: file 16384, declared 12800, header 16384")
            )
        )]
    );
}

const CUT: &str = "a piece over bytes an earlier entry holds: the earlier one's bytes are kept";

/// I2, v1: a region file inside a module's newly served bytes. The module's
/// bytes win, the region's piece is cut (`PE0285` Degraded), and, cut whole,
/// the region file is no longer a `V2` key member: the key has the module's
/// file only (before R42 the region served its own bytes and was a member,
/// two files).
#[test]
fn i2_v1_a_region_inside_the_served_tail_is_cut_by_the_module() {
    let root = dir("lengths-i2-v1");
    let at = BASE + 0x3000;
    let folder = V1::new(32, BASE)
        .module("main.bin", v1_file())
        .declare("main.bin", 0x2000)
        .region(at, vec![0xAB; 0x1000], "RW", "DataMemoryWritable");
    let region = folder.regions["regions"][0]["file"]
        .as_str()
        .unwrap()
        .to_string();
    folder.write(&root);
    let o = open(&root, "main.bin");
    assert_eq!(o.mapped, u64::from(SIZE));
    assert_eq!(byte(&o.snapshot, at), Some(0x44), "the module's .data");
    let cut = o.coded("PE0285");
    assert_eq!(cut.len(), 1, "{cut:?}");
    assert_eq!(cut[0].0, Severity::Degraded);
    assert!(
        cut[0].1.starts_with(CUT) && cut[0].1.contains(&region),
        "{cut:?}"
    );
    assert_eq!(key(&o.snapshot).files, 1, "the region file left the key");
}

/// I2, v2: the module's image row split in two, the second row's file
/// inside the module's newly served bytes; the same outcome.
#[test]
fn i2_v2_a_row_file_inside_the_served_tail_is_cut_by_the_module() {
    let root = dir("lengths-i2-v2");
    let at = BASE + 0x3000;
    let mut folder = V2::new(32, false);
    folder.module("main.bin", BASE, image(false, BASE, true), 0);
    folder.manifest["modules"][0]["file_size"] = json!(0x2000);
    let file = folder.manifest["modules"][0]["capture_file"]
        .as_str()
        .unwrap()
        .to_string();
    folder.manifest["regions"] = json!([]);
    folder.row(BASE, 0x3000, "commit", "image", 0x20, BASE, None);
    let row = folder.row(
        at,
        0x1000,
        "commit",
        "image",
        0x04,
        BASE,
        Some(vec![0xAB; 0x1000]),
    );
    let region = folder.manifest["regions"][row]["file"]
        .as_str()
        .unwrap()
        .to_string();
    folder.write(&root);
    let o = open(&root, &file);
    assert_eq!(o.mapped, u64::from(SIZE));
    assert_eq!(byte(&o.snapshot, at), Some(0x44));
    let cut = o.coded("PE0285");
    assert_eq!(cut.len(), 1, "{cut:?}");
    assert_eq!(cut[0].0, Severity::Degraded);
    assert!(
        cut[0].1.starts_with(CUT) && cut[0].1.contains(&region),
        "{cut:?}"
    );
    assert_eq!(key(&o.snapshot).files, 1, "the row's file left the key");
}

/// I3: (a) with the file shorter than declared (a manifest that
/// over-reports, the header agreeing with the file): the file governs, a
/// note, the image and the appendix whole.
#[test]
fn i3_v1_a_the_file_is_shorter_than_declared() {
    let root = dir("lengths-i3-v1-a-shorter");
    let file = v1_file();
    let len = file.len() as u64;
    V1::new(32, BASE)
        .module("main.bin", file)
        .declare("main.bin", 0x8000)
        .write(&root);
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
                FILE_GOVERNS,
                &format!("main.bin: file {len}, declared 32768, header {len}")
            )
        )]
    );
}

/// I3: the passport dialect, (b) with the file shorter: `Degraded`, the
/// bytes past its end `Absent`.
#[test]
fn i3_passport_b_the_file_is_shorter() {
    let root = dir("lengths-i3-passport-b-shorter");
    let mut file = v1_file();
    let declared = file.len() as u64;
    file.truncate(0x3000);
    passport(
        &root,
        "main.bin",
        BASE,
        &file,
        u64::from(SIZE),
        Some(declared),
    );
    let o = open(&root, "main.bin");
    assert_eq!(o.mapped, 0x3000);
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

/// I3: the passport dialect, (c): neither number is the header's.
#[test]
fn i3_passport_c_the_header_matches_neither() {
    let root = dir("lengths-i3-passport-c");
    let mut file = v1_file();
    file.truncate(0x4800);
    passport(
        &root,
        "main.bin",
        BASE,
        &file,
        u64::from(SIZE),
        Some(0x2000),
    );
    let o = open(&root, "main.bin");
    assert_eq!(o.mapped, 0x2000);
    assert_eq!(
        appendix(&o.snapshot),
        None,
        "the tail past size is past the governed length"
    );
    assert_eq!(
        o.lengths,
        vec![(
            Severity::Degraded,
            finding(SHORTER_GOVERNS, "main.bin: file 18432, declared 8192")
        )]
    );
}

/// I3: a header whose `.idata2` contradicts its `SizeOfImage`: `SizeOfImage`
/// as written is the file's length, `.idata2`'s aligned end is not. The
/// header gives no extent, so (c).
#[test]
fn i3_a_contradicted_idata2_gives_no_extent() {
    let root = dir("lengths-i3-contradicted");
    let mut file = v1_file();
    file.extend(std::iter::repeat_n(0xEE, 0x1000));
    let l = fixture::layout(&file);
    let len = file.len() as u32;
    fixture::put_u32(&mut file, l.optional + 56, len);
    V1::new(32, BASE)
        .module("main.bin", file)
        .declare("main.bin", 0x2000)
        .write(&root);
    let o = open(&root, "main.bin");
    assert_eq!(o.mapped, 0x2000);
    assert_eq!(
        o.lengths,
        vec![(
            Severity::Degraded,
            finding(SHORTER_GOVERNS, "main.bin: file 24576, declared 8192")
        )]
    );
}

/// M1: an `.idata2` that is not where the v1 profile restores it (a gap
/// before it), its aligned end `SizeOfImage` as written and the file's
/// length: the one definition of the evidence gives no extent, so the
/// short `bytes` governs and none of the producer's appended bytes is
/// mapped into the address space.
#[test]
fn m1_a_misplaced_idata2_never_maps_its_appended_bytes() {
    let root = dir("lengths-m1");
    let mut file = v1_file();
    let l = fixture::layout(&file);
    let idata2 = l.sections_at + 40 * (l.count - 1);
    let moved = SIZE + 0x1000;
    fixture::put_u32(&mut file, idata2 + 12, moved);
    fixture::put_u32(&mut file, idata2 + 20, moved);
    fixture::put_u32(&mut file, l.optional + 56, moved + IDATA2);
    let tail = file.split_off(SIZE as usize);
    file.extend(std::iter::repeat_n(0x5A, 0x1000));
    file.extend(tail);
    V1::new(32, BASE)
        .module("main.bin", file)
        .declare("main.bin", 0x2000)
        .write(&root);
    let o = open(&root, "main.bin");
    assert_eq!(o.mapped, 0x2000);
    for at in [SIZE, moved] {
        assert_eq!(byte(&o.snapshot, BASE + u64::from(at)), None, "{at:#x}");
    }
    assert_eq!(
        o.lengths,
        vec![(
            Severity::Degraded,
            finding(SHORTER_GOVERNS, "main.bin: file 24576, declared 8192")
        )]
    );
}

/// M4: a passport module whose `size` is not its header's restored
/// `SizeOfImage` (`.idata2`'s RVA): the manifest's size is kept, named by a
/// `PE0284` note.
#[test]
fn m4_a_passport_size_its_header_does_not_restore_to_is_named() {
    let root = dir("lengths-m4");
    passport(&root, "main.bin", BASE, &v1_file(), 0x3000, None);
    let o = open(&root, "main.bin");
    assert_eq!(o.mapped, 0x3000, "the manifest's size is kept");
    let unsettled = o.coded("PE0284");
    assert!(
        unsettled.contains(&(
            Severity::Note,
            finding(
                "a passport-dialect module's size differs from its header's restored SizeOfImage: the manifest's size is kept",
                "main.bin: size 0x3000, header 0x4000"
            )
        )),
        "{unsettled:?}"
    );
}

/// M5: two entries of one v1 file at one base, differing only in `bytes`
/// and `status`, both governing to the file's length: the one kept, and so
/// the passport's `status`, is the first by `(declared bytes, status)` in
/// both manifest orders, never the listing's.
#[test]
fn m5_two_entries_of_one_file_are_ordered_by_their_own_fields() {
    let lib = BASE + 0x10_0000;
    let kept = |reverse: bool| {
        let root = dir(&format!("lengths-m5-{reverse}"));
        let file = v1_module(image(false, lib, true), 0x2D);
        let len = file.len() as u64;
        let mut folder = V1::new(32, BASE)
            .module("main.bin", v1_file())
            .module("lib.dll", file);
        let mut entries = vec![
            json!({"name": "lib.dll", "file": "lib.dll", "bytes": 0x2000, "status": "ok", "warnings": 1}),
            json!({"name": "lib.dll", "file": "lib.dll", "bytes": len, "warnings": 1}),
        ];
        if reverse {
            entries.reverse();
        }
        folder.manifest["sidecars"] = json!(entries);
        folder.write(&root);
        let o = open(&root, "lib.dll");
        assert_eq!(o.mapped, u64::from(SIZE), "served whole either way");
        let passport = o.snapshot.folder_passport().unwrap();
        let module = passport.modules.iter().find(|m| m.base == lib).unwrap();
        (module.status.clone(), o.coded("PE0285").len())
    };
    let (a, b) = (kept(false), kept(true));
    assert_eq!(a, b, "the same entry is kept in both orders");
    assert_eq!(a.1, 1, "the other is dropped as the later (PE0285)");
}
