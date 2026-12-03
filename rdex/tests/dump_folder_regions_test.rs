//! Task ARCH-AUDIT-2a2, brief step 4 (design §5.6, §6): regions, holes,
//! paths, the two WoW64 worlds of a folder, protections, the memory map —
//! on synthetic folders whose hole filler is `0xCC`, so a read that answers
//! zeros or the filler is never luckily right.

#[path = "dump_folder_fixture/mod.rs"]
mod fixture;

use std::path::Path;

use rdex::cancel::ReadOptions;
use rdex::dump_folder::{DumpFolder, DumpFolderRefusal, FolderRegionKind};
use rdex::origin::{Origin, OriginSet};
use rdex::piece_memory::AddressWidth;
use rdex::process_snapshot::{ProcessSnapshot, ProcessWorlds};
use rdex::teb_worlds::TebWidth;
use rdex::{DiskImageOptions, ProcessArchitecture};
use remu64::Permission;
use remu64::memory::{MemoryTrait, Stretch};
use serde_json::json;

use fixture::{FILLER, SIZE, V1, V2, dir, image, v1_module, write};

const BASE: u64 = 0x1000_0000;

fn loaded(path: &Path) -> DumpFolder {
    DumpFolder::load(path, &ReadOptions::new()).expect("the folder loads")
}

fn snapshot(path: &Path) -> ProcessSnapshot {
    loaded(path)
        .into_snapshot(&DiskImageOptions::searching().nt_symbol_path(false))
        .expect("the snapshot")
}

fn read(snapshot: &ProcessSnapshot, addr: u64, len: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; len];
    snapshot
        .memory(OriginSet::IMAGE)
        .read(addr, &mut buf)
        .ok()
        .map(|()| buf)
}

/// The findings of `code` as text.
fn findings(diagnostics: &rdex::Diagnostics, code: &str) -> Vec<String> {
    diagnostics
        .by_code(code)
        .iter()
        .map(|r| r.to_string())
        .collect()
}

/// How many times one aggregated finding counted (`reason (N: ...)`).
fn counted(diagnostics: &rdex::Diagnostics, code: &str, reason: &str) -> u64 {
    findings(diagnostics, code)
        .iter()
        .filter(|d| d.contains(reason))
        .filter_map(|d| {
            // The count is the first ` (N: ` or ` (N)` after the reason.
            d.match_indices(" (").find_map(|(at, _)| {
                let rest = &d[at + 2..];
                let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
                let after = rest[digits.len()..].chars().next();
                (!digits.is_empty() && matches!(after, Some(':' | ')')))
                    .then(|| digits.parse::<u64>().ok())
                    .flatten()
            })
        })
        .sum()
}

/// A page of `byte`.
fn page(byte: u8) -> Vec<u8> {
    vec![byte; 0x1000]
}

/// (a): a hole in a module and in a region is Absent, never zeros or the
/// filler.
#[test]
fn a_holes_in_a_module_and_a_region_are_absent() {
    let root = dir("regions-a");
    let mut folder = V2::new(32, false);
    let mut captured = image(false, BASE, true);
    captured[0x2000..0x3000].fill(FILLER);
    folder.module("main.bin", BASE, captured, 0);
    folder.manifest["modules"][0]["capture_holes"] =
        json!([{"offset": 0x2000, "size": 0x1000, "filled": "zero"}]);
    let region = 0x2000_0000u64;
    let mut bytes = page(0x11);
    bytes.extend(page(FILLER));
    let row = folder.row(
        region,
        0x2000,
        "commit",
        "private",
        0x04,
        region,
        Some(bytes),
    );
    folder.manifest["regions"][row]["holes"] =
        json!([{"offset": 0x1000, "size": 0x1000, "filled": "zero"}]);
    folder.write(&root);
    let s = snapshot(&root);
    for addr in [BASE + 0x2000, region + 0x1000] {
        assert_eq!(read(&s, addr, 1), None, "{addr:#x} is a hole");
        assert!(!s.origin_at(addr).origin.has_bytes(), "{addr:#x}");
        assert!(matches!(
            s.memory(OriginSet::IMAGE).stretch_at(addr),
            Stretch::Absent { .. }
        ));
    }
    assert_eq!(
        read(&s, BASE + 0x1000, 1),
        Some(vec![0xC3]),
        "around the hole"
    );
    assert_eq!(read(&s, region, 1), Some(vec![0x11]));
}

/// (b): a short file's tail is Absent (`PE0283`); a missing file is
/// `PE0282` and the rest opens (`PieceMemory` alone would refuse it all).
#[test]
fn b_a_short_files_tail_is_absent_and_a_missing_file_leaves_the_rest() {
    let root = dir("regions-b");
    let short_base = 0x2000_0000u64;
    let gone_base = 0x3000_0000u64;
    let mut folder = V1::new(32, BASE)
        .module("main.bin", v1_module(image(false, BASE, true), 0))
        .region(short_base, page(0x22), "RW", "DataMemoryWritable")
        .region(gone_base, page(0x33), "RW", "DataMemoryWritable");
    folder.regions["regions"][0]["size"] = json!(0x2000);
    let gone = folder.regions["regions"][1]["file"]
        .as_str()
        .unwrap()
        .to_string();
    folder.files.retain(|(name, _)| *name != gone);
    folder.write(&root);
    let l = loaded(&root);
    assert_eq!(
        counted(l.diagnostics(), "PE0283", "the shorter governs"),
        1,
        "{:?}",
        findings(l.diagnostics(), "PE0283")
    );
    assert_eq!(
        counted(l.diagnostics(), "PE0282", "a region's file is not used"),
        1
    );
    let s = l
        .into_snapshot(&DiskImageOptions::searching().nt_symbol_path(false))
        .unwrap();
    assert_eq!(read(&s, short_base, 1), Some(vec![0x22]));
    assert_eq!(
        read(&s, short_base + 0x1000, 1),
        None,
        "the short file's tail"
    );
    assert_eq!(read(&s, gone_base, 1), None, "the missing file's region");
    assert_eq!(read(&s, BASE, 2), Some(b"MZ".to_vec()), "the rest opens");
}

/// (c): a hole that runs past its region is clipped, one that overflows
/// drops the region's file; both `PE0284`.
#[test]
fn c_a_hole_past_its_region_is_clipped_and_an_overflowing_one_drops_the_file() {
    let root = dir("regions-c");
    let mut folder = V2::new(32, false);
    folder.module("main.bin", BASE, image(false, BASE, true), 0);
    let clipped = 0x2000_0000u64;
    let dropped = 0x3000_0000u64;
    let a = folder.row(
        clipped,
        0x2000,
        "commit",
        "private",
        0x04,
        clipped,
        Some([page(0x44), page(FILLER)].concat()),
    );
    folder.manifest["regions"][a]["holes"] =
        json!([{"offset": 0x1000, "size": 0x5000, "filled": "zero"}]);
    let b = folder.row(
        dropped,
        0x1000,
        "commit",
        "private",
        0x04,
        dropped,
        Some(page(0x55)),
    );
    folder.manifest["regions"][b]["holes"] =
        json!([{"offset": 0x10, "size": u64::MAX, "filled": "zero"}]);
    folder.write(&root);
    let l = loaded(&root);
    assert_eq!(counted(l.diagnostics(), "PE0284", "clipped to it"), 1);
    assert_eq!(
        counted(l.diagnostics(), "PE0284", "the region's file is dropped"),
        1
    );
    let s = l
        .into_snapshot(&DiskImageOptions::searching().nt_symbol_path(false))
        .unwrap();
    assert_eq!(read(&s, clipped, 1), Some(vec![0x44]));
    assert_eq!(
        read(&s, clipped + 0x1000, 1),
        None,
        "the clipped hole still excludes"
    );
    assert_eq!(read(&s, dropped, 1), None, "the dropped file");
}

/// (d): every unsafe path is refused (`PE0282`): `..`, absolute, a drive,
/// `C:x`, UNC, a stream, a device. A junction refuses the whole folder.
#[test]
fn d_every_unsafe_path_is_refused_junctions_included() {
    let root = dir("regions-d");
    let folder_dir = root.join("folder");
    let outside = root.join("outside");
    std::fs::create_dir_all(&folder_dir).unwrap();
    write(&outside.join("x.bin"), &page(0x66));
    write(&root.join("x.bin"), &page(0x66));
    let names = [
        r"..\x.bin".to_string(),
        root.join("x.bin").to_string_lossy().into_owned(),
        r"\x.bin".to_string(),
        "C:x.bin".to_string(),
        r"\\localhost\D$\x.bin".to_string(),
        "a.bin:stream".to_string(),
        "NUL".to_string(),
        "nul.txt".to_string(),
        "out/x.bin".to_string(),
    ];
    let mut v1 = V1::new(32, BASE).module("main.bin", v1_module(image(false, BASE, true), 0));
    for (i, name) in names.iter().enumerate() {
        v1.regions["regions"].as_array_mut().unwrap().push(json!({
            "base": format!("{:#x}", 0x2000_0000u64 + 0x10_0000 * i as u64), "size": 0x1000,
            "protection": "RW", "category": "c", "file": name, "non_resident_bytes": 0, "hints": []
        }));
    }
    v1.write(&folder_dir);
    let l = loaded(&folder_dir);
    assert_eq!(
        counted(l.diagnostics(), "PE0282", "a region's file is not used"),
        names.len() as u64,
        "{:?}",
        findings(l.diagnostics(), "PE0282")
    );
    let s = l
        .into_snapshot(&DiskImageOptions::searching().nt_symbol_path(false))
        .unwrap();
    for (i, name) in names.iter().enumerate() {
        assert_eq!(
            read(&s, 0x2000_0000 + 0x10_0000 * i as u64, 1),
            None,
            "{name}"
        );
    }

    // With a link in it, at any depth, the folder is refused before anything
    // in it is read: the link may lead to another machine.
    let deep = folder_dir.join("a").join("b");
    std::fs::create_dir_all(&deep).unwrap();
    for junction in [folder_dir.join("out"), deep.join("out")] {
        link(&junction, &outside);
        match DumpFolder::load(&folder_dir, &ReadOptions::new()) {
            Err(DumpFolderRefusal::LinkInside { path, .. }) => assert_eq!(path, junction),
            other => panic!("{junction:?}: {other:?}"),
        }
        std::fs::remove_dir(&junction).unwrap();
    }
    DumpFolder::load(&folder_dir, &ReadOptions::new()).expect("the links are gone");

    // A folder without a manifest looks at its siblings, and not through links.
    let empty = root.join("empty");
    std::fs::create_dir_all(&empty).unwrap();
    let published = root.join("published");
    let mut v2 = V2::new(32, false);
    v2.generation = "g1".into();
    v2.manifest["capture"]["generation_id"] = json!("g1");
    v2.module("main.bin", 0x1000_0000, image(false, 0x1000_0000, true), 0);
    v2.write(&published);
    let sibling = root.join("empty_g1");
    link(&sibling, &published);
    match DumpFolder::load(&empty, &ReadOptions::new()) {
        Err(DumpFolderRefusal::NoManifest { staged_sibling, .. }) => {
            assert_eq!(staged_sibling, None);
        }
        other => panic!("{other:?}"),
    }
    std::fs::remove_dir(&sibling).unwrap();
}

/// A junction at `at` to `target`.
fn link(at: &Path, target: &Path) {
    let backslashed = |p: &Path| p.to_string_lossy().replace('/', "\\");
    let made = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(backslashed(at))
        .arg(backslashed(target))
        .output()
        .expect("cmd runs");
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
}

/// (e): a v1 region with non-resident bytes at unknown positions is
/// dropped (`PE0282`).
#[test]
fn e_a_v1_region_with_non_resident_bytes_is_dropped() {
    let root = dir("regions-e");
    let region = 0x2000_0000u64;
    let mut folder = V1::new(32, BASE)
        .module("main.bin", v1_module(image(false, BASE, true), 0))
        .region(region, page(0x77), "RW", "DataMemoryWritable");
    folder.regions["regions"][0]["non_resident_bytes"] = json!(4096);
    folder.write(&root);
    let l = loaded(&root);
    assert_eq!(counted(l.diagnostics(), "PE0282", "non-resident bytes"), 1);
    let s = l
        .into_snapshot(&DiskImageOptions::searching().nt_symbol_path(false))
        .unwrap();
    assert_eq!(read(&s, region, 1), None);
}

/// (f): v1 region files that overlap: the later-starting one is cut
/// (`PE0285`); v2 memory-map rows that overlap refuse the folder.
#[test]
fn f_overlapping_v1_files_cut_the_later_and_overlapping_v2_rows_refuse() {
    let root = dir("regions-f1");
    let region = 0x2000_0000u64;
    V1::new(32, BASE)
        .module("main.bin", v1_module(image(false, BASE, true), 0))
        .region(region, [page(0x88), page(0x88)].concat(), "RW", "c")
        .region(
            region + 0x1000,
            [page(0x99), page(0x99)].concat(),
            "RW",
            "c",
        )
        .write(&root);
    let l = loaded(&root);
    assert_eq!(
        counted(l.diagnostics(), "PE0285", "earlier one's bytes are kept"),
        1
    );
    let s = l
        .into_snapshot(&DiskImageOptions::searching().nt_symbol_path(false))
        .unwrap();
    assert_eq!(
        read(&s, region + 0x1000, 1),
        Some(vec![0x88]),
        "the earlier one's byte"
    );
    assert_eq!(
        read(&s, region + 0x2000, 1),
        Some(vec![0x99]),
        "the later one past it"
    );
    let root = dir("regions-f2");
    let mut folder = V2::new(32, false);
    folder.module("main.bin", BASE, image(false, BASE, true), 0);
    folder.row(
        0x2000_0000,
        0x2000,
        "commit",
        "private",
        0x04,
        0x2000_0000,
        None,
    );
    folder.row(
        0x2000_1000,
        0x1000,
        "commit",
        "private",
        0x04,
        0x2000_0000,
        None,
    );
    folder.write(&root);
    match DumpFolder::load(&root, &ReadOptions::new()) {
        Err(DumpFolderRefusal::RegionsOverlap { first, second, .. }) => {
            assert_eq!((first, second), (0x2000_0000, 0x2000_1000))
        }
        other => panic!("{other:?}"),
    }
}

/// (g): each capture segment is a piece: 3,072 bytes at `+0x400` of a page
/// leave `[page, page + 0x400)` Absent.
#[test]
fn g_a_capture_segment_is_a_piece_of_its_own() {
    let root = dir("regions-g");
    let mut folder = V2::new(32, false);
    folder.module("main.bin", BASE, image(false, BASE, true), 0);
    let row_base = 0x159a_f000u64;
    let row = folder.row(row_base, 0x1000, "commit", "image", 0x40, row_base, None);
    let segment = vec![0xBBu8; 0xC00];
    folder.manifest["regions"][row]["capture_segments"] = json!([{
        "base": format!("{:#x}", row_base + 0x400), "size": 0xC00, "file": "region_00000000159AF400_00000C00_RWX.bin",
        "file_size": 0xC00, "sha256": fixture::sha256_hex(&segment), "holes": [], "read_provenance": "p"
    }]);
    folder.manifest["regions"][row]["skip_reason"] = json!("partial_capture_segments");
    folder.file(
        "region_00000000159AF400_00000C00_RWX.bin",
        segment,
        "captured",
    );
    folder.write(&root);
    let s = snapshot(&root);
    assert_eq!(
        read(&s, row_base, 1),
        None,
        "[page, page + 0x400) is Absent"
    );
    assert_eq!(read(&s, row_base + 0x3ff, 1), None);
    assert_eq!(read(&s, row_base + 0x400, 0xC00), Some(vec![0xBB; 0xC00]));
    assert_eq!(
        s.memory(OriginSet::CURRENT)
            .permissions(row_base + 0x400)
            .unwrap()
            .bits(),
        (Permission::READ | Permission::WRITE | Permission::EXEC).bits()
    );
}

/// Fix round 2, review N4 (mutation MC): a capture segment that starts
/// before its row or ends past it is skipped by name (`PE0284`), and none of
/// its bytes is served, inside the row or outside it.
#[test]
fn g2_a_capture_segment_outside_its_row_is_skipped() {
    let row_base = 0x159a_f000u64;
    for (name, seg_base) in [("before", row_base - 0x400), ("past", row_base + 0x800)] {
        let root = dir(&format!("regions-g2-{name}"));
        let mut folder = V2::new(32, false);
        folder.module("main.bin", BASE, image(false, BASE, true), 0);
        let row = folder.row(row_base, 0x1000, "commit", "private", 0x04, row_base, None);
        let file = format!("region_{seg_base:016X}_00000C00_RW.bin");
        let segment = vec![0xBBu8; 0xC00];
        folder.manifest["regions"][row]["capture_segments"] = json!([{
            "base": format!("{seg_base:#x}"), "size": 0xC00, "file": file.clone(),
            "file_size": 0xC00, "sha256": fixture::sha256_hex(&segment), "holes": [], "read_provenance": "p"
        }]);
        folder.manifest["regions"][row]["skip_reason"] = json!("partial_capture_segments");
        folder.file(&file, segment, "captured");
        folder.write(&root);
        let l = loaded(&root);
        assert_eq!(
            counted(
                l.diagnostics(),
                "PE0284",
                "a capture segment outside its region: skipped"
            ),
            1,
            "{name}: {:?}",
            findings(l.diagnostics(), "PE0284")
        );
        let s = l
            .into_snapshot(&DiskImageOptions::searching().nt_symbol_path(false))
            .unwrap();
        for addr in [seg_base, row_base, seg_base + 0xBFF] {
            assert_eq!(read(&s, addr, 1), None, "{name}: {addr:#x} is served");
        }
    }
}

/// (h): a WoW64 folder with its 64-bit world captured holds both worlds:
/// `Wow64Both`, `Bits64`, `X86` contexts; the 64-bit modules above 4 GiB and
/// `wow64cpu` below it are of `Bits64`; the map to `0x7fffffff0000` is
/// served. Without a 64-bit module captured it is `Wow64GuestOnly`.
#[test]
fn h_a_wow64_folder_holds_both_worlds_when_both_were_captured() {
    let root = dir("regions-h");
    let mut folder = V2::new(32, true);
    folder.module("target-a.bin", BASE, image(false, BASE, true), 0);
    let low64 = 0x7700_0000u64;
    let high64 = 0x7ff8_0000_0000u64;
    folder.module("wow64cpu.dll", low64, image(true, low64, true), 0);
    folder.module("ntdll.dll", high64, image(true, high64, true), 0);
    folder.row(0x7ffe_0000_0000, 0x1_ffff_0000, "free", "", 0, 0, None);
    folder.thread(1, 0x3f0000, Some(0x3ee000));
    folder.write(&root);
    let s = snapshot(&root);
    assert_eq!(s.worlds(), ProcessWorlds::Wow64Both);
    assert_eq!(s.address_width(), AddressWidth::Bits64);
    assert_eq!(s.architecture(), ProcessArchitecture::X86);
    let world = |base| s.module_at(base).unwrap().world;
    assert_eq!(world(high64), Some(TebWidth::Bits64));
    assert_eq!(
        world(low64),
        Some(TebWidth::Bits64),
        "wow64cpu below 4 GiB is a 64-bit PE"
    );
    assert_eq!(world(BASE), Some(TebWidth::Bits32));
    assert_eq!(
        read(&s, high64, 2),
        Some(b"MZ".to_vec()),
        "mapped above 4 GiB"
    );
    assert_eq!(
        s.origin_at(0x7fff_ffff_0000 - 1).origin,
        Origin::Free,
        "the map's last row is served"
    );
    assert!(s.threads()[0].teb64 == Some(0x3ee000) && s.threads()[0].teb == Some(0x3f0000));
    // No 64-bit module captured: the guest only.
    let root = dir("regions-h-guest");
    let mut folder = V2::new(32, true);
    folder.module("target-a.bin", BASE, image(false, BASE, true), 0);
    folder.manifest["modules"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "name": "ntdll.dll", "base": format!("{high64:#x}"), "size": SIZE, "bitness": 64,
            "file": null, "status": "skipped", "skip_reason": "WOW64 64-bit module omitted"
        }));
    folder.write(&root);
    let s = snapshot(&root);
    assert_eq!(s.worlds(), ProcessWorlds::Wow64GuestOnly);
    assert_eq!(s.address_width(), AddressWidth::Bits32);
    assert!(
        s.module_at(high64).is_none(),
        "the uncaptured 64-bit world is the passport's only"
    );
}

/// (i): an unknown protection reads as R with a `PE0284` note; v2's raw
/// `protect` wins over its `protection` spelling.
#[test]
fn i_an_unknown_protection_is_r_and_v2s_raw_protect_wins() {
    let root = dir("regions-i");
    let mut folder = V2::new(32, false);
    folder.module("main.bin", BASE, image(false, BASE, true), 0);
    let unknown = 0x2000_0000u64;
    let raw = 0x3000_0000u64;
    let a = folder.row(
        unknown,
        0x1000,
        "commit",
        "private",
        0x04,
        unknown,
        Some(page(1)),
    );
    folder.manifest["regions"][a]["protect"] = json!("0x77");
    folder.manifest["regions"][a]["protection"] = json!("Q?");
    let b = folder.row(raw, 0x1000, "commit", "private", 0x20, raw, Some(page(2)));
    folder.manifest["regions"][b]["protection"] = json!("RW");
    folder.write(&root);
    let l = loaded(&root);
    let notes: Vec<String> = l
        .diagnostics()
        .notes()
        .iter()
        .filter(|r| r.code == "PE0284")
        .map(|r| r.to_string())
        .collect();
    assert!(
        notes
            .iter()
            .any(|n| n.contains("unknown protection is read as R")),
        "{notes:?}"
    );
    let s = l
        .into_snapshot(&DiskImageOptions::searching().nt_symbol_path(false))
        .unwrap();
    let current = s.memory(OriginSet::CURRENT);
    assert_eq!(
        current.permissions(unknown).unwrap().bits(),
        Permission::READ.bits()
    );
    assert_eq!(
        current.permissions(raw).unwrap().bits(),
        (Permission::READ | Permission::EXEC).bits(),
        "0x20 is RX whatever `protection` says"
    );
}

/// (j): a v2 module's bytes under a row that is not committed are dropped
/// (`PE0284`).
#[test]
fn j_module_bytes_under_an_uncommitted_row_are_dropped() {
    let root = dir("regions-j");
    let mut folder = V2::new(32, false);
    folder.module("main.bin", BASE, image(false, BASE, true), 0);
    folder.manifest["regions"] = json!([]);
    folder.row(BASE, 0x1000, "commit", "image", 0x02, BASE, None);
    folder.row(
        BASE + 0x1000,
        u64::from(SIZE) - 0x1000,
        "reserve",
        "image",
        0x02,
        BASE,
        None,
    );
    folder.write(&root);
    let l = loaded(&root);
    assert_eq!(
        counted(l.diagnostics(), "PE0284", "not committed: dropped"),
        1
    );
    let s = l
        .into_snapshot(&DiskImageOptions::searching().nt_symbol_path(false))
        .unwrap();
    assert_eq!(read(&s, BASE, 2), Some(b"MZ".to_vec()));
    assert_eq!(read(&s, BASE + 0x1000, 1), None);
    assert_eq!(s.origin_at(BASE + 0x1000).origin, Origin::Reserved);
}

/// (k): the memory map is served: a `region_filter` row is `NotCaptured`, a
/// reserve row `Reserved`, a free one `Free`; v1 (no map) answers an
/// uncaptured byte outside every module `Unknown`. The kind is typed
/// (VectRE's A1): v2 `type: mapped` and v1's `MappedSection` hint are both
/// `Mapped`; an unknown type is `Other`, kept.
#[test]
fn k_the_memory_map_is_served_and_the_region_kind_typed() {
    let root = dir("regions-k");
    let mut folder = V2::new(32, false);
    folder.module("main.bin", BASE, image(false, BASE, true), 0);
    folder.row(
        0x2000_0000,
        0x1000,
        "commit",
        "private",
        0x04,
        0x2000_0000,
        None,
    );
    folder.row(
        0x3000_0000,
        0x1000,
        "reserve",
        "private",
        0x04,
        0x3000_0000,
        None,
    );
    folder.row(0x4000_0000, 0x1000, "free", "", 0, 0, None);
    folder.row(
        0x5000_0000,
        0x1000,
        "commit",
        "mapped",
        0x02,
        0x5000_0000,
        Some(page(5)),
    );
    let odd = folder.row(
        0x6000_0000,
        0x1000,
        "commit",
        "private",
        0x02,
        0x6000_0000,
        None,
    );
    folder.manifest["regions"][odd]["type"] = json!("awe");
    folder.write(&root);
    let s = snapshot(&root);
    assert_eq!(s.origin_at(0x2000_0000).origin, Origin::NotCaptured);
    assert_eq!(s.origin_at(0x3000_0000).origin, Origin::Reserved);
    assert_eq!(s.origin_at(0x4000_0000).origin, Origin::Free);
    let kinds: Vec<(u64, Option<FolderRegionKind>)> = s
        .folder_passport()
        .unwrap()
        .regions
        .iter()
        .map(|r| (r.base, r.kind.clone()))
        .collect();
    assert!(
        kinds.contains(&(0x5000_0000, Some(FolderRegionKind::Mapped))),
        "{kinds:?}"
    );
    assert!(
        kinds.contains(&(0x6000_0000, Some(FolderRegionKind::Other("awe".into())))),
        "{kinds:?}"
    );
    let root = dir("regions-k1");
    V1::new(32, BASE)
        .module("main.bin", v1_module(image(false, BASE, true), 0))
        .region(0x2000_0000, page(9), "R", "MappedSection")
        .write(&root);
    let s = snapshot(&root);
    assert_eq!(s.origin_at(0x7000_0000).origin, Origin::Unknown);
    assert_eq!(
        s.folder_passport().unwrap().regions[0].kind,
        Some(FolderRegionKind::Mapped),
        "the v1 hint"
    );
    assert_eq!(
        s.worlds(),
        ProcessWorlds::Native,
        "no WOW64 skips: a native x86 process"
    );
}
