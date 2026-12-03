//! Task ARCH-AUDIT-2a2, brief step 7 (design §5.4, VectRE's A3–A5):
//! `ProcessSnapshot::key()`.
//!
//! * VectRE's two key tests, ported: a v1 and a v2 manifest of the same
//!   bytes have one key (and the folder and its manifest path too); one
//!   byte of a region file makes another key;
//! * the formula pinned against a vector computed by hand with `sha256sum`
//!   over a two-file folder;
//! * `None` for the minidump and pieces producers;
//! * a wrong manifest `sha256` is listed (`PE0289`) and the key is still the
//!   computed one;
//! * a cancel caches nothing;
//! * the key and the pieces do not depend on listing order or timestamps
//!   (A5).

#[path = "dump_folder_fixture/mod.rs"]
mod fixture;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rdex::cancel::ReadOptions;
use rdex::dump_folder::DumpFolder;
use rdex::piece_memory::{AddressWidth, Piece, PieceMemory};
use rdex::process_snapshot::{
    KeyRefusal, ProcessSnapshot, SnapshotKey, SnapshotKeyVersion, SnapshotParts,
};
use rdex::{DiskImageOptions, ProcessArchitecture};
use remu64::Permission;
use serde_json::{Value, json};

use fixture::{SIZE, image, write, write_json};

const MAIN: u64 = 0x0040_0000;
const DLL: u64 = 0x1000_0000;
const RW: u64 = 0x0090_0000;
const RX: u64 = 0x0090_3000;

fn folder(name: &str) -> PathBuf {
    fixture::dir(&format!("key-{name}"))
}

fn region(base: u64, len: usize, fill: u8) -> Vec<u8> {
    let mut b = vec![fill; len];
    b[..4].copy_from_slice(&(base as u32).to_le_bytes());
    b
}

fn region_name(base: u64, len: u64, prot: &str) -> String {
    format!("region_{base:016X}_{len:08X}_{prot}.bin")
}

/// VectRE's `v1()` fixture: two modules in memory layout, two regions.
fn v1(name: &str) -> PathBuf {
    let dir = folder(name);
    write(&dir.join("app.exe"), &image(false, MAIN, true));
    write(&dir.join("lib.dll"), &image(false, DLL, true));
    write(
        &dir.join(region_name(RW, 0x1000, "RW")),
        &region(RW, 0x1000, 0x11),
    );
    write(
        &dir.join(region_name(RX, 0x1000, "RX")),
        &region(RX, 0x1000, 0xCC),
    );
    write_json(&dir.join("dump_manifest.json"), &v1_manifest());
    write_json(&dir.join("regions_manifest.json"), &v1_regions());
    dir
}

fn v1_manifest() -> Value {
    json!({
        "schema_version": 1, "dump_status": "ok",
        "process": {"pid": 7, "name": "app.exe", "bitness": 32},
        "image_base_main": "0x400000",
        "main": {"file": "app.exe", "bytes": SIZE, "status": "ok", "warnings": 0},
        "sidecars": [
            {"name": "ntdll.dll", "file": null, "bytes": 0, "status": "skipped", "warnings": 0,
             "skip_reason": "WOW64 64-bit module omitted (32-bit view)"},
            {"name": "lib.dll", "file": "lib.dll", "bytes": SIZE, "status": "ok", "warnings": 0}
        ],
        "loose_regions_manifest": "regions_manifest.json"
    })
}

fn v1_regions() -> Value {
    json!({
        "schema_version": 1, "pid": 7, "process_name": "app.exe", "bitness": 32,
        "regions": [
            {"base": format!("{RW:#018x}"), "size": 4096, "protection": "RW",
             "category": "DataMemoryWritable", "file": region_name(RW, 0x1000, "RW"),
             "non_resident_bytes": 0, "hints": ["may contain decrypted strings"]},
            {"base": format!("{RX:#018x}"), "size": 4096, "protection": "RX",
             "category": "UnpackedCodeCandidate", "file": region_name(RX, 0x1000, "RX"),
             "non_resident_bytes": 0, "hints": ["may contain unpacked code"]}
        ]
    })
}

fn snapshot(path: &Path) -> ProcessSnapshot {
    DumpFolder::load(path, &ReadOptions::new())
        .expect("the folder loads")
        .into_snapshot(&DiskImageOptions::searching().nt_symbol_path(false))
        .expect("the snapshot")
}

fn key(path: &Path) -> SnapshotKey {
    snapshot(path)
        .key(&ReadOptions::new())
        .expect("the files read")
        .expect("a folder has a key")
}

/// VectRE's `v1_and_v2_of_the_same_bytes_have_one_key`, ported exactly
/// (its v2 manifest is the passport dialect: modules with bases and no
/// file roles), for both versions of the key.
#[test]
fn v1_and_v2_of_the_same_bytes_have_one_key() {
    let a = v1("v1");
    let b = v1("v2");
    let mut regions = v1_regions()["regions"].clone();
    regions
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .for_each(|r| r["type"] = json!("private"));
    write_json(
        &b.join("dump_manifest.json"),
        &json!({
            "schema_version": 2, "process": {"name": "app.exe", "bitness": 32},
            "image_base_main": "0x400000",
            "modules": [
                {"name": "app.exe", "base": "0x400000", "size": SIZE, "file": "app.exe"},
                {"name": "lib.dll", "base": "0x10000000", "size": SIZE, "file": "lib.dll"}
            ],
            "regions": regions
        }),
    );
    std::fs::remove_file(b.join("regions_manifest.json")).unwrap();
    for version in [SnapshotKeyVersion::V1, SnapshotKeyVersion::V2] {
        let k = |path: &Path| {
            snapshot(path)
                .key_with(version, &ReadOptions::new())
                .unwrap()
                .unwrap()
                .digest
        };
        let ka = k(&a);
        assert_eq!(ka, k(&b), "{version:?}: v1 and v2 of the same bytes");
        assert_eq!(
            ka,
            k(&a.join("dump_manifest.json")),
            "{version:?}: the manifest path"
        );
    }
    // One byte of a region: another key.
    let ka = key(&a);
    write(
        &b.join(region_name(RW, 0x1000, "RW")),
        &region(RW, 0x1000, 0x12),
    );
    assert_ne!(ka.digest, key(&b).digest);
    assert_eq!(ka.files, 4);
    assert_eq!(ka.version, SnapshotKeyVersion::V2);
    assert_ne!(
        key(&a).digest,
        snapshot(&a)
            .key_with(SnapshotKeyVersion::V1, &ReadOptions::new())
            .unwrap()
            .unwrap()
            .digest,
        "the two versions' prefixes differ"
    );
}

/// The two-file folder the formula is pinned on: one module, one region.
fn two_files() -> PathBuf {
    let dir = folder("pin");
    let module = image(false, MAIN, true);
    write(&dir.join("app.exe"), &module);
    write(
        &dir.join(region_name(RW, 0x1000, "RW")),
        &region(RW, 0x1000, 0x11),
    );
    let mut manifest = v1_manifest();
    manifest["sidecars"] = json!([]);
    write_json(&dir.join("dump_manifest.json"), &manifest);
    let mut regions = v1_regions();
    regions["regions"].as_array_mut().unwrap().truncate(1);
    write_json(&dir.join("regions_manifest.json"), &regions);
    dir
}

/// The formula, against a vector computed by hand (2026-10-19, Git Bash):
///
/// ```text
/// sha256sum app.exe region_0000000000900000_00001000_RW.bin
/// (printf 'vectre dump folder key v2\n'
///  printf '\x00\x00\x40\x00\x00\x00\x00\x00\x00\x40\x00\x00\x00\x00\x00\x00'; echo <app.exe> | xxd -r -p
///  printf '\x00\x00\x90\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00\x00\x00\x00'; echo <region> | xxd -r -p
/// ) | sha256sum
/// ```
///
/// The order is `(base, size, path)`: the region at 0x900000 sorts after the
/// module at 0x400000. The `V1` vector is the same text with the `v1`
/// prefix.
#[test]
fn the_formula_is_the_hand_computed_vector() {
    let dir = two_files();
    let s = snapshot(&dir);
    let v2 = s.key(&ReadOptions::new()).unwrap().unwrap();
    let v1 = s
        .key_with(SnapshotKeyVersion::V1, &ReadOptions::new())
        .unwrap()
        .unwrap();
    assert_eq!(v2.files, 2);
    assert_eq!(v2.bytes, u64::from(SIZE) + 0x1000);
    assert_eq!(v2.hex(), PINNED_V2, "the V2 formula");
    assert_eq!(v1.hex(), PINNED_V1, "the V1 formula");
}

// `sha256sum` (2026-10-19): app.exe ee6a3be51ed7a066c0de8539aaa35185541045e764b18d1a510f665cf575f731,
// region_0000000000900000_00001000_RW.bin bd3c84d0303e5b0324f9407ea024f3847663fca259ce341223dbddfb87443011.
const PINNED_V2: &str = "0e86ea0e4007fe617b9c2ffe8dae6be89b77cfdcdbfc4af8efea78e1456b21c6";
const PINNED_V1: &str = "b8db11a4ceac2906f041c26f2a86774a399f8d2e5f7b3908b69d8e73fb839fec";

/// `None` for the minidump and pieces producers.
#[test]
fn a_minidump_or_pieces_snapshot_has_no_key() {
    let dir = folder("none");
    let path = dir.join("p.bin");
    write(&path, &[1u8; 0x1000]);
    let memory = PieceMemory::map(
        vec![Piece::new(0x1000, 0x1000, &path, 0, Permission::READ)],
        AddressWidth::Bits64,
    )
    .unwrap();
    let pieces = ProcessSnapshot::from_parts(
        SnapshotParts::new(ProcessArchitecture::X64, AddressWidth::Bits64).memory(memory),
    )
    .unwrap();
    assert_eq!(pieces.key(&ReadOptions::new()), Ok(None));
    assert!(pieces.folder_passport().is_none());
}

/// A file whose manifest `sha256` is wrong is listed, and the key is the
/// computed one.
#[test]
fn a_wrong_declared_sha256_is_listed_and_the_key_is_the_computed_one() {
    let mut v2 = fixture::V2::new(32, false);
    v2.module("app.exe", MAIN, image(false, MAIN, true), 0);
    let right = folder("sha-right");
    v2.write(&right);
    let wrong = folder("sha-wrong");
    v2.manifest["artifacts"][0]["sha256"] = json!("00".repeat(32));
    v2.write(&wrong);
    let good = key(&right);
    let bad = key(&wrong);
    assert!(good.mismatches.is_empty(), "{:?}", good.mismatches);
    assert_eq!(bad.mismatches.len(), 1);
    assert!(
        bad.mismatches[0]
            .path
            .ends_with("module_0000000000400000.memory.bin")
    );
    assert_eq!(bad.mismatches[0].declared, "00".repeat(32));
    // The mismatch carries its registry code (fix round 1, review I6).
    assert_eq!(bad.mismatches[0].code(), "PE0289");
    assert!(
        rdex::diagnostics::REGISTRY
            .iter()
            .any(|row| row.code == bad.mismatches[0].code()
                && row.name == "dump-folder-file-hash-differs"),
        "PE0289 is the registry's dump-folder-file-hash-differs"
    );
    assert_eq!(bad.digest, good.digest, "the computed key");
}

/// A probe that answers true cancels the key and caches nothing.
#[test]
fn a_cancelled_key_caches_nothing() {
    let dir = two_files();
    let s = snapshot(&dir);
    let cancel = ReadOptions::new().with_cancel(Arc::new(|| true));
    assert_eq!(s.key(&cancel), Err(KeyRefusal::Cancelled));
    assert_eq!(
        s.key_with(SnapshotKeyVersion::V1, &cancel),
        Err(KeyRefusal::Cancelled)
    );
    // Nothing was kept: the next call computes, and a later cancelled call
    // gets the kept key.
    let computed = s.key(&ReadOptions::new()).unwrap().unwrap();
    assert_eq!(s.key(&cancel).unwrap().unwrap(), computed);
}

/// A5: the key and the pieces depend on neither the manifest's order nor
/// the files' timestamps.
#[test]
fn the_key_and_the_pieces_depend_on_neither_order_nor_timestamps() {
    let a = v1("order-a");
    let b = v1("order-b");
    let mut manifest = v1_manifest();
    manifest["sidecars"].as_array_mut().unwrap().reverse();
    write_json(&b.join("dump_manifest.json"), &manifest);
    let mut regions = v1_regions();
    regions["regions"].as_array_mut().unwrap().reverse();
    write_json(&b.join("regions_manifest.json"), &regions);
    // The copy's files get new timestamps (written later, and touched).
    std::thread::sleep(std::time::Duration::from_millis(20));
    for entry in std::fs::read_dir(&b).unwrap().flatten() {
        let bytes = std::fs::read(entry.path()).unwrap();
        std::fs::write(entry.path(), bytes).unwrap();
    }
    let (sa, sb) = (snapshot(&a), snapshot(&b));
    assert_eq!(key(&a).digest, key(&b).digest);
    let ranges = |s: &ProcessSnapshot| s.captured_ranges().to_vec();
    assert_eq!(ranges(&sa), ranges(&sb));
    let names = |s: &ProcessSnapshot| -> Vec<(u64, u64, String)> {
        s.key_members_for_oracle()
            .unwrap()
            .into_iter()
            .map(|(b, z, p)| (b, z, p.file_name().unwrap().to_string_lossy().into_owned()))
            .collect()
    };
    assert_eq!(names(&sa), names(&sb));
    // A v2 folder whose modules are listed in the other order: the files
    // reach the key in another order, and the key is the same.
    let build = |reverse: bool, name: &str| {
        let mut v2 = fixture::V2::new(32, false);
        let mut bases = vec![MAIN, DLL, 0x2000_0000u64];
        if reverse {
            bases.reverse();
        }
        for base in bases {
            v2.module(&format!("m{base:x}.dll"), base, image(false, base, true), 0);
        }
        let dir = folder(name);
        v2.write(&dir);
        dir
    };
    let (c, d) = (build(false, "order-c"), build(true, "order-d"));
    assert_eq!(key(&c).digest, key(&d).digest);
    assert_eq!(names(&snapshot(&c)), names(&snapshot(&d)));
}

/// The byte at `addr` the snapshot serves (`CURRENT`), if any.
fn served(s: &ProcessSnapshot, addr: u64) -> Option<u8> {
    use remu64::memory::MemoryTrait;
    let mut buf = [0u8; 1];
    s.memory(rdex::origin::OriginSet::CURRENT)
        .read(addr, &mut buf)
        .ok()
        .map(|()| buf[0])
}

/// A passport-dialect v2 folder (no file roles, rows without a state): the
/// main module, and `rows` as `(file name, base, fill)`, each a 0x1000-byte
/// file, listed in the order given.
fn passport_rows(name: &str, rows: &[(&str, u64, u8)]) -> PathBuf {
    let dir = folder(name);
    write(&dir.join("app.exe"), &image(false, MAIN, true));
    let mut listed = Vec::new();
    for &(file, base, fill) in rows {
        write(&dir.join(file), &vec![fill; 0x1000]);
        listed.push(
            json!({"base": format!("{base:#x}"), "size": 0x1000, "protect": 4,
                           "type": "private", "file": file}),
        );
    }
    write_json(
        &dir.join("dump_manifest.json"),
        &json!({
            "schema_version": 2, "process": {"name": "app.exe", "bitness": 32},
            "image_base_main": "0x400000",
            "modules": [{"name": "app.exe", "base": "0x400000", "size": SIZE, "file": "app.exe"}],
            "regions": listed
        }),
    );
    dir
}

/// A5 at equal bases (review I1): which file serves a byte and which files
/// key the snapshot is decided by `(base, file name)`, never by the
/// manifest's order: two region files at one base, in both orders, in a
/// passport-dialect v2 folder and in a v1 folder; and two modules at one
/// base, in both orders.
#[test]
fn equal_bases_are_decided_by_name_never_by_the_manifests_order() {
    // v2, passport dialect: `a.bin` (0xAA) and `b.bin` (0xBB) at one base.
    let at = 0x2000_0000u64;
    let ab = passport_rows("tie-ab", &[("a.bin", at, 0xAA), ("b.bin", at, 0xBB)]);
    let ba = passport_rows("tie-ba", &[("b.bin", at, 0xBB), ("a.bin", at, 0xAA)]);
    let (sab, sba) = (snapshot(&ab), snapshot(&ba));
    assert_eq!(
        (served(&sab, at), served(&sba, at)),
        (Some(0xAA), Some(0xAA)),
        "the byte at an equal base is the first file by name's, in both orders"
    );
    assert_eq!(
        key(&ab).digest,
        key(&ba).digest,
        "v2: one key in both orders"
    );

    // v1: two region files at one base.
    let v1_tie = |name: &str, reverse: bool| {
        let dir = folder(name);
        write(&dir.join("app.exe"), &image(false, MAIN, true));
        let mut manifest = v1_manifest();
        manifest["sidecars"] = json!([]);
        write_json(&dir.join("dump_manifest.json"), &manifest);
        let mut rows = Vec::new();
        for (file, fill) in [("a.bin", 0xAAu8), ("b.bin", 0xBB)] {
            write(&dir.join(file), &vec![fill; 0x1000]);
            rows.push(
                json!({"base": format!("{at:#018x}"), "size": 4096, "protection": "RW",
                             "category": "DataMemoryWritable", "file": file,
                             "non_resident_bytes": 0, "hints": []}),
            );
        }
        if reverse {
            rows.reverse();
        }
        let mut regions = v1_regions();
        regions["regions"] = json!(rows);
        write_json(&dir.join("regions_manifest.json"), &regions);
        dir
    };
    let (v1ab, v1ba) = (v1_tie("v1-tie-ab", false), v1_tie("v1-tie-ba", true));
    let (s1ab, s1ba) = (snapshot(&v1ab), snapshot(&v1ba));
    assert_eq!(
        (served(&s1ab, at), served(&s1ba, at)),
        (Some(0xAA), Some(0xAA)),
        "v1: the byte at an equal base is the first file by name's"
    );
    assert_eq!(
        key(&v1ab).digest,
        key(&v1ba).digest,
        "v1: one key in both orders"
    );

    // Two modules at one base, in both orders: `alpha.dll` (the image) and
    // `beta.dll` (the same image, one byte of its `.data` changed).
    let modules = |name: &str, reverse: bool| {
        let dir = folder(name);
        write(&dir.join("app.exe"), &image(false, MAIN, true));
        let alpha = image(false, DLL, true);
        let mut beta = alpha.clone();
        beta[0x3000] ^= 0xFF;
        write(&dir.join("alpha.dll"), &alpha);
        write(&dir.join("beta.dll"), &beta);
        let mut listed = vec![
            json!({"name": "alpha.dll", "base": format!("{DLL:#x}"), "size": SIZE, "file": "alpha.dll"}),
            json!({"name": "beta.dll", "base": format!("{DLL:#x}"), "size": SIZE, "file": "beta.dll"}),
        ];
        if reverse {
            listed.reverse();
        }
        listed.insert(
            0,
            json!({"name": "app.exe", "base": "0x400000", "size": SIZE, "file": "app.exe"}),
        );
        write_json(
            &dir.join("dump_manifest.json"),
            &json!({
                "schema_version": 2, "process": {"name": "app.exe", "bitness": 32},
                "image_base_main": "0x400000", "modules": listed, "regions": []
            }),
        );
        dir
    };
    let (mab, mba) = (modules("mod-tie-ab", false), modules("mod-tie-ba", true));
    let (smab, smba) = (snapshot(&mab), snapshot(&mba));
    assert_eq!(
        served(&smab, DLL + 0x3000),
        served(&smba, DLL + 0x3000),
        "two modules at one base: the same one serves in both orders"
    );
    let named = |s: &ProcessSnapshot| -> Vec<String> {
        s.modules().iter().map(|m| m.name.clone()).collect()
    };
    assert_eq!(
        named(&smab),
        named(&smba),
        "the same module is kept in both orders"
    );
    assert_eq!(
        key(&mab).digest,
        key(&mba).digest,
        "modules: one key in both orders"
    );
}

/// A passport-dialect v2 folder: the main module, `files` as `(name, fill)`
/// (0x1000 bytes each), and `rows` listed exactly as given.
fn passport_raw(name: &str, files: &[(&str, u8)], rows: Vec<Value>) -> PathBuf {
    let dir = folder(name);
    write(&dir.join("app.exe"), &image(false, MAIN, true));
    for &(file, fill) in files {
        write(&dir.join(file), &vec![fill; 0x1000]);
    }
    write_json(
        &dir.join("dump_manifest.json"),
        &json!({
            "schema_version": 2, "process": {"name": "app.exe", "bitness": 32},
            "image_base_main": "0x400000",
            "modules": [{"name": "app.exe", "base": "0x400000", "size": SIZE, "file": "app.exe"}],
            "regions": rows
        }),
    );
    dir
}

/// The texts of the findings under `code`.
fn coded(diagnostics: &rdex::Diagnostics, code: &str) -> Vec<String> {
    diagnostics
        .by_code(code)
        .iter()
        .map(|r| r.to_string())
        .collect()
}

/// The access rights `CURRENT` serves at `addr`, as bits.
fn rights(s: &ProcessSnapshot, addr: u64) -> Option<u32> {
    use remu64::memory::MemoryTrait;
    s.memory(rdex::origin::OriginSet::CURRENT)
        .permissions(addr)
        .ok()
        .map(|p| p.bits())
}

/// The base both tie tests list their rows at.
const TIE: u64 = 0x2000_0000;

/// Fix round 2, review N3, the first of the two tie shapes the round-1 fix
/// left to the manifest's order. The owner's ruling: a tie an overlap rule
/// decides is decided by it and named (`PE0285`); one no rule decides is
/// refused by code, never picked by the listing.
///
/// **Capture segments at one base**, in rows that name no `file`, with
/// different bytes: the overlap rule of region files applies to segments
/// (the first by file name keeps the byte), across rows and inside one row,
/// in both orders.
#[test]
fn segments_at_one_base_follow_the_file_rule_in_every_order() {
    let at = TIE;
    let segment = |file: &str| json!({"base": format!("{at:#x}"), "size": 0x1000, "file": file});
    let row = |segments: Vec<Value>| {
        json!({"base": format!("{at:#x}"), "size": 0x1000, "protect": 4, "type": "private",
               "capture_segments": segments})
    };
    let files = [("s_a.bin", 0xAAu8), ("s_b.bin", 0xBB)];

    // Segments at one base, one per row, in both orders.
    let ab = passport_raw(
        "seg-rows-ab",
        &files,
        vec![row(vec![segment("s_a.bin")]), row(vec![segment("s_b.bin")])],
    );
    let ba = passport_raw(
        "seg-rows-ba",
        &files,
        vec![row(vec![segment("s_b.bin")]), row(vec![segment("s_a.bin")])],
    );
    // Two segments at one base inside one row, in both orders.
    let one_ab = passport_raw(
        "seg-one-ab",
        &files,
        vec![row(vec![segment("s_a.bin"), segment("s_b.bin")])],
    );
    let one_ba = passport_raw(
        "seg-one-ba",
        &files,
        vec![row(vec![segment("s_b.bin"), segment("s_a.bin")])],
    );
    let ab_key = key(&ab).digest;
    for (what, dir) in [
        ("rows a, b", &ab),
        ("rows b, a", &ba),
        ("one row a, b", &one_ab),
        ("one row b, a", &one_ba),
    ] {
        let loaded = DumpFolder::load(dir, &ReadOptions::new()).unwrap();
        assert!(
            coded(loaded.diagnostics(), "PE0285")
                .iter()
                .any(|d| d.contains("earlier one's bytes are kept")),
            "{what}: the overlap is named: {:?}",
            coded(loaded.diagnostics(), "PE0285")
        );
        let s = snapshot(dir);
        assert_eq!(
            served(&s, at),
            Some(0xAA),
            "{what}: segments at one base are decided by file name"
        );
        assert_eq!(key(dir).digest, ab_key, "{what}: one key in every order");
    }
}

/// Fix round 2, review N3, the second tie shape: **one `(base, file)`, two
/// protections**. The bytes are the same, so no rule of bytes decides which
/// rights they have: neither row maps its file (`PE0285`), in both orders,
/// in a passport-dialect v2 folder and in a v1 folder.
#[test]
fn one_file_at_one_base_with_two_protections_is_refused_in_both_orders() {
    let at = TIE;
    // v2, passport dialect.
    let prot = |protect: u32| {
        json!({"base": format!("{at:#x}"), "size": 0x1000, "protect": protect, "type": "private",
               "file": "f.bin"})
    };
    let rw_rx = passport_raw("prot-ab", &[("f.bin", 0xF0)], vec![prot(0x04), prot(0x20)]);
    let rx_rw = passport_raw("prot-ba", &[("f.bin", 0xF0)], vec![prot(0x20), prot(0x04)]);
    // v1: the same shape in the regions manifest.
    let v1_prot = |name: &str, reverse: bool| {
        let dir = folder(name);
        write(&dir.join("app.exe"), &image(false, MAIN, true));
        write(&dir.join("f.bin"), &[0xF0u8; 0x1000]);
        let mut manifest = v1_manifest();
        manifest["sidecars"] = json!([]);
        write_json(&dir.join("dump_manifest.json"), &manifest);
        let mut rows: Vec<Value> = ["RW", "RX"]
            .iter()
            .map(|p| {
                json!({"base": format!("{at:#018x}"), "size": 4096, "protection": p,
                       "category": "DataMemoryWritable", "file": "f.bin",
                       "non_resident_bytes": 0, "hints": []})
            })
            .collect();
        if reverse {
            rows.reverse();
        }
        let mut regions = v1_regions();
        regions["regions"] = json!(rows);
        write_json(&dir.join("regions_manifest.json"), &regions);
        dir
    };
    let (v1_ab, v1_ba) = (v1_prot("v1-prot-ab", false), v1_prot("v1-prot-ba", true));
    for (what, a, b) in [("v2", &rw_rx, &rx_rw), ("v1", &v1_ab, &v1_ba)] {
        for (order, dir) in [("rw, rx", a), ("rx, rw", b)] {
            let loaded = DumpFolder::load(dir, &ReadOptions::new()).unwrap();
            let named = coded(loaded.diagnostics(), "PE0285");
            assert!(
                named
                    .iter()
                    .any(|d| d.contains("one file at one base with different protections")),
                "{what} {order}: the conflict is refused by name: {named:?}"
            );
            let s = snapshot(dir);
            assert_eq!(
                (served(&s, at), rights(&s, at)),
                (None, None),
                "{what} {order}: neither protection is picked"
            );
        }
        assert_eq!(
            key(a).digest,
            key(b).digest,
            "{what}: one key in both orders"
        );
    }
}

/// The key's `path` tiebreak bites (review I1, mutation M1): a module file
/// short of its declared size and a region file over the rest of the same
/// extent are two members with one `(base, size)`. The modules' files reach
/// the key's list first, so the order the formula hashes them in is the
/// sort's tiebreak alone; the key is pinned by recomputing the formula here
/// over `(base, size, path)`.
#[test]
fn equal_base_and_size_members_are_hashed_in_path_order() {
    use sha2::{Digest, Sha256};
    let dir = folder("tiebreak");
    let full = image(false, MAIN, true);
    // `z_module.bin`: the module's first page only; `a_region.bin`: the
    // whole extent, of which the snapshot maps the part past the module's.
    write(&dir.join("z_module.bin"), &full[..0x1000]);
    let rest = vec![0x5Au8; SIZE as usize];
    write(&dir.join("a_region.bin"), &rest);
    write_json(
        &dir.join("dump_manifest.json"),
        &json!({
            "schema_version": 2, "process": {"name": "app.exe", "bitness": 32},
            "image_base_main": "0x400000",
            "modules": [{"name": "app.exe", "base": "0x400000", "size": SIZE, "file": "z_module.bin"}],
            "regions": [{"base": "0x400000", "size": SIZE, "protect": 4, "type": "private",
                         "file": "a_region.bin"}]
        }),
    );
    let s = snapshot(&dir);
    let members = s.key_members_for_oracle().unwrap();
    assert_eq!(members.len(), 2, "both files hold bytes: {members:?}");
    assert_eq!(
        (members[0].0, members[0].1),
        (members[1].0, members[1].1),
        "one (base, size)"
    );
    let mut hasher = Sha256::new();
    hasher.update(b"vectre dump folder key v2\n");
    for file in ["a_region.bin", "z_module.bin"] {
        hasher.update(MAIN.to_le_bytes());
        hasher.update(u64::from(SIZE).to_le_bytes());
        hasher.update(Sha256::digest(std::fs::read(dir.join(file)).unwrap()));
    }
    let want: [u8; 32] = hasher.finalize().into();
    assert_eq!(
        key(&dir).digest,
        want,
        "the key hashes equal (base, size) members in path order"
    );
}
