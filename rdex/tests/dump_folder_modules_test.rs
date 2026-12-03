//! Task ARCH-AUDIT-2a2, brief step 3 (design §5.1–§5.3, §5.5): which bytes
//! a module contributes, the v1 restore, the appendix off the address
//! space, the identity, the permissions and the loader's entry point — on
//! synthetic folders whose hole filler is `0xCC`.

#[path = "dump_folder_fixture/mod.rs"]
mod fixture;

use std::path::Path;

use rdex::cancel::ReadOptions;
use rdex::dump_folder::DumpFolder;
use rdex::origin::{Origin, OriginSet, ProducerEditKind};
use rdex::process_snapshot::ProcessSnapshot;
use rdex::{DiskImageOptions, DiskImageOutcome, DiskImageRefusal, IdentityCheck};
use remu64::Permission;
use remu64::memory::MemoryTrait;
use serde_json::json;

use fixture::{IDATA2, SIZE, V1, V2, dir, image, layout, u16_at, u32_at, v1_module, write};

const BASE: u64 = 0x1000_0000;

fn snapshot(path: &Path) -> ProcessSnapshot {
    DumpFolder::load(path, &ReadOptions::new())
        .expect("the folder loads")
        .into_snapshot(&DiskImageOptions::searching().nt_symbol_path(false))
        .expect("the snapshot")
}

fn read(snapshot: &ProcessSnapshot, set: OriginSet, addr: u64, len: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; len];
    snapshot.memory(set).read(addr, &mut buf).ok().map(|()| buf)
}

fn codes(snapshot: &ProcessSnapshot, code: &str) -> Vec<String> {
    snapshot
        .diagnostics()
        .by_code(code)
        .iter()
        .map(|r| r.to_string())
        .collect()
}

/// (a): a v2 module maps its captured file; the analysis file, whose header
/// differs, is a path in the passport with its edits.
#[test]
fn a_a_v2_module_serves_its_captured_header_and_offers_its_analysis_file() {
    let root = dir("modules-a");
    let mut folder = V2::new(32, false);
    let captured = image(false, BASE, true);
    folder.module("main.bin", BASE, captured.clone(), 0);
    folder.manifest["modules"][0]["header_changes"] = json!(["checksum", "section_headers"]);
    // The analysis file's checksum differs from the captured one.
    let analysis = folder
        .files
        .iter_mut()
        .find(|(name, _)| name.starts_with("analysis_"))
        .unwrap();
    let checksum_at = layout(&captured).optional + 64;
    analysis.1[checksum_at] ^= 0xFF;
    folder.write(&root);
    let s = snapshot(&root);
    let at = BASE + checksum_at as u64;
    assert_eq!(s.origin_at(at).origin, Origin::Captured);
    assert_eq!(
        read(&s, OriginSet::IMAGE, at, 4).unwrap(),
        captured[checksum_at..checksum_at + 4],
        "the captured header, not the analysis file's"
    );
    let passport = s.folder_passport().expect("a folder snapshot's passport");
    let module = &passport.modules[0];
    assert!(
        module
            .analysis_file
            .as_ref()
            .is_some_and(|p| p.ends_with("analysis_0000000010000000_main.bin")),
        "{:?}",
        module.analysis_file
    );
    assert_eq!(
        module.analysis_edits,
        vec![
            ProducerEditKind::Checksum,
            ProducerEditKind::SectionRawOffsets
        ]
    );
    assert!(
        s.module_at(BASE).unwrap().edits.is_empty(),
        "no edit in the captured bytes"
    );
}

/// (b): the v2 appendix is off the address space: `base + size` is
/// another module's bytes, and `producer_appendix` is the analysis tail.
#[test]
fn b_a_v2_appendix_is_never_at_base_plus_size() {
    let root = dir("modules-b");
    let mut folder = V2::new(32, false);
    folder.module("main.bin", BASE, image(false, BASE, true), 0x1000);
    let next = BASE + u64::from(SIZE);
    let next_image = image(false, next, true);
    folder.module("next.dll", next, next_image.clone(), 0);
    folder.write(&root);
    let s = snapshot(&root);
    let module = s.module_at(BASE).unwrap();
    assert_eq!(
        module.producer_appendix(),
        Some((SIZE, &vec![0xA1u8; 0x1000][..])),
        "the analysis file's tail past size"
    );
    assert_eq!(s.origin_at(next).module, Some(next));
    assert_eq!(
        read(&s, OriginSet::IMAGE, next, 2).unwrap(),
        next_image[..2],
        "base + size is the next module's bytes"
    );
    // Alone, base + size is Absent.
    let root = dir("modules-b-alone");
    let mut folder = V2::new(32, false);
    folder.module("main.bin", BASE, image(false, BASE, true), 0x1000);
    folder.write(&root);
    let s = snapshot(&root);
    assert_eq!(read(&s, OriginSet::IMAGE, next, 1), None);
    assert!(!s.origin_at(next).origin.has_bytes());
}

/// (c): the v1 restore: `SizeOfImage` is `.idata2`'s RVA and
/// `NumberOfSections` one fewer, both `Restored`; the `.idata2` header is the
/// producer's; the import directory now points past the image, so the
/// import reader refuses it instead of parsing the next module's bytes.
#[test]
fn c_a_v1_header_is_restored_and_its_imports_stay_inside_the_module() {
    let root = dir("modules-c");
    let file = v1_module(image(false, BASE, true), 0x1D);
    let next = BASE + u64::from(SIZE);
    let folder = V1::new(32, BASE)
        .module("main.bin", file.clone())
        .module("next.dll", v1_module(image(false, next, true), 0x2D));
    folder.write(&root);
    let s = snapshot(&root);
    let l = layout(&file);
    let size_at = BASE + (l.optional + 56) as u64;
    let count_at = BASE + (l.e_lfanew + 6) as u64;
    assert_eq!(
        s.origin_at(size_at).origin,
        Origin::Restored(ProducerEditKind::SizeOfImage)
    );
    assert_eq!(
        s.origin_at(count_at).origin,
        Origin::Restored(ProducerEditKind::AppendedSectionHeader)
    );
    let word = read(&s, OriginSet::IMAGE, size_at, 4).unwrap();
    assert_eq!(
        u32::from_le_bytes(word.try_into().unwrap()),
        SIZE,
        "SizeOfImage = .idata2's RVA"
    );
    let count = read(&s, OriginSet::IMAGE, count_at, 2).unwrap();
    assert_eq!(
        u16::from_le_bytes(count.try_into().unwrap()),
        u16_at(&file, l.e_lfanew + 6) - 1,
        "NumberOfSections = n - 1"
    );
    let idata2_header = BASE + (l.sections_at + 40 * (l.count - 1)) as u64;
    assert_eq!(
        s.origin_at(idata2_header).origin,
        Origin::ProducerEdit(ProducerEditKind::AppendedSectionHeader)
    );
    assert_eq!(s.module_at(BASE).unwrap().size, u64::from(SIZE));
    assert_eq!(
        s.module_at(BASE).unwrap().producer_appendix(),
        Some((SIZE, &vec![0x1Du8; IDATA2 as usize][..]))
    );
    let imports = rdex::read_pe_imports_from_memory(&s.memory(OriginSet::IMAGE), BASE);
    let refused = imports.expect_err("the import directory lies past the restored image");
    let text = format!("{refused:#}");
    assert!(
        text.contains("SizeOfImage") || text.contains("past") || text.contains("outside"),
        "{text}"
    );
    let passport = s.folder_passport().unwrap();
    assert!(
        passport.modules[0].analysis_file.is_some(),
        "the v1 file is its own analysis PE"
    );
    assert_eq!(passport.modules[0].appendix, Some((SIZE, IDATA2)));
}

/// (d): a v1 `ImageBase` is the loader's for a `DYNAMIC_BASE` module, the
/// producer's for a fixed-base one.
#[test]
fn d_a_v1_image_base_is_captured_when_dynamic_and_the_producers_otherwise() {
    let root = dir("modules-d");
    let dynamic = v1_module(image(false, BASE, true), 0);
    let fixed_base = BASE + 0x10_0000;
    let fixed = v1_module(image(false, fixed_base, false), 0);
    V1::new(32, BASE)
        .module("main.bin", dynamic.clone())
        .module("fixed.dll", fixed)
        .write(&root);
    let s = snapshot(&root);
    let image_base = (layout(&dynamic).optional + 28) as u64;
    assert_eq!(s.origin_at(BASE + image_base).origin, Origin::Captured);
    assert_eq!(
        s.origin_at(fixed_base + image_base).origin,
        Origin::ProducerEdit(ProducerEditKind::ImageBase)
    );
}

/// (e): a v1 module that looks edited without the `.idata2` evidence (its
/// file runs past its last section's aligned end): the `SizeOfImage` edit is
/// declared with no original, and the identity answers by name.
#[test]
fn e_a_v1_module_edited_without_evidence_is_answered_by_name() {
    let root = dir("modules-e");
    let store = root.join("store");
    // The file on "disk": the fixture as built (file layout).
    let mut fixture_file = fixture::pe_fixture::Fixture::x86()
        .image_base(BASE)
        .size_of_image(SIZE)
        .section(fixture::pe_fixture::Section::text(vec![0xC3; 0x200]))
        .section(fixture::pe_fixture::Section::rdata(vec![0x5A; 0x200]))
        .section(fixture::pe_fixture::Section::data(vec![0x44; 0x200]));
    fixture_file.dll_characteristics = 0x40;
    // Where a symbol store keeps it, by the key the snapshot searches: the
    // fixture's TimeDateStamp (0) and the dumper's raised SizeOfImage.
    write(
        &store.join("main.bin").join("000000006000").join("main.bin"),
        &fixture_file.build(),
    );
    // The dumper's file: the image with 0x2000 bytes more and SizeOfImage
    // raised, no `.idata2`.
    let mut file = image(false, BASE, true);
    file.extend(vec![0x77u8; 0x2000]);
    let l = layout(&file);
    fixture::put_u32(&mut file, l.optional + 56, SIZE + 0x2000);
    let folder_dir = root.join("folder");
    std::fs::create_dir_all(&folder_dir).unwrap();
    V1::new(32, BASE)
        .module("main.bin", file)
        .write(&folder_dir);
    let s = DumpFolder::load(&folder_dir, &ReadOptions::new())
        .unwrap()
        // v1 records no path: the module's name stands in (2a1's rule), and
        // a relative one is refused by shape before the store is asked, so
        // the shape check is waived here to let the store's identity answer.
        .into_snapshot(
            &DiskImageOptions::searching()
                .nt_symbol_path(false)
                .any_recorded_path(true)
                .store(&store),
        )
        .unwrap();
    let module = s.module_at(BASE).unwrap();
    assert!(
        module
            .edits
            .iter()
            .any(|e| e.kind == ProducerEditKind::SizeOfImage),
        "{:?}",
        module.edits
    );
    s.resolve_files(&ReadOptions::new()).unwrap();
    match module.file_outcome_if_searched() {
        DiskImageOutcome::Found {
            identity_checked: IdentityCheck::RsdsMatchedSizeOfImageEdited,
            ..
        } => {}
        DiskImageOutcome::Refused(DiskImageRefusal::IdentityUndecidable {
            edit: ProducerEditKind::SizeOfImage,
            ..
        }) => {}
        other => panic!("the identity must answer the edit by name: {other:?}"),
    }
}

/// (f): two modules whose original extents overlap: the later by base, then
/// name, is dropped (`PE0285`; A5, fix round 1 I1: before, the later
/// listed); an appendix running into the next module alone is no finding.
#[test]
fn f_overlapping_original_extents_drop_the_later_listed_and_an_appendix_collision_is_no_finding() {
    let root = dir("modules-f");
    let next = BASE + u64::from(SIZE);
    V1::new(32, BASE)
        .module("main.bin", v1_module(image(false, BASE, true), 0))
        .module("next.dll", v1_module(image(false, next, true), 0))
        .write(&root);
    let s = snapshot(&root);
    assert_eq!(s.modules().len(), 2);
    assert!(codes(&s, "PE0285").is_empty(), "{:?}", codes(&s, "PE0285"));
    let root = dir("modules-f-overlap");
    let inside = BASE + 0x2000;
    V1::new(32, BASE)
        .module("main.bin", v1_module(image(false, BASE, true), 0))
        .module("inside.dll", v1_module(image(false, inside, true), 0))
        .write(&root);
    let s = snapshot(&root);
    assert_eq!(s.modules().len(), 1);
    assert!(s.module_at(inside).is_none());
    let found = codes(&s, "PE0285");
    assert!(
        found
            .iter()
            .any(|d| d.contains("the later is dropped") && d.contains("inside.dll")),
        "{found:?}"
    );
}

/// (g): a v2 module whose captured header is not a PE is listed and mapped,
/// its identity the manifest's; a v1 one is dropped (`PE0284`).
#[test]
fn g_a_v2_module_without_a_pe_header_is_mapped_and_a_v1_one_dropped() {
    let root = dir("modules-g2");
    let mut folder = V2::new(32, false);
    let mut wiped = image(false, BASE, true);
    wiped[..0x200].fill(0);
    let tds = u32_at(&image(false, BASE, true), 0x40 + 8);
    folder.module("wiped.bin", BASE, wiped, 0);
    folder.manifest["modules"][0]["time_date_stamp"] = json!(format!("{tds:#x}"));
    folder.write(&root);
    let s = snapshot(&root);
    let module = s.module_at(BASE).expect("listed");
    assert_eq!(
        s.origin_at(BASE + 0x1000).origin,
        Origin::Captured,
        "mapped"
    );
    assert_eq!(
        module.declared_identity.as_ref().map(|i| i.time_date_stamp),
        Some(tds)
    );
    let root = dir("modules-g1");
    let mut wiped = v1_module(image(false, BASE, true), 0);
    wiped[..2].copy_from_slice(b"XX");
    V1::new(32, BASE)
        .module(
            "main.bin",
            v1_module(image(false, BASE + 0x10_0000, true), 0),
        )
        .module("wiped.dll", wiped)
        .write(&root);
    let loaded = DumpFolder::load(&root, &ReadOptions::new()).unwrap();
    let found: Vec<String> = loaded
        .diagnostics()
        .by_code("PE0284")
        .iter()
        .map(|r| r.to_string())
        .collect();
    assert!(
        found
            .iter()
            .any(|d| d.contains("no PE header") && d.contains("wiped.dll")),
        "{found:?}"
    );
    assert_eq!(loaded.passport().modules.len(), 1);
}

/// (h): a v2 module the dumper skipped, with a base, is in `modules()`, its
/// bytes not captured (`NoFile`), or the file's when its disk image is found.
#[test]
fn h_a_v2_skipped_module_with_a_base_is_a_module_of_the_process() {
    let root = dir("modules-h");
    let disk = root.join("disk");
    let skipped_base = BASE + 0x10_0000;
    let mut disk_fixture = fixture::pe_fixture::Fixture::x86()
        .image_base(skipped_base)
        .size_of_image(SIZE)
        .section(fixture::pe_fixture::Section::text(vec![0xC3; 0x200]));
    disk_fixture.dll_characteristics = 0x40;
    let disk_file = disk_fixture.build();
    write(&disk.join("skipped.dll"), &disk_file);
    let mut folder = V2::new(32, false);
    folder.module("main.bin", BASE, image(false, BASE, true), 0);
    let tds = u32_at(&disk_file, 0x40 + 8);
    folder.manifest["modules"].as_array_mut().unwrap().push(json!({
        "name": "skipped.dll", "base": format!("{skipped_base:#x}"), "size": SIZE, "bitness": 32,
        "file": null, "capture_file": null, "file_role": null, "status": "skipped",
        "skip_reason": "access_denied", "time_date_stamp": format!("{tds:#x}"),
        "disk_path": disk.join("skipped.dll").to_string_lossy()
    }));
    folder.write(&root);
    let s = snapshot(&root);
    assert!(s.module_at(skipped_base).is_some(), "listed");
    let passport = s.folder_passport().unwrap();
    assert_eq!(passport.skipped_modules[0].base, Some(skipped_base));
    let origin = s.origin_at(skipped_base + 0x1000).origin;
    assert!(
        matches!(origin, Origin::FileInferred | Origin::NoFile),
        "{origin:?}"
    );
    assert_eq!(
        s.origin_at(skipped_base).origin,
        Origin::FileInferred,
        "the disk image stands in"
    );
}

/// (i): a v2 module's permissions come from the memory-map rows inside it.
#[test]
fn i_v2_permissions_come_from_the_rows_inside_the_module() {
    let root = dir("modules-i");
    let mut folder = V2::new(32, false);
    folder.module("main.bin", BASE, image(false, BASE, true), 0);
    // Replace the one image row by two: the header page R, the rest RWX.
    folder.manifest["regions"] = json!([]);
    folder.row(BASE, 0x1000, "commit", "image", 0x02, BASE, None);
    folder.row(
        BASE + 0x1000,
        u64::from(SIZE) - 0x1000,
        "commit",
        "image",
        0x40,
        BASE,
        None,
    );
    folder.write(&root);
    let s = snapshot(&root);
    let current = s.memory(OriginSet::CURRENT);
    assert_eq!(
        current.permissions(BASE).unwrap().bits(),
        Permission::READ.bits()
    );
    assert_eq!(
        current.permissions(BASE + 0x1000).unwrap().bits(),
        (Permission::READ | Permission::WRITE | Permission::EXEC).bits()
    );
}

/// (k): the loader's entry point, never the header's; two observations at
/// one base agree (kept) or not (`None`, `PE0285`); `null` is `None`.
#[test]
fn k_the_loaders_entry_point_is_kept_and_disagreements_named() {
    let root = dir("modules-k");
    let mut folder = V2::new(32, false);
    let mut header_zero = image(false, BASE, true);
    let l = layout(&header_zero);
    fixture::put_u32(&mut header_zero, l.optional + 16, 0);
    folder.module("main.bin", BASE, header_zero, 0);
    let two = BASE + 0x10_0000;
    folder.module("two.dll", two, image(false, two, true), 0);
    let three = BASE + 0x20_0000;
    folder.module("three.dll", three, image(false, three, true), 0);
    let null = BASE + 0x30_0000;
    folder.module("null.dll", null, image(false, null, true), 0);
    folder.manifest["module_observations"] = json!([
        {"base": format!("{BASE:#x}"), "size": SIZE, "entry_point": "0x10001230", "name": "main.bin", "path": "x", "is_kernel": false},
        {"base": format!("{BASE:#x}"), "size": SIZE, "entry_point": "0x10001230", "name": "main.bin", "path": "x", "is_kernel": false},
        {"base": format!("{two:#x}"), "size": SIZE, "entry_point": "0x10101000", "name": "two.dll", "path": "x", "is_kernel": false},
        {"base": format!("{two:#x}"), "size": SIZE, "entry_point": "0x10102000", "name": "two.dll", "path": "x", "is_kernel": false},
        {"base": format!("{null:#x}"), "size": SIZE, "entry_point": null, "name": "null.dll", "path": "x", "is_kernel": false}
    ]);
    folder.write(&root);
    let s = snapshot(&root);
    assert_eq!(
        s.module_at(BASE).unwrap().entry_point,
        Some(0x1000_1230),
        "the loader's, the header holds 0"
    );
    assert_eq!(s.module_at(two).unwrap().entry_point, None);
    assert_eq!(
        s.module_at(three).unwrap().entry_point,
        None,
        "no observation"
    );
    assert_eq!(s.module_at(null).unwrap().entry_point, None);
    let found = codes(&s, "PE0285");
    assert!(
        found
            .iter()
            .any(|d| d.contains("disagree on the entry point") && d.contains("two.dll")),
        "{found:?}"
    );
}

/// PE0286, the producer's edits per folder (fix round 1, review I6: no test
/// named it, and removing both notes left every test green). A v1 folder
/// of two `.idata2` modules says which edit kinds the profile declared, how
/// many fields it restored (`SizeOfImage` and `NumberOfSections` per
/// module) and how many appendices it kept off the address space; a v2
/// folder says which `header_changes` its analysis files carry and how many
/// appendices.
#[test]
fn pe0286_counts_the_producers_edits_restores_and_appendices() {
    let root = dir("modules-pe0286-v1");
    let next = BASE + u64::from(SIZE + IDATA2);
    V1::new(32, BASE)
        .module("main.bin", v1_module(image(false, BASE, true), 0x11))
        .module("next.dll", v1_module(image(false, next, true), 0x22))
        .write(&root);
    let s = snapshot(&root);
    let found = codes(&s, "PE0286");
    assert_eq!(found.len(), 1, "one PE0286 note per folder: {found:?}");
    let note = &found[0];
    for part in [
        "the producer's header edits, declared by the v1 edit profile",
        "Checksum 2",
        "restored 4 fields",
        "0 modules' SizeOfImage not restorable",
        "2 appendices kept off the address space",
    ] {
        assert!(note.contains(part), "PE0286 lacks {part:?}: {note}");
    }

    let root = dir("modules-pe0286-v2");
    let mut v2 = V2::new(32, false);
    v2.module("main.bin", BASE, image(false, BASE, true), 0x200);
    v2.module("next.dll", next, image(false, next, true), 0);
    v2.write(&root);
    let s = snapshot(&root);
    let found = codes(&s, "PE0286");
    assert_eq!(found.len(), 1, "one PE0286 note per folder: {found:?}");
    let note = &found[0];
    for part in [
        "the producer's header edits are in the analysis files only (header_changes)",
        "checksum 2",
        "1 appendices kept off the address space",
    ] {
        assert!(note.contains(part), "PE0286 lacks {part:?}: {note}");
    }
}
