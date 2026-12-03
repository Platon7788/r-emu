//! Task ARCH-AUDIT-2a2, VectRE's A3: unknown dialects degrade, never crash.
//! Each case has its decided outcome (HANDOFF's RGN → PE table): a named
//! degradation with the folder loaded, or a typed refusal. Covered here:
//! `layout: "file"`, the passport dialect, and an unknown manifest field at
//! load; elsewhere: an unknown region `type` (`dump_folder_regions_test`
//! (k)), `process_suspended: false` (`dump_folder_threads_test`), a
//! `release_state` other than `confirmed` (`dump_folder_states_test`).

#[path = "dump_folder_fixture/mod.rs"]
mod fixture;

use rdex::DiskImageOptions;
use rdex::cancel::ReadOptions;
use rdex::dump_folder::{DumpFolder, FolderDialect};
use rdex::origin::{Origin, ProducerEditKind};
use serde_json::json;

use fixture::{SIZE, V2, dir, image, layout};

const BASE: u64 = 0x1000_0000;

/// `layout: "file"`: the module is listed with no bytes (`PE0282`), and the
/// rest of the folder loads.
#[test]
fn a_module_in_file_layout_is_listed_with_no_bytes() {
    let root = dir("dialects-layout");
    let mut folder = V2::new(32, false);
    folder.module("main.bin", BASE, image(false, BASE, true), 0);
    let other = BASE + 0x10_0000;
    folder.module("file.dll", other, image(false, other, true), 0);
    folder.manifest["modules"][1]["layout"] = json!("file");
    folder.write(&root);
    let loaded = DumpFolder::load(&root, &ReadOptions::new()).unwrap();
    let named: Vec<String> = loaded
        .diagnostics()
        .by_code("PE0282")
        .iter()
        .map(|r| r.to_string())
        .collect();
    assert!(
        named
            .iter()
            .any(|d| d.contains("file layout") && d.contains("file.dll")),
        "{named:?}"
    );
    let s = loaded
        .into_snapshot(&DiskImageOptions::searching().nt_symbol_path(false))
        .unwrap();
    assert!(s.module_at(other).is_some(), "listed");
    assert!(!s.origin_at(other).origin.has_bytes(), "no bytes");
    assert_eq!(s.origin_at(BASE).origin, Origin::Captured);
}

/// The passport dialect (no file role anywhere): `file` is the producer's,
/// its `header_changes` are declared edits over its header, its tail past
/// `size` the appendix.
#[test]
fn the_passport_dialect_declares_its_header_changes_and_keeps_its_tail() {
    let root = dir("dialects-passport");
    let captured = image(false, BASE, true);
    let mut file = captured.clone();
    file.extend(vec![0xA7u8; 0x800]);
    fixture::write(&root.join("app.exe"), &file);
    fixture::write_json(
        &root.join("dump_manifest.json"),
        &json!({
            "schema_version": 2, "process": {"name": "app.exe", "bitness": 32},
            "image_base_main": "0x10000000",
            "modules": [{"name": "app.exe", "base": "0x10000000", "size": SIZE, "file": "app.exe",
                         "header_changes": ["checksum", "image_base"]}],
            "regions": []
        }),
    );
    let loaded = DumpFolder::load(&root, &ReadOptions::new()).unwrap();
    assert_eq!(loaded.passport().dialect, FolderDialect::V2Passport);
    let s = loaded
        .into_snapshot(&DiskImageOptions::searching().nt_symbol_path(false))
        .unwrap();
    let l = layout(&captured);
    assert_eq!(
        s.origin_at(BASE + (l.optional + 64) as u64).origin,
        Origin::ProducerEdit(ProducerEditKind::Checksum)
    );
    assert_eq!(
        s.origin_at(BASE + (l.optional + 28) as u64).origin,
        Origin::ProducerEdit(ProducerEditKind::ImageBase)
    );
    assert_eq!(
        s.module_at(BASE).unwrap().producer_appendix(),
        Some((SIZE, &vec![0xA7u8; 0x800][..]))
    );
    assert!(!s.origin_at(BASE + u64::from(SIZE)).origin.has_bytes());
}

/// An unknown field loads, counted by its path in one `PE0288` note.
#[test]
fn an_unknown_field_loads_and_is_counted_by_its_path() {
    let root = dir("dialects-unknown");
    let mut folder = V2::new(32, false);
    folder.module("main.bin", BASE, image(false, BASE, true), 0);
    folder.manifest["modules"][0]["new_vex0r_field"] = json!({"x": 1});
    folder.manifest["new_top_level"] = json!([1, 2, 3]);
    folder.write(&root);
    let loaded = DumpFolder::load(&root, &ReadOptions::new()).unwrap();
    let census: Vec<String> = loaded
        .diagnostics()
        .by_code("PE0288")
        .iter()
        .map(|r| r.to_string())
        .collect();
    assert_eq!(census.len(), 1, "one note: {census:?}");
    assert!(census[0].contains("(2:"), "{census:?}");
    assert!(
        census[0].contains("modules[].new_vex0r_field (1)"),
        "{census:?}"
    );
    assert!(census[0].contains("new_top_level (1)"), "{census:?}");
}
