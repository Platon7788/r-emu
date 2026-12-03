//! Synthetic state-capture ranges: offsets, holes, identities and hostile rows.

#[path = "dump_folder_fixture/mod.rs"]
mod fixture;
#[path = "dump_folder_local/mod.rs"]
mod local;

use rdex::DiskImageOptions;
use rdex::cancel::ReadOptions;
use rdex::diagnostics::Severity;
use rdex::dump_folder::{DumpFolder, DumpFolderRefusal};
use rdex::origin::OriginSet;
use rdex::piece_memory::AddressWidth;
use rdex::process_snapshot::ProcessWorlds;
use remu64::memory::MemoryTrait;
use serde_json::json;

#[test]
fn memory64_malformed_holes_explain_the_excluded_extent() {
    for source in ["region", "module"] {
        let folder = fixture::dir("memory64-malformed-hole");
        let mut v = fixture::memory64();
        let holes = json!([{"offset": u64::MAX, "size": 2}]);
        if source == "region" {
            v.manifest["regions"][0]["holes"] = holes;
        } else {
            v.manifest["modules"][0]["capture_holes"] = holes;
        }
        v.write(&folder);
        let loaded = DumpFolder::load(&folder, &ReadOptions::new()).unwrap();
        assert!(
            loaded.diagnostics().by_code("PE0284").iter().any(|d| {
                let text = d.to_string();
                text.contains(source) && text.contains("hole") && text.contains("overflows")
            }),
            "the malformed {source} hole must explain why its bytes are absent"
        );
        let s = loaded
            .into_snapshot(&DiskImageOptions::searching().nt_symbol_path(false))
            .unwrap();
        let memory = s.memory(OriginSet::CURRENT);
        for at in [0x400000, 0x401000, 0x403fff] {
            assert!(memory.read(at, &mut [0; 1]).is_err());
        }
        let mut mz = [0; 2];
        memory.read(0x1_4000_0000, &mut mz).unwrap();
        assert_eq!(&mz, b"MZ", "the unrelated range remains captured");
    }
}

#[cfg(windows)]
#[test]
fn memory64_filename_aliases_are_refused_before_hashing() {
    let folder = fixture::dir("memory64-file-alias");
    let mut v = fixture::memory64();
    v.manifest["artifacts"].as_array_mut().unwrap().push(json!({
        "file": "STATE.BIN", "role": "minidump"
    }));
    v.manifest["memory64_ranges"][1]["file"] = json!("STATE.BIN");
    v.manifest["memory64_ranges"][1]["file_offset"] = json!(64);
    v.write(&folder);
    assert_eq!(
        std::fs::canonicalize(folder.join("state.bin")).unwrap(),
        std::fs::canonicalize(folder.join("STATE.BIN")).unwrap()
    );
    assert!(matches!(
        DumpFolder::load(&folder, &ReadOptions::new()),
        Err(DumpFolderRefusal::ManifestShape { field, expected, .. })
            if field == "memory64_ranges[].file" && expected.contains("one spelling")
    ));
}

#[test]
fn memory64_absent_map_reports_degraded_read_floor_and_keeps_holes() {
    let folder = fixture::dir("memory64-absent-map");
    let mut v = fixture::memory64();
    v.manifest.as_object_mut().unwrap().remove("regions");
    v.manifest["modules"][0]["capture_holes"] = json!([{"offset":4096,"size":16}]);
    v.write(&folder);
    let loaded = DumpFolder::load(&folder, &ReadOptions::new()).unwrap();
    assert!(
        loaded
            .diagnostics()
            .by_code("PE0284")
            .iter()
            .any(|d| { d.severity == Severity::Degraded && d.message.contains("no memory map") })
    );
    let s = loaded
        .into_snapshot(&DiskImageOptions::searching().nt_symbol_path(false))
        .unwrap();
    assert!(s.regions().is_none());
    let memory = s.memory(OriginSet::CURRENT);
    let mut mz = [0; 2];
    memory.read(0x400000, &mut mz).unwrap();
    assert_eq!(&mz, b"MZ");
    assert_eq!(
        memory.permissions(0x400000).unwrap().bits(),
        remu64::Permission::READ.bits()
    );
    for at in [0x401000, 0x402000, 0x402fff] {
        assert!(memory.read(at, &mut [0; 1]).is_err(), "{at:#x}");
    }
    memory.read(0x401010, &mut [0; 1]).unwrap();
    memory.read(0x403000, &mut [0; 1]).unwrap();
}

#[test]
fn memory64_empty_map_declares_no_captured_rows() {
    let folder = fixture::dir("memory64-empty-map");
    let mut v = fixture::memory64();
    v.manifest["regions"] = json!([]);
    v.write(&folder);
    assert!(matches!(
        DumpFolder::load(&folder, &ReadOptions::new()),
        Err(DumpFolderRefusal::UnsupportedCapture { .. })
    ));
}

#[test]
fn memory64_bytes_without_a_valid_map_row_are_excluded() {
    for shape in ["stateless", "bad-size", "bad-base", "truncated"] {
        let folder = fixture::dir(shape);
        let mut v = fixture::memory64();
        match shape {
            "stateless" => v.manifest["regions"][0]["state"] = json!(null),
            "bad-size" => v.manifest["regions"][0]["size"] = json!("not-a-number"),
            "bad-base" => v.manifest["regions"][0]["base"] = json!("not-a-number"),
            "truncated" => {
                v.manifest["regions"].as_array_mut().unwrap().remove(0);
            }
            _ => unreachable!(),
        }
        v.write(&folder);
        let loaded = DumpFolder::load(&folder, &ReadOptions::new()).unwrap();
        assert!(
            !loaded.diagnostics().by_code("PE0284").is_empty(),
            "{shape}"
        );
        let s = loaded
            .into_snapshot(&DiskImageOptions::searching().nt_symbol_path(false))
            .unwrap();
        let memory = s.memory(OriginSet::CURRENT);
        for at in [0x400000, 0x401000, 0x403fff] {
            assert!(memory.read(at, &mut [0; 1]).is_err(), "{shape}: {at:#x}");
        }
    }
}

#[test]
fn memory64_malformed_entry_extents_keep_declared_holes() {
    for source in ["region", "module"] {
        let folder = fixture::dir("malformed-entry-hole");
        let mut v = fixture::memory64();
        if source == "region" {
            // A second valid row still proves capture; the malformed row's hole must survive.
            let row = v.manifest["regions"][0].clone();
            v.manifest["regions"].as_array_mut().unwrap().push(row);
            v.manifest["regions"][0]["size"] = json!(null);
            v.manifest["regions"][0]["holes"] = json!([{"offset":4096,"size":16}]);
        } else {
            v.manifest["modules"][0]["size"] = json!(null);
            v.manifest["modules"][0]["capture_holes"] = json!([{"offset":4096,"size":16}]);
        }
        v.write(&folder);
        let s = DumpFolder::load(&folder, &ReadOptions::new())
            .unwrap()
            .into_snapshot(&DiskImageOptions::searching().nt_symbol_path(false))
            .unwrap();
        let memory = s.memory(OriginSet::CURRENT);
        assert!(memory.read(0x401000, &mut [0; 1]).is_err(), "{source}");
        memory.read(0x401010, &mut [0; 1]).unwrap();
    }
}

#[test]
fn memory64_declared_shorter_container_bounds_ranges() {
    let folder = fixture::dir("container-shorter-declaration");
    let mut v = fixture::memory64();
    // The last range ends at 32,832 in the real file; its last byte
    // lies outside the declared 32,831-byte container.
    v.manifest["artifacts"][0]["file_size"] = json!(32831);
    v.write(&folder);
    assert!(matches!(
        DumpFolder::load(&folder, &ReadOptions::new()),
        Err(DumpFolderRefusal::ManifestShape { field, .. })
            if field == "memory64_ranges[].file_offset/size"
    ));
}

#[test]
fn memory64_container_size_disagreement_is_reported() {
    let folder = fixture::dir("container-length");
    let mut v = fixture::memory64();
    v.manifest["artifacts"][0]["file_size"] = json!(2 * fixture::SIZE + 65);
    v.write(&folder);
    let loaded = DumpFolder::load(&folder, &ReadOptions::new()).unwrap();
    assert!(!loaded.diagnostics().by_code("PE0283").is_empty());
}

#[test]
fn memory64_clipped_holes_are_reported() {
    for source in ["region", "module"] {
        let folder = fixture::dir("clipped-container-hole");
        let mut v = fixture::memory64();
        let holes = json!([{"offset":16380,"size":8}]);
        if source == "region" {
            v.manifest["regions"][0]["holes"] = holes;
        } else {
            v.manifest["modules"][0]["capture_holes"] = holes;
        }
        v.write(&folder);
        let loaded = DumpFolder::load(&folder, &ReadOptions::new()).unwrap();
        assert!(
            loaded
                .diagnostics()
                .by_code("PE0284")
                .iter()
                .any(|d| d.to_string().contains("clipped")),
            "{source}"
        );
    }
}

#[test]
fn memory64_requires_a_listed_minidump_artifact() {
    for role in [Some("analysis"), None] {
        let folder = fixture::dir("memory64-artifact-role");
        let mut v = fixture::memory64();
        if let Some(role) = role {
            v.manifest["artifacts"][0]["role"] = json!(role);
        } else {
            v.manifest["artifacts"] = json!([]);
        }
        v.write(&folder);
        assert!(
            matches!(
                DumpFolder::load(&folder, &ReadOptions::new()),
                Err(DumpFolderRefusal::ManifestShape { .. })
            ),
            "role {role:?}"
        );
    }
}

fn hostile_memory64_seed(seed: &[u8]) {
    let folder = fixture::dir("memory64-hostile-artifact-seed");
    fixture::memory64().write(&folder);
    assert!(matches!(
        DumpFolder::load_with_manifest_bytes(&folder, seed, &ReadOptions::new()),
        Err(DumpFolderRefusal::ManifestShape { .. })
    ));
}
#[test]
fn hostile_memory64_seed_analysis_artifact() {
    hostile_memory64_seed(include_bytes!(
        "fuzz_seeds/dump_folder_manifest/refused_memory64_analysis_artifact.json"
    ));
}
#[test]
fn hostile_memory64_seed_unlisted_artifact() {
    hostile_memory64_seed(include_bytes!(
        "fuzz_seeds/dump_folder_manifest/refused_memory64_unlisted_artifact.json"
    ));
}
#[test]
fn hostile_memory64_seed_shared_digest() {
    hostile_memory64_seed(include_bytes!(
        "fuzz_seeds/dump_folder_manifest/refused_memory64_shared_digest.json"
    ));
}

#[test]
fn minidump_without_ranges_is_unsupported_capture_not_nothing_captured() {
    for absent in [false, true] {
        let folder = fixture::dir("memory64-no-ranges");
        let mut v = fixture::memory64();
        if absent {
            v.manifest
                .as_object_mut()
                .unwrap()
                .remove("memory64_ranges");
        } else {
            v.manifest["memory64_ranges"] = json!([]);
        }
        v.write(&folder);
        assert!(matches!(
            DumpFolder::load(&folder, &ReadOptions::new()),
            Err(DumpFolderRefusal::UnsupportedCapture { .. })
        ));
    }
    let folder = fixture::dir("truly-empty-capture");
    let v = fixture::V2::new(32, false);
    v.write(&folder);
    assert!(matches!(
        DumpFolder::load(&folder, &ReadOptions::new()),
        Err(DumpFolderRefusal::NothingCaptured)
    ));
}

fn memory64_row_rule(rule: &str) {
    let folder = fixture::dir(rule);
    let mut v = fixture::memory64();
    match rule {
        "nonresident" => v.manifest["regions"][0]["non_resident_bytes"] = json!(1),
        "row-hole" => v.manifest["regions"][0]["holes"] = json!([{"offset":4096,"size":16}]),
        "module-hole" => {
            v.manifest["modules"][0]["capture_holes"] = json!([{"offset":4096,"size":16}])
        }
        "unknown-state" => v.manifest["regions"][0]["state"] = json!("future"),
        _ => {
            v.manifest["regions"][0]["protect"] = json!(null);
            v.manifest["regions"][0]["protection"] = json!("RX");
        }
    }
    v.write(&folder);
    let loaded = DumpFolder::load(&folder, &ReadOptions::new()).unwrap();
    let s = loaded
        .into_snapshot(&DiskImageOptions::searching().nt_symbol_path(false))
        .unwrap();
    if rule == "text-protection" {
        assert!(
            s.memory(OriginSet::CURRENT)
                .permissions(0x401000)
                .unwrap()
                .contains(remu64::Permission::EXEC)
        );
    } else {
        assert!(
            s.memory(OriginSet::CURRENT)
                .read(0x401000, &mut [0; 1])
                .is_err(),
            "{rule}"
        );
    }
}

#[test]
fn memory64_nonresident_bytes_are_absent() {
    memory64_row_rule("nonresident");
}
#[test]
fn memory64_row_holes_are_absent() {
    memory64_row_rule("row-hole");
}
#[test]
fn memory64_module_holes_are_absent() {
    memory64_row_rule("module-hole");
}
#[test]
fn memory64_unknown_state_bytes_are_absent() {
    memory64_row_rule("unknown-state");
}
#[test]
fn memory64_text_protection_keeps_execute() {
    memory64_row_rule("text-protection");
}

#[test]
fn memory64_digest_length_and_file_extents_are_checked() {
    for rule in ["long-digest", "aliased-file", "header-bytes"] {
        let folder = fixture::dir(rule);
        let mut v = fixture::memory64();
        match rule {
            "long-digest" => v.manifest["artifacts"][0]["sha256"] = json!("0".repeat(65)),
            "aliased-file" => v.manifest["memory64_ranges"][1]["file_offset"] = json!(64),
            _ => v.manifest["memory64_ranges"][0]["file_offset"] = json!(0),
        }
        v.write(&folder);
        assert!(
            matches!(
                DumpFolder::load(&folder, &ReadOptions::new()),
                Err(DumpFolderRefusal::ManifestShape { .. })
            ),
            "{rule}"
        );
    }
}

#[test]
fn memory64_schema_context_width_legacy_and_region_precedence() {
    let folder = fixture::dir("memory64-contracts");
    let mut v = fixture::memory64();
    v.manifest["schema_version"] = json!(1);
    v.write(&folder);
    assert!(matches!(
        DumpFolder::load(&folder, &ReadOptions::new()),
        Err(DumpFolderRefusal::UnsupportedCapture { .. })
    ));
    v.manifest["schema_version"] = json!(2);
    v.manifest["capture"]["context_arch"] = json!("invented");
    v.write(&folder);
    assert!(matches!(
        DumpFolder::load(&folder, &ReadOptions::new()),
        Err(DumpFolderRefusal::UnsupportedCapture { .. })
    ));
    v.manifest["capture"]["context_arch"] = json!("x86");
    v.manifest["process"]["bitness"] = json!(16);
    v.write(&folder);
    assert!(matches!(
        DumpFolder::load(&folder, &ReadOptions::new()),
        Err(DumpFolderRefusal::BitnessUnknown)
    ));
    v.manifest["process"]["bitness"] = json!(32);
    v.manifest["process"]["wow64"] = json!(false);
    v.write(&folder);
    assert!(matches!(
        DumpFolder::load(&folder, &ReadOptions::new()),
        Err(DumpFolderRefusal::UnsupportedCapture { .. })
    ));
    v.manifest["process"]["wow64"] = json!(true);
    v.write(&folder);
    let s = DumpFolder::load(&folder, &ReadOptions::new())
        .unwrap()
        .into_snapshot(&DiskImageOptions::searching().nt_symbol_path(false))
        .unwrap();
    assert!(matches!(
        s.key_with(
            rdex::process_snapshot::SnapshotKeyVersion::V1,
            &ReadOptions::new()
        ),
        Err(rdex::process_snapshot::KeyRefusal::NoLegacyKey { .. })
    ));
    drop(s);
    v.file("row.bin", vec![0x55; fixture::SIZE as usize], "captured");
    v.manifest["regions"][0]["file"] = json!("row.bin");
    v.write(&folder);
    let s = DumpFolder::load(&folder, &ReadOptions::new())
        .unwrap()
        .into_snapshot(&DiskImageOptions::searching().nt_symbol_path(false))
        .unwrap();
    let mut mz = [0; 2];
    s.memory(OriginSet::CURRENT)
        .read(0x400000, &mut mz)
        .unwrap();
    assert_eq!(&mz, b"MZ", "container bytes precede a region file");
}

#[test]
fn memory64_skipped_override_and_uncaptured_modules_are_visible() {
    let folder = fixture::dir("memory64-skipped-visibility");
    let mut v = fixture::memory64();
    let mut missing = v.manifest["modules"][0].clone();
    missing["name"] = json!("missing.bin");
    missing["base"] = json!("0x800000");
    missing["status"] = json!("skipped");
    missing["skip_reason"] = json!("invented absent bytes");
    v.manifest["modules"].as_array_mut().unwrap().push(missing);
    v.write(&folder);
    let loaded = DumpFolder::load(&folder, &ReadOptions::new()).unwrap();
    assert!(
        loaded
            .diagnostics()
            .iter()
            .any(|r| r.to_string().contains("skipped") && r.to_string().contains("container"))
    );
    let s = loaded
        .into_snapshot(&DiskImageOptions::searching().nt_symbol_path(false))
        .unwrap();
    assert!(s.modules().iter().any(|m| m.base == 0x800000));
    assert!(
        s.memory(OriginSet::CURRENT)
            .read(0x800000, &mut [0; 1])
            .is_err()
    );
}

#[test]
fn an_empty_capture_filename_keeps_its_unusable_file_finding() {
    let folder = fixture::dir("empty-capture-filename");
    let mut v = fixture::memory64();
    v.manifest["modules"][0]["capture_file"] = json!("");
    v.manifest["modules"][0]["file_role"] = json!("captured");
    v.write(&folder);
    let loaded = DumpFolder::load(&folder, &ReadOptions::new()).unwrap();
    assert!(!loaded.diagnostics().by_code("PE0282").is_empty());
}

#[test]
fn wholly_excluded_sources_are_not_nothing_captured() {
    for container in [false, true] {
        let folder = fixture::dir("excluded-capture-sources");
        let mut v = fixture::memory64();
        v.manifest["modules"] = json!([]);
        for row in v.manifest["regions"].as_array_mut().unwrap() {
            row["state"] = json!("reserve");
            if !container {
                row["file"] = json!("state.bin");
            }
        }
        if !container {
            v.manifest["memory64_ranges"] = json!([]);
            v.manifest["artifacts"] = json!([]);
        }
        v.write(&folder);
        assert!(matches!(
            DumpFolder::load(&folder, &ReadOptions::new()),
            Err(DumpFolderRefusal::UnsupportedCapture { .. })
        ));
    }
}

#[test]
fn memory64_noaccess_pages_keep_the_documented_read_floor() {
    let folder = fixture::dir("memory64-read-floor");
    let mut v = fixture::memory64();
    v.manifest["regions"][0]["protect"] = json!(1);
    v.write(&folder);
    let s = DumpFolder::load(&folder, &ReadOptions::new())
        .unwrap()
        .into_snapshot(&DiskImageOptions::searching().nt_symbol_path(false))
        .unwrap();
    let memory = s.memory(OriginSet::CURRENT);
    assert_eq!(
        memory.permissions(0x400000).unwrap().bits(),
        remu64::Permission::READ.bits()
    );
    let mut mz = [0; 2];
    memory.read(0x400000, &mut mz).unwrap();
    assert_eq!(&mz, b"MZ");
}

#[test]
fn memory64_offsets_holes_worlds_and_computed_key() {
    let folder = fixture::dir("memory64");
    let mut v = fixture::memory64();
    v.manifest["artifacts"][0]["sha256"] = json!("00".repeat(32));
    v.write(&folder);
    let loaded = DumpFolder::load(&folder, &ReadOptions::new()).unwrap();
    let manifest_bytes = std::fs::metadata(folder.join("dump_manifest.json"))
        .unwrap()
        .len();
    assert!(
        loaded.bytes_read_for_oracle() <= manifest_bytes + 8192,
        "two small module headers need two pages, not their code and data"
    );
    assert!(loaded.diagnostics().by_code("PE0288").is_empty());
    assert_eq!(loaded.pieces_for_oracle().len(), 3);
    assert_eq!(loaded.passport().regions[0].mapped, 12288);
    assert!(
        !loaded
            .diagnostics()
            .iter()
            .any(|r| r.to_string().contains("did not capture"))
    );
    let s = loaded
        .into_snapshot(&DiskImageOptions::searching().nt_symbol_path(false))
        .unwrap();
    assert_eq!(s.address_width(), AddressWidth::Bits64);
    assert_eq!(s.worlds(), ProcessWorlds::Wow64Both);
    assert_eq!(s.modules().len(), 2);
    let memory = s.memory(OriginSet::CURRENT);
    let mut mz = [0; 2];
    for base in [0x400000, 0x1_4000_0000] {
        memory.read(base, &mut mz).unwrap();
        assert_eq!(&mz, b"MZ");
    }
    assert!(memory.read(0x402000, &mut mz).is_err());
    assert!(memory.read(0x404000, &mut mz).is_err());
    let key = s.key(&ReadOptions::new()).unwrap().unwrap();
    assert_eq!(key.version, rdex::process_snapshot::SnapshotKeyVersion::V3);
    // Independent SHA-256/BinaryWriter vector: one whole-file member at
    // (0x400000, 0x13fc04000), then three placements:
    // (0x400000,8192,64,5), (0x403000,4096,12352,5),
    // (0x140000000,16384,16448,3); u64 LE fields, u32 LE rights.
    assert_eq!(
        key.hex(),
        "a064c2128f32087b54bd386c0b70d8e8d8498d7b2ab696737c6e6b15486ff4d0"
    );
    assert!(
        !key.mismatches.is_empty(),
        "declared digest must never replace the computed one"
    );
}

#[test]
fn hostile_memory64_rows_refuse_instead_of_disappearing() {
    for (name, field, value) in [
        ("past-end", "file_offset", json!(65536)),
        ("wrapped-offset", "file_offset", json!(u64::MAX)),
        ("wrapped-address", "base", json!("0xfffffffffffffff0")),
        ("bad-size", "size", json!(-1)),
        (
            "bad-holes",
            "holes",
            json!([{"offset": u64::MAX, "size": 2}]),
        ),
    ] {
        let folder = fixture::dir(name);
        let mut v = fixture::memory64();
        v.manifest["memory64_ranges"][0][field] = value;
        v.write(&folder);
        let e = DumpFolder::load(&folder, &ReadOptions::new()).unwrap_err();
        eprintln!("{name}: refused {e}");
        assert!(
            matches!(e, DumpFolderRefusal::ManifestShape { .. }),
            "{name}: {e}"
        );
    }
    let folder = fixture::dir("overlap");
    let mut v = fixture::memory64();
    v.manifest["memory64_ranges"][1]["base"] = json!("0x401000");
    v.write(&folder);
    let e = DumpFolder::load(&folder, &ReadOptions::new()).unwrap_err();
    eprintln!("overlap: refused {e}");
    assert!(matches!(e, DumpFolderRefusal::RegionsOverlap { .. }), "{e}");
}

#[test]
fn memory64_declared_huge_count_is_a_shape_error() {
    let folder = fixture::dir("huge-count");
    let mut v = fixture::memory64();
    v.manifest["memory64_ranges"] = json!(u64::MAX);
    v.write(&folder);
    let e = DumpFolder::load(&folder, &ReadOptions::new()).unwrap_err();
    eprintln!("huge-count: refused {e}");
    assert!(matches!(e, DumpFolderRefusal::ManifestShape { .. }), "{e}");
}

#[test]
fn memory64_actual_list_ceiling_is_enforced_while_streaming() {
    let input = format!(
        "{{\"schema_version\":2,\"memory64_ranges\":[{}{{}}]}}",
        "{},".repeat(rdex::limits::MAX_DUMP_REGION_ROWS)
    );
    let folder = fixture::dir("memory64-list-cap");
    let e = DumpFolder::load_with_manifest_bytes(&folder, input.as_bytes(), &ReadOptions::new())
        .unwrap_err();
    assert!(
        matches!(e, DumpFolderRefusal::TooMany { count, limit, .. } if count == limit + 1),
        "{e}"
    );
}

#[test]
fn unknown_fields_and_producer_findings_survive_refusals() {
    for state in ["confirmed", "pending"] {
        let folder = fixture::dir("refusal-findings");
        let mut v = fixture::V2::new(32, false);
        v.manifest["future_field"] = json!({"child": 1});
        v.manifest["capture"]["release_state"] = json!(state);
        v.write(&folder);
        let (answer, diagnostics) = DumpFolder::load_with_diagnostics(&folder, &ReadOptions::new());
        assert!(answer.is_err());
        assert!(!diagnostics.by_code("PE0288").is_empty());
        assert!(!diagnostics.by_code("PE0287").is_empty());
    }
}

#[test]
fn unsupported_representation_is_not_nothing_captured() {
    let folder = fixture::dir("unsupported-layout");
    let mut v = fixture::V2::new(32, false);
    v.module(
        "invented.bin",
        0x400000,
        fixture::image(false, 0x400000, true),
        0,
    );
    v.manifest["modules"][0]["layout"] = json!("file");
    v.write(&folder);
    assert!(matches!(
        DumpFolder::load(&folder, &ReadOptions::new()),
        Err(DumpFolderRefusal::UnsupportedCapture { .. })
    ));
}

#[test]
fn directory_sweep_reaches_nested_captures_and_staging() {
    let root = fixture::dir("nested-discovery");
    std::fs::create_dir_all(root.join("group/outer/inner/deep")).unwrap();
    std::fs::create_dir_all(root.join("group/outer/.vex-staging-invented")).unwrap();
    fixture::write(
        &root.join("group/outer/inner/deep/dump_manifest.json"),
        b"{}",
    );
    let found = local::directories(&root);
    assert!(found.iter().any(|p| p == "group\\outer\\inner\\deep"));
    assert!(
        found
            .iter()
            .any(|p| p == "group\\outer\\.vex-staging-invented")
    );
}

#[test]
fn a_partial_memory64_module_keeps_its_separate_capture_tail() {
    let folder = fixture::dir("hybrid-memory64");
    let mut v = fixture::memory64();
    v.file(
        "guest.memory.bin",
        fixture::image(false, 0x400000, true),
        "captured",
    );
    v.manifest["modules"][0]["capture_file"] = json!("guest.memory.bin");
    v.manifest["modules"][0]["file_role"] = json!("captured");
    v.manifest["memory64_ranges"][0]["size"] = json!(64);
    v.manifest["memory64_ranges"][0]["holes"] = json!([]);
    v.write(&folder);
    let s = DumpFolder::load(&folder, &ReadOptions::new())
        .unwrap()
        .into_snapshot(&DiskImageOptions::searching().nt_symbol_path(false))
        .unwrap();
    let mut bytes = [0; 16];
    s.memory(OriginSet::CURRENT)
        .read(0x403000, &mut bytes)
        .unwrap();
    assert_eq!(bytes, [0x44; 16]);
}

#[test]
fn memory64_offsets_and_holes_are_part_of_the_key() {
    let mut keys = Vec::new();
    let mut legacy = Vec::new();
    for variant in 0..4 {
        let folder = fixture::dir("memory64-key-layout");
        let mut v = fixture::memory64();
        v.manifest["modules"] = json!([]);
        if variant == 1 {
            v.manifest["memory64_ranges"][0]["file_offset"] = json!(64 + fixture::SIZE);
            v.manifest["memory64_ranges"][1]["file_offset"] = json!(64);
        } else if variant == 2 {
            v.manifest["memory64_ranges"][0]["holes"] = json!([]);
        } else if variant == 3 {
            v.manifest["regions"][0]["protect"] = json!(0x40);
        }
        v.write(&folder);
        let s = DumpFolder::load(&folder, &ReadOptions::new())
            .unwrap()
            .into_snapshot(&DiskImageOptions::searching().nt_symbol_path(false))
            .unwrap();
        keys.push(s.key(&ReadOptions::new()).unwrap().unwrap().digest);
        legacy.push(
            s.key_with(
                rdex::process_snapshot::SnapshotKeyVersion::V2,
                &ReadOptions::new(),
            )
            .unwrap()
            .unwrap()
            .digest,
        );
    }
    assert_ne!(
        keys[0], keys[1],
        "offset changes must invalidate identity even when container bytes are unchanged"
    );
    assert_ne!(keys[0], keys[2], "hole changes must invalidate identity");
    assert_ne!(
        keys[0], keys[3],
        "permission changes must invalidate identity"
    );
    assert_eq!(
        legacy[0], legacy[1],
        "the immutable V2 vector is the collision control"
    );
}

#[test]
fn fully_shadowed_memory64_files_are_not_key_members() {
    let folder = fixture::dir("shadowed-memory64");
    let mut v = fixture::memory64();
    v.manifest["memory64_ranges"]
        .as_array_mut()
        .unwrap()
        .truncate(1);
    v.manifest["modules"].as_array_mut().unwrap().truncate(1);
    v.manifest["regions"].as_array_mut().unwrap().truncate(1);
    v.manifest["process"]["wow64"] = json!(false);
    v.file(
        "guest.memory.bin",
        fixture::image(false, 0x400000, true),
        "captured",
    );
    v.manifest["modules"][0]["capture_file"] = json!("guest.memory.bin");
    v.manifest["modules"][0]["file_role"] = json!("captured");
    let mut keys = Vec::new();
    for change in [false, true] {
        if change {
            v.files[0].1[0] ^= 1;
        }
        v.write(&folder);
        let s = DumpFolder::load(&folder, &ReadOptions::new())
            .unwrap()
            .into_snapshot(&DiskImageOptions::searching().nt_symbol_path(false))
            .unwrap();
        let key = s.key(&ReadOptions::new()).unwrap().unwrap();
        assert_eq!(key.version, rdex::process_snapshot::SnapshotKeyVersion::V2);
        assert_eq!(key.files, 1);
        assert!(key.mismatches.is_empty());
        keys.push(key.digest);
    }
    assert_eq!(keys[0], keys[1]);
}

#[test]
fn native_wow64_context_selects_a_wide_view_even_with_only_low_ranges() {
    let folder = fixture::dir("native-low-memory64");
    let mut v = fixture::memory64();
    v.manifest["memory64_ranges"]
        .as_array_mut()
        .unwrap()
        .truncate(1);
    v.manifest["modules"].as_array_mut().unwrap().truncate(1);
    v.manifest["regions"].as_array_mut().unwrap().truncate(1);
    v.manifest["capture"]["context_arch"] = json!("x64");
    v.write(&folder);
    let s = DumpFolder::load(&folder, &ReadOptions::new())
        .unwrap()
        .into_snapshot(&DiskImageOptions::searching().nt_symbol_path(false))
        .unwrap();
    assert_eq!(s.address_width(), AddressWidth::Bits64);
    assert_eq!(s.worlds(), ProcessWorlds::Wow64Both);
    assert_eq!(s.architecture(), rdex::ProcessArchitecture::X64);
}

#[test]
fn staging_owner_and_empty_directories_are_metadata_but_payload_is_not() {
    let root = fixture::dir("staging-metadata");
    fixture::write(&root.join(".capture-owner"), b"invented-owner");
    std::fs::create_dir(root.join("_capture")).unwrap();
    assert!(local::staging_metadata_only(&root));
    fixture::write(&root.join("_capture/payload.bin"), b"invented-payload");
    assert!(!local::staging_metadata_only(&root));
}
