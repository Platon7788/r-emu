//! Task ARCH-AUDIT-2a2, brief step 2 (design §3): what `DumpFolder::load`
//! meets and what it answers — one test per row of the taxonomy, on
//! synthetic folders under the test's temp directory, and the real rows
//! (the local corpus's empty placeholders and kernel captures, as its
//! taxonomy lists them; see `dump_folder_local`) when the corpus is on this
//! host (`RDEX_REQUIRE_DUMP_FOLDER_CORPUS=1` makes its absence a failure).
//! The schema rows of step 1 (g) are here too.

#[path = "dump_folder_local/mod.rs"]
mod dump_folder_local;
#[path = "dump_folder_fixture/mod.rs"]
mod fixture;

use std::path::Path;

use rdex::cancel::ReadOptions;
use rdex::dump_folder::{DumpFolder, DumpFolderRefusal};
use serde_json::json;

use fixture::{V2, dir, image, write, write_json};

/// A minimal v2 folder: one 32-bit module.
fn v2() -> V2 {
    let mut v2 = V2::new(32, false);
    v2.module("main.bin", 0x1000_0000, image(false, 0x1000_0000, true), 0);
    v2
}

fn load(path: &Path) -> Result<DumpFolder, DumpFolderRefusal> {
    DumpFolder::load(path, &ReadOptions::new())
}

fn refusal(path: &Path) -> DumpFolderRefusal {
    match load(path) {
        Ok(_) => panic!("{} opened", path.display()),
        Err(refusal) => refusal,
    }
}

#[test]
fn an_empty_placeholder_names_its_published_sibling_and_the_sibling_opens() {
    let root = dir("states-sibling");
    let generation = "1234-0000000000000001-4";
    let empty = root.join("target-a_dump_01-01-2000_00_00_00");
    let sibling = root.join(format!("target-a_dump_01-01-2000_00_00_00_{generation}"));
    std::fs::create_dir_all(&empty).unwrap();
    let mut folder = V2::new(32, false);
    folder.generation = generation.to_string();
    folder.manifest["capture"]["generation_id"] = json!(generation);
    folder.module("main.bin", 0x1000_0000, image(false, 0x1000_0000, true), 0);
    folder.write(&sibling);
    // A decoy, sorted first: a sibling of the name shape whose manifest's
    // generation is its suffix and whose owner file says otherwise.
    let decoy_generation = "0000-0000000000000000-0";
    let decoy = root.join(format!(
        "target-a_dump_01-01-2000_00_00_00_{decoy_generation}"
    ));
    let mut decoy_folder = V2::new(32, false);
    decoy_folder.generation = decoy_generation.to_string();
    decoy_folder.manifest["capture"]["generation_id"] = json!(decoy_generation);
    decoy_folder.module("main.bin", 0x1000_0000, image(false, 0x1000_0000, true), 0);
    decoy_folder.write(&decoy);
    write(&decoy.join(".capture-owner"), b"someone-else");
    let refused = refusal(&empty);
    match &refused {
        DumpFolderRefusal::NoManifest {
            staged_sibling: Some(named),
            temp_manifest: false,
            ..
        } => assert_eq!(named, &sibling),
        other => panic!("{other:?}"),
    }
    assert_eq!(refused.code(), "PE0280");
    assert!(
        refused.to_string().contains(&sibling.display().to_string()),
        "the message names the sibling: {refused}"
    );
    load(&sibling).expect("the suffixed folder opens; its name is not used");
}

#[test]
fn a_temp_manifest_only_is_a_capture_being_written() {
    let root = dir("states-tmp");
    write(&root.join("dump_manifest.json.tmp"), b"{");
    match refusal(&root) {
        DumpFolderRefusal::NoManifest {
            staged_sibling: None,
            temp_manifest: true,
            ..
        } => {}
        other => panic!("{other:?}"),
    }
}

#[test]
fn an_owner_of_another_generation_is_a_generation_mismatch() {
    let root = dir("states-owner");
    v2().write(&root);
    write(&root.join(".capture-owner"), b"2222-0000000000000002-0");
    match refusal(&root) {
        DumpFolderRefusal::GenerationMismatch {
            owner, manifest, ..
        } => {
            assert_eq!(owner, "2222-0000000000000002-0");
            assert_eq!(manifest, "1111-0000000000000001-2");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn an_artifact_of_another_generation_is_mixed_generations() {
    let root = dir("states-mixed");
    let mut folder = v2();
    folder.manifest["artifacts"][1]["generation_id"] = json!("old-generation");
    folder.write(&root);
    match refusal(&root) {
        DumpFolderRefusal::MixedGenerations {
            file, generation, ..
        } => {
            assert!(file.starts_with("analysis_"), "{file}");
            assert_eq!(generation, "old-generation");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_capture_not_released_is_refused_with_its_state() {
    let root = dir("states-pending");
    let mut folder = v2();
    folder.manifest["capture"]["release_state"] = json!("pending");
    folder.write(&root);
    match refusal(&root) {
        DumpFolderRefusal::NotReleased { state, .. } => assert_eq!(state, "pending"),
        other => panic!("{other:?}"),
    }
}

/// A case's name, its edit of the folder, and the evidence it names.
type Case = (&'static str, Box<dyn Fn(&mut V2)>, &'static str);

#[test]
fn a_kernel_capture_is_refused_three_ways_naming_its_evidence() {
    let cases: Vec<Case> = vec![
        (
            "is_kernel",
            Box::new(|f: &mut V2| f.manifest["modules"][0]["is_kernel"] = json!(true)),
            "main.bin is a kernel module",
        ),
        (
            "kernel half",
            Box::new(|f: &mut V2| f.manifest["modules"][0]["base"] = json!("0xfffff80712340000")),
            "main.bin is a kernel module",
        ),
        (
            "pid 4",
            Box::new(|f: &mut V2| {
                f.manifest["process"]["pid"] = json!(4);
                f.manifest["process"]["bitness"] = json!(null);
            }),
            "process.pid is 4",
        ),
        (
            "kernel.json",
            Box::new(|f: &mut V2| f.files.push(("x.sys.kernel.json".into(), b"{}".to_vec()))),
            "x.sys.kernel.json",
        ),
        // A user-mode folder whose only kernel evidence is a module
        // observation (fix round 1, review I7: the observation clause had no
        // test, and the real captures are caught by their modules first).
        (
            "observation is_kernel",
            Box::new(|f: &mut V2| {
                f.manifest["module_observations"] = json!([
                    {"name": "ntoskrnl.exe", "base": "0x20000000", "size": 4096, "is_kernel": true}
                ]);
            }),
            "observation ntoskrnl.exe is a kernel module",
        ),
        (
            "observation kernel half",
            Box::new(|f: &mut V2| {
                f.manifest["module_observations"] = json!([
                    {"name": "hal.dll", "base": "0xfffff80712340000", "size": 4096}
                ]);
            }),
            "observation hal.dll is a kernel module",
        ),
    ];
    for (name, change, evidence) in cases {
        let root = dir(&format!("states-kernel-{}", name.replace(' ', "-")));
        let mut folder = v2();
        change(&mut folder);
        folder.write(&root);
        let refused = refusal(&root);
        assert_eq!(refused.code(), "PE0281", "{name}: {refused}");
        match &refused {
            DumpFolderRefusal::KernelCapture { evidence: said, .. } => {
                assert!(said.contains(evidence), "{name}: {said}")
            }
            other => panic!("{name}: {other:?}"),
        }
    }
}

/// Step 1 (g): a schema missing, 0 or 3 refuses the folder by code.
#[test]
fn a_schema_missing_zero_or_three_is_refused() {
    for (name, value) in [
        ("missing", json!(null)),
        ("zero", json!(0)),
        ("three", json!(3)),
    ] {
        let root = dir(&format!("states-schema-{name}"));
        let mut folder = v2();
        if value.is_null() {
            folder
                .manifest
                .as_object_mut()
                .unwrap()
                .remove("schema_version");
        } else {
            folder.manifest["schema_version"] = value;
        }
        folder.write(&root);
        let refused = refusal(&root);
        assert_eq!(refused.code(), "PE0280", "{name}");
        match (name, &refused) {
            ("three", DumpFolderRefusal::SchemaUnsupported { version: 3, .. }) => {}
            ("missing" | "zero", DumpFolderRefusal::SchemaMissing { .. }) => {}
            other => panic!("{other:?}"),
        }
    }
}

/// Fix round 2, review N4 (mutation MA): a process whose bitness is absent,
/// not a number, or neither 32 nor 64 is refused by code (`PE0280
/// BitnessUnknown`), never read as 64-bit. The pid is not 4, so no kernel
/// evidence decides it first.
#[test]
fn a_bitness_absent_or_not_32_or_64_is_refused() {
    for (name, value) in [
        ("absent", None),
        ("sixteen", Some(json!(16))),
        ("text", Some(json!("64"))),
    ] {
        let root = dir(&format!("states-bitness-{name}"));
        let mut folder = v2();
        assert_ne!(folder.manifest["process"]["pid"], json!(4));
        let process = folder.manifest["process"].as_object_mut().unwrap();
        match value {
            None => {
                process.remove("bitness");
            }
            Some(value) => {
                process.insert("bitness".into(), value);
            }
        }
        folder.write(&root);
        let refused = refusal(&root);
        assert_eq!(refused.code(), "PE0280", "{name}: {refused}");
        assert!(
            matches!(refused, DumpFolderRefusal::BitnessUnknown),
            "{name}: {refused:?}"
        );
    }
}

/// The folder, or either manifest, opens the same folder (VectRE's
/// `the_manifest_the_regions_file_and_the_folder_open_the_same_image`);
/// any other path is not a folder.
#[test]
fn the_folder_and_its_manifest_paths_open_the_same_folder() {
    let root = dir("states-paths");
    v2().write(&root);
    write_json(&root.join("regions_manifest.json"), &json!({}));
    let by_folder = load(&root).unwrap();
    for path in [
        root.join("dump_manifest.json"),
        root.join("regions_manifest.json"),
    ] {
        let by_file = load(&path).unwrap();
        assert_eq!(
            by_file.passport(),
            by_folder.passport(),
            "{}",
            path.display()
        );
    }
    assert!(matches!(
        refusal(&root.join("analysis_0000000010000000_main.bin")),
        DumpFolderRefusal::NotAFolder { .. }
    ));
    assert!(matches!(
        refusal(&root.join("missing")),
        DumpFolderRefusal::NotAFolder { .. }
    ));
}

// ---------------------------------------------------------------------------
// The real rows
// ---------------------------------------------------------------------------

/// The local corpus (`RDEX_DUMP_FOLDER_CORPUS`, `RDEX_DUMP_FOLDER_RECORDS`),
/// or a skip that `RDEX_REQUIRE_DUMP_FOLDER_CORPUS=1` turns into a failure.
fn corpus() -> Option<dump_folder_local::Local> {
    let required = std::env::var("RDEX_REQUIRE_DUMP_FOLDER_CORPUS").as_deref() == Ok("1");
    dump_folder_local::local(required, "the real rows of the taxonomy")
}

/// Every placeholder the local taxonomy lists names its published sibling
/// (its own name and a generation suffix), and every kernel capture is
/// `PE0281`.
#[test]
fn real_the_placeholders_name_their_siblings_and_the_kernel_captures_are_pe0281() {
    use dump_folder_local::Kind;
    let Some(local) = corpus() else { return };
    let placeholders = local.of(Kind::Placeholder);
    for path in &placeholders {
        let name = path.rsplit('\\').next().unwrap();
        match refusal(&local.root.join(path)) {
            DumpFolderRefusal::NoManifest {
                staged_sibling: Some(sibling),
                ..
            } => {
                let sibling_name = sibling.file_name().unwrap().to_string_lossy().into_owned();
                assert!(
                    sibling_name.starts_with(&format!("{name}_")),
                    "{path}: {sibling_name}"
                );
            }
            other => panic!("{path}: {other:?}"),
        }
    }
    let kernel = local.of(Kind::Kernel);
    for path in &kernel {
        assert_eq!(refusal(&local.root.join(path)).code(), "PE0281", "{path}");
    }
    assert!(
        !placeholders.is_empty() && !kernel.is_empty(),
        "the taxonomy lists {} placeholders and {} kernel captures: the real rows need one of each",
        placeholders.len(),
        kernel.len()
    );
}
