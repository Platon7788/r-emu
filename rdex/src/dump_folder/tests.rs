//! The manifest reader (task ARCH-AUDIT-2a2, brief step 1): `null` as the
//! absent value on every path, a duplicate key refused with its line, the
//! size cap before any read, syntax errors located, a bad number kept as
//! the entry's finding, a BOM stripped, the depth and the ceilings held.

use serde_json::{Value, json};

use super::fields::{FIELDS, FieldUse};
use super::json::{Cx, Failure, Scalar};
use super::manifest::{self, DumpManifest, ReadFailure, RegionsManifest};

/// A v2 manifest of vex0r 0.1.0's shape, one of each entry, every field the
/// reader reads present. Every value is invented (the owner's ruling of
/// 2026-10-19: no value copied from a real capture is tracked).
fn v2() -> Value {
    let mut value = top();
    value["modules"] = json!([module()]);
    value["regions"] = json!([region()]);
    value["threads"] = json!([thread()]);
    value["capture"]["context_arch"] = json!("x86");
    value["memory64_ranges"] = json!([{"file": "state.bin", "base": "0x400000", "size": 8192, "file_offset": 64,
        "holes": [{"offset": 4096, "size": 4096, "filled": "zero"}], "read_provenance": "synthetic"}]);
    value
}

fn module() -> Value {
    let mut m = json!({
        "name": "target-a.bin", "disk_path": "C:\\apps\\target-a.bin", "base": "0x400000", "preferred_base": "0x400000",
        "size": 1048576, "original_header_size": 1048576, "bitness": 32,
        "file": "_capture/module_0000000000400000.memory.bin", "file_role": "captured", "layout": "memory",
        "file_size": 1048576, "capture_file": "_capture/module_0000000000400000.memory.bin",
        "read_provenance": "validated_prefix_and_page_retry", "analysis_file": "target-a.bin",
        "derived_image_size": 1048576, "header_changes": ["checksum"], "time_date_stamp": "0x5f000000", "checksum": "0x1234",
        "sha256": "00", "status": "ok", "skip_reason": null, "is_kernel": false
    });
    m["capture_holes"] = json!([{"offset": 4096, "size": 4096, "filled": "zero"}]);
    m["synthetic_ranges"] =
        json!([{"rva": 1048576, "size": 4096, "reason": "derived_image_extension"}]);
    m["codeview"] =
        json!({"pdb": "x.pdb", "guid": "00112233-4455-6677-8899-aabbccddeeff", "age": 1});
    m["warnings"] = json!([{"code": "dump_warning", "message": "m"}]);
    m["iat_repair"] = json!({"requested": true, "status": "refused", "resolved": 0, "unresolved": 16, "refusal_reason": "r", "normal": {"status": "x"}, "delay": {"status": "y"}});
    m
}

fn region() -> Value {
    let mut r = json!({
        "base": "0x2000000", "size": 8192, "allocation_base": "0x2000000", "allocation_protect": "0x4",
        "protect": "0x4", "protection": "RW", "state": "commit", "type": "private", "mapped_file": null,
        "module": null, "module_base": null, "file": "region_0000000002000000_00002000_RW.bin", "file_size": 8192,
        "sha256": "00", "non_resident_bytes": null,
        "category": "DataMemoryWritable", "status": "ok", "skip_reason": null, "read_provenance": "p"
    });
    r["holes"] = json!([{"offset": 0, "size": 4096, "filled": "zero"}]);
    r["capture_segments"] = json!([{"base": "0x2000000", "size": 4096, "file": "s.bin", "file_size": 4096, "sha256": "00", "holes": [{"offset": 0, "size": 16, "filled": "zero"}], "read_provenance": "p"}]);
    r["hints"] = json!(["h"]);
    r["warnings"] = json!([{"code": "W", "message": "m"}]);
    r
}

fn thread() -> Value {
    let mut t = json!({
        "tid": 1001, "teb": "0x3f0000", "teb64": "0x3ee000", "start_address": "0x401000",
        "stack_base": "0x130000", "stack_limit": "0x100000", "suspend_count": null
    });
    let mut context = json!({"arch": "x86", "eax": "0x1", "ecx": "0x0", "edx": "0x0", "ebx": "0x0", "esp": "0x12ff00", "ebp": "0x0", "esi": "0x0", "edi": "0x0", "eip": "0x401234", "eflags": "0x202"});
    for dr in ["dr0", "dr1", "dr2", "dr3", "dr6", "dr7"] {
        context[dr] = json!("0x0");
    }
    context["segs"] =
        json!({"cs": "0x23", "ds": "0x2b", "es": "0x2b", "fs": "0x53", "gs": "0x2b", "ss": "0x2b"});
    context["source"] = json!("wow64_get_thread_context");
    context["valid_groups"] = json!(["control", "floating_point"]);
    t["context"] = context;
    t["context_attempts"] = json!({"os": {"outcome": "x"}});
    t["warnings"] = json!([{"code": "T", "message": "m"}]);
    t
}

fn top() -> Value {
    json!({
        "main_images": [{"primary": true, "peb": "0x3e0000"}],
        "schema_version": 2,
        "dump_status": "partial_error",
        "dumper": {"name": "vex0r", "version": "0.1.0", "captured_utc": "2000-01-01T00:00:00Z", "capture_ms": 1000, "process_suspended": true},
        "process": {"pid": 4343, "name": "target-a.bin", "bitness": 32, "wow64": true, "os": {"major": 10, "minor": 0, "build": 19045}, "peb": "0x3e0000", "peb64": "0x3df000", "command_line": "target-a.bin", "created_at_ftime": 125911584000000000u64},
        "image_base_main": "0x400000",
        "main": {"file": "target-a.bin", "bytes": 1048576, "status": "ok", "warnings": 5, "name": "target-a.bin", "skip_reason": null},
        "sidecars": [{"name": "a.dll", "file": "a.dll", "bytes": 4096, "status": "ok", "warnings": 0, "skip_reason": null}],
        "loose_regions_manifest": null,
        "module_observations": [{"observation_index": 0, "base": "0x400000", "size": 1048576, "entry_point": "0x401000", "name": "target-a.bin", "path": "C:\\apps\\target-a.bin", "is_kernel": false}],
        "artifacts": [{"file": "target-a.bin", "role": "reconstructed", "file_size": 1, "sha256": "00", "generation_id": "g", "source_provenance": null, "source_path": null}],
        "api_sets": [{"status": "usable"}],
        "totals": {"sidecars_count": 1},
        "capture": {"generation_id": "g", "capabilities": ["c"], "modules": "partial", "regions": "partial", "threads": "partial", "memory": "partial", "release_state": "confirmed"},
        "warnings": [{"code": "dump_warning", "message": "m"}]
    })
}

fn parse(value: &Value) -> (Result<DumpManifest, ReadFailure>, Cx) {
    let cx = Cx::default();
    let bytes = serde_json::to_vec(value).unwrap();
    (manifest::read_bytes(&bytes, "", &cx), cx)
}

/// Every occurrence of the field at `path` (dot and `[]` spelled) set to
/// `null`.
fn set_null(value: &mut Value, path: &[&str]) {
    let Some((head, rest)) = path.split_first() else {
        *value = Value::Null;
        return;
    };
    let (key, many) = match head.strip_suffix("[]") {
        Some(key) => (key, true),
        None => (*head, false),
    };
    let Some(object) = value.as_object_mut() else {
        return;
    };
    let Some(child) = object.get_mut(key) else {
        return;
    };
    if many && !rest.is_empty() {
        if let Some(list) = child.as_array_mut() {
            for item in list {
                set_null(item, rest);
            }
        }
    } else {
        set_null(child, rest);
    }
}

/// (a): `null` is the absent value on every path the reader reads.
#[test]
fn a_null_is_accepted_on_every_path_the_reader_reads() {
    let mut paths = 0;
    let mut wrong = Vec::new();
    for (path, use_) in FIELDS {
        if *use_ != FieldUse::Read || path.starts_with("regions_manifest.") || path.is_empty() {
            continue;
        }
        let mut value = v2();
        let parts: Vec<&str> = path.split('.').collect();
        set_null(&mut value, &parts);
        paths += 1;
        let (parsed, cx) = parse(&value);
        if let Err(failure) = parsed {
            wrong.push(format!("{path}: {failure:?}"));
        }
        if !cx.unknown.borrow().is_empty() {
            wrong.push(format!("{path}: unknown {:?}", cx.unknown.borrow()));
        }
    }
    assert!(paths > 150, "{paths} paths");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // The v1 regions manifest's paths too.
    for path in ["bitness", "schema_version", "regions"] {
        let cx = Cx::default();
        let mut value = json!({"schema_version": 1, "bitness": 32, "regions": [{"base": "0x1000", "size": 4096, "protection": "R", "file": "f", "non_resident_bytes": 0, "category": "c", "hints": ["h"]}]});
        set_null(&mut value, &[path]);
        let bytes = serde_json::to_vec(&value).unwrap();
        let parsed: Result<RegionsManifest, _> =
            manifest::read_bytes(&bytes, "regions_manifest", &cx);
        assert!(parsed.is_ok(), "{path}: {parsed:?}");
    }
    // And the fixture itself reads with no unknown field.
    let (parsed, cx) = parse(&v2());
    let parsed = parsed.expect("the fixture reads");
    assert!(cx.unknown.borrow().is_empty(), "{:?}", cx.unknown.borrow());
    assert_eq!(parsed.modules.as_ref().unwrap().len(), 1);
    assert_eq!(
        parsed.regions.as_ref().unwrap()[0].capture_segments.len(),
        1
    );
    assert_eq!(
        parsed.threads[0].context.as_ref().unwrap().registers.len(),
        16
    );
}

/// (b): a duplicate key in a module object is refused, by name and line.
#[test]
fn b_a_duplicate_key_in_a_module_is_refused_with_its_line() {
    let text = "{\"schema_version\": 2,\n\"modules\": [\n{\"name\": \"a\",\n\"base\": \"0x1000\",\n\"base\": \"0x2000\"}]}";
    let cx = Cx::default();
    let parsed: Result<DumpManifest, _> = manifest::read_bytes(text.as_bytes(), "", &cx);
    match parsed {
        Err(ReadFailure::Structure {
            failure: Failure::DuplicateKey { field },
            line,
            ..
        }) => {
            assert_eq!(field, "modules[].base");
            assert_eq!(line, 5, "the second `base` is on line 5");
        }
        other => panic!("{other:?}"),
    }
}

/// (c): a manifest over the cap is refused before any byte of it is read
/// (the cap lowered through the test seam; the file is real).
#[test]
fn c_a_manifest_over_the_cap_is_refused_before_any_read() {
    let dir = std::env::temp_dir().join(format!("rdex-2a2-cap-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("dump_manifest.json");
    // Not JSON at all: a read would be a syntax error, not a size refusal.
    std::fs::write(&path, vec![b'x'; 200]).unwrap();
    manifest::set_manifest_limit_for_tests(100);
    let cx = Cx::default();
    let parsed: Result<DumpManifest, _> = manifest::read_file(&path, "", &cx);
    manifest::set_manifest_limit_for_tests(0);
    let _ = std::fs::remove_dir_all(&dir);
    match parsed {
        Err(ReadFailure::TooLarge { bytes, limit }) => assert_eq!((bytes, limit), (200, 100)),
        other => panic!("{other:?}"),
    }
}

/// (d): a syntax error names its line and column.
#[test]
fn d_a_syntax_error_has_its_line_and_column() {
    let cx = Cx::default();
    let parsed: Result<DumpManifest, _> =
        manifest::read_bytes(b"{\n  \"schema_version\": 2,\n  \"modules\": [}\n", "", &cx);
    match parsed {
        Err(ReadFailure::Syntax { line, column, .. }) => assert_eq!((line, column), (3, 15)),
        other => panic!("{other:?}"),
    }
}

/// (e): an address past `u64`, a negative number, or `"0xZZ"` is the
/// entry's finding (`Some(Err)`), never a refusal of the manifest.
#[test]
fn e_a_bad_address_or_number_is_kept_as_the_entrys_finding() {
    let mut value = v2();
    value["modules"][0]["base"] = json!("0xZZ");
    value["modules"][0]["size"] = json!(-4096);
    value["regions"][0]["base"] = json!(18446744073709551616.0f64);
    value["threads"][0]["tid"] = json!("0x10000000000000000");
    let (parsed, _) = parse(&value);
    let parsed = parsed.expect("not a refusal");
    let module = &parsed.modules.as_ref().unwrap()[0];
    assert!(
        matches!(&module.base, Some(Err(raw)) if raw == "\"0xZZ\""),
        "{:?}",
        module.base
    );
    assert!(
        matches!(&module.size, Some(Err(raw)) if raw == "-4096"),
        "{:?}",
        module.size
    );
    assert!(matches!(
        &parsed.regions.as_ref().unwrap()[0].base,
        Some(Err(_))
    ));
    assert!(matches!(&parsed.threads[0].tid, Some(Err(_))));
    assert_eq!(super::json::parse_address("0x10000000000000000"), None);
    assert_eq!(
        super::json::parse_address("0xFFFFFFFFFFFFFFFF"),
        Some(u64::MAX)
    );
    assert_eq!(super::json::parse_address("4096"), Some(4096));
    assert_eq!(manifest::scalar_of("-1"), Scalar::Neg(-1));
}

/// (f): a UTF-8 BOM is accepted.
#[test]
fn f_a_bom_is_accepted() {
    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend_from_slice(&serde_json::to_vec(&v2()).unwrap());
    let cx = Cx::default();
    let parsed: Result<DumpManifest, _> = manifest::read_bytes(&bytes, "", &cx);
    assert!(matches!(parsed.unwrap().schema_version, Some(Ok(2))));
    // A short manifest that only starts like one is not mistaken for it.
    let cx = Cx::default();
    let parsed: Result<DumpManifest, _> = manifest::read_bytes(b"{}", "", &cx);
    assert!(parsed.is_ok());
}

/// The bounds: nesting past 16 levels, a wrong type where the reader
/// needs one, and a list past its ceiling, each refused by its shape.
#[test]
fn the_depth_the_shapes_and_the_ceilings_are_held() {
    let mut deep = json!(1);
    for _ in 0..20 {
        deep = json!([deep]);
    }
    let mut value = v2();
    value["totals"] = deep;
    let (parsed, _) = parse(&value);
    assert!(
        matches!(&parsed, Err(ReadFailure::Structure { failure: Failure::TooDeep { field }, .. }) if field == "totals"),
        "{parsed:?}"
    );
    let mut value = v2();
    value["modules"][0]["codeview"] = json!("not an object");
    let (parsed, _) = parse(&value);
    assert!(
        matches!(&parsed, Err(ReadFailure::Structure { failure: Failure::Shape { field, .. }, .. }) if field == "modules[].codeview"),
        "{parsed:?}"
    );
    let mut value = v2();
    value["process"]["wow64"] = json!("yes");
    let (parsed, _) = parse(&value);
    assert!(
        matches!(&parsed, Err(ReadFailure::Structure { failure: Failure::Shape { field, .. }, .. }) if field == "process.wow64"),
        "{parsed:?}"
    );
    let holes: Vec<Value> = (0..crate::limits::MAX_DUMP_HOLES + 1)
        .map(|i| json!({"offset": i, "size": 1}))
        .collect();
    let mut value = v2();
    value["regions"][0]["holes"] = Value::Array(holes);
    let (parsed, _) = parse(&value);
    assert!(
        matches!(
            &parsed,
            Err(ReadFailure::Structure {
                failure: Failure::TooMany { what: "holes", .. },
                ..
            })
        ),
        "{:?}",
        parsed.as_ref().err()
    );
}

/// The census: an unknown field is counted by its path; one ignored by
/// name is not.
#[test]
fn the_census_counts_an_unknown_field_by_its_path_and_not_an_ignored_one() {
    let mut value = v2();
    value["modules"][0]["new_field"] = json!(1);
    value["regions"][0]["new_field"] = json!({"deep": [1, 2]});
    let (parsed, cx) = parse(&value);
    assert!(parsed.is_ok());
    let unknown = cx.unknown.borrow();
    assert_eq!(unknown.len(), 2, "{unknown:?}");
    assert_eq!(unknown.get("modules[].new_field"), Some(&1));
    assert_eq!(unknown.get("regions[].new_field"), Some(&1));
    // `read_provenance`, `context_attempts`, `api_sets`, `totals` are in the
    // fixture and ignored by name: not counted.
    assert!(!unknown.keys().any(|k| k.contains("read_provenance")));
}
