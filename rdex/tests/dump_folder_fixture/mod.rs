//! Synthetic vex0r folders for the dump folder's tests (task ARCH-AUDIT-2a2):
//! v1 (module files with the dumper's `.idata2` edits, a regions manifest)
//! and v2 (captured files, analysis files, a memory map, threads), each
//! written under the test's own temp directory, never under the local
//! corpus's root. Every value is invented.
//! The manifests are `serde_json::Value`s a test edits before writing.

#![allow(dead_code)]

use std::path::{Path, PathBuf};

use serde_json::{Value, json};

#[path = "../pe_fixture/mod.rs"]
pub mod pe_fixture;

use pe_fixture::{Fixture, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_MEM_READ, Section};

/// The filler a fixture writes into a hole: never zero, so a read that
/// answers zeros there is not luckily right.
pub const FILLER: u8 = 0xCC;
/// Every synthetic module's original `SizeOfImage`: the aligned end of its
/// last section (`.data` at 0x3000), where vex0r v1 puts `.idata2` (E3).
pub const SIZE: u32 = 0x4000;
/// The `.idata2` a v1 module carries.
pub const IDATA2: u32 = 0x1000;

/// A fresh directory for one call, under the target's temp directory (the
/// host's temp directory in the fuzz crate, which has no target temp
/// directory: the `dump_folder_manifest` oracle builds its folder here too).
///
/// Every call gets its own directory, `<tag>-<n>` with `n` counted per
/// process (task ARCH-AUDIT-2a2 fix round 2, review N2): two tests that
/// reach one helper, and so one tag, each removed and rewrote the other's
/// files while it read them (29 failures in 300 runs of two key tests).
/// A tag only names the directory now; it never decides whether two calls
/// share one.
pub fn dir(tag: &str) -> PathBuf {
    static CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = option_env!("CARGO_TARGET_TMPDIR")
        .map_or_else(std::env::temp_dir, PathBuf::from)
        .join(format!("dump-folder-{}", std::process::id()))
        .join(format!("{tag}-{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub fn write(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, bytes).unwrap();
}

pub fn write_json(path: &Path, value: &Value) {
    write(path, &serde_json::to_vec_pretty(value).unwrap());
}

pub fn hex(value: u64) -> String {
    format!("{value:#x}")
}

/// A module's image in memory layout: an x86 or x64 fixture of `.text`,
/// `.rdata`, `.data`, mapped at `base` (`SizeOfImage` = [`SIZE`]).
pub fn image(x64: bool, base: u64, dynamic: bool) -> Vec<u8> {
    let mut fixture = if x64 { Fixture::x64() } else { Fixture::x86() };
    fixture = fixture
        .image_base(base)
        .size_of_image(SIZE)
        .section(Section::text(vec![0xC3; 0x200]))
        .section(Section::rdata(vec![0x5A; 0x200]))
        .section(Section::data(vec![0x44; 0x200]));
    fixture.dll_characteristics = if dynamic { 0x40 } else { 0 };
    let file = fixture.build();
    let image = rdex::PeImage::load_at(&file, base).expect("the fixture maps");
    image
        .image()
        .get(0..SIZE as usize)
        .expect("the image")
        .into_owned()
}

/// Little-endian helpers over a header.
pub fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap())
}
pub fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}
pub fn put_u16(bytes: &mut [u8], at: usize, v: u16) {
    bytes[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
pub fn put_u32(bytes: &mut [u8], at: usize, v: u32) {
    bytes[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// Where the header fields are.
pub struct Layout {
    pub e_lfanew: usize,
    pub sections_at: usize,
    pub count: usize,
    pub optional: usize,
    pub wide: bool,
}

pub fn layout(bytes: &[u8]) -> Layout {
    let e_lfanew = u32_at(bytes, 0x3c) as usize;
    let count = u16_at(bytes, e_lfanew + 6) as usize;
    let optional = e_lfanew + 24;
    let optional_size = u16_at(bytes, e_lfanew + 20) as usize;
    Layout {
        e_lfanew,
        sections_at: optional + optional_size,
        count,
        optional,
        wide: u16_at(bytes, optional) == 0x20b,
    }
}

/// The file vex0r v1 writes for `image` (its memory layout): `.idata2` of
/// [`IDATA2`] bytes appended at the original `SizeOfImage`, its header added
/// and `NumberOfSections` raised, `SizeOfImage` raised, `ImageBase` the load
/// base, the import directory into `.idata2`, the IAT, delay and security
/// directories zeroed, `CheckSum` rewritten, every section's raw offset its
/// VA. `appendix` fills `.idata2`.
pub fn v1_module(mut image: Vec<u8>, appendix: u8) -> Vec<u8> {
    let l = layout(&image);
    let size = SIZE;
    // Every section's raw = VA, size = virtual size.
    for i in 0..l.count {
        let at = l.sections_at + 40 * i;
        let va = u32_at(&image, at + 12);
        let vsize = u32_at(&image, at + 8);
        put_u32(&mut image, at + 16, vsize);
        put_u32(&mut image, at + 20, va);
    }
    let new = l.sections_at + 40 * l.count;
    let mut header = [0u8; 40];
    header[..7].copy_from_slice(b".idata2");
    header[8..12].copy_from_slice(&IDATA2.to_le_bytes());
    header[12..16].copy_from_slice(&size.to_le_bytes());
    header[16..20].copy_from_slice(&IDATA2.to_le_bytes());
    header[20..24].copy_from_slice(&size.to_le_bytes());
    header[36..40]
        .copy_from_slice(&(IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ).to_le_bytes());
    image[new..new + 40].copy_from_slice(&header);
    put_u16(&mut image, l.e_lfanew + 6, (l.count + 1) as u16);
    put_u32(&mut image, l.optional + 56, size + IDATA2);
    put_u32(&mut image, l.optional + 64, 0x1234_5678);
    let directories = l.optional + if l.wide { 112 } else { 96 };
    put_u32(&mut image, directories + 8, size);
    put_u32(&mut image, directories + 12, 0x28);
    for index in [4usize, 12, 13] {
        put_u32(&mut image, directories + 8 * index, 0);
        put_u32(&mut image, directories + 8 * index + 4, 0);
    }
    image.extend(std::iter::repeat_n(appendix, IDATA2 as usize));
    image
}

/// A v1 folder: `main` (the first module) and `sidecars`, and the regions
/// in `regions_manifest.json`. Each module is `(name, file bytes)`, each
/// region `(base, bytes, protection, category)`.
pub struct V1 {
    pub manifest: Value,
    pub regions: Value,
    pub files: Vec<(String, Vec<u8>)>,
}

impl V1 {
    pub fn new(bitness: u32, main_base: u64) -> V1 {
        V1 {
            manifest: json!({
                "schema_version": 1,
                "dump_status": "ok",
                "process": {"pid": 4242, "name": "main.bin", "bitness": bitness},
                "image_base_main": hex(main_base),
                "main": null,
                "sidecars": [],
                "loose_regions_manifest": "regions_manifest.json",
                "totals": {"sidecars_count": 0}
            }),
            regions: json!({
                "schema_version": 1, "pid": 4242, "process_name": "main.bin",
                "bitness": bitness, "image_base_main": hex(main_base),
                "modules_dumped": 0, "regions_dumped": 0, "stats": {}, "regions": []
            }),
            files: Vec::new(),
        }
    }

    pub fn module(mut self, name: &str, bytes: Vec<u8>) -> V1 {
        let entry = json!({"name": name, "file": name, "bytes": bytes.len(), "status": "ok", "warnings": 0});
        if self.manifest["main"].is_null() {
            let mut main = entry;
            main.as_object_mut().unwrap().remove("name");
            self.manifest["main"] = main;
        } else {
            self.manifest["sidecars"]
                .as_array_mut()
                .unwrap()
                .push(entry);
        }
        self.files.push((name.to_string(), bytes));
        self
    }

    /// The module entry whose file is `file` declares `bytes` (task R42: a
    /// manifest `bytes` that differs from the file's length).
    pub fn declare(mut self, file: &str, bytes: u64) -> V1 {
        let mut found = false;
        if self.manifest["main"]["file"] == file {
            self.manifest["main"]["bytes"] = json!(bytes);
            found = true;
        }
        for entry in self.manifest["sidecars"].as_array_mut().unwrap() {
            if entry["file"] == file {
                entry["bytes"] = json!(bytes);
                found = true;
            }
        }
        assert!(found, "no module entry has the file {file}");
        self
    }

    pub fn skipped(mut self, name: &str, reason: &str) -> V1 {
        self.manifest["sidecars"].as_array_mut().unwrap().push(json!({
            "name": name, "file": null, "bytes": 0, "status": "skipped", "warnings": 0, "skip_reason": reason
        }));
        self
    }

    pub fn region(mut self, base: u64, bytes: Vec<u8>, protection: &str, category: &str) -> V1 {
        let file = format!("region_{base:016X}_{:08X}_{protection}.bin", bytes.len());
        self.regions["regions"].as_array_mut().unwrap().push(json!({
            "base": format!("{base:#018x}"), "size": bytes.len(), "protection": protection,
            "category": category, "file": file, "non_resident_bytes": 0, "hints": ["a hint"]
        }));
        self.files.push((file, bytes));
        self
    }

    pub fn write(&self, dir: &Path) {
        write_json(&dir.join("dump_manifest.json"), &self.manifest);
        write_json(&dir.join("regions_manifest.json"), &self.regions);
        for (name, bytes) in &self.files {
            write(&dir.join(name), bytes);
        }
    }
}

/// A v2 folder as vex0r 0.1.0 writes it.
pub struct V2 {
    pub manifest: Value,
    pub files: Vec<(String, Vec<u8>)>,
    pub generation: String,
}

impl V2 {
    pub fn new(bitness: u32, wow64: bool) -> V2 {
        // Every value here is invented (the owner's ruling of 2026-10-19: no
        // value copied from a real capture is tracked).
        let generation = "1111-0000000000000001-2".to_string();
        V2 {
            manifest: json!({
                "schema_version": 2,
                "dump_status": "partial",
                "dumper": {"name": "vex0r", "version": "0.1.0", "captured_utc": "2000-01-01T00:00:00Z", "capture_ms": 10, "process_suspended": true},
                "process": {"pid": 4343, "name": "main.bin", "bitness": bitness, "wow64": wow64,
                            "os": {"major": 10, "minor": 0, "build": 19045}, "peb": null, "peb64": null,
                            "command_line": "main.bin", "created_at_ftime": 1},
                "image_base_main": null,
                "main": null, "sidecars": [], "loose_regions_manifest": null,
                "modules": [], "regions": [], "threads": [], "artifacts": [],
                "capture": {"generation_id": generation.clone(), "capabilities": [], "modules": "partial",
                            "regions": "partial", "threads": "partial", "memory": "partial", "release_state": "confirmed"},
                "warnings": [],
                "totals": {}
            }),
            files: Vec::new(),
            generation,
        }
    }

    pub fn file(&mut self, name: &str, bytes: Vec<u8>, role: &str) {
        self.manifest["artifacts"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "file": name, "role": role, "file_size": bytes.len(), "sha256": sha256_hex(&bytes),
                "generation_id": self.generation.clone(), "source_provenance": null, "source_path": null
            }));
        self.files.push((name.to_string(), bytes));
    }

    /// A module: its captured file, an analysis file (the captured bytes
    /// with `analysis_tail` appended past `size`), and its `MEM_IMAGE` row.
    /// Returns the module's index.
    pub fn module(
        &mut self,
        name: &str,
        base: u64,
        captured: Vec<u8>,
        analysis_tail: usize,
    ) -> usize {
        let size = captured.len() as u64;
        let capture = format!("_capture/module_{base:016X}.memory.bin");
        let analysis = format!("analysis_{base:016X}_{name}");
        let mut analysis_bytes = captured.clone();
        analysis_bytes.extend(std::iter::repeat_n(0xA1u8, analysis_tail));
        let bitness = if layout(&captured).wide { 64 } else { 32 };
        let derived = size + analysis_tail as u64;
        let entry = json!({
            "name": name, "disk_path": format!("C:\\nowhere\\{name}"), "base": hex(base),
            "preferred_base": hex(base), "size": size, "original_header_size": size,
            "bitness": bitness, "file": capture.clone(), "file_role": "captured", "layout": "memory",
            "file_size": size, "capture_file": capture.clone(), "capture_holes": [],
            "read_provenance": "p", "analysis_file": analysis.clone(),
            "derived_image_size": derived,
            "synthetic_ranges": if analysis_tail > 0 { json!([{"rva": size, "size": analysis_tail, "reason": "derived_image_extension"}]) } else { json!([]) },
            "header_changes": ["checksum"], "time_date_stamp": hex(u64::from(u32_at(&captured, layout(&captured).e_lfanew + 8))),
            "checksum": hex(u64::from(u32_at(&captured, layout(&captured).optional + 64))),
            "codeview": null, "sha256": sha256_hex(&captured), "status": "ok", "skip_reason": null,
            "warnings": [], "iat_repair": {"requested": true, "status": "no_imports", "resolved": 0, "unresolved": 0, "refusal_reason": null}
        });
        self.manifest["modules"].as_array_mut().unwrap().push(entry);
        self.file(&capture, captured, "captured");
        self.file(&analysis, analysis_bytes, "reconstructed");
        let row = self.row(base, size, "commit", "image", 0x20, base, None);
        // vex0r's reason for the image rows a module file holds.
        self.manifest["regions"][row]["skip_reason"] = json!("covered_by_module");
        self.manifest["modules"].as_array().unwrap().len() - 1
    }

    /// A memory-map row, with its file when `bytes` is given.
    #[allow(clippy::too_many_arguments)]
    pub fn row(
        &mut self,
        base: u64,
        size: u64,
        state: &str,
        kind: &str,
        protect: u32,
        allocation_base: u64,
        bytes: Option<Vec<u8>>,
    ) -> usize {
        let file = bytes
            .as_ref()
            .map(|_| format!("region_{base:016X}_{size:08X}.bin"));
        let row = json!({
            "base": hex(base), "size": size, "allocation_base": hex(allocation_base),
            "allocation_protect": hex(u64::from(protect)), "protect": if state == "free" { Value::Null } else { json!(hex(u64::from(protect))) },
            "protection": null, "state": state, "type": if state == "free" { Value::Null } else { json!(kind) },
            "mapped_file": null, "module": null, "module_base": null,
            "file": file.clone(), "file_size": bytes.as_ref().map(|b| b.len()),
            "holes": [], "sha256": bytes.as_ref().map(|b| sha256_hex(b)), "non_resident_bytes": null,
            "capture_segments": [], "category": null, "hints": [],
            "status": if file.is_some() { "ok" } else { "skipped" },
            "skip_reason": if file.is_some() || state != "commit" { Value::Null } else { json!("region_filter") },
            "warnings": []
        });
        self.manifest["regions"].as_array_mut().unwrap().push(row);
        if let (Some(file), Some(bytes)) = (file, bytes) {
            self.file(&file, bytes, "captured");
        }
        self.manifest["regions"].as_array().unwrap().len() - 1
    }

    pub fn thread(&mut self, tid: u32, teb: u64, teb64: Option<u64>) {
        self.manifest["threads"].as_array_mut().unwrap().push(json!({
            "tid": tid, "teb": hex(teb), "teb64": teb64.map(hex), "start_address": "0x401000",
            "stack_base": "0x130000", "stack_limit": "0x100000", "suspend_count": null,
            "context": {"arch": "x86", "eax": "0x1", "ecx": "0x2", "edx": "0x3", "ebx": "0x4",
                        "esp": "0x12ff00", "ebp": "0x6", "esi": "0x7", "edi": "0x8",
                        "eip": "0x401234", "eflags": "0x202",
                        "dr0": "0x0", "dr1": "0x0", "dr2": "0x0", "dr3": "0x0", "dr6": "0x0", "dr7": "0x0",
                        "segs": {"cs": "0x23", "ds": "0x2b", "es": "0x2b", "fs": "0x53", "gs": "0x2b", "ss": "0x2b"},
                        "source": "wow64_get_thread_context",
                        "valid_groups": ["control", "integer", "segments", "debug", "floating_point"]},
            "warnings": []
        }));
    }

    pub fn write(&self, dir: &Path) {
        write_json(&dir.join("dump_manifest.json"), &self.manifest);
        write(&dir.join(".capture-owner"), self.generation.as_bytes());
        for (name, bytes) in &self.files {
            write(&dir.join(name), bytes);
        }
    }
}

/// A passport-dialect v2 folder (no file roles, no memory map) of one
/// module, `name` at `base`: its file `bytes`, the manifest's `size`, and
/// its `file_size` when given (task R42).
pub fn passport(
    dir: &Path,
    name: &str,
    base: u64,
    bytes: &[u8],
    size: u64,
    file_size: Option<u64>,
) {
    write(&dir.join(name), bytes);
    let mut module = json!({"name": name, "base": hex(base), "size": size, "file": name});
    if let Some(file_size) = file_size {
        module["file_size"] = json!(file_size);
    }
    write_json(
        &dir.join("dump_manifest.json"),
        &json!({
            "schema_version": 2, "process": {"name": name, "bitness": 32},
            "image_base_main": hex(base), "modules": [module], "regions": []
        }),
    );
}

/// SHA-256 in lowercase hex, with `sha2` (rdex's own dependency), for the
/// manifests' declared digests.
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A state capture with two disjoint ranges in one synthetic container.
/// The nonzero prefix and hole filler catch wrong offsets and zero filling.
pub fn memory64() -> V2 {
    let mut v = V2::new(32, true);
    let mut bytes = vec![0xEE; 64];
    bytes.extend(image(false, 0x400000, true));
    bytes.extend(image(true, 0x1_4000_0000, true));
    v.file("state.bin", bytes, "minidump");
    v.manifest["capture"]["context_arch"] = json!("x86");
    v.manifest["modules"] = json!([
        {"name": "guest.bin", "base": "0x400000", "size": SIZE, "bitness": 32,
         "file": null, "capture_file": null, "file_role": "unknown", "status": "ok",
         "minidump_size": SIZE, "minidump_size_source": "header"},
        {"name": "native.bin", "base": "0x140000000", "size": SIZE, "bitness": 64,
         "file": null, "capture_file": null, "file_role": "unknown", "status": "skipped"}
    ]);
    v.row(
        0x400000,
        u64::from(SIZE),
        "commit",
        "image",
        0x20,
        0x400000,
        None,
    );
    v.row(
        0x1_4000_0000,
        u64::from(SIZE),
        "commit",
        "image",
        0x04,
        0x1_4000_0000,
        None,
    );
    v.manifest["memory64_ranges"] = json!([
        {"file": "state.bin", "base": "0x400000", "size": SIZE, "file_offset": 64,
         "holes": [{"offset": 8192, "size": 4096, "filled": "zero"}], "read_provenance": "synthetic"},
        {"file": "state.bin", "base": "0x140000000", "size": SIZE, "file_offset": 64 + SIZE,
         "holes": [], "read_provenance": "synthetic"}
    ]);
    v
}
