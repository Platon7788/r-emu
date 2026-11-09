//! `dump_folder_manifest` (task ARCH-AUDIT-2a2, brief step 8 and the A3
//! addendum): the dump manifest's bytes are the input, the folder around
//! them is fixed.
//!
//! The fixed folder is one v1 folder and two v2 folders (one of them WoW64
//! with both worlds) written into the same directory, from the dump
//! folder's own test fixture (`tests/dump_folder_fixture/`): the v1 module
//! `main.bin`, its region file and `regions_manifest.json`; the v2 captured
//! and analysis files of their modules, their region files and
//! `.capture-owner`. The seeds ([`seed_manifests`]) are synthetic, every
//! value invented: those folders' manifests and variants of them that open
//! or are refused, so the fuzzer starts from both answers (the owner's
//! ruling of 2026-10-19: no manifest of a real capture is tracked).
//!
//! The oracle, per input:
//!
//! * no panic;
//! * a refusal is coded: its code is a row of `rdex::diagnostics::REGISTRY`;
//! * an opened folder becomes parts (its pieces mapped) and a snapshot
//!   (`from_parts`, no disk-image search: a manifest names any path it
//!   likes, and a disk read would be the host's file, not the input), whose
//!   `key()` is taken, so every door the manifest steers is inside the
//!   measurement;
//! * memory and the work's CPU linear in the input, the bounds below.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use rdex::cancel::ReadOptions;
use rdex::dump_folder::DumpFolder;
use rdex::process_snapshot::ProcessSnapshot;

use super::alloc::{Usage, measure};
use super::dump_folder_fixture::{V1, V2, image, v1_module};

const V1_BASE: u64 = 0x1_8000_0000;
const V2_BASE: u64 = 0x1_4000_0000;

fn v1() -> V1 {
    V1::new(64, V1_BASE)
        .module("main.bin", v1_module(image(true, V1_BASE, true), 0x11))
        .region(0x2000_0000, vec![0x5A; 0x1000], "RW", "DataMemoryWritable")
}

fn v2() -> V2 {
    let mut v2 = V2::new(64, false);
    v2.module("main.bin", V2_BASE, image(true, V2_BASE, true), 0x200);
    v2.row(
        0x3000_0000,
        0x1000,
        "commit",
        "private",
        0x04,
        0x3000_0000,
        Some(vec![0x77; 0x1000]),
    );
    v2.row(
        0x3000_1000,
        0x1000,
        "reserve",
        "private",
        0x04,
        0x3000_0000,
        None,
    );
    v2
}

/// The fixed folder's v2 manifest with rows at the top of the address space
/// (review C1): a committed row whose file's holes and capture segment's
/// holes run past 2^64. The 1-hour run's seeds held no row near 2^64 (the
/// real captures' highest addresses were user-mode, below 2^47, and the two
/// synthetic seeds' below 2^33), and the panic needs a base of 16 hex digits
/// starting `fff…` *and* a hole in the same row, which the mutations did not
/// reach in 124 M executions; this seed starts the fuzzer there.
fn v2_at_the_top() -> V2 {
    let mut v2 = v2();
    let rows = v2.manifest["regions"]
        .as_array_mut()
        .expect("the fixture's regions");
    // One row, so the map has no overlap to refuse: its file's holes and
    // its segment's holes both run past 2^64.
    rows.push(serde_json::json!({
        "base": "0xfffffffffffff000", "size": 8192, "state": "commit", "type": "private",
        "protect": 4, "file": "region_top.bin", "holes": [{"offset": 4096, "size": 16}],
        "capture_segments": [{"base": "0xfffffffffffff000", "size": 8192, "file": "segment_top.bin",
                              "holes": [{"offset": 4096, "size": 16}]}]
    }));
    v2
}

const GUEST_BASE: u64 = 0x1040_0000;
const LOW64: u64 = 0x7700_0000;
const HIGH64: u64 = 0x7ff8_0000_0000;

/// A WoW64 v2 folder with both worlds: a 32-bit main image, `wow64cpu.dll`
/// below 4 GiB and `ntdll.dll` above it (both 64-bit), a thread with both
/// TEBs, the declared PEBs, a region with a hole and a capture segment.
fn v2_wow64() -> V2 {
    let mut v2 = V2::new(32, true);
    v2.module(
        "target-a.bin",
        GUEST_BASE,
        image(false, GUEST_BASE, true),
        0x100,
    );
    v2.module("wow64cpu.dll", LOW64, image(true, LOW64, true), 0);
    v2.module("ntdll.dll", HIGH64, image(true, HIGH64, true), 0);
    let row = v2.row(
        0x3100_0000,
        0x2000,
        "commit",
        "private",
        0x04,
        0x3100_0000,
        Some(vec![0x66; 0x2000]),
    );
    v2.manifest["regions"][row]["holes"] = serde_json::json!([{"offset": 0x1000, "size": 0x100}]);
    v2.manifest["regions"][row]["capture_segments"] = serde_json::json!([
        {"base": "0x31001000", "size": 0x1000, "file": format!("region_{:016X}_{:08X}.bin", 0x3100_0000u64, 0x2000u64), "holes": []}
    ]);
    v2.thread(1001, 0x3f0000, Some(0x3ee000));
    v2.manifest["process"]["peb"] = serde_json::json!("0x3e0000");
    v2.manifest["process"]["peb64"] = serde_json::json!("0x3df000");
    v2
}

/// The passport dialect (no file roles, rows without a state) over the
/// fixed folder's v1 files.
fn passport() -> serde_json::Value {
    let region = format!("region_{:016X}_{:08X}_RW.bin", 0x2000_0000u64, 0x1000u64);
    serde_json::json!({
        "schema_version": 2, "process": {"name": "main.bin", "bitness": 64},
        "image_base_main": format!("{V1_BASE:#x}"),
        "modules": [{"name": "main.bin", "base": format!("{V1_BASE:#x}"), "size": 0x4000,
                     "file": "main.bin", "header_changes": ["checksum"]}],
        "regions": [{"base": "0x20000000", "size": 4096, "protect": 4, "type": "private", "file": region}]
    })
}

fn bytes(value: &serde_json::Value) -> Vec<u8> {
    serde_json::to_vec_pretty(value).expect("a manifest serializes")
}

/// The synthetic seeds, as `(file name, bytes)`: every value invented (the
/// owner's ruling of 2026-10-19: no manifest of a real capture is tracked),
/// covering the reader's paths, dialects and refusals.
/// `bless_the_dump_folder_manifest_seeds` in `fuzz_regressions.rs` writes
/// them; the replay holds them to the oracle.
///
/// * open: v1 (with `.idata2` modules and a region); v2; v2 WoW64 with both
///   worlds, a hole, a segment, a thread and the PEBs; the passport dialect;
///   v2 at the top of the address space (review C1);
/// * refused: a 32-bit v1 manifest with the dumper's WoW64 skips over the
///   fixed folder's 64-bit regions manifest (the two bitnesses disagree), a
///   kernel capture (`PE0281`), schema 3, a capture not released, a
///   generation the owner file does not hold, two manifests cut in the
///   middle (a syntax refusal each), an empty object.
pub fn seed_manifests() -> Vec<(&'static str, Vec<u8>)> {
    let wow64_skips = {
        let mut v1 = v1();
        v1.manifest["process"]["bitness"] = serde_json::json!(32);
        v1.regions["bitness"] = serde_json::json!(32);
        v1.manifest["sidecars"]
            .as_array_mut()
            .expect("the sidecars")
            .push(serde_json::json!({"name": "ntdll.dll", "file": null, "bytes": 0, "status": "skipped",
                                     "warnings": 0, "skip_reason": "WOW64 64-bit module omitted (32-bit view)"}));
        v1.manifest
    };
    let kernel = {
        let mut v2 = v2();
        v2.manifest["modules"][0]["is_kernel"] = serde_json::json!(true);
        v2.manifest
    };
    let schema_three = {
        let mut v2 = v2();
        v2.manifest["schema_version"] = serde_json::json!(3);
        v2.manifest
    };
    let pending = {
        let mut v2 = v2();
        v2.manifest["capture"]["release_state"] = serde_json::json!("pending");
        v2.manifest
    };
    let other_generation = {
        let mut v2 = v2();
        v2.manifest["capture"]["generation_id"] = serde_json::json!("9999-0000000000000009-9");
        v2.manifest
    };
    let cut = |value: &serde_json::Value, keep: usize| {
        let all = bytes(value);
        all[..keep.min(all.len())].to_vec()
    };
    let m64 = super::dump_folder_fixture::memory64().manifest;
    let mut huge_count = m64.clone();
    huge_count["memory64_ranges"] = serde_json::json!(u64::MAX);
    let mut analysis_container = m64.clone();
    analysis_container["artifacts"][0]["role"] = serde_json::json!("reconstructed");
    let mut unlisted_container = m64.clone();
    unlisted_container["artifacts"] = serde_json::json!([]);
    let mut shared_digest = m64.clone();
    shared_digest["modules"] = serde_json::json!([]);
    shared_digest["regions"] = serde_json::json!([]);
    shared_digest["artifacts"][0]["sha256"] = serde_json::json!("0".repeat(32_768));
    shared_digest["memory64_ranges"] = serde_json::Value::Array((0..400).map(|i| {
        serde_json::json!({"file":"state.bin","base":0x400000+i,"size":1,"file_offset":64+i})
    }).collect());
    let hostile = |field: &str, value: serde_json::Value| {
        let mut m = m64.clone();
        m["memory64_ranges"][0][field] = value;
        bytes(&m)
    };
    vec![
        (
            "refused_memory64_analysis_artifact.json",
            bytes(&analysis_container),
        ),
        (
            "refused_memory64_unlisted_artifact.json",
            bytes(&unlisted_container),
        ),
        (
            "refused_memory64_shared_digest.json",
            serde_json::to_vec(&shared_digest).unwrap(),
        ),
        ("synthetic_memory64.json", bytes(&m64)),
        ("refused_memory64_huge_count.json", bytes(&huge_count)),
        (
            "refused_memory64_past_end.json",
            hostile("file_offset", serde_json::json!(65536)),
        ),
        (
            "refused_memory64_wrapped_offset.json",
            hostile("file_offset", serde_json::json!(u64::MAX)),
        ),
        (
            "refused_memory64_overlap.json",
            hostile("base", serde_json::json!("0x140000001")),
        ),
        ("synthetic_v1.json", bytes(&v1().manifest)),
        ("refused_v1_wow64_skips_bitness.json", bytes(&wow64_skips)),
        ("synthetic_v2.json", bytes(&v2().manifest)),
        ("synthetic_v2_wow64.json", bytes(&v2_wow64().manifest)),
        ("synthetic_v2_passport.json", bytes(&passport())),
        (
            "synthetic_v2_top_of_the_space.json",
            bytes(&v2_at_the_top().manifest),
        ),
        ("refused_kernel.json", bytes(&kernel)),
        ("refused_schema_three.json", bytes(&schema_three)),
        ("refused_not_released.json", bytes(&pending)),
        ("refused_other_generation.json", bytes(&other_generation)),
        ("refused_cut_v2.json", cut(&v2_wow64().manifest, 1500)),
        ("refused_cut_v1.json", cut(&v1().manifest, 200)),
        ("refused_empty.json", b"{}".to_vec()),
    ]
}

/// The fixed folder, written once per process under the host's temp
/// directory (`dump-folder-<pid>/fuzz-fixed-<n>`): each libFuzzer worker is a
/// process of its own, so none rewrites a file another is reading.
pub fn folder() -> &'static Path {
    static FOLDER: OnceLock<PathBuf> = OnceLock::new();
    FOLDER.get_or_init(|| {
        let dir = super::dump_folder_fixture::dir("fuzz-fixed");
        v1().write(&dir);
        v2_wow64().write(&dir);
        v2().write(&dir);
        super::dump_folder_fixture::memory64().write(&dir);
        // The manifest is the input: none on disk, so nothing reads one.
        std::fs::remove_file(dir.join("dump_manifest.json")).expect("removing the fixed manifest");
        dir
    })
}

/// What one input did, for the replay's line.
pub struct Outcome {
    pub usage: Usage,
    pub answer: String,
    /// The work's CPU for the input.
    pub cpu: std::time::Duration,
}

pub fn dump_folder_manifest(input: &[u8]) -> Result<Outcome, String> {
    super::alloc::assert_installed("dump_folder_manifest");
    let folder = folder();
    let options = ReadOptions::new();
    let ((answer, usage), cpu) = super::work::timed(|| {
        measure(|| {
            let loaded = match DumpFolder::load_with_manifest_bytes(folder, input, &options) {
                Ok(loaded) => loaded,
                Err(refusal) => return Err(refusal.code()),
            };
            let diagnostics = loaded.diagnostics().len();
            let parts = loaded.into_parts().map_err(|r| r.code())?;
            let snapshot = ProcessSnapshot::from_parts(parts).map_err(|r| r.code())?;
            // A folder that opened has every member file statted and
            // mapped: a key it cannot take is a finding, not a refusal.
            // Both versions: V1 replays VectRE's plan over the same
            // manifest rows, its own arithmetic (review C1's sweep).
            // A folder VectRE's plan would not open has no V1 key, by name
            // (fix round 1: it was reported as an unreadable file).
            use rdex::process_snapshot::{KeyRefusal, SnapshotKeyVersion};
            let v1 = match snapshot.key_with(SnapshotKeyVersion::V1, &options) {
                Ok(_) | Err(KeyRefusal::NoLegacyKey { .. }) => Ok(()),
                Err(other) => Err(other),
            };
            let key = v1
                .and_then(|()| snapshot.key(&options))
                .map_err(|r| format!("key: {r}"));
            Ok((diagnostics, snapshot.modules().len(), key))
        })
    });
    let answer = match answer {
        Ok((_, _, Err(finding))) => {
            return Err(format!("an opened folder's {finding}"));
        }
        Ok((diagnostics, modules, Ok(key))) => {
            format!(
                "opened: {modules} module(s), {diagnostics} diagnostic(s), keyed {}",
                key.is_some()
            )
        }
        Err(code) => {
            if !rdex::diagnostics::REGISTRY
                .iter()
                .any(|row| row.code == code)
            {
                return Err(format!(
                    "a refusal coded `{code}`, which is no row of rdex::diagnostics::REGISTRY"
                ));
            }
            format!("refused {code}")
        }
    };
    let n = input.len();
    if usage.peak > PEAK_PER_BYTE * n + PEAK_BASE {
        return Err(format!(
            "a {n}-byte manifest held {} bytes at its peak, above {PEAK_PER_BYTE} per byte and {PEAK_BASE} ({answer})",
            usage.peak
        ));
    }
    if usage.total > TOTAL_PER_BYTE * n + TOTAL_BASE {
        return Err(format!(
            "a {n}-byte manifest allocated {} bytes in {} allocations, above {TOTAL_PER_BYTE} per byte and {TOTAL_BASE} ({answer})",
            usage.total, usage.calls
        ));
    }
    super::work::hold(
        "dump_folder_manifest",
        "manifest bytes",
        cpu,
        n as u64,
        DUMP_FOLDER_WORK,
    )?;
    Ok(Outcome { usage, answer, cpu })
}

/// The memory and CPU bounds, per manifest byte and per input.
///
/// **Measured** 2026-10-19 (task ARCH-AUDIT-2a2), the replay's debug build
/// (`serde_json` and `sha2` at opt-level 3, the workspace's dev profile),
/// three runs over the 13 seeds:
///
/// * the eleven 64 KiB cuts (all refused PE0280, the cut ends inside a
///   string or an array): peak 56–76 KB (at most 1.16 per byte), total
///   192–234 KB (at most 3.6 per byte), 5.9–10.2 ms of CPU (at most 155 ns
///   per byte);
/// * the two synthetic manifests of 377 and 4,914 bytes, which open: peak
///   2.11–2.23 MB and total 2.15–2.33 MB, nearly all of it the key's 1 MiB
///   hash buffer and the fixed folder's parse, map and key; 1.6–2.5 ms.
///
/// Each bound is about ten times the most measured per byte (16 and 64 per
/// byte, 2 us), and the base about twice the synthetic peak and total for
/// memory (4 MiB and 8 MiB, a whole extra hash buffer's worth) and ten times
/// their CPU (25 ms). A reader that held the manifest twice over, or walked
/// it once per element, fails them.
pub const PEAK_PER_BYTE: usize = 16;
pub const PEAK_BASE: usize = 4 << 20;
pub const TOTAL_PER_BYTE: usize = 64;
pub const TOTAL_BASE: usize = 8 << 20;
pub const DUMP_FOLDER_WORK: super::work::Linear = super::work::Linear {
    per_unit: std::time::Duration::from_micros(2),
    base: std::time::Duration::from_millis(25),
};
