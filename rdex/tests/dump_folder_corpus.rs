//! The dump folder over the local corpus (task ARCH-AUDIT-2a2, brief step
//! 8, design §7.3–§7.4, VectRE's A5): real vex0r folders, read-only, outside
//! git, named by `RDEX_DUMP_FOLDER_CORPUS` and described by the records
//! directory's `taxonomy.tsv` (`RDEX_DUMP_FOLDER_RECORDS`; see
//! `dump_folder_local`). `RDEX_REQUIRE_DUMP_FOLDER_CORPUS=1` (in the gate's
//! strict set) makes their absence a failure.
//!
//! * the sweep: every directory one and two levels under the root opens or
//!   refuses as the taxonomy (design §3) says; an unexplained refusal is red;
//! * the census reaches 0 unknown fields (cap 0, floor: every folder that
//!   opens);
//! * the v1 edit profile and the restore hold against identity-matched
//!   disk twins, including the symbol store (floor 100 modules matched;
//!   every differing field declared; generation-gone identities reported
//!   separately, never passed; over-declared fields counted);
//! * v2 internal consistency: the captured file is the analysis file past
//!   the header page, and the sidecar copies (`api_sets`, `main_images`) are
//!   the bytes the snapshot holds there;
//! * origin ⇔ read for every preset, on every folder;
//! * the worlds (O6): every WoW64 v2 folder is `Wow64Both` with both PEBs
//!   proven by the TEBs and equal to the declared ones; a 32-bit v1 folder
//!   is `Wow64GuestOnly`, a 64-bit one `Native`;
//! * a `codeview.guid` is the captured `RSDS` (the largest folder's
//!   KERNEL32);
//! * the largest folder keeps fewer than 64 diagnostics, with no `PE0278`
//!   contradiction of its declared PEBs;
//! * a v1 module whose header's mapped extent is its file's length, against
//!   a manifest `bytes` that differs, is served whole (task R42).

#[path = "dump_folder_local/mod.rs"]
mod dump_folder_local;
mod host_files;
#[path = "dump_folder_corpus/memory64.rs"]
mod memory64;
mod symbol_store;
#[path = "dump_folder_corpus/twins.rs"]
mod twins;

use std::path::Path;

use rdex::cancel::ReadOptions;
use rdex::dump_folder::{DumpFolder, DumpFolderRefusal};
use rdex::origin::{Origin, OriginSet, ProducerEditKind};
use rdex::process_snapshot::{ProcessSnapshot, ProcessWorlds};
use rdex::teb_worlds::{TebProof, TebWidth};
use rdex::{DiskImageOptions, ProcessArchitecture};
use remu64::memory::MemoryTrait;

use dump_folder_local::{Kind, Local};

fn corpus() -> Option<Local> {
    let required = std::env::var("RDEX_REQUIRE_DUMP_FOLDER_CORPUS").as_deref() == Ok("1");
    let local = dump_folder_local::local(required, "the dump folder corpus")?;
    twins::records_available().then_some(local)
}

/// The schema of the folder at `path`, from its manifest.
fn schema_of(root: &Path, folder: &str) -> u64 {
    let path = root.join(folder).join("dump_manifest.json");
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let m: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    m["schema_version"].as_u64().unwrap_or(0)
}

/// Review m1: the `.idata2` exclusion, pinned directly. No piece of a v1
/// module file lies past the module's original `SizeOfImage` (the passport's
/// `size`, restored); before, only the PE0285 overlap with an abutting
/// fixture module noticed a module mapped to the raised `SizeOfImage`.
#[test]
fn no_piece_of_a_v1_module_file_lies_past_its_original_size_of_image() {
    let Some(local) = corpus() else { return };
    let (mut checked, mut longer) = (0u32, 0u32);
    let mut wrong = Vec::new();
    for folder in local.opens() {
        let loaded = DumpFolder::load(&local.root.join(folder), &ReadOptions::new())
            .unwrap_or_else(|e| panic!("{folder}: {e}"));
        if loaded.passport().schema_version != 1 {
            continue;
        }
        let pieces = loaded.pieces_for_oracle();
        for module in loaded.passport().modules.iter().filter(|m| m.in_snapshot) {
            let Some(file) = &module.captured_file else {
                continue;
            };
            checked += 1;
            let len = std::fs::metadata(file).map_or(0, |m| m.len());
            if len > module.size {
                longer += 1;
            }
            for (base, size, piece_file, offset) in &pieces {
                if piece_file == file && offset + size > module.size {
                    wrong.push(format!(
                        "{folder}: {} maps [{offset:#x}, {:#x}) of its file at {base:#x}, past its original SizeOfImage {:#x}",
                        module.name,
                        offset + size,
                        module.size
                    ));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert!(
        checked >= 1000 && longer >= 1000,
        "{checked} v1 modules checked, {longer} of them with a file longer than the original SizeOfImage: the corpus's v1 folders hold more"
    );
}

/// Task R42: a v1 module whose manifest `bytes` differs from its file's
/// length while its header's mapped extent (`SizeOfImage` as written, the
/// `.idata2` appendix included) is the file's length is served whole: its
/// pieces to the restored `SizeOfImage` and its appendix past it hold every
/// byte of the file, and its exports read through `memory(IMAGE)`. Each
/// such module is printed with its export count and its executable bytes.
///
/// Fix round 1 (review I1, M2):
/// * each module whose file is longer than its `bytes` has the tail it now
///   serves compared, in its disk file's read-only sections and outside the
///   IAT, against this host's disk file of the same `TimeDateStamp` and
///   restored `SizeOfImage` (`System32`, `SysWOW64`, or a `WinSxS`
///   component, where a side-by-side DLL such as the v6 common controls
///   lives), mapped and relocated to the module's base by `PeImage::load_at`;
///   every byte must agree. HOST-26300: symbol-store twins are also read;
///   closed, declared vanished-generation identities are reported as
///   unavailable, never counted as compared;
/// * the floors are the measured counts, per kind: 2 modules whose file is
///   longer than their `bytes` (one module, two folders) and 2 whose file
///   is shorter.
///
/// The examples are parsed from the finding's text, `<reason> (<count>:
/// <example>; ...)`, the reason holding no ` (`, each example
/// `<file>: file N, declared M, header E`: a file name holding `"; "` or
/// `": file "` would not parse (none in the corpus).
#[test]
fn a_v1_module_whose_header_matches_its_file_is_served_whole() {
    let Some(local) = corpus() else { return };
    let (mut longer, mut shorter, mut compared_modules, mut unavailable) = (0u32, 0u32, 0u32, 0u32);
    let (mut signed, mut catalog, mut provenance) = (0u32, 0u32, 0u32);
    let mut wrong = Vec::new();
    // Every disk candidate that is there and could not be read: each is a
    // twin this test may have missed, so each keeps its path and OS error.
    let mut unread = host_files::HostFiles::new();
    let mut twins = twins::Lookup::new();
    for folder in local.opens() {
        if schema_of(&local.root, folder) != 1 {
            continue;
        }
        let loaded = DumpFolder::load(&local.root.join(folder), &ReadOptions::new())
            .unwrap_or_else(|e| panic!("{folder}: {e}"));
        // Every module file a `PE0283` names, its declared size, and whether
        // its header won.
        let mut named: Vec<(String, u64, bool)> = Vec::new();
        for finding in loaded.diagnostics().by_code("PE0283") {
            if !finding.message.starts_with("a module's") {
                continue;
            }
            let whole = finding.message.contains("the whole file is served");
            let (_, rest) = finding.message.split_once(" (").unwrap();
            let rest = rest.strip_suffix(')').unwrap();
            let (count, examples) = rest.split_once(": ").unwrap();
            let examples: Vec<&str> = examples.split("; ").collect();
            assert_eq!(
                count.parse::<usize>().unwrap(),
                examples.len(),
                "{folder}: more than four examples"
            );
            for e in examples {
                let (file, numbers) = e.rsplit_once(": file ").unwrap();
                let declared: u64 = numbers
                    .split(", declared ")
                    .nth(1)
                    .and_then(|d| d.split(',').next())
                    .and_then(|d| d.parse().ok())
                    .unwrap_or_else(|| panic!("{folder}: {e}"));
                named.push((file.to_string(), declared, whole));
            }
        }
        let pieces = loaded.pieces_for_oracle();
        let s = loaded
            .into_snapshot(&files())
            .unwrap_or_else(|e| panic!("{folder}: {e}"));
        let passport = s.folder_passport().unwrap();
        for (file, declared, whole) in named {
            let path = local.root.join(folder).join(&file);
            let len = std::fs::metadata(&path).unwrap().len();
            let Some(module) = passport
                .modules
                .iter()
                .find(|m| m.in_snapshot && m.captured_file.as_deref() == Some(path.as_path()))
            else {
                wrong.push(format!("{folder}: {file} is not a module in the snapshot"));
                continue;
            };
            let mapped: u64 = pieces.iter().filter(|p| p.2 == path).map(|p| p.1).sum();
            let appendix = module.appendix.map_or(0, |(_, n)| u64::from(n));
            if whole && len > declared {
                longer += 1;
            }
            if whole && len < declared {
                shorter += 1;
            }
            if whole && mapped + appendix != len {
                wrong.push(format!("{folder}: {file} maps {mapped} and keeps an appendix of {appendix}, its file holds {len}"));
            }
            // I1: the newly served tail against the disk file.
            if whole && len > declared {
                let captured = std::fs::read(&path).unwrap();
                let identity = twins::Identity::of(&file, &captured, Some(module.size))
                    .expect("the captured tail module has a PE identity");
                match twins.resolve(&identity, &mut unread) {
                    Err(error) => wrong.push(format!("{folder}: {error}")),
                    Ok(twins::Outcome::Unavailable) => {
                        unavailable += 1;
                        println!(
                            "{folder}: {identity}: unavailable: generation gone; tail not compared"
                        );
                    }
                    Ok(twins::Outcome::Available(twin)) => {
                        compared_modules += 1;
                        match twin.tier {
                            twins::Tier::EmbeddedValid => signed += 1,
                            twins::Tier::CatalogValid => catalog += 1,
                            twins::Tier::MsdlProvenance => provenance += 1,
                        }
                        let (bytes, differing) =
                            compare_tail(&s, module.base, module.size, declared, &twin.path);
                        twins.compared(&identity);
                        println!(
                            "{folder}: {file}: the tail past {declared} in read-only sections, outside the IAT, against {} ({}): {bytes} bytes compared, {differing} differ",
                            twin.path.display(),
                            twin.tier
                        );
                        if bytes == 0 || differing != 0 {
                            wrong.push(format!(
                                "{folder}: {file}: {bytes} tail bytes compared with {}, {differing} differ",
                                twin.path.display()
                            ));
                        }
                    }
                }
            }
            let memory = s.memory(OriginSet::IMAGE);
            let exports = rdex::pe_exports::read_pe_exports_from_memory(&memory, module.base)
                .map_or(0, |e| e.len());
            let current = s.memory(OriginSet::CURRENT);
            let code: u64 = (0..module.size.div_ceil(0x1000))
                .map(|page| module.base + page * 0x1000)
                .filter(|&at| {
                    current
                        .permissions(at)
                        .is_ok_and(|p| p.contains(remu64::Permission::EXEC))
                })
                .count() as u64
                * 0x1000;
            println!(
                "{folder}: {file}: header won {whole}, file {len}, mapped {mapped}, appendix {appendix}, {exports} exports, {code} executable bytes"
            );
            if whole && exports == 0 {
                wrong.push(format!("{folder}: {file}: no export reads"));
            }
        }
    }
    if let Err(error) = twins.finish() {
        wrong.push(error);
    }
    unread.assert_at_most(0, "tail twin candidates");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert!(
        longer >= 2 && shorter >= 2,
        "{longer} modules served whole with a file longer than their bytes, {shorter} with one shorter: the corpus holds 2 of each"
    );
    assert!(
        compared_modules + unavailable == longer,
        "{compared_modules} tails compared ({signed} embedded-valid, {catalog} live catalog-valid, {provenance} msdl-provenance); {unavailable} unavailable: generation gone, not compared; {longer} tails require a disposition; disk candidates: {}",
        unread.report()
    );
    println!(
        "tails: {compared_modules} compared ({signed} embedded-valid, {catalog} live catalog-valid, {provenance} msdl-provenance); {unavailable} unavailable: generation gone, never counted as compared"
    );
}

/// The bytes the snapshot serves (`CURRENT`) at `base + [declared, size)`,
/// in the disk file's read-only sections and outside its IAT directory,
/// against the disk file mapped and relocated to `base`: `(compared,
/// differing)`.
fn compare_tail(
    s: &ProcessSnapshot,
    base: u64,
    size: u64,
    declared: u64,
    disk: &Path,
) -> (u64, u64) {
    let bytes = std::fs::read(disk).unwrap();
    let image = rdex::PeImage::load_at(&bytes, base).expect("the disk file maps");
    let mapped = image
        .image()
        .get(0..size as usize)
        .expect("the disk image")
        .into_owned();
    let e = u32_at(&bytes, 0x3c) as usize;
    let count = u16_at(&bytes, e + 6) as usize;
    let optional = e + 24;
    let wide = u16_at(&bytes, optional) == 0x20b;
    let dirs = optional + if wide { 112 } else { 96 };
    let (iat, iat_len) = (
        u64::from(u32_at(&bytes, dirs + 8 * 12)),
        u64::from(u32_at(&bytes, dirs + 8 * 12 + 4)),
    );
    let table = optional + u16_at(&bytes, e + 20) as usize;
    let current = s.memory(OriginSet::CURRENT);
    let (mut compared, mut differing) = (0u64, 0u64);
    for i in 0..count {
        let at = table + 40 * i;
        let vsize = u64::from(u32_at(&bytes, at + 8));
        let va = u64::from(u32_at(&bytes, at + 12));
        let characteristics = u32_at(&bytes, at + 36);
        if characteristics & 0x8000_0000 != 0 {
            continue;
        }
        let (from, to) = (va.max(declared), (va + vsize).min(size));
        let mut buf = vec![0u8; 0x1000];
        let mut rva = from;
        while rva < to {
            let n = (to - rva).min(0x1000);
            let ours = &mut buf[..n as usize];
            current
                .read(base + rva, ours)
                .expect("the served tail reads");
            for (k, &b) in ours.iter().enumerate() {
                let r = rva + k as u64;
                if r >= iat && r < iat + iat_len {
                    continue;
                }
                compared += 1;
                if b != mapped[r as usize] {
                    differing += 1;
                }
            }
            rva += n;
        }
    }
    (compared, differing)
}

/// Review m3: the manifests' `totals.*`, against what the door read (design
/// §4.3 and §7.4.3). Each total the door can recount is recounted from the
/// manifest's own lists; the ones it cannot are named here as ignored.
#[test]
fn the_manifests_totals_are_what_their_lists_hold() {
    let Some(local) = corpus() else { return };
    let mut wrong = Vec::new();
    let mut compared = 0u32;
    for folder in local.opens() {
        let path = local.root.join(folder).join("dump_manifest.json");
        let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let m: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let totals = &m["totals"];
        let list = |key: &str| m[key].as_array().cloned().unwrap_or_default();
        let mut check = |field: &str, ours: u64| {
            if let Some(theirs) = totals[field].as_u64() {
                compared += 1;
                if theirs != ours {
                    wrong.push(format!(
                        "{folder}: totals.{field} {theirs}, the lists hold {ours}"
                    ));
                }
            }
        };
        let v1 = m["schema_version"] == 1;
        let sidecars = list("sidecars");
        check("sidecars_count", sidecars.len() as u64);
        if v1 {
            check(
                "sidecars_skipped",
                sidecars.iter().filter(|s| s["status"] != "ok").count() as u64,
            );
        }
        let regions = list("regions");
        check("regions_listed", regions.len() as u64);
        let mut embedded: Vec<_> = list("memory64_ranges")
            .iter()
            .map(|range| {
                let base = memory64::num(&range["base"]);
                (base, base + memory64::num(&range["size"]))
            })
            .collect();
        embedded.sort_unstable();
        // A row is dumped when a file, segment or Memory64 range holds it.
        // The producer counts hole filler as dumped; residency is checked
        // separately by the independent Memory64 oracle.
        check(
            "regions_dumped",
            regions
                .iter()
                .filter(|r| {
                    !r["file"].is_null()
                        || r["capture_segments"]
                            .as_array()
                            .is_some_and(|s| !s.is_empty())
                        || (!embedded.is_empty() && {
                            let base = memory64::num(&r["base"]);
                            let end = base + memory64::num(&r["size"]);
                            let at = embedded.partition_point(|range| range.1 <= base);
                            embedded.get(at).is_some_and(|range| range.0 < end)
                        })
                })
                .count() as u64,
        );
        // Ignored by name, each for a reason measured here (2026-10-19):
        // * `warnings_total`: more than the entries' `warnings` on every
        //   folder (21 against 17 on the largest v1 folder, 1,584 against
        //   673 on the largest v2 one): it also counts warnings no list
        //   carries per entry (the regions', the process's), so the lists
        //   cannot recount it;
        // * v2 `sidecars_skipped`: 0 on every v2 folder although its
        //   compatibility `sidecars` view lists skipped entries (4 on the
        //   largest): vex0r 0.1.0 does not count the view's skips;
        // * `bytes_total`: the dumper's own sum of what it wrote, which the
        //   key's `bytes` recounts from the files themselves.
    }
    println!("{compared} totals compared");
    for line in &wrong {
        println!("{line}");
    }
    assert!(
        wrong.is_empty(),
        "{} totals differ:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    assert!(compared >= 40, "{compared} totals compared");
}

fn files() -> DiskImageOptions {
    DiskImageOptions::searching().nt_symbol_path(false)
}

fn snapshot(root: &Path, folder: &str) -> ProcessSnapshot {
    DumpFolder::load(&root.join(folder), &ReadOptions::new())
        .unwrap_or_else(|e| panic!("{folder}: {e}"))
        .into_snapshot(&files())
        .unwrap_or_else(|e| panic!("{folder}: {e}"))
}

/// Every directory opens or refuses as the taxonomy says.
#[test]
fn every_folder_opens_or_refuses_as_the_taxonomy_says() {
    let Some(local) = corpus() else { return };
    let mut wrong = Vec::new();
    let (mut opened, mut kernel, mut placeholders, mut staging, mut containers) = (0, 0, 0, 0, 0);
    for folder in dump_folder_local::directories(&local.root) {
        let loaded = DumpFolder::load(&local.root.join(&folder), &ReadOptions::new());
        let kind = local.kind_of(&folder);
        match loaded {
            Ok(loaded)
                if matches!(
                    kind,
                    Some(Kind::Opens | Kind::OpensUnrecorded | Kind::Memory64Unrecorded)
                ) =>
            {
                match loaded.into_snapshot(&files()) {
                    Ok(_) => opened += 1,
                    Err(e) => {
                        wrong.push(format!("{folder}: loads and its snapshot is refused: {e}"))
                    }
                }
            }
            Err(e) if kind == Some(Kind::Kernel) && e.code() == "PE0281" => kernel += 1,
            Err(DumpFolderRefusal::NoManifest {
                staged_sibling: Some(_),
                ..
            }) if kind == Some(Kind::Placeholder) => placeholders += 1,
            Err(DumpFolderRefusal::NoManifest {
                staged_sibling: None,
                temp_manifest: false,
                ..
            }) if kind == Some(Kind::Staging) => {
                staging += 1;
                assert!(
                    dump_folder_local::staging_metadata_only(&local.root.join(&folder)),
                    "{folder}: staging holds capture payload, not just owner metadata and empty directories"
                );
            }
            Err(DumpFolderRefusal::NoManifest {
                staged_sibling: None,
                temp_manifest: false,
                ..
            }) if kind.is_none()
                && !folder
                    .rsplit('\\')
                    .next()
                    .unwrap()
                    .starts_with(".vex-staging-") =>
            {
                containers += 1
            }
            Ok(_) => wrong.push(format!(
                "{folder}: opens, and the taxonomy says it does not"
            )),
            Err(e) => wrong.push(format!("{folder}: {e}, unexplained")),
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert_eq!(
        (opened, kernel, placeholders, staging),
        (
            local.opens().len(),
            local.of(Kind::Kernel).len(),
            local.of(Kind::Placeholder).len(),
            local.of(Kind::Staging).len()
        ),
        "every folder the taxonomy lists was met"
    );
    assert!(opened >= 21, "{opened} folders opened (floor 21)");
    assert_eq!(staging, 1, "metadata-only staging population is pinned");
    assert!(containers >= 1, "{containers} containers");
    assert_eq!(
        (
            local.of(Kind::OpensUnrecorded).len(),
            local.of(Kind::Memory64Unrecorded).len()
        ),
        (2, 3),
        "two folders await legacy recordings; three need a successor recording plan or an explicit stays-unrecorded decision (Memory64List oracle covers their bytes)"
    );
}

/// The census: every field of every manifest is read, refused or ignored by
/// name; unknown = 0 (the cap), over every folder that opens (at least 21,
/// the floor).
#[test]
fn the_census_reaches_zero_unknown_fields() {
    let Some(local) = corpus() else { return };
    let mut unknown = Vec::new();
    let mut measured = 0;
    for folder in dump_folder_local::directories(&local.root) {
        if !local
            .root
            .join(&folder)
            .join("dump_manifest.json")
            .is_file()
        {
            continue;
        }
        let (_, diagnostics) =
            DumpFolder::load_with_diagnostics(&local.root.join(&folder), &ReadOptions::new());
        measured += 1;
        for r in diagnostics.by_code("PE0288") {
            unknown.push(format!("{folder}: {r}"));
        }
    }
    assert!(measured >= 21, "the floor: {measured} folders");
    assert!(unknown.is_empty(), "the cap is 0:\n{}", unknown.join("\n"));
}

/// Little-endian reads over a header.
fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}
fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

/// The header fields the v1 profile speaks of, with where they are.
struct Fields {
    count: (usize, u64),
    size: (usize, u64),
    image_base: (usize, u64),
    checksum: (usize, u64),
    dll_characteristics: u16,
    directories: Vec<(usize, u64)>,
    sections: Vec<(usize, u64)>,
}

fn fields(b: &[u8]) -> Option<Fields> {
    let e = u32_at(b, 0x3c) as usize;
    if b.get(e..e + 4)? != b"PE\0\0" {
        return None;
    }
    let count = u16_at(b, e + 6) as usize;
    let optional = e + 24;
    let optional_size = u16_at(b, e + 20) as usize;
    let wide = u16_at(b, optional) == 0x20b;
    let dirs = optional + if wide { 112 } else { 96 };
    let base_at = if wide { optional + 24 } else { optional + 28 };
    let image_base = if wide {
        u64::from_le_bytes(b[base_at..base_at + 8].try_into().unwrap())
    } else {
        u64::from(u32_at(b, base_at))
    };
    let table = optional + optional_size;
    Some(Fields {
        count: (e + 6, u64::from(u16_at(b, e + 6))),
        size: (optional + 56, u64::from(u32_at(b, optional + 56))),
        image_base: (base_at, image_base),
        checksum: (optional + 64, u64::from(u32_at(b, optional + 64))),
        dll_characteristics: u16_at(b, optional + 70),
        directories: [1usize, 4, 12, 13]
            .iter()
            .map(|i| {
                let at = dirs + 8 * i;
                (at, u64::from_le_bytes(b[at..at + 8].try_into().unwrap()))
            })
            .collect(),
        sections: (0..count)
            .map(|i| {
                let at = table + 40 * i + 16;
                (at, u64::from_le_bytes(b[at..at + 8].try_into().unwrap()))
            })
            .collect(),
    })
}

/// The v1 profile and restore: the identity-recorded original cohort,
/// exact twin records and current system filenames; private files outside
/// this scope are explicitly not compared.
#[test]
fn the_v1_profile_and_the_restore_hold_against_this_hosts_disk_files() {
    let Some(local) = corpus() else { return };
    let (mut matched, mut unavailable, mut over_declared) = (0, 0, 0);
    let (mut signed, mut catalog, mut provenance) = (0, 0, 0);
    let mut out_of_scope = 0;
    let mut unread = host_files::HostFiles::new();
    let mut twins = twins::Lookup::new();
    let mut wrong = Vec::new();
    for folder in local
        .opens()
        .into_iter()
        .filter(|f| schema_of(&local.root, f) == 1)
    {
        let s = snapshot(&local.root, folder);
        let passport = s.folder_passport().unwrap();
        for fm in &passport.modules {
            let Some(module) = s.module_at(fm.base) else {
                continue;
            };
            if !module
                .edits
                .iter()
                .any(|e| e.kind == ProducerEditKind::AppendedSectionHeader)
            {
                continue;
            }
            let captured = std::fs::read(fm.captured_file.as_ref().unwrap()).unwrap();
            let identity = twins::Identity::of(&fm.name, &captured, Some(module.size))
                .expect("the captured profile module has a PE identity");
            let view_bitness = if s.architecture() == ProcessArchitecture::X64 {
                64
            } else {
                32
            };
            if !twins::profile_in_scope(&identity, view_bitness) {
                out_of_scope += 1;
                println!("{folder}: {identity}: out of profile scope; not compared");
                continue;
            }
            let twin = match twins.resolve(&identity, &mut unread) {
                Ok(twins::Outcome::Available(twin)) => twin,
                Ok(twins::Outcome::Unavailable) => {
                    unavailable += 1;
                    println!(
                        "{folder}: {identity}: unavailable: generation gone; profile not compared"
                    );
                    continue;
                }
                Err(error) => {
                    wrong.push(format!("{folder}: {error}"));
                    continue;
                }
            };
            let disk = host_files::read_or_panic(&twin.path);
            let d = fields(&disk).expect("the admitted twin has PE fields");
            let c = fields(&captured).expect("the captured module has PE fields");
            matched += 1;
            match twin.tier {
                twins::Tier::EmbeddedValid => signed += 1,
                twins::Tier::CatalogValid => catalog += 1,
                twins::Tier::MsdlProvenance => provenance += 1,
            }
            let name = format!("{folder}: {}", fm.name);
            // The restore.
            let image = s.memory(OriginSet::IMAGE);
            let restored = |at: usize, len: usize| {
                let mut buf = vec![0u8; len];
                image.read(fm.base + at as u64, &mut buf).unwrap();
                buf.iter()
                    .rev()
                    .fold(0u64, |acc, b| (acc << 8) | u64::from(*b))
            };
            if restored(c.size.0, 4) != d.size.1 || module.size != d.size.1 {
                wrong.push(format!(
                    "{name}: SizeOfImage restored {:#x}, disk {:#x}",
                    restored(c.size.0, 4),
                    d.size.1
                ));
            }
            if restored(c.count.0, 2) != d.count.1 {
                wrong.push(format!(
                    "{name}: NumberOfSections restored {}, disk {}",
                    restored(c.count.0, 2),
                    d.count.1
                ));
            }
            for at in [c.size.0, c.count.0] {
                if !matches!(s.origin_at(fm.base + at as u64).origin, Origin::Restored(_)) {
                    wrong.push(format!("{name}: {at:#x} is not Restored"));
                }
            }
            // Every field that differs is declared; an edit over an
            // unchanged field is counted (a zeroed directory cannot be told
            // from a zero one).
            let declared = |at: usize, kind: ProducerEditKind| {
                module.edits.iter().any(|e| {
                    e.kind == kind && e.rva as usize <= at && at < (e.rva + e.len) as usize
                })
            };
            let mut check = |at: usize,
                             ours: u64,
                             theirs: u64,
                             kind: ProducerEditKind,
                             what: &str| {
                match (ours != theirs, declared(at, kind)) {
                    (true, false) => wrong.push(format!("{name}: {what} differs ({ours:#x} vs {theirs:#x}) and no {kind:?} edit says so")),
                    (false, true) => over_declared += 1,
                    _ => {}
                }
            };
            if d.dll_characteristics & 0x40 == 0 {
                check(
                    c.image_base.0,
                    c.image_base.1,
                    d.image_base.1,
                    ProducerEditKind::ImageBase,
                    "ImageBase",
                );
            }
            check(
                c.checksum.0,
                c.checksum.1,
                d.checksum.1,
                ProducerEditKind::Checksum,
                "CheckSum",
            );
            let kinds = [
                ProducerEditKind::ImportDirectory,
                ProducerEditKind::SecurityDirectory,
                ProducerEditKind::IatDirectory,
                ProducerEditKind::DelayImportDirectory,
            ];
            for ((ours, theirs), kind) in c.directories.iter().zip(&d.directories).zip(kinds) {
                check(ours.0, ours.1, theirs.1, kind, "a data directory");
            }
            for (ours, theirs) in c.sections.iter().zip(&d.sections) {
                check(
                    ours.0,
                    ours.1,
                    theirs.1,
                    ProducerEditKind::SectionRawOffsets,
                    "a section's raw size and offset",
                );
            }
            twins.compared(&identity);
        }
    }
    if let Err(error) = twins.finish() {
        wrong.push(error);
    }
    unread.assert_at_most(0, "profile twin candidates");
    println!(
        "matched {matched} ({signed} embedded-valid, {catalog} live catalog-valid, {provenance} msdl-provenance), {unavailable} unavailable: generation gone (not compared), {out_of_scope} out of profile scope (not compared), over-declared fields {over_declared}"
    );
    assert!(
        wrong.is_empty(),
        "{}",
        wrong
            .iter()
            .take(40)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert!(matched >= 100, "{matched} modules matched (floor 100)");
}

/// v2 internal consistency: captured = analysis past the header page; the
/// sidecar copies are the bytes the snapshot holds.
#[test]
fn v2_folders_are_consistent_inside() {
    let Some(local) = corpus() else { return };
    let root = &local.root;
    let (mut modules, mut sidecars) = (0, 0);
    let mut wrong = Vec::new();
    for folder in local
        .opens()
        .into_iter()
        .filter(|f| schema_of(root, f) == 2)
    {
        let s = snapshot(root, folder);
        for fm in &s.folder_passport().unwrap().modules {
            let (Some(captured), Some(analysis)) = (&fm.captured_file, &fm.analysis_file) else {
                continue;
            };
            let a = std::fs::read(captured).unwrap();
            let b = std::fs::read(analysis).unwrap();
            let end = (fm.size as usize).min(a.len()).min(b.len());
            if end > 0x1000 && a[0x1000..end] != b[0x1000..end] {
                wrong.push(format!(
                    "{folder}: {} differs from its analysis file past the header page",
                    fm.name
                ));
            }
            if let Some((rva, len)) = fm.appendix {
                let tail = s.module_at(fm.base).unwrap().producer_appendix().unwrap().1;
                if b.get(rva as usize..(rva + len) as usize) != Some(tail) {
                    wrong.push(format!(
                        "{folder}: {}'s appendix is not its analysis tail",
                        fm.name
                    ));
                }
            }
            modules += 1;
        }
        let manifest: serde_json::Value = serde_json::from_slice(
            &std::fs::read(root.join(folder).join("dump_manifest.json")).unwrap(),
        )
        .unwrap();
        let current = s.memory(OriginSet::CURRENT);
        let copies = manifest["api_sets"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|a| {
                Some((
                    a["map_address"].as_str()?.to_string(),
                    a["namespace_file"].as_str()?.to_string(),
                ))
            })
            .chain(
                manifest["main_images"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|m| {
                        Some((
                            m["image_base"].as_str()?.to_string(),
                            m["header_file"].as_str()?.to_string(),
                        ))
                    }),
            );
        for (addr, file) in copies {
            let addr = u64::from_str_radix(addr.trim_start_matches("0x"), 16).unwrap();
            let bytes = std::fs::read(root.join(folder).join(&file)).unwrap();
            let mut held = vec![0u8; bytes.len()];
            match current.read(addr, &mut held) {
                Ok(()) if held == bytes => sidecars += 1,
                Ok(()) => wrong.push(format!(
                    "{folder}: {file} differs from the snapshot's bytes at {addr:#x}"
                )),
                Err(e) => wrong.push(format!(
                    "{folder}: {file}'s bytes at {addr:#x} are not captured: {e}"
                )),
            }
        }
    }
    println!("{modules} modules, {sidecars} sidecar copies");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert!(modules >= 1000, "{modules} modules compared");
    assert!(sidecars >= 6, "{sidecars} sidecar copies compared");
}

/// Origin ⇔ read for every preset, over every span of every folder: a read
/// succeeds exactly when the set accepts the span's origin. Without the
/// disk-image search (`origin_at_if_searched`), so a module byte no capture
/// holds is `FileNotSearchedYet` and skipped (counted).
#[test]
fn origin_and_read_agree_for_every_preset_on_every_folder() {
    let Some(local) = corpus() else { return };
    let (mut checked, mut unsearched) = (0u64, 0u64);
    let mut wrong = Vec::new();
    for folder in local.opens() {
        let s = snapshot(&local.root, folder);
        let end = match s.address_width() {
            rdex::piece_memory::AddressWidth::Bits32 => 1u64 << 32,
            _ => 0x8000_0000_0000,
        };
        let mut at = 0x1000u64;
        while at < end {
            let span = s.origin_at_if_searched(at);
            if span.origin == Origin::FileNotSearchedYet {
                unsearched += 1;
            } else {
                for set in [
                    OriginSet::CURRENT,
                    OriginSet::IMAGE_STATIC,
                    OriginSet::IMAGE,
                ] {
                    let mut byte = [0u8; 1];
                    let read = s.memory(set).read(span.start, &mut byte).is_ok();
                    let accepted = span.origin.has_bytes() && set.accepts(span.origin);
                    if read != accepted {
                        wrong.push(format!(
                            "{folder}: {:#x} {:?} under {set:?}: read {read}",
                            span.start, span.origin
                        ));
                    }
                    checked += 1;
                }
            }
            at = span.end.max(at + 1);
        }
    }
    println!("{checked} span reads checked, {unsearched} spans unsearched");
    assert!(
        wrong.is_empty(),
        "{}",
        wrong
            .iter()
            .take(20)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert!(checked >= 100_000, "{checked} checked (floor)");
    assert!(
        unsearched * 10 < checked,
        "{unsearched} unsearched against {checked} checked"
    );
}

/// The worlds (O6).
#[test]
fn the_worlds_of_every_folder() {
    let Some(local) = corpus() else { return };
    let mut wrong = Vec::new();
    let mut both = 0;
    for folder in local.opens() {
        let s = snapshot(&local.root, folder);
        let passport = s.folder_passport().unwrap();
        let want = match (
            passport.schema_version,
            passport.process.bitness,
            passport.process.wow64,
        ) {
            (2, 32, Some(true)) => ProcessWorlds::Wow64Both,
            (2, 64, _) => ProcessWorlds::Native,
            (1, 64, _) => ProcessWorlds::Native,
            (1, 32, _) => ProcessWorlds::Wow64GuestOnly,
            other => panic!("{folder}: {other:?}"),
        };
        if s.worlds() != want {
            wrong.push(format!("{folder}: {:?}, want {want:?}", s.worlds()));
        }
        if want == ProcessWorlds::Wow64Both {
            both += 1;
            let manifest: serde_json::Value = serde_json::from_slice(
                &std::fs::read(local.root.join(folder).join("dump_manifest.json")).unwrap(),
            )
            .unwrap();
            let declared = |key: &str| {
                u64::from_str_radix(
                    manifest["process"][key]
                        .as_str()
                        .unwrap()
                        .trim_start_matches("0x"),
                    16,
                )
                .unwrap()
            };
            let blocks = s.environment_blocks();
            for (world, proven, key) in [(32, &blocks.bits32, "peb"), (64, &blocks.bits64, "peb64")]
            {
                match proven {
                    Ok(peb)
                        if peb.address == declared(key)
                            && peb.teb.proof != TebProof::DeclaredByProducer => {}
                    other => wrong.push(format!(
                        "{folder}: the {world}-bit PEB: {other:?}, declared {:#x}",
                        declared(key)
                    )),
                }
            }
            if s.modules_in(TebWidth::Bits64)
                .filter(|m| m.base >= 1 << 32)
                .count()
                == 0
            {
                wrong.push(format!("{folder}: no 64-bit module above 4 GiB"));
            }
            let context_arch = if manifest["capture"]["context_arch"] == "x64" {
                ProcessArchitecture::X64
            } else {
                ProcessArchitecture::X86
            };
            if s.architecture() != context_arch
                || s.address_width() != rdex::piece_memory::AddressWidth::Bits64
            {
                wrong.push(format!(
                    "{folder}: {:?} {:?}",
                    s.architecture(),
                    s.address_width()
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert!(both >= 9, "{both} WoW64 v2 folders (floor 9)");
}

/// A `codeview.guid` string is the module's captured `RSDS` (the largest
/// folder's KERNEL32), and the largest folder keeps fewer than 64
/// diagnostics with no `PE0278` contradiction of its declared PEBs.
#[test]
fn the_largest_folders_rsds_and_diagnostics() {
    let Some(local) = corpus() else { return };
    let largest = local.tagged("largest");
    let [largest] = largest.as_slice() else {
        panic!("the taxonomy tags one folder `largest`, not {largest:?}");
    };
    let s = snapshot(&local.root, largest);
    let kernel32 = s
        .modules()
        .iter()
        .find(|m| m.name.eq_ignore_ascii_case("KERNEL32.DLL"))
        .expect("KERNEL32.DLL");
    let declared = kernel32.declared_identity.as_ref().unwrap().rsds.unwrap();
    let captured =
        rdex::read_pe_debug_directory_from_memory(&s.memory(OriginSet::CURRENT), kernel32.base)
            .unwrap()
            .into_iter()
            .find_map(|e| match e.payload {
                rdex::DebugPayload::CodeView(info) => Some((info.guid, info.age)),
                _ => None,
            })
            .expect("a captured RSDS");
    assert_eq!(declared, captured, "the manifest's GUID in RSDS byte order");
    let diagnostics = s.diagnostics();
    assert!(
        diagnostics.len() < 64,
        "{} diagnostics:\n{diagnostics}",
        diagnostics.len()
    );
    assert!(
        diagnostics
            .by_code("PE0278")
            .iter()
            .all(|r| !r.message.contains("proves it at")),
        "{diagnostics}"
    );
}
