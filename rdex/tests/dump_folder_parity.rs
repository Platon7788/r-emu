//! The dump folder's parity oracle against VectRE (task ARCH-AUDIT-2a2,
//! design §7.3, VectRE's amendments 3 and A4, the controller's ruling on
//! VectRE's recorded vectors of 2026-10-19).
//!
//! The reference is `dump_folder_vectre-182338d7.recorded`, in the local
//! records directory (`RDEX_DUMP_FOLDER_RECORDS`, outside git like the
//! corpus it was made from; see `dump_folder_local`): VectRE's own
//! recording, over every `dump_manifest.json` of the local corpus, of its
//! snapshot plan at 182338d7 — per folder its key (`snapshot_identity`, our
//! `V1`) or its refusal, the SHA-256 of its entries (`P` lines) and its
//! `RGN` counts. Compacted from VectRE's TSV (99,250 lines) to the `F`, `D`
//! lines and one `H` hash per folder; the header names the source. The full
//! TSV, `dump_folder_recorded-182338d7.tsv`, may sit beside it.
//!
//! * **V1 parity.** `key_with(V1)` is VectRE's key on every folder, and our
//!   replay of VectRE's plan, in its `P` format, hashes to its `H` line;
//!   when VectRE's full TSV is on this host the first differing lines are
//!   printed.
//! * **Refusals.** Each `refused:RGN*` folder is refused by the code the
//!   RGN → PE table maps it to (the kernel captures: `PE0281`).
//! * **RGN → PE.** Every `D` line's count is ours under the table's rule,
//!   or the table names the rule that changed it and our count.
//! * **V2.** Our own key, pinned in the records directory's
//!   `dump_folder_v2_keys.recorded`; where it
//!   differs from V1 each differing member file is classified by a declared
//!   reason (a region under a v1 appendix, a capture segment, a 64-bit-world
//!   module, a v2 module VectRE skipped, a region VectRE served that we
//!   drop), and none is left unexplained.
//! * **Pieces.** On every folder, every byte VectRE's plan maps is ours from
//!   the same file at the same offset, or lies in a declared difference;
//!   on every WoW64 v2 folder this is `memory_in(Bits32, ..)`, sampled byte
//!   for byte, with `modules_in(Bits32)` its 32-bit modules.
//!
//! `RDEX_REQUIRE_DUMP_FOLDER_CORPUS=1` makes the corpus's absence a failure.

#[path = "dump_folder_local/mod.rs"]
mod dump_folder_local;
#[path = "dump_folder_fixture/mod.rs"]
mod fixture;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use rdex::DiskImageOptions;
use rdex::cancel::ReadOptions;
use rdex::dump_folder::DumpFolder;
use rdex::process_snapshot::{ProcessSnapshot, SnapshotKeyVersion};

use dump_folder_local::Local;

const RECORDED: &str = "dump_folder_vectre-182338d7.recorded";
const FULL_TSV: &str = "dump_folder_recorded-182338d7.tsv";
const V2_KEYS: &str = "dump_folder_v2_keys.recorded";

/// The local corpus, or a skip `RDEX_REQUIRE_DUMP_FOLDER_CORPUS=1` refuses.
fn corpus() -> Option<Local> {
    let required = std::env::var("RDEX_REQUIRE_DUMP_FOLDER_CORPUS").as_deref() == Ok("1");
    dump_folder_local::local(required, "the dump folder parity")
}

/// A record of the records directory, read whole.
fn record(local: &Local, name: &str) -> String {
    let path = local.record(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// VectRE's recording, per folder.
#[derive(Debug, Default)]
struct Recorded {
    key: String,
    rgn: BTreeMap<String, u64>,
    p_lines: usize,
    p_hash: String,
}

fn recorded(local: &Local) -> BTreeMap<String, Recorded> {
    let mut out: BTreeMap<String, Recorded> = BTreeMap::new();
    for line in record(local, RECORDED)
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let cols: Vec<&str> = line.split('\t').collect();
        assert!(
            !matches!(
                local.kind_of(cols[1]),
                Some(
                    dump_folder_local::Kind::OpensUnrecorded
                        | dump_folder_local::Kind::Memory64Unrecorded
                )
            ),
            "{}: unrecorded folders must not acquire recordings from our own replay",
            cols[1]
        );
        let entry = out.entry(cols[1].to_string()).or_default();
        match cols[0] {
            "F" => entry.key = cols[3].to_string(),
            "D" => {
                entry
                    .rgn
                    .insert(cols[2].to_string(), cols[3].parse().unwrap());
            }
            "H" => {
                entry.p_lines = cols[2].parse().unwrap();
                entry.p_hash = cols[3].to_string();
            }
            other => panic!("an unknown line {other}"),
        }
    }
    out
}

fn sha256_hex(text: &str) -> String {
    fixture::sha256_hex(text.as_bytes())
}

/// VectRE's `P` lines of `folder` from its full TSV, when it is in the
/// records directory. VectRE recorded absolute paths under the same root.
fn full_tsv_lines(local: &Local, folder: &str) -> Option<Vec<String>> {
    let text = std::fs::read_to_string(local.record(FULL_TSV)).ok()?;
    let prefix = format!("P\t{}\\{folder}\t", local.root.display());
    Some(
        text.lines()
            .filter_map(|l| l.strip_prefix(&prefix))
            .map(str::to_string)
            .collect(),
    )
}

fn open(root: &Path, folder: &str) -> (DumpFolder, ProcessSnapshot) {
    let loaded = DumpFolder::load(&root.join(folder), &ReadOptions::new())
        .unwrap_or_else(|e| panic!("{folder}: {e}"));
    let again = DumpFolder::load(&root.join(folder), &ReadOptions::new()).unwrap();
    let snapshot = again
        .into_snapshot(&DiskImageOptions::searching().nt_symbol_path(false))
        .unwrap_or_else(|e| panic!("{folder}: {e}"));
    (loaded, snapshot)
}

/// V1 parity and the refusal mapping, on every recorded folder.
#[test]
fn v1_keys_and_vectres_entries_are_vectres_on_every_folder() {
    let Some(local) = corpus() else { return };
    let root = &local.root;
    let recorded = recorded(&local);
    let listed = local.of(dump_folder_local::Kind::Opens).len()
        + local.of(dump_folder_local::Kind::Kernel).len();
    assert_eq!(
        recorded.len(),
        listed,
        "the recording covers every folder the taxonomy lists with a manifest"
    );
    let mut wrong = Vec::new();
    let mut matched = 0;
    for (folder, theirs) in &recorded {
        if let Some(code) = theirs.key.strip_prefix("refused:") {
            let ours = DumpFolder::load(&root.join(folder), &ReadOptions::new());
            let want = match code {
                "RGN0004" => "PE0281",
                other => panic!("{folder}: no rule for VectRE's refusal {other}"),
            };
            match ours {
                Err(refusal) if refusal.code() == want => matched += 1,
                Err(refusal) => wrong.push(format!("{folder}: VectRE {code}, ours {refusal}")),
                Ok(_) => wrong.push(format!("{folder}: VectRE {code}, ours opened")),
            }
            continue;
        }
        let (loaded, snapshot) = open(root, folder);
        let (lines, rgn, _) = snapshot.legacy_plan_for_oracle().unwrap().unwrap();
        let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
        if lines.len() != theirs.p_lines || sha256_hex(&text) != theirs.p_hash {
            let mut why = format!(
                "{folder}: our replay of VectRE's plan has {} entries hashing {}, VectRE recorded {} hashing {}",
                lines.len(),
                sha256_hex(&text),
                theirs.p_lines,
                theirs.p_hash
            );
            if let Some(full) = full_tsv_lines(&local, folder) {
                let first = lines
                    .iter()
                    .zip(&full)
                    .position(|(a, b)| a != b)
                    .unwrap_or(lines.len().min(full.len()));
                why += &format!(
                    "; first difference at line {first}: ours {:?}, VectRE's {:?}",
                    lines.get(first),
                    full.get(first)
                );
            }
            wrong.push(why);
        }
        let v1 = snapshot
            .key_with(SnapshotKeyVersion::V1, &ReadOptions::new())
            .unwrap()
            .unwrap();
        if v1.hex() != theirs.key {
            wrong.push(format!(
                "{folder}: V1 key {}, VectRE's {}",
                v1.hex(),
                theirs.key
            ));
        } else {
            matched += 1;
        }
        let rgn: BTreeMap<String, u64> = rgn.into_iter().collect();
        if let Some(reason) = rgn_difference(&rgn, &theirs.rgn, loaded.diagnostics()) {
            wrong.push(format!("{folder}: {reason}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert_eq!(matched, listed);
    assert!(matched >= 23, "{matched} folders matched (floor 23)");
}

// ---------------------------------------------------------------------------
// The RGN → PE table (HANDOFF section 1, "Opening a dumper folder")
// ---------------------------------------------------------------------------

/// Keep the reference comparison exact. If its file-read count changed, include
/// the loader's already bounded file findings: a count or hash alone cannot
/// distinguish an absent input from a denied read. These are context, not an
/// alternative source of expected counts, and require no additional filesystem I/O.
fn rgn_difference(
    observed: &BTreeMap<String, u64>,
    expected: &BTreeMap<String, u64>,
    diagnostics: &rdex::Diagnostics,
) -> Option<String> {
    use std::fmt::Write as _;
    if observed == expected {
        return None;
    }
    let mut reason = format!("replayed RGN {observed:?}, VectRE's {expected:?}");
    if observed.get("RGN0011") != expected.get("RGN0011") {
        for entry in diagnostics.by_code(rdex::diagnostics::DUMP_FOLDER_FILE_UNUSABLE) {
            write!(reason, "; loader {}: {}", entry.code, entry.message).unwrap();
        }
    }
    Some(reason)
}

#[test]
fn file_read_context_explains_a_mismatch_but_never_changes_the_verdict() {
    let empty = BTreeMap::new();
    let reads = BTreeMap::from([("RGN0011".to_string(), 1)]);
    let other = BTreeMap::from([("RGN0012".to_string(), 1)]);
    let mut diagnostics = rdex::Diagnostics::new();
    diagnostics.push(rdex::diagnostics::Refusal::degraded(
        "dump folder",
        "fixture input unavailable",
        rdex::diagnostics::DUMP_FOLDER_FILE_UNUSABLE,
    ));
    assert!(rgn_difference(&reads, &reads, &diagnostics).is_none());
    let read = rgn_difference(&reads, &empty, &diagnostics).unwrap();
    assert!(
        read.contains("loader PE0282: fixture input unavailable"),
        "{read}"
    );
    assert!(
        !rgn_difference(&other, &empty, &diagnostics)
            .unwrap()
            .contains("loader")
    );
    assert!(rgn_difference(&reads, &empty, &rdex::Diagnostics::new()).is_some());
}

/// How many one aggregated finding of `code` counted, over every entry
/// whose message holds `reason` (the count is the first ` (N: ` or ` (N)`
/// after the reason).
fn counted(diagnostics: &rdex::Diagnostics, code: &str, reason: &str) -> u64 {
    diagnostics
        .by_code(code)
        .iter()
        .filter(|r| r.message.contains(reason))
        .filter_map(|r| {
            let d = &r.message;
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

/// What a `D` line's count is to ours.
enum Rule {
    /// Ours counts the same.
    Equal(u64),
    /// Ours changed it, by the rule named: ours is this.
    Changed(&'static str, u64),
}

/// The table's rule for `code` in a folder of `schema`, and our count.
fn rule(
    code: &str,
    schema: u32,
    d: &rdex::Diagnostics,
    manifest: &serde_json::Value,
) -> Option<Rule> {
    use Rule::{Changed, Equal};
    Some(match code {
        "RGN0010" | "RGN0011" => Equal(
            counted(d, "PE0282", "a module's file is not used")
                + counted(d, "PE0282", "a region's file is not used"),
        ),
        // Every length that differs, whichever rule decided it (task R42: a
        // module's header can make it a note).
        "RGN0012" => Equal(
            counted(d, "PE0283", "differs from its declared size")
                + counted(d, "PE0282", "file is empty"),
        ),
        "RGN0013" if schema == 1 => Equal(counted(d, "PE0284", "no PE header")),
        "RGN0014" => Changed(
            "replaced: a header ImageBase other than the load base is a fixed-base module's (E12); ours checks the MEM_IMAGE row at the base",
            counted(d, "PE0284", "without its MEM_IMAGE row"),
        ),
        "RGN0016" if schema == 1 => Equal(
            counted(d, "PE0284", "past the snapshot's address width")
                + counted(
                    d,
                    "PE0284",
                    "64-bit world, which this snapshot does not hold",
                ),
        ),
        "RGN0016" => Changed(
            "changed: the 64-bit world of a WoW64 folder is in the snapshot (O6), not past its width",
            counted(d, "PE0284", "past the snapshot's address width"),
        ),
        "RGN0017" if schema == 1 => Equal(counted(d, "PE0287", "a module the dumper skipped")),
        "RGN0017" => {
            let partial = manifest["modules"]
                .as_array()
                .map_or(0, |m| m.iter().filter(|m| m["status"] == "partial").count())
                as u64;
            Changed(
                "changed: a v2 module of status partial is mapped, its capture_holes Absent (VectRE skips it); ours counts the dumper's skipped modules",
                counted(d, "PE0287", "a module the dumper skipped") + partial,
            )
        }
        "RGN0018" => Changed(
            "dropped as a finding: a listed, uncaptured row is served by its origin (NotCaptured, Reserved, Free); ours counts the committed ones by skip_reason in PE0287",
            counted(
                d,
                "PE0287",
                "committed rows the dumper listed and did not capture",
            ),
        ),
        "RGN0020" => Changed(
            "replaced: the appendix is off the address space, so only original extents can overlap (the later by base, then name, dropped)",
            counted(d, "PE0285", "the later is dropped"),
        ),
        "RGN0021" => Changed(
            "replaced: no appendix in the space, so a region under one is served; a region over a module's original extent keeps the module's bytes",
            counted(d, "PE0285", "earlier one's bytes are kept"),
        ),
        "RGN0023" if schema == 1 => Equal(counted(d, "PE0284", "unknown protection is read as R")),
        "RGN0023" => Changed(
            "changed: v2's raw `protect` decides; PAGE_NOACCESS (0x01), spelled NONE, is known (no rights; the R floor where a file holds bytes)",
            counted(d, "PE0284", "unknown protection is read as R"),
        ),
        "RGN0024" => Equal(counted(d, "PE0282", "non-resident bytes")),
        "RGN0026" => Changed(
            "replaced: a module's world is a fact (SnapshotModule::world); only a manifest bitness against the header is a finding",
            counted(d, "PE0284", "disagrees with its header's Machine"),
        ),
        "RGN0027" => Equal(counted(d, "PE0287", "dump_status is not ok")),
        "RGN0028" => Equal(counted(d, "PE0287", "not suspended")),
        "RGN0038" => Changed(
            "dropped from rdex: an analysis policy; the facts are the region's kind and permissions",
            0,
        ),
        _ => return None,
    })
}

/// Every `D` line under the table: an equal count, or a named change with
/// our count; a code with no rule, or an unequal count under `Equal`, is
/// red. The table is printed (the report's RGN → PE section).
#[test]
fn every_rgn_count_is_ours_or_a_named_change() {
    let Some(local) = corpus() else { return };
    let root = &local.root;
    let mut wrong = Vec::new();
    let mut lines = Vec::new();
    for (folder, theirs) in recorded(&local) {
        if theirs.key.starts_with("refused:") {
            continue;
        }
        let loaded = DumpFolder::load(&root.join(&folder), &ReadOptions::new()).unwrap();
        let schema = loaded.passport().schema_version;
        let manifest: serde_json::Value = serde_json::from_slice(
            &std::fs::read(root.join(&folder).join("dump_manifest.json")).unwrap(),
        )
        .unwrap();
        for (code, count) in &theirs.rgn {
            match rule(code, schema, loaded.diagnostics(), &manifest) {
                None => wrong.push(format!("{folder}: {code} ({count}) has no rule")),
                Some(Rule::Equal(ours)) if ours != *count => wrong.push(format!(
                    "{folder}: {code}: VectRE {count}, ours {ours}, and the rule says equal"
                )),
                Some(Rule::Equal(ours)) => {
                    lines.push(format!("{folder}\t{code}\t{count}\tequal\t{ours}"))
                }
                Some(Rule::Changed(why, ours)) => {
                    lines.push(format!("{folder}\t{code}\t{count}\t{why}\t{ours}"))
                }
            }
        }
    }
    println!("{}", lines.join("\n"));
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert!(lines.len() >= 90, "{} D lines checked", lines.len());
}

// ---------------------------------------------------------------------------
// V2 keys and their declared differences from V1
// ---------------------------------------------------------------------------

/// Why a file is a member of one version's key and not the other's.
fn member_reason(
    file: &Path,
    base: u64,
    ours_only: bool,
    manifest: &serde_json::Value,
    regions_manifest: Option<&serde_json::Value>,
    snapshot: &ProcessSnapshot,
) -> Option<&'static str> {
    let name = file.file_name()?.to_string_lossy().to_ascii_lowercase();
    let rows = manifest["regions"].as_array().cloned().unwrap_or_default();
    let segment = rows.iter().any(|r| {
        r["capture_segments"].as_array().is_some_and(|s| {
            s.iter().any(|seg| {
                seg["file"]
                    .as_str()
                    .is_some_and(|f| f.to_ascii_lowercase().ends_with(&name))
            })
        })
    });
    if ours_only && segment {
        return Some("a capture_segments file (VectRE's plan has no segment)");
    }
    if ours_only && base >= 1 << 32 && snapshot.module_at(base).is_none() {
        return Some("a region of the 64-bit world above 4 GiB (O6; VectRE's OutOfSpace)");
    }
    if let Some(module) = snapshot.module_at(base) {
        if ours_only && module.world == Some(rdex::teb_worlds::TebWidth::Bits64) && base >= 1 << 32
        {
            return Some("a 64-bit-world module above 4 GiB (O6; VectRE's OutOfSpace)");
        }
        let status = manifest["modules"].as_array().and_then(|m| {
            m.iter()
                .find(|m| {
                    m["base"]
                        .as_str()
                        .and_then(|b| u64::from_str_radix(b.trim_start_matches("0x"), 16).ok())
                        == Some(base)
                })
                .and_then(|m| m["status"].as_str())
        });
        if ours_only && status == Some("partial") {
            return Some(
                "a v2 module of status partial (VectRE skips it; ours maps it, holes Absent)",
            );
        }
    }
    let v1_rows = regions_manifest
        .and_then(|r| r["regions"].as_array().cloned())
        .unwrap_or_default();
    let v1_row = v1_rows.iter().find(|r| {
        r["file"]
            .as_str()
            .is_some_and(|f| f.to_ascii_lowercase() == name)
    });
    if let Some(row) = v1_row {
        if !ours_only && row["non_resident_bytes"].as_u64().unwrap_or(0) > 0 {
            return Some(
                "a v1 region with non-resident bytes at unknown positions (VectRE serves it; ours drops it)",
            );
        }
        if ours_only {
            return Some(
                "a v1 region VectRE's plan maps no byte of: its appendix of a module covers it (E6)",
            );
        }
    }
    None
}

/// Our V2 key on every folder, pinned; every member that differs from
/// V1's has a declared reason.
#[test]
fn v2_keys_are_pinned_and_differ_from_v1_only_by_declared_reasons() {
    let Some(local) = corpus() else { return };
    let root = &local.root;
    let bless = std::env::var("RDEX_DUMP_FOLDER_V2_BLESS").as_deref() == Ok("1");
    let pins = if bless && !local.record(V2_KEYS).is_file() {
        String::new()
    } else {
        record(&local, V2_KEYS)
    };
    let pinned: BTreeMap<String, (String, String)> = pins
        .lines()
        .filter(|l| l.starts_with("V2\t"))
        .map(|l| {
            let cols: Vec<&str> = l.split('\t').collect();
            (
                cols[1].to_string(),
                (cols[2].to_string(), cols.get(4).unwrap_or(&"").to_string()),
            )
        })
        .collect();
    let mut out = vec![
        "# Our V2 keys of the dump folder corpus (task ARCH-AUDIT-2a2): pinned by rdex/tests/dump_folder_parity.rs, regenerated with RDEX_DUMP_FOLDER_V2_BLESS=1.".to_string(),
        "# V2 <folder> <key hex> <files> <reasons the members differ from V1's, with counts>".to_string(),
    ];
    let mut wrong = Vec::new();
    for (folder, theirs) in recorded(&local) {
        if theirs.key.starts_with("refused:") {
            continue;
        }
        let (_, snapshot) = open(root, &folder);
        let manifest: serde_json::Value = serde_json::from_slice(
            &std::fs::read(root.join(&folder).join("dump_manifest.json")).unwrap(),
        )
        .unwrap();
        let regions_manifest: Option<serde_json::Value> =
            std::fs::read(root.join(&folder).join("regions_manifest.json"))
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok());
        let v2 = snapshot.key(&ReadOptions::new()).unwrap().unwrap();
        let ours: Vec<(u64, u64, PathBuf)> = snapshot.key_members_for_oracle().unwrap();
        let (lines, _, _) = snapshot.legacy_plan_for_oracle().unwrap().unwrap();
        let theirs_members: Vec<(u64, u64, PathBuf)> = lines
            .iter()
            .filter_map(|l| {
                let c: Vec<&str> = l.split('\t').collect();
                let base = u64::from_str_radix(c[1].trim_start_matches("0x"), 16).ok()?;
                let mapped: u64 = c[4].parse().ok()?;
                (c[0] == "module" || (mapped > 0 && c[3] != "-"))
                    .then(|| (base, c[2].parse().unwrap(), root.join(&folder).join(c[3])))
            })
            .collect();
        let norm = |p: &Path| p.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
        let key_of = |m: &(u64, u64, PathBuf)| (m.0, m.1, norm(&m.2));
        let ours_set: std::collections::BTreeSet<_> = ours.iter().map(key_of).collect();
        let theirs_set: std::collections::BTreeSet<_> = theirs_members.iter().map(key_of).collect();
        let mut reasons: BTreeMap<&'static str, usize> = BTreeMap::new();
        for (only, set, other) in [
            (true, &ours_set, &theirs_set),
            (false, &theirs_set, &ours_set),
        ] {
            for (base, size, path) in set.difference(other) {
                match member_reason(Path::new(path), *base, only, &manifest, regions_manifest.as_ref(), &snapshot) {
                    Some(reason) => *reasons.entry(reason).or_default() += 1,
                    None => wrong.push(format!(
                        "{folder}: {} has {path} at {base:#x}+{size:#x} and the other does not, for no declared reason",
                        if only { "ours" } else { "VectRE's" }
                    )),
                }
            }
        }
        // (Review m2: a check that V2 "differs from V1 with no member
        // difference" stood here; it compared two counts of the same list
        // and could not fire. The member comparison above is the check:
        // every member V2 has and V1 lacks, or the reverse, has its row.)
        let said: Vec<String> = reasons.iter().map(|(r, n)| format!("{r} x{n}")).collect();
        out.push(format!(
            "V2\t{folder}\t{}\t{}\t{}",
            v2.hex(),
            v2.files,
            said.join("; ")
        ));
        match pinned.get(&folder) {
            Some((hex, _)) if *hex == v2.hex() => {}
            Some((hex, _)) if !bless => {
                wrong.push(format!("{folder}: V2 {} pinned {hex}", v2.hex()))
            }
            None if !bless => wrong.push(format!("{folder}: no V2 pin")),
            _ => {}
        }
    }
    if bless {
        std::fs::write(local.record(V2_KEYS), out.join("\n") + "\n").unwrap();
    }
    println!("{}", out.join("\n"));
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert_eq!(
        out.len(),
        2 + local.of(dump_folder_local::Kind::Opens).len()
    );
}

// ---------------------------------------------------------------------------
// Pieces
// ---------------------------------------------------------------------------

/// Every byte VectRE's plan maps is ours from the same file at the same
/// offset, or lies in a declared difference; every byte we map below the
/// 32-bit world's end that VectRE does not is one too. On every WoW64 v2
/// folder the 32-bit world is `memory_in(Bits32, ..)`: sampled byte for
/// byte against the files, and its modules against VectRE's.
/// The passport's captured file of the module at `base`, if it has one.
fn module_file_base_any(loaded: &DumpFolder, base: u64) -> Option<PathBuf> {
    loaded
        .passport()
        .modules
        .iter()
        .find(|m| m.base == base)
        .and_then(|m| m.captured_file.clone())
}

/// Every byte of `[s, e)` read through `world` against `path` from
/// `offset`, a MiB at a time: the bytes compared, or the first difference.
fn same_bytes(
    world: &rdex::process_snapshot::SnapshotMemory,
    path: &Path,
    s: u64,
    e: u64,
    offset: u64,
) -> Result<u64, String> {
    use remu64::memory::MemoryTrait;
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(path).map_err(|err| format!("{}: {err}", path.display()))?;
    file.seek(SeekFrom::Start(offset))
        .map_err(|err| format!("{}: {err}", path.display()))?;
    let (mut ours, mut theirs) = (vec![0u8; 1 << 20], vec![0u8; 1 << 20]);
    let mut at = s;
    while at < e {
        let n = ((e - at) as usize).min(ours.len());
        world
            .read(at, &mut ours[..n])
            .map_err(|err| format!("{at:#x}: {err}"))?;
        file.read_exact(&mut theirs[..n])
            .map_err(|err| format!("{}+{:#x}: {err}", path.display(), offset + (at - s)))?;
        // The whole block first: byte by byte is slow in an unoptimised build.
        if ours[..n] != theirs[..n]
            && let Some(i) = ours[..n].iter().zip(&theirs[..n]).position(|(x, y)| x != y)
        {
            return Err(format!("the first difference is at {:#x}", at + i as u64));
        }
        at += n as u64;
    }
    Ok(e - s)
}

/// `bits32` (a `memory_in(Bits32, set)`) has `all`'s (`memory(set)`)
/// stretches over `[0, 4 GiB)`, each clipped to 4 GiB, and is `Absent` to
/// the top from 4 GiB on. Reads no byte.
fn same_stretches_below_4_gib(
    all: &rdex::process_snapshot::SnapshotMemory,
    bits32: &rdex::process_snapshot::SnapshotMemory,
) -> Result<(), String> {
    use remu64::memory::{MemoryTrait, Stretch};
    const TOP: u64 = 1 << 32;
    let clip = |s: Stretch| -> Result<Stretch, String> {
        Ok(match s {
            Stretch::Absent { end } => Stretch::Absent { end: end.min(TOP) },
            Stretch::Zero { end } => Stretch::Zero { end: end.min(TOP) },
            Stretch::Held { end } => Stretch::Held { end: end.min(TOP) },
            other => return Err(format!("a stretch the walk cannot advance over: {other:?}")),
        })
    };
    let mut at = 0u64;
    while at < TOP {
        let (a, b) = (clip(all.stretch_at(at))?, clip(bits32.stretch_at(at))?);
        if a != b {
            return Err(format!(
                "at {at:#x}: memory() {a:?}, memory_in(Bits32) {b:?}"
            ));
        }
        let (Stretch::Absent { end } | Stretch::Zero { end } | Stretch::Held { end }) = a else {
            unreachable!("clip answers the three kinds")
        };
        if end <= at {
            return Err(format!(
                "at {at:#x}: a stretch that does not advance: {a:?}"
            ));
        }
        at = end;
    }
    match bits32.stretch_at(TOP) {
        Stretch::Absent { end: u64::MAX } => Ok(()),
        other => Err(format!(
            "memory_in(Bits32) at 4 GiB is {other:?}, not Absent to the top"
        )),
    }
}

#[test]
fn every_byte_vectre_maps_is_ours_or_a_declared_difference() {
    let Some(local) = corpus() else { return };
    let root = &local.root;
    let mut wrong = Vec::new();
    let mut table: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut modules_table: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut compared = 0u64;
    let mut bits32_compared = 0u64;
    let mut wow64_folders = 0u32;
    for (folder, theirs) in recorded(&local) {
        if theirs.key.starts_with("refused:") {
            continue;
        }
        let (loaded, snapshot) = open(root, &folder);
        let ours = loaded.pieces_for_oracle();
        let (_, _, legacy) = snapshot.legacy_plan_for_oracle().unwrap().unwrap();
        let manifest: serde_json::Value = serde_json::from_slice(
            &std::fs::read(root.join(&folder).join("dump_manifest.json")).unwrap(),
        )
        .unwrap();
        let wide = loaded.passport().process.bitness == 64;
        let end = if wide { u64::MAX } else { 1u64 << 32 };
        let norm = |p: &Path| p.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
        let module_of = |addr: u64| {
            snapshot
                .modules()
                .iter()
                .find(|m| m.base <= addr && addr < m.base + m.size)
        };
        let module_file_base = |file: &str| -> Option<u64> {
            loaded
                .passport()
                .modules
                .iter()
                .find(|m| m.captured_file.as_deref().is_some_and(|p| norm(p) == file))
                .map(|m| m.base)
        };
        // Theirs, against ours.
        let covered = |pieces: &[(u64, u64, PathBuf, u64)],
                       b: u64,
                       l: u64,
                       f: &str,
                       o: u64|
         -> Vec<(u64, u64)> {
            let first = pieces.partition_point(|p| p.0 + p.1 <= b);
            let mut out = Vec::new();
            for p in &pieces[first..] {
                if p.0 >= b + l {
                    break;
                }
                let (s, e) = (p.0.max(b), (p.0 + p.1).min(b + l));
                if s < e && norm(&p.2) == f && p.3 + (s - p.0) == o + (s - b) {
                    out.push((s, e));
                }
            }
            out
        };
        let gaps = |b: u64, l: u64, have: &[(u64, u64)]| -> Vec<(u64, u64)> {
            let mut out = Vec::new();
            let mut at = b;
            for &(s, e) in have {
                if s > at {
                    out.push((at, s));
                }
                at = at.max(e);
            }
            if at < b + l {
                out.push((at, b + l));
            }
            out
        };
        // The v2 modules' capture_holes, absolute and sorted.
        let mut holes: Vec<(u64, u64)> = manifest["modules"]
            .as_array()
            .map(|m| {
                m.iter()
                    .flat_map(|m| {
                        let base = m["base"]
                            .as_str()
                            .and_then(|b| u64::from_str_radix(b.trim_start_matches("0x"), 16).ok())
                            .unwrap_or(0);
                        m["capture_holes"]
                            .as_array()
                            .cloned()
                            .unwrap_or_default()
                            .into_iter()
                            .filter_map(move |h| {
                                let o = h["offset"].as_u64()?;
                                Some((base + o, base + o + h["size"].as_u64()?))
                            })
                    })
                    .collect()
            })
            .unwrap_or_default();
        holes.sort_unstable();
        // The v1 module entries whose declared `bytes` are fewer than their
        // file's length.
        let short_entries: Vec<(String, u64)> = std::iter::once(manifest["main"].clone())
            .chain(manifest["sidecars"].as_array().cloned().unwrap_or_default())
            .filter(|_| loaded.passport().schema_version == 1)
            .filter_map(|e| {
                let file = e["file"].as_str()?.to_ascii_lowercase();
                let bytes = e["bytes"].as_u64()?;
                let len = std::fs::metadata(root.join(&folder).join(&file))
                    .ok()?
                    .len();
                (bytes < len).then_some((file, bytes))
            })
            .collect();
        // The v1 region files with non-resident bytes.
        let non_resident: Vec<String> =
            std::fs::read(root.join(&folder).join("regions_manifest.json"))
                .ok()
                .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
                .and_then(|r| r["regions"].as_array().cloned())
                .unwrap_or_default()
                .into_iter()
                .filter(|r| r["non_resident_bytes"].as_u64().unwrap_or(0) > 0)
                .filter_map(|r| r["file"].as_str().map(|f| f.to_ascii_lowercase()))
                .collect();
        let in_holes = |s: u64, e: u64| {
            let i = holes.partition_point(|h| h.1 <= s);
            holes.get(i).is_some_and(|h| h.0 <= s && e <= h.1)
        };
        for (b, l, f, o) in &legacy {
            let f = norm(f);
            let have = covered(&ours, *b, *l, &f, *o);
            compared += have.iter().map(|(s, e)| e - s).sum::<u64>();
            for (s, e) in gaps(*b, *l, &have) {
                let reason = match (module_file_base(&f), module_of(s)) {
                    (Some(base), _)
                        if s >= base + snapshot.module_at(base).map_or(0, |m| m.size) =>
                    {
                        "VectRE maps a v1 module's appendix past its original SizeOfImage; ours keeps it off the space"
                    }
                    (Some(_), Some(_)) if in_holes(s, e) => {
                        "VectRE maps a v2 module's capture_holes (the dumper's filler); ours leaves them Absent"
                    }
                    (Some(base), Some(_))
                        if short_entries.iter().any(|(file, bytes)| {
                            f.ends_with(file.as_str()) && s >= base + bytes
                        }) =>
                    {
                        "VectRE maps a v1 module file past the bytes its first entry declares; the shorter governs ours (PE0283, no header witness: task R42)"
                    }
                    (None, _) if non_resident.iter().any(|n| f.ends_with(n.as_str())) => {
                        "VectRE serves a v1 region with non-resident bytes; ours drops it"
                    }
                    _ => "",
                };
                if reason.is_empty() {
                    wrong.push(format!(
                        "{folder}: VectRE maps [{s:#x}, {e:#x}) of {f}, ours does not"
                    ));
                } else {
                    *table.entry(reason).or_default() += e - s;
                }
            }
            // A4, byte for byte (fix round 1, review I5): every byte of
            // every span both plans map below 4 GiB reads through
            // `memory_in(Bits32)` as VectRE's file holds it at VectRE's
            // offset, not a 64-byte sample.
            if !wide && snapshot.worlds() == rdex::process_snapshot::ProcessWorlds::Wow64Both {
                let world = snapshot.memory_in(
                    rdex::teb_worlds::TebWidth::Bits32,
                    rdex::origin::OriginSet::CURRENT,
                );
                let path = root.join(&folder).join(&f);
                for &(s, e) in have.iter().filter(|&&(s, _)| s < 1 << 32) {
                    match same_bytes(&world, &path, s, e.min(1 << 32), o + (s - b)) {
                        Ok(n) => bits32_compared += n,
                        Err(why) => wrong.push(format!(
                            "{folder}: memory_in(Bits32) [{s:#x}, {e:#x}) is not {f}'s bytes: {why}"
                        )),
                    }
                }
            }
        }
        // Ours, against theirs.
        let segment_files: Vec<String> = manifest["regions"]
            .as_array()
            .map(|rows| {
                rows.iter()
                    .flat_map(|r| {
                        r["capture_segments"]
                            .as_array()
                            .cloned()
                            .unwrap_or_default()
                    })
                    .filter_map(|s| s["file"].as_str().map(|f| f.to_ascii_lowercase()))
                    .collect()
            })
            .unwrap_or_default();
        let partial: Vec<u64> = manifest["modules"]
            .as_array()
            .map(|m| {
                m.iter()
                    .filter(|m| m["status"] == "partial")
                    .filter_map(|m| {
                        u64::from_str_radix(m["base"].as_str()?.trim_start_matches("0x"), 16).ok()
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut legacy_sorted = legacy.clone();
        legacy_sorted.sort_by_key(|p| p.0);
        for (b, l, f, o) in &ours {
            if *b >= end {
                continue;
            }
            let f = norm(f);
            let have = covered(&legacy_sorted, *b, *l, &f, *o);
            for (s, e) in gaps(*b, *l, &have) {
                let reason = if segment_files.iter().any(|seg| f.ends_with(seg)) {
                    "ours maps a capture_segments file; VectRE's plan has no segment"
                } else if module_of(s).is_some_and(|m| partial.contains(&m.base)) {
                    "ours maps a v2 module of status partial; VectRE skips it"
                } else if module_of(s).is_none() && loaded.passport().schema_version == 1 {
                    "ours maps a v1 region VectRE cut under a module's appendix (E6)"
                } else {
                    ""
                };
                if reason.is_empty() {
                    wrong.push(format!(
                        "{folder}: ours maps [{s:#x}, {e:#x}) of {f}, VectRE does not"
                    ));
                } else {
                    *table.entry(reason).or_default() += e - s;
                }
            }
        }
        if snapshot.worlds() == rdex::process_snapshot::ProcessWorlds::Wow64Both {
            use rdex::origin::OriginSet;
            use rdex::teb_worlds::TebWidth;
            // Both directions (review I5): every module VectRE maps is in
            // modules_in(Bits32) unless it is a 64-bit PE, and every module
            // of modules_in(Bits32) is VectRE's or a declared row (a
            // `partial` v2 module VectRE skips, or one without a file:
            // skipped with a base, listed with no bytes).
            let ours32: Vec<u64> = snapshot
                .modules_in(TebWidth::Bits32)
                .map(|m| m.base)
                .collect();
            let theirs: Vec<u64> = legacy
                .iter()
                .filter(|p| module_file_base(&norm(&p.2)) == Some(p.0))
                .map(|p| p.0)
                .collect();
            for (b, _, f, _) in legacy
                .iter()
                .filter(|p| module_file_base(&norm(&p.2)) == Some(p.0))
            {
                if !ours32.contains(b)
                    && !snapshot
                        .module_at(*b)
                        .is_some_and(|m| m.world == Some(TebWidth::Bits64))
                {
                    wrong.push(format!(
                        "{folder}: VectRE's module {} at {b:#x} is not in modules_in(Bits32)",
                        f.display()
                    ));
                }
            }
            for module in snapshot.modules_in(TebWidth::Bits32) {
                let declared = if theirs.contains(&module.base) {
                    None
                } else if partial.contains(&module.base) {
                    Some("a v2 module of status partial (VectRE skips it)")
                } else if module_file_base_any(&loaded, module.base).is_none() {
                    Some("a module without a captured file (VectRE drops it)")
                } else {
                    None
                };
                match declared {
                    Some(reason) => *modules_table.entry(reason).or_default() += 1,
                    None if theirs.contains(&module.base) => {}
                    None => wrong.push(format!(
                        "{folder}: modules_in(Bits32) holds {} at {:#x}, which VectRE does not map and no row declares",
                        module.name, module.base
                    )),
                }
            }
            // Every preset: `memory_in(Bits32)` has `memory()`'s stretches
            // below 4 GiB, and nothing from 4 GiB on (reads no byte).
            for set in [
                OriginSet::CURRENT,
                OriginSet::IMAGE_STATIC,
                OriginSet::IMAGE,
            ] {
                if let Err(why) = same_stretches_below_4_gib(
                    &snapshot.memory(set),
                    &snapshot.memory_in(TebWidth::Bits32, set),
                ) {
                    wrong.push(format!("{folder}: {set:?}: {why}"));
                }
            }
            wow64_folders += 1;
        }
    }
    for (reason, count) in &modules_table {
        println!("{count:>14} modules in modules_in(Bits32) VectRE does not map: {reason}");
    }
    println!("{bits32_compared} bytes read through memory_in(Bits32) equal to VectRE's files");
    assert!(
        wow64_folders >= 9 && bits32_compared > 1_000_000_000,
        "{wow64_folders} WoW64 folders and {bits32_compared} bytes compared through memory_in(Bits32): the pin compared too little"
    );
    for (reason, bytes) in &table {
        println!("{bytes:>14} bytes: {reason}");
    }
    println!("{compared} bytes mapped alike");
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
    assert!(compared > 20_000_000_000, "{compared} bytes compared");
}
