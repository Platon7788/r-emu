//! `read_pe_seh_targets` held to `dumpbin /unwindinfo` — wave 6 task 11b
//! (VectRE's `read_pe_seh_targets` request).
//!
//! # The reference
//!
//! `dumpbin /unwindinfo`, run on a copy of each image with its **PDB beside
//! it**, prints every `RUNTIME_FUNCTION`, the language handler of each one
//! that has one — named from the PDB (`__C_specific_handler`,
//! `__GSHandlerCheck_SEH`, `__CxxFrameHandler4`, a runtime's own) — and, for
//! the handlers it knows take a `SCOPE_TABLE_AMD64`, every scope record
//! (`Begin End Handler Target`). The PDB is the reference's, never the
//! reader's: `read_pe_seh_targets` is given the file alone, so its handler
//! kinds come from import thunks and exports, from the measured code shapes,
//! and — when neither knows a handler — from the data's structure.
//!
//! # What is held
//!
//! * **Handlers**: every function `dumpbin` gives a handler has that handler
//!   here, at the same `BeginAddress`, and every handler here is one
//!   `dumpbin` prints (cap 0 each way).
//! * **Scope tables**: every table `dumpbin` prints is read here, record for
//!   record, and no function has a table here that `dumpbin` does not print
//!   (cap 0 each way) — a C++ `FuncInfo` read as four "code addresses" would
//!   be the second.
//! * **The structural rule, both halves, with every name withheld**: every
//!   table `dumpbin` prints passes [`scope_structure_mismatch`] (no false
//!   negative, cap 0); and for every handler `dumpbin` names as something
//!   without a scope table (C++ EH, `__GSHandlerCheck`, a runtime's own),
//!   the data of its functions read as scope tables fails the test in at
//!   least one of them (no false positive, cap 0) — so the rule, applied to
//!   a nameless handler, would have read exactly the tables the names read.
//!
//! `dumpbin` knows the scope-table handlers by their exact names and prints
//! no table for their `_noexcept` builds (`__C_specific_handler_noexcept`,
//! `__GSHandlerCheck_SEH_noexcept`), which take the same data; the reader
//! recognises those by structure, and the oracle holds each such table to the
//! structural test and to the PDB's name being such a build (measured: 52,
//! every one of them).
//!
//! The corpus: the eight x64 `System32` DLLs of the function-map oracle
//! (PDBs from the local store), `seh.c` built by `cl.exe` x64 at `/Od`, `/O2`
//! and `/MT` (the static CRT's nameless `__C_specific_handler`, identified
//! by shape), `cxx_eh.cpp` (C++ handlers only), and `vectre.exe` when it is
//! on this host.
//!
//! # Host requirements
//!
//! Windows on x86-64 with the MSVC toolset (`dumpbin.exe` is found beside
//! `cl.exe`). `RDEX_REQUIRE_SEH_ORACLE=1` turns every skip into a failure
//! naming this variable; `cargo xtask gate` sets it. The variable is
//! `seh_host_oracle.rs`'s too (the dispatcher's SEH oracle): one gate for the
//! two SEH oracles, as `RDEX_REQUIRE_APISET_ORACLE` is one for its two files.

mod cxx_fixture;

use std::sync::atomic::{AtomicUsize, Ordering};

/// The strict-mode variable this file answers to.
const REQUIRE_SEH_ORACLE: &str = "RDEX_REQUIRE_SEH_ORACLE";

static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

fn strict() -> bool {
    std::env::var(REQUIRE_SEH_ORACLE).as_deref() == Ok("1")
}

/// A skip: named in lenient mode, a failure under the strict variable.
fn skip_decision(reason: &str, strict: bool) {
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "{REQUIRE_SEH_ORACLE}=1 but {reason}; the comparisons that need it did not run, so this test verified nothing"
        );
    }
    eprintln!("skipping: {reason}");
}

#[allow(dead_code)]
fn skip(reason: &str) {
    skip_decision(reason, strict());
}

#[test]
fn strict_mode_panics_on_skip() {
    let before = ORACLE_SKIPPED.load(Ordering::Relaxed);
    let result = std::panic::catch_unwind(|| skip_decision("a test skip", true));
    assert!(result.is_err(), "strict mode must panic on a skip");
    assert!(ORACLE_SKIPPED.load(Ordering::Relaxed) > before);
}

#[test]
fn lenient_mode_skips_quietly() {
    skip_decision("a test skip", false);
}

/// The x64 `System32` DLLs the function-map oracle measures.
#[allow(dead_code)]
const REFERENCE_MODULES: &[&str] = &[
    "C:\\Windows\\System32\\ntdll.dll",
    "C:\\Windows\\System32\\kernelbase.dll",
    "C:\\Windows\\System32\\kernel32.dll",
    "C:\\Windows\\System32\\combase.dll",
    "C:\\Windows\\System32\\ucrtbase.dll",
    "C:\\Windows\\System32\\wintrust.dll",
    "C:\\Windows\\System32\\advapi32.dll",
    "C:\\Windows\\System32\\user32.dll",
];

/// Scope tables compared record for record with `dumpbin`, over the corpus
/// without `vectre.exe` (whose count moves with its builds).
///
/// (ntdll 244, kernelbase 176, kernel32 129, combase 119, ucrtbase 526,
/// wintrust 27, advapi32 187, user32 101, `seh.dll` 12 + 12 + 72, `cxx_eh`
/// 4.)
///
/// measured: 1609 on 2026-09-22 by cargo test -p rdex --test pe_seh_host_oracle -- --nocapture
#[allow(dead_code)]
const SCOPE_TABLES_COMPARED_FLOOR: usize = 1609;

/// Handler groups `dumpbin` names as a kind without a scope table, each
/// shown to fail the structural test — the no-false-positive half — over
/// the same corpus.
///
/// measured: 32 on 2026-09-22 by cargo test -p rdex --test pe_seh_host_oracle -- --nocapture
#[allow(dead_code)]
const NON_SCOPE_GROUPS_TESTED_FLOOR: usize = 32;

/// Scope tables this reader recognised by the handler's **code shape**
/// (no name in the file) — the `/MT` fixture's static CRT and `ucrtbase`'s.
///
/// (ntdll 51, kernelbase 33, kernel32 20, combase 11, ucrtbase 5, wintrust
/// 2, advapi32 23, user32 13 — each image's static `__GSHandlerCheck_SEH`
/// — `seh.dll` 2 + 2 and the `/MT` build's 72.)
///
/// measured: 234 on 2026-09-22 by cargo test -p rdex --test pe_seh_host_oracle -- --nocapture
#[allow(dead_code)]
const BY_SHAPE_FLOOR: usize = 234;

/// Scope tables this reader recognised by **structure** alone, each held to
/// the structural test and to the PDB's name for its handler being a
/// scope-table handler's `_noexcept` build — tables `dumpbin` itself does
/// not print (`ucrtbase`'s 45 functions under `__C_specific_handler_noexcept`
/// and one under `__GSHandlerCheck_SEH_noexcept`, the `/MT` fixture's 6).
///
/// measured: 52 on 2026-09-22 by cargo test -p rdex --test pe_seh_host_oracle -- --nocapture
#[allow(dead_code)]
const BY_STRUCTURE_FLOOR: usize = 52;

#[cfg(all(windows, target_arch = "x86_64"))]
mod oracle {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use rdex::pe_image::PeImage;

    /// `dumpbin.exe`, beside the `cl.exe` the fixtures use.
    pub(super) fn dumpbin()
    -> Result<(PathBuf, Vec<(std::ffi::OsString, std::ffi::OsString)>), String> {
        let tool = cc::windows_registry::find_tool("x86_64-pc-windows-msvc", "cl.exe")
            .ok_or("no MSVC toolset for x86_64-pc-windows-msvc (cl.exe not found)")?;
        let path = tool
            .path()
            .parent()
            .map(|dir| dir.join("dumpbin.exe"))
            .filter(|p| p.is_file())
            .ok_or_else(|| format!("no dumpbin.exe beside {}", tool.path().display()))?;
        let env = tool
            .env()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        Ok((path, env))
    }

    /// One function as `dumpbin /unwindinfo` prints it.
    #[derive(Debug, Default, Clone)]
    pub(super) struct Dumped {
        pub handler: Option<(u32, String)>,
        pub scopes: Option<Vec<[u32; 4]>>,
    }

    fn hex8(word: &str) -> Option<u32> {
        (word.len() == 8)
            .then(|| u32::from_str_radix(word, 16).ok())
            .flatten()
    }

    /// `dumpbin /unwindinfo <path>`, parsed: `BeginAddress` → what it
    /// prints for that function.
    pub(super) fn dump(
        dumpbin: &(PathBuf, Vec<(std::ffi::OsString, std::ffi::OsString)>),
        path: &Path,
    ) -> BTreeMap<u32, Dumped> {
        let mut command = Command::new(&dumpbin.0);
        for (key, value) in &dumpbin.1 {
            command.env(key, value);
        }
        let output = command
            .arg("/nologo")
            .arg("/unwindinfo")
            .arg(path)
            .output()
            .unwrap_or_else(|e| panic!("running {}: {e}", dumpbin.0.display()));
        assert!(
            output.status.success(),
            "dumpbin /unwindinfo {} failed: {}",
            path.display(),
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8_lossy(&output.stdout);
        let mut out: BTreeMap<u32, Dumped> = BTreeMap::new();
        let mut current: Option<u32> = None;
        let mut expecting_scopes = 0usize;
        for line in text.lines() {
            let words: Vec<&str> = line.split_whitespace().collect();
            // A function: `  <pdata> <begin> <end> <info> [name]`, two spaces in.
            if line.starts_with("  ")
                && !line.starts_with("   ")
                && words.len() >= 4
                && words[..4].iter().all(|w| hex8(w).is_some())
            {
                let begin = hex8(words[1]).unwrap();
                current = Some(begin);
                expecting_scopes = 0;
                out.entry(begin).or_default();
                continue;
            }
            let Some(begin) = current else {
                continue;
            };
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("Handler:") {
                let mut parts = rest.split_whitespace();
                if let Some(rva) = parts.next().and_then(hex8) {
                    let name = parts.collect::<Vec<_>>().join(" ");
                    out.entry(begin).or_default().handler = Some((rva, name));
                }
            } else if let Some(count) = trimmed.strip_prefix("Count of scope table entries:") {
                expecting_scopes = count.trim().parse().unwrap_or(0);
                out.entry(begin).or_default().scopes = Some(Vec::new());
            } else if expecting_scopes > 0
                && words.len() == 4
                && words.iter().all(|w| hex8(w).is_some())
            {
                let record = [
                    hex8(words[0]).unwrap(),
                    hex8(words[1]).unwrap(),
                    hex8(words[2]).unwrap(),
                    hex8(words[3]).unwrap(),
                ];
                if let Some(scopes) = out.entry(begin).or_default().scopes.as_mut() {
                    scopes.push(record);
                }
                expecting_scopes -= 1;
            }
        }
        out
    }

    /// The PDB `image`'s `RSDS` record names, in the local symbol store
    /// (`RDEX_SYMBOL_STORE`, `;`-separated roots, else `C:\Symbols`) — only
    /// one whose GUID and age are the image's.
    pub(super) fn store_pdb(image: &PeImage) -> Result<PathBuf, String> {
        use rdex::pe_debug::{DebugPayload, read_pe_debug_directory};
        let entries = read_pe_debug_directory(image).map_err(|e| format!("{e:#}"))?;
        let info = entries
            .iter()
            .find_map(|e| match &e.payload {
                DebugPayload::CodeView(info) => Some(info.clone()),
                _ => None,
            })
            .ok_or("the image has no RSDS record")?;
        let name = info
            .filename
            .rsplit(['\\', '/'])
            .next()
            .filter(|n| !n.is_empty())
            .ok_or("the RSDS record names no file")?
            .to_string();
        let g = info.guid;
        let word = |at: usize| u32::from_le_bytes([g[at], g[at + 1], g[at + 2], g[at + 3]]);
        let half = |at: usize| u16::from_le_bytes([g[at], g[at + 1]]);
        let key = format!(
            "{:08X}{:04X}{:04X}{}{:X}",
            word(0),
            half(4),
            half(6),
            g[8..]
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<String>(),
            info.age
        );
        let roots: Vec<PathBuf> = std::env::var("RDEX_SYMBOL_STORE")
            .map(|value| {
                value
                    .split(';')
                    .map(str::trim)
                    .filter(|root| !root.is_empty())
                    .map(PathBuf::from)
                    .collect()
            })
            .unwrap_or_else(|_| vec![PathBuf::from("C:\\Symbols")]);
        roots
            .iter()
            .map(|root| root.join(&name).join(&key).join(&name))
            .find(|path| path.is_file())
            .ok_or_else(|| format!("{name} ({key}) is not in the symbol store {roots:?}"))
    }

    /// A copy of `image_path` with `pdb` beside it under the test's scratch
    /// directory, so `dumpbin` finds the PDB the way a debugger would.
    pub(super) fn beside(label: &str, image_path: &Path, pdb: &Path) -> PathBuf {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("seh-oracle")
            .join(label.replace([' ', '/', '\\'], "_"));
        std::fs::create_dir_all(&dir).unwrap();
        let image = dir.join(image_path.file_name().unwrap());
        let copy = dir.join(pdb.file_name().unwrap());
        std::fs::copy(image_path, &image).unwrap();
        std::fs::copy(pdb, &copy).unwrap();
        image
    }
}

/// VectRE's release binary, as the function-map oracle finds it: optional,
/// another repository's build output.
#[allow(dead_code)]
fn vectre_exe() -> Option<std::path::PathBuf> {
    if let Ok(path) = std::env::var("RDEX_VECTRE_EXE") {
        return Some(std::path::PathBuf::from(path)).filter(|p| p.is_file());
    }
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .map(|dir| {
            dir.join("VectRE")
                .join("target")
                .join("release")
                .join("vectre.exe")
        })
        .find(|path| path.is_file())
}

/// Whether a handler the PDB names takes a `SCOPE_TABLE_AMD64`: a kind with
/// one, or its `_noexcept` build (the same data, a handler that terminates
/// rather than let an exception cross a `noexcept` boundary).
#[allow(dead_code)]
fn takes_a_scope_table(name: &str) -> bool {
    let stem = name.strip_suffix("_noexcept").unwrap_or(name);
    rdex::HandlerKind::from_name(stem).has_scope_table()
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn the_seh_reader_agrees_with_dumpbin_on_every_handler_and_scope_table() {
    use oracle::*;
    use rdex::pe_seh::{ScopeRecognition, read_pe_seh_targets, scope_structure_mismatch};
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::PathBuf;

    let dumpbin = match dumpbin() {
        Ok(found) => found,
        Err(why) => {
            skip(&why);
            return;
        }
    };
    // (label, the file dumpbin reads with its PDB beside it, counted in the
    // floors).
    let mut subjects: Vec<(String, PathBuf, bool)> = Vec::new();
    for path in REFERENCE_MODULES {
        let Ok(bytes) = std::fs::read(path) else {
            skip(&format!("{path} is not on this host"));
            continue;
        };
        let image = rdex::PeImage::load(&bytes).unwrap();
        match store_pdb(&image) {
            Ok(pdb) => {
                let label = path.rsplit('\\').next().unwrap().to_string();
                let copy = beside(&label, std::path::Path::new(path), &pdb);
                subjects.push((label, copy, true));
            }
            Err(why) => skip(&format!("{path} is not compared: {why}")),
        }
    }
    for (source, target, label) in [
        ("seh.c", cxx_fixture::Target::MSVC_X64, "seh.dll x64 /Od"),
        (
            "seh.c",
            cxx_fixture::Target::MSVC_X64.optimized(),
            "seh.dll x64 /O2",
        ),
        (
            "seh.c",
            cxx_fixture::Target::MSVC_X64.with_flags(&["/MT"], &[]),
            "seh.dll x64 /MT",
        ),
        (
            "cxx_eh.cpp",
            cxx_fixture::Target::MSVC_X64,
            "cxx_eh.dll x64 /Od",
        ),
    ] {
        match cxx_fixture::build(source, target) {
            Ok(built) => subjects.push((label.to_string(), built.dll.clone(), true)),
            Err(why) => why.require(REQUIRE_SEH_ORACLE),
        }
    }
    match vectre_exe() {
        Some(exe) if exe.with_extension("pdb").is_file() => {
            subjects.push(("vectre.exe".to_string(), exe, false));
        }
        _ => eprintln!("not compared: VectRE's release binary (with its PDB) is not on this host"),
    }

    let mut red: Vec<String> = Vec::new();
    let (mut tables_compared, mut groups_tested, mut by_shape, mut by_structure) =
        (0usize, 0usize, 0usize, 0usize);
    for (label, path, counted) in &subjects {
        let image = rdex::PeImage::load(&std::fs::read(path).unwrap()).unwrap();
        let dumped = dump(&dumpbin, path);
        let targets = read_pe_seh_targets(&image).unwrap();
        let ours: BTreeMap<u32, &rdex::SehFunction> =
            targets.functions.iter().map(|f| (f.begin, f)).collect();
        let (mut handlers_agree, mut tables_agree, mut undumped_tables) = (0usize, 0usize, 0usize);
        let mut recognised: BTreeMap<String, usize> = BTreeMap::new();
        let mut names_by_handler: BTreeMap<u32, BTreeSet<String>> = BTreeMap::new();
        for (begin, d) in &dumped {
            let Some((handler, name)) = &d.handler else {
                continue;
            };
            names_by_handler
                .entry(*handler)
                .or_default()
                .insert(name.clone());
            match ours.get(begin) {
                Some(f) if f.handler_rva == *handler => handlers_agree += 1,
                other => red.push(format!(
                    "{label}: dumpbin gives the function at {begin:#x} the handler {handler:#x} ({name}); this reader {:?}",
                    other.map(|f| f.handler_rva)
                )),
            }
            match (&d.scopes, ours.get(begin).and_then(|f| f.scope_table.as_ref())) {
                (Some(want), Some(have)) => {
                    let have: Vec<[u32; 4]> = have
                        .entries
                        .iter()
                        .map(|e| [e.begin, e.end, e.handler, e.jump_target])
                        .collect();
                    if *want == have {
                        tables_agree += 1;
                    } else {
                        red.push(format!(
                            "{label}: the scope table of {begin:#x} is {want:x?} to dumpbin and {have:x?} here"
                        ));
                    }
                    let f = ours[begin];
                    if let Some(why) =
                        scope_structure_mismatch(&image, &f.ranges(), f.scope_table.as_ref().unwrap())
                    {
                        red.push(format!(
                            "{label}: dumpbin's scope table of {begin:#x} ({name}) fails the structural test: {why}"
                        ));
                    }
                }
                (Some(want), None) => red.push(format!(
                    "{label}: dumpbin prints a {}-record scope table for {begin:#x} ({name}) and this reader read none ({:?})",
                    want.len(),
                    ours.get(begin).map(|f| (&f.handler_kind, f.recognised))
                )),
                (None, Some(have)) if takes_a_scope_table(name) => {
                    // `dumpbin` knows the scope-table handlers by their
                    // exact names; the `_noexcept` builds (vcruntime's
                    // `__C_specific_handler_noexcept`, the CRT's
                    // `__GSHandlerCheck_SEH_noexcept`) take the same
                    // `SCOPE_TABLE_AMD64` and it prints none for them. The
                    // table is held to the structural test instead.
                    let f = ours[begin];
                    match scope_structure_mismatch(&image, &f.ranges(), have) {
                        None => undumped_tables += 1,
                        Some(why) => red.push(format!(
                            "{label}: the scope table read for {begin:#x} ({name}) fails the structural test: {why}"
                        )),
                    }
                }
                (None, Some(have)) => red.push(format!(
                    "{label}: this reader reads a {}-record scope table for {begin:#x} whose handler dumpbin names {name} and prints none for",
                    have.entries.len()
                )),
                // Review M7: `dumpbin` prints no table and this reader read
                // none — silent unless the PDB's name for the handler is a
                // scope-table handler's, where one of the group's members
                // must have been readable.
                (None, None) if takes_a_scope_table(name) => red.push(format!(
                    "{label}: the handler {handler:#x} of the function at {begin:#x} is {name}, which takes a SCOPE_TABLE_AMD64, and neither dumpbin nor this reader has one for it"
                )),
                (None, None) => {}
            }
        }
        for f in &targets.functions {
            if dumped
                .get(&f.begin)
                .and_then(|d| d.handler.as_ref())
                .is_none()
            {
                red.push(format!(
                    "{label}: this reader gives the function at {:#x} the handler {:#x}, dumpbin none",
                    f.begin, f.handler_rva
                ));
            }
            if let Some(how) = f.recognised {
                *recognised.entry(format!("{how:?}")).or_default() += 1;
                if how == ScopeRecognition::Shape && *counted {
                    by_shape += 1;
                }
                if how == ScopeRecognition::Structure && *counted {
                    by_structure += 1;
                }
            }
        }
        // The no-false-positive half: every handler dumpbin prints no table
        // for, read as scope tables in its functions, fails the test in one.
        let memory = image.as_memory();
        let mut non_scope_groups = 0usize;
        for (&handler, names) in &names_by_handler {
            let members: Vec<&rdex::SehFunction> = targets
                .functions
                .iter()
                .filter(|f| f.handler_rva == handler)
                .collect();
            if members
                .iter()
                .any(|f| dumped.get(&f.begin).is_some_and(|d| d.scopes.is_some()))
                || names.iter().any(|n| takes_a_scope_table(n))
            {
                continue;
            }
            non_scope_groups += 1;
            let mut records = 0usize;
            let passes_everywhere = members.iter().all(|f| {
                let Some(data) = f.language_data_rva else {
                    return false;
                };
                match rdex::read_scope_table(&memory, image.base() + u64::from(data)) {
                    Ok(table) => {
                        records += table.entries.len();
                        scope_structure_mismatch(&image, &f.ranges(), &table).is_none()
                    }
                    Err(_) => false,
                }
            });
            if passes_everywhere && records > 0 {
                red.push(format!(
                    "{label}: the handler {handler:#x} ({names:?}) has no scope table to dumpbin, and the data of all {} of its functions passes the structural test ({records} records): nameless, it would be misread",
                    members.len()
                ));
            }
        }
        if *counted {
            tables_compared += tables_agree;
            groups_tested += non_scope_groups;
        }
        let dumped_handlers = dumped.values().filter(|d| d.handler.is_some()).count();
        let dumped_tables = dumped.values().filter(|d| d.scopes.is_some()).count();
        eprintln!(
            "{label}: dumpbin {} functions, {dumped_handlers} with a handler, {dumped_tables} scope tables; this reader {} handled functions ({} distinct handlers), handlers agree {handlers_agree}, tables agree {tables_agree}, {undumped_tables} more under a `_noexcept` scope-table handler dumpbin prints none for; recognised by {recognised:?}; {non_scope_groups} non-scope handler groups tested against the structure",
            dumped.len(),
            targets.functions.len(),
            targets.handlers.len()
        );
        for entry in targets
            .diagnostics
            .iter()
            .filter(|e| e.code == "PE0111" || e.code == "PE0113" || e.code == "PE0110")
        {
            eprintln!("  {entry}");
        }
    }
    eprintln!(
        "TOTAL: {tables_compared} scope tables equal to dumpbin's, {groups_tested} non-scope handler groups shown to fail the structure, {by_shape} tables recognised by the handler's shape, {by_structure} by structure alone"
    );
    for (value, floor, name) in [
        (
            tables_compared,
            SCOPE_TABLES_COMPARED_FLOOR,
            "SCOPE_TABLES_COMPARED_FLOOR",
        ),
        (
            groups_tested,
            NON_SCOPE_GROUPS_TESTED_FLOOR,
            "NON_SCOPE_GROUPS_TESTED_FLOOR",
        ),
        (by_shape, BY_SHAPE_FLOOR, "BY_SHAPE_FLOOR"),
        (by_structure, BY_STRUCTURE_FLOOR, "BY_STRUCTURE_FLOOR"),
    ] {
        if value < floor {
            red.push(format!("{value} is below {name} ({floor})"));
        }
    }
    assert!(
        red.is_empty(),
        "{} disagreement(s) with dumpbin /unwindinfo:\n{}",
        red.len(),
        red.iter().take(30).cloned().collect::<Vec<_>>().join("\n")
    );
}
