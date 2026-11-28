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
//! may know a wrapper by its exported name. A second pass masks the names
//! of the PDB-labelled noexcept handlers and requires the same tables by
//! structure alone, including on images that now expose a known name.
//!
//! The corpus: the eight x64 `System32` DLLs of the function-map oracle
//! (PDBs from the local store), `seh.c` built by `cl.exe` x64 at `/Od`, `/O2`
//! and `/MT` (the static CRT's nameless `__C_specific_handler`, identified
//! by shape), `cxx_eh.cpp` (C++ handlers only), and an optional external reference only when
//! explicitly supplied via `RDEX_VECTRE_EXE`.
//!
//! # Host requirements
//!
//! Windows on x86-64 with the MSVC toolset (`dumpbin.exe` is found beside
//! `cl.exe`). `RDEX_REQUIRE_SEH_ORACLE=1` turns every skip into a failure
//! naming this variable; `cargo xtask gate` sets it. The variable is
//! `seh_host_oracle.rs`'s too (the dispatcher's SEH oracle): one gate for the
//! two SEH oracles, as `RDEX_REQUIRE_APISET_ORACLE` is one for its two files.

mod cxx_fixture;
mod host_files;
mod symbol_store;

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

/// The x64 `System32` DLLs the function-map oracle measures: the one list
/// in `symbol_store` both oracles read (task HOS fix round 1; this was a
/// second copy of it).
#[allow(dead_code)]
const REFERENCE_MODULES: &[&str] = symbol_store::X64_REFERENCE_MODULES;

/// Scope tables compared record for record with `dumpbin`, over the corpus
/// without `vectre.exe` (whose count moves with its builds).
///
/// (ntdll 244, kernelbase 176, kernel32 129, combase 119, ucrtbase 526,
/// wintrust 27, advapi32 187, user32 98, `seh.dll` 12 + 12 + 72, `cxx_eh`
/// 4.)
///
/// measured: 1609 on 2026-09-22 by cargo test -p rdex --test pe_seh_host_oracle -- --nocapture
/// measured: 1606 on 2026-11-07 by the same command, after the Windows update
/// of that day: the new `user32.dll` build holds 98 scope tables, not 101,
/// every one equal to `dumpbin`'s; every other module's count is unchanged.
#[allow(dead_code)]
// Re-measured 2026-11-08 after reinstall: kernel32 has128 scope tables,
// not129; all compared tables equal dumpbin, other module counts unchanged.
const SCOPE_TABLES_COMPARED_FLOOR: usize = 1605;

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

/// Scope tables this reader recognised by **structure** with the name masked, each held to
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
            .get_envs()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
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
    /// (`RDEX_SYMBOL_STORE`, `;`-separated roots, else `D:\remu64-symbols`
    /// then `C:\Symbols`: `symbol_store`, task HOS) — only one whose GUID
    /// and age are the image's.
    pub(super) fn store_pdb(image: &PeImage) -> Result<PathBuf, String> {
        crate::symbol_store::store_pdb(image)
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
    // Task HOS fix round 1: every module not compared, named at once.
    let mut not_compared: Vec<String> = Vec::new();
    for path in REFERENCE_MODULES {
        let bytes = match crate::host_files::read(path) {
            Ok(bytes) => bytes,
            Err(failure) => {
                eprintln!("not compared: {failure}");
                not_compared.push(failure.to_string());
                continue;
            }
        };
        let image = rdex::PeImage::load(&bytes).unwrap();
        match store_pdb(&image) {
            Ok(pdb) => {
                let label = path.rsplit('\\').next().unwrap().to_string();
                let copy = beside(&label, std::path::Path::new(path), &pdb);
                subjects.push((label, copy, true));
            }
            Err(why) => not_compared.push(format!("{path} ({why})")),
        }
    }
    if !not_compared.is_empty() {
        skip(&format!(
            "the SEH corpus did not compare {} of the {} x64 reference modules: {}",
            not_compared.len(),
            REFERENCE_MODULES.len(),
            not_compared.join("; ")
        ));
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
    match host_files::vectre_reference() {
        Some(exe) if exe.with_extension("pdb").is_file() => {
            subjects.push(("vectre.exe".to_string(), exe, false));
        }
        Some(exe) => panic!("explicit reference {} has no adjacent PDB", exe.display()),
        None => eprintln!("not compared: RDEX_VECTRE_EXE unset"),
    }

    let mut red: Vec<String> = Vec::new();
    let mut unaided_structure = 0usize;
    let (mut tables_compared, mut groups_tested, mut by_shape, mut by_structure) =
        (0usize, 0usize, 0usize, 0usize);
    for (label, path, counted) in &subjects {
        let image = rdex::PeImage::load(&crate::host_files::read_or_panic(path)).unwrap();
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
                    unaided_structure += 1;
                }
            }
        }
        // Test the original structural population even when the file alone
        // now names a wrapper. Select it from the independent PDB/dumpbin
        // reference, not from the reader's classification. An opaque name
        // is intentional: returning None would allow the export fallback.
        let noexcept_handlers: BTreeSet<u32> = names_by_handler
            .iter()
            .filter(|(_, names)| {
                names.iter().any(|n| {
                    matches!(
                        n.as_str(),
                        "__C_specific_handler_noexcept" | "__GSHandlerCheck_SEH_noexcept"
                    )
                })
            })
            .map(|(&handler, _)| handler)
            .collect();
        if *counted && !noexcept_handlers.is_empty() {
            let masked = rdex::read_pe_seh_targets_with(&image, &|va| {
                let rva = u32::try_from(va.checked_sub(image.base())?).ok()?;
                noexcept_handlers
                    .contains(&rva)
                    .then(|| "oracle_unknown".to_owned())
            })
            .expect("scope tables with reference handler names masked");
            let masked_rows: BTreeMap<_, _> =
                masked.functions.iter().map(|f| (f.begin, f)).collect();
            for (&begin, d) in &dumped {
                let Some((handler, _)) = &d.handler else {
                    continue;
                };
                if !noexcept_handlers.contains(handler) {
                    continue;
                }
                let direct = ours.get(&begin).and_then(|f| f.scope_table.as_ref());
                let verified = masked_rows.get(&begin).is_some_and(|f| {
                    f.handler_rva == *handler
                        && direct.is_some()
                        && f.recognised == Some(ScopeRecognition::Structure)
                        && f.scope_table.as_ref() == direct
                });
                if verified {
                    by_structure += 1;
                } else {
                    red.push(format!("{label}: masking the noexcept handler name changed or lost the structural scope table for {begin:#x}"));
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
        "TOTAL: {tables_compared} scope tables equal to dumpbin's, {groups_tested} non-scope handler groups shown to fail the structure, {by_shape} tables recognised by the handler's shape, {unaided_structure} by structure alone in the file-only view, {by_structure} by structure alone with noexcept names masked"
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

#[test]
fn external_reference_lookup_only_probes_the_explicit_path() {
    use std::ffi::OsString;
    use std::path::Path;
    assert!(host_files::configured_vectre_reference(None, |_| panic!("unexpected I/O")).is_none());
    let supplied = OsString::from("requested-reference");
    let result = host_files::configured_vectre_reference(Some(supplied.clone()), |p| {
        assert_eq!(p, Path::new(&supplied));
        true
    });
    assert_eq!(result.as_deref(), Some(Path::new(&supplied)));
}
