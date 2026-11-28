//! The C/C++ fixture builder builds, and what it builds loads.
//!
//! Wave 6, Task 0, audit decision D2. Nothing here reads RTTI, scope tables
//! or jump tables — those readers are later tasks, and each brings its own
//! oracle over these DLLs. This file establishes the four things every one
//! of them will assume:
//!
//! 1. the four sources under `cxx_fixture/src/` compile on this host, x64
//!    through `cl.exe` and clang and (`hierarchy.cpp`, `seh.c`) x86 through
//!    the x86 `cl.exe`;
//! 2. every DLL loads through `PeImage::load` at the width it was built
//!    for, exports what the source exports, and carries a debug directory
//!    whose `RSDS` record names the PDB the builder wrote;
//! 3. with the `pdb-symbols` feature, `PeSymbolizer` reads every DLL's PDB
//!    — `link.exe`'s at both widths and lld's — and names a function that is
//!    **only** in the PDB (`rdex_only_in_the_pdb`, `static` in
//!    `hierarchy.cpp`, so not an export; a `static` or a constructor in the
//!    others);
//! 4. the cache key carries the flags: a `/O2` build of `switches.c` is a
//!    different DLL from the `/Od` one, and its `.text` is smaller.
//!
//! # The strict gate
//!
//! `RDEX_REQUIRE_CXX_FIXTURES=1` turns "this host has no `cl.exe`" from a
//! printed skip into a panic naming the variable, so `cargo xtask gate`
//! (which sets it) never passes on a host that compiled nothing. The
//! decision is a pure function, [`cxx_fixture::skip_decision`], and the
//! panic path is exercised here on the very host that has the compilers.

mod cxx_fixture;

use std::collections::BTreeSet;

use cxx_fixture::{Built, Target};
use rdex::pe_debug::read_pe_debug_directory;
use rdex::pe_exports::read_pe_exports;
use rdex::pe_image::PeImage;

/// The strict-mode variable this file answers to.
const REQUIRE_CXX_FIXTURES: &str = "RDEX_REQUIRE_CXX_FIXTURES";

/// Record the exact artifact and compiler for each successful build.
fn reported_build(source: &str, target: Target) -> Result<Built, cxx_fixture::Skip> {
    let built = cxx_fixture::build(source, target)?;
    eprintln!(
        "{source} for {target:?}: {} ({}), built by {}",
        built.dll.display(),
        if built.cached { "cached" } else { "compiled" },
        built.compiler
    );
    Ok(built)
}

/// Build, or skip by name under [`REQUIRE_CXX_FIXTURES`].
fn build_or_skip(source: &str, target: Target) -> Option<Built> {
    match reported_build(source, target) {
        Ok(built) => Some(built),
        Err(skip) => {
            skip.require(REQUIRE_CXX_FIXTURES);
            None
        }
    }
}

/// What every DLL must satisfy to be a fixture at all: it loads at its
/// width, exports the names the source exports, and names its PDB.
fn check_loads(built: &Built, is_64_bit: bool, expected_exports: &[&str]) -> PeImage {
    let bytes = built.bytes();
    let image = PeImage::load(&bytes)
        .unwrap_or_else(|error| panic!("{} does not load: {error:#}", built.dll.display()));
    assert_eq!(
        image.is_64_bit(),
        is_64_bit,
        "{} was built for {} but loads as {}",
        built.dll.display(),
        if is_64_bit { "x64" } else { "x86" },
        if image.is_64_bit() { "x64" } else { "x86" }
    );
    let exports = read_pe_exports(&image)
        .unwrap_or_else(|error| panic!("{} exports: {error:#}", built.dll.display()));
    let names: BTreeSet<&str> = exports.iter().filter_map(|e| e.name.as_deref()).collect();
    for expected in expected_exports {
        // x86 `__stdcall`/`__cdecl` exports of a C DLL keep their plain
        // names under `/LD` (no `.def`, `__declspec(dllexport)` strips the
        // decoration), so the same list serves both widths.
        assert!(
            names.contains(expected),
            "{} does not export `{expected}`; it exports {names:?}",
            built.dll.display()
        );
    }
    let entries = read_pe_debug_directory(&image)
        .unwrap_or_else(|error| panic!("{} debug directory: {error:#}", built.dll.display()));
    let pdb = built
        .pdb
        .as_ref()
        .unwrap_or_else(|| panic!("{} was built without a PDB", built.dll.display()));
    let rsds = entries
        .iter()
        .find_map(|entry| match &entry.payload {
            rdex::pe_debug::DebugPayload::CodeView(info) => Some(info),
            _ => None,
        })
        .unwrap_or_else(|| {
            panic!(
                "{} has no RSDS record; its debug directory is {entries:?}",
                built.dll.display()
            )
        });
    // The whole path, not the file name: the symbolizer opens exactly what
    // the record says, and a record naming a directory that no longer exists
    // is how the first draft of this builder lost its PDBs (it staged and
    // renamed, and the record kept the staging path).
    assert!(
        std::path::Path::new(&rsds.filename) == pdb.as_path(),
        "{}'s RSDS record names `{}`, the builder wrote `{}`; the symbolizer opens the record's path and would find nothing",
        built.dll.display(),
        rsds.filename,
        pdb.display()
    );
    assert!(
        pdb.is_file(),
        "{} is named by the RSDS record but is not on disk",
        pdb.display()
    );
    image
}

#[test]
fn hierarchy_builds_for_x64_and_loads() {
    let Some(built) = build_or_skip("hierarchy.cpp", Target::MSVC_X64) else {
        return;
    };
    let image = check_loads(
        &built,
        true,
        &[
            "rdex_make",
            "rdex_id",
            "rdex_catch_typed",
            "rdex_catch_all",
            "rdex_catch_nested",
            "rdex_dynamic_cast",
            "rdex_call_static",
        ],
    );
    // Every type descriptor the class list names is in the image: the RTTI
    // reader's ground truth is true before that reader exists.
    let bytes = image.image().to_flat();
    for (descriptor, _) in cxx_fixture::HIERARCHY_TYPE_DESCRIPTORS {
        assert!(
            memchr::memmem::find(&bytes, descriptor.as_bytes()).is_some(),
            "hierarchy.dll carries no `{descriptor}` type descriptor; the class list in cxx_fixture/mod.rs and the source disagree"
        );
    }
    // And a C++-mangled export for the demangle oracle.
    let exports = read_pe_exports(&image).expect("exports");
    assert!(
        exports.iter().any(|e| e
            .name
            .as_deref()
            .is_some_and(|n| n.starts_with("?mangled_export@"))),
        "hierarchy.dll exports no `?mangled_export@…` name"
    );
}

#[test]
fn seh_and_switches_build_for_x64_and_load() {
    if let Some(built) = build_or_skip("seh.c", Target::MSVC_X64) {
        check_loads(
            &built,
            true,
            &[
                "seh_simple",
                "seh_filtered",
                "seh_finally",
                "seh_nested",
                "seh_with_gs_buffer",
                "seh_continue",
                "seh_two_blocks",
                "seh_gs_only",
            ],
        );
    }
    if let Some(built) = build_or_skip("switches.c", Target::MSVC_X64) {
        check_loads(
            &built,
            true,
            &[
                "sw_dense_small",
                "sw_dense_offset",
                "sw_sparse_binary",
                "sw_byte_indexed",
                "sw_negative_range",
                "sw_nested",
                "sw_char_cases",
            ],
        );
    }
}

#[test]
fn itanium_rtti_builds_with_clang_and_loads() {
    let Some(built) = build_or_skip("itanium_rtti.cpp", Target::CLANG_GNU_X64) else {
        return;
    };
    let image = check_loads(
        &built,
        true,
        &["rdex_make", "rdex_id", "rdex_hidden_reveal"],
    );
    // `--export-all-symbols` put every `_ZTS` typeinfo name in the export
    // table, which is where the demangle oracle reads them.
    let exports = read_pe_exports(&image).expect("exports");
    let names: BTreeSet<&str> = exports.iter().filter_map(|e| e.name.as_deref()).collect();
    for (symbol, _) in cxx_fixture::ITANIUM_TYPEINFO_NAMES {
        assert!(
            names.contains(symbol),
            "itanium_rtti.dll does not export `{symbol}`; the class list in cxx_fixture/mod.rs and the source disagree"
        );
    }
}

#[test]
fn hierarchy_and_seh_build_for_x86_and_load() {
    if let Some(built) = build_or_skip("hierarchy.cpp", Target::MSVC_X86) {
        check_loads(&built, false, &["rdex_make", "rdex_catch_typed"]);
    }
    if let Some(built) = build_or_skip("seh.c", Target::MSVC_X86) {
        check_loads(&built, false, &["seh_simple", "seh_nested"]);
    }
}

/// Every procedure the symbolizer names from `built`'s PDB, by walking
/// `.text` at a four-byte stride through `resolve_symbol_with_offset` after
/// one `resolve_address` has analysed the module (which is what loads the
/// PDB the RSDS record names). Empty without the `pdb-symbols` feature —
/// the symbolizer then keeps no PDB points or procedure ranges.
fn pdb_procedure_names(built: &Built, first_export: &str) -> BTreeSet<String> {
    use rdex::pe_process::PeProcess;
    use rdex::pe_symbolizer::PeSymbolizer;
    use rdex::process_trait::ProcessTrait;
    use rdex::symbolizer::Symbolizer;

    let process = PeProcess::open(&built.dll)
        .unwrap_or_else(|error| panic!("{} as a process: {error:#}", built.dll.display()));
    let base = process.base();
    let memory = process.create_memory().expect("the image maps");
    let mut symbolizer = PeSymbolizer::new(process);
    let image = PeImage::load(&built.bytes()).expect("loads");
    let exports = read_pe_exports(&image).expect("exports");
    let rva = exports
        .iter()
        .find(|e| e.name.as_deref() == Some(first_export))
        .and_then(|e| match e.target {
            rdex::pe_exports::PeExportTarget::Address { rva } => Some(u64::from(rva)),
            _ => None,
        })
        .unwrap_or_else(|| panic!("{first_export} is an exported address"));
    let resolved = symbolizer
        .resolve_address(&*memory, base + rva)
        .expect("the export resolves");
    assert_eq!(resolved.symbol.name.as_deref(), Some(first_export));
    if !cfg!(feature = "pdb-symbols") {
        assert_eq!(
            resolved.symbol.source,
            rdex::symbolizer::SymbolSource::Image(rdex::function_map::NameSource::ExportTable)
        );
        eprintln!("export={:?}", resolved.symbol.source);
    }
    let expected_key = read_pe_debug_directory(&image)
        .expect("file debug directory")
        .into_iter()
        .find_map(|entry| match entry.payload {
            rdex::DebugPayload::CodeView(key) => Some(key),
            _ => None,
        })
        .expect("fixture has an RSDS record");
    assert_eq!(symbolizer.get_pdb_info(base), Some(&expected_key));
    let text = image
        .sections()
        .iter()
        .find(|s| s.name == ".text")
        .expect("a .text section");
    let mut seen = BTreeSet::new();
    let mut at = text.rva;
    while at < text.rva + text.virtual_size {
        if let Some(hit) = symbolizer.resolve_symbol_with_offset(base + u64::from(at))
            && hit.symbol.source == rdex::symbolizer::SymbolSource::Pdb
            && let Some(name) = hit.symbol.name.as_deref()
        {
            seen.insert(name.to_string());
        }
        at += 4;
    }
    eprintln!(
        "PDB: {} procedure names from {}",
        seen.len(),
        built
            .pdb
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default()
    );
    seen
}

/// The two PDBs have the same basename; provenance comes from the PE and
/// PDB headers alone. No subject code or symbols from a peer are needed.
#[cfg(feature = "pdb-symbols")]
#[test]
fn compiler_pdb_headers_match_only_their_own_same_named_image() {
    let target = Target::MSVC_X64.optimized();
    let Some(a) = build_or_skip(
        "hierarchy.cpp",
        target.with_flags(&["/MT"], &["/OPT:NOICF"]),
    ) else {
        return;
    };
    let Some(b) = build_or_skip("hierarchy.cpp", target.with_flags(&["/MT"], &["/OPT:ICF"])) else {
        return;
    };
    let ids = |built: &Built| {
        let image = PeImage::load(&built.bytes()).unwrap();
        let key = read_pe_debug_directory(&image)
            .unwrap()
            .into_iter()
            .find_map(|entry| match entry.payload {
                rdex::DebugPayload::CodeView(key) => Some(key),
                _ => None,
            })
            .expect("fixture must have an RSDS identity");
        let path = built.pdb.as_deref().expect("fixture PDB");
        let mut db = pdb::PDB::open(std::fs::File::open(path).unwrap()).unwrap();
        let info = db.pdb_information().unwrap();
        let id = (
            info.guid.to_bytes_le(),
            info.age,
            db.debug_information().unwrap().age(),
        );
        (key, id)
    };
    assert_eq!(
        a.pdb.as_ref().unwrap().file_name(),
        b.pdb.as_ref().unwrap().file_name()
    );
    let (ka, ia) = ids(&a);
    let (kb, ib) = ids(&b);
    for (key, own, peer) in [(ka, ia, ib), (kb, ib, ia)] {
        assert!(key.matches_pdb_identity(own.0, own.1, own.2));
        assert!(!key.matches_pdb_identity(peer.0, peer.1, peer.2));
    }
}

/// The same file-backed symbolizer resolves exports in both configurations,
/// but only the optional PDB reader supplies the private function name.
#[test]
fn the_pdb_names_a_function_that_is_only_in_the_pdb() {
    let Some(built) = build_or_skip("hierarchy.cpp", Target::MSVC_X64) else {
        return;
    };
    assert!(
        built.pdb.as_ref().is_some_and(|p| p.is_file()),
        "both configurations require an actual PDB"
    );
    let seen = pdb_procedure_names(&built, "rdex_call_static");
    let private = seen.contains("rdex_only_in_the_pdb");
    eprintln!("private={private}");
    assert_eq!(private, cfg!(feature = "pdb-symbols"));
    if !cfg!(feature = "pdb-symbols") {
        assert!(
            seen.is_empty(),
            "feature-off must not emit PDB-sourced names: {seen:?}"
        );
    }
}

/// Every procedure in a PDB, read the way `PeSymbolizer::load_pdb_symbols`
/// reads one (the `pdb` crate: global symbols, then every module's), for
/// the x86 DLLs — `PeSymbolizer` refuses a 32-bit image by design
/// (`Not PE_64BIT`: its import walk reads 8-byte thunks), so their PDBs are
/// held through the same reader rather than through the symbolizer's
/// address walk.
#[cfg(feature = "pdb-symbols")]
fn pdb_procedure_names_direct(pdb_path: &std::path::Path) -> BTreeSet<String> {
    use pdb::FallibleIterator;
    let file = std::fs::File::open(pdb_path)
        .unwrap_or_else(|error| panic!("{}: {error}", pdb_path.display()));
    let mut pdb = pdb::PDB::open(file)
        .unwrap_or_else(|error| panic!("{} is not a PDB: {error}", pdb_path.display()));
    let mut seen = BTreeSet::new();
    let mut collect = |mut symbols: pdb::SymbolIter<'_>| {
        while let Ok(Some(symbol)) = symbols.next() {
            if let Ok(pdb::SymbolData::Procedure(data)) = symbol.parse() {
                seen.insert(data.name.to_string().into_owned());
            }
        }
    };
    if let Ok(table) = pdb.global_symbols() {
        collect(table.iter());
    }
    if let Ok(dbi) = pdb.debug_information()
        && let Ok(mut modules) = dbi.modules()
    {
        while let Ok(Some(module)) = modules.next() {
            if let Ok(Some(info)) = pdb.module_info(&module)
                && let Ok(symbols) = info.symbols()
            {
                collect(symbols);
            }
        }
    }
    eprintln!(
        "PDB: {} procedure names from {}",
        seen.len(),
        pdb_path.display()
    );
    seen
}

/// Every DLL's PDB is read, not only the x64 MSVC one: the x86 `link.exe`
/// PDBs through the `pdb`-crate walk the symbolizer performs, and the PDB
/// **lld** writes for the gnu-target DLL — the one most likely to differ
/// from `link.exe`'s — through `PeSymbolizer` itself. Each must name a
/// procedure that is only in the PDB (a `static`, a constructor), beside
/// the exports. Fix round 1, L3.
#[cfg(feature = "pdb-symbols")]
#[test]
fn every_pdb_is_read() {
    // (source, target, an export the symbolizer resolves first, a name only
    // the PDB has, whether the symbolizer can take the image)
    let cases: [(&str, Target, &str, &str, bool); 5] = [
        (
            "hierarchy.cpp",
            Target::MSVC_X86,
            "rdex_call_static",
            "rdex_only_in_the_pdb",
            false,
        ),
        (
            "seh.c",
            Target::MSVC_X64,
            "seh_simple",
            "touch_buffer",
            true,
        ),
        (
            "seh.c",
            Target::MSVC_X86,
            "seh_simple",
            "touch_buffer",
            false,
        ),
        (
            "switches.c",
            Target::MSVC_X64,
            "sw_dense_small",
            "sw_nested",
            true,
        ),
        (
            "itanium_rtti.cpp",
            Target::CLANG_GNU_X64,
            "rdex_make",
            "rdex_fixture::Base::Base",
            true,
        ),
    ];
    for (source, target, export, only_in_pdb, through_symbolizer) in cases {
        let Some(built) = build_or_skip(source, target) else {
            continue;
        };
        let seen = if through_symbolizer {
            pdb_procedure_names(&built, export)
        } else {
            pdb_procedure_names_direct(built.pdb.as_ref().expect("a PDB"))
        };
        assert!(
            seen.contains(only_in_pdb),
            "{}'s PDB ({}) never named `{only_in_pdb}`; it named {seen:?}",
            built.dll.display(),
            built
                .pdb
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default()
        );
    }
}

/// Two processes on one cold cache build the same key once each and both
/// come out with the DLL — the cross-process lock. Fix round 1, L2; rule 3:
/// remove `ProcessLock` from `cxx_fixture::build` and the two `remove_dir_all`s
/// collide, one child reds with "did not build … fixture defect".
///
/// The children are this test binary re-run on
/// [`cold_cache_child_builds_switches_x86`] with `RDEX_CXX_FIXTURE_CHILD`
/// set; `switches.c` for x86 is a key no other test here asks for, so
/// clearing its directory races nothing but the two children.
#[test]
fn two_processes_on_a_cold_cache_do_not_collide() {
    if cxx_fixture::build("switches.c", Target::MSVC_X86).is_err() {
        // No x86 compiler: the children would skip too. Named by the
        // fixture test above under the strict variable; here it is silent.
        return;
    }
    let directory = cxx_fixture::cache_directory("switches.c", Target::MSVC_X86)
        .expect("the key resolves when the compiler was found");
    let _ = std::fs::remove_dir_all(&directory);
    let exe = std::env::current_exe().expect("this binary");
    let spawn = || {
        std::process::Command::new(&exe)
            .args([
                "--exact",
                "cold_cache_child_builds_switches_x86",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("RDEX_CXX_FIXTURE_CHILD", "1")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn a child")
    };
    let (a, b) = (spawn(), spawn());
    let outputs = [
        a.wait_with_output().expect("child a"),
        b.wait_with_output().expect("child b"),
    ];
    for (which, output) in ["a", "b"].iter().zip(&outputs) {
        assert!(
            output.status.success(),
            "child {which} failed on the cold cache:\n{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let built = cxx_fixture::build("switches.c", Target::MSVC_X86).expect("built by a child");
    assert!(built.cached, "the children left no finished build behind");
    let compiled = outputs
        .iter()
        .filter(|o| String::from_utf8_lossy(&o.stderr).contains("child built: compiled"))
        .count();
    let cached = outputs
        .iter()
        .filter(|o| String::from_utf8_lossy(&o.stderr).contains("child built: cached"))
        .count();
    eprintln!("two children on a cold cache: {compiled} compiled, {cached} found it built");
    assert_eq!(compiled + cached, 2);
}

/// The lock's two takeover rules, watched (fix round 2, R3): a lock file
/// whose mtime is older than `stale_after` is taken at once and its file is
/// gone afterwards; a fresh one is waited on until its holder removes it —
/// the waiter's own elapsed time never makes it stale.
#[test]
fn a_stale_lock_is_taken_and_a_live_one_is_waited_on() {
    use std::time::{Duration, Instant, SystemTime};
    /// The scratch directory, removed on drop so a red leaves nothing in
    /// TEMP.
    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let scratch =
        Scratch(std::env::temp_dir().join(format!("rdex-fixture-lock-{}", std::process::id())));
    let dir = scratch.0.clone();
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");

    // Stale: an old mtime.
    let stale = dir.join("stale.lock");
    let file = std::fs::File::create(&stale).expect("stale lock");
    file.set_modified(SystemTime::now() - Duration::from_secs(3600))
        .expect("set an old mtime");
    drop(file);
    // "Without waiting" is asked of the lock, not of the clock (task
    // GATEFLAKE-A): with `give_up` zero, the first pass through the wait
    // branch panics, so a lock that waited even once fails here however
    // quick the host is, and one that did not passes however slow. It was
    // "took under 2 s" on the wall clock, which a busy host could fail.
    let lock =
        cxx_fixture::ProcessLock::acquire_with(&stale, Duration::from_secs(60), Duration::ZERO);
    assert!(
        std::fs::read_dir(&dir)
            .expect("dir")
            .flatten()
            .all(|e| e.file_name() == "stale.lock"),
        "the renamed stale file must be removed"
    );
    drop(lock);
    assert!(!stale.exists(), "released on drop");

    // Live: a fresh mtime, removed by its holder after 400 ms. The waiter's
    // stale_after is short (1 s) but the file is fresh, so it waits; with a
    // give_up shorter than the hold it would have panicked instead of
    // taking it.
    let live = dir.join("live.lock");
    std::fs::File::create(&live).expect("live lock");
    // Started before the holder, not after it (task GATEFLAKE-A): the
    // holder's 400 ms begin after this instant, so the wait below is at
    // least that long whatever the host does. Taken after the spawn, a
    // thread held off between the two read less than 350 ms and failed.
    let started = Instant::now();
    let holder = {
        let live = live.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(400));
            std::fs::remove_file(&live).expect("the holder releases");
        })
    };
    let lock = cxx_fixture::ProcessLock::acquire_with(
        &live,
        Duration::from_secs(60),
        Duration::from_secs(5),
    );
    assert!(
        started.elapsed() >= Duration::from_millis(350),
        "a live lock must be waited on, not taken; acquired after {:?}",
        started.elapsed()
    );
    holder.join().expect("holder thread");
    drop(lock);

    // Give up: a live lock nobody releases within give_up is a panic naming
    // the file, never a takeover.
    let held = dir.join("held.lock");
    std::fs::File::create(&held).expect("held lock");
    let outcome = std::panic::catch_unwind(|| {
        cxx_fixture::ProcessLock::acquire_with(
            &held,
            Duration::from_secs(60),
            Duration::from_millis(300),
        )
    });
    assert!(
        outcome.is_err(),
        "a lock that stays fresh past give_up must not be taken"
    );
    assert!(held.exists(), "the held lock was stolen");
}

/// A lock file whose name is still being deleted is waited on, not a panic
/// (task FLAKE-ROOT, the 2026-10-14 solo gate: `create_new` on `live.lock`
/// failed with os error 5).
///
/// On Windows a name whose file is delete-pending — its delete disposition
/// set while a handle is still open — answers `CreateFile(CREATE_NEW)` with
/// `ERROR_ACCESS_DENIED`, not `ERROR_ALREADY_EXISTS`. The holder's own
/// `remove_file` makes that state for the moment between setting the
/// disposition and closing its handle, so a waiter polling the name can
/// meet it with no third process involved: measured with a holder thread
/// removing the file while a waiter polled `create_new`, os error 5 came back
/// in 108 of 3,000 hand-offs at the waiter's `metadata` pace and in nearly
/// every hand-off at full speed. Any other handle (an indexer, a scanner)
/// stretches the moment. Here the state is made deterministically: a
/// delete-on-close handle closed while a second handle stays open holds the
/// name delete-pending for 300 ms.
#[cfg(windows)]
#[test]
fn a_lock_whose_name_is_still_being_deleted_is_waited_on() {
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::time::{Duration, Instant};
    const DELETE: u32 = 0x0001_0000;
    const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
    const SHARE_ALL: u32 = 0x7;
    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let scratch = Scratch(
        std::env::temp_dir().join(format!("rdex-fixture-lock-pending-{}", std::process::id())),
    );
    let dir = scratch.0.clone();
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");

    let pending = |path: &std::path::Path| {
        std::fs::File::create(path).expect("the lock file");
        let keeper = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(SHARE_ALL)
            .open(path)
            .expect("the handle that keeps the name pending");
        let deleter = std::fs::OpenOptions::new()
            .access_mode(DELETE)
            .share_mode(SHARE_ALL)
            .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
            .open(path)
            .expect("the delete-on-close handle");
        drop(deleter);
        let refused = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .expect_err("a delete-pending name cannot be created");
        assert_eq!(
            refused.raw_os_error(),
            Some(5),
            "the state under test: create_new on a delete-pending name is os error 5 ({refused})"
        );
        keeper
    };

    // Released: the last handle closes after 300 ms and the name is free.
    let lock_path = dir.join("pending.lock");
    let keeper = pending(&lock_path);
    let started = Instant::now();
    let releaser = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        drop(keeper);
    });
    let lock = cxx_fixture::ProcessLock::acquire_with(
        &lock_path,
        Duration::from_secs(60),
        Duration::from_secs(30),
    );
    assert!(
        started.elapsed() >= Duration::from_millis(250),
        "the name was pending for 300 ms, so the lock cannot have been taken before; taken after {:?}",
        started.elapsed()
    );
    releaser.join().expect("releaser thread");
    assert!(lock_path.exists(), "the lock is held: its file is there");
    drop(lock);
    assert!(!lock_path.exists(), "released on drop");

    // Never released within give_up: a panic that names the state, not a
    // takeover and not a bare "access denied".
    let stuck = dir.join("stuck.lock");
    let keeper = pending(&stuck);
    let outcome = std::panic::catch_unwind(|| {
        cxx_fixture::ProcessLock::acquire_with(
            &stuck,
            Duration::from_secs(60),
            Duration::from_millis(300),
        )
    });
    let message = match outcome {
        Ok(_) => panic!("a name pending past give_up must not be taken"),
        Err(payload) => payload
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default(),
    };
    assert!(
        message.contains("being deleted") && message.contains("os error 5"),
        "the give-up names the delete-pending state and the OS error: {message}"
    );
    drop(keeper);
}

/// The child half of [`two_processes_on_a_cold_cache_do_not_collide`]:
/// inert unless spawned by it.
#[test]
fn cold_cache_child_builds_switches_x86() {
    if std::env::var_os("RDEX_CXX_FIXTURE_CHILD").is_none() {
        return;
    }
    let built = cxx_fixture::build("switches.c", Target::MSVC_X86).expect("the child builds");
    eprintln!(
        "child built: {}",
        if built.cached { "cached" } else { "compiled" }
    );
    assert!(built.dll.is_file());
}

/// The cache key carries the flags: `/Od` and `/O2` are two builds, and the
/// optimised `.text` is smaller. Rule 3: drop the flags from the key in
/// `cxx_fixture::cache_key` and the two paths collapse into one DLL, this
/// test reds on the sizes being equal.
#[test]
fn the_cache_key_includes_the_flags() {
    let Some(debug) = build_or_skip("switches.c", Target::MSVC_X64) else {
        return;
    };
    let Some(release) = build_or_skip("switches.c", Target::MSVC_X64.optimized()) else {
        return;
    };
    let text_size = |built: &Built| {
        let bytes = built.bytes();
        let image = PeImage::load(&bytes).expect("loads");
        image
            .sections()
            .iter()
            .find(|s| s.name == ".text")
            .map(|s| s.virtual_size)
            .expect("a .text section")
    };
    let (debug_text, release_text) = (text_size(&debug), text_size(&release));
    eprintln!("switches.c .text: /Od {debug_text} bytes, /O2 {release_text} bytes");
    assert!(
        release_text < debug_text,
        "the /O2 build's .text ({release_text} bytes) is not smaller than the /Od build's ({debug_text} bytes): the two builds are the same DLL, which is what a cache key without the flags produces"
    );
    assert_ne!(
        debug.dll, release.dll,
        "the /Od and /O2 builds of switches.c share one path, so the cache key does not carry the flags"
    );
}

/// A second build of the same key compiles nothing.
#[test]
fn a_second_build_is_a_cache_hit() {
    let Some(first) = build_or_skip("seh.c", Target::MSVC_X64) else {
        return;
    };
    let second = cxx_fixture::build("seh.c", Target::MSVC_X64).expect("built once, builds again");
    assert!(
        second.cached,
        "the second build of an unchanged key compiled again"
    );
    assert_eq!(first.dll, second.dll);
}

/// The strict gate's panic path, exercised on the host that has the
/// compilers by handing the decision a `strict` it did not read from the
/// environment.
#[test]
fn the_strict_variable_turns_a_missing_compiler_into_a_panic_naming_it() {
    let outcome = std::panic::catch_unwind(|| {
        cxx_fixture::skip_decision(REQUIRE_CXX_FIXTURES, true, "no cl.exe for the test")
    });
    let message = match outcome {
        Ok(()) => panic!("a strict skip must panic"),
        Err(payload) => payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_default(),
    };
    assert!(
        message.contains(REQUIRE_CXX_FIXTURES) && message.contains("no cl.exe for the test"),
        "the panic must name the variable and the reason: {message}"
    );
    // And the quiet path is quiet.
    cxx_fixture::skip_decision(REQUIRE_CXX_FIXTURES, false, "no cl.exe for the test");
}

/// Try every configuration, including those after an unavailable compiler.
/// A built fixture that is wrong still fails its own checks immediately.
fn check_fixture_matrix(
    targets: &[(String, Target)],
    mut verify: impl FnMut(&str, Target) -> Result<(), cxx_fixture::Skip>,
) -> Result<(), String> {
    let mut unavailable = Vec::new();
    for (name, target) in targets {
        if let Err(skip) = verify(name, *target) {
            unavailable.push(format!("{name}: {}", skip.reason));
        }
    }
    if unavailable.is_empty() {
        return Ok(());
    }
    Err(format!(
        "{}/{} fixture builds verified; {} unavailable:\n  {}",
        targets.len() - unavailable.len(),
        targets.len(),
        unavailable.len(),
        unavailable.join("\n  "),
    ))
}

#[test]
fn matrix_collects_all_unavailable_rows_without_skipping_later_builds() {
    let targets =
        ["first", "second", "third", "fourth"].map(|name| (String::from(name), Target::MSVC_X64));
    let mut visited = Vec::new();
    let missing = check_fixture_matrix(&targets, |name, _| {
        visited.push(name.to_owned());
        match name {
            "first" | "third" => Err(cxx_fixture::Skip {
                reason: "not installed".into(),
            }),
            _ => Ok(()),
        }
    })
    .unwrap_err();
    assert_eq!(visited, ["first", "second", "third", "fourth"]);
    assert_eq!(
        missing,
        "2/4 fixture builds verified; 2 unavailable:\n  first: not installed\n  third: not installed"
    );
    assert!(check_fixture_matrix(&targets, |_, _| Ok(())).is_ok());
}

/// Task R22 slice S0c: every listed MSVC toolset, and the pinned clang-cl,
/// is found at both widths and builds a fixture, each with its own
/// compiler: the direct path builder really runs the named toolset's
/// `cl.exe` (its banner says that toolset's `19.<minor>`), and its build
/// lands under its own key. A host without one is a skip naming the
/// toolset, and a failure under the strict variable.
#[test]
fn every_listed_toolset_and_the_clang_cl_pin_build_a_fixture() {
    let mut targets: Vec<(String, Target)> = Vec::new();
    for &toolset in cxx_fixture::MSVC_TOOLSETS {
        targets.push((
            format!("msvc {toolset} x64"),
            Target::MSVC_X64.with_msvc_toolset(toolset),
        ));
        targets.push((
            format!("msvc {toolset} x86"),
            Target::MSVC_X86.with_msvc_toolset(toolset),
        ));
    }
    targets.push(("clang-cl x64".to_string(), Target::CLANG_CL_X64));
    targets.push(("clang-cl x86".to_string(), Target::CLANG_CL_X86));
    let mut dlls = BTreeSet::new();
    let result = check_fixture_matrix(&targets, |name, target| {
        let built = reported_build("switches.c", target)?;
        if let Some(toolset) = target.msvc_toolset
            && name.starts_with("msvc")
        {
            let minor = toolset.split('.').nth(1).expect("major.minor");
            assert!(
                built.compiler.contains(&format!(" 19.{minor}.")),
                "{name}: built by `{}`, not toolset {toolset}'s compiler",
                built.compiler
            );
        } else {
            assert!(
                built.compiler.contains(cxx_fixture::CLANG_CL_MAJOR),
                "{name}: built by `{}`, not the pinned clang-cl",
                built.compiler
            );
        }
        let is_64_bit = name.ends_with("x64");
        let bytes = built.bytes();
        let image = PeImage::load(&bytes).unwrap_or_else(|e| panic!("{name}: {e:#}"));
        assert_eq!(image.is_64_bit(), is_64_bit, "{name}: the wrong width");
        assert!(
            dlls.insert(built.dll.clone()),
            "{name}: {} is another toolchain's build: the key does not tell them apart",
            built.dll.display()
        );
        Ok(())
    });
    if let Err(summary) = result {
        assert!(
            std::env::var(REQUIRE_CXX_FIXTURES).as_deref() != Ok("1"),
            "{REQUIRE_CXX_FIXTURES}=1: {summary}"
        );
        eprintln!("skipping: {summary}");
    }
}

/// Task R22 S2: clang-cl is discovered, not hard-coded. An override that
/// names no file is refused by the variable's name, and nothing else is
/// looked at in its place; a major other than the pin is passed over and
/// named, never used.
#[test]
fn clang_cl_discovery_refuses_an_absent_override_and_another_major_by_name() {
    let missing = std::env::temp_dir()
        .join("rdex-no-such-dir")
        .join("clang-cl.exe");
    match cxx_fixture::discover_clang_cl(
        Some(missing.clone().into_os_string()),
        std::env::var_os("PATH"),
        cxx_fixture::CLANG_CL_MAJOR,
    ) {
        Ok((path, banner)) => panic!("an override naming no file found {path:?} ({banner})"),
        Err(skip) => assert!(
            skip.reason.contains(cxx_fixture::CLANG_CL_OVERRIDE)
                && skip.reason.contains(&missing.display().to_string()),
            "the refusal names neither the override nor its path: {}",
            skip.reason
        ),
    }
    // The PATH search is exercised on a PATH known to hold the pinned major:
    // the override's own directory when the host names one, else the host's
    // PATH. A host whose stock LLVM is another major sets the override, which
    // is the documented answer; without this, the test would judge the order
    // of the host's PATH rather than the search.
    let search_path = std::env::var_os(cxx_fixture::CLANG_CL_OVERRIDE)
        .and_then(|path| {
            std::path::Path::new(&path)
                .parent()
                .map(|dir| dir.as_os_str().to_owned())
        })
        .or_else(|| std::env::var_os("PATH"));
    let pinned =
        cxx_fixture::discover_clang_cl(None, search_path.clone(), cxx_fixture::CLANG_CL_MAJOR);
    let (found, banner) = match pinned {
        Ok(found) => found,
        Err(skip) => {
            skip.require(REQUIRE_CXX_FIXTURES);
            return;
        }
    };
    assert!(banner.starts_with(cxx_fixture::CLANG_CL_MAJOR), "{banner}");
    // The same host asked for a major nobody has: the clang-cl found above
    // is named as another major, and refused.
    match cxx_fixture::discover_clang_cl(None, search_path, "clang version 99.") {
        Ok((path, banner)) => panic!("major 99 was found: {path:?} ({banner})"),
        Err(skip) => assert!(
            skip.reason.contains("only another major")
                && skip.reason.contains(&found.display().to_string())
                && skip.reason.contains(&banner),
            "the refusal does not name the clang-cl of another major: {}",
            skip.reason
        ),
    }
}

/// A toolset the host does not have is a skip that names it and the
/// toolsets it does have, never another toolset's compiler in its place.
#[test]
fn a_missing_toolset_is_refused_by_name() {
    let target = Target::MSVC_X64.with_msvc_toolset("14.99");
    match cxx_fixture::probe(target) {
        Ok(compiler) => panic!("toolset 14.99 was found: {compiler}"),
        Err(skip) => {
            eprintln!("{}", skip.reason);
            // On a host with no Visual Studio at all the reason says so
            // instead; either way it names the toolset asked for.
            assert!(
                skip.reason.contains("MSVC toolset 14.99"),
                "the refusal does not name the toolset: {}",
                skip.reason
            );
        }
    }
}

/// The compiler banner alone does not prove the static libraries came from
/// the same toolset. In a developer prompt cc can return no environment
/// overrides: without repointing inherited LIB, cl 14.44 links 14.52's CRT.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[test]
fn pinned_static_fixture_links_the_requested_msvc_libraries() {
    use pdb::FallibleIterator as _;
    use std::path::Path;
    let pin = "14.44";
    let target = Target::MSVC_X64
        .with_msvc_toolset(pin)
        .with_flags(&["/MT"], &[]);
    let Some(built) = build_or_skip("seh.c", target) else {
        return;
    };
    let mut pdb = pdb::PDB::open(std::fs::File::open(built.pdb.unwrap()).unwrap()).unwrap();
    let info = pdb.debug_information().unwrap();
    let mut modules = info.modules().unwrap();
    let mut seen = std::collections::BTreeSet::new();
    while let Some(module) = modules.next().unwrap() {
        let object = module.object_file_name();
        let path = Path::new(object.as_ref());
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let name = name.to_ascii_lowercase();
        if !matches!(name.as_str(), "libcmt.lib" | "libvcruntime.lib") {
            continue;
        }
        let expected = format!(r"\vc\tools\msvc\{pin}.");
        let normalized = object.replace('/', "\\").to_ascii_lowercase();
        assert!(
            normalized.contains(&expected) && normalized.ends_with(&format!(r"\lib\x64\{name}")),
            "pinned {pin} compiled the fixture but linked {object}"
        );
        seen.insert(name);
    }
    assert_eq!(
        seen,
        ["libcmt.lib".into(), "libvcruntime.lib".into()].into()
    );
}

#[cfg(windows)]
#[test]
fn pinned_search_rewrites_only_installed_toolset_components() {
    use std::path::Path;
    let root = Path::new(r"C:\Build Tools\VC\Tools\MSVC");
    let versions = [
        "14.44.1".to_owned(),
        "14.52.2".to_owned(),
        "14.53.1".to_owned(),
    ];
    let chosen = root.join(&versions[0]);
    let map = |s: &str| cxx_fixture::pinned_toolset_path(Path::new(s), root, &versions, &chosen);
    for path in [
        r"c:\build tools\vc\tools\msvc\14.52.2\lib\x86",
        r"C:\Build Tools\VC\Tools\MSVC\14.53.1\lib\x86",
    ] {
        assert_eq!(map(path), chosen.join(r"lib\x86"));
    }
    for unrelated in [
        r"C:\SDK\lib\x86",
        r"C:\Build Tools\VC\Tools\MSVC-extra\14.52.2\lib",
        r"C:\Build Tools\VC\Tools\MSVC\14.52.20\lib",
    ] {
        assert_eq!(map(unrelated), Path::new(unrelated));
    }
}
