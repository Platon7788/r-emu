//! The readers over a [`ParsedImage`] against the readers they replace —
//! VectRE request R1 (their IMG-5), task R1.
//!
//! # What this proves, and what it does not
//!
//! [`scope_seeds_from_parsed`], [`cxx_seeds_from_parsed`] and
//! [`pointer_tables_from_parsed`] read the exception, export and import
//! directories from a context shared between them instead of each reading
//! them again, and the old doors (`scope_seeds`, `cxx_seeds`,
//! `pointer_tables_with_diagnostics`) are now one-line wrappers that build a
//! fresh context and call them. So comparing the old doors with the new
//! readers compares the code with itself **except for where each directory
//! comes from**. That is what the corpus leg here proves, and all it proves:
//! a fresh context, one shared by all three readers in the order VectRE calls
//! them, and one whose directories were read first and handed in, give the
//! same seeds, pointer tables, diagnostics and errors (full `Debug`; an error
//! also by its `{:#}` chain and the typed error a caller downcasts to).
//!
//! **Since task FACADE2** the same holds for the function map:
//! `FunctionMap::of` is a wrapper over `FunctionMap::of_parsed`, and on
//! every image each context — the shared one after the three readers, and
//! the handed-in one with the delay-load imports handed in too — gives a map
//! `==` to `FunctionMap::of`'s, with the same fingerprint and the same
//! diagnostics. Equality with the builder before FACADE2 is the off-line
//! `function_map_digest.rs` (the fingerprint of every map, at two
//! revisions); the read count is `function_map::parsed_tests`.
//!
//! **Equality with the code before R1** (`36ac88f`) was shown **once,
//! off-line**, on the 26 corpus paths: `old_doors_digest.rs` (an `#[ignore]`d
//! test that says how to run it against a base revision) printed identical
//! digests of the old doors' output at `36ac88f` and at R1, and the review
//! reproduced it. It is not a gate step, and no per-host digest is checked
//! in (a Windows update would turn it into re-blessing).
//!
//! **What pins the lines R1 rewrote**, on every host, is the hand-built leg
//! (fix round 1, review F1), each fixture's answer stated before the reader
//! ran and asserted through every door: here, the scope-table funclets and
//! the C++ EH funclets read from a `.pdata` the context read and one handed
//! in, and a handed-in table that is not the image's (discarded, review F2);
//! in `pointer_tables_test.rs`, a leaf function whose jump table's range an
//! **export** bounds, and the imported Itanium vtables found through the
//! **import** slots.
//!
//! # The corpus
//!
//! * **Hand-built images** (always, on every host): the fixtures above; an x64
//!   image whose exception directory is refused; one whose `.pdata` names an
//!   `UNWIND_INFO` outside the image (the error the seed readers give per
//!   entry); and a PE32 image that declares `.pdata` (read as empty).
//! * **Shipped images** (`parsed_image_corpus`): 25 `System32` paths and 1
//!   `SysWOW64` path — every image the `pe_seeds` and `pointer_tables` host
//!   oracles read, `kernelbase.dll`, `ntdll.dll`, `shell32.dll` and
//!   `mshtml.dll` (VectRE's request names these four), the `function_map`
//!   host oracle's held-out images, and `SysWOW64\kernel32.dll` for PE32.
//!
//! # Host requirements
//!
//! The shipped leg needs Windows on x86-64; the test is compiled everywhere
//! and decides at run time. `RDEX_REQUIRE_PARSED_IMAGE_ORACLE=1` turns every
//! skip — this host not being one, or an image of the corpus missing (only
//! `appverifUI.dll` is optional, as elsewhere) — into a failure; `cargo
//! xtask gate` sets it.

mod host_files;
mod parsed_image_corpus;
mod pe_fixture;

use std::fmt::Debug;
use std::sync::atomic::{AtomicUsize, Ordering};

use parsed_image_corpus::{CORPUS, OPTIONAL};
use pe_fixture::*;
use rdex::function_map::FunctionMap;
use rdex::parsed_image::ParsedImage;
use rdex::pe_cxx_eh::EH_MAGIC_NUMBER3;
use rdex::pe_exception::{
    HandlerNames, PeExceptionError, PeRuntimeFunction, read_pe_exception_directory_typed,
};
use rdex::pe_exports::read_pe_exports_typed;
use rdex::pe_image::PeImage;
use rdex::pe_imports::{read_pe_delay_imports_typed, read_pe_imports_with_notes_typed};
use rdex::pe_seeds::{
    CxxFuncletKind, EntryKind, Seed, cxx_seeds, cxx_seeds_from_parsed, scope_seeds,
    scope_seeds_from_parsed,
};
use rdex::pointer_tables::{pointer_tables_from_parsed, pointer_tables_with_diagnostics};

/// The strict-mode variable this file answers to.
const REQUIRE_PARSED_IMAGE_ORACLE: &str = "RDEX_REQUIRE_PARSED_IMAGE_ORACLE";

/// How many tests here skipped for want of a Windows x86-64 host.
static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

/// Whether `RDEX_REQUIRE_PARSED_IMAGE_ORACLE=1` is set.
fn strict() -> bool {
    std::env::var(REQUIRE_PARSED_IMAGE_ORACLE).as_deref() == Ok("1")
}

/// Whether this host can run the System32 leg; a skip is a failure under
/// the strict variable.
fn oracle_check(host_is_windows_x86_64: bool, strict: bool) -> bool {
    if host_is_windows_x86_64 {
        return true;
    }
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "{REQUIRE_PARSED_IMAGE_ORACLE}=1 but this host is not Windows on x86-64: the System32 images the parsed-image readers are compared over are not here, so this test verified nothing"
        );
    }
    eprintln!(
        "skipping: this host is not Windows on x86-64, so it has no System32 images to compare the parsed-image readers over"
    );
    false
}

#[test]
fn strict_mode_panics_on_skip() {
    let before = ORACLE_SKIPPED.load(Ordering::Relaxed);
    let result = std::panic::catch_unwind(|| oracle_check(false, true));
    assert!(result.is_err(), "strict mode must panic on a skip");
    assert!(
        ORACLE_SKIPPED.load(Ordering::Relaxed) > before,
        "a strict-mode skip must still be counted before it panics"
    );
}

#[test]
fn lenient_mode_skips_quietly() {
    assert!(!oracle_check(false, false));
}

// ===========================================================================
// The comparison
// ===========================================================================

/// `old` and `new` render the same, with `what` and `label` in the message.
fn same<T: Debug>(label: &str, what: &str, old: &T, new: &T) {
    let (old, new) = (format!("{old:#?}"), format!("{new:#?}"));
    if old != new {
        let at = old
            .lines()
            .zip(new.lines())
            .position(|(a, b)| a != b)
            .unwrap_or(old.lines().count().min(new.lines().count()));
        let context = |text: &str| {
            text.lines()
                .skip(at.saturating_sub(3))
                .take(8)
                .collect::<Vec<_>>()
                .join("\n")
        };
        panic!(
            "{label}: {what} differs between the old reader and the parsed-image reader, first at line {at} of the Debug rendering\n--- old ---\n{}\n--- new ---\n{}",
            context(&old),
            context(&new)
        );
    }
}

/// A seed reader's result, errors compared by chain, `Debug` and the typed
/// error inside.
fn same_seeds(
    label: &str,
    what: &str,
    old: &anyhow::Result<(Vec<rdex::pe_seeds::Seed>, rdex::Diagnostics)>,
    new: &anyhow::Result<(Vec<rdex::pe_seeds::Seed>, rdex::Diagnostics)>,
) {
    match (old, new) {
        (Ok(old), Ok(new)) => same(label, what, old, new),
        (Err(old), Err(new)) => {
            assert_eq!(
                format!("{old:#}"),
                format!("{new:#}"),
                "{label}: {what} error chain"
            );
            assert_eq!(
                format!("{old:?}"),
                format!("{new:?}"),
                "{label}: {what} error Debug"
            );
            assert_eq!(
                old.downcast_ref::<PeExceptionError>(),
                new.downcast_ref::<PeExceptionError>(),
                "{label}: {what} typed error"
            );
        }
        (old, new) => panic!(
            "{label}: {what}: the old reader returned {} and the parsed-image reader {}",
            if old.is_ok() { "a result" } else { "an error" },
            if new.is_ok() { "a result" } else { "an error" },
        ),
    }
}

/// How the context was given its directories.
#[derive(Clone, Copy, Debug)]
enum Context {
    /// [`ParsedImage::new`]: each directory read on first use.
    ReadsItself,
    /// Every directory the typed readers accept, handed in first.
    HandedIn,
}

/// What was compared for one image, for the summary line.
struct Compared {
    scope: usize,
    cxx: usize,
    tables: usize,
    pdata: Option<usize>,
    functions: usize,
}

/// The function map built the old way (`FunctionMap::of`) and over a
/// context are one map: `==`, the same fingerprint, the same diagnostics
/// (task FACADE2 B1).
fn same_map(label: &str, old: &FunctionMap, new: &FunctionMap) {
    assert!(
        old == new,
        "{label}: FunctionMap::of_parsed is not == FunctionMap::of"
    );
    assert_eq!(
        old.fingerprint(),
        new.fingerprint(),
        "{label}: FunctionMap fingerprint"
    );
    same(
        label,
        "FunctionMap diagnostics",
        old.diagnostics(),
        new.diagnostics(),
    );
}

/// Compares the three readers and the function map, old and new, over
/// `image`, both contexts.
fn compare_image(label: &str, image: &PeImage) -> Compared {
    let imports = rdex::pe_imports::read_pe_imports_typed(image).unwrap_or_default();
    let exports = read_pe_exports_typed(image).unwrap_or_default();
    let names = HandlerNames::new(image, &imports, &exports);
    let resolver = |va: u64| names.resolve_or_identify(va);

    let old_scope = scope_seeds(image, &resolver);
    let old_cxx = cxx_seeds(image, &resolver);
    let old_tables = pointer_tables_with_diagnostics(image, None, &[]);
    let old_map = FunctionMap::of(image, None);

    let pdata = read_pe_exception_directory_typed(image);
    let pdata_len = pdata.as_ref().ok().map(Vec::len);
    let listed_exports = read_pe_exports_typed(image);
    let listed_imports = read_pe_imports_with_notes_typed(image);
    let listed_delay = read_pe_delay_imports_typed(image);
    for context in [Context::ReadsItself, Context::HandedIn] {
        let mut parsed = ParsedImage::new(image);
        if let Context::HandedIn = context {
            if let Ok(functions) = &pdata {
                parsed = parsed.with_exception_directory(&functions[..]);
            }
            if let Ok(exports) = &listed_exports {
                parsed = parsed.with_exports(&exports[..]);
            }
            if let Ok((imports, notes)) = &listed_imports {
                parsed = parsed.with_imports(&imports[..], &notes[..]);
            }
            if let Ok(delay) = &listed_delay {
                parsed = parsed.with_delay_imports(&delay[..]);
            }
        }
        let label = format!("{label} ({context:?})");
        // VectRE's order: the seeds, then the pointer tables, then the
        // function map, one context.
        same_seeds(
            &label,
            "scope_seeds",
            &old_scope,
            &scope_seeds_from_parsed(&parsed, &resolver),
        );
        same_seeds(
            &label,
            "cxx_seeds",
            &old_cxx,
            &cxx_seeds_from_parsed(&parsed, &resolver),
        );
        same(
            &label,
            "pointer tables",
            &old_tables,
            &pointer_tables_from_parsed(&parsed, None, &[]),
        );
        same_map(&label, &old_map, &FunctionMap::of_parsed(&parsed, None));
    }
    Compared {
        scope: old_scope.as_ref().map_or(0, |(seeds, _)| seeds.len()),
        cxx: old_cxx.as_ref().map_or(0, |(seeds, _)| seeds.len()),
        tables: old_tables.as_ref().map_or(0, |(tables, _)| tables.len()),
        pdata: pdata_len,
        functions: old_map.functions().len(),
    }
}

// ===========================================================================
// Hand-built images: the refusals
// ===========================================================================

fn code() -> Vec<u8> {
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    code.finish()
}

/// A refused exception directory (37 bytes, not a whole number of entries):
/// both seed readers fail with the same `PeExceptionError`, and the
/// pointer-table pass carries on without `.pdata` and says why (`PE0065`),
/// the same sentence.
#[test]
fn a_refused_exception_directory_is_the_same_refusal_in_every_reader() {
    let mut blob = build_exception_blob(&[(TEXT_RVA, TEXT_RVA + 1, TEXT_RVA)]);
    blob.push(0);
    let file = Fixture::x64()
        .section(Section::text(code()))
        .exception_directory(PDATA_RVA, &blob)
        .build();
    let image = PeImage::load(&file).expect("loads");
    let refusal = read_pe_exception_directory_typed(&image).expect_err("37 bytes is refused");
    compare_image("refused .pdata", &image);
    let parsed = ParsedImage::new(&image);
    let error = scope_seeds_from_parsed(&parsed, &|_| None).expect_err("refused");
    assert_eq!(error.downcast_ref::<PeExceptionError>(), Some(&refusal));
    let error = cxx_seeds_from_parsed(&parsed, &|_| None).expect_err("refused");
    assert_eq!(error.downcast_ref::<PeExceptionError>(), Some(&refusal));
    let (_, diagnostics) = pointer_tables_from_parsed(&parsed, None, &[]).expect("carries on");
    pe0065_quotes_the_refusal("refused .pdata", &diagnostics, &refusal);
    let (_, diagnostics) = pointer_tables_with_diagnostics(&image, None, &[]).expect("carries on");
    pe0065_quotes_the_refusal("refused .pdata, old door", &diagnostics, &refusal);
}

/// The pointer-table pass's `PE0065` for a refused `.pdata` quotes the
/// refusal in the sentence the `anyhow` door gives, `{:#}` of
/// `anyhow::Error::from(refusal)` — the sentence the HANDOFF promises is
/// unchanged (fix round 2, re-review F1-r: `{:?}` in its place stayed green
/// while only `contains("PE0065")` was asserted).
fn pe0065_quotes_the_refusal(
    label: &str,
    diagnostics: &rdex::Diagnostics,
    refusal: &PeExceptionError,
) {
    let sentence = format!("{:#}", anyhow::Error::from(refusal.clone()));
    let found = diagnostics.by_code("PE0065");
    assert_eq!(found.len(), 1, "{label}: one PE0065: {diagnostics}");
    assert!(
        found[0].message.contains(&sentence),
        "{label}: PE0065 must quote the refusal as `{sentence}`, but said: {}",
        found[0].message
    );
}

/// An entry whose `UNWIND_INFO` lies outside the image: the seed readers'
/// own per-entry error, the same through the context.
#[test]
fn an_unreadable_unwind_info_is_the_same_error() {
    let blob = build_exception_blob(&[(TEXT_RVA, TEXT_RVA + 1, 0x7FFF_0000)]);
    let file = Fixture::x64()
        .section(Section::text(code()))
        .exception_directory(PDATA_RVA, &blob)
        .build();
    let image = PeImage::load(&file).expect("loads");
    assert!(
        scope_seeds(&image, &|_| None).is_err(),
        "the fixture must make the old reader fail, or this compares nothing"
    );
    compare_image("unreadable UNWIND_INFO", &image);
}

/// A PE32 image that declares `.pdata`: read as empty by every reader.
#[test]
fn a_pe32_image_is_the_same() {
    let file = Fixture::x86()
        .section(Section::text(code()))
        .exception_directory(
            PDATA_RVA,
            &build_exception_blob(&[(TEXT_RVA, TEXT_RVA + 1, 0)]),
        )
        .build();
    let image = PeImage::load(&file).expect("loads");
    compare_image("PE32 with .pdata", &image);
}

// ===========================================================================
// Hand-built images: the rewritten lines, pinned (fix round 1, review F1)
// ===========================================================================

/// Where each fixture's handler, funclets and `UNWIND_INFO` sit.
const SCOPE_FILTER_RVA: u32 = TEXT_RVA + 0x100;
const SCOPE_FINALLY_RVA: u32 = TEXT_RVA + 0x110;
const THUNK_RVA: u32 = TEXT_RVA + 0x200;
const CXX_HANDLER_RVA: u32 = TEXT_RVA + 0x220;
const CXX_UNWIND_FUNCLET_RVA: u32 = TEXT_RVA + 0x120;
const CXX_CATCH_RVA: u32 = TEXT_RVA + 0x130;
const UNWIND_INFO_RVA: u32 = DATA_RVA + 0x200;
const FUNC_INFO_RVA: u32 = DATA_RVA + 0x300;

/// `UNWIND_INFO` version 1, `EHANDLER | UHANDLER`, no codes, the handler
/// RVA, then `data`.
fn unwind_info(handler_rva: u32, data: &[u8]) -> Vec<u8> {
    let mut bytes = vec![(3 << 3) | 1, 0, 0, 0];
    bytes.extend_from_slice(&handler_rva.to_le_bytes());
    bytes.extend_from_slice(data);
    bytes
}

fn put(data: &mut [u8], rva: u32, bytes: &[u8]) {
    let at = (rva - DATA_RVA) as usize;
    data[at..at + bytes.len()].copy_from_slice(bytes);
}

/// An x64 image with **two** handled functions, so a reader that skips or
/// loses an entry of `.pdata` changes the answer:
/// * `TEXT_RVA..+0x30`, behind an `FF 25` import thunk to
///   `ntdll!__C_specific_handler`, with a scope table of a filter
///   (`SCOPE_FILTER_RVA`), an `EXCEPTION_EXECUTE_HANDLER` record (no seed)
///   and a `__finally` (`SCOPE_FINALLY_RVA`);
/// * `TEXT_RVA+0x40..+0x70`, behind a local handler the resolver names
///   `__CxxFrameHandler3`, whose v3 `FuncInfo` (laid out as `ehdata.h`
///   states it, as in `pe_cxx_eh_test.rs`) has one unwind funclet
///   (`CXX_UNWIND_FUNCLET_RVA`) and one `catch(...)` (`CXX_CATCH_RVA`).
///
/// An export directory is in `.data` too, so every directory the context
/// holds is present.
fn handled_image() -> Vec<u8> {
    let imports = build_import_blob(
        RDATA_RVA,
        8,
        &[Library::new(
            "ntdll.dll",
            &[Wanted::Name("__C_specific_handler")],
        )],
    );
    let mut code = vec![0xC3u8; 0x300];
    let disp = i64::from(imports.slot_of("__C_specific_handler")) - i64::from(THUNK_RVA + 6);
    let at = (THUNK_RVA - TEXT_RVA) as usize;
    code[at..at + 2].copy_from_slice(&[0xFF, 0x25]);
    code[at + 2..at + 6].copy_from_slice(&(disp as i32).to_le_bytes());

    let exports = build_export_blob(
        DATA_RVA,
        "handled.dll",
        1,
        &[(Some("Handled"), Exported::Rva(TEXT_RVA))],
    );
    let mut data = exports.bytes.clone();
    assert!(
        data.len() <= 0x200,
        "the export blob fits before the UNWIND_INFOs"
    );
    data.resize(0x400, 0);

    // The scope table: count, then (begin, end, handler, jump target).
    let mut scope = 3u32.to_le_bytes().to_vec();
    for record in [
        [TEXT_RVA, TEXT_RVA + 0x10, SCOPE_FILTER_RVA, TEXT_RVA + 0x08],
        [TEXT_RVA + 0x10, TEXT_RVA + 0x20, 1, TEXT_RVA + 0x18],
        [TEXT_RVA + 0x20, TEXT_RVA + 0x30, SCOPE_FINALLY_RVA, 0],
    ] {
        for field in record {
            scope.extend_from_slice(&field.to_le_bytes());
        }
    }
    let scope_info = unwind_info(THUNK_RVA, &scope);
    put(&mut data, UNWIND_INFO_RVA, &scope_info);
    let cxx_info_rva = UNWIND_INFO_RVA + 0x80;
    put(
        &mut data,
        cxx_info_rva,
        &unwind_info(CXX_HANDLER_RVA, &FUNC_INFO_RVA.to_le_bytes()),
    );

    // The v3 x64 FuncInfo (`ehdata.h` `FuncInfo`, all RVAs).
    let fi = FUNC_INFO_RVA;
    let (unwind_map, try_map, handlers, ip_map) = (fi + 0x40, fi + 0x60, fi + 0x80, fi + 0xA0);
    let mut words = |rva: u32, values: &[u32]| {
        for (i, value) in values.iter().enumerate() {
            put(&mut data, rva + 4 * i as u32, &value.to_le_bytes());
        }
    };
    words(
        fi,
        &[
            EH_MAGIC_NUMBER3,
            2, // maxState
            unwind_map,
            1, // nTryBlocks
            try_map,
            2, // nIPMapEntries
            ip_map,
            0x50, // dispUwindHelp
            0,    // dispESTypeList
            0,    // EHFlags
        ],
    );
    // Unwind map: state 0 -> -1, no action; state 1 -> 0, the funclet.
    words(unwind_map, &[u32::MAX, 0, 0, CXX_UNWIND_FUNCLET_RVA]);
    // Try block [0, 0], catches up to 1, one handler.
    words(try_map, &[0, 0, 1, 1, handlers]);
    // One `catch(...)`: adjectives HT_IsStdDotDot, no type, no object.
    words(handlers, &[0x40, 0, 0, CXX_CATCH_RVA, 0x38]);
    // IP map: the function's start in state -1, then state 0.
    words(ip_map, &[TEXT_RVA + 0x40, u32::MAX, TEXT_RVA + 0x48, 0]);

    Fixture::x64()
        .section(Section::text(code))
        .imports(&imports)
        .section(Section::data(data))
        .directory(
            DIRECTORY_EXPORT,
            exports.directory_rva,
            exports.directory_size,
        )
        .exception_directory(
            PDATA_RVA,
            &build_exception_blob(&[
                (TEXT_RVA, TEXT_RVA + 0x30, UNWIND_INFO_RVA),
                (TEXT_RVA + 0x40, TEXT_RVA + 0x70, cxx_info_rva),
            ]),
        )
        .build()
}

/// The handler names of [`handled_image`]: the import thunk resolves to
/// `__C_specific_handler` through the image's imports, and the local C++
/// handler is named as a PDB would name it.
fn handled_names(image: &PeImage) -> impl Fn(u64) -> Option<String> + '_ {
    let imports = rdex::pe_imports::read_pe_imports_typed(image).expect("imports");
    let exports = read_pe_exports_typed(image).expect("exports");
    let base = image.base();
    move |va: u64| {
        if va == base + u64::from(CXX_HANDLER_RVA) {
            return Some("__CxxFrameHandler3".to_string());
        }
        HandlerNames::new(image, &imports, &exports).resolve(va)
    }
}

/// Every door a seed reader has after R1: the old one, a context reading
/// itself, and one with every directory handed in (checked: none discarded).
fn seed_doors<'a>(
    image: &'a PeImage,
    pdata: &'a [PeRuntimeFunction],
    exports: &'a [rdex::pe_exports::PeExport],
    imports: &'a (
        Vec<rdex::pe_imports::PeImport>,
        Vec<rdex::pe_imports::ImportNote>,
    ),
) -> Vec<(&'static str, Option<ParsedImage<'a>>)> {
    let handed = ParsedImage::new(image)
        .with_exception_directory(pdata)
        .with_exports(exports)
        .with_imports(&imports.0[..], &imports.1[..]);
    assert!(handed.discarded().is_empty(), "{:?}", handed.discarded());
    vec![
        ("old", None),
        ("shared", Some(ParsedImage::new(image))),
        ("handed in", Some(handed)),
    ]
}

/// The scope-table funclets and the C++ EH funclets of [`handled_image`],
/// stated before the readers ran, through every door: the `.pdata` the
/// context read and the one handed in are the lines R1 rewrote
/// (`exception_directory_of`).
#[test]
fn the_scope_and_cxx_funclets_of_a_hand_built_image_through_every_door() {
    let file = handled_image();
    let image = PeImage::load(&file).expect("loads");
    let base = image.base();
    let names = handled_names(&image);
    let pdata = read_pe_exception_directory_typed(&image).expect("pdata");
    let exports = read_pe_exports_typed(&image).expect("exports");
    let imports = read_pe_imports_with_notes_typed(&image).expect("imports");
    let scope_expected = vec![
        Seed::new(base + u64::from(SCOPE_FILTER_RVA), EntryKind::ScopeFilter),
        Seed::new(base + u64::from(SCOPE_FINALLY_RVA), EntryKind::ScopeHandler),
    ];
    let cxx_expected = vec![
        Seed::new(
            base + u64::from(CXX_UNWIND_FUNCLET_RVA),
            EntryKind::CxxFunclet {
                kind: CxxFuncletKind::UnwindAction,
            },
        ),
        Seed::new(
            base + u64::from(CXX_CATCH_RVA),
            EntryKind::CxxFunclet {
                kind: CxxFuncletKind::Catch,
            },
        ),
    ];
    for (door, parsed) in seed_doors(&image, &pdata, &exports, &imports) {
        let (scope, scope_diagnostics) = match &parsed {
            None => scope_seeds(&image, &names),
            Some(parsed) => scope_seeds_from_parsed(parsed, &names),
        }
        .unwrap_or_else(|error| panic!("{door}: {error:#}"));
        assert_eq!(scope, scope_expected, "{door}: scope seeds");
        assert!(scope_diagnostics.is_empty(), "{door}: {scope_diagnostics}");
        let (cxx, cxx_diagnostics) = match &parsed {
            None => cxx_seeds(&image, &names),
            Some(parsed) => cxx_seeds_from_parsed(parsed, &names),
        }
        .unwrap_or_else(|error| panic!("{door}: {error:#}"));
        assert_eq!(
            cxx, cxx_expected,
            "{door}: C++ EH seeds ({cxx_diagnostics})"
        );
    }
}

/// Review F2: a `.pdata` the reader refuses, with an **empty table handed
/// in** in its place (what `pdata.as_deref().unwrap_or(&[])` would do): the
/// table is discarded, so both seed readers still fail with today's
/// `PeExceptionError` and the pointer-table pass still says `PE0065` in
/// today's sentence. And the refusal handed in whole gives the same.
#[test]
fn an_empty_table_in_place_of_a_refusal_is_discarded_and_the_refusal_survives() {
    let mut blob = build_exception_blob(&[(TEXT_RVA, TEXT_RVA + 1, TEXT_RVA)]);
    blob.push(0);
    let file = Fixture::x64()
        .section(Section::text(code()))
        .exception_directory(PDATA_RVA, &blob)
        .build();
    let image = PeImage::load(&file).expect("loads");
    let refusal = read_pe_exception_directory_typed(&image).expect_err("37 bytes is refused");
    let old_scope = scope_seeds(&image, &|_| None).expect_err("refused");
    let old_tables = pointer_tables_with_diagnostics(&image, None, &[]).expect("carries on");
    let empty = ParsedImage::new(&image).with_exception_directory(&[][..]);
    assert_eq!(empty.discarded().len(), 1, "{:?}", empty.discarded());
    let whole = ParsedImage::new(&image).with_exception_directory_result(Err(&refusal));
    assert!(whole.discarded().is_empty());
    for (door, parsed) in [("empty handed in", empty), ("refusal handed in", whole)] {
        let error = scope_seeds_from_parsed(&parsed, &|_| None).expect_err(door);
        assert_eq!(format!("{error:#}"), format!("{old_scope:#}"), "{door}");
        assert_eq!(
            error.downcast_ref::<PeExceptionError>(),
            Some(&refusal),
            "{door}"
        );
        let error = cxx_seeds_from_parsed(&parsed, &|_| None).expect_err(door);
        assert_eq!(
            error.downcast_ref::<PeExceptionError>(),
            Some(&refusal),
            "{door}"
        );
        let tables = pointer_tables_from_parsed(&parsed, None, &[]).expect("carries on");
        pe0065_quotes_the_refusal(door, &tables.1, &refusal);
        same("refused .pdata", door, &old_tables, &tables);
    }
}

/// Review F2: another image's `.pdata` handed in is discarded, and the
/// answers are this image's.
#[test]
fn a_table_from_another_image_is_discarded() {
    let file = handled_image();
    let image = PeImage::load(&file).expect("loads");
    let names = handled_names(&image);
    let other_file = Fixture::x64()
        .section(Section::text(code()))
        .exception_directory(
            PDATA_RVA,
            &build_exception_blob(&[
                (TEXT_RVA, TEXT_RVA + 0x2, UNWIND_INFO_RVA),
                (TEXT_RVA + 0x40, TEXT_RVA + 0x42, UNWIND_INFO_RVA),
            ]),
        )
        .build();
    let other = PeImage::load(&other_file).expect("loads");
    let foreign = read_pe_exception_directory_typed(&other).expect("pdata");
    assert_eq!(foreign.len(), 2, "the same length, so only the ends tell");
    let parsed = ParsedImage::new(&image).with_exception_directory(foreign);
    assert_eq!(parsed.discarded().len(), 1, "{:?}", parsed.discarded());
    same_seeds(
        "another image's .pdata",
        "scope_seeds",
        &scope_seeds(&image, &names),
        &scope_seeds_from_parsed(&parsed, &names),
    );
    same_seeds(
        "another image's .pdata",
        "cxx_seeds",
        &cxx_seeds(&image, &names),
        &cxx_seeds_from_parsed(&parsed, &names),
    );
    same(
        "another image's .pdata",
        "pointer tables",
        &pointer_tables_with_diagnostics(&image, None, &[]),
        &pointer_tables_from_parsed(&parsed, None, &[]),
    );
}

// ===========================================================================
// Shipped images
// ===========================================================================

/// Every corpus image (`parsed_image_corpus`) through every door. Always
/// compiled: on a host that is not Windows on x86-64 it skips, and under
/// the strict variable it fails (fix round 1, review F4 — the
/// `pointer_tables_host_oracle.rs` pattern).
#[test]
fn every_corpus_image_gives_the_same_seeds_tables_and_diagnostics_through_a_parsed_image() {
    if !oracle_check(cfg!(all(windows, target_arch = "x86_64")), strict()) {
        return;
    }
    let mut compared = 0usize;
    let mut missing = Vec::new();
    for path in CORPUS {
        let name = path.rsplit('\\').next().unwrap_or(path);
        let file = match host_files::read(path) {
            Ok(file) => file,
            Err(error) => {
                // An optional image excuses its absence only.
                if !(OPTIONAL.contains(&name) && error.is_absent()) {
                    missing.push(error.to_string());
                }
                eprintln!("not compared: {error}");
                continue;
            }
        };
        let image = PeImage::load(&file).unwrap_or_else(|error| panic!("{path}: {error:#}"));
        let started = std::time::Instant::now();
        let seen = compare_image(name, &image);
        eprintln!(
            "{name}: .pdata {}, scope seeds {}, C++ EH seeds {}, pointer tables {}, function map {} functions, the same in both contexts ({:.1?})",
            seen.pdata.map_or("refused".to_string(), |n| n.to_string()),
            seen.scope,
            seen.cxx,
            seen.tables,
            seen.functions,
            started.elapsed()
        );
        compared += 1;
    }
    assert!(
        missing.is_empty() || !strict(),
        "{REQUIRE_PARSED_IMAGE_ORACLE}=1 but corpus images are missing, so they were not compared: {missing:?}"
    );
    assert!(compared > 0, "no corpus image was compared");
}

#[test]
fn blank_handler_labels_are_not_evidence() {
    let image = PeImage::load(&handled_image()).unwrap();
    let names = handled_names(&image);
    let cxx = image.base() + u64::from(CXX_HANDLER_RVA);
    let absent = |va| if va == cxx { None } else { names(va) };
    let expected = cxx_seeds(&image, &absent).unwrap();
    assert_eq!(expected.1.by_code("PE0032").len(), 1);

    let imports = rdex::read_pe_imports(&image).unwrap();
    let exports = rdex::read_pe_exports(&image).unwrap();
    let file = HandlerNames::new(&image, &imports, &exports);
    let thunk = image.base() + u64::from(THUNK_RVA);
    let known = file.resolve(thunk).expect("the fixture's named import");
    for blank in ["", " \t", "crt!", "__imp_", "crt!__imp_ "] {
        let provider = |va| {
            if va == cxx {
                Some(blank.to_owned())
            } else {
                names(va)
            }
        };
        assert_eq!(
            file.resolve_with(&|_| Some(blank.to_owned()), thunk)
                .as_deref(),
            Some(known.as_str())
        );
        assert_eq!(cxx_seeds(&image, &provider).unwrap(), expected);
    }
    // A real caller label still takes precedence over the file name.
    assert_eq!(
        file.resolve_with(&|_| Some("custom".to_owned()), thunk)
            .as_deref(),
        Some("custom")
    );
}

#[test]
fn opaque_handler_names_do_not_certify_cpp_coverage() {
    let image = PeImage::load(&handled_image()).unwrap();
    let parsed = ParsedImage::new(&image);
    let names = handled_names(&image);
    let cxx = image.base() + u64::from(CXX_HANDLER_RVA);
    let scope = image.base() + u64::from(THUNK_RVA);

    let (complete, known) = cxx_seeds(&image, &names).unwrap();
    assert_eq!(complete.len(), 2);
    assert!(known.degraded().is_empty());

    let (partial, missing) =
        cxx_seeds(&image, &|va| if va == cxx { None } else { names(va) }).unwrap();
    assert!(partial.is_empty());
    assert_eq!(missing.by_code("PE0032").len(), 1);

    let opaque = |va| {
        if va == cxx {
            Some("private_language_handler".to_owned())
        } else {
            names(va)
        }
    };
    for (seeds, diagnostics) in [
        cxx_seeds(&image, &opaque).unwrap(),
        cxx_seeds_from_parsed(&parsed, &opaque).unwrap(),
    ] {
        assert_eq!(seeds, partial);
        assert_eq!(diagnostics, missing, "a label is not proof of a layout");
    }

    // This spelling remains Other for dispatch but has a known C scope layout.
    let known_scope = |va| {
        if va == scope {
            Some("__C_specific_handler_noexcept".to_owned())
        } else {
            names(va)
        }
    };
    assert_eq!(cxx_seeds(&image, &known_scope).unwrap(), (complete, known));
}

#[test]
fn unnamed_cxx_handler_reports_uncertain_coverage_once() {
    let image = PeImage::load(&handled_image()).unwrap();
    let names = handled_names(&image);
    let handler = image.base() + u64::from(CXX_HANDLER_RVA);
    let unresolved = |va| if va == handler { None } else { names(va) };
    let (complete, named_diag) = cxx_seeds(&image, &names).unwrap();
    let (bare, diag) = cxx_seeds(&image, &unresolved).unwrap();
    assert!(!complete.is_empty() && bare.len() < complete.len());
    assert!(named_diag.degraded().is_empty());
    let n = diag
        .degraded()
        .iter()
        .filter(|d| d.code == "PE0032")
        .count();
    eprintln!(
        "coverage fixture: named={}, unresolved={}, degraded PE0032={n}",
        complete.len(),
        bare.len()
    );
    assert_eq!(n, 1, "partial coverage was not reported once");
    let parsed = rdex::ParsedImage::new(&image);
    let (cached, cached_diag) = cxx_seeds_from_parsed(&parsed, &unresolved).unwrap();
    assert_eq!(bare, cached);
    assert_eq!(cached_diag, diag);
}

#[test]
fn function_map_preserves_uncertain_cxx_coverage() {
    let image = PeImage::load(&handled_image()).unwrap();
    let parsed = rdex::ParsedImage::new(&image);
    let names = handled_names(&image);
    let local = image.base() + u64::from(CXX_HANDLER_RVA);
    let (_, seed_diag) =
        cxx_seeds(&image, &|va| if va == local { None } else { names(va) }).unwrap();
    let code = rdex::diagnostics::CXX_HANDLER_COVERAGE_UNKNOWN;
    let matching = |diag: &rdex::diagnostics::Diagnostics| {
        diag.iter()
            .filter(|entry| entry.code == code)
            .cloned()
            .collect::<Vec<_>>()
    };
    let expected = matching(&seed_diag);
    assert_eq!(expected.len(), 1);
    assert_eq!(expected[0].severity, rdex::diagnostics::Severity::Degraded);
    let direct = rdex::function_map::FunctionMap::of(&image, None);
    let cached = rdex::function_map::FunctionMap::of_parsed(&parsed, None);
    let observed = matching(direct.diagnostics());
    let reused = matching(cached.diagnostics());
    eprintln!(
        "PE0032: seeds={} map={} parsed_map={}",
        expected.len(),
        observed.len(),
        reused.len()
    );
    assert_eq!(
        observed, expected,
        "function map must preserve C++ coverage uncertainty"
    );
    assert_eq!(reused, expected);
}
