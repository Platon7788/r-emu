//! The readers over a [`ParsedImage`] against the readers they replace —
//! VectRE request R1 (their IMG-5), task R1.
//!
//! [`scope_seeds_from_parsed`], [`cxx_seeds_from_parsed`] and
//! [`pointer_tables_from_parsed`] read the exception, export and import
//! directories from a context shared between them instead of each reading
//! them again. That is a change to *where* a directory is read, and nothing
//! else may change: for every image here, the seeds, the pointer tables,
//! **and** the diagnostics and errors of each new reader are compared with
//! the old reader's by their full `Debug` rendering, over two contexts — one
//! that reads each directory itself (shared by all three readers, in the
//! order VectRE calls them), and one whose directories the caller read first
//! and handed in (`with_exception_directory`, `with_exports`,
//! `with_imports`), which is what VectRE's `open_pe` does. An error is
//! compared by its `{:#}` chain, its `Debug`, and the typed error a caller
//! downcasts to.
//!
//! # The corpus
//!
//! * **Hand-built images** (always, on every host): an x64 image whose
//!   exception directory is refused, one whose `.pdata` names an
//!   `UNWIND_INFO` outside the image (the error the seed readers give per
//!   entry), and a PE32 image that declares `.pdata` (read as empty).
//! * **Shipped `System32` images**: every image the `pe_seeds` and
//!   `pointer_tables` host oracles read, plus `kernelbase.dll`, `ntdll.dll`,
//!   `shell32.dll` and `mshtml.dll` (VectRE's request names these four), the
//!   `function_map` host oracle's held-out images, and `SysWOW64\kernel32.dll`
//!   for the PE32 path.
//!
//! # Host requirements
//!
//! Windows on x86-64. `RDEX_REQUIRE_PARSED_IMAGE_ORACLE=1` turns every skip
//! — this host not being one, or an image of the corpus missing (only
//! `appverifUI.dll` is optional elsewhere, and it is optional here too) —
//! into a failure; `cargo xtask gate` sets it.

mod pe_fixture;

use std::fmt::Debug;
use std::sync::atomic::{AtomicUsize, Ordering};

use pe_fixture::*;
use rdex::parsed_image::ParsedImage;
use rdex::pe_exception::{HandlerNames, PeExceptionError, read_pe_exception_directory_typed};
use rdex::pe_exports::read_pe_exports_typed;
use rdex::pe_image::PeImage;
use rdex::pe_imports::read_pe_imports_with_notes_typed;
use rdex::pe_seeds::{cxx_seeds, cxx_seeds_from_parsed, scope_seeds, scope_seeds_from_parsed};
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
}

/// Compares the three readers, old and new, over `image`, both contexts.
fn compare_image(label: &str, image: &PeImage) -> Compared {
    let imports = rdex::pe_imports::read_pe_imports_typed(image).unwrap_or_default();
    let exports = read_pe_exports_typed(image).unwrap_or_default();
    let names = HandlerNames::new(image, &imports, &exports);
    let resolver = |va: u64| names.resolve_or_identify(va);

    let old_scope = scope_seeds(image, &resolver);
    let old_cxx = cxx_seeds(image, &resolver);
    let old_tables = pointer_tables_with_diagnostics(image, None, &[]);

    let pdata = read_pe_exception_directory_typed(image);
    let pdata_len = pdata.as_ref().ok().map(Vec::len);
    let listed_exports = read_pe_exports_typed(image);
    let listed_imports = read_pe_imports_with_notes_typed(image);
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
        }
        let label = format!("{label} ({context:?})");
        // VectRE's order: the seeds, then the pointer tables, one context.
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
    }
    Compared {
        scope: old_scope.as_ref().map_or(0, |(seeds, _)| seeds.len()),
        cxx: old_cxx.as_ref().map_or(0, |(seeds, _)| seeds.len()),
        tables: old_tables.as_ref().map_or(0, |(tables, _)| tables.len()),
        pdata: pdata_len,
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
    assert!(
        diagnostics.to_string().contains("PE0065"),
        "the pass names the refused directory: {diagnostics}"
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
// Shipped images
// ===========================================================================

/// The corpus (module doc): the `pe_seeds` oracle's seven, the
/// `pointer_tables` oracle's, VectRE's four, the held-out images, one PE32.
#[allow(dead_code)]
const CORPUS: &[&str] = &[
    // pe_seeds_host_oracle.rs REFERENCE_MODULES
    "C:\\Windows\\System32\\wintrust.dll",
    "C:\\Windows\\System32\\netapi32.dll",
    "C:\\Windows\\System32\\winhttp.dll",
    "C:\\Windows\\System32\\esent.dll",
    "C:\\Windows\\System32\\shlwapi.dll",
    "C:\\Windows\\System32\\dbghelp.dll",
    "C:\\Windows\\System32\\appverifUI.dll",
    // pointer_tables_host_oracle.rs
    "C:\\Windows\\System32\\combase.dll",
    "C:\\Windows\\System32\\ole32.dll",
    "C:\\Windows\\System32\\WindowsCodecs.dll",
    "C:\\Windows\\System32\\ExplorerFrame.dll",
    "C:\\Windows\\System32\\twinapi.appcore.dll",
    "C:\\Windows\\System32\\msctf.dll",
    "C:\\Windows\\System32\\user32.dll",
    "C:\\Windows\\System32\\ucrtbase.dll",
    // VectRE's request (kernelbase, ntdll, shell32, mshtml)
    "C:\\Windows\\System32\\kernelbase.dll",
    "C:\\Windows\\System32\\ntdll.dll",
    "C:\\Windows\\System32\\shell32.dll",
    "C:\\Windows\\System32\\mshtml.dll",
    // function_map_host_oracle.rs HELD_OUT_MODULES
    "C:\\Windows\\System32\\ntoskrnl.exe",
    "C:\\Windows\\System32\\win32kbase_rs.sys",
    "C:\\Windows\\System32\\drivers\\tpm.sys",
    "C:\\Windows\\System32\\tcblaunch.exe",
    "C:\\Windows\\System32\\wow64cpu.dll",
    "C:\\Windows\\System32\\mscories.dll",
    // PE32
    "C:\\Windows\\SysWOW64\\kernel32.dll",
];

/// Images of [`CORPUS`] a host may lack, as in `pe_seeds_host_oracle.rs`.
#[allow(dead_code)]
const OPTIONAL: &[&str] = &["appverifUI.dll"];

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn every_corpus_image_gives_the_same_seeds_tables_and_diagnostics_through_a_parsed_image() {
    if !oracle_check(true, strict()) {
        return;
    }
    let mut compared = 0usize;
    let mut missing = Vec::new();
    for path in CORPUS {
        let name = path.rsplit('\\').next().unwrap_or(path);
        let file = match std::fs::read(path) {
            Ok(file) => file,
            Err(error) => {
                if !OPTIONAL.contains(&name) {
                    missing.push(format!("{path}: {error}"));
                }
                eprintln!("not compared: {path}: {error}");
                continue;
            }
        };
        let image = PeImage::load(&file).unwrap_or_else(|error| panic!("{path}: {error:#}"));
        let started = std::time::Instant::now();
        let seen = compare_image(name, &image);
        eprintln!(
            "{name}: .pdata {}, scope seeds {}, C++ EH seeds {}, pointer tables {}, the same in both contexts ({:.1?})",
            seen.pdata.map_or("refused".to_string(), |n| n.to_string()),
            seen.scope,
            seen.cxx,
            seen.tables,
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
