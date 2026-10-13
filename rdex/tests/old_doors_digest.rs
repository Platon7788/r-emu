//! A digest of the old doors' whole output per corpus image — task R1's
//! cross-revision evidence (fix round 1, review F1), kept runnable.
//!
//! After R1, `scope_seeds`, `cxx_seeds` and `pointer_tables_with_diagnostics`
//! are wrappers over the parsed-image readers, so no in-tree test can compare
//! them with the code before R1. This one prints, per image of
//! `parsed_image_corpus`, an FNV-1a digest and the length of each door's full
//! `Debug` rendering (an error by its `{:#}` chain and its `Debug`), using
//! **only APIs that existed before R1**, so the same two files compile at an
//! older revision. It is `#[ignore]`d: it compares nothing by itself, and a
//! checked-in digest would go stale at the next Windows update.
//!
//! # How to compare two revisions
//!
//! 1. Check the base out apart, e.g. `git worktree add --detach D:\base <rev>`.
//! 2. Copy `rdex/tests/old_doors_digest.rs`,
//!    `rdex/tests/parsed_image_corpus/` and `rdex/tests/host_files/` (std
//!    only, task HOSTREAD) into it.
//! 3. In each tree, with a **separate target directory** per revision (a
//!    shared one can link one tree's `rdex` into the other's test, because
//!    of the older-mtime trap):
//!    `R1_DIGEST_OUT=<file> cargo test --release -p rdex --test old_doors_digest -- --ignored`
//! 4. `diff` the two files: identical lines mean identical output.
//!
//! Done on 2026-09-24 for `36ac88f` against R1 (26 lines, identical; the
//! review reproduced it in debug).

mod host_files;
mod parsed_image_corpus;

use parsed_image_corpus::CORPUS;
use rdex::pe_exception::HandlerNames;
use rdex::pe_image::PeImage;
use rdex::pe_seeds::{cxx_seeds, scope_seeds};
use rdex::pointer_tables::pointer_tables_with_diagnostics;

/// FNV-1a over the bytes of `text`.
fn fnv(text: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in text.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

#[test]
#[ignore = "cross-revision evidence, run by hand: see the module doc"]
fn digest_of_the_old_doors() {
    let mut out = String::new();
    for path in CORPUS {
        let file = match host_files::read(path) {
            Ok(file) => file,
            Err(failure) if failure.is_absent() => {
                eprintln!("not on this host: {failure}");
                continue;
            }
            Err(failure) => panic!("this host cannot read {failure}"),
        };
        let image = PeImage::load(&file).unwrap_or_else(|error| panic!("{path}: {error:#}"));
        let imports = rdex::pe_imports::read_pe_imports(&image).unwrap_or_default();
        let exports = rdex::pe_exports::read_pe_exports(&image).unwrap_or_default();
        let names = HandlerNames::new(&image, &imports, &exports);
        let resolver = |va: u64| names.resolve_or_identify(va);
        let render = |result: anyhow::Result<_>| match result {
            Ok(value) => format!("{value:#?}"),
            Err(error) => format!("{error:#} {error:?}"),
        };
        let scope = render(scope_seeds(&image, &resolver));
        let cxx = render(cxx_seeds(&image, &resolver));
        let tables = format!("{:#?}", pointer_tables_with_diagnostics(&image, None, &[]));
        let line = format!(
            "{path} scope {:016x} {} cxx {:016x} {} tables {:016x} {}\n",
            fnv(&scope),
            scope.len(),
            fnv(&cxx),
            cxx.len(),
            fnv(&tables),
            tables.len()
        );
        eprint!("{line}");
        out.push_str(&line);
    }
    if let Ok(target) = std::env::var("R1_DIGEST_OUT") {
        std::fs::write(&target, out).unwrap_or_else(|error| panic!("{target}: {error}"));
    }
}
