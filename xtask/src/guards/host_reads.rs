//! No `rdex` test leaves a file out without keeping why (task HOSTREAD).

#![cfg(test)]

use crate::gate::tree::workspace_relative;
use crate::guards::string_literal_indentation::rust_sources_under_digested_roots;
use crate::util::workspace_root;
use std::path::PathBuf;

/// The one module that may call `std::fs::read` and look at the error.
const HELPER: &str = "rdex/tests/host_files/mod.rs";

/// Reads whose error is dropped on purpose, each with why it is not a file
/// left out of a comparison: `(file, excerpt, why)`.
const EXEMPT: &[(&str, &str, &str)] = &[
    (
        "rdex/tests/dump_folder_corpus.rs",
        "let Ok(disk) = std::fs::read(Path::new(system).join(&fm.name)) else {",
        "this host's disk file of a v1 module: a module without one is not a disk-matched module, and the floor of 100 matched is what the comparison is held to (task ARCH-AUDIT-2a2)",
    ),
    (
        "rdex/tests/dump_folder_parity.rs",
        "let text = std::fs::read_to_string(local.record(FULL_TSV)).ok()?;",
        "VectRE's full TSV, read only to print the first differing line after the recorded hash disagreed; the hash is the authority",
    ),
    (
        "rdex/tests/dump_folder_parity.rs",
        "std::fs::read(root.join(&folder).join(\"regions_manifest.json\"))",
        "a v1 folder's regions manifest; a v2 folder has none, and none is its answer",
    ),
    (
        "rdex/tests/dump_folder_local/mod.rs",
        "let text = match std::fs::read_to_string(&taxonomy) {",
        "the local corpus's taxonomy: its error is the skip's or the failure's text, naming the file, never dropped",
    ),
    (
        "rdex/tests/api_census.rs",
        "if let Ok(extra) = std::fs::read_to_string(&candidate) {",
        "a checked-in source file that may not exist, read for its text; no host file",
    ),
    (
        "rdex/tests/facts_test.rs",
        "if let Ok(source) = std::fs::read_to_string(&candidate) {",
        "a checked-in source file that may not exist, read for its text; no host file",
    ),
    (
        "rdex/tests/clr_metadata_host_oracle.rs",
        "let bytes = std::fs::read(wrapped).ok()?;",
        "a file this test wrote a moment earlier, read to name a difference; the comparison already ran",
    ),
    (
        "rdex/tests/demangle_host_oracle.rs",
        "let bytes = std::fs::read(path).ok()?;",
        "the FileVersion printed beside a reference; \"unknown\" is the answer when it cannot be read, and nothing is compared",
    ),
    (
        "rdex/tests/dump_fixture/mod.rs",
        "let tid = std::fs::read_to_string(&tid_file)",
        "a sidecar the dump helper just wrote; its absence panics, naming the file",
    ),
    (
        "rdex/tests/dump_fixture/writer_mutex.rs",
        "std::fs::read_to_string(holder_record_path(name))",
        "the mutex holder's record, absent whenever no one holds it; no host file",
    ),
];

/// Where `source` reads a file and handles the error itself, as
/// `(line, excerpt)`: `let Ok(..) =`, `if let Ok(..) =` or `match` in
/// front of the read (on its line or the one before, where rustfmt
/// breaks it), or `.ok()` after it in the same statement.
fn reads_that_handle_the_error(source: &str) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    for needle in ["fs::read(", "fs::read_to_string("] {
        for (at, _) in source.match_indices(needle) {
            let line_start = source[..at].rfind('\n').map_or(0, |p| p + 1);
            if source[line_start..at].contains("//") {
                continue;
            }
            let before = &source[line_start..at];
            let previous = if line_start == 0 {
                ""
            } else {
                let start = source[..line_start - 1].rfind('\n').map_or(0, |p| p + 1);
                &source[start..line_start - 1]
            };
            let statement_end = source[at..].find(';').map_or(source.len(), |p| at + p);
            let after = &source[at..statement_end];
            let handled = before.contains("let Ok(")
                || before.trim_end().ends_with("match std::")
                || before.trim_end().ends_with("match")
                || (before.trim().trim_end_matches("std::").is_empty()
                    && previous.contains("let Ok(")
                    && previous.trim_end().ends_with('='))
                || after.contains(".ok()");
            if handled {
                let line = source[..at].matches('\n').count() + 1;
                let line_end = source[at..].find('\n').map_or(source.len(), |p| at + p);
                found.push((line, source[line_start..line_end].trim().to_string()));
            }
        }
    }
    found.sort();
    found
}

/// **No `rdex` test reads a file and keeps only whether it worked.**
///
/// `pe_imports_memory_host_oracle` said "2 files could not be read" on the
/// gate at 3e169d11 and could not say which or why: it did `let Ok(bytes) =
/// std::fs::read(&path) else { unreadable += 1; continue; }`, as did some
/// forty other sites. They now read through `rdex/tests/host_files/`,
/// which keeps the path, the `io::ErrorKind`, the OS code and its text,
/// re-reads a file another process holds once, and puts every file left
/// out into the message that judges the count. This keeps the old shape
/// from coming back. A read that panics on its error (`unwrap`,
/// `expect`, `unwrap_or_else(panic)`, `map_err`, `?`) is not an offence:
/// it drops nothing.
#[test]
fn no_rdex_test_leaves_a_file_out_without_its_record() {
    let workspace = workspace_root();
    let sources: Vec<PathBuf> = rust_sources_under_digested_roots(&workspace)
        .into_iter()
        .filter(|path| {
            let rel = workspace_relative(&workspace, path);
            rel.starts_with("rdex/tests/") && rel != HELPER
        })
        .collect();
    assert!(
        sources.len() > 50,
        "the walk found only {} .rs files under rdex/tests; a scan that found nothing to scan proves nothing",
        sources.len()
    );
    let mut offences = Vec::new();
    let mut exempt_seen = vec![false; EXEMPT.len()];
    for path in &sources {
        let text = std::fs::read_to_string(path).expect("reading a source file");
        let rel = workspace_relative(&workspace, path);
        for (line, excerpt) in reads_that_handle_the_error(&text) {
            match EXEMPT
                .iter()
                .position(|(file, shape, _)| *file == rel && *shape == excerpt)
            {
                Some(index) => exempt_seen[index] = true,
                None => offences.push(format!("{rel}:{line}: {excerpt}")),
            }
        }
    }
    assert!(
        offences.is_empty(),
        "{} read(s) in rdex/tests handle the error themselves, so a file left out keeps no path or OS error. Read through host_files (mod host_files; then host_files::read, HostFiles::read or read_or_panic), or add the site to EXEMPT in xtask/src/guards/host_reads.rs with why no file is left out of a comparison:\n{}",
        offences.len(),
        offences.join("\n")
    );
    let stale: Vec<&str> = EXEMPT
        .iter()
        .zip(&exempt_seen)
        .filter(|(_, seen)| !**seen)
        .map(|((file, _, _), _)| *file)
        .collect();
    assert!(
        stale.is_empty(),
        "EXEMPT names site(s) no longer in the tree; remove them: {stale:?}"
    );
}

/// The shapes the sites had are found, rustfmt's line break included.
#[test]
fn the_shapes_that_drop_the_error_are_found() {
    let source = "let Ok(bytes) = std::fs::read(&path) else {\n    continue;\n};\nif let Ok(file) = std::fs::read(p) {}\nlet x = match std::fs::read(p) {\n};\nlet y = std::fs::read(p).ok()?;\nlet Ok(z) =\n    std::fs::read_to_string(p)\nelse {\n};\n";
    let found = reads_that_handle_the_error(source);
    assert_eq!(
        found.iter().map(|(line, _)| *line).collect::<Vec<_>>(),
        vec![1, 4, 5, 7, 9],
        "{found:?}"
    );
}

/// A read that panics on its error, a directory listing and a comment are
/// not offences.
#[test]
fn a_fatal_read_a_listing_and_a_comment_are_not_offences() {
    let source = "let Ok(n) = other() else { return };\nlet a = std::fs::read(p).unwrap();\nlet b = std::fs::read(p).expect(\"b\");\nlet c = std::fs::read(p).unwrap_or_else(|e| panic!(\"{e}\"));\nlet d = std::fs::read(p)?;\nlet Ok(e) = std::fs::read_dir(p) else { return };\n// let Ok(f) = std::fs::read(p) else\n";
    assert_eq!(reads_that_handle_the_error(source), Vec::new());
}
