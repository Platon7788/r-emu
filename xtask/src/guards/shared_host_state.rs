//! No `rdex` test leans on host state that another process, another test or
//! ASLR can take from it (task FLAKE-ROOT): a host address chosen in the
//! source, and a build cache filled in place.

#![cfg(test)]

use crate::gate::tree::workspace_relative;
use crate::guards::string_literal_indentation::rust_sources_under_digested_roots;
use crate::util::workspace_root;
use std::path::PathBuf;

/// The `.rs` files under `rdex/tests/`, read.
fn rdex_test_sources() -> Vec<(String, String)> {
    let workspace = workspace_root();
    let sources: Vec<(String, String)> = rust_sources_under_digested_roots(&workspace)
        .into_iter()
        .map(|path: PathBuf| {
            let rel = workspace_relative(&workspace, &path);
            (rel, path)
        })
        .filter(|(rel, _)| rel.starts_with("rdex/tests/"))
        .map(|(rel, path)| {
            let text = std::fs::read_to_string(&path).expect("reading a source file");
            (rel, text)
        })
        .collect();
    assert!(
        sources.len() > 50,
        "the walk found only {} .rs files under rdex/tests; a scan that found nothing to scan proves nothing",
        sources.len()
    );
    sources
}

// ===========================================================================
// Host addresses chosen in the source
// ===========================================================================

/// `VirtualAlloc` calls that ask for an address the source chose, each with
/// why the test survives that address being taken: `(file, first argument,
/// why)`. The unwind oracle's arena 16 at a fixed `0x320000000` failed with
/// error 487 in the HOSTREAD gate, because a thread stack ASLR placed (about
/// one process in two thousand) was there first.
const REVIEWED_ADDRESSES: &[(&str, &str, &str)] = &[
    (
        "rdex/tests/hidden_modules_test.rs",
        "header.add(SPAN).cast()",
        "the neighbour of a fresh allocation; a taken address is retried at a fresh pair, 64 times",
    ),
    (
        "rdex/tests/module_set_host_oracle.rs",
        "wanted as *mut c_void",
        "a search: a taken address moves to the next 64 KiB boundary, 256 times",
    ),
    (
        "rdex/tests/seh_fixture/mod.rs",
        "base as *mut _",
        "Arena::place: the preferred address first, then strides the host names free, 64 times",
    ),
    (
        "rdex/tests/seh_fixture/mod.rs",
        "(base + ARENA_SIZE as u64) as *mut _",
        "the reservation above an arena placed a line before; a refusal releases the arena and the placement moves on",
    ),
    (
        "rdex/tests/seh_fixture/mod.rs",
        "ARENA_FIRST as *mut _",
        "occupies the preferred span under RDEX_SEH_ARENAS_PREFERRED_TAKEN, before any arena exists, so every arena takes the fallback",
    ),
    (
        "rdex/tests/seh_host_oracle.rs",
        "preferred as *mut _",
        "the red test's child occupying arena 20's preferred address before any arena exists",
    ),
    (
        "rdex/tests/unwind_host_oracle.rs",
        "at as *mut _",
        "arena_span's one reservation: the preferred span, else wherever the host places it",
    ),
    (
        "rdex/tests/unwind_host_oracle.rs",
        "base as *mut _",
        "a commit inside this process's own reservation, which nothing else can take",
    ),
    (
        "rdex/tests/unwind_host_oracle.rs",
        "preferred as *mut _",
        "the red test's child occupying arena 16's preferred address before any arena exists",
    ),
    (
        "rdex/tests/win32_abi_oracle.rs",
        "candidate as *mut c_void",
        "a list of candidates below 4 GiB, the image's preferred base first; all taken is a skip naming the reason",
    ),
    (
        "rdex/tests/win32_fixture/exports32.rs",
        "base as *mut c_void",
        "the fixture's deliberate squatter on its own preferred base, so the loader must move it; a refusal is reported by the fixture",
    ),
    (
        "rdex/tests/winapi_host_oracle.rs",
        "address",
        "the API under comparison: the host's answer to the case's address, error included, is what the oracle compares",
    ),
];

/// The first argument of every `VirtualAlloc(` call in `source` (not its
/// declaration, not a comment), as `(line, argument)`.
fn virtual_alloc_addresses(source: &str) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    for (at, _) in source.match_indices("VirtualAlloc(") {
        let line_start = source[..at].rfind('\n').map_or(0, |p| p + 1);
        let before = &source[line_start..at];
        // A comment, the declaration, or text inside a string literal (an
        // odd number of quotes before it on its line).
        if before.contains("//")
            || before.trim_end().ends_with("fn")
            || before.matches('"').count() % 2 == 1
        {
            continue;
        }
        let mut depth = 0usize;
        let mut end = None;
        for (offset, ch) in source[at + "VirtualAlloc(".len()..].char_indices() {
            match ch {
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' if depth == 0 => {
                    end = Some(offset);
                    break;
                }
                ')' | ']' | '}' => depth -= 1,
                ',' if depth == 0 => {
                    end = Some(offset);
                    break;
                }
                _ => {}
            }
        }
        let Some(end) = end else { continue };
        let start = at + "VirtualAlloc(".len();
        let argument = source[start..start + end]
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let line = source[..at].matches('\n').count() + 1;
        found.push((line, argument));
    }
    found
}

/// Whether `argument` asks the host to choose.
fn is_null(argument: &str) -> bool {
    matches!(
        argument,
        "std::ptr::null_mut()" | "core::ptr::null_mut()" | "ptr::null_mut()" | "null_mut()"
    )
}

/// **No `rdex` test places host memory at an address the source chose
/// without saying how it survives that address being taken.**
#[test]
fn no_rdex_test_places_host_memory_at_a_fixed_address_unreviewed() {
    let mut offences = Vec::new();
    let mut seen = vec![false; REVIEWED_ADDRESSES.len()];
    for (rel, text) in rdex_test_sources() {
        for (line, argument) in virtual_alloc_addresses(&text) {
            if is_null(&argument) {
                continue;
            }
            match REVIEWED_ADDRESSES
                .iter()
                .position(|(file, shape, _)| *file == rel && *shape == argument)
            {
                Some(index) => seen[index] = true,
                None => offences.push(format!("{rel}:{line}: VirtualAlloc({argument}, …)")),
            }
        }
    }
    assert!(
        offences.is_empty(),
        "{} VirtualAlloc call(s) in rdex/tests ask for an address the source chose. In a process whose own allocations ASLR places, that address can be taken (the unwind oracle's arena 16 failed with error 487 that way): reserve one span the host places, or fall back to an address the host names free, and add the site to REVIEWED_ADDRESSES in xtask/src/guards/shared_host_state.rs with how it survives a taken address:\n{}",
        offences.len(),
        offences.join("\n")
    );
    let stale: Vec<String> = REVIEWED_ADDRESSES
        .iter()
        .zip(&seen)
        .filter(|(_, seen)| !**seen)
        .map(|((file, shape, _), _)| format!("{file}: {shape}"))
        .collect();
    assert!(
        stale.is_empty(),
        "REVIEWED_ADDRESSES names site(s) no longer in the tree; remove them: {stale:?}"
    );
}

/// The shapes are found: a call over several lines, a nested argument, and
/// neither a declaration nor a comment.
#[test]
fn the_address_argument_of_each_call_is_found() {
    let source = "pub fn VirtualAlloc(a: *mut c_void) -> *mut c_void;\n// VirtualAlloc(base, n)\nlet a = VirtualAlloc(\n    base as *mut _,\n    n,\n);\nlet b = win32::VirtualAlloc(std::ptr::null_mut(), n, k, p);\nlet c = host::VirtualAlloc(header.add(SPAN).cast(), n, k, p);\n";
    assert_eq!(
        virtual_alloc_addresses(source),
        vec![
            (3, "base as *mut _".to_string()),
            (7, "std::ptr::null_mut()".to_string()),
            (8, "header.add(SPAN).cast()".to_string()),
        ]
    );
    assert!(is_null("std::ptr::null_mut()") && !is_null("base as *mut _"));
}

// ===========================================================================
// Build caches filled in place
// ===========================================================================

/// What publishes a cache whole, or serialises its builders across
/// processes: one of these in the function that answers from the cache.
const WHOLE: &[&str] = &[
    "shared_tmp::publish(",
    "ProcessLock::acquire",
    "std::fs::rename(",
];

/// Every cache hit in `source`: a line `if <…>.is_file()… {` whose block
/// begins with `return Ok(`, as `(line, the enclosing function's text from
/// its `fn` line to its closing brace)`.
fn cache_hits(source: &str) -> Vec<(usize, String)> {
    let lines: Vec<&str> = source.lines().collect();
    let mut found = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if !(trimmed.starts_with("if ") && trimmed.contains(".is_file()") && trimmed.ends_with('{'))
        {
            continue;
        }
        let Some(next) = lines[index + 1..].iter().find(|l| !l.trim().is_empty()) else {
            continue;
        };
        if !next.trim().starts_with("return Ok(") {
            continue;
        }
        // The enclosing function: the nearest `fn` line above, and the line
        // below that closes it at the same indentation.
        let Some(start) = (0..index).rev().find(|&i| {
            let t = lines[i].trim_start();
            (t.starts_with("fn ") || t.starts_with("pub fn ") || t.starts_with("pub(crate) fn "))
                && t.contains('(')
        }) else {
            continue;
        };
        let indent = lines[start].len() - lines[start].trim_start().len();
        let end = (index..lines.len())
            .find(|&i| lines[i].trim_end() == format!("{}}}", " ".repeat(indent)))
            .unwrap_or(lines.len() - 1);
        found.push((index + 1, lines[start..=end].join("\n")));
    }
    found
}

/// **No `rdex` test answers a build from a cache that its builders fill in
/// place.** Two builders on a cold cache — two tests on libtest's threads, or
/// two processes — both found the output absent and both linked into it:
/// `heap_host_oracle`'s `LNK1104` in the 2026-10-09 gate (1 cold run in 12).
/// A function that returns the cached output must publish it whole
/// (`shared_tmp::staging` + `publish`, or a staging directory renamed into
/// place) or hold `cxx_fixture::ProcessLock` while it builds.
#[test]
fn no_rdex_test_answers_a_build_from_a_cache_filled_in_place() {
    let mut offences = Vec::new();
    for (rel, text) in rdex_test_sources() {
        for (line, function) in cache_hits(&text) {
            if !WHOLE.iter().any(|needle| function.contains(needle)) {
                offences.push(format!("{rel}:{line}"));
            }
        }
    }
    assert!(
        offences.is_empty(),
        "{} cache hit(s) in rdex/tests answer from a directory their builders fill in place, so two builders on a cold cache link into one path (heap_host_oracle's LNK1104) and a late one can run a half-linked file. Build in shared_tmp::staging(&cache) and return shared_tmp::publish(&staged, &cache, output), or hold cxx_fixture::ProcessLock while building:\n{}",
        offences.len(),
        offences.join("\n")
    );
}

/// The shapes are found: a cache hit in a function that builds in place is
/// one, a staged one is not, and an `is_file` that does not answer `Ok` is
/// not a cache hit.
#[test]
fn a_cache_hit_and_how_it_is_filled_are_found() {
    let in_place = "fn build() -> Result<PathBuf, String> {\n    if exe.is_file() {\n        return Ok(exe);\n    }\n    cl(&exe);\n    Ok(exe)\n}\n";
    let staged = "fn build() -> Result<PathBuf, String> {\n    if cache.join(\"a.exe\").is_file() {\n        return Ok(cache.join(\"a.exe\"));\n    }\n    let d = shared_tmp::staging(&cache)?;\n    shared_tmp::publish(&d, &cache, \"a.exe\")\n}\n";
    let lookup = "fn find() -> Option<PathBuf> {\n    if path.is_file() {\n        return Some(path);\n    }\n    None\n}\n";
    let hits = cache_hits(in_place);
    assert_eq!(hits.len(), 1);
    assert!(!WHOLE.iter().any(|n| hits[0].1.contains(n)), "{hits:?}");
    let hits = cache_hits(staged);
    assert_eq!(hits.len(), 1);
    assert!(WHOLE.iter().any(|n| hits[0].1.contains(n)), "{hits:?}");
    assert!(cache_hits(lookup).is_empty());
}
