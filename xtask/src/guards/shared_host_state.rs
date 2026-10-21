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
        "rdex/tests/decode_across_4gib_test.rs",
        "(line - HALF) as *mut c_void",
        "a commit inside this process's own reservation, which the host placed and nothing else can take",
    ),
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
        "occupies the preferred span under RDEX_SEH_ARENAS_PREFERRED_TAKEN, before any arena exists, so every arena takes the fallback; a span another region already holds part of is walked instead",
    ),
    (
        "rdex/tests/seh_fixture/mod.rs",
        "start as *mut _",
        "the walk of a preferred span another region holds part of: reserves each part VirtualQuery names free; a refusal is re-queried, and only a part still free is an error",
    ),
    (
        "rdex/tests/seh_fixture/mod.rs",
        "squat as *mut _",
        "the RDEX_SEH_ARENAS_PREFERRED_SQUATTED test hook standing for a region ASLR placed in the preferred span; a taken address already serves, only a free one refused is an error",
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
///
/// A bare `std::fs::rename(` was on this list until task FLAKE-ROOT-2, and
/// it let through the defect it was meant to stop: `rust_fixture` renamed a
/// staging directory named by the process alone, which the two tests that
/// build it on libtest's threads shared (37 of 40 cold runs red). A rename
/// is only as good as its staging name and its answer to a refused rename
/// (Windows refuses one while any handle is open inside the directory), and
/// `shared_tmp` is where both are decided once.
const WHOLE: &[&str] = &["shared_tmp::publish(", "ProcessLock::acquire"];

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
/// (`shared_tmp::staging` + `publish`) or hold `cxx_fixture::ProcessLock`
/// while it builds. A rename of its own is not enough (see [`WHOLE`]).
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
        "{} cache hit(s) in rdex/tests answer from a directory their builders fill in place or publish with a rename of their own, so two builders on a cold cache link into one path (heap_host_oracle's LNK1104) and a late one can run a half-linked file; a hand-rolled rename shared its staging name between two tests of one process (rust_fixture, 37 of 40 cold runs red). Build in shared_tmp::staging(&cache) and return shared_tmp::publish(&staged, &cache, output), or hold cxx_fixture::ProcessLock while building:\n{}",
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
    // rust_fixture's shape before task FLAKE-ROOT-2: a rename of its own.
    let renamed = "pub fn build_in(root: &Path) -> Result<Built, String> {\n    if dll.is_file() && pdb.is_file() {\n        return Ok(Built { dll, pdb, command });\n    }\n    let scratch = root.join(format!(\"{key}.{}\", std::process::id()));\n    if std::fs::rename(&scratch, &dir).is_err() {\n        return Err(String::new());\n    }\n    Ok(Built { dll, pdb, command })\n}\n";
    let hits = cache_hits(in_place);
    assert_eq!(hits.len(), 1);
    assert!(!WHOLE.iter().any(|n| hits[0].1.contains(n)), "{hits:?}");
    let hits = cache_hits(renamed);
    assert_eq!(hits.len(), 1);
    assert!(!WHOLE.iter().any(|n| hits[0].1.contains(n)), "{hits:?}");
    let hits = cache_hits(staged);
    assert_eq!(hits.len(), 1);
    assert!(WHOLE.iter().any(|n| hits[0].1.contains(n)), "{hits:?}");
    assert!(cache_hits(lookup).is_empty());
}

/// The renames in `rdex/tests` that publish nothing: `(file, a substring of
/// the line, why)`.
const REVIEWED_RENAMES: &[(&str, &str, &str)] = &[
    (
        "rdex/tests/producer_digest.rs",
        "std::fs::rename(crate_dir.join(\"src/lib.rs\"), crate_dir.join(\"src/lib2.rs\"))",
        "renames a file of the test's own scratch tree to see the digest move; publishes nothing",
    ),
    (
        "rdex/tests/producer_digest.rs",
        "std::fs::rename(crate_dir.join(\"src/lib2.rs\"), crate_dir.join(\"src/lib.rs\"))",
        "renames the scratch tree's file back; publishes nothing",
    ),
    (
        "rdex/tests/cxx_fixture/mod.rs",
        "std::fs::rename(path, &taken)",
        "takes a stale lock file; one taker wins, the others retry create_new",
    ),
    (
        "rdex/tests/dump_fixture/writer_mutex.rs",
        "std::fs::rename(&temporary, &path)",
        "replaces a one-line holder note, a file; a refusal leaves the old note",
    ),
];

/// **No `rdex` test publishes with a rename of its own** (task
/// FLAKE-ROOT-2). The cache-hit rule above reads one shape, a hit whose
/// block begins with `return Ok(`, and `clr_fixture::compile` published a
/// staged directory with a rename of its own behind a hit of another shape:
/// a rename Windows refuses while any handle is open inside the directory
/// (os error 5, measured) left nothing published, and it panicked. Every
/// rename in `rdex/tests` is `shared_tmp`'s, which answers each refusal with
/// a whole build, or is listed in [`REVIEWED_RENAMES`] with why it
/// publishes nothing.
#[test]
fn no_rdex_test_publishes_with_a_rename_of_its_own() {
    let mut offences = Vec::new();
    let mut seen = vec![false; REVIEWED_RENAMES.len()];
    for (rel, text) in rdex_test_sources() {
        if rel == "rdex/tests/shared_tmp/mod.rs" {
            continue;
        }
        for (index, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            if !code.contains("fs::rename(") {
                continue;
            }
            match REVIEWED_RENAMES
                .iter()
                .position(|(file, shape, _)| *file == rel && code.contains(shape))
            {
                Some(at) => seen[at] = true,
                None => offences.push(format!("{rel}:{}: {}", index + 1, line.trim())),
            }
        }
    }
    assert!(
        offences.is_empty(),
        "{} rename(s) in rdex/tests outside shared_tmp: a staged build renamed into place by hand meets Windows' refusal while any handle is open inside the directory (os error 5) with nothing published (clr_fixture), or shares its staging name (rust_fixture, 9 of 10 cold runs red). Build in shared_tmp::staging(&cache) and publish with shared_tmp::publish, or, for a rename that publishes nothing, add it to REVIEWED_RENAMES in xtask/src/guards/shared_host_state.rs with why:\n{}",
        offences.len(),
        offences.join("\n")
    );
    let stale: Vec<String> = REVIEWED_RENAMES
        .iter()
        .zip(&seen)
        .filter(|(_, seen)| !**seen)
        .map(|((file, shape, _), _)| format!("{file}: {shape}"))
        .collect();
    assert!(
        stale.is_empty(),
        "REVIEWED_RENAMES names site(s) no longer in the tree; remove them: {stale:?}"
    );
}

// ===========================================================================
// PE copies on the heap of a process that sweeps its own dump
// ===========================================================================

/// The `dump_fixture` helpers that write a dump of the calling process.
const SELF_DUMPS: &[&str] = &[
    "write_dump(",
    "write_dump_with_exception(",
    "write_dump_with_user_streams(",
    "write_dump_stalled(",
    "write_helper_self_dump(",
];

/// The doors that run the header sweep over a dump (`.module_set` is
/// `module_set` and `module_set_with`, `.hidden_modules` its three doors).
const SWEEPS: &[&str] = &[".hidden_modules", ".module_set"];

/// Test binaries that dump themselves and sweep the dump but assert nothing
/// on what the sweep finds: `(file, why)`.
const SWEEPS_WITHOUT_FINDINGS: &[(&str, &str)] = &[(
    "rdex/tests/cancel_latency.rs",
    "measures how soon each door stops when cancelled; which images the sweep reports is not asserted",
)];

/// **A test binary that dumps its own process and sweeps that dump keeps
/// its heap blocks off page starts** (task FLAKE-ROOT-2). The header sweep
/// reads a candidate at every page start of private memory; a PE copy the
/// process holds on its heap — a file it read, a flat image, a `PeImage`'s
/// own copy — lands on one when the allocator happens to put it there, and
/// the sweep reports it. `module_set_host_oracle` was red that way in 3 of
/// 100 runs; `hidden_modules_test` in 1 of 150 (FLAKE-ROOT). `mod
/// heap_off_page;` installs an allocator that never begins a block below a
/// page's alignment on one. Only the top-level files are read: each is a
/// test binary, and a shared module that dumped and swept would make every
/// binary including it subject to the rule, which none is today.
#[test]
fn no_rdex_test_sweeps_its_own_dump_with_heap_blocks_on_page_starts() {
    let mut offences = Vec::new();
    let mut seen = vec![false; SWEEPS_WITHOUT_FINDINGS.len()];
    for (rel, text) in rdex_test_sources() {
        let top_level = rel.matches('/').count() == 2;
        if !top_level || !dumps_itself_and_sweeps(&text) {
            continue;
        }
        if let Some(index) = SWEEPS_WITHOUT_FINDINGS
            .iter()
            .position(|(file, _)| *file == rel)
        {
            seen[index] = true;
            continue;
        }
        if !text.lines().any(|line| line.trim() == "mod heap_off_page;") {
            offences.push(rel);
        }
    }
    assert!(
        offences.is_empty(),
        "{} test binary(ies) in rdex/tests dump their own process and run the header sweep over the dump, with the system allocator free to put a PE copy they hold at a page start, where the sweep reads (module_set_host_oracle: 3 of 100 runs red). Add `mod heap_off_page;`, or, if the binary asserts nothing on what the sweep finds, list it in SWEEPS_WITHOUT_FINDINGS in xtask/src/guards/shared_host_state.rs with why:\n{}",
        offences.len(),
        offences.join("\n")
    );
    let stale: Vec<&str> = SWEEPS_WITHOUT_FINDINGS
        .iter()
        .zip(&seen)
        .filter(|(_, seen)| !**seen)
        .map(|((file, _), _)| *file)
        .collect();
    assert!(
        stale.is_empty(),
        "SWEEPS_WITHOUT_FINDINGS names file(s) that no longer dump themselves and sweep; remove them: {stale:?}"
    );
}

/// Whether `source` calls a self-dump helper and a sweeping door, outside
/// comments.
fn dumps_itself_and_sweeps(source: &str) -> bool {
    let code: Vec<&str> = source
        .lines()
        .map(|line| line.split("//").next().unwrap_or(""))
        .collect();
    let calls = |needles: &[&str]| {
        code.iter()
            .any(|line| needles.iter().any(|needle| line.contains(needle)))
    };
    calls(SELF_DUMPS) && calls(SWEEPS)
}

/// The shapes are found: a self-dump and a sweep is one, a sweep of another
/// process's dump is not, and neither is a mention in a comment.
#[test]
fn a_binary_that_dumps_itself_and_sweeps_is_found() {
    assert!(dumps_itself_and_sweeps(
        "dump_fixture::write_dump(&p, T, Vec::new());\nlet h = loader.hidden_modules_with_diagnostics();\n"
    ));
    assert!(dumps_itself_and_sweeps(
        "write_helper_self_dump(&p, T);\nlet s = l.module_set().unwrap();\n"
    ));
    // The door with options runs the same sweep.
    assert!(dumps_itself_and_sweeps(
        "write_dump(&p, T, Vec::new());\nlet s = l.module_set_with(&options).unwrap();\n"
    ));
    assert!(!dumps_itself_and_sweeps(
        "write_dump_of(h, pid, &p, T);\nlet s = l.module_set().unwrap();\n"
    ));
    assert!(!dumps_itself_and_sweeps(
        "// write_dump(&p, T, v) then .hidden_modules()\nlet x = 1;\n"
    ));
}

// ===========================================================================
// A build cache under a swept prefix
// ===========================================================================

/// The sweeps that remove hour-old directories of a prefix under
/// `CARGO_TARGET_TMPDIR`: `shared_tmp::process_directory` and
/// `dump_fixture::dump_directory`.
const DIRECTORY_SWEEPS: &[&str] = &["process_directory(", "dump_directory("];

/// The value of `const <ident>: &str = "<value>";` in `source`.
fn const_str<'a>(source: &'a str, ident: &str) -> Option<&'a str> {
    let declaration = format!("const {ident}: &str = \"");
    let at = source.find(&declaration)?;
    let value = &source[at + declaration.len()..];
    value.find('"').map(|end| &value[..end])
}

/// Every sweep call in `sources` (`file`, line, its prefix when it can be
/// read: a literal, or a `const` of the same file; review 2a1 fix 1 m11). A
/// definition (`fn dump_directory(`) and a call with no argument (a
/// wrapper of the same file, whose body is itself a call read here) are
/// not calls of a sweep with a prefix.
fn sweep_calls(sources: &[(String, String)]) -> Vec<(String, usize, Result<String, String>)> {
    let mut calls = Vec::new();
    for (rel, text) in sources {
        for sweep in DIRECTORY_SWEEPS {
            for (at, _) in text.match_indices(sweep) {
                let before = text[..at].trim_end();
                let line_start = text[..at].rfind('\n').map_or(0, |n| n + 1);
                if text[line_start..at].trim_start().starts_with("//") || before.ends_with("fn") {
                    continue;
                }
                let rest = text[at + sweep.len()..].trim_start();
                if rest.starts_with(')') {
                    continue;
                }
                let line = text[..at].matches('\n').count() + 1;
                let prefix = if let Some(literal) = rest.strip_prefix('"') {
                    literal.find('"').map(|end| literal[..end].to_string())
                } else {
                    let ident: String = rest
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect();
                    const_str(text, &ident).map(str::to_string)
                };
                let shown: String = rest.chars().take_while(|c| *c != ')').collect();
                calls.push((rel.clone(), line, prefix.ok_or(format!("{sweep}{shown})"))));
            }
        }
    }
    calls
}

/// Every prefix a sweep in `sources` is called with.
fn swept_prefixes(sources: &[(String, String)]) -> Vec<String> {
    let mut prefixes: Vec<String> = sweep_calls(sources)
        .into_iter()
        .filter_map(|(_, _, prefix)| prefix.ok())
        .collect();
    prefixes.sort();
    prefixes.dedup();
    prefixes
}

/// The sweep calls in `sources` whose prefix cannot be read, as
/// `file:line: call`.
fn unreadable_sweeps(sources: &[(String, String)]) -> Vec<String> {
    sweep_calls(sources)
        .into_iter()
        .filter_map(|(rel, line, prefix)| prefix.err().map(|call| format!("{rel}:{line}: {call}")))
        .collect()
}

/// The first path component each build cache in `source` is put under: for
/// every `env!("CARGO_TARGET_TMPDIR")` (in any file: review 2a1 fix 1 m11,
/// it was only files that call `shared_tmp::staging(`), the argument of the
/// first `.join(` after it, past closing parentheses, blanks and `//`
/// comment lines. `Ok(name)` when the name can be read (a literal, a
/// `format!` literal's text up to its first `{`, or a `const` of the same
/// file); `Err(argument)` when it cannot (a variable: a digest as the root,
/// which no rule can tell from a swept prefix). A `.parent()` first is the
/// target directory, not its tmp, and is not a cache under the sweeps;
/// neither is a name built with `std::process::id()`, a per-process run
/// directory.
fn cache_roots(source: &str) -> Vec<(usize, Result<String, String>)> {
    const ROOT: &str = "env!(\"CARGO_TARGET_TMPDIR\")";
    let mut found = Vec::new();
    for (at, _) in source.match_indices(ROOT) {
        let line = source[..at].matches('\n').count() + 1;
        let mut rest = &source[at + ROOT.len()..];
        loop {
            let trimmed = rest.trim_start_matches([' ', '\t', '\r', '\n', ')']);
            if trimmed.starts_with("//") {
                rest = trimmed.find('\n').map_or("", |n| &trimmed[n..]);
                continue;
            }
            rest = trimmed;
            break;
        }
        let Some(argument) = rest.strip_prefix(".join(") else {
            continue;
        };
        let argument = argument.trim_start();
        // A per-process run directory, named with the process id, is the
        // sweeps' own shape (what `process_directory` makes), not a cache.
        let statement = argument.split(';').next().unwrap_or("");
        if statement.contains("process::id()") {
            continue;
        }
        let name = if let Some(literal) = argument.strip_prefix('"') {
            literal.find('"').map(|end| literal[..end].to_string())
        } else if let Some(format) = argument.strip_prefix("format!(\"") {
            format
                .find(['"', '{'])
                .map(|end| format[..end].to_string())
                .filter(|text| !text.is_empty())
        } else {
            let ident: String = argument
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            const_str(source, &ident).map(str::to_string)
        };
        let shown: String = argument.chars().take_while(|c| *c != '\n').collect();
        found.push((line, name.ok_or(shown)));
    }
    found
}

/// **No `rdex` build cache sits under a prefix a run directory's sweep
/// removes.** `process_directory(prefix)` and `dump_directory(prefix)`
/// remove every directory under `CARGO_TARGET_TMPDIR` whose name starts with
/// `prefix` and is an hour old; a cache under such a name is removed under a
/// builder that is about to answer from it (task FLAKE-ROOT, met twice: the
/// second was `cross_capture_host_oracle`'s 32-bit writer, whose move out of
/// the prefix was folded into a comment and never ran, review 2a1 B I1). A
/// cache whose first component is a variable cannot be checked against the
/// prefixes and is refused too: name the root with a literal or a `const`.
#[test]
fn no_rdex_build_cache_sits_under_a_swept_prefix() {
    let sources = rdex_test_sources();
    let prefixes = swept_prefixes(&sources);
    assert!(
        prefixes.len() >= 10,
        "only {} swept prefixes were found ({prefixes:?}); a scan that found no sweep proves nothing",
        prefixes.len()
    );
    let mut roots = 0;
    let mut offences: Vec<String> = unreadable_sweeps(&sources)
        .into_iter()
        .map(|call| format!("{call}: a sweep whose prefix this guard cannot read (a literal or a `const` of the same file)"))
        .collect();
    for (rel, text) in &sources {
        for (line, root) in cache_roots(text) {
            roots += 1;
            match root {
                Ok(name) => {
                    if let Some(prefix) = prefixes.iter().find(|p| name.starts_with(p.as_str())) {
                        offences.push(format!("{rel}:{line}: `{name}` is under the swept prefix `{prefix}`"));
                    }
                }
                Err(argument) => offences.push(format!(
                    "{rel}:{line}: the cache's first component `{argument}` is not a name this guard can read"
                )),
            }
        }
    }
    assert!(
        roots >= 3,
        "only {roots} build-cache roots were found in rdex/tests; a scan that found no cache proves nothing"
    );
    assert!(
        offences.is_empty(),
        "{} build cache(s) in rdex/tests sit where a run directory's hour-old sweep removes them, or under a first component that cannot be checked against the sweeps' prefixes. Put the cache under a literal or `const` root no `process_directory`/`dump_directory` prefix starts:\n{}",
        offences.len(),
        offences.join("\n")
    );
}

/// The shapes: the swallowed `.join` (a digest as the first component) is
/// refused, a root under a prefix is found, a `const` root and a
/// `.parent()` root are read as what they are.
#[test]
fn a_cache_under_a_swept_prefix_or_an_unreadable_root_is_found() {
    let staged = "let d = shared_tmp::staging(&cache)?;\n";
    let swallowed = format!(
        "{staged}let cache = Path::new(env!(\"CARGO_TARGET_TMPDIR\"))\n    // a comment\n    .join(key);\n"
    );
    assert_eq!(cache_roots(&swallowed), vec![(2, Err("key);".to_string()))]);
    let literal = format!(
        "{staged}let c = Path::new(env!(\"CARGO_TARGET_TMPDIR\")).join(\"cross-capture-w\");\n"
    );
    assert_eq!(
        cache_roots(&literal),
        vec![(2, Ok("cross-capture-w".to_string()))]
    );
    let constant = format!(
        "const ROOT: &str = \"staged\";\n{staged}let c = Path::new(env!(\"CARGO_TARGET_TMPDIR\"))\n    .join(ROOT)\n    .join(key);\n"
    );
    assert_eq!(cache_roots(&constant), vec![(3, Ok("staged".to_string()))]);
    let parent = format!(
        "{staged}let r = Path::new(env!(\"CARGO_TARGET_TMPDIR\"))\n    .parent()\n    .join(\"x\");\n"
    );
    assert_eq!(cache_roots(&parent), Vec::new());
    // Fix round 2 (m11): a file that stages nothing is read too.
    let unstaged = "let c = Path::new(env!(\"CARGO_TARGET_TMPDIR\")).join(key);\n";
    assert_eq!(cache_roots(unstaged), vec![(1, Err("key);".to_string()))]);
    let sources = vec![(
        "a.rs".to_string(),
        "shared_tmp::process_directory(\"cross-capture-\");\ndump_fixture::dump_directory(\"rdex-x-\");\n".to_string(),
    )];
    assert_eq!(
        swept_prefixes(&sources),
        vec!["cross-capture-".to_string(), "rdex-x-".to_string()]
    );
}

/// Review 2a1 fix 1 m11: a sweep called with a `const` prefix is read, and
/// one whose prefix cannot be read is said so; a cache in a file that stages
/// nothing is still a cache; a per-process run directory (its name carries
/// `std::process::id()`) is the sweep's own shape, not a cache.
#[test]
fn a_const_prefix_an_unstaged_cache_and_a_run_directory_are_read_as_what_they_are() {
    let sources = vec![(
        "a.rs".to_string(),
        "const PREFIX: &str = \"rdex-k-\";\nlet d = shared_tmp::process_directory(PREFIX);\nlet e = dump_fixture::dump_directory(prefix);\n".to_string(),
    )];
    assert_eq!(swept_prefixes(&sources), vec!["rdex-k-".to_string()]);
    assert_eq!(
        unreadable_sweeps(&sources),
        vec!["a.rs:3: dump_directory(prefix)".to_string()]
    );
    let unstaged = "let c = Path::new(env!(\"CARGO_TARGET_TMPDIR\")).join(\"winmd-store\");\n";
    assert_eq!(
        cache_roots(unstaged),
        vec![(1, Ok("winmd-store".to_string()))]
    );
    let run = "let d = PathBuf::from(env!(\"CARGO_TARGET_TMPDIR\"))\n    .join(format!(\"rdex-x-{}\", std::process::id()));\n";
    assert_eq!(cache_roots(run), Vec::new());
}
