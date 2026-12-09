//! Nothing a guest drives names the host.
//!
//! VectRE's users open malware, and rdex runs its functions. The modules such
//! code drives may not name a file, a socket, a process, the environment, the
//! host's clock or a reader that uses them, except where [`ARGUED`] says why.
//! The counts are exact, so one more use is red and so is a stale line.
//!
//! It cannot see a file opened behind the memory trait (held by
//! `the_disk_is_not_touched_unless_the_caller_asks_for_file_bytes`), nor a host
//! call hidden behind a lower layer's function under another name.

#![cfg(test)]

use super::layers::RDEX_LAYERS;
use crate::test_support::{masked, production_files_under, production_part};
use crate::util::workspace_root;

const EXECUTION: usize = 3;
const ALSO: &[&str] = &["sandbox", "crt_helpers", "unwind", "zero_fill"];

const HOST: &[&str] = &[
    "fs::",
    "net::",
    "process::",
    "env::",
    "os::",
    "File",
    "OpenOptions",
    "Command",
    "TcpStream",
    "UdpSocket",
    "SystemTime",
    "Instant",
    "memmap2",
    "libloading",
    "stdout",
    "stderr",
    "println",
    "eprintln",
    ".is_file",
    ".exists",
    ".canonicalize",
    ".metadata",
    ".read_dir",
    "DiskImageOptions",
    "dependency_bytes",
    "DumpWithDiskImages",
    "PeSymbolizer",
    "search_for_identity",
];

/// `(file, needle, uses, why)`.
const ARGUED: &[(&str, &str, usize, &str)] = &[
    (
        "rdex/src/emulate.rs",
        "Instant",
        2,
        "`last_measured`'s setup and run times, for the embedder; nothing the guest reads",
    ),
    (
        "remu64/src/engine.rs",
        "Instant",
        2,
        "the run's own timeout; the guest never reads it",
    ),
    (
        "remu64/src/engine/wall_time_budget.rs",
        "Instant",
        4,
        "the host-time budget",
    ),
    (
        "remu64/src/insn_census.rs",
        "fs::",
        2,
        "the census file, only when its variable is set",
    ),
    ("remu64/src/insn_census.rs", "env::", 2, "the census switch"),
    ("remu64/src/insn_census.rs", "File", 1, "the census file"),
    (
        "remu64/src/insn_census.rs",
        "OpenOptions",
        1,
        "the census file",
    ),
    (
        "remu64/src/insn_census.rs",
        "stderr",
        1,
        "a lost census row",
    ),
    (
        "rdex/src/api_census.rs",
        "fs::",
        2,
        "the census file, only when its variable is set",
    ),
    ("rdex/src/api_census.rs", "env::", 2, "the census switch"),
    ("rdex/src/api_census.rs", "File", 1, "the census file"),
    (
        "rdex/src/api_census.rs",
        "OpenOptions",
        1,
        "the census file",
    ),
    ("rdex/src/api_census.rs", "stderr", 1, "a lost census row"),
    (
        "rdex/src/pe_process.rs",
        "fs::",
        1,
        "PeProcess::open reads the path its caller names",
    ),
    (
        "rdex/src/tracer.rs",
        "stdout",
        1,
        "the default trace sink, off until asked",
    ),
    (
        "rdex/src/function_probe.rs",
        "DiskImageOptions",
        3,
        "the caller's opt-in",
    ),
    (
        "rdex/src/function_probe/run.rs",
        "DiskImageOptions",
        3,
        "the caller's opt-in",
    ),
    (
        "rdex/src/function_probe/run.rs",
        "env::",
        1,
        "_NT_SYMBOL_PATH in the run id; to be removed",
    ),
    (
        "rdex/src/winapi/probe_pop.rs",
        "DiskImageOptions",
        5,
        "the caller's opt-in",
    ),
    (
        "rdex/src/winapi/probe_pop.rs",
        "dependency_bytes",
        1,
        "only the caller's directories",
    ),
    (
        "rdex/src/winapi/heap/work_scope_tests.rs",
        "println",
        5,
        "a test file: compiled under cfg(test) only",
    ),
];

fn uses(code: &str, needle: &str) -> usize {
    let ident = |c: char| c.is_alphanumeric() || c == '_';
    code.match_indices(needle)
        .filter(|(at, _)| {
            let before = code[..*at].chars().next_back().is_some_and(ident);
            let after = code[at + needle.len()..].chars().next().is_some_and(ident);
            (needle.starts_with('.') || !before) && (needle.ends_with(':') || !after)
        })
        .count()
}

fn guest_facing(path: &str) -> bool {
    path.starts_with("remu64/src/")
        || path.strip_prefix("rdex/src/").is_some_and(|rest| {
            let module = rest
                .split('/')
                .next()
                .unwrap_or(rest)
                .trim_end_matches(".rs");
            ALSO.contains(&module)
                || RDEX_LAYERS
                    .iter()
                    .any(|&(name, layer)| name == module && layer == EXECUTION)
        })
}

fn offences(sources: &[(String, String)], argued: &[(&str, &str, usize, &str)]) -> Vec<String> {
    let mut found = Vec::new();
    for (path, text) in sources.iter().filter(|(path, _)| guest_facing(path)) {
        let Some(code) = production_part(text).map(|part| masked(&part)) else {
            continue;
        };
        for needle in HOST {
            let allowed = argued
                .iter()
                .find(|a| a.0 == path && a.1 == *needle)
                .map_or(0, |a| a.2);
            let seen = uses(&code, needle);
            if seen != allowed {
                found.push(format!(
                    "{path}: `{needle}` used {seen} time(s), {allowed} argued"
                ));
            }
        }
    }
    for (file, needle, ..) in argued {
        if !sources.iter().any(|(path, _)| path == file) || !HOST.contains(needle) {
            found.push(format!("{file}: stale entry for `{needle}`"));
        }
    }
    found
}

#[test]
fn no_guest_facing_module_reaches_the_host() {
    let root = workspace_root();
    let sources: Vec<(String, String)> = ["remu64/src", "rdex/src"]
        .iter()
        .flat_map(|dir| production_files_under(&root.join(dir)))
        .map(|path| {
            let rel = path
                .strip_prefix(&root)
                .expect("in the workspace")
                .to_string_lossy()
                .replace('\\', "/");
            (
                rel,
                std::fs::read_to_string(&path).expect("reading a source file"),
            )
        })
        .collect();
    let scanned = sources
        .iter()
        .filter(|(path, _)| guest_facing(path))
        .count();
    assert!(
        scanned > 80,
        "read only {scanned} guest-facing files; the scan proves nothing"
    );
    let found = offences(&sources, ARGUED);
    assert!(
        found.is_empty(),
        "guest-facing code reaches the host:\n{}",
        found.join("\n")
    );
}

/// The red control.
#[test]
fn a_new_host_call_is_red_and_a_comment_is_not() {
    let one = |path: &str, text: &str| offences(&[(path.to_string(), text.to_string())], &[]);
    assert_eq!(
        one(
            "rdex/src/winapi/clock.rs",
            "fn f() { let _ = std::fs::read(p); }\n"
        )
        .len(),
        1
    );
    assert_eq!(
        one("remu64/src/cpu.rs", "fn f() { std::env::var(k); }\n").len(),
        1
    );
    assert_eq!(
        one(
            "rdex/src/winapi/clock.rs",
            "fn f(p: &Path) { p.is_file(); }\n"
        )
        .len(),
        1
    );
    assert!(
        one(
            "rdex/src/winapi/clock.rs",
            "// std::fs::read(p)\nfn f() { g(\"std::env::var\"); }\n"
        )
        .is_empty()
    );
    assert!(one("rdex/src/disk_image.rs", "fn f() { std::fs::read(p); }\n").is_empty());
}
