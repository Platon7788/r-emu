//! Every vendored crate is its upstream release plus its `rdex.patch`; the
//! one hard fork, `vendor/undname`, keeps its provenance and its standing
//! equivalence test instead; and `msvc-demangler` stays out.

#![cfg(test)]

use crate::util::workspace_root;
use std::path::{Path, PathBuf};

// --- The vendored crates are upstream plus their `rdex.patch` (task FUZZ
// fix round 1, the owner's vendor hygiene) -------------------------------

/// Each vendored crate: its directory, and the released crate it is,
/// as the cargo registry names its unpacked source (`name-version`).
/// Both are dev-dependencies of their vendored crate under their own
/// names (`tests/upstream_equivalence.rs`), so a workspace build has
/// fetched them into the registry.
const VENDORED: &[(&str, &str)] = &[("vendor/cpp_demangle", "cpp_demangle-0.5.1")];

/// Upstream files kept whole under another name: `(vendored, upstream)`.
const VENDOR_UPSTREAM_COPIES: &[(&str, &str)] = &[
    ("Cargo.toml.upstream", "Cargo.toml.orig"),
    ("README.upstream.md", "README.md"),
];

/// Upstream files rdex replaced whole with its own (the renamed manifest,
/// the README that says what changed), and the patch itself.
const VENDOR_RDEX_OWN: &[&str] = &["Cargo.toml", "README.md", "rdex.patch"];

/// The unpacked source of `name_version` in the cargo registry.
fn registry_source(name_version: &str) -> Option<PathBuf> {
    let home = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("USERPROFILE")
                .or_else(|| std::env::var_os("HOME"))
                .map(|h| PathBuf::from(h).join(".cargo"))
        })?;
    let src = home.join("registry").join("src");
    let mut indexes: Vec<PathBuf> = std::fs::read_dir(&src)
        .ok()?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    indexes.sort();
    indexes
        .into_iter()
        .map(|index| index.join(name_version))
        .find(|dir| dir.is_dir())
}

/// Every file under `dir`, as `/`-separated paths relative to it.
fn files_under(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(at) = pending.pop() {
        for entry in std::fs::read_dir(&at)
            .unwrap_or_else(|e| panic!("reading {}: {e}", at.display()))
            .filter_map(Result::ok)
        {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else {
                let rel = path.strip_prefix(dir).expect("under the walk's root");
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    out.sort();
    out
}

/// One hunk of a unified diff: where it starts in the old file, and its
/// lines as `(' ' | '-' | '+', text)`.
#[derive(Debug)]
struct Hunk {
    old_start: usize,
    lines: Vec<(char, String)>,
}

/// A unified diff (`diff -u --label a/F --label b/F`) as its hunks per
/// file, keyed by the path after `b/`. A `\ No newline` marker is
/// refused: every patched file ends with a newline.
fn parse_unified_diff(text: &str) -> Result<std::collections::BTreeMap<String, Vec<Hunk>>, String> {
    let mut files: std::collections::BTreeMap<String, Vec<Hunk>> =
        std::collections::BTreeMap::new();
    let mut current: Option<String> = None;
    for (n, line) in text.lines().enumerate() {
        if let Some(path) = line.strip_prefix("+++ b/") {
            let path = path.trim_end().to_string();
            files.entry(path.clone()).or_default();
            current = Some(path);
        } else if line.starts_with("--- ") {
            continue;
        } else if let Some(header) = line.strip_prefix("@@ -") {
            let file = current
                .as_ref()
                .ok_or_else(|| format!("line {}: a hunk before any file", n + 1))?;
            let old = header.split(' ').next().unwrap_or("");
            let old_start: usize = old
                .split(',')
                .next()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| format!("line {}: a hunk header without a start", n + 1))?;
            files.get_mut(file).expect("entered above").push(Hunk {
                old_start,
                lines: Vec::new(),
            });
        } else if line.starts_with('\\') {
            return Err(format!("line {}: a file without a final newline", n + 1));
        } else {
            let file = current
                .as_ref()
                .ok_or_else(|| format!("line {}: text before any file", n + 1))?;
            let hunk = files
                .get_mut(file)
                .and_then(|h| h.last_mut())
                .ok_or_else(|| format!("line {}: text before any hunk", n + 1))?;
            let mut chars = line.chars();
            let kind = chars.next().unwrap_or(' ');
            if !matches!(kind, ' ' | '-' | '+') {
                return Err(format!("line {}: `{line}` is no diff line", n + 1));
            }
            hunk.lines.push((kind, chars.as_str().to_string()));
        }
    }
    Ok(files)
}

/// The upstream line numbers of each run of changed lines in `hunk` — a
/// maximal run of `-` and `+` lines between context lines — that adds
/// no line saying `rdex`. A marker is owed per run, not per hunk: an
/// unmarked edit three lines from a marked one shares its hunk and would
/// otherwise ride on its marker (task FUZZ fix round 2, re-review R-N2).
/// A run that only deletes carries its marker as an added comment line.
fn unmarked_runs(hunk: &Hunk) -> Vec<usize> {
    let mut out = Vec::new();
    let mut old = hunk.old_start;
    let mut run: Option<(usize, bool)> = None;
    for (kind, text) in &hunk.lines {
        match kind {
            ' ' => {
                if let Some((at, false)) = run.take() {
                    out.push(at);
                }
                old += 1;
            }
            _ => {
                let (_, marked) = run.get_or_insert((old, false));
                *marked |= *kind == '+' && text.contains("rdex");
                if *kind == '-' {
                    old += 1;
                }
            }
        }
    }
    if let Some((at, false)) = run {
        out.push(at);
    }
    out
}

/// `original` with `hunks` applied, every context and removed line
/// checked against it.
fn apply_hunks(original: &str, hunks: &[Hunk]) -> Result<String, String> {
    let old: Vec<&str> = original.lines().collect();
    let mut out: Vec<&str> = Vec::new();
    let mut at = 0usize;
    for hunk in hunks {
        let start = hunk.old_start.saturating_sub(1);
        if start < at || start > old.len() {
            return Err(format!("a hunk at line {} out of order", hunk.old_start));
        }
        out.extend_from_slice(&old[at..start]);
        at = start;
        for (kind, text) in &hunk.lines {
            match kind {
                ' ' | '-' => {
                    if old.get(at) != Some(&text.as_str()) {
                        return Err(format!(
                            "line {} is `{}` upstream, and the patch says `{text}`",
                            at + 1,
                            old.get(at).unwrap_or(&"<end of file>")
                        ));
                    }
                    if *kind == ' ' {
                        out.push(text);
                    }
                    at += 1;
                }
                _ => out.push(text),
            }
        }
    }
    out.extend_from_slice(&old[at..]);
    let mut text = out.join("\n");
    text.push('\n');
    Ok(text)
}

/// Each vendored crate is its upstream release plus `rdex.patch`, and
/// nothing else (the owner's rule for both demanglers, task FUZZ fix
/// round 1):
///
/// * every upstream file it keeps is upstream's bytes with the patch
///   applied, so a change the patch does not carry fails, and so does a
///   hunk the file does not have;
/// * every hunk adds a line that says `rdex`, so a change without its
///   marker fails — and a marker without its hunk too, since the file
///   would no longer be upstream plus the patch;
/// * the upstream README and manifest are kept whole under their
///   `.upstream` names;
/// * every file rdex added says `rdex` in its first ten lines;
/// * every upstream file it dropped is named in its README.
///
/// The mechanism is the patch applied, not the patch diffed: applying a
/// unified diff is a few lines with no dependency, and it checks the
/// same thing, since two patches that apply to the same upstream and
/// give the same bytes are the same change.
#[test]
fn every_vendored_crate_is_its_upstream_release_plus_its_rdex_patch() {
    let root = workspace_root();
    let mut problems = Vec::new();
    for &(dir, name_version) in VENDORED {
        let vendored = root.join(dir);
        let Some(upstream) = registry_source(name_version) else {
            panic!(
                "{name_version} is not in the cargo registry: it is {dir}'s dev-dependency, so `cargo fetch` (or any workspace build) puts it there"
            );
        };
        let (name, version) = name_version.rsplit_once('-').expect("name-version");
        let manifest = std::fs::read_to_string(vendored.join("Cargo.toml")).expect("manifest");
        assert!(
            manifest.contains(&format!("package = \"{name}\", version = \"={version}\"")),
            "{dir}/Cargo.toml does not pin {name} ={version} as its upstream dev-dependency"
        );
        let patch_text = std::fs::read_to_string(vendored.join("rdex.patch")).expect("rdex.patch");
        let patch =
            parse_unified_diff(&patch_text).unwrap_or_else(|e| panic!("{dir}/rdex.patch: {e}"));
        let theirs = files_under(&upstream);
        let ours = files_under(&vendored);
        for rel in &ours {
            let text = std::fs::read(vendored.join(rel)).expect("a vendored file");
            if let Some(&(_, from)) = VENDOR_UPSTREAM_COPIES.iter().find(|(v, _)| v == rel) {
                if std::fs::read(upstream.join(from)).ok().as_deref() != Some(text.as_slice()) {
                    problems.push(format!("{dir}/{rel} is not upstream's {from}"));
                }
                continue;
            }
            let own = VENDOR_RDEX_OWN.contains(&rel.as_str()) || !theirs.contains(rel);
            if own {
                let is_text = [".rs", ".md", ".toml"].iter().any(|e| rel.ends_with(e));
                let head: String = String::from_utf8_lossy(&text)
                    .lines()
                    .take(10)
                    .collect::<Vec<_>>()
                    .join("\n");
                if is_text && !head.contains("rdex") {
                    problems.push(format!(
                        "{dir}/{rel} is rdex's own file and does not say so (`rdex` in its first ten lines)"
                    ));
                }
                if patch.contains_key(rel) {
                    problems.push(format!(
                        "{dir}/rdex.patch patches {rel}, which is rdex's own"
                    ));
                }
                continue;
            }
            let original = std::fs::read_to_string(upstream.join(rel)).expect("upstream text");
            let expected = match patch.get(rel) {
                Some(hunks) => match apply_hunks(&original, hunks) {
                    Ok(text) => text,
                    Err(e) => {
                        problems.push(format!("{dir}/rdex.patch does not apply to {rel}: {e}"));
                        continue;
                    }
                },
                None => original,
            };
            if expected.as_bytes() != text.as_slice() {
                problems.push(format!(
                    "{dir}/{rel} is not upstream's {rel} plus rdex.patch: a change the patch does not carry, or a hunk the file does not"
                ));
            }
            for hunk in patch.get(rel).map(Vec::as_slice).unwrap_or(&[]) {
                for line in unmarked_runs(hunk) {
                    problems.push(format!(
                        "{dir}/rdex.patch: the change at {rel}:{line} (upstream's line) adds no line that says `rdex`: every run of changed lines carries its own marker, not only its hunk"
                    ));
                }
            }
        }
        for rel in patch.keys() {
            if !ours.contains(rel) {
                problems.push(format!(
                    "{dir}/rdex.patch patches {rel}, which the crate does not have"
                ));
            }
        }
        let readme = std::fs::read_to_string(vendored.join("README.md")).expect("README.md");
        for rel in &theirs {
            let copied = VENDOR_UPSTREAM_COPIES.iter().any(|(_, from)| from == rel);
            if rel == ".cargo-ok" || copied || ours.contains(rel) {
                continue;
            }
            if !readme.contains(rel.as_str()) {
                problems.push(format!(
                    "{dir} drops upstream's {rel} and its README.md does not name it"
                ));
            }
        }
    }
    assert!(
        problems.is_empty(),
        "the vendored crates are not their upstream release plus rdex.patch. Regenerate the patch from the registry's copy (vendor/<crate>/README.md, \"Re-applying on an upstream update\"), mark each change `rdex:`, and name every dropped file:\n{}",
        problems.join("\n")
    );
}

/// The patch reader and applier on a patch built here: an applied hunk
/// gives the new text; a context line that does not match is refused.
#[test]
fn a_unified_diff_applies_and_a_wrong_context_is_refused() {
    let original = "a\nb\nc\nd\n";
    let patch = "--- a/f.rs\n+++ b/f.rs\n@@ -1,3 +1,4 @@\n a\n-b\n+B // rdex\n+b2\n c\n";
    let hunks = parse_unified_diff(patch).expect("parses");
    assert_eq!(
        apply_hunks(original, &hunks["f.rs"]).expect("applies"),
        "a\nB // rdex\nb2\nc\nd\n"
    );
    let wrong = apply_hunks("a\nX\nc\nd\n", &hunks["f.rs"]);
    assert!(wrong.is_err(), "{wrong:?}");
}

/// Every run of changed lines owes its own marker (fix round 2, R-N2):
/// an unmarked edit two lines from a marked one, in the same hunk, is
/// named by its upstream line; a deletion-only run is unmarked unless it
/// adds a marker line; a marked run passes.
#[test]
fn each_run_of_changed_lines_carries_its_own_marker() {
    let patch = "--- a/f.rs\n+++ b/f.rs\n@@ -1,6 +1,6 @@\n a\n-b\n+B // rdex\n c\n-d\n+D\n e\n-f\n";
    let hunks = parse_unified_diff(patch).expect("parses");
    assert_eq!(unmarked_runs(&hunks["f.rs"][0]), vec![4, 6]);
    let marked = "--- a/f.rs\n+++ b/f.rs\n@@ -1,4 +1,5 @@\n a\n-b\n+B // rdex\n c\n-d\n+// rdex: d removed\n";
    let hunks = parse_unified_diff(marked).expect("parses");
    assert_eq!(unmarked_runs(&hunks["f.rs"][0]), Vec::<usize>::new());
}

// --- The hard fork, and the crate it replaced (task DEMANGLE-UNDNAME,
// phase B) ----------------------------------------------------------------

/// `vendor/undname` is a hard fork, not a release plus a patch: nothing holds
/// its source to the release. What holds is what it says about itself — the
/// renamed package, the release's own licence, readme and manifest kept
/// whole, the provenance its README records, and the standing equivalence
/// test against the pristine release (a dev-dependency under the release's
/// own name, so `cargo deny` sees it).
#[test]
fn the_hard_fork_keeps_its_provenance_and_its_equivalence_test() {
    let root = workspace_root();
    let fork = root.join("vendor").join("undname");
    let Some(release) = registry_source("undname-2.1.2") else {
        panic!(
            "undname-2.1.2 is not in the cargo registry: it is vendor/undname's dev-dependency, so `cargo fetch` (or any workspace build) puts it there"
        );
    };
    let read = |p: PathBuf| std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    let mut problems = Vec::new();
    for (ours, theirs) in [
        ("LICENSE", "LICENSE"),
        ("README.upstream.md", "README.md"),
        ("Cargo.toml.upstream", "Cargo.toml.orig"),
    ] {
        // Modulo line endings: the release ships some files with CRLF, and
        // `.gitattributes` keeps every text file in this repository LF.
        let lf = |bytes: Vec<u8>| String::from_utf8_lossy(&bytes).replace("\r\n", "\n");
        if lf(read(fork.join(ours))) != lf(read(release.join(theirs))) {
            problems.push(format!(
                "vendor/undname/{ours} is not undname 2.1.2's {theirs} (line endings aside)"
            ));
        }
    }
    let manifest = String::from_utf8(read(fork.join("Cargo.toml"))).expect("UTF-8 manifest");
    for want in [
        "name = \"rdex-undname\"",
        "name = \"undname\"",
        "license = \"Apache-2.0 WITH LLVM-exception\"",
        "undname_upstream = { package = \"undname\", version = \"=2.1.2\" }",
    ] {
        if !manifest.contains(want) {
            problems.push(format!("vendor/undname/Cargo.toml lacks `{want}`"));
        }
    }
    let readme = String::from_utf8(read(fork.join("README.md"))).expect("UTF-8 README");
    for want in [
        "71be2724c70a6eb7dd71ab1b02e9a1e8cdde8bb3",
        "4985f25ffcc4735c36967fcdbd5d46e009b25827",
        "llvmorg-23.1.2",
    ] {
        if !readme.contains(want) {
            problems.push(format!(
                "vendor/undname/README.md does not record `{want}` (its provenance and LLVM sync)"
            ));
        }
    }
    if !fork.join("tests").join("upstream_equivalence.rs").is_file() {
        problems.push("vendor/undname/tests/upstream_equivalence.rs, the standing equivalence test, is missing".into());
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// The names `msvc-demangler` was published and vendored under.
const REMOVED_DEMANGLER: &[&str] = &["msvc-demangler", "rdex-msvc-demangler"];

/// The lock files the removed crate would reappear in: the workspace's and
/// the fuzz crate's.
const LOCKS: &[&str] = &["Cargo.lock", "rdex/fuzz/Cargo.lock"];

/// Whether `lock` (a `Cargo.lock`'s text) resolves a package named `name`.
fn lock_has_package(lock: &str, name: &str) -> bool {
    lock.lines()
        .any(|l| l.trim() == format!("name = \"{name}\""))
}

/// What the lock files say about the removed crate: each lock under `root`
/// that resolves it under either name, and each lock that cannot be read: a
/// guard that reads nothing must not pass (review I1).
fn lock_problems(root: &std::path::Path, locks: &[&str]) -> Vec<String> {
    let mut problems = Vec::new();
    for lock in locks {
        let text = match std::fs::read_to_string(root.join(lock)) {
            Ok(text) => text,
            Err(e) => {
                problems.push(format!(
                    "{lock} could not be read ({e}), so whether it resolves msvc-demangler was not checked"
                ));
                continue;
            }
        };
        for name in REMOVED_DEMANGLER {
            if lock_has_package(&text, name) {
                problems.push(format!(
                    "{lock} resolves `{name}`, which task DEMANGLE-UNDNAME removed: rdex's MSVC demangler is vendor/undname (docs/demangle-eval-2026-09.md)"
                ));
            }
        }
    }
    problems
}

/// `msvc-demangler` left completely (owner's ruling, task DEMANGLE-UNDNAME):
/// no lock file resolves it under either name, its vendored directory is
/// gone, and `deny.toml` bans both names so `cargo deny` refuses it by name
/// too. A later `cargo add msvc-demangler` turns this red, naming the crate.
#[test]
fn msvc_demangler_stays_out() {
    let root = workspace_root();
    let mut problems = lock_problems(&root, LOCKS);
    if root.join("vendor").join("msvc-demangler").exists() {
        problems.push("vendor/msvc-demangler exists again".into());
    }
    let deny = std::fs::read_to_string(root.join("deny.toml")).expect("deny.toml");
    let bans = deny
        .split_once("[bans]")
        .map(|(_, rest)| rest.split("\n[").next().unwrap_or(""))
        .unwrap_or("");
    for name in REMOVED_DEMANGLER {
        if !bans.contains(&format!("name = \"{name}\"")) {
            problems.push(format!("deny.toml's [bans] does not deny `{name}`"));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn a_lock_that_resolves_the_removed_crate_is_seen() {
    let lock = "[[package]]\nname = \"msvc-demangler\"\nversion = \"0.11.0\"\n";
    assert!(lock_has_package(lock, "msvc-demangler"));
    assert!(!lock_has_package(lock, "rdex-msvc-demangler"));
    assert!(!lock_has_package(
        "name = \"msvc-demangler-extra\"\n",
        "msvc-demangler"
    ));
}

/// Review I1 (phase B fix round 1): a lock file the guard cannot read is a
/// finding, not an empty lock. Before, a missing `rdex/fuzz/Cargo.lock` read
/// as "" and the guard passed having looked at nothing.
#[test]
fn a_missing_lock_file_is_a_finding() {
    let root = std::env::temp_dir().join(format!("xtask-missing-lock-{}", std::process::id()));
    std::fs::create_dir_all(&root).expect("scratch dir");
    std::fs::write(root.join("Cargo.lock"), "[[package]]\nname = \"rdex\"\n").expect("lock");
    let problems = lock_problems(&root, &["Cargo.lock", "rdex/fuzz/Cargo.lock"]);
    let _ = std::fs::remove_dir_all(&root);
    assert!(
        problems.iter().any(|p| p.contains("rdex/fuzz/Cargo.lock")),
        "a lock file that is not there must be named, got {problems:?}"
    );
}
