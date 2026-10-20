//! Task R39: `rdex::producer::PRODUCER_DIGEST` hashes every crate whose
//! sources build into rdex — rdex and each of its path dependencies,
//! transitively — so a new vendored or path crate cannot fall outside it.

#![cfg(test)]

use crate::util::workspace_root;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The file whose `PRODUCER_ROOTS` the build script hashes.
const DIGEST_SOURCE: &str = "rdex/build/producer_digest.rs";

/// The paths of `PRODUCER_ROOTS` in `text` (the second string of each
/// `("label", "path")` entry), relative to rdex's manifest directory.
fn hashed_roots(text: &str) -> Vec<String> {
    let Some(start) = text.find("PRODUCER_ROOTS: &[(&str, &str)] = &[") else {
        return Vec::new();
    };
    let body = &text[start..];
    let body = &body[..body.find("];").unwrap_or(body.len())];
    body.lines()
        .filter_map(|line| {
            let line = line.trim();
            let inner = line
                .strip_prefix('(')?
                .trim_end_matches(',')
                .strip_suffix(')')?;
            let (_, path) = inner.split_once(',')?;
            Some(path.trim().trim_matches('"').to_string())
        })
        .collect()
}

/// The `path = "…"` of every dependency `manifest` declares in a section
/// that builds into the crate — `[dependencies]`, `[build-dependencies]`,
/// their `[target.….dependencies]` forms and their one-dependency tables —
/// never `[dev-dependencies]` and never a target's own `path` (`[[bench]]`,
/// `[lib]`, …).
fn dependency_paths(manifest: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut builds_in = false;
    for line in manifest.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') {
            let header = line.trim_matches(|c| c == '[' || c == ']');
            let parts: Vec<&str> = header.split('.').collect();
            builds_in = parts
                .iter()
                .any(|p| *p == "dependencies" || *p == "build-dependencies");
            continue;
        }
        if !builds_in {
            continue;
        }
        let mut rest = line;
        while let Some(at) = rest.find("path") {
            let after = rest[at + 4..].trim_start();
            if let Some(value) = after.strip_prefix('=') {
                let value = value.trim_start();
                if let Some(quoted) = value.strip_prefix('"')
                    && let Some(end) = quoted.find('"')
                {
                    out.push(quoted[..end].to_string());
                }
            }
            rest = &rest[at + 4..];
        }
    }
    out
}

/// Every crate directory `crate_dir` builds from: itself and its path
/// dependencies, transitively, canonical.
fn path_crates(crate_dir: &Path, seen: &mut BTreeSet<PathBuf>) {
    let Ok(canonical) = crate_dir.canonicalize() else {
        return;
    };
    if !seen.insert(canonical.clone()) {
        return;
    }
    let manifest = std::fs::read_to_string(canonical.join("Cargo.toml")).unwrap_or_default();
    for path in dependency_paths(&manifest) {
        path_crates(&canonical.join(path), seen);
    }
}

/// What the guard finds wrong: each crate rdex builds from that the digest
/// does not hash, and each hashed root that is not one.
fn problems(rdex: &Path, digest_source: &str) -> Vec<String> {
    let mut built = BTreeSet::new();
    path_crates(rdex, &mut built);
    let hashed: BTreeSet<PathBuf> = hashed_roots(digest_source)
        .iter()
        .filter_map(|root| rdex.join(root).canonicalize().ok())
        .collect();
    let mut found = Vec::new();
    for missing in built.difference(&hashed) {
        found.push(format!(
            "{} builds into rdex (a path dependency) and {DIGEST_SOURCE}'s PRODUCER_ROOTS does not hash it",
            missing.display()
        ));
    }
    for extra in hashed.difference(&built) {
        found.push(format!(
            "{DIGEST_SOURCE}'s PRODUCER_ROOTS hashes {}, which is not rdex or one of its path dependencies",
            extra.display()
        ));
    }
    if hashed.len() != hashed_roots(digest_source).len() {
        found.push(format!(
            "{DIGEST_SOURCE}'s PRODUCER_ROOTS names a root that does not exist or names one twice"
        ));
    }
    found
}

#[test]
fn the_producer_digest_reads_every_path_dependency() {
    let root = workspace_root();
    let source = std::fs::read_to_string(root.join(DIGEST_SOURCE)).expect("the digest's source");
    assert!(
        !hashed_roots(&source).is_empty(),
        "{DIGEST_SOURCE}: no PRODUCER_ROOTS list found, so nothing is compared"
    );
    let found = problems(&root.join("rdex"), &source);
    assert!(found.is_empty(), "{}", found.join("\n"));
    // rdex, remu64 and the two vendored demanglers: a walk that found fewer
    // has stopped reading the manifests, and agrees with a short list.
    let mut built = BTreeSet::new();
    path_crates(&root.join("rdex"), &mut built);
    assert!(
        built.len() >= 4,
        "the walk of rdex's manifests found only {built:?}"
    );
}

/// The parser reads the dependency tables and nothing else.
#[test]
fn only_the_dependency_tables_name_path_crates() {
    let manifest = r#"
[package]
name = "x"
[dependencies]
a = { version = "1", path = "../a" }
b = "2"
[dependencies.c]
path = "../c"  # a comment
[target.'cfg(windows)'.dependencies]
d = { path = "../d", features = ["x"] }
[build-dependencies]
e = { path = "../e" }
[dev-dependencies]
f = { path = "../f" }
[[bench]]
name = "g"
path = "benches/g.rs"
[lib]
path = "src/lib.rs"
"#;
    assert_eq!(dependency_paths(manifest), ["../a", "../c", "../d", "../e"]);
}

/// A root left out of `PRODUCER_ROOTS` is a problem by name (red first: the
/// real list with one entry removed).
#[test]
fn a_path_dependency_left_out_is_named() {
    let root = workspace_root();
    let source = std::fs::read_to_string(root.join(DIGEST_SOURCE)).expect("the digest's source");
    let without = source.replace("    (\"rdex-undname\", \"../vendor/undname\"),\n", "");
    assert_ne!(without, source, "the entry to remove is in the list");
    let found = problems(&root.join("rdex"), &without);
    assert!(
        found.len() == 1 && found[0].contains("undname"),
        "removing vendor/undname from PRODUCER_ROOTS names it, and only it: {found:?}"
    );
}
