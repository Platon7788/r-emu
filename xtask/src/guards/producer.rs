//! Task R39: `rdex::producer::PRODUCER_DIGEST` hashes every crate whose
//! sources build into rdex — rdex and each of its path dependencies,
//! transitively — so a new vendored or path crate cannot fall outside it.
//!
//! Which crates those are is cargo's answer, not a reading of the
//! manifests (fix round 1, review I3): `cargo metadata` resolves every
//! spelling that yields a path package — a literal `path`, `workspace =
//! true` against the root's `[workspace.dependencies]`, a `[patch]` or a
//! `paths` override — and the guard follows its resolved graph from rdex
//! through every dependency that is not dev-only. A manifest walk read the
//! literal `path` alone, and an inherited path dependency passed it.

#![cfg(test)]

use crate::corpus::json::{self, Json};
use crate::util::{cargo_bin, workspace_root};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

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

/// Every crate directory `package` of the workspace at `workspace` builds
/// from, canonical: itself and every path package it reaches through its
/// resolved dependencies that are not dev-only, for every platform, as
/// `cargo metadata` resolves them. Off-line, and held to `Cargo.lock` when
/// the workspace has one, so the guard neither fetches nor rewrites.
fn built_from(workspace: &Path, package: &str) -> Result<BTreeSet<PathBuf>, String> {
    let mut command = Command::new(cargo_bin());
    command
        .args(["metadata", "--format-version", "1", "--offline"])
        .arg("--manifest-path")
        .arg(workspace.join("Cargo.toml"));
    if workspace.join("Cargo.lock").is_file() {
        command.arg("--locked");
    }
    let out = command
        .output()
        .map_err(|error| format!("`cargo metadata` did not start: {error}"))?;
    if !out.status.success() {
        return Err(format!(
            "`cargo metadata` in {} failed ({}): {}",
            workspace.display(),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let text = String::from_utf8(out.stdout)
        .map_err(|_| "`cargo metadata` wrote output that is not UTF-8".to_string())?;
    let metadata = json::parse(&text).map_err(|why| format!("`cargo metadata`'s JSON: {why}"))?;
    path_packages(&metadata, package)
}

/// [`built_from`] over `cargo metadata`'s JSON: a path package is one whose
/// `source` is `null`; an edge builds in unless every one of its
/// `dep_kinds` is `"dev"`.
fn path_packages(metadata: &Json, package: &str) -> Result<BTreeSet<PathBuf>, String> {
    let field = |value: &Json, key: &str| -> Result<String, String> {
        value
            .get(key)
            .and_then(Json::as_str)
            .map(str::to_string)
            .ok_or_else(|| format!("`cargo metadata`: an entry without a string `{key}`"))
    };
    let list = |value: &Json, key: &str| -> Result<Vec<Json>, String> {
        value
            .get(key)
            .and_then(Json::as_array)
            .map(<[Json]>::to_vec)
            .ok_or_else(|| format!("`cargo metadata`: no `{key}` list"))
    };
    // Package id → its manifest, when it is a path package.
    let mut path_manifest: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut root = None;
    for entry in list(metadata, "packages")? {
        let id = field(&entry, "id")?;
        let is_path = matches!(entry.get("source"), Some(Json::Null));
        if is_path && field(&entry, "name")? == package {
            root = Some(id.clone());
        }
        path_manifest.insert(
            id,
            is_path
                .then(|| field(&entry, "manifest_path"))
                .transpose()?,
        );
    }
    let root =
        root.ok_or_else(|| format!("`cargo metadata`: no path package named `{package}`"))?;
    let resolve = metadata
        .get("resolve")
        .ok_or_else(|| "`cargo metadata`: no `resolve` graph".to_string())?;
    let mut edges: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for node in list(resolve, "nodes")? {
        let id = field(&node, "id")?;
        for dep in list(&node, "deps")? {
            let builds_in = list(&dep, "dep_kinds")?
                .iter()
                .any(|kind| kind.get("kind").and_then(Json::as_str) != Some("dev"));
            if builds_in {
                edges
                    .entry(id.clone())
                    .or_default()
                    .push(field(&dep, "pkg")?);
            }
        }
    }
    let mut seen = BTreeSet::from([root.clone()]);
    let mut pending = vec![root];
    while let Some(id) = pending.pop() {
        for next in edges.get(&id).into_iter().flatten() {
            if seen.insert(next.clone()) {
                pending.push(next.clone());
            }
        }
    }
    let mut dirs = BTreeSet::new();
    for id in &seen {
        let Some(Some(manifest)) = path_manifest.get(id) else {
            continue;
        };
        let dir = Path::new(manifest)
            .parent()
            .ok_or_else(|| format!("`cargo metadata`: manifest {manifest} has no directory"))?;
        dirs.insert(
            dir.canonicalize()
                .map_err(|error| format!("{}: {error}", dir.display()))?,
        );
    }
    Ok(dirs)
}

/// What the guard finds wrong: each crate rdex builds from (`built`) that
/// the digest does not hash, and each hashed root that is not one.
fn problems(rdex: &Path, built: &BTreeSet<PathBuf>, digest_source: &str) -> Vec<String> {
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
    for extra in hashed.difference(built) {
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
    found.extend(build_scripts_outside_rdex(
        rdex,
        &hashed_roots(digest_source),
    ));
    found
}

/// Each hashed root other than rdex's own that has a `build.rs` or a
/// `build/` (fix round 1, review M2). `rdex/build.rs` names a root's
/// `build.rs` and `build/` to cargo only when they exist as it runs: cargo
/// re-runs a build script on every build while a path it watches is
/// absent, so watching the absent ones would rebuild rdex every time. A
/// `build.rs` that appears in a path dependency later is then hashed by
/// the next run of rdex's build script but does not cause one, and the
/// compiled digest is stale until something watched changes. The guard
/// refuses the tree that would make that transition instead: a path
/// dependency of rdex has no build script, and giving it one starts by
/// changing `rdex/build.rs` and this guard together.
fn build_scripts_outside_rdex(rdex: &Path, roots: &[String]) -> Vec<String> {
    let mut found = Vec::new();
    for root in roots.iter().filter(|root| root.as_str() != ".") {
        let dir = rdex.join(root);
        let dir = dir.canonicalize().unwrap_or(dir);
        for name in ["build.rs", "build"] {
            if dir.join(name).exists() {
                found.push(format!(
                    "{} is hashed by the producer digest and has a `{name}`, which rdex/build.rs does not watch from before it exists (a build script's absent paths are not watched): a path dependency of rdex has no build script until rdex/build.rs and xtask/src/guards/producer.rs are changed together to watch it",
                    dir.display()
                ));
            }
        }
    }
    found
}

/// Review M2: a hashed path dependency with a `build.rs` or a `build/` is
/// named; rdex's own are not (red first: a `remu64/build.rs` passed the
/// guard before this check).
#[test]
fn a_path_dependency_with_a_build_script_is_named() {
    let scratch = scratch_workspace(
        "build-script",
        &[
            ("rdex/build.rs", "fn main() {}\n"),
            ("rdex/build/helper.rs", "\n"),
            ("dep/Cargo.toml", "\n"),
            ("other/build/helper.rs", "\n"),
        ],
    );
    let rdex = scratch.0.join("rdex");
    let roots: Vec<String> = [".", "../dep", "../other"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert!(
        build_scripts_outside_rdex(&rdex, &roots).len() == 1,
        "only other/build/ is named: {:?}",
        build_scripts_outside_rdex(&rdex, &roots)
    );
    std::fs::write(scratch.0.join("dep/build.rs"), "fn main() {}\n").expect("dep/build.rs");
    let found = build_scripts_outside_rdex(&rdex, &roots);
    assert!(
        found.len() == 2
            && found
                .iter()
                .any(|f| f.contains("dep") && f.contains("`build.rs`"))
            && found
                .iter()
                .any(|f| f.contains("other") && f.contains("`build`")),
        "{found:?}"
    );
}

/// rdex's crates, as cargo resolves this workspace.
fn rdex_built() -> BTreeSet<PathBuf> {
    built_from(&workspace_root(), "rdex").unwrap_or_else(|why| panic!("{why}"))
}

#[test]
fn the_producer_digest_reads_every_path_dependency() {
    let root = workspace_root();
    let source = std::fs::read_to_string(root.join(DIGEST_SOURCE)).expect("the digest's source");
    assert!(
        !hashed_roots(&source).is_empty(),
        "{DIGEST_SOURCE}: no PRODUCER_ROOTS list found, so nothing is compared"
    );
    let built = rdex_built();
    let found = problems(&root.join("rdex"), &built, &source);
    assert!(found.is_empty(), "{}", found.join("\n"));
    // rdex, remu64 and the two vendored demanglers: a resolve that found
    // fewer has stopped following the graph, and agrees with a short list.
    assert!(
        built.len() >= 4,
        "cargo's graph of rdex gave only {built:?}"
    );
}

/// A root left out of `PRODUCER_ROOTS` is a problem by name (red first: the
/// real list with one entry removed).
#[test]
fn a_path_dependency_left_out_is_named() {
    let root = workspace_root();
    let source = std::fs::read_to_string(root.join(DIGEST_SOURCE)).expect("the digest's source");
    let without = source.replace("    (\"rdex-undname\", \"../vendor/undname\"),\n", "");
    assert_ne!(without, source, "the entry to remove is in the list");
    let found = problems(&root.join("rdex"), &rdex_built(), &without);
    assert!(
        found.len() == 1 && found[0].contains("undname"),
        "removing vendor/undname from PRODUCER_ROOTS names it, and only it: {found:?}"
    );
}

/// A scratch workspace under TEMP: `files` as `(path, text)`, plus a
/// `src/lib.rs` for every crate whose `Cargo.toml` is listed.
fn scratch_workspace(name: &str, files: &[(&str, &str)]) -> crate::test_support::ScratchStore {
    let root = std::env::temp_dir().join(format!("xtask-producer-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for (path, text) in files {
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().expect("a parent")).expect("scratch dir");
        std::fs::write(&at, text).expect("scratch file");
        if let Some(dir) = path.strip_suffix("Cargo.toml") {
            let lib = root.join(dir).join("src/lib.rs");
            std::fs::create_dir_all(lib.parent().expect("a parent")).expect("scratch src");
            std::fs::write(lib, "").expect("scratch lib.rs");
        }
    }
    crate::test_support::ScratchStore(root)
}

/// `[package]` for a crate called `name`.
fn package(name: &str) -> String {
    format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n")
}

/// The directory names of `built`.
fn names(built: &BTreeSet<PathBuf>) -> BTreeSet<String> {
    built
        .iter()
        .filter_map(|dir| dir.file_name()?.to_str().map(str::to_string))
        .collect()
}

/// Task R39 fix round 1, review I3: a path dependency is found in every
/// spelling that makes one — the literal `path`, each form of `workspace =
/// true` against the root's `[workspace.dependencies]`, a target-specific
/// table for a platform other than this one, a build-dependency, and a
/// path dependency's own dependencies — and a dev-dependency is not. Red
/// first: the manifest walk this replaced found only the literal paths.
#[test]
fn every_spelling_of_a_path_dependency_is_found() {
    let r = package("r")
        + "[dependencies]\n\
           dep = { path = \"../dep\" }\n\
           inh = { workspace = true }\n\
           inh2.workspace = true\n\
           [dependencies.inh3]\n\
           workspace = true\n\
           [target.'cfg(unix)'.dependencies]\n\
           unixonly = { path = \"../unixonly\" }\n\
           [build-dependencies]\n\
           b = { workspace = true }\n\
           [dev-dependencies]\n\
           devonly = { workspace = true }\n";
    let dep = package("dep") + "[dependencies]\ndeeper = { workspace = true }\n";
    let root = "[workspace]\n\
                members = [\"r\", \"dep\", \"deeper\", \"inh\", \"inh2\", \"inh3\", \"unixonly\", \"b\", \"devonly\"]\n\
                resolver = \"3\"\n\
                [workspace.dependencies]\n\
                deeper = { path = \"deeper\" }\n\
                inh = { path = \"inh\" }\n\
                inh2.path = \"inh2\"\n\
                b = { path = \"b\" }\n\
                devonly = { path = \"devonly\" }\n\
                [workspace.dependencies.inh3]\n\
                path = \"inh3\"\n";
    let leaves: Vec<(String, String)> =
        ["deeper", "inh", "inh2", "inh3", "unixonly", "b", "devonly"]
            .iter()
            .map(|name| (format!("{name}/Cargo.toml"), package(name)))
            .collect();
    let mut files: Vec<(&str, &str)> = vec![
        ("Cargo.toml", root),
        ("r/Cargo.toml", &r),
        ("dep/Cargo.toml", &dep),
    ];
    files.extend(leaves.iter().map(|(p, t)| (p.as_str(), t.as_str())));
    let scratch = scratch_workspace("spellings", &files);
    let built = built_from(&scratch.0, "r").unwrap_or_else(|why| panic!("{why}"));
    let expected: BTreeSet<String> = ["r", "dep", "deeper", "inh", "inh2", "inh3", "unixonly", "b"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(names(&built), expected, "the crates `r` builds from");
}

/// The literal-path cases the manifest walk was held to, kept: a `path`
/// beside a `version`, a one-dependency table with a comment, a target
/// table with features, a build-dependency; never a dev-dependency, and
/// never a target's own `path` (`[[bench]]`, `[lib]`).
#[test]
fn the_literal_path_cases_are_still_found_and_a_target_s_path_is_not() {
    let x = package("x")
        + "[dependencies]\n\
           a = { version = \"0.1\", path = \"../a\" }\n\
           [dependencies.c]\n\
           path = \"../c\"  # a comment\n\
           [target.'cfg(windows)'.dependencies]\n\
           d = { path = \"../d\", features = [\"f1\"] }\n\
           [build-dependencies]\n\
           e = { path = \"../e\" }\n\
           [dev-dependencies]\n\
           f = { path = \"../f\" }\n\
           [[bench]]\n\
           name = \"g\"\n\
           path = \"benches/g.rs\"\n\
           harness = false\n\
           [lib]\n\
           path = \"src/lib.rs\"\n";
    let d = package("d") + "[features]\nf1 = []\n";
    let (a, c, e, f) = (package("a"), package("c"), package("e"), package("f"));
    let scratch = scratch_workspace(
        "literal",
        &[
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"x\"]\nresolver = \"3\"\n",
            ),
            ("x/Cargo.toml", &x),
            ("x/benches/g.rs", "fn main() {}\n"),
            ("a/Cargo.toml", &a),
            ("c/Cargo.toml", &c),
            ("d/Cargo.toml", &d),
            ("e/Cargo.toml", &e),
            ("f/Cargo.toml", &f),
        ],
    );
    let built = built_from(&scratch.0, "x").unwrap_or_else(|why| panic!("{why}"));
    let expected: BTreeSet<String> = ["x", "a", "c", "d", "e"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(names(&built), expected, "the crates `x` builds from");
}
