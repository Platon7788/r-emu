//! Every tracked `#[test]` is in a file that a test target the gate *runs*
//! compiles (task GATE-UNRUN-TESTS).
//!
//! # Why
//!
//! Cargo says nothing about a test it does not build. `rdex/build.rs` had a
//! `#[cfg(test)] mod tests` that no `cargo test` ever compiles (cargo never
//! tests a build script), and the `funcpeval` example's modules held five
//! hundred `#[test]`s that ran only when someone typed `--example funcpeval`
//! by hand: an example is built by `cargo test` but run as a test only when
//! its `[[example]]` says `test = true`. Both were green in every gate.
//!
//! # What is measured
//!
//! - **The files** are git's tracked `.rs` files, read whatever bytes they
//!   hold; a file holds tests when its masked text (comments and literals
//!   blanked) carries a `#[test]` attribute.
//! - **The commands** are the gate's `cargo test` invocations, read from
//!   [`GATE`] (each step's `args` and each `then`). One with a harness filter
//!   after `--` runs only some of its tests, so it makes no file "run" here
//!   (the feature guard judges filtered tests by name). A cargo flag this
//!   guard does not know is refused by name.
//! - **The targets** of each command, per workspace member, from its
//!   manifest: the lib, bins, test targets (auto-discovered and `[[test]]`),
//!   and examples and benches whose entry says `test = true` when no target
//!   is named; exactly the named ones for `--lib`, `--test`, `--example`.
//!   A target whose `test = false` or `harness = false` runs no `#[test]`,
//!   and one whose `required-features` the command does not turn on is not
//!   built (defaults, the command's `--features` and what they imply).
//! - **The walk.** From each target's root file, `mod name;` declarations
//!   (with `#[path]`) and `include!("literal")` are followed, so a file is
//!   reached when some run target compiles it.
//!
//! # The rule
//!
//! A tracked file that holds a `#[test]` and that no run target reaches is
//! red, naming the file and its test count, unless it is in
//! [`UNRUN_TESTS_EXEMPT`] with a reason. An entry whose file is gone, holds
//! no test, or is reached is red too, so the list cannot go stale.
//!
//! # What it cannot see
//!
//! It judges files, not items, and it does not evaluate `cfg`: a `#[test]`
//! under a `cfg` that the running configuration turns off is compiled out
//! inside a reached file, and a `mod` declaration under such a `cfg` is
//! followed as if it were on, so its file counts as reached. For
//! `rdex/src` and `rdex/tests` that is `every_feature_gated_item_is_built_by_the_gate`'s
//! rule; in other files, the `cfg(feature = "serde")` tests of the
//! `funcpeval` example are run by the `clippy-no-pdb` step's serde-shape
//! `--example funcpeval` command, which this guard counts. Workspace feature
//! unification is not modelled, which can only make it stricter.

#![cfg(test)]

use super::feature_gates::{normalise, parent, scan, strings_in, toml_entries};
use crate::gate::steps::{GATE, Step};
use crate::test_support::masked;
use crate::util::{git_in, workspace_root};
use std::collections::{BTreeMap, BTreeSet};

/// Tracked files whose `#[test]`s no gate command runs, each argued:
/// `(file, reason)`. Empty is the target; a line whose file is reached, is
/// gone, or holds no test is red.
const UNRUN_TESTS_EXEMPT: &[(&str, &str)] = &[];

/// Fewer tracked files with tests than this means the file list lost a
/// directory: 587 were counted on the base of 2026-11-02 and 588 after task
/// GATE-UNRUN-TESTS, less a margin.
const TEST_FILES_FLOOR: usize = 500;

// ------------------------------------------------------------- manifests

/// One target of a package: its root file and whether `cargo test` runs its
/// `#[test]`s when the target is selected.
#[derive(Debug, Clone)]
struct TargetDef {
    kind: &'static str,
    name: String,
    root: String,
    /// `test = ..` as written, else the kind's default.
    test: bool,
    harness: bool,
    required: Vec<String>,
}

#[derive(Debug, Clone, Default)]
struct Package {
    name: String,
    defaults: Vec<String>,
    features: BTreeMap<String, Vec<String>>,
    targets: Vec<TargetDef>,
}

fn bool_value(value: &str) -> Option<bool> {
    match value.trim() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

/// The package at `dir` (workspace-relative, `/`-separated) from its
/// manifest text, its auto-discovered targets found among `files`.
fn parse_package(dir: &str, manifest: &str, files: &BTreeSet<String>) -> Result<Package, String> {
    let entries = toml_entries(manifest);
    let mut package = Package::default();
    let mut auto: BTreeMap<&str, bool> = [
        ("autobins", true),
        ("autotests", true),
        ("autoexamples", true),
        ("autobenches", true),
    ]
    .into_iter()
    .collect();
    // section -> (key -> value) for the target tables.
    let mut tables: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for (section, key, value) in &entries {
        match section.as_str() {
            "package" => {
                if key == "name" {
                    package.name = strings_in(value).into_iter().next().unwrap_or_default();
                }
                if let Some(flag) = auto.get_mut(key.as_str()) {
                    *flag = bool_value(value)
                        .ok_or_else(|| format!("{dir}/Cargo.toml: `{key} = {value}`"))?;
                }
            }
            "features" => {
                let list = strings_in(value);
                if key == "default" {
                    package.defaults = list.clone();
                }
                package.features.insert(key.clone(), list);
            }
            s if s == "lib" || s.starts_with("[[") => {
                tables
                    .entry(s.to_string())
                    .or_default()
                    .insert(key.clone(), value.clone());
            }
            _ => {}
        }
    }
    let under = |rest: &str| format!("{dir}/{rest}");
    let has = |path: &str| files.contains(path);
    // The lib.
    let lib_table = tables.get("lib").cloned().unwrap_or_default();
    let lib_root = lib_table
        .get("path")
        .and_then(|v| strings_in(v).into_iter().next())
        .map(|p| normalise(&under(&p)))
        .unwrap_or_else(|| under("src/lib.rs"));
    if has(&lib_root) || lib_table.contains_key("path") {
        package.targets.push(TargetDef {
            kind: "lib",
            name: package.name.clone(),
            root: lib_root,
            test: lib_table
                .get("test")
                .and_then(|v| bool_value(v))
                .unwrap_or(true),
            harness: lib_table
                .get("harness")
                .and_then(|v| bool_value(v))
                .unwrap_or(true),
            required: Vec::new(),
        });
    }
    // Declared targets.
    let kinds = [
        ("bin", "src/bin", true, "autobins"),
        ("test", "tests", true, "autotests"),
        ("example", "examples", false, "autoexamples"),
        ("bench", "benches", false, "autobenches"),
    ];
    for (kind, folder, test_default, auto_key) in kinds {
        let mut declared: BTreeMap<String, TargetDef> = BTreeMap::new();
        for (section, table) in &tables {
            if !section.starts_with(&format!("[[{kind}]]#")) {
                continue;
            }
            let name = table
                .get("name")
                .and_then(|v| strings_in(v).into_iter().next())
                .ok_or_else(|| format!("{dir}/Cargo.toml: a [[{kind}]] has no name"))?;
            let root = match table
                .get("path")
                .and_then(|v| strings_in(v).into_iter().next())
            {
                Some(path) => normalise(&under(&path)),
                None => {
                    let flat = under(&format!("{folder}/{name}.rs"));
                    if has(&flat) {
                        flat
                    } else if kind == "bin" && has(&under("src/main.rs")) && name == package.name {
                        under("src/main.rs")
                    } else {
                        under(&format!("{folder}/{name}/main.rs"))
                    }
                }
            };
            declared.insert(
                name.clone(),
                TargetDef {
                    kind,
                    name,
                    root,
                    test: table
                        .get("test")
                        .and_then(|v| bool_value(v))
                        .unwrap_or(test_default),
                    harness: table
                        .get("harness")
                        .and_then(|v| bool_value(v))
                        .unwrap_or(true),
                    required: table
                        .get("required-features")
                        .map(|v| strings_in(v))
                        .unwrap_or_default(),
                },
            );
        }
        if auto[auto_key] {
            let mut found: Vec<(String, String)> = Vec::new();
            if kind == "bin" && has(&under("src/main.rs")) {
                found.push((package.name.clone(), under("src/main.rs")));
            }
            let prefix = under(&format!("{folder}/"));
            for file in files.iter().filter_map(|f| f.strip_prefix(&prefix)) {
                let parts: Vec<&str> = file.split('/').collect();
                match parts.as_slice() {
                    [one] => {
                        if let Some(stem) = one.strip_suffix(".rs") {
                            found.push((stem.to_string(), under(&format!("{folder}/{one}"))));
                        }
                    }
                    [sub, "main.rs"] => {
                        found.push((sub.to_string(), under(&format!("{folder}/{sub}/main.rs"))));
                    }
                    _ => {}
                }
            }
            for (name, root) in found {
                // A declared target of that name or root replaces the
                // discovered one.
                if declared.contains_key(&name) || declared.values().any(|t| t.root == root) {
                    continue;
                }
                declared.insert(
                    name.clone(),
                    TargetDef {
                        kind,
                        name,
                        root,
                        test: test_default,
                        harness: true,
                        required: Vec::new(),
                    },
                );
            }
        }
        package.targets.extend(declared.into_values());
    }
    Ok(package)
}

impl Package {
    /// `on` and every feature of this package it implies.
    fn closure(&self, mut on: BTreeSet<String>) -> BTreeSet<String> {
        loop {
            let more: Vec<String> = on
                .iter()
                .filter_map(|f| self.features.get(f))
                .flatten()
                .filter(|e| !e.contains('/') && !e.starts_with("dep:"))
                .filter(|e| !on.contains(*e))
                .cloned()
                .collect();
            if more.is_empty() {
                return on;
            }
            on.extend(more);
        }
    }
}

// --------------------------------------------------------------- commands

/// What one `cargo test` command of the gate selects.
#[derive(Debug, Clone, Default)]
struct Command {
    label: String,
    workspace: bool,
    packages: Vec<String>,
    features: Vec<String>,
    no_default: bool,
    lib: bool,
    tests: BTreeSet<String>,
    examples: BTreeSet<String>,
    /// A harness filter after `--`: only some tests run.
    filtered: bool,
}

/// The gate's `cargo test` invocations.
fn test_commands(gate: &[Step]) -> Result<Vec<Command>, String> {
    let mut out = Vec::new();
    for step in gate {
        let invocations = std::iter::once((step.name.to_string(), step.args)).chain(
            step.then
                .iter()
                .enumerate()
                .map(|(at, then)| (format!("{} then {at}", step.name), *then)),
        );
        for (label, args) in invocations {
            if args.first() != Some(&"test") {
                continue;
            }
            let split = args.iter().position(|a| *a == "--").unwrap_or(args.len());
            // A harness flag (`--ignored`, `--exact`, `--list`, …) changes
            // which tests run in a way a name filter does not; refused by
            // name, as the feature guard does.
            if let Some(flag) = args[split..].iter().skip(1).find(|a| a.starts_with('-')) {
                return Err(format!(
                    "`{label}`: the harness flag `{flag}` may change which tests run, and this guard does not read it"
                ));
            }
            let mut command = Command {
                label: label.clone(),
                filtered: split + 1 < args.len(),
                ..Command::default()
            };
            let cargo = &args[1..split];
            let mut i = 0;
            while i < cargo.len() {
                let arg = cargo[i];
                let mut value = || {
                    i += 1;
                    cargo
                        .get(i)
                        .map(|v| v.to_string())
                        .ok_or_else(|| format!("`{label}`: `{arg}` has no value"))
                };
                match arg {
                    "--workspace" | "--all" => command.workspace = true,
                    "-p" | "--package" => command.packages.push(value()?),
                    "-F" | "--features" => command.features.push(value()?),
                    "--no-default-features" => command.no_default = true,
                    "--lib" => command.lib = true,
                    "--test" => {
                        command.tests.insert(value()?);
                    }
                    "--example" => {
                        command.examples.insert(value()?);
                    }
                    "--no-fail-fast" | "--locked" | "--offline" | "--frozen" => {}
                    other => {
                        return Err(format!(
                            "`{label}`: this guard does not know the cargo flag `{other}`, so it cannot say which test targets the command runs: teach `test_commands` what it means"
                        ));
                    }
                }
                i += 1;
            }
            out.push(command);
        }
    }
    Ok(out)
}

impl Command {
    /// The features this command turns on in `package`.
    fn features_of(&self, package: &Package) -> BTreeSet<String> {
        let mut on: BTreeSet<String> = if self.no_default {
            BTreeSet::new()
        } else {
            package.defaults.iter().cloned().collect()
        };
        for list in &self.features {
            for feature in list.split([',', ' ']).filter(|f| !f.is_empty()) {
                match feature.split_once('/') {
                    Some((owner, f)) if owner == package.name => {
                        on.insert(f.to_string());
                    }
                    Some(_) => {}
                    None if self.packages == [package.name.clone()] => {
                        on.insert(feature.to_string());
                    }
                    None => {}
                }
            }
        }
        package.closure(on)
    }

    /// The root files of `package`'s targets this command runs the tests of.
    fn run_roots(&self, package: &Package) -> Vec<String> {
        if self.filtered || !(self.workspace || self.packages.contains(&package.name)) {
            return Vec::new();
        }
        let on = self.features_of(package);
        let named = self.lib || !self.tests.is_empty() || !self.examples.is_empty();
        package
            .targets
            .iter()
            .filter(|t| t.harness && t.required.iter().all(|f| on.contains(f)))
            .filter(|t| {
                if named {
                    match t.kind {
                        "lib" => self.lib,
                        "test" => self.tests.contains(&t.name),
                        "example" => self.examples.contains(&t.name),
                        _ => false,
                    }
                } else {
                    t.test
                }
            })
            .map(|t| t.root.clone())
            .collect()
    }
}

// ------------------------------------------------------------------- walk

/// Every file reached from `roots` by `mod` declarations and literal
/// `include!`s, among `files`.
fn reach(files: &BTreeMap<String, String>, roots: &[String]) -> BTreeSet<String> {
    let mut reached = BTreeSet::new();
    // (file, the directory its child modules resolve under)
    let mut stack: Vec<(String, String)> = roots
        .iter()
        .filter(|r| files.contains_key(*r))
        .map(|r| (r.clone(), parent(r)))
        .collect();
    while let Some((file, dir)) = stack.pop() {
        if !reached.insert(file.clone()) {
            continue;
        }
        let text = &files[&file];
        let scanned = scan(text);
        for decl in scanned.mods.iter().filter(|m| m.external) {
            let mut enclosing: Vec<_> = scanned
                .mods
                .iter()
                .filter(|m| !m.external && m.span.0 < decl.at && decl.at < m.span.1)
                .collect();
            enclosing.sort_by_key(|m| m.span.0);
            let segments: Vec<&str> = enclosing.iter().map(|m| m.name.as_str()).collect();
            let base = std::iter::once(dir.as_str())
                .chain(segments.iter().copied())
                .collect::<Vec<_>>()
                .join("/");
            let (candidates, by_path) = match &decl.path_attr {
                Some(path) if segments.is_empty() => {
                    (vec![normalise(&format!("{}/{path}", parent(&file)))], true)
                }
                Some(path) => (vec![normalise(&format!("{base}/{path}"))], true),
                None => (
                    vec![
                        normalise(&format!("{base}/{}.rs", decl.name)),
                        normalise(&format!("{base}/{}/mod.rs", decl.name)),
                    ],
                    false,
                ),
            };
            if let Some(child) = candidates.iter().find(|c| files.contains_key(*c)) {
                let child_dir = if by_path || child.ends_with("/mod.rs") {
                    parent(child)
                } else {
                    child.trim_end_matches(".rs").to_string()
                };
                stack.push((child.clone(), child_dir));
            }
        }
        for included in literal_includes(text) {
            let path = normalise(&format!("{}/{included}", parent(&file)));
            if files.contains_key(&path) {
                // Rust resolves an included file's `mod`s against the
                // including module, not the included file's folder.
                stack.push((path, dir.clone()));
            }
        }
    }
    reached
}

/// The literal paths of `include!("..")` in `text` (not `include_str!`,
/// not a computed path).
fn literal_includes(text: &str) -> Vec<String> {
    let code: Vec<char> = masked(text).chars().collect();
    let original: Vec<char> = text.chars().collect();
    let needle: Vec<char> = "include!(".chars().collect();
    let mut out = Vec::new();
    for at in 0..code.len().saturating_sub(needle.len()) {
        if code[at..at + needle.len()] != needle[..]
            || (at > 0 && (code[at - 1].is_alphanumeric() || code[at - 1] == '_'))
        {
            continue;
        }
        let mut i = at + needle.len();
        while i < original.len() && original[i].is_whitespace() {
            i += 1;
        }
        if original.get(i) != Some(&'"') {
            continue;
        }
        let path: String = original[i + 1..]
            .iter()
            .take_while(|c| **c != '"')
            .collect();
        out.push(path);
    }
    out
}

/// How many `#[test]` attributes the masked text of `text` carries.
fn test_count(text: &str) -> usize {
    let code: Vec<char> = masked(text).chars().collect();
    let mut count = 0;
    let mut i = 0;
    while i < code.len() {
        if code[i] == '#' && code.get(i + 1) == Some(&'[') {
            let inner: String = code[i + 2..]
                .iter()
                .take_while(|c| **c != ']')
                .filter(|c| !c.is_whitespace())
                .collect();
            if inner == "test" {
                count += 1;
            }
        }
        i += 1;
    }
    count
}

// ------------------------------------------------------------------ judge

#[derive(Debug, Default)]
struct Judgement {
    /// Files with tests and how many.
    with_tests: BTreeMap<String, usize>,
    /// Run target roots, `package: root`.
    roots: BTreeSet<String>,
    /// Files with tests no run target reaches, not exempt: `(file, tests)`.
    unrun: Vec<(String, usize)>,
    /// Exemption lines that no longer hold.
    stale: Vec<String>,
}

/// `files` are the tracked `.rs` files (path -> text); `members` each
/// workspace member's directory and manifest text.
fn judge(
    files: &BTreeMap<String, String>,
    members: &[(String, String)],
    gate: &[Step],
    exempt: &[(&str, &str)],
) -> Result<Judgement, String> {
    let names: BTreeSet<String> = files.keys().cloned().collect();
    let commands = test_commands(gate)?;
    let mut judgement = Judgement::default();
    let mut roots = Vec::new();
    for (dir, manifest) in members {
        let package = parse_package(dir, manifest, &names)?;
        for command in &commands {
            for root in command.run_roots(&package) {
                judgement.roots.insert(format!("{}: {root}", command.label));
                roots.push(root);
            }
        }
    }
    let reached = reach(files, &roots);
    judgement.with_tests = files
        .iter()
        .map(|(path, text)| (path.clone(), test_count(text)))
        .filter(|(_, n)| *n > 0)
        .collect();
    let exempt_files: BTreeSet<&str> = exempt.iter().map(|(f, _)| *f).collect();
    for (file, n) in &judgement.with_tests {
        if !reached.contains(file) && !exempt_files.contains(file.as_str()) {
            judgement.unrun.push((file.clone(), *n));
        }
    }
    for (file, reason) in exempt {
        if !judgement.with_tests.contains_key(*file) {
            judgement.stale.push(format!(
                "{file} ({reason}): no tracked file of that name holds a #[test]"
            ));
        } else if reached.contains(*file) {
            judgement.stale.push(format!(
                "{file} ({reason}): a test target the gate runs compiles it now"
            ));
        }
    }
    Ok(judgement)
}

/// Git's tracked `.rs` files, read as text.
fn tracked_files() -> BTreeMap<String, String> {
    let root = workspace_root();
    let output = git_in(&root)
        .args(["ls-files", "-z", "--", "*.rs"])
        .output()
        .unwrap_or_else(|error| panic!("git ls-files did not start: {error}"));
    assert!(
        output.status.success(),
        "git ls-files exited {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    String::from_utf8_lossy(&output.stdout)
        .split('\0')
        .filter(|p| !p.is_empty())
        .filter_map(|path| {
            // A tracked file deleted in the working tree is not compiled.
            let bytes = std::fs::read(root.join(path)).ok()?;
            Some((
                path.to_string(),
                String::from_utf8_lossy(&bytes).into_owned(),
            ))
        })
        .collect()
}

fn members_on_disk() -> Vec<(String, String)> {
    let root = workspace_root();
    let read = |path: &str| {
        std::fs::read_to_string(root.join(path))
            .unwrap_or_else(|error| panic!("reading {path}: {error}"))
    };
    toml_entries(&read("Cargo.toml"))
        .into_iter()
        .find(|(section, key, _)| section == "workspace" && key == "members")
        .map(|(_, _, value)| strings_in(&value))
        .expect("the root Cargo.toml lists its members")
        .into_iter()
        .map(|m| {
            let text = read(&format!("{m}/Cargo.toml"));
            (m, text)
        })
        .collect()
}

#[test]
fn every_tracked_test_is_run_by_the_gate() {
    let files = tracked_files();
    let judgement = judge(&files, &members_on_disk(), GATE, UNRUN_TESTS_EXEMPT)
        .unwrap_or_else(|why| panic!("{why}"));
    for root in &judgement.roots {
        println!("runs: {root}");
    }
    println!(
        "{} tracked .rs files, {} with {} #[test]s; {} unrun, {} exempt",
        files.len(),
        judgement.with_tests.len(),
        judgement.with_tests.values().sum::<usize>(),
        judgement.unrun.len(),
        UNRUN_TESTS_EXEMPT.len()
    );
    assert!(
        judgement.with_tests.len() >= TEST_FILES_FLOOR,
        "only {} tracked files hold a #[test], below the floor of {TEST_FILES_FLOOR}: the file list lost a directory",
        judgement.with_tests.len()
    );
    assert!(
        judgement.unrun.is_empty(),
        "{} tracked file(s) hold #[test]s that no test target the gate runs compiles (run them: a `test = true`, a gate command, or a test target that includes the file; or argue an UNRUN_TESTS_EXEMPT line):\n{}",
        judgement.unrun.len(),
        judgement
            .unrun
            .iter()
            .map(|(f, n)| format!("{f}: {n} #[test]"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert!(
        judgement.stale.is_empty(),
        "stale UNRUN_TESTS_EXEMPT line(s):\n{}",
        judgement.stale.join("\n")
    );
}

// ------------------------------------------------------- the guard's tests

fn tree(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
    entries
        .iter()
        .map(|(p, t)| (p.to_string(), t.to_string()))
        .collect()
}

const TEST_STEP: Step = Step {
    name: "test",
    proves: "",
    args: &["test", "--workspace", "--no-fail-fast"],
    env: &[],
    then: &[],
};

const TESTED: &str = "#[cfg(test)]\nmod tests {\n#[test]\nfn t() {}\n}\n";

/// Red first: a build script's tests and an example's without
/// `test = true` are named; `test = true` and a `#[path]` module are not.
#[test]
fn a_build_script_and_an_untested_example_are_named() {
    let files = tree(&[
        ("p/build.rs", TESTED),
        ("p/src/lib.rs", "#[path = \"inner/x.rs\"]\nmod x;\nmod y;\n"),
        ("p/src/inner/x.rs", TESTED),
        ("p/src/y.rs", "mod z;\n"),
        ("p/src/y/z.rs", TESTED),
        (
            "p/examples/e.rs",
            "#[path = \"e/m.rs\"]\nmod m;\nfn main() {}\n",
        ),
        ("p/examples/e/m.rs", TESTED),
        ("p/examples/f.rs", TESTED),
        ("p/tests/t.rs", "include!(\"shared/s.rs\");\n"),
        ("p/tests/shared/s.rs", TESTED),
        (
            "p/tests/shared/orphan.rs",
            "// #[test] in a comment\nfn x() { let _ = \"#[test]\"; }\n",
        ),
    ]);
    let manifest = "[package]\nname = \"p\"\n\n[[example]]\nname = \"f\"\ntest = true\n";
    let members = vec![("p".to_string(), manifest.to_string())];
    let judgement = judge(&files, &members, &[TEST_STEP], &[]).unwrap();
    let unrun: Vec<&str> = judgement.unrun.iter().map(|(f, _)| f.as_str()).collect();
    assert_eq!(unrun, vec!["p/build.rs", "p/examples/e/m.rs"]);
    assert!(
        !judgement
            .with_tests
            .contains_key("p/tests/shared/orphan.rs")
    );
}

/// A filtered command, an unmet `required-features` and `harness = false`
/// make no file run; a named `--example` does, under its own features.
#[test]
fn filters_required_features_and_harness_are_read() {
    let files = tree(&[
        ("p/src/lib.rs", TESTED),
        ("p/examples/e.rs", TESTED),
        ("p/tests/h.rs", TESTED),
        ("p/tests/r.rs", TESTED),
    ]);
    let manifest = "[package]\nname = \"p\"\n\n[features]\ndefault = [\"a\"]\na = [\"b\"]\nb = []\n\n[[test]]\nname = \"h\"\nharness = false\n\n[[test]]\nname = \"r\"\nrequired-features = [\"b\"]\n";
    let members = vec![("p".to_string(), manifest.to_string())];
    let filtered = Step {
        name: "f",
        proves: "",
        args: &[
            "test",
            "-p",
            "p",
            "--no-default-features",
            "--lib",
            "--test",
            "r",
            "--",
            "t",
        ],
        env: &[],
        then: &[&[
            "test",
            "-p",
            "p",
            "--no-default-features",
            "--test",
            "r",
            "--example",
            "e",
        ]],
    };
    let judgement = judge(&files, &members, &[filtered], &[]).unwrap();
    let unrun: Vec<&str> = judgement.unrun.iter().map(|(f, _)| f.as_str()).collect();
    // The lib only under a filter; `r` needs `b`, off without defaults.
    assert_eq!(unrun, vec!["p/src/lib.rs", "p/tests/h.rs", "p/tests/r.rs"]);
    let judgement = judge(&files, &members, &[TEST_STEP], &[]).unwrap();
    let unrun: Vec<&str> = judgement.unrun.iter().map(|(f, _)| f.as_str()).collect();
    assert_eq!(unrun, vec!["p/examples/e.rs", "p/tests/h.rs"]);
}

/// An exemption whose file is reached, or holds no test, is stale.
#[test]
fn a_stale_exemption_is_named() {
    let files = tree(&[("p/src/lib.rs", TESTED), ("p/build.rs", TESTED)]);
    let members = vec![("p".to_string(), "[package]\nname = \"p\"\n".to_string())];
    let exempt = [
        ("p/build.rs", "argued"),
        ("p/src/lib.rs", "reached"),
        ("p/gone.rs", "gone"),
    ];
    let judgement = judge(&files, &members, &[TEST_STEP], &exempt).unwrap();
    assert!(judgement.unrun.is_empty(), "{:?}", judgement.unrun);
    assert_eq!(judgement.stale.len(), 2, "{:?}", judgement.stale);
    assert!(judgement.stale[0].starts_with("p/src/lib.rs"));
    assert!(judgement.stale[1].starts_with("p/gone.rs"));
}

/// An unknown cargo flag, or any harness flag, is refused by name rather
/// than guessed at.
#[test]
fn an_unknown_cargo_flag_is_refused() {
    let step = Step {
        name: "x",
        proves: "",
        args: &["test", "--workspace", "--examples"],
        env: &[],
        then: &[],
    };
    let why = test_commands(&[step]).unwrap_err();
    assert!(why.contains("`--examples`"), "{why}");
    let step = Step {
        name: "y",
        proves: "",
        args: &["test", "--workspace", "--", "--ignored"],
        env: &[],
        then: &[],
    };
    let why = test_commands(&[step]).unwrap_err();
    assert!(why.contains("`--ignored`"), "{why}");
}
