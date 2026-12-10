//! Every tracked `#[test]` is in a file that a test target the gate *runs*
//! compiles (task GATE-UNRUN-TESTS), under `cfg` gates some such command
//! turns on (review D LOW-1).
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
//!   after `--` runs only some of its tests, so it makes no file "run" here;
//!   it runs the `#[test]`s whose function name holds one of its filters. A
//!   cargo flag this guard does not know is refused by name.
//! - **The targets** of each command, per workspace member, from its
//!   manifest: the lib, bins, test targets (auto-discovered and `[[test]]`),
//!   and examples and benches whose entry says `test = true` when no target
//!   is named; exactly the named ones for `--lib`, `--test`, `--example`.
//!   A target whose `test = false` or `harness = false` runs no `#[test]`,
//!   and one whose `required-features` the command does not turn on is not
//!   built (defaults, the command's `--features` and what they imply).
//! - **The walk.** From each target's root file, `mod name;` declarations
//!   (with `#[path]`) and `include!("literal")` are followed, so a file is
//!   reached when some run target compiles it. Each way a file is reached
//!   keeps the command's features and the `cfg` gates of every declaration
//!   on the way (review D LOW-1).
//! - **The items.** Each `#[test]` of a reached file is judged under each way
//!   the file is reached: its own `cfg`s, its enclosing items' and modules'
//!   (`#![cfg]` included) and the way's chain, evaluated with the way's
//!   features and `test` on, by the feature guard's predicate reader (host
//!   atoms take the gate host's values; an atom it does not know is refused
//!   by name).
//!
//! # The rule
//!
//! - A tracked file that holds a `#[test]` and that no run target reaches is
//!   red, naming the file and its test count, unless it is in
//!   [`UNRUN_TESTS_EXEMPT`] with a reason. An entry whose file is gone, holds
//!   no test, or is reached is red too, so the list cannot go stale.
//! - A `#[test]` in a reached file whose gates are off under every way that
//!   reaches it (a `cfg(feature = ..)` combination no gate command builds for
//!   that target, examples included) is red, naming its file, line and
//!   function, unless the feature guard argues it in `UNRUN_CFG_ALLOWED`.
//!   One whose gates are false under every feature assignment, through
//!   target atoms alone (OS, architecture, pointer width, toolchain), is a
//!   portability arm: admitted and pinned by count ([`PORTABILITY_TESTS`]).
//!   A private switch the gate never sets (`rdex_x86_validation`, `miri`)
//!   makes none.
//!
//! # What it cannot see
//!
//! It reads source text: a `cfg` a macro produces and a `cfg_attr` that
//! gates a test are outside it, and a filter is matched against the
//! function's name, not its module path. Workspace feature unification is
//! not modelled, which can only make it stricter.

#![cfg(test)]

use super::feature_gates::{
    GateTarget, Pred, Scan, UNRUN_CFG_ALLOWED, cfg_gates_at, eval_for, normalise, parent,
    satisfiable_for, scan, strings_in, toml_entries,
};
use crate::gate::steps::{CLIENT_MANIFESTS, GATE, Step, client_dir};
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

/// `#[test]`s admitted as portability arms (`cfg(not(all(windows,
/// target_arch = "x86_64")))` and the like: off on the gate host whatever
/// the features, through target atoms alone): 37 host-oracle skip notices
/// on 2026-11-03, 38 since `int_vector_host_oracle.rs` (2026-12-10), 39
/// since `x86_call_stack_host_oracle.rs` (B.1). Pinned exactly, so a new arm
/// is a reviewed one-line diff (review D LOW-1).
const PORTABILITY_TESTS: usize = 39;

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
    target: GateTarget,
    client: Option<&'static str>,
    label: String,
    workspace: bool,
    packages: Vec<String>,
    features: Vec<String>,
    no_default: bool,
    lib: bool,
    tests: BTreeSet<String>,
    examples: BTreeSet<String>,
    /// The harness filters after `--`: when any, only the tests whose name
    /// holds one run.
    filters: Vec<String>,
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
                filters: args[(split + 1).min(args.len())..]
                    .iter()
                    .map(|f| f.to_string())
                    .collect(),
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
                    "--manifest-path" => {
                        let dir = client_dir(&value()?)?;
                        if command.client.replace(dir).is_some() {
                            return Err(format!("`{label}`: repeated --manifest-path"));
                        }
                    }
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
                    "--target" => {
                        if command.target != GateTarget::Win64 || value()? != "i686-pc-windows-msvc"
                        {
                            return Err(format!("`{label}`: unsupported or repeated `--target`"));
                        }
                        command.target = GateTarget::Win32;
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
            if command.client.is_some() && (command.workspace || !command.packages.is_empty()) {
                return Err(format!(
                    "`{label}`: client package selection is not modelled"
                ));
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
                    None if self.client.is_some() || self.packages == [package.name.clone()] => {
                        on.insert(feature.to_string());
                    }
                    None => {}
                }
            }
        }
        package.closure(on)
    }

    /// The root files of `package`'s targets this command runs tests of,
    /// each with the package features the command turns on and its harness
    /// filters (a filtered command makes no file "run"; it runs the
    /// `#[test]`s its filters name).
    fn run_roots(&self, dir: &str, package: &Package) -> Vec<(String, Way)> {
        let selected = match self.client {
            Some(client) => dir == client,
            None => {
                !CLIENT_MANIFESTS
                    .iter()
                    .any(|m| m.strip_suffix("/Cargo.toml") == Some(dir))
                    && (self.workspace || self.packages.contains(&package.name))
            }
        };
        if !selected {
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
            .map(|t| {
                (
                    t.root.clone(),
                    Way {
                        target: self.target,
                        features: on.clone(),
                        chain: Vec::new(),
                        filters: self.filters.clone(),
                    },
                )
            })
            .collect()
    }
}

// ------------------------------------------------------------------- walk

/// One way a run target compiles a file: the package features its command
/// turns on, the `cfg` gates of every `mod` declaration and `include!` on
/// the way from the target's root, and the command's harness filters
/// (review D LOW-1).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Way {
    target: GateTarget,
    features: BTreeSet<String>,
    chain: Vec<Pred>,
    filters: Vec<String>,
}

/// Every file reached from `roots` by `mod` declarations and literal
/// `include!`s, among `files`, with each way it is reached. A `mod`
/// declaration is followed whatever its gates say; the gates go into the
/// chain, and [`judge`] evaluates them per `#[test]`.
fn reach(
    files: &BTreeMap<String, String>,
    scans: &BTreeMap<&str, Scan>,
    roots: &[(String, Way)],
) -> Result<BTreeMap<String, Vec<Way>>, String> {
    let mut reached: BTreeMap<String, Vec<Way>> = BTreeMap::new();
    // (file, the directory its child modules resolve under, how)
    let mut stack: Vec<(String, String, Way)> = roots
        .iter()
        .filter(|(r, _)| files.contains_key(r))
        .map(|(r, way)| (r.clone(), parent(r), way.clone()))
        .collect();
    while let Some((file, dir, how)) = stack.pop() {
        let ways = reached.entry(file.clone()).or_default();
        if ways.contains(&how) {
            continue;
        }
        ways.push(how.clone());
        let text = &files[&file];
        let scanned = &scans[file.as_str()];
        let gated = |at: usize| -> Result<Way, String> {
            let mut next = how.clone();
            next.chain
                .extend(cfg_gates_at(scanned, at).map_err(|why| format!("{file}: {why}"))?);
            Ok(next)
        };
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
                stack.push((child.clone(), child_dir, gated(decl.at)?));
            }
        }
        for (at, included) in literal_includes(text) {
            let path = normalise(&format!("{}/{included}", parent(&file)));
            if files.contains_key(&path) {
                // Rust resolves an included file's `mod`s against the
                // including module, not the included file's folder.
                stack.push((path, dir.clone(), gated(at)?));
            }
        }
    }
    Ok(reached)
}

/// The literal paths of `include!("..")` in `text` (not `include_str!`,
/// not a computed path), each with the char offset of its `include!`.
fn literal_includes(text: &str) -> Vec<(usize, String)> {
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
        out.push((at, path));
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

/// Each `#[test]` of `text`: the char offset of the item it marks (past
/// any further attributes), its line, and `fn name`.
fn test_items(text: &str) -> Vec<(usize, usize, String)> {
    let code: Vec<char> = masked(text).chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < code.len() {
        if code[i] == '#' && code.get(i + 1) == Some(&'[') {
            let close = (i + 2..code.len())
                .find(|&j| code[j] == ']')
                .unwrap_or(code.len());
            let inner: String = code[i + 2..close]
                .iter()
                .filter(|c| !c.is_whitespace())
                .collect();
            if inner == "test" {
                let line = 1 + code[..i].iter().filter(|c| **c == '\n').count();
                let mut at = close + 1;
                loop {
                    while at < code.len() && code[at].is_whitespace() {
                        at += 1;
                    }
                    if code.get(at) == Some(&'#') && code.get(at + 1) == Some(&'[') {
                        let mut depth = 0i64;
                        while at < code.len() {
                            match code[at] {
                                '[' => depth += 1,
                                ']' => {
                                    depth -= 1;
                                    if depth == 0 {
                                        at += 1;
                                        break;
                                    }
                                }
                                _ => {}
                            }
                            at += 1;
                        }
                    } else {
                        break;
                    }
                }
                let rest: String = code[at.min(code.len())..]
                    .iter()
                    .take_while(|c| **c != '{' && **c != '\n')
                    .collect();
                let words: Vec<&str> = rest
                    .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                    .filter(|w| !w.is_empty())
                    .collect();
                let name = words
                    .iter()
                    .position(|w| *w == "fn")
                    .and_then(|k| words.get(k + 1))
                    .map_or_else(|| rest.trim().to_string(), |n| format!("fn {n}"));
                out.push((at, line, name));
            }
            i = close;
        }
        i += 1;
    }
    out
}

/// Whether every host atom of `pred` names the target (its OS, architecture,
/// pointer width or toolchain), so a predicate false through them alone is
/// a portability arm rather than a switch the gate never sets.
fn only_target_atoms(pred: &Pred) -> bool {
    match pred {
        Pred::Feature(_) => true,
        Pred::Host(key, _) => matches!(
            key.as_str(),
            "windows"
                | "unix"
                | "target_os"
                | "target_arch"
                | "target_pointer_width"
                | "target_env"
                | "test"
        ),
        Pred::All(list) | Pred::Any(list) => list.iter().all(only_target_atoms),
        Pred::Not(inner) => only_target_atoms(inner),
    }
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
    /// `#[test]`s in reached files whose `cfg` gates (their own, their
    /// enclosing items', and the `mod` declarations' on the way) are off in
    /// every run configuration that reaches the file: `file:line: fn name`.
    compiled_out: Vec<String>,
    /// `#[test]`s admitted as portability arms: off on the gate host under
    /// every feature assignment, through host atoms alone.
    portability: Vec<String>,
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
    cfg_allowed: &[(&str, &str, &str)],
) -> Result<Judgement, String> {
    let names: BTreeSet<String> = files.keys().cloned().collect();
    let commands = test_commands(gate)?;
    let mut judgement = Judgement::default();
    let mut roots = Vec::new();
    for (dir, manifest) in members {
        let package = parse_package(dir, manifest, &names)?;
        for command in &commands {
            for root in command.run_roots(dir, &package) {
                if root.1.filters.is_empty() {
                    judgement
                        .roots
                        .insert(format!("{}: {}", command.label, root.0));
                }
                roots.push(root);
            }
        }
    }
    let scans: BTreeMap<&str, Scan> = files.iter().map(|(p, t)| (p.as_str(), scan(t))).collect();
    let reached = reach(files, &scans, &roots)?;
    judgement.with_tests = files
        .iter()
        .map(|(path, text)| (path.clone(), test_count(text)))
        .filter(|(_, n)| *n > 0)
        .collect();
    let exempt_files: BTreeSet<&str> = exempt.iter().map(|(f, _)| *f).collect();
    for (file, n) in &judgement.with_tests {
        let ways = reached.get(file).map_or(&[][..], Vec::as_slice);
        if !ways.iter().any(|way| way.filters.is_empty()) {
            if !exempt_files.contains(file.as_str()) {
                judgement.unrun.push((file.clone(), *n));
            }
            continue;
        }
        for (at, line, item) in test_items(&files[file]) {
            let gates =
                cfg_gates_at(&scans[file.as_str()], at).map_err(|why| format!("{file}: {why}"))?;
            let named = |way: &Way| {
                way.filters.is_empty() || way.filters.iter().any(|f| item.contains(f.as_str()))
            };
            let runs = ways.iter().any(|way| {
                named(way)
                    && way
                        .chain
                        .iter()
                        .chain(&gates)
                        .all(|gate| eval_for(gate, &way.features, true, way.target))
            });
            // A portability arm (false under every feature assignment, so
            // false on the gate host through host atoms alone) never runs
            // there by design; the feature guard lists and counts the ones
            // in rdex, and it is not this rule's business elsewhere.
            // Only target atoms (the OS, the architecture, the toolchain)
            // make one: a test behind a private switch the gate never sets
            // (`rdex_x86_validation`, `miri`) is compiled out, not portable.
            let portability = ways.iter().all(|way| {
                let all = Pred::All(way.chain.iter().chain(&gates).cloned().collect());
                !satisfiable_for(&all, &[true], way.target) && only_target_atoms(&all)
            });
            let argued = cfg_allowed
                .iter()
                .any(|(f, i, _)| *f == file.as_str() && *i == item.as_str());
            if !runs && !argued {
                let into = if portability {
                    &mut judgement.portability
                } else {
                    &mut judgement.compiled_out
                };
                into.push(format!("{file}:{line}: {item}"));
            }
        }
    }
    for (file, reason) in exempt {
        if !judgement.with_tests.contains_key(*file) {
            judgement.stale.push(format!(
                "{file} ({reason}): no tracked file of that name holds a #[test]"
            ));
        } else if reached
            .get(*file)
            .is_some_and(|ways| ways.iter().any(|way| way.filters.is_empty()))
        {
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
        .chain(CLIENT_MANIFESTS.map(|m| client_dir(m).unwrap().to_owned()))
        .map(|m| {
            let text = read(&format!("{m}/Cargo.toml"));
            (m, text)
        })
        .collect()
}

#[test]
fn every_tracked_test_is_run_by_the_gate() {
    let files = tracked_files();
    let judgement = judge(
        &files,
        &members_on_disk(),
        GATE,
        UNRUN_TESTS_EXEMPT,
        UNRUN_CFG_ALLOWED,
    )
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
    assert_eq!(
        judgement.portability.len(),
        PORTABILITY_TESTS,
        "the #[test]s admitted as portability arms moved; read each, then move PORTABILITY_TESTS:\n{}",
        judgement.portability.join("\n")
    );
    assert!(
        judgement.compiled_out.is_empty(),
        "{} #[test](s) sit in a file the gate compiles, under cfg gates that are off in every gate command that runs that file's target (run the combination in a gate command, or drop the gate; a feature-off counterpart that checks nothing is argued in UNRUN_CFG_ALLOWED):\n{}",
        judgement.compiled_out.len(),
        judgement.compiled_out.join("\n")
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

/// A workspace run must not credit the standalone client. Conversely, the
/// named client target must not cover a same-named workspace or sibling target.
#[test]
fn client_target_selection_is_scoped_to_its_manifest() {
    let client = client_dir(crate::gate::steps::NATIVE_CLIENT).unwrap();
    let tested = "tests/shared.rs";
    let files = tree(&[
        ("p/tests/shared.rs", TESTED),
        ("examples/native-mxcsr/tests/shared.rs", TESTED),
        ("examples/native-mxcsr/tests/other.rs", TESTED),
    ]);
    let manifest = "[package]\nname = \"p\"\n".to_owned();
    let members = vec![
        ("p".to_owned(), manifest.clone()),
        (client.to_owned(), manifest),
    ];
    let client_step = Step {
        args: &[
            "test",
            "--manifest-path",
            crate::gate::steps::NATIVE_CLIENT,
            "--test",
            "shared",
        ],
        ..TEST_STEP
    };
    let missing = |gate: &[Step]| {
        judge(&files, &members, gate, &[], &[])
            .unwrap()
            .unrun
            .into_iter()
            .map(|(name, _)| name)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        missing(&[TEST_STEP]),
        [
            format!("{client}/tests/other.rs"),
            format!("{client}/{tested}")
        ]
    );
    assert_eq!(
        missing(&[client_step]),
        [format!("{client}/tests/other.rs"), format!("p/{tested}")]
    );
    assert!(
        test_commands(&[Step {
            args: &["test", "--manifest-path", "unknown/Cargo.toml"],
            ..TEST_STEP
        }])
        .is_err()
    );
}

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
    let judgement = judge(&files, &members, &[TEST_STEP], &[], &[]).unwrap();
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
    let judgement = judge(&files, &members, &[filtered], &[], &[]).unwrap();
    let unrun: Vec<&str> = judgement.unrun.iter().map(|(f, _)| f.as_str()).collect();
    // The lib only under a filter; `r` needs `b`, off without defaults.
    assert_eq!(unrun, vec!["p/src/lib.rs", "p/tests/h.rs", "p/tests/r.rs"]);
    let judgement = judge(&files, &members, &[TEST_STEP], &[], &[]).unwrap();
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
    let judgement = judge(&files, &members, &[TEST_STEP], &exempt, &[]).unwrap();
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

/// Review D LOW-1, red first: a `#[test]` in a reached example file whose
/// `cfg(feature = ..)` gates, its own or a `mod` declaration's, are off in
/// every command that runs the example is named; one that some command
/// turns on is not.
#[test]
fn a_test_compiled_out_of_a_reached_example_is_named() {
    let files = tree(&[
        (
            "p/examples/e.rs",
            "#[cfg(feature = \"pdb\")]\nmod m;\nmod n;\nfn main() {}\n#[cfg(test)]\nmod tests {\n#[cfg(feature = \"serde\")]\n#[test]\nfn serde_only() {}\n#[cfg(feature = \"serde\")]\n#[cfg(feature = \"pdb\")]\n#[test]\nfn both() {}\n#[test]\n#[cfg(not(feature = \"pdb\"))]\nfn without_pdb() {}\n}\n",
        ),
        ("p/examples/m.rs", TESTED),
        (
            "p/examples/n.rs",
            "#![cfg(all(feature = \"serde\", feature = \"pdb\"))]\n#[test]\nfn inner_gated() {}\n",
        ),
    ]);
    let manifest = "[package]\nname = \"p\"\n\n[features]\ndefault = [\"pdb\"]\npdb = []\nserde = []\n\n[[example]]\nname = \"e\"\ntest = true\n";
    let members = vec![("p".to_string(), manifest.to_string())];
    const SERDE_SHAPE: Step = Step {
        name: "serde",
        proves: "",
        args: &[
            "test",
            "-p",
            "p",
            "--no-default-features",
            "--features",
            "serde",
            "--example",
            "e",
        ],
        env: &[],
        then: &[],
    };
    let judgement = judge(&files, &members, &[TEST_STEP, SERDE_SHAPE], &[], &[]).unwrap();
    assert!(judgement.unrun.is_empty(), "{:?}", judgement.unrun);
    assert_eq!(
        judgement.compiled_out,
        vec![
            "p/examples/e.rs:12: fn both",
            "p/examples/n.rs:2: fn inner_gated",
        ]
    );
    // Without the serde-shape command, the serde-gated and the pdb-off
    // tests are named too; the `pdb`-gated module's test still runs.
    let judgement = judge(&files, &members, &[TEST_STEP], &[], &[]).unwrap();
    assert_eq!(
        judgement.compiled_out,
        vec![
            "p/examples/e.rs:8: fn serde_only",
            "p/examples/e.rs:12: fn both",
            "p/examples/e.rs:14: fn without_pdb",
            "p/examples/n.rs:2: fn inner_gated",
        ]
    );
    // An argued feature-off counterpart is admitted.
    let allowed = [("p/examples/e.rs", "fn both", "argued")];
    let judgement = judge(&files, &members, &[TEST_STEP, SERDE_SHAPE], &[], &allowed).unwrap();
    assert_eq!(
        judgement.compiled_out,
        vec!["p/examples/n.rs:2: fn inner_gated"]
    );
}

/// Review D LOW-1's counterexample on the real tree: `pdb-symbols` added to
/// the serde-gated `measure_views_control_is_exact` of the `funcpeval`
/// example. The workspace run lacks `serde` and the serde-shape run lacks
/// `pdb-symbols`, so no gate command runs it, and the guard names it.
#[test]
fn the_reviews_combined_feature_counterexample_is_named() {
    let file = "rdex/examples/funcpeval/library_compare.rs";
    let mut files = tracked_files();
    let text = files
        .get_mut(file)
        .expect("the funcpeval example is tracked");
    let item = "fn measure_views_control_is_exact()";
    let normalised = text.replace("\r\n", "\n");
    let at = normalised
        .find(item)
        .unwrap_or_else(|| panic!("{file} no longer holds the review's item"));
    let above: Vec<&str> = normalised[..at]
        .lines()
        .rev()
        .take(3)
        .map(str::trim)
        .collect();
    assert_eq!(
        above,
        ["", "#[test]", "#[cfg(feature = \"serde\")]"],
        "{file}: the review's item is no longer a serde-gated test"
    );
    *text = format!(
        "{}#[cfg(feature = \"pdb-symbols\")] {}",
        &normalised[..at],
        &normalised[at..]
    );
    let judgement = judge(
        &files,
        &members_on_disk(),
        GATE,
        UNRUN_TESTS_EXEMPT,
        UNRUN_CFG_ALLOWED,
    )
    .unwrap_or_else(|why| panic!("{why}"));
    let named: Vec<&String> = judgement
        .compiled_out
        .iter()
        .filter(|s| s.starts_with(file))
        .collect();
    assert_eq!(named.len(), 1, "{:?}", judgement.compiled_out);
    assert!(
        named[0].ends_with(": fn measure_views_control_is_exact"),
        "{named:?}"
    );
}

/// A test false on the gate host through target atoms alone is a
/// portability arm; one behind a private switch the gate never sets is
/// compiled out, though both are false under every feature assignment.
#[test]
fn only_target_atoms_make_a_portability_arm() {
    let files = tree(&[(
        "p/src/lib.rs",
        "#[cfg(not(windows))]\n#[test]\nfn off_windows() {}\n#[cfg(rdex_x86_validation)]\n#[test]\nfn private_switch() {}\n",
    )]);
    let members = vec![("p".to_string(), "[package]\nname = \"p\"\n".to_string())];
    let judgement = judge(&files, &members, &[TEST_STEP], &[], &[]).unwrap();
    assert_eq!(
        judgement.portability,
        vec!["p/src/lib.rs:2: fn off_windows"]
    );
    assert_eq!(
        judgement.compiled_out,
        vec!["p/src/lib.rs:5: fn private_switch"]
    );
}

#[test]
fn cross_target_only_credits_the_named_win32_harness() {
    let files = tree(&[
        (
            "p/tests/named.rs",
            "#[cfg(all(target_arch = \"x86\", target_pointer_width = \"32\"))]\n#[test]\nfn native() {}\n",
        ),
        (
            "p/tests/other.rs",
            "#[cfg(target_arch = \"x86\")]\n#[test]\nfn other() {}\n",
        ),
    ]);
    let cross = Step {
        name: "cross",
        proves: "",
        args: &[
            "test",
            "-p",
            "p",
            "--target",
            "i686-pc-windows-msvc",
            "--test",
            "named",
        ],
        env: &[],
        then: &[],
    };
    let members = vec![("p".to_owned(), "[package]\nname = \"p\"\n".to_owned())];
    let gates = [TEST_STEP, cross];
    let check = |steps: &[Step]| {
        judge(&files, &members, steps, &[], &[])
            .unwrap()
            .portability
    };
    assert_eq!(check(&gates[..1]).len(), 2);
    assert_eq!(check(&gates), ["p/tests/other.rs:2: fn other"]);
}
