//! Every `cfg` gate in `rdex` is built by some configuration of the gate,
//! and every gated test is *run* by one (task R21 S0; ruling 3 of the R21
//! design inputs: whatever R21 puts behind `oracle` must run in the gate).
//!
//! # Why
//!
//! Cargo says nothing when a feature is missing: a `[[test]]` whose
//! `required-features` are off is skipped, a module behind
//! `#[cfg(feature = "X")]` is compiled out, and the run is green. A test
//! nobody runs is the silent pass this project's gate exists to refuse. This
//! guard was born finding three: the `serde` legs of
//! `tests/pointer_tables_test.rs`, `src/data_map/tests/sweep_sources.rs` and
//! `src/dump_heap/tests.rs` ran in no configuration of the gate until the
//! `clippy-no-pdb` step's second follow-up named them.
//!
//! # What is measured
//!
//! - **The configurations** are read from [`GATE`], never restated: each
//!   `cargo clippy` or `cargo test` command that builds `rdex` (a step's
//!   `args` and each of its `then` commands), with the rdex features it
//!   turns on (the defaults unless `--no-default-features`, its
//!   `--features`, what another workspace member's dependency on rdex turns
//!   on in a `--workspace` build, and the features those imply), the targets
//!   it builds, whether it *runs* them or only lints, and its test-name
//!   filters. A flag this guard does not know is refused by name, so a new
//!   `--target` cannot silently change what the host atoms mean.
//! - **The sites.** Every `.rs` file under `rdex/src` and `rdex/tests` is
//!   read as text, whatever bytes it holds (`grep` takes
//!   `tests/loader_parity_oracle.rs` for binary), and counted. The module
//!   tree is walked from each crate root (`src/lib.rs`, `src/main.rs`, each
//!   `tests/<f>.rs`), `#[path]` included, so a site has a **target** (the
//!   lib, or test target `f`) and a **chain**: the gates of every enclosing
//!   item and of every `mod` declaration on the way to its file. So
//!   `#[cfg(test)] mod tests;` makes the whole of `tests.rs` test code, and a
//!   module that two targets include is judged once per target.
//! - **The predicate** of each `#[cfg(..)]` / `#![cfg(..)]` is parsed as a
//!   tree of `all`, `any` and `not` over atoms. Feature atoms
//!   (`feature = "X"`) are true when the configuration has X. Host atoms take
//!   the gate host's value ([`host_atom`]: Windows, x86-64, debug); `test` is
//!   true in a test build. An atom not in that table is refused by name.
//!
//! # The rule
//!
//! - **Documentation-only:** a predicate that is exactly `doc`. Admitted,
//!   counted ([`DOC_ONLY_ARMS`]).
//! - **Portability arm:** false under every assignment of its feature atoms
//!   and of `test`, so false on the gate host through host atoms alone
//!   (`not(windows)`, `not(target_arch = "x86_64")`). It never runs on the
//!   gate host by design; listed, admitted, counted ([`PORTABILITY_ARMS`]),
//!   so a new arm is a reviewed one-line diff. A site inside an arm is not
//!   counted again.
//! - **Everything else is judged.** Test code (any item of a test target, and
//!   in the lib any item whose chain needs `test` or that carries `#[test]`)
//!   must be enabled in a configuration that **runs** its target: the lib's
//!   unit tests only where the lib is built as a test and run, a test target
//!   only where it is selected, and a `#[test]` only where a filter, if any,
//!   matches its name. Production code must be enabled in some configuration
//!   that compiles the lib. A `[[test]]`'s `required-features` must hold in a
//!   configuration that runs it.
//! - A refused site is resolved by running it (a target or filter added to a
//!   gate command) or, for a feature-off counterpart that checks nothing (it
//!   says the feature is off, returns the error its caller reports, or
//!   records a skip), by a line in [`UNRUN_CFG_ALLOWED`] with the reason. A
//!   stale line is red.
//! - **`cfg(not(feature = "oracle"))`** (the feature under an odd number of
//!   `not`s) is refused outright: the gate builds `oracle` on, so such code
//!   would go untested (R21 design §2.7).
//! - **`cfg_attr`** is ignored when every attribute it applies is a derive,
//!   `doc`, a lint level, `non_exhaustive`, `serde(..)` or `link(..)`: those
//!   change how code is built, not whether it exists (the `serde` derives
//!   are compiled by `clippy-no-pdb` and its follow-ups). `cfg_attr(P,
//!   ignore = "...")` is an off-gate test, admitted when the reason names the
//!   `cargo` command that runs it. Any other `cfg_attr` is judged as a gate.
//!
//! # What it cannot see
//!
//! It reads source text, not rustc's view: a `cfg` produced by a macro, a
//! `cfg!(..)` expression (which removes no code) and the gates of
//! `examples/`, `benches/` and `build.rs` are outside it (whether a file
//! holding tests is compiled by a run target at all, and whether each of its
//! `#[test]`s is gated on in such a target, examples included, is the rule
//! of `every_tracked_test_is_run_by_the_gate`, in `unrun_tests.rs`). A filter
//! is matched against the test function's name, not its module path, which
//! can only make the guard stricter. That cargo *did* build what the
//! configuration says is a runtime fact; the gate's test step compares the
//! build's `Executable` lines with the run's `Running` lines for that.

#![cfg(test)]

use crate::gate::steps::{GATE, Step, client_dir};
use crate::test_support::masked;
use crate::util::workspace_root;
use std::collections::{BTreeMap, BTreeSet};

/// Portability arms on today's tree, `(production, test)`, distinct sites:
/// measured by this guard on 2026-10-23 (`main` at FACTS 28). A new arm
/// moves the count, so the diff that adds one says so.
// R21 S6 adds two x86 test arms: the assembly harness and TEB self-pointer
// load, compiled and executed by probe_oracle's real WoW64 child. The gate
// host is x64, so this source walk still classifies them as portability arms.
// Task ORACLE-CPU adds two test arms: `thread_clock::ThreadHandle`'s off-Windows
// `this_thread` and `cycles`, which answer `None` where there is no cycle clock.
// x86-parity A.1 adds one test arm: `int_vector_host_oracle.rs`'s off-host
// skip notice (2026-12-10). B.1 adds `x86_call_stack_host_oracle.rs`'s.
const PORTABILITY_ARMS: (usize, usize) = (5, 51);

/// `#[cfg(doc)]` sites, measured the same day.
const DOC_ONLY_ARMS: usize = 1;

/// Feature-off counterparts no gate configuration runs, each argued:
/// `(file, item, reason)`. Admitted only for code that checks nothing about
/// rdex. A line whose site is gone, or no longer refused, is red.
pub(super) const UNRUN_CFG_ALLOWED: &[(&str, &str, &str)] = &[
    (
        "rdex/tests/frame_facts_host_oracle.rs",
        "fn pdb_publics",
        "returns the error string its caller reports when pdb-symbols is off",
    ),
    (
        "rdex/tests/pe_cxx_eh_host_oracle.rs",
        "fn read",
        "prints that the name comparisons are not made and returns no names when pdb-symbols is off",
    ),
    (
        "rdex/tests/pe_seeds_host_oracle.rs",
        "fn read",
        "prints that the name comparisons are not made and returns no names when pdb-symbols is off",
    ),
    (
        "rdex/tests/crt_helpers_oracle.rs",
        "fn host_can_run_the_oracle",
        "the skip decision of a build that cannot run the oracle (no pdb-symbols); the gate's build can",
    ),
    (
        "rdex/tests/crt_helpers_oracle.rs",
        "fn the_oracle_needs_windows_x86_64_with_pdb_symbols",
        "asserts only that such a build cannot run the oracle",
    ),
];

/// Files under `rdex/src` and `rdex/tests` that no crate root reaches by a
/// `mod` declaration, each argued. An unreached file not listed is red, and
/// so is a listed file that is reached.
const NOT_A_MODULE: &[(&str, &str)] = &[
    (
        "rdex/tests/demangle_fixture/v0_names.rs",
        "compiled by demangle_host_oracle's own rustc call into an object file whose symbols are the oracle's input",
    ),
    (
        "rdex/tests/rust_fixture/src/lib.rs",
        "the Rust fixture crate's source, compiled by the fixture build into an image",
    ),
    (
        "rdex/tests/whole_programs/in_rust.rs",
        "a program whole_programs compiles with its own rustc call and runs on Windows and in the emulator",
    ),
    (
        "rdex/tests/whole_programs/rust_threads.rs",
        "a program whole_programs compiles with its own rustc call and runs on Windows and in the emulator",
    ),
    (
        "rdex/tests/win32_fixture/callee32.rs",
        "the 32-bit fixture win32_abi_oracle cross-compiles with its own rustc call",
    ),
    (
        "rdex/tests/win32_fixture/peer32.rs",
        "the ordinary i686 caller compiled by win32_abi_oracle for its fixed fixture DLL",
    ),
    (
        "rdex/tests/win32_fixture/popped32.rs",
        "the 32-bit program win32_abi_oracle builds to see what a function takes off the stack",
    ),
    (
        "rdex/tests/win32_fixture/exports32.rs",
        "the 32-bit child loader_parity_oracle cross-compiles with its own rustc call",
    ),
    (
        "rdex/tests/win32_fixture/imagebase32.rs",
        "the 32-bit child pe_image_host_oracle cross-compiles with its own rustc call",
    ),
    (
        "rdex/tests/win32_fixture/imports32.rs",
        "the 32-bit child import_terminator_host_oracle cross-compiles with its own rustc call",
    ),
    (
        "rdex/tests/win32_fixture/int_vector.rs",
        "the fixture int_vector_host_oracle cross-compiles for both widths with its own rustc calls",
    ),
    (
        "rdex/tests/win32_fixture/stack32.rs",
        "the 32-bit witness x86_call_stack_host_oracle cross-compiles twice with its own rustc calls",
    ),
    (
        "rdex/tests/win32_fixture/join32.rs",
        "the 32-bit fixture win32_join_oracle cross-compiles with its own rustc call",
    ),
    (
        "rdex/tests/win32_fixture/seh32.rs",
        "the 32-bit fixture seh32_host_oracle cross-compiles with its own rustc call",
    ),
    (
        "rdex/tests/wow64_probe/probe32.rs",
        "the 32-bit half of wow64_host_oracle, cross-compiled with its own rustc call",
    ),
];

/// Fewer files read than this means the walk lost a directory: 389 `.rs`
/// files were read on 2026-10-23, less a margin for files merged away.
const FILES_READ_FLOOR: usize = 350;

// ---------------------------------------------------------------- predicates

/// A parsed `cfg` predicate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Pred {
    Feature(String),
    Host(String, Option<String>),
    All(Vec<Pred>),
    Any(Vec<Pred>),
    Not(Box<Pred>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Ident(String),
    Str(String),
    Open,
    Close,
    Comma,
    Eq,
}

fn tokens(text: &str) -> Result<Vec<Token>, String> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match c {
            c if c.is_whitespace() => i += 1,
            '(' | ')' | ',' | '=' => {
                out.push(match c {
                    '(' => Token::Open,
                    ')' => Token::Close,
                    ',' => Token::Comma,
                    _ => Token::Eq,
                });
                i += 1;
            }
            '"' => {
                let mut value = String::new();
                let mut j = i + 1;
                while j < chars.len() && chars[j] != '"' {
                    if chars[j] == '\\' {
                        j += 1;
                    }
                    if let Some(&ch) = chars.get(j) {
                        value.push(ch);
                    }
                    j += 1;
                }
                if j >= chars.len() {
                    return Err(format!("an unterminated string in `{text}`"));
                }
                out.push(Token::Str(value));
                i = j + 1;
            }
            c if c.is_alphabetic() || c == '_' => {
                let start = i;
                while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '_') {
                    i += 1;
                }
                out.push(Token::Ident(chars[start..i].iter().collect()));
            }
            other => {
                return Err(format!(
                    "`{other}` is not part of a cfg predicate: `{text}`"
                ));
            }
        }
    }
    Ok(out)
}

/// `text` (the inside of `cfg(..)`) as a predicate, every atom checked
/// against [`host_atom`].
fn parse_pred(text: &str) -> Result<Pred, String> {
    let tokens = tokens(text)?;
    let mut at = 0;
    let pred = parse_at(&tokens, &mut at, text)?;
    if at != tokens.len() {
        return Err(format!("`{text}` has text after its predicate"));
    }
    check_atoms(&pred)?;
    Ok(pred)
}

fn parse_at(tokens: &[Token], at: &mut usize, text: &str) -> Result<Pred, String> {
    let Some(Token::Ident(name)) = tokens.get(*at) else {
        return Err(format!("`{text}` is not a cfg predicate"));
    };
    *at += 1;
    match tokens.get(*at) {
        Some(Token::Open) => {
            *at += 1;
            let mut list = Vec::new();
            while tokens.get(*at) != Some(&Token::Close) {
                list.push(parse_at(tokens, at, text)?);
                match tokens.get(*at) {
                    Some(Token::Comma) => *at += 1,
                    Some(Token::Close) => {}
                    _ => return Err(format!("`{text}`: expected `,` or `)`")),
                }
            }
            *at += 1;
            match name.as_str() {
                "all" => Ok(Pred::All(list)),
                "any" => Ok(Pred::Any(list)),
                "not" if list.len() == 1 => Ok(Pred::Not(Box::new(list.remove(0)))),
                _ => Err(format!(
                    "`{name}(..)` in `{text}` is not all(..), any(..) or not(one predicate)"
                )),
            }
        }
        Some(Token::Eq) => {
            *at += 1;
            let Some(Token::Str(value)) = tokens.get(*at) else {
                return Err(format!("`{text}`: `{name} =` is not followed by a string"));
            };
            *at += 1;
            Ok(if name == "feature" {
                Pred::Feature(value.clone())
            } else {
                Pred::Host(name.clone(), Some(value.clone()))
            })
        }
        _ => Ok(Pred::Host(name.clone(), None)),
    }
}

/// Compilation target of one gate command; not the architecture of the machine running Cargo.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum GateTarget {
    #[default]
    Win64,
    Win32,
}

/// The rdex feature audit models the default Win64 build only.
fn host_atom(key: &str, value: Option<&str>, test: bool) -> Result<bool, String> {
    host_atom_for(key, value, test, GateTarget::Win64)
}

fn host_atom_for(
    key: &str,
    value: Option<&str>,
    test: bool,
    target: GateTarget,
) -> Result<bool, String> {
    Ok(match (key, value) {
        ("test", None) => test,
        ("windows", None) | ("debug_assertions", None) => true,
        ("unix", None) | ("miri", None) | ("doc", None) | ("doctest", None) => false,
        // rdex's private x86 discovery validation build, declared in
        // rdex/build.rs and set only by `RUSTFLAGS="--cfg rdex_x86_validation"`,
        // which no gate step passes. Every rdex item behind it is written
        // `any(test, rdex_x86_validation)`, so the gate's lib test build
        // compiles and runs it; a bare `cfg(rdex_x86_validation)` would be
        // false on every gate assignment and move PORTABILITY_ARMS.
        ("rdex_x86_validation", None) => false,
        // Private corpus control; its enabled arm is exercised by lib tests.
        ("rdex_x86_order_probe", None) => false,
        // build.rs enables the regenerated shadow in ordinary test builds
        // whenever this source is present, including without extra RUSTFLAGS.
        ("rdex_x86_lab", None) => workspace_root()
            .join("rdex/examples/funcpeval/x86_recall.rs")
            .is_file(),
        ("target_os", Some(v)) => v == "windows",
        ("target_arch", Some(v)) => {
            v == if target == GateTarget::Win32 {
                "x86"
            } else {
                "x86_64"
            }
        }
        // The gate host builds with the MSVC toolchain (review D LOW-1: an
        // example gates a link-time test on it).
        ("target_env", Some(v)) => v == "msvc",
        // Both pinned MSVC compilation targets report SSE2; this is not a runtime CPU probe.
        ("target_feature", Some("sse2")) => true,
        ("target_pointer_width", Some(v)) => {
            v == if target == GateTarget::Win32 {
                "32"
            } else {
                "64"
            }
        }
        _ => {
            let atom = match value {
                Some(v) => format!("{key} = \"{v}\""),
                None => key.to_string(),
            };
            return Err(format!(
                "the cfg atom `{atom}` is not one this guard knows: give it a line in `host_atom` with its value on the gate host"
            ));
        }
    })
}

fn check_atoms(pred: &Pred) -> Result<(), String> {
    match pred {
        Pred::Feature(_) => Ok(()),
        Pred::Host(key, value) => host_atom(key, value.as_deref(), false).map(|_| ()),
        Pred::All(list) | Pred::Any(list) => list.iter().try_for_each(check_atoms),
        Pred::Not(inner) => check_atoms(inner),
    }
}

/// Whether `pred` holds with `features` on and `test` as given. The atoms
/// were checked when the predicate was parsed.
pub(super) fn eval(pred: &Pred, features: &BTreeSet<String>, test: bool) -> bool {
    eval_for(pred, features, test, GateTarget::Win64)
}

pub(super) fn eval_for(
    pred: &Pred,
    features: &BTreeSet<String>,
    test: bool,
    target: GateTarget,
) -> bool {
    match pred {
        Pred::Feature(f) => features.contains(f),
        Pred::Host(key, value) => {
            host_atom_for(key, value.as_deref(), test, target).unwrap_or(false)
        }
        Pred::All(list) => list.iter().all(|p| eval_for(p, features, test, target)),
        Pred::Any(list) => list.iter().any(|p| eval_for(p, features, test, target)),
        Pred::Not(inner) => !eval_for(inner, features, test, target),
    }
}

fn feature_atoms(pred: &Pred, into: &mut BTreeSet<String>) {
    match pred {
        Pred::Feature(f) => {
            into.insert(f.clone());
        }
        Pred::Host(..) => {}
        Pred::All(list) | Pred::Any(list) => list.iter().for_each(|p| feature_atoms(p, into)),
        Pred::Not(inner) => feature_atoms(inner, into),
    }
}

/// Whether some assignment of `pred`'s feature atoms, with `test` taking
/// one of `tests`, makes it true.
pub(super) fn satisfiable(pred: &Pred, tests: &[bool]) -> bool {
    satisfiable_for(pred, tests, GateTarget::Win64)
}

pub(super) fn satisfiable_for(pred: &Pred, tests: &[bool], target: GateTarget) -> bool {
    let mut atoms = BTreeSet::new();
    feature_atoms(pred, &mut atoms);
    let atoms: Vec<String> = atoms.into_iter().collect();
    // A predicate names a handful of features; 2^16 assignments is a bound
    // nothing real reaches, kept so a hostile line cannot hang the guard.
    let n = atoms.len().min(16);
    (0u32..1 << n).any(|mask| {
        let on: BTreeSet<String> = (0..n)
            .filter(|bit| mask & (1 << bit) != 0)
            .map(|bit| atoms[bit].clone())
            .collect();
        tests.iter().any(|&test| eval_for(pred, &on, test, target))
    })
}

/// Whether `feature = "oracle"` sits under an odd number of `not`s.
fn negates_oracle(pred: &Pred, negated: bool) -> bool {
    match pred {
        Pred::Feature(f) => negated && f == "oracle",
        Pred::Host(..) => false,
        Pred::All(list) | Pred::Any(list) => list.iter().any(|p| negates_oracle(p, negated)),
        Pred::Not(inner) => negates_oracle(inner, !negated),
    }
}

// ---------------------------------------------------------------- manifests

/// What the manifests say about rdex's features and test targets.
#[derive(Debug, Clone, Default)]
struct Manifest {
    defaults: BTreeSet<String>,
    /// Each rdex feature and what it enables.
    features: BTreeMap<String, Vec<String>>,
    /// `[[test]]` targets with `required-features`.
    test_required: BTreeMap<String, Vec<String>>,
    /// rdex features a `--workspace` build turns on because another member
    /// depends on rdex with them (resolver 2 unifies them).
    unified: BTreeSet<String>,
}

/// `(section, key, value)` for every `key = value` of a TOML text, comments
/// dropped, a value continued over lines until its brackets close. Enough
/// TOML for the manifests this guard reads, and nothing it does not read.
pub(super) fn toml_entries(text: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let mut section = String::new();
    let mut tables: BTreeMap<String, usize> = BTreeMap::new();
    let mut pending: Option<(String, String)> = None;
    for raw in text.lines() {
        let line = strip_comment(raw);
        if let Some((key, mut value)) = pending.take() {
            value.push(' ');
            value.push_str(line.trim());
            if balanced(&value) {
                out.push((section.clone(), key, value));
            } else {
                pending = Some((key, value));
            }
            continue;
        }
        let trimmed = line.trim();
        if trimmed.starts_with("[[") {
            let name = trimmed.trim_matches(|c| c == '[' || c == ']').to_string();
            let index = tables.entry(name.clone()).or_insert(0);
            *index += 1;
            section = format!("[[{name}]]#{index}");
        } else if trimmed.starts_with('[') {
            section = trimmed.trim_matches(|c| c == '[' || c == ']').to_string();
        } else if let Some((key, value)) = trimmed.split_once('=') {
            let (key, value) = (key.trim().to_string(), value.trim().to_string());
            if balanced(&value) {
                out.push((section.clone(), key, value));
            } else {
                pending = Some((key, value));
            }
        }
    }
    out
}

fn strip_comment(line: &str) -> &str {
    let mut in_string = false;
    for (at, c) in line.char_indices() {
        match c {
            '"' => in_string = !in_string,
            '#' if !in_string => return &line[..at],
            _ => {}
        }
    }
    line
}

fn balanced(value: &str) -> bool {
    let open = value.chars().filter(|c| matches!(c, '[' | '{')).count();
    let close = value.chars().filter(|c| matches!(c, ']' | '}')).count();
    open == close
}

/// Every `"..."` in `value`, in order.
pub(super) fn strings_in(value: &str) -> Vec<String> {
    value
        .split('"')
        .enumerate()
        .filter(|(at, _)| at % 2 == 1)
        .map(|(_, s)| s.to_string())
        .collect()
}

/// `rdex/Cargo.toml` and the other workspace members' manifests.
fn parse_manifest(rdex: &str, members: &[(&str, &str)]) -> Result<Manifest, String> {
    let mut manifest = Manifest::default();
    for (section, key, value) in toml_entries(rdex) {
        if section == "features" {
            let list = strings_in(&value);
            if key == "default" {
                manifest.defaults = list.iter().cloned().collect();
            }
            manifest.features.insert(key, list);
        }
    }
    let mut tests: BTreeMap<String, (Option<String>, Vec<String>)> = BTreeMap::new();
    for (section, key, value) in toml_entries(rdex) {
        if section.starts_with("[[test]]") {
            let entry = tests.entry(section).or_default();
            match key.as_str() {
                "name" => entry.0 = strings_in(&value).into_iter().next(),
                "required-features" => entry.1 = strings_in(&value),
                _ => {}
            }
        }
    }
    for (section, (name, required)) in tests {
        let name = name.ok_or_else(|| format!("rdex/Cargo.toml: {section} has no name"))?;
        if !required.is_empty() {
            manifest.test_required.insert(name, required);
        }
    }
    for (member, text) in members {
        for (section, key, value) in toml_entries(text) {
            if section.ends_with("dependencies.rdex") {
                return Err(format!(
                    "{member}/Cargo.toml: `[{section}]` is a dependency on rdex in a form this guard does not read: write it inline, `rdex = {{ .. }}`"
                ));
            }
            let renamed = value.contains("package") && strings_in(&value).contains(&"rdex".into());
            if !section.ends_with("dependencies") || !(key == "rdex" || renamed) {
                continue;
            }
            let table = value.trim_start().starts_with('{');
            let defaults_off = table && value.replace(' ', "").contains("default-features=false");
            if !defaults_off {
                manifest.unified.extend(manifest.defaults.iter().cloned());
            }
            if table && let Some(at) = value.find("features") {
                let rest = &value[at..];
                if let Some(open) = rest.find('[') {
                    let close = rest[open..].find(']').map_or(rest.len(), |c| open + c);
                    manifest.unified.extend(strings_in(&rest[open..close]));
                }
            }
        }
    }
    Ok(manifest)
}

/// The manifests on disk: rdex's, and every other member's of the root
/// `members` list.
fn manifest_on_disk() -> Manifest {
    let root = workspace_root();
    let read = |path: &str| {
        std::fs::read_to_string(root.join(path))
            .unwrap_or_else(|error| panic!("reading {path}: {error}"))
    };
    let workspace = read("Cargo.toml");
    let members: Vec<String> = toml_entries(&workspace)
        .into_iter()
        .find(|(section, key, _)| section == "workspace" && key == "members")
        .map(|(_, _, value)| strings_in(&value))
        .expect("the root Cargo.toml lists its members");
    let others: Vec<(String, String)> = members
        .iter()
        .filter(|m| *m != "rdex")
        .map(|m| (m.clone(), read(&format!("{m}/Cargo.toml"))))
        .collect();
    let borrowed: Vec<(&str, &str)> = others
        .iter()
        .map(|(m, t)| (m.as_str(), t.as_str()))
        .collect();
    parse_manifest(&read("rdex/Cargo.toml"), &borrowed).unwrap_or_else(|why| panic!("{why}"))
}

impl Manifest {
    /// `on` and every rdex feature it implies, transitively.
    fn closure(&self, on: BTreeSet<String>) -> BTreeSet<String> {
        let mut all = on;
        loop {
            let more: Vec<String> = all
                .iter()
                .filter_map(|f| self.features.get(f))
                .flatten()
                .filter(|e| !e.contains('/') && !e.starts_with("dep:"))
                .filter(|e| !all.contains(*e))
                .cloned()
                .collect();
            if more.is_empty() {
                return all;
            }
            all.extend(more);
        }
    }
}

// ----------------------------------------------------------- configurations

/// Which test targets a configuration builds.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Tests {
    All,
    Named(BTreeSet<String>),
    Nothing,
}

/// One cargo command of the gate that builds rdex.
#[derive(Debug, Clone)]
struct Config {
    /// The step's name, and `then N` for its follow-ups.
    label: String,
    /// `cargo test`: the built tests run. `cargo clippy`: lints only.
    runs: bool,
    features: BTreeSet<String>,
    /// The lib is built as a test (`cfg(test)`), and run when `runs`.
    lib_test: bool,
    tests: Tests,
    /// The harness's name filters (after `--`); empty runs every test.
    filters: Vec<String>,
}

impl Config {
    fn runs_target(&self, target: &Target) -> bool {
        match target {
            Target::Lib => self.lib_test,
            Target::Test(name) => match &self.tests {
                Tests::All => true,
                Tests::Named(names) => names.contains(name),
                Tests::Nothing => false,
            },
        }
    }

    fn filter_admits(&self, item: &str) -> bool {
        let name = item.strip_prefix("fn ").unwrap_or(item);
        self.filters.is_empty() || self.filters.iter().any(|f| name.contains(f.as_str()))
    }
}

/// Every cargo command of `gate`: `(label, args)`.
fn commands_of(gate: &[Step]) -> Vec<(String, Vec<String>)> {
    let mut out = Vec::new();
    for step in gate {
        out.push((
            step.name.to_string(),
            step.args.iter().map(|a| a.to_string()).collect(),
        ));
        for (at, then) in step.then.iter().enumerate() {
            out.push((
                format!("{} then {}", step.name, at),
                then.iter().map(|a| a.to_string()).collect(),
            ));
        }
    }
    out
}

/// The configurations among `commands` that build rdex.
fn configs_of(
    commands: &[(String, Vec<String>)],
    manifest: &Manifest,
) -> Result<Vec<Config>, String> {
    let mut configs = Vec::new();
    for (label, args) in commands {
        let runs = match args.first().map(String::as_str) {
            Some("test") => true,
            Some("clippy") | Some("check") | Some("build") => false,
            _ => continue,
        };
        let split = args.iter().position(|a| a == "--").unwrap_or(args.len());
        let (cargo, harness) = (&args[1..split], &args[(split + 1).min(args.len())..]);
        let filters: Vec<String> = if runs {
            if let Some(flag) = harness.iter().find(|a| a.starts_with('-')) {
                return Err(format!(
                    "`{label}`: the harness flag `{flag}` may change which tests run, and this guard does not read it"
                ));
            }
            harness.to_vec()
        } else {
            Vec::new()
        };
        let (mut workspace, mut packages, mut features) = (false, Vec::new(), Vec::new());
        let (mut no_default, mut all_features, mut all_targets) = (false, false, false);
        let (mut lib, mut tests_flag, mut named) = (false, false, BTreeSet::new());
        // Task GATE-UNRUN-TESTS: `--example` selects an example, which is
        // neither the lib built as a test nor a test target; it only makes
        // the command name its targets (its own sites are outside this guard).
        let mut example = false;
        let mut client = false;
        let mut cross = false;
        let mut i = 0;
        while i < cargo.len() {
            let arg = cargo[i].as_str();
            let mut value = || {
                i += 1;
                cargo
                    .get(i)
                    .cloned()
                    .ok_or_else(|| format!("`{label}`: `{arg}` has no value"))
            };
            match arg {
                "--target" => {
                    if cross || value()? != "i686-pc-windows-msvc" {
                        return Err(format!("`{label}`: unsupported or repeated `--target`"));
                    }
                    cross = true;
                }
                "--manifest-path" => {
                    client_dir(&value()?)?;
                    client = true;
                }
                "--workspace" | "--all" => workspace = true,
                "-p" | "--package" => packages.push(value()?),
                "-F" | "--features" => features.push(value()?),
                "--no-default-features" => no_default = true,
                "--all-features" => all_features = true,
                "--all-targets" => all_targets = true,
                "--lib" => lib = true,
                "--tests" => tests_flag = true,
                "--test" => {
                    named.insert(value()?);
                }
                "--example" => {
                    value()?;
                    example = true;
                }
                "--no-fail-fast" | "--locked" | "--offline" | "--frozen" => {}
                other => {
                    return Err(format!(
                        "`{label}`: this guard does not know the cargo flag `{other}`, so it cannot say what the command builds: teach `configs_of` what it means"
                    ));
                }
            }
            i += 1;
        }
        // This guard models rdex on Win64 only. The separate Win32
        // core-only invocation cannot credit any rdex site.
        if cross && (!runs || client || workspace || packages.as_slice() != ["remu64"]) {
            return Err(format!(
                "`{label}`: `--target` is modelled only for the separate remu64 test invocation"
            ));
        }
        let builds_rdex = workspace || packages.is_empty() || packages.iter().any(|p| p == "rdex");
        if client || !builds_rdex {
            continue;
        }
        let mut on: BTreeSet<String> = if no_default {
            BTreeSet::new()
        } else {
            manifest.defaults.clone()
        };
        if all_features {
            on.extend(manifest.features.keys().cloned());
        }
        for list in &features {
            for feature in list.split([',', ' ']).filter(|f| !f.is_empty()) {
                match feature.split_once('/') {
                    Some(("rdex", f)) => {
                        on.insert(f.to_string());
                    }
                    Some(_) => {}
                    None if manifest.features.contains_key(feature) => {
                        on.insert(feature.to_string());
                    }
                    None => {}
                }
            }
        }
        if workspace {
            on.extend(manifest.unified.iter().cloned());
        }
        let selected = all_targets || lib || tests_flag || example || !named.is_empty();
        let lib_test = if selected {
            all_targets || tests_flag || (lib && runs)
        } else {
            runs
        };
        let tests = if all_targets || tests_flag || (!selected && runs) {
            Tests::All
        } else if !named.is_empty() {
            Tests::Named(named)
        } else {
            Tests::Nothing
        };
        configs.push(Config {
            label: label.clone(),
            runs,
            features: manifest.closure(on),
            lib_test,
            tests,
            filters,
        });
    }
    Ok(configs)
}

// ------------------------------------------------------------------ sources

/// Which crate a site is compiled into.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Target {
    Lib,
    Test(String),
}

/// What a site says.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SiteKind {
    /// `cfg(P)`, or a `cfg_attr` judged as a gate.
    Gate(Pred),
    /// A `cfg_attr` that changes how the item is built, not whether it is.
    Ignored,
    /// `cfg_attr(P, ignore = "...")`, admitted when the reason names a
    /// cargo command.
    OffGate { names_command: bool },
    /// A predicate the parser refused.
    Unreadable(String),
}

/// One `cfg` or `cfg_attr` in one target.
#[derive(Debug, Clone)]
struct Site {
    file: String,
    line: usize,
    /// The attribute as written, on one line.
    text: String,
    kind: SiteKind,
    /// `fn name`, `mod name`, … or the item's first line.
    item: String,
    has_test_attr: bool,
    target: Target,
    /// The gates of every enclosing item and `mod` declaration.
    chain: Vec<Pred>,
}

/// One attribute of a file.
#[derive(Debug, Clone)]
struct Attr {
    /// Char offset of its `#`.
    at: usize,
    /// One past its `]`.
    end: usize,
    inner: bool,
    /// `cfg`, `cfg_attr`, `test`, `path`, …
    path: String,
    /// The text inside `path(..)`, or after `path =`.
    args: String,
}

/// One `mod` of a file.
#[derive(Debug, Clone)]
pub(super) struct ModDecl {
    /// Char offset of the `mod` keyword.
    pub(super) at: usize,
    pub(super) name: String,
    /// `mod name;` (a file), else `mod name { .. }` with its brace span.
    pub(super) external: bool,
    pub(super) span: (usize, usize),
    pub(super) path_attr: Option<String>,
}

/// One file's attributes, gated spans and modules.
#[derive(Debug, Default)]
pub(super) struct Scan {
    lines: Vec<usize>,
    /// Each `cfg`/`cfg_attr` attribute: the attribute, the span its gate
    /// covers, the item's name, and whether `#[test]` is in its group.
    sites: Vec<(Attr, (usize, usize), String, bool)>,
    pub(super) mods: Vec<ModDecl>,
}

impl Scan {
    fn line_of(&self, at: usize) -> usize {
        self.lines.partition_point(|&start| start <= at)
    }
}

fn is_ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// The end of the item starting at `start` (exclusive): its `;` or `,` at
/// depth 0, the close of its first top-level brace group, or the closer of
/// the group around it.
fn item_end(code: &[char], start: usize) -> usize {
    let mut depth = 0i64;
    for (i, &c) in code.iter().enumerate().skip(start) {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                depth -= 1;
                if depth < 0 {
                    return i;
                }
                if depth == 0 && c == '}' {
                    return i + 1;
                }
            }
            ';' | ',' if depth == 0 => return i + 1,
            _ => {}
        }
    }
    code.len()
}

/// The matching close of the brace at `open`.
fn brace_close(code: &[char], open: usize) -> usize {
    let mut depth = 0i64;
    for (i, &c) in code.iter().enumerate().skip(open) {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
    }
    code.len()
}

/// `fn name`, `mod name`, `struct name`, … for the item at `start`, or its
/// first line when it is a statement, `use` or `impl`.
fn item_name(code: &[char], original: &[char], start: usize) -> String {
    let line_end = (start..code.len())
        .find(|&i| code[i] == '\n')
        .unwrap_or(code.len());
    let line: String = code[start..line_end].iter().collect();
    let words: Vec<&str> = line
        .split(|c: char| !is_ident(c))
        .filter(|w| !w.is_empty())
        .collect();
    let skip = [
        "pub", "crate", "super", "in", "self", "async", "unsafe", "extern", "default",
    ];
    let mut rest = words.iter().skip_while(|w| skip.contains(w)).peekable();
    if rest.peek() == Some(&&"const") {
        let mut probe = rest.clone();
        probe.next();
        if probe.peek() == Some(&&"fn") {
            rest = probe;
        }
    }
    let keywords = [
        "fn",
        "mod",
        "struct",
        "enum",
        "union",
        "trait",
        "type",
        "const",
        "static",
        "macro_rules",
    ];
    if let (Some(word), Some(name)) = (rest.next(), rest.next())
        && keywords.contains(word)
    {
        return format!("{word} {name}");
    }
    let text: String = original[start..line_end].iter().collect();
    text.trim().chars().take(60).collect()
}

/// Every attribute, gated span and `mod` of `original`.
pub(super) fn scan(original: &str) -> Scan {
    let code: Vec<char> = masked(original).chars().collect();
    let text: Vec<char> = original.chars().collect();
    let mut result = Scan {
        lines: std::iter::once(0)
            .chain(
                code.iter()
                    .enumerate()
                    .filter(|(_, c)| **c == '\n')
                    .map(|(i, _)| i + 1),
            )
            .collect(),
        ..Scan::default()
    };
    // Attributes.
    let mut attrs: Vec<Attr> = Vec::new();
    let mut i = 0;
    while i < code.len() {
        if code[i] != '#' {
            i += 1;
            continue;
        }
        let inner = code.get(i + 1) == Some(&'!');
        let open = if inner { i + 2 } else { i + 1 };
        if code.get(open) != Some(&'[') {
            i += 1;
            continue;
        }
        let mut depth = 0i64;
        let mut close = code.len();
        for (j, &c) in code.iter().enumerate().skip(open) {
            match c {
                '[' => depth += 1,
                ']' => {
                    depth -= 1;
                    if depth == 0 {
                        close = j;
                        break;
                    }
                }
                _ => {}
            }
        }
        let body: String = text[open + 1..close.min(text.len())].iter().collect();
        let trimmed = body.trim();
        let path: String = trimmed
            .chars()
            .take_while(|c| is_ident(*c) || *c == ':')
            .collect();
        let rest = trimmed[path.len()..].trim();
        let args = if let Some(inside) = rest.strip_prefix('(').and_then(|r| r.strip_suffix(')')) {
            inside.to_string()
        } else if let Some(value) = rest.strip_prefix('=') {
            value.trim().to_string()
        } else {
            String::new()
        };
        attrs.push(Attr {
            at: i,
            end: (close + 1).min(code.len()),
            inner,
            path,
            args,
        });
        i = close + 1;
    }
    // Inline modules and `mod` declarations.
    let mut i = 0;
    while let Some(found) = (i..code.len().saturating_sub(3)).find(|&j| {
        code[j..j + 3] == ['m', 'o', 'd']
            && (j == 0 || !is_ident(code[j - 1]))
            && code.get(j + 3).is_some_and(|c| c.is_whitespace())
    }) {
        let mut j = found + 3;
        while j < code.len() && code[j].is_whitespace() {
            j += 1;
        }
        let name_start = j;
        while j < code.len() && is_ident(code[j]) {
            j += 1;
        }
        let name: String = code[name_start..j].iter().collect();
        while j < code.len() && code[j].is_whitespace() {
            j += 1;
        }
        match code.get(j) {
            Some('{') if !name.is_empty() => result.mods.push(ModDecl {
                at: found,
                name,
                external: false,
                span: (j, brace_close(&code, j)),
                path_attr: None,
            }),
            Some(';') if !name.is_empty() => result.mods.push(ModDecl {
                at: found,
                name,
                external: true,
                span: (found, j + 1),
                path_attr: None,
            }),
            _ => {}
        }
        i = found + 3;
    }
    // Groups of outer attributes, each with the item after it.
    let mut g = 0;
    while g < attrs.len() {
        if attrs[g].inner {
            let at = attrs[g].at;
            let scope = result
                .mods
                .iter()
                .filter(|m| !m.external && m.span.0 < at && at < m.span.1)
                .map(|m| m.span)
                .min_by_key(|span| span.1 - span.0)
                .unwrap_or((0, code.len()));
            if matches!(attrs[g].path.as_str(), "cfg" | "cfg_attr") {
                result.sites.push((
                    attrs[g].clone(),
                    scope,
                    "(the enclosing module)".into(),
                    false,
                ));
            }
            g += 1;
            continue;
        }
        let mut last = g;
        while last + 1 < attrs.len()
            && !attrs[last + 1].inner
            && code[attrs[last].end..attrs[last + 1].at]
                .iter()
                .all(|c| c.is_whitespace())
        {
            last += 1;
        }
        let group = &attrs[g..=last];
        let start = (group[last - g].end..code.len())
            .find(|&k| !code[k].is_whitespace())
            .unwrap_or(code.len());
        let end = item_end(&code, start);
        let name = item_name(&code, &text, start);
        let has_test = group.iter().any(|a| a.path == "test" && a.args.is_empty());
        let path_attr = group
            .iter()
            .find(|a| a.path == "path")
            .map(|a| a.args.trim().trim_matches('"').to_string());
        if let Some(path) = path_attr
            && let Some(decl) = result.mods.iter_mut().find(|m| m.at >= start && m.at < end)
        {
            decl.path_attr = Some(path);
        }
        for attr in group {
            if matches!(attr.path.as_str(), "cfg" | "cfg_attr") {
                result
                    .sites
                    .push((attr.clone(), (start, end), name.clone(), has_test));
            }
        }
        g = last + 1;
    }
    result
}

/// Splits `text` at its top-level commas.
fn top_level_parts(text: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let (mut depth, mut in_string, mut current) = (0i64, false, String::new());
    let mut previous = ' ';
    for c in text.chars() {
        match c {
            '"' if previous != '\\' => in_string = !in_string,
            '(' | '[' if !in_string => depth += 1,
            ')' | ']' if !in_string => depth -= 1,
            ',' if !in_string && depth == 0 => {
                parts.push(current.trim().to_string());
                current.clear();
                previous = c;
                continue;
            }
            _ => {}
        }
        current.push(c);
        previous = c;
    }
    if !current.trim().is_empty() {
        parts.push(current.trim().to_string());
    }
    parts
}

/// What a `cfg` or `cfg_attr` attribute says.
fn site_kind(attr: &Attr) -> SiteKind {
    if attr.path == "cfg" {
        return match parse_pred(&attr.args) {
            Ok(pred) => SiteKind::Gate(pred),
            Err(why) => SiteKind::Unreadable(why),
        };
    }
    let parts = top_level_parts(&attr.args);
    let Some((pred, applied)) = parts.split_first() else {
        return SiteKind::Unreadable(format!("`cfg_attr({})` is empty", attr.args));
    };
    let pred = match parse_pred(pred) {
        Ok(pred) => pred,
        Err(why) => return SiteKind::Unreadable(why),
    };
    let head = |part: &str| -> String {
        part.chars()
            .take_while(|c| is_ident(*c) || *c == ':')
            .collect()
    };
    let changes_only_how = |part: &str| {
        matches!(
            head(part).as_str(),
            "derive"
                | "doc"
                | "allow"
                | "expect"
                | "deny"
                | "warn"
                | "non_exhaustive"
                | "serde"
                | "link"
        )
    };
    if !applied.is_empty() && applied.iter().all(|p| changes_only_how(p)) {
        return SiteKind::Ignored;
    }
    let ignores: Vec<&String> = applied.iter().filter(|p| head(p) == "ignore").collect();
    if !ignores.is_empty()
        && applied
            .iter()
            .all(|p| head(p) == "ignore" || changes_only_how(p))
    {
        let names_command = ignores
            .iter()
            .all(|p| strings_in(p).iter().any(|s| s.contains("cargo ")));
        return SiteKind::OffGate { names_command };
    }
    SiteKind::Gate(pred)
}

/// The `cfg` predicates over char offset `at` of a scanned file: every
/// `cfg` attribute whose item or module covers it, an attribute at `at`
/// itself excepted (review D LOW-1: `unrun_tests` judges each `#[test]` of a
/// reached file by these). A `cfg_attr` is not a gate here; a predicate the
/// parser refuses is an error naming it.
pub(super) fn cfg_gates_at(scan: &Scan, at: usize) -> Result<Vec<Pred>, String> {
    let mut gates = Vec::new();
    for (attr, span, ..) in &scan.sites {
        if attr.path != "cfg" || attr.at == at || !(span.0 <= at && at < span.1) {
            continue;
        }
        match site_kind(attr) {
            SiteKind::Gate(pred) => gates.push(pred),
            SiteKind::Unreadable(why) => {
                return Err(format!("line {}: {why}", scan.line_of(attr.at)));
            }
            SiteKind::Ignored | SiteKind::OffGate { .. } => {}
        }
    }
    Ok(gates)
}

/// The sites of every file, by walking the module tree from each crate root.
#[derive(Debug, Default)]
struct Walk {
    files_read: usize,
    sites: Vec<Site>,
    /// Files no crate root reaches.
    unreached: Vec<String>,
    /// `#[path]` modules outside the walked directories.
    outside: BTreeSet<String>,
    errors: Vec<String>,
}

/// `a/b/../c` as `a/c`.
pub(super) fn normalise(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

pub(super) fn parent(path: &str) -> String {
    path.rsplit_once('/')
        .map_or(String::new(), |(dir, _)| dir.to_string())
}

/// Every site of `files` (path → text, paths with `/` from the workspace
/// root), walked from rdex's crate roots.
fn walk(files: &BTreeMap<String, String>) -> Walk {
    let scans: BTreeMap<&str, Scan> = files.iter().map(|(p, t)| (p.as_str(), scan(t))).collect();
    let mut result = Walk {
        files_read: files.len(),
        ..Walk::default()
    };
    let mut roots: Vec<(String, String, Target)> = Vec::new();
    for root in ["rdex/src/lib.rs", "rdex/src/main.rs"] {
        if files.contains_key(root) {
            roots.push((root.into(), "rdex/src".into(), Target::Lib));
        }
    }
    for path in files.keys() {
        let Some(rest) = path.strip_prefix("rdex/tests/") else {
            continue;
        };
        let parts: Vec<&str> = rest.split('/').collect();
        match parts.as_slice() {
            [file] => {
                if let Some(stem) = file.strip_suffix(".rs") {
                    roots.push((path.clone(), "rdex/tests".into(), Target::Test(stem.into())));
                }
            }
            [dir, "main.rs"] => roots.push((
                path.clone(),
                format!("rdex/tests/{dir}"),
                Target::Test((*dir).into()),
            )),
            _ => {}
        }
    }
    let mut reached: BTreeSet<String> = BTreeSet::new();
    let mut stack: Vec<(String, String, Target, Vec<Pred>)> = roots
        .into_iter()
        .map(|(file, dir, target)| (file, dir, target, Vec::new()))
        .collect();
    let mut seen: BTreeSet<(String, Target, String)> = BTreeSet::new();
    while let Some((file, dir, target, chain)) = stack.pop() {
        if !seen.insert((file.clone(), target.clone(), format!("{chain:?}"))) {
            continue;
        }
        reached.insert(file.clone());
        let scan = &scans[file.as_str()];
        let kinds: Vec<SiteKind> = scan.sites.iter().map(|(a, ..)| site_kind(a)).collect();
        let gates_over = |at: usize, except: Option<usize>| -> Vec<Pred> {
            scan.sites
                .iter()
                .zip(&kinds)
                .enumerate()
                .filter(|(i, ((attr, span, ..), _))| {
                    Some(*i) != except
                        && attr.path == "cfg"
                        && span.0 <= at
                        && at < span.1
                        && attr.at != at
                })
                .filter_map(|(_, (_, kind))| match kind {
                    SiteKind::Gate(pred) => Some(pred.clone()),
                    _ => None,
                })
                .collect()
        };
        for (index, ((attr, _, item, has_test), kind)) in scan.sites.iter().zip(&kinds).enumerate()
        {
            let mut site_chain = chain.clone();
            site_chain.extend(gates_over(attr.at, Some(index)));
            let written = format!(
                "#{}[{}({})]",
                if attr.inner { "!" } else { "" },
                attr.path,
                attr.args
            );
            result.sites.push(Site {
                file: file.clone(),
                line: scan.line_of(attr.at),
                text: written.split_whitespace().collect::<Vec<_>>().join(" "),
                kind: kind.clone(),
                item: item.clone(),
                has_test_attr: *has_test,
                target: target.clone(),
                chain: site_chain,
            });
        }
        for decl in scan.mods.iter().filter(|m| m.external) {
            let mut mod_chain = chain.clone();
            mod_chain.extend(gates_over(decl.at, None));
            let segments: Vec<&str> = {
                let mut enclosing: Vec<&ModDecl> = scan
                    .mods
                    .iter()
                    .filter(|m| !m.external && m.span.0 < decl.at && decl.at < m.span.1)
                    .collect();
                enclosing.sort_by_key(|m| m.span.0);
                enclosing.iter().map(|m| m.name.as_str()).collect()
            };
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
            let Some(child) = candidates.iter().find(|c| files.contains_key(*c)) else {
                let under = |c: &String| c.starts_with("rdex/src/") || c.starts_with("rdex/tests/");
                if by_path && !candidates.iter().any(under) {
                    result.outside.extend(candidates);
                } else {
                    result.errors.push(format!(
                        "{file}:{}: `mod {};` has no file among {candidates:?}",
                        scan.line_of(decl.at),
                        decl.name
                    ));
                }
                continue;
            };
            let child_dir = if by_path || child.ends_with("/mod.rs") {
                parent(child)
            } else {
                child.trim_end_matches(".rs").to_string()
            };
            stack.push((child.clone(), child_dir, target.clone(), mod_chain));
        }
    }
    result.unreached = files
        .keys()
        .filter(|f| !reached.contains(*f))
        .cloned()
        .collect();
    result.sites.sort_by(|a, b| {
        (&a.file, a.line, &a.target, &a.text).cmp(&(&b.file, b.line, &b.target, &b.text))
    });
    result
}

/// Every `.rs` file under `rdex/src` and `rdex/tests`, read as text whatever
/// bytes it holds.
fn files_on_disk() -> BTreeMap<String, String> {
    let root = workspace_root();
    let mut out = BTreeMap::new();
    let mut pending = vec![root.join("rdex/src"), root.join("rdex/tests")];
    while let Some(dir) = pending.pop() {
        let entries = std::fs::read_dir(&dir)
            .unwrap_or_else(|error| panic!("reading {}: {error}", dir.display()));
        for entry in entries {
            let path = entry.expect("a directory entry").path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let bytes = std::fs::read(&path)
                    .unwrap_or_else(|error| panic!("reading {}: {error}", path.display()));
                let relative = path
                    .strip_prefix(&root)
                    .expect("under the workspace")
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(relative, String::from_utf8_lossy(&bytes).into_owned());
            }
        }
    }
    out
}

// -------------------------------------------------------------------- judge

/// A site's verdict in one target.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Verdict {
    DocOnly,
    Portability {
        test: bool,
    },
    /// Inside a portability arm (its chain is false on the host).
    InsideArm,
    Ignored,
    OffGate,
    Enabled {
        by: String,
        test: bool,
        feature_dependent: bool,
    },
    UnrunAllowed,
    Refused(String),
}

/// `(file, item, reason)`: [`UNRUN_CFG_ALLOWED`], or a test's own list.
type Allowed<'a> = &'a [(&'a str, &'a str, &'a str)];

fn judge(site: &Site, configs: &[Config], manifest: &Manifest, allowed: Allowed<'_>) -> Verdict {
    let own = match &site.kind {
        SiteKind::Gate(pred) => pred,
        SiteKind::Ignored => return Verdict::Ignored,
        SiteKind::OffGate {
            names_command: true,
        } => return Verdict::OffGate,
        SiteKind::OffGate {
            names_command: false,
        } => {
            return Verdict::Refused(
                "an off-gate test must name the cargo command that runs it in its ignore reason"
                    .into(),
            );
        }
        SiteKind::Unreadable(why) => return Verdict::Refused(why.clone()),
    };
    if *own == Pred::Host("doc".into(), None) {
        return Verdict::DocOnly;
    }
    if negates_oracle(own, false) {
        return Verdict::Refused(
            "cfg(not(feature = \"oracle\")): the gate builds oracle on, so this code is never built where it is tested (R21 design §2.7)".into(),
        );
    }
    let mut chain = site.chain.clone();
    chain.push(own.clone());
    let effective = Pred::All(chain);
    let in_tests = matches!(site.target, Target::Test(_));
    if !satisfiable(&effective, &[false, true]) {
        if !satisfiable(own, &[false, true]) {
            return Verdict::Portability {
                test: in_tests
                    || site.has_test_attr
                    || !satisfiable(&Pred::All(site.chain.clone()), &[false]),
            };
        }
        return Verdict::InsideArm;
    }
    let needs_test = !satisfiable(&effective, &[false]);
    let test_code = in_tests || site.has_test_attr || needs_test;
    let mut atoms = BTreeSet::new();
    feature_atoms(&effective, &mut atoms);
    let feature_dependent = !atoms.is_empty();
    let required: Vec<String> = match &site.target {
        Target::Test(name) => manifest
            .test_required
            .get(name)
            .cloned()
            .unwrap_or_default(),
        Target::Lib => Vec::new(),
    };
    let enabled_by = configs.iter().find(|config| {
        if test_code {
            config.runs
                && config.runs_target(&site.target)
                && (!site.has_test_attr || config.filter_admits(&site.item))
                && required.iter().all(|f| config.features.contains(f))
                && eval(&effective, &config.features, true)
        } else {
            eval(&effective, &config.features, false)
        }
    });
    if let Some(config) = enabled_by {
        return Verdict::Enabled {
            by: config.label.clone(),
            test: test_code,
            feature_dependent,
        };
    }
    if allowed
        .iter()
        .any(|(file, item, _)| *file == site.file && *item == site.item)
    {
        return Verdict::UnrunAllowed;
    }
    Verdict::Refused(if test_code {
        format!(
            "test code that no gate configuration runs: no `cargo test` command of the gate runs {} with this predicate true{}",
            match &site.target {
                Target::Lib => "the lib's unit tests".to_string(),
                Target::Test(name) => format!("test target `{name}`"),
            },
            if site.has_test_attr {
                " and a filter that admits it"
            } else {
                ""
            }
        )
    } else {
        "production code that no gate configuration compiles".into()
    })
}

/// Every `[[test]]` whose `required-features` no running configuration has.
fn unmet_required_features(configs: &[Config], manifest: &Manifest) -> Vec<String> {
    manifest
        .test_required
        .iter()
        .filter(|(name, required)| {
            !configs.iter().any(|c| {
                c.runs
                    && c.runs_target(&Target::Test((*name).clone()))
                    && required.iter().all(|f| c.features.contains(f))
            })
        })
        .map(|(name, required)| {
            format!(
                "[[test]] `{name}` requires {required:?}, and no `cargo test` command of the gate runs it with them: cargo skips it silently"
            )
        })
        .collect()
}

/// Distinct sites, as `(file, line)`.
type SiteKeys = BTreeSet<(String, usize)>;

/// The guard's findings over a walk and a gate.
#[derive(Debug, Default)]
struct Judgement {
    /// `file:line [target] verdict text item`, one per site and target.
    listing: Vec<String>,
    refused: Vec<String>,
    /// Distinct sites, `(production, test)`.
    portability: (SiteKeys, SiteKeys),
    doc_only: SiteKeys,
    unrun_used: BTreeSet<(String, String)>,
    counts: BTreeMap<String, usize>,
}

fn judge_all(
    walk: &Walk,
    configs: &[Config],
    manifest: &Manifest,
    allowed: Allowed<'_>,
) -> Judgement {
    let mut out = Judgement::default();
    for site in &walk.sites {
        let verdict = judge(site, configs, manifest, allowed);
        let target = match &site.target {
            Target::Lib => "lib".to_string(),
            Target::Test(name) => format!("test {name}"),
        };
        let key = (site.file.clone(), site.line);
        let word = match &verdict {
            Verdict::DocOnly => {
                out.doc_only.insert(key);
                "documentation-only".to_string()
            }
            Verdict::Portability { test: false } => {
                out.portability.0.insert(key);
                "portability arm, production".to_string()
            }
            Verdict::Portability { test: true } => {
                out.portability.1.insert(key);
                "portability arm, test".to_string()
            }
            Verdict::InsideArm => "inside a portability arm".to_string(),
            Verdict::Ignored => "cfg_attr, ignored".to_string(),
            Verdict::OffGate => "cfg_attr, off-gate test admitted".to_string(),
            Verdict::Enabled {
                by,
                test,
                feature_dependent,
            } => format!(
                "{}{}, enabled by `{by}`",
                if *feature_dependent {
                    "feature-dependent "
                } else {
                    "host-enabled "
                },
                if *test { "test" } else { "production" }
            ),
            Verdict::UnrunAllowed => {
                out.unrun_used
                    .insert((site.file.clone(), site.item.clone()));
                "not run by any configuration, UNRUN_CFG_ALLOWED".to_string()
            }
            Verdict::Refused(why) => {
                out.refused.push(format!(
                    "{}:{} [{target}] {} on `{}`: {why}",
                    site.file, site.line, site.text, site.item
                ));
                "REFUSED".to_string()
            }
        };
        let bucket = word
            .split(", enabled by")
            .next()
            .unwrap_or(&word)
            .to_string();
        *out.counts.entry(bucket).or_default() += 1;
        out.listing.push(format!(
            "{}:{} [{target}] {word}: {} on `{}`",
            site.file, site.line, site.text, site.item
        ));
    }
    out.refused
        .extend(unmet_required_features(configs, manifest));
    for (file, item, _) in allowed {
        if !out
            .unrun_used
            .contains(&(file.to_string(), item.to_string()))
        {
            out.refused.push(format!(
                "UNRUN_CFG_ALLOWED names `{item}` in {file}, which is no refused site: remove the line"
            ));
        }
    }
    for error in &walk.errors {
        out.refused.push(error.clone());
    }
    out
}

// -------------------------------------------------------------------- tests

/// The rule on the real tree: every site in rdex is built by the gate, and
/// run where it is a test. With `--nocapture` it prints every site's verdict.
#[test]
fn every_feature_gated_item_is_built_by_the_gate() {
    let manifest = manifest_on_disk();
    let configs = configs_of(&commands_of(GATE), &manifest).unwrap_or_else(|why| panic!("{why}"));
    let files = files_on_disk();
    let walk = walk(&files);
    let judgement = judge_all(&walk, &configs, &manifest, UNRUN_CFG_ALLOWED);
    for config in &configs {
        println!(
            "configuration `{}`: {} features {:?}, lib tests {}, test targets {:?}, filters {:?}",
            config.label,
            if config.runs { "runs" } else { "lints" },
            config.features,
            config.lib_test,
            config.tests,
            config.filters
        );
    }
    for line in &judgement.listing {
        println!("{line}");
    }
    println!(
        "{} files read, {} reached from a crate root; {} site-target pairs; {:?}; outside the walked directories: {:?}",
        walk.files_read,
        walk.files_read - walk.unreached.len(),
        walk.sites.len(),
        judgement.counts,
        walk.outside
    );
    assert!(
        walk.files_read >= FILES_READ_FLOOR,
        "only {} .rs files were read under rdex/src and rdex/tests, below the floor of {FILES_READ_FLOOR}: the walk lost a directory",
        walk.files_read
    );
    let listed: BTreeSet<&str> = NOT_A_MODULE.iter().map(|(f, _)| *f).collect();
    let unreached: BTreeSet<&str> = walk.unreached.iter().map(String::as_str).collect();
    assert_eq!(
        unreached, listed,
        "the files no crate root reaches differ from NOT_A_MODULE: a file the module walk does not reach has no target, so its gates are not judged"
    );
    assert!(
        judgement.refused.is_empty(),
        "{} cfg site(s) are not built, or not run, by any configuration of the gate:\n{}",
        judgement.refused.len(),
        judgement.refused.join("\n")
    );
    assert_eq!(
        (judgement.portability.0.len(), judgement.portability.1.len()),
        PORTABILITY_ARMS,
        "the portability arms (production, test) moved: a new arm is a reviewed change to PORTABILITY_ARMS. Production: {:?}\nTest: {:?}",
        judgement.portability.0,
        judgement.portability.1
    );
    assert_eq!(
        judgement.doc_only.len(),
        DOC_ONLY_ARMS,
        "the documentation-only cfg(doc) sites moved: {:?}",
        judgement.doc_only
    );
    // R3-5: the file `grep` reads as binary is read, and its arm is found.
    assert!(
        judgement
            .portability
            .1
            .contains(&("rdex/tests/loader_parity_oracle.rs".to_string(), 107)),
        "tests/loader_parity_oracle.rs:107 was not found as a portability arm"
    );
}

/// The `api` step's `cargo semver-checks` builds each crate with every
/// feature except those its heuristic leaves out (`unstable`, `nightly`,
/// `bench`, `no_std`, and names starting `_`, `unstable_` or `unstable-`;
/// its `--help`, 0.50.0). Measured on 2026-10-23 (task R21 S0): the
/// manifest it generated for this tree's rdex enabled `cli`, `default`,
/// `oracle`, `parallel`, `pdb-symbols` and `serde`. So `function_probe`
/// is held to the baseline without a `--features` of its own, as long as no
/// rdex feature takes a name the heuristic leaves out.
#[test]
fn every_rdex_feature_is_one_semver_checks_builds_by_default() {
    let manifest = manifest_on_disk();
    assert!(manifest.features.contains_key("oracle"));
    let left_out: Vec<&String> = manifest
        .features
        .keys()
        .filter(|name| {
            matches!(name.as_str(), "unstable" | "nightly" | "bench" | "no_std")
                || name.starts_with('_')
                || name.starts_with("unstable_")
                || name.starts_with("unstable-")
        })
        .collect();
    assert!(
        left_out.is_empty(),
        "rdex features {left_out:?} are left out by cargo-semver-checks' default feature heuristic, so the gate's api step would not see the API they gate: rename them, or give the api step a --features for rdex"
    );
}

/// The gate's own shape as the guard reads it, so a change to `GATE` that
/// changes what is built shows here by configuration.
#[test]
fn the_configurations_are_read_from_the_gate() {
    let manifest = manifest_on_disk();
    let configs = configs_of(&commands_of(GATE), &manifest).unwrap();
    let labels: Vec<&str> = configs.iter().map(|c| c.label.as_str()).collect();
    assert_eq!(
        labels,
        vec![
            "clippy",
            "clippy-no-pdb",
            "clippy-no-pdb then 0",
            "clippy-no-pdb then 1",
            "clippy-no-pdb then 2",
            "test"
        ]
    );
    let by = |label: &str| configs.iter().find(|c| c.label == label).unwrap();
    assert!(by("test").features.contains("oracle"));
    assert!(by("test").runs && by("test").lib_test && by("test").tests == Tests::All);
    assert!(by("clippy").features.contains("oracle") && !by("clippy").runs);
    for label in [
        "clippy-no-pdb",
        "clippy-no-pdb then 0",
        "clippy-no-pdb then 1",
        "clippy-no-pdb then 2",
    ] {
        let features: Vec<&str> = by(label).features.iter().map(String::as_str).collect();
        assert_eq!(features, vec!["serde"], "{label}");
    }
    assert!(!by("clippy-no-pdb then 0").lib_test);
    assert!(by("clippy-no-pdb then 1").lib_test);
    // Task GATE-UNRUN-TESTS: the serde-shape `--example funcpeval` run builds
    // the lib, not its tests, and no test target.
    let example = by("clippy-no-pdb then 2");
    assert!(example.runs && !example.lib_test && example.tests == Tests::Nothing);
}

mod rules {
    use super::*;

    fn files(list: &[(&str, &str)]) -> BTreeMap<String, String> {
        list.iter()
            .map(|(p, t)| (p.to_string(), t.to_string()))
            .collect()
    }

    fn manifest() -> Manifest {
        parse_manifest(
            "[features]\ndefault = [\"pdb-symbols\"]\npdb-symbols = []\nserde = [\"serde/derive\"]\noracle = []\n",
            &[],
        )
        .unwrap()
    }

    /// The real gate's shape in miniature: a workspace lint and run with
    /// `oracle`, and the publishable shape running one named test target.
    fn commands() -> Vec<(String, Vec<String>)> {
        let line = |label: &str, args: &str| {
            (
                label.to_string(),
                args.split(' ').map(str::to_string).collect::<Vec<_>>(),
            )
        };
        vec![
            line(
                "clippy",
                "clippy --workspace --all-targets --features rdex/oracle -- -D warnings",
            ),
            line(
                "no-pdb",
                "clippy -p rdex --no-default-features --features serde --all-targets -- -D warnings",
            ),
            line(
                "no-pdb then 0",
                "test -p rdex --no-default-features --features serde --test named",
            ),
            line(
                "test",
                "test --workspace --features rdex/oracle --no-fail-fast",
            ),
        ]
    }

    fn refused(list: &[(&str, &str)], commands: &[(String, Vec<String>)]) -> Vec<String> {
        let manifest = manifest();
        let configs = configs_of(commands, &manifest).unwrap();
        judge_all(&walk(&files(list)), &configs, &manifest, &[]).refused
    }

    const LIB_WITH_PROBE: &str = "#[cfg(feature = \"oracle\")]\npub mod probe;\n";
    const PROBE: &str = "pub struct P;\n#[cfg(test)]\nmod tests {\n #[test]\n fn runs() {}\n}\n";

    #[test]
    fn in_tree_x86_shadow_requires_a_running_lib_test_configuration() {
        let tree = [(
            "rdex/src/lib.rs",
            "#[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]\n#[test]\nfn shadow() {}\n",
        )];
        assert_eq!(refused(&tree, &commands()), Vec::<String>::new());
        let mut without_run = commands();
        without_run.pop();
        let red = refused(&tree, &without_run);
        assert_eq!(red.len(), 1, "{red:?}");
        assert!(red[0].contains("no `cargo test` command"), "{red:?}");
    }

    #[test]
    fn predicates_parse_at_any_depth_and_unknown_atoms_are_refused_by_name() {
        assert_eq!(
            parse_pred("not(all(windows, any(feature = \"a\", target_arch = \"x86\")))").unwrap(),
            Pred::Not(Box::new(Pred::All(vec![
                Pred::Host("windows".into(), None),
                Pred::Any(vec![
                    Pred::Feature("a".into()),
                    Pred::Host("target_arch".into(), Some("x86".into())),
                ]),
            ])))
        );
        let why = parse_pred("all(windows, target_vendor = \"pc\")").unwrap_err();
        assert!(why.contains("target_vendor = \"pc\""), "{why}");
        assert!(parse_pred("target_feature = \"unreviewed\"").is_err());
        assert!(parse_pred("not(a, b)").is_err());
        assert!(parse_pred("all(windows").is_err());
    }

    #[test]
    fn host_atoms_take_the_gate_hosts_values() {
        let none = BTreeSet::new();
        for (text, expected) in [
            ("windows", true),
            ("unix", false),
            ("target_arch = \"x86_64\"", true),
            ("target_arch = \"x86\"", false),
            ("target_pointer_width = \"32\"", false),
            ("target_feature = \"sse2\"", true),
            ("debug_assertions", true),
            ("doc", false),
            ("not(all(windows, target_arch = \"x86_64\"))", false),
        ] {
            assert_eq!(
                eval(&parse_pred(text).unwrap(), &none, false),
                expected,
                "{text}"
            );
        }
    }

    /// The S0 exit: the lib unit tests of an `oracle` module are refused
    /// once the test step stops turning the feature on, and the clippy step
    /// alone (a lint) does not satisfy them.
    #[test]
    fn an_oracle_gated_test_is_red_when_the_test_step_loses_the_feature() {
        let tree = [
            ("rdex/src/lib.rs", LIB_WITH_PROBE),
            ("rdex/src/probe.rs", PROBE),
        ];
        assert_eq!(refused(&tree, &commands()), Vec::<String>::new());
        let mut without = commands();
        without[3]
            .1
            .retain(|a| a != "--features" && a != "rdex/oracle");
        let red = refused(&tree, &without);
        assert_eq!(red.len(), 1, "{red:?}");
        assert!(red[0].starts_with("rdex/src/probe.rs:2 [lib]"), "{red:?}");
        assert!(red[0].contains("no `cargo test` command"), "{red:?}");
    }

    /// The `mod` gate is carried into the module's file: the same file under
    /// an ungated `mod` is green without the feature.
    #[test]
    fn a_mod_declarations_gate_is_carried_into_its_file() {
        let tree = [
            (
                "rdex/src/lib.rs",
                "#[cfg(feature = \"oracle\")]\nmod a;\nmod b;\n",
            ),
            ("rdex/src/a.rs", "#[cfg(test)]\nmod t {}\n"),
            ("rdex/src/b.rs", "#[cfg(test)]\nmod t {}\n"),
        ];
        let mut without = commands();
        without[3]
            .1
            .retain(|a| a != "--features" && a != "rdex/oracle");
        let red = refused(&tree, &without);
        assert_eq!(red.len(), 1, "{red:?}");
        assert!(red[0].starts_with("rdex/src/a.rs:1 [lib]"), "{red:?}");
        // A `#[path]` module and a module inside an inline one are found.
        let tree = [
            (
                "rdex/src/lib.rs",
                "#[cfg(feature = \"oracle\")]\nmod outer {\n mod inner;\n}\n#[path = \"../tests/x/mod.rs\"]\n#[cfg(feature = \"oracle\")]\nmod x;\n",
            ),
            ("rdex/src/outer/inner.rs", "#[cfg(test)]\nmod t {}\n"),
            ("rdex/tests/x/mod.rs", "#[cfg(test)]\nmod t {}\n"),
        ];
        let red = refused(&tree, &without);
        assert_eq!(red.len(), 2, "{red:?}");
        let tree_walk = walk(&files(&tree));
        assert!(
            tree_walk.unreached.is_empty() && tree_walk.errors.is_empty(),
            "{tree_walk:?}"
        );
    }

    /// A `serde` test item in a test file the publishable shape's run does
    /// not name is refused, and naming the file clears it.
    #[test]
    fn a_serde_test_in_a_file_the_then_command_does_not_name_is_red() {
        let item = "#[cfg(feature = \"serde\")]\n#[test]\nfn round_trip() {}\n";
        let named = [("rdex/tests/named.rs", item)];
        assert_eq!(refused(&named, &commands()), Vec::<String>::new());
        let other = [("rdex/tests/other.rs", item)];
        let red = refused(&other, &commands());
        assert_eq!(red.len(), 1, "{red:?}");
        assert!(red[0].contains("test target `other`"), "{red:?}");
        let mut more = commands();
        more[2]
            .1
            .extend(["--test".to_string(), "other".to_string()]);
        assert_eq!(refused(&other, &more), Vec::<String>::new());
    }

    /// A filtered run admits only the tests its filters name.
    #[test]
    fn a_filtered_run_admits_only_the_tests_it_names() {
        let item = "#[cfg(test)]\nmod t {\n #[cfg(feature = \"serde\")]\n #[test]\n fn serde_leg() {}\n}\n";
        let tree = [("rdex/src/lib.rs", item)];
        assert_eq!(refused(&tree, &commands()).len(), 1);
        let mut filtered = commands();
        let line = "test -p rdex --no-default-features --features serde --lib -- other_leg";
        filtered.push((
            "no-pdb then 1".into(),
            line.split(' ').map(str::to_string).collect(),
        ));
        assert_eq!(refused(&tree, &filtered).len(), 1);
        let line = "test -p rdex --no-default-features --features serde --lib -- serde_leg";
        filtered[4].1 = line.split(' ').map(str::to_string).collect();
        assert_eq!(refused(&tree, &filtered), Vec::<String>::new());
    }

    #[test]
    fn not_oracle_is_refused_outright_even_where_it_is_built() {
        let tree = [(
            "rdex/src/lib.rs",
            "#[cfg(not(feature = \"oracle\"))]\nfn a() {}\n#[cfg(any(windows, not(not(feature = \"oracle\"))))]\nfn b() {}\n",
        )];
        let red = refused(&tree, &commands());
        assert_eq!(red.len(), 1, "{red:?}");
        assert!(
            red[0].contains("fn a") && red[0].contains("never built where it is tested"),
            "{red:?}"
        );
    }

    /// Portability arms and `cfg(doc)` are classified, not refused, and the
    /// sites inside an arm are not counted again; a feature-off counterpart
    /// is refused until it is argued.
    #[test]
    fn arms_are_counted_and_unrun_feature_off_code_needs_an_argued_line() {
        let tree = [
            (
                "rdex/src/lib.rs",
                "#[cfg(not(windows))]\nmod arm {\n #[cfg(test)]\n fn inside() {}\n}\n#[cfg(doc)]\nuse x;\n#[cfg(all(test, windows))]\nmod t {}\n",
            ),
            (
                "rdex/tests/t.rs",
                "#[cfg(not(all(windows, target_arch = \"x86_64\")))]\n#[test]\nfn skip() {}\n#[cfg(not(feature = \"pdb-symbols\"))]\nfn unrun() {}\n",
            ),
        ];
        let manifest = manifest();
        let configs = configs_of(&commands(), &manifest).unwrap();
        let walked = walk(&files(&tree));
        let judgement = judge_all(&walked, &configs, &manifest, &[]);
        assert_eq!(
            (judgement.portability.0.len(), judgement.portability.1.len()),
            (1, 1)
        );
        assert_eq!(judgement.doc_only.len(), 1);
        assert_eq!(judgement.counts.get("inside a portability arm"), Some(&1));
        assert_eq!(judgement.refused.len(), 1, "{:?}", judgement.refused);
        assert!(
            judgement.refused[0].starts_with("rdex/tests/t.rs:4"),
            "{:?}",
            judgement.refused
        );
        let argued = [("rdex/tests/t.rs", "fn unrun", "says the feature is off")];
        let judgement = judge_all(&walked, &configs, &manifest, &argued);
        assert_eq!(judgement.refused, Vec::<String>::new());
        let stale = [("rdex/tests/t.rs", "fn gone", "a site that is not there")];
        let judgement = judge_all(&walked, &configs, &manifest, &stale);
        assert_eq!(judgement.refused.len(), 2, "{:?}", judgement.refused);
        assert!(
            judgement.refused[1].contains("`fn gone`")
                && judgement.refused[1].contains("remove the line"),
            "{:?}",
            judgement.refused
        );
    }

    #[test]
    fn cfg_attr_is_ignored_for_lints_and_derives_and_judged_otherwise() {
        let tree = [(
            "rdex/tests/t.rs",
            "#[cfg_attr(feature = \"serde\", derive(serde::Serialize))]\nstruct A;\n#[cfg_attr(\n not(test),\n expect(dead_code, reason = \"x\")\n)]\nfn b() {}\n#[cfg_attr(debug_assertions, ignore = \"run it: cargo test --release\")]\n#[test]\nfn c() {}\n#[cfg_attr(debug_assertions, ignore = \"slow\")]\n#[test]\nfn d() {}\n#[cfg_attr(feature = \"serde\", test)]\nfn e() {}\n",
        )];
        let red = refused(&tree, &commands());
        assert_eq!(red.len(), 2, "{red:?}");
        assert!(
            red[0].contains("fn d") && red[0].contains("cargo command"),
            "{red:?}"
        );
        assert!(
            red[1].contains("fn e") && red[1].contains("test target `t`"),
            "{red:?}"
        );
    }

    #[test]
    fn unmet_required_features_and_unknown_flags_are_refused() {
        let manifest = parse_manifest(
            "[features]\ndefault = []\nx = []\n\n[[test]]\nname = \"needs_x\"\nrequired-features = [\"x\"]\n",
            &[],
        )
        .unwrap();
        let configs = configs_of(&commands(), &manifest).unwrap();
        let red = unmet_required_features(&configs, &manifest);
        assert_eq!(red.len(), 1, "{red:?}");
        assert!(red[0].contains("needs_x"), "{red:?}");
        let mut flagged = commands();
        flagged[3].1.push("--target".into());
        flagged[3].1.push("i686-pc-windows-msvc".into());
        let why = configs_of(&flagged, &manifest).unwrap_err();
        assert!(why.contains("`--target`"), "{why}");
    }

    /// Another member's dependency on rdex turns its features on in a
    /// `--workspace` build (resolver 2), and only there.
    #[test]
    fn a_members_dependency_on_rdex_unifies_its_features_into_workspace_builds() {
        let rdex = "[features]\ndefault = [\"pdb-symbols\"]\npdb-symbols = []\nserde = []\n";
        let tui = "[dependencies]\nrdex = { version = \"0.1.0\", path = \"../rdex\", default-features = false, features = [\"serde\"] }\n";
        let manifest = parse_manifest(rdex, &[("tui", tui)]).unwrap();
        let mut lines = commands();
        lines.push((
            "alone".into(),
            vec!["check".into(), "-p".into(), "rdex".into()],
        ));
        let configs = configs_of(&lines, &manifest).unwrap();
        assert!(configs[3].features.contains("serde"), "{:?}", configs[3]);
        let alone: Vec<&str> = configs[4].features.iter().map(String::as_str).collect();
        assert_eq!(alone, vec!["pdb-symbols"], "{:?}", configs[4]);
        let table = "[dependencies.rdex]\npath = \"../rdex\"\n";
        assert!(parse_manifest(rdex, &[("m", table)]).is_err());
    }

    /// Every file is counted, and a file no root reaches is reported.
    #[test]
    fn unreached_files_and_missing_module_files_are_reported() {
        let tree = [
            ("rdex/src/lib.rs", "mod gone;\n"),
            ("rdex/src/orphan.rs", "#[cfg(test)]\nmod t {}\n"),
        ];
        let walked = walk(&files(&tree));
        assert_eq!(walked.files_read, 2);
        assert_eq!(walked.unreached, vec!["rdex/src/orphan.rs".to_string()]);
        assert_eq!(walked.errors.len(), 1, "{:?}", walked.errors);
        assert!(
            walked.errors[0].contains("mod gone;"),
            "{:?}",
            walked.errors
        );
    }

    /// A predicate inside a string or a comment is no site.
    #[test]
    fn a_cfg_in_a_comment_or_a_string_is_not_a_site() {
        let tree = [(
            "rdex/src/lib.rs",
            "// #[cfg(feature = \"nothing\")]\nconst A: &str = \"#[cfg(feature = \\\"nothing\\\")]\";\n/// `#[cfg(not(feature = \"oracle\"))]`\nfn b() {}\n",
        )];
        let walked = walk(&files(&tree));
        assert!(walked.sites.is_empty(), "{:?}", walked.sites);
    }
}
