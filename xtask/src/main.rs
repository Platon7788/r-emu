//! Workspace maintenance tasks, run as `cargo xtask <task>`.
//!
//! # Why this exists
//!
//! Every green result this project has ever reported rested on someone
//! remembering to type three commands in the right order. `cargo xtask gate`
//! is that memory, written down and executable: it runs the formatter check,
//! then clippy as a hard error, then the whole test suite with the differential
//! oracle's skip turned into a failure — and it stops at the first step that
//! fails, naming it, with a non-zero exit code.
//!
//! # Why a Rust binary and not a shell script
//!
//! This repo is developed on Windows from both PowerShell and Git Bash, and the
//! gate is invoked from a `pre-push` hook, which Git runs under its own bundled
//! `sh`. A script would have to be written for whichever of those three it
//! expected. A binary is the same program in all of them, and — the part that
//! actually mattered here — the decisions it makes can be unit-tested, which is
//! why the step list and the host pre-flight below are pure data and pure
//! functions with tests underneath them rather than a sequence of statements.
//!
//! # Why the pre-flight refuses to run on the wrong host
//!
//! `remu64/tests/differential/` is this project's defining asset, and it is
//! `#![cfg(all(windows, target_arch = "x86_64"))]` with a further `host_has_avx()`
//! check inside. On a host that fails any of those three, it does not report a
//! problem — it reports `ok`, having compared nothing. That is the exact failure
//! `REMU64_REQUIRE_AVX=1` was introduced to prevent, and a gate that can pass
//! without the oracle having run is not a gate. So the pre-flight makes the
//! host's capability an explicit, loud precondition instead of a silent
//! subtraction from coverage.

#![forbid(unsafe_code)]

mod bench;
mod coverage;
mod facts;
mod funcpeval;
mod fuzz;
mod gate;
mod guards;
mod mutants;
mod test_support;
mod util;

use crate::bench::run_bench;
use crate::coverage::run_coverage;
use crate::funcpeval::run_funcpeval;
use crate::fuzz::run_fuzz;
use crate::gate::run_gate;
use crate::mutants::run_mutants;
use std::process::ExitCode;

fn usage() {
    eprintln!(
        "usage: cargo xtask <task> [args...]\n\
         \n\
         tasks:\n\
         \x20 gate      fmt --check, clippy -D warnings, then the suite with \
         REMU64_REQUIRE_AVX=1;\n\
         \x20           stops at the first failure and exits non-zero\n\
         \x20 coverage  measure instruction coverage against real shipped binaries.\n\
         \x20           With no arguments, runs the checked-in reference sample in\n\
         \x20           remu64-coverage/samples/; further arguments are forwarded:\n\
         \x20             cargo xtask coverage C:/Windows/System32/ntdll.dll\n\
         \x20             cargo xtask coverage @some/other.list\n\
         \x20           Deliberately NOT part of `gate`: it reads ~100 files from\n\
         \x20           outside the repository that exist only on a Windows host,\n\
         \x20           so it is a command someone runs, not a cost every push pays.\n\
         \x20 funcpeval measure rdex's function-start precision and recall against a\n\
         \x20           corpus whose ground truth came from PDBs. Precision and recall\n\
         \x20           are separate numbers and coverage-per-mille is recall, not\n\
         \x20           precision. Arguments are forwarded:\n\
         \x20             cargo xtask funcpeval --corpus D:/funcpeval\n\
         \x20             cargo xtask funcpeval --corpus D:/funcpeval --only x86-64\n\
         \x20           Deliberately NOT part of `gate`: the corpus is gigabytes of\n\
         \x20           binaries that are not in this repository, one half of it is\n\
         \x20           malware, and the record it produces is dated rather than\n\
         \x20           compared. See rdex/tests/funcpeval.recorded.\n\
         \x20 mutants   run cargo-mutants over the written-down scope and check the\n\
         \x20           result against remu64/tests/mutants.recorded. A survivor the\n\
         \x20           record does not name fails the command, naming it.\n\
         \x20             cargo xtask mutants              every file in the scope\n\
         \x20             cargo xtask mutants evex         one file, by slug or path\n\
         \x20             cargo xtask mutants --recheck    re-compare the last run's\n\
         \x20                                              output without re-running it\n\
         \x20           A file the record accounts for with a `not-measured:` line\n\
         \x20           can be named too: a full run of it is how a sweep is started,\n\
         \x20           and --recheck of it answers with the recorded reason it has\n\
         \x20           not been measured instead of erroring.\n\
         \x20             cargo xtask mutants control_flow   start its sweep\n\
         \x20             cargo xtask mutants --recheck engine.rs\n\
         \x20           Deliberately NOT part of `gate`: one mutant costs a rebuild\n\
         \x20           plus the whole suite, so a full run is tens of minutes to\n\
         \x20           hours. It is a periodic step with its scope written down.\n\
         \x20 bench     measure the interpreter's per-instruction cost and check the\n\
         \x20           dimensionless ratios against remu64/benches/perf.recorded.\n\
         \x20           A ratio outside its recorded band is measured a second\n\
         \x20           time, and fails only if it moves again: a transient is not\n\
         \x20           reproduced and a regression is.\n\
         \x20             cargo xtask bench            nine passes, ~20 s\n\
         \x20             cargo xtask bench --quick    three passes; a smoke test of\n\
         \x20                                          the harness, not a result\n\
         \x20           Deliberately NOT part of `gate`: it wants the machine idle\n\
         \x20           and its result is a number, not a pass/fail about the tree.\n\
         \x20           For exploring a change by hand, criterion is next door:\n\
         \x20             cargo bench -p remu64 --bench engine\n\
         \x20 fuzz      run one of rdex's fuzz targets (rdex/fuzz/, cargo-fuzz on\n\
         \x20           nightly) for a stated time, 4 workers unless --jobs says\n\
         \x20           otherwise:\n\
         \x20             cargo xtask fuzz clr_metadata --time 3600\n\
         \x20             cargo xtask fuzz pointer_tables --time 3600 --jobs 2\n\
         \x20           The corpus and the findings stay under target/fuzz/<target>/.\n\
         \x20           A finding is committed under rdex/tests/fuzz_regressions/.\n\
         \x20           Deliberately NOT part of `gate`: fuzzing is open-ended. The\n\
         \x20           gate replays the committed findings (tests/fuzz_regressions.rs).\n\
         \n\
         The pre-push hook in .githooks/ runs `cargo xtask gate`. Enable it with:\n\
         \x20 git config core.hooksPath .githooks"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("gate") if args.len() == 1 => run_gate(),
        Some("gate") => {
            eprintln!("xtask: `gate` takes no arguments, got {:?}", &args[1..]);
            ExitCode::from(2)
        }
        // Unlike `gate`, this one forwards whatever follows: a path, a `@list`,
        // or nothing at all for the checked-in reference sample.
        Some("coverage") => run_coverage(&args[1..]),
        // Forwards `--corpus <dir>`, `--only <substring>` and `--quiet`; the
        // corpus is not in this repository and never will be.
        Some("funcpeval") => run_funcpeval(&args[1..]),
        // Also forwards: `--recheck`, and any subset of the scope by slug.
        Some("mutants") => run_mutants(&args[1..]),
        // Forwards `--quick` and nothing else; the protocol is the record's.
        Some("bench") => run_bench(&args[1..]),
        // `<target> --time <seconds>`, and `--jobs` and `--corpus`; task FUZZ.
        Some("fuzz") => run_fuzz(&args[1..]),
        Some("help" | "-h" | "--help") => {
            usage();
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("xtask: unknown task `{other}`");
            usage();
            ExitCode::from(2)
        }
        None => {
            eprintln!("xtask: no task given");
            usage();
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::util::workspace_root;
    use std::path::{Path, PathBuf};

    // --- The vendored crates are upstream plus their `rdex.patch` (task FUZZ
    // fix round 1, the owner's vendor hygiene) -------------------------------

    /// Each vendored crate: its directory, and the released crate it is,
    /// as the cargo registry names its unpacked source (`name-version`).
    /// Both are dev-dependencies of their vendored crate under their own
    /// names (`tests/upstream_equivalence.rs`), so a workspace build has
    /// fetched them into the registry.
    const VENDORED: &[(&str, &str)] = &[
        ("vendor/cpp_demangle", "cpp_demangle-0.5.1"),
        ("vendor/msvc-demangler", "msvc-demangler-0.11.0"),
    ];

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
    fn parse_unified_diff(
        text: &str,
    ) -> Result<std::collections::BTreeMap<String, Vec<Hunk>>, String> {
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
            let patch_text =
                std::fs::read_to_string(vendored.join("rdex.patch")).expect("rdex.patch");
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
        let patch =
            "--- a/f.rs\n+++ b/f.rs\n@@ -1,6 +1,6 @@\n a\n-b\n+B // rdex\n c\n-d\n+D\n e\n-f\n";
        let hunks = parse_unified_diff(patch).expect("parses");
        assert_eq!(unmarked_runs(&hunks["f.rs"][0]), vec![4, 6]);
        let marked = "--- a/f.rs\n+++ b/f.rs\n@@ -1,4 +1,5 @@\n a\n-b\n+B // rdex\n c\n-d\n+// rdex: d removed\n";
        let hunks = parse_unified_diff(marked).expect("parses");
        assert_eq!(unmarked_runs(&hunks["f.rs"][0]), Vec::<usize>::new());
    }
}
