//! A gate test run in two halves (task GATELOCK): `cargo test … --no-run`
//! builds every test binary with no lock held, then the same command runs
//! them under the host lock ([`crate::host_lock`]).
//!
//! Compiling does not need the host idle; running tests does. Holding the
//! lock through a cold build would hold every other worktree's test run off
//! for the half hour a cold build takes, for nothing.
//!
//! # What makes the split safe, checked on every run rather than argued once
//!
//! * **The run compiles nothing.** Cargo prints one `Compiling <crate>`
//!   line for each crate it builds; the run's output is searched for them,
//!   and any is a red gate naming the crates. A run that compiled under the
//!   lock is a sign the halves were not the same command — a flag, a
//!   feature, an environment variable cargo tracks — and that the split is
//!   not what this file says it is.
//! * **The run runs exactly the binaries the build built.** The build lists
//!   each one on an `Executable … (<path>)` line, and the run names each it
//!   starts on a `Running … (<path>)` line. The two sets are compared, both
//!   ways, and a difference is red naming the binaries. Doc-tests are the
//!   one part of a `cargo test` that `--no-run` cannot build (rustdoc
//!   compiles them when they run), so they run under the lock and print
//!   `Doc-tests`, not `Running`.
//! * **The comparison measured something.** A line that starts as one of
//!   those two but carries no path in parentheses is counted as unread, and
//!   the cap on unread lines is none; the build must also have listed at
//!   least [`binary_floor`] binaries for its invocation (fix round 1, M6),
//!   so neither a change in cargo's wording nor a workspace that quietly
//!   lost its test targets passes as two smaller sets agreeing.
//!
//! These checks are made **when the run passed**; a red run is red anyway,
//! but any `Compiling` line it printed is still named (M4), since that is
//! what would explain it. Two things they cannot see: doc-tests compile
//! under the lock without printing `Compiling` (M5), and a test that starts
//! `cargo` itself with *inherited* stderr would put real cargo-shaped lines
//! into the capture, read as the gate's own (M11) — a false red, never a
//! false green, and no test does so today.

use crate::host_lock::{self, HostLock, LockInfo};
use crate::util::run_command_tee;
use std::collections::BTreeSet;
use std::process::{Command, ExitStatus};
use std::time::Duration;

/// The floor under the workspace test step's binary count: 271 measured on
/// 2026-10-17 (this task's gates), less a margin of 21 (about 8 %) for test
/// targets deliberately merged or removed. A change that takes the count
/// below it restates this figure in the same commit, which is the point.
/// Task GATE-UNRUN-TESTS measured 305 on 2026-11-02 (301 before it, plus
/// `tests/build_oracles.rs` and three examples with `test = true`); the floor
/// stays, since it bites only on a loss.
pub(crate) const WORKSPACE_BINARY_FLOOR: usize = 250;

/// The fewest binaries the invocation `args` may list (fix round 1, M6):
/// [`WORKSPACE_BINARY_FLOOR`] for a `--workspace` run, one per `--test`
/// or `--example` target an invocation names (each names exactly one
/// binary; `--example` since task GATE-UNRUN-TESTS) and one for
/// `--lib` (task R21 S0), and one otherwise — an invocation that lists none
/// compared nothing. Only cargo's own arguments count, not a harness
/// filter after `--`.
pub(crate) fn binary_floor(args: &[&str]) -> usize {
    if args.contains(&"--workspace") {
        return WORKSPACE_BINARY_FLOOR;
    }
    let cargo = &args[..args.iter().position(|a| *a == "--").unwrap_or(args.len())];
    cargo
        .iter()
        .filter(|a| matches!(**a, "--test" | "--lib" | "--example"))
        .count()
        .max(1)
}

/// Whether the host lock is taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LockMode {
    Host,
    /// `cargo xtask gate --no-host-lock`, for this task's own tests: the pass
    /// line says "ran without the host lock".
    Without,
}

/// A finished test invocation.
pub(crate) struct TestRun {
    /// The build's status when the build failed, else the run's.
    pub(crate) status: ExitStatus,
    /// The run's output (empty when the build failed).
    pub(crate) captured: String,
    /// Whether the `--no-run` build passed, so the run happened (M12).
    pub(crate) ran: bool,
    /// How long the lock was waited for.
    pub(crate) waited: Duration,
    /// Which lock the run held; `None` without one.
    pub(crate) lock: Option<LockInfo>,
}

/// Why a test invocation is red other than by its own exit status.
pub(crate) enum TestRunError {
    /// Cargo could not be started.
    Launch(std::io::Error),
    /// The lock, or one of the split's checks.
    Refused(String),
}

/// Whether `args` is a `cargo test` invocation the gate splits.
pub(crate) fn is_test_run(args: &[&str]) -> bool {
    args.first() == Some(&"test")
}

/// `args` with `--no-run` added: before a `--`, if there is one, so it is
/// cargo's flag and not the harness's.
pub(crate) fn no_run_args<'a>(args: &[&'a str]) -> Vec<&'a str> {
    let at = args.iter().position(|a| *a == "--").unwrap_or(args.len());
    let mut out = args[..at].to_vec();
    out.push("--no-run");
    out.extend_from_slice(&args[at..]);
    out
}

/// The rest of `line` after cargo's status `word`, which cargo right-aligns
/// in twelve columns (`     Running `, `  Executable `, `   Compiling `).
/// Only that exact shape counts, so a test that prints "Running …" in its
/// own output is not read as cargo starting a binary.
fn after_status<'a>(line: &'a str, word: &str) -> Option<&'a str> {
    let pad = 12usize.checked_sub(word.len())?;
    let rest = line.strip_prefix(&" ".repeat(pad))?.strip_prefix(word)?;
    rest.strip_prefix(' ')
}

/// Cargo wraps the path in a final pair of parentheses. A component such
/// as `Program Files (x86)` has its own pair; it is part of the path.
fn status_path(rest: &str) -> Option<&str> {
    let body = rest.trim_end().strip_suffix(')')?;
    let mut nested = 0;
    for (index, byte) in body.bytes().enumerate().rev() {
        match byte {
            b')' => nested += 1,
            b'(' if nested > 0 => nested -= 1,
            b'(' => return body[..index].ends_with(' ').then_some(&body[index + 1..]),
            _ => {}
        }
    }
    None
}

/// The paths cargo names on its `word` status lines, and how many such
/// lines carried no `(<path>)` to read.
pub(crate) fn listed_paths(output: &str, word: &str) -> (BTreeSet<String>, usize) {
    let mut paths = BTreeSet::new();
    let mut unread = 0;
    for line in output.lines() {
        let Some(rest) = after_status(line, word) else {
            continue;
        };
        match status_path(rest) {
            Some(path) if !path.is_empty() => {
                paths.insert(normalise(path));
            }
            _ => unread += 1,
        }
    }
    (paths, unread)
}

/// One spelling of a path for comparing: cargo writes
/// `D:/t\debug\deps\x.exe` when `CARGO_TARGET_DIR` uses forward slashes.
fn normalise(path: &str) -> String {
    path.replace('/', "\\").to_ascii_lowercase()
}

/// The crates the run compiled: one `Compiling <crate> <version>` line each.
pub(crate) fn compiled_crates(output: &str) -> Vec<String> {
    output
        .lines()
        .filter_map(|line| after_status(line, "Compiling"))
        .map(|rest| rest.trim().to_string())
        .collect()
}

/// The checks of the module doc, over the build's and the run's output.
pub(crate) fn check_split(build: &str, run: &str, floor: usize) -> Result<usize, String> {
    let (built, unread_built) = listed_paths(build, "Executable");
    let (ran, unread_ran) = listed_paths(run, "Running");
    if unread_built + unread_ran > 0 {
        return Err(format!(
            "{unread_built} `Executable` and {unread_ran} `Running` line(s) carried no `(<path>)` to read, against a cap of none: cargo's wording changed, so the comparison of the build with the run measured nothing"
        ));
    }
    if built.len() < floor {
        return Err(format!(
            "the --no-run build listed {} test binaries, below this invocation's floor of {floor}: test targets went missing, or cargo's `Executable` lines were not read",
            built.len()
        ));
    }
    let compiled = compiled_crates(run);
    if !compiled.is_empty() {
        return Err(format!(
            "the run under the host lock compiled {} crate(s): {}. The --no-run build did not build what the run runs, so the split is not the same command twice.",
            compiled.len(),
            compiled.join(", ")
        ));
    }
    let not_run: Vec<&String> = built.difference(&ran).collect();
    let not_built: Vec<&String> = ran.difference(&built).collect();
    if !not_run.is_empty() || !not_built.is_empty() {
        return Err(format!(
            "the run did not run exactly the binaries the build built: built and not run {not_run:?}; run and not built {not_built:?}"
        ));
    }
    Ok(built.len())
}

/// R21: a matching list of binaries cannot detect a module compiled out
/// inside the rdex lib. The workspace gate must actually run this canary.
/// Do not condition this check on the feature argument: losing the feature
/// at a launch seam is exactly the failure this check must catch.
fn check_oracle_canary(build: &str, run: &str) -> Result<(), String> {
    const CANARY: &str = "function_probe::run::tests::t_r1_returns_its_first_argument";
    if !build.lines().any(|line| {
        after_status(line, "Executable").is_some_and(|rest| {
            rest.starts_with("unittests src") && rest.replace('\\', "/").contains("/rdex-")
        })
    }) {
        return Err("the oracle-gated target rdex's lib is absent from the Executable list".into());
    }
    if !run
        .lines()
        .any(|line| line == format!("test {CANARY} ... ok"))
    {
        return Err(format!(
            "the oracle runtime canary `{CANARY}` did not pass: the module was not run, was filtered out or was compiled without oracle"
        ));
    }
    Ok(())
}

/// Builds `args` with `--no-run`, then runs `args` under the host lock
/// (unless `mode` says not to), and checks the halves against each other.
pub(crate) fn run_test_split(
    cargo: &str,
    args: &[&str],
    env: &[(&str, &str)],
    mode: LockMode,
    step: &str,
    require_oracle: bool,
) -> Result<TestRun, TestRunError> {
    let command = |args: &[&str]| {
        let mut command = Command::new(cargo);
        command.args(args);
        for (key, value) in env {
            command.env(key, value);
        }
        command
    };
    let build_args = no_run_args(args);
    eprintln!("$ cargo {} (built with no lock held)", build_args.join(" "));
    let (status, build) =
        run_command_tee(&mut command(&build_args)).map_err(TestRunError::Launch)?;
    if !status.success() {
        return Ok(TestRun {
            status,
            captured: String::new(),
            ran: false,
            waited: Duration::ZERO,
            lock: None,
        });
    }
    let lock: Option<HostLock> = match mode {
        LockMode::Host => Some(host_lock::acquire(step).map_err(TestRunError::Refused)?),
        LockMode::Without => {
            eprintln!("host-lock: WARNING: --no-host-lock: this run takes no host lock");
            None
        }
    };
    let waited = lock.as_ref().map_or(Duration::ZERO, |l| l.waited);
    let info = lock.as_ref().map(HostLock::info);
    let under = match mode {
        LockMode::Host => "run under the host lock",
        LockMode::Without => "run WITHOUT the host lock",
    };
    eprintln!("$ cargo {} ({under})", args.join(" "));
    let mut run_command = command(args);
    if let Some(lock) = &lock {
        lock.mark(&mut run_command);
    }
    let (status, captured) = run_command_tee(&mut run_command).map_err(TestRunError::Launch)?;
    drop(lock);
    if status.success() {
        let binaries =
            check_split(&build, &captured, binary_floor(args)).map_err(TestRunError::Refused)?;
        if require_oracle {
            check_oracle_canary(&build, &captured).map_err(TestRunError::Refused)?;
        }
        eprintln!(
            "test-run: `cargo {}` built {binaries} binaries (floor {}), and the run ran exactly those and compiled nothing",
            args.join(" "),
            binary_floor(args)
        );
    } else {
        let compiled = compiled_crates(&captured);
        if !compiled.is_empty() {
            eprintln!(
                "test-run: note: this red run also compiled {} crate(s) under the host lock: {}",
                compiled.len(),
                compiled.join(", ")
            );
        }
    }
    Ok(TestRun {
        status,
        captured,
        ran: true,
        waited,
        lock: info,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUILD: &str = "   Compiling rdex v0.1.0 (D:\\wgl\\rdex)\n    Finished `test` profile [unoptimized + debuginfo] target(s) in 1m 55s\n  Executable unittests src/lib.rs (D:/tgl\\debug\\deps\\rdex-0a.exe)\n  Executable tests\\pointer_tables_budget_test.rs (D:/tgl\\debug\\deps\\pointer_tables_budget_test-57.exe)\n";
    const RUN: &str = "    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.9s\n     Running unittests src/lib.rs (D:/tgl\\debug\\deps\\rdex-0a.exe)\n\nrunning 3 tests\ntest result: ok. 3 passed\n     Running tests\\pointer_tables_budget_test.rs (D:/tgl\\debug\\deps\\pointer_tables_budget_test-57.exe)\ntest result: ok. 16 passed\n   Doc-tests rdex\n";

    #[test]
    fn the_oracle_canary_must_run_even_when_the_binary_lists_agree() {
        assert!(check_split(BUILD, RUN, 2).is_ok());
        assert!(
            check_oracle_canary(BUILD, RUN)
                .unwrap_err()
                .contains("runtime canary")
        );
        let passed = format!(
            "{RUN}test function_probe::run::tests::t_r1_returns_its_first_argument ... ok\n"
        );
        assert_eq!(check_oracle_canary(BUILD, &passed), Ok(()));
        assert!(
            check_oracle_canary(
                BUILD,
                &passed.replace("argument ... ok", "argument ... ignored")
            )
            .is_err()
        );
        assert!(
            check_oracle_canary(&BUILD.replace("rdex-", "other-"), &passed)
                .unwrap_err()
                .contains("Executable list")
        );
    }

    #[test]
    fn no_run_goes_before_the_harness_separator() {
        assert_eq!(
            no_run_args(&["test", "--workspace", "--no-fail-fast"]),
            ["test", "--workspace", "--no-fail-fast", "--no-run"]
        );
        assert_eq!(
            no_run_args(&["test", "-p", "x", "--", "--nocapture"]),
            ["test", "-p", "x", "--no-run", "--", "--nocapture"]
        );
    }

    #[test]
    fn status_paths_keep_parentheses_inside_the_binary_directory() {
        let label = "tests/suite (fast).rs";
        let path = r"target\Rust (native (x86))\debug\sample.exe";
        for word in ["Executable", "Running"] {
            let line = format!("{word:>12} {label} ({path})");
            assert_eq!(
                listed_paths(&line, word),
                (BTreeSet::from([normalise(path)]), 0)
            );
        }
        assert_eq!(status_path("label (unclosed) tail"), None);
    }

    #[test]
    fn the_build_and_the_run_name_the_same_binaries() {
        let (built, unread) = listed_paths(BUILD, "Executable");
        assert_eq!(unread, 0);
        assert_eq!(built.len(), 2, "{built:?}");
        assert_eq!(check_split(BUILD, RUN, 2), Ok(2));
    }

    #[test]
    fn a_run_that_compiled_is_red_naming_the_crates() {
        let run = format!("   Compiling xtask v0.1.0 (D:\\wgl\\xtask)\n{RUN}");
        let why = check_split(BUILD, &run, 2).unwrap_err();
        assert!(
            why.contains("compiled 1 crate(s): xtask v0.1.0 (D:\\wgl\\xtask)"),
            "{why}"
        );
    }

    #[test]
    fn a_binary_built_and_not_run_or_run_and_not_built_is_red() {
        let fewer = RUN.replace("Running tests\\pointer", "Skipped tests\\pointer");
        let why = check_split(BUILD, &fewer, 2).unwrap_err();
        assert!(
            why.contains("built and not run") && why.contains("pointer_tables_budget_test-57.exe"),
            "{why}"
        );
        let more =
            format!("{RUN}\n     Running tests\\extra.rs (D:\\tgl\\debug\\deps\\extra-1.exe)\n");
        let why = check_split(BUILD, &more, 2).unwrap_err();
        assert!(
            why.contains("run and not built") && why.contains("extra-1.exe"),
            "{why}"
        );
    }

    #[test]
    fn the_comparison_has_a_floor_and_no_unread_lines() {
        let why = check_split("    Finished\n", "", 1).unwrap_err();
        assert!(why.contains("below this invocation's floor of 1"), "{why}");
        // Two binaries agreeing is still red under a floor of three: a
        // workspace that lost test targets in both halves is caught (M6).
        let why = check_split(BUILD, RUN, 3).unwrap_err();
        assert!(
            why.contains("listed 2 test binaries, below this invocation's floor of 3"),
            "{why}"
        );
        let garbled = BUILD.replace("(D:/tgl\\debug\\deps\\rdex-0a.exe)", "D:/tgl/rdex-0a.exe");
        let why = check_split(&garbled, RUN, 1).unwrap_err();
        assert!(
            why.contains("1 `Executable` and 0 `Running` line(s) carried no"),
            "{why}"
        );
    }

    /// M6: each of the gate's test invocations has the floor its measured
    /// count less the stated margin gives, and the floor sits below what
    /// this task's gates measured (271 and 3), so it bites only on a loss.
    #[test]
    fn each_test_invocation_of_the_gate_has_its_measured_floor() {
        use crate::test_support::step;
        assert_eq!(binary_floor(step("test").args), WORKSPACE_BINARY_FLOOR);
        // Task ORACLE-CPU: and `fuzz_regressions` in the fuzzer's shape.
        assert_eq!(binary_floor(step("clippy-no-pdb").then[0]), 4);
        // Task R21 S0: the lib's unit tests and `pointer_tables_test`.
        assert_eq!(binary_floor(step("clippy-no-pdb").then[1]), 2);
        // Task GATE-UNRUN-TESTS: the `funcpeval` example in the serde shape.
        assert_eq!(binary_floor(step("clippy-no-pdb").then[2]), 1);
        assert_eq!(
            binary_floor(&["test", "-p", "x", "--example", "a", "--test", "b"]),
            2
        );
        assert_eq!(binary_floor(&["test", "-p", "x", "--", "--lib"]), 1);
        const { assert!(WORKSPACE_BINARY_FLOOR < 271 && WORKSPACE_BINARY_FLOOR >= 271 * 9 / 10) };
        assert_eq!(binary_floor(&["test", "-p", "x"]), 1);
    }

    /// A test's own output that reads like cargo's is not cargo's: only the
    /// twelve-column status shape counts.
    #[test]
    fn a_tests_own_running_line_is_not_a_binary() {
        let noisy = format!(
            "{RUN}Running the oracle (host leg)\n  Running x (y.exe)\nCompiling the witness\n"
        );
        assert_eq!(check_split(BUILD, &noisy, 2), Ok(2));
    }

    #[test]
    fn only_test_invocations_are_split() {
        assert!(is_test_run(&["test", "--workspace"]));
        assert!(!is_test_run(&["clippy", "--workspace"]));
        assert!(!is_test_run(&[]));
    }
}
