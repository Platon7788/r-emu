//! `cargo xtask gate`: the run itself, the failure line and the pass line.
//! What it runs is in [`steps`], what it refuses to run on is in
//! [`preflight`] (the room it demands on the build and temp drives is in
//! [`room`]), and which tree the result is about is in [`tree`].

mod metadata_store;
pub(crate) mod preflight;
pub(crate) mod room;
pub(crate) mod sha256;
pub(crate) mod steps;
pub(crate) mod strict_env;
mod symbol_store;
pub(crate) mod test_run;
mod test_summary;
pub(crate) mod tree;

use crate::facts::{FACTS_MARKER_REF, MarkerOutcome, advance_facts_marker, run_api_step};
use crate::gate::metadata_store::metadata_store_pass_line;
use crate::gate::preflight::{
    HostFacts, pefile_version, preflight, room_pass_line, semver_checks_version,
};
use crate::gate::steps::{GATE, describe};
use crate::gate::symbol_store::symbol_store_pass_line;
use crate::gate::test_run::{LockMode, TestRunError, is_test_run, run_test_split};
use crate::gate::test_summary::parse_cargo_test_summary;
use crate::gate::tree::{Tree, tree_digest};
use crate::util::{cargo_bin, exit_code_byte, fail_with, os_refused_to_start_it, workspace_root};
use std::path::Path;
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant};

/// The gate's pass line when every step passed and the tree is unchanged
/// across the run, then what the host lock cost, ending with what the facts
/// marker did.
pub(crate) fn gate_pass_line(
    total: usize,
    elapsed: f64,
    hash: u64,
    counted: &str,
    lock: &str,
    marker: &MarkerOutcome,
) -> String {
    format!(
        "gate: all {total} steps passed in {elapsed:.1}s (tree {hash:016x}, {counted}, unchanged across the run), {lock}, {}",
        marker.brief
    )
}

/// What the host lock cost the gate, for its pass line: the wait summed
/// over its test runs, or that it ran without the lock.
pub(crate) fn lock_brief(mode: LockMode, waited: Duration, runs: usize) -> String {
    match mode {
        LockMode::Host => format!(
            "host lock waited {:.1}s over {runs} test run(s)",
            waited.as_secs_f64()
        ),
        LockMode::Without => {
            format!("ran without the host lock ({runs} test run(s) unlocked: --no-host-lock)")
        }
    }
}

/// A step's timing line: with the lock's wait when the step ran tests.
fn step_ok_line(name: &str, elapsed: Duration, waited: Option<Duration>) -> String {
    match waited {
        Some(waited) => format!(
            "-- {name} ok in {:.1}s (host lock waited {:.1}s) --",
            elapsed.as_secs_f64(),
            waited.as_secs_f64()
        ),
        None => format!("-- {name} ok in {:.1}s --", elapsed.as_secs_f64()),
    }
}

/// Which tree a *failing* step was about.
///
/// The pass line has carried a digest since the gate learned to say which tree
/// it measured, but a failing step returns through [`fail`] before one is ever
/// computed, so a red gate named no tree at all. That is the wrong way round:
/// the green run is the one whose provenance is rarely disputed, and the red
/// one is what gets argued over, re-run elsewhere, and blamed on a stale
/// checkout. Two waves hit this on the same night and both had to reimplement
/// [`tree_digest`] by hand to have a digest to quote.
///
/// Claims exactly what the pass line claims and nothing more: *which* tree this
/// result is about, not that cargo read it. Cargo compares mtimes, not
/// contents.
fn tree_attribution(workspace: &Path, before: Option<&Tree>) -> String {
    match (before, tree_digest(workspace)) {
        (Some(was), Ok(now)) if was.same_as(&now) => {
            let (hash, counted) = (was.hash, was.counted());
            format!(
                "

This result is about tree {hash:016x} ({counted}, unchanged across the run)."
            )
        }
        (Some(was), Ok(now)) => {
            let before_line = format!(
                "{} digesting {:016x} before the first step",
                was.counted(),
                was.hash
            );
            let after_line = format!(
                "{} digesting {:016x} at this failure",
                now.counted(),
                now.hash
            );
            let what = was.what_moved(&now);
            let advice = "This result is about neither; re-run on a tree nothing is editing.";
            format!(
                "

The tree changed while the gate ran: {before_line}, {after_line}.
What moved: {what}. {advice}"
            )
        }
        (None, Ok(now)) => {
            let head = "The tree could not be digested before the first step, so there is nothing";
            let (hash, counted) = (now.hash, now.counted());
            format!(
                "

{head} to compare against; it digests {hash:016x} ({counted}) now."
            )
        }
        (_, Err(why)) => {
            format!(
                "

The tree could not be digested at this failure ({why}); it names none."
            )
        }
    }
}

fn fail(step: &str, detail: &str, code: u8) -> ExitCode {
    fail_with(&format!("GATE FAILED at step `{step}`"), detail, code)
}

pub(crate) fn run_gate(mode: LockMode) -> ExitCode {
    let started = Instant::now();
    // The host lock's wait over every test run, and how many there were.
    let mut lock_waited = Duration::ZERO;
    let mut test_runs = 0usize;
    let total = GATE.len() + 1;

    eprintln!("== [1/{total}] preflight ==");
    let facts = HostFacts::detect();
    let store_line = symbol_store_pass_line(&facts);
    let metadata_line = metadata_store_pass_line(&facts);
    let room_line = room_pass_line(&facts);
    if let Err(why) = preflight(facts) {
        return fail("preflight", &why, 1);
    }
    eprintln!("{store_line}");
    eprintln!("{metadata_line}");
    eprintln!("{room_line}");
    eprintln!(
        "host: x86-64 Windows with AVX — the differential oracle will really run; {}; pefile {}",
        semver_checks_version().unwrap_or_else(|| "cargo-semver-checks (version unknown)".into()),
        pefile_version().unwrap_or_else(|| "(version unknown)".into())
    );

    // Which tree was this result about? Measured before the first step and again
    // after the last, because a gate is routinely run beside worktrees that
    // contend for cargo's package-cache lock, and this project has twice had to
    // throw away a green run it could not prove was about the tree in hand.
    //
    // **This does not prove cargo read this tree**, and saying so is the point.
    // Cargo decides what to rebuild from source *mtimes*, not content: a file
    // whose bytes change while its mtime does not is invisible to it, and was
    // measured to be invisible to the whole gate. What the digest answers is the
    // question that is actually asked in practice -- "did the tree move under
    // me, and which tree was this result about" -- and the mtime-preserving case
    // is not reachable by accident, since `git checkout`, `git stash`, every
    // editor and every `sed -i` move the mtime.
    let workspace = workspace_root();
    let before_tree = match tree_digest(&workspace) {
        Ok(digest) => Some(digest),
        Err(why) => {
            eprintln!("note: could not digest the tree ({why}); the pass line will say so");
            None
        }
    };
    // Borrowed once here so every `tree_attribution(&workspace, before)` below
    // is spelled identically — `every_step_failure_names_the_tree_it_was_about`
    // counts those call sites in the source.
    let before = before_tree.as_ref();
    // The commit a green run on main publishes (`advance_facts_marker`),
    // read before the first step so a HEAD that moved mid-run is not it.
    let head_at_start = Command::new("git")
        .arg("-C")
        .arg(&workspace)
        .args(["rev-parse", "--verify", "HEAD^{commit}"])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string());

    let cargo = cargo_bin();

    for (index, step) in GATE.iter().enumerate() {
        let line = describe(step);
        eprintln!("\n== [{}/{total}] {} ==", index + 2, step.name);
        // The api step prints its own line, with the baseline hash appended.
        if step.name != "api" {
            eprintln!("$ {line}");
        }
        let step_started = Instant::now();

        // The api step is not a bare `cargo` invocation: its last argument
        // is read from a file and its verdict has a second input (git). One
        // more branch here rather than a second launch site, so the failure
        // that names no tree stays the one that could not launch cargo.
        if step.name == "api" {
            match run_api_step(&workspace, &cargo, step) {
                Ok(line) => {
                    eprintln!("{line}");
                    eprintln!("{}", step_ok_line(step.name, step_started.elapsed(), None));
                    continue;
                }
                Err(why) => {
                    return fail(
                        step.name,
                        &format!(
                            "{why}\nThis step proves: {}.{}",
                            step.proves,
                            tree_attribution(&workspace, before)
                        ),
                        1,
                    );
                }
            }
        }

        let mut command = Command::new(&cargo);
        command.args(step.args);
        for (key, value) in step.env {
            command.env(key, value);
        }

        // A test step is built with `--no-run` unlocked and then run under
        // the host lock (`test_run`), teed so its `test result:` lines can be
        // summed into one `test-summary:` line; every other step inherits
        // stdio. One launch site, so the one failure that names no tree
        // stays one.
        let mut step_waited: Option<Duration> = None;
        let launched = if is_test_run(step.args) {
            let run = run_test_split(
                &cargo,
                step.args,
                step.env,
                mode,
                &format!("gate: {}", step.name),
            );
            match run {
                Ok(run) => {
                    test_runs += 1;
                    lock_waited += run.waited;
                    step_waited = Some(run.waited);
                    if run.binaries > 0 {
                        eprintln!(
                            "test-run: the build listed {} binaries, the run ran exactly those and compiled nothing",
                            run.binaries
                        );
                    }
                    let summary = parse_cargo_test_summary(&run.captured);
                    eprintln!("{}", summary.render());
                    if summary.binaries == 0 {
                        eprintln!(
                            "note: no `test result:` lines parsed; cargo output format may have changed, so this summary is not a measurement"
                        );
                    }
                    Ok(run.status)
                }
                Err(TestRunError::Launch(err)) => Err(err),
                Err(TestRunError::Refused(why)) => {
                    return fail(
                        step.name,
                        &format!(
                            "{why}\nThis step proves: {}.{}",
                            step.proves,
                            tree_attribution(&workspace, before)
                        ),
                        1,
                    );
                }
            }
        } else {
            command.status()
        };
        let status = match launched {
            Ok(status) => status,
            Err(err) => {
                return fail(step.name, &format!("could not launch `{cargo}`: {err}"), 1);
            }
        };

        if !status.success() {
            let code = status.code().unwrap_or(1);
            if let Some(what) = os_refused_to_start_it(code) {
                return fail(
                    step.name,
                    &format!(
                        "`{line}` exited with {code:#010x}: {what}.\n\n\
                         **Nothing was measured.** This is not a failing test and not a \
                         code defect — the process did not start, so the step proved \
                         nothing either way. Do not read it as a red gate; fix the host \
                         condition and run it again. Point TMP and TEMP at a drive with \
                         room, then re-run `{line}`.{}",
                        tree_attribution(&workspace, before)
                    ),
                    exit_code_byte(code),
                );
            }
            return fail(
                step.name,
                &format!(
                    "`{line}` exited with {code}.\nThis step proves: {}.\nRe-run it \
                     on its own to see the failure in isolation.{}",
                    step.proves,
                    tree_attribution(&workspace, before)
                ),
                exit_code_byte(code),
            );
        }

        // The step's follow-up commands, same env, each must pass. A
        // follow-up that cannot launch is folded into the same failure as
        // one that fails: cargo *did* launch for this step's first command,
        // so this is not the "could not launch cargo at all" case.
        for then in step.then {
            let mut command = Command::new(&cargo);
            command.args(*then);
            for (key, value) in step.env {
                command.env(key, value);
            }
            let then_line = format!("cargo {}", then.join(" "));
            eprintln!("$ {then_line}");
            // A follow-up that runs tests is split like the test step: its
            // tests run under the host lock too.
            let outcome = if is_test_run(then) {
                run_test_split(
                    &cargo,
                    then,
                    step.env,
                    mode,
                    &format!("gate: {}", step.name),
                )
                .map(|run| {
                    test_runs += 1;
                    lock_waited += run.waited;
                    *step_waited.get_or_insert(Duration::ZERO) += run.waited;
                    run.status
                })
                .map_err(|err| match err {
                    TestRunError::Launch(err) => format!("could not launch: {err}"),
                    TestRunError::Refused(why) => why,
                })
            } else {
                command
                    .status()
                    .map_err(|err| format!("could not launch: {err}"))
            };
            let passed = outcome.as_ref().is_ok_and(|status| status.success());
            if !passed {
                let why = match outcome {
                    Ok(status) => format!("exited with {}", status.code().unwrap_or(1)),
                    Err(why) => why,
                };
                return fail(
                    step.name,
                    &format!(
                        "`{then_line}` {why}.\nThis step proves: {}.\nRe-run it \
                         on its own to see the failure in isolation.{}",
                        step.proves,
                        tree_attribution(&workspace, before)
                    ),
                    1,
                );
            }
        }

        eprintln!(
            "{}",
            step_ok_line(step.name, step_started.elapsed(), step_waited)
        );
    }

    let lock = lock_brief(mode, lock_waited, test_runs);
    let elapsed = started.elapsed().as_secs_f64();
    match (before, tree_digest(&workspace)) {
        (Some(was), Ok(now)) if was.same_as(&now) => {
            let (hash, counted) = (was.hash, was.counted());
            // Every step passed and the tree is the one they ran on: the one
            // place the facts marker may move (R11 fix round 4).
            let marker = match advance_facts_marker(&workspace, head_at_start.as_deref()) {
                Ok(outcome) => outcome,
                Err(why) => {
                    return fail(
                        "facts marker",
                        &format!(
                            "all {total} steps passed on tree {hash:016x}, but {FACTS_MARKER_REF} could not be moved: {why}. The publication this green run makes was not recorded, so an edit of what main now holds would not be red; fix git and re-run the gate."
                        ),
                        1,
                    );
                }
            };
            eprintln!("{}", marker.line);
            eprintln!(
                "\n{}",
                gate_pass_line(total, elapsed, hash, &counted, &lock, &marker)
            );
        }
        (Some(was), Ok(now)) => {
            return fail(
                "tree",
                &format!(
                    "the tree changed while the gate was running: {} digesting \
                     {:016x} before the first step, {} digesting {:016x} after \
                     the last.\n\nWhat moved: {}.\n\nEvery step above passed, but they \
                     did not all run against the same sources, so this result is about \
                     no tree in particular. Nothing here says which half is good. \
                     Re-run the gate on a settled tree.\n\nIf the file named is \
                     `Cargo.lock`, cargo rewrote it mid-run: the steps were built \
                     against two different dependency sets, and the tree to re-run \
                     against is the second one.",
                    was.counted(),
                    was.hash,
                    now.counted(),
                    now.hash,
                    was.what_moved(&now),
                ),
                1,
            );
        }
        _ => {
            eprintln!(
                "\ngate: all {total} steps passed in {elapsed:.1}s \
                 (tree not digested — see the note above; this result is not pinned to a tree), {lock}"
            );
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use crate::test_support::production_sources;

    /// The run_gate body, from its signature to its closing brace.
    fn run_gate_body(source: &str) -> &str {
        source
            .split_once("fn run_gate(")
            .expect("run_gate exists")
            .1
            .split_once("\n}\n")
            .expect("run_gate ends")
            .0
    }

    /// Task GATELOCK: every `cargo test` the gate makes — the test step and
    /// the feature step's follow-up — is built with `--no-run` and run under
    /// the host lock, through the one function that does both
    /// (`test_run::run_test_split`), and no test invocation is launched any
    /// other way. Read from the source, as the tree-attribution guard below
    /// is, because the alternative runs a whole gate.
    #[test]
    fn every_test_invocation_of_the_gate_is_built_unlocked_and_run_under_the_host_lock() {
        let source = production_sources();
        let gate = run_gate_body(&source);
        assert_eq!(
            gate.matches("run_test_split(").count(),
            2,
            "run_gate splits the test step and the test follow-up"
        );
        assert_eq!(
            gate.matches("is_test_run(").count(),
            2,
            "both launch sites ask whether the invocation is a test run"
        );
        assert!(
            !gate.contains("run_command_tee("),
            "a test invocation teed directly, outside the split"
        );
        let split = source
            .split_once("fn run_test_split(")
            .expect("test_run::run_test_split exists")
            .1;
        let (build, run) = split
            .split_once("host_lock::acquire(")
            .expect("the split takes the host lock");
        assert!(
            build.contains("no_run_args(args)"),
            "built with --no-run before the lock"
        );
        assert!(
            run.contains("check_split(&build, &captured)"),
            "the run is checked against the build"
        );
        // Every test invocation of the gate is one the split recognises.
        let tests: Vec<&[&str]> = crate::gate::steps::GATE
            .iter()
            .flat_map(|s| std::iter::once(s.args).chain(s.then.iter().copied()))
            .filter(|args| args.contains(&"test"))
            .collect();
        assert_eq!(tests.len(), 2, "{tests:?}");
        assert!(
            tests.iter().all(|a| a.first() == Some(&"test")),
            "every test invocation leads with `test`, the shape `is_test_run` reads: {tests:?}"
        );
    }

    /// The pass line says what the lock cost, or that there was none.
    #[test]
    fn the_pass_line_carries_the_lock_wait_or_its_absence() {
        use crate::gate::test_run::LockMode;
        use std::time::Duration;
        assert_eq!(
            super::lock_brief(LockMode::Host, Duration::from_millis(12_340), 2),
            "host lock waited 12.3s over 2 test run(s)"
        );
        assert!(
            super::lock_brief(LockMode::Without, Duration::ZERO, 2)
                .starts_with("ran without the host lock")
        );
        assert_eq!(
            super::step_ok_line(
                "test",
                Duration::from_secs(90),
                Some(Duration::from_secs(30))
            ),
            "-- test ok in 90.0s (host lock waited 30.0s) --"
        );
        assert_eq!(
            super::step_ok_line("fmt", Duration::from_secs(1), None),
            "-- fmt ok in 1.0s --"
        );
    }

    /// R11 fix round 4: a red gate, or a green one whose tree moved, never
    /// moves the marker. `run_gate` calls `advance_facts_marker` exactly
    /// once, inside the arm that has proved every step passed and the tree
    /// unchanged; every red returns before the loop ends, so none reaches it.
    #[test]
    fn only_a_green_gate_with_an_unchanged_tree_moves_the_marker() {
        let source = production_sources();
        let call = "advance_facts_marker(&workspace, head_at_start.as_deref())";
        assert_eq!(source.matches(call).count(), 1, "one call site");
        let gate = run_gate_body(&source);
        let (before_the_arm, arm) = gate
            .split_once("(Some(was), Ok(now)) if was.same_as(&now) => {")
            .expect("the green arm");
        assert!(!before_the_arm.contains(call), "not in the steps' loop");
        let arm = arm
            .split_once("(Some(was), Ok(now)) => {")
            .expect("the tree-moved arm follows")
            .0;
        assert!(arm.contains(call), "in the green, unchanged-tree arm");
    }

    /// A failing gate has to say which tree it was about.
    ///
    /// The pass line has carried a digest for a while; the failure paths
    /// returned before computing one, so the runs people actually argue about
    /// named no tree. Asserted against the source rather than by running a
    /// failing gate, because the alternative is a test that has to break the
    /// build to observe the message.
    #[test]
    fn every_step_failure_names_the_tree_it_was_about() {
        let source = production_sources();
        let body = source
            .split_once("for (index, step) in GATE.iter().enumerate()")
            .expect("run_gate loops over GATE")
            .1;
        let loop_body = body
            .split_once(
                "
    let elapsed = started.elapsed()",
            )
            .expect("the loop ends before the pass line")
            .0;
        let returns = loop_body.matches("return fail(").count();
        let attributed = loop_body
            .matches("tree_attribution(&workspace, before)")
            .count();
        assert!(
            returns >= 2,
            "expected the gate loop to have failure paths to check, found {returns}"
        );
        assert_eq!(
            returns - 1,
            attributed,
            "every step failure inside the gate loop must carry tree_attribution, except the one that could not launch cargo at all: {returns} `return fail(` sites, {attributed} attributed"
        );
    }
}
