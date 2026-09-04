//! How much of this suite actually runs in 32-bit mode, counted from what
//! executes rather than from what a `grep` finds.
//!
//! # Why this file exists
//!
//! The plan that opened the 32-bit work recorded the coverage as **8 of 269**
//! tests. Eight is the number of `Case::mode32` / `Case::string_mode32`
//! *constructor call sites* in this directory — one of which is inside a
//! comment. It is not the number of tests: `strings.rs` reaches its constructor
//! from four tests through one helper, and `decode.rs` from two through
//! another. The real number was nine, and it was established by instrumenting
//! [`Harness::run_mode32_case`](crate::Harness) and printing the thread each
//! call arrived on — that is, **by execution**.
//!
//! A tracker that counted call sites would repeat the defect it was written to
//! prevent, so this one counts executions. Every Mode32 case in this binary,
//! whatever roster it comes from and whatever helper assembled it, is run by
//! `Harness::run_mode32_case` and by nothing else; [`record`] sits at the top
//! of that function. So the census cannot be satisfied by a constructor no test
//! reaches (nothing calls the constructor's way into the harness, so nothing
//! prints), and cannot be defeated by a helper two tests share (the name comes
//! from the thread libtest is running the *test* on, not from the helper).
//!
//! # The shape
//!
//! `cargo test` has no "after all tests" hook, so a test cannot observe its
//! siblings. This one re-runs the binary instead:
//!
//! 1. spawn this same executable with `REMU64_DIFF_ITERS=1` — one draw is all
//!    a census needs, and it takes a tenth of a second where the real run takes
//!    thirteen — and [`CENSUS_ENV`] pointing at a fresh file, which is what
//!    makes [`record`] write and what stops the child from recursing into this
//!    test;
//! 2. read the file and count the **distinct** test names, and separately the
//!    distinct `test`+`case` pairs;
//! 3. ask the same executable for `--list` to get the denominator, less this
//!    module's own rows — the meter is not part of what it measures;
//! 4. report them, and fail if either count has *fallen*.
//!
//! The child writes to a file rather than to its own stderr, and that is not
//! an arbitrary choice — it was the first version and it was wrong. libtest's
//! panic hook writes to stderr in pieces, and at one iteration per case most of
//! this binary's tests panic, so a census line landed inside a panic line often
//! enough to lose a name roughly one run in three. A count that quietly drops a
//! test is the exact defect this file exists to prevent, and it does not become
//! acceptable for being caused by a stream race. Nothing else writes the census
//! file, and [`record`] holds a mutex across its one line.
//!
//! The child's exit status is deliberately ignored. At one iteration per case
//! most of this suite's coverage checks are unmet and their tests fail, which
//! is correct and irrelevant: what is being counted is which tests reached the
//! Mode32 path, not whether the comparison they then ran had enough draws
//! behind it. What is *not* ignored is the child having run at all — if it
//! produced no test-result line, that is a failure and says so.
//!
//! # Two floors, because one was not enough
//!
//! The first version counted **tests** only, and the review falsified its own
//! description by experiment: replacing `stack32.rs`'s `h.run_all(cases)` with
//! `run_all(cases.into_iter().take(1).collect())` deletes twenty of the
//! twenty-one Mode32 cases in `the_stack_slot_is_four_bytes` — every `POP`,
//! every `PUSH imm`, `PUSHFD` and both `POPFD` images — and the count stayed at
//! fourteen and passed, because the test still reached the path once. A ratchet
//! that catches a roster being unhooked but not a roster being hollowed out is
//! most of the defect it was written to prevent, since hollowing out is the
//! likelier regression.
//!
//! So [`record`] writes the **case** name beside the test's, and there are two
//! floors: one on distinct tests and one on distinct `test`+`case` pairs. The
//! second is the one that moves when a roster shrinks.
//!
//! # Why a floor and not a pin
//!
//! An exact-equality assertion fails on every honest addition, gets re-blessed
//! reflexively, and within a few commits means nothing. A floor fails only when
//! coverage is *removed*, which is the event worth catching. When the count
//! rises above the floor this test says so and asks for the floor to be raised;
//! that is a note in the output, not a failure, because a contributor who adds
//! a Mode32 case should not have their unrelated build go red for it.
//!
//! # Why not a `cargo xtask` subcommand
//!
//! It was the other candidate, and `xtask`'s `ORACLE_STRICT_ENV` pinning test
//! is the model this file's *spirit* comes from. It is not where the mechanism
//! belongs, for two reasons. The number is a property of this test binary, and
//! an xtask subcommand could only get at it by shelling out to `cargo test`
//! anyway — a second full suite run in the gate to learn something the first
//! one already knew. And a check that lives in `xtask` runs when someone runs
//! `xtask`; this one runs on every `cargo test`, which is what everyone runs.

#![cfg(test)]

use std::collections::BTreeSet;
use std::io::Write as _;
use std::process::{self, Command, Stdio};
use std::sync::Mutex;

use crate::mode32::host_supports_mode32;

/// Set on the child to the path of the census file, and read by [`record`].
/// Its presence does two things and only two: it makes `record` write, and it
/// makes the census test below return immediately, so the child does not spawn
/// a grandchild.
///
/// **It changes nothing about what any case compares.** That is deliberate to
/// the point of being the reason the census is a subprocess at all: an
/// environment variable that could switch the oracle into a cheaper mode would
/// be a way for every Mode32 comparison in this binary to quietly stop
/// happening, which is the exact class of defect this directory exists to
/// catch.
pub(crate) const CENSUS_ENV: &str = "REMU64_MODE32_CENSUS";

/// Set by the parent on the child it spawns, and by nothing else.
///
/// [`CENSUS_ENV`] alone used to do double duty — the recursion guard *and* the
/// switch that makes [`record`] write — so a value exported in an ambient shell
/// turned the whole ratchet into a silent no-op and pointed every ordinary
/// `cargo test` at whatever path it named. Requiring this second variable means
/// a stray `CENSUS_ENV` can no longer disable the check: this test steps aside
/// only when it is *the child*, and a child is what the parent marks.
pub(crate) const CENSUS_CHILD_ENV: &str = "REMU64_MODE32_CENSUS_CHILD";

/// Prefix of the census lines. The file holds nothing else, so this is belt and
/// braces: a name can only be read out of a line that was written as one.
const MARKER: &str = "mode32-census:";

/// The floor on distinct **tests**. Raise it — never lower it.
///
/// Nine was the state before task X1: one BCD test, four decode tests, four
/// string tests. Fourteen is that plus `stack32.rs`'s three and
/// `counters32.rs`'s two.
const MODE32_FLOOR: usize = 14;

/// The floor on distinct **cases**, which is the one that notices a roster
/// being hollowed out rather than unhooked. See the header.
const MODE32_CASE_FLOOR: usize = 104;

/// Note that the calling test executed a Mode32 case.
///
/// The test name is the *thread's*, which under libtest is the name of the test
/// being run — so two tests sharing a helper are two names, and a helper called
/// twice by one test is one. `case` is the case's own name, so a roster that
/// shrinks is visible even when the test running it still reaches this
/// function. Called from `Harness::run_mode32_case`, the single point every
/// Mode32 case in this binary passes through.
pub(crate) fn record(case: &str) {
    let Some(path) = std::env::var_os(CENSUS_ENV) else {
        return;
    };
    let thread = std::thread::current();
    let name = thread.name().unwrap_or("<unnamed thread>").to_string();
    // The child runs its tests in parallel, so the append is serialised here
    // rather than left to the file system's opinion about concurrent writes to
    // the same handle.
    static WRITING: Mutex<()> = Mutex::new(());
    let _held = WRITING.lock().unwrap_or_else(|e| e.into_inner());
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let _ = file.write_all(format!("{MARKER} {name}\t{case}\n").as_bytes());
    }
}

/// Write straight to the process's stderr rather than through `eprintln!`.
///
/// libtest captures the print macros and swallows a passing test's output;
/// this file's whole purpose is to *report a number*, so the report has to
/// survive being emitted by a test that passes.
fn report(text: &str) {
    let _ = std::io::stderr().lock().write_all(text.as_bytes());
}

/// The distinct `test`+`case` pairs in a census file.
///
/// Split out from the spawning so the parsing can be tested against text
/// instead of against a subprocess: the properties that matter — a pair reached
/// twice counts once, a line that is not a census line is not a pair, and a
/// line with no case name still yields its test — are properties of this
/// function.
fn census_pairs(text: &str) -> BTreeSet<String> {
    text.lines()
        .filter_map(|line| line.trim_end().strip_prefix(MARKER))
        .map(|rest| rest.trim().to_string())
        .filter(|pair| !pair.is_empty())
        .collect()
}

/// The distinct test names in a census file — the pairs with the case dropped.
fn census_names(text: &str) -> BTreeSet<String> {
    census_pairs(text)
        .into_iter()
        .map(|pair| match pair.split_once(TAB_CH) {
            Some((test, _)) => test.trim().to_string(),
            None => pair,
        })
        .filter(|name| !name.is_empty())
        .collect()
}

/// The separator between a test's name and its case's, in a census line.
const TAB_CH: char = '\t';

/// How many tests `--list` says this binary has, **not counting this file's**.
///
/// libtest lists one `<name>: test` line each and then a summary line, so the
/// suffix is what identifies a row. `None` means the output was not a listing
/// at all, which is a failure rather than a count of zero.
///
/// This module's own rows are excluded because the meter is not part of what it
/// measures: none of them can ever execute a Mode32 case, so counting them
/// dilutes the printed fraction, and the dilution would get *worse* every time
/// someone added a unit test to the parser below. The review caught it as
/// "the denominator counts the meter".
fn listed_tests(stdout: &str) -> Option<usize> {
    let rows = stdout
        .lines()
        .map(str::trim_end)
        .filter(|line| line.ends_with(": test"));
    let total = rows.clone().count();
    let mine = rows.filter(|line| line.starts_with("census::")).count();
    (total > 0).then_some(total - mine)
}

/// Did the child actually run a suite? Its exit status cannot answer that —
/// one iteration per case makes most of this binary's coverage checks unmet, so
/// a *correct* census run exits non-zero — but libtest's result line can.
fn ran_a_suite(text: &str) -> bool {
    text.lines().any(|line| line.starts_with("test result:"))
}

/// The census, and the ratchet under it.
///
/// Skipped on a host with no 32-bit code segment, exactly as every other
/// Mode32 test in this directory is: there the count is legitimately zero and
/// `REMU64_REQUIRE_MODE32=1` — which `cargo xtask gate` sets — is what makes
/// that loud instead of quiet.
#[test]
fn mode32_coverage_does_not_regress() {
    if std::env::var_os(CENSUS_CHILD_ENV).is_some() {
        // This *is* the census run. Counting from inside itself would recurse.
        // Keyed on the child marker rather than on `CENSUS_ENV`, because that
        // one used to be both the guard and `record`'s on-switch: exporting it
        // in a shell turned this whole check into a silent no-op. Only the
        // parent sets the marker, so a stray `CENSUS_ENV` can no longer
        // disable the ratchet — at worst it makes `record` also write to a
        // second file nobody reads.
        return;
    }
    if !host_supports_mode32() {
        return;
    }

    let exe = std::env::current_exe().expect("the test binary's own path");

    // A fresh path per run, and removed afterwards, so a count can never be
    // inflated by a previous run's names — a census file left behind would
    // describe a tree that no longer exists, which is the failure this whole
    // file is an argument against.
    let path = std::env::temp_dir().join(format!("remu64-mode32-census-{}.txt", process::id()));
    let _ = std::fs::remove_file(&path);

    let run = Command::new(&exe)
        .env(CENSUS_ENV, &path)
        .env(CENSUS_CHILD_ENV, "1")
        // One draw per case. The census asks which tests reach the Mode32
        // path, not how well they cover it, and 256 draws would cost a hundred
        // times as long to answer the same question.
        .env("REMU64_DIFF_ITERS", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("re-running this test binary for the Mode32 census");
    let stderr = String::from_utf8_lossy(&run.stderr).into_owned();
    let stdout = String::from_utf8_lossy(&run.stdout).into_owned();
    let census = std::fs::read_to_string(&path).unwrap_or_default();
    let _ = std::fs::remove_file(&path);
    assert!(
        ran_a_suite(&stdout) || ran_a_suite(&stderr),
        "the census run produced no libtest result line, so it did not run the \
         suite and its count of {} names means nothing.\nstdout:\n{stdout}\n\
         stderr:\n{stderr}",
        census_names(&census).len()
    );

    let listing = Command::new(&exe)
        .arg("--list")
        .env(CENSUS_ENV, &path)
        .env(CENSUS_CHILD_ENV, "1")
        .output()
        .expect("listing this test binary's tests");
    let _ = std::fs::remove_file(&path);
    let total = listed_tests(&String::from_utf8_lossy(&listing.stdout))
        .expect("`--list` did not produce a listing, so there is no denominator");

    let names = census_names(&census);
    let pairs = census_pairs(&census);
    let count = names.len();
    let cases = pairs.len();

    let mut text = format!(
        "\nMode32 coverage: {count} of {total} differential tests execute a case \
         in EngineMode::Mode32 (floor {MODE32_FLOOR}), running {cases} distinct \
         cases between them (floor {MODE32_CASE_FLOOR}).\n"
    );
    for name in &names {
        let mine = pairs
            .iter()
            .filter(|p| p.split_once(TAB_CH).map(|(t, _)| t) == Some(name.as_str()))
            .count();
        text.push_str(&format!("  {name}  ({mine} cases)\n"));
    }
    if count > MODE32_FLOOR || cases > MODE32_CASE_FLOOR {
        text.push_str(&format!(
            "  note: census.rs's floors are {MODE32_FLOOR}/{MODE32_CASE_FLOOR} \
             and should be raised to {count}/{cases}.\n"
        ));
    }
    report(&text);

    assert!(
        count >= MODE32_FLOOR,
        "Mode32 coverage fell to {count} tests, below the floor of \
         {MODE32_FLOOR}. Something that used to run a case in 32-bit mode no \
         longer does; the tests that still do are:\n{}",
        names
            .iter()
            .map(|n| format!("  {n}"))
            .collect::<Vec<_>>()
            .join("\n")
    );

    // The floor the review had to add. A test can go on reaching the Mode32
    // path while its roster is gutted, and the count above cannot see that:
    // twenty of twenty-one cases were deleted from one test and it stayed
    // green. This is the one that moves when a roster shrinks.
    assert!(
        cases >= MODE32_CASE_FLOOR,
        "Mode32 case coverage fell to {cases} distinct cases, below the floor \
         of {MODE32_CASE_FLOOR}, while {count} tests still reach the path — so a \
         roster was hollowed out rather than unhooked. The cases that still run \
         are:\n{}",
        pairs
            .iter()
            .map(|p| format!("  {}", p.replace(TAB_CH, " :: ")))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The two properties that make this a count of *tests* rather than of
    /// anything else: one test that reached the path twice is one, and two
    /// tests that reached it through the same helper are two.
    #[test]
    fn a_name_reached_twice_is_counted_once() {
        let stderr = "\
mode32-census: strings::string_rep_mode32
mode32-census: strings::string_rep_mode32
mode32-census: strings::string_repe_mode32
";
        assert_eq!(census_names(stderr).len(), 2);
    }

    /// Nothing but `record` writes the census file, but the marker is what
    /// makes that a property of the parser rather than an assumption about the
    /// file system: text the census did not write is not a name.
    #[test]
    fn unmarked_output_is_not_a_name() {
        let stderr = "\
running 269 tests
skipping: this host has no 32-bit code segment at selector 0x23
mode32-census: bcd::bcd_adjusts
test result: FAILED. 84 passed; 185 failed
";
        let names = census_names(stderr);
        assert_eq!(names.len(), 1);
        assert!(names.contains("bcd::bcd_adjusts"));
    }

    /// An empty census is a count of zero, not a parse error — and zero is
    /// below any floor, which is how a suite that stopped running its Mode32
    /// cases altogether reports itself.
    #[test]
    fn no_census_lines_is_zero_names() {
        assert!(census_names("running 0 tests\n").is_empty());
    }

    #[test]
    fn a_listing_is_counted_by_its_test_rows() {
        let stdout = "\
bcd::bcd_adjusts: test
decode::arpl_is_not_movsxd: test
strings::string_rep_mode32: test

3 tests, 0 benchmarks
";
        assert_eq!(listed_tests(stdout), Some(3));
    }

    /// The meter is not part of what it measures: this module's own rows come
    /// out of the denominator, or the printed fraction gets worse every time
    /// someone adds a unit test to the parser above.
    #[test]
    fn the_census_does_not_count_itself() {
        let stdout = "\
bcd::bcd_adjusts: test
census::mode32_coverage_does_not_regress: test
census::tests::a_name_reached_twice_is_counted_once: test

3 tests, 0 benchmarks
";
        assert_eq!(listed_tests(stdout), Some(1));
    }

    /// A case reached twice is one pair, and two cases under one test are two
    /// pairs while still being one name. This is the distinction the test-level
    /// floor could not make: a roster hollowed out from four cases to one keeps
    /// its name and loses three pairs.
    #[test]
    fn cases_are_counted_separately_from_the_tests_that_run_them() {
        let stderr = "\
mode32-census: stack32::the_stack_slot_is_four_bytes\tpush eax
mode32-census: stack32::the_stack_slot_is_four_bytes\tpush eax
mode32-census: stack32::the_stack_slot_is_four_bytes\tpop ecx
mode32-census: counters32::the_loop_family_counts_in_ecx\tloop
";
        assert_eq!(census_names(stderr).len(), 2);
        assert_eq!(census_pairs(stderr).len(), 3);
    }

    /// A line written before the case name existed still yields its test, so
    /// the name-level floor cannot be broken by a malformed line.
    #[test]
    fn a_line_without_a_case_is_still_a_name() {
        let stderr = "mode32-census: bcd::bcd_adjusts\n";
        let names = census_names(stderr);
        assert_eq!(names.len(), 1);
        assert!(names.contains("bcd::bcd_adjusts"));
    }

    /// Output that is not a listing must not be read as a denominator of zero,
    /// which would make `count of 0` and pass unnoticed.
    #[test]
    fn output_that_is_not_a_listing_has_no_count() {
        assert_eq!(listed_tests("error: could not run\n"), None);
    }

    /// The child's exit status is ignored, so this line is the only evidence
    /// that a suite ran at all.
    #[test]
    fn a_result_line_is_what_proves_the_child_ran() {
        assert!(ran_a_suite("test result: FAILED. 84 passed; 185 failed\n"));
        assert!(!ran_a_suite("error[E0432]: unresolved import\n"));
    }
}
