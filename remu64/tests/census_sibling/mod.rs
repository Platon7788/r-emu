//! A census's judgement of one re-run sibling test binary: did it pass, and
//! if not, why, quoted from its own output (task GATEFLAKE-A).
//!
//! # Why this is a `#[path]` module in two binaries
//!
//! The two censuses that re-run siblings live in two crates, and neither can
//! depend on the other's test code: `remu64`'s hand-written census
//! (`tests/differential/census.rs`) and `rdex`'s `tests/api_census.rs`. Until
//! the follow-up review (F3) each carried its own copy of these functions,
//! and the copies were identical. This file is included by path, the way
//! `census_record/` is, so there is one copy. It is a directory, not a
//! `tests/*.rs` file, so it is not a test target of its own and does not
//! change the hand-written census's count of binaries.

/// Why a re-run sibling does not count as having run its suite whole, or
/// `None` if it does.
///
/// Only a child that exited successfully **and** printed `test result: ok`
/// ran everything it would have run. A child whose tests failed stopped each
/// failing test at its panic, so whatever it would have executed or called
/// after that point never happened. Its failing tests are named here, each
/// once (a child's panic can quote a grandchild's `test … FAILED` line for
/// the same test, which the merge gate's message showed twice), followed by
/// [`failure_excerpt`] of its output.
///
/// Stderr is quoted before stdout (task CENSUS-EXCERPT): an abort or a
/// fail-fast writes its one line there, and a sibling's stdout can be long
/// enough to fill the excerpt first.
pub fn child_failed(success: bool, stdout: &str, stderr: &str) -> Option<String> {
    let text = format!("{stderr}\n{stdout}");
    let passed = text.lines().any(|line| line.starts_with("test result: ok"));
    let failed_result = text
        .lines()
        .any(|line| line.starts_with("test result: FAILED"));
    if success && passed && !failed_result {
        return None;
    }
    let mut failing: Vec<&str> = Vec::new();
    for name in text.lines().filter_map(|line| {
        line.strip_prefix("test ")?
            .strip_suffix(" ... FAILED")
            .map(str::trim)
    }) {
        if !failing.contains(&name) {
            failing.push(name);
        }
    }
    let why = failure_excerpt(&text);
    Some(format!(
        "{}{}{}{}",
        if success {
            "exited successfully"
        } else {
            "exited unsuccessfully"
        },
        if passed && !failed_result {
            ""
        } else {
            ", without `test result: ok`"
        },
        if failing.is_empty() {
            String::new()
        } else {
            format!("; failing: {}", failing.join(", "))
        },
        if why.is_empty() {
            "; it printed no panic".to_string()
        } else {
            format!(
                ". Why, from its own output:\n      | {}",
                why.join("\n      | ")
            )
        }
    ))
}

/// [`child_failed`], and when the child failed, its whole stdout and stderr
/// saved to `<temp>/<census>-failed-<pid>-<stem>.txt`, whose path ends the
/// message (task CENSUS-EXCERPT). The excerpt is bounded; the file is not,
/// so the evidence a bound cut is still on disk after the census returns.
///
/// **Bound (fix round 1, m10): one file per census and stem.** Saving
/// first removes that census's earlier files for the same stem, whichever
/// process wrote them (`<census>-failed-<any pid>-<stem>.txt`), so TEMP
/// holds at most one per sibling that has ever failed, the latest; nothing
/// else in TEMP is touched.
pub fn child_failed_saved(
    census: &str,
    stem: &str,
    success: bool,
    stdout: &str,
    stderr: &str,
) -> Option<String> {
    let why = child_failed(success, stdout, stderr)?;
    let temp = std::env::temp_dir();
    let (prefix, suffix) = (format!("{census}-failed-"), format!("-{stem}.txt"));
    if let Ok(entries) = std::fs::read_dir(&temp) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let earlier = name
                .strip_prefix(&prefix)
                .and_then(|rest| rest.strip_suffix(&suffix))
                .is_some_and(|pid| !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()));
            if earlier {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
    let path = temp.join(format!("{census}-failed-{}-{stem}.txt", std::process::id()));
    let whole = format!("== stderr ==\n{stderr}\n== stdout ==\n{stdout}");
    Some(match std::fs::write(&path, whole) {
        Ok(()) => format!("{why}\n      full output: {}", path.display()),
        Err(error) => format!(
            "{why}\n      full output could not be saved to {}: {error}",
            path.display()
        ),
    })
}

/// The part of a failed child's output that says why it failed: every
/// `panicked at` line and the lines after it, up to the next blank line or
/// `----` header. At most [`EXCERPT_LINES_PER_PANIC`] lines per panic and
/// [`EXCERPT_LINES`] in all, and then one `[... the rest is cut ...]` line;
/// each line is cut at [`EXCERPT_LINE_CHARS`].
///
/// Before those, every line of the **whole** text that carries an abort or
/// fail-fast signature ([`ABORT_SIGNATURES`]) and is not already inside a
/// panic's lines, at most [`EXCERPT_ABORT_LINES`] of them (task
/// CENSUS-EXCERPT), then at most [`EXCERPT_GENERIC_ABORT_LINES`] of the
/// [`GENERIC_ABORT_SIGNATURES`] (fix round 1, m8). A process that aborts prints no `panicked at`: Rust's
/// `memory allocation of N bytes failed` ends in a fail-fast (0xc0000409)
/// with that one line on stderr. And a panic that quotes a grandchild's
/// output stops at the first blank line, which libtest's own output starts
/// with, so the grandchild's abort line came after the cut: seh_host_oracle's
/// 0xc0000409 under api_census reached the log as a panic with nothing after
/// `(exit code: 0xc0000409):`. First, so the cut never hides them.
///
/// A child's panic message can quote a grandchild's whole output, which is
/// how a failure that shows up only in context carries its reason. The
/// bounds keep one sibling from burying the rest. "Run it on its own" is no
/// answer to a failure that does not happen on its own.
pub fn failure_excerpt(text: &str) -> Vec<String> {
    let cut_line = |line: &str| {
        let line = line.trim_end();
        if line.chars().count() > EXCERPT_LINE_CHARS {
            line.chars().take(EXCERPT_LINE_CHARS).collect::<String>() + " [...]"
        } else {
            line.to_string()
        }
    };
    let mut panics = Vec::new();
    let mut quoted = std::collections::BTreeSet::new();
    let mut lines = text.lines().enumerate().peekable();
    'panics: while let Some((at, line)) = lines.next() {
        if !line.contains("panicked at") {
            continue;
        }
        let mut in_this_panic = 0;
        let mut next = Some((at, line));
        while let Some((at, line)) = next {
            if panics.len() >= EXCERPT_LINES {
                panics.push(CUT.to_string());
                break 'panics;
            }
            panics.push(cut_line(line));
            quoted.insert(at);
            in_this_panic += 1;
            next = match lines.peek() {
                Some((_, peeked))
                    if !peeked.trim().is_empty()
                        && !peeked.starts_with("---- ")
                        && in_this_panic < EXCERPT_LINES_PER_PANIC =>
                {
                    lines.next()
                }
                _ => None,
            };
        }
    }
    // Fix round 1, m8: the specific signatures first, under a cap of their
    // own, then the generic ones under theirs, so a list of NTSTATUS names
    // in an assertion cannot push out the allocation failure after it. A
    // line is quoted once, in the first class it matches.
    let has = |line: &str, signatures: &[&str]| signatures.iter().any(|sig| line.contains(sig));
    let unquoted = || {
        text.lines()
            .enumerate()
            .filter(|(at, _)| !quoted.contains(at))
            .map(|(_, line)| line)
    };
    let mut out: Vec<String> = unquoted()
        .filter(|line| has(line, ABORT_SIGNATURES))
        .map(cut_line)
        .take(EXCERPT_ABORT_LINES)
        .collect();
    out.extend(
        unquoted()
            .filter(|line| !has(line, ABORT_SIGNATURES) && has(line, GENERIC_ABORT_SIGNATURES))
            .map(cut_line)
            .take(EXCERPT_GENERIC_ABORT_LINES),
    );
    out.extend(panics);
    out
}

/// What a line that says a process aborted or was failed fast carries,
/// quoted by [`failure_excerpt`] wherever it is in the output, ahead of
/// [`GENERIC_ABORT_SIGNATURES`]: Rust's own abort messages, the fail-fast
/// code they end in, and a `panicked at` line past the panic excerpts' cut.
pub const ABORT_SIGNATURES: &[&str] = &[
    "memory allocation of",
    "fatal runtime error",
    "has overflowed its stack",
    "panicked at",
    "0xc0000409",
    "STATUS_STACK_BUFFER_OVERRUN",
];

/// Lines that may say a process was ended by the OS, and may also be an
/// assertion naming an NTSTATUS: quoted after [`ABORT_SIGNATURES`], under
/// their own cap.
pub const GENERIC_ABORT_SIGNATURES: &[&str] = &[
    "STATUS_",
    "exit code: 0xc",
    "exit code: 0xC",
    "error: process didn't exit successfully",
];

/// At most this many specific abort lines lead an excerpt.
pub const EXCERPT_ABORT_LINES: usize = 10;

/// At most this many generic abort lines follow the specific ones.
pub const EXCERPT_GENERIC_ABORT_LINES: usize = 4;

/// The line [`failure_excerpt`] ends with when it stopped at [`EXCERPT_LINES`].
pub const CUT: &str = "[... the rest is cut ...]";

/// Bounds on [`failure_excerpt`].
pub const EXCERPT_LINES: usize = 60;
pub const EXCERPT_LINES_PER_PANIC: usize = 15;
pub const EXCERPT_LINE_CHARS: usize = 400;

#[cfg(test)]
mod tests {
    use super::*;

    /// A failed child's reason is quoted from its own output.
    #[test]
    fn a_failed_childs_reason_is_quoted_from_its_output() {
        let output = "test a ... FAILED\n\nfailures:\n\n---- a stdout ----\n\nthread 'a' (1) panicked at x.rs:1:1:\nthe reason, line one\nline two\n\n---- b stdout ----\n";
        assert_eq!(
            failure_excerpt(output),
            vec![
                "thread 'a' (1) panicked at x.rs:1:1:".to_string(),
                "the reason, line one".to_string(),
                "line two".to_string()
            ]
        );
        let long = format!("thread 'a' panicked at y:\n{}\n", "z".repeat(1000));
        assert!(failure_excerpt(&long)[1].ends_with(" [...]"));
    }

    /// The documented bound holds with many-line panics too: at most
    /// [`EXCERPT_LINES`] lines, then the cut line (follow-up review F3: the
    /// first version checked the total only between panics, so a run of
    /// fifteen-line panics reached 74 lines).
    #[test]
    fn the_excerpt_never_passes_its_documented_bound() {
        let panic = format!(
            "thread 'a' panicked at y:\n{}\n",
            "a line\n".repeat(EXCERPT_LINES_PER_PANIC * 2)
        );
        let many = panic.repeat(20);
        let why = failure_excerpt(&many);
        // The panics past the cut lead as abort lines, under their own cap
        // (fix round 1, m8), so the whole stays bounded.
        assert_eq!(
            why.len(),
            EXCERPT_ABORT_LINES + EXCERPT_LINES + 1,
            "{why:?}"
        );
        assert_eq!(why.last().map(String::as_str), Some(CUT));
        assert_eq!(
            why.iter().filter(|l| l.contains("panicked at")).count(),
            EXCERPT_ABORT_LINES + EXCERPT_LINES.div_ceil(EXCERPT_LINES_PER_PANIC)
        );
    }

    /// A child counts only if it passed: a success exit and `test result:
    /// ok`. A failed one is named with its failing tests, each once.
    #[test]
    fn a_child_counts_only_if_it_passed_and_a_failing_name_is_listed_once() {
        let ok = "running 2 tests\ntest a ... ok\ntest b ... ok\n\ntest result: ok. 2 passed; 0 failed\n";
        assert_eq!(child_failed(true, ok, ""), None);
        let failed = "running 2 tests\ntest a ... ok\ntest b ... FAILED\nthe parent's panic quotes the child:\ntest b ... FAILED\n\ntest result: FAILED. 1 passed; 1 failed\n";
        let why = child_failed(false, failed, "").expect("a failed child");
        assert!(why.contains("exited unsuccessfully"), "{why}");
        assert!(why.contains("failing: b"), "{why}");
        assert!(!why.contains("failing: b, b"), "{why}");
        assert!(child_failed(true, failed, "").is_some());
        assert!(child_failed(false, ok, "").is_some());
    }

    /// Task CENSUS-EXCERPT, the shape of seh_host_oracle's 0xc0000409 under
    /// api_census: a child's panic quotes a grandchild's output, which starts
    /// with a blank line, and the grandchild's abort line comes after it.
    /// The panic's own lines stop at that blank line; the abort line must be
    /// quoted anyway.
    #[test]
    fn an_abort_line_after_a_blank_line_is_quoted() {
        let output = "\nrunning 1 test\ntest every_case ... FAILED\n\nfailures:\n\n---- every_case stdout ----\n\nthread 'every_case' (25080) panicked at rdex\\tests\\seh_host_oracle.rs:211:5:\nwith every arena away from its preferred address, the oracle did not pass (exit code: 0xc0000409):\n\nrunning 30 tests\ntest a ... ok\nmemory allocation of 64 bytes failed\n\n\ntest result: FAILED. 0 passed; 1 failed\n";
        let why = failure_excerpt(output);
        assert_eq!(
            why,
            vec![
                "memory allocation of 64 bytes failed".to_string(),
                "thread 'every_case' (25080) panicked at rdex\\tests\\seh_host_oracle.rs:211:5:"
                    .to_string(),
                "with every arena away from its preferred address, the oracle did not pass (exit code: 0xc0000409):".to_string(),
            ],
            "the abort line leads, and the exit-code line is quoted once, inside its panic"
        );
        // With no panic at all: the abort alone, after a leading blank line.
        let aborted = "\nmemory allocation of 8 bytes failed\nerror: process didn't exit successfully: `x.exe` (exit code: 0xc0000409, STATUS_STACK_BUFFER_OVERRUN)\n";
        assert_eq!(
            failure_excerpt(aborted),
            vec![
                "memory allocation of 8 bytes failed".to_string(),
                "error: process didn't exit successfully: `x.exe` (exit code: 0xc0000409, STATUS_STACK_BUFFER_OVERRUN)".to_string(),
            ]
        );
        // And the abort lines have their own bound.
        let flood = "fatal runtime error: x\n".repeat(EXCERPT_ABORT_LINES * 3);
        assert_eq!(failure_excerpt(&flood).len(), EXCERPT_ABORT_LINES);
    }

    /// Fix round 1, m8: a real abort outranks a generic `STATUS_` mention.
    /// A failed host-oracle child can list many NTSTATUS names outside its
    /// panic's lines; they must not push out the allocation failure that
    /// comes after them.
    #[test]
    fn a_real_abort_outranks_generic_status_mentions() {
        let mentions = "case STATUS_ACCESS_VIOLATION expected\n".repeat(12);
        let output = format!(
            "{mentions}thread 'a' (1) panicked at a.rs:1:1:\nthe oracle disagreed\n\nmemory allocation of 64 bytes failed\n"
        );
        let why = failure_excerpt(&output);
        assert_eq!(
            why.first().map(String::as_str),
            Some("memory allocation of 64 bytes failed"),
            "{why:?}"
        );
        assert!(
            why.iter().any(|l| l.contains("panicked at a.rs:1:1")),
            "{why:?}"
        );
        assert_eq!(
            why.iter()
                .filter(|l| l.contains("STATUS_ACCESS_VIOLATION"))
                .count(),
            EXCERPT_GENERIC_ABORT_LINES,
            "the generic mentions have a cap of their own: {why:?}"
        );
    }

    /// Stderr is quoted first: it is where an abort writes, and a child's
    /// stdout can fill the excerpt before it.
    #[test]
    fn a_failed_childs_stderr_is_quoted_before_its_stdout() {
        let stdout = "running 1 test\ntest a ... FAILED\n\n---- a stdout ----\nthread 'a' (1) panicked at a.rs:1:1:\nfrom stdout\n\ntest result: FAILED. 0 passed; 1 failed\n";
        let stderr = "thread 'b' (2) panicked at b.rs:2:2:\nfrom stderr\n";
        let why = child_failed(false, stdout, stderr).expect("a failed child");
        let (from_stderr, from_stdout) = (
            why.find("from stderr").expect("stderr is quoted"),
            why.find("from stdout").expect("stdout is quoted"),
        );
        assert!(from_stderr < from_stdout, "{why}");
    }

    /// A failed sibling's whole output is saved under TEMP, and the census
    /// message names the file.
    #[test]
    fn a_failed_siblings_whole_output_is_saved_and_named() {
        let stdout =
            "running 1 test\ntest a ... FAILED\n\ntest result: FAILED. 0 passed; 1 failed\n";
        let stderr = "\nmemory allocation of 64 bytes failed\n";
        let census = fixture_census("selftest");
        let why =
            child_failed_saved(&census, "stem", false, stdout, stderr).expect("a failed child");
        let path =
            std::env::temp_dir().join(format!("{census}-failed-{}-stem.txt", std::process::id()));
        assert!(
            why.ends_with(&format!("full output: {}", path.display())),
            "{why}"
        );
        let saved = std::fs::read_to_string(&path).expect("the saved output");
        let _ = std::fs::remove_file(&path);
        assert!(saved.contains(stdout) && saved.contains(stderr), "{saved}");
        let ok = "test result: ok. 1 passed; 0 failed\n";
        assert_eq!(child_failed_saved(&census, "ok", true, ok, ""), None);
    }

    /// A census name for one run of one test here, unique to this process
    /// and this call: `child_failed_saved` sweeps `<census>-failed-<any
    /// pid>-<stem>`, so a fixed name let two processes running these tests
    /// at once under one TEMP delete each other's files.
    fn fixture_census(role: &str) -> String {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let call = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        format!("census-sibling-{role}-{}-{call}", std::process::id())
    }

    /// **A concurrent run of these tests cannot delete this run's files**:
    /// in a gate the `differential` run and the mode32 census's re-run of
    /// that same binary ran `a_saved_failure_replaces_the_earlier_one_for_its_census_and_stem`
    /// at once under one TEMP, and one run's save swept the other's files
    /// (`<census>-failed-<any pid>-<stem>`). Here another run's saved file
    /// for the same test is written as that run would leave it, under a
    /// pid not this one; this run's save must leave it alone.
    #[test]
    fn a_concurrent_run_of_these_tests_keeps_its_saved_file() {
        let temp = std::env::temp_dir();
        let (theirs, mine) = (fixture_census("bound"), fixture_census("bound"));
        let their_file = temp.join(format!("{theirs}-failed-1-the_stem.txt"));
        std::fs::write(&their_file, "theirs").expect("the other run's saved failure");
        let failed = "test result: FAILED. 0 passed; 1 failed\n";
        let why = child_failed_saved(&mine, "the_stem", false, failed, "").expect("failed");
        let kept = their_file.exists();
        let _ = std::fs::remove_file(&their_file);
        let _ = std::fs::remove_file(
            temp.join(format!("{mine}-failed-{}-the_stem.txt", std::process::id())),
        );
        assert!(
            kept,
            "this run's save removed another run's file {}: {why}",
            their_file.display()
        );
    }

    /// Fix round 1, m10: one saved file per census and stem. Saving removes
    /// that census's earlier files for the same stem (another process's),
    /// and touches no other stem's and no other census's.
    #[test]
    fn a_saved_failure_replaces_the_earlier_one_for_its_census_and_stem() {
        let temp = std::env::temp_dir();
        let census = fixture_census("bound");
        let older = temp.join(format!("{census}-failed-1-the_stem.txt"));
        let other_stem = temp.join(format!("{census}-failed-1-x_the_stem.txt"));
        let other_census = temp.join(format!("{}-failed-1-the_stem.txt", fixture_census("other")));
        for path in [&older, &other_stem, &other_census] {
            std::fs::write(path, "old").expect("an earlier saved failure");
        }
        let failed = "test result: FAILED. 0 passed; 1 failed\n";
        let why = child_failed_saved(&census, "the_stem", false, failed, "").expect("failed");
        let mine = temp.join(format!(
            "{census}-failed-{}-the_stem.txt",
            std::process::id()
        ));
        let (older_gone, kept) = (
            !older.exists(),
            other_stem.exists() && other_census.exists() && mine.exists(),
        );
        for path in [&older, &other_stem, &other_census, &mine] {
            let _ = std::fs::remove_file(path);
        }
        assert!(
            older_gone,
            "the earlier file for this census and stem stays: {why}"
        );
        assert!(
            kept,
            "another stem's or census's file, or this one, went: {why}"
        );
    }
}
