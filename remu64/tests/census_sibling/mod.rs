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
pub fn child_failed(success: bool, stdout: &str, stderr: &str) -> Option<String> {
    let text = format!("{stdout}\n{stderr}");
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

/// The part of a failed child's output that says why it failed: every
/// `panicked at` line and the lines after it, up to the next blank line or
/// `----` header. At most [`EXCERPT_LINES_PER_PANIC`] lines per panic and
/// [`EXCERPT_LINES`] in all, and then one `[... the rest is cut ...]` line;
/// each line is cut at [`EXCERPT_LINE_CHARS`].
///
/// A child's panic message can quote a grandchild's whole output, which is
/// how a failure that shows up only in context carries its reason. The
/// bounds keep one sibling from burying the rest. "Run it on its own" is no
/// answer to a failure that does not happen on its own.
pub fn failure_excerpt(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut lines = text.lines().peekable();
    'panics: while let Some(line) = lines.next() {
        if !line.contains("panicked at") {
            continue;
        }
        let mut in_this_panic = 0;
        let mut next = Some(line);
        while let Some(line) = next {
            if out.len() >= EXCERPT_LINES {
                out.push(CUT.to_string());
                break 'panics;
            }
            let mut line = line.trim_end().to_string();
            if line.chars().count() > EXCERPT_LINE_CHARS {
                line = line.chars().take(EXCERPT_LINE_CHARS).collect::<String>() + " [...]";
            }
            out.push(line);
            in_this_panic += 1;
            next = match lines.peek() {
                Some(peeked)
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
    out
}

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
        assert_eq!(why.len(), EXCERPT_LINES + 1, "{why:?}");
        assert_eq!(why.last().map(String::as_str), Some(CUT));
        assert_eq!(
            why.iter().filter(|l| l.contains("panicked at")).count(),
            EXCERPT_LINES.div_ceil(EXCERPT_LINES_PER_PANIC)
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
}
