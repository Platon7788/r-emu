//! The `test` step's totals, added up across every test binary.

/// One cargo test binary's printed totals, summed across a `--workspace` run.
///
/// Cargo prints `test result: ok. N passed; F failed; I ignored; ...` once per
/// test target. The gate used to inherit stdio and throw that line away, so a
/// green step could not say how many comparisons actually ran. Adding it up is
/// a summary, not a new oracle: leftover `ignored` after `REQUIRE_*` is
/// `#[ignore]` / cfg, not a host-capability skip.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct CargoTestSummary {
    pub(crate) binaries: usize,
    passed: usize,
    failed: usize,
    ignored: usize,
    failed_targets: usize,
    individual_failures: usize,
}

impl CargoTestSummary {
    pub(crate) fn render(self) -> String {
        let unit = if self.binaries == 1 {
            "binary"
        } else {
            "binaries"
        };
        let mut totals = format!(
            "test-summary: {} {unit}, {} passed, {} failed, {} ignored",
            self.binaries, self.passed, self.failed, self.ignored
        );
        // An interrupted binary has no final result line. Do not add the two
        // overlapping counts or present a count of lines as unique tests.
        if self.individual_failures > self.failed {
            totals.push_str(&format!(
                " (completed-binary totals; {} individual FAILED lines observed)",
                self.individual_failures
            ));
        }
        match self.failed_targets {
            0 => totals,
            1 => format!("{totals}; 1 failed target reported by Cargo"),
            n => format!("{totals}; {n} failed targets reported by Cargo"),
        }
    }
}

fn count_before_word(fragment: &str, word: &str) -> Option<usize> {
    let tokens: Vec<&str> = fragment.split_whitespace().collect();
    for i in 0..tokens.len() {
        let token = tokens[i].trim_matches(|c: char| !c.is_ascii_alphanumeric());
        if token == word && i > 0 {
            let n = tokens[i - 1].trim_matches(|c: char| !c.is_ascii_digit());
            if let Ok(v) = n.parse::<usize>() {
                return Some(v);
            }
        }
    }
    None
}

pub(crate) fn parse_cargo_test_summary(text: &str) -> CargoTestSummary {
    let mut summary = CargoTestSummary::default();
    // libtest only prints totals on normal completion. Cargo also gives a
    // rerun selector for each failed target (including doctests). These
    // counts overlap: do not add them, or infer unreported test cases.
    let mut failed_targets = std::collections::BTreeSet::new();
    for line in text.lines() {
        if let Some(name) = line
            .strip_prefix("test ")
            .and_then(|s| s.strip_suffix(" ... FAILED"))
            && !name.is_empty()
            && !name.chars().any(char::is_whitespace)
        {
            summary.individual_failures += 1;
        }
        if let Some(selector) = line
            .strip_prefix("error: test failed, to rerun pass `")
            .or_else(|| line.strip_prefix("error: doctest failed, to rerun pass `"))
            .and_then(|s| s.strip_suffix('`'))
            .filter(|s| !s.trim().is_empty() && !s.contains('`'))
        {
            failed_targets.insert(selector);
        }
        let line = line.trim();
        let Some(rest) = line.strip_prefix("test result:") else {
            continue;
        };
        summary.binaries += 1;
        summary.passed += count_before_word(rest, "passed").unwrap_or(0);
        summary.failed += count_before_word(rest, "failed").unwrap_or(0);
        summary.ignored += count_before_word(rest, "ignored").unwrap_or(0);
    }
    summary.failed_targets = failed_targets.len();
    summary
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::steps::GATE;

    #[test]
    fn cargo_test_summary_adds_up_across_binaries() {
        let log = concat!(
            "test result: ok. 12 passed; 0 failed; 3 ignored; 0 measured; 0 filtered out\n",
            "test result: ok. 40 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n",
        );
        let s = parse_cargo_test_summary(log);
        assert_eq!(s.binaries, 2, "{s:?}");
        assert_eq!(s.passed, 52, "{s:?}");
        assert_eq!(s.failed, 0, "{s:?}");
        assert_eq!(s.ignored, 3, "{s:?}");
        assert_eq!(
            s.render(),
            "test-summary: 2 binaries, 52 passed, 0 failed, 3 ignored"
        );
    }

    #[test]
    fn cargo_test_summary_is_empty_when_cargo_printed_no_result_lines() {
        let s = parse_cargo_test_summary("clippy check finished\n");
        assert_eq!(s, CargoTestSummary::default());
    }

    #[test]
    fn the_gate_test_step_is_the_one_that_gets_a_summary() {
        assert!(
            GATE.iter().any(|step| step.name == "test"),
            "the tee/summary path keys off step.name == \"test\""
        );
        assert_eq!(
            GATE.iter().filter(|step| step.name == "test").count(),
            1,
            "exactly one test step, or the summary would double-count"
        );
    }

    #[test]
    fn individual_failure_lines_survive_a_missing_binary_summary_without_double_counting() {
        let finished =
            "test suite::first ... FAILED\ntest result: FAILED. 3 passed; 1 failed; 0 ignored\n";
        assert_eq!(
            parse_cargo_test_summary(finished).render(),
            "test-summary: 1 binary, 3 passed, 1 failed, 0 ignored"
        );
        let interrupted = concat!(
            "test suite::second ... FAILED\r\n",
            "    test quoted ... FAILED\n",
            "test  ... FAILED\n",
            "test more words ... FAILED\n",
            "error: test failed, to rerun pass `--test second`\n"
        );
        assert_eq!(
            parse_cargo_test_summary(&format!("{finished}{interrupted}")).render(),
            "test-summary: 1 binary, 3 passed, 1 failed, 0 ignored (completed-binary totals; 2 individual FAILED lines observed); 1 failed target reported by Cargo"
        );
    }

    #[test]
    fn counts_distinct_cargo_failed_targets_independently_of_test_results() {
        let log = concat!(
            "test result: FAILED. 2 passed; 1 failed; 0 ignored; 0 measured\n",
            "error: test failed, to rerun pass `-p a --test suite`\n",
            "error: test failed, to rerun pass `-p a --test suite`\n",
            "error: test failed, to rerun pass `-p b --test suite`\r\n",
            "error: doctest failed, to rerun pass `-p a --doc`\n",
            "  error: test failed, to rerun pass `-p ignored --lib`\n",
            "error: test failed, to rerun pass ``\n",
            "error: test failed, to rerun pass `-p truncated --lib\n",
        );
        assert_eq!(
            parse_cargo_test_summary(log).render(),
            "test-summary: 1 binary, 2 passed, 1 failed, 0 ignored; 3 failed targets reported by Cargo"
        );
        assert_eq!(
            parse_cargo_test_summary("error: test failed, to rerun pass `--lib`").render(),
            "test-summary: 0 binaries, 0 passed, 0 failed, 0 ignored; 1 failed target reported by Cargo"
        );
    }
}
