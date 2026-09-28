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
}

impl CargoTestSummary {
    pub(crate) fn render(self) -> String {
        format!(
            "test-summary: {} binaries, {} passed, {} failed, {} ignored",
            self.binaries, self.passed, self.failed, self.ignored
        )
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
    for line in text.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("test result:") else {
            continue;
        };
        summary.binaries += 1;
        summary.passed += count_before_word(rest, "passed").unwrap_or(0);
        summary.failed += count_before_word(rest, "failed").unwrap_or(0);
        summary.ignored += count_before_word(rest, "ignored").unwrap_or(0);
    }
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
}
