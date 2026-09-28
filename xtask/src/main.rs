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
    use crate::gate::steps::GATE;
    use crate::gate::strict_env::ORACLE_STRICT_ENV;
    use crate::gate::tree::{DIGESTED_ROOTS, collect_inputs, workspace_relative};
    use crate::util::workspace_root;
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};

    /// The whole point of running the suite per mutant is that the suite is
    /// the thing doing the catching. If the differential oracle skips inside
    /// the mutant's test command, every mutant in the engine's arithmetic is
    /// scored for the wrong reason — and then written into a checked-in record
    /// that looks like a measurement.
    ///
    /// The expected set is not a literal list here on purpose: a list beside
    /// `ORACLE_STRICT_ENV` is exactly the trap `ORACLE_STRICT_ENV`'s own
    /// preamble warns about — a second place that has to be remembered and
    /// can drift. `find_strict_env_names` walks `remu64/tests/` and
    /// `rdex/tests/` the same way a human would `grep` before adding one, so
    /// a fifth `REMU64_REQUIRE_*`/`RDEX_REQUIRE_*` variable that lands in test
    /// code without being carried here fails this test by construction,
    /// rather than by someone remembering to update this test to match it.
    #[test]
    fn the_mutant_test_command_carries_every_oracle_strict_mode_variable() {
        let test = GATE
            .iter()
            .find(|step| step.name == "test")
            .expect("GATE has a `test` step");
        assert_eq!(test.env, ORACLE_STRICT_ENV);
        assert!(ORACLE_STRICT_ENV.iter().all(|(_, v)| *v == "1"));

        let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("xtask is a workspace member, one directory below the root");
        let mut referenced = BTreeSet::new();
        for tree in ["remu64/tests", "rdex/tests"] {
            find_strict_env_names(&workspace_root.join(tree), &mut referenced);
        }
        let carried: BTreeSet<&str> = ORACLE_STRICT_ENV.iter().map(|(k, _)| *k).collect();
        assert_eq!(
            referenced,
            carried.into_iter().map(String::from).collect(),
            "every REMU64_REQUIRE_*/RDEX_REQUIRE_* variable referenced under \
             remu64/tests/ or rdex/tests/ must be carried in ORACLE_STRICT_ENV \
             (found vs. carried differ above) — see the doc comment on \
             ORACLE_STRICT_ENV for why an unset variable is a silent skip, not \
             a loud one"
        );
    }

    /// Walk `dir` recursively and collect every `REMU64_REQUIRE_*` /
    /// `RDEX_REQUIRE_*` identifier appearing anywhere in a `.rs` file under
    /// it — in a `std::env::var("...")` call, a doc comment, an assertion
    /// message, wherever. Over-collecting a name mentioned only in prose is
    /// harmless; the test above compares sets and either variable class not
    /// being *executed* here defeats its own point.
    fn find_strict_env_names(dir: &Path, out: &mut BTreeSet<String>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                find_strict_env_names(&path, out);
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            strict_env_names_in(&text, out);
        }
    }

    /// The name-finding half of [`find_strict_env_names`], split out so the one
    /// rule it has can be checked against text instead of against a directory.
    fn strict_env_names_in(text: &str, out: &mut BTreeSet<String>) {
        for prefix in ["REMU64_REQUIRE_", "RDEX_REQUIRE_"] {
            let mut rest = text;
            while let Some(start) = rest.find(prefix) {
                let candidate = &rest[start..];
                let end = candidate
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .unwrap_or(candidate.len());
                // The bare prefix is the *family*, not a member of it:
                // `REMU64_REQUIRE_*` in a doc comment, and the literal that a
                // scanner like this one has to hold in order to find the family
                // at all — `remu64/tests/differential/census.rs` contains both,
                // because it scans the same way for the same reason. Neither is
                // a variable anything reads, and collecting one makes this test
                // demand that `ORACLE_STRICT_ENV` carry a name that cannot be
                // set.
                if end > prefix.len() {
                    out.insert(candidate[..end].to_string());
                }
                rest = &candidate[end.max(1)..];
            }
        }
    }

    /// A real name is found; the bare prefix is not a name.
    #[test]
    fn the_family_prefix_is_not_a_variable() {
        let mut found = BTreeSet::new();
        strict_env_names_in(
            "/// Every `REMU64_REQUIRE_*` variable, and the literal \
             \"REMU64_REQUIRE_\" a scanner holds.\n\
             std::env::var(\"REMU64_REQUIRE_AVX\");\n\
             std::env::var(\"RDEX_REQUIRE_WIN64_ORACLE\");\n",
            &mut found,
        );
        assert_eq!(
            found,
            ["RDEX_REQUIRE_WIN64_ORACLE", "REMU64_REQUIRE_AVX"]
                .into_iter()
                .map(String::from)
                .collect::<BTreeSet<String>>()
        );
    }

    /// The entries of [`PROSE_COUNTED_FILES`] that a checkout is allowed not to
    /// have. `CLAUDE.md` is `.gitignore`d, so it is present in a working
    /// checkout and absent from a worktree — and it is still the single most
    /// likely place for a hand-counted number to rot, so it is checked where it
    /// exists rather than dropped from the list.
    const PROSE_COUNTED_OPTIONAL: &[&str] = &["CLAUDE.md"];

    /// The prose this workspace checks its own counts against.
    ///
    /// **Not `docs/`.** `docs/plans/production.md` is a queue and a history, and
    /// this project's style is to quote a defect verbatim rather than edit it away
    /// — the row that recorded the stale "28: 18 and 10" wording *as the thing that
    /// was wrong* would be flagged by a scanner that cannot tell a quotation from a
    /// claim. A list of the files that *assert* counts, rather than a walk of
    /// everything that mentions one, is the difference.
    const PROSE_COUNTED_FILES: &[&str] = &[
        "CLAUDE.md",
        "README.md",
        "README.ru.md",
        "remu64/tests/mutants.recorded",
        "remu64/benches/perf.recorded",
        "xtask/src/main.rs",
    ];

    /// How far back from a name a numeral may sit and still be read as counting it.
    ///
    /// Thirty characters, which is about four words. Wide enough to reach across
    /// the one or two words prose puts between a number and the thing it counts —
    /// "18 штук `…`", "19 of the `…`" — and narrow enough that an unrelated number
    /// in the previous sentence is not read as a claim. The cost of getting this
    /// wrong in the wide direction is a false failure on a true document, which is
    /// the expensive kind.
    const COUNTED_CLAIM_REACH: usize = 30;

    /// English number words this scanner reads, because a count written out is
    /// still a count and `mutants.recorded` wrote "twenty-two" for twenty-nine.
    const NUMBER_WORDS: &[(&str, usize)] = &[
        ("one", 1),
        ("two", 2),
        ("three", 3),
        ("four", 4),
        ("five", 5),
        ("six", 6),
        ("seven", 7),
        ("eight", 8),
        ("nine", 9),
        ("ten", 10),
        ("eleven", 11),
        ("twelve", 12),
        ("thirteen", 13),
        ("fourteen", 14),
        ("fifteen", 15),
        ("sixteen", 16),
        ("seventeen", 17),
        ("eighteen", 18),
        ("nineteen", 19),
        ("twenty", 20),
        ("twenty-one", 21),
        ("twenty-two", 22),
        ("twenty-three", 23),
        ("twenty-four", 24),
        ("twenty-five", 25),
        ("twenty-six", 26),
        ("twenty-seven", 27),
        ("twenty-eight", 28),
        ("twenty-nine", 29),
        ("thirty", 30),
    ];

    /// Whether `c` may stand immediately before a numeral that counts something.
    ///
    /// The point of the rule is `REMU64_REQUIRE_AVX512F=1`: `512` and `1` are both
    /// runs of digits in a line that is *about* the strict-mode variables, and
    /// neither is counting them. A numeral that counts is preceded by a space or by
    /// markdown emphasis, never by `=` or by a letter.
    fn numeral_may_open_here(c: char) -> bool {
        c.is_whitespace() || matches!(c, '(' | '*' | '[' | '«' | '"' | '`')
    }

    /// Characters a claim does not reach back across.
    ///
    /// Without these the scan is wrong on exactly the documents it has to read.
    /// A markdown table puts "sets all ten. |" immediately before the next
    /// row's variable name, and a coverage row puts "89.1% |" there;
    /// [`ORACLE_STRICT_ENV`] itself puts one entry's value and its comma before
    /// the next entry's name. None of those numbers counts anything, and all
    /// three sit well inside [`COUNTED_CLAIM_REACH`]. A numeral that counts a
    /// thing is in the same clause as the thing.
    const CLAIM_STOPS: &[char] = &['.', '|', ';', ')', ',', '!', '?'];

    /// The value of the last numeral in `window`, if it has one.
    ///
    /// `window` is the text immediately before a name, so the *last* numeral is the
    /// nearest one — "28: 18 штук" is a claim about 18 and a claim about 28, and
    /// the one adjacent to the name is the one this reads.
    fn last_counted_numeral(window: &str) -> Option<usize> {
        let chars: Vec<char> = window.chars().collect();
        let mut end = chars.len();
        while end > 0 {
            // A word, right-to-left: skip what is not part of one, then take
            // it — and give up the moment the skip leaves the clause, because
            // a number in the previous cell or the previous entry is not
            // counting what this one names.
            while end > 0 && !chars[end - 1].is_alphanumeric() {
                if CLAIM_STOPS.contains(&chars[end - 1]) {
                    return None;
                }
                end -= 1;
            }
            if end == 0 {
                return None;
            }
            let mut start = end;
            while start > 0 && (chars[start - 1].is_alphanumeric() || chars[start - 1] == '-') {
                start -= 1;
            }
            let word: String = chars[start..end].iter().collect();
            let word = word.trim_matches('-').to_ascii_lowercase();
            let opens = start == 0 || numeral_may_open_here(chars[start - 1]);
            if opens {
                if let Ok(value) = word.parse::<usize>() {
                    return Some(value);
                }
                if let Some((_, value)) = NUMBER_WORDS.iter().find(|(w, _)| *w == word) {
                    return Some(*value);
                }
            }
            end = start;
        }
        None
    }

    /// Every "<numeral> … <name>" in `text`: what it claims, and where.
    ///
    /// Returns `(byte offset of the name, claimed count)` for each occurrence of
    /// `name` that has a numeral within [`COUNTED_CLAIM_REACH`] characters before
    /// it. An occurrence with no numeral in reach is not a claim and is not
    /// returned — prose is allowed to name a thing without counting it, and the
    /// fix for a stale count is usually to stop printing one.
    fn counted_claims(text: &str, name: &str) -> Vec<(usize, usize)> {
        let mut claims = Vec::new();
        let mut from = 0usize;
        while let Some(offset) = text[from..].find(name) {
            let at = from + offset;
            let before = &text[..at];
            let reach: String = before
                .chars()
                .rev()
                .take(COUNTED_CLAIM_REACH)
                .collect::<Vec<char>>()
                .into_iter()
                .rev()
                .collect();
            if let Some(value) = last_counted_numeral(&reach) {
                claims.push((at, value));
            }
            from = at + name.len();
        }
        claims
    }

    /// Which line of `text` the byte at `offset` is on, counting from 1.
    fn line_of(text: &str, offset: usize) -> usize {
        text[..offset].bytes().filter(|b| *b == b'\n').count() + 1
    }

    /// The strict-mode variable families and how many of each [`ORACLE_STRICT_ENV`]
    /// actually holds — derived, which is the whole point.
    fn strict_env_families() -> Vec<(String, usize)> {
        let remu64 = "REMU64_REQUIRE_";
        let rdex = "RDEX_REQUIRE_";
        vec![remu64, rdex]
            .into_iter()
            .map(|family| {
                let count = ORACLE_STRICT_ENV
                    .iter()
                    .filter(|(key, _)| key.starts_with(family))
                    .count();
                (family.to_string(), count)
            })
            .collect()
    }

    /// **A number in a paragraph, claiming to count something a command can
    /// count for itself.**
    ///
    /// `xtask` already has a test that derives [`ORACLE_STRICT_ENV`] from the
    /// sources rather than from prose. What it could not do is stop the prose
    /// from printing a different number beside it, and the prose has now done
    /// that three times: `mutants.recorded`'s header said the list held
    /// twenty-two when it held twenty-nine, and both READMEs printed a total
    /// and a split that were a wave out of date — in the same sentence that
    /// tells the reader not to hand-count it there.
    ///
    /// **What this can and cannot see.** It reads a numeral that sits within
    /// [`COUNTED_CLAIM_REACH`] characters before a family's name and holds it
    /// to the derived count. A sentence that says "the list holds twenty-two"
    /// without naming the family is not caught, and neither is a number in a
    /// file outside [`PROSE_COUNTED_FILES`]. It is a lint against the shape the
    /// mistake has actually taken three times, not a proof that no prose lies.
    #[test]
    fn no_prose_number_claims_to_count_the_strict_mode_variables() {
        let workspace = workspace_root();
        let families = strict_env_families();
        let total = ORACLE_STRICT_ENV.len();
        assert!(
            families.iter().all(|(_, count)| *count > 0),
            "both families must be derivable, or this test is checking prose against zero"
        );

        let mut scanned = 0usize;
        let mut mentions = 0usize;
        let mut offences = Vec::new();
        for rel in PROSE_COUNTED_FILES {
            let path = rel
                .split('/')
                .fold(workspace.clone(), |acc, part| acc.join(part));
            let text = match std::fs::read_to_string(&path) {
                Ok(text) => text,
                // `CLAUDE.md` is in `.gitignore`. It is where a working
                // checkout keeps its instructions, it is where this count is
                // most often written, and a fresh clone or a worktree does not
                // have one. Listing it and skipping it when it is absent checks
                // it wherever it exists rather than not checking it anywhere.
                Err(_) if PROSE_COUNTED_OPTIONAL.contains(rel) => continue,
                Err(e) => panic!("{rel} is in PROSE_COUNTED_FILES and unreadable: {e}"),
            };
            scanned += 1;
            for (family, count) in &families {
                mentions += text.matches(family.as_str()).count();
                for (at, claimed) in counted_claims(&text, family) {
                    if claimed != *count && claimed != total {
                        offences.push(format!(
                            "{rel}:{}: reads as a claim that there are {claimed} of `{family}*`, and ORACLE_STRICT_ENV holds {count} of that family, {total} in all",
                            line_of(&text, at)
                        ));
                    }
                }
            }
        }

        assert!(
            scanned + PROSE_COUNTED_OPTIONAL.len() >= PROSE_COUNTED_FILES.len(),
            "only {scanned} of {} prose files were readable, and at most {} of them may be absent",
            PROSE_COUNTED_FILES.len(),
            PROSE_COUNTED_OPTIONAL.len()
        );
        assert!(
            mentions > 0,
            "no file in PROSE_COUNTED_FILES names either family, so this scan read nothing it could have judged. **Zero *claims* is the right answer and is not asserted here**: the fix this lint recommends is to stop printing the number, and a clean checkout without CLAUDE.md currently prints none. What has to be true for the scan to mean anything is that it found the names at all, and the unit tests below are where the matcher is shown to work on text that does count."
        );
        assert!(
            offences.is_empty(),
            "{} prose number(s) count something this workspace derives, and disagree with it. The fix is to take the number out of the sentence, not to correct it: ORACLE_STRICT_ENV is the list, and a paragraph that repeats its length is a second copy that nothing re-takes.\n{}",
            offences.len(),
            offences.join("\n")
        );
    }

    /// The scanner has to read a count that is one word away from the name it
    /// counts, because that is the form the live defect took — in Russian, with
    /// a classifier between the numeral and the name.
    #[test]
    fn a_count_separated_from_the_name_by_a_word_is_still_a_claim() {
        let family = format!("REMU64{}", "_REQUIRE_");
        let text = format!("(**28**: 18 штук `{family}*` для возможностей");
        assert_eq!(
            counted_claims(&text, &family),
            vec![(text.find(&family).expect("present"), 18)]
        );
    }

    /// And the first thing it must not do: read a digit that is part of a name
    /// as a count of the names around it.
    #[test]
    fn a_digit_inside_a_variable_name_is_not_a_count() {
        let family = format!("REMU64{}", "_REQUIRE_");
        let text = format!("`{family}AVX=1` / `{family}AVX512F=1` / `..._MODE32`");
        let claims = counted_claims(&text, &family);
        assert_eq!(claims, Vec::new(), "{claims:?}");
    }

    /// Prose is allowed to name a thing without counting it — that is the fix
    /// this lint recommends, so it had better not be an offence.
    #[test]
    fn naming_a_family_without_a_number_is_not_a_claim() {
        let family = format!("RDEX{}", "_REQUIRE_");
        let text = format!("every strict-mode variable set (`{family}*` for the oracles)");
        assert_eq!(counted_claims(&text, &family), Vec::new());
    }

    /// A number written out is still a number, which is how the twenty-two got
    /// in.
    #[test]
    fn a_count_written_as_a_word_is_read_as_one() {
        let family = format!("RDEX{}", "_REQUIRE_");
        let text = format!("plus ten `{family}*` for the host oracles");
        assert_eq!(
            counted_claims(&text, &family),
            vec![(text.find(&family).expect("present"), 10)]
        );
        let stale = format!("the strict-mode list holds twenty-two `{family}*`");
        assert_eq!(
            counted_claims(&stale, &family),
            vec![(stale.find(&family).expect("present"), 22)]
        );
    }

    // ---- the census record and the README cells that quote it ---------

    /// The record the READMEs' census numbers are held to. Written by the
    /// three censuses, one `[section]` each, under `REMU64_CENSUS_BLESS=1`
    /// (the differential census) and `RDEX_CENSUS_BLESS=1` (`rdex`'s
    /// structure and API censuses); each census checks its own section
    /// against what it measured on every other run. The gate's tree digest
    /// covers it like every `.recorded` file.
    const CENSUS_RECORD_PATH: &str = "remu64/tests/census.recorded";

    /// The prose that quotes the record, through
    /// `<!-- census:key -->value<!-- /census -->` markers. Both carry the
    /// same keys: a number one README quotes and the other does not is a
    /// translation that has drifted.
    const CENSUS_QUOTING_FILES: &[&str] = &["README.md", "README.ru.md"];

    const CENSUS_MARKER_OPEN: &str = "<!-- census:";
    const CENSUS_MARKER_CLOSE: &str = "<!-- /census -->";

    /// Whether `value` is a number the way the record and the cells spell
    /// one: digits, with at most one `.` decimal point.
    fn is_census_number(value: &str) -> bool {
        let mut parts = value.split('.');
        let whole = parts.next().unwrap_or("");
        let fraction = parts.next();
        parts.next().is_none()
            && !whole.is_empty()
            && whole.bytes().all(|b| b.is_ascii_digit())
            && fraction.is_none_or(|f| !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()))
    }

    /// Whether `value` is an ISO date, which is what a `measured:` line holds.
    fn is_iso_date(value: &str) -> bool {
        let bytes = value.as_bytes();
        bytes.len() == 10
            && bytes[4] == b'-'
            && bytes[7] == b'-'
            && bytes
                .iter()
                .enumerate()
                .all(|(i, b)| matches!(i, 4 | 7) || b.is_ascii_digit())
    }

    /// The record's keys and values, every section flattened into one map —
    /// a README marker names a key alone, so a key may live in one section
    /// only. A section's `measured:` date is exposed as `<section>_measured`
    /// with the section's hyphens made underscores, so prose can quote the
    /// date a section was taken on and be held to it.
    ///
    /// The writers have their own parser (`remu64/tests/census_record/`);
    /// this one is deliberately separate, so the checker and the writers do
    /// not share a bug.
    fn parse_census_record(
        text: &str,
    ) -> Result<std::collections::BTreeMap<String, String>, String> {
        let mut values = std::collections::BTreeMap::new();
        let mut section: Option<String> = None;
        for (index, raw) in text.lines().enumerate() {
            let line_no = index + 1;
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(name) = line.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
                let name = name.trim();
                if name.is_empty() || !name.bytes().all(|b| b.is_ascii_lowercase() || b == b'-') {
                    return Err(format!(
                        "line {line_no}: `[{name}]` is not a section name (lowercase words joined by `-`)"
                    ));
                }
                section = Some(name.to_string());
                continue;
            }
            let Some(current) = section.as_deref() else {
                return Err(format!(
                    "line {line_no}: `{line}` sits before any `[section]` header, so no census owns it"
                ));
            };
            let Some((key, value)) = line.split_once(':') else {
                return Err(format!("line {line_no}: `{line}` is not `key: value`"));
            };
            let (key, value) = (key.trim(), value.trim());
            let (key, ok) = if key == "measured" {
                (
                    format!("{}_measured", current.replace('-', "_")),
                    is_iso_date(value),
                )
            } else {
                (key.to_string(), is_census_number(value))
            };
            if !key
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            {
                return Err(format!(
                    "line {line_no}: `{key}` is not a snake_case key, so no README marker could name it"
                ));
            }
            if !ok {
                return Err(format!(
                    "line {line_no}: `{key}: {value}` is not a number a README cell spells (digits with at most one decimal point; `measured:` takes an ISO date)"
                ));
            }
            if values.insert(key.clone(), value.to_string()).is_some() {
                return Err(format!(
                    "line {line_no}: `{key}` appears twice; a README marker names a key alone, so a key belongs to one section"
                ));
            }
        }
        Ok(values)
    }

    /// One `<!-- census:key -->value<!-- /census -->` marker, and where.
    #[derive(Debug, PartialEq, Eq)]
    struct CensusQuote {
        line: usize,
        key: String,
        value: String,
    }

    /// Every marker in `text`, or the lines whose markers are malformed.
    fn census_quotes(text: &str) -> Result<Vec<CensusQuote>, Vec<String>> {
        let mut quotes = Vec::new();
        let mut malformed = Vec::new();
        for (index, line) in text.lines().enumerate() {
            let line_no = index + 1;
            let mut rest = line;
            while let Some(at) = rest.find(CENSUS_MARKER_OPEN) {
                let after_open = &rest[at + CENSUS_MARKER_OPEN.len()..];
                let Some(key_end) = after_open.find(" -->") else {
                    malformed.push(format!(
                        "line {line_no}: a `{CENSUS_MARKER_OPEN}` with no ` -->` closing the key"
                    ));
                    break;
                };
                let key = after_open[..key_end].trim();
                let after_key = &after_open[key_end + " -->".len()..];
                let Some(value_end) = after_key.find(CENSUS_MARKER_CLOSE) else {
                    malformed.push(format!(
                        "line {line_no}: marker `{key}` has no `{CENSUS_MARKER_CLOSE}` on its line"
                    ));
                    break;
                };
                let value = after_key[..value_end].trim();
                if value.contains(CENSUS_MARKER_OPEN) {
                    malformed.push(format!(
                        "line {line_no}: marker `{key}` opens again before it closes"
                    ));
                    break;
                }
                quotes.push(CensusQuote {
                    line: line_no,
                    key: key.to_string(),
                    value: value.to_string(),
                });
                rest = &after_key[value_end + CENSUS_MARKER_CLOSE.len()..];
            }
        }
        if malformed.is_empty() {
            Ok(quotes)
        } else {
            Err(malformed)
        }
    }

    /// `cell` with every marker's key and value removed, so that what is
    /// left is the prose around the numbers.
    fn without_census_markers(cell: &str) -> String {
        let mut out = String::new();
        let mut rest = cell;
        while let Some(at) = rest.find(CENSUS_MARKER_OPEN) {
            out.push_str(&rest[..at]);
            match rest[at..].find(CENSUS_MARKER_CLOSE) {
                Some(end) => rest = &rest[at + end + CENSUS_MARKER_CLOSE.len()..],
                None => {
                    rest = "";
                }
            }
        }
        out.push_str(rest);
        out
    }

    /// The numerals in `cell` that stand outside every marker: a run of
    /// digits, with `.` or `,` allowed between digits, that opens where a
    /// counting numeral may ([`numeral_may_open_here`]) — so `x86`, `remu64`
    /// and `P1.15` are words and `2283` is a number.
    fn bare_census_numerals(cell: &str) -> Vec<String> {
        let chars: Vec<char> = without_census_markers(cell).chars().collect();
        let mut found = Vec::new();
        let mut i = 0;
        while i < chars.len() {
            if !chars[i].is_ascii_digit() {
                i += 1;
                continue;
            }
            let start = i;
            while i < chars.len()
                && (chars[i].is_ascii_digit()
                    || (matches!(chars[i], '.' | ',')
                        && i + 1 < chars.len()
                        && chars[i + 1].is_ascii_digit()))
            {
                i += 1;
            }
            let opens = start == 0 || numeral_may_open_here(chars[start - 1]);
            let closes = i == chars.len() || !chars[i].is_alphanumeric();
            if opens && closes {
                found.push(chars[start..i].iter().collect());
            }
        }
        found
    }

    /// A README value as the record spells it: the Russian README writes a
    /// decimal comma (`94,4`), and that is the same number.
    fn census_value_as_recorded(value: &str) -> String {
        value.replace(',', ".")
    }

    /// The cells of a markdown table row, outer pipes dropped.
    fn table_cells(line: &str) -> Vec<&str> {
        let inner = line.trim().trim_start_matches('|').trim_end_matches('|');
        inner.split('|').map(str::trim).collect()
    }

    /// What is wrong with `text`'s quotes of `record`, and the keys it quotes.
    ///
    /// Three shapes, each named with the file and line so a reader can go
    /// straight to the cell: a marker naming a key the record does not hold;
    /// a marker whose value is not the record's — the stale cell, with both
    /// numbers in the message; and, in a census table row, a number in the
    /// Measured or Ready cell that sits outside every marker, which is a
    /// number nothing re-takes. The third is scoped to those two cells of
    /// rows that carry a marker: the What cell names things (`64-bit`, `2×2`)
    /// and the Printed-by cell is a command, and neither is a measurement.
    fn census_offences(
        rel: &str,
        text: &str,
        record: &std::collections::BTreeMap<String, String>,
    ) -> (BTreeSet<String>, Vec<String>) {
        let mut offences = Vec::new();
        let mut quoted = BTreeSet::new();
        match census_quotes(text) {
            Err(malformed) => {
                offences.extend(malformed.into_iter().map(|m| format!("{rel}:{m}")));
            }
            Ok(quotes) => {
                for quote in quotes {
                    quoted.insert(quote.key.clone());
                    match record.get(&quote.key) {
                        None => offences.push(format!(
                            "{rel}:{}: marker `{}` names a key {CENSUS_RECORD_PATH} does not hold. The record's keys are: {}",
                            quote.line,
                            quote.key,
                            record.keys().cloned().collect::<Vec<_>>().join(", ")
                        )),
                        Some(recorded) if census_value_as_recorded(&quote.value) != *recorded => {
                            offences.push(format!(
                                "{rel}:{}: `{}` is {} in the README and {recorded} in {CENSUS_RECORD_PATH}. The record is what the census measured; the cell is prose. Move the cell onto the record, or — if the record is the stale one — re-take it with the section's BLESS command and commit both.",
                                quote.line, quote.key, quote.value
                            ));
                        }
                        Some(_) => {}
                    }
                }
            }
        }
        for (index, line) in text.lines().enumerate() {
            if !line.trim_start().starts_with('|') || !line.contains(CENSUS_MARKER_OPEN) {
                continue;
            }
            let cells = table_cells(line);
            let what = cells.first().copied().unwrap_or("");
            for (label, cell) in [("Measured", cells.get(1)), ("Ready", cells.get(2))] {
                let Some(cell) = cell else { continue };
                for numeral in bare_census_numerals(cell) {
                    offences.push(format!(
                        "{rel}:{}: `{numeral}` in the {label} cell of the row {what} is a number outside any census marker, so nothing re-takes it. Put it in the record under a key and wrap it as `{CENSUS_MARKER_OPEN}key -->{numeral}{CENSUS_MARKER_CLOSE}`, or take it out of the row.",
                        index + 1
                    ));
                }
            }
        }
        (quoted, offences)
    }

    /// **The README's census numbers are the record's, and nothing else.**
    ///
    /// Both READMEs quote what the three censuses print — the CODE64 and
    /// CODE32 partitions, the Mode32 counts, the hand-written population, the
    /// PE and minidump structure counts, the API shim counts — and until
    /// hardening wave 5 they quoted them as prose. Prose ages: the Russian
    /// README said `89,1%` of the shims were called while the English one
    /// said `89.7%`, and no test could say which was the measurement. Now
    /// every such number is a `<!-- census:key -->value<!-- /census -->`
    /// marker over `remu64/tests/census.recorded`, which the censuses write
    /// and check, and this test holds the markers to the record.
    ///
    /// Red on: a marker whose value is not the record's (naming the key and
    /// both values); a marker naming a key the record lacks; a number in the
    /// Measured or Ready cell of a census table row that sits outside every
    /// marker; a key one README quotes and the other does not; a record key
    /// no README quotes (a diary line — the number has a floor in its census,
    /// and the record is for what the READMEs say). Dates (`*_measured`) may
    /// go unquoted.
    #[test]
    fn the_readme_numbers_are_the_recorded_ones() {
        let workspace = workspace_root();
        let read = |rel: &str| -> String {
            let path = rel
                .split('/')
                .fold(workspace.clone(), |acc, part| acc.join(part));
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{rel} is unreadable: {e}"))
        };
        let record = parse_census_record(&read(CENSUS_RECORD_PATH))
            .unwrap_or_else(|e| panic!("{CENSUS_RECORD_PATH}: {e}"));
        assert!(
            record.keys().any(|k| !k.ends_with("_measured")),
            "{CENSUS_RECORD_PATH} holds no number, so there is nothing to hold the READMEs to; take it with the three censuses' BLESS commands"
        );

        let mut offences = Vec::new();
        let mut quoted_by: Vec<(&str, BTreeSet<String>)> = Vec::new();
        for rel in CENSUS_QUOTING_FILES {
            let text = read(rel);
            let (quoted, found) = census_offences(rel, &text, &record);
            assert!(
                !quoted.is_empty(),
                "{rel} carries no census marker this test can read, so it would be checking nothing about it:\n{}",
                found.join("\n")
            );
            offences.extend(found);
            quoted_by.push((rel, quoted));
        }

        let (first, first_keys) = &quoted_by[0];
        for (rel, keys) in &quoted_by[1..] {
            let only_here: Vec<&String> = keys.difference(first_keys).collect();
            let only_there: Vec<&String> = first_keys.difference(keys).collect();
            if !only_here.is_empty() || !only_there.is_empty() {
                offences.push(format!(
                    "{rel} and {first} do not quote the same keys — the translation has drifted. Only in {rel}: {only_here:?}; only in {first}: {only_there:?}"
                ));
            }
        }
        let unquoted: Vec<&String> = record
            .keys()
            .filter(|k| !k.ends_with("_measured") && !first_keys.contains(*k))
            .collect();
        if !unquoted.is_empty() {
            offences.push(format!(
                "{CENSUS_RECORD_PATH} holds {unquoted:?}, which no README quotes. The record is for the numbers the READMEs say; a number with no reader has its floor in its census, and a line here is a diary."
            ));
        }

        assert!(
            offences.is_empty(),
            "{} README census number(s) are not the record's:\n{}",
            offences.len(),
            offences.join("\n")
        );
    }

    fn census_record_of(pairs: &[(&str, &str)]) -> std::collections::BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    /// Rule 3 for the cell: one number moved in the README and not in the
    /// record, and the red names the key and both values.
    #[test]
    fn a_readme_cell_that_left_the_record_is_red_naming_the_key_and_both_values() {
        let record = census_record_of(&[("code64_covered", "2283"), ("code64_total", "2418")]);
        let readme = "| **64-bit ISA** | <!-- census:code64_covered -->2290<!-- /census --> covered of <!-- census:code64_total -->2418<!-- /census --> | `██████████` | cmd |\n";
        let (quoted, offences) = census_offences("README.md", readme, &record);
        assert_eq!(quoted.len(), 2);
        assert_eq!(offences.len(), 1, "{offences:?}");
        let red = &offences[0];
        assert!(red.starts_with("README.md:1:"), "{red}");
        assert!(
            red.contains("`code64_covered` is 2290 in the README and 2283 in"),
            "{red}"
        );
    }

    /// Rule 3 for the row: a number in the Measured or Ready cell of a census
    /// row that no marker wraps is a number nothing re-takes.
    #[test]
    fn a_bare_number_in_a_census_row_is_red_and_the_what_cell_is_not_scanned() {
        let record = census_record_of(&[("api_population", "174"), ("api_called_pct", "89.7")]);
        let row = "| **rdex shims, 2×2 of x86-64** | <!-- census:api_population -->174<!-- /census --> registered · 18 called by nothing | `█████████░` <!-- census:api_called_pct -->89.7<!-- /census -->% (was 89.1%) | `RDEX_REQUIRE_API_CENSUS=1 cargo test -p rdex` |\n";
        let (_, offences) = census_offences("README.md", row, &record);
        assert_eq!(offences.len(), 2, "{offences:?}");
        assert!(
            offences[0].contains("`18` in the Measured cell"),
            "{}",
            offences[0]
        );
        assert!(
            offences[1].contains("`89.1` in the Ready cell"),
            "{}",
            offences[1]
        );
        assert!(
            offences
                .iter()
                .all(|o| !o.contains("`2`") && !o.contains("`64`") && !o.contains("`1`")),
            "{offences:?}"
        );
    }

    #[test]
    fn a_marker_naming_a_key_the_record_lacks_is_red() {
        let record = census_record_of(&[("code64_covered", "2283")]);
        let (_, offences) = census_offences(
            "README.ru.md",
            "<!-- census:code64_coverd -->2283<!-- /census -->",
            &record,
        );
        assert_eq!(offences.len(), 1, "{offences:?}");
        assert!(
            offences[0].contains("marker `code64_coverd` names a key"),
            "{}",
            offences[0]
        );
        assert!(offences[0].contains("code64_covered"), "{}", offences[0]);
    }

    #[test]
    fn a_marker_left_open_is_red_rather_than_ignored() {
        let record = census_record_of(&[("a", "1")]);
        let (_, offences) = census_offences("README.md", "<!-- census:a -->1", &record);
        assert_eq!(offences.len(), 1, "{offences:?}");
        assert!(
            offences[0].contains("no `<!-- /census -->`"),
            "{}",
            offences[0]
        );
    }

    /// The Russian README writes `94,4%`; the record writes `94.4`.
    #[test]
    fn the_russian_decimal_comma_is_the_recorded_number() {
        let record = census_record_of(&[("code64_covered_pct", "94.4")]);
        let (_, offences) = census_offences(
            "README.ru.md",
            "| a | b | `██████████` (<!-- census:code64_covered_pct -->94,4<!-- /census -->% покрыто) | c |",
            &record,
        );
        assert_eq!(offences, Vec::<String>::new());
    }

    #[test]
    fn a_number_glued_to_a_word_is_a_word() {
        assert_eq!(
            bare_census_numerals("x86-64 remu64 P1.15 `██████████`"),
            Vec::<String>::new()
        );
        assert_eq!(
            bare_census_numerals("2283 covered · 0 uncovered of 2418"),
            ["2283", "0", "2418"]
        );
        assert_eq!(
            bare_census_numerals("(94.4% covered, 5,6% argued)"),
            ["94.4", "5,6"]
        );
        assert_eq!(
            bare_census_numerals("<!-- census:k -->2283<!-- /census --> covered · 135 exempt"),
            ["135"]
        );
    }

    #[test]
    fn the_record_parser_reads_sections_dates_and_numbers_and_refuses_the_rest() {
        let text = "# preamble\n\n[differential-census]\nmeasured: 2026-09-18\ncode64_covered: 2283\ncode64_covered_pct: 94.4\n\n[api-census]\nmeasured: 2026-09-19\napi_population: 174\n";
        let record = parse_census_record(text).expect("parses");
        assert_eq!(record["code64_covered"], "2283");
        assert_eq!(record["code64_covered_pct"], "94.4");
        assert_eq!(record["differential_census_measured"], "2026-09-18");
        assert_eq!(record["api_census_measured"], "2026-09-19");
        assert_eq!(record["api_population"], "174");

        let refused = [
            ("a: 1\n", "before any"),
            ("[a]\nx: 1\n[b]\nx: 2\n", "appears twice"),
            ("[a]\nX: 1\n", "not a snake_case key"),
            ("[a]\nx: one\n", "not a number"),
            ("[a]\nx: 1.2.3\n", "not a number"),
            ("[a]\nx: 1,5\n", "not a number"),
            ("[a]\nmeasured: yesterday\n", "not a number"),
            ("[A]\nx: 1\n", "not a section name"),
            ("[a]\nx 1\n", "not `key: value`"),
        ];
        for (text, expected) in refused {
            let error = parse_census_record(text).expect_err(text);
            assert!(error.contains(expected), "{text:?}: {error}");
        }
    }

    /// The checked-in record parses, and holds every section a census writes.
    #[test]
    fn the_checked_in_census_record_has_a_section_per_census() {
        let path = CENSUS_RECORD_PATH
            .split('/')
            .fold(workspace_root(), |acc, part| acc.join(part));
        let text =
            std::fs::read_to_string(&path).expect("remu64/tests/census.recorded is checked in");
        let record = parse_census_record(&text).expect("the checked-in record parses");
        for section in ["differential_census", "structure_census", "api_census"] {
            assert!(
                record.contains_key(&format!("{section}_measured")),
                "{CENSUS_RECORD_PATH} has no dated `[{}]` section",
                section.replace('_', "-")
            );
        }
    }

    // -----------------------------------------------------------------
    // Spaces baked into the middle of a message
    //
    // A `\` at the end of a line inside a string literal is a *string
    // continuation escape*: rustc drops the newline and the leading whitespace
    // of the next line, so a message can be indented in the source and still
    // read as one sentence. `rustfmt` is allowed to **rejoin** such a literal
    // when it decides the pieces fit differently, and when it does, the
    // indentation that used to be stripped becomes ordinary spaces inside the
    // string. What a reader then sees is
    //
    //     RAX counts the iterations that          actually ran
    //
    // and a message with a ten-space hole in the middle of a clause has already
    // started to mislead the person it was written for.
    //
    // The rule is checked against the *sources* rather than against a rendered
    // message, because the defect is invisible at a glance in both, and because
    // `cargo fmt` is what creates it: this has to hold *after* the formatter
    // has had its say, not before.

    /// How many spaces between two non-space characters make it the defect.
    ///
    /// Two spaces after a full stop is a typographic choice someone may have
    /// meant. Three or more in the middle of a clause is not a choice anyone
    /// makes on purpose in prose.
    const BAKED_RUN: usize = 3;

    /// Literals whose runs of spaces are a **value** rather than prose, each
    /// with the reason it is excused. Matched against the literal's own text,
    /// so an entry excuses one literal and reaches nothing else.
    ///
    /// Deliberately short, and it is meant to stay short: a list a reader
    /// checks is worth more than a list a reader trusts, and the moment this
    /// grows it stops being evidence and becomes a suppression file. The three
    /// structural cases — indentation that follows a newline *in the message*,
    /// a line of a laid-out block, and a label padded out to its `:` — are
    /// handled by rule in [`RunTracker::close`] instead, because a rule can be
    /// read once where a list has to be read every time.
    const BAKED_RUN_EXEMPT: &[(&str, &str)] = &[
        (
            "AMD64 Emulator",
            "the CPUID brand string: forty-eight exact bytes the emulator reports \
             about itself across leaves 0x80000002..=0x80000004, padded to the \
             width the architecture fixes. A value, not a message — shortening \
             the run changes what remu64 claims to be, and \
             machine_identity_hook_test.rs exists to notice when it moves",
        ),
        (
            "usage: cargo xtask <task>",
            "the task listing is a two-column table — task name, then what the \
             task does — and its rows are indented by one space, which is below \
             the width at which an indent is read as a block. The runs are what \
             put the second column where a reader can scan it",
        ),
    ];

    /// One baked run: where it is, how long, and enough of the text around it
    /// to recognise without opening the file.
    #[derive(Debug, PartialEq, Eq)]
    struct BakedRun {
        line: usize,
        column: usize,
        spaces: usize,
        excerpt: String,
    }

    /// Every baked run in one Rust source file.
    ///
    /// This **lexes** rather than searches, and the two things a scanner like
    /// this gets wrong are both about knowing what it is inside of.
    ///
    /// A plain per-line search for a run of spaces reported sixty-eight lines
    /// across this tree, because text like
    ///
    /// ```text
    /// "in"),        // in eax, dx
    /// ```
    ///
    /// puts a run between a closing quote and a comment, where it is not in the
    /// string at all. A scan that widens to whole literals but keeps no comment
    /// state does worse — 306 hits — because one `"` inside a `//` comment
    /// flips it into a literal it never leaves. So: comments (line, block and
    /// doc) are skipped, block comments nest, char literals are told apart from
    /// lifetimes, and a run is only ever reported from between a string
    /// literal's own quotes.
    ///
    /// Literals are tracked **across source lines**, which is the case a
    /// per-line scan cannot see: a multi-line literal's interior lines are
    /// fragments that begin with neither a quote nor a word, and a run sitting
    /// on one of them is exactly as baked as a run on a rejoined single line.
    ///
    /// Raw strings are lexed and their contents left alone. A raw string has no
    /// escapes, so it can carry no continuation for `rustfmt` to rejoin and the
    /// defect cannot be created in one; every run inside one was typed on
    /// purpose, and this tree uses them for fixtures whose spacing is the
    /// fixture.
    fn baked_runs_in(source: &str) -> Vec<BakedRun> {
        let chars: Vec<char> = source.chars().collect();
        let mut found = Vec::new();
        let mut index = 0usize;
        let mut line = 1usize;
        while index < chars.len() {
            let here = chars[index];
            if here == '\n' {
                line += 1;
                index += 1;
            } else if here == '/' && chars.get(index + 1) == Some(&'/') {
                while index < chars.len() && chars[index] != '\n' {
                    index += 1;
                }
            } else if here == '/' && chars.get(index + 1) == Some(&'*') {
                index = skip_block_comment(&chars, index, &mut line);
            } else if here == '\'' {
                index = skip_quote_or_lifetime(&chars, index, &mut line);
            } else if starts_a_token(&chars, index) {
                match scan_string_literal(&chars, index, &mut line, &mut found) {
                    Some(after) => index = after,
                    None => index += 1,
                }
            } else {
                index += 1;
            }
        }
        found
    }

    /// Past a block comment, counting the lines it spans. They nest in Rust, so
    /// the depth is real and not decoration.
    fn skip_block_comment(chars: &[char], at: usize, line: &mut usize) -> usize {
        let mut index = at + 2;
        let mut depth = 1usize;
        while index < chars.len() && depth > 0 {
            if chars[index] == '/' && chars.get(index + 1) == Some(&'*') {
                depth += 1;
                index += 2;
            } else if chars[index] == '*' && chars.get(index + 1) == Some(&'/') {
                depth -= 1;
                index += 2;
            } else {
                if chars[index] == '\n' {
                    *line += 1;
                }
                index += 1;
            }
        }
        index
    }

    /// Past a char literal, or past the quote that opens a lifetime.
    ///
    /// A lifetime is a single quote that never closes, so mistaking one for a
    /// char literal would swallow the rest of the file up to the next quote —
    /// including every string literal in between.
    fn skip_quote_or_lifetime(chars: &[char], at: usize, line: &mut usize) -> usize {
        if chars.get(at + 1) == Some(&'\\') {
            let mut index = at + 2;
            while index < chars.len() && chars[index] != '\'' {
                if chars[index] == '\n' {
                    *line += 1;
                }
                index += 1;
            }
            index + 1
        } else if chars.get(at + 2) == Some(&'\'') {
            at + 3
        } else {
            at + 1
        }
    }

    /// Whether a token could begin here, rather than this being the middle of
    /// an identifier: the `b` and `r` in `abort` open no byte string.
    fn starts_a_token(chars: &[char], at: usize) -> bool {
        let could_open = matches!(chars[at], '"' | 'r' | 'b' | 'c');
        let boundary = at == 0 || !(chars[at - 1].is_alphanumeric() || chars[at - 1] == '_');
        could_open && boundary
    }

    /// Whether the escape beginning at `at` (the index of its `\`) denotes a
    /// space, and how many source characters it spans.
    ///
    /// `\x20` and `\u{20}` **are** spaces, and this tree writes one deliberately
    /// at the head of a continuation line so the leading space of an output line
    /// survives the continuation escape that would otherwise eat it. A scanner
    /// that read `\x20` as an ordinary character would call every one of those
    /// indented lines a hole in a sentence.
    fn escape_is_a_space(chars: &[char], at: usize) -> Option<usize> {
        let tail: String = chars[at..chars.len().min(at + 6)].iter().collect();
        if tail.starts_with("\\x20") {
            Some(4)
        } else if tail.starts_with("\\u{20}") {
            Some(6)
        } else {
            None
        }
    }

    /// The run of spaces currently open inside one string literal, and what
    /// stands on either side of it.
    struct RunTracker {
        /// How many spaces long, so far.
        run: usize,
        /// Where it started: source line, and index into the file's characters.
        run_line: usize,
        run_at: usize,
        /// Whether an ordinary character of the message precedes it. False at
        /// the start of the literal and after every newline the message itself
        /// carries.
        anchored: bool,
        /// The first non-space character of the message's current line, and how
        /// many spaces stood in front of it.
        line_head: Option<char>,
        leading_spaces: usize,
        /// The last non-space character before the run.
        previous: Option<char>,
        /// Whether a space has already been seen on this line, and — recorded
        /// when the `:` itself was read — whether the most recent `:` closed the
        /// line's very first word. `run:` does; `"it failed":` does not.
        space_seen: bool,
        colon_closed_first_word: bool,
        /// What has been found so far, before the exemption list is consulted.
        runs: Vec<BakedRun>,
    }

    impl RunTracker {
        fn new(at: usize, line: usize) -> Self {
            RunTracker {
                run: 0,
                run_line: line,
                run_at: at,
                anchored: false,
                line_head: None,
                leading_spaces: 0,
                previous: None,
                space_seen: false,
                colon_closed_first_word: false,
                runs: Vec::new(),
            }
        }

        /// One space of the message, however it was spelled in the source.
        fn space(&mut self, at: usize, line: usize) {
            if self.run == 0 {
                self.run_at = at;
                self.run_line = line;
            }
            self.run += 1;
            self.space_seen = true;
            if self.line_head.is_none() {
                self.leading_spaces += 1;
            }
        }

        /// A newline the *message* carries. What follows it is that line's
        /// indentation, and deliberate.
        fn newline(&mut self) {
            self.run = 0;
            self.anchored = false;
            self.line_head = None;
            self.leading_spaces = 0;
            self.previous = None;
            self.space_seen = false;
            self.colon_closed_first_word = false;
        }

        /// A continuation escape: rustc removes the newline and the whitespace
        /// after it, so nothing there reaches the message and the characters on
        /// either side of it end up adjacent.
        fn continuation(&mut self) {
            self.run = 0;
        }

        /// One ordinary character of the message, which is what closes a run.
        fn ordinary(&mut self, chars: &[char], ch: char) {
            self.close(chars, Some(ch));
            self.anchored = true;
            self.run = 0;
            if ch == ':' {
                self.colon_closed_first_word = !self.space_seen;
            }
            self.line_head.get_or_insert(ch);
            self.previous = Some(ch);
        }

        /// Record the run that `next` just ended — or, when `next` is `None`,
        /// the run that ran into the literal's closing quote — unless it is
        /// layout rather than a hole in a sentence.
        fn close(&mut self, chars: &[char], next: Option<char>) {
            if self.run < BAKED_RUN || !self.anchored {
                // Nothing of the message precedes it: this is the indentation
                // of a continuation line, which is how a laid-out message is
                // written.
                return;
            }
            // A label padded out to a column before its separator. Nobody
            // writes `word   : value` in a sentence, and every report this tree
            // prints is built out of exactly that shape.
            if next == Some(':') {
                return;
            }
            // The gap *after* such a separator — but only where the `:` closed
            // the line's first word, which is what makes it a label. A `:` deep
            // inside a sentence closes a clause, and the hole after it is a
            // hole: `... flattened to "it failed":          {error}` is the
            // defect, `run:      {}` is a column.
            if self.previous == Some(':') && self.colon_closed_first_word {
                return;
            }
            // A line of a laid-out block rather than a line of prose: a line
            // indented as a block, or the `#` comment header of a generated
            // file. Those blocks are column tables whose spacing is their
            // content — `remu64/tests/isa_surface.expected` is compared byte for
            // byte — and no sentence in this tree opens with a `#` or with an
            // indent this deep. One or two leading spaces is a list bullet, not
            // a block, and stays in scope.
            if self.line_head == Some('#') || self.leading_spaces >= BAKED_RUN {
                return;
            }
            self.runs.push(BakedRun {
                line: self.run_line,
                column: column_of(chars, self.run_at),
                spaces: self.run,
                excerpt: excerpt(chars, self.run_at, self.run),
            });
        }
    }

    /// Scan one string literal starting at `at` (which may carry a `b`, `c`
    /// and/or `r` prefix), push any baked run it holds, and answer the index
    /// just past its closing quote. `None` if no literal starts here after all.
    fn scan_string_literal(
        chars: &[char],
        at: usize,
        line: &mut usize,
        found: &mut Vec<BakedRun>,
    ) -> Option<usize> {
        let mut index = at;
        if matches!(chars.get(index), Some('b') | Some('c')) {
            index += 1;
        }
        let raw = chars.get(index) == Some(&'r');
        if raw {
            index += 1;
        }
        let mut hashes = 0usize;
        while raw && chars.get(index) == Some(&'#') {
            hashes += 1;
            index += 1;
        }
        if chars.get(index) != Some(&'"') {
            return None;
        }
        index += 1;
        if raw {
            return Some(skip_raw_string(chars, index, hashes, line));
        }

        let mut content = String::new();
        let mut tracker = RunTracker::new(index, *line);
        let end = loop {
            if index >= chars.len() {
                break chars.len();
            }
            let here = chars[index];
            if here == '"' {
                // A run that ran into the closing quote is padding out to a
                // fixed width — which is a *value*, and a value is what
                // BAKED_RUN_EXEMPT is for.
                tracker.close(chars, None);
                break index + 1;
            }
            if here == '\\' {
                if let Some(width) = escape_is_a_space(chars, index) {
                    tracker.space(index, *line);
                    content.push(' ');
                    index += width;
                    continue;
                }
                match chars.get(index + 1) {
                    None => break chars.len(),
                    Some('\n') | Some('\r') => {
                        index += 1;
                        while index < chars.len() && chars[index].is_whitespace() {
                            if chars[index] == '\n' {
                                *line += 1;
                            }
                            index += 1;
                        }
                        tracker.continuation();
                    }
                    Some('n') | Some('r') => {
                        tracker.newline();
                        content.push('\n');
                        index += 2;
                    }
                    // Every other escape is one ordinary character.
                    Some(other) => {
                        tracker.ordinary(chars, *other);
                        content.push(*other);
                        index += 2;
                    }
                }
                continue;
            }
            if here == '\n' || here == '\r' {
                if here == '\n' {
                    *line += 1;
                    content.push('\n');
                }
                tracker.newline();
                index += 1;
                continue;
            }
            if here == ' ' {
                tracker.space(index, *line);
                content.push(' ');
                index += 1;
                continue;
            }
            tracker.ordinary(chars, here);
            content.push(here);
            index += 1;
        };

        if !BAKED_RUN_EXEMPT
            .iter()
            .any(|(needle, _)| content.contains(needle))
        {
            found.append(&mut tracker.runs);
        }
        Some(end)
    }

    /// Past a raw string's closing quote and hashes, counting the lines it
    /// spans.
    fn skip_raw_string(chars: &[char], from: usize, hashes: usize, line: &mut usize) -> usize {
        let mut index = from;
        while index < chars.len() {
            if chars[index] == '\n' {
                *line += 1;
            }
            if chars[index] == '"'
                && (0..hashes).all(|offset| chars.get(index + 1 + offset) == Some(&'#'))
            {
                return index + 1 + hashes;
            }
            index += 1;
        }
        index
    }

    /// The 1-based column `at` sits at on its source line.
    fn column_of(chars: &[char], at: usize) -> usize {
        let start = chars[..at]
            .iter()
            .rposition(|c| *c == '\n')
            .map_or(0, |p| p + 1);
        at - start + 1
    }

    /// The text on either side of a run, clipped to its own source line, so a
    /// failure shows the hole rather than only a coordinate.
    fn excerpt(chars: &[char], at: usize, run: usize) -> String {
        const AROUND: usize = 42;
        let line_start = chars[..at]
            .iter()
            .rposition(|c| *c == '\n')
            .map_or(0, |p| p + 1);
        let line_end = chars[at..]
            .iter()
            .position(|c| *c == '\n')
            .map_or(chars.len(), |p| at + p);
        let from = at.saturating_sub(AROUND).max(line_start);
        let to = (at + run + AROUND).min(line_end);
        let mut text = String::new();
        if from > line_start {
            text.push('…');
        }
        text.extend(chars[from..to].iter());
        if to < line_end {
            text.push('…');
        }
        text
    }

    /// Every `.rs` file under the roots [`tree_digest`] digests.
    fn rust_sources_under_digested_roots(workspace: &Path) -> Vec<PathBuf> {
        let mut paths = Vec::new();
        for root in DIGESTED_ROOTS {
            collect_inputs(&workspace.join(root), &mut paths).expect("walking a crate directory");
        }
        paths.retain(|path| path.extension().and_then(|e| e.to_str()) == Some("rs"));
        paths.sort();
        paths
    }

    /// No message in this workspace carries a run of spaces `rustfmt` baked
    /// into the middle of it.
    #[test]
    fn no_string_literal_carries_indentation_baked_into_the_middle_of_it() {
        let workspace = workspace_root();
        let sources = rust_sources_under_digested_roots(&workspace);
        assert!(
            sources.len() > 100,
            "the walk found only {} .rs files under {DIGESTED_ROOTS:?}; a scan that found nothing to scan proves nothing",
            sources.len()
        );

        let mut offences = Vec::new();
        for path in &sources {
            let text = std::fs::read_to_string(path).expect("reading a source file");
            let rel = workspace_relative(&workspace, path);
            for run in baked_runs_in(&text) {
                offences.push(format!(
                    "{rel}:{}:{}: {} spaces in `{}`",
                    run.line, run.column, run.spaces, run.excerpt
                ));
            }
        }

        assert!(
            offences.is_empty(),
            "{} string-literal run(s) of {BAKED_RUN}+ spaces sit in the middle of a message. A backslash continuation strips the source indentation; rustfmt rejoining the literal turns that indentation into spaces the reader sees. Rewrite the message so it reads as one sentence — a single long source line is fine, rustfmt leaves long literals alone — or, if the run is a value rather than prose, add the literal to BAKED_RUN_EXEMPT with the reason:\n{}",
            offences.len(),
            offences.join("\n")
        );
    }

    /// The combinators whose argument is evaluated whether or not it is used.
    /// `ok_or_else`, `unwrap_or_else`, `or_else`, `map_or_else` and `then`
    /// take a closure instead.
    const EAGER_COMBINATORS: &[&str] =
        &[".ok_or(", ".unwrap_or(", ".or(", ".map_or(", ".then_some("];

    /// Where `source` hands an eager combinator an `EmulatorError` it builds on
    /// the spot, as `(line, excerpt)`. Whitespace between the parenthesis and
    /// the error is skipped, because rustfmt breaks exactly these calls across
    /// lines; a match that sits after `//` on its own line is prose, not code.
    fn eager_errors_in(source: &str) -> Vec<(usize, String)> {
        let mut found = Vec::new();
        for combinator in EAGER_COMBINATORS {
            for (at, _) in source.match_indices(combinator) {
                let line_start = source[..at].rfind('\n').map_or(0, |p| p + 1);
                if source[line_start..at].contains("//") {
                    continue;
                }
                let mut rest = source[at + combinator.len()..].trim_start();
                if let Some(inner) = rest.strip_prefix("Err(") {
                    rest = inner.trim_start();
                }
                while let Some(inner) = ["crate::", "remu64::", "error::"]
                    .iter()
                    .find_map(|prefix| rest.strip_prefix(prefix))
                {
                    rest = inner;
                }
                if rest.starts_with("EmulatorError::") {
                    let line = source[..at].matches('\n').count() + 1;
                    let line_end = source[at..].find('\n').map_or(source.len(), |p| at + p);
                    found.push((line, source[line_start..line_end].trim().to_string()));
                }
            }
        }
        found.sort();
        found
    }

    /// **No memory backing or engine path builds an `EmulatorError` on its
    /// success path** (task PERFREG).
    ///
    /// `OwnedMemory::permissions` and `MemoryTrait::read` answered a hit with
    /// `find_region(..).ok_or(EmulatorError::UnmappedMemory { .. })?`, which
    /// builds the error on every call and drops it on every hit. That cost
    /// nothing while `EmulatorError`'s drop glue was a leaf LLVM inlined and
    /// folded away for a variant it could see. `6064b55` (ERRSIZE) boxed two
    /// payloads that own a `String`, the glue grew a stack frame and a
    /// non-tail call, and it stopped being inlined: 5 out-of-line call sites
    /// at `6eb1857`, 237 at `6064b55`, in a `codegen-units=1` build of the
    /// `ratios` bench. Three of them ran per instruction — the executability
    /// check twice, through a `check_executable` that the call pushed over the
    /// inlining threshold, and the fetch once. `hot_loop` went from 39.0 to
    /// 48.6 ns at `6064b55` (the controller's bisect, cg1), and main
    /// (`d06115e`) retired 12% more instructions than `6eb1857` at cg1 (PMC).
    /// The story and the figures are in `remu64/benches/perf.recorded`'s
    /// PERFREG note.
    ///
    /// The fix does not depend on the glue's size, which is why it is the fix:
    /// an error built only on the miss is never dropped on the hit. Clippy
    /// will not keep it that way — `unnecessary_lazy_evaluations` calls
    /// `ok_or_else(|| EmulatorError::Variant { .. })` needless and asks for
    /// the eager form back, which is why four of the sites are `let .. else`
    /// — so this check does, and its message names that way out.
    ///
    /// It is a text scan for a literal `EmulatorError::` (optionally behind
    /// `Err(` and `crate::`/`remu64::`/`error::`), so it does **not** see: an
    /// eager call to a helper that returns one (`.ok_or(unmapped(a))`, which
    /// also runs on every hit — a helper, `#[cold]` or not, belongs inside the
    /// closure or the `else`, where this check has no opinion on it); an alias
    /// (`Self::Error::`, `E::`); an error built into a local and dropped on
    /// the hit; or a line on which `//` appears earlier inside a string
    /// literal. It sees every one of the twelve sites that existed. The scope
    /// is every crate's `src/` on purpose, cold paths included: which paths
    /// are hot is not visible to a text scan, and building the error only on
    /// the failure is never wrong. Tests and benches are not scanned.
    #[test]
    fn no_engine_or_memory_path_builds_an_error_it_may_drop_on_success() {
        let workspace = workspace_root();
        let sources: Vec<PathBuf> = rust_sources_under_digested_roots(&workspace)
            .into_iter()
            .filter(|path| {
                let rel = workspace_relative(&workspace, path);
                rel.split('/').nth(1) == Some("src") && !rel.starts_with("xtask/")
            })
            .collect();
        assert!(
            sources.len() > 50,
            "the walk found only {} .rs files under the crates' src/ directories; a scan that found nothing to scan proves nothing",
            sources.len()
        );

        let mut offences = Vec::new();
        for path in &sources {
            let text = std::fs::read_to_string(path).expect("reading a source file");
            let rel = workspace_relative(&workspace, path);
            for (line, excerpt) in eager_errors_in(&text) {
                offences.push(format!("{rel}:{line}: {excerpt}"));
            }
        }

        assert!(
            offences.is_empty(),
            "{} call(s) build an EmulatorError as the argument of an eager combinator, so the error is constructed on every call and dropped on every success. Since 6064b55 that drop is an out-of-line call, and on a per-instruction path it cost hot_loop about 20% (task PERFREG, remu64/benches/perf.recorded). Build the error only on the failure. `let Some(x) = .. else {{ return Err(EmulatorError::..) }};` works everywhere. The closure form (ok_or_else, unwrap_or_else, or_else, map_or_else, then) works only when a field is computed: when every field is a plain value, clippy's unnecessary_lazy_evaluations, a gate step under -D warnings, calls the closure needless and asks for the eager form back:\n{}",
            offences.len(),
            offences.join("\n")
        );
    }

    /// The eager shape is found across the line break rustfmt puts in it, and
    /// behind `Err(` and a path prefix.
    #[test]
    fn an_eager_error_is_found_in_the_shapes_rustfmt_writes() {
        let err = ["Emulator", "Error::UnmappedMemory {"].concat();
        let source = format!(
            "let r = self\n    .find_region(a)\n    .ok_or({err}\n        address: a,\n    }})?;\nlet p = q.unwrap_or(Err(crate::{err} }}));\nlet c = d.then_some({err} }});\n"
        );
        let found = eager_errors_in(&source);
        assert_eq!(
            found.iter().map(|(line, _)| *line).collect::<Vec<_>>(),
            vec![3, 6, 7],
            "{found:?}"
        );
    }

    /// The lazy forms, a different error type and a comment are not offences.
    #[test]
    fn a_lazy_error_a_comment_and_another_type_are_not_eager_errors() {
        let err = ["Emulator", "Error::UnmappedMemory {"].concat();
        let source = format!(
            "let r = x.ok_or_else(|| {err} }})?;\nlet s = y.ok_or(Other::Missing)?;\n// was `.ok_or({err} }})`\nlet t = z.or_else(|_| Err({err} }}));\n"
        );
        assert_eq!(eager_errors_in(&source), Vec::new());
    }

    /// The fixtures below are built at run time rather than written out, so
    /// that a scanner reading *this* file does not find its own examples.
    fn spaces(n: usize) -> String {
        " ".repeat(n)
    }

    /// A hole in the middle of a sentence is the whole point.
    #[test]
    fn a_run_between_two_words_of_a_message_is_found() {
        let source = format!(
            "assert!(ok, \"RAX counts the iterations that{}actually ran\");",
            spaces(10)
        );
        let found = baked_runs_in(&source);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].line, 1);
        assert_eq!(found[0].spaces, 10);
    }

    /// The first thing this gets wrong: a run that is not in the string.
    #[test]
    fn a_run_after_the_closing_quote_is_not_in_the_string() {
        let source = format!("(0xed, \"in\"),{}// in eax, dx", spaces(8));
        assert_eq!(baked_runs_in(&source), Vec::new());
    }

    /// The second thing it gets wrong: a `"` inside a comment that is never
    /// closed, which flips a comment-blind scan into a literal it never leaves.
    #[test]
    fn a_quote_inside_a_comment_does_not_open_a_literal() {
        let source = format!(
            "// the register is spelled \"r/m\", not r-slash-m\nlet gap = 1;{}// {}x\n",
            spaces(4),
            spaces(4)
        );
        assert_eq!(baked_runs_in(&source), Vec::new());
    }

    /// What the continuation escape is *for*: indentation the compiler removes
    /// is not in the message, however much of it there is.
    #[test]
    fn indentation_a_continuation_escape_strips_is_not_in_the_message() {
        let source = "assert!(ok, \"one sentence \\\n             split over two lines\");";
        assert_eq!(baked_runs_in(source), Vec::new());
    }

    /// A literal is tracked across source lines: a run on an interior line of a
    /// multi-line literal is exactly as baked as one on a rejoined single line,
    /// and a per-line scan cannot see it.
    #[test]
    fn a_run_on_an_interior_line_of_a_multi_line_literal_is_found() {
        let source = format!(
            "assert!(\n    ok,\n    \"\n{{}} case(s) never produced both answers of a flag rule{}they compare:\n{{}}\n\",\n);",
            spaces(14)
        );
        let found = baked_runs_in(&source);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].spaces, 14);
        assert_eq!(found[0].line, 4, "the interior line, not the opening one");
    }

    /// Indentation after a newline the message itself carries is how a
    /// multi-line message is laid out.
    #[test]
    fn indentation_after_a_newline_in_the_message_is_layout() {
        let source = format!("println!(\"first\\n{}second\");", spaces(6));
        assert_eq!(baked_runs_in(&source), Vec::new());
    }

    /// A label padded out to its `:`, which is what every report in this tree
    /// is built from.
    #[test]
    fn a_label_padded_out_to_its_separator_is_a_column() {
        let before = format!("println!(\"binaries{}: {{}}\", n);", spaces(23));
        assert_eq!(baked_runs_in(&before), Vec::new());
        let after = format!("eprintln!(\"run:{}{{}}\", counts);", spaces(6));
        assert_eq!(baked_runs_in(&after), Vec::new());
    }

    /// A `:` deep inside a sentence closes a clause, not a label, and the hole
    /// after it is still a hole.
    #[test]
    fn a_colon_in_the_middle_of_a_sentence_does_not_make_a_column() {
        let source = format!(
            "assert!(ok, \"rather than being flattened to it failed:{}{{error}}\");",
            spaces(18)
        );
        let found = baked_runs_in(&source);
        assert_eq!(found.len(), 1, "{found:?}");
    }

    /// A `#` comment header of a generated file, or a line indented as a block,
    /// is a column table rather than prose.
    #[test]
    fn a_line_of_a_laid_out_block_is_not_a_sentence() {
        let hashed = format!(
            "const HEADER: &str = \"\\\n#     Executes{}-- a handler ran.\n\";",
            spaces(11)
        );
        assert_eq!(baked_runs_in(&hashed), Vec::new());
        let indented = format!("println!(\"{}decoy:{}the control\");", spaces(9), spaces(4));
        assert_eq!(baked_runs_in(&indented), Vec::new());
    }

    /// One or two leading spaces is a bullet on a list item, not a block, and a
    /// hole later in that line is a hole. `final_forms.rs` had exactly this.
    #[test]
    fn a_two_space_bullet_does_not_excuse_the_rest_of_the_line() {
        let source = format!(
            "wrong.push(format!(\"  {{}}: claims {{:?}}, which appears twice{}so which one is meant is undecided\", name, code));",
            spaces(18)
        );
        let found = baked_runs_in(&source);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].spaces, 18);
    }

    /// `\x20` is a space, not a character: the tree writes one at the head of a
    /// continuation line so the output line keeps its leading space. Read as an
    /// ordinary character it would make the line's indent zero, and every
    /// indented line of every report a hole in a sentence.
    #[test]
    fn an_escaped_space_counts_as_a_space() {
        let source = format!(
            "println!(\"the byte scan is a superset\\n\\\n         \\x20{}also reached, so this is a floor\\n\");",
            spaces(9)
        );
        assert_eq!(baked_runs_in(&source), Vec::new());
    }

    /// The second exemption, checked the same way as the first.
    #[test]
    fn the_usage_table_is_excused_and_nothing_else_is() {
        let table = format!(
            "eprintln!(\"usage: cargo xtask <task> [args...]\\n\\\n         \\x20 gate{}fmt --check\\n\");",
            spaces(6)
        );
        assert_eq!(baked_runs_in(&table), Vec::new());
        let prose = format!(
            "eprintln!(\"how the tasks work\\n\\\n         \\x20 gate{}fmt --check\\n\");",
            spaces(6)
        );
        assert_eq!(
            baked_runs_in(&prose).len(),
            1,
            "one leading space is a row of a table only because the list says \
             this literal is one"
        );
    }

    /// The exemption list is load-bearing, and this is what it bears: the same
    /// literal with any other text in it is reported.
    #[test]
    fn the_brand_string_is_excused_and_nothing_else_is() {
        let brand = format!("let b = \"AMD64 Emulator  in Pure Rust{}\";", spaces(20));
        assert_eq!(
            baked_runs_in(&brand),
            Vec::new(),
            "the CPUID brand string is a value and BAKED_RUN_EXEMPT says so"
        );
        let other = format!(
            "let b = \"Some Other Machine In Some Language{}\";",
            spaces(20)
        );
        let found = baked_runs_in(&other);
        assert_eq!(
            found.len(),
            1,
            "without the exemption the same shape is reported, so the entry is \
             excusing something real rather than decorating the list: {found:?}"
        );
    }

    /// A raw string carries no escapes, so no continuation and no defect: its
    /// spacing is whatever was typed, which is the point of writing one.
    #[test]
    fn a_raw_string_is_left_alone() {
        let source = format!("let fixture = r\"col{}col\";", spaces(6));
        assert_eq!(baked_runs_in(&source), Vec::new());
    }

    // --- No reservation from a count the file declares (task R9 slice T2
    // fix round 2, the owner's structural guard) -----------------------------

    /// The calls that reserve memory ahead of the entries that fill it.
    const RESERVING_CALLS: [&str; 3] = ["with_capacity(", ".reserve(", ".reserve_exact("];

    /// One reservation site: its line, the call, and its size argument with
    /// whitespace collapsed.
    #[derive(Debug, PartialEq, Eq)]
    struct Reservation {
        line: usize,
        call: &'static str,
        size: String,
    }

    /// The text from `open_at` (just past an opening bracket) to its
    /// matching `close`, or `None` when the text ends first.
    fn bracketed(source: &str, open_at: usize, open: char, close: char) -> Option<&str> {
        let mut depth = 1usize;
        for (at, c) in source[open_at..].char_indices() {
            if c == open {
                depth += 1;
            } else if c == close {
                depth -= 1;
                if depth == 0 {
                    return Some(&source[open_at..open_at + at]);
                }
            }
        }
        None
    }

    /// A size argument as the scan compares it: whitespace collapsed, and
    /// the trailing comma of rustfmt's one-argument-per-line form dropped.
    fn collapsed(size: &str) -> String {
        let size = size.split_whitespace().collect::<Vec<_>>().join(" ");
        size.trim_end_matches(',').trim().to_string()
    }

    /// `source` with every comment and the contents of every string and
    /// character literal replaced by spaces, newlines kept, so every byte
    /// offset and line number is the source's. A brace or a call spelled
    /// inside a literal or a comment is then neither code nor a site.
    fn masked(source: &str) -> String {
        let chars: Vec<char> = source.chars().collect();
        let mut out: Vec<char> = chars.clone();
        let blank = |out: &mut Vec<char>, from: usize, to: usize| {
            for c in &mut out[from..to] {
                if *c != '\n' {
                    *c = ' ';
                }
            }
        };
        let ident = |c: char| c.is_alphanumeric() || c == '_';
        let mut i = 0;
        while i < chars.len() {
            let c = chars[i];
            let next = chars.get(i + 1).copied();
            if c == '/' && next == Some('/') {
                let end = (i..chars.len())
                    .find(|&j| chars[j] == '\n')
                    .unwrap_or(chars.len());
                blank(&mut out, i, end);
                i = end;
            } else if c == '/' && next == Some('*') {
                let (mut depth, mut j) = (1usize, i + 2);
                while j < chars.len() && depth > 0 {
                    if chars[j] == '/' && chars.get(j + 1) == Some(&'*') {
                        depth += 1;
                        j += 2;
                    } else if chars[j] == '*' && chars.get(j + 1) == Some(&'/') {
                        depth -= 1;
                        j += 2;
                    } else {
                        j += 1;
                    }
                }
                blank(&mut out, i, j);
                i = j;
            } else if c == 'r'
                && (i == 0 || !ident(chars[i - 1]) || chars[i - 1] == 'b')
                && matches!(next, Some('"') | Some('#'))
                && {
                    let hashes = chars[i + 1..].iter().take_while(|&&h| h == '#').count();
                    chars.get(i + 1 + hashes) == Some(&'"')
                }
            {
                let hashes = chars[i + 1..].iter().take_while(|&&h| h == '#').count();
                let open = i + 1 + hashes;
                let mut j = open + 1;
                let end = loop {
                    if j >= chars.len() {
                        break chars.len();
                    }
                    if chars[j] == '"'
                        && chars[j + 1..]
                            .iter()
                            .take(hashes)
                            .filter(|&&h| h == '#')
                            .count()
                            == hashes
                    {
                        break j;
                    }
                    j += 1;
                };
                blank(&mut out, open + 1, end);
                i = (end + 1 + hashes).min(chars.len());
            } else if c == '"' {
                let mut j = i + 1;
                while j < chars.len() && chars[j] != '"' {
                    j += if chars[j] == '\\' { 2 } else { 1 };
                }
                let end = j.min(chars.len());
                blank(&mut out, i + 1, end);
                i = end + 1;
            } else if c == '\'' {
                // A character literal (`'x'`, `'\n'`, `'\u{..}'`), not a
                // lifetime (`'a`).
                let close = if next == Some('\\') {
                    (i + 2..(i + 12).min(chars.len())).find(|&j| chars[j] == '\'')
                } else if chars.get(i + 2) == Some(&'\'') {
                    Some(i + 2)
                } else {
                    None
                };
                match close {
                    Some(end) => {
                        blank(&mut out, i + 1, end);
                        i = end + 1;
                    }
                    None => i += 1,
                }
            } else {
                i += 1;
            }
        }
        out.into_iter().collect()
    }

    /// The code of `source` the scan reads: [`masked`], with the span of
    /// every `#[cfg(test)]` module blanked — `mod name { .. }` to its
    /// closing brace, or `mod name;` — and nothing else. A test module in
    /// the middle of a file hides only itself (review I1), and a
    /// `#[cfg(test)]` on a function or a statement hides nothing: that code
    /// is compiled into the tests only, but its reservations are reviewed
    /// like any other rather than assumed harmless. Also the names of the
    /// `mod name;` modules, whose files hold tests only.
    fn production_code(source: &str) -> (String, Vec<String>) {
        let mut code: Vec<char> = masked(source).chars().collect();
        let text: String = code.iter().collect();
        let mut external = Vec::new();
        let mut spans = Vec::new();
        for (at, _) in text.match_indices("#[cfg(test)]") {
            let start = text[..at].chars().count();
            let mut j = start + "#[cfg(test)]".len();
            let mut pathed = false;
            // Further attributes and whitespace, then an optional
            // visibility, then `mod`.
            loop {
                while j < code.len() && code[j].is_whitespace() {
                    j += 1;
                }
                if code.get(j) == Some(&'#') && code.get(j + 1) == Some(&'[') {
                    pathed |= code[j..].iter().take(7).collect::<String>() == "#[path ";
                    let mut depth = 0i32;
                    while j < code.len() {
                        match code[j] {
                            '[' => depth += 1,
                            ']' => {
                                depth -= 1;
                                if depth == 0 {
                                    j += 1;
                                    break;
                                }
                            }
                            _ => {}
                        }
                        j += 1;
                    }
                    continue;
                }
                break;
            }
            let rest: String = code[j..(j + 64).min(code.len())].iter().collect();
            let rest = rest
                .strip_prefix("pub(crate) ")
                .or_else(|| rest.strip_prefix("pub(super) "))
                .or_else(|| rest.strip_prefix("pub "))
                .unwrap_or(&rest);
            let Some(after_mod) = rest.strip_prefix("mod ") else {
                continue;
            };
            let name: String = after_mod
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            let Some(stop) = (j..code.len()).find(|&k| code[k] == '{' || code[k] == ';') else {
                continue;
            };
            if code[stop] == ';' {
                // A `#[path]` module is a file outside this tree (a shared
                // test fixture), not one to leave out of it.
                if !pathed {
                    external.push(name);
                }
                spans.push((start, stop + 1));
                continue;
            }
            let mut depth = 0i32;
            let mut end = code.len();
            for (k, &c) in code.iter().enumerate().skip(stop) {
                if c == '{' {
                    depth += 1;
                } else if c == '}' {
                    depth -= 1;
                    if depth == 0 {
                        end = k + 1;
                        break;
                    }
                }
            }
            spans.push((start, end));
        }
        for (from, to) in spans {
            for c in &mut code[from..to] {
                if *c != '\n' {
                    *c = ' ';
                }
            }
        }
        (code.into_iter().collect(), external)
    }

    /// Every reservation in the production code of `source`
    /// ([`production_code`]): `with_capacity(n)`, `.reserve(n)`,
    /// `.reserve_exact(n)`, `.resize(n, _)`, `.resize_with(n, _)`,
    /// `vec![x; n]`, `repeat(x).take(n)` and `repeat_n(x, n)`, each with its
    /// size argument.
    fn reservations_in(source: &str) -> Vec<Reservation> {
        let code = production_code(source).0;
        let line_of = |at: usize| code[..at].matches('\n').count() + 1;
        let mut found = Vec::new();
        // The first argument of a call whose arguments are `inner`.
        let first_argument = |inner: &str| -> String {
            let mut depth = 0i32;
            for (i, c) in inner.char_indices() {
                match c {
                    '(' | '[' | '{' | '<' => depth += 1,
                    ')' | ']' | '}' | '>' => depth -= 1,
                    ',' if depth == 0 => return collapsed(&inner[..i]),
                    _ => {}
                }
            }
            collapsed(inner)
        };
        for call in [".resize(", ".resize_with("] {
            for (at, _) in code.match_indices(call) {
                if let Some(inner) = bracketed(&code, at + call.len(), '(', ')') {
                    found.push(Reservation {
                        line: line_of(at),
                        call,
                        size: first_argument(inner),
                    });
                }
            }
        }
        for (at, _) in code.match_indices("repeat(") {
            if at > 0 && code[..at].ends_with(|c: char| c.is_alphanumeric() || c == '_') {
                continue;
            }
            let open = at + "repeat(".len();
            let Some(inner) = bracketed(&code, open, '(', ')') else {
                continue;
            };
            let after = &code[open + inner.len() + 1..];
            let trimmed = after.trim_start();
            if let Some(take) = trimmed.strip_prefix(".take(") {
                let take_at = code.len() - take.len();
                if let Some(size) = bracketed(&code, take_at, '(', ')') {
                    found.push(Reservation {
                        line: line_of(at),
                        call: "repeat(_).take(",
                        size: collapsed(size),
                    });
                }
            }
        }
        for (at, _) in code.match_indices("repeat_n(") {
            if let Some(inner) = bracketed(&code, at + "repeat_n(".len(), '(', ')') {
                let mut depth = 0i32;
                let comma = inner.char_indices().find(|&(_, c)| {
                    match c {
                        '(' | '[' | '{' => depth += 1,
                        ')' | ']' | '}' => depth -= 1,
                        _ => {}
                    }
                    c == ',' && depth == 0
                });
                if let Some((i, _)) = comma {
                    found.push(Reservation {
                        line: line_of(at),
                        call: "repeat_n(_, ",
                        size: collapsed(&inner[i + 1..]),
                    });
                }
            }
        }
        for call in RESERVING_CALLS {
            for (at, _) in code.match_indices(call) {
                if let Some(size) = bracketed(&code, at + call.len(), '(', ')') {
                    found.push(Reservation {
                        line: line_of(at),
                        call,
                        size: collapsed(size),
                    });
                }
            }
        }
        for (at, _) in code.match_indices("vec![") {
            let Some(inner) = bracketed(&code, at + "vec![".len(), '[', ']') else {
                continue;
            };
            // `vec![x; n]`: the count is after the top-level `;`.
            let mut depth = 0i32;
            let mut semicolon = None;
            for (i, c) in inner.char_indices() {
                match c {
                    '(' | '[' | '{' => depth += 1,
                    ')' | ']' | '}' => depth -= 1,
                    ';' if depth == 0 => semicolon = Some(i),
                    _ => {}
                }
            }
            if let Some(i) = semicolon {
                found.push(Reservation {
                    line: line_of(at),
                    call: "vec![_; ",
                    size: collapsed(&inner[i + 1..]),
                });
            }
        }
        found.sort_by_key(|r| r.line);
        found
    }

    /// A size known when the code is compiled: an integer literal (with an
    /// optional type suffix) or an upper-case constant, optionally `as` a
    /// type.
    fn is_compile_time_size(size: &str) -> bool {
        let size = size.split(" as ").next().unwrap_or(size).trim();
        let literal = size.starts_with(|c: char| c.is_ascii_digit())
            && size.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        let constant = size.chars().any(|c| c.is_ascii_uppercase())
            && size
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
        literal || constant
    }

    /// The reviewed reservations of `rdex/src/` whose size is not a
    /// compile-time constant: `(path under rdex/src/, size, how many sites,
    /// why it is bounded by bytes already present)`. An entry applies only in
    /// its own file, and only to the number of sites that were reviewed: a
    /// new site that reuses a reviewed spelling (a declared count renamed
    /// `rows`, say) changes the count and fails, and needs its own review.
    /// An entry whose count no longer matches — fewer sites, or none — fails
    /// too, so the list cannot outlive the code it excuses (R9-T2's approving
    /// review, G1).
    ///
    /// R9-T2 wrote it for `clr_metadata/` alone; task FUZZ extended the scan
    /// to every reader of rdex (the controller's addendum: "the end state is
    /// the guard covering all of rdex's hostile-input readers"). That review
    /// found four sites a hostile input drove — the Guard CF list in
    /// `pointer_tables/scan.rs`, the `pe_cxx_eh` lists, the API-set map and
    /// the IAT read — and fixed them (`tests/declared_count_reservations.rs`,
    /// `tests/fuzz_regressions/pointer_tables/`). Three entries below are
    /// bounded by a ceiling and not by bytes present, and say so: the image
    /// buffers sized by `SizeOfImage` (`MAX_IMAGE_SIZE`), a follow-up.
    const RDEX_RESERVATIONS_REVIEWED: &[(&str, &str, usize, &str)] = &[
        // --- clr_metadata/ (task R9 slice T2) ---
        (
            "clr_metadata/interop.rs",
            "rows as usize",
            8,
            "a table's rows, which open_root held to the table stream's bytes (every row is at least two bytes present), to MAX_CLR_TABLE_ROWS and to the rows budget",
        ),
        (
            "clr_metadata/interop.rs",
            "self.tables.rows(t::MODULE_REF) as usize",
            1,
            "the ModuleRef rows, held by open_root as every table's are",
        ),
        (
            "clr_metadata/interop.rs",
            "all.len()",
            1,
            "the keys already read, one per row read",
        ),
        (
            "clr_metadata/mod.rs",
            "rows as usize",
            1,
            "the TypeSpec rows, held by open_root as every table's are",
        ),
        (
            "clr_metadata/mod.rs",
            "usize::from(stream_count)",
            1,
            "the stream headers, held to MAX_CLR_STREAMS before this line",
        ),
        (
            "clr_metadata/mod.rs",
            "owners as usize",
            1,
            "an owner table's rows, held by open_root",
        ),
        (
            "clr_metadata/mod.rs",
            "type_rows as usize",
            3,
            "the TypeDef rows, held by open_root",
        ),
        (
            "clr_metadata/mod.rs",
            "self.tables.rows(t::TYPE_REF) as usize",
            1,
            "the TypeRef rows, held by open_root",
        ),
        (
            "clr_metadata/mod.rs",
            "param_lists.len()",
            1,
            "one list per MethodDef row already read",
        ),
        (
            "clr_metadata/mod.rs",
            "range.len()",
            1,
            "a member list's range, which lists() held inside the member table's rows",
        ),
        (
            "clr_metadata/mod.rs",
            "field_lists[index].len()",
            1,
            "a member list's range, held inside the Field rows",
        ),
        (
            "clr_metadata/mod.rs",
            "method_lists[index].len()",
            1,
            "a member list's range, held inside the MethodDef rows",
        ),
        (
            "clr_metadata/mod.rs",
            "types.len()",
            1,
            "one name per TypeDef already read",
        ),
        (
            "clr_metadata/mod.rs",
            "full_name_len",
            1,
            "a full name's length, charged to MAX_CLR_HEAP_BYTES_COPIED on the line before",
        ),
        (
            "clr_metadata/mod.rs",
            "self.tables.rows(t::MEMBER_REF) as usize",
            1,
            "the MemberRef rows, held by open_root",
        ),
        (
            "clr_metadata/mod.rs",
            "self.tables.rows(t::CUSTOM_ATTRIBUTE) as usize",
            1,
            "the CustomAttribute rows, held by open_root",
        ),
        (
            "clr_metadata/mod.rs",
            "self.tables.rows(t::ASSEMBLY_REF) as usize",
            1,
            "the AssemblyRef rows, held by open_root",
        ),
        // --- pointer_tables/ (task FUZZ; the controller's addendum) ---
        (
            "pointer_tables/jump.rs",
            "positions",
            1,
            "Registry::reserve: the image's read budget, a count of decodes and not memory; the positions' bytes were read by bytes_at on the line before",
        ),
        (
            "pointer_tables/jump.rs",
            "entries - from",
            1,
            "Registry::reserve: the read budget, not memory; the entries' bytes were read by bytes_at above",
        ),
        (
            "pointer_tables/jump.rs",
            "held - have",
            1,
            "Registry::reserve: the read budget, not memory",
        ),
        (
            "pointer_tables/jump.rs",
            "more",
            1,
            "the targets past those the table holds, each an entry whose bytes the check read from the section (at most MAX_JUMP_TABLE_ENTRIES)",
        ),
        (
            "pointer_tables/scan.rs",
            "table.len()",
            4,
            "module.functions: the exception directory, already read",
        ),
        (
            "pointer_tables/scan.rs",
            "sorted.len()",
            1,
            "a unit's ranges, already held",
        ),
        (
            "pointer_tables/scan.rs",
            "chains.primary_of.len()",
            1,
            "the chain map, already held",
        ),
        (
            "pointer_tables/scan.rs",
            "ranges.len()",
            1,
            "the claims, already held",
        ),
        (
            "pointer_tables/scan.rs",
            "module.functions.len()",
            1,
            "the exception directory, already read",
        ),
        (
            "pointer_tables/scan.rs",
            "covered.len()",
            1,
            "the covered ranges, already held",
        ),
        (
            "pointer_tables/scan.rs",
            "usize::try_from(count.min(held)).unwrap_or(0)",
            1,
            "the Guard CF entries the table's section holds from the table on: the section's bytes are the module's, held (task FUZZ fixed this from the declared count; tests/fuzz_regressions/pointer_tables/ pins it)",
        ),
        (
            "pointer_tables/scan.rs",
            "n",
            3,
            "a data-scan run's slots, already held",
        ),
        // --- the minidump readers (task FUZZ; the controller's addendum) ---
        (
            "minidump_loader.rs",
            "count.min(64)",
            1,
            "at most 64, a constant; the group list grows past it only as groups are read",
        ),
        (
            "minidump_streams.rs",
            "could_hold( number_of_descriptors, size_of_descriptor.saturating_add(size_of_native_descriptor), )",
            1,
            "capped by could_hold at the stream's bytes over the descriptor stride: no more descriptors than the stream, which is held, has room for",
        ),
        (
            "minidump_streams.rs",
            "could_hold(entry_count, size_of_function_entry)",
            1,
            "capped by could_hold at the stream's bytes over the 12-byte entry: no more entries than the stream, which is held, has room for",
        ),
        // --- the rest of rdex (task FUZZ) ---
        (
            "apiset.rs",
            "count as usize",
            2,
            "the entry and hash-table counts, each checked by range() on the line before to fit in the map, whose bytes are held",
        ),
        (
            "apiset.rs",
            "value_count as usize",
            1,
            "an entry's value count, checked by range() against the map's held bytes on the line before",
        ),
        (
            "cancel.rs",
            "self.len.clamp(Self::FIRST, Self::CHUNK)",
            1,
            "one chunk of Chunked: at most CHUNK, and no more than the list already holds",
        ),
        (
            "cancel.rs",
            "len",
            2,
            "the elements of slices already held (lay_out_under; the merge of a sort under a checkpoint)",
        ),
        (
            "executor.rs",
            "size",
            1,
            "the return block the caller asked for (ReturnKind::ViaHiddenPointer), not a size the guest or a file declares",
        ),
        (
            "fastcall.rs",
            "data.len() * 2",
            1,
            "the caller's FString, two bytes a character",
        ),
        (
            "fastcall.rs",
            "args.len() + 1",
            1,
            "the caller's arguments, and the return slot",
        ),
        (
            "fastcall.rs",
            "size",
            1,
            "the return block the caller asked for",
        ),
        (
            "function_map/discovery.rs",
            "functions: usize",
            1,
            "FunctionRanges::with_capacity's own signature, which the text scan reads as a call",
        ),
        (
            "function_map/discovery.rs",
            "functions + 1",
            1,
            "the function extents already built (function_map.rs, its one caller, passes extents.len())",
        ),
        (
            "function_map/discovery.rs",
            "functions",
            1,
            "the function extents already built",
        ),
        (
            "function_map/discovery.rs",
            "ranges.len()",
            1,
            "ranges already held",
        ),
        (
            "function_map/discovery.rs",
            "entries",
            2,
            "the relocation entries already read, each two bytes of .reloc",
        ),
        (
            "function_map/discovery.rs",
            "size.div_ceil(64)",
            1,
            "one bit per byte of the loaded image, which is held",
        ),
        (
            "pe_cxx_eh.rs",
            "cont_count",
            1,
            "a handler's continuation count, 0 to 2 by the format (a larger code is refused above)",
        ),
        (
            "pe_debug.rs",
            "count as usize",
            1,
            "at most MAX_DEBUG_ENTRIES (64), refused above it before this line",
        ),
        (
            "pe_debug.rs",
            "size as usize",
            1,
            "a payload at most MAX_DEBUG_PAYLOAD_SIZE (64 KiB), refused above it before this line",
        ),
        (
            "pe_dvrt.rs",
            "entries.len() / width",
            1,
            "a block's entry bytes, held",
        ),
        (
            "pe_identity.rs",
            "imports.len()",
            1,
            "an import list already read",
        ),
        (
            "pe_image.rs",
            "size_of_image as usize",
            1,
            "NOT bytes present: the image as the loader maps it, SizeOfImage bytes, which load() holds to MAX_IMAGE_SIZE (1 GiB) before this line — a file of a few KiB may declare it. Bounded by the ceiling only; a sparse image is follow-up FUZZ-F1",
        ),
        (
            "pe_image.rs",
            "size",
            1,
            "NOT bytes present: from_pages's image, SizeOfImage from the mapped headers, which mapped_headers holds to MAX_IMAGE_SIZE — bounded by the ceiling only; follow-up FUZZ-F1",
        ),
        (
            "pe_image.rs",
            "section_table.len()",
            1,
            "the section headers already parsed",
        ),
        (
            "pe_image.rs",
            "pages.div_ceil(64) as usize",
            1,
            "one bit per page of the image, which is held",
        ),
        (
            "pe_imports_rebuild.rs",
            "groups.len()",
            2,
            "the import groups already built from slots read",
        ),
        (
            "pe_imports_rebuild.rs",
            "total",
            1,
            "the directory the builder lays out from the groups it holds",
        ),
        (
            "pe_inspect.rs",
            "section_table.len()",
            1,
            "the section headers already parsed",
        ),
        (
            "pe_resources.rs",
            "len as usize",
            1,
            "a fixed-size header or a name of at most 65,535 UTF-16 units (its length is a u16), checked to lie in the directory on the line before",
        ),
        (
            "pe_rich.rs",
            "pair_count",
            1,
            "the whole pairs of the Rich body, which is held, and at most MAX_RICH_ENTRIES",
        ),
        ("pe_seh.rs", "members.len()", 1, "members already read"),
        (
            "peb.rs",
            "length",
            1,
            "a UNICODE_STRING's Length, refused above MAX_LDR_NAME_BYTES (4 KiB) before this line",
        ),
        (
            "rtti/itanium.rs",
            "tis.len()",
            1,
            "the type infos already found",
        ),
        (
            "rtti/itanium.rs",
            "n",
            6,
            "the classes already found, at most MAX_RTTI_CLASSES",
        ),
        (
            "rtti/itanium.rs",
            "groups.len()",
            1,
            "the vtable groups already found",
        ),
        (
            "rtti/mod.rs",
            "self.len()",
            1,
            "the hierarchy's classes, held",
        ),
        (
            "rtti/mod.rs",
            "n",
            4,
            "the hierarchy's classes, held (the fourth: `all_bases.resize(n, ..)`, one list per class, found by the resize form, task FUZZ fix round 1)",
        ),
        (
            "rtti/msvc.rs",
            "n",
            9,
            "the classes already found, at most MAX_RTTI_CLASSES",
        ),
        (
            "rtti/msvc.rs",
            "cols.len()",
            3,
            "the complete object locators already found",
        ),
        (
            "rtti/rust.rs",
            "bytes.len() / width",
            1,
            "a section's words, whose bytes are held",
        ),
        (
            "rtti/scan.rs",
            "order.len()",
            1,
            "a permutation of a list held",
        ),
        (
            "rtti/scan.rs",
            "entries.len()",
            1,
            "the Guard CF table already read",
        ),
        (
            "rtti/scan.rs",
            "(end - rva) as usize",
            1,
            "NOT bytes present: a section's mapped extent, up to SizeOfImage from the mapped headers (MAX_IMAGE_SIZE), in the module view from_memory builds — bounded by the ceiling only; follow-up FUZZ-F1",
        ),
        (
            "vm_context.rs",
            "padding_size",
            1,
            "at most 15 bytes of alignment padding",
        ),
        (
            "win32_call.rs",
            "size",
            1,
            "the return block the caller asked for",
        ),
        (
            "winapi/exceptions.rs",
            "count",
            2,
            "NumberParameters, held to EXCEPTION_MAXIMUM_PARAMETERS (15) on the line before",
        ),
        (
            "winapi/heap.rs",
            "committed as usize",
            1,
            "a block of the heap region placed at install (at most its size, mapped guest memory the engine holds)",
        ),
        (
            "winapi/heap.rs",
            "(bytes - block.requested) as usize",
            1,
            "inside a block the heap already committed, in its region",
        ),
        (
            "winapi/heap.rs",
            "carried as usize",
            1,
            "the smaller of a block's request and its new size, inside the heap region",
        ),
        (
            "winapi/heap.rs",
            "(bytes - carried) as usize",
            1,
            "inside the block allocate() just placed in the heap region",
        ),
        (
            "winapi/mod.rs",
            "name, Some(abi)",
            1,
            "TrampolineTable::reserve: a trampoline slot for one name, not memory sized by a count",
        ),
        (
            "winapi/mod.rs",
            "name, None",
            1,
            "TrampolineTable::reserve: a trampoline slot for one name",
        ),
        (
            "winapi/object.rs",
            "count as usize",
            1,
            "WaitForMultipleObjects' count, refused above MAXIMUM_WAIT_OBJECTS (64) before this line",
        ),
        (
            "winapi/trampoline.rs",
            "self.region_size",
            1,
            "the trampoline region's size, the table's own configuration",
        ),
        ("zero_fill.rs", "ranges.len()", 1, "ranges already held"),
        // --- task FUZZ fix round 1: the code after a mid-file test module
        // (review I1) and the `resize` / `repeat` forms (review M3) ---
        (
            "function_map.rs",
            "table.len()",
            3,
            "the .pdata entries already read into `table`, one flag or state byte per entry",
        ),
        (
            "function_map.rs",
            "starts.len()",
            2,
            "the function starts already collected, one Function each",
        ),
        (
            "function_map.rs",
            "extents.len()",
            1,
            "the extents already built, one range list entry each",
        ),
        (
            "function_map.rs",
            "extents.len() + fragments.values().map(Vec::len).sum::<usize>()",
            1,
            "the extents and the fragments already built, one range each",
        ),
        (
            "function_map.rs",
            "data.len() * 2",
            1,
            "two boundaries per data symbol already held",
        ),
        (
            "minidump_memory.rs",
            "regions.len()",
            1,
            "one protection source per region already built (a test constructor)",
        ),
        (
            "minidump_modules.rs",
            "spans.len()",
            2,
            "the spans already collected and sorted",
        ),
        (
            "minidump_modules.rs",
            "addresses.len()",
            1,
            "one answer per address the caller holds",
        ),
        (
            "pe_exception.rs",
            "usize::from(count) * UNWIND_CODE_SIZE as usize",
            1,
            "UNWIND_INFO's CountOfCodes, a u8: at most 255 two-byte slots, 510 bytes",
        ),
        (
            "pe_exports.rs",
            "addresses.len()",
            1,
            "one export per address already read from the address table",
        ),
        (
            "pe_imports.rs",
            "(chunk_end - at) as usize",
            1,
            "a string read a chunk at a time: at most one STRING_CHUNK page, and the first chunk STRING_FIRST_CHUNK",
        ),
        (
            "pe_imports.rs",
            "imports.len()",
            1,
            "one IAT entry per import already resolved",
        ),
        (
            "read_in_pieces.rs",
            "start + piece",
            1,
            "the buffer grown by one PIECE (a page) after the pieces before it were read: at most twice what the memory gave",
        ),
    ];

    /// **No reader in `rdex/src/` reserves memory from a count the file
    /// declares** (task R9 slice T2 fix round 2, the owner's structural
    /// guard, for `clr_metadata/`; task FUZZ extended it to every reader of
    /// rdex). Round 0 of that slice reserved each array's declared count
    /// before reading an element: sixteen nested arrays each claiming every
    /// byte left held 33.5 MB at the failure of a 64 KiB value whose ceiling
    /// promised 3 MiB, and T1's signature decoder did the same (4.1 MB, fix
    /// round 2). A ceiling that bounds the result and not the work in flight
    /// is T1's I2 again; this makes the class visible where it is written.
    ///
    /// Every `with_capacity(n)`, `.reserve(n)`, `.reserve_exact(n)` and
    /// `vec![x; n]` under `rdex/src/` must have a compile-time size or an
    /// entry in [`RDEX_RESERVATIONS_REVIEWED`] saying why `n` is bounded by
    /// bytes already present.
    ///
    /// The walk is recursive: a module grown into a subdirectory
    /// (`clr_metadata/x/y.rs`) is scanned too.
    ///
    /// **What it does not see**, being a text scan: a reservation through a
    /// helper or another form (`Vec::from_iter` over a declared range,
    /// `iter::repeat(..).take(n).collect()`, `resize(n, ..)`,
    /// `String::from_utf8(vec_of_len_n)` built elsewhere); code after a
    /// `#[cfg(test)]` line; the rest of a line after a `//` inside a string
    /// literal; and whether a reviewed size really is bounded — the entry's
    /// reason is a claim a reviewer checks. It sees a reviewed site edited
    /// in place so that its size now comes from a declared count under the
    /// same name (the count of sites is unchanged): the review of a change
    /// to a reviewed line is the reviewer's, not the scan's. A renamed
    /// variable leaves its entry matching fewer sites, which fails. A
    /// compile-time size of any magnitude passes: a constant size is taken
    /// as reviewed by its definition (`vec![x; MAX_CLR_TABLE_ROWS as usize]`
    /// would pass here, and is judged where the constant is written). A
    /// method of another type spelled `reserve` (the read budget's
    /// `Registry::reserve`, the trampoline table's) is found too, and its
    /// entry says it is not memory.
    #[test]
    fn no_rdex_reader_reserves_from_a_count_the_file_declares() {
        let dir = workspace_root().join("rdex/src");
        let mut files: Vec<PathBuf> = Vec::new();
        let mut pending = vec![dir.clone()];
        while let Some(at) = pending.pop() {
            for entry in std::fs::read_dir(&at)
                .unwrap_or_else(|error| panic!("reading {}: {error}", at.display()))
                .filter_map(Result::ok)
            {
                let path = entry.path();
                if path.is_dir() {
                    pending.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    files.push(path);
                }
            }
        }
        files.sort();
        assert!(
            files.len() >= 60,
            "the scan found {} files in rdex/src; a scan that found nothing to scan proves nothing",
            files.len()
        );
        // The files of `#[cfg(test)] mod name;` modules hold tests only:
        // `a.rs` declaring `mod t;` is `a/t.rs`; `mod.rs` or `lib.rs`
        // declaring it is `t.rs` beside it.
        let mut test_only: Vec<PathBuf> = Vec::new();
        for path in &files {
            let text = std::fs::read_to_string(path).expect("reading a source file");
            for module in production_code(&text).1 {
                let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
                let parent = path.parent().expect("a file has a directory");
                let base = if stem == "mod" || stem == "lib" {
                    parent.to_path_buf()
                } else {
                    parent.join(stem)
                };
                let file = base.join(format!("{module}.rs"));
                let dir = base.join(&module).join("mod.rs");
                assert!(
                    file.is_file() || dir.is_file(),
                    "{} declares #[cfg(test)] mod {module}; and neither {} nor {} exists: the scan would not know which file to leave out",
                    path.display(),
                    file.display(),
                    dir.display()
                );
                test_only.push(if file.is_file() { file } else { dir });
            }
        }
        files.retain(|f| !test_only.contains(f));
        let mut offences = Vec::new();
        let mut matched = vec![0usize; RDEX_RESERVATIONS_REVIEWED.len()];
        let mut sites = 0usize;
        for path in &files {
            let name = path
                .strip_prefix(&dir)
                .expect("under rdex/src")
                .to_string_lossy()
                .replace('\\', "/");
            let text = std::fs::read_to_string(path).expect("reading a source file");
            for r in reservations_in(&text) {
                sites += 1;
                if is_compile_time_size(&r.size) {
                    continue;
                }
                match RDEX_RESERVATIONS_REVIEWED
                    .iter()
                    .position(|&(file, size, _, _)| file == name && size == r.size)
                {
                    Some(i) => matched[i] += 1,
                    None => offences.push(format!(
                        "rdex/src/{name}:{}: {}{}{}",
                        r.line,
                        r.call,
                        r.size,
                        if r.call.starts_with("vec") { "]" } else { ")" }
                    )),
                }
            }
        }
        assert!(
            sites > 100,
            "the scan found {sites} reservation sites; it is not reading the code"
        );
        assert!(
            offences.is_empty(),
            "{} reservation(s) in rdex/src size memory by a value that is not a compile-time constant and is not reviewed. A count the file declares must never size a reservation: nested lists may each claim every byte left, and a value that then fails holds all of them (task R9 slice T2: 33.5 MB for a 64 KiB value; task FUZZ: 8 MB for a 28-byte pointer_tables input). Grow the list as its entries decode (Vec::new and push). If the size is already proved against the bytes present (a table's rows after open_root, a list already read), add an entry to RDEX_RESERVATIONS_REVIEWED in xtask/src/main.rs with the reason:\n{}",
            offences.len(),
            offences.join("\n")
        );
        let miscounted: Vec<String> = RDEX_RESERVATIONS_REVIEWED
            .iter()
            .zip(&matched)
            .filter(|((_, _, reviewed, _), found)| *reviewed != **found)
            .map(|((file, size, reviewed, _), found)| {
                format!(
                    "rdex/src/{file}: `{size}` reviewed at {reviewed} site(s), found at {found}"
                )
            })
            .collect();
        assert!(
            miscounted.is_empty(),
            "RDEX_RESERVATIONS_REVIEWED entries whose reviewed site count no longer matches the code. More sites: a new reservation reuses a reviewed spelling and has not been reviewed itself (review it, then raise the count, or grow the list as it decodes). Fewer: the code changed and the entry must follow it (lower the count, or remove the entry):\n{}",
            miscounted.join("\n")
        );
    }

    /// A test module in the middle of a file hides nothing after it (task
    /// FUZZ fix round 1, review I1: the scan used to stop at the first
    /// `#[cfg(test)]` line, and five readers had one on a helper or a module
    /// halfway down, with production code — and three declared-size
    /// reservations — after it). Only the module's own span is left out; a
    /// `#[cfg(test)]` on anything else hides nothing.
    #[test]
    fn a_reservation_after_a_mid_file_test_module_is_found() {
        let wc = ["with_", "capacity("].concat();
        let source = format!(
            "fn a() {{ let v = Vec::{wc}first); }}\n#[cfg(test)]\nmod tests {{\n    fn t() {{ let s = \"}}\"; let c = '}}'; let v = Vec::{wc}inside); }}\n}}\n#[cfg(test)]\nfn helper() {{}}\nfn b() {{ let v = Vec::{wc}after_the_module); }}\n"
        );
        let sizes: Vec<(usize, String)> = reservations_in(&source)
            .into_iter()
            .map(|r| (r.line, r.size))
            .collect();
        assert_eq!(
            sizes,
            vec![
                (1, "first".to_string()),
                (8, "after_the_module".to_string())
            ]
        );
    }

    /// The other ways to size memory by a value (review M3): `resize`,
    /// `resize_with`, `repeat(..).take(n)` and `repeat_n(.., n)`, besides
    /// `with_capacity`, `reserve`, `reserve_exact` and `vec![x; n]`.
    #[test]
    fn every_sizing_form_is_found() {
        let source = [
            "buf.re",
            "size(declared as usize, 0);\n",
            "buf.re",
            "size_with(rows, Default::default);\n",
            "let v: Vec<u8> = std::iter::re",
            "peat(0).take(count).collect();\n",
            "let w: Vec<u8> = std::iter::re",
            "peat_n(0, n).collect();\n",
        ]
        .concat();
        let found: Vec<(usize, &str, String)> = reservations_in(&source)
            .into_iter()
            .map(|r| (r.line, r.call, r.size))
            .collect();
        assert_eq!(
            found,
            vec![
                (1, ".resize(", "declared as usize".to_string()),
                (2, ".resize_with(", "rows".to_string()),
                (3, "repeat(_).take(", "count".to_string()),
                (4, "repeat_n(_, ", "n".to_string()),
            ]
        );
    }

    /// The scan's shapes, built at run time so this file holds no example
    /// of its own.
    #[test]
    fn a_reservation_is_found_in_each_shape_and_a_constant_is_told_apart() {
        let wc = ["with_", "capacity("].concat();
        let source = format!(
            "let a = Vec::{wc}count as usize);\nlet b = Vec::{wc}\n    64,\n);\nv.reserve(n.min(left));\nlet c = vec![None; type_rows as usize];\nlet d = vec![0u8; MAX_X];\n// Vec::{wc}hidden)\nlet e = vec![1, 2, 3];\n#[cfg(test)]\nlet f = Vec::{wc}later);\n#[cfg(test)]\nmod t {{ let g = Vec::{wc}in_a_test_module); }}\n"
        );
        let found = reservations_in(&source);
        let sizes: Vec<(usize, &str)> = found.iter().map(|r| (r.line, r.size.as_str())).collect();
        assert_eq!(
            sizes,
            vec![
                (1, "count as usize"),
                (2, "64"),
                (5, "n.min(left)"),
                (6, "type_rows as usize"),
                (7, "MAX_X"),
                (11, "later"),
            ]
        );
        assert!(!is_compile_time_size("count as usize"));
        assert!(!is_compile_time_size("n.min(left)"));
        assert!(!is_compile_time_size("length"));
        assert!(is_compile_time_size("64"));
        assert!(is_compile_time_size("64usize"));
        assert!(is_compile_time_size("MAX_X"));
        assert!(is_compile_time_size("MAX_X as usize"));
    }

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
