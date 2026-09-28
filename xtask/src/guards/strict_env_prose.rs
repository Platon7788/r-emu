//! No prose number claims to count the strict-mode variables.

#![cfg(test)]

use crate::gate::strict_env::ORACLE_STRICT_ENV;
use crate::gate::tree::{collect_inputs, workspace_relative};
use crate::util::workspace_root;
use std::path::PathBuf;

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
    "xtask/src",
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
pub(crate) fn numeral_may_open_here(c: char) -> bool {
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
    // A directory entry stands for every `.rs` file under it: `xtask/src`,
    // which was one file, `main.rs`, until it was split into modules.
    let mut documents: Vec<(String, PathBuf)> = Vec::new();
    for rel in PROSE_COUNTED_FILES {
        let path = rel
            .split('/')
            .fold(workspace.clone(), |acc, part| acc.join(part));
        if path.is_dir() {
            let mut sources = Vec::new();
            collect_inputs(&path, &mut sources).expect("walking a prose directory");
            sources.retain(|p| p.extension().and_then(|e| e.to_str()) == Some("rs"));
            sources.sort();
            assert!(
                !sources.is_empty(),
                "{rel} is in PROSE_COUNTED_FILES and holds no .rs file"
            );
            documents.extend(
                sources
                    .into_iter()
                    .map(|p| (workspace_relative(&workspace, &p), p)),
            );
        } else {
            documents.push((rel.to_string(), path));
        }
    }
    for (rel, path) in &documents {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            // `CLAUDE.md` is in `.gitignore`. It is where a working
            // checkout keeps its instructions, it is where this count is
            // most often written, and a fresh clone or a worktree does not
            // have one. Listing it and skipping it when it is absent checks
            // it wherever it exists rather than not checking it anywhere.
            Err(_) if PROSE_COUNTED_OPTIONAL.contains(&rel.as_str()) => continue,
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
