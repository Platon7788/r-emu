//! The census record — `remu64/tests/census.recorded` — from the writers' side.
//!
//! Three census binaries quote numbers the READMEs repeat: the differential
//! census in this crate (`tests/differential/census.rs`), and `rdex`'s
//! `tests/structure_census.rs` and `tests/api_census.rs`. Until hardening
//! wave 5 the READMEs carried those numbers as prose, and prose ages: the
//! Russian README said `89,1%` of the shims were called while the English one
//! said `89.7%`, and nothing could tell which was the measurement. Now each
//! census writes its own **section** of one record under its own `BLESS`
//! variable, checks its section against what it measured on every other run,
//! and `xtask`'s `the_readme_numbers_are_the_recorded_ones` holds both
//! READMEs' `<!-- census:key -->value<!-- /census -->` markers to the record.
//! The chain is measurement → record → README, and every link has a test.
//!
//! # Why this is a `#[path]` module in three binaries
//!
//! The three writers live in two crates and neither can depend on the other's
//! test code; `xtask` is dependency-free by design and reads the record with
//! its own parser (the checker and the writers should not share a bug). So
//! this file is included by path — `tests/differential/main.rs` here,
//! `rdex/tests/structure_census.rs` and `rdex/tests/api_census.rs` there —
//! the way `rdex`'s `dump_fixture/` is a separate copy compiled into each
//! binary that uses it, except that here the copy is one file rather than
//! three that drift. Every item below is used by at least one of the three;
//! the section and bless names each binary does not use, and `percent`,
//! which only two of the three quote, carry their own `allow(dead_code)`
//! saying so. It is a dev-only include: `rdex` is not `publish = false`,
//! and a packaged rdex would not carry this file: this is the one `tests/`
//! include that leaves the crate, so a packaged rdex's tests would not
//! compile, which `cargo package`'s verify step (a build, not a test) does
//! not notice.
//!
//! # The format
//!
//! A comment preamble (`#` lines and blank lines), then sections:
//!
//! ```text
//! [differential-census]
//! measured: 2026-09-18
//! code64_covered: 2283
//! ```
//!
//! A section is written **only** by its own census, which rewrites its own
//! keys and its `measured:` date and leaves every other section byte for
//! byte — [`a_bless_of_one_section_leaves_the_others_byte_for_byte`] is the
//! test that pins that, and it is the one rule that lets three binaries own
//! one file. Keys are `snake_case`; values are decimal counts or one-decimal
//! percentages (`94.4`), spelled exactly as the README cell that quotes them.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// The record, relative to the workspace root.
pub const RECORD_RELATIVE: &str = "remu64/tests/census.recorded";

// Each of the three binaries reads one section name and one bless variable
// and leaves the others unread; the allowances below are that, item by item,
// rather than one for the whole module that would also hide a field nothing
// reads.

/// The section the differential census writes, under `REMU64_CENSUS_BLESS=1`.
#[allow(dead_code)]
pub const DIFFERENTIAL_SECTION: &str = "differential-census";
/// The section `rdex`'s structure census writes, under `RDEX_CENSUS_BLESS=1`.
#[allow(dead_code)]
pub const STRUCTURE_SECTION: &str = "structure-census";
/// The section `rdex`'s API census writes, under the same `RDEX_CENSUS_BLESS=1`
/// — one variable for the crate, two sections, each rewritten only by its
/// own test.
#[allow(dead_code)]
pub const API_SECTION: &str = "api-census";

/// The bless variable of the differential census.
#[allow(dead_code)]
pub const REMU64_BLESS: &str = "REMU64_CENSUS_BLESS";
/// The bless variable of both `rdex` censuses.
#[allow(dead_code)]
pub const RDEX_BLESS: &str = "RDEX_CENSUS_BLESS";

/// Where the record is, from a crate's own `CARGO_MANIFEST_DIR`.
///
/// `remu64/` and `rdex/` are both direct children of the workspace root, so
/// the root is the manifest directory's parent for every crate that writes
/// here; a third writer in a nested crate would have to say so.
pub fn record_path(manifest_dir: &str) -> PathBuf {
    let workspace = Path::new(manifest_dir)
        .parent()
        .expect("a crate directory has a parent, the workspace root");
    RECORD_RELATIVE
        .split('/')
        .fold(workspace.to_path_buf(), |path, part| path.join(part))
}

/// A whole number, spelled the way a README cell spells it.
pub fn whole(n: usize) -> String {
    n.to_string()
}

/// `numerator` as a percentage of `denominator`, to one decimal — the
/// precision every README bar quotes. A zero denominator is `0.0` rather
/// than a NaN written into an authority file.
///
/// The structure census records counts only, so in that binary this is
/// unused.
#[allow(dead_code)]
pub fn percent(numerator: usize, denominator: usize) -> String {
    if denominator == 0 {
        return "0.0".to_string();
    }
    format!("{:.1}", 100.0 * numerator as f64 / denominator as f64)
}

/// What [`bless_or_check`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The section was rewritten with these keys.
    Blessed { keys: usize },
    /// Every key measured agrees with the record.
    Checked { keys: usize },
}

/// One `[name]` block of the record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    /// The name between the brackets.
    pub name: String,
    /// The `measured:` date, if the section has one.
    pub measured: Option<String>,
    /// Every other `key: value` line, in the order written.
    pub values: Vec<(String, String)>,
    /// The section's text exactly as read: the header line through the line
    /// before the next header (or the end of the file).
    raw: String,
}

impl Section {
    /// The recorded value of `key`.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.values
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

/// The record, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Everything before the first section header, verbatim: the comment
    /// preamble that says what the file is.
    pub preamble: String,
    /// The sections, in file order.
    pub sections: Vec<Section>,
}

impl Record {
    /// The section called `name`.
    pub fn section(&self, name: &str) -> Option<&Section> {
        self.sections.iter().find(|s| s.name == name)
    }
}

/// Whether `key` is the shape a record key has to be: `snake_case`, starting
/// with a letter. A README marker names the key verbatim, so a key with a
/// space or a capital in it is a marker nobody can write.
pub fn is_record_key(key: &str) -> bool {
    let mut chars = key.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && key
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Parse the record text.
///
/// Refuses what would let the file say something nobody measured: a
/// `key: value` line before any section, a key twice in one section, a key
/// that is not `snake_case`, a line that is neither a comment, a header nor
/// `key: value`.
pub fn parse(text: &str) -> Result<Record, String> {
    let mut preamble = String::new();
    let mut sections: Vec<Section> = Vec::new();
    let mut seen: BTreeMap<String, ()> = BTreeMap::new();

    for (index, raw_line) in text.split_inclusive('\n').enumerate() {
        let line_no = index + 1;
        let line = raw_line.trim_end_matches(['\n', '\r']);
        let trimmed = line.trim();

        if let Some(name) = trimmed
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            let name = name.trim();
            if name.is_empty() {
                return Err(format!("line {line_no}: an empty section header"));
            }
            if sections.iter().any(|s| s.name == name) {
                return Err(format!(
                    "line {line_no}: section `[{name}]` appears twice; a section belongs to one census"
                ));
            }
            seen.clear();
            sections.push(Section {
                name: name.to_string(),
                measured: None,
                values: Vec::new(),
                raw: raw_line.to_string(),
            });
            continue;
        }

        let Some(current) = sections.last_mut() else {
            if trimmed.is_empty() || trimmed.starts_with('#') {
                preamble.push_str(raw_line);
                continue;
            }
            return Err(format!(
                "line {line_no}: `{line}` sits before any `[section]` header, so no census owns it"
            ));
        };
        current.raw.push_str(raw_line);
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('#') {
            return Err(format!(
                "line {line_no}: a comment inside `[{}]`; a section is rewritten whole by its census, so a comment there would be lost on the next bless — comments go in the preamble",
                current.name
            ));
        }
        let Some((key, value)) = trimmed.split_once(':') else {
            return Err(format!("line {line_no}: `{line}` is not `key: value`"));
        };
        let (key, value) = (key.trim(), value.trim());
        if key == "measured" {
            if current.measured.is_some() {
                return Err(format!(
                    "line {line_no}: `[{}]` already has a `measured:` line",
                    current.name
                ));
            }
            current.measured = Some(value.to_string());
            continue;
        }
        if !is_record_key(key) {
            return Err(format!(
                "line {line_no}: `{key}` is not a record key; keys are snake_case so a README marker can name them"
            ));
        }
        if value.is_empty() {
            return Err(format!("line {line_no}: `{key}` has no value"));
        }
        if seen.insert(key.to_string(), ()).is_some() {
            return Err(format!(
                "line {line_no}: `{key}` appears twice in `[{}]`",
                current.name
            ));
        }
        current.values.push((key.to_string(), value.to_string()));
    }

    Ok(Record { preamble, sections })
}

/// Today's date, UTC, as `YYYY-MM-DD` — the `measured:` line a bless writes.
///
/// Civil-from-days after Howard Hinnant, so the file needs no clock crate;
/// UTC rather than local time because the record is shared and a date is the
/// least of what a bless changes.
pub fn today_utc() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

/// Render one section from its parts: the header, the date, the keys.
fn render_section(name: &str, measured: &str, values: &[(String, String)]) -> String {
    let mut text = format!("[{name}]\nmeasured: {measured}\n");
    for (key, value) in values {
        text.push_str(&format!("{key}: {value}\n"));
    }
    text
}

/// `text` with section `name` rewritten: its `measured:` set to `measured`,
/// every key in `figures` set (existing keys in place, new ones appended),
/// and every other byte of the file — the preamble and the other sections —
/// exactly as it was. A section that does not exist yet is appended.
///
/// Pure, so the rule it implements can be tested on text.
pub fn with_section_blessed(
    text: &str,
    name: &str,
    measured: &str,
    figures: &[(&str, String)],
) -> Result<String, String> {
    let record = parse(text)?;
    let mut out = String::new();
    out.push_str(&record.preamble);
    let mut found = false;
    let last = record.sections.len().saturating_sub(1);
    for (index, section) in record.sections.iter().enumerate() {
        if section.name != name {
            out.push_str(&section.raw);
            continue;
        }
        found = true;
        let mut values = section.values.clone();
        for (key, value) in figures {
            match values.iter_mut().find(|(k, _)| k == key) {
                Some(slot) => slot.1 = value.clone(),
                None => values.push(((*key).to_string(), value.clone())),
            }
        }
        out.push_str(&render_section(name, measured, &values));
        if index != last {
            out.push('\n');
        }
    }
    if !found {
        if !out.is_empty() && !out.ends_with("\n\n") {
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out.push('\n');
        }
        let values: Vec<(String, String)> = figures
            .iter()
            .map(|(k, v)| ((*k).to_string(), v.clone()))
            .collect();
        out.push_str(&render_section(name, measured, &values));
    }
    Ok(out)
}

/// One read-modify-write of the record at a time, across every test thread
/// of a binary: the differential census blesses its section from three tests
/// that libtest runs in parallel, and two of them writing at once would each
/// carry the other's keys away.
static ONE_BLESS_AT_A_TIME: Mutex<()> = Mutex::new(());

/// The record's `[section]` against `figures`, or — with `bless` — rewritten
/// from them.
///
/// `bless_command` is the whole command line that re-takes this section,
/// quoted in the failure so the reader does not have to find it. A check
/// fails naming every key that differs (recorded and measured) and every key
/// the record lacks, and explains that the READMEs are held to the record.
pub fn bless_or_check(
    path: &Path,
    section: &str,
    bless: bool,
    bless_command: &str,
    figures: &[(&str, String)],
) -> Result<Outcome, String> {
    for (key, value) in figures {
        if !is_record_key(key) {
            return Err(format!(
                "`{key}` is not a record key (snake_case, starting with a letter); a README marker could not name it"
            ));
        }
        if value.trim().is_empty() || value.contains('\n') {
            return Err(format!("`{key}` has no single-line value: {value:?}"));
        }
    }
    if bless {
        let _held = ONE_BLESS_AT_A_TIME
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(error) => return Err(format!("cannot read {}: {error}", path.display())),
        };
        let blessed = with_section_blessed(&text, section, &today_utc(), figures)?;
        std::fs::write(path, blessed)
            .map_err(|error| format!("cannot write {}: {error}", path.display()))?;
        return Ok(Outcome::Blessed {
            keys: figures.len(),
        });
    }

    let text = std::fs::read_to_string(path).map_err(|error| {
        format!(
            "cannot read {}: {error}. The record is what the READMEs are held to; take it with `{bless_command}` and commit it.",
            path.display()
        )
    })?;
    let record = parse(&text).map_err(|error| format!("{}: {error}", path.display()))?;
    let Some(recorded) = record.section(section) else {
        return Err(format!(
            "{} has no `[{section}]` section. This census writes that section and the READMEs quote it; take it with `{bless_command}` and commit it.",
            path.display()
        ));
    };
    let mut stale = Vec::new();
    let mut missing = Vec::new();
    for (key, measured) in figures {
        match recorded.get(key) {
            None => missing.push(format!("    {key}: not in the record, measured {measured}")),
            Some(value) if value != measured => {
                stale.push(format!("    {key}: recorded {value}, measured {measured}"));
            }
            Some(_) => {}
        }
    }
    if stale.is_empty() && missing.is_empty() {
        return Ok(Outcome::Checked {
            keys: figures.len(),
        });
    }
    let mut lines = stale;
    lines.extend(missing);
    Err(format!(
        "{} `[{section}]` disagrees with what this run measured:\n{}\nThe record is the authority both READMEs are held to (`cargo test -p xtask`, `the_readme_numbers_are_the_recorded_ones`), so a number that moved here has to move there in the same commit. Re-take this section with `{bless_command}`, then fix every README cell the xtask test names.",
        path.display(),
        lines.join("\n")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two sections, and the second one carries a blank line inside it: a
    /// bless that re-rendered the other sections from their parsed parts
    /// rather than keeping their bytes would drop it, and the test below is
    /// what notices.
    const TWO_SECTIONS: &str = "# a preamble\n#   with two lines\n\n[first-census]\nmeasured: 2026-09-01\nalpha: 1\nbeta: 2\n\n[second-census]\nmeasured: 2026-09-02\ngamma: 3\n\ndelta: 4\n";

    #[test]
    fn the_format_parses_into_sections_with_their_dates_and_keys() {
        let record = parse(TWO_SECTIONS).expect("parses");
        assert_eq!(record.preamble, "# a preamble\n#   with two lines\n\n");
        assert_eq!(record.sections.len(), 2);
        let first = record.section("first-census").expect("first");
        assert_eq!(first.measured.as_deref(), Some("2026-09-01"));
        assert_eq!(first.get("alpha"), Some("1"));
        assert_eq!(first.get("beta"), Some("2"));
        assert_eq!(first.get("gamma"), None);
        let second = record.section("second-census").expect("second");
        assert_eq!(second.get("gamma"), Some("3"));
    }

    /// The rule that lets three binaries own one file: a bless of one
    /// section changes that section and nothing else. Rule 3 on this test:
    /// make `with_section_blessed` re-render every section (sorted keys,
    /// say) and the second section's bytes move, and this goes red naming
    /// them.
    #[test]
    fn a_bless_of_one_section_leaves_the_others_byte_for_byte() {
        let before = parse(TWO_SECTIONS).expect("parses");
        let blessed = with_section_blessed(
            TWO_SECTIONS,
            "first-census",
            "2026-09-18",
            &[("beta", "20".to_string()), ("delta", "4".to_string())],
        )
        .expect("blesses");
        let after = parse(&blessed).expect("the blessed text parses");

        assert_eq!(
            after.preamble, before.preamble,
            "the preamble is not the blessing census's to rewrite"
        );
        let second_before = before.section("second-census").expect("second");
        let second_after = after.section("second-census").expect("second");
        assert_eq!(
            second_after.raw, second_before.raw,
            "`[second-census]` was rewritten by a bless of `[first-census]`:\nbefore:\n{}\nafter:\n{}",
            second_before.raw, second_after.raw
        );

        let first = after.section("first-census").expect("first");
        assert_eq!(first.measured.as_deref(), Some("2026-09-18"));
        assert_eq!(
            first.get("alpha"),
            Some("1"),
            "a key not measured this time is kept"
        );
        assert_eq!(
            first.get("beta"),
            Some("20"),
            "a measured key is replaced in place"
        );
        assert_eq!(first.get("delta"), Some("4"), "a new key is appended");
        assert_eq!(
            first
                .values
                .iter()
                .map(|(k, _)| k.as_str())
                .collect::<Vec<_>>(),
            ["alpha", "beta", "delta"],
            "the order is the file's, not the blesser's"
        );
    }

    #[test]
    fn a_section_that_does_not_exist_yet_is_appended_after_the_others() {
        let blessed = with_section_blessed(
            TWO_SECTIONS,
            "third-census",
            "2026-09-18",
            &[("epsilon", "5".to_string())],
        )
        .expect("blesses");
        assert!(blessed.starts_with(TWO_SECTIONS), "{blessed}");
        assert!(
            blessed.ends_with("delta: 4\n\n[third-census]\nmeasured: 2026-09-18\nepsilon: 5\n"),
            "{blessed}"
        );
        assert_eq!(parse(&blessed).expect("parses").sections.len(), 3);
    }

    #[test]
    fn a_bless_of_an_empty_file_writes_one_section() {
        let blessed =
            with_section_blessed("", "only-census", "2026-09-18", &[("a", "1".to_string())])
                .expect("blesses");
        assert_eq!(blessed, "[only-census]\nmeasured: 2026-09-18\na: 1\n");
    }

    #[test]
    fn what_the_parser_refuses() {
        let refused = [
            ("alpha: 1\n", "before any"),
            ("[a]\nalpha: 1\nalpha: 2\n", "appears twice"),
            ("[a]\n[a]\n", "appears twice"),
            ("[a]\nAlpha: 1\n", "not a record key"),
            ("[a]\nalpha beta\n", "not `key: value`"),
            ("[a]\n# a comment\n", "comment inside"),
            ("[a]\nmeasured: x\nmeasured: y\n", "already has"),
            ("[a]\nalpha:\n", "no value"),
            ("[]\n", "empty section header"),
        ];
        for (text, expected) in refused {
            let error = parse(text).expect_err(text);
            assert!(error.contains(expected), "{text:?}: {error}");
        }
    }

    #[test]
    fn percentages_are_one_decimal_and_a_zero_denominator_is_not_a_nan() {
        assert_eq!(percent(2283, 2418), "94.4");
        assert_eq!(percent(135, 2418), "5.6");
        assert_eq!(percent(2135, 2267), "94.2");
        assert_eq!(percent(0, 0), "0.0");
        assert_eq!(percent(7, 7), "100.0");
    }

    #[test]
    fn the_date_is_iso_and_after_the_day_this_was_written() {
        let today = today_utc();
        assert_eq!(today.len(), 10, "{today}");
        assert_eq!(&today[4..5], "-");
        assert_eq!(&today[7..8], "-");
        assert!(today.as_str() >= "2026-09-18", "{today}");
    }

    #[test]
    fn a_check_names_the_key_and_both_values() {
        let dir = std::env::temp_dir().join(format!("census-record-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("census.recorded");
        std::fs::write(&path, TWO_SECTIONS).expect("write");

        let ok = bless_or_check(
            &path,
            "first-census",
            false,
            "BLESS=1 cargo test",
            &[("alpha", "1".to_string())],
        );
        assert_eq!(ok, Ok(Outcome::Checked { keys: 1 }));

        let error = bless_or_check(
            &path,
            "first-census",
            false,
            "BLESS=1 cargo test",
            &[("alpha", "9".to_string()), ("zeta", "0".to_string())],
        )
        .expect_err("a stale value is red");
        assert!(error.contains("alpha: recorded 1, measured 9"), "{error}");
        assert!(
            error.contains("zeta: not in the record, measured 0"),
            "{error}"
        );
        assert!(error.contains("BLESS=1 cargo test"), "{error}");

        let error = bless_or_check(&path, "no-such", false, "BLESS=1 cargo test", &[])
            .expect_err("a missing section is red");
        assert!(error.contains("no `[no-such]` section"), "{error}");

        let blessed = bless_or_check(
            &path,
            "first-census",
            true,
            "BLESS=1 cargo test",
            &[("alpha", "9".to_string())],
        );
        assert_eq!(blessed, Ok(Outcome::Blessed { keys: 1 }));
        let text = std::fs::read_to_string(&path).expect("read back");
        assert!(text.contains("alpha: 9\n"), "{text}");
        assert!(
            text.ends_with("[second-census]\nmeasured: 2026-09-02\ngamma: 3\n\ndelta: 4\n"),
            "{text}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_key_a_marker_could_not_name_is_refused_before_anything_is_written() {
        let error = bless_or_check(
            Path::new("nowhere"),
            "x",
            true,
            "",
            &[("Not Snake", "1".to_string())],
        )
        .expect_err("refused");
        assert!(error.contains("not a record key"), "{error}");
    }

    #[test]
    fn the_record_path_is_the_same_from_either_crate() {
        let from_remu64 = record_path("/ws/remu64");
        let from_rdex = record_path("/ws/rdex");
        assert_eq!(from_remu64, from_rdex);
        assert!(from_remu64.ends_with(Path::new("remu64").join("tests").join("census.recorded")));
    }
}
