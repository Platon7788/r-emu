//! The READMEs' census numbers are the recorded ones.

#![cfg(test)]

use crate::guards::strict_env_prose::numeral_may_open_here;
use crate::util::workspace_root;
use std::collections::BTreeSet;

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
fn parse_census_record(text: &str) -> Result<std::collections::BTreeMap<String, String>, String> {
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
    let text = std::fs::read_to_string(&path).expect("remu64/tests/census.recorded is checked in");
    let record = parse_census_record(&text).expect("the checked-in record parses");
    for section in ["differential_census", "structure_census", "api_census"] {
        assert!(
            record.contains_key(&format!("{section}_measured")),
            "{CENSUS_RECORD_PATH} has no dated `[{}]` section",
            section.replace('_', "-")
        );
    }
}
