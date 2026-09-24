//! `rdex::facts` (VectRE request R11): the facade's item set, its version and
//! its record agree, and every item VectRE's sources name from rdex is in it.
//!
//! # Why the source is parsed rather than rustdoc's JSON
//!
//! rustdoc's JSON output is a nightly-only interface, and this workspace
//! builds on `stable` (`rust-toolchain.toml`); `cargo semver-checks` gets it
//! by building rustdoc itself, which takes minutes and is the gate's `api`
//! step, not a unit test. Parsing `rdex/src/facts.rs` is milliseconds, and it
//! is exact **because the parser accepts only what that file is allowed to
//! contain**: comments, `pub use crate::<module>::{<names>};` (or
//! `remu64::…`), and one `pub const FACTS_VERSION: u32 = N;`. Everything a
//! looser parser would get wrong is refused by line number instead of
//! guessed: a glob (`*`, whose set changes when the module changes, without
//! this file changing), a rename (`as`), an attribute (`#[cfg]` makes the
//! compiled set depend on features), a `pub fn` / `pub type` / `pub mod` (a
//! second API instead of a re-export), a `self`/`super` path. So the parsed
//! set is the compiled set, and the compiler has already checked that each
//! path resolves.
//!
//! # What goes red
//!
//! [`the_facade_its_record_and_its_version_agree`] on the real files; the
//! checker's own tests below inject each change on synthetic copies (an item
//! added or removed without a new block, a new block without a new number, a
//! new number without a change, a removal not marked `breaking:`, each
//! refused shape), so the instrument is shown to fail on every one of them in
//! every run, not only on the day it was written.

use std::collections::BTreeSet;

const FACADE_SOURCE: &str = include_str!("../src/facts.rs");
const FACADE_RECORD: &str = include_str!("../facts.recorded");
const VECTRE_IMPORTS: &str = include_str!("vectre_imports.recorded");

/// What `facts.rs` re-exports, as record paths (`pe_image::PeImage`,
/// `remu64::memory::Permission`), and the number it declares.
#[derive(Debug)]
struct Facade {
    paths: BTreeSet<String>,
    version: u32,
}

fn is_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c == '_' || c.is_ascii_alphabetic())
        && chars.all(|c| c == '_' || c.is_ascii_alphanumeric())
        && s != "self"
        && s != "super"
        && s != "crate"
}

/// One `pub use …;` statement, whitespace-joined, into record paths.
fn parse_use(statement: &str, line: usize) -> Result<Vec<String>, String> {
    let body = statement
        .strip_prefix("pub use ")
        .and_then(|s| s.strip_suffix(';'))
        .ok_or_else(|| format!("line {line}: `{statement}` is not `pub use <path>;`"))?
        .trim();
    let (prefix, names): (&str, Vec<&str>) = match body.find('{') {
        Some(open) => {
            let inner = body[open + 1..].strip_suffix('}').ok_or_else(|| {
                format!("line {line}: `{statement}` has text after its closing brace, or no closing brace")
            })?;
            if inner.contains('{') {
                return Err(format!(
                    "line {line}: `{statement}` nests braces; the facade lists one module's names per statement"
                ));
            }
            let names = inner
                .split(',')
                .map(str::trim)
                .filter(|n| !n.is_empty())
                .collect();
            (&body[..open], names)
        }
        None => match body.rfind("::") {
            Some(split) => (&body[..split + 2], vec![&body[split + 2..]]),
            None => {
                return Err(format!(
                    "line {line}: `{statement}` re-exports a crate, not an item"
                ));
            }
        },
    };
    let module = if let Some(rest) = prefix.strip_prefix("crate::") {
        rest.to_string()
    } else if prefix.starts_with("remu64::") {
        prefix.to_string()
    } else {
        return Err(format!(
            "line {line}: `{statement}` re-exports from `{prefix}`; the facade re-exports from `crate::<module>::` or `remu64::` only"
        ));
    };
    let segments: Vec<&str> = module.trim_end_matches("::").split("::").collect();
    if module.is_empty() || !module.ends_with("::") || !segments.iter().all(|s| is_identifier(s)) {
        return Err(format!(
            "line {line}: `{statement}` has a module path the facade does not accept (`{prefix}`): items come from a named module, never from the crate root"
        ));
    }
    if names.is_empty() {
        return Err(format!("line {line}: `{statement}` re-exports nothing"));
    }
    names
        .into_iter()
        .map(|name| {
            if is_identifier(name) {
                Ok(format!("{module}{name}"))
            } else {
                Err(format!("line {line}: `{name}` in `{statement}` is not a plain item name; a glob, a rename or `self` would make the parsed set and the compiled set differ"))
            }
        })
        .collect()
}

fn parse_facade(source: &str) -> Result<Facade, String> {
    let mut paths = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut version = None;
    let mut open: Option<(usize, String)> = None;
    for (index, raw) in source.lines().enumerate() {
        let line = index + 1;
        let text = raw.trim();
        match &open {
            Some((start, _)) if text.starts_with("//") => {
                return Err(format!(
                    "line {line}: a comment inside the `pub use` that starts at line {start}"
                ));
            }
            Some(_) => {}
            None if text.is_empty() || text.starts_with("//") => continue,
            None => {
                if let Some(rest) = text.strip_prefix("pub const FACTS_VERSION: u32 = ") {
                    let number = rest
                        .strip_suffix(';')
                        .and_then(|n| n.trim().parse::<u32>().ok())
                        .ok_or_else(|| {
                            format!(
                                "line {line}: `{text}` is not `pub const FACTS_VERSION: u32 = <number>;`"
                            )
                        })?;
                    if version.replace(number).is_some() {
                        return Err(format!("line {line}: a second FACTS_VERSION"));
                    }
                    continue;
                }
                if !text.starts_with("pub use ") {
                    return Err(format!(
                        "line {line}: `{text}` is not a comment, a `pub use` of named items, or FACTS_VERSION; the facade re-exports and defines nothing else"
                    ));
                }
                open = Some((line, String::new()));
            }
        }
        // A `pub use` is open: this line is part of it (rustfmt spreads a long
        // one over several), and `;` closes it.
        let (_, statement) = open.as_mut().expect("a statement is open");
        if !statement.is_empty() {
            statement.push(' ');
        }
        statement.push_str(text);
        if text.ends_with(';') {
            let (start, statement) = open.take().expect("a statement is open");
            for path in parse_use(&statement.replace("{ ", "{").replace(" }", "}"), start)? {
                let name = path
                    .rsplit("::")
                    .next()
                    .expect("a path has a last segment")
                    .to_string();
                if !names.insert(name.clone()) {
                    return Err(format!("line {start}: `{name}` is re-exported twice"));
                }
                paths.insert(path);
            }
        }
    }
    if let Some((start, _)) = open {
        return Err(format!(
            "line {start}: a `pub use` that never ends with `;`"
        ));
    }
    let version = version.ok_or("no `pub const FACTS_VERSION: u32 = N;` line")?;
    Ok(Facade { paths, version })
}

/// One `version N …` block of `facts.recorded`.
#[derive(Debug)]
struct Block {
    version: u32,
    breaking: bool,
    line: usize,
    added: Vec<String>,
    removed: Vec<String>,
}

fn parse_record(record: &str) -> Result<Vec<Block>, String> {
    let mut blocks: Vec<Block> = Vec::new();
    for (index, raw) in record.lines().enumerate() {
        let line = index + 1;
        let text = raw.trim();
        if text.is_empty() || text.starts_with('#') {
            continue;
        }
        if let Some(rest) = text.strip_prefix("version ") {
            let (number, kind) = rest.split_once(' ').ok_or_else(|| {
                format!("line {line}: `{text}` has no `additive <note>` or `breaking: <why>`")
            })?;
            let version: u32 = number
                .parse()
                .map_err(|_| format!("line {line}: `{number}` is not a version number"))?;
            let breaking = if let Some(why) = kind.strip_prefix("breaking:") {
                if why.trim().is_empty() {
                    return Err(format!("line {line}: `breaking:` with no reason"));
                }
                true
            } else if let Some(note) = kind.strip_prefix("additive ") {
                if note.trim().is_empty() {
                    return Err(format!("line {line}: `additive` with no note"));
                }
                false
            } else {
                return Err(format!(
                    "line {line}: `{kind}` is neither `additive <note>` nor `breaking: <why>`"
                ));
            };
            blocks.push(Block {
                version,
                breaking,
                line,
                added: Vec::new(),
                removed: Vec::new(),
            });
            continue;
        }
        let (sign, path) = text.split_at(1);
        let path = path.trim().to_string();
        let block = blocks
            .last_mut()
            .ok_or_else(|| format!("line {line}: `{text}` before any `version` line"))?;
        match sign {
            "+" => block.added.push(path),
            "-" => block.removed.push(path),
            _ => {
                return Err(format!(
                    "line {line}: `{text}` is not a comment, a `version` line, or a `+`/`-` path"
                ));
            }
        }
    }
    Ok(blocks)
}

/// The record's blocks applied in order: the item set they describe and the
/// last version, or the first rule a block breaks.
fn fold(blocks: &[Block]) -> Result<(BTreeSet<String>, u32), String> {
    let mut set = BTreeSet::new();
    let mut last = 0;
    for block in blocks {
        if block.version != last + 1 {
            return Err(format!(
                "line {}: version {} follows version {last}; versions start at 1 and go up by one",
                block.line, block.version
            ));
        }
        if block.added.is_empty() && block.removed.is_empty() {
            return Err(format!(
                "line {}: version {} changes nothing; a new number with no change is a bump VectRE would chase for nothing",
                block.line, block.version
            ));
        }
        if !block.removed.is_empty() && !block.breaking {
            return Err(format!(
                "line {}: version {} removes {:?} but is marked `additive`; a removal from the facade is a break, so the block says `breaking: <why>`",
                block.line, block.version, block.removed
            ));
        }
        for path in &block.removed {
            if !set.remove(path) {
                return Err(format!(
                    "line {}: version {} removes `{path}`, which no earlier version added",
                    block.line, block.version
                ));
            }
        }
        for path in &block.added {
            if !set.insert(path.clone()) {
                return Err(format!(
                    "line {}: version {} adds `{path}`, which is already in the facade",
                    block.line, block.version
                ));
            }
        }
        last = block.version;
    }
    Ok((set, last))
}

/// The whole rule: the facade parses, the record folds, the two sets are
/// equal, and the record's last version is the facade's number.
fn check(source: &str, record: &str) -> Result<Facade, String> {
    let facade = parse_facade(source).map_err(|e| format!("rdex/src/facts.rs: {e}"))?;
    let blocks = parse_record(record).map_err(|e| format!("rdex/facts.recorded: {e}"))?;
    let (recorded, last) = fold(&blocks).map_err(|e| format!("rdex/facts.recorded: {e}"))?;
    if recorded != facade.paths {
        let added: Vec<&String> = facade.paths.difference(&recorded).collect();
        let removed: Vec<&String> = recorded.difference(&facade.paths).collect();
        let next = last + 1;
        let header = if removed.is_empty() {
            format!("version {next} additive <date> (<task>)")
        } else {
            format!(
                "version {next} breaking: <what VectRE loses, and the grep of VectRE that says whether it uses it>"
            )
        };
        let mut block = header;
        for path in &added {
            block.push_str(&format!("\n+ {path}"));
        }
        for path in &removed {
            block.push_str(&format!("\n- {path}"));
        }
        return Err(format!(
            "rdex::facts changed without a new version: in rdex/src/facts.rs but not in rdex/facts.recorded: {added:?}; in the record but not in facts.rs: {removed:?}.\nAppend this block to rdex/facts.recorded, raise FACTS_VERSION to {next}, and add a row to docs/VECTRE-HANDOFF.md section 6:\n\n{block}\n"
        ));
    }
    if facade.version != last {
        return Err(format!(
            "FACTS_VERSION in rdex/src/facts.rs is {}, and the last block of rdex/facts.recorded is version {last}; the item sets agree, so either the number moved without a block saying what changed, or a block was appended and the number was not raised",
            facade.version
        ));
    }
    Ok(facade)
}

#[test]
fn the_facade_its_record_and_its_version_agree() {
    let facade = check(FACADE_SOURCE, FACADE_RECORD).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        facade.version,
        rdex::facts::FACTS_VERSION,
        "the parser read FACTS_VERSION = {} from rdex/src/facts.rs and the compiled constant is {}; the parser and the compiler are reading different files",
        facade.version,
        rdex::facts::FACTS_VERSION
    );
    println!(
        "rdex::facts version {}: {} items",
        facade.version,
        facade.paths.len()
    );
}

/// VectRE's pinned imports, each resolved against the facade: a module path
/// (`rdex::pe_image::PeImage`) must be re-exported from exactly that module;
/// a root path (`rdex::Frame`, `remu64::Permission`) must be in the facade by
/// name, and the compile-time half below says it is the same item.
#[test]
fn every_item_vectre_imports_from_rdex_is_in_the_facade() {
    let facade = parse_facade(FACADE_SOURCE).unwrap_or_else(|e| panic!("rdex/src/facts.rs: {e}"));
    assert!(
        VECTRE_IMPORTS
            .lines()
            .any(|l| l.trim_start_matches(['#', ' ']).starts_with("source: ")),
        "rdex/tests/vectre_imports.recorded has no `source:` line; a pinned copy of another repository's imports says where and when it was taken"
    );
    let mut items = BTreeSet::new();
    for (index, raw) in VECTRE_IMPORTS.lines().enumerate() {
        let text = raw.trim();
        if text.is_empty() || text.starts_with('#') {
            continue;
        }
        let (path, file) = text.split_once(' ').unwrap_or_else(|| {
            panic!(
                "rdex/tests/vectre_imports.recorded line {}: `{text}` is not `<path> <file>`",
                index + 1
            )
        });
        assert!(
            file.trim().starts_with("crates/"),
            "rdex/tests/vectre_imports.recorded line {}: `{file}` is not a VectRE source path",
            index + 1
        );
        items.insert(path.to_string());
    }
    assert!(
        !items.is_empty(),
        "rdex/tests/vectre_imports.recorded lists nothing"
    );
    let names: BTreeSet<(&str, &str)> = facade
        .paths
        .iter()
        .map(|p| {
            let krate = if p.starts_with("remu64::") {
                "remu64"
            } else {
                "rdex"
            };
            (
                krate,
                p.rsplit("::").next().expect("a path has a last segment"),
            )
        })
        .collect();
    let mut missing = Vec::new();
    for item in &items {
        let (krate, rest) = item
            .split_once("::")
            .unwrap_or_else(|| panic!("`{item}` has no crate prefix"));
        let found = match (krate, rest.contains("::")) {
            ("rdex", true) => facade.paths.contains(rest),
            ("remu64", true) => facade.paths.contains(item),
            ("rdex" | "remu64", false) => names.contains(&(krate, rest)),
            _ => panic!("`{item}` is neither an rdex nor a remu64 path"),
        };
        if !found {
            missing.push(item.as_str());
        }
    }
    assert!(
        missing.is_empty(),
        "VectRE names {} item(s) that rdex::facts does not re-export (from the module VectRE names them by, for a module path): {missing:?}. Add each to rdex/src/facts.rs with a new block in rdex/facts.recorded, or say in docs/VECTRE-HANDOFF.md section 6 what replaces it",
        missing.len()
    );
    println!(
        "VectRE's {} distinct rdex/remu64 items: all in rdex::facts",
        items.len()
    );
}

/// The root paths in VectRE's list are matched by name above; this is the
/// half that says each name is the same item, and it is checked by the
/// compiler: a facade item of the same name but a different type would not
/// coerce. (Module paths need no such line: `facts.rs` re-exports from the
/// very module path VectRE names, which the test above compares as text.)
#[test]
fn the_root_path_items_vectre_names_are_the_facade_items() {
    let _: fn(rdex::CrashSummary) -> rdex::facts::CrashSummary = |x| x;
    let _: fn(rdex::ExceptionRecord) -> rdex::facts::ExceptionRecord = |x| x;
    let _: fn(rdex::Frame) -> rdex::facts::Frame = |x| x;
    let _: fn(rdex::HiddenModule) -> rdex::facts::HiddenModule = |x| x;
    let _: fn(rdex::HiddenEvidence) -> rdex::facts::HiddenEvidence = |x| x;
    let _: fn(rdex::LdrList) -> rdex::facts::LdrList = |x| x;
    let _: fn(rdex::Diagnostics) -> rdex::facts::Diagnostics = |x| x;
    let _: fn(rdex::PeInspect) -> rdex::facts::PeInspect = |x| x;
    let _: fn(remu64::Permission) -> rdex::facts::Permission = |x| x;
}

// ── The checker, shown red on each change it exists to catch ──────────────

const SOURCE_V1: &str = "//! doc\n\n/// doc\npub const FACTS_VERSION: u32 = 1;\n\n// group\npub use crate::a::{Alpha, beta};\npub use remu64::memory::Permission;\n";
const RECORD_V1: &str = "# comment\nversion 1 additive 2026-09-24\n+ a::Alpha\n+ a::beta\n+ remu64::memory::Permission\n";

fn red(source: &str, record: &str) -> String {
    match check(source, record) {
        Ok(facade) => panic!("expected red, got green with {:?}", facade.paths),
        Err(e) => e,
    }
}

#[test]
fn the_checker_is_green_on_a_facade_that_matches_its_record() {
    let facade = check(SOURCE_V1, RECORD_V1).expect("the synthetic v1 agrees");
    assert_eq!(facade.version, 1);
    assert_eq!(facade.paths.len(), 3);
}

#[test]
fn an_item_added_without_a_new_block_is_red() {
    let source = SOURCE_V1.replace("{Alpha, beta}", "{Alpha, Gamma, beta}");
    let e = red(&source, RECORD_V1);
    assert!(
        e.contains("\"a::Gamma\"") && e.contains("version 2 additive") && e.contains("+ a::Gamma"),
        "{e}"
    );
}

#[test]
fn an_item_removed_without_a_new_block_is_red_and_asks_for_a_breaking_block() {
    let source = SOURCE_V1.replace("{Alpha, beta}", "{Alpha}");
    let e = red(&source, RECORD_V1);
    assert!(
        e.contains("version 2 breaking:") && e.contains("- a::beta"),
        "{e}"
    );
}

#[test]
fn a_new_block_without_raising_the_number_is_red() {
    let source = SOURCE_V1.replace("{Alpha, beta}", "{Alpha, Gamma, beta}");
    let record = format!("{RECORD_V1}version 2 additive 2026-09-25\n+ a::Gamma\n");
    let e = red(&source, &record);
    assert!(
        e.contains("FACTS_VERSION in rdex/src/facts.rs is 1") && e.contains("version 2"),
        "{e}"
    );
    let raised = source.replace("= 1;", "= 2;");
    check(&raised, &record).expect("the block and the number together are green");
}

#[test]
fn a_raised_number_with_no_change_is_red() {
    let source = SOURCE_V1.replace("= 1;", "= 2;");
    let e = red(&source, RECORD_V1);
    assert!(e.contains("FACTS_VERSION in rdex/src/facts.rs is 2"), "{e}");
    let record = format!("{RECORD_V1}version 2 additive 2026-09-25\n");
    let e = red(&source, &record);
    assert!(e.contains("version 2 changes nothing"), "{e}");
}

#[test]
fn a_removal_in_a_block_marked_additive_is_red() {
    let source = SOURCE_V1
        .replace("{Alpha, beta}", "{Alpha}")
        .replace("= 1;", "= 2;");
    let additive = format!("{RECORD_V1}version 2 additive 2026-09-25\n- a::beta\n");
    let e = red(&source, &additive);
    assert!(e.contains("marked `additive`"), "{e}");
    let declared = format!(
        "{RECORD_V1}version 2 breaking: beta is gone, VectRE does not use it (grep 2026-09-25)\n- a::beta\n"
    );
    check(&source, &declared).expect("a declared removal is green");
}

#[test]
fn a_skipped_or_repeated_version_number_is_red() {
    let source = SOURCE_V1
        .replace("{Alpha, beta}", "{Alpha, Gamma, beta}")
        .replace("= 1;", "= 3;");
    let e = red(
        &source,
        &format!("{RECORD_V1}version 3 additive 2026-09-25\n+ a::Gamma\n"),
    );
    assert!(e.contains("version 3 follows version 1"), "{e}");
    let e = red(
        &source,
        &format!("{RECORD_V1}version 1 additive 2026-09-25\n+ a::Gamma\n"),
    );
    assert!(e.contains("version 1 follows version 1"), "{e}");
}

#[test]
fn every_shape_the_parser_cannot_read_exactly_is_refused_by_line() {
    let refused = [
        ("pub use crate::a::*;", "not a plain item name"),
        (
            "pub use crate::a::{Alpha as Other};",
            "not a plain item name",
        ),
        ("pub use crate::a::{self};", "not a plain item name"),
        ("#[cfg(feature = \"parallel\")]", "is not a comment"),
        ("pub fn helper() {}", "is not a comment"),
        ("pub type Alias = u8;", "is not a comment"),
        ("pub mod inner {}", "is not a comment"),
        (
            "pub use super::a::Alpha;",
            "`crate::<module>::` or `remu64::` only",
        ),
        ("pub use crate::Frame;", "never from the crate root"),
        ("pub use crate::a::{b::{C}};", "nests braces"),
        ("pub use crate::other::Alpha;", "re-exported twice"),
        ("/* block */", "is not a comment"),
    ];
    for (line, expected) in refused {
        let source = format!("{SOURCE_V1}{line}\n");
        let e = red(&source, RECORD_V1);
        assert!(
            e.contains(expected) && e.contains("line 9"),
            "`{line}`: {e}"
        );
    }
    let unterminated = format!("{SOURCE_V1}pub use crate::a::{{\n    Gamma,\n");
    assert!(red(&unterminated, RECORD_V1).contains("never ends"));
    let second = format!("{SOURCE_V1}pub const FACTS_VERSION: u32 = 2;\n");
    assert!(red(&second, RECORD_V1).contains("a second FACTS_VERSION"));
}

#[test]
fn a_multi_line_use_as_rustfmt_writes_it_parses_to_the_same_set() {
    let source = SOURCE_V1.replace(
        "pub use crate::a::{Alpha, beta};",
        "pub use crate::a::{\n    Alpha,\n    beta,\n};",
    );
    let facade = check(&source, RECORD_V1).expect("rustfmt's layout is the same set");
    assert!(facade.paths.contains("a::Alpha") && facade.paths.contains("a::beta"));
}

/// The limit, stated where it is tested: a block already in the record,
/// edited in place, is indistinguishable from one written that way. This
/// test is green on purpose, so the day someone closes the gap (by comparing
/// with the record on `main`, say) it goes red and this comment goes with it.
#[test]
fn an_existing_block_edited_in_place_is_not_seen_and_this_test_says_so() {
    let source = SOURCE_V1.replace("{Alpha, beta}", "{Alpha, Gamma, beta}");
    let record = RECORD_V1.replace("+ a::beta\n", "+ a::beta\n+ a::Gamma\n");
    check(&source, &record)
        .expect("an in-place edit of version 1 is not detectable from the files alone");
}
