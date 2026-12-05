//! `rdex::facts` (VectRE request R11): the facade's item set, its version,
//! its record and the semver baseline agree, and every item VectRE's sources
//! name from rdex is in it.
//!
//! # What `FACTS_VERSION` tracks
//!
//! Membership **and every declared break**. Membership: an item added to or
//! removed from `rdex/src/facts.rs` needs a new block in `rdex/facts.recorded`
//! and a new number. Declared breaks: every block records the
//! `rdex/semver-baseline.rev` it was written against, and the last block's
//! must be the file's current hash. The baseline moves only with a declared
//! break (`docs/VECTRE-HANDOFF.md` §5: the `api` step is red on a break that
//! does not move it), so every declared break, to a facade item's signature
//! or anywhere else in rdex or remu64, forces a new block and a new number.
//! A block names the facade items such a break changes with `~ <path>`.
//!
//! # Why the source is parsed rather than rustdoc's JSON
//!
//! rustdoc's JSON output is a nightly-only interface, and this workspace
//! builds on `stable` (`rust-toolchain.toml`); `cargo semver-checks` gets it
//! by building rustdoc itself, which takes minutes and is the gate's `api`
//! step, not a unit test. Parsing `rdex/src/facts.rs` is milliseconds, and it
//! is exact **because the parser accepts only what that file is allowed to
//! contain**: comments, `pub use crate::<module>::{<names>};` (or the
//! allowed `remu64::memory` and `remu64::budget` items), and one
//! `pub const FACTS_VERSION: u32 = N;`.
//! Everything a looser parser would get wrong is refused by line number
//! instead of guessed: a glob (`*`, whose set changes when the module
//! changes, without this file changing), a name that is a `pub mod` of the
//! module it is taken from (a glob in effect), a rename (`as`), any attribute
//! except the exact oracle guard on the two R21 execution doors and the exact
//! emulate guard on the items of `emulate`, a `pub fn` /
//! `pub type` / `pub mod` (a second API instead of a re-export), a
//! `self`/`super` path. The inventory describes the feature-complete set; the
//! compiler checks each path in its feature shape. The inventory includes
//! what the guards name; a facade compiled without a feature omits exactly
//! what its guard is on, and the all-target clippy checks compile both shapes.
//!
//! # What goes red
//!
//! [`the_facade_its_record_its_version_and_the_baseline_agree`] on the real
//! files; the checker's own tests below inject each change on synthetic
//! copies (an item added or removed without a new block, a new block without
//! a new number, a new number without a change, a removal or a `~` not marked
//! `breaking:`, a baseline moved without a block, each refused shape), so the
//! instrument is shown to fail on every one of them in every run. The one
//! thing the files alone cannot show, a block edited in place, is the `api`
//! step's (see the last test).
//!
//! # Workspace only
//!
//! This test reads `xtask/src/facts.rs` (`include_str!`, at compile time) and
//! `remu64/src/memory.rs` (at run time), so it builds and runs in this
//! workspace and not from a packaged rdex. Deliberately not gated behind a
//! "workspace present" check: a gate is a skip, and a skipped check of the
//! `api` step's guard is the silent pass this project's gate exists to
//! refuse. The gate's `test` step runs it in the workspace on every push;
//! `cargo package` verifies rdex's library, not its tests.

use std::collections::BTreeSet;
use std::path::PathBuf;

const FACADE_SOURCE: &str = include_str!("../src/facts.rs");
const FACADE_RECORD: &str = include_str!("../facts.recorded");
const SEMVER_BASELINE: &str = include_str!("../semver-baseline.rev");
const VECTRE_IMPORTS: &str = include_str!("vectre_imports.recorded");
const THIS_TEST: &str = include_str!("facts_test.rs");
const XTASK_SOURCE: &str = include_str!("../../xtask/src/facts.rs");
/// What the consumer was told, §6 of it: the facade's version, its item count
/// and one row per version.
const HANDOFF: &str = include_str!("../../docs/VECTRE-HANDOFF.md");

/// The existing exception for remu64 memory items. A wider prefix could
/// re-export a module.
const EXTERNAL_PREFIX: &str = "remu64::memory::";
/// Only the two policy/stop vocabulary types are allowed from this module.
const BUDGET_PREFIX: &str = "remu64::budget::";

/// What `facts.rs` re-exports, as record paths (`pe_image::PeImage`,
/// `remu64::memory::Permission`), and the number it declares.
#[derive(Debug)]
struct Facade {
    paths: BTreeSet<String>,
    version: u32,
}

/// The names declared `pub mod` in a module's source, so a re-export of one
/// (a whole module under one name, a glob in effect) can be refused.
type Submodules<'a> = &'a dyn Fn(&str) -> Result<BTreeSet<String>, String>;

fn is_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c == '_' || c.is_ascii_alphabetic())
        && chars.all(|c| c == '_' || c.is_ascii_alphanumeric())
        && s != "self"
        && s != "super"
        && s != "crate"
}

fn pub_mods_in(source: &str) -> BTreeSet<String> {
    source
        .lines()
        .filter_map(|l| l.trim().strip_prefix("pub mod "))
        .filter_map(|rest| rest.split([';', ' ', '{']).next())
        .map(str::to_string)
        .collect()
}

/// The real resolver: `a::b::` is `rdex/src/a/b.rs` or `rdex/src/a/b/mod.rs`,
/// and an allowed `remu64::<module>::` is in the remu64 crate instead.
fn real_submodules(module: &str) -> Result<BTreeSet<String>, String> {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let (root, relative) = match module.strip_prefix("remu64::") {
        Some(rest) => (manifest.join("../remu64/src"), rest),
        None => (manifest.join("src"), module),
    };
    let relative = relative.trim_end_matches("::").replace("::", "/");
    for candidate in [
        root.join(format!("{relative}.rs")),
        root.join(relative).join("mod.rs"),
    ] {
        if let Ok(source) = std::fs::read_to_string(&candidate) {
            return Ok(pub_mods_in(&source));
        }
    }
    Err(format!(
        "no source file for module `{module}`; the facade takes items from modules that are files"
    ))
}

/// One `pub use …;` statement, whitespace-joined, into record paths.
fn parse_use(statement: &str, line: usize, submodules: Submodules) -> Result<Vec<String>, String> {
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
    } else if prefix == EXTERNAL_PREFIX || prefix == BUDGET_PREFIX {
        prefix.to_string()
    } else {
        return Err(format!(
            "line {line}: `{statement}` re-exports from `{prefix}`, which is not an allowed facade source; use `crate::<module>::`, `{EXTERNAL_PREFIX}`, or the allowed `{BUDGET_PREFIX}` items"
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
    let modules = submodules(&module).map_err(|e| format!("line {line}: {e}"))?;
    names
        .into_iter()
        .map(|name| {
            if !is_identifier(name) {
                Err(format!("line {line}: `{name}` in `{statement}` is not a plain item name; a glob, a rename or `self` would make the parsed set and the compiled set differ"))
            } else if prefix == BUDGET_PREFIX && !matches!(name, "Budget" | "BudgetResource") {
                Err(format!("line {line}: only `Budget` and `BudgetResource` may be re-exported from `{BUDGET_PREFIX}`, not `{name}`"))
            } else if modules.contains(name) {
                Err(format!("line {line}: `{name}` in `{statement}` is a `pub mod` of `{module}`; a module re-exported under one name is a glob in effect, so its items are listed one by one"))
            } else {
                Ok(format!("{module}{name}"))
            }
        })
        .collect()
}

fn parse_facade(source: &str, submodules: Submodules) -> Result<Facade, String> {
    let mut paths = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut version = None;
    let mut open: Option<(usize, String)> = None;
    let mut oracle_doors = false;
    let (mut emulate, mut emulate_seen) = (false, false);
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
                if text == r#"#[cfg(feature = "oracle")]"# {
                    if oracle_doors {
                        return Err(format!("line {line}: duplicate oracle guard"));
                    }
                    oracle_doors = true;
                    continue;
                }
                if text == r#"#[cfg(feature = "emulate")]"# {
                    if emulate_seen || oracle_doors {
                        return Err(format!("line {line}: duplicate emulate guard"));
                    }
                    (emulate, emulate_seen) = (true, true);
                    continue;
                }
                if emulate && !text.starts_with("pub use ") {
                    return Err(format!(
                        "line {line}: emulate guard must apply to the items of `emulate`"
                    ));
                }
                if oracle_doors && !text.starts_with("pub use ") {
                    return Err(format!(
                        "line {line}: oracle guard must apply to the R21 execution doors"
                    ));
                }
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
            let statement = statement.replace("{ ", "{").replace(" }", "}");
            let items = parse_use(&statement, start, submodules)?;
            if items.iter().any(|p| p.starts_with("emulate::") != emulate) {
                return Err(format!(
                    "line {start}: the emulate guard goes on the items of `emulate`, all of them and no other"
                ));
            }
            emulate = false;
            if oracle_doors {
                let expected = BTreeSet::from([
                    "function_probe::probe_function",
                    "function_probe::probe_function_with",
                ]);
                if items.iter().map(String::as_str).collect::<BTreeSet<_>>() != expected {
                    return Err(format!(
                        "line {start}: oracle guard is only allowed on both R21 execution doors"
                    ));
                }
                oracle_doors = false;
            } else if items.iter().any(|p| {
                matches!(
                    p.as_str(),
                    "function_probe::probe_function" | "function_probe::probe_function_with"
                )
            }) {
                return Err(format!(
                    "line {start}: R21 execution doors require the oracle guard"
                ));
            }
            for path in items {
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
    if oracle_doors {
        return Err("dangling oracle guard".into());
    }
    if emulate {
        return Err("dangling emulate guard".into());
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
    baseline: Option<String>,
    added: Vec<String>,
    removed: Vec<String>,
    changed: Vec<String>,
}

fn is_commit_hash(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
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
                baseline: None,
                added: Vec::new(),
                removed: Vec::new(),
                changed: Vec::new(),
            });
            continue;
        }
        let block = blocks
            .last_mut()
            .ok_or_else(|| format!("line {line}: `{text}` before any `version` line"))?;
        if let Some(hash) = text.strip_prefix("baseline:") {
            let hash = hash.trim();
            if !is_commit_hash(hash) {
                return Err(format!(
                    "line {line}: `{hash}` is not a full 40-digit commit hash"
                ));
            }
            if block.baseline.replace(hash.to_string()).is_some() {
                return Err(format!(
                    "line {line}: a second `baseline:` line in version {}",
                    block.version
                ));
            }
        } else if let Some(path) = text.strip_prefix('+') {
            block.added.push(path.trim().to_string());
        } else if let Some(path) = text.strip_prefix('-') {
            block.removed.push(path.trim().to_string());
        } else if let Some(path) = text.strip_prefix('~') {
            block.changed.push(path.trim().to_string());
        } else {
            return Err(format!(
                "line {line}: `{text}` is not a comment, a `version` or `baseline:` line, or a `+`/`-`/`~` path"
            ));
        }
    }
    Ok(blocks)
}

/// What the record's blocks, applied in order, describe.
struct Folded {
    set: BTreeSet<String>,
    version: u32,
    baseline: String,
}

/// The record's blocks applied in order, or the first rule a block breaks.
fn fold(blocks: &[Block]) -> Result<Folded, String> {
    let mut set = BTreeSet::new();
    let mut last = 0;
    let mut previous: Option<&str> = None;
    for block in blocks {
        let at = format!("line {}: version {}", block.line, block.version);
        if block.version != last + 1 {
            return Err(format!(
                "{at} follows version {last}; versions start at 1 and go up by one"
            ));
        }
        let baseline = block.baseline.as_deref().ok_or_else(|| {
            format!(
                "{at} has no `baseline:` line (the rdex/semver-baseline.rev it was written against)"
            )
        })?;
        let baseline_moved = previous.is_some_and(|p| p != baseline);
        if block.added.is_empty()
            && block.removed.is_empty()
            && block.changed.is_empty()
            && !baseline_moved
        {
            return Err(format!(
                "{at} changes nothing and its baseline did not move; a new number with no change is a bump VectRE would chase for nothing"
            ));
        }
        if !block.breaking {
            if !block.removed.is_empty() {
                return Err(format!(
                    "{at} removes {:?} but is marked `additive`; a removal from the facade is a break, so the block says `breaking: <why>`",
                    block.removed
                ));
            }
            if !block.changed.is_empty() {
                return Err(format!(
                    "{at} marks {:?} changed (`~`) but is marked `additive`; a changed item is a declared break, so the block says `breaking: <why>`",
                    block.changed
                ));
            }
            if baseline_moved {
                return Err(format!(
                    "{at} moves the baseline to {baseline} but is marked `additive`; the baseline moves only with a declared break, so the block says `breaking: <why>`"
                ));
            }
        }
        for path in &block.changed {
            if !set.contains(path) || block.added.contains(path) || block.removed.contains(path) {
                return Err(format!(
                    "{at} marks `{path}` changed, which is not an item the facade already had and keeps in this version"
                ));
            }
        }
        for path in &block.removed {
            if !set.remove(path) {
                return Err(format!(
                    "{at} removes `{path}`, which no earlier version added"
                ));
            }
        }
        for path in &block.added {
            if !set.insert(path.clone()) {
                return Err(format!(
                    "{at} adds `{path}`, which is already in the facade"
                ));
            }
        }
        last = block.version;
        previous = Some(baseline);
    }
    let baseline = previous
        .ok_or("the record has no `version` block")?
        .to_string();
    Ok(Folded {
        set,
        version: last,
        baseline,
    })
}

/// The hash `rdex/semver-baseline.rev` holds: its first line that is not
/// blank or a comment.
fn baseline_of(rev_file: &str) -> &str {
    rev_file
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .unwrap_or("")
}

/// The whole rule: the facade parses, the record folds, the two sets are
/// equal, the record's last block was written against the current semver
/// baseline, and its version is the facade's number.
fn check(
    source: &str,
    record: &str,
    baseline: &str,
    submodules: Submodules,
) -> Result<Facade, String> {
    let facade = parse_facade(source, submodules).map_err(|e| format!("rdex/src/facts.rs: {e}"))?;
    let blocks = parse_record(record).map_err(|e| format!("rdex/facts.recorded: {e}"))?;
    let folded = fold(&blocks).map_err(|e| format!("rdex/facts.recorded: {e}"))?;
    let next = folded.version + 1;
    if folded.set != facade.paths {
        let added: Vec<&String> = facade.paths.difference(&folded.set).collect();
        let removed: Vec<&String> = folded.set.difference(&facade.paths).collect();
        let mut block = if removed.is_empty() && folded.baseline == baseline {
            format!("version {next} additive <date> (<task>)")
        } else {
            format!(
                "version {next} breaking: <what VectRE loses, and the grep of VectRE that says whether it uses it>"
            )
        };
        block.push_str(&format!("\nbaseline: {baseline}"));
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
    if folded.baseline != baseline {
        return Err(format!(
            "rdex/semver-baseline.rev names {baseline}, and the last block of rdex/facts.recorded (version {}) was written against {}: a declared break moved the baseline and FACTS_VERSION did not hear of it. Append this block, with a `~ <path>` line for each facade item the break changes, raise FACTS_VERSION to {next}, and add a row to docs/VECTRE-HANDOFF.md section 6:\n\nversion {next} breaking: <what broke, as the commit that moved the baseline says>\nbaseline: {baseline}\n",
            folded.version, folded.baseline
        ));
    }
    if facade.version != folded.version {
        return Err(format!(
            "FACTS_VERSION in rdex/src/facts.rs is {}, and the last block of rdex/facts.recorded is version {}; the item sets and the baseline agree, so either the number moved without a block saying what changed, or a block was appended and the number was not raised",
            facade.version, folded.version
        ));
    }
    Ok(facade)
}

#[test]
fn the_facade_its_record_its_version_and_the_baseline_agree() {
    let facade = check(
        FACADE_SOURCE,
        FACADE_RECORD,
        baseline_of(SEMVER_BASELINE),
        &real_submodules,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        facade.version,
        rdex::facts::FACTS_VERSION,
        "the parser read FACTS_VERSION = {} from rdex/src/facts.rs and the compiled constant is {}; the parser and the compiler are reading different files",
        facade.version,
        rdex::facts::FACTS_VERSION
    );
    println!(
        "rdex::facts version {}: {} items, baseline {}",
        facade.version,
        facade.paths.len(),
        baseline_of(SEMVER_BASELINE)
    );
}

/// `docs/VECTRE-HANDOFF.md` §6 carries the facade's version and item count and
/// a table with one row per version. Nothing derived either until task K2
/// stage GREEN part 2: the sentence said "Version 19, 267 items" while the
/// record held 275, version 16's row said 216 where its own `+21` makes 223,
/// and versions 17, 18 and 19 had no row at all. This test is the authority
/// now — every number comes from `rdex/facts.recorded`.
#[test]
fn the_handoff_says_the_facade_version_and_item_count_the_record_does() {
    let facade = check(
        FACADE_SOURCE,
        FACADE_RECORD,
        baseline_of(SEMVER_BASELINE),
        &real_submodules,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let want = format!(
        "**Version {}, {} items**",
        facade.version,
        facade.paths.len()
    );
    assert!(
        HANDOFF.contains(&want),
        "docs/VECTRE-HANDOFF.md section 6 must carry `{want}`: the facade's own version and the number of items rdex/facts.recorded folds to. Write that sentence rather than a count made by hand"
    );
    let blocks = parse_record(FACADE_RECORD).unwrap_or_else(|e| panic!("{e}"));
    let mut running = 0usize;
    for block in &blocks {
        running = running + block.added.len() - block.removed.len();
        let row = format!("| {} | ", block.version);
        let found = HANDOFF
            .lines()
            .find(|line| line.starts_with(&row))
            .unwrap_or_else(|| {
                panic!(
                    "docs/VECTRE-HANDOFF.md section 6's version table has no row `{row}…` for version {} of rdex/facts.recorded; every version it records is a row there",
                    block.version
                )
            });
        let items = format!("{running} items");
        assert!(
            found.contains(&items),
            "the row of version {} must say `{items}` (the facade holds that many once this block is folded in); it says: {found}",
            block.version
        );
    }
    assert_eq!(
        running,
        facade.paths.len(),
        "the record's blocks fold to {running} items and the facade re-exports {}",
        facade.paths.len()
    );
}

/// VectRE's pinned imports, each resolved against the facade: a module path
/// (`rdex::pe_image::PeImage`) must be re-exported from exactly that module;
/// a root path (`rdex::Frame`, `remu64::Permission`) must be in the facade by
/// name, and the compile-time test below says it is the same item. The
/// record's `source:` line carries `items: N`, a floor: a truncated or
/// emptied copy is red rather than a smaller green.
#[test]
fn every_item_vectre_imports_from_rdex_is_in_the_facade() {
    let facade = parse_facade(FACADE_SOURCE, &real_submodules)
        .unwrap_or_else(|e| panic!("rdex/src/facts.rs: {e}"));
    let source_line = VECTRE_IMPORTS
        .lines()
        .map(|l| l.trim_start_matches(['#', ' ']))
        .find(|l| l.starts_with("source: "))
        .expect("rdex/tests/vectre_imports.recorded has no `source:` line; a pinned copy of another repository's imports says where and when it was taken");
    let declared: usize = source_line
        .split_once("items: ")
        .and_then(|(_, n)| n.trim().parse().ok())
        .expect("the `source:` line of rdex/tests/vectre_imports.recorded ends with `items: <distinct item count>`");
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
    assert_eq!(
        items.len(),
        declared,
        "rdex/tests/vectre_imports.recorded lists {} distinct items and its `source:` line says `items: {declared}`; a copy that lost lines (or gained them without a new `source:` line) is not VectRE's list",
        items.len()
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
    // The root paths are matched by name above; the coercions below are what
    // make each name the same item, so the two lists must be the same list.
    let root_paths: BTreeSet<&str> = items
        .iter()
        .map(String::as_str)
        .filter(|p| p.matches("::").count() == 1)
        .collect();
    let coerced: BTreeSet<&str> = THIS_TEST
        .lines()
        .filter_map(|l| l.trim().strip_prefix("let _: fn("))
        .filter_map(|rest| rest.split_once(')').map(|(ty, _)| ty))
        .collect();
    assert_eq!(
        root_paths, coerced,
        "the root-path items in rdex/tests/vectre_imports.recorded (left) and the coercions in the_root_path_items_vectre_names_are_the_facade_items (right) differ; a root path matched by name and never coerced is matched by name only"
    );
    println!(
        "VectRE's {} distinct rdex/remu64 items ({} by root path, each coerced): all in rdex::facts",
        items.len(),
        root_paths.len()
    );
}

/// The root paths in VectRE's list are matched by name above; this is the
/// half that says each name is the same item, and it is checked by the
/// compiler: a facade item of the same name but a different type would not
/// coerce. (Module paths need no such line: `facts.rs` re-exports from the
/// very module path VectRE names, which the test above compares as text.)
/// The test above also holds this list equal to the record's root paths.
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

#[test]
fn the_facade_budget_vocabulary_is_the_engine_vocabulary() {
    // These are type assignments, independent of the pinned consumer-import list.
    let _: rdex::facts::Budget = rdex::Budget::default();
    let _: rdex::facts::BudgetResource = remu64::BudgetResource::Instructions;
}

// ── The checker, shown red on each change it exists to catch ──────────────

const BASE: &str = "1111111111111111111111111111111111111111";
const MOVED: &str = "2222222222222222222222222222222222222222";
const SOURCE_V1: &str = "//! doc\n\n/// doc\npub const FACTS_VERSION: u32 = 1;\n\n// group\npub use crate::a::{Alpha, beta};\npub use remu64::memory::Permission;\n";
const RECORD_V1: &str = "# comment\nversion 1 additive 2026-09-24\nbaseline: 1111111111111111111111111111111111111111\n+ a::Alpha\n+ a::beta\n+ remu64::memory::Permission\n";

/// Module `a` of the synthetic crate declares `pub mod inner`.
fn synthetic_submodules(module: &str) -> Result<BTreeSet<String>, String> {
    Ok(match module {
        "a::" => BTreeSet::from(["inner".to_string()]),
        _ => BTreeSet::new(),
    })
}

fn check_at(source: &str, record: &str, baseline: &str) -> Result<Facade, String> {
    check(source, record, baseline, &synthetic_submodules)
}

fn red_at(source: &str, record: &str, baseline: &str) -> String {
    match check_at(source, record, baseline) {
        Ok(facade) => panic!("expected red, got green with {:?}", facade.paths),
        Err(e) => e,
    }
}

fn red(source: &str, record: &str) -> String {
    red_at(source, record, BASE)
}

#[test]
fn the_checker_is_green_on_a_facade_that_matches_its_record() {
    let facade = check_at(SOURCE_V1, RECORD_V1, BASE).expect("the synthetic v1 agrees");
    assert_eq!(facade.version, 1);
    assert_eq!(facade.paths.len(), 3);
}

#[test]
fn an_item_added_without_a_new_block_is_red() {
    let source = SOURCE_V1.replace("{Alpha, beta}", "{Alpha, Gamma, beta}");
    let e = red(&source, RECORD_V1);
    assert!(
        e.contains("\"a::Gamma\"")
            && e.contains("version 2 additive")
            && e.contains("+ a::Gamma")
            && e.contains(&format!("baseline: {BASE}")),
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
    let record =
        format!("{RECORD_V1}version 2 additive 2026-09-25\nbaseline: {BASE}\n+ a::Gamma\n");
    let e = red(&source, &record);
    assert!(
        e.contains("FACTS_VERSION in rdex/src/facts.rs is 1") && e.contains("version 2"),
        "{e}"
    );
    let raised = source.replace("= 1;", "= 2;");
    check_at(&raised, &record, BASE).expect("the block and the number together are green");
}

#[test]
fn a_raised_number_with_no_change_is_red() {
    let source = SOURCE_V1.replace("= 1;", "= 2;");
    let e = red(&source, RECORD_V1);
    assert!(e.contains("FACTS_VERSION in rdex/src/facts.rs is 2"), "{e}");
    let record = format!("{RECORD_V1}version 2 additive 2026-09-25\nbaseline: {BASE}\n");
    let e = red(&source, &record);
    assert!(e.contains("version 2 changes nothing"), "{e}");
}

#[test]
fn a_removal_in_a_block_marked_additive_is_red() {
    let source = SOURCE_V1
        .replace("{Alpha, beta}", "{Alpha}")
        .replace("= 1;", "= 2;");
    let additive =
        format!("{RECORD_V1}version 2 additive 2026-09-25\nbaseline: {BASE}\n- a::beta\n");
    let e = red(&source, &additive);
    assert!(e.contains("marked `additive`"), "{e}");
    let declared = format!(
        "{RECORD_V1}version 2 breaking: beta is gone, VectRE does not use it (grep 2026-09-25)\nbaseline: {BASE}\n- a::beta\n"
    );
    check_at(&source, &declared, BASE).expect("a declared removal is green");
}

#[test]
fn a_skipped_or_repeated_version_number_is_red() {
    let source = SOURCE_V1
        .replace("{Alpha, beta}", "{Alpha, Gamma, beta}")
        .replace("= 1;", "= 3;");
    let e = red(
        &source,
        &format!("{RECORD_V1}version 3 additive 2026-09-25\nbaseline: {BASE}\n+ a::Gamma\n"),
    );
    assert!(e.contains("version 3 follows version 1"), "{e}");
    let e = red(
        &source,
        &format!("{RECORD_V1}version 1 additive 2026-09-25\nbaseline: {BASE}\n+ a::Gamma\n"),
    );
    assert!(e.contains("version 1 follows version 1"), "{e}");
}

#[test]
fn a_moved_semver_baseline_without_a_new_block_is_red() {
    let e = red_at(SOURCE_V1, RECORD_V1, MOVED);
    assert!(
        e.contains(&format!("rdex/semver-baseline.rev names {MOVED}"))
            && e.contains(&format!("written against {BASE}"))
            && e.contains("version 2 breaking:"),
        "{e}"
    );
    // The same move, declared: a block at the new baseline and a new number,
    // with or without a `~` naming the facade items it changes.
    let source = SOURCE_V1.replace("= 1;", "= 2;");
    let bare =
        format!("{RECORD_V1}version 2 breaking: PeImage::load re-typed\nbaseline: {MOVED}\n");
    check_at(&source, &bare, MOVED).expect("a break outside the facade is one block, no paths");
    let named = format!("{bare}~ a::Alpha\n");
    check_at(&source, &named, MOVED).expect("a break to a facade item names it with `~`");
    // ... but not at the old number.
    let e = red_at(SOURCE_V1, &named, MOVED);
    assert!(e.contains("FACTS_VERSION in rdex/src/facts.rs is 1"), "{e}");
}

#[test]
fn a_moved_baseline_or_a_changed_item_in_a_block_marked_additive_is_red() {
    let source = SOURCE_V1.replace("= 1;", "= 2;");
    let moved = format!("{RECORD_V1}version 2 additive 2026-09-25\nbaseline: {MOVED}\n");
    let e = red_at(&source, &moved, MOVED);
    assert!(
        e.contains("moves the baseline") && e.contains("marked `additive`"),
        "{e}"
    );
    let changed =
        format!("{RECORD_V1}version 2 additive 2026-09-25\nbaseline: {BASE}\n~ a::Alpha\n");
    let e = red(&source, &changed);
    assert!(e.contains("marks [\"a::Alpha\"] changed"), "{e}");
    let absent = format!("{RECORD_V1}version 2 breaking: gone\nbaseline: {MOVED}\n~ a::Gamma\n");
    let e = red_at(&source, &absent, MOVED);
    assert!(e.contains("marks `a::Gamma` changed"), "{e}");
}

#[test]
fn a_record_line_the_grammar_does_not_know_is_refused_not_a_panic() {
    for (line, expected) in [
        ("\u{2014} a::beta", "is not a comment"),
        ("\u{2212} a::beta", "is not a comment"),
        ("baseline: 123", "not a full 40-digit commit hash"),
        (
            "baseline: 3333333333333333333333333333333333333333",
            "a second `baseline:` line",
        ),
    ] {
        let e = red(SOURCE_V1, &format!("{RECORD_V1}{line}\n"));
        assert!(
            e.contains(expected) && e.contains("line 7"),
            "`{line}`: {e}"
        );
    }
    let no_baseline = RECORD_V1.replace(&format!("baseline: {BASE}\n"), "");
    assert!(red(SOURCE_V1, &no_baseline).contains("has no `baseline:` line"));
}

#[test]
fn only_the_two_r21_execution_doors_may_have_an_oracle_guard() {
    let source = "pub const FACTS_VERSION: u32 = 29;\n#[cfg(feature = \"oracle\")]\npub use crate::function_probe::{probe_function, probe_function_with};\n";
    let submodules = |_: &str| Ok(BTreeSet::new());
    assert_eq!(parse_facade(source, &submodules).unwrap().paths.len(), 2);
    assert!(
        parse_facade(
            &source.replace("probe_function_with", "ProbeInput"),
            &submodules
        )
        .is_err()
    );
    assert!(
        parse_facade(
            &source.replace("#[cfg(feature = \"oracle\")]\n", ""),
            &submodules
        )
        .is_err()
    );
    assert!(
        parse_facade(
            "pub const FACTS_VERSION: u32 = 29;\n#[cfg(feature = \"oracle\")]",
            &submodules
        )
        .is_err()
    );
}

#[test]
fn the_emulate_guard_is_on_the_items_of_emulate_and_nothing_else() {
    let guard = "#[cfg(feature = \"emulate\")]
";
    let version = "pub const FACTS_VERSION: u32 = 32;
";
    let submodules = |_: &str| Ok(BTreeSet::new());
    let parse = |rest: String| parse_facade(&format!("{version}{rest}"), &submodules);
    let items = "pub use crate::emulate::{Arg, Call};
";
    assert_eq!(parse(format!("{guard}{items}")).unwrap().paths.len(), 2);
    for refused in [
        items.to_owned(),
        format!(
            "{guard}pub use crate::a::Alpha;
"
        ),
        format!(
            "{guard}{items}{guard}pub use crate::emulate::Place;
"
        ),
        format!(
            "#[cfg(feature = \"oracle\")]
{guard}{items}"
        ),
        format!("{guard}{version}"),
        guard.to_owned(),
    ] {
        assert!(parse(refused.clone()).is_err(), "{refused}");
    }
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
        ("pub use crate::a::inner;", "is a `pub mod` of `a::`"),
        (
            "pub use crate::a::{Gamma, inner};",
            "is a `pub mod` of `a::`",
        ),
        ("#[cfg(feature = \"parallel\")]", "is not a comment"),
        ("pub fn helper() {}", "is not a comment"),
        ("pub type Alias = u8;", "is not a comment"),
        ("pub mod inner {}", "is not a comment"),
        ("pub use super::a::Alpha;", "not an allowed facade source"),
        ("pub use remu64::memory;", "not an allowed facade source"),
        ("pub use remu64::Engine;", "not an allowed facade source"),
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

/// The resolver the real check uses finds real submodules: `rtti` declares
/// `pub mod msvc`, so `pub use crate::rtti::msvc;` is refused on the real
/// crate, not only on the synthetic one.
#[test]
fn the_real_resolver_sees_the_submodules_of_a_real_module() {
    let rtti = real_submodules("rtti::").expect("rdex/src/rtti/mod.rs");
    assert!(
        ["itanium", "msvc", "rust"]
            .iter()
            .all(|m| rtti.contains(*m)),
        "{rtti:?}"
    );
    real_submodules("remu64::memory::").expect("remu64/src/memory.rs");
    assert!(real_submodules("no_such_module::").is_err());
}

#[test]
fn only_the_named_engine_budget_items_can_enter_the_facade() {
    let exported = parse_use(
        "pub use remu64::budget::{Budget, BudgetResource};",
        1,
        &real_submodules,
    )
    .unwrap();
    assert_eq!(
        exported,
        ["remu64::budget::Budget", "remu64::budget::BudgetResource"]
    );
    let error = parse_use("pub use remu64::budget::BudgetSpent;", 1, &real_submodules).unwrap_err();
    assert!(
        error.contains("only `Budget` and `BudgetResource`"),
        "{error}"
    );
    assert!(parse_use("pub use remu64::budget::*;", 1, &real_submodules).is_err());
    assert!(parse_use("pub use remu64::Budget;", 1, &real_submodules).is_err());
}

#[test]
fn a_multi_line_use_as_rustfmt_writes_it_parses_to_the_same_set() {
    let source = SOURCE_V1.replace(
        "pub use crate::a::{Alpha, beta};",
        "pub use crate::a::{\n    Alpha,\n    beta,\n};",
    );
    let facade = check_at(&source, RECORD_V1, BASE).expect("rustfmt's layout is the same set");
    assert!(facade.paths.contains("a::Alpha") && facade.paths.contains("a::beta"));
}

/// A block already published, edited in place, looks from the files alone
/// exactly like one written that way (the first half, green on purpose).
/// So the guard is where git is: the gate's `api` step refuses a record
/// that does not extend, byte for byte, the copy the branch inherited from
/// `origin/main` and from `refs/facts/published`, the marker a green gate
/// on `main` moves (the second half: that guard exists and the step calls
/// it).
#[test]
fn an_existing_block_edited_in_place_is_the_api_steps_to_refuse_and_it_does() {
    let source = SOURCE_V1.replace("{Alpha, beta}", "{Alpha, Gamma, beta}");
    let record = RECORD_V1.replace("+ a::beta\n", "+ a::beta\n+ a::Gamma\n");
    check_at(&source, &record, BASE)
        .expect("an in-place edit of version 1 is not detectable from the files alone");
    for needle in [
        "const FACTS_RECORD_FILE: &str = \"rdex/facts.recorded\";",
        "fn facts_record_extends(",
        "check_facts_record(workspace)?",
    ] {
        assert!(
            XTASK_SOURCE.contains(needle),
            "xtask/src/facts.rs no longer contains `{needle}`: the api step's guard against an edited facts.recorded block is gone, and nothing else sees that edit"
        );
    }
}
