//! Every `(code, severity)` pair rdex writes is one its registry admits
//! (task R38.1).
//!
//! `rdex::diagnostics::REGISTRY` says, per code, the severities it is
//! raised at, and VectRE reads a finding's level from that line
//! (`Refusal::registry_entry`). Until R38 nothing held the write sites to
//! it: `PE0046` was written `Degraded` at four places and registered `Note`
//! only, and `PE0042` the other way round, for months.
//!
//! # What is measured
//!
//! The scan reads the production code of `rdex/src` (comments, literals
//! and `#[cfg(test)]` modules masked) twice:
//!
//! - **Every name of a code constant** (`pub const NAME: &str = "PE....";`
//!   in `diagnostics.rs` and `pe_load_note.rs`) outside its `use` and its
//!   definition. Where the name is an argument of a call that states its
//!   severity in its own text — the callee's last segment is `degraded`,
//!   `note` or `refused` (`Refusal::degraded`, rtti's `sink.note`, the
//!   objects module's `refused`), or an argument is `Severity::X` — the
//!   pair is *checked* against the registry. Otherwise the name must be
//!   argued in [`CODE_MAPS`] (a function that maps a reason to its code
//!   and leaves the severity to its caller) or [`NOT_WRITES`] (it reads a
//!   code back or carries one in a field), with the exact count.
//! - **Every primitive constructor** — `Refusal::new(`,
//!   `Refusal::degraded(`, `Refusal::note(`, a `Refusal { .. }` literal.
//!   One whose severity or code is not spelled in the call is a place the
//!   severity or the code is a variable, which the first pass cannot see:
//!   each must be argued in [`FORWARDS`], with the exact count, saying
//!   where its pairs come from. So must every call of a code-taking
//!   wrapper [`FORWARDS`] trusts its callers for ([`CODE_WRAPPERS`]:
//!   rtti's `Sink::degraded`, `note`, `push`, `push_with`, the objects
//!   module's `refused`) whose code argument is not a code constant —
//!   `sink.degraded(code, ..)`, `refused(error.code(), ..)`: it names no
//!   constant and is no primitive, so without this neither pass saw it
//!   (review M6).
//!
//! The "could not measure" bucket — names and constructors the scan could
//! not resolve and nobody argued — is capped at **zero**, and the checked
//! sites have a floor.
//!
//! # What it cannot see
//!
//! The argued tables are claims a reviewer checks, not facts the scan
//! derives: a [`CODE_MAPS`] line's severities, a [`FORWARDS`] line's
//! source. The scan also trusts a callee's name: a function called `note`
//! that took a code and wrote it `Degraded` would be read as `Note`. And a
//! code constant passed, with a literal severity, to a call that is not
//! the writer and is later written at another severity would be checked at
//! the wrong one. `PE1xxx` codes (`LoadNote`) have no severity line in the
//! registry and are outside this check; `From<LoadNote>` writes them
//! `Note`. A wrapper is known by its name and its argument count
//! ([`CODE_WRAPPERS`]): a new code-taking wrapper of another name or shape
//! is not one until a line is added there, and a call of it with a
//! variable code is unseen until then.

#![cfg(test)]

use crate::test_support::{masked, production_files_under, production_part};
use crate::util::workspace_root;
use std::collections::BTreeMap;

/// A severity, as the scan reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Sev {
    Refused,
    Degraded,
    Note,
}

impl Sev {
    fn parse(word: &str) -> Option<Sev> {
        match word.trim() {
            "Refused" => Some(Sev::Refused),
            "Degraded" => Some(Sev::Degraded),
            "Note" => Some(Sev::Note),
            _ => None,
        }
    }
}

use Sev::{Degraded, Note, Refused};

// --- The argued sites -----------------------------------------------------

/// Functions that map a reason to its registry code and leave the severity
/// to the caller: `(file under rdex/src, Type::function, how many code
/// names, the severities its codes are written or declared at, why)`.
/// Every code the function names is checked at every severity listed.
const CODE_MAPS: &[(&str, &str, usize, &[Sev], &str)] = &[
    (
        "call_stack.rs",
        "WalkStop::code",
        1,
        &[Degraded],
        "WalkStop::to_refusal writes it with Refusal::degraded",
    ),
    (
        "clr_metadata/attributes.rs",
        "AttrError::code",
        4,
        &[Refused],
        "AttrError::to_refusal writes it Severity::Refused",
    ),
    (
        "clr_metadata/mod.rs",
        "ClrMetadataError::code",
        3,
        &[Refused],
        "ClrMetadataError::to_refusal writes it Severity::Refused",
    ),
    (
        "clr_metadata/sig.rs",
        "SigError::code",
        2,
        &[Refused],
        "SigError::to_refusal writes it Severity::Refused",
    ),
    (
        "dump_heap.rs",
        "HeapRefusalReason::code",
        27,
        &[Degraded],
        "a heap refusal is one heap's, the walk of the others goes on: the registry rows say Degraded and rdex builds no Refusal from it",
    ),
    (
        "frame_facts.rs",
        "FrameFactsError::code",
        12,
        &[Refused],
        "the frame-facts door's Err: no facts are answered, and rdex builds no Refusal from it; its Info variant answers the reader's code, UnwindInfoError::code's (task FACADE4)",
    ),
    (
        "pe_anomalies.rs",
        "Anomaly::code",
        11,
        &[Note],
        "From<Anomaly> for Refusal writes it with Refusal::note",
    ),
    (
        "pe_debug.rs",
        "PeDebugError::code",
        8,
        &[Refused],
        "PeDebugError::to_refusal writes it Severity::Refused",
    ),
    (
        "pe_exception.rs",
        "UnwindInfoError::code",
        7,
        &[Refused],
        "the UNWIND_INFO reader's Err: no info is answered, and rdex builds no Refusal from it (task FACADE4)",
    ),
    (
        "pe_exports.rs",
        "ForwarderStop::code",
        2,
        &[Degraded],
        "the stop of a forwarder chain that did not reach its end; resolve_forwarder answers Ok(None), and the consumer records it Degraded",
    ),
    (
        "pe_exports.rs",
        "ForwarderError::code",
        1,
        &[Refused],
        "resolve_forwarder's Err: a refusal",
    ),
    (
        "pe_image.rs",
        "PeLoadError::code",
        14,
        &[Refused],
        "PeLoadError::to_refusal writes it Severity::Refused; the Degraded subset is FORWARDS' PeLoadError::to_degraded",
    ),
    (
        "pe_image.rs",
        "MappedSectionsError::code",
        3,
        &[Refused],
        "mapped_sections' Err: no table is answered, and rdex builds no Refusal from it; its Geometry variant answers the loader's code, PeLoadError::code's (task FACADE4)",
    ),
    (
        "pe_load_note.rs",
        "LoadNote::code",
        1,
        &[Degraded],
        "RELOCATION_SITES_CAPPED, the one PE0xxx code a LoadNote carries; From<LoadNote> writes it Severity::Degraded",
    ),
    (
        "pe_resources.rs",
        "PeResourceError::code",
        15,
        &[Refused],
        "PeResourceError::to_refusal writes it Severity::Refused; a refused version block is VersionInfoState::Refused, which carries the error and writes no Diagnostics (task R40)",
    ),
    (
        "teb_worlds.rs",
        "TebRefusal::code",
        10,
        &[Refused],
        "the TEB reader's Err: no world is answered",
    ),
    (
        "wow64_context.rs",
        "Wow64ContextRefusal::code",
        13,
        &[Refused],
        "the WOW64 context reader's Err: no context is answered",
    ),
];

/// Names of code constants that write nothing: `(file, Type::function or
/// function, how many names, why)`.
const NOT_WRITES: &[(&str, &str, usize, &str)] = &[
    (
        "data_map/arbiter.rs",
        "Node::is_contest",
        1,
        "reads the code a contested claim carries",
    ),
    (
        "data_map/arbiter.rs",
        "conflict",
        2,
        "the code a ContestedClaim carries in its field; the Refusal beside it is the checked Refusal::degraded in the same function",
    ),
    (
        "data_map/dump.rs",
        "join",
        2,
        "the code a ContestedClaim carries in its field",
    ),
    (
        "minidump_modules.rs",
        "strict",
        8,
        "reads Diagnostics::by_code to refuse on the strict door",
    ),
    (
        "minidump_modules/module_set.rs",
        "ModuleSet::unconsulted_sources",
        10,
        "reads Diagnostics::by_code",
    ),
    (
        "objects/dump.rs",
        "module_set_incomplete",
        3,
        "reads the module set's codes back",
    ),
    (
        "objects/mod.rs",
        "LifeAnalysis::new_under",
        1,
        "compares a refusal's code",
    ),
    (
        "piece_memory.rs",
        "PieceRefusal::code",
        7,
        "the code an Err(PieceRefusal) names in its Display (PE0270..PE0276); PieceMemory::map returns it to the caller and writes no Diagnostics (task ARCH-AUDIT-2a1)",
    ),
    (
        "process_snapshot.rs",
        "SnapshotRefusal::code",
        1,
        "the code an Err(SnapshotRefusal) names in its Display (PE0277, or its PieceRefusal's); from_parts and of_minidump return it and write no Diagnostics (task ARCH-AUDIT-2a1)",
    ),
    (
        "dump_folder.rs",
        "DumpFolderRefusal::code",
        2,
        "PE0280 and PE0281 are named in DumpFolderRefusal's Display (or its pieces' and parts' codes); DumpFolder::load and into_parts return it and write no Diagnostics (task ARCH-AUDIT-2a2)",
    ),
    (
        "process_snapshot/key.rs",
        "KeyMismatch::code",
        1,
        "PE0289 names a KeyMismatch of SnapshotKey::mismatches; the key is computed after the snapshot, so it writes no Diagnostics (task ARCH-AUDIT-2a2 fix round 1, review I6)",
    ),
];

/// Where a [`FORWARDS`] constructor's pairs come from.
#[derive(Debug, Clone, Copy)]
enum Source {
    /// A wrapper: its callers name the constant and the severity, and the
    /// first pass checks them there.
    Callers,
    /// The code is that [`CODE_MAPS`] function's, written at this
    /// severity, which the map's line must list.
    Map(&'static str, Sev),
    /// Exactly these pairs.
    Pairs(&'static [(&'static str, Sev)]),
    /// Not rdex's pair: a `Refusal` read back from the consumer's data.
    Wire,
}

/// Primitive constructors whose severity or code is a variable: `(file,
/// Type::function, how many, where the pairs come from)`.
const FORWARDS: &[(&str, &str, usize, Source)] = &[
    (
        "call_stack.rs",
        "WalkStop::to_refusal",
        1,
        Source::Map("WalkStop::code", Degraded),
    ),
    (
        "clr_metadata/attributes.rs",
        "AttrError::to_refusal",
        1,
        Source::Map("AttrError::code", Refused),
    ),
    (
        "clr_metadata/mod.rs",
        "ClrMetadataError::to_refusal",
        1,
        Source::Map("ClrMetadataError::code", Refused),
    ),
    (
        "clr_metadata/sig.rs",
        "SigError::to_refusal",
        1,
        Source::Map("SigError::code", Refused),
    ),
    (
        "dump_folder/findings.rs",
        "Findings::into_diagnostics",
        2,
        Source::Callers,
    ),
    ("diagnostics.rs", "Refusal::new", 1, Source::Callers),
    ("diagnostics.rs", "Refusal::degraded", 1, Source::Callers),
    ("diagnostics.rs", "Refusal::note", 1, Source::Callers),
    ("diagnostics.rs", "Refusal::deserialize", 1, Source::Wire),
    (
        "diagnostics.rs",
        "Refusal::from",
        1,
        Source::Map("LoadNote::code", Degraded),
    ),
    ("objects/mod.rs", "refused", 1, Source::Callers),
    (
        "pe_anomalies.rs",
        "Refusal::from",
        1,
        Source::Map("Anomaly::code", Note),
    ),
    (
        "pe_debug.rs",
        "PeDebugError::to_refusal",
        1,
        Source::Map("PeDebugError::code", Refused),
    ),
    (
        "pe_resources.rs",
        "PeResourceError::to_refusal",
        1,
        Source::Map("PeResourceError::code", Refused),
    ),
    (
        "pe_image.rs",
        "PeLoadError::to_refusal",
        1,
        Source::Map("PeLoadError::code", Refused),
    ),
    (
        "pe_image.rs",
        "PeLoadError::to_degraded",
        1,
        // Called on a `DirectoryPastImage` or `DirectoryZeroRva` dropped
        // under `DirectoryPolicy::Lenient`, and a `TruncatedFile` mapped
        // under `TruncatedFilePolicy::MapWhatIsThere`.
        Source::Pairs(&[
            ("DIRECTORY_PAST_IMAGE", Degraded),
            ("DIRECTORY_ZERO_RVA", Degraded),
            ("FILE_TRUNCATED", Degraded),
        ]),
    ),
    ("rtti/scan.rs", "Sink::push", 1, Source::Callers),
    ("rtti/scan.rs", "Sink::push_with", 1, Source::Callers),
    // `self.push(Severity::Note, code, ..)` and `Degraded`: the wrappers'
    // own calls of `Sink::push`, seen since review M6 (`CODE_WRAPPERS`).
    ("rtti/scan.rs", "Sink::note", 1, Source::Callers),
    ("rtti/scan.rs", "Sink::degraded", 1, Source::Callers),
    // The overflow line of a capped code takes the severity of an entry
    // already pushed under that code, so it writes no new pair.
    ("rtti/scan.rs", "Sink::finish", 1, Source::Callers),
];

/// The checked sites the scan found on the tree R38 left, less nothing: a
/// change that drops below it lost sites, or the scan stopped seeing them.
const CHECKED_SITES_FLOOR: usize = 207;

// --- The registry -----------------------------------------------------------

/// The registry as rdex's sources state it.
struct Registry {
    /// `RTTI_SCAN_SUMMARY` -> `PE0046`.
    constants: BTreeMap<String, String>,
    /// `PE0046` -> `[Degraded, Note]`.
    severities: BTreeMap<String, Vec<Sev>>,
}

impl Registry {
    fn admits(&self, constant: &str, severity: Sev) -> bool {
        self.constants
            .get(constant)
            .and_then(|code| self.severities.get(code))
            .is_some_and(|sevs| sevs.contains(&severity))
    }
}

fn is_ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// The `pub const NAME: &str = "PE....";` lines of `source`.
fn code_constants(source: &str, into: &mut BTreeMap<String, String>) {
    for line in source.lines() {
        let Some(rest) = line.trim().strip_prefix("pub const ") else {
            continue;
        };
        let Some((name, value)) = rest.split_once(": &str = \"") else {
            continue;
        };
        let Some(code) = value.strip_suffix("\";") else {
            continue;
        };
        if code.starts_with("PE") && code.len() == 6 {
            into.insert(name.to_string(), code.to_string());
        }
    }
}

/// `REGISTRY`'s lines out of `diagnostics` (the text of `diagnostics.rs`).
fn registry_severities(
    diagnostics: &str,
    constants: &BTreeMap<String, String>,
) -> BTreeMap<String, Vec<Sev>> {
    let start = diagnostics
        .find("pub const REGISTRY: &[CodeEntry] = &[")
        .expect("diagnostics.rs declares REGISTRY");
    let mut severities = BTreeMap::new();
    let mut code: Option<String> = None;
    for line in diagnostics[start..].lines().skip(1) {
        let line = line.trim();
        if line == "];" {
            break;
        }
        if let Some(name) = line.strip_prefix("code: ") {
            let name = name.trim_end_matches(',');
            code = Some(
                constants
                    .get(name)
                    .cloned()
                    .unwrap_or_else(|| name.trim_matches('"').to_string()),
            );
        } else if let Some(list) = line.strip_prefix("severities: &[") {
            let list = list.trim_end_matches(',').trim_end_matches(']');
            let sevs: Vec<Sev> = list
                .split(',')
                .filter(|w| !w.trim().is_empty())
                .map(|w| {
                    Sev::parse(w.trim().trim_start_matches("Severity::"))
                        .unwrap_or_else(|| panic!("REGISTRY severity `{w}`"))
                })
                .collect();
            let code = code.take().expect("a `code:` line precedes `severities:`");
            severities.insert(code, sevs);
        }
    }
    severities
}

fn read_registry() -> Registry {
    let root = workspace_root().join("rdex/src");
    let diagnostics = std::fs::read_to_string(root.join("diagnostics.rs")).expect("diagnostics.rs");
    let load_note = std::fs::read_to_string(root.join("pe_load_note.rs")).expect("pe_load_note.rs");
    let mut constants = BTreeMap::new();
    code_constants(&diagnostics, &mut constants);
    code_constants(&load_note, &mut constants);
    let severities = registry_severities(&diagnostics, &constants);
    Registry {
        constants,
        severities,
    }
}

// --- The scan ---------------------------------------------------------------

/// One name of a code constant in rdex's production code.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Site {
    /// Path under `rdex/src/`, with `/`.
    file: String,
    line: usize,
    /// `Type::function`, `function`, or `""` outside any.
    function: String,
    constant: String,
    /// The severity the call it is an argument of states, if it does.
    severity: Option<Sev>,
}

/// One primitive constructor whose severity or code is not spelled in it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Forward {
    file: String,
    line: usize,
    function: String,
}

/// Everything the scan read.
#[derive(Debug, Default)]
struct Scan {
    resolved: Vec<Site>,
    unresolved: Vec<Site>,
    forwards: Vec<Forward>,
}

/// The offset of the bracket matching the one at `open`.
fn matching_close(code: &[char], open: usize) -> Option<usize> {
    let mut depth = 0i32;
    for (i, &c) in code.iter().enumerate().skip(open) {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

/// The innermost `(` enclosing `at`, when the nearest unmatched opening
/// bracket before `at` is a parenthesis and no `;` comes first.
fn enclosing_paren(code: &[char], at: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut i = at;
    while i > 0 {
        i -= 1;
        match code[i] {
            ')' | ']' | '}' => depth += 1,
            '(' | '[' | '{' => {
                if depth == 0 {
                    return (code[i] == '(').then_some(i);
                }
                depth -= 1;
            }
            ';' if depth == 0 => return None,
            _ => {}
        }
    }
    None
}

/// The path spelled immediately before `open`: `Refusal::degraded`,
/// `sink.note`, `format!`.
fn callee_before(code: &[char], open: usize) -> String {
    let mut i = open;
    while i > 0 && (is_ident(code[i - 1]) || matches!(code[i - 1], ':' | '.' | '!')) {
        i -= 1;
    }
    code[i..open].iter().collect()
}

/// The top-level arguments of the call whose `(` is at `open`, trimmed.
fn arguments(code: &[char], open: usize) -> Vec<String> {
    let close = matching_close(code, open).unwrap_or(code.len());
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut from = open + 1;
    for i in open + 1..close {
        match code[i] {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                out.push(code[from..i].iter().collect::<String>().trim().to_string());
                from = i + 1;
            }
            _ => {}
        }
    }
    let last = code[from..close]
        .iter()
        .collect::<String>()
        .trim()
        .to_string();
    if !last.is_empty() {
        out.push(last);
    }
    out
}

/// The severity a callee writes by its own name.
fn severity_of_callee(callee: &str) -> Option<Sev> {
    match callee.rsplit(['.', ':']).next().unwrap_or(callee) {
        "degraded" => Some(Degraded),
        "note" => Some(Note),
        "refused" => Some(Refused),
        _ => None,
    }
}

/// A `Severity::X` argument, path-prefixed or not.
fn severity_argument(args: &[String]) -> Option<Sev> {
    args.iter()
        .find_map(|a| Sev::parse(a.rsplit_once("Severity::")?.1))
}

/// The last path segment of `arg`: `diagnostics::RTTI_CEILING` ->
/// `RTTI_CEILING`.
fn last_segment(arg: &str) -> &str {
    arg.rsplit("::").next().unwrap_or(arg)
}

/// The item keyword at `at` (`fn`, `impl`), on a word boundary.
fn keyword_at(code: &[char], at: usize, word: &str) -> bool {
    let n = word.chars().count();
    at + n < code.len()
        && code[at..at + n].iter().copied().eq(word.chars())
        && (at == 0 || !is_ident(code[at - 1]))
        && !is_ident(code[at + n])
}

/// The first `{` at bracket depth 0 after `from`, unless a `;` ends the
/// item first.
fn body_open(code: &[char], from: usize) -> Option<usize> {
    let mut depth = 0i32;
    for (j, &c) in code.iter().enumerate().skip(from) {
        match c {
            '(' | '[' => depth += 1,
            ')' | ']' => depth -= 1,
            '{' if depth == 0 => return Some(j),
            ';' if depth == 0 => return None,
            _ => {}
        }
    }
    None
}

/// Every `fn` with a body, as `(label, open, close)`, its label
/// `Type::name` inside an `impl` block of `Type`, else `name`.
fn function_spans(code: &[char]) -> Vec<(String, usize, usize)> {
    let mut impls: Vec<(String, usize, usize)> = Vec::new();
    for at in 0..code.len() {
        if !keyword_at(code, at, "impl") {
            continue;
        }
        let Some(open) = body_open(code, at + 4) else {
            continue;
        };
        let Some(close) = matching_close(code, open) else {
            continue;
        };
        let header: String = code[at + 4..open].iter().collect();
        let header = header.split(" where ").next().unwrap_or(&header);
        let target = header.rsplit(" for ").next().unwrap_or(header).trim();
        // `<'a> Type<'a>` -> `Type`: drop a leading generic list, then
        // anything from the type's own `<`.
        let target = if target.starts_with('<') {
            let mut depth = 0i32;
            let mut cut = target.len();
            for (i, c) in target.char_indices() {
                match c {
                    '<' => depth += 1,
                    '>' => {
                        depth -= 1;
                        if depth == 0 {
                            cut = i + 1;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            target[cut..].trim()
        } else {
            target
        };
        let target = target.split('<').next().unwrap_or(target).trim();
        let target = last_segment(target).to_string();
        impls.push((target, open, close));
    }
    let mut out = Vec::new();
    for at in 0..code.len() {
        if !keyword_at(code, at, "fn") {
            continue;
        }
        let mut j = at + 2;
        while j < code.len() && code[j].is_whitespace() {
            j += 1;
        }
        let from = j;
        while j < code.len() && is_ident(code[j]) {
            j += 1;
        }
        let name: String = code[from..j].iter().collect();
        if name.is_empty() {
            continue;
        }
        let Some(open) = body_open(code, j) else {
            continue;
        };
        let Some(close) = matching_close(code, open) else {
            continue;
        };
        let owner = impls
            .iter()
            .filter(|(_, o, c)| *o < at && at < *c)
            .min_by_key(|(_, o, c)| c - o);
        let label = match owner {
            Some((ty, _, _)) => format!("{ty}::{name}"),
            None => name,
        };
        out.push((label, open, close));
    }
    out
}

/// The innermost function whose body holds `at`.
fn function_at(spans: &[(String, usize, usize)], at: usize) -> String {
    spans
        .iter()
        .filter(|(_, open, close)| *open < at && at < *close)
        .min_by_key(|(_, open, close)| close - open)
        .map(|(label, _, _)| label.clone())
        .unwrap_or_default()
}

/// The spans of `use` declarations and of `const NAME: &str =`
/// definitions, which name a constant without using it, and of
/// `REGISTRY`'s initialiser.
fn declaration_spans(code: &[char]) -> Vec<(usize, usize)> {
    let text: String = code.iter().collect();
    let mut out = Vec::new();
    let mut offset = 0usize;
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim_start();
        let rest = ["pub(crate) ", "pub(super) ", "pub "]
            .iter()
            .find_map(|p| trimmed.strip_prefix(p))
            .unwrap_or(trimmed);
        let is_use = rest.starts_with("use ");
        let is_const = rest.starts_with("const ") && rest.contains(": &str =");
        let is_registry = rest.starts_with("const REGISTRY: &[CodeEntry]");
        if is_use || is_const || is_registry {
            let mut to = offset;
            if is_registry {
                let open = offset
                    + line
                        .find("= &[")
                        .map_or(0, |b| line[..b + 3].chars().count());
                to = matching_close(code, open).unwrap_or(code.len());
            } else {
                while to < code.len() && code[to] != ';' {
                    to += 1;
                }
            }
            out.push((offset, to));
        }
        offset += line.chars().count();
    }
    out
}

const PRIMITIVES: [&str; 3] = ["Refusal::new(", "Refusal::degraded(", "Refusal::note("];

/// The wrappers [`FORWARDS`] argues as [`Source::Callers`] that take a code
/// from their caller: `(the callee's last segment, how many arguments a call
/// of it has, which one is the code)`. A call of one whose code argument is
/// not a code constant names no constant and is no primitive, so neither
/// pass above would see it (review M6): it is a constructor whose code is a
/// variable, and must be argued in [`FORWARDS`] like one. The argument
/// count tells these apart from the other functions of the same name
/// (`clr_metadata`'s `note`, `Diagnostics::push`, `Vec::push`).
const CODE_WRAPPERS: [(&str, usize, usize); 5] = [
    // rtti's `Sink::degraded(code, bucket, subject, message)`
    ("degraded", 4, 0),
    // rtti's `Sink::note(code, bucket, subject, message)`
    ("note", 4, 0),
    // `objects::refused(code, subject, message)`
    ("refused", 3, 0),
    // rtti's `Sink::push(severity, code, bucket, subject, message)`
    ("push", 5, 1),
    // rtti's `Sink::push_with(severity, code, bucket, entry)`
    ("push_with", 4, 1),
];

/// Read one file's masked production `code` into `scan`.
fn scan_file(file: &str, code: &str, constants: &BTreeMap<String, String>, scan: &mut Scan) {
    let chars: Vec<char> = code.chars().collect();
    let functions = function_spans(&chars);
    let skipped = declaration_spans(&chars);
    let line_of = |at: usize| chars[..at].iter().filter(|&&c| c == '\n').count() + 1;
    // Every name of a code constant.
    let mut i = 0;
    while i < chars.len() {
        if !is_ident(chars[i]) || (i > 0 && is_ident(chars[i - 1])) {
            i += 1;
            continue;
        }
        let mut j = i;
        while j < chars.len() && is_ident(chars[j]) {
            j += 1;
        }
        let word: String = chars[i..j].iter().collect();
        if constants.contains_key(&word) && !skipped.iter().any(|&(from, to)| from <= i && i < to) {
            let severity = enclosing_paren(&chars, i).and_then(|open| {
                let args = arguments(&chars, open);
                // The constant must be an argument of the call, not part of
                // an expression inside one.
                // A tuple or a parenthesised expression is no call.
                let callee = callee_before(&chars, open);
                if callee.is_empty() || !args.iter().any(|a| last_segment(a) == word) {
                    return None;
                }
                severity_of_callee(&callee).or_else(|| severity_argument(&args))
            });
            let site = Site {
                file: file.to_string(),
                line: line_of(i),
                function: function_at(&functions, i),
                constant: word,
                severity,
            };
            if site.severity.is_some() {
                scan.resolved.push(site);
            } else {
                scan.unresolved.push(site);
            }
        }
        i = j;
    }
    // Every primitive constructor and `Refusal { .. }` literal.
    let text: String = chars.iter().collect();
    let char_at = |byte: usize| text[..byte].chars().count();
    for primitive in PRIMITIVES {
        for (byte, _) in text.match_indices(primitive) {
            let at = char_at(byte);
            if at > 0 && is_ident(chars[at - 1]) {
                continue;
            }
            let open = at + primitive.chars().count() - 1;
            let args = arguments(&chars, open);
            let severity = severity_of_callee(&callee_before(&chars, open))
                .or_else(|| severity_argument(&args[..1.min(args.len())]));
            let code_named = args
                .last()
                .is_some_and(|c| constants.contains_key(last_segment(c)));
            if severity.is_none() || !code_named {
                scan.forwards.push(Forward {
                    file: file.to_string(),
                    line: line_of(at),
                    function: function_at(&functions, at),
                });
            }
        }
    }
    // Every call of a code-taking wrapper whose code is not a constant.
    for (name, arity, code_at) in CODE_WRAPPERS {
        let call = format!("{name}(");
        for (byte, _) in text.match_indices(&call) {
            let at = char_at(byte);
            if at > 0 && is_ident(chars[at - 1]) {
                continue;
            }
            let before = text[..byte].trim_end();
            if before.ends_with("fn") || before.ends_with("Refusal::") {
                // Its definition, or a primitive the loop above read.
                continue;
            }
            let open = at + name.chars().count();
            let args = arguments(&chars, open);
            // A `&mut` argument where the code goes is no `&'static str`:
            // another function of the same name and arity (data_map's
            // `refused(&mut diagnostics, source, why)` closure).
            if args.len() != arity || args[code_at].starts_with("&mut ") {
                continue;
            }
            if !constants.contains_key(last_segment(&args[code_at])) {
                scan.forwards.push(Forward {
                    file: file.to_string(),
                    line: line_of(at),
                    function: function_at(&functions, at),
                });
            }
        }
    }
    for (byte, _) in text.match_indices("Refusal {") {
        let at = char_at(byte);
        if at > 0 && is_ident(chars[at - 1]) {
            continue;
        }
        let after = text[byte + "Refusal {".len()..].trim_start();
        let field: String = after.chars().take_while(|&c| is_ident(c)).collect();
        let rest = after[field.len()..].trim_start();
        let literal =
            !field.is_empty() && !rest.starts_with("::") && rest.starts_with([':', ',', '}']);
        if literal {
            scan.forwards.push(Forward {
                file: file.to_string(),
                line: line_of(at),
                function: function_at(&functions, at),
            });
        }
    }
}

fn scan_rdex(constants: &BTreeMap<String, String>) -> Scan {
    let root = workspace_root().join("rdex/src");
    let mut scan = Scan::default();
    for path in production_files_under(&root) {
        let rel = path
            .strip_prefix(&root)
            .expect("under rdex/src")
            .to_string_lossy()
            .replace('\\', "/");
        let text = std::fs::read_to_string(&path).expect("reading a source file");
        let Some(production) = production_part(&text) else {
            continue;
        };
        scan_file(&rel, &masked(&production), constants, &mut scan);
    }
    scan
}

/// Every way `scan` disagrees with `registry` and the argued tables, one
/// sentence each; empty when they agree.
fn verdict(
    scan: &Scan,
    registry: &Registry,
    code_maps: &[(&str, &str, usize, &[Sev], &str)],
    not_writes: &[(&str, &str, usize, &str)],
    forwards: &[(&str, &str, usize, Source)],
) -> Vec<String> {
    let mut problems = Vec::new();
    for site in &scan.resolved {
        let severity = site.severity.expect("resolved");
        if !registry.admits(&site.constant, severity) {
            problems.push(format!(
                "rdex/src/{}:{} ({}) writes {} = {} at {severity:?}, and REGISTRY's line for {} does not list {severity:?}",
                site.file,
                site.line,
                site.function,
                site.constant,
                registry.constants[&site.constant],
                registry.constants[&site.constant],
            ));
        }
    }
    // The names nobody resolved, grouped per function.
    let mut groups: BTreeMap<(&str, &str), Vec<&Site>> = BTreeMap::new();
    for site in &scan.unresolved {
        groups
            .entry((site.file.as_str(), site.function.as_str()))
            .or_default()
            .push(site);
    }
    for (&(file, function), sites) in &groups {
        let map = code_maps
            .iter()
            .find(|(f, func, ..)| *f == file && *func == function);
        let read = not_writes
            .iter()
            .find(|(f, func, ..)| *f == file && *func == function);
        let argued = map.map(|m| m.2).or(read.map(|r| r.2));
        if argued != Some(sites.len()) {
            let lines: Vec<String> = sites
                .iter()
                .map(|s| format!("{}:{}", s.constant, s.line))
                .collect();
            problems.push(format!(
                "rdex/src/{file} ({function}) names {} code constant(s) the scan cannot pair with a severity ({}); argued: {argued:?}. Write them through a call that states its severity, or argue the function in CODE_MAPS / NOT_WRITES with this count",
                sites.len(),
                lines.join(", ")
            ));
        }
        if let Some((_, _, _, severities, _)) = map {
            for site in sites {
                for &severity in *severities {
                    if !registry.admits(&site.constant, severity) {
                        problems.push(format!(
                            "rdex/src/{file}:{} ({function}) maps to {} = {}, written at {severity:?} by CODE_MAPS, and REGISTRY's line does not list {severity:?}",
                            site.line,
                            site.constant,
                            registry.constants[&site.constant],
                        ));
                    }
                }
            }
        }
    }
    for (file, function, ..) in code_maps.iter().map(|m| (m.0, m.1, m.2)) {
        if !groups.contains_key(&(file, function)) {
            problems.push(format!(
                "CODE_MAPS argues {file} {function}, which names no code constant the scan could not resolve: a stale line"
            ));
        }
    }
    for (file, function, ..) in not_writes {
        if !groups.contains_key(&(*file, *function)) {
            problems.push(format!(
                "NOT_WRITES argues {file} {function}, which names no code constant the scan could not resolve: a stale line"
            ));
        }
    }
    // The constructors whose severity or code is a variable.
    let mut forwards_seen: BTreeMap<(&str, &str), Vec<usize>> = BTreeMap::new();
    for f in &scan.forwards {
        forwards_seen
            .entry((f.file.as_str(), f.function.as_str()))
            .or_default()
            .push(f.line);
    }
    for (&(file, function), lines) in &forwards_seen {
        let argued = forwards
            .iter()
            .find(|(f, func, ..)| *f == file && *func == function);
        if argued.map(|a| a.2) != Some(lines.len()) {
            problems.push(format!(
                "rdex/src/{file} ({function}) builds {} Refusal(s) whose severity or code is a variable (lines {lines:?}), argued: {:?}. Name both in the call, or argue it in FORWARDS with this count",
                lines.len(),
                argued.map(|a| a.2)
            ));
        }
    }
    for (file, function, _, source) in forwards {
        if !forwards_seen.contains_key(&(*file, *function)) {
            problems.push(format!(
                "FORWARDS argues {file} {function}, where the scan finds no such constructor: a stale line"
            ));
        }
        match source {
            Source::Map(map, severity) => {
                let listed = code_maps
                    .iter()
                    .find(|(f, func, ..)| f == file && func == map)
                    .or_else(|| code_maps.iter().find(|(_, func, ..)| func == map));
                match listed {
                    Some((_, _, _, sevs, _)) if sevs.contains(severity) => {}
                    Some(_) => problems.push(format!(
                        "FORWARDS {file} {function} writes {map}'s codes at {severity:?}, which CODE_MAPS' line for it does not list"
                    )),
                    None => problems.push(format!(
                        "FORWARDS {file} {function} names the code map {map}, which CODE_MAPS does not have"
                    )),
                }
            }
            Source::Pairs(pairs) => {
                for (constant, severity) in *pairs {
                    if !registry.admits(constant, *severity) {
                        problems.push(format!(
                            "FORWARDS {file} {function} writes {constant} at {severity:?}, which REGISTRY does not list"
                        ));
                    }
                }
            }
            Source::Callers | Source::Wire => {}
        }
    }
    problems
}

/// The guard (task R38.1).
#[test]
fn every_written_code_and_severity_is_in_the_registry() {
    let registry = read_registry();
    assert!(
        registry.severities.len() >= 190 && registry.constants.len() >= registry.severities.len(),
        "the registry read back short: {} lines, {} constants — the parse no longer matches diagnostics.rs",
        registry.severities.len(),
        registry.constants.len()
    );
    let scan = scan_rdex(&registry.constants);
    let problems = verdict(&scan, &registry, CODE_MAPS, NOT_WRITES, FORWARDS);
    assert!(
        problems.is_empty(),
        "{} disagreement(s) between what rdex writes and diagnostics::REGISTRY:\n{}",
        problems.len(),
        problems.join("\n")
    );
    assert!(
        scan.resolved.len() >= CHECKED_SITES_FLOOR,
        "the scan checked {} (code, severity) sites, below the floor of {CHECKED_SITES_FLOOR}: sites were lost, or the scan stopped seeing them",
        scan.resolved.len()
    );
}

// --- The scan, shown to see what it claims to ----------------------------------

fn constants_for_tests() -> BTreeMap<String, String> {
    [("RTTI_CEILING", "PE0042"), ("RTTI_SCAN_SUMMARY", "PE0046")]
        .into_iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
}

fn registry_for_tests() -> Registry {
    Registry {
        constants: constants_for_tests(),
        severities: [
            ("PE0042".to_string(), vec![Degraded]),
            ("PE0046".to_string(), vec![Note]),
        ]
        .into_iter()
        .collect(),
    }
}

fn scan_of(source: &str) -> Scan {
    let mut scan = Scan::default();
    scan_file("x.rs", &masked(source), &constants_for_tests(), &mut scan);
    scan
}

#[test]
fn the_scan_reads_the_severity_each_call_shape_states() {
    let scan = scan_of(
        "use crate::diagnostics::{RTTI_CEILING, RTTI_SCAN_SUMMARY};\n\
         fn f(sink: &mut Sink) {\n\
         let a = Refusal::degraded(s, m, diagnostics::RTTI_CEILING);\n\
         sink.note(RTTI_SCAN_SUMMARY, \"b\", s, m);\n\
         sink.push_with(Severity::Note, RTTI_CEILING, \"b\", || (s, m));\n\
         let b = refused(RTTI_SCAN_SUMMARY, s, m);\n\
         }\n",
    );
    let got: Vec<(&str, Option<Sev>)> = scan
        .resolved
        .iter()
        .map(|s| (s.constant.as_str(), s.severity))
        .collect();
    assert_eq!(
        got,
        [
            ("RTTI_CEILING", Some(Degraded)),
            ("RTTI_SCAN_SUMMARY", Some(Note)),
            ("RTTI_CEILING", Some(Note)),
            ("RTTI_SCAN_SUMMARY", Some(Refused)),
        ]
    );
    assert!(scan.unresolved.is_empty(), "{:?}", scan.unresolved);
    assert!(scan.forwards.is_empty(), "{:?}", scan.forwards);
}

#[test]
fn a_registry_line_that_does_not_admit_a_written_pair_is_named() {
    // The R38 defect in miniature: a summary code written Degraded,
    // registered Note.
    let scan = scan_of(
        "fn recover() {\n\
         sink.degraded(RTTI_SCAN_SUMMARY, \"b\", s, m);\n\
         sink.degraded(RTTI_CEILING, \"b\", s, m);\n\
         }\n",
    );
    let problems = verdict(&scan, &registry_for_tests(), &[], &[], &[]);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        problems[0].contains("x.rs:2 (recover) writes RTTI_SCAN_SUMMARY = PE0046 at Degraded"),
        "{}",
        problems[0]
    );
}

#[test]
fn a_variable_severity_or_code_nobody_argued_is_a_failure() {
    let scan = scan_of(
        "impl Sink {\n\
         fn push(&mut self, severity: Severity, code: &'static str) {\n\
         self.entries.push(Refusal::new(severity, s, m, code));\n\
         }\n\
         }\n\
         fn level() -> Severity {\n\
         let pair = (Severity::Note, RTTI_CEILING);\n\
         }\n",
    );
    assert_eq!(scan.forwards.len(), 1);
    assert_eq!(scan.forwards[0].function, "Sink::push");
    assert_eq!(scan.unresolved.len(), 1);
    let problems = verdict(&scan, &registry_for_tests(), &[], &[], &[]);
    assert_eq!(problems.len(), 2, "{problems:?}");
    // Argued, the two are accepted — and a stale argument is not.
    let problems = verdict(
        &scan,
        &registry_for_tests(),
        &[],
        &[("x.rs", "level", 1, "a test")],
        &[
            ("x.rs", "Sink::push", 1, Source::Callers),
            ("x.rs", "Sink::gone", 1, Source::Callers),
        ],
    );
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].contains("Sink::gone"), "{}", problems[0]);
}

#[test]
fn a_code_map_is_checked_at_every_severity_it_is_written_at() {
    let scan = scan_of(
        "impl Reason {\n\
         fn code(&self) -> &'static str {\n\
         match self { A => RTTI_CEILING, B => diagnostics::RTTI_SCAN_SUMMARY }\n\
         }\n\
         }\n",
    );
    assert_eq!(scan.unresolved.len(), 2);
    let problems = verdict(
        &scan,
        &registry_for_tests(),
        &[("x.rs", "Reason::code", 2, &[Degraded], "a test")],
        &[],
        &[],
    );
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        problems[0].contains("RTTI_SCAN_SUMMARY = PE0046"),
        "{}",
        problems[0]
    );
}

#[test]
fn a_name_in_a_comment_a_literal_or_a_use_is_not_a_site() {
    let scan = scan_of(
        "use crate::diagnostics::RTTI_CEILING;\n\
         // Refusal::note(s, m, RTTI_CEILING)\n\
         pub const RTTI_SCAN_SUMMARY: &str = \"PE0046\";\n\
         fn f() { let s = \"RTTI_CEILING\"; }\n",
    );
    assert!(
        scan.resolved.is_empty() && scan.unresolved.is_empty(),
        "{scan:?}"
    );
}

#[test]
fn a_variable_code_handed_to_a_writer_wrapper_is_a_forward() {
    // Review M6: a code that is not a constant, handed to a wrapper whose
    // callers the first pass is trusted to check (`Sink::degraded`, the
    // objects module's `refused`, `Sink::push_with`), names no constant and
    // is no primitive, so neither pass saw it. Each is now a constructor
    // whose code is a variable, and falls under the zero cap.
    let scan = scan_of(
        "fn recover(sink: &mut Sink, code: &'static str) {\n\
         sink.degraded(code, \"b\", s, m);\n\
         let r = refused(error.code(), s, m);\n\
         sink.push_with(Severity::Note, code, \"b\", || (s, m));\n\
         sink.push(Severity::Note, why.code, \"b\", s, m);\n\
         sink.degraded(RTTI_CEILING, \"b\", s, m);\n\
         self.note(Blob::Value, at, kind);\n\
         out.push(entry);\n\
         refused(&mut diagnostics, \"imports\", why);\n\
         }\n\
         pub(crate) fn refused(code: &'static str, s: S, m: M) -> Refusal { todo() }\n",
    );
    let mut lines: Vec<usize> = scan.forwards.iter().map(|f| f.line).collect();
    lines.sort_unstable();
    assert_eq!(lines, [2, 3, 4, 5], "{:?}", scan.forwards);
    assert!(scan.forwards.iter().all(|f| f.function == "recover"));
    let problems = verdict(&scan, &registry_for_tests(), &[], &[], &[]);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        problems[0].contains("(recover) builds 4 Refusal(s) whose severity or code is a variable"),
        "{}",
        problems[0]
    );
}
