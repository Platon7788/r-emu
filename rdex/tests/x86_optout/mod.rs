//! Task X86-RECALL C1b part 3: the inputs of the opt-out's set test and the
//! digests it compares, shared by the test (`x86_optout_sets.rs`) and the
//! generator that recorded them at FACTS 29 (`x86_optout_record.rs`). Std,
//! `sha2`, `PeImage::load`, the map's functions, candidates, data and
//! diagnostics, and the fields and variants of their vocabulary
//! (`Evidence`, `EntryKind`, `CxxFuncletKind`, `DataKind`, `FunctionCode`,
//! `NameSource::label`, `Severity::word`) only, which both revisions have,
//! so this file compiles at 2b477cdd unchanged (checked by building it there,
//! task X86-REVIEWFIX).

// Three test binaries share this file, and each reads part of it.
#![allow(dead_code)]

use std::path::{Path, PathBuf};

use rdex::function_map::{DataKind, Evidence, FunctionCode, FunctionMap};
use rdex::pe_seeds::{CxxFuncletKind, EntryKind};
use sha2::{Digest as _, Sha256};

/// The record, beside this file.
pub const RECORD: &str = "tests/x86_optout.recorded";

/// The field-level record (task X86-REVIEWFIX), beside this file: one
/// [`fields_line`] per input, made by the same generator.
pub const FIELDS_RECORD: &str = "tests/x86_optout_fields.recorded";

/// The in-tree x86 images: the class witnesses, PE32 builds of one source
/// with and without `/GR`, at `/O2` and `/Od`.
const REPO: &[&str] = &[
    "tests/class_witness/bin/exports-x86-gr-o2.bin",
    "tests/class_witness/bin/exports-x86-nogr-o2.bin",
    "tests/class_witness/bin/exports-x86-nogr-od.bin",
    "tests/class_witness/bin/globals-x86-nogr-o2-md.bin",
    "tests/class_witness/bin/witness-x86-gr-o2.bin",
    "tests/class_witness/bin/witness-x86-nogr-o2.bin",
    "tests/class_witness/bin/witness-x86-nogr-od.bin",
];

/// A few of the host's 32-bit system DLLs, compared only while the file is
/// the one recorded (its SHA-256 names it): a Windows update moves them.
const SYSWOW64: &[&str] = &[
    "kernel32.dll",
    "user32.dll",
    "msvcrt.dll",
    "ws2_32.dll",
    "shlwapi.dll",
];

/// Every input, by its record name (`repo:<path>` or `syswow64:<file>`),
/// and where it is read from.
pub fn inputs(root: &Path) -> Vec<(String, PathBuf)> {
    let windows =
        std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    REPO.iter()
        .map(|path| (format!("repo:{path}"), root.join(path)))
        .chain(SYSWOW64.iter().map(|file| {
            (
                format!("syswow64:{file}"),
                windows.join("SysWOW64").join(file),
            )
        }))
        .collect()
}

/// SHA-256 of `bytes`, in hex.
pub fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// One piece of evidence, from its fields (C1c part 4), not from its
/// `Debug` text: a renamed or re-derived `Debug` cannot move the digest.
/// A kind this file does not name fails, so a new kind is a decision here,
/// not a silent change of the digest.
fn evidence_text(evidence: &Evidence) -> String {
    match evidence {
        Evidence::DirectCall { site } => format!("call {site:08x}"),
        Evidence::RelocatedPointer { site } => format!("pointer {site:08x}"),
        Evidence::DelayLoadStub { iat_rva } => format!("delay {iat_rva:08x}"),
        Evidence::Pdata { begin, end } => format!("pdata {begin:08x} {end:08x}"),
        Evidence::Fragment { begin, end } => format!("fragment {begin:08x} {end:08x}"),
        Evidence::VtableSlot {
            vtable,
            class,
            slot,
        } => format!(
            "vtable {vtable:016x} {slot} {}",
            class.as_deref().unwrap_or("-")
        ),
        other => panic!("evidence the opt-out digest does not name: {other:?}"),
    }
}

/// A seed kind, from its fields (task X86-REVIEWFIX, adversarial review
/// Medium 2). A kind this file does not name fails.
fn seed_text(kind: &EntryKind) -> String {
    match kind {
        EntryKind::EntryPoint => "entry".to_string(),
        EntryKind::DllMain => "dllmain".to_string(),
        EntryKind::TlsCallback => "tls".to_string(),
        EntryKind::GuardCfFunction { flags, xfg_hash } => format!(
            "guardcf {flags:02x} {}",
            xfg_hash.map_or_else(|| "-".to_string(), |h| format!("{h:016x}"))
        ),
        EntryKind::GuardEhContinuation => "guardeh".to_string(),
        EntryKind::GuardAddressTakenIatEntry => "guardiat".to_string(),
        EntryKind::GuardLongJumpTarget => "guardlj".to_string(),
        EntryKind::SeHandler => "sehandler".to_string(),
        EntryKind::Export { ordinal } => format!("export {ordinal}"),
        EntryKind::ScopeFilter => "scopefilter".to_string(),
        EntryKind::ScopeHandler => "scopehandler".to_string(),
        EntryKind::ExceptionHandler => "exceptionhandler".to_string(),
        EntryKind::CxxFunclet { kind } => format!(
            "funclet {}",
            match kind {
                CxxFuncletKind::Catch => "catch",
                CxxFuncletKind::UnwindAction => "unwind",
                CxxFuncletKind::SeparatedSegment => "segment",
                other => panic!("a funclet kind the field digest does not name: {other:?}"),
            }
        ),
        other => panic!("a seed kind the field digest does not name: {other:?}"),
    }
}

/// A function's evidence, from its fields: every kind a PE32 map without
/// x86 discovery publishes. A kind this file does not name fails.
fn function_evidence_text(evidence: &Evidence) -> String {
    match evidence {
        Evidence::Seed(kind) => format!("seed {}", seed_text(kind)),
        Evidence::ImportThunk { iat_rva } => format!("thunk {iat_rva:08x}"),
        other => evidence_text(other),
    }
}

/// The field-level record line for `map` (task X86-REVIEWFIX, adversarial
/// review Medium 2): the input, the file's SHA-256, then SHA-256 over every
/// function's fields in the map's order (start, extent, fragments, every
/// name as rendered at the image's base, the primary's and each alias's
/// source, every piece of evidence, the code kind), over every data symbol
/// (start, extent, name, source, kind) and over every diagnostic (code,
/// severity, subject, message) in order, then the three counts. Names,
/// aliases, evidence, data and diagnostics: what [`line`] leaves out.
pub fn fields_line(name: &str, bytes: &[u8], map: &FunctionMap) -> String {
    let base = map.base();
    let range = |r: &Option<std::ops::Range<u32>>| {
        r.as_ref().map_or_else(
            || "-".to_string(),
            |r| format!("{:08x}..{:08x}", r.start, r.end),
        )
    };
    let functions: String = map
        .functions()
        .iter()
        .map(|f| {
            let fragments: Vec<String> = f
                .fragments
                .iter()
                .map(|r| format!("{:08x}..{:08x}", r.start, r.end))
                .collect();
            let alias_sources: Vec<&str> = f.aliases.iter().map(|(_, s)| s.label()).collect();
            let evidence: Vec<String> = f.evidence.iter().map(function_evidence_text).collect();
            let code = match f.code {
                FunctionCode::Native => "native",
                FunctionCode::Il => "il",
                other => panic!("a code kind the field digest does not name: {other:?}"),
            };
            format!(
                "{:08x} {} [{}] names [{}] source {} aliases [{}] evidence [{}] {code}\n",
                f.start,
                range(&f.extent),
                fragments.join(","),
                f.names_at(base).join("|"),
                f.source.label(),
                alias_sources.join("|"),
                evidence.join(", ")
            )
        })
        .collect();
    let data: String = map
        .data()
        .iter()
        .map(|d| {
            let kind = match d.kind {
                DataKind::VTable => "vtable",
                DataKind::Rtti => "rtti",
                DataKind::TypeDescriptor => "typedescriptor",
                DataKind::GuardTable => "guardtable",
                DataKind::IatSlot => "iatslot",
                DataKind::TlsDirectory => "tlsdirectory",
                DataKind::TlsCallbackArray => "tlscallbacks",
                DataKind::LoadConfig => "loadconfig",
                DataKind::ExportDirectory => "exportdirectory",
                DataKind::ExportedData => "exporteddata",
                other => panic!("a data kind the field digest does not name: {other:?}"),
            };
            format!(
                "{:08x} {} {} source {} {kind}\n",
                d.start,
                range(&d.extent),
                d.name,
                d.source.label()
            )
        })
        .collect();
    let diagnostics: String = map
        .diagnostics()
        .entries
        .iter()
        .map(|e| {
            format!(
                "{} {} {} | {}\n",
                e.code,
                e.severity.word(),
                e.subject,
                e.message
            )
        })
        .collect();
    format!(
        "{name}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
        sha256(bytes),
        sha256(functions.as_bytes()),
        sha256(data.as_bytes()),
        sha256(diagnostics.as_bytes()),
        map.functions().len(),
        map.data().len(),
        map.diagnostics().entries.len()
    )
}

/// One digest over a map's content, from its fields and not through its
/// fingerprint (task X86-REVIEWFIX, adversarial review Medium 4): the
/// [`fields_line`] digests (functions, data, diagnostics) and every
/// candidate's start and evidence, in the map's order. It does not move
/// with the fingerprint's DOMAIN, and leaves out the candidates' `reason`
/// (which FACTS 29 did not have), so one image's digest from a 2b477cdd
/// build and from a later one differ exactly when a field both have moved.
pub fn content_digest(map: &FunctionMap) -> String {
    let fields = fields_line("", &[], map);
    let candidates: String = map
        .candidates()
        .iter()
        .map(|c| {
            let evidence: Vec<String> = c.evidence.iter().map(evidence_text).collect();
            format!("{:08x} {}\n", c.start, evidence.join(", "))
        })
        .collect();
    sha256(format!("{fields}\n{candidates}").as_bytes())
}

/// One record line for `map`, built from `bytes`: the input, the file's
/// SHA-256, then SHA-256 over the sorted function starts and over the
/// sorted candidates (start and evidence, from its fields), then both
/// counts. The sets, not only their sizes: a candidate swapped for another
/// moves the digest.
pub fn line(name: &str, bytes: &[u8], map: &FunctionMap) -> String {
    let mut starts: Vec<u32> = map.functions().iter().map(|f| f.start).collect();
    starts.sort_unstable();
    let starts_text: String = starts.iter().map(|s| format!("{s:08x}\n")).collect();
    let mut candidates: Vec<String> = map
        .candidates()
        .iter()
        .map(|c| {
            let evidence: Vec<String> = c.evidence.iter().map(evidence_text).collect();
            format!("{:08x} {}\n", c.start, evidence.join(", "))
        })
        .collect();
    candidates.sort_unstable();
    format!(
        "{name}\t{}\t{}\t{}\t{}\t{}",
        sha256(bytes),
        sha256(starts_text.as_bytes()),
        sha256(candidates.concat().as_bytes()),
        starts.len(),
        candidates.len()
    )
}
