//! Task X86-RECALL C1b part 3: the inputs of the opt-out's set test and the
//! digests it compares, shared by the test (`x86_optout_sets.rs`) and the
//! generator that recorded them at FACTS 29 (`x86_optout_record.rs`). Std,
//! `sha2`, `PeImage::load`, `FunctionMap::functions`/`candidates` and the
//! `Evidence` variants only, which both revisions have, so this file
//! compiles at 2b477cdd unchanged.

use std::path::{Path, PathBuf};

use rdex::function_map::{Evidence, FunctionMap};
use sha2::{Digest as _, Sha256};

/// The record, beside this file.
pub const RECORD: &str = "tests/x86_optout.recorded";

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
