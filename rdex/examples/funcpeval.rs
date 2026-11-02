//! `cargo xtask funcpeval` — function-start precision and recall for `rdex`'s
//! function map, measured against a corpus whose ground truth came from PDBs
//! through Microsoft's DIA API.
//!
//! # What this measures, and what it does not
//!
//! The metric is **function start, per address**: for every start the map
//! reports, is that address a function start in the ground truth, and for
//! every ground-truth start, did the map report it. That is the metric
//! ByteWeight, Nucleus, FunProbe, x86-sok, FETCH and FuncPEval use. It is
//! **not** the *function boundary* metric (start and end must both match), not
//! XDA's per-byte classification over start-bytes and end-bytes, and not
//! instruction recovery. At least four incompatible metrics circulate in this
//! field under the name "function detection", so **no number this tool prints
//! may be compared with a headline F1 from a paper** — see the report beside
//! this file.
//!
//! **Coverage is not precision.** `rdex`'s host oracles print a "per mille"
//! coverage figure, which is the fraction of the PDB's functions the map has
//! at the right start. That is *recall*. This tool prints it under that name
//! and prints precision as a separate number, because the two answer different
//! questions and the per-mille figure has been read as if it were both.
//!
//! # Corpus layout
//!
//! A corpus root is a directory holding one or more datasets, each in the
//! shape the FuncPEval artifact publishes:
//!
//! ```text
//! <dataset>/binaries/<padding>/<arch>/<name>
//! <dataset>/ground-truth/<arch>/<name>
//! ```
//!
//! `<padding>` is `normal-padding` or `random-padding` — the second is the
//! same image with the inter-function padding replaced by random bytes, which
//! is the negative control from *Padding Matters* (CODASPY 2025): a detector
//! that learned the padding scores worse on it, a structural reader does not
//! move. `<arch>` is `x86` or `x86-64`. A ground-truth file is lines of
//! `<start-va> <end-va>` in hex, `end` exclusive, one line per contribution,
//! so a start may repeat.
//!
//! # The ground truth's load address is not the image's base
//!
//! Measured on the FuncPEval artifact: `chrome.dll`'s ground truth is written
//! at `0x140000000` for **both** architectures, while the x64 image's own
//! `ImageBase` is `0x180000000` and the x86 image's is `0x10000000`. The
//! Conti and ByteWeight ground truths happen to agree with their images. So
//! the base is **derived and then checked**, never assumed: the candidate is
//! the image's own base when the addresses fit inside the image at it, and the
//! lowest ground-truth address rounded down to 64 KiB otherwise; the chosen
//! base is accepted only when nearly every ground-truth start lands inside an
//! executable section, and the fraction that does is printed beside it. A base
//! that placed the corpus one section off would otherwise read as a recall
//! collapse rather than as the arithmetic mistake it is.
//!
//! # Usage
//!
//! ```text
//! cargo xtask funcpeval --corpus <dir> [--corpus <dir>]... [--only <substring>] [--crt-helpers]
//! ```
//!
//! `--crt-helpers` adds `rdex::crt_helpers`' leg L5 (task R22): each sample's
//! helpers, named and blind, placed against the ground truth's starts.
//! Its record is `rdex/tests/crt_helpers_funcpeval.recorded`.
//! `--x86-recall-s1 <new.jsonl>` additionally measures the experimental x86
//! descent and its alternatives. Promotion is off in the library. The output
//! file must not exist: a failed run cannot be hidden by appending a rerun.
//! `--x86-recall-s3 <new.jsonl>` measures X86-RECALL S3-L: the frozen
//! references, instrumentation guard and anchored-only route;
//! `--x86-s3-only <label>` runs one of them alone, or `none`, for a peak.
//! `--x86-library-equality <new.jsonl>` holds the library's x86 discovery to
//! a laboratory, address by address: S2's `S2-eh` by default, the frozen
//! `R-inh-sb-ehu` with `--mode s3`, and the X86-FINALLY revision's
//! `fin-tail` with `--mode fin`, the X86-H9 revision's `h9-pre` with
//! `--mode h9`, the X86-NOCF-D2 revision's `nocf-abdl`, the decision
//! oracle from X86-NOCF-D2 to X86-SHADOW-K, with `--mode nocf`, and the
//! X86-SHADOW-K revision's `nocf-k`, the decision oracle since, with
//! `--mode nocfk`.
//!
//! This is an off-line measurement like `cargo xtask coverage`, **not** a gate
//! step: it needs a corpus that is not in this repository and never will be.

#![allow(
    clippy::duplicate_mod,
    reason = "the independent oracle guard recompiles the hash-pinned helpers and fixtures"
)]

use rdex::function_map::{Evidence, FunctionMap};
use rdex::pe_image::PeImage;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

// GATE-UNRUN-TESTS: `lab.rs` is frozen (`lab_s3`'s byte-identity test pins
// it), and its test module sits mid-file; linted in test mode now.
#[cfg_attr(
    test,
    allow(
        clippy::items_after_test_module,
        reason = "the frozen S1 adapter, included unchanged"
    )
)]
#[path = "funcpeval/lab.rs"]
mod lab;
#[path = "funcpeval/library_compare.rs"]
mod library_compare;
// GATE-UNRUN-TESTS: the frozen tests (`x86_recall_tests.rs`) are linted in
// test mode now that this example runs them; the frozen files stay as they are.
#[cfg_attr(
    test,
    allow(
        clippy::single_element_loop,
        clippy::useless_vec,
        reason = "the frozen laboratory tests, included unchanged"
    )
)]
#[path = "funcpeval/x86_recall.rs"]
mod x86_recall;
#[cfg(rdex_x86_validation)]
#[allow(dead_code)]
mod x86_evidence_oracle {
    include!(concat!(env!("OUT_DIR"), "/x86_evidence_oracle.rs"));
}
// X86-FINALLY-PORT: the revision's instrumented copy, for `--mode fin`.
#[cfg(rdex_x86_validation)]
#[allow(dead_code, clippy::type_complexity)]
mod x86_fin_evidence_oracle {
    include!(concat!(env!("OUT_DIR"), "/x86_fin_evidence_oracle.rs"));
}
// X86-H9: the h9 revision's instrumented copy, for `--mode h9`.
#[cfg(rdex_x86_validation)]
#[allow(dead_code, clippy::type_complexity)]
mod x86_h9_evidence_oracle {
    include!(concat!(env!("OUT_DIR"), "/x86_h9_evidence_oracle.rs"));
}
// X86-NOCF-D2: the nocf revision's instrumented copy, for `--mode nocf`.
#[cfg(rdex_x86_validation)]
#[allow(dead_code, clippy::type_complexity, clippy::question_mark)]
mod x86_nocf_evidence_oracle {
    include!(concat!(env!("OUT_DIR"), "/x86_nocf_evidence_oracle.rs"));
}
// X86-SHADOW-K: the nocfk revision's instrumented copy, for `--mode nocfk`.
#[cfg(rdex_x86_validation)]
#[allow(dead_code, clippy::type_complexity, clippy::question_mark)]
mod x86_nocfk_evidence_oracle {
    include!(concat!(env!("OUT_DIR"), "/x86_nocfk_evidence_oracle.rs"));
}
// X86-RECALL S3-L: the frozen laboratory plus an instrumentation patch, kept in
// the frozen file's layout (rustfmt would move the patch's markers), and
// its adapter.
#[rustfmt::skip]
#[allow(dead_code, reason = "the patched copy keeps the frozen file's unused reporting fields")]
// GATE-UNRUN-TESTS: as for `x86_recall`, with the frozen S3 tests.
#[cfg_attr(
    test,
    allow(
        clippy::single_element_loop,
        clippy::useless_vec,
        clippy::int_plus_one,
        reason = "the frozen laboratory tests, included unchanged"
    )
)]
#[path = "funcpeval/x86_recall_s3.rs"]
mod x86_recall_s3;
#[path = "funcpeval/lab_s3.rs"]
mod lab_s3;
// X86-FINALLY: the laboratory revision (a new file beside the frozen one) and
// its adapter.
#[rustfmt::skip]
#[allow(
    dead_code,
    clippy::type_complexity,
    reason = "the revision keeps the frozen file's unused reporting fields and its fin: tuples"
)]
// GATE-UNRUN-TESTS: as for `x86_recall`, the frozen tests linted in test mode.
#[cfg_attr(
    test,
    allow(
        clippy::single_element_loop,
        clippy::useless_vec,
        reason = "the frozen laboratory tests, included unchanged"
    )
)]
#[path = "funcpeval/x86_recall_fin.rs"]
mod x86_recall_fin;
// X86-H9: the laboratory revision that reads dispatch tables before the first
// round (a new file beside `x86_recall_fin.rs`); the decision oracle since.
#[rustfmt::skip]
#[allow(
    dead_code,
    clippy::type_complexity,
    reason = "the revision keeps the frozen file's unused reporting fields and its fin: tuples"
)]
// GATE-UNRUN-TESTS: as for `x86_recall`, the frozen tests linted in test mode.
#[cfg_attr(
    test,
    allow(
        clippy::single_element_loop,
        clippy::useless_vec,
        reason = "the frozen laboratory tests, included unchanged"
    )
)]
#[path = "funcpeval/x86_recall_h9.rs"]
mod x86_recall_h9;
// X86-NOCF-D2: the laboratory revision for images without a Guard CF table
// (a new file beside `x86_recall_h9.rs`); the decision oracle since.
#[rustfmt::skip]
#[allow(
    dead_code,
    clippy::type_complexity,
    clippy::question_mark,
    reason = "the revision keeps the frozen file's unused reporting fields and its fin: tuples, and is frozen as measured"
)]
// GATE-UNRUN-TESTS: as for `x86_recall`, the frozen tests linted in test mode.
#[cfg_attr(
    test,
    allow(
        clippy::single_element_loop,
        clippy::useless_vec,
        reason = "the frozen laboratory tests, included unchanged"
    )
)]
#[path = "funcpeval/x86_recall_nocf.rs"]
mod x86_recall_nocf;
// X86-SHADOW-K: the laboratory revision whose table cache is keyed by
// (table, cap) (a new file beside `x86_recall_nocf.rs`); the decision oracle
// since.
#[rustfmt::skip]
#[allow(
    dead_code,
    clippy::type_complexity,
    clippy::question_mark,
    reason = "the revision keeps the frozen file's unused reporting fields and its fin: tuples, and is frozen as measured"
)]
// GATE-UNRUN-TESTS: as for `x86_recall`, the frozen tests linted in test mode.
#[cfg_attr(
    test,
    allow(
        clippy::single_element_loop,
        clippy::useless_vec,
        reason = "the frozen laboratory tests, included unchanged"
    )
)]
#[path = "funcpeval/x86_recall_nocfk.rs"]
mod x86_recall_nocfk;
#[path = "funcpeval/lab_fin.rs"]
mod lab_fin;

/// `--x86-fin <new.jsonl>`: the X86-FINALLY laboratory rows (see `lab_fin`).
static FIN: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// How much of the ground truth must land inside an executable section before
/// the derived load address is believed. Below it the sample is reported as a
/// failure rather than as a recall of nearly zero.
const MIN_TRUTH_IN_CODE: f64 = 0.99;

/// One image and the ground truth that belongs to it.
struct Sample {
    dataset: String,
    padding: String,
    arch: String,
    name: String,
    binary: PathBuf,
    truth: PathBuf,
}

impl Sample {
    fn label(&self) -> String {
        format!(
            "{}/{}/{}/{}",
            self.dataset, self.padding, self.arch, self.name
        )
    }
}

/// The ground truth of one image, as RVAs at the base it was written at.
struct Truth {
    /// The load address the ground truth's virtual addresses are at.
    base: u64,
    /// Every distinct function start, sorted.
    starts: Vec<u32>,
    /// Every distinct `[start, end)` range, sorted by start and merged, for
    /// deciding whether a false start is *inside* a known function.
    ranges: Vec<(u32, u32)>,
    /// Lines read.
    lines: usize,
    /// Lines whose address is not an RVA of this image at that base.
    off_image: usize,
    /// Starts that land inside an executable section.
    in_code: usize,
}

impl Truth {
    fn contains(&self, rva: u32) -> bool {
        match self.ranges.binary_search_by(|r| r.0.cmp(&rva)) {
            Ok(_) => true,
            Err(0) => false,
            Err(i) => {
                let (start, end) = self.ranges[i - 1];
                rva >= start && rva < end
            }
        }
    }
}

/// What one evidence kind did on one image.
#[derive(Default, Clone, Copy)]
struct KindStat {
    /// Starts carrying this kind.
    starts: u64,
    /// Of those, ground-truth function starts.
    hits: u64,
    /// Of those, false starts inside a ground-truth function.
    inside: u64,
    /// Of those, false starts outside every ground-truth range.
    outside: u64,
    /// Starts whose *only* evidence is this kind.
    sole: u64,
    /// Of those, ground-truth function starts.
    sole_hits: u64,
}

/// The whole measurement of one image.
#[derive(Default, Clone)]
struct Measured {
    gt: u64,
    reported: u64,
    tp: u64,
    fp_inside: u64,
    fp_outside: u64,
    fn_missed: u64,
    /// Missed starts the map places inside another function it reports —
    /// the leaf-after-leaf and joined-fragment blind spots.
    missed_inside_reported: u64,
    /// Missed starts the map offers as a candidate.
    missed_offered: u64,
    /// Missed starts no source named at all.
    missed_unseen: u64,
    candidates: u64,
    reasons: BTreeMap<String, u64>,
    proven: u64,
    inferred: u64,
    discovery: BTreeSet<(String, u32)>,
    candidate_hits: u64,
    candidate_inside: u64,
    promoted_tp: u64,
    promoted_reported: u64,
    kinds: BTreeMap<String, KindStat>,
}

impl Measured {
    fn add(&mut self, other: &Measured) {
        self.gt += other.gt;
        self.reported += other.reported;
        self.tp += other.tp;
        self.fp_inside += other.fp_inside;
        self.fp_outside += other.fp_outside;
        self.fn_missed += other.fn_missed;
        self.missed_inside_reported += other.missed_inside_reported;
        self.missed_offered += other.missed_offered;
        self.missed_unseen += other.missed_unseen;
        self.candidates += other.candidates;
        self.proven += other.proven;
        self.inferred += other.inferred;
        for (reason, count) in &other.reasons {
            *self.reasons.entry(reason.clone()).or_default() += count;
        }
        self.discovery.extend(other.discovery.iter().cloned());
        self.candidate_hits += other.candidate_hits;
        self.candidate_inside += other.candidate_inside;
        self.promoted_tp += other.promoted_tp;
        self.promoted_reported += other.promoted_reported;
        for (kind, stat) in &other.kinds {
            let slot = self.kinds.entry(kind.clone()).or_default();
            slot.starts += stat.starts;
            slot.hits += stat.hits;
            slot.inside += stat.inside;
            slot.outside += stat.outside;
            slot.sole += stat.sole;
            slot.sole_hits += stat.sole_hits;
        }
    }

    fn precision(&self) -> f64 {
        ratio(self.tp, self.reported)
    }

    fn recall(&self) -> f64 {
        ratio(self.tp, self.gt)
    }

    fn f1(&self) -> f64 {
        let (p, r) = (self.precision(), self.recall());
        if p + r == 0.0 {
            0.0
        } else {
            2.0 * p * r / (p + r)
        }
    }

    fn per_mille(&self) -> u64 {
        if self.gt == 0 {
            return 0;
        }
        self.tp * 1000 / self.gt
    }
}

fn ratio(num: u64, den: u64) -> f64 {
    if den == 0 {
        0.0
    } else {
        num as f64 / den as f64
    }
}

/// The evidence kind's name, as the report prints it. `Evidence` is
/// `#[non_exhaustive]`, so a kind added later lands under `other` rather than
/// failing to compile — and prints, so it cannot vanish silently.
fn kind_of(evidence: &Evidence) -> String {
    match evidence {
        Evidence::Pdata { .. } => ".pdata primary".to_string(),
        Evidence::Fragment { .. } => ".pdata fragment".to_string(),
        Evidence::Seed(kind) => format!("seed: {}", kind.label()),
        Evidence::DirectCall { .. } => "direct call".to_string(),
        Evidence::DelayLoadStub { .. } => "delay-load stub".to_string(),
        Evidence::RelocatedPointer { .. } => "relocated pointer".to_string(),
        Evidence::CodeImmediate { .. } => "code immediate".to_string(),
        Evidence::JumpThunkTarget { .. } => "jump thunk target".to_string(),
        Evidence::VtableSlot { .. } => "RTTI vtable slot".to_string(),
        Evidence::ImportThunk { .. } => "import thunk".to_string(),
        Evidence::MethodDef { .. } => "MethodDef row".to_string(),
        other => format!("other ({other:?})"),
    }
}

/// Every `<start> <end>` pair of a ground-truth file, as written — virtual
/// addresses at whatever load address the corpus used.
fn read_pairs(path: &Path) -> std::io::Result<(Vec<(u64, u64)>, usize)> {
    let text = std::fs::read_to_string(path)?;
    let mut pairs = Vec::new();
    let mut lines = 0usize;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        lines += 1;
        let mut fields = line.split_whitespace();
        let (Some(a), Some(b)) = (fields.next(), fields.next()) else {
            continue;
        };
        let (Ok(start), Ok(end)) = (
            u64::from_str_radix(a.trim_start_matches("0x"), 16),
            u64::from_str_radix(b.trim_start_matches("0x"), 16),
        ) else {
            continue;
        };
        pairs.push((start, end));
    }
    Ok((pairs, lines))
}

/// How many of `pairs`' starts are RVAs of `image` when it is read at `base`.
fn fits_at(pairs: &[(u64, u64)], base: u64, size: u64) -> usize {
    pairs
        .iter()
        .filter(|(start, _)| *start >= base && *start - base < size)
        .count()
}

fn read_truth(path: &Path, image: &PeImage) -> std::io::Result<Truth> {
    let (pairs, lines) = read_pairs(path)?;
    let size = image.size_of_image();
    let lowest = pairs.iter().map(|(start, _)| *start).min().unwrap_or(0);
    // The image's own base first: when the corpus wrote its ground truth at
    // the preferred base, that is the answer and no rounding is involved.
    // Otherwise the lowest address rounded down to 64 KiB, which is the
    // alignment every PE load address has and which puts the first section at
    // its own RVA.
    let derived = lowest & !0xFFFF;
    let base = if fits_at(&pairs, image.base(), size) >= fits_at(&pairs, derived, size) {
        image.base()
    } else {
        derived
    };

    let mut starts: BTreeSet<u32> = BTreeSet::new();
    let mut ranges: BTreeSet<(u32, u32)> = BTreeSet::new();
    let mut off_image = 0usize;
    for (start, end) in pairs {
        let (Some(start), Some(end)) = (start.checked_sub(base), end.checked_sub(base)) else {
            off_image += 1;
            continue;
        };
        let (Ok(start), Ok(end)) = (u32::try_from(start), u32::try_from(end)) else {
            off_image += 1;
            continue;
        };
        if u64::from(start) >= size {
            off_image += 1;
            continue;
        }
        starts.insert(start);
        if end > start {
            ranges.insert((start, end));
        }
    }
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        match merged.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    let starts: Vec<u32> = starts.into_iter().collect();
    let in_code = starts.iter().filter(|rva| image.is_code_rva(**rva)).count();
    Ok(Truth {
        base,
        starts,
        ranges: merged,
        lines,
        off_image,
        in_code,
    })
}

/// Where an address lies against the ground truth: at a function start,
/// inside a function, or outside every function.
fn placed(truth: &Truth, rva: u32) -> usize {
    if truth.starts.binary_search(&rva).is_ok() {
        0
    } else if truth.contains(rva) {
        1
    } else {
        2
    }
}

/// `--crt-helpers` (task R22, leg L5): `rdex::crt_helpers` on the image and
/// its map, the image's names on and off, each in-image body placed against
/// the ground truth. The corpus's ground truth holds addresses, not names,
/// so this is a start-agreement leg, not a by-name one: an answered body
/// that is no function start is a wrong answer, but a role is not checked.
fn crt_helpers_leg(image: &PeImage, map: &FunctionMap, truth: &Truth) -> String {
    use rdex::crt_helpers::{CrtHelperOptions, HelperBody, crt_helpers};
    let parsed = rdex::parsed_image::ParsedImage::new(image);
    let mut lines = Vec::new();
    for (pass, options) in [
        ("named", CrtHelperOptions::new()),
        ("blind", CrtHelperOptions::new().ignore_image_names(true)),
    ] {
        let began = Instant::now();
        let Ok(got) = crt_helpers(&parsed, map, &options) else {
            lines.push(format!("crt_helpers {pass}: cancelled without a probe"));
            continue;
        };
        let took = began.elapsed();
        let mut at = [0usize; 3];
        let mut imported = 0usize;
        let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
        let mut off_start: Vec<String> = Vec::new();
        for helper in &got.helpers {
            *kinds
                .entry(format!("{:?}/{:?}", helper.kind, helper.identity.tier))
                .or_default() += 1;
            match &helper.body {
                HelperBody::InImage { rva, .. } => {
                    let where_ = placed(truth, *rva);
                    at[where_] += 1;
                    if where_ != 0 {
                        off_start.push(format!("{:?} at 0x{rva:x}", helper.kind));
                    }
                }
                HelperBody::Imported { .. } => imported += 1,
                _ => {}
            }
        }
        let mut cand = [0usize; 3];
        for candidate in &got.candidates {
            cand[placed(truth, candidate.rva)] += 1;
        }
        lines.push(format!(
            "crt_helpers {pass}: {} in-image helpers ({} at a ground-truth start, {} inside a function, {} outside), {imported} imported; {} candidates ({}/{}/{}); partial {}; {:.1} ms; {kinds:?}{}",
            at.iter().sum::<usize>(),
            at[0],
            at[1],
            at[2],
            got.candidates.len(),
            cand[0],
            cand[1],
            cand[2],
            got.partial.len(),
            took.as_secs_f64() * 1e3,
            if off_start.is_empty() {
                String::new()
            } else {
                format!("; not at a start: {off_start:?}")
            }
        ));
    }
    lines.join("\n   ")
}

fn measure(
    sample: &Sample,
    crt: bool,
    s1: Option<&Path>,
    diagnostic: bool,
    library: Option<(&Path, bool, library_compare::Mode)>,
    without_x86: bool,
    s3: Option<(&Path, Option<&str>)>,
) -> Result<(Measured, String), String> {
    let bytes = std::fs::read(&sample.binary).map_err(|e| format!("{}: {e}", sample.label()))?;
    let image = PeImage::load(&bytes)
        .map_err(|e| format!("{}: the loader refused it: {e}", sample.label()))?;
    let began = Instant::now();
    // The library rows read the x86 discovery trace, which a build keeps
    // only when asked; an ordinary run (and its timing) builds none.
    // `--without-x86-discovery` builds FACTS 29's x86 map. The S3 rows
    // read the trace's pre-discovery seeds.
    let fin = FIN.get();
    let map = if library.is_some() || without_x86 || s3.is_some() || fin.is_some() {
        let mut options = rdex::function_map::FunctionMapOptions::new();
        if library.is_some() || s3.is_some() || fin.is_some() {
            options = options.with_x86_discovery_trace();
        }
        if without_x86 {
            options = options.without_x86_discovery();
        }
        FunctionMap::of_with_type_recovery_with(&image, &options)
            .map_err(|e| format!("{}: {e}", sample.label()))?
    } else {
        FunctionMap::of_with_type_recovery(&image)
    };
    let build = began.elapsed();
    let truth = read_truth(&sample.truth, &image).map_err(|e| {
        format!(
            "{}: {} is unreadable: {e}",
            sample.label(),
            sample.truth.display()
        )
    })?;
    if truth.starts.is_empty() {
        return Err(format!(
            "{}: not one ground-truth address is an RVA of this image at base 0x{:x} ({} lines read) — nothing was compared",
            sample.label(),
            truth.base,
            truth.lines
        ));
    }
    let in_code = truth.in_code as f64 / truth.starts.len() as f64;
    if in_code < MIN_TRUTH_IN_CODE {
        return Err(format!(
            "{}: only {} of {} ground-truth starts land inside an executable section at base 0x{:x} ({:.4}, floor {MIN_TRUTH_IN_CODE}) — the load address is wrong, and a wrong base reads as a recall collapse",
            sample.label(),
            truth.in_code,
            truth.starts.len(),
            truth.base,
            in_code
        ));
    }

    let truth_set: BTreeSet<u32> = truth.starts.iter().copied().collect();
    let mut m = Measured {
        gt: truth.starts.len() as u64,
        ..Measured::default()
    };

    let mut reported: BTreeSet<u32> = BTreeSet::new();
    for function in map.functions() {
        reported.insert(function.start);
        if function.tier() == rdex::evidence::Tier::Proven {
            m.proven += 1;
        } else {
            m.inferred += 1;
        }
        if function.evidence.iter().all(|e| {
            matches!(
                e,
                Evidence::DirectCall { .. } | Evidence::RelocatedPointer { .. }
            )
        }) {
            m.discovery.insert((
                format!("{}/{}/{}", sample.dataset, sample.arch, sample.name),
                function.start,
            ));
        }
        m.reported += 1;
        let hit = truth_set.contains(&function.start);
        let inside = !hit && truth.contains(function.start);
        if hit {
            m.tp += 1;
        } else if inside {
            m.fp_inside += 1;
        } else {
            m.fp_outside += 1;
        }
        let kinds: BTreeSet<String> = function.evidence.iter().map(kind_of).collect();
        let only = if kinds.len() == 1 {
            kinds.iter().next().cloned()
        } else {
            None
        };
        for kind in &kinds {
            let stat = m.kinds.entry(kind.clone()).or_default();
            stat.starts += 1;
            if hit {
                stat.hits += 1;
            } else if inside {
                stat.inside += 1;
            } else {
                stat.outside += 1;
            }
            if only.as_deref() == Some(kind.as_str()) {
                stat.sole += 1;
                if hit {
                    stat.sole_hits += 1;
                }
            }
        }
    }
    m.fn_missed = m.gt - m.tp;

    let mut promoted = reported.clone();
    let mut offered: BTreeSet<u32> = BTreeSet::new();
    for candidate in map.candidates() {
        m.candidates += 1;
        let name = format!("{:?}", candidate.reason);
        *m.reasons
            .entry(name.split([' ', '{']).next().unwrap_or(&name).to_owned())
            .or_default() += 1;
        if truth_set.contains(&candidate.start) {
            m.candidate_hits += 1;
        } else if truth.contains(candidate.start) {
            m.candidate_inside += 1;
        }
        offered.insert(candidate.start);
        promoted.insert(candidate.start);
    }
    m.promoted_reported = promoted.len() as u64;
    m.promoted_tp = promoted
        .iter()
        .filter(|rva| truth_set.contains(rva))
        .count() as u64;

    // Where the missed starts went. A miss the map placed inside another
    // function it does report is a different defect from one nothing named:
    // the first is a boundary the tables do not draw (a leaf function after a
    // leaf function has no `.pdata` entry of its own, and a joined chained
    // fragment is deliberately not a start), the second is a function no
    // evidence kind reached at all.
    for start in &truth.starts {
        if reported.contains(start) {
            continue;
        }
        if offered.contains(start) {
            m.missed_offered += 1;
        } else if map.function_containing(*start).is_some() {
            m.missed_inside_reported += 1;
        } else {
            m.missed_unseen += 1;
        }
    }

    let note = format!(
        "{} bytes, {}, ImageBase 0x{:x}, ground truth at 0x{:x}{}\n   ground truth {} starts from {} lines ({} off-image), {} merged ranges, {} of the starts ({:.4}) inside an executable section; map built in {:.1}s",
        bytes.len(),
        if map.is_64_bit() { "PE32+" } else { "PE32" },
        map.base(),
        truth.base,
        if truth.base == map.base() {
            String::new()
        } else {
            " (the corpus wrote it at a different load address)".to_string()
        },
        truth.starts.len(),
        truth.lines,
        truth.off_image,
        truth.ranges.len(),
        truth.in_code,
        in_code,
        build.as_secs_f64()
    );
    let note = if crt {
        format!("{note}\n   {}", crt_helpers_leg(&image, &map, &truth))
    } else {
        note
    };
    if let Some(path) = s1 {
        let seeds = library_compare::seed_map(&map).map_err(|e| format!("seed map: {e:#}"))?;
        lab::measure(path, sample, &image, &seeds, &truth, diagnostic)
            .map_err(|e| format!("S1: {e:#}"))?;
    }
    if let Some(path) = fin {
        let seeds = library_compare::seed_map(&map).map_err(|e| format!("seed map: {e:#}"))?;
        drop(map);
        lab_fin::measure(path, sample, &image, &seeds, &truth)
            .map_err(|e| format!("FIN: {e:#}"))?;
        return Ok((m, note));
    }
    if let Some((path, only)) = s3 {
        let seeds = library_compare::seed_map(&map).map_err(|e| format!("seed map: {e:#}"))?;
        drop(map);
        lab_s3::measure(path, sample, &image, &seeds, &truth, only)
            .map_err(|e| format!("S3: {e:#}"))?;
        return Ok((m, note));
    }
    if let Some((path, compare, mode)) = library {
        library_compare::measure(path, compare, mode, sample, &image, &map, &truth)
            .map_err(|e| format!("library: {e:#}"))?;
    }
    Ok((m, note))
}

fn print_measured(m: &Measured, indent: &str) {
    println!(
        "{indent}tiers: {} proven, {} inferred",
        m.proven, m.inferred
    );
    for (reason, count) in &m.reasons {
        println!("{indent}candidates {reason}: {count}");
    }
    println!(
        "{indent}ground truth starts {gt}, reported starts {rep}",
        gt = m.gt,
        rep = m.reported
    );
    println!(
        "{indent}{:<10}{:.5}  ({} true / {} reported)",
        "precision",
        m.precision(),
        m.tp,
        m.reported
    );
    // The label is padded by a width specifier rather than by spaces inside
    // the literal: `xtask`'s `no_string_literal_carries_indentation_baked_into
    // _the_middle_of_it` refuses a run of three spaces in a message, and it is
    // right to — a reader cannot tell deliberate alignment from a rejoined
    // backslash continuation.
    println!(
        "{indent}{:<10}{:.5}  ({} found / {} ground truth) = coverage {} per mille, which is recall and not precision",
        "recall",
        m.recall(),
        m.tp,
        m.gt,
        m.per_mille()
    );
    println!("{indent}{:<10}{:.5}", "F1", m.f1());
    println!(
        "{indent}false starts {} = {} inside a ground-truth function + {} outside every ground-truth range",
        m.fp_inside + m.fp_outside,
        m.fp_inside,
        m.fp_outside
    );
    println!(
        "{indent}missed {} ground-truth starts = {} inside a function the map does report + {} offered as a candidate + {} no source named",
        m.fn_missed, m.missed_inside_reported, m.missed_offered, m.missed_unseen
    );
    println!(
        "{indent}{:<38} {:>10} {:>10} {:>10} {:>10} {:>9} {:>9}",
        "evidence kind", "starts", "in GT", "precision", "recall", "sole", "sole GT"
    );
    for (kind, stat) in &m.kinds {
        println!(
            "{indent}{:<38} {:>10} {:>10} {:>10.5} {:>10.5} {:>9} {:>9}",
            kind,
            stat.starts,
            stat.hits,
            ratio(stat.hits, stat.starts),
            ratio(stat.hits, m.gt),
            stat.sole,
            stat.sole_hits
        );
    }
    println!(
        "{indent}candidates {} (never counted as starts): {} are ground-truth starts (tier precision {:.5}), {} land inside a ground-truth function",
        m.candidates,
        m.candidate_hits,
        ratio(m.candidate_hits, m.candidates),
        m.candidate_inside
    );
    if m.candidates > 0 {
        let p = ratio(m.promoted_tp, m.promoted_reported);
        let r = ratio(m.promoted_tp, m.gt);
        println!(
            "{indent}if candidates were promoted to starts: precision {p:.5}, recall {r:.5} (starts {} -> {})",
            m.reported, m.promoted_reported
        );
    }
}

fn datasets(root: &Path, found: &mut Vec<PathBuf>) {
    if root.join("binaries").is_dir() && root.join("ground-truth").is_dir() {
        found.push(root.to_path_buf());
        return;
    }
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    let mut children: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    children.sort();
    for child in children {
        datasets(&child, found);
    }
}

fn samples_of(dataset: &Path) -> Vec<Sample> {
    let name = dataset
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| dataset.display().to_string());
    let mut samples = Vec::new();
    let Ok(paddings) = std::fs::read_dir(dataset.join("binaries")) else {
        return samples;
    };
    let mut paddings: Vec<PathBuf> = paddings
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    paddings.sort();
    for padding in paddings {
        let padding_name = padding.file_name().unwrap_or_default().to_string_lossy();
        let Ok(arches) = std::fs::read_dir(&padding) else {
            continue;
        };
        let mut arches: Vec<PathBuf> = arches
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        arches.sort();
        for arch in arches {
            let arch_name = arch.file_name().unwrap_or_default().to_string_lossy();
            let Ok(binaries) = std::fs::read_dir(&arch) else {
                continue;
            };
            let mut binaries: Vec<PathBuf> = binaries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_file())
                .collect();
            binaries.sort();
            for binary in binaries {
                let file = binary.file_name().unwrap_or_default().to_string_lossy();
                let truth = dataset
                    .join("ground-truth")
                    .join(arch_name.as_ref())
                    .join(file.as_ref());
                if !truth.is_file() {
                    eprintln!("no ground truth for {}, skipped", binary.display());
                    continue;
                }
                samples.push(Sample {
                    dataset: name.clone(),
                    padding: padding_name.to_string(),
                    arch: arch_name.to_string(),
                    name: file.to_string(),
                    binary: binary.clone(),
                    truth,
                });
            }
        }
    }
    samples
}

fn usage() -> ! {
    eprintln!(
        "usage: cargo xtask funcpeval --corpus <dir> [--corpus <dir>]... [--only <substring>] [--quiet] [--crt-helpers] [--x86-recall-s1 <new.jsonl>] [--x86-recall-diagnostic] [--x86-library-equality <new.jsonl> [--mode s3|fin|h9|nocf|nocfk] | --library-jsonl <new.jsonl>] [--without-x86-discovery] [--x86-recall-s3 <new.jsonl> [--x86-s3-only <label>]]"
    );
    eprintln!();
    eprintln!("Each <dir> is searched for datasets shaped");
    eprintln!("  <dataset>/binaries/<padding>/<arch>/<name>");
    eprintln!("  <dataset>/ground-truth/<arch>/<name>");
    eprintln!(
        "This is an off-line measurement, not a gate step. See rdex/tests/funcpeval.recorded."
    );
    std::process::exit(2)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut only: Option<String> = None;
    let mut quiet = false;
    let mut crt = false;
    let mut s1 = None;
    let mut diagnostic = false;
    let mut library: Option<(PathBuf, bool)> = None;
    let mut mode = library_compare::Mode::S2;
    let mut without_x86 = false;
    let mut s3: Option<PathBuf> = None;
    let mut s3_only: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--corpus" => {
                i += 1;
                let Some(value) = args.get(i) else { usage() };
                roots.push(PathBuf::from(value));
            }
            "--only" => {
                i += 1;
                let Some(value) = args.get(i) else { usage() };
                only = Some(value.clone());
            }
            "--mode" => {
                i += 1;
                let Some(value) = args.get(i) else { usage() };
                mode = match value.as_str() {
                    "s3" => library_compare::Mode::S3,
                    "fin" => library_compare::Mode::Fin,
                    "h9" => library_compare::Mode::H9,
                    "nocf" => library_compare::Mode::Nocf,
                    "nocfk" => library_compare::Mode::Nocfk,
                    _ => usage(),
                };
            }
            "--quiet" => quiet = true,
            "--crt-helpers" => crt = true,
            "--x86-recall-diagnostic" => diagnostic = true,
            "--without-x86-discovery" => without_x86 = true,
            "--x86-library-equality" | "--library-jsonl" => {
                let compare = args[i] == "--x86-library-equality";
                i += 1;
                let Some(value) = args.get(i) else { usage() };
                library = Some((PathBuf::from(value), compare));
            }
            "--x86-fin" => {
                i += 1;
                let Some(value) = args.get(i) else { usage() };
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(value)
                    .unwrap_or_else(|e| {
                        eprintln!("FIN output {value}: {e}");
                        std::process::exit(2)
                    });
                FIN.set(PathBuf::from(value)).expect("one --x86-fin");
            }
            "--x86-recall-s3" => {
                i += 1;
                let Some(value) = args.get(i) else { usage() };
                s3 = Some(PathBuf::from(value));
            }
            "--x86-s3-only" => {
                i += 1;
                let Some(value) = args.get(i) else { usage() };
                if !lab_s3::labels().contains(&value.as_str()) {
                    eprintln!("--x86-s3-only takes one of {:?}", lab_s3::labels());
                    std::process::exit(2);
                }
                s3_only = Some(value.clone());
            }
            "--x86-recall-s1" => {
                i += 1;
                let Some(value) = args.get(i) else { usage() };
                s1 = Some(PathBuf::from(value));
            }
            _ => usage(),
        }
        i += 1;
    }
    if mode != library_compare::Mode::S2 && !library.as_ref().is_some_and(|(_, compare)| *compare) {
        usage();
    }
    if roots.is_empty() {
        usage();
    }
    if without_x86 && library.as_ref().is_some_and(|(_, compare)| *compare) {
        eprintln!("--without-x86-discovery has no x86 discovery to compare with the laboratory");
        std::process::exit(2);
    }
    if diagnostic && (s1.is_none() || only.as_deref() != Some("chrome.dll")) {
        eprintln!("diagnostic requires --x86-recall-s1 and --only chrome.dll");
        std::process::exit(2);
    }
    if let Some((path, _)) = &library {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .unwrap_or_else(|e| {
                eprintln!("library output {}: {e}", path.display());
                std::process::exit(2)
            });
    }
    if s3.is_some() && (s1.is_some() || library.is_some() || without_x86) {
        eprintln!(
            "--x86-recall-s3 runs alone: not with --x86-recall-s1, a library comparison or --without-x86-discovery"
        );
        std::process::exit(2);
    }
    if s3_only.is_some() && s3.is_none() {
        eprintln!("--x86-s3-only requires --x86-recall-s3");
        std::process::exit(2);
    }
    if let Some(path) = &s3 {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .unwrap_or_else(|e| {
                eprintln!("S3 output {}: {e}", path.display());
                std::process::exit(2)
            });
    }
    if let Some(path) = &s1 {
        // Refuse accidental append to an earlier experiment.
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .unwrap_or_else(|e| {
                eprintln!("S1 output {}: {e}", path.display());
                std::process::exit(2)
            });
    }

    let mut found: Vec<PathBuf> = Vec::new();
    for root in &roots {
        datasets(root, &mut found);
    }
    let mut samples: Vec<Sample> = found.iter().flat_map(|d| samples_of(d)).collect();
    if let Some(filter) = &only {
        samples.retain(|s| s.label().contains(filter.as_str()));
    }
    if diagnostic {
        samples.retain(|s| s.dataset == "chromium" && s.arch == "x86" && s.name == "chrome.dll");
    }
    if samples.is_empty() {
        eprintln!(
            "no sample found under {roots:?} — nothing was measured, which is not the same as a green result"
        );
        std::process::exit(1);
    }

    println!("# rdex function-start precision and recall");
    println!("#");
    println!("# metric: function start, per address. Not the boundary metric, not a per-byte");
    println!("# metric, not instruction recovery. No cross-paper comparison is claimed.");
    println!("# coverage (per mille) is recall under another name; precision is separate.");
    println!("#");
    println!("# {} sample(s) under {:?}", samples.len(), roots);
    println!();

    let mut by_group: BTreeMap<String, Measured> = BTreeMap::new();
    let mut failures: Vec<String> = Vec::new();
    for sample in &samples {
        match measure(
            sample,
            crt,
            s1.as_deref(),
            diagnostic,
            library
                .as_ref()
                .map(|(path, compare)| (path.as_path(), *compare, mode)),
            without_x86,
            s3.as_deref().map(|path| (path, s3_only.as_deref())),
        ) {
            Ok((m, note)) => {
                println!("== {}", sample.label());
                println!("   {note}");
                if !quiet {
                    print_measured(&m, "   ");
                }
                println!();
                let group = format!("{}/{}/{}", sample.dataset, sample.padding, sample.arch);
                by_group.entry(group).or_default().add(&m);
            }
            Err(why) => {
                println!("== {} MEASUREMENT FAILED", sample.label());
                println!("   {why}");
                println!();
                failures.push(why);
                if s3.is_some() || mode != library_compare::Mode::S2 || FIN.get().is_some() {
                    std::process::exit(1);
                }
            }
        }
    }

    println!("# ---------------------------------------------------------------------------");
    println!("# totals per dataset / padding / architecture");
    println!();
    for (group, m) in &by_group {
        println!("== {group}");
        print_measured(m, "   ");
        println!();
    }

    println!("# ---------------------------------------------------------------------------");
    println!("# totals per padding / architecture, across every dataset measured in this run");
    println!();
    let mut pooled: BTreeMap<String, Measured> = BTreeMap::new();
    for (group, m) in &by_group {
        let parts: Vec<&str> = group.split('/').collect();
        if parts.len() == 3 {
            pooled
                .entry(format!("{}/{}", parts[1], parts[2]))
                .or_default()
                .add(m);
        }
    }
    for (group, m) in &pooled {
        println!("== all datasets / {group}");
        print_measured(m, "   ");
        println!();
    }

    println!("# ---------------------------------------------------------------------------");
    println!("# the padding negative control (Padding Matters, CODASPY 2025)");
    println!("#");
    println!("# The same images with the inter-function padding replaced by random bytes.");
    println!("# A detector that learned the padding collapses here (the paper measures the");
    println!("# 2015 RNN 78.79 -> 6.05 on x86, XDA 86.98 -> 11.50 on x64, Nucleus 97.16 ->");
    println!("# 32.99 on x86); a reader of the image's own structures should not move.");
    println!();
    println!(
        "{:<34} {:>10} {:>10} {:>10} {:>10} {:>9} {:>9} {:>10}",
        "dataset / arch",
        "P normal",
        "P random",
        "R normal",
        "R random",
        "cand N",
        "cand R",
        "disc diff"
    );
    let mut pairs: BTreeSet<(String, String)> = BTreeSet::new();
    for group in by_group.keys() {
        let parts: Vec<&str> = group.split('/').collect();
        if parts.len() == 3 {
            pairs.insert((parts[0].to_string(), parts[2].to_string()));
        }
    }
    for (dataset, arch) in &pairs {
        let normal = by_group.get(&format!("{dataset}/normal-padding/{arch}"));
        let random = by_group.get(&format!("{dataset}/random-padding/{arch}"));
        let (Some(normal), Some(random)) = (normal, random) else {
            println!(
                "{:<34} (only one padding variant measured)",
                format!("{dataset} {arch}")
            );
            continue;
        };
        println!(
            "{:<34} {:>10.5} {:>10.5} {:>10.5} {:>10.5} {:>9} {:>9} {:>10}",
            format!("{dataset} {arch}"),
            normal.precision(),
            random.precision(),
            normal.recall(),
            random.recall(),
            normal.candidates,
            random.candidates,
            normal
                .discovery
                .symmetric_difference(&random.discovery)
                .count()
        );
        let moved =
            normal.tp != random.tp || normal.reported != random.reported || normal.gt != random.gt;
        println!(
            "{:<34} starts {}: normal {}/{} true/reported, random {}/{}",
            "",
            if moved { "MOVED" } else { "identical" },
            normal.tp,
            normal.reported,
            random.tp,
            random.reported
        );
    }
    println!();

    if !failures.is_empty() {
        println!("# {} sample(s) could not be measured:", failures.len());
        for why in &failures {
            println!("#   {why}");
        }
        std::process::exit(1);
    }
}
