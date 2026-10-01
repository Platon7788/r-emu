//! The class-recovery replay (task CLASS-EVAL, plan P0): today's rdex on
//! the pinned witness binaries, scored against their committed truth, held
//! to the figures in `class_witness/replay.expected`.
//!
//! # What this holds, and why this way
//!
//! The witness (`class_witness/src/*.cpp`) is compiled by `cargo xtask
//! class-witness` with cl.exe in sixteen configurations; the truth of each is
//! read from its PDB and committed as text. The gate has no compiler and no
//! PDB, so the pinned binaries themselves are committed (under 200 KiB in
//! all, the brief's budget; held below) and replayed: every reader the
//! metrics use — `recover_types`, the function map's exported names, the
//! pointer tables' COM runs, the export table through `msvc_structured` —
//! runs on real compiler output in every gate run, and a change in what it
//! recovers moves a figure. A regression goes red here; so does an
//! improvement, which is re-recorded on purpose:
//!
//! ```text
//! cargo xtask class-eval --witness rdex/tests/class_witness --write-replay rdex/tests/class_witness/replay.expected
//! ```
//!
//! Each binary's SHA-256 is checked against `manifest.tsv` before its truth
//! is trusted: a binary replaced without its truth would be scored against
//! another build's facts. The witness needs no host: nothing here skips.

#[path = "class_witness/eval.rs"]
#[allow(dead_code)]
mod eval;

use eval::{SiteTypes, Truth, TypeMode, answers, render, score, score_resolve};
use rdex::pe_image::PeImage;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// The brief's budget for committed witness binaries.
const PINNED_BYTES_MAX: usize = 200 * 1024;

fn witness_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("class_witness")
}

/// The manifest's pinned lines: (config, sha256).
fn pinned() -> Vec<(String, String)> {
    let manifest = std::fs::read_to_string(witness_dir().join("manifest.tsv"))
        .expect("class_witness/manifest.tsv");
    manifest
        .lines()
        .filter(|l| l.starts_with("binary\t") && l.contains("\tpinned=1\t"))
        .map(|l| {
            let fields: Vec<&str> = l.split('\t').collect();
            let sha = fields
                .iter()
                .find_map(|f| f.strip_prefix("sha256="))
                .expect("a sha256 field");
            (fields[1].to_string(), sha.to_string())
        })
        .collect()
}

fn replay() -> String {
    let dir = witness_dir();
    let types = SiteTypes::parse(
        &std::fs::read_to_string(dir.join("site_types.csv")).expect("site_types.csv"),
    )
    .expect("site_types.csv parses");
    let mut out = String::new();
    for (config, sha) in pinned() {
        let bytes = std::fs::read(dir.join("bin").join(format!("{config}.bin")))
            .unwrap_or_else(|e| panic!("bin/{config}.bin: {e}"));
        let digest: String = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            digest, sha,
            "bin/{config}.bin is not the binary manifest.tsv names; its truth is about another build. Rebuild with `cargo xtask class-witness`"
        );
        let truth = Truth::parse(
            &std::fs::read_to_string(dir.join("truth").join(format!("{config}.tsv")))
                .unwrap_or_else(|e| panic!("truth/{config}.tsv: {e}")),
        )
        .unwrap_or_else(|e| panic!("truth/{config}.tsv: {e}"));
        let image = PeImage::load(&bytes).unwrap_or_else(|e| panic!("{config}: {e}"));
        let answers = answers(&image);
        assert!(
            answers.notes.is_empty(),
            "{config}: a reader refused the witness: {:?}",
            answers.notes
        );
        let mut scores = score(&truth, &answers, Some(&types));
        // Task P4: the query itself, given the truth's own static types —
        // the upper bound of the facade's measurement.
        scores.extend(score_resolve(&truth, &answers, TypeMode::Truth(&types)));
        out.push_str(&render(&config, &scores));
    }
    out
}

#[test]
fn the_pinned_witness_is_within_its_budget_and_holds_every_x86_nogr_build() {
    let pinned = pinned();
    let total: usize = pinned
        .iter()
        .map(|(config, _)| {
            std::fs::metadata(witness_dir().join("bin").join(format!("{config}.bin")))
                .map(|m| m.len() as usize)
                .unwrap_or_else(|e| panic!("bin/{config}.bin: {e}"))
        })
        .sum();
    assert!(
        total <= PINNED_BYTES_MAX,
        "the pinned witness binaries are {total} bytes, over the {PINNED_BYTES_MAX}-byte budget"
    );
    // The owner's targets are UE2 x86 modules built /GR-: every such build
    // of both programs is replayed.
    for program in ["witness", "exports"] {
        for opt in ["od", "o2"] {
            let config = format!("{program}-x86-nogr-{opt}");
            assert!(
                pinned.iter().any(|(c, _)| *c == config),
                "{config} is not pinned"
            );
        }
    }
}

#[test]
fn todays_class_recovery_on_the_pinned_witness_is_the_recorded_one() {
    let expected_path = witness_dir().join("replay.expected");
    let expected = std::fs::read_to_string(&expected_path).expect("class_witness/replay.expected");
    let expected: Vec<&str> = expected.lines().filter(|l| !l.starts_with('#')).collect();
    let actual = replay();
    let actual: Vec<&str> = actual.lines().collect();
    if actual != expected {
        let gone: Vec<&&str> = expected.iter().filter(|l| !actual.contains(l)).collect();
        let new: Vec<&&str> = actual.iter().filter(|l| !expected.contains(l)).collect();
        panic!(
            "class recovery on the pinned witness moved.\nrecorded, no longer measured ({}):\n  {}\nmeasured now, not recorded ({}):\n  {}\nA regression is fixed in rdex; an improvement is re-recorded with `cargo xtask class-eval --witness rdex/tests/class_witness --write-replay rdex/tests/class_witness/replay.expected`.",
            gone.len(),
            gone.iter()
                .map(|l| l.to_string())
                .collect::<Vec<_>>()
                .join("\n  "),
            new.len(),
            new.iter()
                .map(|l| l.to_string())
                .collect::<Vec<_>>()
                .join("\n  ")
        );
    }
}

/// The truth is the committed record of what the compiler did; it must
/// read back whole, and each pinned site found an indirect call except the
/// one the source says the compiler devirtualises (`final_area`, through a
/// `final` class).
#[test]
fn every_truth_file_reads_and_names_its_sites() {
    let dir = witness_dir();
    let mut read = 0;
    for entry in std::fs::read_dir(dir.join("truth")).expect("truth/") {
        let path = entry.expect("an entry").path();
        let text = std::fs::read_to_string(&path).expect("readable");
        let truth = Truth::parse(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert!(!truth.vtables.is_empty(), "{}: no vftable", path.display());
        assert!(!truth.sites.is_empty(), "{}: no site", path.display());
        for site in &truth.sites {
            assert_eq!(
                site.call.is_none(),
                site.id == "final_area",
                "{}: site {}",
                path.display(),
                site.id
            );
            assert!(
                !site.targets.is_empty(),
                "{}: site {}",
                path.display(),
                site.id
            );
        }
        read += 1;
    }
    assert_eq!(read, 16, "one truth file per configuration of the matrix");
}

/// Task P4's second input mode, VectRE's `site_types.csv`, read from a file
/// and scored — tested on the fixture that stands in for VectRE's file until
/// it writes one (`class_witness/site_types.vectre-fixture.csv`, whose
/// header says what each line exercises). The figures are what the fixture's
/// types allow on a `/GR` build: every site it leaves untyped counts,
/// unanswered; the union (`area`) is answered exactly; the type narrower than the
/// truth's (`perimeter`) loses a target and is not contained; the wrong type
/// (`kind`, typed `Left`, whose own vfptr has no slot 1) gets no answer; the
/// rest are exact.
#[test]
fn the_vectre_mode_reads_its_file_and_scores_what_it_types() {
    let dir = witness_dir();
    let fixture = SiteTypes::parse(
        &std::fs::read_to_string(dir.join("site_types.vectre-fixture.csv")).expect("the fixture"),
    )
    .expect("the fixture parses");
    let config = "witness-x64-gr-o2";
    let bytes = std::fs::read(dir.join("bin").join(format!("{config}.bin"))).expect("bin");
    let truth = Truth::parse(
        &std::fs::read_to_string(dir.join("truth").join(format!("{config}.tsv"))).expect("truth"),
    )
    .expect("truth parses");
    let image = PeImage::load(&bytes).expect("loads");
    let answers = answers(&image);
    let scores = score_resolve(&truth, &answers, TypeMode::Vectre(&fixture));
    let get = |metric: &str| scores[&(metric.to_string(), "resolve+vectre-type".to_string())];
    let sites = truth.sites.iter().filter(|s| s.call.is_some()).count();
    let typed = truth
        .sites
        .iter()
        .filter(|s| s.call.is_some() && !fixture.keys_of("witness", &s.id).is_empty())
        .count();
    assert_eq!(
        (sites, typed),
        (13, 9),
        "the fixture types 9 of the 13 sites with a call"
    );
    let contained = get("vcall-contained");
    assert_eq!(
        (contained.truth, contained.claims, contained.matched),
        (13, 8, 7),
        "untyped sites count unanswered; kind is not answered; perimeter loses a target"
    );
    let exact = get("vcall-exact");
    assert_eq!((exact.truth, exact.claims, exact.matched), (13, 8, 7));
    // The one typed site with no answer is `kind`, typed `Left`.
    let kind = truth.sites.iter().find(|s| s.id == "kind").expect("kind");
    let left = answers.index.as_ref().expect("an index").resolve(
        &rdex::virtual_calls::VirtualCallQuery::new(
            rdex::virtual_calls::Receiver::Class(rdex::virtual_calls::ClassKey::RttiName(
                ".?AULeft@cw@@".into(),
            )),
            rdex::virtual_calls::SlotRef::Primary {
                index: kind.slot.expect("a slot"),
            },
        ),
    );
    assert!(left.targets().is_empty(), "{left:?}");
    // Fix round 1, I2: the slot is past `Left`'s own run, so that answer is
    // open (it was `Closed` with no target), and the eight others closed.
    assert!(
        left.completeness.reasons().iter().any(|r| matches!(
            r,
            rdex::virtual_calls::OpenReason::SlotBeyondStaticType { .. }
        )),
        "{left:?}"
    );
    let closed = get("vcall-closed");
    assert_eq!((closed.truth, closed.claims, closed.matched), (13, 9, 8));
    // Fix round 1, I4: of those eight, `perimeter` (typed `Rect`, narrower
    // than the truth's `Shape`) misses Circle's inherited `Shape::perimeter`
    // and is closed: closed **relative to the type it was given**. The
    // metric is what shows a dataflow's too-narrow type.
    let wrong = get("vcall-closed-wrong");
    assert_eq!((wrong.truth, wrong.claims, wrong.matched), (13, 8, 1));
    // rdex's own static types: none exist, so nothing is answered, and the
    // denominator is still every site.
    let rdex = score_resolve(&truth, &answers, TypeMode::Rdex);
    let c = rdex[&(
        "vcall-contained".to_string(),
        "resolve+rdex-type".to_string(),
    )];
    assert_eq!((c.truth, c.claims, c.matched), (13, 0, 0));
}
