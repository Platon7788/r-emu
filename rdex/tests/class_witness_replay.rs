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
        read += 1;
        // Task K3a's globals witness marks no call site; its data truth is
        // held by the next test.
        if truth.program() == "globals" {
            continue;
        }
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
    }
    assert_eq!(read, 32, "one truth file per configuration of the matrix");
}

/// Task K3a: every globals truth carries the data records of each kind the
/// witness was written to hold, and the data metric scores it RED — every
/// in-scope figure has truth and no claim, because rdex builds no data map
/// yet. When K3b's map lands, this test is where its first claims show:
/// the assertion on `claims` is the one to replace with the floors.
#[test]
fn the_globals_data_truth_is_whole_and_scores_red_with_no_map() {
    let dir = witness_dir();
    let mut read = 0;
    for entry in std::fs::read_dir(dir.join("truth")).expect("truth/") {
        let path = entry.expect("an entry").path();
        let text = std::fs::read_to_string(&path).expect("readable");
        let truth = Truth::parse(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        if truth.program() != "globals" {
            assert!(
                !truth.data.present,
                "{}: data records outside the globals witness",
                path.display()
            );
            continue;
        }
        read += 1;
        let data = &truth.data;
        assert!(data.present, "{}: no data record", path.display());
        let own_named = |name: &str| {
            data.gdata
                .iter()
                .any(|d| d.name == name && d.own == Some(true))
        };
        for name in [
            "gw::g_inline",
            "gw::g_out_of_line",
            "gw::g_multi",
            "gw::g_vderived",
            "gw::g_base_array",
            "gw::g_plain",
            "gw::g_counter_int",
            "gw::g_counter_short",
            "gw::g_counter_char",
            "gw::g_fn_table",
            "gw::g_fn_table_rw",
            "gw::g_decoy_bracket",
            "gw::g_constinit_poly",
            "gw::t_dynamic",
        ] {
            assert!(own_named(name), "{}: no `{name}`", path.display());
        }
        // The CRT tables the witness fills, and both its TLS callbacks.
        for group in ['c', 'i', 'l', 'd', 'p', 't'] {
            assert!(
                data.crt.contains_key(&group),
                "{}: no `__x{group}` table",
                path.display()
            );
        }
        assert!(data.tls.len() >= 2, "{}: {:?}", path.display(), data.tls);
        // Six destructors and the explicit registration.
        let destructors = data.atexits.iter().filter(|a| a.2 == "destructor").count();
        let explicit = data.atexits.iter().filter(|a| a.2 == "explicit").count();
        assert_eq!((destructors, explicit), (6, 1), "{}", path.display());
        assert!(
            data.inits.iter().all(|(_, global)| global.is_some()),
            "{}: an initializer whose global is at no address",
            path.display()
        );
        let scores = eval::score_data(&truth, &eval::DataAnswers::default());
        for kind in [
            "global",
            "global-class",
            "global-class-array",
            "pointer-table",
            "pointer",
            "import-slot",
            "crt-table",
            "tls-callbacks",
            "vtable",
            "structure",
        ] {
            let c = scores
                .get(&(format!("data-{kind}"), "proven".to_string()))
                .unwrap_or_else(|| panic!("{}: no `data-{kind}` row", path.display()));
            assert!(c.truth > 0, "{}: data-{kind}", path.display());
        }
        for ((metric, tier), c) in &scores {
            assert_eq!(
                (c.claims, c.matched),
                (0, 0),
                "{}: {metric} {tier} has claims with no data map",
                path.display()
            );
        }
    }
    assert_eq!(read, 16, "x64, x86 x /GR, /GR- x /Od, /O2 x /MD, /MT");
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

/// Task K3f: the string metric's scope. A literal the image references is
/// in the truth `data-string` scores; one it does not is counted in the
/// bucket outside the scope, and only there. With no image read
/// (`string_reach: None`), every literal is in scope.
#[test]
fn the_string_scope_keeps_the_referenced_literals_and_counts_the_rest_apart() {
    let truth = Truth::parse(
        "binary\tglobals-scope\tmachine=x64\tptr=8\nstring\t00002000\t??_C@_03A@abc@\tencoding=narrow\tbytes=4\nstring\t00002010\t??_C@_03B@def@\tencoding=narrow\tbytes=4\nstring\t00002020\t??_C@_03C@ghi@\tencoding=narrow\tbytes=4\n",
    )
    .expect("the truth parses");
    let mut answers = eval::DataAnswers {
        string_reach: Some([0x2000, 0x2020].into_iter().collect()),
        ..eval::DataAnswers::default()
    };
    answers
        .items
        .insert(("inferred".to_string(), "string".to_string(), 0x2000));
    let scores = eval::score_data(&truth, &answers);
    let string = scores[&("data-string".to_string(), "inferred".to_string())];
    assert_eq!((string.truth, string.claims, string.matched), (2, 1, 1));
    let outside = scores[&(eval::STRING_OUTSIDE_SCOPE.to_string(), "scope".to_string())];
    assert_eq!(outside.truth, 1);
    let all_in = eval::score_data(
        &truth,
        &eval::DataAnswers {
            string_reach: None,
            ..answers.clone()
        },
    );
    assert_eq!(
        all_in[&("data-string".to_string(), "inferred".to_string())].truth,
        3
    );
    assert!(!all_in.contains_key(&(eval::STRING_OUTSIDE_SCOPE.to_string(), "scope".to_string())));
}

/// Task K3c, part 1: a claim leaves precision for the "outside the truth's
/// reach" bucket only on a positive rule and the truth's silence (or its
/// own spelling) at the claim's start, and never because it went unmatched.
#[test]
fn claims_outside_the_truths_reach_are_counted_apart_and_only_on_a_rule() {
    use eval::{DataAnswers, Reach, reach_metric, score_data};
    let truth = Truth::parse(concat!(
        "binary\tt\tmachine=x64\tptr=8\n",
        "gdata\t00001000\t\tscope=local\tsection=.text\tsize=0\tkind=global\tclass=-\tcount=-\twidth=0\town=0\ttype=...\n",
        "gdata\t00002000\tg_table\tscope=global\tsection=.rdata\tsize=16\tkind=global\tclass=-\tcount=2\twidth=8\town=1\ttype=int[4]\n",
        "gdata\t00005000\t__security_cookie\tscope=global\tsection=.data\tsize=64\tkind=global-class\tclass=<unnamed-tag>@@\tcount=-\twidth=-\town=0\ttype=<unnamed-tag>\n",
        "gdata\t00005100\tg_other\tscope=global\tsection=.data\tsize=8\tkind=global\tclass=-\tcount=-\twidth=8\town=1\ttype=int\n",
        "imp\t00003000\t__imp_Sleep\n",
    ))
    .expect("the truth parses");
    let p = |kind: &str, start: u32| ("proven".to_string(), kind.to_string(), start);
    let mut answers = DataAnswers::default();
    for (kind, start) in [
        // A jump table at the compiler's nameless label, and one where the
        // truth states a typed global: the second is judged, and wrong.
        ("pointer-table", 0x1000),
        ("pointer-table", 0x2000),
        // The IAT container and its first slot at the same start; a debug
        // payload no record names.
        ("structure", 0x3000),
        ("import-slot", 0x3000),
        ("structure", 0x4000),
        // The cookie the PDB spells as an aggregate; a header global where
        // the truth types a scalar of its own.
        ("global", 0x5000),
        ("global", 0x5100),
        // A claim no rule covers: unmatched, judged, wrong.
        ("structure", 0x6000),
    ] {
        answers.items.insert(p(kind, start));
    }
    answers
        .reach
        .insert(p("pointer-table", 0x1000), Reach::JumpTable);
    answers
        .reach
        .insert(p("pointer-table", 0x2000), Reach::JumpTable);
    answers
        .reach
        .insert(p("structure", 0x3000), Reach::HeaderDirectory);
    answers
        .nested
        .insert(("proven".to_string(), 0x3000, "import-slot".to_string()));
    answers
        .reach
        .insert(p("structure", 0x4000), Reach::HeaderDirectory);
    answers
        .reach
        .insert(p("global", 0x5000), Reach::SecurityCookie);
    answers
        .reach
        .insert(p("global", 0x5100), Reach::SecurityCookie);
    let scores = score_data(&truth, &answers);
    let row = |metric: &str| {
        scores
            .get(&(metric.to_string(), "proven".to_string()))
            .map(|c| (c.claims, c.matched))
    };
    assert_eq!(
        row(&reach_metric("pointer-table", Reach::JumpTable)),
        Some((1, 0))
    );
    assert_eq!(
        row("data-pointer-table"),
        Some((1, 0)),
        "the typed global's start is judged"
    );
    assert_eq!(
        row(&reach_metric("structure", Reach::HeaderDirectory)),
        Some((2, 0))
    );
    assert_eq!(
        row("data-structure"),
        Some((1, 0)),
        "no rule, no bucket: judged and wrong"
    );
    assert_eq!(row("data-import-slot"), Some((1, 1)));
    assert_eq!(
        row(&reach_metric("global", Reach::SecurityCookie)),
        Some((1, 0))
    );
    assert_eq!(
        row("data-global"),
        Some((1, 1)),
        "the scalar cookie is judged"
    );
}

/// Task K3e: the map is scored by level. A top-level item is judged by its
/// start against the truth's items of its kind; a child by containment in
/// a truth item at a place its type allows (a field's offset where the PDB
/// lays the class out, a pointer only at a pointer-wide one; an element's
/// start in an array); widths are judged as the access width the eval
/// measures, not the declared type. No bucket excuses an unmatched claim.
#[test]
fn the_data_map_is_scored_by_level_and_children_by_containment() {
    use eval::{DataAnswers, score_data};
    use std::collections::BTreeMap;
    let truth = Truth::parse(concat!(
        "binary\tt\tmachine=x64\tptr=8\n",
        "class\tFoo@@\tname=Foo\tsize=24\n",
        "vfptr\tFoo@@\tcount=1\n",
        "vtable\t00003000\t??_7Foo@@6B@\tclass=Foo@@\trtti=1\tslots=1\n",
        "field\tFoo@@\ta\toffset=8\twidth=4\ttype=int\n",
        "field\tFoo@@\tp\toffset=16\twidth=8\ttype=int*\n",
        "gdata\t00005000\tg_foo\tscope=global\tsection=.data\tsize=24\tkind=global-class\tclass=Foo@@\tcount=-\twidth=-\town=1\ttype=Foo\n",
        "gdata\t00005100\tg_ints\tscope=global\tsection=.data\tsize=16\tkind=global\tclass=-\tcount=4\twidth=4\town=1\ttype=int[4]\n",
        "gdata\t00005200\tg_ptr\tscope=global\tsection=.data\tsize=8\tkind=pointer\tclass=-\tcount=-\twidth=8\town=1\ttype=void*\n",
        "init\t00001000\t00005000\tglobal=g_foo\tname=init\n",
    ))
    .expect("the truth parses");
    let tier = || "inferred".to_string();
    let proven = || "proven".to_string();
    let mut answers = DataAnswers::default();
    answers
        .items
        .insert((tier(), "global-class".to_string(), 0x5000));
    answers
        .items
        .insert((proven(), "pointer".to_string(), 0x5200));
    // A top-level pointer inside a truth item, not at an item's start: wrong.
    answers
        .items
        .insert((proven(), "pointer".to_string(), 0x5108));
    for (kind, start, end) in [
        // The vfptr, and the pointer field: right.
        ("pointer", 0x5000, 0x5008),
        ("pointer", 0x5010, 0x5018),
        // A pointer where the int field lies: wrong.
        ("pointer", 0x5008, 0x5010),
        // In no truth item: wrong.
        ("pointer", 0x5300, 0x5308),
    ] {
        answers
            .children
            .insert((proven(), kind.to_string(), start, end));
    }
    // An accessed field at `a` (right), one off a field's offset (wrong),
    // an element of the int array (right).
    for (start, end, width) in [
        (0x5008, 0x500C, 4),
        (0x500C, 0x5010, 4),
        (0x5104, 0x5108, 4),
    ] {
        answers.child_widths.insert((proven(), start, end, width));
    }
    answers
        .classes
        .insert((tier(), 0x5000, "Foo@@".to_string()));
    answers.s1.insert((tier(), 0x5000));
    // The eval's own access widths: g_ptr read as 8, the array's element as
    // 4, `a` as 4.
    answers.access = Some(BTreeMap::from([
        (0x5200, 8),
        (0x5104, 4),
        (0x5008, 4),
        (0x500C, 4),
    ]));
    answers.widths.insert((proven(), 0x5200, 8));
    let scores = score_data(&truth, &answers);
    let row = |metric: &str, tier: &str| {
        scores
            .get(&(metric.to_string(), tier.to_string()))
            .map(|c| (c.truth, c.claims, c.matched))
    };
    assert_eq!(row("data-pointer", "proven"), Some((1, 2, 1)));
    assert_eq!(row("data-pointer-child", "proven"), Some((0, 4, 2)));
    assert_eq!(row("data-pointer-recall", "proven"), Some((1, 0, 1)));
    assert_eq!(row("data-global-class", "inferred"), Some((1, 1, 1)));
    assert_eq!(row("data-width-child", "proven"), Some((0, 3, 2)));
    // The truth of `data-width` is the typed globals the code accesses.
    assert_eq!(row("data-width", "proven"), Some((1, 1, 1)));
    assert_eq!(row("data-s1-class", "inferred"), Some((1, 1, 1)));
    assert!(
        scores
            .keys()
            .all(|(metric, _)| !metric.starts_with("reach ")),
        "no bucket: {scores:?}"
    );
}
