//! The class-recovery replay (task CLASS-EVAL, plan P0): today's rdex on
//! the pinned witness binaries, scored against their committed truth, held
//! to the figures in `class_witness/replay.expected`.
//!
//! # What this holds, and why this way
//!
//! The witness (`class_witness/src/*.cpp`) is compiled by `cargo xtask
//! class-witness` with cl.exe in sixteen configurations; the truth of each is
//! read from its PDB and committed as text. The gate has no compiler and no
//! PDB, so the pinned binaries themselves are committed (204.5 KiB in all at
//! most since task K3h pinned one `globals` build; held below) and
//! replayed: every reader the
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
//!
//! Task K3h: the pinned `globals` build's data metrics are held by floors
//! (`<label>\tfloor\t<metric>\t<tier>\t…` lines, [`eval::floors`]) rather
//! than by their exact figures: per item kind, tier and level, precision
//! 100% on the proven and inferred tiers and at least the measured value
//! on the candidate tier; recall at least the measured value; each
//! unjudged and out-of-reach row at most its measured claims. A fall below
//! any floor is red; an improvement passes, and re-recording raises the
//! floors to it.
//!
//! Task K3h, the stripped witness: the pinned `globals` build is also
//! transformed here, at test time, into each variant of
//! `class_witness/strip.rs` (no debug directory, no relocations, no RTTI
//! names, all three; no binary more is committed), each scored against the
//! build's own truth and held by its own floors (`<config>~<variant>`
//! lines). Every removed source must produce its diagnostic.

#[path = "class_witness/eval.rs"]
#[allow(dead_code)]
mod eval;
#[path = "class_witness/strip.rs"]
#[allow(dead_code)]
mod strip;

use eval::{SiteTypes, Truth, TypeMode, answers, render, score, score_resolve};
use rdex::pe_image::PeImage;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// The budget for committed witness binaries: the brief's 200 KiB (204,800
/// bytes) until 2026-10-09, when the nine class-witness binaries held
/// 196,608 of it. Raised that day (task K3h) by the smallest amount that
/// pins one `globals` build, so the gate replays the data map's metric and
/// holds its floors: the smallest of the sixteen, `globals-x86-nogr-o2-md`
/// at 12,800 bytes, making 209,408 (204.5 KiB). Any further binary needs a
/// new reason here.
const PINNED_BYTES_MAX: usize = 209_408;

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

/// Each pinned binary's label, whether its truth carries the data records,
/// and its scores.
fn replay() -> Vec<(String, bool, eval::Scores)> {
    let dir = witness_dir();
    let types = SiteTypes::parse(
        &std::fs::read_to_string(dir.join("site_types.csv")).expect("site_types.csv"),
    )
    .expect("site_types.csv parses");
    let mut out = Vec::new();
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
        // Task K3h: the stripped witness, derived from the pinned build
        // here (no binary more is committed), each variant scored on the
        // data metric against the build's own truth.
        let variants: Vec<(String, eval::Scores)> = if truth.data.present {
            stripped_variants(&bytes, &image)
                .into_iter()
                .map(|(variant, answers)| {
                    (
                        strip::variant_label(&config, variant),
                        eval::score_data(&truth, &answers.data),
                    )
                })
                .collect()
        } else {
            Vec::new()
        };
        out.push((config, truth.data.present, scores));
        out.extend(variants.into_iter().map(|(label, s)| (label, true, s)));
    }
    out
}

/// Every stripped variant of `bytes` (the full build `image`) with the data
/// map's answers on it, in the original's terms ([`eval::variant_answers`]).
fn stripped_variants(bytes: &[u8], image: &PeImage) -> Vec<(strip::Variant, eval::Answers)> {
    strip::VARIANTS
        .into_iter()
        .map(|variant| {
            let stripped =
                strip::strip(bytes, variant).unwrap_or_else(|e| panic!("{}: {e}", variant.key()));
            let variant_image =
                PeImage::load(&stripped.bytes).unwrap_or_else(|e| panic!("{}: {e}", variant.key()));
            let answers = eval::variant_answers(image, &variant_image, &stripped.renamed);
            (variant, answers)
        })
        .collect()
}

/// The pinned `globals` build: its label, bytes and truth.
fn pinned_globals() -> (String, Vec<u8>, Truth) {
    let dir = witness_dir();
    let (config, _) = pinned()
        .into_iter()
        .find(|(c, _)| c.starts_with("globals-"))
        .expect("a pinned globals build");
    let bytes = std::fs::read(dir.join("bin").join(format!("{config}.bin"))).expect("bin");
    let truth = Truth::parse(
        &std::fs::read_to_string(dir.join("truth").join(format!("{config}.tsv"))).expect("truth"),
    )
    .expect("truth parses");
    (config, bytes, truth)
}

/// The replay's text held exactly: each binary's rendered scores, without
/// the data metrics of a binary with a data truth, which floors hold. A
/// stripped variant (`<config>~<variant>`) is held by floors only.
fn exact_text(replayed: &[(String, bool, eval::Scores)]) -> String {
    let mut out = String::new();
    for (config, has_data, scores) in replayed {
        if config.contains('~') {
            continue;
        }
        if *has_data {
            out.push_str(&render(config, &eval::exact_scores(scores)));
        } else {
            out.push_str(&render(config, scores));
        }
    }
    out
}

/// Every floor of `expected` (the replay file's lines) the replayed data
/// metrics fall below (task K3h); a floor line naming a binary with no
/// data truth is red too.
fn floor_failures(replayed: &[(String, bool, eval::Scores)], expected: &[&str]) -> Vec<String> {
    let mut red = Vec::new();
    for line in expected {
        let mut fields = line.split('\t');
        if let (Some(label), Some("floor")) = (fields.next(), fields.next())
            && !replayed.iter().any(|(c, d, _)| c == label && *d)
        {
            red.push(format!(
                "a floor on `{label}`, which is not a pinned binary with a data truth: {line}"
            ));
        }
    }
    for (config, has_data, scores) in replayed {
        if !*has_data {
            continue;
        }
        match eval::parse_floors(config, expected) {
            Ok(held) => red.extend(eval::check_floors(config, scores, &held)),
            Err(e) => red.push(e),
        }
    }
    red
}

/// Task K3h, the stripped witness: every source a variant removes produces
/// its diagnostic on the pinned `globals` build — `PE0245` with no debug
/// directory (no POGO), `PE0260` with the relocations stripped — and the
/// full build issues neither, so it is the variant that caused it. Each
/// transformation removed something real and moved no byte.
#[test]
fn every_removed_source_produces_its_diagnostic_on_the_pinned_globals_build() {
    use rdex::diagnostics::{POGO_ABSENT, RELOCATIONS_STRIPPED};
    let (config, bytes, _) = pinned_globals();
    let image = PeImage::load(&bytes).expect("loads");
    let full = answers(&image);
    for code in [POGO_ABSENT, RELOCATIONS_STRIPPED] {
        assert!(
            !full.data.codes.contains(code),
            "{config}: the full build issues {code}: {:?}",
            full.data.codes
        );
    }
    for (variant, answers) in stripped_variants(&bytes, &image) {
        let expected = eval::expected_codes(variant.removes_debug(), variant.removes_relocations());
        assert_eq!(
            expected.is_empty(),
            variant == strip::Variant::NoRttiNames,
            "every variant but the names' removes a source with a code"
        );
        for code in expected {
            assert!(
                answers.data.codes.contains(code),
                "{}: {code} is not issued: {:?}",
                strip::variant_label(&config, variant),
                answers.data.codes
            );
        }
        let stripped = strip::strip(&bytes, variant).expect("strips");
        assert_eq!(stripped.bytes.len(), bytes.len(), "nothing moves");
        let stripped_image = PeImage::load(&stripped.bytes).expect("loads");
        if variant.removes_debug() {
            assert!(stripped.debug_entries > 0, "{variant:?}");
            assert!(
                rdex::pe_debug::read_pe_debug_directory(&stripped_image)
                    .unwrap_or_default()
                    .is_empty(),
                "{variant:?}: a debug entry is left"
            );
        }
        if variant.removes_relocations() {
            assert!(stripped.relocation_bytes > 0, "{variant:?}");
            assert!(stripped_image.relocations_are_stripped());
            assert!(!stripped_image.is_relocatable());
        } else {
            assert!(stripped_image.is_relocatable(), "{variant:?}");
        }
    }
}

/// Task K3h: the transformations are deterministic (the same bytes in, the
/// same bytes out), and a neutral descriptor name keeps the length, the
/// `.?A` prefix with its kind and the `@@`, and is distinct per name.
#[test]
fn the_stripped_variants_are_deterministic_and_keep_every_byte_in_place() {
    let (config, bytes, _) = pinned_globals();
    for variant in strip::VARIANTS {
        let once = strip::strip(&bytes, variant).expect("strips");
        let twice = strip::strip(&bytes, variant).expect("strips");
        assert_eq!(once, twice, "{variant:?}");
        // The pinned build is /GR-: it holds no type descriptor, so its
        // `nonames` variant is the build itself (the replay holds it all
        // the same); the RTTI build below has descriptors to rename.
        if variant == strip::Variant::NoRttiNames {
            assert_eq!(once.descriptors, 0, "{config} is built /GR-");
            assert_eq!(once.bytes, bytes);
        } else {
            assert_ne!(once.bytes, bytes, "{variant:?} changed nothing");
        }
    }
    // The witness with RTTI: its descriptors renamed, one name each.
    let dir = witness_dir();
    let rtti = std::fs::read(dir.join("bin").join("witness-x86-gr-o2.bin")).expect("bin");
    let renamed = strip::strip(&rtti, strip::Variant::NoRttiNames).expect("strips");
    assert!(renamed.descriptors > 0 && !renamed.renamed.is_empty());
    let mut neutral = std::collections::BTreeSet::new();
    for (original, name) in &renamed.renamed {
        assert_eq!(original.len(), name.len(), "{original} -> {name}");
        assert_eq!(original[..4], name[..4], "{original} -> {name}");
        assert!(name.ends_with("@@") && name.is_ascii(), "{name}");
        assert!(neutral.insert(name.clone()), "{name} given twice");
        assert!(
            !renamed
                .bytes
                .windows(original.len())
                .any(|w| w == original.as_bytes()),
            "{original} is still in the image"
        );
    }
    // The recovered classes are the same in number, under the new names.
    let before = rdex::rtti::recover_types(&PeImage::load(&rtti).expect("loads"), None)
        .expect("types")
        .classes
        .len();
    let after = rdex::rtti::recover_types(&PeImage::load(&renamed.bytes).expect("loads"), None)
        .expect("types")
        .classes
        .len();
    assert_eq!(before, after);
}

/// Task K3h: every stripped variant of the pinned `globals` build is held
/// by floors in `replay.expected`, as the build itself is.
#[test]
fn every_stripped_variant_of_the_pinned_globals_build_has_floors() {
    let (config, _, _) = pinned_globals();
    let expected = std::fs::read_to_string(witness_dir().join("replay.expected"))
        .expect("class_witness/replay.expected");
    for variant in strip::VARIANTS {
        let label = strip::variant_label(&config, variant);
        let prefix = format!("{label}\tfloor\t");
        assert!(
            expected.lines().any(|l| l.starts_with(&prefix)),
            "replay.expected holds no floor for {label}"
        );
    }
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
    // Task K3h: one `globals` build, so the gate replays the data map's
    // metric and holds its floors.
    assert!(
        pinned.iter().any(|(c, _)| c.starts_with("globals-")),
        "no globals build is pinned: the data map's floors are not replayed"
    );
}

#[test]
fn todays_class_recovery_on_the_pinned_witness_is_the_recorded_one() {
    let expected_path = witness_dir().join("replay.expected");
    let expected = std::fs::read_to_string(&expected_path).expect("class_witness/replay.expected");
    let all: Vec<&str> = expected.lines().filter(|l| !l.starts_with('#')).collect();
    let is_floor = |l: &&str| l.split('\t').nth(1) == Some("floor");
    let expected: Vec<&str> = all.iter().copied().filter(|l| !is_floor(l)).collect();
    let replayed = replay();
    // Task K3h: the data metrics of the pinned globals build are held by
    // floors, not by their exact figures.
    let red = floor_failures(&replayed, &all);
    assert!(
        red.is_empty(),
        "the data map on the pinned globals witness fell below its floors in replay.expected:\n  {}\nA regression is fixed in rdex; an improvement is re-recorded with `cargo xtask class-eval --witness rdex/tests/class_witness --write-replay rdex/tests/class_witness/replay.expected`, which raises the floors to it.",
        red.join("\n  ")
    );
    assert!(
        all.iter().any(is_floor),
        "replay.expected holds no floor: the pinned globals build's data metrics are not held"
    );
    let actual = exact_text(&replayed);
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

/// Task K3h: the floors written from measured scores hold those scores and
/// read back as written; a wrong claim at the proven tier, a lower recall,
/// a lower candidate precision, one more unjudged claim, and claims in an
/// unjudged row with no ceiling line each turn the check red, and an
/// improvement does not.
#[test]
fn the_data_floors_hold_the_measured_figures_and_go_red_on_a_regression() {
    use eval::{Count, Scores, Unjudged, check_floors, floor_lines, floors, parse_floors};
    let count = |truth, claims, matched, recalled| Count {
        truth,
        claims,
        matched,
        recalled,
    };
    let key = |m: &str, t: &str| (m.to_string(), t.to_string());
    let unjudged = eval::unjudged_metric("pointer", Unjudged::LayoutUnknown);
    let mut measured = Scores::new();
    measured.insert(key("data-pointer", "proven"), count(8, 12, 12, Some(3)));
    measured.insert(
        key("data-pointer-table", "candidate"),
        count(8, 3, 2, Some(2)),
    );
    measured.insert(key("data-width", "proven"), count(21, 27, 24, Some(20)));
    measured.insert(key(&unjudged, "proven"), count(0, 1, 0, None));
    let text = floor_lines("g", &measured);
    let lines: Vec<&str> = text.lines().collect();
    assert!(
        lines.contains(&"g\tfloor\tdata-pointer\tproven\tprecision=100\trecall>=3/8"),
        "{text}"
    );
    assert!(
        lines.contains(&"g\tfloor\tdata-pointer-table\tcandidate\tprecision>=2/3\trecall>=2/8")
    );
    assert!(lines.contains(&"g\tfloor\tdata-width\tproven\tprecision>=24/27\trecall>=20/21"));
    assert!(lines.contains(&format!("g\tfloor\t{unjudged}\tproven\tclaims<=1").as_str()));
    // A strict tier is held at 100% even where nothing was claimed.
    assert!(lines.contains(&"g\tfloor\tdata-rtti-child\tinferred\tprecision=100"));
    let held = parse_floors("g", &lines).expect("the floors read back");
    assert_eq!(held.len(), floors(&measured).len());
    assert!(check_floors("g", &measured, &held).is_empty());

    let red_with = |k: (String, String), c: Count| {
        let mut s = measured.clone();
        s.insert(k, c);
        check_floors("g", &s, &held)
    };
    for (k, c, what) in [
        (
            key("data-pointer", "proven"),
            count(8, 13, 12, Some(3)),
            "a wrong proven pointer",
        ),
        (
            key("data-pointer", "proven"),
            count(8, 12, 12, Some(2)),
            "a pointer fewer found",
        ),
        (
            key("data-pointer-table", "candidate"),
            count(8, 4, 2, Some(2)),
            "lower candidate precision",
        ),
        (
            key(&unjudged, "proven"),
            count(0, 2, 0, None),
            "one more unjudged claim",
        ),
        (
            key("unjudged string", "inferred"),
            count(0, 1, 0, None),
            "claims under no ceiling",
        ),
        (
            key("data-rtti-child", "inferred"),
            count(0, 1, 0, None),
            "a wrong claim on an empty strict row",
        ),
    ] {
        let red = red_with(k.clone(), c);
        assert_eq!(red.len(), 1, "{what}: {red:?}");
        assert!(red[0].contains(&k.0), "{what}: {red:?}");
    }
    for (k, c) in [
        (key("data-pointer", "proven"), count(8, 14, 14, Some(5))),
        (
            key("data-pointer-table", "candidate"),
            count(8, 2, 2, Some(3)),
        ),
        (key(&unjudged, "proven"), count(0, 0, 0, None)),
    ] {
        assert!(red_with(k, c).is_empty(), "an improvement is not red");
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
        // Task K3e-R1: the CRT's own registration, derived from the PDB and
        // the call site in `pre_c_initialization`: `atexit(_RTC_Terminate)`.
        let crt = data.atexits.iter().filter(|a| a.2 == "crt").count();
        assert_eq!(crt, 1, "{}: the CRT's own atexit rows", path.display());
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

/// Task K3h: MSVC stores identical string tails once, so `"__ptr64" + 2` is
/// a string the code hands on with no `??_C@` record of its own. A claim at
/// a suffix of a literal is right when it ends at the literal's terminator,
/// the code takes its start's address, and the encoding matches; it is
/// wrong when nothing takes it, when it stops short of the terminator, or
/// when its encoding is not the literal's.
#[test]
fn a_tail_merged_suffix_the_code_takes_is_a_right_string() {
    let truth = Truth::parse(
        "binary\tglobals-tails\tmachine=x86\tptr=4\nstring\t00002000\t??_C@_07A@__ptr64@\tencoding=narrow\tbytes=8\nstring\t00002010\t??_C@_1M@B@?$AAw?$AAi?$AAd?$AAe@\tencoding=wide\tbytes=10\n",
    )
    .expect("the truth parses");
    let judged = |start: u32, end: u32, encoding: &'static str, takes: &[u32]| {
        let mut answers = eval::DataAnswers {
            string_takes: Some(takes.iter().copied().collect()),
            ..eval::DataAnswers::default()
        };
        let key = ("inferred".to_string(), "string".to_string(), start);
        answers.items.insert(key.clone());
        answers.item_ends.insert(key, end);
        answers
            .string_encodings
            .insert(("inferred".to_string(), start), encoding);
        let rows = eval::judge_items(&truth, &answers);
        let row = &rows[&("string".to_string(), "inferred".to_string())];
        (row.right.len(), row.wrong.len())
    };
    // "ptr64": two bytes in, to the literal's own terminator, taken.
    assert_eq!(judged(0x2002, 0x2008, "narrow", &[0x2002]), (1, 0));
    // Nothing takes its start.
    assert_eq!(judged(0x2002, 0x2008, "narrow", &[0x2000]), (0, 1));
    // Stops short of the literal's terminator.
    assert_eq!(judged(0x2002, 0x2006, "narrow", &[0x2002]), (0, 1));
    // A wide suffix at a whole code unit, and one read narrow.
    assert_eq!(judged(0x2014, 0x201a, "wide", &[0x2014]), (1, 0));
    assert_eq!(judged(0x2014, 0x201a, "narrow", &[0x2014]), (0, 1));
    // With no measure of what the code takes, no suffix is right.
    let mut answers = eval::DataAnswers::default();
    let key = ("inferred".to_string(), "string".to_string(), 0x2002);
    answers.items.insert(key.clone());
    answers.item_ends.insert(key, 0x2008);
    answers
        .string_encodings
        .insert(("inferred".to_string(), 0x2002), "narrow");
    let rows = eval::judge_items(&truth, &answers);
    assert_eq!(
        rows[&("string".to_string(), "inferred".to_string())]
            .wrong
            .len(),
        1
    );
}

/// Task K3c, part 1, as task K3e-R1 left it: a claim leaves precision for
/// the "outside the truth's reach" bucket only on a positive rule **and**
/// the truth's own spelling at its start, never because it went unmatched;
/// a claim no truth record covers is unjudged by coverage alone, and the
/// rule for a switch table that coverage made redundant is gone.
#[test]
fn claims_outside_the_truths_reach_are_counted_apart_and_only_on_a_rule() {
    use eval::{DataAnswers, Reach, Unjudged, reach_metric, score_data, unjudged_metric};
    let truth = Truth::parse(concat!(
        "binary\tt\tmachine=x64\tptr=8\n",
        "gdata\t00001000\t\tscope=local\tsection=.text\tsize=0\tkind=global\tclass=-\tcount=-\twidth=0\town=0\ttype=...\n",
        "gdata\t00002000\tg_table\tscope=global\tsection=.rdata\tsize=16\tkind=global\tclass=-\tcount=2\twidth=8\town=1\ttype=int[4]\n",
        "gdata\t00005000\t__security_cookie\tscope=global\tsection=.data\tsize=64\tkind=global-class\tclass=<unnamed-tag>@@\tcount=-\twidth=-\town=0\ttype=<unnamed-tag>\n",
        "gdata\t00005100\tg_other\tscope=global\tsection=.data\tsize=8\tkind=global\tclass=-\tcount=-\twidth=8\town=1\ttype=int\n",
        "imp\t00003000\t__imp_Sleep\n",
        "pubdata\t00007000\t__IMPORT_DESCRIPTOR_KERNEL32\tsection=.rdata\tkind=public\town=0\n",
    ))
    .expect("the truth parses");
    let p = |kind: &str, start: u32| ("proven".to_string(), kind.to_string(), start);
    let mut answers = DataAnswers::default();
    for (kind, start) in [
        // A switch table at the compiler's nameless size-0 label: no record
        // covers a byte of it, so it is unjudged with no rule. One where the
        // truth states a typed global: judged, and wrong.
        ("pointer-table", 0x1000),
        ("pointer-table", 0x2000),
        // The IAT container and its first slot at the same start; a debug
        // payload no record names; an import descriptor a public names.
        ("structure", 0x3000),
        ("import-slot", 0x3000),
        ("structure", 0x4000),
        ("structure", 0x7000),
        // The cookie the PDB spells as an aggregate; a header global where
        // the truth types a scalar of its own.
        ("global", 0x5000),
        ("global", 0x5100),
        // Claims no rule covers: one where no record is (unjudged), one
        // inside the int array, one byte long (wrong: not an element).
        ("structure", 0x6000),
        ("structure", 0x2008),
    ] {
        answers.items.insert(p(kind, start));
    }
    for (kind, start) in [
        ("structure", 0x3000),
        ("structure", 0x4000),
        ("structure", 0x7000),
    ] {
        answers.reach.insert(p(kind, start), Reach::HeaderDirectory);
    }
    answers
        .nested
        .insert(("proven".to_string(), 0x3000, "import-slot".to_string()));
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
        row(&reach_metric("structure", Reach::HeaderDirectory)),
        Some((1, 0)),
        "only the container whose start the truth gives its child's kind"
    );
    assert_eq!(
        row(&unjudged_metric("pointer-table", Unjudged::NoRecord)),
        Some((1, 0))
    );
    assert_eq!(
        row("data-pointer-table"),
        Some((1, 0)),
        "the typed global's start is judged"
    );
    assert_eq!(
        row(&unjudged_metric("structure", Unjudged::NoRecord)),
        Some((2, 0)),
        "the debug payload and the claim no rule covers, where no record is"
    );
    assert_eq!(
        row("data-structure"),
        Some((2, 1)),
        "the descriptor a public names is right; the byte inside the array is wrong"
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

/// Task K3e, as task K3e-R1 left it: the map is scored by level. A
/// top-level item is judged by its start against the truth's items of its
/// kind, a child where the truth covers it by containment in a truth item
/// at a place its type allows (a field's offset where the PDB lays the
/// class out, a pointer only at a field of a pointer type; an element's
/// start in an array); widths are judged as the access width the eval
/// measures, not the declared type. A claim no record covers is unjudged;
/// no bucket excuses an unmatched claim.
#[test]
fn the_data_map_is_scored_by_level_and_children_by_containment() {
    use eval::{DataAnswers, Unjudged, score_data, unjudged_metric};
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
    // A top-level pointer inside the int array, not at a pointer: wrong.
    answers
        .items
        .insert((proven(), "pointer".to_string(), 0x5108));
    for (kind, start, end) in [
        // The vfptr, and the pointer field: right.
        ("pointer", 0x5000, 0x5008),
        ("pointer", 0x5010, 0x5018),
        // A pointer where the int field lies: wrong.
        ("pointer", 0x5008, 0x5010),
        // In no truth item, and covered by no record: unjudged.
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
    assert_eq!(row("data-pointer-child", "proven"), Some((0, 3, 2)));
    assert_eq!(
        row(
            &unjudged_metric("pointer-child", Unjudged::NoRecord),
            "proven"
        ),
        Some((0, 1, 0))
    );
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

/// Task K3e-R1, the judgment rule: a claim is wrong only where a truth
/// record covers its address and contradicts it; one no record covers is
/// unjudged and left out of precision; a covered claim that contradicts
/// nothing is right, and recall still counts only the truth's items found.
#[test]
fn a_claim_is_wrong_only_where_the_truth_covers_and_contradicts_it() {
    use eval::{DataAnswers, Judgment, Unjudged, judge, score_data, unjudged_metric};
    let truth = Truth::parse(concat!(
        "binary\tt\tmachine=x64\tptr=8\n",
        "gdata\t00002000\tg_fns\tscope=global\tsection=.rdata\tsize=24\tkind=pointer-table\tclass=-\tcount=3\twidth=8\town=1\ttype=void ()* const[3]\n",
        "gdata\t00002100\tg_text\tscope=global\tsection=.rdata\tsize=16\tkind=global\tclass=-\tcount=16\twidth=1\town=1\ttype=const char[16]\n",
        "gdata\t00002200\tg_wide\tscope=global\tsection=.rdata\tsize=8\tkind=global\tclass=-\tcount=-\twidth=8\town=1\ttype=__int64\n",
        "string\t00002300\t??_C@_07A@abcdefg@\tencoding=narrow\tbytes=8\n",
        "pubdata\t00002400\t__xmm@0000\tsection=.rdata\tkind=public\town=0\n",
    ))
    .expect("the truth parses");
    let items = truth.data.items(&truth.vtables);
    let j = |kind: &str, start: u32, end: u32| judge(&truth, &items, kind, start, end);
    // Every slot of an array of pointers is a pointer, the first included.
    assert_eq!(j("pointer", 0x2000, 0x2008), Judgment::Right);
    assert_eq!(j("pointer", 0x2008, 0x2010), Judgment::Right);
    // The table itself, at its start: the truth's item of the kind.
    assert_eq!(j("pointer-table", 0x2000, 0x2018), Judgment::Right);
    // A pointer inside a char array, or in an integer of a pointer's width:
    // the PDB's type there is no pointer.
    assert_eq!(j("pointer", 0x2108, 0x2110), Judgment::Wrong);
    assert_eq!(j("pointer", 0x2200, 0x2208), Judgment::Wrong);
    // A string where the truth states a char array: another kind.
    assert_eq!(j("string", 0x2100, 0x2110), Judgment::Wrong);
    // A pointer inside a literal's bytes: the literal covers it.
    assert_eq!(j("pointer", 0x2300, 0x2308), Judgment::Wrong);
    assert_eq!(j("string", 0x2300, 0x2308), Judgment::Right);
    // A public that states no type: covered, nothing contradicts.
    assert_eq!(j("pointer", 0x2400, 0x2408), Judgment::Right);
    // The byte after the literal, and the second byte of the public: no
    // record covers them.
    assert_eq!(
        j("pointer", 0x2308, 0x2310),
        Judgment::Unjudged(Unjudged::NoRecord)
    );
    assert_eq!(
        j("pointer", 0x2401, 0x2409),
        Judgment::Unjudged(Unjudged::NoRecord)
    );

    let mut answers = DataAnswers::default();
    for (start, end) in [
        (0x2000, 0x2008),
        (0x2008, 0x2010),
        (0x2200, 0x2208),
        (0x2400, 0x2408),
        (0x9000, 0x9008),
    ] {
        let key = ("proven".to_string(), "pointer".to_string(), start);
        answers.item_ends.insert(key.clone(), end);
        answers.items.insert(key);
    }
    let scores = score_data(&truth, &answers);
    let pointer = scores[&("data-pointer".to_string(), "proven".to_string())];
    // Four judged, three right; no pointer is the truth's item of the kind,
    // so nothing is found.
    assert_eq!(
        (
            pointer.truth,
            pointer.claims,
            pointer.matched,
            pointer.found()
        ),
        (0, 4, 3, 0)
    );
    assert_eq!(
        scores[&(
            unjudged_metric("pointer", Unjudged::NoRecord),
            "proven".to_string()
        )]
            .claims,
        1
    );
}

/// Task K3h: a `char[N]` or `wchar_t[N]` global holding terminated text is
/// a `String` in the map. A string claim inside such an array, within its
/// bounds and in the encoding of its element type, is right; one in the
/// other encoding, one running past the array, and one in an array of
/// another element type (`unsigned char`) stay wrong.
#[test]
fn a_string_in_a_character_array_of_its_encoding_is_right() {
    use eval::{DataAnswers, score_data};
    let truth = Truth::parse(concat!(
        "binary\tt\tmachine=x64\tptr=8\n",
        "gdata\t00002000\tg_text\tscope=global\tsection=.rdata\tsize=16\tkind=global\tclass=-\tcount=16\twidth=1\town=1\ttype=const char[16]\n",
        "gdata\t00002100\tg_wide\tscope=global\tsection=.rdata\tsize=16\tkind=global\tclass=-\tcount=8\twidth=2\town=1\ttype=const wchar_t[8]\n",
        "gdata\t00002200\tg_bytes\tscope=global\tsection=.rdata\tsize=16\tkind=global\tclass=-\tcount=16\twidth=1\town=1\ttype=unsigned char[16]\n",
        "gdata\t00002300\tg_more\tscope=global\tsection=.rdata\tsize=16\tkind=global\tclass=-\tcount=16\twidth=1\town=1\ttype=char[16]\n",
    ))
    .expect("the truth parses");
    let tier = || "inferred".to_string();
    let mut answers = DataAnswers::default();
    for (start, end, encoding) in [
        (0x2000, 0x2010, "narrow"),
        (0x2100, 0x2110, "wide"),
        (0x2104, 0x210c, "narrow"),
        (0x2200, 0x2210, "narrow"),
        (0x2300, 0x2318, "narrow"),
    ] {
        let key = (tier(), "string".to_string(), start);
        answers.item_ends.insert(key.clone(), end);
        answers.items.insert(key);
        answers.string_encodings.insert((tier(), start), encoding);
    }
    let scores = score_data(&truth, &answers);
    let string = scores[&("data-string".to_string(), tier())];
    // g_text and g_wide right; the narrow text in the wide array, the
    // bytes and the overlong claim wrong.
    assert_eq!((string.claims, string.matched), (5, 2), "{scores:?}");
}

/// Task K3e-R1: the unjudged claims are held to `UNJUDGED_CAPS`, so a map
/// that grows claims where the PDB says nothing goes red rather than
/// looking no worse. The caps name real rows, once each; the measured
/// totals pass; one more claim in a row, or a claim in a row with no cap,
/// is red and named.
#[test]
fn the_unjudged_claims_are_held_to_their_caps() {
    use eval::{DATA_TIERS, UNJUDGED_CAPS, Unjudged, unjudged_over_caps, unjudged_rows};
    use std::collections::{BTreeMap, BTreeSet};
    let rows = unjudged_rows();
    let mut seen = BTreeSet::new();
    for (kind, tier, why, _) in UNJUDGED_CAPS {
        assert!(
            rows.iter().any(|r| r == kind) && DATA_TIERS.contains(tier),
            "UNJUDGED_CAPS names no row: {kind} {tier}"
        );
        assert!(
            seen.insert((kind, tier, why)),
            "{kind} {tier} {why:?} is capped twice"
        );
    }
    let mut totals: BTreeMap<(String, String, Unjudged), usize> = UNJUDGED_CAPS
        .iter()
        .map(|(k, t, w, cap)| (((*k).to_string(), (*t).to_string(), *w), *cap))
        .collect();
    assert!(unjudged_over_caps(&totals).is_empty());
    // Task K3h: every reason has a capped row, and one more claim in each
    // is red and named with its reason.
    for why in Unjudged::ALL {
        let key = totals
            .keys()
            .find(|(_, _, w)| *w == why)
            .unwrap_or_else(|| panic!("no cap for {why:?}"))
            .clone();
        let mut over = totals.clone();
        *over.get_mut(&key).expect("the key") += 1;
        let red = unjudged_over_caps(&over);
        assert_eq!(red.len(), 1, "{red:?}");
        assert!(
            red[0].contains(&key.0) && red[0].contains(&key.1) && red[0].contains(why.reason()),
            "{red:?}"
        );
    }
    let (key, _) = totals.iter().next().expect("a cap");
    let key = key.clone();
    *totals.get_mut(&key).expect("the key") += 1;
    assert_eq!(unjudged_over_caps(&totals).len(), 1);
    let mut uncapped = BTreeMap::new();
    uncapped.insert(
        ("rtti".to_string(), "proven".to_string(), Unjudged::NoRecord),
        1,
    );
    assert_eq!(unjudged_over_caps(&uncapped).len(), 1);
}

/// Task K3h: a claim inside a truth item whose type the truth gives no
/// field layout is unjudged for that reason, not right by
/// non-contradiction: a pointer inside a class array whose class has no
/// `class` record, and past the part of a class with a virtual base that
/// the truth lays out. Inside a class the truth lays out, the field still
/// judges it.
#[test]
fn a_claim_where_the_layout_is_unknown_is_unjudged_for_that_reason() {
    use eval::{DataAnswers, Judgment, Unjudged, judge, score_data, unjudged_metric};
    let truth = Truth::parse(concat!(
        "binary\tt\tmachine=x64\tptr=8\n",
        "class\tFoo@@\tname=Foo\tsize=16\n",
        "field\tFoo@@\tp\toffset=0\twidth=8\ttype=int*\n",
        "field\tFoo@@\tn\toffset=8\twidth=8\ttype=__int64\n",
        "class\tV@@\tname=V\tsize=16\n",
        "base\tV@@\tB@@\tvirtual=1\tvbptr=0\tvbindex=1\n",
        "gdata\t00002000\tg_crt\tscope=local\tsection=.rdata\tsize=48\tkind=global-class-array\tclass=Opaque@@\tcount=3\twidth=-\town=0\ttype=Opaque[3]\n",
        "gdata\t00003000\tg_foo\tscope=global\tsection=.data\tsize=16\tkind=global-class\tclass=Foo@@\tcount=-\twidth=-\town=1\ttype=Foo\n",
        "gdata\t00004000\tg_v\tscope=global\tsection=.data\tsize=16\tkind=global-class\tclass=V@@\tcount=-\twidth=-\town=1\ttype=V\n",
    ))
    .expect("the truth parses");
    let items = truth.data.items(&truth.vtables);
    let j = |start: u32| judge(&truth, &items, "pointer", start, start + 8);
    let unknown = Judgment::Unjudged(Unjudged::LayoutUnknown);
    assert_eq!(j(0x2008), unknown, "inside a class array with no layout");
    assert_eq!(j(0x4008), unknown, "past the part of V the truth lays out");
    assert_eq!(
        j(0x4000),
        Judgment::Right,
        "V's vbptr, which its base record places"
    );
    assert_eq!(j(0x3000), Judgment::Right, "the pointer field");
    assert_eq!(j(0x3008), Judgment::Wrong, "the integer field");
    assert_eq!(j(0x5000), Judgment::Unjudged(Unjudged::NoRecord));

    let mut answers = DataAnswers::default();
    for start in [0x2008u32, 0x2010, 0x3000, 0x3008, 0x5000] {
        answers.children.insert((
            "proven".to_string(),
            "pointer".to_string(),
            start,
            start + 8,
        ));
    }
    let scores = score_data(&truth, &answers);
    let row = |metric: &str| {
        scores
            .get(&(metric.to_string(), "proven".to_string()))
            .map(|c| (c.claims, c.matched))
    };
    assert_eq!(row("data-pointer-child"), Some((2, 1)));
    assert_eq!(
        row(&unjudged_metric("pointer-child", Unjudged::LayoutUnknown)),
        Some((2, 0))
    );
    assert_eq!(
        row(&unjudged_metric("pointer-child", Unjudged::NoRecord)),
        Some((1, 0))
    );
}

/// Task K3h, item 1: a global whose truth names its layout is judged by
/// the `layout`/`member` records, of any class or struct, nested
/// aggregates and arrays of them included: a pointer at a pointer member
/// of a nested struct, at an element of a pointer array inside it, and at
/// an element of an array of structs is right; one at an integer member,
/// in padding, or across an element is wrong; one past the members of a
/// class with a virtual base, or inside an aggregate the truth names but
/// does not lay out, is unjudged.
#[test]
fn a_claim_inside_an_aggregate_is_judged_by_its_nested_layout() {
    use eval::{Judgment, Unjudged, judge};
    let truth = Truth::parse(concat!(
        "binary\tt\tmachine=x64\tptr=8\n",
        "layout\tInner@@\tsize=32\tvbases=0\tname=Inner\n",
        "member\tInner@@\t0\trole=field\tsize=8\tptr=1\tclass=-\tcount=-\tname=p\n",
        "member\tInner@@\t8\trole=field\tsize=4\tptr=0\tclass=-\tcount=-\tname=n\n",
        "member\tInner@@\t16\trole=field\tsize=8\tptr=1\tclass=-\tcount=2\tname=fns\n",
        "layout\tOuter@@\tsize=48\tvbases=0\tname=Outer\n",
        "member\tOuter@@\t0\trole=field\tsize=8\tptr=0\tclass=-\tcount=-\tname=tag\n",
        "member\tOuter@@\t8\trole=field\tsize=32\tptr=0\tclass=Inner@@\tcount=-\tname=in\n",
        "member\tOuter@@\t40\trole=field\tsize=8\tptr=0\tclass=Opaque@@\tcount=-\tname=o\n",
        "layout\tV@@\tsize=24\tvbases=1\tname=V\n",
        "member\tV@@\t0\trole=vbptr\tsize=8\tptr=1\tclass=-\tcount=-\tname=-\n",
        "member\tV@@\t8\trole=field\tsize=4\tptr=0\tclass=-\tcount=-\tname=v\n",
        "gdata\t00002000\tg_outer\tscope=global\tsection=.data\tsize=48\tkind=global-class\tclass=Outer@@\tcount=-\twidth=-\town=1\tlayout=Outer@@\ttype=Outer\n",
        "gdata\t00003000\tg_inners\tscope=global\tsection=.data\tsize=64\tkind=global-class-array\tclass=Inner@@\tcount=2\twidth=-\town=1\tlayout=Inner@@\ttype=Inner[2]\n",
        "gdata\t00004000\tg_v\tscope=global\tsection=.data\tsize=24\tkind=global-class\tclass=V@@\tcount=-\twidth=-\town=1\tlayout=V@@\ttype=V\n",
        "gdata\t00005000\t_tls_used\tscope=global\tsection=.rdata\tsize=48\tkind=structure\tclass=Outer@@\tcount=-\twidth=-\town=0\tlayout=Outer@@\ttype=Outer\n",
    ))
    .expect("the truth parses");
    assert_eq!(truth.data.layouts.len(), 3);
    let items = truth.data.items(&truth.vtables);
    let j = |kind: &str, start: u32, len: u32| judge(&truth, &items, kind, start, start + len);
    let unknown = Judgment::Unjudged(Unjudged::LayoutUnknown);
    // g_outer: `in.p`, `in.fns[1]`; `tag` is an integer, `in.n` too, and
    // 0x200c is padding after `in.n`.
    assert_eq!(j("pointer", 0x2008, 8), Judgment::Right);
    assert_eq!(j("pointer", 0x2020, 8), Judgment::Right);
    assert_eq!(j("pointer", 0x2000, 8), Judgment::Wrong);
    assert_eq!(j("pointer", 0x2010, 8), Judgment::Wrong);
    assert_eq!(j("unknown", 0x2014, 4), Judgment::Wrong, "padding");
    assert_eq!(j("unknown", 0x2010, 4), Judgment::Right, "in.n");
    // The whole nested struct at its start, as one item of its extent.
    assert_eq!(j("structure", 0x2008, 32), Judgment::Right);
    // `o`'s aggregate is named and not laid out.
    assert_eq!(j("pointer", 0x2028, 8), unknown);
    // The array of structs: the second element's `fns[0]`; a pointer table
    // starting mid-element and running across the next is wrong.
    assert_eq!(j("pointer", 0x3030, 8), Judgment::Right);
    assert_eq!(j("pointer-table", 0x3018, 16), Judgment::Wrong);
    // V's vbptr is placed; past its members lies the virtual base.
    assert_eq!(j("pointer", 0x4000, 8), Judgment::Right);
    assert_eq!(j("pointer", 0x4010, 8), unknown);
    // A header structure the CRT defines is laid out like any aggregate.
    assert_eq!(j("pointer", 0x5008, 8), Judgment::Right);
    assert_eq!(j("pointer", 0x5000, 8), Judgment::Wrong);
}

/// Task K3h-d: on x86 an `__int64` is read as two dwords, the second at
/// `+4`. An access of exactly half a scalar's width, at an offset aligned to
/// that half and inside the scalar, is consistent with it
/// ([`eval::is_aligned_half_of_scalar`]); any other access inside it is
/// still wrong.
#[test]
fn an_aligned_half_of_a_scalar_is_a_right_width() {
    use eval::{DataAnswers, is_aligned_half_of_scalar, judge_widths};
    assert!(is_aligned_half_of_scalar(8, 0, 4));
    assert!(is_aligned_half_of_scalar(8, 4, 4));
    assert!(is_aligned_half_of_scalar(4, 2, 2));
    assert!(!is_aligned_half_of_scalar(8, 2, 4), "across the middle");
    assert!(!is_aligned_half_of_scalar(8, 4, 2), "a quarter");
    assert!(!is_aligned_half_of_scalar(8, 8, 4), "past the end");
    assert!(!is_aligned_half_of_scalar(1, 0, 0), "a byte has no half");
    let truth = Truth::parse(concat!(
        "binary\tt\tmachine=x86\tptr=4\n",
        "gdata\t00002200\tg_wide\tscope=global\tsection=.data\tsize=8\tkind=global\tclass=-\tcount=-\twidth=8\town=1\ttype=__int64\n",
        "gdata\t00002300\tg_ptr\tscope=global\tsection=.data\tsize=8\tkind=pointer\tclass=-\tcount=-\twidth=8\town=1\ttype=void *\n",
    ))
    .expect("the truth parses");
    let mut answers = DataAnswers::default();
    for (start, width) in [
        (0x2204, 4),
        (0x2202, 4),
        (0x2204, 2),
        (0x2206, 1),
        (0x2304, 4),
    ] {
        answers.widths.insert(("proven".to_string(), start, width));
    }
    let judged = judge_widths(&truth, &answers);
    let row = &judged[&("width".to_string(), "proven".to_string())];
    assert_eq!(row.right, vec![0x2204], "the high dword of the __int64");
    let mut wrong: Vec<u32> = row.wrong.iter().map(|(s, _)| *s).collect();
    wrong.sort_unstable();
    assert_eq!(
        wrong,
        vec![0x2202, 0x2204, 0x2206, 0x2304],
        "across the middle, a quarter, a byte, and half of what is no plain scalar"
    );
}
