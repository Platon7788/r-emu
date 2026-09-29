//! `cargo xtask class-eval` and the truth half of `cargo xtask class-witness`
//! (task CLASS-EVAL, plan P0 of `docs/superpowers/plans/2026-09-29-class-recovery.md`).
//!
//! C++ class recovery measured against PDB truth: vtables found, the
//! class-to-vtable binding, hierarchy edges, slot to function, slot
//! prototypes, field offsets and virtual call sites, each as precision and
//! recall, per source (RTTI, the export table's `??_7` names, the COM
//! reader). Off-line, not a gate step; the gate replays the committed
//! witness (`tests/class_witness_replay.rs`).
//!
//! # Modes
//!
//! * `--extract <image> --pdb <pdb> [--source <cpp>] [--label <name>] --out <truth.tsv>`: the
//!   truth of one image, from its PDB's type and symbol records, in the
//!   format `tests/class_witness/eval.rs` documents. With `--source`, the
//!   `// @site` lines of that file are mapped to code through the PDB's
//!   line records.
//! * `--witness <dir>`: measure the committed witness under `<dir>`
//!   (`manifest.tsv`, `bin/`, `truth/`).
//! * `--corpus <list.tsv>`: measure real images against their PDBs; one line
//!   per image, `label \t image \t pdb`. The truth is extracted in memory.
//! * `--modules <dir>` and `--dump <file.dmp>`, each with `--only a,b,c`: the
//!   real-target baselines, counts only (`class_eval_parts/targets.rs`).
//! * `--ghidra <dir>` (with `--witness`): score headless Ghidra's output for
//!   the witness the same way (see `ghidra_rows`).
//! * `--write-replay <file>` (with `--witness`): the gate's pinned figures.
//! * `--record <file>`: write the dated record of what was measured.

#[path = "../tests/class_witness/eval.rs"]
#[allow(dead_code)]
mod eval;
#[path = "class_eval_parts/targets.rs"]
mod targets;

use eval::{
    Count, Scores, SiteTypes, Truth, answers, class_key_of_unique, class_key_of_vftable, score,
};
use pdb::FallibleIterator;
use rdex::pe_image::PeImage;
use rdex::pe_load_config::{
    IMAGE_GUARD_FLAG_FID_XFG, IMAGE_GUARD_XFG_ENABLED, read_guard_cf_function_table,
    read_pe_load_config,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

/// `IMAGE_GUARD_CF_INSTRUMENTED`.
const GUARD_CF_INSTRUMENTED: u32 = 0x100;
/// The longest vftable the truth walks: a ceiling on hostile input, far
/// above any real class (mfc140u's longest is under 400).
const MAX_TRUTH_SLOTS: u32 = 4096;
/// How deep a type's name or size is followed.
const MAX_TYPE_DEPTH: u32 = 12;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut extract = None;
    let mut pdb_path = None;
    let mut source = None;
    let mut out = None;
    let mut witness = None;
    let mut corpus = None;
    let mut modules = None;
    let mut dump = None;
    let mut only = None;
    let mut replay = None;
    let mut record = None;
    let mut label = None;
    let mut ghidra = None;
    let mut i = 0;
    while i < args.len() {
        let value = args.get(i + 1).map(PathBuf::from);
        let slot = match args[i].as_str() {
            "--extract" => &mut extract,
            "--pdb" => &mut pdb_path,
            "--source" => &mut source,
            "--out" => &mut out,
            "--witness" => &mut witness,
            "--corpus" => &mut corpus,
            "--modules" => &mut modules,
            "--dump" => &mut dump,
            "--only" => &mut only,
            "--write-replay" => &mut replay,
            "--record" => &mut record,
            "--label" => &mut label,
            "--ghidra" => &mut ghidra,
            other => {
                eprintln!("class_eval: unknown argument `{other}`");
                return ExitCode::from(2);
            }
        };
        let Some(value) = value else {
            eprintln!("class_eval: `{}` needs a value", args[i]);
            return ExitCode::from(2);
        };
        *slot = Some(value);
        i += 2;
    }
    if let Some(image) = extract {
        let (Some(pdb_path), Some(out)) = (pdb_path, out) else {
            eprintln!("class_eval: --extract needs --pdb and --out");
            return ExitCode::from(2);
        };
        let label = label
            .as_deref()
            .or(image.file_name().map(Path::new))
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        return match extract_truth(&image, &pdb_path, source.as_deref(), &label) {
            Ok((text, notes)) => {
                for note in notes {
                    eprintln!("{}: {note}", image.display());
                }
                match std::fs::write(&out, text) {
                    Ok(()) => {
                        println!("wrote {}", out.display());
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("{}: {e}", out.display());
                        ExitCode::from(1)
                    }
                }
            }
            Err(e) => {
                eprintln!("{}: {e}", image.display());
                ExitCode::from(1)
            }
        };
    }
    let mut report = String::new();
    let mut rows: Vec<Row> = Vec::new();
    let mut failed = false;
    if let Some(dir) = &witness {
        match witness_rows(dir) {
            Ok(r) => rows.extend(r),
            Err(e) => {
                eprintln!("witness: {e}");
                failed = true;
            }
        }
        if let Some(g) = &ghidra {
            match ghidra_rows(g, dir) {
                Ok(r) => rows.extend(r),
                Err(e) => {
                    eprintln!("ghidra: {e}");
                    failed = true;
                }
            }
        }
        if let Some(path) = &replay {
            let mut text = String::from(
                "# The class-recovery replay (task CLASS-EVAL): today's rdex on the committed witness binaries, scored against their committed truth. Written by `cargo xtask class-eval --witness rdex/tests/class_witness --write-replay <this file>`; held by tests/class_witness_replay.rs.\n",
            );
            for row in rows.iter().filter(|r| r.corpus == "witness" && r.pinned) {
                text.push_str(&eval::render(&row.label, &row.scores));
            }
            if let Err(e) = std::fs::write(path, text) {
                eprintln!("{}: {e}", path.display());
                failed = true;
            } else {
                println!("wrote {}", path.display());
            }
        }
    }
    if let Some(list) = &corpus {
        match corpus_rows(list) {
            Ok(r) => rows.extend(r),
            Err(e) => {
                eprintln!("corpus: {e}");
                failed = true;
            }
        }
    }
    if !rows.is_empty() {
        report.push_str(&tables(&rows));
    }
    let only: Vec<String> = only
        .map(|o| o.to_string_lossy().split(',').map(str::to_string).collect())
        .unwrap_or_default();
    if let Some(dir) = &modules {
        report.push_str(&targets::modules_baseline(dir, &only));
    }
    if let Some(path) = &dump {
        report.push_str(&targets::dump_baseline(path, &only));
    }
    if report.is_empty() && !failed {
        eprintln!(
            "class_eval: nothing to do — name --witness, --corpus, --modules, --dump or --extract; a run that measured nothing is not a result"
        );
        return ExitCode::from(2);
    }
    print!("{report}");
    if let Some(path) = &record {
        let header = record_header(&args);
        if let Err(e) = std::fs::write(path, format!("{header}{report}")) {
            eprintln!("{}: {e}", path.display());
            failed = true;
        } else {
            println!("wrote {}", path.display());
        }
    }
    if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

// ── Measuring ──────────────────────────────────────────────────────────────

/// One measured image.
struct Row {
    label: String,
    corpus: String,
    program: String,
    arch: String,
    gr: String,
    opt: String,
    pinned: bool,
    scores: Scores,
    rtti_vt: (usize, usize),
    rtti_classes: (usize, usize),
    guard: String,
    notes: Vec<String>,
    seconds: f64,
}

fn arch_of(image: &PeImage) -> &'static str {
    if image.is_64_bit() { "x64" } else { "x86" }
}

/// `IMAGE_GUARD_*` in one word: `cfg=<entries>` or `cfg=no`, and `xfg=`
/// the entries carrying `FID_XFG` (with `+flag` when the image declares
/// `IMAGE_GUARD_XFG_ENABLED`).
fn guard_of(image: &PeImage) -> String {
    let flags = read_pe_load_config(image)
        .ok()
        .flatten()
        .and_then(|c| c.guard_flags)
        .unwrap_or(0);
    let entries = read_guard_cf_function_table(image).unwrap_or_default();
    let xfg = entries
        .iter()
        .filter(|e| e.flags & IMAGE_GUARD_FLAG_FID_XFG != 0)
        .count();
    let cfg = if flags & GUARD_CF_INSTRUMENTED != 0 {
        format!("cfg={}", entries.len())
    } else {
        "cfg=no".to_string()
    };
    let flag = if flags & IMAGE_GUARD_XFG_ENABLED != 0 {
        "+flag"
    } else {
        ""
    };
    format!("{cfg} xfg={xfg}{flag}")
}

/// How one image is labelled in the tables.
struct Labels<'a> {
    label: &'a str,
    corpus: &'a str,
    program: &'a str,
    gr: &'a str,
    opt: &'a str,
    pinned: bool,
}

fn measure(labels: &Labels<'_>, image: &PeImage, truth: &Truth, types: Option<&SiteTypes>) -> Row {
    let start = Instant::now();
    let answers = answers(image);
    if std::env::var_os("CLASS_EVAL_DIFF").is_some() {
        for line in eval::differences(truth, &answers, 12) {
            eprintln!("{}: {line}", labels.label);
        }
    }
    let seconds = start.elapsed().as_secs_f64();
    let (rtti_vt, rtti_classes) = eval::rtti_coverage(truth);
    Row {
        label: labels.label.to_string(),
        corpus: labels.corpus.to_string(),
        program: labels.program.to_string(),
        arch: arch_of(image).to_string(),
        gr: labels.gr.to_string(),
        opt: labels.opt.to_string(),
        pinned: labels.pinned,
        scores: score(truth, &answers, types),
        rtti_vt,
        rtti_classes,
        guard: guard_of(image),
        notes: answers.notes,
        seconds,
    }
}

/// The witness: `manifest.tsv` names each configuration; a pinned one's
/// binary is `bin/<config>.bin`, an unpinned one's is where `cargo xtask
/// class-witness` built it (`target/class-witness/<config>/`), and is
/// skipped, by name, when it is not there. The static types of the sites
/// are `site_types.csv`.
fn witness_rows(dir: &Path) -> Result<Vec<Row>, String> {
    let manifest = std::fs::read_to_string(dir.join("manifest.tsv"))
        .map_err(|e| format!("{}: {e}", dir.join("manifest.tsv").display()))?;
    let types = std::fs::read_to_string(dir.join("site_types.csv"))
        .map_err(|e| format!("{}: {e}", dir.join("site_types.csv").display()))
        .and_then(|t| SiteTypes::parse(&t))?;
    let built = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("target")
        .join("class-witness");
    let mut rows = Vec::new();
    for line in manifest.lines().filter(|l| l.starts_with("binary\t")) {
        let fields: Vec<&str> = line.split('\t').collect();
        let config = fields
            .get(1)
            .ok_or("manifest: a binary line without a name")?;
        let get = |k: &str| {
            fields
                .iter()
                .find_map(|f| f.strip_prefix(k).and_then(|r| r.strip_prefix('=')))
                .unwrap_or("?")
                .to_string()
        };
        let pinned = get("pinned") == "1";
        let program = get("program");
        let bin = if pinned {
            dir.join("bin").join(format!("{config}.bin"))
        } else {
            let ext = if program == "exports" { "dll" } else { "exe" };
            built.join(config).join(format!("{program}.{ext}"))
        };
        let bytes = match std::fs::read(&bin) {
            Ok(b) => b,
            Err(e) if !pinned => {
                eprintln!(
                    "{config}: not measured: {} ({e}); run `cargo xtask class-witness`",
                    bin.display()
                );
                continue;
            }
            Err(e) => return Err(format!("{}: {e}", bin.display())),
        };
        let image = PeImage::load(&bytes).map_err(|e| format!("{}: {e}", bin.display()))?;
        let truth_path = dir.join("truth").join(format!("{config}.tsv"));
        let text = std::fs::read_to_string(&truth_path)
            .map_err(|e| format!("{}: {e}", truth_path.display()))?;
        let truth = Truth::parse(&text).map_err(|e| format!("{}: {e}", truth_path.display()))?;
        let labels = Labels {
            label: config,
            corpus: "witness",
            program: &program,
            gr: &get("gr"),
            opt: &get("opt"),
            pinned,
        };
        rows.push(measure(&labels, &image, &truth, Some(&types)));
    }
    if rows.is_empty() {
        return Err(format!("{}: no binary line", dir.display()));
    }
    Ok(rows)
}

/// A real corpus: `label \t image \t pdb` per line.
fn corpus_rows(list: &Path) -> Result<Vec<Row>, String> {
    let text = std::fs::read_to_string(list).map_err(|e| format!("{}: {e}", list.display()))?;
    let mut rows = Vec::new();
    for line in text
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let fields: Vec<&str> = line.split('\t').collect();
        let [label, image_path, pdb_path] = fields[..] else {
            return Err(format!(
                "{}: not `label \\t image \\t pdb`: {line}",
                list.display()
            ));
        };
        let started = Instant::now();
        let (truth_text, notes) =
            match extract_truth(Path::new(image_path), Path::new(pdb_path), None, label) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("{label}: truth not extracted: {e}");
                    continue;
                }
            };
        let truth = Truth::parse(&truth_text).map_err(|e| format!("{label}: {e}"))?;
        if let Ok(dir) = std::env::var("CLASS_EVAL_TRUTH_DIR") {
            let _ = std::fs::write(Path::new(&dir).join(format!("{label}.tsv")), &truth_text);
        }
        let bytes = std::fs::read(image_path).map_err(|e| format!("{image_path}: {e}"))?;
        let image = PeImage::load(&bytes).map_err(|e| format!("{image_path}: {e}"))?;
        let labels = Labels {
            label,
            corpus: "real",
            program: "-",
            gr: "-",
            opt: "-",
            pinned: false,
        };
        let mut row = measure(&labels, &image, &truth, None);
        row.notes.extend(notes);
        eprintln!(
            "{label}: truth {:.1} s, rdex {:.1} s",
            started.elapsed().as_secs_f64() - row.seconds,
            row.seconds
        );
        rows.push(row);
    }
    Ok(rows)
}

// ── Reporting ──────────────────────────────────────────────────────────────

const METRICS: &[(&str, &str)] = &[
    ("classes", "rtti"),
    ("classes", "export"),
    ("vtables", "rtti"),
    ("vtables", "export"),
    ("vtables", "com"),
    ("vtables", "any"),
    ("binding", "rtti"),
    ("binding", "export"),
    ("binding", "any"),
    ("edges", "rtti"),
    ("edges", "export"),
    ("edge-offsets", "rtti"),
    ("slots", "rtti"),
    ("slot-protos", "none"),
    ("fields", "none"),
    ("vcall-exact", "none"),
    ("vcall-contained", "none"),
    ("vcall-exact", "rtti+type"),
    ("vcall-contained", "rtti+type"),
    ("vcall-setsize", "rtti+type"),
    ("vcall-exact", "export+type"),
    ("vcall-contained", "export+type"),
    ("vcall-setsize", "export+type"),
];

fn count(scores: &Scores, metric: &str, source: &str) -> Count {
    scores
        .get(&(metric.to_string(), source.to_string()))
        .copied()
        .unwrap_or_default()
}

fn cell(metric: &str, c: Count) -> String {
    if metric == "vcall-setsize" {
        // claims: the sites that got a set; matched: the candidates summed.
        return if c.claims == 0 {
            "no set produced".to_string()
        } else {
            format!(
                "{} sets, mean size {:.2}",
                c.claims,
                c.matched as f64 / c.claims as f64
            )
        };
    }
    format!(
        "{}/{}/{} P {} R {}",
        c.matched,
        c.claims,
        c.truth,
        c.precision(),
        c.recall()
    )
}

/// The rows grouped the ways the brief asks for: the witness's x86 /GR-
/// builds first (the owner's targets are Unreal Engine 2 x86 modules built
/// with /GR-), then each image, then the witness by program, arch, `/GR`,
/// opt level and all of it; the real corpus all together.
fn groups(rows: &[Row]) -> Vec<(String, Vec<&Row>)> {
    let mut out: Vec<(String, Vec<&Row>)> = Vec::new();
    for corpus in ["witness", "ghidra"] {
        let x86_nogr: Vec<&Row> = rows
            .iter()
            .filter(|r| r.corpus == corpus && r.arch == "x86" && r.gr == "/GR-")
            .collect();
        if !x86_nogr.is_empty() {
            out.push((
                format!("**{corpus} x86 /GR- (the target shape)**"),
                x86_nogr,
            ));
        }
    }
    out.extend(
        rows.iter()
            .map(|r| (format!("{} {}", r.corpus, r.label), vec![r])),
    );
    for corpus in ["witness", "ghidra"] {
        let members: Vec<&Row> = rows.iter().filter(|r| r.corpus == corpus).collect();
        if members.is_empty() {
            continue;
        }
        let mut keyed: BTreeMap<String, Vec<&Row>> = BTreeMap::new();
        for r in &members {
            keyed
                .entry(format!("{corpus} program={}", r.program))
                .or_default()
                .push(r);
            keyed
                .entry(format!("{corpus} arch={}", r.arch))
                .or_default()
                .push(r);
            keyed
                .entry(format!("{corpus} {}", r.gr))
                .or_default()
                .push(r);
            keyed
                .entry(format!("{corpus} {}", r.opt))
                .or_default()
                .push(r);
        }
        out.extend(keyed);
        out.push((format!("{corpus}, all"), members));
    }
    let real: Vec<&Row> = rows.iter().filter(|r| r.corpus == "real").collect();
    if !real.is_empty() {
        out.push(("real, all".to_string(), real));
    }
    out
}

/// Ghidra's answers for the witness (`--ghidra <dir>`, files written by the
/// headless `CeDump.java` post-script after `RecoverClassesFromRTTIScript`,
/// PDB analyzers off): one `<config>.tsv` per image, `vtable \t rva \t class
/// path \t slots \t label name` lines. Only `vftable` and `vftable_for_*`
/// labels are vftables (`vftable_meta_ptr` is the locator word). Scored with
/// the same `score` as rdex, as if it were the `rtti` source; the class path
/// is matched to the truth's class by display name. Hierarchy edges are not
/// read back from Ghidra (its class model is not exported in a form this
/// harness reads), so `edges` and `edge-offsets` are empty for it.
fn ghidra_rows(dir: &Path, witness: &Path) -> Result<Vec<Row>, String> {
    let manifest = std::fs::read_to_string(witness.join("manifest.tsv"))
        .map_err(|e| format!("manifest: {e}"))?;
    let types = std::fs::read_to_string(witness.join("site_types.csv"))
        .map_err(|e| format!("site_types.csv: {e}"))
        .and_then(|t| SiteTypes::parse(&t))?;
    let mut rows = Vec::new();
    for line in manifest.lines().filter(|l| l.starts_with("binary\t")) {
        let fields: Vec<&str> = line.split('\t').collect();
        let config = fields[1];
        let get = |k: &str| {
            fields
                .iter()
                .find_map(|f| f.strip_prefix(k).and_then(|r| r.strip_prefix('=')))
                .unwrap_or("?")
                .to_string()
        };
        let Ok(text) = std::fs::read_to_string(dir.join(format!("{config}.tsv"))) else {
            eprintln!("ghidra: {config}: no output, not measured");
            continue;
        };
        let truth_text =
            std::fs::read_to_string(witness.join("truth").join(format!("{config}.tsv")))
                .map_err(|e| format!("{config}: {e}"))?;
        let truth = Truth::parse(&truth_text)?;
        let by_name: BTreeMap<String, String> = truth
            .classes
            .iter()
            .map(|(key, (name, _))| (eval::squeeze(name), key.clone()))
            .collect();
        let mut answers = eval::Answers::default();
        let (mut found, mut bound, mut named) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
        for l in text.lines() {
            let f: Vec<&str> = l.split('\t').collect();
            if f.first() != Some(&"vtable") || f.len() < 5 {
                continue;
            }
            if !(f[4] == "vftable" || f[4].starts_with("vftable_for_")) {
                continue;
            }
            let Ok(rva) = u32::from_str_radix(f[1], 16) else {
                continue;
            };
            found.insert(rva);
            let class = eval::squeeze(f[2]);
            if class != "Global" {
                named.insert(class.clone());
                bound.insert((rva, by_name.get(&class).cloned().unwrap_or(class)));
            }
            for (i, s) in f[3].split(',').filter(|s| !s.is_empty()).enumerate() {
                if let Ok(target) = u32::from_str_radix(s, 16) {
                    answers
                        .slots
                        .insert((rva, u32::try_from(i).unwrap_or(u32::MAX), target));
                }
            }
        }
        answers.vtables.insert(eval::Source::Rtti, found);
        answers.bindings.insert(eval::Source::Rtti, bound);
        answers.classes.insert(eval::Source::Rtti, named);
        let (rtti_vt, rtti_classes) = eval::rtti_coverage(&truth);
        rows.push(Row {
            label: config.to_string(),
            corpus: "ghidra".to_string(),
            program: get("program"),
            arch: get("arch"),
            gr: get("gr"),
            opt: get("opt"),
            pinned: false,
            scores: score(&truth, &answers, Some(&types)),
            rtti_vt,
            rtti_classes,
            guard: "-".to_string(),
            notes: Vec::new(),
            seconds: 0.0,
        });
    }
    Ok(rows)
}

fn tables(rows: &[Row]) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "\n## The images\n\n| image | corpus | arch | GR | opt | pinned | guard | RTTI vftables | RTTI classes | rdex s | notes |\n|---|---|---|---|---|---|---|---|---|---|---|"
    );
    for r in rows {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} | {} | {} | {}/{} | {}/{} | {:.2} | {} |",
            r.label,
            r.corpus,
            r.arch,
            r.gr,
            r.opt,
            if r.pinned { "yes" } else { "-" },
            r.guard,
            r.rtti_vt.0,
            r.rtti_vt.1,
            r.rtti_classes.0,
            r.rtti_classes.1,
            r.seconds,
            if r.notes.is_empty() {
                "-".to_string()
            } else {
                r.notes.join("; ")
            }
        );
    }
    let _ = writeln!(
        out,
        "\nEach cell: matched/claims/truth, then precision (P) and recall (R) in percent; `n/a` where nothing was claimed or nothing is true. Sources: `rtti` is `recover_types` with no symbols; `export` is the export table's names (the `??_7` data for vftables, every exported member's class through `msvc_structured` for classes); `com` is `pointer_tables`' COM runs; `none` is a metric no reader answers today; `<source>+type` answers each call site's slot query from that source's facts, given the site's static type from `site_types.csv` (the witness only)."
    );
    for (metric, source) in METRICS {
        let _ = writeln!(
            out,
            "\n### {metric} ({source})\n\n| group | {metric} |\n|---|---|"
        );
        for (name, members) in groups(rows) {
            let mut total = Count::default();
            for r in members {
                total.add(count(&r.scores, metric, source));
            }
            let _ = writeln!(out, "| {name} | {} |", cell(metric, total));
        }
    }
    out
}

fn record_header(args: &[String]) -> String {
    let rustc = std::process::Command::new("rustc")
        .arg("--version")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    let commit = std::process::Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    let host = std::env::var("COMPUTERNAME").unwrap_or_default();
    let corpus = args
        .iter()
        .position(|a| a == "--corpus")
        .and_then(|i| args.get(i + 1))
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|t| {
            t.lines()
                .filter(|l| !l.is_empty())
                .map(|l| format!("# corpus: {}\n", l.replace('\t', " | ")))
                .collect::<String>()
        })
        .unwrap_or_default();
    format!(
        "# class_eval.recorded: C++ class recovery measured against PDB truth (task CLASS-EVAL, plan P0). Dated, not compared: the gate holds tests/class_witness/replay.expected instead.\n# date: {} (UTC)\n# host: {host}, {}\n# rustc: {rustc}\n# rdex commit: {commit}\n# the witness's compilers: rdex/tests/class_witness/manifest.tsv\n# command: cargo xtask class-eval {}\n{corpus}",
        today(),
        std::env::consts::ARCH,
        args.join(" ")
    )
}

/// Today's date, `YYYY-MM-DD` in UTC, from the system clock (Howard
/// Hinnant's `civil_from_days`).
fn today() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let z = i64::try_from(secs / 86_400).unwrap_or(0) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

// ── Truth from a PDB ───────────────────────────────────────────────────────

/// The type stream, read once.
struct Types<'t> {
    finder: pdb::TypeFinder<'t>,
    /// Class key -> the index of its full definition.
    full: HashMap<String, pdb::TypeIndex>,
    ptr: u64,
}

impl<'t> Types<'t> {
    fn data(&self, index: pdb::TypeIndex) -> Option<pdb::TypeData<'t>> {
        self.finder.find(index).ok()?.parse().ok()
    }

    /// The key of a class record, full or forward.
    fn key_of(&self, index: pdb::TypeIndex) -> Option<String> {
        match self.data(index)? {
            pdb::TypeData::Class(c) => Some(match c.unique_name {
                Some(u) => class_key_of_unique(&u.to_string()),
                None => c.name.to_string().into_owned(),
            }),
            pdb::TypeData::Union(u) => Some(match u.unique_name {
                Some(n) => class_key_of_unique(&n.to_string()),
                None => u.name.to_string().into_owned(),
            }),
            _ => None,
        }
    }

    fn name(&self, index: pdb::TypeIndex, depth: u32) -> String {
        if depth > MAX_TYPE_DEPTH {
            return "…".into();
        }
        match self.data(index) {
            Some(pdb::TypeData::Primitive(p)) => {
                let base = primitive_name(p.kind);
                if p.indirection.is_some() {
                    format!("{base}*")
                } else {
                    base.to_string()
                }
            }
            Some(pdb::TypeData::Pointer(p)) => {
                let inner = self.name(p.underlying_type, depth + 1);
                let mark = if p.attributes.is_reference() {
                    "&"
                } else {
                    "*"
                };
                let cv = if p.attributes.is_const() {
                    " const"
                } else {
                    ""
                };
                format!("{inner}{mark}{cv}")
            }
            Some(pdb::TypeData::Modifier(m)) => {
                let mut s = String::new();
                if m.constant {
                    s.push_str("const ");
                }
                if m.volatile {
                    s.push_str("volatile ");
                }
                s + &self.name(m.underlying_type, depth + 1)
            }
            Some(pdb::TypeData::Class(c)) => c.name.to_string().into_owned(),
            Some(pdb::TypeData::Union(u)) => u.name.to_string().into_owned(),
            Some(pdb::TypeData::Enumeration(e)) => e.name.to_string().into_owned(),
            Some(pdb::TypeData::Array(a)) => format!(
                "{}[{}]",
                self.name(a.element_type, depth + 1),
                a.dimensions.last().copied().unwrap_or(0)
            ),
            Some(pdb::TypeData::Bitfield(b)) => {
                format!("{}:{}", self.name(b.underlying_type, depth + 1), b.length)
            }
            Some(pdb::TypeData::Procedure(p)) => format!(
                "{} ({})",
                p.return_type
                    .map_or_else(|| "void".to_string(), |r| self.name(r, depth + 1)),
                self.arguments(p.argument_list, depth + 1)
            ),
            Some(pdb::TypeData::MemberFunction(m)) => self.prototype(&m, depth + 1),
            _ => format!("<{}>", index.0),
        }
    }

    fn arguments(&self, list: pdb::TypeIndex, depth: u32) -> String {
        match self.data(list) {
            Some(pdb::TypeData::ArgumentList(a)) => a
                .arguments
                .iter()
                .map(|t| self.name(*t, depth))
                .collect::<Vec<_>>()
                .join(","),
            _ => "?".into(),
        }
    }

    /// `ret __cc (args) [this]`, from an `LF_MFUNCTION`.
    fn prototype(&self, m: &pdb::MemberFunctionType, depth: u32) -> String {
        format!(
            "{} {} ({}){}",
            self.name(m.return_type, depth),
            cv_name(m.attributes.calling_convention()),
            self.arguments(m.argument_list, depth),
            if m.this_pointer_type.is_some() {
                ""
            } else {
                " static"
            }
        )
    }

    fn size(&self, index: pdb::TypeIndex, depth: u32) -> u64 {
        if depth > MAX_TYPE_DEPTH {
            return 0;
        }
        match self.data(index) {
            Some(pdb::TypeData::Primitive(p)) => {
                if p.indirection.is_some() {
                    self.ptr
                } else {
                    primitive_size(p.kind)
                }
            }
            Some(pdb::TypeData::Pointer(_)) => self.ptr,
            Some(pdb::TypeData::Modifier(m)) => self.size(m.underlying_type, depth + 1),
            Some(pdb::TypeData::Class(c)) => {
                if c.properties.forward_reference() {
                    self.key_of(index)
                        .and_then(|k| self.full.get(&k).copied())
                        .map_or(0, |full| self.size(full, depth + 1))
                } else {
                    c.size
                }
            }
            Some(pdb::TypeData::Union(u)) => {
                if u.properties.forward_reference() {
                    self.key_of(index)
                        .and_then(|k| self.full.get(&k).copied())
                        .map_or(0, |full| self.size(full, depth + 1))
                } else {
                    u.size
                }
            }
            Some(pdb::TypeData::Enumeration(e)) => self.size(e.underlying_type, depth + 1),
            Some(pdb::TypeData::Array(a)) => a.dimensions.last().copied().unwrap_or(0).into(),
            Some(pdb::TypeData::Bitfield(b)) => self.size(b.underlying_type, depth + 1),
            _ => 0,
        }
    }

    /// Every field of a field list, continuations followed.
    fn fields(&self, mut list: Option<pdb::TypeIndex>) -> Vec<pdb::TypeData<'t>> {
        let mut out = Vec::new();
        let mut hops = 0;
        while let Some(index) = list {
            hops += 1;
            if hops > 64 {
                break;
            }
            match self.data(index) {
                Some(pdb::TypeData::FieldList(f)) => {
                    out.extend(f.fields);
                    list = f.continuation;
                }
                _ => break,
            }
        }
        out
    }
}

fn cv_name(cc: u8) -> &'static str {
    match cc {
        0x00 | 0x01 => "__cdecl",
        0x02 | 0x03 => "__pascal",
        0x04 | 0x05 => "__fastcall",
        0x07 | 0x08 => "__stdcall",
        0x0b => "__thiscall",
        0x16 => "__clrcall",
        0x18 => "__vectorcall",
        _ => "__other",
    }
}

fn primitive_name(kind: pdb::PrimitiveKind) -> &'static str {
    use pdb::PrimitiveKind as K;
    match kind {
        K::NoType => "...",
        K::Void => "void",
        K::Char | K::RChar | K::I8 => "char",
        K::UChar | K::U8 => "unsigned char",
        K::WChar => "wchar_t",
        K::RChar16 => "char16_t",
        K::RChar32 => "char32_t",
        K::Short | K::I16 => "short",
        K::UShort | K::U16 => "unsigned short",
        K::Long => "long",
        K::ULong => "unsigned long",
        K::I32 => "int",
        K::U32 => "unsigned int",
        K::Quad | K::I64 => "__int64",
        K::UQuad | K::U64 => "unsigned __int64",
        K::F32 => "float",
        K::F64 => "double",
        K::F80 => "long double",
        K::Bool8 => "bool",
        K::HRESULT => "HRESULT",
        _ => "?",
    }
}

fn primitive_size(kind: pdb::PrimitiveKind) -> u64 {
    use pdb::PrimitiveKind as K;
    match kind {
        K::NoType | K::Void => 0,
        K::Char | K::UChar | K::RChar | K::I8 | K::U8 | K::Bool8 => 1,
        K::WChar | K::RChar16 | K::Short | K::UShort | K::I16 | K::U16 | K::F16 | K::Bool16 => 2,
        K::RChar32 | K::Long | K::ULong | K::I32 | K::U32 | K::F32 | K::Bool32 | K::HRESULT => 4,
        K::Quad | K::UQuad | K::I64 | K::U64 | K::F64 | K::Bool64 | K::Complex32 => 8,
        K::F80 => 10,
        K::Octa | K::UOcta | K::I128 | K::U128 | K::F128 | K::Complex64 => 16,
        _ => 0,
    }
}

/// A `FieldAttributes` method property (`CV_methodprop_e`): the crate keeps
/// the word private and names only four of the seven values, so it is read
/// back from the `Debug` form (`FieldAttributes(<n>)`).
fn method_property(attributes: pdb::FieldAttributes) -> u16 {
    let text = format!("{attributes:?}");
    let raw: u16 = text
        .trim_start_matches("FieldAttributes(")
        .trim_end_matches(')')
        .parse()
        .unwrap_or(0);
    (raw & 0x1c) >> 2
}

/// A virtual method of one class, as its field list states it.
struct VMethod {
    name: String,
    /// `vbaseoff` of an introducing method, in bytes.
    vtable_offset: Option<u32>,
    intro: bool,
    pure: bool,
    proto: String,
}

fn vmethods_of(types: &Types<'_>, fields: &[pdb::TypeData<'_>]) -> Vec<VMethod> {
    let mut out = Vec::new();
    let mut push =
        |name: &str, attributes: pdb::FieldAttributes, ty: pdb::TypeIndex, off: Option<u32>| {
            let prop = method_property(attributes);
            // 1 virtual, 4 intro, 5 pure virtual, 6 pure intro.
            if !matches!(prop, 1 | 4 | 5 | 6) {
                return;
            }
            let proto = match types.data(ty) {
                Some(pdb::TypeData::MemberFunction(m)) => types.prototype(&m, 0),
                _ => String::new(),
            };
            out.push(VMethod {
                name: name.to_string(),
                vtable_offset: off,
                intro: matches!(prop, 4 | 6),
                pure: matches!(prop, 5 | 6),
                proto,
            });
        };
    for field in fields {
        match field {
            pdb::TypeData::Method(m) => {
                push(
                    &m.name.to_string(),
                    m.attributes,
                    m.method_type,
                    m.vtable_offset,
                );
            }
            pdb::TypeData::OverloadedMethod(o) => {
                if let Some(pdb::TypeData::MethodList(list)) = types.data(o.method_list) {
                    for entry in list.methods {
                        push(
                            &o.name.to_string(),
                            entry.attributes,
                            entry.method_type,
                            entry.vtable_offset,
                        );
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// The symbol side of a PDB: publics, data, procedures, thunks, lines.
#[derive(Default)]
struct Symbols {
    /// rva -> public names.
    publics: BTreeMap<u32, Vec<String>>,
    /// Every symbol start: publics, data, procedures, thunks.
    starts: BTreeSet<u32>,
    /// rva -> procedure names.
    procedures: BTreeMap<u32, Vec<String>>,
    /// (rva, name) of each thunk.
    thunks: Vec<(u32, String)>,
    /// line -> (rva, length) of the code the line records give it, for the
    /// source file named by `--source`.
    lines: BTreeMap<u32, Vec<(u32, u32)>>,
}

fn read_symbols(
    pdb: &mut pdb::PDB<'_, std::fs::File>,
    source_name: Option<&str>,
) -> Result<Symbols, String> {
    let map = pdb.address_map().map_err(|e| e.to_string())?;
    let strings = pdb.string_table().ok();
    let mut out = Symbols::default();
    let globals = pdb.global_symbols().map_err(|e| e.to_string())?;
    let mut iter = globals.iter();
    while let Ok(Some(symbol)) = iter.next() {
        match symbol.parse() {
            Ok(pdb::SymbolData::Public(p)) => {
                if let Some(rva) = p.offset.to_rva(&map) {
                    out.publics
                        .entry(rva.0)
                        .or_default()
                        .push(p.name.to_string().into_owned());
                    out.starts.insert(rva.0);
                }
            }
            Ok(pdb::SymbolData::Data(d)) => {
                if let Some(rva) = d.offset.to_rva(&map) {
                    out.starts.insert(rva.0);
                }
            }
            _ => {}
        }
    }
    let dbi = pdb.debug_information().map_err(|e| e.to_string())?;
    let mut modules = dbi.modules().map_err(|e| e.to_string())?;
    while let Ok(Some(module)) = modules.next() {
        let Ok(Some(info)) = pdb.module_info(&module) else {
            continue;
        };
        if let Ok(mut symbols) = info.symbols() {
            while let Ok(Some(symbol)) = symbols.next() {
                match symbol.parse() {
                    Ok(pdb::SymbolData::Procedure(p)) => {
                        if let Some(rva) = p.offset.to_rva(&map) {
                            out.procedures
                                .entry(rva.0)
                                .or_default()
                                .push(p.name.to_string().into_owned());
                            out.starts.insert(rva.0);
                        }
                    }
                    Ok(pdb::SymbolData::Thunk(t)) => {
                        if let Some(rva) = t.offset.to_rva(&map) {
                            out.thunks.push((rva.0, t.name.to_string().into_owned()));
                            out.starts.insert(rva.0);
                        }
                    }
                    Ok(pdb::SymbolData::Data(d)) => {
                        if let Some(rva) = d.offset.to_rva(&map) {
                            out.starts.insert(rva.0);
                        }
                    }
                    _ => {}
                }
            }
        }
        let (Some(wanted), Some(strings)) = (source_name, strings.as_ref()) else {
            continue;
        };
        let Ok(program) = info.line_program() else {
            continue;
        };
        let mut lines = program.lines();
        while let Ok(Some(line)) = lines.next() {
            let Ok(file) = program.get_file_info(line.file_index) else {
                continue;
            };
            let Ok(name) = file.name.to_string_lossy(strings) else {
                continue;
            };
            if !name.to_ascii_lowercase().ends_with(wanted) {
                continue;
            }
            if let Some(rva) = line.offset.to_rva(&map) {
                out.lines
                    .entry(line.line_start)
                    .or_default()
                    .push((rva.0, line.length.unwrap_or(0)));
            }
        }
    }
    Ok(out)
}

/// The `// @site` lines of a witness source: (line, id, target names).
fn sites_of(source: &str) -> Vec<(u32, String, Vec<String>)> {
    let mut out = Vec::new();
    for (i, line) in source.lines().enumerate() {
        let Some((code, marker)) = line.split_once("// @site ") else {
            continue;
        };
        // A marker inside a comment (this format's own description) is
        // not a site: the call must be code on the same line.
        let code = code.trim();
        if code.is_empty() || code.starts_with("//") {
            continue;
        }
        let Some((id, targets)) = marker.split_once(':') else {
            continue;
        };
        let targets = targets
            .split(';')
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();
        out.push((
            u32::try_from(i + 1).unwrap_or(0),
            id.trim().to_string(),
            targets,
        ));
    }
    out
}

/// The first indirect call or indirect jump (a tail call) in the code the
/// line records give a line, and the vftable offset it reads: the
/// displacement of `call [reg+disp]`, or, for `call reg`, of the last
/// `mov reg, [reg2+disp]` before it on the line. `None` for the offset when
/// neither shape is there.
fn indirect_call_in(image: &PeImage, ranges: &[(u32, u32)]) -> Option<(u32, Option<u32>)> {
    use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind, Register};
    let bitness = if image.is_64_bit() { 64 } else { 32 };
    let mut ranges = ranges.to_vec();
    ranges.sort_unstable();
    let mut before: Vec<iced_x86::Instruction> = Vec::new();
    let displacement = |insn: &iced_x86::Instruction| -> Option<u32> {
        (insn.memory_base() != Register::None
            && insn.memory_base() != Register::RIP
            && insn.memory_index() == Register::None)
            .then(|| u32::try_from(insn.memory_displacement64()).ok())
            .flatten()
    };
    for (rva, len) in ranges {
        let bytes = image.image().get(rva as usize..(rva + len) as usize)?;
        let mut decoder = Decoder::with_ip(
            bitness,
            &bytes,
            image.base() + u64::from(rva),
            DecoderOptions::NONE,
        );
        while decoder.can_decode() {
            let insn = decoder.decode();
            if matches!(
                insn.flow_control(),
                FlowControl::IndirectCall | FlowControl::IndirectBranch
            ) {
                let at = u32::try_from(insn.ip() - image.base()).ok()?;
                let offset = match insn.op0_kind() {
                    OpKind::Memory => displacement(&insn),
                    OpKind::Register => {
                        let target = insn.op0_register().full_register();
                        before
                            .iter()
                            .rev()
                            .find(|p| {
                                p.mnemonic() == Mnemonic::Mov
                                    && p.op0_kind() == OpKind::Register
                                    && p.op0_register().full_register() == target
                            })
                            .filter(|p| p.op1_kind() == OpKind::Memory)
                            .and_then(displacement)
                    }
                    _ => None,
                };
                return Some((at, offset));
            }
            before.push(insn);
        }
    }
    None
}

/// The truth of one image, as text in the `eval.rs` format, and the notes
/// on what could not be settled.
fn extract_truth(
    image_path: &Path,
    pdb_path: &Path,
    source: Option<&Path>,
    label: &str,
) -> Result<(String, Vec<String>), String> {
    let bytes = std::fs::read(image_path).map_err(|e| e.to_string())?;
    let image = PeImage::load(&bytes).map_err(|e| e.to_string())?;
    let ptr: u32 = if image.is_64_bit() { 8 } else { 4 };
    let file = std::fs::File::open(pdb_path).map_err(|e| e.to_string())?;
    let mut pdb = pdb::PDB::open(file).map_err(|e| e.to_string())?;
    // The PDB must be the image's: its GUID is the one the image's `RSDS`
    // record names. A PDB of another build is truth about another binary.
    let wanted = rdex::pe_debug::read_pe_debug_directory(&image)
        .map_err(|e| format!("debug directory: {e}"))?
        .into_iter()
        .find_map(|entry| match entry.payload {
            rdex::pe_debug::DebugPayload::CodeView(info) => Some(info.guid),
            _ => None,
        })
        .ok_or("the image names no PDB (no RSDS record)")?;
    let have = pdb
        .pdb_information()
        .map_err(|e| e.to_string())?
        .guid
        .to_bytes_le();
    if have != wanted {
        return Err(format!(
            "{} is not this image's PDB: GUID {have:02x?}, the image names {wanted:02x?}",
            pdb_path.display()
        ));
    }
    let source_text = match source {
        Some(p) => Some(std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?),
        None => None,
    };
    let source_name = source
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().to_ascii_lowercase());
    let symbols = read_symbols(&mut pdb, source_name.as_deref())?;
    let tpi = pdb.type_information().map_err(|e| e.to_string())?;
    let mut finder = tpi.finder();
    let mut iter = tpi.iter();
    let mut full: HashMap<String, pdb::TypeIndex> = HashMap::new();
    while let Ok(Some(t)) = iter.next() {
        finder.update(&iter);
        if let Ok(pdb::TypeData::Class(c)) = t.parse()
            && !c.properties.forward_reference()
        {
            let key = match c.unique_name {
                Some(u) => class_key_of_unique(&u.to_string()),
                None => c.name.to_string().into_owned(),
            };
            full.entry(key).or_insert(t.index());
        }
    }
    let types = Types {
        finder,
        full,
        ptr: u64::from(ptr),
    };
    let mut notes = Vec::new();
    let mut lines: BTreeSet<String> = BTreeSet::new();

    // The vftables: every `??_7` public, its slots read from the image.
    let mut universe: BTreeSet<String> = BTreeSet::new();
    let mut vt_lines = Vec::new();
    let mut slot_lines = Vec::new();
    let all_publics: BTreeSet<&str> = symbols
        .publics
        .values()
        .flatten()
        .map(String::as_str)
        .collect();
    let name_at = |rva: u32| -> String {
        if let Some(n) = symbols.procedures.get(&rva).and_then(|v| v.first()) {
            return n.clone();
        }
        if let Some((_, n)) = symbols.thunks.iter().find(|(r, _)| *r == rva) {
            return format!("[thunk]{n}");
        }
        symbols
            .publics
            .get(&rva)
            .and_then(|v| v.first())
            .map(|n| rdex::demangle::msvc(n).unwrap_or_else(|_| n.clone()))
            .unwrap_or_else(|| "-".to_string())
    };
    let (mut no_class, mut no_record) = (0usize, 0usize);
    for (&rva, names) in &symbols.publics {
        for symbol in names.iter().filter(|n| n.starts_with("??_7")) {
            let Some(class) = class_key_of_vftable(symbol) else {
                no_class += 1;
                continue;
            };
            let rtti = all_publics.contains(format!("??_R4{}", &symbol[4..]).as_str());
            let next = symbols
                .starts
                .range(rva + 1..)
                .next()
                .copied()
                .unwrap_or(u32::MAX);
            let mut count = 0u32;
            while count < MAX_TRUTH_SLOTS {
                let at = rva + count * ptr;
                if at >= next {
                    break;
                }
                let word = if ptr == 8 {
                    image.image().read_u64(at as usize)
                } else {
                    image.image().read_u32(at as usize).map(u64::from)
                };
                let Some(target) = word
                    .and_then(|w| w.checked_sub(image.base()))
                    .and_then(|r| u32::try_from(r).ok())
                    .filter(|r| image.is_code_rva(*r))
                else {
                    break;
                };
                slot_lines.push(format!(
                    "slot\t{rva:08x}\t{count}\t{target:08x}\ttarget={}",
                    name_at(target)
                ));
                count += 1;
            }
            universe.insert(class.clone());
            vt_lines.push(format!(
                "vtable\t{rva:08x}\t{symbol}\tclass={class}\trtti={}\tslots={count}",
                u8::from(rtti)
            ));
        }
    }
    // Two `??_7` at one address (ICF): one slot list, written once.
    slot_lines.sort();
    slot_lines.dedup();

    // The classes with a vftable, and what their records say.
    let mut vmethods_by_class: BTreeMap<String, Vec<VMethod>> = BTreeMap::new();
    let mut bases_by_class: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for key in &universe {
        let Some(&index) = types.full.get(key) else {
            no_record += 1;
            continue;
        };
        let Some(pdb::TypeData::Class(c)) = types.data(index) else {
            continue;
        };
        lines.insert(format!(
            "class\t{key}\tname={}\tsize={}",
            c.name.to_string(),
            c.size
        ));
        let fields = types.fields(c.fields);
        for field in &fields {
            match field {
                pdb::TypeData::BaseClass(b) => {
                    if let Some(base) = types.key_of(b.base_class) {
                        lines.insert(format!(
                            "base\t{key}\t{base}\tvirtual=0\toffset={}",
                            b.offset
                        ));
                        bases_by_class.entry(key.clone()).or_default().push(base);
                    }
                }
                pdb::TypeData::VirtualBaseClass(v) if v.direct => {
                    if let Some(base) = types.key_of(v.base_class) {
                        lines.insert(format!(
                            "base\t{key}\t{base}\tvirtual=1\tvbptr={}\tvbindex={}",
                            v.base_pointer_offset, v.virtual_base_offset
                        ));
                        bases_by_class.entry(key.clone()).or_default().push(base);
                    }
                }
                pdb::TypeData::Member(m) => {
                    lines.insert(format!(
                        "field\t{key}\t{}\toffset={}\twidth={}\ttype={}",
                        m.name.to_string(),
                        m.offset,
                        types.size(m.field_type, 0),
                        types.name(m.field_type, 0)
                    ));
                }
                _ => {}
            }
        }
        vmethods_by_class.insert(key.clone(), vmethods_of(&types, &fields));
    }
    if no_class > 0 {
        notes.push(format!(
            "{no_class} `??_7` names with no class the key reads (left out)"
        ));
    }
    if no_record > 0 {
        notes.push(format!(
            "{no_record} vftable classes with no full class record in the type stream"
        ));
    }
    // Slot of each virtual method: an introducing one's own `vbaseoff`, an
    // override's the slot of the first base method of its name.
    for (key, methods) in &vmethods_by_class {
        for m in methods {
            let slot = match m.vtable_offset {
                Some(off) => Some(off / ptr),
                None => inherited_slot(&types, key, &m.name, &bases_by_class, ptr),
            };
            lines.insert(format!(
                "vmethod\t{key}\t{}\tslot={}\tintro={}\tpure={}\tproto={}",
                m.name,
                slot.map_or_else(|| "?".to_string(), |s| s.to_string()),
                u8::from(m.intro),
                u8::from(m.pure),
                m.proto
            ));
        }
    }

    // The call sites of the witness. Each target is a group: the function
    // and every adjustor or vtordisp thunk to it, any of which a vftable
    // slot may hold.
    let mut site_lines = Vec::new();
    if let Some(text) = &source_text {
        for (line, id, targets) in sites_of(text) {
            let call = symbols
                .lines
                .get(&line)
                .and_then(|ranges| indirect_call_in(&image, ranges));
            let mut groups = Vec::new();
            for t in &targets {
                let mut rvas = BTreeSet::new();
                for (rva, names) in &symbols.procedures {
                    if names.iter().any(|n| n == t) {
                        rvas.insert(*rva);
                    }
                }
                for (rva, names) in &symbols.publics {
                    for n in names {
                        let Ok(text) = rdex::demangle::msvc(n) else {
                            continue;
                        };
                        if text.contains("[thunk]:")
                            && (text.contains(&format!("{t}`adjustor{{"))
                                || text.contains(&format!("{t}`vtordisp{{")))
                        {
                            rvas.insert(*rva);
                        }
                    }
                }
                if rvas.is_empty() {
                    notes.push(format!("site {id}: target `{t}` is at no address"));
                    continue;
                }
                groups.push(
                    rvas.iter()
                        .map(|r| format!("{r:08x}"))
                        .collect::<Vec<_>>()
                        .join("/"),
                );
            }
            let (call, offset) = match call {
                Some((at, offset)) => (format!("{at:08x}"), offset),
                None => {
                    notes.push(format!(
                        "site {id} (line {line}): no indirect call in the line's code (devirtualised, inlined or folded)"
                    ));
                    ("-".to_string(), None)
                }
            };
            let slot = offset
                .filter(|o| o % ptr == 0)
                .map_or_else(|| "-".to_string(), |o| (o / ptr).to_string());
            site_lines.push(format!(
                "site\t{id}\tcall={call}\tslot={slot}\ttargets={}\tnames={}",
                groups.join(","),
                targets.join(";")
            ));
        }
    }

    let mut text = format!(
        "# The class-recovery truth of {label} (task CLASS-EVAL), read from {} by examples/class_eval.rs --extract; format in tests/class_witness/eval.rs.\nbinary\t{label}\tmachine={}\tptr={ptr}\n",
        pdb_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        arch_of(&image)
    );
    for l in lines
        .iter()
        .chain(&vt_lines)
        .chain(&slot_lines)
        .chain(&site_lines)
    {
        text.push_str(l);
        text.push('\n');
    }
    Ok((text, notes))
}

/// The slot of `name` in the nearest base of `class` that has a virtual
/// method of that name with a slot, breadth first.
fn inherited_slot(
    types: &Types<'_>,
    class: &str,
    name: &str,
    bases_by_class: &BTreeMap<String, Vec<String>>,
    ptr: u32,
) -> Option<u32> {
    let mut queue: std::collections::VecDeque<String> =
        bases_of(types, class, bases_by_class).into();
    let mut seen = BTreeSet::new();
    while let Some(base) = queue.pop_front() {
        if !seen.insert(base.clone()) || seen.len() > 256 {
            continue;
        }
        let Some(&index) = types.full.get(&base) else {
            continue;
        };
        let Some(pdb::TypeData::Class(c)) = types.data(index) else {
            continue;
        };
        let fields = types.fields(c.fields);
        for m in vmethods_of(types, &fields) {
            // A destructor overrides its base's destructor, whose name differs.
            let same = m.name == name || (m.name.starts_with('~') && name.starts_with('~'));
            if same && let Some(off) = m.vtable_offset {
                return Some(off / ptr);
            }
        }
        queue.extend(bases_of(types, &base, bases_by_class));
    }
    None
}

/// The direct bases of a class, from the map when the class is in the
/// universe, else from its record.
fn bases_of(
    types: &Types<'_>,
    class: &str,
    bases_by_class: &BTreeMap<String, Vec<String>>,
) -> Vec<String> {
    if let Some(b) = bases_by_class.get(class) {
        return b.clone();
    }
    let Some(&index) = types.full.get(class) else {
        return Vec::new();
    };
    let Some(pdb::TypeData::Class(c)) = types.data(index) else {
        return Vec::new();
    };
    types
        .fields(c.fields)
        .iter()
        .filter_map(|f| match f {
            pdb::TypeData::BaseClass(b) => types.key_of(b.base_class),
            pdb::TypeData::VirtualBaseClass(v) if v.direct => types.key_of(v.base_class),
            _ => None,
        })
        .collect()
}
