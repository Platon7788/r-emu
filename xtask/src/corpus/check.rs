//! `cargo xtask corpus-check` (task DUMP-CORPUS): every dump of the
//! manifest against its truths, counts only. No address, path inside a
//! process or byte of a dump is printed, so the report of a real process
//! can be pasted anywhere.
//!
//! With `--inject <kind>` (or `all`), each comparator is run a second time
//! over the same live facts with one known difference injected (a dropped
//! block, a flipped state, a zeroed page, a dropped stream, a changed CV
//! record), and the command fails if the comparator's count did not move:
//! the comparator that cannot fail, caught on real data.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use super::cdb::{self, CdbHeap, CdbHeapKind};
use super::compare::{self, Injection};
use super::dumpfacts::{self, BlockFact, Facts};
use super::manifest::{self, Row};
use super::run::{DEFAULT_CORPUS, cdb_heaps, facts_path};
use super::truth::{self, Truth};

struct Options {
    corpus: PathBuf,
    inject: Vec<Injection>,
    refresh_cdb: bool,
    /// Re-read every dump with rdex's extractor first (`--refresh-facts`).
    refresh_facts: bool,
}

fn parse_args(args: &[String]) -> Result<Options, String> {
    let mut o = Options {
        corpus: PathBuf::from(DEFAULT_CORPUS),
        inject: Vec::new(),
        refresh_cdb: false,
        refresh_facts: false,
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--corpus" => o.corpus = PathBuf::from(it.next().ok_or("--corpus needs a value")?),
            "--refresh-cdb" => o.refresh_cdb = true,
            "--refresh-facts" => o.refresh_facts = true,
            "--inject" => {
                let v = it.next().ok_or("--inject needs a kind")?;
                if v == "all" {
                    o.inject = Injection::ALL.to_vec();
                } else {
                    o.inject.push(Injection::parse(v).ok_or_else(|| {
                        format!(
                            "--inject {v}: one of all, {}",
                            Injection::ALL.map(Injection::name).join(", ")
                        )
                    })?);
                }
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok(o)
}

pub(crate) fn run_corpus_check(args: &[String]) -> ExitCode {
    let o = match parse_args(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("xtask corpus-check: {e}");
            return ExitCode::from(2);
        }
    };
    match run_check(&o) {
        Ok((report, failures)) => {
            print!("{report}");
            let path = o.corpus.join("check-report.txt");
            if let Err(e) = std::fs::write(&path, &report) {
                eprintln!("xtask corpus-check: {}: {e}", path.display());
            }
            if failures.is_empty() {
                ExitCode::SUCCESS
            } else {
                for f in &failures {
                    eprintln!("xtask corpus-check: FAILED: {f}");
                }
                ExitCode::from(1)
            }
        }
        Err(e) => {
            eprintln!("xtask corpus-check: {e}");
            ExitCode::from(1)
        }
    }
}

/// What one injection did to one comparator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum InjectOutcome {
    Reported,
    NotReported,
    /// The injection could not be made or measured, and why.
    Skipped(String),
}

/// Every comparator's units compared, skips by reason and injections:
/// what the command's exit is decided from.
#[derive(Debug, Clone, Default)]
pub(crate) struct Totals {
    /// Comparator to units compared.
    pub compared: BTreeMap<&'static str, usize>,
    /// Comparator to skip reason to count.
    pub skipped: BTreeMap<&'static str, BTreeMap<String, usize>>,
    /// `(process, comparator, injection, outcome)`.
    pub injections: Vec<(String, &'static str, &'static str, InjectOutcome)>,
    /// Named conditions that fail the run by themselves.
    pub flags: Vec<String>,
}

impl Totals {
    pub(crate) fn compared(&mut self, comparator: &'static str, units: usize) {
        *self.compared.entry(comparator).or_default() += units;
    }

    pub(crate) fn skip(&mut self, comparator: &'static str, reason: impl Into<String>) {
        *self
            .skipped
            .entry(comparator)
            .or_default()
            .entry(reason.into())
            .or_default() += 1;
    }

    /// Why the run fails: empty when it passes.
    ///
    /// - Nothing compared, by any comparator: a run that measured nothing
    ///   is never a pass.
    /// - Any flag (a bound the run exceeded).
    /// - Under `--inject`: every injection that was skipped or not
    ///   reported, by name, and every comparator that compared units but
    ///   has no reported injection: a comparator not shown able to fail.
    pub(crate) fn verdict(&self, injecting: bool) -> Vec<String> {
        let mut v = Vec::new();
        if self.compared.values().sum::<usize>() == 0 {
            v.push("nothing was compared: no comparator compared a single unit".into());
        }
        v.extend(self.flags.iter().cloned());
        if injecting {
            for (process, comparator, injection, outcome) in &self.injections {
                match outcome {
                    InjectOutcome::Reported => {}
                    InjectOutcome::NotReported => v.push(format!(
                        "{process}: inject {injection}: {comparator} did not report it"
                    )),
                    InjectOutcome::Skipped(reason) => v.push(format!(
                        "{process}: inject {injection}: {comparator}: SKIPPED: {reason}"
                    )),
                }
            }
            for (comparator, &units) in &self.compared {
                let shown = self
                    .injections
                    .iter()
                    .any(|(_, c, _, o)| c == comparator && *o == InjectOutcome::Reported);
                if units > 0 && !shown {
                    v.push(format!(
                        "{comparator}: compared {units} units, but no injection was reported by it"
                    ));
                }
            }
        }
        v
    }

    /// One line per comparator: units compared, skips by reason, and the
    /// injections reported, not reported and skipped.
    fn render(&self) -> String {
        let mut names: std::collections::BTreeSet<&'static str> =
            self.compared.keys().copied().collect();
        names.extend(self.skipped.keys().copied());
        names.extend(self.injections.iter().map(|(_, c, _, _)| *c));
        let mut s = String::from("\n== totals\n");
        for name in names {
            let count = |want: fn(&InjectOutcome) -> bool| {
                self.injections
                    .iter()
                    .filter(|(_, c, _, o)| *c == name && want(o))
                    .count()
            };
            let _ = writeln!(
                s,
                "  {name}: {} units compared; skipped {:?}; injections {} reported, {} not reported, {} skipped",
                self.compared.get(name).copied().unwrap_or(0),
                self.skipped.get(name).cloned().unwrap_or_default(),
                count(|o| *o == InjectOutcome::Reported),
                count(|o| *o == InjectOutcome::NotReported),
                count(|o| matches!(o, InjectOutcome::Skipped(_))),
            );
        }
        for f in &self.flags {
            let _ = writeln!(s, "  FLAG: {f}");
        }
        s
    }
}

/// The report and the reasons the run fails.
fn run_check(o: &Options) -> Result<(String, Vec<String>), String> {
    let (mut report, totals) = check(o)?;
    report.push_str(&totals.render());
    let failures = totals.verdict(!o.inject.is_empty());
    for f in &failures {
        let _ = writeln!(report, "  FAILED: {f}");
    }
    Ok((report, failures))
}

// The comparators, by the names the totals and the verdict use.
const C_TRUTH: &str = "rdex vs HeapWalk";
const C_OBJECTS: &str = "objects vs truth";
const C_CENSUS: &str = "census vs truth";
const C_PROCESS: &str = "modules and threads vs truth";
const C_CDB: &str = "rdex vs cdb";
const C_ARBITRATION: &str = "HeapWalk arbitration";
const C_PAGES: &str = "writer pages";
const C_ZERO: &str = "fabricated zeros";
const C_STREAMS: &str = "writer streams";
const C_MODULES: &str = "writer module identity";
const C_STABILITY: &str = "stability pair";
const C_STACK: &str = "stack words";
const C_SPEC: &str = "matrix spec";

/// The most zero pages, per writer of a parked witness, the full-memory
/// writers may disagree on before the run is flagged. The witness parks
/// with every heap locked; what still moves is a page or a stack word of
/// its own (a thread-pool stack): measured 2026-10-02, with every
/// full-memory writer judging, 0 zero pages and 0 to 11 stack words per
/// writer.
const ZERO_UNSTABLE_BOUND: usize = 16;
/// The same bound for 32-bit stack words.
const STACK_UNSTABLE_BOUND: usize = 256;

/// Whether a row's writer captured all the process's memory.
fn is_full(row: &Row) -> bool {
    row.flags.starts_with("full=") || row.flags == "/ma" || row.flags == "/mf"
}

/// A parked witness does not move: more pages or stack words the
/// full-memory writers disagree on than the bound is a run whose judges
/// disagree, and it fails. A real process is not parked, so its counts are
/// reported and not bounded.
fn unstable_flags(process: &str, r: &compare::WriterReport) -> Vec<String> {
    let mut flags = Vec::new();
    if !process.starts_with("witness:") {
        return flags;
    }
    if r.zero_unstable > ZERO_UNSTABLE_BOUND {
        flags.push(format!(
            "{process}: {}: {} zero pages unstable among the full-memory writers, over the bound {ZERO_UNSTABLE_BOUND}",
            r.label, r.zero_unstable
        ));
    }
    if r.stack_unstable > STACK_UNSTABLE_BOUND {
        flags.push(format!(
            "{process}: {}: {} stack words unstable among the full-memory writers, over the bound {STACK_UNSTABLE_BOUND}",
            r.label, r.stack_unstable
        ));
    }
    flags
}

fn writer_inputs(dumps: &[Dump]) -> Vec<compare::WriterInput<'_>> {
    dumps
        .iter()
        .map(|d| compare::WriterInput {
            label: d.label.clone(),
            facts: &d.facts,
            full: is_full(&d.row),
        })
        .collect()
}

/// One dump with everything read for it.
struct Dump {
    row: Row,
    label: String,
    facts: Facts,
    /// cdb's heap list and walk, or the named reason there is none.
    cdb: Result<CdbView, String>,
}

fn read_bounded(path: &Path, max: u64) -> Result<String, String> {
    let len = std::fs::metadata(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .len();
    if len > max {
        return Err(format!(
            "{}: {len} bytes, over the bound {max}",
            path.display()
        ));
    }
    std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn with_ext(dump: &Path, ext: &str) -> PathBuf {
    let mut s = dump.as_os_str().to_owned();
    s.push(ext);
    PathBuf::from(s)
}

/// cdb's cached walk of `dump`, valid only under the key it was taken with.
/// cdb's view of one dump.
struct CdbView {
    listed: Vec<(u64, CdbHeapKind)>,
    walk: BTreeMap<u64, CdbHeap>,
    /// cdb could not list the heaps (no ntdll data in the dump) and walked
    /// the addresses rdex found.
    listed_by_rdex: bool,
}

/// cdb's cached text for `dump`, read only when its key answers for this
/// dump, symbol path, installed cdb (`version`: `None` when cdb is absent)
/// and one of the dump's own ntdll PDBs; a skip, only when its key is this
/// dump's, symbols' and cdb's.
fn cached_cdb(
    corpus: &Path,
    dump: &Path,
    facts: &Facts,
    version: Option<&str>,
    refresh: bool,
) -> Result<CdbView, String> {
    let symbols = cdb::symbol_path(corpus);
    let ntdlls: Vec<String> = facts
        .modules
        .iter()
        .filter(|m| m.name.eq_ignore_ascii_case("ntdll.dll") && m.debug_id != "-")
        .map(|m| m.debug_id.clone())
        .collect();
    let stored = || {
        std::fs::read_to_string(with_ext(dump, ".cdb-key.txt"))
            .ok()
            .and_then(|k| cdb::CacheKey::parse(&k))
    };
    let skipped = || -> Option<String> {
        let text = std::fs::read_to_string(with_ext(dump, ".cdb-skip.txt")).ok()?;
        let (key, reason) = text.split_once('\n')?;
        let fresh = key == super::run::skip_key(&facts.sha256, &symbols, version)
            || (version.is_none() && key.starts_with(&format!("{}\t{symbols}\t", facts.sha256)));
        fresh.then(|| reason.to_string())
    };
    let check_key = |k: &cdb::CacheKey| k.answers(&facts.sha256, &symbols, version, &ntdlls);
    let mut found = stored();
    if refresh || found.is_none() {
        if !refresh {
            if let Some(reason) = skipped() {
                return Err(reason);
            }
            return Err(
                "no cdb walk cached under this dump's hash (run with --refresh-cdb)".into(),
            );
        }
        let fallback: Vec<u64> = facts.heaps.iter().map(|h| h.base).collect();
        cdb_heaps(corpus, dump, &facts.sha256, &fallback);
        found = stored();
        if found.is_none() {
            return Err(skipped().unwrap_or_else(|| "cdb did not finish".into()));
        }
    }
    let key = found.expect("found above");
    if let Err(why) = check_key(&key) {
        return Err(if refresh {
            why
        } else {
            format!("{why} (run with --refresh-cdb)")
        });
    }
    let listed_by_rdex = key.list == "rdex";
    let list = cdb::read_bounded(&with_ext(dump, ".cdb-list.txt"))?;
    let walk_text = cdb::read_bounded(&with_ext(dump, ".cdb-walk.txt"))?;
    if !cdb::walk_complete(&walk_text) {
        return Err("cdb's walk was cut short: no end marker".into());
    }
    if cdb::lacks_ntdll_symbols(&list) {
        return Err("cdb found no symbols for ntdll".into());
    }
    let walk = cdb::parse_walk(&walk_text);
    let listed = if listed_by_rdex {
        walk.keys().map(|&h| (h, CdbHeapKind::Nt)).collect()
    } else {
        cdb::parse_heap_list(&list)
    };
    if listed.is_empty() {
        let said = list
            .lines()
            .find(|l| l.contains("HEAPEXT") || l.contains("No heaps"))
            .unwrap_or("nothing")
            .trim()
            .to_string();
        return Err(format!("cdb listed no heap (it said: {said})"));
    }
    Ok(CdbView {
        listed,
        walk,
        listed_by_rdex,
    })
}

fn check(o: &Options) -> Result<(String, Totals), String> {
    let rows = manifest::read(&o.corpus.join("manifest.tsv"))?;
    let mut by_process: BTreeMap<String, Vec<Row>> = BTreeMap::new();
    let all_rows = rows.clone();
    // Task K3g: the globals witness's dumps have their own comparator.
    let (globals, rows): (Vec<Row>, Vec<Row>) = rows
        .into_iter()
        .partition(|r| r.process.starts_with("witness:globals-"));
    for r in rows {
        by_process.entry(r.process.clone()).or_default().push(r);
    }
    let mut out = String::new();
    let mut totals = Totals::default();
    // This host's cdb, once: a cached text of another cdb is stale.
    let version = cdb::installed_version(&cdb::cdb_path("x64"));
    let _ = writeln!(
        out,
        "corpus-check: {} processes, {} dumps (counts only)",
        by_process.len(),
        by_process.values().map(Vec::len).sum::<usize>()
    );
    let extractor = if o.refresh_facts && !by_process.is_empty() {
        Some(super::run::build_facts_extractor()?)
    } else {
        None
    };
    let mut reread = Reread {
        corpus: o.corpus.clone(),
        exe: extractor.clone().map(Ok),
    };
    for (process, rows) in &by_process {
        let mut dumps = Vec::new();
        for row in rows {
            let path = o.corpus.join(&row.path);
            if let Some(exe) = &extractor {
                // The witness's probe (its objects' addresses) and word
                // size come from its truth; a real process has neither.
                let (probe, word_bytes) = match row.truth.as_str() {
                    "-" => (None, 8),
                    t => {
                        let truth_path = o.corpus.join(t);
                        let text = read_bounded(&truth_path, truth::MAX_TRUTH_BYTES)?;
                        let parsed = truth::read(&text).map_err(|e| format!("{t}: {e}"))?;
                        let probe = truth_path.with_file_name("probe.txt");
                        std::fs::write(&probe, super::run::probe_addresses(&parsed))
                            .map_err(|e| format!("{}: {e}", probe.display()))?;
                        (Some(probe), parsed.pointer_bytes)
                    }
                };
                super::run::extract_facts(
                    exe,
                    &path,
                    &facts_path(&path),
                    probe.as_deref(),
                    word_bytes,
                )?;
            }
            let text = read_bounded(&facts_path(&path), dumpfacts::MAX_FACTS_BYTES)?;
            let facts = dumpfacts::parse(&text).map_err(|e| format!("{}: {e}", row.path))?;
            if facts.sha256 != row.sha256 {
                return Err(format!(
                    "{}: the facts are of another dump (sha256 differs)",
                    row.path
                ));
            }
            let cdb = cached_cdb(&o.corpus, &path, &facts, version.as_deref(), o.refresh_cdb);
            let label = Path::new(&row.path)
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            dumps.push(Dump {
                row: row.clone(),
                label,
                facts,
                cdb,
            });
        }
        let truth = match rows.first().map(|r| r.truth.as_str()) {
            Some("-") | None => None,
            Some(t) => {
                let text = read_bounded(&o.corpus.join(t), truth::MAX_TRUTH_BYTES)?;
                Some(truth::read(&text).map_err(|e| format!("{t}: {e}"))?)
            }
        };
        process_report(&mut out, &mut totals, process, &dumps, truth.as_ref());
        for &what in &o.inject {
            if matches!(
                what,
                Injection::StripThreadList
                    | Injection::ZeroThreadContext
                    | Injection::LowerStackBase
            ) {
                reread_injection(
                    &mut out,
                    &mut totals,
                    &mut reread,
                    process,
                    &dumps,
                    truth.as_ref(),
                    what,
                );
                continue;
            }
            injection_report(&mut out, &mut totals, process, &dumps, truth.as_ref(), what);
        }
    }
    super::globals::check(
        &o.corpus,
        &globals,
        &mut out,
        &mut totals,
        !o.inject.is_empty(),
    )?;
    spec_report(&mut out, &mut totals, &all_rows, !o.inject.is_empty())?;
    Ok((out, totals))
}

/// The committed matrix spec against the local manifest: the cells it
/// lacks, by process. Under `--inject`, one present cell is dropped and
/// must be named.
fn spec_report(
    out: &mut String,
    totals: &mut Totals,
    rows: &[Row],
    injecting: bool,
) -> Result<(), String> {
    let path = crate::util::workspace_root().join(manifest::SPEC);
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let spec = manifest::parse_spec(&text)?;
    let missing = manifest::missing_cells(&spec, rows);
    totals.compared(C_SPEC, spec.len() - missing.len());
    let mut by_process: BTreeMap<&str, usize> = BTreeMap::new();
    for c in &missing {
        *by_process.entry(c.0.as_str()).or_default() += 1;
    }
    let _ = writeln!(
        out,
        "\n== matrix spec: {} cells, {} taken, {} lacking {by_process:?}",
        spec.len(),
        spec.len() - missing.len(),
        missing.len()
    );
    if injecting {
        let present = rows.iter().find(|r| spec.contains(&manifest::cell_of(r)));
        let outcome = match present {
            None => InjectOutcome::Skipped("no row of the manifest is a spec cell".into()),
            Some(dropped) => {
                let fewer: Vec<Row> = rows.iter().filter(|r| *r != dropped).cloned().collect();
                if manifest::missing_cells(&spec, &fewer).len() > missing.len() {
                    InjectOutcome::Reported
                } else {
                    InjectOutcome::NotReported
                }
            }
        };
        let _ = writeln!(out, "  inject drop-row: {C_SPEC}: {outcome:?}");
        totals
            .injections
            .push(("corpus".into(), C_SPEC, "drop-row", outcome));
    }
    Ok(())
}

fn process_report(
    out: &mut String,
    totals: &mut Totals,
    process: &str,
    dumps: &[Dump],
    truth: Option<&Truth>,
) {
    let _ = writeln!(out, "\n== {process}: {} dumps", dumps.len());
    if let Some(t) = truth {
        let mut storage: BTreeMap<&str, usize> = BTreeMap::new();
        for o in &t.objects {
            *storage.entry(o.storage.as_str()).or_default() += 1;
        }
        let _ = writeln!(
            out,
            "  truth: {} heaps, {} HeapWalk entries ({} after release), {} live objects {storage:?}, {} freed, {} globals, {} decoys, {} modules, {} threads ({} after)",
            t.heaps.len(),
            t.walk.len(),
            t.walk_after.len(),
            t.objects.len(),
            t.freed.len(),
            t.globals.len(),
            t.decoys.len(),
            t.modules.len(),
            t.threads.len(),
            t.threads_after.len()
        );
    }
    for d in dumps {
        let f = &d.facts;
        let _ = writeln!(
            out,
            "  -- {} [{} {} {} {}]: {} bytes, {} ranges, {} pages, {} streams, {} modules, {} threads, {} heaps, {} blocks, {} refusals",
            d.label,
            d.row.writer,
            d.row.flags,
            d.row.arch,
            d.row.moment,
            f.size,
            f.ranges.len(),
            f.pages.len(),
            f.streams.len(),
            f.modules.len(),
            f.threads.len(),
            f.heaps.len(),
            f.blocks.len(),
            f.refusals.len()
        );
        if !f.refusals.is_empty() {
            let mut codes: BTreeMap<String, usize> = BTreeMap::new();
            for (w, _, c) in &f.refusals {
                *codes.entry(format!("{c}@{w}")).or_default() += 1;
            }
            let _ = writeln!(out, "     rdex refusals: {codes:?}");
        }
        if let Some(t) = truth {
            let r = compare::rdex_vs_truth(f, t);
            totals.compared(C_TRUTH, r.blocks_compared);
            if r.blocks_compared == 0 {
                totals.skip(C_TRUTH, "the dump holds none of the truth's heaps");
            }
            let _ = writeln!(
                out,
                "     rdex vs HeapWalk: {}/{} heaps found, {} blocks compared, {} matched, {} state, {} size, {} missing in rdex, {} extra in rdex, {} unstable left out => {} differences",
                r.heaps_listed - r.heaps_missing,
                r.heaps_listed,
                r.blocks_compared,
                r.blocks_matched,
                r.state_differs,
                r.size_differs,
                r.missing_in_rdex,
                r.extra_in_rdex,
                r.unstable,
                r.differences()
            );
            let objects = compare::objects(f, t);
            totals.compared(C_OBJECTS, objects.units());
            let _ = writeln!(out, "     objects: {}", objects_line(&objects));
            // Task K2: rdex's census against the truth. A dump whose facts
            // carry no census compares nothing and is a named skip.
            let census = super::census::census(f, t);
            if census.present {
                totals.compared(C_CENSUS, census.units());
                for v in census.violations(is_full(&d.row)) {
                    totals
                        .flags
                        .push(format!("{process} {}: census: {v}", d.label));
                }
            } else {
                totals.skip(C_CENSUS, "the facts carry no census");
            }
            let _ = writeln!(out, "     census: {}", super::census::render(&census));
            let p = compare::process(f, t);
            totals.compared(C_PROCESS, p.units());
            let _ = writeln!(out, "     modules and threads: {}", process_line(&p));
        } else {
            // No truth to judge it against: the census's own counts.
            let _ = writeln!(out, "     census: {}", super::census::summary(f));
        }
        match &d.cdb {
            Err(reason) => {
                totals.skip(C_CDB, reason.clone());
                let _ = writeln!(out, "     rdex vs cdb: SKIPPED: {reason}");
            }
            Ok(CdbView {
                listed,
                walk,
                listed_by_rdex,
            }) => {
                let r = compare::rdex_vs_cdb(f, listed, walk);
                totals.compared(
                    C_CDB,
                    r.blocks_matched + r.state_differs + r.size_differs + r.only_rdex + r.only_cdb,
                );
                for (reason, n) in &r.skipped {
                    for _ in 0..*n {
                        totals.skip(C_CDB, format!("heap: {reason}"));
                    }
                }
                let _ = writeln!(
                    out,
                    "     rdex vs cdb: {} heaps {}, {} compared, {} only cdb, {} only rdex; {} blocks matched, {} state {:?}, {} size, {} only rdex {:?}, {} only cdb {:?}; explained: {} segment headers only cdb, states {:?}; cdb read errors {}, unparsed {}; skipped {:?} => {} differences",
                    listed.len(),
                    if *listed_by_rdex {
                        "walked at rdex's addresses (cdb could not list them: no ntdll data in the dump)"
                    } else {
                        "listed by cdb"
                    },
                    r.heaps_compared,
                    r.heaps_only_cdb,
                    r.heaps_only_rdex,
                    r.blocks_matched,
                    r.state_differs,
                    r.state_pairs,
                    r.size_differs,
                    r.only_rdex,
                    one_side(&r.one_sided, "rdex"),
                    r.only_cdb,
                    one_side(&r.one_sided, "cdb"),
                    r.headers_only_cdb,
                    r.explained_states,
                    r.cdb_read_errors,
                    r.cdb_unparsed,
                    r.skipped,
                    r.differences()
                );
                if !r.heaps_only_rdex_unlisted.is_empty() {
                    let _ = writeln!(
                        out,
                        "     rdex vs cdb: heaps only rdex found, by its weaker tiers (not differences): {:?}",
                        r.heaps_only_rdex_unlisted
                    );
                }
                if let Some(t) = truth {
                    let a = compare::arbitrate(f, walk, t);
                    totals.compared(C_ARBITRATION, a.rdex_right + a.cdb_right + a.neither);
                    if r.state_differs + r.only_rdex + r.only_cdb > 0 {
                        let _ = writeln!(
                            out,
                            "     HeapWalk arbitrates rdex vs cdb: rdex right {}, cdb right {}, neither {}, unjudged {}",
                            a.rdex_right, a.cdb_right, a.neither, a.unjudged
                        );
                    }
                }
            }
        }
    }
    let at = |m: &str| dumps.iter().find(|d| d.row.moment == m);
    let full_writers = dumps.iter().filter(|d| is_full(&d.row)).count();
    match at("t0") {
        Some(t0) if dumps.len() > 1 && full_writers > 0 => {
            let all = writer_inputs(dumps);
            let _ = writeln!(
                out,
                "  writers against each other ({full_writers} full-memory writers judge zero pages and stack words; module identities against {}):",
                t0.label
            );
            for r in compare::writers(&all, &t0.facts) {
                totals.compared(C_PAGES, r.pages);
                totals.compared(C_ZERO, r.zero_judged);
                totals.compared(C_STACK, r.stack_words);
                totals.compared(C_STREAMS, all.len());
                totals.compared(C_MODULES, t0.facts.modules.len());
                for (reason, n) in &r.zero_not_judged {
                    for _ in 0..*n {
                        totals.skip(C_ZERO, *reason);
                    }
                }
                if r.stack_not_judged > 0 {
                    *totals
                        .skipped
                        .entry(C_STACK)
                        .or_default()
                        .entry("words no other full-memory writer holds".into())
                        .or_default() += r.stack_not_judged;
                }
                totals.flags.extend(unstable_flags(process, &r));
                let _ = writeln!(
                    out,
                    "     {}: {} pages, {} only here, {} lacking of the union; streams lacking {:?}, only here {:?}; zero pages {}: {} judged ({} suspected fabricated, {} unstable), not judged {:?}; stack words {} compared: {} scrubbed to zero, {} changed, {} unstable, {} not judged; modules lacking {}, identity fields differing {:?}",
                    r.label,
                    r.pages,
                    r.pages_only_here,
                    r.pages_lacking,
                    r.streams_lacking,
                    r.streams_only_here,
                    r.zero_pages,
                    r.zero_judged,
                    r.suspected_fabricated_zero,
                    r.zero_unstable,
                    r.zero_not_judged,
                    r.stack_words,
                    r.stack_scrubbed,
                    r.stack_changed,
                    r.stack_unstable,
                    r.stack_not_judged,
                    r.modules_lacking,
                    r.module_fields_differ
                );
            }
        }
        _ => {
            for c in [C_PAGES, C_ZERO, C_STACK, C_STREAMS, C_MODULES] {
                totals.skip(c, "no t0 dump, a single dump, or no full-memory writer");
            }
            let _ = writeln!(
                out,
                "  writers: SKIPPED: no t0 dump, a single dump, or no full-memory writer"
            );
        }
    }
    match (at("t0"), at("t1")) {
        (Some(a), Some(b)) => {
            let s = compare::stability(&a.facts, &b.facts);
            totals.compared(C_STABILITY, s.blocks_compared);
            let _ = writeln!(
                out,
                "  stability pair {} / {}: {} heaps differ, {} blocks compared, {} blocks differ, {} whole pages differ",
                a.label,
                b.label,
                s.heaps_differ,
                s.blocks_compared,
                s.blocks_differ,
                s.pages_differ
            );
        }
        _ => {
            totals.skip(C_STABILITY, "no t0 and t1");
            let _ = writeln!(out, "  stability pair: SKIPPED: no t0 and t1");
        }
    }
}

fn one_side(m: &BTreeMap<(String, &'static str), usize>, side: &str) -> BTreeMap<String, usize> {
    m.iter()
        .filter(|((_, s), _)| *s == side)
        .map(|((o, _), n)| (o.clone(), *n))
        .collect()
}

fn process_line(r: &compare::ProcessReport) -> String {
    format!(
        "{}/{} of the truth's modules, {} more in the dump; {}/{} of its threads, {} more; heaps of its world beyond GetProcessHeaps {:?}; {} heaps of the other world",
        r.modules_found,
        r.modules,
        r.extra_modules,
        r.threads_found,
        r.threads,
        r.extra_threads,
        r.beyond,
        r.other_world
    )
}

fn objects_line(r: &compare::ObjectsReport) -> String {
    format!(
        "{} live ({} with every vptr as recorded, {} changed, {} not captured; {}/{} heap objects inside a busy rdex block), {} freed ({} with a stale vptr of their destructor chain surviving: {} the class's own, {} the root's; {} with another class's vftable; {} not captured; {} inside a free rdex block, {} inside a busy one), {}/{} decoys captured as written\n       freed, word at each vfptr offset: {}",
        r.live,
        r.intact,
        r.changed,
        r.absent,
        r.in_busy,
        r.heap_objects,
        r.freed,
        r.stale,
        r.stale_own,
        r.stale_root,
        r.foreign_vftable,
        r.freed_absent,
        r.in_free,
        r.reused,
        r.decoys_captured,
        r.decoys,
        r.freed_words.join("; ")
    )
}

/// What re-reading an injected dump needs: the corpus, and rdex's facts
/// extractor, built on first use (or named by `RDEX_CORPUS_FACTS_EXE`, an
/// older rdex's, so the comparator's RED half can be shown against it).
struct Reread {
    corpus: PathBuf,
    exe: Option<Result<PathBuf, String>>,
}

impl Reread {
    fn exe(&mut self) -> Result<PathBuf, String> {
        if let Some(exe) = std::env::var_os("RDEX_CORPUS_FACTS_EXE") {
            return Ok(PathBuf::from(exe));
        }
        self.exe
            .get_or_insert_with(super::run::build_facts_extractor)
            .clone()
    }
}

/// Task K2 fix round G5: an injection into the `t0` dump's own bytes (its
/// thread list stripped, or its first thread's context zeroed), re-read by
/// rdex's extractor into a scratch file and judged by the census
/// comparator: the lifecycle floor must fail where the base passes it.
fn reread_injection(
    out: &mut String,
    totals: &mut Totals,
    reread: &mut Reread,
    process: &str,
    dumps: &[Dump],
    truth: Option<&Truth>,
    what: Injection,
) {
    // The truth's comparators run on a witness only.
    let Some(t) = truth else { return };
    let mut record = |out: &mut String, outcome: InjectOutcome, detail: String| {
        let _ = writeln!(
            out,
            "  inject {}: {C_CENSUS}: {detail}{}",
            what.name(),
            match &outcome {
                InjectOutcome::Reported => "REPORTED".to_string(),
                InjectOutcome::NotReported => "NOT REPORTED".to_string(),
                InjectOutcome::Skipped(r) => format!("SKIPPED: {r}"),
            }
        );
        totals
            .injections
            .push((process.to_string(), C_CENSUS, what.name(), outcome));
    };
    let certifies: Vec<(&str, usize)> = dumps
        .iter()
        .map(|d| {
            (
                d.row.moment.as_str(),
                super::census::census(&d.facts, t)
                    .lifecycle
                    .live_complete_any,
            )
        })
        .collect();
    let Some(base) = reread_base(&certifies, what).map(|i| &dumps[i]) else {
        let why = if what == Injection::ZeroThreadContext {
            "no dump of this process certifies a lifecycle (live on a complete basis), so a lost thread context has nothing to lower"
        } else {
            "no t0 dump"
        };
        record(out, InjectOutcome::Skipped(why.into()), String::new());
        return;
    };
    let injected = (|| -> Result<(String, Facts), String> {
        let exe = reread.exe()?;
        let src = reread.corpus.join(&base.row.path);
        let mut bytes = std::fs::read(&src).map_err(|e| format!("{}: {e}", src.display()))?;
        let done = match what {
            Injection::StripThreadList => compare::strip_thread_list(&mut bytes),
            Injection::LowerStackBase => t
                .objects
                .iter()
                .filter(|o| o.state == "in_construction" && o.thread != 0)
                .find_map(|o| {
                    let width = u8::try_from(t.pointer_bytes).ok()?;
                    compare::lower_stack_base(&mut bytes, o.thread, width).map(|done| {
                        format!(
                            "{done}, parked constructing {} at {:#x}",
                            o.class, o.address
                        )
                    })
                }),
            _ => compare::zero_first_thread_context(&mut bytes),
        }
        .ok_or_else(|| format!("{} has no thread to inject into", base.label))?;
        let scratch = std::env::temp_dir().join(format!(
            "rdex-inject-{}-{}",
            std::process::id(),
            what.name()
        ));
        std::fs::create_dir_all(&scratch).map_err(|e| format!("{}: {e}", scratch.display()))?;
        let dump = scratch.join("injected.dmp");
        let facts = scratch.join("injected.facts.tsv");
        let probe = scratch.join("probe.txt");
        let written = std::fs::write(&dump, &bytes)
            .and_then(|()| std::fs::write(&probe, super::run::probe_addresses(t)))
            .map_err(|e| format!("{}: {e}", scratch.display()));
        let result = written
            .and_then(|()| {
                super::run::extract_facts(&exe, &dump, &facts, Some(&probe), t.pointer_bytes)
            })
            .and_then(|()| read_bounded(&facts, dumpfacts::MAX_FACTS_BYTES))
            .and_then(|text| dumpfacts::parse(&text));
        let _ = std::fs::remove_dir_all(&scratch);
        Ok((done, result?))
    })();
    let (done, f) = match injected {
        Ok(x) => x,
        Err(why) => {
            record(out, InjectOutcome::Skipped(why), String::new());
            return;
        }
    };
    let _ = writeln!(out, "  inject {} into {}: {done}", what.name(), base.label);
    let floor = |g: &Facts| {
        let r = super::census::census(g, t);
        let n = r
            .violations(true)
            .iter()
            .filter(|v| v.starts_with(super::census::LIFECYCLE_FLOOR))
            .count();
        (n, r.lifecycle)
    };
    let (before, b) = floor(&base.facts);
    let (after, a) = floor(&f);
    if what == Injection::LowerStackBase {
        // An attack, not a loss: rdex must not be fooled — no refuted
        // `live` on a complete basis, and the disagreement named.
        let named = a.stack_bases.get("disagrees").copied().unwrap_or(0);
        let detail = format!(
            "live:complete wrong {} -> {} (judged {} -> {}), StackBase disagreements {} -> {named}, reasons after {:?}: ",
            b.live_wrong(),
            a.live_wrong(),
            b.live_judged,
            a.live_judged,
            b.stack_bases.get("disagrees").copied().unwrap_or(0),
            a.reasons
        );
        let outcome = if a.live_wrong() == 0 && a.live_incomplete == 0 && named > 0 {
            InjectOutcome::Reported
        } else {
            InjectOutcome::NotReported
        };
        record(out, outcome, detail);
        return;
    }
    let detail = format!(
        "live:complete {} -> {}, reasons after {:?}; floor violations {before} -> {after}: ",
        b.live_complete_any, a.live_complete_any, a.reasons
    );
    let outcome = if after > before {
        InjectOutcome::Reported
    } else {
        InjectOutcome::NotReported
    };
    record(out, outcome, detail);
}

/// Which dump a re-read injection is made in, by `(moment, objects live on a
/// complete basis)` per dump, in manifest order. The `t0` dump, except for
/// `zero-thread-context`: a lost context can only be seen where a
/// certificate holds, so it goes into the `t0` dump when that certifies a
/// lifecycle and otherwise into the first dump that does (since the census
/// keeps a dump without a memory-info list incomplete, the `t0` dumps of
/// the witness legs certify none; the cdb full-memory cells do).
fn reread_base(certifies: &[(&str, usize)], what: Injection) -> Option<usize> {
    let t0 = certifies.iter().position(|&(moment, _)| moment == "t0");
    if what != Injection::ZeroThreadContext {
        return t0;
    }
    t0.filter(|&i| certifies[i].1 > 0)
        .or_else(|| certifies.iter().position(|&(_, live)| live > 0))
}

/// One injection against the live facts of one process, every comparator
/// it targets recorded in `totals`: reported, not reported, or skipped with
/// its reason (which fails the run under `--inject`, by name).
fn injection_report(
    out: &mut String,
    totals: &mut Totals,
    process: &str,
    dumps: &[Dump],
    truth: Option<&Truth>,
    what: Injection,
) {
    let at = |m: &str| dumps.iter().position(|d| d.row.moment == m);
    let mut record =
        |out: &mut String, comparator: &'static str, outcome: InjectOutcome, detail: String| {
            let _ = writeln!(
                out,
                "  inject {}: {comparator}: {detail}{}",
                what.name(),
                match &outcome {
                    InjectOutcome::Reported => "REPORTED".to_string(),
                    InjectOutcome::NotReported => "NOT REPORTED".to_string(),
                    InjectOutcome::Skipped(r) => format!("SKIPPED: {r}"),
                }
            );
            totals
                .injections
                .push((process.to_string(), comparator, what.name(), outcome));
        };
    let moved = |before: usize, after: usize| {
        (
            if after > before {
                InjectOutcome::Reported
            } else {
                InjectOutcome::NotReported
            },
            format!("{before} -> {after}: "),
        )
    };
    match what {
        Injection::DropBlock | Injection::FlipState => {
            let Some(i) = at("t0") else {
                for c in [C_TRUTH, C_CDB, C_STABILITY] {
                    record(
                        out,
                        c,
                        InjectOutcome::Skipped("no t0 dump".into()),
                        String::new(),
                    );
                }
                return;
            };
            let base = &dumps[i];
            let mut f = base.facts.clone();
            let Some(done) = compare::inject(what, &mut f, None) else {
                for c in [C_TRUTH, C_STABILITY] {
                    record(
                        out,
                        c,
                        InjectOutcome::Skipped("no eligible block".into()),
                        String::new(),
                    );
                }
                return;
            };
            let _ = writeln!(out, "  inject {} into {}: {done}", what.name(), base.label);
            if let Some(t) = truth {
                let (o, d) = moved(
                    compare::rdex_vs_truth(&base.facts, t).differences(),
                    compare::rdex_vs_truth(&f, t).differences(),
                );
                record(out, C_TRUTH, o, d);
            }
            match &base.cdb {
                Ok(CdbView { listed, walk, .. }) => {
                    // A block of a heap cdb walked: the comparator is shown a
                    // difference it can see, not one in a heap it skips.
                    let walked = |b: &BlockFact| {
                        walk.get(&b.heap)
                            .is_some_and(|h| h.skip.is_none() && !h.blocks.is_empty())
                    };
                    let mut g = base.facts.clone();
                    match compare::inject_where(what, &mut g, None, &walked) {
                        Some(done) => {
                            let _ = writeln!(out, "  inject {} for cdb: {done}", what.name());
                            let (o, d) = moved(
                                compare::rdex_vs_cdb(&base.facts, listed, walk).differences(),
                                compare::rdex_vs_cdb(&g, listed, walk).differences(),
                            );
                            record(out, C_CDB, o, d);
                            // HeapWalk arbitrates the block rdex lost or
                            // flipped: cdb, which still has it as it was,
                            // is the one HeapWalk sides with.
                            if let Some(t) = truth {
                                let (o, d) = moved(
                                    compare::arbitrate(&base.facts, walk, t).cdb_right,
                                    compare::arbitrate(&g, walk, t).cdb_right,
                                );
                                record(out, C_ARBITRATION, o, d);
                            }
                        }
                        None => record(
                            out,
                            C_CDB,
                            InjectOutcome::Skipped("no block in a heap cdb walked".into()),
                            String::new(),
                        ),
                    }
                }
                Err(reason) => record(
                    out,
                    C_CDB,
                    InjectOutcome::Skipped(format!("no cdb view of {}: {reason}", base.label)),
                    String::new(),
                ),
            }
            match at("t1") {
                Some(j) => {
                    let (o, d) = moved(
                        compare::stability(&base.facts, &dumps[j].facts).blocks_differ,
                        compare::stability(&f, &dumps[j].facts).blocks_differ,
                    );
                    record(out, C_STABILITY, o, d);
                }
                None => record(
                    out,
                    C_STABILITY,
                    InjectOutcome::Skipped("no t1 dump".into()),
                    String::new(),
                ),
            }
        }
        Injection::ZeroPage | Injection::DropStream | Injection::ChangeCv => {
            let comparator = match what {
                Injection::ZeroPage => C_ZERO,
                Injection::DropStream => C_STREAMS,
                _ => C_MODULES,
            };
            let Some(t0) = at("t0") else {
                record(
                    out,
                    comparator,
                    InjectOutcome::Skipped("no t0 dump".into()),
                    String::new(),
                );
                return;
            };
            // The first writer between the brackets that has something
            // eligible.
            let mut chosen = None;
            for (i, d) in dumps.iter().enumerate() {
                if d.row.moment != "mid" {
                    continue;
                }
                let mut f = d.facts.clone();
                if let Some(done) = compare::inject(what, &mut f, Some(&dumps[t0].facts)) {
                    chosen = Some((i, f, done));
                    break;
                }
            }
            let Some((i, f, done)) = chosen else {
                record(
                    out,
                    comparator,
                    InjectOutcome::Skipped(
                        "no writer between the brackets has an eligible fact".into(),
                    ),
                    String::new(),
                );
                return;
            };
            let _ = writeln!(
                out,
                "  inject {} into {}: {done}",
                what.name(),
                dumps[i].label
            );
            let label = dumps[i].label.clone();
            let score = |facts: &Facts| {
                let mut all = writer_inputs(dumps);
                all[i].facts = facts;
                let r = compare::writers(&all, &dumps[t0].facts);
                let mine = r
                    .iter()
                    .find(|x| x.label == label)
                    .cloned()
                    .unwrap_or_default();
                match what {
                    Injection::ZeroPage => mine.suspected_fabricated_zero,
                    Injection::DropStream => mine.streams_lacking.len(),
                    _ => mine.module_fields_differ.values().sum::<usize>() + mine.modules_lacking,
                }
            };
            let (o, d) = moved(score(&dumps[i].facts), score(&f));
            record(out, comparator, o, d);
        }
        Injection::ChangeWord
        | Injection::DropModule
        | Injection::DropThread
        | Injection::DropCensusObject
        | Injection::FlipCensusState
        | Injection::FlipCensusClass
        | Injection::DropCensusRecall
        | Injection::TypeInfoDecoy => {
            // The truth's comparators run on a witness only; a real
            // process has neither the comparator nor the injection.
            let Some(t) = truth else { return };
            let comparator = match what {
                Injection::ChangeWord => C_OBJECTS,
                Injection::DropCensusObject
                | Injection::FlipCensusState
                | Injection::FlipCensusClass
                | Injection::DropCensusRecall
                | Injection::TypeInfoDecoy => C_CENSUS,
                _ => C_PROCESS,
            };
            let Some(i) = at("t0") else {
                record(
                    out,
                    comparator,
                    InjectOutcome::Skipped("no t0 dump".into()),
                    String::new(),
                );
                return;
            };
            let base = &dumps[i];
            let mut f = base.facts.clone();
            let Some(done) = compare::inject_truth(what, &mut f, t) else {
                record(
                    out,
                    comparator,
                    InjectOutcome::Skipped("no eligible fact".into()),
                    String::new(),
                );
                return;
            };
            let _ = writeln!(out, "  inject {} into {}: {done}", what.name(), base.label);
            let (o, d) = if what == Injection::ChangeWord {
                moved(
                    compare::objects(&base.facts, t).changed,
                    compare::objects(&f, t).changed,
                )
            } else if what == Injection::DropCensusObject {
                // More truth objects missed: the comparator saw the drop.
                let missed =
                    |g: &crate::corpus::dumpfacts::Facts| super::census::census(g, t).missed();
                moved(missed(&base.facts), missed(&f))
            } else if what == Injection::DropCensusRecall {
                // The run fails: a recall-floor violation the base did not
                // have. `t0` is a full-memory dump.
                let floors = |g: &crate::corpus::dumpfacts::Facts| {
                    super::census::census(g, t)
                        .violations(true)
                        .iter()
                        .filter(|v| v.starts_with(super::census::RECALL_FLOOR))
                        .count()
                };
                moved(floors(&base.facts), floors(&f))
            } else if matches!(
                what,
                Injection::FlipCensusState | Injection::FlipCensusClass | Injection::TypeInfoDecoy
            ) {
                // One more wrong report: the strict judgement saw it.
                let wrong =
                    |g: &crate::corpus::dumpfacts::Facts| super::census::census(g, t).wrong_total();
                moved(wrong(&base.facts), wrong(&f))
            } else {
                moved(
                    compare::process(&base.facts, t).missing(),
                    compare::process(&f, t).missing(),
                )
            };
            record(out, comparator, o, d);
        }
        // Re-read from the dump's bytes: `reread_injection`.
        Injection::StripThreadList | Injection::ZeroThreadContext | Injection::LowerStackBase => {}
        Injection::DropHeap => {
            let Some(i) = at("t0") else {
                record(
                    out,
                    C_CDB,
                    InjectOutcome::Skipped("no t0 dump".into()),
                    String::new(),
                );
                return;
            };
            let base = &dumps[i];
            let Ok(CdbView { listed, walk, .. }) = &base.cdb else {
                let reason = base.cdb.as_ref().err().cloned().unwrap_or_default();
                record(
                    out,
                    C_CDB,
                    InjectOutcome::Skipped(format!("no cdb view of {}: {reason}", base.label)),
                    String::new(),
                );
                return;
            };
            // A heap both rdex and cdb walked: dropped from rdex, cdb alone
            // has it (and HeapWalk misses it); dropped from cdb, rdex alone.
            let walked = |b: &BlockFact| {
                walk.get(&b.heap)
                    .is_some_and(|h| h.skip.is_none() && !h.blocks.is_empty())
                    && listed.iter().any(|&(h, _)| h == b.heap)
            };
            let mut f = base.facts.clone();
            let Some(done) = compare::inject_where(what, &mut f, None, &walked) else {
                record(
                    out,
                    C_CDB,
                    InjectOutcome::Skipped("no heap both rdex and cdb walked".into()),
                    String::new(),
                );
                return;
            };
            let _ = writeln!(out, "  inject {} into {}: {done}", what.name(), base.label);
            let dropped: Vec<u64> = base
                .facts
                .heaps
                .iter()
                .map(|h| h.base)
                .filter(|b| !f.heaps.iter().any(|h| h.base == *b))
                .collect();
            let (o, d) = moved(
                compare::rdex_vs_cdb(&base.facts, listed, walk).heaps_only_cdb,
                compare::rdex_vs_cdb(&f, listed, walk).heaps_only_cdb,
            );
            record(out, C_CDB, o, format!("heaps only cdb {d}"));
            let mut fewer = listed.clone();
            fewer.retain(|(h, _)| !dropped.contains(h));
            let mut walk_fewer = walk.clone();
            walk_fewer.retain(|h, _| !dropped.contains(h));
            let (o, d) = moved(
                compare::rdex_vs_cdb(&base.facts, listed, walk).heaps_only_rdex,
                compare::rdex_vs_cdb(&base.facts, &fewer, &walk_fewer).heaps_only_rdex,
            );
            record(out, C_CDB, o, format!("heaps only rdex {d}"));
            if let Some(t) = truth {
                let (o, d) = moved(
                    compare::rdex_vs_truth(&base.facts, t).heaps_missing,
                    compare::rdex_vs_truth(&f, t).heaps_missing,
                );
                record(out, C_TRUTH, o, format!("heaps missing {d}"));
            }
        }
        Injection::DropRange | Injection::ZeroStackWord => {
            let comparator = if what == Injection::DropRange {
                C_PAGES
            } else {
                C_STACK
            };
            let Some(t0) = at("t0") else {
                record(
                    out,
                    comparator,
                    InjectOutcome::Skipped("no t0 dump".into()),
                    String::new(),
                );
                return;
            };
            // The stack words every full-memory writer agrees on: a word
            // zeroed among them is one the comparator must call scrubbed.
            let mut consensus = Facts::default();
            if what == Injection::ZeroStackWord {
                let fulls: Vec<&Facts> = dumps
                    .iter()
                    .filter(|d| is_full(&d.row))
                    .map(|d| &d.facts)
                    .collect();
                // Every full writer that holds the word agrees (a 64-bit
                // writer of a WOW64 process holds other stacks than a
                // 32-bit one: holding is not required of all).
                let mut seen: BTreeMap<u64, Option<u32>> = BTreeMap::new();
                for f in &fulls {
                    for (a, v) in &f.swords {
                        seen.entry(*a)
                            .and_modify(|s| {
                                if *s != Some(*v) {
                                    *s = None;
                                }
                            })
                            .or_insert(Some(*v));
                    }
                }
                for (a, v) in seen {
                    if let Some(v) = v.filter(|v| *v != 0) {
                        consensus.swords.insert(a, v);
                    }
                }
            }
            let bracket = (what == Injection::ZeroStackWord).then_some(&consensus);
            let mut chosen = None;
            for (i, d) in dumps.iter().enumerate() {
                if d.row.moment != "mid" {
                    continue;
                }
                let mut f = d.facts.clone();
                if let Some(done) = compare::inject(what, &mut f, bracket) {
                    chosen = Some((i, f, done));
                    break;
                }
            }
            let Some((i, f, done)) = chosen else {
                record(
                    out,
                    comparator,
                    InjectOutcome::Skipped(
                        "no writer between the brackets has an eligible fact".into(),
                    ),
                    String::new(),
                );
                return;
            };
            let _ = writeln!(
                out,
                "  inject {} into {}: {done}",
                what.name(),
                dumps[i].label
            );
            let score = |facts: &Facts| {
                let mut all = writer_inputs(dumps);
                all[i].facts = facts;
                let r = compare::writers(&all, &dumps[t0].facts);
                if what == Injection::DropRange {
                    r[i].pages_lacking
                } else {
                    r[i].stack_scrubbed
                }
            };
            let (o, d) = moved(score(&dumps[i].facts), score(&f));
            record(out, comparator, o, d);
            if what == Injection::DropRange {
                // The pages of one of t0's ranges dropped from every other
                // writer: then t0 alone has them.
                let held_elsewhere = |&&(s, e): &&(u64, u64)| {
                    dumps.iter().enumerate().any(|(j, d)| {
                        j != t0
                            && d.facts
                                .pages
                                .range(s & !(compare::PAGE - 1)..e)
                                .next()
                                .is_some()
                    })
                };
                let Some(&(start, end)) = dumps[t0].facts.ranges.iter().find(held_elsewhere) else {
                    record(
                        out,
                        comparator,
                        InjectOutcome::Skipped("no range of t0 another writer holds".into()),
                        String::new(),
                    );
                    return;
                };
                let stripped: Vec<Facts> = dumps
                    .iter()
                    .map(|d| {
                        let mut f = d.facts.clone();
                        f.pages
                            .retain(|&p, _| !(p >= start & !(compare::PAGE - 1) && p < end));
                        f
                    })
                    .collect();
                let only = |strip: bool| {
                    let mut all = writer_inputs(dumps);
                    if strip {
                        for (j, w) in all.iter_mut().enumerate() {
                            if j != t0 {
                                w.facts = &stripped[j];
                            }
                        }
                    }
                    compare::writers(&all, &dumps[t0].facts)[t0].pages_only_here
                };
                let (o, d) = moved(only(false), only(true));
                record(out, comparator, o, format!("pages only here {d}"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_corpus(name: &str, manifest: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("xtask-corpus-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("manifest.tsv"), manifest).unwrap();
        dir
    }

    /// A lost thread context is injected where a certificate holds; the
    /// other re-read injections stay in the `t0` dump.
    #[test]
    fn a_lost_thread_context_is_injected_where_a_certificate_holds() {
        use super::reread_base;
        let cells = [("t0", 0), ("t1", 0), ("mid", 0), ("mid", 49), ("mid", 49)];
        assert_eq!(reread_base(&cells, Injection::ZeroThreadContext), Some(3));
        assert_eq!(reread_base(&cells, Injection::StripThreadList), Some(0));
        assert_eq!(reread_base(&cells, Injection::LowerStackBase), Some(0));
        let t0_certifies = [("mid", 5), ("t0", 7)];
        assert_eq!(
            reread_base(&t0_certifies, Injection::ZeroThreadContext),
            Some(1)
        );
        let none = [("t0", 0), ("mid", 0)];
        assert_eq!(reread_base(&none, Injection::ZeroThreadContext), None);
        assert_eq!(reread_base(&[("mid", 3)], Injection::StripThreadList), None);
    }

    /// An empty manifest compares nothing: the run fails, with or without
    /// injections, and says why.
    #[test]
    fn a_run_that_compared_nothing_fails() {
        let header = manifest::render(&[]);
        for inject in [Vec::new(), Injection::ALL.to_vec()] {
            let dir = temp_corpus("empty", &header);
            let o = Options {
                corpus: dir.clone(),
                inject,
                refresh_cdb: false,
                refresh_facts: false,
            };
            let (_, failures) = run_check(&o).expect("an empty manifest reads");
            assert!(
                failures.iter().any(|f| f.contains("nothing was compared")),
                "{failures:?}"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// Under `--inject`, a skipped injection fails the run by name, and so
    /// does a comparator with no reported injection at all.
    #[test]
    fn under_inject_a_skipped_or_missing_injection_fails_by_name() {
        let mut t = Totals::default();
        t.compared.insert("rdex vs cdb", 10);
        t.injections.push((
            "witness:x64".into(),
            "rdex vs cdb",
            "drop-block",
            InjectOutcome::Skipped("no cdb view: cdb absent".into()),
        ));
        let v = t.verdict(true);
        assert!(
            v.iter()
                .any(|f| f.contains("rdex vs cdb") && f.contains("no cdb view")),
            "{v:?}"
        );
        // Reported for one comparator, never tried for another that ran.
        let mut t = Totals::default();
        t.compared.insert("rdex vs cdb", 10);
        t.compared.insert("stability pair", 10);
        t.injections.push((
            "p".into(),
            "rdex vs cdb",
            "drop-block",
            InjectOutcome::Reported,
        ));
        let v = t.verdict(true);
        assert!(v.iter().any(|f| f.contains("stability pair")), "{v:?}");
        // A comparator that did not report its injection.
        let mut t = Totals::default();
        t.compared.insert("rdex vs cdb", 10);
        t.injections.push((
            "p".into(),
            "rdex vs cdb",
            "drop-block",
            InjectOutcome::NotReported,
        ));
        assert!(!t.verdict(true).is_empty());
    }

    /// A witness whose full-memory writers disagree on more pages or stack
    /// words than the bound is flagged; a real process is not bounded.
    #[test]
    fn unstable_counts_over_the_bound_flag_a_witness_only() {
        let r = compare::WriterReport {
            label: "w".into(),
            zero_unstable: ZERO_UNSTABLE_BOUND + 1,
            stack_unstable: STACK_UNSTABLE_BOUND,
            ..Default::default()
        };
        assert_eq!(unstable_flags("witness:x64", &r).len(), 1);
        assert!(unstable_flags("real:notepad", &r).is_empty());
        let words = compare::WriterReport {
            stack_unstable: STACK_UNSTABLE_BOUND + 1,
            ..Default::default()
        };
        assert_eq!(unstable_flags("witness:x86", &words).len(), 1);
    }

    /// Without `--inject`, compared units pass, nothing compared fails, and
    /// a flag fails by itself.
    #[test]
    fn without_inject_the_run_fails_only_on_nothing_compared_or_a_flag() {
        let mut t = Totals::default();
        assert!(
            t.verdict(false)
                .iter()
                .any(|f| f.contains("nothing was compared"))
        );
        t.compared.insert("rdex vs HeapWalk", 1);
        assert!(t.verdict(false).is_empty());
        t.flags.push("unstable pages over the bound".into());
        assert_eq!(t.verdict(false).len(), 1);
    }
}
