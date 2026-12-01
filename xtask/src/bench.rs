//! `cargo xtask bench` and the performance record it is held to.

use crate::gate::tree::{FNV_OFFSET, collect_inputs, fnv1a, workspace_relative};
use crate::usage;
use crate::util::{abnormal_exit_detail, cargo_bin, fail_with, workspace_root};
use std::path::Path;
use std::process::{Command, ExitCode};
use std::time::Instant;

// ---------------------------------------------------------------------------
// `cargo xtask bench` — the machine behind `remu64/benches/perf.recorded`
// ---------------------------------------------------------------------------

/// Where the performance record lives, from the workspace root.
const PERF_RECORD_PATH: &str = "remu64/benches/perf.recorded";

/// The tree the performance record is a record *of*: the engine's own sources.
///
/// `remu64/src` and nothing else. The harness under `remu64/benches` compiles
/// into the same binary and moves the `absolute:` lines when it is edited — the
/// record's preamble has a whole section on that — but the harness moving is
/// the *instrument* moving, and the record is re-taken as a set by whoever
/// edits it, because they are already holding the file. What goes unnoticed is
/// the engine moving, which is what this names.
const ENGINE_SOURCE_ROOT: &str = "remu64/src";

/// FNV-1a over every `.rs` file under [`ENGINE_SOURCE_ROOT`], with blank and
/// comment-only lines dropped and each remaining line trimmed.
///
/// # Why this exists
///
/// `cargo xtask bench` is deliberately not a gate step: it wants an idle host,
/// and a gate step that is wrong when the machine is busy is worse than no
/// step. The cost of that decision was paid in full by task 111. `bb11e4a`
/// wrote the record; `a924d90` changed five files under `remu64/src` and moved
/// two of the four gated ratios by 7.7% and 3.6%; **nothing in this workspace
/// noticed for four commits**, because the only instrument that could was the
/// one nothing runs automatically. This digest is the cheap half of that
/// instrument: it cannot say whether a number moved, and it can say that the
/// record is describing an engine that is no longer here.
///
/// # Why the comments come out, and what that costs
///
/// This repository writes more prose in its sources than code. Two of
/// `a924d90`'s five files were *entirely* doc comment, and a digest that fired
/// on those would demand half an hour of measurement on an idle host for an
/// edit that cannot move a nanosecond — and a check that cries wolf is a check
/// that gets blessed without being read.
///
/// The filter is line-based: a line whose trimmed text begins with `//` is
/// dropped, and so is a blank one. **A line inside a multi-line string literal
/// that happens to begin with `//` is dropped too**, so an edit confined to
/// such a line would not be seen. That is a missed detection and never a false
/// alarm, and it is the shape of mistake this project prefers in a check whose
/// failure costs somebody an idle machine. Trimming has the same character: it
/// makes the digest blind to a re-indentation, which `rustfmt` does and which
/// changes no instruction.
///
/// Not cryptographic, for the reason [`FNV_OFFSET`] gives: the adversary is a
/// forgotten measurement, not a forger.
fn engine_digest(workspace: &Path) -> Result<(u64, usize), String> {
    let mut paths = Vec::new();
    collect_inputs(&workspace.join(ENGINE_SOURCE_ROOT), &mut paths)?;
    paths.retain(|path| path.extension().and_then(|e| e.to_str()) == Some("rs"));
    paths.sort();

    let mut hash = FNV_OFFSET;
    for path in &paths {
        hash = fnv1a(hash, workspace_relative(workspace, path).as_bytes());
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("could not read {}: {e}", path.display()))?;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with("//") {
                continue;
            }
            hash = fnv1a(hash, line.as_bytes());
            hash = fnv1a(hash, b"\n");
        }
    }
    Ok((hash, paths.len()))
}

/// The `engine-digest:` line a record describing the tree as it stands would
/// carry, ready to paste.
///
/// A fix-it message that names a value nobody can compute is a fix-it message
/// that names a method you cannot reach, which this project has shipped before.
/// So the line is printed by the check that fails and by the command that
/// re-takes the record, and both print the same function's output.
fn engine_digest_line(workspace: &Path) -> Result<String, String> {
    let (hash, files) = engine_digest(workspace)?;
    Ok(format!("engine-digest: {hash:016x} {files}"))
}

/// The fixed part of the `cargo bench` invocation.
///
/// Pure data for the same reason [`GATE`] and [`MUTANTS`] are: what this task
/// actually runs is decided here and asserted on in the tests, rather than
/// assembled inline where the only way to check it is to spend the measurement.
///
/// It is deliberately *not* a [`GATE`] step — see `bench_is_not_a_gate_step`.
const BENCH: &[&str] = &["bench", "-p", "remu64", "--bench", "ratios", "--"];

/// The build, run to completion **before** the measurement rather than as part
/// of it.
///
/// `cargo bench` compiles and then runs, and the compile lands inside the
/// window the run is timed in: the first passes are taken while the linker is
/// still flushing and Windows is still scanning the new executable. Measured
/// here — one `cargo xtask bench` immediately after an edit to `engine.rs` —
/// that put the per-pass spread at 145% to 215% and the run was refused by the
/// idle-machine check below, which is the check working but is not a result.
/// Building first costs nothing when nothing changed and makes the difference
/// between a measurement and a rerun when something did.
const BENCH_BUILD: &[&str] = &["bench", "-p", "remu64", "--bench", "ratios", "--no-run"];

/// The version tag `benches/ratios.rs` prints on its first line.
///
/// Checked rather than skipped: a stream from an older or newer harness would
/// otherwise be parsed as if it were this one, and the numbers would compare
/// against a record of a different protocol.
const BENCH_STREAM_VERSION: &str = "remu64-bench 1";

/// How close to a workload's fastest pass a pass has to be to count as having
/// reproduced it.
const REPRODUCED_WITHIN: f64 = 1.05;

/// One gated ratio: a weighted sum of workloads over one workload.
///
/// Everything gated here is dimensionless, and the record's preamble is the
/// argument for why. The short version: nine runs of the same binary in the
/// same hour put the `hot_loop` workload's absolute cost across a 20% span, so
/// a nanosecond figure cannot be a ratchet on this host — but two workloads
/// measured a second apart in the same pass share whatever the host was doing
/// to the clock, so their ratio can be.
struct Ratio {
    /// The name the record spells.
    name: &'static str,
    /// What the number means, printed when it fails so the message says why the
    /// disagreement matters and not only that there is one.
    means: &'static str,
    /// Workloads summed into the numerator, each with its weight.
    terms: &'static [(&'static str, f64)],
    /// The workload in the denominator.
    over: &'static str,
}

/// The ratios, and the whole list of them.
///
/// A test below pins that every workload named here appears in the record's
/// `absolute:` lines, and `run_bench` checks at runtime that the live stream
/// carries every workload these need — so a ratio referring to a workload the
/// bench no longer emits fails loudly instead of quietly not being computed.
const BENCH_RATIOS: &[Ratio] = &[
    Ratio {
        name: "decode_share",
        means: "standalone decode cost divided by hot-loop cost, not the \
                fraction of hot-loop time spent decoding",
        terms: &[("decode", 1.0)],
        over: "hot_loop",
    },
    Ratio {
        name: "straight_vs_hot",
        means: "1024 INCs and one jump versus two INCs and one jump. This compares \
                loop costs; address footprint and instruction mix both differ",
        terms: &[("straight_line", 1.0)],
        over: "hot_loop",
    },
    Ratio {
        name: "cold_vs_hot",
        means: "a non-repeating line of INCs versus the three-instruction hot loop",
        terms: &[("cold_line", 1.0)],
        over: "hot_loop",
    },
    Ratio {
        name: "modelled_share",
        means: "decode + fetch + the instruction-byte buffer + two permission \
                checks, divided by hot-loop cost: a component model, not a time profile",
        terms: &[
            ("decode", 1.0),
            ("fetch", 1.0),
            ("inst_bytes_buf", 1.0),
            ("exec_check", 2.0),
        ],
        over: "hot_loop",
    },
];

/// What one invocation of the harness produced.
enum BenchRun {
    /// A believed measurement: it parsed, and every workload reproduced its own
    /// fastest pass often enough.
    Measured(Vec<Measured>),
    /// The samples exist, but at least one workload failed the density check.
    Refused(String),
    /// There is no measurement at all: cargo failed, or the stream did not
    /// parse. `(headline, detail)`.
    Broken(String, String),
}

/// One workload's samples, as the bench emitted them.
#[derive(Debug)]
struct Measured {
    name: String,
    samples: Vec<f64>,
}

impl Measured {
    /// The estimator: the fastest pass.
    ///
    /// Interference only ever adds time, so the minimum is the best available
    /// estimate of the undisturbed cost. Measured over nine runs, this halves
    /// to quarters the run-to-run spread of every ratio compared with taking
    /// each workload's median; the record's preamble has the figures.
    fn best(&self) -> f64 {
        self.samples.iter().copied().fold(f64::INFINITY, f64::min)
    }

    /// How many passes landed within [`REPRODUCED_WITHIN`] of the fastest one.
    fn reproductions(&self) -> usize {
        let bar = self.best() * REPRODUCED_WITHIN;
        self.samples.iter().filter(|s| **s <= bar).count()
    }
}

/// The performance record, parsed.
#[derive(Debug, Default)]
struct PerfRecord {
    host: Option<String>,
    measured: Option<String>,
    /// [`engine_digest`] as it stood when the figures below were taken, and how
    /// many files went into it.
    engine_digest: Option<(u64, usize)>,
    absolutes: Vec<(String, f64)>,
    ratios: Vec<(String, f64, f64)>,
}

impl PerfRecord {
    fn absolute(&self, name: &str) -> Option<f64> {
        self.absolutes
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| *v)
    }

    fn ratio(&self, name: &str) -> Option<(f64, f64)> {
        self.ratios
            .iter()
            .find(|(n, _, _)| n == name)
            .map(|(_, v, t)| (*v, *t))
    }
}

/// Read `perf.recorded`.
///
/// Refuses anything that would let the file come to say something it has not
/// measured: a duplicate workload or ratio (two values, and whichever is read
/// first wins silently), a tolerance that is not a percentage, a missing
/// `host:` or `measured:` line — a record that does not say what it is a record
/// of is a number with no provenance — and an unknown key, which is a typo that
/// would otherwise be ignored along with whatever it was carrying.
fn parse_perf_record(text: &str) -> Result<PerfRecord, String> {
    let mut record = PerfRecord::default();

    for (index, raw) in text.lines().enumerate() {
        let line_no = index + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            return Err(format!("line {line_no}: no `key: value` on `{line}`"));
        };
        let (key, value) = (key.trim(), value.trim());

        match key {
            "host" | "measured" => {
                if value.is_empty() {
                    return Err(format!("line {line_no}: empty `{key}:`"));
                }
                let slot = if key == "host" {
                    &mut record.host
                } else {
                    &mut record.measured
                };
                if slot.is_some() {
                    return Err(format!("line {line_no}: duplicate `{key}:`"));
                }
                *slot = Some(value.to_string());
            }
            "engine-digest" => {
                let mut parts = value.split_whitespace();
                let (Some(hex), Some(count), None) = (parts.next(), parts.next(), parts.next())
                else {
                    return Err(format!(
                        "line {line_no}: `engine-digest:` takes `<16 hex digits> <file count>`, got `{value}`"
                    ));
                };
                let hash = u64::from_str_radix(hex, 16)
                    .map_err(|_| format!("line {line_no}: `{hex}` is not 16 hex digits"))?;
                let files: usize = count
                    .parse()
                    .map_err(|_| format!("line {line_no}: `{count}` is not a file count"))?;
                if record.engine_digest.is_some() {
                    return Err(format!(
                        "line {line_no}: there is already an `engine-digest:`"
                    ));
                }
                record.engine_digest = Some((hash, files));
            }
            // Free text tied to the entry above it, for a human. The parser
            // carries it no further on purpose: a `note:` is an argument, and
            // an argument is read, not enforced.
            "note" => {}
            "absolute" => {
                let mut parts = value.split_whitespace();
                let (Some(name), Some(ns), None) = (parts.next(), parts.next(), parts.next())
                else {
                    return Err(format!(
                        "line {line_no}: `absolute:` takes `<workload> <ns>`, got `{value}`"
                    ));
                };
                let ns: f64 = ns
                    .parse()
                    .map_err(|_| format!("line {line_no}: `{ns}` is not a number"))?;
                if !ns.is_finite() || ns <= 0.0 {
                    return Err(format!(
                        "line {line_no}: absolute cost for `{name}` must be positive and finite, got `{ns}`"
                    ));
                }
                if record.absolute(name).is_some() {
                    return Err(format!(
                        "line {line_no}: `{name}` already has an `absolute:`"
                    ));
                }
                record.absolutes.push((name.to_string(), ns));
            }
            "ratio" => {
                let mut parts = value.split_whitespace();
                let (Some(name), Some(mid), Some(pm), Some(tol), None) = (
                    parts.next(),
                    parts.next(),
                    parts.next(),
                    parts.next(),
                    parts.next(),
                ) else {
                    return Err(format!(
                        "line {line_no}: `ratio:` takes `<name> <value> +/- <pct>%`, got `{value}`"
                    ));
                };
                if pm != "+/-" {
                    return Err(format!("line {line_no}: expected `+/-`, got `{pm}`"));
                }
                let mid: f64 = mid
                    .parse()
                    .map_err(|_| format!("line {line_no}: `{mid}` is not a number"))?;
                let Some(digits) = tol.strip_suffix('%') else {
                    return Err(format!(
                        "line {line_no}: the tolerance `{tol}` must end in `%`. A bare \
                         number here would read as an absolute band on a dimensionless \
                         quantity, which is a different and much tighter claim."
                    ));
                };
                let tol: f64 = digits
                    .parse()
                    .map_err(|_| format!("line {line_no}: `{digits}` is not a number"))?;
                if record.ratio(name).is_some() {
                    return Err(format!("line {line_no}: `{name}` already has a `ratio:`"));
                }
                record.ratios.push((name.to_string(), mid, tol));
            }
            other => {
                return Err(format!(
                    "line {line_no}: unknown key `{other}`. Known keys are `host`, \
                     `measured`, `engine-digest`, `absolute`, `ratio` and `note`."
                ));
            }
        }
    }

    if record.host.is_none() {
        return Err(
            "no `host:` line — a performance record with no host is a number \
                    with no provenance"
                .to_string(),
        );
    }
    if record.measured.is_none() {
        return Err("no `measured:` line".to_string());
    }
    if record.engine_digest.is_none() {
        return Err(
            "no `engine-digest:` line — without one, nothing in this workspace \
             can tell a record of the engine that is checked in from a record \
             of an engine two waves ago. See `engine_digest`."
                .to_string(),
        );
    }
    Ok(record)
}

/// The per-pass work counts for stream v1. These are acceptance criteria,
/// independent of the emitter: changing a loop's length must not silently
/// change what an existing benchmark record is understood to measure.
fn v1_work_units(workload: &str) -> Option<u64> {
    Some(match workload {
        "hot_loop" | "straight_line" | "cold_line" => 3_000_000,
        "decode" => 12_000_000,
        "fetch" => 30_000_000,
        "inst_bytes_buf" => 100_000_000,
        "exec_check" => 50_000_000,
        _ => return None,
    })
}

/// Read the bench's machine-readable stdout.
fn parse_bench_stream(text: &str, expected_passes: usize) -> Result<Vec<Measured>, String> {
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    match lines.next() {
        Some(first) if first == BENCH_STREAM_VERSION => {}
        Some(other) => {
            return Err(format!(
                "the bench printed `{other}` where `{BENCH_STREAM_VERSION}` was expected. \
                 The harness and this command have to agree on the protocol; comparing a \
                 stream from a different one against the record would compare two \
                 different measurements."
            ));
        }
        None => return Err("the bench printed nothing at all".to_string()),
    }

    // The emitter's version-1 protocol has one warm-up and interleaved passes.
    // Never let a smoke run (or a truncated row) supply a full run's evidence.
    let protocol = format!("protocol: warmup=1 passes={expected_passes} interleaved=1");
    if lines.next() != Some(protocol.as_str()) {
        return Err(format!("expected bench protocol header `{protocol}`"));
    }

    let mut measured: Vec<Measured> = Vec::new();
    for line in lines {
        let Some((key, value)) = line.split_once(':') else {
            return Err(format!("no `key: value` on `{line}`"));
        };
        match key.trim() {
            "workload" => {
                let mut fields = value.split_whitespace();
                let name = fields
                    .next()
                    .ok_or_else(|| format!("missing workload name in `{line}`"))?;
                let expected = v1_work_units(name)
                    .ok_or_else(|| format!("no v1 work count for workload `{name}`"))?;
                let mut units = None;
                let mut samples = None;
                for field in fields {
                    match field.split_once('=') {
                        Some(("insns", raw)) => {
                            if units.is_some() {
                                return Err(format!("duplicate insns for `{name}`"));
                            }
                            units = Some(
                                raw.parse::<u64>()
                                    .map_err(|_| format!("invalid insns=`{raw}` for `{name}`"))?,
                            );
                        }
                        Some(("samples", _)) if samples.is_some() => {
                            return Err(format!("duplicate samples in `{line}`"));
                        }
                        Some(("samples", list)) => {
                            let mut parsed = Vec::new();
                            for one in list.split(',') {
                                let sample: f64 = one
                                    .parse()
                                    .map_err(|_| format!("`{one}` is not a number"))?;
                                if !sample.is_finite() || sample <= 0.0 {
                                    return Err(format!(
                                        "expected positive finite sample, got `{one}`"
                                    ));
                                }
                                parsed.push(sample);
                            }
                            samples = Some(parsed);
                        }
                        _ => return Err(format!("unexpected field `{field}` for `{name}`")),
                    }
                }
                let units = units.ok_or_else(|| format!("missing insns for `{name}`"))?;
                if units != expected {
                    return Err(format!(
                        "`{name}` reports {units} work units per pass; expected {expected}"
                    ));
                }
                let Some(samples) = samples else {
                    return Err(format!("incomplete `workload:` line `{line}`"));
                };
                if samples.len() != expected_passes {
                    return Err(format!(
                        "`{name}` reported {} samples; expected {expected_passes}",
                        samples.len()
                    ));
                }
                if measured.iter().any(|m| m.name == name) {
                    return Err(format!("`{name}` appears twice in one run"));
                }
                measured.push(Measured {
                    name: name.to_string(),
                    samples,
                });
            }
            other => return Err(format!("unknown key `{other}` in the bench stream")),
        }
    }

    if measured.is_empty() {
        return Err(
            "the bench emitted no workloads, so it measured NOTHING. It is \
                    refused rather than reported, because a run with no workloads \
                    has no ratio outside its tolerance and would otherwise print `ok`."
                .to_string(),
        );
    }
    Ok(measured)
}

/// Return a non-passing verdict if the same ratio left its band twice.
fn confirmation_report(
    first: &[RatioObservation],
    second: &[RatioObservation],
) -> Option<(&'static str, String)> {
    let mut details = Vec::new();
    let mut any_same_direction = false;
    for a in first.iter().filter(|a| a.moved()) {
        let Some(b) = second
            .iter()
            .find(|b| b.ratio.name == a.ratio.name && b.moved())
        else {
            continue;
        };
        let same_direction = a.drift().is_sign_positive() == b.drift().is_sign_positive();
        any_same_direction |= same_direction;
        let direction = if same_direction {
            "same direction"
        } else {
            "opposite directions"
        };
        details.push(format!(
            "{}: first {:.4} ({:+.1}%), confirmation {:.4} ({:+.1}%); recorded {:.4} +/- {:.0}%; costs in ns/insn: first {:.2}/{:.2}, confirmation {:.2}/{:.2} ({direction})",
            a.ratio.name, a.costs.quotient(), a.drift(), b.costs.quotient(), b.drift(), a.was, a.tolerance,
            a.costs.numerator, a.costs.denominator, b.costs.numerator, b.costs.denominator
        ));
    }
    if details.is_empty() {
        return None;
    }
    // A contradictory row must not hide a reproducible one, in either row order.
    let headline = if any_same_direction {
        "BENCH FAILED: an out-of-band direction was reproduced"
    } else {
        "BENCH INCONCLUSIVE: repeated deviations had opposite directions"
    };
    Some((headline, details.join("\n")))
}

/// The minimum number of passes that must have reproduced a workload's fastest
/// one for the run to be believed.
///
/// A third of them, floored at two. Over the nine runs that set the record's
/// tolerances this count was 4 to 8 on the eight runs whose absolute figures
/// agreed with each other, and 2 on the one run whose `hot_loop` came out 18%
/// high. The threshold sits between what was measured on an idle machine and
/// what was measured on a busy one.
fn reproductions_required(passes: usize) -> usize {
    (passes / 3).max(2)
}

/// Workloads whose fastest pass was not reproduced often enough to believe.
fn runs_taken_on_a_busy_machine(measured: &[Measured]) -> Vec<(&Measured, usize, usize)> {
    measured
        .iter()
        .filter_map(|m| {
            let need = reproductions_required(m.samples.len());
            let got = m.reproductions();
            (got < need).then_some((m, got, need))
        })
        .collect()
}

/// Compute one ratio from a run, or say which workload it needed and did not
/// get.
fn ratio_costs(ratio: &Ratio, measured: &[Measured]) -> Result<RatioCosts, String> {
    let best = |name: &str| {
        measured
            .iter()
            .find(|m| m.name == name)
            .map(Measured::best)
            .ok_or_else(|| {
                format!(
                    "`{}` needs the workload `{name}`, and this run did not emit it",
                    ratio.name
                )
            })
    };
    let mut numerator = 0.0;
    for (name, weight) in ratio.terms {
        numerator += weight * best(name)?;
    }
    Ok(RatioCosts {
        numerator,
        denominator: best(ratio.over)?,
    })
}

#[derive(Debug)]
struct RatioCosts {
    numerator: f64,
    denominator: f64,
}

impl RatioCosts {
    fn quotient(&self) -> f64 {
        self.numerator / self.denominator
    }
}

struct RatioObservation {
    ratio: &'static Ratio,
    costs: RatioCosts,
    was: f64,
    tolerance: f64,
}

impl RatioObservation {
    fn drift(&self) -> f64 {
        (self.costs.quotient() - self.was) / self.was * 100.0
    }

    fn moved(&self) -> bool {
        self.drift().abs() > self.tolerance
    }

    fn print(&self) {
        eprintln!(
            "  {:<17} {:>9.4} {:>9.4} {:>8.0}% {:>7}",
            self.ratio.name,
            self.costs.quotient(),
            self.was,
            self.tolerance,
            if self.moved() { "MOVED" } else { "ok" }
        );
    }
}

/// A missing observation is not evidence that a deviation went away. Compare
/// both runs against the same record before considering any ratio a transient.
fn assess_run(record: &PerfRecord, measured: &[Measured]) -> Result<Vec<RatioObservation>, String> {
    for m in measured {
        if record.absolute(&m.name).is_none() {
            return Err(format!("unrecorded workload `{}`", m.name));
        }
    }
    for (name, _) in &record.absolutes {
        if !measured.iter().any(|m| m.name == *name) {
            return Err(format!("missing recorded workload `{name}`"));
        }
    }
    for (name, _, _) in &record.ratios {
        if !BENCH_RATIOS.iter().any(|r| r.name == name) {
            return Err(format!("no computation for recorded ratio `{name}`"));
        }
    }
    BENCH_RATIOS.iter().map(|ratio| {
        let (was, tolerance) = record.ratio(ratio.name)
            .ok_or_else(|| format!("no recorded expectation for ratio `{}`", ratio.name))?;
        let costs = ratio_costs(ratio, measured)?;
        let value = costs.quotient();
        if !value.is_finite() || value <= 0.0 || !was.is_finite() || was <= 0.0
            || !tolerance.is_finite() || tolerance < 0.0 {
            return Err(format!("invalid comparison for ratio `{}`: measured {value}, recorded {was}, tolerance {tolerance}%", ratio.name));
        }
        Ok(RatioObservation { ratio, costs, was, tolerance })
    }).collect()
}

/// A shared Cargo cache can report a fresh ratios target built by a different
/// checkout, even when locate-project and the controller agree on this one.
/// Scope both halves of Cargo's split cache to this checkout on every launch.
/// One persistent location per checkout, not a new cache per measurement.
fn bench_cargo(cargo: &str, workspace: &Path) -> Command {
    let cache = workspace.join("target").join("bench-cache");
    let mut command = Command::new(cargo);
    command
        .current_dir(workspace)
        .env("CARGO_TARGET_DIR", &cache)
        .env("CARGO_BUILD_TARGET_DIR", &cache)
        .env("CARGO_BUILD_BUILD_DIR", &cache);
    command
}

/// Run the harness once and decide whether what came back is a measurement.
///
/// stdout is captured because it *is* the measurement; stderr is printed
/// through so the person watching still sees the bench's own table as it fills
/// in.
fn take_one_measurement(
    cargo: &str,
    cargo_args: &[String],
    host: &crate::host_lock::HostLock,
) -> BenchRun {
    let mut command = bench_cargo(cargo, &workspace_root());
    command.args(cargo_args);
    // Marked like every child of a holder (fix round 1, M10).
    host.mark(&mut command);
    let output = match command.output() {
        Ok(output) => output,
        Err(err) => {
            return BenchRun::Broken(
                "BENCH FAILED — the measurement never ran".to_string(),
                format!("could not launch `{cargo}`: {err}"),
            );
        }
    };
    eprint!("{}", String::from_utf8_lossy(&output.stderr));
    if !output.status.success() {
        let code = output.status.code().unwrap_or(-1);
        let detail = abnormal_exit_detail(output.status.code())
            .unwrap_or_else(|| format!("exited with {code}"));
        // A failed run is never parsed as a measurement, but keep its output for diagnosis.
        eprint!("{}", String::from_utf8_lossy(&output.stdout));
        return BenchRun::Broken(
            "BENCH FAILED — cargo did not finish".to_string(),
            format!("`cargo {}` {detail}", cargo_args.join(" ")),
        );
    }

    let passes = if cargo_args.iter().any(|a| a == "--quick") {
        3
    } else {
        9
    };
    let measured = match parse_bench_stream(&String::from_utf8_lossy(&output.stdout), passes) {
        Ok(measured) => measured,
        Err(why) => {
            return BenchRun::Broken("BENCH FAILED — the run cannot be read".to_string(), why);
        }
    };

    let busy = runs_taken_on_a_busy_machine(&measured);
    if busy.is_empty() {
        BenchRun::Measured(measured)
    } else {
        BenchRun::Refused(refusal_detail(&busy))
    }
}

/// The message a refused run prints, shared by the first measurement and the
/// confirmation.
fn refusal_detail(busy: &[(&Measured, usize, usize)]) -> String {
    let mut detail = String::from(
        "This run is REFUSED rather than compared. The fastest pass of each workload \
         below did not repeat often enough. These samples do not establish the cause.\n",
    );
    for (workload, got, need) in busy {
        let name = &workload.name;
        let ordered = workload
            .samples
            .iter()
            .map(f64::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        detail.push_str(&format!(
            "\n  {name}: {got} of the passes landed within 5% of the fastest, {need} needed\n    ns/unit in pass order: {ordered}"
        ));
    }
    detail.push_str(
        "\n\nRun it again on an idle machine. Nothing about remu64 has been \
         measured here.",
    );
    detail
}

/// `cargo xtask bench [--quick]`.
pub(crate) fn run_bench(args: &[String]) -> ExitCode {
    let mut forwarded: Vec<String> = Vec::new();
    for arg in args {
        match arg.as_str() {
            "--quick" => forwarded.push(arg.clone()),
            other => {
                eprintln!("xtask: `bench` does not take `{other}`");
                usage();
                return ExitCode::from(2);
            }
        }
    }

    let path = PERF_RECORD_PATH
        .split('/')
        .fold(workspace_root(), |acc, part| acc.join(part));
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("xtask: cannot read {}: {err}", path.display());
            return ExitCode::from(1);
        }
    };
    let record = match parse_perf_record(&text) {
        Ok(record) => record,
        Err(why) => {
            eprintln!("xtask: {} is malformed: {why}", path.display());
            return ExitCode::from(1);
        }
    };

    let cargo = cargo_bin();

    eprintln!("$ cargo {}", BENCH_BUILD.join(" "));
    match bench_cargo(&cargo, &workspace_root())
        .args(BENCH_BUILD)
        .status()
    {
        Ok(status) if status.success() => {}
        Ok(status) => {
            let code = status.code().unwrap_or(-1);
            let exit = abnormal_exit_detail(status.code())
                .unwrap_or_else(|| format!("exited with {code}"));
            let detail = format!("`cargo {}` {exit}", BENCH_BUILD.join(" "));
            return fail_with("BENCH FAILED — the harness did not build", &detail, 1);
        }
        Err(err) => {
            eprintln!("xtask: could not launch `{cargo}`: {err}");
            return ExitCode::from(1);
        }
    }

    // Built with no lock held; measured under the host lock (task GATELOCK),
    // so no gate's test run and no other `host-lock` measurement shares the
    // machine with it. Held until this function returns.
    let host = match crate::host_lock::acquire("bench") {
        Ok(lock) => lock,
        Err(why) => return fail_with("BENCH REFUSED — the host lock could not be taken", &why, 1),
    };
    // The wait for the lock can be an hour beside a gate, and an edit made
    // in that hour would compile inside the timed window. So the build is
    // made again under the lock: a no-op when nothing moved (fix round 1,
    // M10).
    eprintln!(
        "$ cargo {} (again, under the host lock)",
        BENCH_BUILD.join(" ")
    );
    let mut rebuild = bench_cargo(&cargo, &workspace_root());
    rebuild.args(BENCH_BUILD);
    host.mark(&mut rebuild);
    match rebuild.status() {
        Ok(status) if status.success() => {}
        Ok(status) => {
            return fail_with(
                "BENCH FAILED — the harness did not build",
                &format!(
                    "`cargo {}` under the host lock exited with {}",
                    BENCH_BUILD.join(" "),
                    status.code().unwrap_or(-1)
                ),
                1,
            );
        }
        Err(err) => {
            eprintln!("xtask: could not launch `{cargo}`: {err}");
            return ExitCode::from(1);
        }
    }

    let mut cargo_args: Vec<String> = BENCH.iter().map(|s| s.to_string()).collect();
    cargo_args.extend(forwarded);
    eprintln!("$ cargo {}", cargo_args.join(" "));
    eprintln!(
        "-- this takes about half a minute and wants the machine otherwise idle --\n\
         -- recorded on: {} --",
        record.host.as_deref().unwrap_or("(no host line)")
    );

    // Printed before anything is measured, so it is on screen even for a run
    // the idle check refuses. Whoever is about to move the record needs this
    // line, and computing it costs a few milliseconds of reading `remu64/src`.
    match engine_digest_line(&workspace_root()) {
        Ok(line) => {
            eprintln!("-- {line} --");
            if let (Some((was, was_files)), Ok((now, now_files))) =
                (record.engine_digest, engine_digest(&workspace_root()))
                && (was, was_files) != (now, now_files)
            {
                eprintln!(
                    "-- the record carries {was:016x} {was_files}, so it was taken on a different engine --"
                );
            }
        }
        Err(why) => eprintln!("-- could not digest {ENGINE_SOURCE_ROOT}: {why} --"),
    }

    let started = Instant::now();
    let measured = match take_one_measurement(&cargo, &cargo_args, &host) {
        BenchRun::Measured(measured) => measured,
        BenchRun::Broken(headline, detail) => return fail_with(&headline, &detail, 1),
        BenchRun::Refused(detail) => {
            return fail_with("BENCH REFUSED — fastest pass not reproduced", &detail, 1);
        }
    };

    let observations = match assess_run(&record, &measured) {
        Ok(rows) => rows,
        Err(why) => return fail_with("BENCH FAILED — cannot compare this run", &why, 1),
    };

    // Absolutes: printed against the record and never compared. See the
    // record's preamble for the argument — a failure here would mean "this
    // machine is busier than the machine that took the record", which is not a
    // fact about remu64.
    eprintln!("\nabsolute cost, dated and NOT compared:");
    eprintln!(
        "  {:<16} {:>10} {:>10} {:>9}",
        "workload", "measured", "recorded", "drift"
    );
    for m in &measured {
        if let Some(was) = record.absolute(&m.name) {
            eprintln!(
                "  {:<16} {:>10.2} {:>10.2} {:>8.1}%",
                m.name,
                m.best(),
                was,
                (m.best() - was) / was * 100.0
            );
        }
    }

    eprintln!("\ngated ratios:");
    eprintln!(
        "  {:<17} {:>9} {:>9} {:>9} {:>7}",
        "ratio", "measured", "recorded", "band", "verdict"
    );
    let mut failures: Vec<String> = Vec::new();
    let mut moved: Vec<String> = Vec::new();
    for row in &observations {
        row.print();
        if row.moved() {
            moved.push(row.ratio.name.to_string());
            failures.push(format!(
                "{}: measured {:.4}, recorded {:.4} +/- {:.0}% ({:+.1}%)\n    \
                 what it means: {}\n    If this is a deliberate change, re-take the record \
                 with the run that made it — nine runs, idle machine — rather than widening \
                 the band.",
                row.ratio.name,
                row.costs.quotient(),
                row.was,
                row.tolerance,
                row.drift(),
                row.ratio.means
            ));
        }
    }

    // A single excursion outside the band is not enough. Over 47 runs of
    // the code this was written against, `modelled_share` landed outside its 4%
    // band three times, and every one of those three had `decode`, `fetch`,
    // `inst_bytes_buf` and `exec_check` at their ordinary costs while the three
    // engine workloads came out 5-11% slow together, with a per-pass spread
    // under 3.5% — a machine that was busy for the whole run, which the
    // idle check above cannot see because it asks whether each workload
    // reproduced its *own* fastest pass. A confirmation run costs ~18 s and only
    // when something already looks wrong; a gate that cries wolf one run in
    // sixteen costs the whole ratchet, which is the failure this file exists to
    // prevent.
    //
    // A repeated deviation blocks acceptance even if it changes sign. Two
    // runs can establish direction, but cannot establish the cause.
    if !failures.is_empty() {
        eprintln!(
            "\n{} outside the recorded band. Checking whether the deviation repeats.",
            if moved.len() == 1 {
                format!("`{}` is", moved[0])
            } else {
                format!("{} ratios are", moved.len())
            }
        );
        let confirmation = match take_one_measurement(&cargo, &cargo_args, &host) {
            BenchRun::Measured(confirmation) => confirmation,
            BenchRun::Broken(headline, detail) => {
                return fail_with(
                    &format!("{headline} (during the confirmation run)"),
                    &format!(
                        "{detail}\n\nThe first measurement put these outside their \
                         bands:\n\n{}",
                        failures.join("\n\n")
                    ),
                    1,
                );
            }
            BenchRun::Refused(detail) => {
                return fail_with(
                    "BENCH INCONCLUSIVE — the confirmation run was refused",
                    &format!(
                        "{}\n\nThe first measurement put these outside their bands, and \
                         nothing here says whether that was real:\n\n{}\n\nRun it again \
                         on an idle machine.",
                        detail,
                        failures.join("\n\n")
                    ),
                    1,
                );
            }
        };

        eprintln!("\nconfirmation:");
        eprintln!(
            "  {:<17} {:>9} {:>9} {:>9} {:>7}",
            "ratio", "measured", "recorded", "band", "verdict"
        );
        let second = match assess_run(&record, &confirmation) {
            Ok(rows) => rows,
            Err(why) => {
                return fail_with(
                    "BENCH INCONCLUSIVE — cannot compare the confirmation run",
                    &why,
                    1,
                );
            }
        };
        for row in &second {
            row.print();
        }
        if let Some((headline, detail)) = confirmation_report(&observations, &second) {
            return fail_with(headline, &detail, 1);
        }
        eprintln!(
            "\nnot reproduced: {} returned inside the recorded band.",
            moved.join(", ")
        );
    }

    eprintln!(
        "\nok — {} ratios checked, no repeated out-of-band deviation, in {:.1}s",
        BENCH_RATIOS.len(),
        started.elapsed().as_secs_f64()
    );
    eprintln!(
        "record: {} ({})",
        PERF_RECORD_PATH,
        record.measured.as_deref().unwrap_or("(no measured line)")
    );
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::steps::GATE;
    use crate::test_support::production_sources;

    // -----------------------------------------------------------------
    // `bench`
    // -----------------------------------------------------------------

    /// The checked-in performance record, as the tests see it. Read at compile
    /// time so a malformed record fails `cargo test` and not only the command
    /// that spends half a minute of measurement first.
    const PERF: &str = include_str!("../../remu64/benches/perf.recorded");

    fn perf() -> PerfRecord {
        parse_perf_record(PERF).expect("the checked-in performance record must parse")
    }

    /// The same reason `coverage_is_not_a_gate_step` exists, plus one of its
    /// own: this measurement is only meaningful on an idle machine, and a push
    /// gate runs whenever someone pushes.
    #[test]
    fn bench_is_not_a_gate_step() {
        assert!(
            !GATE.iter().any(|step| step.name == "bench"),
            "a benchmark wants an idle machine and produces a number, not a verdict \
             about the tree; it is a command someone runs"
        );
        assert!(
            !GATE.iter().any(|step| step.args.contains(&"bench")),
            "no gate step may invoke `cargo bench`"
        );
    }

    #[test]
    fn the_checked_in_performance_record_parses() {
        let record = perf();
        assert!(record.host.is_some());
        assert!(record.measured.is_some());
        assert!(!record.ratios.is_empty());
        assert!(!record.absolutes.is_empty());
    }

    /// The record and the code have to agree on which ratios exist, in both
    /// directions. A ratio the code computes and the record does not name has
    /// no expectation behind it; a ratio the record names and the code does not
    /// compute is a line no run can ever disagree with, which is the definition
    /// of a diary.
    #[test]
    fn every_ratio_is_recorded_and_every_recorded_ratio_is_computed() {
        let record = perf();
        for ratio in BENCH_RATIOS {
            assert!(
                record.ratio(ratio.name).is_some(),
                "`{}` is computed and not recorded",
                ratio.name
            );
        }
        for (name, _, _) in &record.ratios {
            assert!(
                BENCH_RATIOS.iter().any(|r| r.name == *name),
                "`{name}` is recorded and not computed"
            );
        }
    }

    /// Every workload a ratio is built out of must have an `absolute:` line,
    /// so the record says what the ratio was made of and not only what it came
    /// to.
    #[test]
    fn every_workload_a_ratio_needs_has_an_absolute() {
        let record = perf();
        for ratio in BENCH_RATIOS {
            for (name, _) in ratio.terms {
                assert!(
                    record.absolute(name).is_some(),
                    "`{}` needs the workload `{name}`, which has no `absolute:` line",
                    ratio.name
                );
            }
            assert!(
                record.absolute(ratio.over).is_some(),
                "`{}` divides by `{}`, which has no `absolute:` line",
                ratio.name,
                ratio.over
            );
        }
    }

    /// The recorded ratios have to be consistent with the recorded absolutes,
    /// or one of the two was edited without the other. The band is the ratio's
    /// own tolerance: they were taken in the same runs, so they cannot disagree
    /// by more than the noise that tolerance describes.
    #[test]
    fn the_recorded_ratios_follow_from_the_recorded_absolutes() {
        let record = perf();
        for ratio in BENCH_RATIOS {
            let mut numerator = 0.0;
            for (name, weight) in ratio.terms {
                numerator += weight * record.absolute(name).expect("checked above");
            }
            let implied = numerator / record.absolute(ratio.over).expect("checked above");
            let (recorded, tol) = record.ratio(ratio.name).expect("checked above");
            let drift = (implied - recorded) / recorded * 100.0;
            assert!(
                drift.abs() <= tol,
                "`{}`: the absolutes imply {implied:.4}, the record says {recorded:.4} \
                 ({drift:+.1}%, band {tol:.0}%). One of the two was edited without the other.",
                ratio.name
            );
        }
    }

    /// `+/-` and the `%` are not decoration. A bare number would read as an
    /// absolute band on a dimensionless quantity — a band a hundred times
    /// tighter than the one intended — so the parser refuses it rather than
    /// silently gating far harder than the record says.
    #[test]
    fn a_tolerance_without_a_percent_sign_is_refused() {
        let text = "host: h\nmeasured: m\nratio: r 0.5 +/- 4\n";
        let err = parse_perf_record(text).expect_err("must be refused");
        assert!(err.contains('%'), "{err}");
    }

    #[test]
    fn host_and_measurement_metadata_are_nonempty_and_unique() {
        let valid = "host: h\nmeasured: m\nengine-digest: 0000000000000001 1\n";
        assert!(parse_perf_record(valid).is_ok());
        for (key, row) in [("host", "host: h"), ("measured", "measured: m")] {
            for replacement in [
                format!("{key}:  \t"),
                format!("{row}\n{row}"),
                format!("{row}\n{key}: different"),
            ] {
                let text = valid.replacen(row, &replacement, 1);
                let err = parse_perf_record(&text).expect_err("ambiguous or empty provenance");
                assert!(err.contains(key), "{err}");
            }
        }
    }

    #[test]
    fn a_record_with_no_provenance_is_refused() {
        let err = parse_perf_record("ratio: r 0.5 +/- 4%\n").expect_err("must be refused");
        assert!(err.contains("host"), "{err}");
        let err = parse_perf_record("host: h\nratio: r 0.5 +/- 4%\n").expect_err("must be refused");
        assert!(err.contains("measured"), "{err}");
    }

    #[test]
    fn recorded_absolute_costs_must_be_positive_and_finite() {
        let head = "host: h\nmeasured: m\nengine-digest: 0000000000000001 1\n";
        for value in ["NaN", "inf", "-inf", "0", "-0", "-1", "1e999", "1e-999"] {
            let text = format!("{head}absolute: hot_loop {value}\n");
            let err = parse_perf_record(&text).expect_err(value);
            assert!(err.contains("line 4") && err.contains("hot_loop"), "{err}");
        }
        let text = format!("{head}absolute: hot_loop 0.125\n");
        assert_eq!(
            parse_perf_record(&text).unwrap().absolute("hot_loop"),
            Some(0.125)
        );
    }

    #[test]
    fn a_duplicated_entry_is_refused() {
        let head = "host: h\nmeasured: m\n";
        let err = parse_perf_record(&format!("{head}absolute: a 1.0\nabsolute: a 2.0\n"))
            .expect_err("must be refused");
        assert!(err.contains("already"), "{err}");
        let err = parse_perf_record(&format!("{head}ratio: r 1.0 +/- 4%\nratio: r 2.0 +/- 4%\n"))
            .expect_err("must be refused");
        assert!(err.contains("already"), "{err}");
    }

    #[test]
    fn an_unknown_key_in_the_record_is_refused() {
        let err = parse_perf_record("host: h\nmeasured: m\nabsolut: a 1.0\n")
            .expect_err("must be refused");
        assert!(err.contains("unknown key"), "{err}");
    }

    #[test]
    fn a_record_that_does_not_say_which_engine_it_measured_is_refused() {
        let err = parse_perf_record("host: h\nmeasured: m\nabsolute: a 1.0\n")
            .expect_err("must be refused");
        assert!(err.contains("engine-digest"), "{err}");
    }

    /// **The check task 111 exists to leave behind.**
    ///
    /// `cargo xtask bench` is not a gate step and should not become one — it
    /// wants an idle host. So nothing ran it after `a924d90` changed five files
    /// under `remu64/src`, and the record went on describing an engine that was
    /// four commits old while every gate in this workspace stayed green. This
    /// test is the part of that instrument that costs nothing and needs no idle
    /// machine: it cannot say whether a number moved, and it refuses to let the
    /// question go unasked.
    #[test]
    fn the_performance_record_describes_the_engine_that_is_checked_in() {
        let workspace = workspace_root();
        let (hash, files) = engine_digest(&workspace).expect("digesting remu64/src");
        assert!(
            files > 20,
            "the walk found only {files} .rs files under {ENGINE_SOURCE_ROOT}; a scan that found nothing to scan proves nothing"
        );
        let (was, was_files) = perf()
            .engine_digest
            .expect("the parser refuses a record without one");
        assert_eq!(
            (hash, files),
            (was, was_files),
            "{ENGINE_SOURCE_ROOT} has moved since {PERF_RECORD_PATH} was taken: the record carries {was:016x} over {was_files} files and the tree now digests {hash:016x} over {files} files. Nothing else here notices that, because the only instrument that measures the engine's speed is not a gate step and wants an idle host. There are exactly two honest answers, and both are edits to {PERF_RECORD_PATH}: run `cargo xtask bench` on an idle machine and move the `absolute:` and `ratio:` lines with the measurement that moved them, or — if you have decided this change cannot move a number — write the new digest in with a `note:` saying the record was not re-taken and why. The line to paste is `{}`.",
            engine_digest_line(&workspace).expect("digesting remu64/src")
        );
    }

    /// The digest has to be blind to the thing this repository does most of and
    /// awake to the thing it is watching for. Both halves in one test, because
    /// either alone is a check that passes for the wrong reason.
    #[test]
    fn the_engine_digest_ignores_a_comment_and_sees_a_line_of_code() {
        let scratch = std::env::temp_dir().join(format!(
            "xtask-engine-digest-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let src = scratch.join("remu64").join("src");
        std::fs::create_dir_all(&src).expect("scratch tree");
        let file = src.join("thing.rs");

        std::fs::write(&file, b"/// A thing.\nfn a() -> u32 {\n    1\n}\n").expect("write");
        let (first, files) = engine_digest(&scratch).expect("digest");
        assert_eq!(files, 1);

        std::fs::write(
            &file,
            b"/// A thing, described at length.\n// and an ordinary comment\n\nfn a() -> u32 {\n        1\n}\n",
        )
        .expect("rewrite");
        let (commented, _) = engine_digest(&scratch).expect("digest");
        assert_eq!(
            first, commented,
            "prose and indentation must not ask for a measurement on an idle host"
        );

        std::fs::write(&file, b"/// A thing.\nfn a() -> u32 {\n    2\n}\n").expect("rewrite");
        let (changed, _) = engine_digest(&scratch).expect("digest");
        assert_ne!(
            first, changed,
            "a changed line of code is exactly what this digest is for"
        );

        // A file appearing is a different engine, and the count is what says so
        // even if the hash were to collide.
        std::fs::write(src.join("other.rs"), b"fn b() {}\n").expect("write");
        let (_, grown) = engine_digest(&scratch).expect("digest");
        assert_eq!(grown, 2);

        let _ = std::fs::remove_dir_all(&scratch);
    }

    /// The fix-it message names a line, and the line has to be one the parser
    /// takes. A message naming a method you cannot reach is a defect this
    /// project has shipped before.
    #[test]
    fn the_line_the_failure_tells_you_to_paste_is_a_line_the_parser_accepts() {
        let line = engine_digest_line(&workspace_root()).expect("digesting remu64/src");
        let text = format!("host: h\nmeasured: m\n{line}\n");
        let record = parse_perf_record(&text).expect("the pasted line must parse");
        assert_eq!(
            record.engine_digest,
            Some(engine_digest(&workspace_root()).expect("digesting remu64/src"))
        );
    }

    // ---- the bench stream -------------------------------------------

    fn stream(body: &str) -> String {
        format!("{BENCH_STREAM_VERSION}\nprotocol: warmup=1 passes=3 interleaved=1\n{body}")
    }

    #[test]
    fn a_stream_from_a_different_protocol_is_refused() {
        let err = parse_bench_stream("remu64-bench 2\nworkload: a samples=1.0\n", 3)
            .expect_err("must be refused");
        assert!(err.contains(BENCH_STREAM_VERSION), "{err}");
    }

    /// The performance version of the mutation run that generated no mutants:
    /// a run with no workloads has no ratio outside its band, so every check
    /// below it passes vacuously.
    #[test]
    fn a_stream_with_no_workloads_is_refused() {
        let err = parse_bench_stream(&stream(""), 3).expect_err("must be refused");
        assert!(err.contains("NOTHING"), "{err}");
    }

    #[test]
    fn a_workload_emitted_twice_is_refused() {
        let err = parse_bench_stream(
            &stream("workload: hot_loop insns=3000000 samples=1,1,1\nworkload: hot_loop insns=3000000 samples=2,2,2\n"),
            3,
        )
        .expect_err("must be refused");
        assert!(err.contains("twice"), "{err}");
    }

    #[test]
    fn measurement_protocol_requires_the_requested_mode_and_complete_rows() {
        for (passes, other_mode) in [(3, 9), (9, 3)] {
            let header = format!(
                "{BENCH_STREAM_VERSION}\nprotocol: warmup=1 passes={passes} interleaved=1\n"
            );
            let row = |count| {
                format!(
                    "workload: hot_loop insns=3000000 samples={}\n",
                    vec!["1.25"; count].join(",")
                )
            };
            let valid = format!("{header}{}", row(passes));
            assert!(parse_bench_stream(&valid, passes).is_ok());
            assert!(parse_bench_stream(&valid, other_mode).is_err());
            for bad_count in [passes - 1, passes + 1] {
                // A complete first row must not mask a truncated later workload.
                let last = row(bad_count).replace("hot_loop", "straight_line");
                assert!(parse_bench_stream(&format!("{valid}{last}"), passes).is_err());
            }
            for bad in [
                valid.replace("warmup=1", "warmup=0"),
                valid.replace("interleaved=1", "interleaved=0"),
                format!("{BENCH_STREAM_VERSION}\n{}", row(passes)),
                format!("{header}{}", valid.split_once('\n').unwrap().1),
            ] {
                assert!(parse_bench_stream(&bad, passes).is_err());
            }
        }
    }

    #[test]
    fn measurement_samples_are_finite_positive_costs() {
        for bad in ["NaN", "inf", "-inf", "0", "-0", "-2", "1e999", "1e-999"] {
            let data = stream(&format!(
                "workload: hot_loop insns=3000000 samples=1,{bad},1\n"
            ));
            assert!(parse_bench_stream(&data, 3).is_err(), "{bad}");
        }
        let duplicate = stream("workload: hot_loop insns=3000000 samples=1,1 samples=1,1,1\n");
        assert!(parse_bench_stream(&duplicate, 3).is_err());
    }

    #[test]
    fn per_pass_work_units_are_required_and_bound_to_the_workload() {
        let accepts = |fields| {
            parse_bench_stream(&stream(&format!("workload: decode {fields}\n")), 3).is_ok()
        };
        assert!(accepts("samples=1,1,1 insns=12000000"));
        for fields in [
            "samples=1,1,1",
            "insns=0 samples=1,1,1",
            "insns=3000000 samples=1,1,1", // Valid for hot_loop, not decode.
            "insns=12000000 insns=12000000 samples=1,1,1",
            "insns=-1 samples=1,1,1",
            "insns=1.2e7 samples=1,1,1",
            "insns=18446744073709551616 samples=1,1,1",
            "insns=12000000 fetch samples=1,1,1",
        ] {
            assert!(!accepts(fields), "accepted `{fields}`");
        }
        for (name, _) in perf().absolutes {
            assert!(
                v1_work_units(&name).is_some(),
                "no work-unit contract for {name}"
            );
        }
    }

    #[test]
    fn both_runs_require_all_recorded_workloads_and_ratios() {
        let mut record = perf();
        let mut samples: Vec<_> = record.absolutes.iter().map(|(n, v)| one(n, *v)).collect();
        samples.reverse(); // Order is not part of the contract.
        let rows = assess_run(&record, &samples).unwrap();
        assert_eq!(rows.len(), BENCH_RATIOS.len());
        assert!(rows.iter().all(|r| !r.moved()));
        let missing = samples.pop().unwrap();
        let rejects = |r: &PerfRecord, s: &[Measured], what: &str| {
            assert!(
                assess_run(r, s).is_err_and(|why| why.contains(what)),
                "expected a diagnostic naming {what}"
            )
        };
        rejects(&record, &samples, &missing.name);
        samples.push(missing);
        samples.push(one("unexpected", 1.0));
        rejects(&record, &samples, "unexpected");
        samples.pop();
        record.ratios.push(("unknown".to_string(), 1.0, 5.0));
        rejects(&record, &samples, "unknown");
        record.ratios.pop();
        let (name, _, _) = record.ratios.pop().unwrap();
        rejects(&record, &samples, &name);
    }

    #[test]
    fn nonfinite_ratio_comparisons_cannot_confirm_recovery() {
        let mut record = perf();
        let mut samples: Vec<_> = record.absolutes.iter().map(|(n, v)| one(n, *v)).collect();
        record.ratios[0].2 = f64::INFINITY;
        assert!(assess_run(&record, &samples).is_err());
        record = perf();
        for sample in &mut samples {
            sample.samples = vec![if sample.name == "hot_loop" {
                f64::MIN_POSITIVE
            } else {
                f64::MAX
            }];
        }
        assert!(assess_run(&record, &samples).is_err());
    }

    #[test]
    fn the_estimator_is_the_fastest_pass() {
        let m = Measured {
            name: "a".to_string(),
            samples: vec![12.0, 10.0, 40.0],
        };
        assert_eq!(m.best(), 10.0);
    }

    #[test]
    fn reproductions_counts_passes_within_five_percent_of_the_fastest() {
        let m = Measured {
            name: "a".to_string(),
            samples: vec![10.0, 10.4, 10.6, 20.0],
        };
        assert_eq!(m.reproductions(), 2);
    }

    /// Three of nine, two of three. Derived from the nine runs in the record's
    /// preamble rather than picked: the clean runs scored 4 to 8 and the
    /// polluted one scored 2.
    #[test]
    fn a_third_of_the_passes_must_reproduce_the_fastest_one() {
        assert_eq!(reproductions_required(9), 3);
        assert_eq!(reproductions_required(3), 2);
        assert_eq!(reproductions_required(1), 2);
    }

    #[test]
    fn a_run_whose_fastest_pass_stands_alone_is_refused() {
        let measured = vec![
            Measured {
                name: "hot_loop".to_string(),
                samples: vec![
                    100.0, 101.0, 102.0, 103.0, 104.0, 105.0, 106.0, 107.0, 108.0,
                ],
            },
            Measured {
                name: "decode".to_string(),
                samples: vec![10.0, 30.0, 31.0, 32.0, 33.0, 34.0, 35.0, 36.0, 37.0],
            },
        ];
        let busy = runs_taken_on_a_busy_machine(&measured);
        assert_eq!(busy.len(), 1, "{busy:?}");
        assert_eq!(busy[0].0.name, "decode");
        assert_eq!((busy[0].1, busy[0].2), (1, 3));
    }

    #[test]
    fn refusal_keeps_pass_order_without_promoting_a_lone_fast_pass() {
        let detail = |row: [f64; 9]| {
            let measured = [
                Measured {
                    name: "steady".into(),
                    samples: vec![2.0; 9],
                },
                Measured {
                    name: "exec_check".into(),
                    samples: row.to_vec(),
                },
            ];
            let failed = runs_taken_on_a_busy_machine(&measured);
            assert_eq!(failed.len(), 1);
            refusal_detail(&failed)
        };
        let early = detail([1.25, 2.0, 2.0, 2.0, 2.0, 2.0, 2.0, 2.0, 2.0]);
        let late = detail([2.0, 2.0, 2.0, 2.0, 2.0, 2.0, 2.0, 2.0, 1.25]);
        for report in [&early, &late] {
            assert!(
                report.contains(
                    "exec_check: 1 of the passes landed within 5% of the fastest, 3 needed"
                )
            );
            assert!(!report.contains("steady"));
        }
        assert!(early.contains("ns/unit in pass order: 1.25, 2, 2, 2, 2, 2, 2, 2, 2"));
        assert!(late.contains("ns/unit in pass order: 2, 2, 2, 2, 2, 2, 2, 2, 1.25"));
    }

    #[test]
    fn an_idle_run_is_believed() {
        let measured = vec![Measured {
            name: "hot_loop".to_string(),
            samples: vec![100.0, 101.0, 102.0, 190.0, 104.0],
        }];
        assert!(runs_taken_on_a_busy_machine(&measured).is_empty());
    }

    // ---- the ratio arithmetic ---------------------------------------

    fn one(name: &str, ns: f64) -> Measured {
        Measured {
            name: name.to_string(),
            samples: vec![ns],
        }
    }

    #[test]
    fn a_ratio_is_a_weighted_sum_over_one_workload() {
        let measured = vec![
            one("hot_loop", 100.0),
            one("decode", 20.0),
            one("fetch", 10.0),
            one("inst_bytes_buf", 30.0),
            one("exec_check", 5.0),
        ];
        let modelled = BENCH_RATIOS
            .iter()
            .find(|r| r.name == "modelled_share")
            .expect("modelled_share is in the list");
        // 20 + 10 + 30 + 2*5 = 70, over 100.
        assert!(
            (ratio_costs(modelled, &measured)
                .expect("computes")
                .quotient()
                - 0.70)
                .abs()
                < 1e-12
        );
    }

    /// A ratio that silently evaluated to nothing because its workload
    /// disappeared would be a gate that stopped gating without saying so.
    #[test]
    fn a_ratio_whose_workload_is_missing_says_which_one() {
        let measured = vec![one("hot_loop", 100.0)];
        let decode = BENCH_RATIOS
            .iter()
            .find(|r| r.name == "decode_share")
            .expect("decode_share is in the list");
        let err = ratio_costs(decode, &measured).expect_err("must fail");
        assert!(err.contains("decode"), "{err}");
    }

    #[test]
    fn confirmation_shows_the_actual_costs_behind_a_repeated_ratio() {
        let record = perf();
        let sample = |straight, hot| {
            let mut measurements: Vec<_> = record
                .absolutes
                .iter()
                .map(|(name, v)| one(name, *v))
                .collect();
            for m in &mut measurements {
                let fastest = match m.name.as_str() {
                    "straight_line" => straight,
                    "hot_loop" => hot,
                    _ => continue,
                };
                // The displayed costs must be the minima used by the gate, not the medians.
                m.samples = vec![fastest * 2.0, fastest, fastest * 3.0];
            }
            assess_run(&record, &measurements).unwrap()
        };
        let (headline, text) =
            confirmation_report(&sample(36.0, 30.0), &sample(48.0, 40.0)).unwrap();
        let line = text
            .lines()
            .find(|s| s.starts_with("straight_vs_hot:"))
            .unwrap();
        println!("{line}");
        assert!(headline.starts_with("BENCH FAILED"));
        assert!(
            line.contains("costs in ns/insn: first 36.00/30.00, confirmation 48.00/40.00"),
            "{line}"
        );
    }

    fn obs(ratio: &'static Ratio, value: f64) -> RatioObservation {
        RatioObservation {
            ratio,
            costs: RatioCosts {
                numerator: value,
                denominator: 1.0,
            },
            was: 1.0,
            tolerance: 10.0,
        }
    }

    #[test]
    fn confirmation_reports_both_signed_drifts_without_assigning_a_cause() {
        let r = &BENCH_RATIOS[0];
        for (a, b, first_pct, second_pct, verdict) in [
            (1.2, 0.8, "+20.0%", "-20.0%", "BENCH INCONCLUSIVE"),
            (0.8, 1.2, "-20.0%", "+20.0%", "BENCH INCONCLUSIVE"),
            (1.2, 1.3, "+20.0%", "+30.0%", "BENCH FAILED"),
            (0.8, 0.7, "-20.0%", "-30.0%", "BENCH FAILED"),
        ] {
            let (headline, detail) = confirmation_report(&[obs(r, a)], &[obs(r, b)]).unwrap();
            assert!(headline.starts_with(verdict), "{headline}");
            assert!(
                detail.contains(&format!(
                    "first {a:.4} ({first_pct}), confirmation {b:.4} ({second_pct})"
                )),
                "{detail}"
            );
            assert!(!detail.contains("not the host"));
        }
    }

    #[test]
    fn confirmation_matches_names_and_does_not_hide_a_repeated_direction() {
        let (x, y) = (&BENCH_RATIOS[0], &BENCH_RATIOS[1]);
        let first = [obs(x, 1.2), obs(y, 1.0)];
        assert!(confirmation_report(&first, &[obs(y, 1.2), obs(x, 1.0)]).is_none());
        for first in [[obs(x, 1.2), obs(y, 0.8)], [obs(y, 0.8), obs(x, 1.2)]] {
            let (headline, detail) =
                confirmation_report(&first, &[obs(y, 0.7), obs(x, 0.8)]).unwrap();
            assert!(headline.starts_with("BENCH FAILED"), "{headline}");
            assert_eq!(detail.lines().count(), 2);
            assert!(detail.lines().any(|line| line.starts_with(x.name) && line.ends_with("(opposite directions)")));
            assert!(
                detail
                    .lines()
                    .any(|line| line.starts_with(y.name) && line.ends_with("(same direction)"))
            );
        }
    }

    #[test]
    fn bench_build_and_artifact_directories_are_private_to_each_checkout() {
        use std::ffi::OsStr;
        let parent = std::env::temp_dir();
        for name in ["bench tree A", "bench tree B"] {
            let root = parent.join(name);
            let cache = root.join("target").join("bench-cache");
            let command = bench_cargo("cargo", &root);
            assert_eq!(command.get_current_dir(), Some(root.as_path()));
            for key in [
                "CARGO_TARGET_DIR",
                "CARGO_BUILD_TARGET_DIR",
                "CARGO_BUILD_BUILD_DIR",
            ] {
                assert_eq!(
                    command
                        .get_envs()
                        .find(|(k, _)| *k == OsStr::new(key))
                        .and_then(|(_, v)| v),
                    Some(cache.as_os_str()),
                    "{key}"
                );
            }
        }
    }

    /// The confirmation must be the *same* measurement taken again. If it ever
    /// grew its own argument list, it would be a different experiment and the
    /// comparison between the two would mean nothing.
    #[test]
    fn the_confirmation_run_is_the_same_measurement() {
        // The command itself, not this test's own mention of the call:
        // `production_sources` leaves every test module out.
        let code = production_sources();
        let calls = code
            .matches("take_one_measurement(&cargo, &cargo_args, &host)")
            .count();
        assert_eq!(
            calls, 2,
            "`bench` takes the first measurement and the confirmation through the \
             same call with the same arguments; found {calls} such calls"
        );
    }

    /// The bench is run through `cargo bench`, which builds with the `bench`
    /// profile. Timing an unoptimised interpreter would measure a different
    /// program from the one that ships, and `[profile.dev.package.remu64]`
    /// makes that mistake quiet rather than obvious.
    #[test]
    fn the_bench_command_runs_the_ratios_target_through_cargo_bench() {
        assert_eq!(BENCH[0], "bench");
        assert!(BENCH.contains(&"--bench"));
        assert!(BENCH.contains(&"ratios"));
        assert_eq!(
            BENCH.last(),
            Some(&"--"),
            "arguments are forwarded to the harness, so the separator has to be last"
        );
    }

    /// The build has to be the same selection as the run, or it would warm a
    /// different target and the compile would land inside the measurement after
    /// all.
    #[test]
    fn the_build_step_selects_exactly_what_the_measured_step_runs() {
        assert_eq!(BENCH_BUILD.last(), Some(&"--no-run"));
        assert_eq!(
            &BENCH_BUILD[..BENCH_BUILD.len() - 1],
            &BENCH[..BENCH.len() - 1],
            "the build and the run must name the same package and bench target"
        );
    }

    /// Task GATELOCK: the bench takes the host lock itself, after its build
    /// and before its first measurement, so a bench beside a gate's test run
    /// waits for it rather than measuring it.
    #[test]
    fn the_bench_measures_under_the_host_lock_and_builds_without_it() {
        let code = production_sources();
        let bench = code
            .split_once("fn run_bench(")
            .expect("run_bench exists")
            .1
            .split_once("\n}\n")
            .expect("run_bench ends")
            .0;
        let build = bench.find("args(BENCH_BUILD)").expect("the build");
        let lock = bench
            .find("host_lock::acquire(\"bench\")")
            .expect("run_bench takes the host lock");
        let measure = bench
            .find("take_one_measurement(")
            .expect("the measurement");
        assert!(
            build < lock && lock < measure,
            "build {build}, lock {lock}, measure {measure}"
        );
        // Fix round 1, M10: built again under the lock, before measuring.
        let rebuild = bench[lock..]
            .find("rebuild.args(BENCH_BUILD)")
            .map(|at| at + lock)
            .expect("the build is made again under the lock");
        assert!(rebuild < measure, "rebuild {rebuild}, measure {measure}");
        assert!(
            bench.contains("let host = ") && !bench.contains("drop(host)"),
            "held to the end, not dropped at once"
        );
    }
}
