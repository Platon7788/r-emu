//! `cargo xtask fuzz`: rdex's fuzz targets, off-line.

use crate::util::{fail_with, run_command_tee, workspace_root};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

// ---------------------------------------------------------------------------
// `cargo xtask fuzz` — rdex's fuzz targets, off-line (task FUZZ)
// ---------------------------------------------------------------------------

/// Where the fuzz crate lives, from the workspace root: its own workspace,
/// outside this one's members, built on nightly with libFuzzer.
const FUZZ_DIR: &str = "rdex/fuzz";

/// The committed seeds, one directory per target: under `rdex/tests/`, not
/// under the fuzz crate, because `cargo package` leaves a nested package
/// out and the replay test that reads them (`tests/fuzz_regressions.rs`)
/// ships with rdex (task FUZZ fix round 1, review N4). The fuzzer reads
/// them as its second corpus directory and never writes there.
const FUZZ_SEEDS: &str = "rdex/tests/fuzz_seeds";

/// Workers `cargo xtask fuzz` runs when `--jobs` is not given: four, which
/// leaves most of a shared host's cores to everything else on it (the brief
/// of task FUZZ).
const FUZZ_DEFAULT_JOBS: u32 = 4;

/// The per-input time limit, in seconds, past which libFuzzer names an
/// input a `timeout-*` artifact, per target: 2 s for the readers that take
/// microseconds to milliseconds an input in the fuzz build, 10 s for
/// `pointer_tables` and `data_map` (task K3h), `crt_helpers` (task R22
/// S4) and `x86_discovery` (task X86-RECALL), whose input is a whole image
/// through every door. Task
/// FUZZ fix round 1 (review M5) replaced one 20 s limit, which let a
/// 0.2 ms `clr_metadata` input grow 100,000 times before anything named it;
/// each oracle also holds its own CPU time to a bound linear in the input
/// (`rdex/tests/fuzz_oracles/work.rs`), so this is the outer net.
fn fuzz_input_timeout(target: &str) -> u32 {
    if is_whole_image_target(target) { 10 } else { 2 }
}

/// The time, in seconds, past which libFuzzer writes a `slow-unit-*`
/// artifact (`-report_slow_units`): a quarter of the target's timeout. Slow
/// units are counted and printed apart from the findings (review M5): not a
/// failure, but a number a reader of the run sees.
fn fuzz_slow_unit(target: &str) -> u32 {
    (fuzz_input_timeout(target) / 4).max(1)
}

/// The targets whose input is a whole image through every door, each run
/// a few dozen a second: `pointer_tables` and `data_map` (task K3h),
/// `crt_helpers` (task R22 S4, the certificates of every proposed body) and
/// `x86_discovery` (task X86-RECALL, PE32 discovery through the file door).
fn is_whole_image_target(target: &str) -> bool {
    matches!(
        target,
        "pointer_tables" | "data_map" | "crt_helpers" | "x86_discovery"
    )
}

/// One `cargo xtask fuzz` run, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FuzzRun {
    target: String,
    seconds: u64,
    jobs: u32,
    /// The growing corpus: `target/fuzz/<target>/corpus` unless `--corpus`.
    corpus: PathBuf,
}

impl FuzzRun {
    /// Where the run keeps what it found: `target/fuzz/<target>/`.
    fn home(root: &Path, target: &str) -> PathBuf {
        root.join("target").join("fuzz").join(target)
    }
}

/// The fuzz targets `rdex/fuzz/Cargo.toml` declares, read from it — never a
/// list kept by hand beside it.
fn fuzz_targets(root: &Path) -> Result<Vec<String>, String> {
    let manifest = root.join(FUZZ_DIR).join("Cargo.toml");
    let text = std::fs::read_to_string(&manifest)
        .map_err(|error| format!("reading {}: {error}", manifest.display()))?;
    let mut targets = Vec::new();
    let mut in_bin = false;
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            in_bin = line == "[[bin]]";
        } else if in_bin && let Some(name) = line.strip_prefix("name = ") {
            targets.push(name.trim_matches('"').to_string());
        }
    }
    if targets.is_empty() {
        return Err(format!("{} declares no [[bin]] target", manifest.display()));
    }
    Ok(targets)
}

/// `cargo xtask fuzz <target> --time <seconds> [--jobs <n>] [--corpus <dir>]`.
fn parse_fuzz_args(args: &[String], root: &Path, targets: &[String]) -> Result<FuzzRun, String> {
    let mut target = None;
    let mut seconds = None;
    let mut jobs = FUZZ_DEFAULT_JOBS;
    let mut corpus = None;
    let mut at = 0;
    while at < args.len() {
        let value = |name: &str| {
            args.get(at + 1)
                .cloned()
                .ok_or_else(|| format!("{name} needs a value"))
        };
        match args[at].as_str() {
            "--time" => {
                let text = value("--time")?;
                seconds = Some(
                    text.parse::<u64>()
                        .ok()
                        .filter(|&s| s >= FUZZ_MIN_SECONDS)
                        .ok_or_else(|| {
                            format!(
                                "--time takes whole seconds, at least {FUZZ_MIN_SECONDS} (a shorter run can end before libFuzzer reports one execution), not `{text}`"
                            )
                        })?,
                );
                at += 2;
            }
            "--jobs" => {
                let text = value("--jobs")?;
                jobs = text
                    .parse::<u32>()
                    .ok()
                    .filter(|&j| j > 0)
                    .ok_or_else(|| format!("--jobs takes a number above 0, not `{text}`"))?;
                at += 2;
            }
            "--corpus" => {
                corpus = Some(PathBuf::from(value("--corpus")?));
                at += 2;
            }
            flag if flag.starts_with('-') => return Err(format!("unknown option `{flag}`")),
            name if target.is_none() => {
                target = Some(name.to_string());
                at += 1;
            }
            extra => return Err(format!("one target at a time; `{extra}` is a second")),
        }
    }
    let target = target.ok_or_else(|| format!("name a target: {}", targets.join(", ")))?;
    if !targets.contains(&target) {
        return Err(format!(
            "`{target}` is not a fuzz target of {FUZZ_DIR}/Cargo.toml: {}",
            targets.join(", ")
        ));
    }
    let seconds = seconds.ok_or(
        "--time <seconds> is required: fuzzing is open-ended, and a run says how long it is",
    )?;
    let corpus = corpus.unwrap_or_else(|| FuzzRun::home(root, &target).join("corpus"));
    Ok(FuzzRun {
        target,
        seconds,
        jobs,
        corpus,
    })
}

/// The `cargo` arguments that run `run` (through `rustup run nightly`,
/// since cargo-fuzz needs nightly and this workspace pins stable).
///
/// * `-a -s none`: overflow checks and debug assertions on, as the fuzz
///   oracles assume, and no sanitizer — the readers are safe Rust, and
///   AddressSanitizer on Windows MSVC needs a runtime this host's cargo
///   does not link.
/// * The committed seeds are the second corpus directory: read, never
///   written.
/// * `-fork`: `jobs` worker processes, and `-ignore_crashes`,
///   `-ignore_timeouts`, `-ignore_ooms` so a finding is saved and the run
///   goes on to the next one.
/// * `-rss_limit_mb=4096`, and `-max_len=65536` (the largest committed seed
///   is 60 KiB).
fn fuzz_args(run: &FuzzRun, root: &Path) -> Vec<String> {
    let home = FuzzRun::home(root, &run.target);
    let seeds = root.join(FUZZ_SEEDS).join(&run.target);
    let artifacts = format!("-artifact_prefix={}/", home.join("artifacts").display());
    let mut args: Vec<String> = [
        "run",
        "nightly",
        "cargo",
        "fuzz",
        "run",
        "--fuzz-dir",
        FUZZ_DIR,
        "-a",
        "-s",
        "none",
        &run.target,
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    args.push(run.corpus.display().to_string());
    args.push(seeds.display().to_string());
    args.push("--".to_string());
    args.extend([
        format!("-fork={}", run.jobs),
        "-ignore_crashes=1".to_string(),
        "-ignore_timeouts=1".to_string(),
        "-ignore_ooms=1".to_string(),
        format!("-timeout={}", fuzz_input_timeout(&run.target)),
        format!("-report_slow_units={}", fuzz_slow_unit(&run.target)),
        "-rss_limit_mb=4096".to_string(),
        "-max_len=65536".to_string(),
        format!("-max_total_time={}", run.seconds),
        artifacts,
        "-print_final_stats=1".to_string(),
    ]);
    args
}

/// `cargo xtask fuzz <target> --time <seconds> [--jobs <n>] [--corpus <dir>]`
/// — run one of rdex's fuzz targets off-line (task FUZZ).
///
/// Not a gate step: fuzzing is open-ended, and what it finds is committed
/// as a regression input under `rdex/tests/fuzz_regressions/<target>/`,
/// which `tests/fuzz_regressions.rs` (and, for `clr_metadata`, the host
/// oracle's batch leg) replays on every `cargo test`. That replay is the
/// gate's part.
///
/// Everything the run writes stays under `target/fuzz/<target>/` —
/// `corpus/`, `artifacts/`, `last/` — and libFuzzer's `-fork` scratch goes
/// to `target/fuzz/tmp/` (`TEMP`/`TMP`), so a run on a host whose system
/// drive is small does not fill it. `RDEX_FUZZ_LAST_INPUT_DIR` is set for
/// the whole-image targets only (`pointer_tables`, `data_map`,
/// `crt_helpers`; [`is_whole_image_target`]): their inputs run a few dozen a
/// second (each a whole image through every door), where writing
/// each one down costs nothing and is the only record of an input a process
/// dies on without a panic (`rdex/fuzz/fuzz_targets/last_input.rs`); the
/// `clr_metadata` target runs thousands a second, where it would cost the
/// run.
///
/// Success is read from the run's own output, not from the exit status
/// alone (task FUZZ-SILENT, [`verdict`]). Every red verdict exits with a code
/// of its own, 200 to 205 ([`FUZZ_EXIT_NOT_LAUNCHED`] …
/// [`FUZZ_EXIT_RUN_FAILED`]), never the child's, under its own banner that
/// names the child's exit status and this run's new artifacts; findings are
/// the artifacts this run created.
pub(crate) fn run_fuzz(args: &[String]) -> ExitCode {
    let root = workspace_root();
    let targets = match fuzz_targets(&root) {
        Ok(targets) => targets,
        Err(error) => {
            eprintln!("xtask: {error}");
            return ExitCode::from(1);
        }
    };
    let run = match parse_fuzz_args(args, &root, &targets) {
        Ok(run) => run,
        Err(error) => {
            eprintln!("xtask fuzz: {error}");
            eprintln!(
                "usage: cargo xtask fuzz <target> --time <seconds> [--jobs <n>] [--corpus <dir>]"
            );
            return ExitCode::from(2);
        }
    };
    let home = FuzzRun::home(&root, &run.target);
    let temp = root.join("target").join("fuzz").join("tmp");
    for dir in [&run.corpus, &home.join("artifacts"), &temp] {
        if let Err(error) = std::fs::create_dir_all(dir) {
            eprintln!("xtask fuzz: creating {}: {error}", dir.display());
            return ExitCode::from(1);
        }
    }
    let args = fuzz_args(&run, &root);
    eprintln!("$ rustup {}", args.join(" "));
    let mut command = Command::new("rustup");
    command
        .args(&args)
        .current_dir(&root)
        .env("TEMP", &temp)
        .env("TMP", &temp);
    if is_whole_image_target(&run.target) {
        command.env("RDEX_FUZZ_LAST_INPUT_DIR", home.join("last"));
    }
    let outcome = run_fuzz_with(command, &run, &home.join("artifacts"));
    match &outcome.banner {
        Some(banner) => return fail_with(banner, &outcome.detail, outcome.code),
        None => eprintln!("\n{}", outcome.detail),
    }
    if outcome.code == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(outcome.code)
    }
}

/// Executions a run must reach per second of `--time` to count as having
/// fuzzed at all (task FUZZ-SILENT). Deliberately loose: the slowest
/// targets (`pointer_tables`, `data_map`) run a few dozen a second per
/// worker, and a fast one millions a minute. Not a ratchet: it refuses only
/// "it did not really run".
const FUZZ_EXEC_FLOOR_PER_S: u64 = 1;

/// The shortest `--time` accepted: a run shorter than this can end before
/// libFuzzer's first `#<n>: cov:` line, which [`verdict`] would rightly
/// call a run that never started.
const FUZZ_MIN_SECONDS: u64 = 10;

/// `cargo xtask fuzz`'s own exit codes for a red run (task FUZZ-SILENT fix
/// round 1, m6). A child's code is never passed through: in fork mode
/// libFuzzer exits with the code of whichever worker job ended last (70 for
/// a timeout, 77 for a crash, under `-ignore_*`), cargo exits 101, rustup 1,
/// and any of them could be any byte. So every red verdict exits with one of
/// these, the child's code is named in the banner's text, and a code here
/// always means this verdict and nothing a child chose. 2 stays the usage
/// error and 1 a failure before launch.
const FUZZ_EXIT_NOT_LAUNCHED: u8 = 200;
/// cargo-fuzz or the nightly toolchain did not start the build at all.
const FUZZ_EXIT_TOOL_FAILED: u8 = 201;
/// The fuzz target did not build.
const FUZZ_EXIT_BUILD_FAILED: u8 = 202;
/// It built, and libFuzzer never started a worker that reported.
const FUZZ_EXIT_NEVER_STARTED: u8 = 203;
/// It ran fewer executions than the floor, and exited 0 with no artifact.
const FUZZ_EXIT_TOO_FEW: u8 = 204;
/// It ran and exited non-zero, or left artifacts in a run under the floor.
const FUZZ_EXIT_RUN_FAILED: u8 = 205;

/// What a fuzz run's own output says happened (task FUZZ-SILENT), read by
/// [`verdict`]. Only [`FuzzVerdict::Ran`] is a success.
#[derive(Debug, Clone, PartialEq, Eq)]
enum FuzzVerdict {
    /// `rustup`/cargo-fuzz failed before any build began (cargo-fuzz not
    /// installed, no nightly toolchain); `error` is its first error line.
    ToolFailed { error: String },
    /// The fuzz target did not build; `error` is the first compiler error.
    BuildFailed { error: String },
    /// It built, but libFuzzer never started a worker that reported.
    NeverStarted { why: String },
    /// Workers reported fewer executions than the floor, the child exited 0
    /// and the run left no artifact.
    NoExecutions { execs: u64, floor: u64 },
    /// It ran, and exited non-zero (`code`), or left artifacts though it
    /// ran under the floor (`code` 0, `under_floor`). Both outrank
    /// [`FuzzVerdict::NoExecutions`] (fix round 1, I1): a run that crashed
    /// on nearly every input reaches few executions, and its exit code and
    /// its crash files are the evidence.
    Failed {
        code: i32,
        execs: u64,
        cov: u64,
        under_floor: bool,
    },
    /// It ran, at least the floor, and exited 0. `reported` is libFuzzer's
    /// own `oom/timeout/crash` sum.
    Ran { execs: u64, cov: u64, reported: u64 },
}

/// One libFuzzer fork-mode status line: `#<execs>: cov: <cov> … oom/timeout/crash: a/b/c …`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FuzzStatus {
    execs: u64,
    cov: u64,
    reported: u64,
}

fn fuzz_status_line(line: &str) -> Option<FuzzStatus> {
    let (count, rest) = line.strip_prefix('#')?.split_once(": ")?;
    let execs = count.parse().ok()?;
    let mut words = rest.split_whitespace();
    let (mut cov, mut reported) = (None, 0);
    while let Some(word) = words.next() {
        match word {
            "cov:" => cov = words.next().and_then(|v| v.parse().ok()),
            "oom/timeout/crash:" => {
                reported = words
                    .next()
                    .map(|v| v.split('/').filter_map(|n| n.parse::<u64>().ok()).sum())
                    .unwrap_or(0);
            }
            _ => {}
        }
    }
    Some(FuzzStatus {
        execs,
        cov: cov?,
        reported,
    })
}

/// What happened, from the exit `status` of `rustup run nightly cargo fuzz
/// run …`, its captured output `out` (stdout and stderr), the `seconds`
/// asked for, and how many artifacts appeared during the run (`found`).
/// Pure, so every case is a test on text.
///
/// The exit status alone is not evidence: a build failure read through a
/// pipe exits 0 (R40), and a fork-mode parent whose every worker died at
/// start exits 0 at `-max_total_time` with nothing saved.
///
/// The build's signatures are looked for only in the build phase: the
/// lines before the first one cargo-fuzz or libFuzzer prints once the
/// target runs (``Running ` ``, `INFO:`, `WARNING:`, `#`). A crashed worker's
/// log, which the fork parent dumps, can quote input-derived text that
/// starts `error:` (fix round 1, m7).
fn verdict(status: Option<i32>, out: &str, seconds: u64, found: usize) -> FuzzVerdict {
    let lines: Vec<&str> = out.lines().map(str::trim).collect();
    let code = status.unwrap_or(1);
    let has = |prefix: &str| lines.iter().any(|line| line.starts_with(prefix));
    let run_starts = lines
        .iter()
        .position(|line| {
            ["Running `", "INFO:", "WARNING:", "#"]
                .iter()
                .any(|p| line.starts_with(p))
        })
        .unwrap_or(lines.len());
    let build = &lines[..run_starts];
    let build_failed = build.iter().any(|line| {
        line.contains("failed to build fuzz script")
            || line.starts_with("error: could not compile")
            || line.starts_with("error[E")
    });
    let first_error = || {
        build
            .iter()
            .find(|line| line.starts_with("error[") || line.starts_with("error:"))
            .or_else(|| build.iter().find(|line| line.starts_with("Error:")))
            .map(|line| line.to_string())
            .unwrap_or_else(|| format!("no error line in the output; exit status {code}"))
    };
    if build_failed {
        return FuzzVerdict::BuildFailed {
            error: first_error(),
        };
    }
    let launched = has("Running `");
    let seeded = has("INFO: Seed:");
    if !launched && !seeded && code != 0 {
        return FuzzVerdict::ToolFailed {
            error: first_error(),
        };
    }
    if !seeded {
        return FuzzVerdict::NeverStarted {
            why: "libFuzzer never printed `INFO: Seed:`, so the fuzz target never started"
                .to_string(),
        };
    }
    if !has("INFO: -fork=") {
        return FuzzVerdict::NeverStarted {
            why: "no `INFO: -fork=` banner: the fork-mode parent never started its workers"
                .to_string(),
        };
    }
    let Some(last) = lines.iter().rev().find_map(|line| fuzz_status_line(line)) else {
        return FuzzVerdict::NeverStarted {
            why: "the fork banner appeared, but no worker ever reported a `#<n>: cov:` line"
                .to_string(),
        };
    };
    let floor = seconds * FUZZ_EXEC_FLOOR_PER_S;
    let under_floor = last.execs == 0 || last.execs < floor;
    if code != 0 || (under_floor && found > 0) {
        return FuzzVerdict::Failed {
            code,
            execs: last.execs,
            cov: last.cov,
            under_floor,
        };
    }
    if under_floor {
        return FuzzVerdict::NoExecutions {
            execs: last.execs,
            floor,
        };
    }
    FuzzVerdict::Ran {
        execs: last.execs,
        cov: last.cov,
        reported: last.reported,
    }
}

/// What [`run_fuzz_with`] decided: the exit code, the banner when it is a
/// failure, and the text under it (or the success line).
#[derive(Debug)]
struct FuzzOutcome {
    code: u8,
    banner: Option<String>,
    detail: String,
}

/// The names in `dir`, or none when it cannot be read.
fn artifact_names(dir: &Path) -> BTreeSet<String> {
    std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default()
}

/// `n` with a comma between each group of three digits.
fn thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// Run `command` (production: `rustup run nightly cargo fuzz run …`; the
/// tests inject a stand-in), passing its output through while keeping a
/// copy, and decide from that copy and from the artifacts that appeared in
/// `artifacts` during the run.
fn run_fuzz_with(mut command: Command, run: &FuzzRun, artifacts: &Path) -> FuzzOutcome {
    let before = artifact_names(artifacts);
    let (status, out) = match run_command_tee(&mut command) {
        Ok(result) => result,
        Err(err) => {
            return FuzzOutcome {
                code: FUZZ_EXIT_NOT_LAUNCHED,
                banner: Some("FUZZ COULD NOT LAUNCH".to_string()),
                detail: format!(
                    "could not launch {:?}: {err} (cargo-fuzz and a nightly toolchain are needed). Nothing was fuzzed; 0 findings means nothing here.",
                    command.get_program()
                ),
            };
        }
    };
    let new: Vec<String> = artifact_names(artifacts)
        .difference(&before)
        .cloned()
        .collect();
    let (slow, found): (Vec<&String>, Vec<&String>) =
        new.iter().partition(|name| name.starts_with("slow-unit-"));
    let target = &run.target;
    let child = status
        .code()
        .map_or_else(|| "no exit code".to_string(), |c| c.to_string());
    // What every red banner carries (fix round 1, I1): the child's exit
    // status and the artifacts this run created, named.
    let evidence = if new.is_empty() {
        format!("child exit status {child}; 0 new artifact(s) this run")
    } else {
        format!(
            "child exit status {child}; {} new artifact(s) this run: {} (in {})",
            new.len(),
            new.join(", "),
            artifacts.display()
        )
    };
    let nothing = if new.is_empty() {
        "Nothing was fuzzed; 0 findings means nothing here."
    } else {
        "Yet artifacts appeared during the run: read them before believing nothing ran."
    };
    let findings = |reported: Option<u64>| {
        let names = if found.is_empty() {
            "crash-*, timeout-*, oom-*".to_string()
        } else {
            found
                .iter()
                .map(|name| name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let mut text = format!(
            "{} new finding(s) this run ({names}), {} slow unit(s) over {} s; corpus {}, artifacts {}",
            found.len(),
            slow.len(),
            fuzz_slow_unit(target),
            run.corpus.display(),
            artifacts.display()
        );
        if let Some(reported) = reported
            && reported != found.len() as u64
        {
            text.push_str(&format!(
                "\nnote: libFuzzer counted {reported} oom/timeout/crash event(s) and {} new artifact(s) appeared: libFuzzer counts every event, an artifact is named for its input, so a repeat of an input already saved adds none",
                found.len()
            ));
        }
        text.push_str(&format!(
            "\na finding is committed under rdex/tests/fuzz_regressions/{target}/, named for what it found, and replayed by `cargo test -p rdex --test fuzz_regressions`"
        ));
        if target == "clr_metadata" {
            text.push_str(&format!(
                "\nthe corpus against System.Reflection.Metadata: RDEX_FUZZ_CORPUS={} cargo test -p rdex --test clr_metadata_host_oracle every_clr_metadata_fuzz_input -- --nocapture",
                run.corpus.display()
            ));
        }
        text
    };
    match verdict(status.code(), &out, run.seconds, found.len()) {
        FuzzVerdict::ToolFailed { error } => FuzzOutcome {
            code: FUZZ_EXIT_TOOL_FAILED,
            banner: Some("FUZZ TOOLCHAIN DID NOT START (cargo-fuzz or nightly)".to_string()),
            detail: format!(
                "fuzz {target}: `rustup run nightly cargo fuzz` failed before any build began: {error}. Install a nightly toolchain and cargo-fuzz. {evidence}. {nothing}"
            ),
        },
        FuzzVerdict::BuildFailed { error } => FuzzOutcome {
            code: FUZZ_EXIT_BUILD_FAILED,
            banner: Some("FUZZ BUILD FAILED".to_string()),
            detail: format!(
                "fuzz {target}: the fuzz target did not build: {error}. {evidence}. {nothing}"
            ),
        },
        FuzzVerdict::NeverStarted { why } => FuzzOutcome {
            code: FUZZ_EXIT_NEVER_STARTED,
            banner: Some("FUZZ NEVER STARTED A WORKER".to_string()),
            detail: format!("fuzz {target}: {why}. {evidence}. {nothing}"),
        },
        FuzzVerdict::NoExecutions { execs, floor } => FuzzOutcome {
            code: FUZZ_EXIT_TOO_FEW,
            banner: Some("FUZZ RAN NO (OR TOO FEW) EXECUTIONS".to_string()),
            detail: format!(
                "fuzz {target}: {} in a {} s run, under the floor of {} ({FUZZ_EXEC_FLOOR_PER_S}/s). {evidence}. {}",
                if execs == 0 {
                    "no execution".to_string()
                } else {
                    format!("ran only {} execution(s)", thousands(execs))
                },
                run.seconds,
                thousands(floor),
                if execs == 0 {
                    nothing
                } else {
                    "That is not a fuzzing run; its 0 findings mean little."
                }
            ),
        },
        FuzzVerdict::Failed {
            code,
            execs,
            cov,
            under_floor,
        } => {
            let (banner, why) = if code != 0 {
                (
                    format!("FUZZ RUN EXITED WITH {code}"),
                    format!(
                        "then exited {code}. In fork mode libFuzzer exits with the code of the worker job that ended last (70: that job timed out; 77: it crashed or ran out of memory), so this names how the last job ended, not that the run broke"
                    ),
                )
            } else {
                (
                    "FUZZ RUN LEFT ARTIFACTS IN TOO FEW EXECUTIONS".to_string(),
                    "then exited 0 with artifacts, under the execution floor: the target fails on nearly every input".to_string(),
                )
            };
            FuzzOutcome {
                code: FUZZ_EXIT_RUN_FAILED,
                banner: Some(banner),
                detail: format!(
                    "fuzz {target}: the run started and reached {} executions{} (cov {cov}), {why}. {evidence}. {}",
                    thousands(execs),
                    if under_floor {
                        format!(
                            ", under the floor of {}",
                            thousands(run.seconds * FUZZ_EXEC_FLOOR_PER_S)
                        )
                    } else {
                        String::new()
                    },
                    findings(None)
                ),
            }
        }
        FuzzVerdict::Ran {
            execs,
            cov,
            reported,
        } => FuzzOutcome {
            code: 0,
            banner: None,
            detail: format!(
                "fuzz {target}: ran {} s on {} workers: {} executions (floor {}: {FUZZ_EXEC_FLOOR_PER_S}/s), cov {cov}; {}",
                run.seconds,
                run.jobs,
                thousands(execs),
                thousands(run.seconds * FUZZ_EXEC_FLOOR_PER_S),
                findings(Some(reported))
            ),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::steps::GATE;

    // -----------------------------------------------------------------
    // `fuzz` (task FUZZ)
    // -----------------------------------------------------------------

    /// The targets come from `rdex/fuzz/Cargo.toml`, and each has its
    /// committed seeds: a target added without seeds, or a manifest the
    /// parser misreads, is named here rather than at the first run.
    #[test]
    fn every_fuzz_target_the_manifest_declares_has_committed_seeds() {
        let root = workspace_root();
        let targets = fuzz_targets(&root).expect("rdex/fuzz/Cargo.toml's targets");
        assert_eq!(
            targets,
            [
                "clr_metadata",
                "pointer_tables",
                "pe_relocations",
                "minidump_streams",
                "demangle",
                "pe_image",
                "data_map",
                "dump_folder_manifest",
                "pe_resources",
                "frame_facts",
                "mapped_sections",
                "crt_helpers",
                "x86_discovery",
                "x86_call_stack"
            ]
        );
        for target in &targets {
            let seeds = root.join(FUZZ_SEEDS).join(target);
            let count = std::fs::read_dir(&seeds)
                .unwrap_or_else(|error| panic!("reading {}: {error}", seeds.display()))
                .count();
            assert!(
                count > 0,
                "{target} has no committed seed in {}",
                seeds.display()
            );
        }
    }

    #[test]
    fn fuzz_runs_the_named_target_for_the_time_given_on_four_workers() {
        let root = PathBuf::from("W");
        let targets = vec!["clr_metadata".to_string(), "pointer_tables".to_string()];
        let args: Vec<String> = ["pointer_tables", "--time", "3600"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let run = parse_fuzz_args(&args, &root, &targets).expect("parses");
        assert_eq!(run.jobs, FUZZ_DEFAULT_JOBS);
        assert_eq!(run.jobs, 4);
        assert_eq!(
            run.corpus,
            root.join("target")
                .join("fuzz")
                .join("pointer_tables")
                .join("corpus")
        );
        let argv = fuzz_args(&run, &root);
        let at = |flag: &str| argv.iter().position(|a| a == flag);
        assert_eq!(&argv[..5], ["run", "nightly", "cargo", "fuzz", "run"]);
        assert!(at("--fuzz-dir").is_some_and(|i| argv[i + 1] == FUZZ_DIR));
        assert!(at("-a").is_some() && at("-s").is_some_and(|i| argv[i + 1] == "none"));
        for flag in [
            "-fork=4",
            "-max_total_time=3600",
            "-ignore_crashes=1",
            "-ignore_timeouts=1",
            "-ignore_ooms=1",
        ] {
            assert!(at(flag).is_some(), "{flag} in {argv:?}");
        }
        // The seeds are a corpus directory after the growing one, read only.
        let target = at("pointer_tables").expect("the target");
        assert_eq!(argv[target + 1], run.corpus.display().to_string());
        assert!(argv[target + 2].ends_with("pointer_tables"));
        let with_jobs: Vec<String> = ["clr_metadata", "--time", "60", "--jobs", "2"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let run = parse_fuzz_args(&with_jobs, &root, &targets).expect("parses");
        assert!(fuzz_args(&run, &root).contains(&"-fork=2".to_string()));
        // Per-target limits (fix round 1, M5): 10 s for pointer_tables, 2 s
        // for the fast readers, a slow unit at a quarter of each.
        assert!(argv.contains(&"-timeout=10".to_string()), "{argv:?}");
        assert!(
            argv.contains(&"-report_slow_units=2".to_string()),
            "{argv:?}"
        );
        let clr = fuzz_args(&run, &root);
        assert!(clr.contains(&"-timeout=2".to_string()), "{clr:?}");
        assert!(clr.contains(&"-report_slow_units=1".to_string()), "{clr:?}");
    }

    #[test]
    fn fuzz_refuses_an_unknown_target_and_a_run_without_a_time() {
        let root = PathBuf::from("W");
        let targets = vec!["clr_metadata".to_string()];
        let parse = |words: &[&str]| {
            let args: Vec<String> = words.iter().map(|s| s.to_string()).collect();
            parse_fuzz_args(&args, &root, &targets)
        };
        assert!(parse(&["clr_metadata"]).unwrap_err().contains("--time"));
        assert!(
            parse(&["nope", "--time", "60"])
                .unwrap_err()
                .contains("not a fuzz target")
        );
        assert!(
            parse(&["--time", "60"])
                .unwrap_err()
                .contains("name a target")
        );
        assert!(parse(&["clr_metadata", "--time", "0"]).is_err());
        assert!(parse(&["clr_metadata", "--time", "60", "--jobs", "0"]).is_err());
        assert!(parse(&["clr_metadata", "--time", "60", "--bogus"]).is_err());
        // Task FUZZ-SILENT: a run too short to report an execution is
        // refused before it starts, not called "never started" after.
        assert!(
            parse(&["clr_metadata", "--time", "9"])
                .unwrap_err()
                .contains("at least 10"),
        );
        assert!(parse(&["clr_metadata", "--time", "10"]).is_ok());
    }

    // -----------------------------------------------------------------
    // What a run's output says happened (task FUZZ-SILENT)
    // -----------------------------------------------------------------

    /// A real fork-mode run, excerpted from a 3,655 s `pe_image` run on four
    /// workers (cargo's build lines dropped, paths made relative).
    const RAN: &str = "\
Finished `release` profile [optimized + debuginfo] target(s) in 0.53s
Running `rdex\\fuzz\\target\\x86_64-pc-windows-msvc\\release\\pe_image.exe -artifact_prefix=target/fuzz/pe_image/artifacts/ -fork=4 -ignore_crashes=1 -max_total_time=3655 -print_final_stats=1 target\\fuzz\\pe_image\\corpus rdex\\tests\\fuzz_seeds\\pe_image`
WARNING: Failed to find function \"__sanitizer_acquire_crash_state\".
INFO: Running with entropic power schedule (0xFF, 100).
INFO: Seed: 253286089
INFO: Loaded 1 modules (42945 inline 8-bit counters): 42945 [00007FF610C24008, 00007FF610C2E7C9),
INFO: Loaded 1 PC tables (42945 PCs): 42945 [00007FF610C2F008,00007FF610CD6C18),
INFO: -fork=4: fuzzing in separate process(s)
INFO: -fork=4: 3 seed inputs, starting to fuzz in target\\fuzz\\tmp\\libFuzzerTemp.FuzzWithFork92116.dir
#5943: cov: 1862 ft: 2522 corp: 3 exec/s: 2971 oom/timeout/crash: 0/0/0 time: 2s job: 1 dft_time: 0
#19400: cov: 2568 ft: 5922 corp: 160 exec/s: 4485 oom/timeout/crash: 0/0/0 time: 3s job: 2 dft_time: 0
==84892== ERROR: libFuzzer: deadly signal
#1583110: cov: 3886 ft: 13345 corp: 1453 exec/s: 899 oom/timeout/crash: 0/0/1 time: 695s job: 50 dft_time: 0
==40900== ERROR: libFuzzer: deadly signal
#3993043: cov: 4054 ft: 14498 corp: 1816 exec/s: 109 oom/timeout/crash: 0/0/5 time: 3580s job: 117 dft_time: 0
#4006171: cov: 4054 ft: 14503 corp: 1818 exec/s: 110 oom/timeout/crash: 0/0/5 time: 3655s job: 118 dft_time: 0
INFO: fuzzed for 3655 seconds, wrapping up soon
INFO: exiting: 0 time: 3656s
";

    /// The R40 failure: the fuzz crate does not compile, because a target
    /// uses `anyhow` and the fuzz crate does not depend on it.
    const BUILD_FAILED: &str = "\
Compiling rdex-fuzz v0.0.0 (rdex\\fuzz)
error[E0432]: unresolved import `anyhow`
 --> fuzz_targets\\dump_folder_manifest.rs:7:5
  |
7 | use anyhow::Context;
  | ^^^^^^ use of unresolved module or unlinked crate `anyhow`
  |
  = help: if you wanted to use a crate named `anyhow`, use `cargo add anyhow` to add it to your `Cargo.toml`

For more information about this error, try `rustc --explain E0432`.
error: could not compile `rdex-fuzz` (bin \"dump_folder_manifest\") due to 1 previous error
Error: failed to build fuzz script: ASAN_OPTIONS=\"detect_odr_violation=0\" RUSTFLAGS=\"-Cpasses=sancov-module\" \"cargo\" \"build\" \"--manifest-path\" \"rdex\\\\fuzz\\\\Cargo.toml\" \"--release\" \"--bin\" \"dump_folder_manifest\"
";

    /// [`RAN`] cut off before the first status line: workers that never
    /// reported.
    fn ran_until_the_fork_banner() -> &'static str {
        let cut = RAN.find("#5943:").expect("the first status line");
        &RAN[..cut]
    }

    #[test]
    fn a_fuzz_run_that_ran_is_green_with_its_count() {
        assert_eq!(
            verdict(Some(0), RAN, 3655, 5),
            FuzzVerdict::Ran {
                execs: 4_006_171,
                cov: 4054,
                reported: 5
            }
        );
    }

    #[test]
    fn a_fuzz_build_that_fails_is_red_by_name() {
        let named = FuzzVerdict::BuildFailed {
            error: "error[E0432]: unresolved import `anyhow`".to_string(),
        };
        // As cargo-fuzz exits (1), and as R40 reported it (0): both red.
        assert_eq!(verdict(Some(1), BUILD_FAILED, 900, 0), named);
        assert_eq!(verdict(Some(0), BUILD_FAILED, 900, 0), named);
        // Each signature on its own is enough (fix round 1, probe P5): a
        // build failure is never read as a toolchain that did not start.
        for (alone, error) in [
            (
                "error[E0432]: unresolved import `anyhow`\n",
                "error[E0432]: unresolved import `anyhow`",
            ),
            (
                "error: could not compile `rdex-fuzz` (bin \"x\") due to 1 previous error\n",
                "error: could not compile `rdex-fuzz` (bin \"x\") due to 1 previous error",
            ),
            (
                "Error: failed to build fuzz script: \"cargo\" \"build\"\n",
                "Error: failed to build fuzz script: \"cargo\" \"build\"",
            ),
        ] {
            assert_eq!(
                verdict(Some(1), alone, 900, 0),
                FuzzVerdict::BuildFailed {
                    error: error.to_string()
                },
                "{alone}"
            );
        }
    }

    /// A missing cargo-fuzz or nightly is its own verdict, not a build
    /// failure (fix round 1, m7).
    #[test]
    fn a_toolchain_that_did_not_start_is_named_apart_from_a_build() {
        for (out, error) in [
            (
                "error: no such command: `fuzz`\n",
                "error: no such command: `fuzz`",
            ),
            (
                "error: toolchain 'nightly-x86_64-pc-windows-msvc' is not installed\n",
                "error: toolchain 'nightly-x86_64-pc-windows-msvc' is not installed",
            ),
        ] {
            assert_eq!(
                verdict(Some(1), out, 900, 0),
                FuzzVerdict::ToolFailed {
                    error: error.to_string()
                }
            );
        }
    }

    /// A crashed worker's log, dumped by the fork parent after the run
    /// started, can carry a line that starts like a compiler error. It is
    /// not one (fix round 1, m7).
    #[test]
    fn a_build_signature_after_the_run_started_is_not_a_build_failure() {
        let dumped = RAN.replace(
            "==84892== ERROR: libFuzzer: deadly signal",
            "==84892== ERROR: libFuzzer: deadly signal\nerror: could not compile `quoted from the input`\nerror[E0001]: also quoted\nError: failed to build fuzz script (quoted)",
        );
        assert_eq!(
            verdict(Some(0), &dumped, 3655, 5),
            FuzzVerdict::Ran {
                execs: 4_006_171,
                cov: 4054,
                reported: 5
            }
        );
    }

    /// Fix round 1, I1: a run that crashed on nearly every input reaches
    /// few executions and exits 77 with crash files. Its exit code and its
    /// artifacts outrank "too few executions".
    #[test]
    fn a_crash_heavy_run_under_the_floor_is_failed_with_its_code() {
        let crashing = format!(
            "{}==1== ERROR: libFuzzer: deadly signal\n#400: cov: 900 ft: 1000 corp: 12 exec/s: 1 oom/timeout/crash: 0/0/37 time: 600s job: 40 dft_time: 0\nINFO: fuzzed for 600 seconds, wrapping up soon\nINFO: exiting: 77 time: 601s\n",
            ran_until_the_fork_banner()
        );
        let failed = FuzzVerdict::Failed {
            code: 77,
            execs: 400,
            cov: 900,
            under_floor: true,
        };
        assert_eq!(verdict(Some(77), &crashing, 600, 3), failed);
        assert_eq!(verdict(Some(77), &crashing, 600, 0), failed);
        // Exit 0 with artifacts under the floor: still not "nothing ran".
        assert_eq!(
            verdict(Some(0), &crashing, 600, 3),
            FuzzVerdict::Failed {
                code: 0,
                execs: 400,
                cov: 900,
                under_floor: true
            }
        );
        // Exit 0, no artifact: too few.
        assert_eq!(
            verdict(Some(0), &crashing, 600, 0),
            FuzzVerdict::NoExecutions {
                execs: 400,
                floor: 600
            }
        );
    }

    #[test]
    fn a_fuzz_run_that_never_started_a_worker_is_red_by_name() {
        for status in [Some(0), Some(1)] {
            let cut = verdict(status, ran_until_the_fork_banner(), 3655, 0);
            assert!(
                matches!(&cut, FuzzVerdict::NeverStarted { why } if why.contains("no worker ever reported")),
                "{cut:?}"
            );
        }
        // Built and launched, and libFuzzer never spoke.
        let launched_only = RAN.split("WARNING:").next().expect("the cargo lines");
        let silent = verdict(Some(0), launched_only, 3655, 0);
        assert!(
            matches!(&silent, FuzzVerdict::NeverStarted { why } if why.contains("INFO: Seed:")),
            "{silent:?}"
        );
        // Seeded, and the fork-mode parent never forked.
        let unforked = RAN.replace("INFO: -fork=", "INFO: -something=");
        let unforked = verdict(Some(0), &unforked, 3655, 0);
        assert!(
            matches!(&unforked, FuzzVerdict::NeverStarted { why } if why.contains("-fork=")),
            "{unforked:?}"
        );
    }

    #[test]
    fn a_fuzz_run_with_no_executions_is_red_by_name() {
        let zero = format!(
            "{}#0: cov: 0 ft: 0 corp: 0 exec/s: 0 oom/timeout/crash: 0/0/0 time: 60s job: 1 dft_time: 0\n",
            ran_until_the_fork_banner()
        );
        assert_eq!(
            verdict(Some(0), &zero, 60, 0),
            FuzzVerdict::NoExecutions {
                execs: 0,
                floor: 60
            }
        );
        // The whole run's count, judged against a run thousands of times
        // longer than it could have been: too few.
        let five_k = format!(
            "{}#5943: cov: 1862 ft: 2522 corp: 3 exec/s: 2971 oom/timeout/crash: 0/0/0 time: 2s job: 1 dft_time: 0\n",
            ran_until_the_fork_banner()
        );
        assert_eq!(
            verdict(Some(0), &five_k, 36_000, 0),
            FuzzVerdict::NoExecutions {
                execs: 5943,
                floor: 36_000
            }
        );
    }

    #[test]
    fn a_fuzz_run_that_started_and_exited_non_zero_is_failed_with_its_count() {
        assert_eq!(
            verdict(Some(70), RAN, 3655, 5),
            FuzzVerdict::Failed {
                code: 70,
                execs: 4_006_171,
                cov: 4054,
                under_floor: false
            }
        );
    }

    /// Fix round 1, m6: every red exits with a code of this crate's own,
    /// outside anything a child returns through it, and each verdict has
    /// its own.
    #[test]
    fn the_red_exit_codes_are_this_crates_own_and_distinct() {
        let codes = [
            FUZZ_EXIT_NOT_LAUNCHED,
            FUZZ_EXIT_TOOL_FAILED,
            FUZZ_EXIT_BUILD_FAILED,
            FUZZ_EXIT_NEVER_STARTED,
            FUZZ_EXIT_TOO_FEW,
            FUZZ_EXIT_RUN_FAILED,
        ];
        let distinct: BTreeSet<u8> = codes.iter().copied().collect();
        assert_eq!(distinct.len(), codes.len());
        for code in codes {
            // The band 200..=205 is this verdict's alone; below it are 0
            // success, 1 and 2 this crate's own, 70 and 77 libFuzzer's, 101
            // cargo's, and the small codes any tool returns.
            assert!(
                (200..=205).contains(&code),
                "{code} is outside the band 200..=205 the fuzz verdicts own"
            );
        }
    }

    #[test]
    fn the_status_line_is_read_field_by_field() {
        assert_eq!(
            fuzz_status_line(
                "#1583110: cov: 3886 ft: 13345 corp: 1453 exec/s: 899 oom/timeout/crash: 2/1/1 time: 695s job: 50 dft_time: 0"
            ),
            Some(FuzzStatus {
                execs: 1_583_110,
                cov: 3886,
                reported: 4
            })
        );
        assert_eq!(fuzz_status_line("#2\tINITED cov: 5 ft: 5"), None);
        assert_eq!(fuzz_status_line("INFO: Seed: 1"), None);
        assert_eq!(thousands(4_006_171), "4,006,171");
        assert_eq!(thousands(999), "999");
        assert_eq!(thousands(1000), "1,000");
    }

    /// A stand-in for `rustup run nightly cargo fuzz run …`: `cmd.exe` run
    /// with `script`, never the real cargo-fuzz.
    #[cfg(windows)]
    fn stand_in(script: &str) -> Command {
        use std::os::windows::process::CommandExt;
        let mut command = Command::new("cmd.exe");
        command.raw_arg("/d /c").raw_arg(script);
        command
    }

    /// A scratch run home under TEMP, removed on drop, so a red assertion
    /// leaves nothing behind (fix round 1, m9).
    #[cfg(windows)]
    struct ScratchHome {
        home: PathBuf,
        run: FuzzRun,
        artifacts: PathBuf,
    }

    #[cfg(windows)]
    impl Drop for ScratchHome {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.home);
        }
    }

    #[cfg(windows)]
    fn scratch_run(name: &str, seconds: u64) -> ScratchHome {
        let home = std::env::temp_dir().join(format!(
            "xtask-fuzz-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&home);
        let artifacts = home.join("artifacts");
        std::fs::create_dir_all(&artifacts).expect("scratch artifacts");
        let run = FuzzRun {
            target: "pe_image".to_string(),
            seconds,
            jobs: 4,
            corpus: home.join("corpus"),
        };
        ScratchHome {
            home,
            run,
            artifacts,
        }
    }

    /// I1 end to end: a crash-heavy run, 400 executions in 600 s, exit 77,
    /// two crash files written during it. Red, naming 77 and both files.
    #[cfg(windows)]
    #[test]
    fn a_crash_heavy_run_is_red_naming_its_exit_code_and_its_artifacts() {
        let scratch = scratch_run("crashheavy", 600);
        let script = format!(
            "echo x> \"{}\" & echo y> \"{}\" & echo INFO: Seed: 1 1>&2 & echo INFO: -fork=4: fuzzing in separate process(s) 1>&2 & echo #400: cov: 900 ft: 1000 corp: 12 exec/s: 1 oom/timeout/crash: 0/0/37 time: 600s job: 40 dft_time: 0 1>&2 & echo INFO: fuzzed for 600 seconds, wrapping up soon 1>&2 & exit /b 77",
            scratch.artifacts.join("crash-aaa").display(),
            scratch.artifacts.join("crash-bbb").display()
        );
        let outcome = run_fuzz_with(stand_in(&script), &scratch.run, &scratch.artifacts);
        assert_eq!(outcome.code, FUZZ_EXIT_RUN_FAILED, "{outcome:?}");
        assert_eq!(
            outcome.banner.as_deref(),
            Some("FUZZ RUN EXITED WITH 77"),
            "{outcome:?}"
        );
        for want in [
            "child exit status 77",
            "2 new artifact(s) this run: crash-aaa, crash-bbb",
            "reached 400 executions, under the floor of 600",
            "77: it crashed",
        ] {
            assert!(outcome.detail.contains(want), "{want}: {}", outcome.detail);
        }
        assert!(
            !outcome.detail.contains("Nothing was fuzzed"),
            "{}",
            outcome.detail
        );
    }

    /// The injected failing build, end to end through [`run_fuzz_with`]: the
    /// fuzz target does not compile (R40's missing `anyhow`), with cargo-fuzz's
    /// exit 1 and with the exit 0 R40 reported. Both are
    /// [`FUZZ_EXIT_BUILD_FAILED`], under a banner that names the error and
    /// says nothing was fuzzed.
    #[cfg(windows)]
    #[test]
    fn cargo_xtask_fuzz_is_red_when_the_target_does_not_build() {
        for exit in [1, 0] {
            let scratch = scratch_run(&format!("build{exit}"), 900);
            let (run, artifacts) = (&scratch.run, &scratch.artifacts);
            let script = format!(
                "echo error[E0432]: unresolved import `anyhow` 1>&2 & echo Error: failed to build fuzz script 1>&2 & exit /b {exit}"
            );
            let outcome = run_fuzz_with(stand_in(&script), run, artifacts);
            assert_eq!(
                outcome.code, FUZZ_EXIT_BUILD_FAILED,
                "exit {exit}: {outcome:?}"
            );
            assert_eq!(
                outcome.banner.as_deref(),
                Some("FUZZ BUILD FAILED"),
                "{outcome:?}"
            );
            assert!(
                outcome
                    .detail
                    .contains("error[E0432]: unresolved import `anyhow`")
                    && outcome.detail.contains("Nothing was fuzzed"),
                "{outcome:?}"
            );
            assert!(!outcome.detail.contains("finding(s)"), "{outcome:?}");
            assert!(
                outcome
                    .detail
                    .contains(&format!("child exit status {exit}; 0 new artifact(s)")),
                "{outcome:?}"
            );
        }
    }

    /// Findings are the artifacts this run created, not the directory's
    /// whole history; and the success line carries the count, the floor and
    /// those findings.
    #[cfg(windows)]
    #[test]
    fn findings_are_this_runs() {
        let scratch = scratch_run("findings", 10);
        let (run, artifacts) = (&scratch.run, &scratch.artifacts);
        std::fs::write(artifacts.join("crash-old"), b"x").expect("an old finding");
        let script = format!(
            "echo x> \"{}\" & echo INFO: Seed: 1 1>&2 & echo INFO: -fork=4: fuzzing in separate process(s) 1>&2 & echo #100: cov: 5 ft: 5 corp: 1 exec/s: 10 oom/timeout/crash: 0/0/1 time: 10s job: 1 dft_time: 0 1>&2 & echo INFO: fuzzed for 10 seconds, wrapping up soon 1>&2 & exit /b 0",
            artifacts.join("crash-new").display()
        );
        let outcome = run_fuzz_with(stand_in(&script), run, artifacts);
        assert_eq!(outcome.code, 0, "{outcome:?}");
        assert_eq!(outcome.banner, None, "{outcome:?}");
        assert!(
            outcome.detail.starts_with(
                "fuzz pe_image: ran 10 s on 4 workers: 100 executions (floor 10: 1/s), cov 5; 1 new finding(s) this run (crash-new)"
            ),
            "{}",
            outcome.detail
        );
        assert!(!outcome.detail.contains("crash-old"), "{}", outcome.detail);
    }

    /// Fuzzing is open-ended: the gate replays the committed findings
    /// (`rdex/tests/fuzz_regressions.rs`, part of the suite) and never runs
    /// the fuzzer.
    #[test]
    fn fuzz_is_not_a_gate_step() {
        assert!(!GATE.iter().any(|step| step.name == "fuzz"));
        assert!(
            !GATE.iter().any(|step| step.args.contains(&"fuzz")),
            "no gate step may run cargo-fuzz"
        );
    }
}
