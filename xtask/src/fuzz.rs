//! `cargo xtask fuzz`: rdex's fuzz targets, off-line.

use crate::util::{exit_code_byte, workspace_root};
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
/// `pointer_tables` and `data_map` (task K3h), whose input is a whole image
/// through every door. Task
/// FUZZ fix round 1 (review M5) replaced one 20 s limit, which let a
/// 0.2 ms `clr_metadata` input grow 100,000 times before anything named it;
/// each oracle also holds its own CPU time to a bound linear in the input
/// (`rdex/tests/fuzz_oracles/work.rs`), so this is the outer net.
fn fuzz_input_timeout(target: &str) -> u32 {
    if matches!(target, "pointer_tables" | "data_map") {
        10
    } else {
        2
    }
}

/// The time, in seconds, past which libFuzzer writes a `slow-unit-*`
/// artifact (`-report_slow_units`): a quarter of the target's timeout. Slow
/// units are counted and printed apart from the findings (review M5): not a
/// failure, but a number a reader of the run sees.
fn fuzz_slow_unit(target: &str) -> u32 {
    (fuzz_input_timeout(target) / 4).max(1)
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
                seconds =
                    Some(text.parse::<u64>().ok().filter(|&s| s > 0).ok_or_else(|| {
                        format!("--time takes whole seconds above 0, not `{text}`")
                    })?);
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
/// `pointer_tables` and `data_map` only: their inputs run a few dozen a
/// second (each a whole image through every door), where writing
/// each one down costs nothing and is the only record of an input a process
/// dies on without a panic (`rdex/fuzz/fuzz_targets/last_input.rs`); the
/// `clr_metadata` target runs thousands a second, where it would cost the
/// run.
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
    if matches!(run.target.as_str(), "pointer_tables" | "data_map") {
        command.env("RDEX_FUZZ_LAST_INPUT_DIR", home.join("last"));
    }
    let status = match command.status() {
        Ok(status) => status,
        Err(err) => {
            eprintln!(
                "xtask: could not launch `rustup`: {err} (cargo-fuzz and a nightly toolchain are needed)"
            );
            return ExitCode::from(1);
        }
    };
    let artifacts: Vec<String> = std::fs::read_dir(home.join("artifacts"))
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    let (slow, found): (Vec<&String>, Vec<&String>) = artifacts
        .iter()
        .partition(|name| name.starts_with("slow-unit-"));
    eprintln!(
        "\nfuzz {}: corpus {}, artifacts {} ({} finding(s): crash-*, timeout-*, oom-*; {} slow unit(s), over {} s)",
        run.target,
        run.corpus.display(),
        home.join("artifacts").display(),
        found.len(),
        slow.len(),
        fuzz_slow_unit(&run.target)
    );
    eprintln!(
        "a finding is committed under rdex/tests/fuzz_regressions/{}/, named for what it found, and replayed by `cargo test -p rdex --test fuzz_regressions`",
        run.target
    );
    if run.target == "clr_metadata" {
        eprintln!(
            "the corpus against System.Reflection.Metadata: RDEX_FUZZ_CORPUS={} cargo test -p rdex --test clr_metadata_host_oracle every_clr_metadata_fuzz_input -- --nocapture",
            run.corpus.display()
        );
    }
    if status.success() {
        return ExitCode::SUCCESS;
    }
    ExitCode::from(exit_code_byte(status.code().unwrap_or(1)))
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
                "pe_resources"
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
            parse(&["nope", "--time", "5"])
                .unwrap_err()
                .contains("not a fuzz target")
        );
        assert!(
            parse(&["--time", "5"])
                .unwrap_err()
                .contains("name a target")
        );
        assert!(parse(&["clr_metadata", "--time", "0"]).is_err());
        assert!(parse(&["clr_metadata", "--time", "5", "--jobs", "0"]).is_err());
        assert!(parse(&["clr_metadata", "--time", "5", "--bogus"]).is_err());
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
