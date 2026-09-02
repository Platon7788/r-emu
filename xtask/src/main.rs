//! Workspace maintenance tasks, run as `cargo xtask <task>`.
//!
//! # Why this exists
//!
//! Every green result this project has ever reported rested on someone
//! remembering to type three commands in the right order. `cargo xtask gate`
//! is that memory, written down and executable: it runs the formatter check,
//! then clippy as a hard error, then the whole test suite with the differential
//! oracle's skip turned into a failure — and it stops at the first step that
//! fails, naming it, with a non-zero exit code.
//!
//! # Why a Rust binary and not a shell script
//!
//! This repo is developed on Windows from both PowerShell and Git Bash, and the
//! gate is invoked from a `pre-push` hook, which Git runs under its own bundled
//! `sh`. A script would have to be written for whichever of those three it
//! expected. A binary is the same program in all of them, and — the part that
//! actually mattered here — the decisions it makes can be unit-tested, which is
//! why the step list and the host pre-flight below are pure data and pure
//! functions with tests underneath them rather than a sequence of statements.
//!
//! # Why the pre-flight refuses to run on the wrong host
//!
//! `remu64/tests/differential/` is this project's defining asset, and it is
//! `#![cfg(all(windows, target_arch = "x86_64"))]` with a further `host_has_avx()`
//! check inside. On a host that fails any of those three, it does not report a
//! problem — it reports `ok`, having compared nothing. That is the exact failure
//! `REMU64_REQUIRE_AVX=1` was introduced to prevent, and a gate that can pass
//! without the oracle having run is not a gate. So the pre-flight makes the
//! host's capability an explicit, loud precondition instead of a silent
//! subtraction from coverage.

#![forbid(unsafe_code)]

use std::process::{Command, ExitCode};
use std::time::Instant;

/// One command in the gate, in the order it runs.
struct Step {
    /// Short name used in the banners and in the failure line.
    name: &'static str,
    /// What this step proves, printed when it fails so the message says why it
    /// mattered and not only that it happened.
    proves: &'static str,
    /// Arguments passed to `cargo`.
    args: &'static [&'static str],
    /// Environment overlaid on the child, on top of the inherited environment.
    env: &'static [(&'static str, &'static str)],
}

/// The gate, in order. First failure wins.
///
/// This list is the requirement, so it is asserted on in the tests below:
/// `fmt` must be `--check` (a gate reports, it does not quietly rewrite the
/// tree under a push), clippy must be `-D warnings` across every target, and
/// the test step must carry the strict-mode variable of **every** oracle in the
/// workspace — today `REMU64_REQUIRE_AVX=1`, `RDEX_REQUIRE_WIN64_ORACLE=1` and
/// `REMU64_REQUIRE_MODE32=1`.
///
/// The second one is registered here rather than left to the pre-flight on
/// purpose. `preflight` already demands x86-64, which happens to make the
/// Win64 oracle's only skip condition unreachable — so the variable is inert
/// today. That is an accident of two independent conditions coinciding, not a
/// guarantee: the moment that oracle's gate grows a term the pre-flight does
/// not check, an unset variable means it skips while the gate stays green.
/// Carrying every strict-mode variable explicitly costs nothing and does not
/// depend on the coincidence holding.
const GATE: &[Step] = &[
    Step {
        name: "fmt",
        proves: "the tree is formatted",
        args: &["fmt", "--all", "--check"],
        env: &[],
    },
    Step {
        name: "clippy",
        proves: "no lint fires in any target, tests and examples included",
        args: &[
            "clippy",
            "--workspace",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ],
        env: &[],
    },
    Step {
        name: "test",
        proves: "the suite passes and every differential oracle actually ran",
        args: &["test", "--workspace"],
        env: &[
            ("REMU64_REQUIRE_AVX", "1"),
            ("RDEX_REQUIRE_WIN64_ORACLE", "1"),
            ("REMU64_REQUIRE_MODE32", "1"),
        ],
    },
];

/// How `coverage` invokes the measurement binary.
///
/// Pure data for the same reason `GATE` is: what this task actually does is
/// decided here and asserted on below, rather than assembled inline where the
/// only way to check it is to run a multi-minute sweep and read the banner.
///
/// `--release` is not an optimisation preference. The default sample decodes
/// ~100M instructions; optimised that is seconds, unoptimised it is long enough
/// that people stop re-taking the number — which is the scratchpad situation
/// this command was written to end.
const COVERAGE: &[&str] = &["run", "--release", "-p", "remu64-coverage", "--"];

/// The full `cargo` argument list for `coverage`, with the caller's arguments
/// forwarded verbatim after `--`.
fn coverage_args(forwarded: &[String]) -> Vec<String> {
    let mut args: Vec<String> = COVERAGE.iter().map(|s| s.to_string()).collect();
    args.extend(forwarded.iter().cloned());
    args
}

/// What the host can offer the differential oracle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HostFacts {
    /// The oracle allocates and marks its stub executable through the Win32
    /// API; the whole module is `cfg(windows)`.
    windows: bool,
    /// It assembles x86-64 and jumps into it.
    x86_64: bool,
    /// The 256-bit cases need it, and `REMU64_REQUIRE_AVX=1` turns its absence
    /// from a skip into a panic.
    avx: bool,
    /// The Mode32 oracle leaves long mode through a far jump into a 32-bit code
    /// segment and returns through a `retf`; without such a descriptor its
    /// cases skip, and `REMU64_REQUIRE_MODE32=1` turns that skip into a panic.
    ///
    /// Unlike `avx`, this one is **not measured here, and the difference
    /// matters**. Asking the question means executing `LAR` on the excursion's
    /// selector, and this binary is `#![forbid(unsafe_code)]` with no
    /// dependencies — neither of which is worth trading for an earlier error
    /// message. So what `detect` records is the *necessary* condition it can
    /// establish, and the sufficient one is enforced where the machine is
    /// actually in hand: `REMU64_REQUIRE_MODE32=1` on the test step, which
    /// fails the gate loudly on a host whose descriptor turns out to be
    /// missing. Read this term as "the excursion is not impossible by
    /// construction here", not as "this host has the segment".
    mode32: bool,
}

impl HostFacts {
    fn detect() -> Self {
        HostFacts {
            windows: cfg!(windows),
            x86_64: cfg!(target_arch = "x86_64"),
            avx: host_has_avx(),
            // Compatibility mode is an x86-64 processor mode, and the selector
            // the excursion uses is the one Windows keeps for 32-bit user code.
            // See the field's doc for why this is a necessary condition rather
            // than a measurement.
            mode32: cfg!(windows) && cfg!(target_arch = "x86_64"),
        }
    }
}

/// AVX as the running machine reports it.
///
/// Mirrors `host_has_avx()` in `remu64/tests/differential/avx.rs` — deliberately
/// the same detection, so the pre-flight's answer and the oracle's answer cannot
/// disagree. Off x86-64 the question does not arise and the honest answer is
/// `false`; `HostFacts::x86_64` is what names that case in the message.
fn host_has_avx() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::is_x86_feature_detected!("avx")
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Whether this host can run the gate meaningfully.
///
/// Takes its facts as an argument rather than detecting them, so every branch
/// can be tested from the one machine that happens to satisfy all of them.
///
/// The error text names each missing capability *and* what its absence would
/// silently subtract, because the person reading it is being told "no" by a
/// tool that could just as easily have said "ok" and skipped 122 comparisons.
fn preflight(facts: HostFacts) -> Result<(), String> {
    let mut missing = Vec::new();
    if !facts.windows {
        missing.push(
            "  - not Windows: remu64/tests/differential is \
             #![cfg(all(windows, target_arch = \"x86_64\"))], so the entire oracle \
             compiles to nothing here and its binary passes having compared nothing",
        );
    }
    if !facts.x86_64 {
        missing.push(
            "  - not x86-64: the oracle assembles the instruction under test and \
             executes it on this CPU; there is nothing to compare against on \
             another architecture",
        );
    }
    if !facts.avx {
        missing.push(
            "  - no AVX: the 256-bit cases would skip, and REMU64_REQUIRE_AVX=1 \
             turns that skip into a panic rather than a quiet `ok`",
        );
    }
    if !facts.mode32 {
        missing.push(
            "  - no compatibility mode: the Mode32 oracle far-jumps into a 32-bit \
             code segment to run the instructions that do not exist in 64-bit \
             mode at all, so here it would skip, and REMU64_REQUIRE_MODE32=1 \
             turns that skip into a panic rather than a quiet `ok`",
        );
    }
    if missing.is_empty() {
        return Ok(());
    }
    Err(format!(
        "this host cannot run the gate honestly:\n{}\n\n\
         The gate is not a formality that can be satisfied by a green run on a \
         machine that skipped the interesting half. Run it on an x86-64 Windows \
         host with AVX. To push without it, `git push --no-verify` — that is a \
         deliberate, visible bypass, which is the point.",
        missing.join("\n")
    ))
}

/// The step as a line a human can paste into a shell to reproduce it.
///
/// Env goes in front in `VAR=value cmd` form: that is what the project's own
/// documentation uses for `REMU64_REQUIRE_AVX`, and it keeps the failure
/// message copy-pasteable in the Git Bash the hook runs under.
fn describe(step: &Step) -> String {
    let mut line = String::new();
    for (key, value) in step.env {
        line.push_str(key);
        line.push('=');
        line.push_str(value);
        line.push(' ');
    }
    line.push_str("cargo ");
    line.push_str(&step.args.join(" "));
    line
}

/// Squeeze a child's exit status into the byte this process can return.
///
/// A Windows child can exit with a value that does not fit in a byte at all
/// (`0xC0000409` for a stack-check failure, say), and a signal-derived code is
/// negative. Anything that does not fit — and anything that would truncate to
/// `0` and be read as success — becomes `1`. The gate's contract is "non-zero
/// on failure", and that must survive the narrowing.
fn exit_code_byte(code: i32) -> u8 {
    match u8::try_from(code) {
        Ok(0) => 1,
        Ok(byte) => byte,
        Err(_) => 1,
    }
}

fn usage() {
    eprintln!(
        "usage: cargo xtask <task> [args...]\n\
         \n\
         tasks:\n\
         \x20 gate      fmt --check, clippy -D warnings, then the suite with \
         REMU64_REQUIRE_AVX=1;\n\
         \x20           stops at the first failure and exits non-zero\n\
         \x20 coverage  measure instruction coverage against real shipped binaries.\n\
         \x20           With no arguments, runs the checked-in reference sample in\n\
         \x20           remu64-coverage/samples/; further arguments are forwarded:\n\
         \x20             cargo xtask coverage C:/Windows/System32/ntdll.dll\n\
         \x20             cargo xtask coverage @some/other.list\n\
         \x20           Deliberately NOT part of `gate`: it reads ~100 files from\n\
         \x20           outside the repository that exist only on a Windows host,\n\
         \x20           so it is a command someone runs, not a cost every push pays.\n\
         \n\
         The pre-push hook in .githooks/ runs `cargo xtask gate`. Enable it with:\n\
         \x20 git config core.hooksPath .githooks"
    );
}

fn fail(step: &str, detail: &str, code: u8) -> ExitCode {
    eprintln!("\n=============================================================");
    eprintln!("GATE FAILED at step `{step}`");
    eprintln!("{detail}");
    eprintln!("=============================================================");
    ExitCode::from(code)
}

/// The `cargo` to shell out to.
///
/// `CARGO` is set by cargo itself when it launches this binary through the
/// alias, and points at the exact toolchain's cargo. Using it keeps the inner
/// commands on the same toolchain as the outer one even if `cargo` on PATH
/// resolves elsewhere.
fn cargo_bin() -> String {
    std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string())
}

/// `cargo xtask coverage [args...]` — shell out to `remu64-coverage`.
///
/// This task is a launcher and nothing more. The measurement itself lives in
/// its own workspace member, where it can have `iced-x86` as a dependency and
/// unit tests of its own; `xtask` stays dependency-free, which is the property
/// its module documentation argues for at the top of this file.
///
/// The child's exit code is passed through rather than collapsed, because a
/// non-zero coverage run means something specific — a sample path that is not
/// on this host, or an encoding whose probe did not come back — and a caller
/// scripting this needs to see it.
fn run_coverage(forwarded: &[String]) -> ExitCode {
    let cargo = cargo_bin();
    let args = coverage_args(forwarded);
    eprintln!("$ cargo {}", args.join(" "));
    let status = match Command::new(&cargo).args(&args).status() {
        Ok(status) => status,
        Err(err) => {
            eprintln!("xtask: could not launch `{cargo}`: {err}");
            return ExitCode::from(1);
        }
    };
    if status.success() {
        return ExitCode::SUCCESS;
    }
    ExitCode::from(exit_code_byte(status.code().unwrap_or(1)))
}

fn run_gate() -> ExitCode {
    let started = Instant::now();
    let total = GATE.len() + 1;

    eprintln!("== [1/{total}] preflight ==");
    if let Err(why) = preflight(HostFacts::detect()) {
        return fail("preflight", &why, 1);
    }
    eprintln!("host: x86-64 Windows with AVX — the differential oracle will really run");

    let cargo = cargo_bin();

    for (index, step) in GATE.iter().enumerate() {
        let line = describe(step);
        eprintln!("\n== [{}/{total}] {} ==", index + 2, step.name);
        eprintln!("$ {line}");
        let step_started = Instant::now();

        let mut command = Command::new(&cargo);
        command.args(step.args);
        for (key, value) in step.env {
            command.env(key, value);
        }

        let status = match command.status() {
            Ok(status) => status,
            Err(err) => {
                return fail(step.name, &format!("could not launch `{cargo}`: {err}"), 1);
            }
        };

        if !status.success() {
            let code = status.code().unwrap_or(1);
            return fail(
                step.name,
                &format!(
                    "`{line}` exited with {code}.\nThis step proves: {}.\nRe-run it \
                     on its own to see the failure in isolation.",
                    step.proves
                ),
                exit_code_byte(code),
            );
        }

        eprintln!(
            "-- {} ok in {:.1}s --",
            step.name,
            step_started.elapsed().as_secs_f64()
        );
    }

    eprintln!(
        "\ngate: all {total} steps passed in {:.1}s",
        started.elapsed().as_secs_f64()
    );
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("gate") if args.len() == 1 => run_gate(),
        Some("gate") => {
            eprintln!("xtask: `gate` takes no arguments, got {:?}", &args[1..]);
            ExitCode::from(2)
        }
        // Unlike `gate`, this one forwards whatever follows: a path, a `@list`,
        // or nothing at all for the checked-in reference sample.
        Some("coverage") => run_coverage(&args[1..]),
        Some("help" | "-h" | "--help") => {
            usage();
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("xtask: unknown task `{other}`");
            usage();
            ExitCode::from(2)
        }
        None => {
            eprintln!("xtask: no task given");
            usage();
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAPABLE: HostFacts = HostFacts {
        windows: true,
        x86_64: true,
        avx: true,
        mode32: true,
    };

    #[test]
    fn a_capable_host_passes_preflight() {
        assert!(preflight(CAPABLE).is_ok());
    }

    /// The case the whole pre-flight exists for: an x86-64 Windows box that
    /// simply has no AVX. Everything compiles, everything runs, and the 256-bit
    /// comparisons quietly do not happen.
    #[test]
    fn a_host_without_avx_is_refused_and_told_why() {
        let err = preflight(HostFacts {
            avx: false,
            ..CAPABLE
        })
        .expect_err("no AVX must not pass the gate's pre-flight");
        assert!(err.contains("no AVX"), "{err}");
        assert!(err.contains("REMU64_REQUIRE_AVX=1"), "{err}");
        assert!(
            err.contains("--no-verify"),
            "the refusal must name the deliberate bypass: {err}"
        );
    }

    /// The same failure one stage further out: a host where the excursion has
    /// nowhere to jump. It cannot be produced by `detect` on this machine, which
    /// is exactly why `preflight` takes its facts as an argument.
    #[test]
    fn a_host_without_compatibility_mode_is_refused_and_told_why() {
        let err = preflight(HostFacts {
            mode32: false,
            ..CAPABLE
        })
        .expect_err("no 32-bit code segment must not pass the gate's pre-flight");
        assert!(err.contains("no compatibility mode"), "{err}");
        assert!(err.contains("REMU64_REQUIRE_MODE32=1"), "{err}");
    }

    #[test]
    fn a_non_windows_host_is_refused_and_told_what_vanishes() {
        let err = preflight(HostFacts {
            windows: false,
            ..CAPABLE
        })
        .expect_err("the oracle does not exist off Windows");
        assert!(err.contains("not Windows"), "{err}");
        assert!(err.contains("differential"), "{err}");
    }

    #[test]
    fn a_non_x86_host_is_refused() {
        let err = preflight(HostFacts {
            x86_64: false,
            ..CAPABLE
        })
        .expect_err("there is no host oracle on another architecture");
        assert!(err.contains("not x86-64"), "{err}");
    }

    /// Every missing capability is reported at once. Being told "no AVX", then
    /// after a fix "also not x86-64", is the worst version of this message.
    #[test]
    fn every_missing_capability_is_named_in_one_message() {
        let err = preflight(HostFacts {
            windows: false,
            x86_64: false,
            avx: false,
            mode32: false,
        })
        .expect_err("nothing about this host can run the oracle");
        assert!(err.contains("not Windows"), "{err}");
        assert!(err.contains("not x86-64"), "{err}");
        assert!(err.contains("no AVX"), "{err}");
        assert!(err.contains("no compatibility mode"), "{err}");
    }

    /// The gate's shape is the requirement, not an implementation detail, so it
    /// is pinned here rather than left to whoever next edits the list.
    #[test]
    fn the_gate_runs_the_three_documented_steps_in_order() {
        let names: Vec<&str> = GATE.iter().map(|step| step.name).collect();
        assert_eq!(names, vec!["fmt", "clippy", "test"]);
    }

    /// A gate that reformats the tree during a push would turn a failure into a
    /// silent mutation of what is about to be pushed.
    #[test]
    fn fmt_checks_rather_than_rewrites() {
        let fmt = &GATE[0];
        assert!(fmt.args.contains(&"--check"), "{:?}", fmt.args);
        assert!(fmt.args.contains(&"--all"), "{:?}", fmt.args);
    }

    #[test]
    fn clippy_is_a_hard_error_across_every_target() {
        let clippy = &GATE[1];
        assert!(clippy.args.contains(&"--all-targets"), "{:?}", clippy.args);
        assert!(clippy.args.contains(&"--workspace"), "{:?}", clippy.args);
        let line = describe(clippy);
        assert!(line.ends_with("-- -D warnings"), "{line}");
    }

    /// Requirement: a skipped oracle must fail the gate. This is the flag that
    /// makes the skip loud, and it belongs to the test step specifically.
    #[test]
    fn the_test_step_forbids_a_silent_oracle_skip() {
        let test = &GATE[2];
        assert_eq!(
            test.env,
            &[
                ("REMU64_REQUIRE_AVX", "1"),
                ("RDEX_REQUIRE_WIN64_ORACLE", "1"),
                ("REMU64_REQUIRE_MODE32", "1"),
            ]
        );
        assert!(test.args.contains(&"--workspace"), "{:?}", test.args);
    }

    #[test]
    fn describe_renders_a_pasteable_command_line() {
        assert_eq!(
            describe(&GATE[2]),
            "REMU64_REQUIRE_AVX=1 RDEX_REQUIRE_WIN64_ORACLE=1 REMU64_REQUIRE_MODE32=1 \
             cargo test --workspace"
        );
        assert_eq!(describe(&GATE[0]), "cargo fmt --all --check");
    }

    /// `coverage` is a launcher, and what it launches is the requirement.
    #[test]
    fn coverage_runs_the_measurement_crate_in_release() {
        let args = coverage_args(&[]);
        assert_eq!(
            args,
            vec!["run", "--release", "-p", "remu64-coverage", "--"],
            "the coverage task must run the measurement crate, optimised"
        );
    }

    /// With no arguments the measurement crate runs the checked-in sample, so
    /// `cargo xtask coverage` must forward *nothing* rather than inventing a
    /// default path here — two places deciding what the default sample is would
    /// be two places to change it.
    #[test]
    fn coverage_with_no_arguments_forwards_no_arguments() {
        assert_eq!(coverage_args(&[]).len(), COVERAGE.len());
    }

    #[test]
    fn coverage_forwards_its_arguments_after_the_separator_in_order() {
        let forwarded = vec!["@a.list".to_string(), "C:/b.dll".to_string()];
        let args = coverage_args(&forwarded);
        let separator = args.iter().position(|a| a == "--").expect("`--` is needed");
        assert_eq!(&args[separator + 1..], &["@a.list", "C:/b.dll"]);
    }

    /// The measurement reads ~100 files from outside the repository, which
    /// exist only on a Windows host with those exact system binaries installed.
    /// A gate step that fails on a colleague's machine for a reason that has
    /// nothing to do with their change is the fastest way to get the hook turned
    /// off, which costs the gate everything and buys nothing.
    #[test]
    fn coverage_is_not_a_gate_step() {
        assert!(
            !GATE.iter().any(|step| step.name == "coverage"),
            "coverage must stay a command someone runs, not a step every push pays for"
        );
    }

    #[test]
    fn a_failing_child_never_narrows_to_success() {
        assert_eq!(exit_code_byte(1), 1);
        assert_eq!(exit_code_byte(101), 101);
        // 0x100 truncates to 0 in a naive `as u8`, which would report success.
        assert_eq!(exit_code_byte(256), 1);
        // Windows likes wide status codes; they must not become 9 either.
        assert_eq!(exit_code_byte(0xC000_0409u32 as i32), 1);
        assert_eq!(exit_code_byte(-1), 1);
        // A child that says 0 is never routed here, but if it were, the gate's
        // contract still holds.
        assert_eq!(exit_code_byte(0), 1);
    }
}
