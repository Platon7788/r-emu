//! `cargo xtask coverage`: a launcher for `remu64-coverage`.

use crate::util::{cargo_bin, exit_code_byte};
use std::process::{Command, ExitCode};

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

/// `cargo xtask coverage [args...]` — shell out to `remu64-coverage`.
///
/// This task is a launcher and nothing more. The measurement itself lives in
/// its own workspace member, where it can have `iced-x86` as a dependency and
/// unit tests of its own; `xtask` stays dependency-free, which is the property
/// the crate documentation argues for at the top of `main.rs`.
///
/// The child's exit code is passed through rather than collapsed, because a
/// non-zero coverage run means something specific — a sample path that is not
/// on this host, or an encoding whose probe did not come back — and a caller
/// scripting this needs to see it.
pub(crate) fn run_coverage(forwarded: &[String]) -> ExitCode {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::steps::GATE;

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
}
