//! `cargo xtask funcpeval`: a launcher for `rdex`'s `funcpeval` example.

use crate::util::{cargo_bin, exit_code_byte};
use std::process::{Command, ExitCode};

/// The `cargo` invocation behind `cargo xtask funcpeval` — wave 6 task T11c.
///
/// `--release` for the same reason `coverage` uses it: the measurement builds
/// a function map over a 187 MB `chrome.dll`, twice per architecture, and a
/// debug build of that is minutes rather than seconds of nothing but the
/// reader.
const FUNCPEVAL: &[&str] = &[
    "run",
    "--release",
    "-p",
    "rdex",
    "--example",
    "funcpeval",
    "--",
];

/// The full `cargo` argument list for `funcpeval`, with the caller's arguments
/// forwarded verbatim after `--`.
fn funcpeval_args(forwarded: &[String]) -> Vec<String> {
    let mut args: Vec<String> = FUNCPEVAL.iter().map(|s| s.to_string()).collect();
    args.extend(forwarded.iter().cloned());
    args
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
/// `cargo xtask funcpeval [args...]` — shell out to `rdex`'s `funcpeval`
/// example (wave 6 task T11c).
///
/// A launcher like [`run_coverage`], for the same reason: the measurement
/// needs `rdex`'s function map, and `xtask` stays dependency-free. The child's
/// exit code is passed through, because "no sample was found under that root"
/// and "a sample could not be measured" are both non-zero and both mean
/// something a caller needs to see — a measurement that measured nothing is
/// not a green result.
pub(crate) fn run_funcpeval(forwarded: &[String]) -> ExitCode {
    let cargo = cargo_bin();
    let args = funcpeval_args(forwarded);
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

    // -----------------------------------------------------------------
    // `funcpeval` (wave 6 task T11c)
    // -----------------------------------------------------------------

    #[test]
    fn funcpeval_forwards_its_arguments_after_the_separator_in_order() {
        let forwarded = vec![
            "--corpus".to_string(),
            "D:/funcpeval".to_string(),
            "--only".to_string(),
            "x86-64".to_string(),
        ];
        let args = funcpeval_args(&forwarded);
        let separator = args.iter().position(|a| a == "--").expect("`--` is needed");
        assert_eq!(
            &args[separator + 1..],
            &["--corpus", "D:/funcpeval", "--only", "x86-64"]
        );
    }

    /// With nothing to forward the command must still name no corpus of its
    /// own: a default path would make "it measured something" depend on what
    /// happens to be on the host, which is the failure mode the example's own
    /// "no sample found" exit is written against.
    #[test]
    fn funcpeval_invents_no_corpus_of_its_own() {
        assert_eq!(funcpeval_args(&[]), FUNCPEVAL);
        assert!(
            !FUNCPEVAL.iter().any(|a| a.contains("corpus")),
            "the corpus is the caller's to name: {FUNCPEVAL:?}"
        );
    }

    /// The corpus is gigabytes of binaries this repository does not hold, half
    /// of it is malware, and the result is a dated record rather than a
    /// ratchet. Every one of those is a reason it cannot be a step every push
    /// pays for.
    #[test]
    fn funcpeval_is_not_a_gate_step() {
        assert!(
            !GATE.iter().any(|step| step.name == "funcpeval"),
            "funcpeval must stay a command someone runs, not a step every push pays for"
        );
        assert!(
            !GATE
                .iter()
                .any(|step| step.args.contains(&"funcpeval") || step.args.contains(&"--example")),
            "no gate step may run the funcpeval example"
        );
    }
}
