//! `cargo xtask demangle-eval`: a launcher for `rdex`'s `demangle_eval` example.

use crate::util::{cargo_bin, exit_code_byte};
use std::process::{Command, ExitCode};

/// The `cargo` invocation behind `cargo xtask demangle-eval` — wave 6 task
/// DEMANGLE-UNDNAME.
///
/// `--release` because the run demangles 1,221,711 names twice (the fork and
/// dbghelp) and judges every pair: 36 s in a release build, several minutes
/// in a debug one.
const DEMANGLE_EVAL: &[&str] = &[
    "run",
    "--release",
    "-p",
    "rdex",
    "--example",
    "demangle_eval",
    "--",
];

/// The full `cargo` argument list, with the caller's arguments forwarded
/// verbatim after `--`.
fn demangle_eval_args(forwarded: &[String]) -> Vec<String> {
    let mut args: Vec<String> = DEMANGLE_EVAL.iter().map(|s| s.to_string()).collect();
    args.extend(forwarded.iter().cloned());
    args
}

/// `cargo xtask demangle-eval [args...]` — shell out to `rdex`'s
/// `demangle_eval` example (task DEMANGLE-UNDNAME).
///
/// A launcher like [`crate::funcpeval::run_funcpeval`], for the same reasons:
/// the measurement needs `rdex` and dbghelp, `xtask` stays dependency-free,
/// and the corpus is not in the repository. The child's exit code is passed
/// through: a corpus that is not there, or a host without dbghelp, is a
/// non-zero exit, never a green run that measured nothing.
pub(crate) fn run_demangle_eval(forwarded: &[String]) -> ExitCode {
    let cargo = cargo_bin();
    let args = demangle_eval_args(forwarded);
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

    #[test]
    fn demangle_eval_forwards_its_arguments_after_the_separator_in_order() {
        let forwarded = vec![
            "--corpus".to_string(),
            "D:/wdem/corpus".to_string(),
            "--out".to_string(),
            "D:/wdem/out".to_string(),
        ];
        let args = demangle_eval_args(&forwarded);
        let separator = args.iter().position(|a| a == "--").expect("`--` is needed");
        assert_eq!(
            &args[separator + 1..],
            &["--corpus", "D:/wdem/corpus", "--out", "D:/wdem/out"]
        );
        assert!(args.contains(&"--release".to_string()));
    }

    /// The corpus is the caller's to name: a default path would make "it
    /// measured something" depend on what happens to be on the host.
    #[test]
    fn demangle_eval_invents_no_corpus_of_its_own() {
        assert_eq!(demangle_eval_args(&[]), DEMANGLE_EVAL);
        assert!(
            !DEMANGLE_EVAL.iter().any(|a| a.contains("corpus")),
            "the corpus is the caller's to name: {DEMANGLE_EVAL:?}"
        );
    }

    /// The corpus is 1.2 million names from PDBs this repository does not
    /// hold, and the result is a dated record; the gate runs the pinned
    /// sample instead (`rdex/tests/demangle_host_oracle.rs`).
    #[test]
    fn demangle_eval_is_not_a_gate_step() {
        assert!(
            !GATE
                .iter()
                .any(|step| step.name == "demangle-eval" || step.args.contains(&"demangle_eval")),
            "demangle-eval must stay a command someone runs, not a step every push pays for"
        );
    }
}
