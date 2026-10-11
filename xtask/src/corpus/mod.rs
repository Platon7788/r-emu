//! `cargo xtask dump-corpus` and `cargo xtask corpus-check` (task
//! DUMP-CORPUS).

pub(crate) mod cdb;
pub(crate) mod census;
pub(crate) mod check;
pub(crate) mod compare;
pub(crate) mod dumpfacts;
pub(crate) mod globals;
pub(crate) mod json;
pub(crate) mod manifest;
pub(crate) mod run;
pub(crate) mod truth;

#[cfg(test)]
mod tests {
    use crate::gate::steps::GATE;

    /// Both need what the gate must not: a parked process, the host's
    /// MSVC and cdb, and gigabytes of dumps outside the repository. The
    /// gate runs the parser and comparator tests on committed fixtures.
    #[test]
    fn dump_corpus_and_corpus_check_are_not_gate_steps() {
        assert!(!GATE.iter().any(|step| {
            step.name.contains("corpus")
                || step
                    .args
                    .iter()
                    .any(|a| a.contains("corpus") || a.contains("corpus_facts"))
        }));
    }
}
