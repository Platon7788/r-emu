//! Fixtures more than one module's tests share.

#![cfg(test)]

use crate::gate::preflight::HostFacts;
use crate::gate::steps::{GATE, Step};
use std::path::PathBuf;

pub(crate) const CAPABLE: HostFacts = HostFacts {
    windows: true,
    x86_64: true,
    avx: true,
    mode32: true,
    semver_checks: true,
    pefile: true,
    missing_pdbs: Vec::new(),
    unreadable_pdb_keys: Vec::new(),
    verified_pdbs: 0,
    symbol_roots: Vec::new(),
    published_ref: true,
    metadata_problems: Vec::new(),
    verified_metadata: 0,
    metadata_root: String::new(),
};

/// A scratch metadata store under TEMP, removed on drop.
pub(crate) struct ScratchStore(pub(crate) PathBuf);

impl Drop for ScratchStore {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Look a step up by name rather than by index.
///
/// Written after inserting `clippy-no-pdb` broke three tests that said
/// `GATE[2]`: an index is a claim about the *shape* of the list that every
/// insertion invalidates, while the step's identity is what those tests are
/// actually about. `the_gate_runs_the_documented_steps_in_order` above is
/// the one place the order is pinned, deliberately.
pub(crate) fn step(name: &str) -> &'static Step {
    GATE.iter()
        .find(|s| s.name == name)
        .unwrap_or_else(|| panic!("the gate has no step named {name}"))
}
