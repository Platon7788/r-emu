//! Fixtures more than one module's tests share.

#![cfg(test)]

use crate::gate::preflight::HostFacts;
use crate::gate::steps::{GATE, Step};
use std::path::{Path, PathBuf};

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

/// Every production line under `xtask/src`, for the guards that assert about
/// the gate's own code: each `.rs` file, in path order, cut where its test
/// module begins, and none of the test-only files (a file whose attribute
/// line is `#![cfg(test)]`). Read at run time, because `include_str!` names
/// one file and the code these guards read is spread over several.
pub(crate) fn production_sources() -> String {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("reading xtask/src") {
            let path = entry.expect("reading xtask/src").path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                out.push(path);
            }
        }
    }
    let mut paths = Vec::new();
    walk(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut paths,
    );
    paths.sort();
    let mut code = String::new();
    let mut files = 0usize;
    for path in &paths {
        let text = std::fs::read_to_string(path).expect("reading an xtask source");
        if text.lines().any(|line| line == "#![cfg(test)]") {
            continue;
        }
        files += 1;
        code.push_str(
            text.split_once("\n#[cfg(test)]\nmod tests")
                .map_or(text.as_str(), |(before, _)| before),
        );
        code.push('\n');
    }
    assert!(
        files > 1,
        "found {files} production file(s) under xtask/src; a scan that read one file is the scan this helper replaced"
    );
    code
}
