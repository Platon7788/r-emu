//! Fixtures more than one module's tests share.

#![cfg(test)]

use crate::gate::preflight::HostFacts;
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
