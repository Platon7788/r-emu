//! Fixtures more than one module's tests share.

#![cfg(test)]

use crate::HostFacts;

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
