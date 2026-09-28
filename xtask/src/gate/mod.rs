//! `cargo xtask gate`: the run itself, the failure line and the pass line.
//! What it runs is in [`steps`], what it refuses to run on is in
//! [`preflight`], and which tree the result is about is in [`tree`].

pub(crate) mod metadata_store;
pub(crate) mod preflight;
pub(crate) mod sha256;
pub(crate) mod steps;
pub(crate) mod strict_env;
pub(crate) mod symbol_store;
pub(crate) mod test_summary;
pub(crate) mod tree;
