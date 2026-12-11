//! The oracles of rdex's fuzz targets (task FUZZ), shared by the targets
//! under `rdex/fuzz/fuzz_targets/` and by the regression replay
//! `tests/fuzz_regressions.rs`, so that a committed input is held by the very
//! check that found it.
//!
//! A directory module, so that `cargo test` does not take it for a test
//! binary of its own; the fuzz crate includes it by `#[path]`.

#![allow(dead_code)]

pub mod alloc;
pub mod clr;
pub mod crt_helpers;
pub mod data_map;
pub mod dump_folder;
pub mod frame;
pub mod sections;

#[path = "../dump_folder_fixture/mod.rs"]
pub mod dump_folder_fixture;

pub mod image;

// One copy of `pe_fixture`: the dump folder's fixture includes it, so the
// oracles reach it through that module (clippy's `duplicate_mod`).
pub use dump_folder_fixture::pe_fixture;

pub mod pdata;

pub mod resources;

#[path = "../thread_clock/mod.rs"]
pub mod thread_clock;

pub mod secondary;

pub mod stack32;

pub mod work;

pub mod x86_discovery;
