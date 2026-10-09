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
pub mod data_map;
pub mod image;

#[path = "../pe_fixture/mod.rs"]
pub mod pe_fixture;

pub mod pdata;

#[path = "../thread_clock/mod.rs"]
pub mod thread_clock;

pub mod secondary;

pub mod work;
