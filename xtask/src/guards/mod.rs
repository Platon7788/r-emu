//! The guards that read this workspace's sources and prose rather than
//! running a task: each file is one rule, with the tests that show it
//! fails.

#![cfg(test)]

mod census_quotes;
mod diagnostic_registry;
mod eager_errors;
mod escaped_newlines;
mod feature_gates;
mod guest_isolation;
mod host_reads;
mod layers;
mod producer;
mod reservations;
mod shared_host_state;
mod strict_env_derivation;
pub(crate) mod strict_env_prose;
pub(crate) mod string_literal_indentation;
mod tracked_artifacts;
mod unrun_tests;
mod variant_non_exhaustive;
mod vendor;
