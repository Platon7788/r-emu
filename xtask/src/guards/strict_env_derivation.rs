//! Every strict-mode variable the oracles read is carried by the gate.

#![cfg(test)]

use crate::gate::steps::GATE;
use crate::gate::strict_env::ORACLE_STRICT_ENV;
use std::collections::BTreeSet;
use std::path::Path;

/// The whole point of running the suite per mutant is that the suite is
/// the thing doing the catching. If the differential oracle skips inside
/// the mutant's test command, every mutant in the engine's arithmetic is
/// scored for the wrong reason — and then written into a checked-in record
/// that looks like a measurement.
///
/// The expected set is not a literal list here on purpose: a list beside
/// `ORACLE_STRICT_ENV` is exactly the trap `ORACLE_STRICT_ENV`'s own
/// preamble warns about — a second place that has to be remembered and
/// can drift. `find_strict_env_names` walks `remu64/` and `rdex/`'s
/// `tests/` and `src/` the same way a human would `grep` before adding one, so
/// a fifth `REMU64_REQUIRE_*`/`RDEX_REQUIRE_*` variable that lands in test
/// code without being carried here fails this test by construction,
/// rather than by someone remembering to update this test to match it.
#[test]
fn the_mutant_test_command_carries_every_oracle_strict_mode_variable() {
    let test = GATE
        .iter()
        .find(|step| step.name == "test")
        .expect("GATE has a `test` step");
    assert_eq!(test.env, ORACLE_STRICT_ENV);
    assert!(ORACLE_STRICT_ENV.iter().all(|(_, v)| *v == "1"));

    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask is a workspace member, one directory below the root");
    let mut referenced = BTreeSet::new();
    // The crates' `src/` too (task ARCH-AUDIT-2a1 fix round 2): a unit test
    // can hold a strict variable (`piece_memory`'s share leg does).
    for tree in ["remu64/tests", "rdex/tests", "remu64/src", "rdex/src"] {
        find_strict_env_names(&workspace_root.join(tree), &mut referenced);
    }
    let carried: BTreeSet<&str> = ORACLE_STRICT_ENV.iter().map(|(k, _)| *k).collect();
    assert_eq!(
        referenced,
        carried.into_iter().map(String::from).collect(),
        "every REMU64_REQUIRE_*/RDEX_REQUIRE_* variable referenced under \
         remu64/ or rdex/ (tests/ and src/) must be carried in ORACLE_STRICT_ENV \
         (found vs. carried differ above) — see the doc comment on \
         ORACLE_STRICT_ENV for why an unset variable is a silent skip, not \
         a loud one"
    );
}

/// Walk `dir` recursively and collect every `REMU64_REQUIRE_*` /
/// `RDEX_REQUIRE_*` identifier appearing anywhere in a `.rs` file under
/// it — in a `std::env::var("...")` call, a doc comment, an assertion
/// message, wherever. Over-collecting a name mentioned only in prose is
/// harmless; the test above compares sets and either variable class not
/// being *executed* here defeats its own point.
fn find_strict_env_names(dir: &Path, out: &mut BTreeSet<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            find_strict_env_names(&path, out);
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        strict_env_names_in(&text, out);
    }
}

/// The name-finding half of [`find_strict_env_names`], split out so the one
/// rule it has can be checked against text instead of against a directory.
fn strict_env_names_in(text: &str, out: &mut BTreeSet<String>) {
    for prefix in ["REMU64_REQUIRE_", "RDEX_REQUIRE_"] {
        let mut rest = text;
        while let Some(start) = rest.find(prefix) {
            let candidate = &rest[start..];
            let end = candidate
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(candidate.len());
            // The bare prefix is the *family*, not a member of it:
            // `REMU64_REQUIRE_*` in a doc comment, and the literal that a
            // scanner like this one has to hold in order to find the family
            // at all — `remu64/tests/differential/census.rs` contains both,
            // because it scans the same way for the same reason. Neither is
            // a variable anything reads, and collecting one makes this test
            // demand that `ORACLE_STRICT_ENV` carry a name that cannot be
            // set.
            if end > prefix.len() {
                out.insert(candidate[..end].to_string());
            }
            rest = &candidate[end.max(1)..];
        }
    }
}

/// A real name is found; the bare prefix is not a name.
#[test]
fn the_family_prefix_is_not_a_variable() {
    let mut found = BTreeSet::new();
    strict_env_names_in(
        "/// Every `REMU64_REQUIRE_*` variable, and the literal \
         \"REMU64_REQUIRE_\" a scanner holds.\n\
         std::env::var(\"REMU64_REQUIRE_AVX\");\n\
         std::env::var(\"RDEX_REQUIRE_WIN64_ORACLE\");\n",
        &mut found,
    );
    assert_eq!(
        found,
        ["RDEX_REQUIRE_WIN64_ORACLE", "REMU64_REQUIRE_AVX"]
            .into_iter()
            .map(String::from)
            .collect::<BTreeSet<String>>()
    );
}
