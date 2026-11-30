//! The gate's steps, in the order they run, and each as a pasteable line.

use crate::gate::strict_env::ORACLE_STRICT_ENV;

// Each client is a separate Cargo workspace with its own lockfile.
pub(crate) const NATIVE_CLIENT: &str = "examples/native-mxcsr/Cargo.toml";
pub(crate) const DOWNSTREAM_CLIENT: &str = "examples/remu64-downstream/Cargo.toml";

#[cfg(test)]
pub(crate) const CLIENT_MANIFESTS: [&str; 2] = [NATIVE_CLIENT, DOWNSTREAM_CLIENT];

/// The coverage guards model only these standalone, single-package clients.
/// Never credit a different manifest with running tests of the root workspace.
#[cfg(test)]
pub(crate) fn client_dir(manifest: &str) -> Result<&'static str, String> {
    CLIENT_MANIFESTS
        .into_iter()
        .find(|path| *path == manifest)
        .and_then(|path| path.strip_suffix("/Cargo.toml"))
        .ok_or_else(|| format!("unsupported standalone client manifest: {manifest}"))
}

/// One command in the gate, in the order it runs.
pub(crate) struct Step {
    /// Short name used in the banners and in the failure line.
    pub(crate) name: &'static str,
    /// What this step proves, printed when it fails so the message says why it
    /// mattered and not only that it happened.
    pub(crate) proves: &'static str,
    /// Arguments passed to `cargo`.
    pub(crate) args: &'static [&'static str],
    /// Environment overlaid on the child, on top of the inherited environment.
    pub(crate) env: &'static [(&'static str, &'static str)],
    /// Further `cargo` invocations the step makes after `args` succeeds,
    /// under the same `env`, each of which must succeed for the step to
    /// pass — for a step that proves one thing in two commands (the
    /// feature-configuration step lints the no-rayon shape *and* runs the
    /// test that pins its output equal to the rayon shape's; wave 6 task
    /// 5, fix round 1, L9). Printed after `&&` in the step's line.
    pub(crate) then: &'static [&'static [&'static str]],
}

/// The gate, in order. First failure wins.
///
/// This list is the requirement, so it is asserted on in the tests below:
/// `fmt` must be `--check` (a gate reports, it does not quietly rewrite the
/// tree under a push), clippy must be `-D warnings` across every target, and
/// the test step must carry [`ORACLE_STRICT_ENV`] — the strict-mode variable of
/// **every** oracle in the workspace.
pub(crate) const GATE: &[Step] = &[
    Step {
        name: "fmt",
        proves: "the tree is formatted",
        args: &["fmt", "--all", "--check"],
        env: &[],
        then: &[],
    },
    Step {
        name: "clippy",
        proves: "no lint fires in any target, tests and examples included",
        // Task R21 S0: `--features rdex/oracle`, so `rdex::function_probe`
        // (behind the off-by-default `oracle` feature) is linted with the
        // rest. The `test` step turns it on too; the xtask guard
        // `every_feature_gated_item_is_built_by_the_gate` holds both.
        args: &[
            "clippy",
            "--workspace",
            "--all-targets",
            "--features",
            "rdex/oracle",
            "--",
            "-D",
            "warnings",
        ],
        env: &[],
        then: &[],
    },
    // The one feature configuration in this workspace that the other steps do
    // not build, and therefore the one that would rot.
    //
    // `rdex`'s `pdb-symbols` is on by default, so `--workspace` above never
    // compiles the crate without it — and a `#[cfg]` nobody builds stops
    // compiling and nobody finds out until someone needs it. It is cheap
    // (seconds, one crate) and it is the *publishable* shape of `rdex`: the
    // configuration whose dependency graph contains no git source. See P5.6 and
    // `rdex/Cargo.toml`'s `[features]`.
    //
    // Wave 6 (task 0) gave `rdex` two more features: `parallel` (default on,
    // `rayon`) and `serde` (default off). `--no-default-features` here is
    // therefore also the *no-rayon* shape, and `--features serde` beside it
    // is the one configuration nothing else builds — a `#[cfg(feature =
    // "serde")]` derive that stopped compiling would otherwise be found by
    // the first consumer to turn it on. One step, both configurations that
    // would otherwise rot: no `pdb`, no `rayon`, no `clap` (task DEPS moved
    // it behind the default-on `cli` feature), `serde` on.
    //
    // Wave 6 task 5 (fix round 1, L9): the same shape is then *run*, not
    // only linted — `tests/pe_anomalies_test.rs` pins the anomaly list's
    // order equal under rayon and without it, and the serde round trip of
    // every `Anomaly` variant, and both pins are only ever exercised in
    // this configuration. Until then the serial-shape pin was a claim the
    // gate never checked; now the step's line ends `&& cargo test …`.
    //
    // Task R7, fix round 1 (review M1): the same command also runs
    // `tests/function_map_test.rs`, whose `serde` legs read a function map
    // back through `FunctionMapWire` (the fingerprint and the lookup indexes
    // rebuilt from the facts, never taken from the blob) — code only this
    // shape compiles. That file needs no host image and no strict variable
    // (its fixtures are built in the test), so it runs here whole: its other
    // legs are the default shape's, a few seconds, now pinned without rayon too.
    //
    // Task DEMANGLE-SIG, fix round 1 (I2): and `tests/demangle_structure.rs`,
    // whose serde round trip of the MSVC structure (`MsvcStructured`, the
    // value VectRE caches) compiles only in this shape; its other legs are
    // host-free (the gate sample, the recorded PDB truth, the witness).
    //
    // Task ORACLE-CPU: and `tests/fuzz_regressions.rs`, every committed fuzz
    // finding and seed replayed in the shape the fuzz targets build rdex in
    // (`default-features = false`: no rayon, one thread). The `test` step
    // replays them in the default shape; the findings were found in this
    // one, and the `cfg(not(feature = "parallel"))` sweeps they run through
    // here are code no other command replays them on. Until its oracles'
    // CPU clock read every thread of the work (`fuzz_oracles::work`), the
    // two shapes disagreed: three `pe_image` CPU limits, calibrated on a
    // clock that missed rayon's workers, were red here and green there. It
    // costs about 280 s of run time (2026-11-03, debug build, the 65,535-
    // section inputs being most of it) and one build of the test binary in
    // this shape. It reads no strict variable, so this step's empty `env`
    // loses it nothing.
    //
    // Task DEPS, fix round 1: a second shape nothing else builds is `remu64`
    // alone. Its own `iced-x86` dependency asks only for `std`, `decoder`
    // and `instr_info`, but every other build in the gate turns iced's
    // defaults back on (rdex, remu64-tui, remu64-coverage, remu64-protocol's
    // `code_asm`, remu64's own dev-dependency), so a formatter or encoder
    // call added to `remu64/src` would pass every other step and break only
    // a consumer that depends on `remu64` by itself. `clippy -p remu64 --lib`
    // resolves remu64's features on their own (resolver 2 activates no
    // dev-dependency for a `--lib` build), so it is the command that sees it.
    // It is a second follow-up rather than a seventh step: the step already
    // proves "the shapes the workspace build hides", and the step count is
    // part of what the pass line and the docs say.
    Step {
        name: "clippy-no-pdb",
        proves: "rdex still builds and lints clean without its optional dependencies (no pdb, no rayon, no clap) and with the serde feature on, its no-rayon output pins, its serde tests (the funcpeval example's included) and the fuzz findings replayed in the fuzzer's one-thread shape pass, and remu64 builds and lints clean on its own minimal iced-x86 feature set",
        args: &[
            "clippy",
            "-p",
            "rdex",
            "--no-default-features",
            "--features",
            "serde",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ],
        env: &[],
        then: &[
            &[
                "test",
                "-p",
                "rdex",
                "--no-default-features",
                "--features",
                "serde",
                "--test",
                "pe_anomalies_test",
                "--test",
                "function_map_test",
                "--test",
                "demangle_structure",
                "--test",
                "fuzz_regressions",
            ],
            // Task R21 S0: the `serde` tests in files the command above
            // does not run — lib unit tests and one leg of
            // `pointer_tables_test` — ran in no configuration of the gate
            // (the T-run has no `serde`, the command above names other
            // targets) until the guard
            // `every_feature_gated_item_is_built_by_the_gate` found them.
            // Named by filter, so the whole lib suite does not run twice;
            // the guard matches each gated test against the filters, so a
            // rename that leaves one unmatched is red there, not silent here.
            &[
                "test",
                "-p",
                "rdex",
                "--no-default-features",
                "--features",
                "serde",
                "--lib",
                "--test",
                "pointer_tables_test",
                "--",
                "a_vtable_symbol_the_export_table_named_is_claimed_by_its_name",
                "a_deserialised_walk_answers_its_lookups",
                "a_table_list_round_trips_through_json",
                "published_refusal_wire_preserves_size_absence_zero_and_all_other_reasons",
            ],
            // Task GATE-UNRUN-TESTS: the `funcpeval` example's
            // `cfg(feature = "serde")` tests (nine in `library_compare`,
            // three in the frozen S3 lab's tests) compile only with
            // `serde`, which the workspace test step does not turn on; its
            // other tests run there too (`test = true`). The whole example
            // runs here, unfiltered, so a new serde-gated test in it runs
            // without a list to update. The xtask guard
            // `every_tracked_test_is_run_by_the_gate` counts this command.
            &[
                "test",
                "-p",
                "rdex",
                "--no-default-features",
                "--features",
                "serde",
                "--example",
                "funcpeval",
            ],
            &["clippy", "-p", "remu64", "--lib", "--", "-D", "warnings"],
        ],
    },
    Step {
        name: "test",
        proves: "the suite passes and every differential oracle actually ran",
        // **`--no-fail-fast`, so a red gate names everything that is red.**
        // Without it cargo stops after the first failing target and the
        // targets behind it never run, so one failure in `rdex` hides
        // whatever the differential oracle would have said. That is the
        // opposite of this step's own claim -- that every oracle *ran* --
        // and it costs nothing on a green tree, where every target runs
        // anyway.
        // Task R21 S0: `--features rdex/oracle` (see the `clippy` step).
        args: &[
            "test",
            "--workspace",
            "--features",
            "rdex/oracle",
            "--no-fail-fast",
        ],
        env: ORACLE_STRICT_ENV,
        then: &[
            // True Win32 process: these fixed LEA/MOVBE/INC/DEC witnesses do not
            // exist in the Win64 harness. Unfiltered, under the same strict env.
            &[
                "test",
                "--locked",
                "-p",
                "remu64",
                "--target",
                "i686-pc-windows-msvc",
                "--test",
                "address_size_override_test",
                "--test",
                "movbe_test",
                "--test",
                "x86_legacy_opcodes_test",
            ],
            &[
                "test",
                "--locked",
                "--manifest-path",
                NATIVE_CLIENT,
                "--test",
                "normalized_caller",
                "--test",
                "normalized_fma",
            ],
            &[
                "test",
                "--locked",
                "--manifest-path",
                DOWNSTREAM_CLIENT,
                "--example",
                "paired_shapes",
            ],
        ],
    },
    // Wave 6, task 0 (audit decision D6): the VectRE contract is checked by
    // a tool, not by grep. `cargo semver-checks` compares the public API of
    // each crate in [`API_PACKAGES`] with the commit [`SEMVER_BASELINE_FILE`]
    // names, and a breaking change is red — **unless every commit that moved
    // the baseline since it declares the break** with a `breaking:` line in
    // its message, the way wave 5 task 7 did for `ModuleHit`. `-p <crate>`
    // and the hash are appended at run time; see [`run_api_step`] for the
    // rule and [`api_verdict`] for its shape.
    //
    // The crates are `publish = false`, so the baseline is a commit hash in
    // a checked-in file rather than a crates.io release: a commit that
    // breaks the API moves the file in the same commit, and the diff shows
    // it. `cargo-semver-checks` is a tool the pre-flight demands by name
    // (`cargo install cargo-semver-checks --locked`); it does not skip.
    //
    // **Not under the host lock** (task GATELOCK). The lock protects test
    // *runs* from load, and this step runs no test: it builds rustdoc JSON
    // twice and compares two documents, a verdict no busy host can change.
    // Holding the lock here would only hold every other worktree's test run
    // off for the minutes two rustdoc builds take — the load it puts on the
    // host is a compile's, like clippy's, which no gate locks either.
    Step {
        name: "api",
        proves: "the public API of rdex and remu64 did not break against the baseline commit, or every commit that moved the baseline declared the break",
        args: &["semver-checks", "check-release"],
        env: &[],
        then: &[],
    },
];

/// The step as a line a human can paste into a shell to reproduce it.
///
/// Env goes in front in `VAR=value cmd` form: that is what the project's own
/// documentation uses for `REMU64_REQUIRE_AVX`, and it keeps the failure
/// message copy-pasteable in the Git Bash the hook runs under.
pub(crate) fn describe(step: &Step) -> String {
    let prefix: String = step.env.iter().map(|(k, v)| format!("{k}={v} ")).collect();
    std::iter::once(step.args)
        .chain(step.then.iter().copied())
        .map(|args| format!("{prefix}cargo {}", args.join(" ")))
        .collect::<Vec<_>>()
        .join(" && ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::step;

    /// The gate's shape is the requirement, not an implementation detail, so it
    /// is pinned here rather than left to whoever next edits the list.
    #[test]
    fn the_gate_runs_the_documented_steps_in_order() {
        let names: Vec<&str> = GATE.iter().map(|step| step.name).collect();
        assert_eq!(names, vec!["fmt", "clippy", "clippy-no-pdb", "test", "api"]);
    }

    /// The pass line's "all N steps" is `GATE.len() + 1` (the pre-flight),
    /// and since wave 6 that is six. Pinned so the prose that quotes it —
    /// CLAUDE.md, docs/VECTRE-HANDOFF.md section 5 — has a number to be held
    /// to.
    #[test]
    fn the_gate_has_six_steps_counting_the_preflight() {
        assert_eq!(GATE.len() + 1, 6);
    }

    /// The feature-configuration step builds the three shapes nothing else
    /// does: no `pdb`, no `rayon`, and `serde` on.
    #[test]
    fn the_feature_step_builds_no_default_features_with_serde() {
        let step = step("clippy-no-pdb");
        assert!(
            step.args.contains(&"--no-default-features"),
            "{:?}",
            step.args
        );
        let features = step
            .args
            .iter()
            .position(|a| *a == "--features")
            .map(|at| step.args[at + 1]);
        assert_eq!(features, Some("serde"), "{:?}", step.args);
    }

    /// Fix round 1 of wave 6 task 5 (L9): the feature step does not only
    /// lint the no-rayon shape, it runs the test binary whose pins are only
    /// meaningful in that shape — the anomaly list's order equal with and
    /// without rayon, and the serde round trip — so "pinned both ways" is
    /// something the gate checks rather than something a report says.
    #[test]
    fn the_feature_step_runs_the_no_rayon_output_pins_after_linting() {
        let step = step("clippy-no-pdb");
        assert_eq!(step.then.len(), 4, "{:?}", step.then);
        let then = step.then[0];
        assert_eq!(then[0], "test");
        assert!(then.contains(&"--no-default-features"), "{then:?}");
        let features = then
            .iter()
            .position(|a| *a == "--features")
            .map(|at| then[at + 1]);
        assert_eq!(features, Some("serde"), "{then:?}");
        let binary = then
            .iter()
            .position(|a| *a == "--test")
            .map(|at| then[at + 1]);
        assert_eq!(binary, Some("pe_anomalies_test"), "{then:?}");
        // Task R7 fix round 1 (M1): the function map's serde read runs here.
        assert!(
            then.windows(2)
                .any(|w| w == ["--test", "function_map_test"]),
            "{then:?}"
        );
        // Task DEMANGLE-SIG fix round 1 (I2): the MSVC structure's serde
        // round trip runs in the publishable shape.
        assert!(
            then.windows(2)
                .any(|w| w == ["--test", "demangle_structure"]),
            "{then:?}"
        );
        // Task ORACLE-CPU: the fuzz findings replay in the fuzzer's shape.
        assert!(
            then.windows(2).any(|w| w == ["--test", "fuzz_regressions"]),
            "{then:?}"
        );
        assert!(
            describe(step).contains(
                " && cargo test -p rdex --no-default-features --features serde --test pe_anomalies_test --test function_map_test --test demangle_structure --test fuzz_regressions && "
            ),
            "{}",
            describe(step)
        );
        // The test step additionally runs the standalone clients.
        for other in GATE
            .iter()
            .filter(|s| !matches!(s.name, "clippy-no-pdb" | "test"))
        {
            assert!(other.then.is_empty(), "{} has a follow-up", other.name);
        }
    }

    /// Task DEPS, fix round 1: the feature step also lints `remu64` on its
    /// own, because that is the only command in the gate that builds
    /// remu64's minimal `iced-x86` feature set rather than the defaults
    /// every other crate and the dev-dependency turn back on. It is `--lib`
    /// (so no dev-dependency is activated), has no `--all-targets` and no
    /// `--features`, and it comes last, after the rdex pins.
    #[test]
    fn the_feature_step_lints_remu64_alone_on_its_own_feature_set() {
        let step = step("clippy-no-pdb");
        let last = *step.then.last().expect("the step has follow-ups");
        assert_eq!(
            last,
            &["clippy", "-p", "remu64", "--lib", "--", "-D", "warnings"],
            "{last:?}"
        );
        assert!(!last.contains(&"--all-targets"), "{last:?}");
        assert!(!last.contains(&"--workspace"), "{last:?}");
        assert!(
            describe(step).ends_with(" && cargo clippy -p remu64 --lib -- -D warnings"),
            "{}",
            describe(step)
        );
        assert!(step.proves.contains("no clap"), "{}", step.proves);
        assert!(step.proves.contains("iced-x86"), "{}", step.proves);
    }

    /// Task R21 S0 (ruling 3): `rdex`'s `oracle` feature is off by default,
    /// so the steps that lint and run the workspace turn it on, or
    /// `rdex::function_probe` and its tests would be compiled out silently.
    /// The guard `every_feature_gated_item_is_built_by_the_gate` reads these
    /// args; this pins the spelling.
    #[test]
    fn the_workspace_lint_and_run_turn_rdexs_oracle_feature_on() {
        for name in ["clippy", "test"] {
            let args = step(name).args;
            assert!(
                args.windows(2).any(|w| w == ["--features", "rdex/oracle"]),
                "{name}: {args:?}"
            );
        }
        // The publishable shape stays without it.
        let no_pdb = step("clippy-no-pdb");
        for command in std::iter::once(no_pdb.args).chain(no_pdb.then.iter().copied()) {
            assert!(!command.contains(&"rdex/oracle"), "{command:?}");
        }
    }

    /// Task R21 S0: the publishable shape also runs, by name, the `serde`
    /// tests no other command runs (lib unit tests and one leg of
    /// `pointer_tables_test`); it sits between the rdex pins and the remu64
    /// lint.
    #[test]
    fn the_feature_step_runs_the_serde_tests_no_other_command_runs() {
        let then = step("clippy-no-pdb").then[1];
        let split = then.iter().position(|a| *a == "--").expect("a filter");
        let (cargo, filters) = (&then[..split], &then[split + 1..]);
        assert_eq!(
            cargo,
            &[
                "test",
                "-p",
                "rdex",
                "--no-default-features",
                "--features",
                "serde",
                "--lib",
                "--test",
                "pointer_tables_test"
            ]
        );
        assert_eq!(
            filters,
            &[
                "a_vtable_symbol_the_export_table_named_is_claimed_by_its_name",
                "a_deserialised_walk_answers_its_lookups",
                "a_table_list_round_trips_through_json",
                "published_refusal_wire_preserves_size_absence_zero_and_all_other_reasons",
            ]
        );
    }

    /// Task GATE-UNRUN-TESTS: the publishable shape runs the `funcpeval`
    /// example whole, so its `serde`-gated tests run; no filter, so a new
    /// one runs without a list to update.
    #[test]
    fn the_feature_step_runs_the_funcpeval_example_in_the_serde_shape() {
        assert_eq!(
            step("clippy-no-pdb").then[2],
            &[
                "test",
                "-p",
                "rdex",
                "--no-default-features",
                "--features",
                "serde",
                "--example",
                "funcpeval"
            ]
        );
    }

    /// A gate that reformats the tree during a push would turn a failure into a
    /// silent mutation of what is about to be pushed.
    #[test]
    fn fmt_checks_rather_than_rewrites() {
        let fmt = step("fmt");
        assert!(fmt.args.contains(&"--check"), "{:?}", fmt.args);
        assert!(fmt.args.contains(&"--all"), "{:?}", fmt.args);
    }

    #[test]
    fn clippy_is_a_hard_error_across_every_target() {
        let clippy = step("clippy");
        assert!(clippy.args.contains(&"--all-targets"), "{:?}", clippy.args);
        assert!(clippy.args.contains(&"--workspace"), "{:?}", clippy.args);
        let line = describe(clippy);
        assert!(line.ends_with("-- -D warnings"), "{line}");
    }

    /// Requirement: a skipped oracle must fail the gate. This is the flag that
    /// makes the skip loud, and it belongs to the test step specifically.
    #[test]
    fn the_test_step_forbids_a_silent_oracle_skip() {
        let test = step("test");
        // The name-by-name enumeration lives in one place —
        // `the_mutant_test_command_carries_every_oracle_strict_mode_variable`,
        // which derives it from what the test trees actually reference —
        // rather than restated here too, where it would drift the same way
        // the list this replaced did.
        assert_eq!(test.env, ORACLE_STRICT_ENV);
        assert!(test.args.contains(&"--workspace"), "{:?}", test.args);
    }

    #[test]
    fn describe_renders_a_pasteable_command_line() {
        let expected_env: String = ORACLE_STRICT_ENV
            .iter()
            .map(|(k, v)| format!("{k}={v} "))
            .collect();
        assert_eq!(
            describe(step("test")),
            [
                format!("{expected_env}cargo test --workspace --features rdex/oracle --no-fail-fast"),
                format!("{expected_env}cargo test --locked -p remu64 --target i686-pc-windows-msvc --test address_size_override_test --test movbe_test --test x86_legacy_opcodes_test"),
                format!("{expected_env}cargo test --locked --manifest-path examples/native-mxcsr/Cargo.toml --test normalized_caller --test normalized_fma"),
                format!("{expected_env}cargo test --locked --manifest-path examples/remu64-downstream/Cargo.toml --example paired_shapes"),
            ].join(" && ")
        );
        assert_eq!(describe(step("fmt")), "cargo fmt --all --check");
    }

    /// A red gate has to name everything that is red, not the first thing.
    ///
    /// Without `--no-fail-fast` cargo stops at the first failing target and the
    /// ones behind it never run at all, so a failure in `rdex` can hide
    /// whatever the differential oracle would have said. The step's own
    /// `proves` line claims every oracle ran; a run that stopped early cannot
    /// support that claim, so the flag is part of what the step means rather
    /// than a convenience.
    #[test]
    fn the_suite_runs_every_target_even_after_one_fails() {
        assert!(
            step("test").args.contains(&"--no-fail-fast"),
            "the gate's test step must not stop at the first failing target: {:?}",
            step("test").args
        );
    }
}
