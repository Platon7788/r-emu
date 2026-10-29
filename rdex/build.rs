//! Computes `PRODUCER_DIGEST` (task R39): the SHA-256 of rdex's sources, of
//! every path dependency's, of the enabled features, of the compiler and of
//! its flags — `build/producer_digest.rs` says what is hashed and what is
//! not.
//!
//! Re-run only when a hashed path changes (`rerun-if-changed` names each
//! that exists; the xtask guard `the_producer_digest_reads_every_path_dependency`
//! refuses a path dependency with a `build.rs` or `build/`, which would be
//! one that did not), when the features change (Cargo re-runs a build
//! script for that by itself), or when the compiler or the flags in the
//! environment do.
//!
//! Nothing it hashes falls back to a default (fix round 1, review M3): a
//! compiler that does not answer `-vV`, or a `TARGET` or
//! `CARGO_ENCODED_RUSTFLAGS` cargo did not set, fails the build by name, and
//! a path dependency that is not beside rdex is named in a `cargo:warning`.

#[path = "build/producer_digest.rs"]
mod producer_digest;

use std::path::PathBuf;

/// The value of the variable `name`, which cargo sets for every build
/// script; the build fails naming it when it is unset.
fn cargo_set(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|error| {
        panic!("rdex/build.rs: the producer digest hashes `{name}`, which cargo sets for a build script, and it is unusable here ({error})")
    })
}

fn main() {
    // Internal test/runner instrumentation, enabled explicitly through
    // RUSTFLAGS (which the producer digest already hashes).
    println!("cargo:rustc-check-cfg=cfg(rdex_x86_validation)");
    println!("cargo:rustc-check-cfg=cfg(rdex_x86_order_probe)");
    let manifest = PathBuf::from(cargo_set("CARGO_MANIFEST_DIR"));
    // The comparison example needs final source sets, including nodes that
    // never flip in the round journal. Generate an instrumented oracle copy
    // outside the source tree; the runner verifies its decisions against the
    // frozen original before using the additional observations.
    let lab_dir = manifest.join("examples/funcpeval");
    let lab = lab_dir.join("x86_recall.rs");
    if lab.exists() {
        println!("cargo:rerun-if-changed={}", lab.display());
        let mut source = std::fs::read_to_string(&lab).expect("read frozen oracle");
        source = source.replace("//!", "//");
        source = source.replace(
            "#[cfg(test)]\n#[path = \"x86_recall_tests.rs\"]",
            "#[cfg(any())]\n#[path = \"x86_recall_tests.rs\"]",
        );
        for name in ["x86_cxx.rs", "x86_trace.rs", "x86_recall_tests.rs"] {
            let path = lab_dir.join(name).to_string_lossy().replace('\\', "/");
            source = source.replace(
                &format!("#[path = \"{name}\"]"),
                &format!("#[path = \"{path}\"]"),
            );
        }
        let declaration = "pub(super) struct ResultSet {";
        assert_eq!(source.matches(declaration).count(), 1);
        source = source.replace(
            declaration,
            "pub(super) struct ResultSet {\n\x20\x20\x20\x20pub initial_state: Vec<serde_json::Value>,\n\x20\x20\x20\x20pub node_sources: BTreeMap<u32, BTreeSet<Source>>,",
        );
        let construction = "\x20\x20\x20\x20Ok(ResultSet {";
        assert_eq!(source.matches(construction).count(), 1);
        source = source.replace(construction, "\x20\x20\x20\x20Ok(ResultSet {\n\x20\x20\x20\x20\x20\x20\x20\x20initial_state,\n\x20\x20\x20\x20\x20\x20\x20\x20node_sources: e.nodes.iter().filter(|(_, n)| !n.table).map(|(&at, n)| (at, n.sources.clone())).collect(),");
        let rounds = "\x20\x20\x20\x20let mut round_state = Vec::new();";
        assert_eq!(source.matches(rounds).count(), 1);
        source = source.replace(rounds, "\x20\x20\x20\x20let initial_state = e.state().iter().map(|s| serde_json::json!({\"rva\":s.0,\"accepted\":s.1,\"viable\":s.2,\"call_like\":s.3,\"sources_mask\":s.4,\"reason\":s.5.as_ref().map(|r|format!(\"{r:?}\"))})).collect();\n\x20\x20\x20\x20let mut round_state = Vec::new();");
        // Preserve the oracle's actual queue, including re-walks and the
        // last cut round where no following new_walks row exists.
        let journal = "\"round\":rounds,\"accepted_added\":added";
        assert_eq!(source.matches(journal).count(), 1);
        source = source.replace(
            journal,
            "\"round\":rounds,\"pending\":pending,\"accepted_added\":added",
        );
        let destination = PathBuf::from(cargo_set("OUT_DIR")).join("x86_evidence_oracle.rs");
        std::fs::write(destination, &source).expect("write instrumented oracle");
        // The shared library oracle also owns the historical frozen tests.
        // Example adapters suppress those tests because they already include
        // the original oracle in the same crate.
        let disabled = "#[cfg(any())]\n";
        assert_eq!(source.matches(disabled).count(), 1);
        let shadow_source = source.replace(disabled, "#[cfg(test)]\n");
        let destination = PathBuf::from(cargo_set("OUT_DIR")).join("x86_shadow_oracle.rs");
        std::fs::write(destination, shadow_source).expect("write shared shadow oracle");
    }
    for (label, relative) in
        producer_digest::missing_roots(&manifest, producer_digest::PRODUCER_ROOTS)
    {
        println!(
            "cargo:warning=rdex's producer digest: the path dependency `{label}` is not at `{relative}` beside rdex (a packaged or partial layout), so PRODUCER_DIGEST records that it is absent and does not cover its sources"
        );
    }
    for (_, relative) in producer_digest::PRODUCER_ROOTS {
        let root = manifest.join(relative);
        for watched in ["Cargo.toml", "build.rs", "build", "src"] {
            let path = root.join(watched);
            if path.exists() {
                println!("cargo:rerun-if-changed={}", path.display());
            }
        }
    }
    for variable in ["RUSTC", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS"] {
        println!("cargo:rerun-if-env-changed={variable}");
    }
    let features: Vec<String> = std::env::vars()
        .filter_map(|(key, _)| {
            key.strip_prefix("CARGO_FEATURE_")
                .map(str::to_ascii_lowercase)
        })
        .collect();
    let rustc = cargo_set("RUSTC");
    let output = std::process::Command::new(&rustc)
        .arg("-vV")
        .output()
        .unwrap_or_else(|error| {
            panic!("rdex/build.rs: the producer digest hashes `{rustc} -vV`, which did not run: {error}")
        });
    if !output.status.success() || output.stdout.is_empty() {
        panic!(
            "rdex/build.rs: the producer digest hashes `{rustc} -vV`, which exited {} with {} byte(s) of output: {}",
            output.status,
            output.stdout.len(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let version = String::from_utf8(output.stdout).unwrap_or_else(|_| {
        panic!("rdex/build.rs: the producer digest hashes `{rustc} -vV`, whose output is not UTF-8")
    });
    let target = cargo_set("TARGET");
    let rustflags = cargo_set("CARGO_ENCODED_RUSTFLAGS");
    // For `tests/producer_digest.rs`, which recomputes the digest and has no
    // `TARGET` or `CARGO_ENCODED_RUSTFLAGS` of its own.
    println!("cargo:rustc-env=RDEX_PRODUCER_TARGET={target}");
    println!("cargo:rustc-env=RDEX_PRODUCER_RUSTFLAGS={rustflags}");
    let digest = producer_digest::digest(
        &manifest,
        producer_digest::PRODUCER_ROOTS,
        &features,
        &version,
        &target,
        &rustflags,
    );
    let literal: Vec<String> = digest.iter().map(|b| format!("{b:#04x}")).collect();
    let out = PathBuf::from(cargo_set("OUT_DIR"));
    std::fs::write(
        out.join("producer_digest.rs"),
        format!("[{}]\n", literal.join(", ")),
    )
    .expect("writing the producer digest");
}
