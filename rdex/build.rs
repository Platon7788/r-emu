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

fn generate_oracles(manifest: &std::path::Path, out: &std::path::Path) {
    // The comparison example needs final source sets, including nodes that
    // never flip in the round journal. Generate an instrumented oracle copy
    // outside the source tree; the runner verifies its decisions against the
    // frozen original before using the additional observations.
    let lab_dir = manifest.join("examples/funcpeval");
    let lab = lab_dir.join("x86_recall.rs");
    println!("cargo:rerun-if-changed={}", lab_dir.display());
    if lab.exists() {
        println!("cargo:rustc-cfg=rdex_x86_lab");
        let source = instrumented(&lab);
        let destination = out.join("x86_evidence_oracle.rs");
        std::fs::write(destination, &source).expect("write instrumented oracle");
        // X86-FINALLY-PORT: the decision oracle is the laboratory revision
        // `x86_recall_fin.rs` (its `fin-tail`); the frozen file stays the
        // `--mode s3` reference. The revision's instrumented copy serves
        // `--mode fin` and the library's shadow. A tree with the frozen
        // file alone shadows against it, as before the revision.
        let revision = lab_dir.join("x86_recall_fin.rs");
        let decision = if revision.exists() {
            let fin = instrumented(&revision);
            std::fs::write(out.join("x86_fin_evidence_oracle.rs"), &fin)
                .expect("write instrumented revision");
            fin
        } else {
            source
        };
        // X86-H9: the revision `x86_recall_h9.rs` (its `h9-pre`) is the
        // decision oracle when present; `x86_recall_fin.rs` stays the
        // `--mode fin` reference. Its instrumented copy serves `--mode h9`
        // and the library's shadow.
        let h9 = lab_dir.join("x86_recall_h9.rs");
        let decision = if h9.exists() {
            let h9 = instrumented(&h9);
            std::fs::write(out.join("x86_h9_evidence_oracle.rs"), &h9)
                .expect("write instrumented h9 revision");
            h9
        } else {
            decision
        };
        // X86-NOCF-D2: the revision `x86_recall_nocf.rs` (its `nocf-abdl`)
        // is the decision oracle when present; `x86_recall_h9.rs` stays the
        // `--mode h9` reference. Its instrumented copy serves `--mode nocf`
        // and the library's shadow.
        let nocf = lab_dir.join("x86_recall_nocf.rs");
        let decision = if nocf.exists() {
            let nocf = instrumented(&nocf);
            std::fs::write(out.join("x86_nocf_evidence_oracle.rs"), &nocf)
                .expect("write instrumented nocf revision");
            nocf
        } else {
            decision
        };
        // X86-SHADOW-K: the revision `x86_recall_nocfk.rs` (its `nocf-k`)
        // is the decision oracle when present; `x86_recall_nocf.rs` stays the
        // `--mode nocf` reference. Its instrumented copy serves `--mode nocfk`
        // and the library's shadow.
        let nocfk = lab_dir.join("x86_recall_nocfk.rs");
        let decision = if nocfk.exists() {
            let nocfk = instrumented(&nocfk);
            std::fs::write(out.join("x86_nocfk_evidence_oracle.rs"), &nocfk)
                .expect("write instrumented nocfk revision");
            nocfk
        } else {
            decision
        };
        // The shared library oracle also owns the historical frozen tests.
        // Example adapters suppress those tests because they already include
        // the original oracle in the same crate.
        let disabled = "#[cfg(any())]\n";
        assert_eq!(decision.matches(disabled).count(), 1);
        let shadow_source = decision.replace(disabled, "#[cfg(test)]\n");
        let destination = out.join("x86_shadow_oracle.rs");
        std::fs::write(destination, shadow_source).expect("write shared shadow oracle");
    }
}

/// The laboratory file `lab` with what the comparison runners read added:
/// its initial states, its final source sets and its round journal's
/// pending queues. Every replacement asserts its one anchor.
fn instrumented(lab: &std::path::Path) -> String {
    let lab_dir = lab.parent().expect("a laboratory file has a folder");
    {
        println!("cargo:rerun-if-changed={}", lab.display());
        let mut source = std::fs::read_to_string(lab)
            .expect("read frozen oracle")
            .replace("\r\n", "\n");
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
        source.replace(
            journal,
            "\"round\":rounds,\"pending\":pending,\"accepted_added\":added",
        )
    }
}

fn main() {
    // Internal test/runner instrumentation, enabled explicitly through
    // RUSTFLAGS (which the producer digest already hashes).
    println!("cargo:rustc-check-cfg=cfg(rdex_x86_validation)");
    println!("cargo:rustc-check-cfg=cfg(rdex_x86_lab)");
    println!("cargo:rustc-check-cfg=cfg(rdex_x86_order_probe)");
    let manifest = PathBuf::from(cargo_set("CARGO_MANIFEST_DIR"));
    generate_oracles(&manifest, &PathBuf::from(cargo_set("OUT_DIR")));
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

#[cfg(test)]
mod tests {
    use super::generate_oracles;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "rdex-build-oracle-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(path.join("examples/funcpeval")).unwrap();
            std::fs::create_dir(path.join("out")).unwrap();
            Self(path)
        }
        fn run(&self) {
            generate_oracles(&self.0, &self.0.join("out"));
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }
    #[test]
    fn ordinary_build_ignores_missing_lab() {
        let tree = Scratch::new();
        tree.run();
        assert_eq!(std::fs::read_dir(tree.0.join("out")).unwrap().count(), 0);
    }
    #[test]
    fn ordinary_build_generates_shadow_when_lab_is_present() {
        let tree = Scratch::new();
        std::fs::write(
            tree.0.join("examples/funcpeval/x86_recall.rs"),
            include_str!("examples/funcpeval/x86_recall.rs"),
        )
        .unwrap();
        tree.run();
        assert!(tree.0.join("out/x86_shadow_oracle.rs").is_file());
        assert!(!tree.0.join("out/x86_fin_evidence_oracle.rs").exists());
    }
    /// X86-FINALLY-PORT: with the revision beside the frozen file, the
    /// shadow is the revision's (it alone has `fin-tail`), and the frozen
    /// file still gives the `--mode s3` evidence oracle.
    #[test]
    fn the_revision_is_the_shadow_when_it_is_present() {
        let tree = Scratch::new();
        for (name, text) in [
            (
                "x86_recall.rs",
                include_str!("examples/funcpeval/x86_recall.rs"),
            ),
            (
                "x86_recall_fin.rs",
                include_str!("examples/funcpeval/x86_recall_fin.rs"),
            ),
        ] {
            std::fs::write(tree.0.join("examples/funcpeval").join(name), text).unwrap();
        }
        tree.run();
        let read = |name: &str| std::fs::read_to_string(tree.0.join("out").join(name)).unwrap();
        assert!(read("x86_shadow_oracle.rs").contains("name: \"fin-tail\""));
        assert!(read("x86_fin_evidence_oracle.rs").contains("name: \"fin-tail\""));
        assert!(!read("x86_evidence_oracle.rs").contains("fin-tail"));
    }
    /// X86-SHADOW-K: with every revision present, the shadow is the nocfk
    /// revision's (it alone has `nocf-k`), and the nocf revision still gives
    /// the `--mode nocf` evidence oracle.
    #[test]
    fn the_nocfk_revision_is_the_shadow_when_it_is_present() {
        let tree = Scratch::new();
        for (name, text) in [
            (
                "x86_recall.rs",
                include_str!("examples/funcpeval/x86_recall.rs"),
            ),
            (
                "x86_recall_fin.rs",
                include_str!("examples/funcpeval/x86_recall_fin.rs"),
            ),
            (
                "x86_recall_h9.rs",
                include_str!("examples/funcpeval/x86_recall_h9.rs"),
            ),
            (
                "x86_recall_nocf.rs",
                include_str!("examples/funcpeval/x86_recall_nocf.rs"),
            ),
            (
                "x86_recall_nocfk.rs",
                include_str!("examples/funcpeval/x86_recall_nocfk.rs"),
            ),
        ] {
            std::fs::write(tree.0.join("examples/funcpeval").join(name), text).unwrap();
        }
        tree.run();
        let read = |name: &str| std::fs::read_to_string(tree.0.join("out").join(name)).unwrap();
        assert!(read("x86_shadow_oracle.rs").contains("name: \"nocf-k\""));
        assert!(read("x86_nocfk_evidence_oracle.rs").contains("name: \"nocf-k\""));
        assert!(read("x86_nocf_evidence_oracle.rs").contains("name: \"nocf-abdl\""));
        assert!(!read("x86_nocf_evidence_oracle.rs").contains("nocf-k"));
    }
    #[test]
    fn validation_normalizes_crlf_before_instrumentation() {
        let tree = Scratch::new();
        let oracle = tree.0.join("examples/funcpeval/x86_recall.rs");
        let source = include_str!("examples/funcpeval/x86_recall.rs").replace("\r\n", "\n");
        std::fs::write(&oracle, &source).unwrap();
        tree.run();
        let outputs = ["x86_evidence_oracle.rs", "x86_shadow_oracle.rs"];
        let expected = outputs.map(|name| std::fs::read(tree.0.join("out").join(name)).unwrap());
        std::fs::write(&oracle, source.replace('\n', "\r\n")).unwrap();
        tree.run();
        for (name, expected) in outputs.into_iter().zip(expected) {
            assert_eq!(
                std::fs::read(tree.0.join("out").join(name)).unwrap(),
                expected
            );
        }
    }
}
