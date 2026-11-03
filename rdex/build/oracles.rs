//! The FuncPEval laboratory's oracle copies (task GATE-UNRUN-TESTS moved
//! them here out of `build.rs`): `build.rs` calls [`generate_oracles`]
//! through `#[path]`, and `tests/build_oracles.rs` includes this file the
//! same way, so its tests run under `cargo test` (cargo never tests a build
//! script). Its output is byte-identical to the build script's before the
//! move.

/// The laboratory variant the library's x86 shadow expects, and the file
/// that defines it.
const SHADOW_VARIANT: &str = "nocf-k";
const SHADOW_FILE: &str = "x86_recall_nocfk.rs";

/// Writes the instrumented copy of each laboratory file present under
/// `manifest`/examples/funcpeval into `out`, and the shared shadow oracle
/// (the newest revision present, its frozen tests enabled); nothing when
/// the frozen laboratory is absent. Panics, naming [`SHADOW_FILE`], when the
/// newest revision present is not the one defining [`SHADOW_VARIANT`].
pub fn generate_oracles(manifest: &std::path::Path, out: &std::path::Path) {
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
        // `--mode fin`. A tree without the shadow's revision fails below.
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
        // Review D: the library's shadow (`function_map/x86/validation`)
        // expects `SHADOW_VARIANT`. A laboratory without its revision would
        // shadow against the newest older one, a configuration nothing
        // validates, so the build stops here and names the file.
        assert!(
            decision.contains(&format!("name: \"{SHADOW_VARIANT}\"")),
            "build/oracles.rs: the library's x86 shadow expects the laboratory variant `{SHADOW_VARIANT}` from examples/funcpeval/{SHADOW_FILE}, which is not present (or no longer defines it); restore it rather than shadow against an older revision"
        );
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
