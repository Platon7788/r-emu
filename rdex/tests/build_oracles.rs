//! `build/oracles.rs`, the build script's oracle generator, under `cargo
//! test` (task GATE-UNRUN-TESTS): cargo never tests a build script, so these
//! tests lived in `build.rs` and ran only through a hand-typed `rustc --test`.
//! Each test lays out a scratch manifest folder and reads what the generator
//! writes.

#[path = "../build/oracles.rs"]
mod oracles;

use oracles::generate_oracles;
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
        include_str!("../examples/funcpeval/x86_recall.rs"),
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
            include_str!("../examples/funcpeval/x86_recall.rs"),
        ),
        (
            "x86_recall_fin.rs",
            include_str!("../examples/funcpeval/x86_recall_fin.rs"),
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
            include_str!("../examples/funcpeval/x86_recall.rs"),
        ),
        (
            "x86_recall_fin.rs",
            include_str!("../examples/funcpeval/x86_recall_fin.rs"),
        ),
        (
            "x86_recall_h9.rs",
            include_str!("../examples/funcpeval/x86_recall_h9.rs"),
        ),
        (
            "x86_recall_nocf.rs",
            include_str!("../examples/funcpeval/x86_recall_nocf.rs"),
        ),
        (
            "x86_recall_nocfk.rs",
            include_str!("../examples/funcpeval/x86_recall_nocfk.rs"),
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
    let source = include_str!("../examples/funcpeval/x86_recall.rs").replace("\r\n", "\n");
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
