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
/// The laboratory files, oldest first: the frozen file, then each revision
/// up to the shadow's (`x86_recall_nocfk.rs`, its `nocf-k`).
const LAB: [(&str, &str); 5] = [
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
];

/// Review D's fallback shadow: a laboratory without the shadow's revision
/// fails the build by name rather than shadow the library against an
/// older revision, whichever older one is newest (the frozen file alone, or
/// every revision but `nocf-k`'s). Nothing is written for the shadow.
#[test]
fn a_lab_without_the_shadows_revision_fails_the_build_by_name() {
    for present in 1..LAB.len() {
        let tree = Scratch::new();
        for (name, text) in &LAB[..present] {
            std::fs::write(tree.0.join("examples/funcpeval").join(name), text).unwrap();
        }
        let refused = std::panic::catch_unwind(|| tree.run())
            .expect_err("a laboratory without the nocf-k revision built a shadow");
        let why = refused
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| refused.downcast_ref::<&str>().copied())
            .unwrap_or_default();
        assert!(
            why.contains("`nocf-k`") && why.contains("x86_recall_nocfk.rs"),
            "{present} file(s): {why}"
        );
        assert!(!tree.0.join("out/x86_shadow_oracle.rs").exists());
    }
}
/// X86-FINALLY-PORT: the frozen file still gives the `--mode s3` evidence
/// oracle and the fin revision the `--mode fin` one.
#[test]
fn the_fin_revision_gives_its_own_evidence_oracle() {
    let tree = Scratch::new();
    for (name, text) in LAB {
        std::fs::write(tree.0.join("examples/funcpeval").join(name), text).unwrap();
    }
    tree.run();
    let read = |name: &str| std::fs::read_to_string(tree.0.join("out").join(name)).unwrap();
    assert!(read("x86_fin_evidence_oracle.rs").contains("name: \"fin-tail\""));
    assert!(!read("x86_evidence_oracle.rs").contains("fin-tail"));
}
/// X86-SHADOW-K: with every revision present, the shadow is the nocfk
/// revision's (it alone has `nocf-k`), and the nocf revision still gives
/// the `--mode nocf` evidence oracle.
#[test]
fn the_nocfk_revision_is_the_shadow_when_it_is_present() {
    let tree = Scratch::new();
    for (name, text) in LAB {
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
    let write = |crlf: bool| {
        for (name, text) in LAB {
            let text = text.replace("\r\n", "\n");
            let text = if crlf {
                text.replace('\n', "\r\n")
            } else {
                text
            };
            std::fs::write(tree.0.join("examples/funcpeval").join(name), text).unwrap();
        }
    };
    write(false);
    tree.run();
    let outputs = ["x86_evidence_oracle.rs", "x86_shadow_oracle.rs"];
    let expected = outputs.map(|name| std::fs::read(tree.0.join("out").join(name)).unwrap());
    write(true);
    tree.run();
    for (name, expected) in outputs.into_iter().zip(expected) {
        assert_eq!(
            std::fs::read(tree.0.join("out").join(name)).unwrap(),
            expected
        );
    }
}
