//! Task R39: `rdex::producer::PRODUCER_DIGEST`, the digest `build.rs`
//! computes with `build/producer_digest.rs`, held to its rules on scratch
//! trees: deterministic, blind to where the tree is and to its line endings,
//! and moved by any byte, file, feature or compiler that changes.

#[path = "../build/producer_digest.rs"]
mod producer_digest;

use std::path::{Path, PathBuf};

use producer_digest::{PRODUCER_ROOTS, digest};

/// A scratch directory of this process and `name`, empty.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "rdex-producer-{}-{name}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

/// Two roots laid out as the real ones are: `crate/` (Cargo.toml, build.rs,
/// build/, src/ with a subdirectory) and `dep/` beside it; `eol` ends lines.
fn lay_out(at: &Path, eol: &str) {
    let write = |rel: &str, text: &str| {
        let path = at.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text.replace('\n', eol)).unwrap();
    };
    write("crate/Cargo.toml", "[package]\nname = \"c\"\n");
    write("crate/build.rs", "fn main() {}\n");
    write("crate/build/helper.rs", "pub fn h() {}\n");
    write("crate/src/lib.rs", "pub mod inner;\n// a comment\n");
    write("crate/src/inner/mod.rs", "pub fn f() -> u8 {\n    1\n}\n");
    write("dep/Cargo.toml", "[package]\nname = \"d\"\n");
    write("dep/src/lib.rs", "pub fn g() {}\n");
    // Outside every hashed directory: never read.
    write("crate/tests/t.rs", "#[test] fn t() {}\n");
    write("crate/README.md", "readme\n");
}

const ROOTS: &[(&str, &str)] = &[("crate", "."), ("dep", "../dep")];

fn of(at: &Path) -> [u8; 32] {
    digest(
        &at.join("crate"),
        ROOTS,
        &["a".into(), "b".into()],
        "rustc 1.0\n",
        "x86_64-pc-windows-msvc",
    )
}

#[test]
fn the_digest_is_the_same_for_one_tree_wherever_it_is_and_whatever_its_line_endings() {
    let lf = scratch("lf");
    let crlf = scratch("crlf");
    lay_out(&lf, "\n");
    lay_out(&crlf, "\r\n");
    assert_ne!(
        std::fs::read(lf.join("crate/src/lib.rs")).unwrap(),
        std::fs::read(crlf.join("crate/src/lib.rs")).unwrap(),
        "the two checkouts differ in their bytes"
    );
    assert_eq!(of(&lf), of(&lf), "one tree, one digest");
    assert_eq!(of(&lf), of(&crlf), "a CRLF checkout digests as the LF one");
    let _ = std::fs::remove_dir_all(&lf);
    let _ = std::fs::remove_dir_all(&crlf);
}

#[test]
fn the_digest_moves_with_every_input_it_covers_and_not_with_the_rest() {
    let at = scratch("moves");
    lay_out(&at, "\n");
    let base = of(&at);
    let crate_dir = at.join("crate");

    // Every hashed file, one byte changed and changed back.
    let hashed = [
        "crate/Cargo.toml",
        "crate/build.rs",
        "crate/build/helper.rs",
        "crate/src/lib.rs",
        "crate/src/inner/mod.rs",
        "dep/Cargo.toml",
        "dep/src/lib.rs",
    ];
    for rel in hashed {
        let path = at.join(rel);
        let original = std::fs::read(&path).unwrap();
        let mut edited = original.clone();
        edited[0] ^= 0x20;
        std::fs::write(&path, &edited).unwrap();
        assert_ne!(
            of(&at),
            base,
            "a byte of {rel} changed and the digest did not"
        );
        std::fs::write(&path, &original).unwrap();
        assert_eq!(of(&at), base, "{rel} restored");
    }
    // A file added, and one renamed.
    std::fs::write(crate_dir.join("src/new.rs"), "").unwrap();
    assert_ne!(of(&at), base, "a file added under src/");
    std::fs::remove_file(crate_dir.join("src/new.rs")).unwrap();
    std::fs::rename(crate_dir.join("src/lib.rs"), crate_dir.join("src/lib2.rs")).unwrap();
    assert_ne!(of(&at), base, "a file renamed");
    std::fs::rename(crate_dir.join("src/lib2.rs"), crate_dir.join("src/lib.rs")).unwrap();
    assert_eq!(of(&at), base);
    // The files outside the hashed directories are not read.
    std::fs::write(crate_dir.join("tests/t.rs"), "changed").unwrap();
    std::fs::write(crate_dir.join("README.md"), "changed").unwrap();
    assert_eq!(of(&at), base, "tests/ and the README are not the producer");

    // The features (in any order), the compiler, the target, a root.
    let other = |features: &[&str], rustc: &str, target: &str, roots: &[(&str, &str)]| {
        let features: Vec<String> = features.iter().map(|f| f.to_string()).collect();
        digest(&crate_dir, roots, &features, rustc, target)
    };
    let target = "x86_64-pc-windows-msvc";
    assert_eq!(
        other(&["b", "a"], "rustc 1.0\n", target, ROOTS),
        base,
        "features in any order"
    );
    assert_ne!(
        other(&["a"], "rustc 1.0\n", target, ROOTS),
        base,
        "a feature off"
    );
    assert_ne!(
        other(&["a", "b", "c"], "rustc 1.0\n", target, ROOTS),
        base,
        "a feature on"
    );
    assert_ne!(
        other(&["a", "b"], "rustc 1.1\n", target, ROOTS),
        base,
        "another compiler"
    );
    assert_ne!(
        other(&["a", "b"], "rustc 1.0\n", "i686-pc-windows-msvc", ROOTS),
        base,
        "another target"
    );
    assert_ne!(
        other(&["a", "b"], "rustc 1.0\n", target, &ROOTS[..1]),
        base,
        "a root left out"
    );
    let _ = std::fs::remove_dir_all(&at);
}

/// The digest the build compiled in is the one this tree gives now, with
/// the features this test was built with: no input the build reads is left
/// out of `producer_digest.rs`, and nothing unrepeatable (a time, a path)
/// is in it.
#[test]
fn the_compiled_digest_is_the_digest_of_this_tree() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut features = Vec::new();
    for (name, on) in [
        ("cli", cfg!(feature = "cli")),
        ("default", cfg!(feature = "default")),
        ("parallel", cfg!(feature = "parallel")),
        ("pdb_symbols", cfg!(feature = "pdb-symbols")),
        ("serde", cfg!(feature = "serde")),
    ] {
        if on {
            features.push(name.to_string());
        }
    }
    // The compiler the build script asked: cargo hands a test no `RUSTC`,
    // so ask the one on the path, which is this toolchain's under rustup.
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let version = std::process::Command::new(rustc)
        .arg("-vV")
        .output()
        .map(|out| String::from_utf8_lossy(&out.stdout).into_owned())
        .expect("rustc -vV");
    let target = env!("RDEX_PRODUCER_TARGET");
    let now = digest(manifest, PRODUCER_ROOTS, &features, &version, target);
    assert_eq!(
        now,
        rdex::producer::PRODUCER_DIGEST,
        "the compiled-in producer digest is not this tree's (features {features:?}, target {target}): build.rs and tests/producer_digest.rs read different inputs, or a file changed since the build"
    );
}
