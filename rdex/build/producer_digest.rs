//! The producer digest (task R39): one SHA-256 over everything that decides
//! what rdex answers for a given input, computed by `rdex/build.rs` and
//! published as `rdex::producer::PRODUCER_DIGEST`.
//!
//! Shared by the build script (`#[path]`) and by `tests/producer_digest.rs`,
//! which holds it to its rules on scratch trees, and read as text by the
//! xtask guard `the_producer_digest_reads_every_path_dependency`, which holds
//! [`PRODUCER_ROOTS`] to rdex's path dependencies.
//!
//! # What is hashed, in this order
//!
//! 1. [`DOMAIN`], which names the encoding and its version.
//! 2. For every root of [`PRODUCER_ROOTS`], its `Cargo.toml`, its `build.rs`
//!    when it has one, its `build/` directory when it has one, and every
//!    file under its `src/`: each as its label and its path below the root,
//!    with `/` separators, then its length and its bytes with every CRLF
//!    made LF. The files are sorted by that name, so the walk's order and
//!    the checkout's location do not matter, and neither does a checkout's
//!    line endings (the repository's `.gitattributes` keeps them LF, and a
//!    `core.autocrlf` checkout would not).
//! 3. The enabled features, sorted.
//! 4. The compiler's `rustc -vV`, and the target triple.
//!
//! No timestamp, no absolute path, no environment beyond those.
//!
//! # What is not
//!
//! The exact versions of rdex's crates.io dependencies (`iced-x86`,
//! `object`, `rustc-demangle`, …): a build script cannot read the lock file
//! of the workspace that builds it. They are the consumer's `Cargo.lock` to
//! key; rdex's own gate digests its `Cargo.lock`.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// The first bytes hashed: what this is, and its version.
pub const DOMAIN: &[u8] = b"rdex producer digest v1\n";

/// The source trees hashed, as `(label, path relative to rdex's manifest
/// directory)`: rdex itself and every path dependency it has, transitively.
pub const PRODUCER_ROOTS: &[(&str, &str)] = &[
    ("rdex", "."),
    ("remu64", "../remu64"),
    ("rdex-cpp-demangle", "../vendor/cpp_demangle"),
    ("rdex-undname", "../vendor/undname"),
];

/// What a root contributes: `Cargo.toml`, `build.rs`, and every file under
/// `build/` and `src/`, as `(name below the root with '/' separators, path)`,
/// sorted by name. A root that is missing contributes nothing, and its
/// label's absence then moves the digest.
pub fn root_files(root: &Path) -> Vec<(String, PathBuf)> {
    let mut files = Vec::new();
    for name in ["Cargo.toml", "build.rs"] {
        let path = root.join(name);
        if path.is_file() {
            files.push((name.to_string(), path));
        }
    }
    for dir in ["build", "src"] {
        walk(&root.join(dir), dir, &mut files);
    }
    files.sort();
    files
}

fn walk(dir: &Path, name: &str, out: &mut Vec<(String, PathBuf)>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(file) = path.file_name().and_then(|f| f.to_str()) else {
            continue;
        };
        let child = format!("{name}/{file}");
        if path.is_dir() {
            walk(&path, &child, out);
        } else {
            out.push((child, path));
        }
    }
}

/// `bytes` with every CRLF made LF.
pub fn lf(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

/// The digest of the trees `roots` names under `manifest_dir`, with
/// `features` enabled, built by `rustc` (its `-vV`) for `target`.
pub fn digest(
    manifest_dir: &Path,
    roots: &[(&str, &str)],
    features: &[String],
    rustc: &str,
    target: &str,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN);
    for (label, relative) in roots {
        let files = root_files(&manifest_dir.join(relative));
        hasher.update(b"root ");
        hasher.update(label.as_bytes());
        hasher.update(b"\n");
        hasher.update((files.len() as u64).to_le_bytes());
        for (name, path) in files {
            let bytes = lf(&std::fs::read(&path).unwrap_or_default());
            hasher.update(label.as_bytes());
            hasher.update(b"/");
            hasher.update(name.as_bytes());
            hasher.update(b"\n");
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(&bytes);
        }
    }
    let mut features: Vec<&str> = features.iter().map(String::as_str).collect();
    features.sort_unstable();
    hasher.update(b"features\n");
    for feature in features {
        hasher.update(feature.as_bytes());
        hasher.update(b"\n");
    }
    hasher.update(b"rustc\n");
    hasher.update(lf(rustc.as_bytes()));
    hasher.update(b"\ntarget\n");
    hasher.update(target.as_bytes());
    hasher.finalize().into()
}
