//! The Rust fixture, compiled at test time by this host's own `rustc` —
//! wave 6 task 11b fix round 1 (review I5): the non-MSVC image the strict
//! function-map oracle requires, in this repository, so no other
//! repository's build can empty it.
//!
//! `src/lib.rs` is built as a `cdylib` at `-C opt-level=2 -C debuginfo=2`,
//! which writes the PDB beside the DLL. The build lands under
//! `target/rust-fixtures/<key>/`, `<key>` the SHA-256 of the source bytes,
//! the flags and `rustc -vV` — a toolchain update is a different fixture,
//! never a stale one. `rustc` is `RUSTC` when set, else the one on `PATH`
//! (a host that runs `cargo test` has one).

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

/// The flags, in the cache key.
const FLAGS: &[&str] = &[
    "--edition",
    "2024",
    "--crate-type",
    "cdylib",
    "-C",
    "opt-level=2",
    "-C",
    "debuginfo=2",
    "--crate-name",
    "rdex_rust_fixture",
];

/// A built fixture.
pub struct Built {
    pub dll: PathBuf,
    pub pdb: PathBuf,
    pub command: String,
}

/// Build (or find in the cache) the fixture; `Err` names why this host
/// cannot.
pub fn build() -> Result<Built, String> {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .parent()
        .map(|p| p.join("rust-fixtures"))
        .ok_or("CARGO_TARGET_TMPDIR has no parent")?;
    build_in(&root)
}

/// [`build`] with its cache under `root`, so a test can start builders on a
/// cache of their own.
pub fn build_in(root: &Path) -> Result<Built, String> {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("rust_fixture")
        .join("src")
        .join("lib.rs");
    let bytes = std::fs::read(&source).map_err(|e| format!("{}: {e}", source.display()))?;
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let version = Command::new(&rustc)
        .arg("-vV")
        .output()
        .map_err(|e| format!("{} -vV could not be run: {e}", rustc.to_string_lossy()))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    for flag in FLAGS {
        hasher.update(flag.as_bytes());
        hasher.update(b"\0");
    }
    hasher.update(&version.stdout);
    let key: String = hasher.finalize()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let dir = root.join(&key);
    let dll = dir.join("rdex_rust_fixture.dll");
    let pdb = dir.join("rdex_rust_fixture.pdb");
    let command = format!(
        "{} {} {} -o {}",
        rustc.to_string_lossy(),
        FLAGS.join(" "),
        source.display(),
        dll.display()
    );
    if dll.is_file() && pdb.is_file() {
        return Ok(Built { dll, pdb, command });
    }
    // Build in a private directory and move it into place, so two test
    // processes racing on a cold cache never read a half-written DLL.
    let scratch = root.join(format!("{key}.{}", std::process::id()));
    std::fs::create_dir_all(&scratch).map_err(|e| format!("{}: {e}", scratch.display()))?;
    let output = Command::new(&rustc)
        .args(FLAGS)
        .arg(&source)
        .arg("-o")
        .arg(scratch.join("rdex_rust_fixture.dll"))
        .output()
        .map_err(|e| format!("{command}: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "{command} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    if std::fs::rename(&scratch, &dir).is_err() && !(dll.is_file() && pdb.is_file()) {
        return Err(format!(
            "could not move {} to {}",
            scratch.display(),
            dir.display()
        ));
    }
    let _ = std::fs::remove_dir_all(&scratch);
    if dll.is_file() && pdb.is_file() {
        Ok(Built { dll, pdb, command })
    } else {
        Err(format!(
            "{command} wrote no DLL and PDB in {}",
            dir.display()
        ))
    }
}

/// The functions the fixture holds only as data pointers, as its PDB names
/// them: three `type_name` monomorphs and one `FnOnce::call_once` shim.
pub const TAIL_PATTERNS: &[&str] = &[
    "core::any::type_name<rdex_rust_fixture::Alpha>",
    "core::any::type_name<rdex_rust_fixture::Beta>",
    "core::any::type_name<rdex_rust_fixture::Gamma>",
    "core::ops::function::FnOnce::call_once<rdex_rust_fixture::RDEX_FIXTURE_SHIM::closure_env$0,",
];
