//! Computes `PRODUCER_DIGEST` (task R39): the SHA-256 of rdex's sources, of
//! every path dependency's, of the enabled features and of the compiler —
//! `build/producer_digest.rs` says what is hashed and what is not.
//!
//! Re-run only when a hashed path changes (`rerun-if-changed` names each),
//! when the features change (Cargo re-runs a build script for that by
//! itself), or when the compiler does.

#[path = "build/producer_digest.rs"]
mod producer_digest;

use std::path::PathBuf;

fn main() {
    let manifest = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets it"));
    for (_, relative) in producer_digest::PRODUCER_ROOTS {
        let root = manifest.join(relative);
        for watched in ["Cargo.toml", "build.rs", "build", "src"] {
            let path = root.join(watched);
            if path.exists() {
                println!("cargo:rerun-if-changed={}", path.display());
            }
        }
    }
    println!("cargo:rerun-if-env-changed=RUSTC");
    let features: Vec<String> = std::env::vars()
        .filter_map(|(key, _)| {
            key.strip_prefix("CARGO_FEATURE_")
                .map(str::to_ascii_lowercase)
        })
        .collect();
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let version = std::process::Command::new(&rustc)
        .arg("-vV")
        .output()
        .map(|out| String::from_utf8_lossy(&out.stdout).into_owned())
        .unwrap_or_default();
    let target = std::env::var("TARGET").unwrap_or_default();
    // For `tests/producer_digest.rs`, which recomputes the digest and has no
    // `TARGET` of its own.
    println!("cargo:rustc-env=RDEX_PRODUCER_TARGET={target}");
    let digest = producer_digest::digest(
        &manifest,
        producer_digest::PRODUCER_ROOTS,
        &features,
        &version,
        &target,
    );
    let literal: Vec<String> = digest.iter().map(|b| format!("{b:#04x}")).collect();
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("cargo sets it"));
    std::fs::write(
        out.join("producer_digest.rs"),
        format!("[{}]\n", literal.join(", ")),
    )
    .expect("writing the producer digest");
}
