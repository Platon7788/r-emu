//! `peb_teb_witness.exe`, built for one target with the host's `cl.exe`: the
//! one builder `peb_teb_host_oracle` (both widths) and
//! `cross_capture_host_oracle` (the 32-bit writer of its x86 leg) share, so
//! one exe lives under one cache (task ARCH-AUDIT-2a1 fix round 1, review B
//! M11).
//!
//! The cache root, `peb-teb-witness-staged`, is a name no run directory's
//! hour-old sweep matches (`shared_tmp::process_directory`,
//! `dump_fixture::dump_directory`): a cache under a swept prefix is the class
//! FLAKE-ROOT met twice, and the xtask guard
//! `no_rdex_build_cache_sits_under_a_swept_prefix` holds it.

use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

use super::shared_tmp;

/// The cache root under `CARGO_TARGET_TMPDIR`.
const CACHE_ROOT: &str = "peb-teb-witness-staged";

/// The witness built for `target` (`x86_64-pc-windows-msvc`,
/// `i686-pc-windows-msvc`), cached by the source's hash and the compiler's
/// path under `label`. `Err` when this host has no `cl.exe` for the target;
/// a compiler that runs and fails panics, since that is a defect, not a host
/// without the tool.
pub fn build(target: &str, label: &str) -> Result<PathBuf, String> {
    let tool = cc::windows_registry::find_tool(target, "cl.exe")
        .ok_or_else(|| format!("no cl.exe for {target}"))?;
    let source =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/peb_teb_witness/peb_teb_witness.c");
    let bytes = std::fs::read(&source).map_err(|e| format!("reading {}: {e}", source.display()))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    hasher.update(tool.path().to_string_lossy().as_bytes());
    let digest = hasher.finalize();
    let key: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
    // Published whole by one rename (task FLAKE-ROOT, `shared_tmp`): two
    // processes of one binary on a cold cache each get a whole witness.
    let cache = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(CACHE_ROOT)
        .join(format!("{label}-{key}"));
    if cache.join("peb_teb_witness.exe").is_file() {
        return Ok(cache.join("peb_teb_witness.exe"));
    }
    let directory = shared_tmp::staging(&cache)?;
    let exe = directory.join("peb_teb_witness.exe");
    let mut command = Command::new(tool.path());
    for (k, v) in tool.get_envs() {
        command.env(k, v);
    }
    command.current_dir(&directory);
    command.args(["/nologo", "/W3", "/MD", "/O1"]);
    command.arg(format!("/Fo{}\\", directory.display()));
    command.arg(format!("/Fe{}", exe.display()));
    command.arg(&source);
    let output = command
        .output()
        .map_err(|e| format!("running cl.exe: {e}"))?;
    if !output.status.success() || !exe.is_file() {
        panic!(
            "the PEB/TEB witness did not build for {target}: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    shared_tmp::publish(&directory, &cache, "peb_teb_witness.exe")
}
