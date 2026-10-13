//! A build cache that two builders can share (task FLAKE-ROOT).
//!
//! A host oracle that compiles a witness keeps it in a directory named by
//! the source's digest, so the next run finds it built. The shape it
//! replaces was "if the output is there, use it; else compile into that
//! path". Two builders on a cold cache — two tests of one binary on
//! libtest's threads, or two processes — both saw it absent and both ran
//! `cl.exe` into the same output: the second linker found the file open and
//! failed with `LNK1104` (`heap_host_oracle`, gate of 2026-10-09; reproduced
//! here in 1 of 12 cold runs of that binary). A builder that came a moment
//! later could also find the half-written output of the first and run it.
//!
//! Here every builder compiles into a directory of its own and publishes it
//! with one rename. The cache directory therefore holds a complete build or
//! nothing, and a builder that loses the race uses the winner's build.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

/// A fresh, empty directory beside `cache` for one builder: unique per
/// process and per call, so two threads of one process do not share it.
pub fn staging(cache: &Path) -> Result<PathBuf, String> {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let name = cache
        .file_name()
        .ok_or_else(|| format!("{} has no file name", cache.display()))?
        .to_string_lossy()
        .into_owned();
    let dir = cache.with_file_name(format!(
        "{name}.staging-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
    Ok(dir)
}

/// Publish `staged` as `cache`, whose complete build holds `output` (a file
/// name inside it); return the path of `output` in `cache`.
///
/// The rename succeeds for one builder. A builder whose rename fails because
/// another published first uses that build and removes its own. Nothing here
/// removes a `cache` directory: one that exists without `output` cannot come
/// from a publish, and removing it could remove another builder's publish
/// made a moment later, so it is an error naming it. (The callers' cache
/// roots are new names, so no build made in place before this module is
/// found under them.)
pub fn publish(staged: &Path, cache: &Path, output: &str) -> Result<PathBuf, String> {
    let built = cache.join(output);
    match std::fs::rename(staged, cache) {
        Ok(()) => Ok(built),
        Err(_) if built.is_file() => {
            let _ = std::fs::remove_dir_all(staged);
            Ok(built)
        }
        // Nothing published and the rename refused (a handle still open on
        // a file inside, say): this builder's own complete build is used
        // where it is, and the next builder tries the publish again.
        Err(error) if !cache.exists() => {
            eprintln!(
                "staged_build: could not publish {} as {} ({error}); using the build where it is",
                staged.display(),
                cache.display()
            );
            Ok(staged.join(output))
        }
        Err(error) => Err(format!(
            "publishing {} as {}: {error}; {} has no {output}, so it is not a build this cache published",
            staged.display(),
            cache.display(),
            cache.display()
        )),
    }
}
