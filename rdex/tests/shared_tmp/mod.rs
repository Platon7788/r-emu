//! What two test processes, or two tests of one, may share under the
//! target's temp directory (task FLAKE-ROOT): a build cache published whole,
//! and run directories of one process each.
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
/// What Windows does to the rename, measured on this host (task
/// FLAKE-ROOT-2): it moves the directory whole when nothing is at `cache` or
/// an empty directory is; it refuses with os error 145 when a non-empty
/// directory is there, so a published build is never replaced; and it
/// refuses with os error 5 while any handle is open on a file inside
/// `staged` (`mspdbsrv`, an antivirus scan), whatever its sharing mode.
///
/// So every builder ends with a whole build:
/// - the rename succeeds: the cache is this build;
/// - it fails and the cache holds `output`: another builder published
///   first, and this one uses that build and removes its own;
/// - it fails and the cache holds no `output`: either nothing is published
///   yet and the rename was refused (the next builder tries again), or a
///   directory is there that no publish made (only a whole directory is
///   ever renamed in). This builder uses its own build where it is, and
///   says so. Nothing here removes a `cache` directory: removing one could
///   remove another builder's publish made a moment later.
///
/// `staged` without `output` is an error and is not published.
pub fn publish(staged: &Path, cache: &Path, output: &str) -> Result<PathBuf, String> {
    let own = staged.join(output);
    if !own.is_file() {
        let _ = std::fs::remove_dir_all(staged);
        return Err(format!(
            "{} holds no {output}, so it is not a build to publish",
            staged.display()
        ));
    }
    let built = cache.join(output);
    match std::fs::rename(staged, cache) {
        Ok(()) => Ok(built),
        Err(_) if built.is_file() => {
            let _ = std::fs::remove_dir_all(staged);
            Ok(built)
        }
        Err(error) => {
            let why = if cache.exists() {
                format!(
                    "{} is there without {output}, which no publish leaves; remove it",
                    cache.display()
                )
            } else {
                "nothing is published yet".to_string()
            };
            eprintln!(
                "shared_tmp: could not publish {} as {} ({error}; {why}); using the build where it is",
                staged.display(),
                cache.display()
            );
            Ok(own)
        }
    }
}

/// `CARGO_TARGET_TMPDIR/<prefix><pid>/`, created: a run directory no other
/// process uses (task FLAKE-ROOT).
///
/// A fixed run directory, removed and re-created by every process of a
/// binary, let two processes at once — two `cargo test` runs in one
/// worktree — remove each other's files: `peb_teb_host_oracle`'s legs, run
/// by two processes of the old binary at once, were red in 8 of 8 pairs.
/// Directories of this prefix more than an hour old are removed on the way
/// in (a file another run still holds simply refuses to go), which bounds
/// how long a run's dumps outlive it, as `dump_fixture::dump_directory`
/// does for the dump oracles.
pub fn process_directory(prefix: &str) -> PathBuf {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    if let Ok(entries) = std::fs::read_dir(&root) {
        let hour_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if !name.starts_with(prefix) {
                continue;
            }
            let stale = entry
                .metadata()
                .and_then(|meta| meta.modified())
                .is_ok_and(|modified| modified < hour_ago);
            if stale {
                let _ = std::fs::remove_dir_all(entry.path());
            }
        }
    }
    let dir = root.join(format!("{prefix}{}", std::process::id()));
    std::fs::create_dir_all(&dir)
        .unwrap_or_else(|e| panic!("creating the run directory {}: {e}", dir.display()));
    dir
}

/// `publish` against what Windows does to a directory rename (task
/// FLAKE-ROOT-2, measured): a handle open on a file inside the staged
/// directory refuses the rename (error 5, even with `FILE_SHARE_DELETE`); an
/// empty directory at the destination is replaced; a non-empty one refuses
/// it (error 145). Each case is answered with a whole build, never a
/// missing file or an error that every later builder would meet too.
#[cfg(windows)]
#[test]
fn publish_answers_a_held_handle_and_a_stale_destination_with_a_whole_build() {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("shared-tmp-publish-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let staged_with = |cache: &Path| {
        let staged = staging(cache).unwrap();
        std::fs::write(staged.join("out.bin"), b"built").unwrap();
        staged
    };

    // A handle open inside, nothing published: this builder's own build.
    let cache = root.join("held");
    let staged = staged_with(&cache);
    let handle = std::fs::File::open(staged.join("out.bin")).unwrap();
    let built = publish(&staged, &cache, "out.bin").unwrap();
    assert_eq!(built, staged.join("out.bin"));
    assert!(!cache.exists());
    drop(handle);

    // A handle open inside, another builder published first: its build.
    let cache = root.join("held-lost");
    let winner = staged_with(&cache);
    publish(&winner, &cache, "out.bin").unwrap();
    let staged = staged_with(&cache);
    let handle = std::fs::File::open(staged.join("out.bin")).unwrap();
    assert_eq!(
        publish(&staged, &cache, "out.bin").unwrap(),
        cache.join("out.bin")
    );
    drop(handle);

    // An empty directory at the destination is replaced.
    let cache = root.join("stale-empty");
    std::fs::create_dir_all(&cache).unwrap();
    let staged = staged_with(&cache);
    assert_eq!(
        publish(&staged, &cache, "out.bin").unwrap(),
        cache.join("out.bin")
    );
    assert!(!staged.exists());

    // A non-empty directory without the output is not used and not
    // removed; every builder uses its own build where it is, so the key is
    // never stuck on an error (task FLAKE-ROOT-2).
    let cache = root.join("stale-partial");
    std::fs::create_dir_all(&cache).unwrap();
    std::fs::write(cache.join("other"), b"").unwrap();
    for _ in 0..2 {
        let staged = staged_with(&cache);
        assert_eq!(
            publish(&staged, &cache, "out.bin").unwrap(),
            staged.join("out.bin")
        );
        assert!(cache.join("other").is_file());
    }

    // A staged directory without the output is never answered with.
    let cache = root.join("unbuilt");
    let staged = staging(&cache).unwrap();
    let refused = publish(&staged, &cache, "out.bin").unwrap_err();
    assert!(refused.contains("out.bin"), "{refused}");

    let _ = std::fs::remove_dir_all(&root);
}
