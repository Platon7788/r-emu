//! The function map's fingerprint per image — task FACADE2's cross-revision
//! evidence, kept runnable.
//!
//! After FACADE2, `FunctionMap::of` is a wrapper over `FunctionMap::of_parsed`,
//! so no in-tree test can compare the map with the builder before it (the
//! same limit task R1 met with the seed readers, `old_doors_digest.rs`). This
//! one prints, per image, the map's [`rdex::FunctionMapFingerprint`] — a
//! SHA-256 over every fact the map holds (R7) — with its function and
//! candidate counts, using **only `FunctionMap::of` and `fingerprint`**,
//! which exist since task R7, so the same file compiles at any revision since
//! then. It is `#[ignore]`d: it compares nothing by itself, and a checked-in
//! digest would go stale at the next Windows update.
//!
//! # The images
//!
//! `parsed_image_corpus` (26 shipped images: System32's kernelbase, ntdll,
//! shell32 and mshtml among them, and one PE32), then every `.dll`, `.exe` and
//! `.sys` file under each directory `FUNCTION_MAP_DIGEST_DIRS` names
//! (`;`-separated, walked recursively, sorted), each loaded with
//! `PeImage::load` — a file the loader refuses is a line saying so, not a
//! failure.
//!
//! # How to compare two revisions
//!
//! 1. Check the base out apart, e.g. `git worktree add --detach D:\base <rev>`.
//! 2. Copy this file, `rdex/tests/parsed_image_corpus/` and
//!    `rdex/tests/host_files/` (std only, task HOSTREAD) into it.
//! 3. In each tree, with a **separate target directory** per revision:
//!    `FUNCTION_MAP_DIGEST_OUT=<file> FUNCTION_MAP_DIGEST_DIRS=<dirs> cargo test --release -p rdex --test function_map_digest -- --ignored`
//! 4. `diff` the two files: an identical line is an equal map (`==` is the
//!    fingerprint, then every fact).

mod host_files;
mod parsed_image_corpus;

use std::path::{Path, PathBuf};

use parsed_image_corpus::CORPUS;
use rdex::function_map::FunctionMap;
use rdex::pe_image::PeImage;

/// Every PE-looking file under `dir`, recursively.
fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk(&path, out);
        } else if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "dll" | "exe" | "sys"))
        {
            out.push(path);
        }
    }
}

#[test]
#[ignore = "cross-revision evidence, run by hand: see the module doc"]
fn digest_of_the_function_map() {
    let mut paths: Vec<PathBuf> = CORPUS.iter().map(PathBuf::from).collect();
    if let Ok(dirs) = std::env::var("FUNCTION_MAP_DIGEST_DIRS") {
        for dir in dirs.split(';').filter(|d| !d.is_empty()) {
            let mut found = Vec::new();
            walk(Path::new(dir), &mut found);
            found.sort();
            paths.extend(found);
        }
    }
    let mut out = String::new();
    for path in &paths {
        let line = match host_files::read(path) {
            Err(failure) => format!("not read: {failure}\n"),
            Ok(file) => match PeImage::load(&file) {
                Err(error) => format!("{} not loaded: {error:#}\n", path.display()),
                Ok(image) => {
                    let map = FunctionMap::of(&image, None);
                    format!(
                        "{} map {} functions {} candidates {}\n",
                        path.display(),
                        map.fingerprint(),
                        map.functions().len(),
                        map.candidates().len()
                    )
                }
            },
        };
        eprint!("{line}");
        out.push_str(&line);
    }
    if let Ok(target) = std::env::var("FUNCTION_MAP_DIGEST_OUT") {
        std::fs::write(&target, out).unwrap_or_else(|error| panic!("{target}: {error}"));
    }
}
