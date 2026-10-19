//! The tree digest: which files the gate's result is a claim about, and
//! whether they moved while it ran.

use std::path::{Path, PathBuf};

/// The crate directories whose files the gate's result is a claim about.
///
/// Kept as data rather than discovered, so a new crate is a deliberate line in
/// this list and not a silent widening of what the digest below covers.
pub(crate) const DIGESTED_ROOTS: &[&str] = &[
    "remu64",
    "rdex",
    "remu64-tui",
    "remu64-protocol",
    "remu64-coverage",
    "xtask",
    // The vendored crates, both workspace members, both carrying the bound
    // on what a hostile name costs (task FUZZ fix round 1, review M4).
    "vendor",
];

/// Which extensions under [`DIGESTED_ROOTS`] decide a step's result.
///
/// `rs` alone was the whole list until this was widened, and that was
/// measurably less than the tree the result is about.
/// `remu64/tests/isa_surface.expected` — the generated authority that
/// `differential/census.rs`, `alignment_rule.rs`, `shape_equivalence.rs`,
/// `isa_surface.rs` and `cpuid_honesty_test.rs` all read with
/// `std::fs::read_to_string` **at run time**, never `include_str!` — could be
/// rewritten between the two digests and the gate still printed
/// "unchanged across the run". The result of step 5 depended on bytes the
/// digest did not see, which is the same defect as not digesting at all, with a
/// reassuring line on top of it.
///
/// An allowlist rather than "everything that is not `target/`": a new kind of
/// input under a crate directory should be a deliberate line here, where a
/// denylist would make the digest depend on whatever an editor, a profiler or a
/// crashed test left lying about. Every entry is something a step reads —
/// `expected` (the ISA surface), `recorded` (`mutants.recorded`,
/// `perf.recorded`), `list` (the coverage samples), `toml` and `lock` (which
/// dependency versions were built), `rev` (the `api` step's baseline).
///
/// `md` is deliberately absent. Prose under a crate directory changes no step's
/// result, and digesting it would turn an edit in a neighbouring window into
/// "the tree changed while the gate ran" — a false alarm on an instrument whose
/// whole value is that its alarms are true.
const DIGESTED_EXTENSIONS: &[&str] = &[
    "rs", "toml", "lock", "expected", "recorded", "list",
    // `rdex/semver-baseline.rev` (wave 6): the commit the `api` step compares
    // against, read at run time. A baseline rewritten mid-run is a step
    // whose result is about a different comparison than the one printed.
    "rev",
    // `rdex/tests/clr_fixture/src/*.cs` (wave 6 task 12): the managed
    // fixture and the host-reader helper, compiled at test time — the
    // fixture's source is the first reference of `clr_metadata_test.rs`, so
    // a source rewritten mid-run is a result about a different fixture.
    // (The C/C++ fixtures' `.c`/`.cpp` are the same kind of input and are not
    // digested yet; named in task 12's report as an open question.)
    "cs",
    // The fuzz targets' committed inputs (task FUZZ): the seeds under
    // `rdex/tests/fuzz_seeds/` and the findings under `rdex/tests/fuzz_regressions/`
    // — a `clr_metadata` metadata root (`.root`) or a `pointer_tables` input
    // (`.bin`) — which `tests/fuzz_regressions.rs` and the host oracle's
    // batch leg read at run time. A regression rewritten mid-run is a gate
    // result about a different finding.
    "root", "bin",
    // `vendor/undname/tests/llvm/*.test`, LLVM's own tests, which
    // `tests/llvm.rs` includes (task DEMANGLE-UNDNAME), and
    // `vendor/cpp_demangle/rdex.patch`, which xtask's vendor test holds the
    // crate's source to (task FUZZ fix round 1).
    "test", "patch",
    // The vendored crates' real-name corpora, which
    // `tests/upstream_equivalence.rs` includes (task FUZZ fix round 1), and
    // the dbghelp oracle's sample (`rdex/tests/demangle_oracle/sample.names`).
    "names",
    // `rdex/tests/demangle_oracle/known.tsv`: the named entry for every
    // sample name that disagrees with dbghelp (task DEMANGLE-UNDNAME).
    "tsv",
    // `rdex/tests/class_witness/site_types.csv`: the call sites' static
    // types, which `tests/class_witness_replay.rs` reads at run time (task
    // CLASS-EVAL). The witness binaries are `bin`, their truth and the
    // manifest `tsv`, the pinned figures `expected`, all above.
    "csv",
];

/// The inputs that decide the result and sit **outside** [`DIGESTED_ROOTS`], as
/// exact workspace-relative paths.
///
/// A second list rather than a seventh root, because the workspace root holds
/// the whole tree: rooting the walk there would drag in `docs/`, `.git/` and
/// everything a developer parks beside them, and no extension allowlist reaches
/// `.githooks/pre-push` — which has no extension at all — without also reaching
/// whatever else lands next to it. Exact paths instead, so the set is auditable
/// by reading this list.
///
/// * `Cargo.toml`, `Cargo.lock` — which dependency versions were built.
/// * `rust-toolchain.toml` — which compiler produced the result.
/// * `.cargo/config.toml` — under which flags, and the alias this task is run by.
/// * `.githooks/pre-push` — what the hook that runs this gate actually runs.
///
/// A path that is not there is skipped rather than an error: a checkout without
/// the hooks directory is a real thing, and its absence is already visible in
/// the file count printed beside the digest.
const DIGESTED_FILES: &[&str] = &[
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    ".cargo/config.toml",
    ".githooks/pre-push",
];

/// Directories whose **every** file decides a result, by exact
/// workspace-relative path: a directory rule, so a fixture of a kind no
/// extension above names is digested without widening the extension list
/// for the whole tree.
///
/// * `xtask/src/corpus/fixtures` — the cdb text and the witness truth
///   excerpt the corpus tests include (task DUMP-CORPUS fix round 1, I7).
const DIGESTED_DIRS: &[&str] = &["xtask/src/corpus/fixtures"];

/// FNV-1a's offset basis. Not cryptographic and not trying to be — the
/// adversary here is a concurrent edit, not a forger, and `xtask` is
/// dependency-free by design.
pub(crate) const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;

pub(crate) fn fnv1a(mut hash: u64, bytes: &[u8]) -> u64 {
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x1000_0000_01b3);
    }
    hash
}

/// One digest of the tree, with enough kept beside it to say what moved.
#[derive(Clone, Debug)]
pub(crate) struct Tree {
    /// FNV-1a over every digested path and its bytes, in sorted order.
    pub(crate) hash: u64,
    /// How many of those files were `.rs`.
    rs: usize,
    /// How many were not: the generated authorities, the manifests, the lock
    /// files, the coverage samples, the toolchain pin, the hook.
    data: usize,
    /// Every digested file, workspace-relative and `/`-separated, with its own
    /// hash. Kept so that "the tree changed" can name a file rather than only
    /// assert the fact. Sorted by path.
    files: Vec<(String, u64)>,
}

impl Tree {
    /// What the pass line and [`tree_attribution`] claim to have covered.
    ///
    /// Both halves rather than one total, because a single number would hide
    /// exactly what this count exists to make visible: the line used to say
    /// `293 .rs files` while digesting precisely the `.rs` files, which was
    /// true, and was also the whole defect. A count that matches the set is the
    /// only kind worth printing.
    pub(crate) fn counted(&self) -> String {
        format!("{} .rs + {} data files", self.rs, self.data)
    }

    /// Whether this is the same tree as `other`.
    ///
    /// The counts are redundant against the hash and are compared anyway: a
    /// walk that silently digested fewer files would otherwise be a hash
    /// mismatch with no hint of which kind of mismatch it was.
    pub(crate) fn same_as(&self, other: &Tree) -> bool {
        self.hash == other.hash && self.rs == other.rs && self.data == other.data
    }

    /// Which files differ between two digests, named.
    ///
    /// "The tree changed across the run" *without a file* is the same defect
    /// one level up: it tells a developer to re-run without telling them what
    /// to settle first, and two waves have already had to reimplement the
    /// digest by hand to find out. Capped, because a `git checkout` mid-run
    /// moves hundreds of files and a message is not a listing.
    pub(crate) fn what_moved(&self, other: &Tree) -> String {
        const NAMED: usize = 6;
        let mut moved: Vec<String> = Vec::new();
        let (mut i, mut j) = (0usize, 0usize);
        loop {
            match (self.files.get(i), other.files.get(j)) {
                (None, None) => break,
                (Some((a, ha)), Some((b, hb))) if a == b => {
                    if ha != hb {
                        moved.push(format!("{a} changed"));
                    }
                    i += 1;
                    j += 1;
                }
                (Some((a, _)), Some((b, _))) if a < b => {
                    moved.push(format!("{a} vanished"));
                    i += 1;
                }
                (Some(_), Some((b, _))) => {
                    moved.push(format!("{b} appeared"));
                    j += 1;
                }
                (Some((a, _)), None) => {
                    moved.push(format!("{a} vanished"));
                    i += 1;
                }
                (None, Some((b, _))) => {
                    moved.push(format!("{b} appeared"));
                    j += 1;
                }
            }
        }
        if moved.is_empty() {
            return "no digested file differs, so the difference is in the walk \
                    itself — a directory appeared or vanished"
                .to_string();
        }
        let total = moved.len();
        if total > NAMED {
            moved.truncate(NAMED);
            format!("{} and {} more", moved.join(", "), total - NAMED)
        } else {
            moved.join(", ")
        }
    }
}

/// A content digest of every input under [`DIGESTED_ROOTS`] whose extension is
/// in [`DIGESTED_EXTENSIONS`], plus [`DIGESTED_FILES`] and every file of
/// [`DIGESTED_DIRS`].
///
/// Paths are fed to the hash in their **workspace-relative** spelling, so two
/// worktrees of the same commit digest the same and a digest quoted in one
/// place can be compared against one quoted in another.
pub(crate) fn tree_digest(workspace: &Path) -> Result<Tree, String> {
    let mut paths = Vec::new();
    for root in DIGESTED_ROOTS {
        collect_inputs(&workspace.join(root), &mut paths)?;
    }
    for rel in DIGESTED_DIRS {
        let dir = rel
            .split('/')
            .fold(workspace.to_path_buf(), |path, part| path.join(part));
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries {
                let path = entry
                    .map_err(|e| format!("could not walk {}: {e}", dir.display()))?
                    .path();
                if path.is_file() {
                    paths.push(path);
                }
            }
        }
    }
    for rel in DIGESTED_FILES {
        let path = rel
            .split('/')
            .fold(workspace.to_path_buf(), |path, part| path.join(part));
        if path.is_file() {
            paths.push(path);
        }
    }

    let mut named: Vec<(String, PathBuf)> = paths
        .into_iter()
        .map(|path| (workspace_relative(workspace, &path), path))
        .collect();
    named.sort();
    named.dedup();

    let mut hash = FNV_OFFSET;
    let mut files = Vec::with_capacity(named.len());
    let (mut rs, mut data) = (0usize, 0usize);
    for (rel, path) in &named {
        let bytes =
            std::fs::read(path).map_err(|e| format!("could not read {}: {e}", path.display()))?;
        hash = fnv1a(hash, rel.as_bytes());
        hash = fnv1a(hash, &bytes);
        if rel.ends_with(".rs") {
            rs += 1;
        } else {
            data += 1;
        }
        files.push((
            rel.clone(),
            fnv1a(fnv1a(FNV_OFFSET, rel.as_bytes()), &bytes),
        ));
    }
    Ok(Tree {
        hash,
        rs,
        data,
        files,
    })
}

/// A path under the workspace, spelled the same on every platform.
pub(crate) fn workspace_relative(workspace: &Path, path: &Path) -> String {
    path.strip_prefix(workspace)
        .unwrap_or(path)
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

pub(crate) fn collect_inputs(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        // A crate directory that is not there is a workspace layout change, and
        // the caller's file count is what makes that visible rather than this
        // silently digesting less.
        Err(_) => return Ok(()),
    };
    for entry in entries {
        let path = entry
            .map_err(|e| format!("could not walk {}: {e}", dir.display()))?
            .path();
        if path.is_dir() {
            // `target/` is build output, not the tree the result is about —
            // excluded **by directory name during the walk**, and it has to
            // stay that way now that `toml` and `lock` are digested: a
            // `Cargo.lock` under build output would otherwise enter the digest
            // and the gate would stop being able to tell a settled tree from a
            // busy one.
            if path.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            collect_inputs(&path, out)?;
        } else if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| DIGESTED_EXTENSIONS.contains(&e))
        {
            out.push(path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::workspace_root;

    /// The digest is only worth printing if it moves when the tree does — and
    /// only worth *trusting* if it moves on a content change that leaves the
    /// mtime alone, since that is the exact case cargo itself is blind to and
    /// the reason this digest exists at all.
    #[test]
    fn the_tree_digest_moves_when_a_byte_does_even_with_the_mtime_held() {
        let scratch = std::env::temp_dir().join(format!(
            "xtask-digest-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let crate_dir = scratch.join(DIGESTED_ROOTS[0]).join("src");
        std::fs::create_dir_all(&crate_dir).expect("scratch tree");
        let file = crate_dir.join("thing.rs");
        std::fs::write(&file, b"fn a() {}\n").expect("write");

        let first = tree_digest(&scratch).expect("digest");
        assert_eq!(first.rs, 1, "one .rs file under the first digested root");
        assert_eq!(first.data, 0, "and nothing else in this scratch tree");
        let again = tree_digest(&scratch).expect("digest");
        assert!(
            first.same_as(&again),
            "the digest must be stable over the same bytes"
        );

        // The mtime is deliberately not restored: what is being shown is that
        // the digest does not depend on it. Cargo's fingerprint would miss this
        // edit; the digest must not.
        std::fs::write(&file, b"fn a() { panic!() }\n").expect("rewrite");
        let changed = tree_digest(&scratch).expect("digest");
        assert!(
            !first.same_as(&changed),
            "a changed byte must change the digest, or the pass line is naming a tree it cannot tell apart"
        );
        assert_eq!(
            first.what_moved(&changed),
            "remu64/src/thing.rs changed",
            "and it must say which file, not only that one did"
        );

        // A file appearing is a different tree too, and the count is what says so.
        std::fs::write(crate_dir.join("other.rs"), b"\n").expect("write");
        let grown = tree_digest(&scratch).expect("digest");
        assert_eq!(grown.rs, 2);
        assert_eq!(changed.what_moved(&grown), "remu64/src/other.rs appeared");

        let _ = std::fs::remove_dir_all(&scratch);
    }

    /// The digest must cover the generated authorities, not only the Rust.
    ///
    /// This is the defect the digest was measured to have: five test files read
    /// `remu64/tests/isa_surface.expected` at run time with
    /// `std::fs::read_to_string`, so the result of the gate's test step depends
    /// on its bytes — and a rewrite of it left the digest at
    /// `3fc7e4e43e23e2fe (293 .rs)`, unmoved, while the pass line said
    /// "unchanged across the run". Every assertion below fails if
    /// [`DIGESTED_EXTENSIONS`] goes back to `&["rs"]`, which is how this test
    /// was shown red before the widening that makes it green.
    ///
    /// A scratch tree rather than the real one, because the assertion is about
    /// *what the walk keeps*, and a test that has to edit the repository to
    /// observe that is a test nobody can run twice.
    #[test]
    fn the_digest_covers_the_generated_authorities_and_not_only_rust() {
        let scratch = std::env::temp_dir().join(format!(
            "xtask-authorities-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let tests = scratch.join("remu64").join("tests");
        let benches = scratch.join("remu64").join("benches");
        let samples = scratch.join("remu64-coverage").join("samples");
        // Build output, which must stay outside the digest even though the
        // extensions below are now digested everywhere else.
        let build_output = scratch.join("remu64").join("target").join("debug");
        for dir in [&tests, &benches, &samples, &build_output] {
            std::fs::create_dir_all(dir).expect("scratch tree");
        }
        std::fs::create_dir_all(scratch.join(".cargo")).expect("scratch tree");
        std::fs::create_dir_all(scratch.join(".githooks")).expect("scratch tree");

        let expected = tests.join("isa_surface.expected");
        std::fs::write(&expected, b"CODE64 Nop_rm16 Executes\n").expect("write");
        std::fs::write(tests.join("mutants.recorded"), b"file cpu.rs\n").expect("write");
        std::fs::write(benches.join("perf.recorded"), b"decode_share 0.41\n").expect("write");
        std::fs::write(samples.join("deep64.list"), b"kernel32.dll\n").expect("write");
        std::fs::write(scratch.join("remu64").join("Cargo.toml"), b"[package]\n").expect("write");
        std::fs::write(tests.join("thing.rs"), b"fn a() {}\n").expect("write");
        for rel in DIGESTED_FILES {
            let path = rel
                .split('/')
                .fold(scratch.clone(), |path, part| path.join(part));
            std::fs::write(&path, b"original\n").expect("write");
        }
        // Same name, same extension, under `target/`.
        std::fs::write(build_output.join("Cargo.lock"), b"stale\n").expect("write");

        let first = tree_digest(&scratch).expect("digest");
        assert_eq!(first.rs, 1, "one .rs file");
        assert_eq!(
            first.data,
            5 + DIGESTED_FILES.len(),
            "the five data inputs under the roots plus every path outside them; \
             {} were digested: {:?}",
            first.data,
            first.files
        );
        assert!(
            !first.files.iter().any(|(rel, _)| rel.contains("target/")),
            "nothing under `target/` may enter the digest, or the gate is \
             comparing build output with build output: {:?}",
            first.files
        );

        // The one that started this. Rewritten in place; the digest must move.
        std::fs::write(&expected, b"CODE64 Nop_rm16 NoArm\n").expect("rewrite");
        let after = tree_digest(&scratch).expect("digest");
        assert!(
            !first.same_as(&after),
            "rewriting the generated authority five test files read at run time \
             must move the digest — this is D1, measured on the real tree and not \
             hypothetical"
        );
        assert_eq!(
            first.what_moved(&after),
            "remu64/tests/isa_surface.expected changed",
            "and the message must name it"
        );
        assert_eq!(
            (after.rs, after.data),
            (first.rs, first.data),
            "a rewrite is not a new file, so the counts must not move"
        );

        // Every remaining input, one at a time, so no entry of either list is
        // carried by its neighbours.
        let mut previous = after;
        for rel in [
            "remu64/tests/mutants.recorded",
            "remu64/benches/perf.recorded",
            "remu64-coverage/samples/deep64.list",
            "remu64/Cargo.toml",
        ]
        .iter()
        .copied()
        .chain(DIGESTED_FILES.iter().copied())
        {
            let path = rel
                .split('/')
                .fold(scratch.clone(), |path, part| path.join(part));
            std::fs::write(&path, b"moved\n").expect("rewrite");
            let now = tree_digest(&scratch).expect("digest");
            assert!(
                !previous.same_as(&now),
                "{rel} decides what the gate reports and must be inside the digest"
            );
            assert_eq!(
                previous.what_moved(&now),
                format!("{rel} changed"),
                "and the tree-changed message must name {rel}"
            );
            previous = now;
        }

        // Build output moving is not the tree moving.
        std::fs::write(build_output.join("Cargo.lock"), b"rebuilt\n").expect("rewrite");
        let unbothered = tree_digest(&scratch).expect("digest");
        assert!(
            previous.same_as(&unbothered),
            "a rebuild rewrites `target/`, and a digest that noticed would call \
             every gate run a changed tree"
        );

        // And the count the messages print is the count of what was digested.
        assert_eq!(
            unbothered.counted(),
            format!("{} .rs + {} data files", unbothered.rs, unbothered.data)
        );
        assert_eq!(
            unbothered.rs + unbothered.data,
            unbothered.files.len(),
            "the printed count must be the set, or the fix has moved the lie \
             rather than removed it"
        );

        let _ = std::fs::remove_dir_all(&scratch);
    }

    /// The vendored crates are part of what the gate's result is about
    /// (task FUZZ fix round 1, review M4): `vendor/undname`'s limits and
    /// `vendor/cpp_demangle`'s step budget are the only bound on what a
    /// hostile name costs, and each is a workspace member the suite builds
    /// and tests. A source file, the LLVM cases `tests/llvm.rs` includes, the
    /// fuzz findings `tests/bounds.rs` includes, the equivalence names and
    /// the committed `rdex.patch` each move the digest.
    #[test]
    fn the_vendored_crates_are_inside_the_digest() {
        let tree = tree_digest(&workspace_root()).expect("digesting the real workspace");
        for want in [
            "vendor/cpp_demangle/src/lib.rs",
            "vendor/cpp_demangle/src/ast.rs",
            "vendor/cpp_demangle/Cargo.toml",
            "vendor/undname/src/demangler.rs",
            "vendor/undname/tests/llvm/ms-basic.test",
            "vendor/undname/tests/hostile/crash-1254c3563826b4f10f15e5541ee8cf20cc777d88.bin",
            "vendor/undname/tests/equivalence.names",
            "vendor/undname/Cargo.toml",
            "rdex/tests/demangle_oracle/sample.names",
            "rdex/tests/demangle_oracle/known.tsv",
        ] {
            assert!(
                tree.files.iter().any(|(rel, _)| rel == want),
                "{want} is a vendored crate's input and is not in the digest"
            );
        }
        let scratch = std::env::temp_dir().join(format!(
            "xtask-vendor-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let src = scratch.join("vendor").join("some_crate").join("src");
        std::fs::create_dir_all(&src).expect("scratch tree");
        std::fs::write(src.join("lib.rs"), b"pub const BUDGET: u32 = 64;\n").expect("write");
        let patch = src.parent().expect("the crate").join("rdex.patch");
        std::fs::write(patch, b"--- a\n+++ b\n").expect("write");
        let first = tree_digest(&scratch).expect("digest");
        for (rel, bytes) in [
            (
                "vendor/some_crate/src/lib.rs",
                &b"pub const BUDGET: u32 = 0;\n"[..],
            ),
            ("vendor/some_crate/rdex.patch", &b"--- a\n+++ c\n"[..]),
        ] {
            let path = rel
                .split('/')
                .fold(scratch.clone(), |path, part| path.join(part));
            let before = tree_digest(&scratch).expect("digest");
            std::fs::write(&path, bytes).expect("rewrite");
            let after = tree_digest(&scratch).expect("digest");
            assert_eq!(
                before.what_moved(&after),
                format!("{rel} changed"),
                "a vendored crate rewritten mid-run must move the digest and be named"
            );
        }
        assert_eq!((first.rs, first.data), (1, 1));
        let _ = std::fs::remove_dir_all(&scratch);
    }

    /// The same claim against the tree this repository actually has.
    ///
    /// The scratch test proves the walk keeps these kinds of file; this one
    /// proves the real paths are real — that `remu64/tests/isa_surface.expected`
    /// is spelled the way [`DIGESTED_EXTENSIONS`] expects and
    /// `.githooks/pre-push` is where [`DIGESTED_FILES`] looks. A list of exact
    /// paths rots silently otherwise, and a rotted entry is skipped without a
    /// word by design.
    #[test]
    fn the_real_trees_inputs_are_all_inside_the_digest() {
        let tree = tree_digest(&workspace_root()).expect("digesting the real workspace");
        for want in [
            "remu64/tests/isa_surface.expected",
            "remu64/tests/mutants.recorded",
            "remu64/benches/perf.recorded",
            "remu64-coverage/samples/deep64.list",
            "remu64-coverage/samples/deep32.list",
            "remu64/Cargo.toml",
            "xtask/Cargo.toml",
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            ".cargo/config.toml",
            ".githooks/pre-push",
            // Task CLASS-EVAL: what `rdex/tests/class_witness_replay.rs`
            // reads at run time.
            "rdex/tests/class_witness/site_types.csv",
            "rdex/tests/class_witness/replay.expected",
            "rdex/tests/class_witness/manifest.tsv",
            "rdex/tests/class_witness/bin/witness-x86-nogr-o2.bin",
            // Task K3h: the pinned globals build the data floors replay,
            // and the transformations its stripped variants are made by.
            "rdex/tests/class_witness/bin/globals-x86-nogr-o2-md.bin",
            "rdex/tests/class_witness/strip.rs",
            // Task DUMP-CORPUS: the cdb text and the truth excerpt the
            // corpus tests include, and the committed matrix spec.
            "xtask/src/corpus/fixtures/cdb_heap_list.txt",
            "xtask/src/corpus/fixtures/cdb_heap_list_lmvm.txt",
            "xtask/src/corpus/fixtures/cdb_heap_walk.txt",
            "xtask/src/corpus/fixtures/truth_excerpt.json",
            "rdex/tests/dump_corpus/matrix.tsv",
            // Task R39: the pinned reopen outputs of the blind fixtures.
            "rdex/tests/reopen_identity.expected",
        ] {
            assert!(
                tree.files.iter().any(|(rel, _)| rel == want),
                "{want} decides what the gate reports and is not in the digest; \
                 digested {} files ({})",
                tree.files.len(),
                tree.counted()
            );
        }
        assert!(
            tree.rs > 0 && tree.data > 0,
            "both halves of {} must be non-empty on this tree",
            tree.counted()
        );
    }
}
