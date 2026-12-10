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
    // `remu64/tests/testfloat/extF80.witness`: Berkeley TestFloat's cases, which
    // `tests/x87_testfloat_test.rs` reads at run time (task x87 4.2).
    "witness",
    // `rdex/tests/conventions/*.dll`: the calling-convention witness corpus,
    // which `tests/calling_convention_corpus_test.rs` reads at run time
    // beside its `truth.tsv` (x86-parity B.10).
    "dll",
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
// R21 S6: native C and assembly sources are test inputs as well as Rust.
const DIGESTED_DIRS: &[&str] = &[
    "xtask/src/corpus/fixtures",
    "rdex/tests/probe_fixture",
    "remu64/tests/fixtures/rep32",
    "remu64/tests/fixtures/fixed_whp",
];

/// FNV-1a's offset basis. Not cryptographic and not trying to be — the
/// adversary here is a concurrent edit, not a forger, and `xtask` is
/// dependency-free by design.
pub(crate) const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;

/// FNV-1a-style, with a non-standard multiplier (`0x1000_0000_01b3`, where
/// FNV-64's prime is `0x100_0000_01b3`). It works as a change detector and
/// stays as it is: the `engine-digest:` line of `remu64/benches/perf.recorded`
/// (`bench.rs`) is computed with it.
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
    /// The FNV-1a-style hash ([`fnv1a`]) over every digested path and its
    /// content, length-prefixed, in sorted order.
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
    /// The digested files git does not track, sorted; `Err` with the reason
    /// when git could not answer (a tree that is not a git checkout of its
    /// own, as the scratch trees of the tests below are).
    untracked: Result<Vec<String>, String>,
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

    /// What the gate's pass line says the digest covered: [`Tree::counted`]
    /// and then [`Tree::untracked_clause`].
    pub(crate) fn pass_counted(&self) -> String {
        format!("{}{}", self.counted(), self.untracked_clause())
    }

    /// The digested files git does not track, or why git could not say.
    pub(crate) fn untracked_inputs(&self) -> Result<&[String], &str> {
        match &self.untracked {
            Ok(list) => Ok(list),
            Err(why) => Err(why),
        }
    }

    /// The pass line's clause on untracked inputs: empty when there are
    /// none, the files named (capped) when there are, and a note when git
    /// could not answer.
    pub(crate) fn untracked_clause(&self) -> String {
        const NAMED: usize = 6;
        match &self.untracked {
            Ok(list) if list.is_empty() => String::new(),
            Ok(list) => {
                let named = list
                    .iter()
                    .take(NAMED)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ");
                let more = if list.len() > NAMED {
                    format!(" and {} more", list.len() - NAMED)
                } else {
                    String::new()
                };
                format!(", {} untracked input(s): {named}{more}", list.len())
            }
            Err(why) => format!(", untracked inputs not checked ({why})"),
        }
    }
}

/// A content digest of every input under [`DIGESTED_ROOTS`] whose extension is
/// in [`DIGESTED_EXTENSIONS`], plus [`DIGESTED_FILES`] and every file of
/// [`DIGESTED_DIRS`].
///
/// Paths are fed to the hash in their **workspace-relative** spelling, and
/// contents with every CRLF read as LF except the [`BINARY_EXTENSIONS`],
/// which are hashed raw (task TREE-DIGEST-WORKTREE: a `core.autocrlf`
/// checkout and a linked worktree of one commit used to digest apart). Each
/// path and each content is length-prefixed ([`file_hash`]). So two
/// checkouts of the same commit digest the same, whatever their location or
/// line endings, and a digest quoted in one place can be compared against
/// one quoted in another.
///
/// The digest is therefore of git's view of the content, not of the bytes
/// on disk: **a change of line endings alone is not a change**, and a
/// mid-run edit that only turns a file's LF into CRLF is not detected (fix
/// round 1, m1). That is acceptable because nothing the gate runs reads a
/// digested text file byte for byte: rustc normalises CRLF in source, the
/// data files (`isa_surface.expected`, the `.recorded` files) are read with
/// `read_to_string` and then `lines()`, and `bench::engine_digest` hashes
/// `lines()`. A reader that compares a text input's raw bytes would make
/// this blind spot real, and would need its extension in
/// [`BINARY_EXTENSIONS`].
///
/// The set is walked from the filesystem, so a digested file git does not
/// track is still digested (cargo builds it); it is named in
/// [`Tree::untracked_inputs`], and the facts marker refuses to move over it.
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
        let content = if is_binary(rel) { bytes } else { lf(&bytes) };
        hash = file_hash(hash, rel, &content);
        if rel.ends_with(".rs") {
            rs += 1;
        } else {
            data += 1;
        }
        files.push((rel.clone(), file_hash(FNV_OFFSET, rel, &content)));
    }
    Ok(Tree {
        hash,
        rs,
        data,
        files,
        untracked: untracked_of(workspace, &named),
    })
}

/// The extensions whose files are hashed as their raw bytes.
///
/// Every other digested file is text, and is hashed with every CRLF read as
/// LF ([`lf`]), the rule `rdex`'s `PRODUCER_DIGEST` uses. The test
/// `the_digests_binary_rule_is_gits` holds this list to `git ls-files --eol`.
pub(crate) const BINARY_EXTENSIONS: &[&str] = &["bin", "root", "dll"];

/// Whether git normalises a file's line endings on commit, from its
/// `git ls-files --eol` index class (`i/…`) and attribute (`attr/…`): an
/// explicit `text`, or `text=auto` on content git detects as text and whose
/// index copy holds no CRLF (`i/crlf`, `i/mixed`: git's "CRLF already in
/// the index" rule keeps such a blob as it is; fix round 1, m2). What the
/// test `the_digests_binary_rule_is_gits` holds [`BINARY_EXTENSIONS`] to.
#[cfg(test)]
fn git_normalises(index: &str, attr: &str) -> bool {
    let explicit_text = attr == "text" || attr.starts_with("text ");
    let auto = attr.starts_with("text=auto");
    explicit_text || (auto && !matches!(index, "i/-text" | "i/crlf" | "i/mixed"))
}

/// Whether `rel` is hashed raw rather than with CRLF read as LF.
fn is_binary(rel: &str) -> bool {
    rel.rsplit_once('.')
        .is_some_and(|(_, ext)| BINARY_EXTENSIONS.contains(&ext))
}

/// `bytes` with every CRLF made LF: a copy of `lf` in
/// `rdex/build/producer_digest.rs`.
fn lf(bytes: &[u8]) -> Vec<u8> {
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

/// One file fed to the digest: its path's length, its path, its content's
/// length, its content. Lengths first, so where a path ends and its content
/// begins, and where one file ends and the next begins, is part of what is
/// hashed.
fn file_hash(hash: u64, rel: &str, content: &[u8]) -> u64 {
    let hash = fnv1a(hash, &(rel.len() as u64).to_le_bytes());
    let hash = fnv1a(hash, rel.as_bytes());
    let hash = fnv1a(hash, &(content.len() as u64).to_le_bytes());
    fnv1a(hash, content)
}

/// Which of `named` (workspace-relative paths) git does not track in the
/// checkout at `workspace`, sorted; `Err` when `workspace` is not the top
/// of a git checkout or git cannot be run.
fn untracked_of(workspace: &Path, named: &[(String, PathBuf)]) -> Result<Vec<String>, String> {
    let prefix = crate::util::git_in(workspace)
        .args(["rev-parse", "--show-prefix"])
        .output()
        .map_err(|e| format!("git could not be run: {e}"))?;
    if !prefix.status.success() {
        return Err("not a git checkout".to_string());
    }
    if !String::from_utf8_lossy(&prefix.stdout).trim().is_empty() {
        return Err("the workspace is not the top of its git checkout".to_string());
    }
    let listed = crate::util::git_in(workspace)
        .args(["ls-files", "-z", "--"])
        .args(DIGESTED_ROOTS)
        .args(DIGESTED_FILES)
        .output()
        .map_err(|e| format!("git could not be run: {e}"))?;
    if !listed.status.success() {
        return Err(format!(
            "git ls-files failed: {}",
            String::from_utf8_lossy(&listed.stderr).trim()
        ));
    }
    let stdout = String::from_utf8_lossy(&listed.stdout);
    let tracked: std::collections::BTreeSet<&str> =
        stdout.split('\0').filter(|p| !p.is_empty()).collect();
    Ok(named
        .iter()
        .map(|(rel, _)| rel)
        .filter(|rel| !tracked.contains(rel.as_str()))
        .cloned()
        .collect())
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
            // PT-EXTENT-MEMORY: full pointer-table output equivalence authority.
            "rdex/tests/pointer_tables_outputs.expected",
            // R21: the native known-truth reference and register harnesses.
            "rdex/tests/probe_fixture/probe_fns.c",
            "rdex/tests/probe_fixture/harness64.s",
            "rdex/tests/probe_fixture/harness32.s",
            "remu64/tests/fixtures/rep32/worker.c",
            "remu64/tests/fixtures/rep32/fixed.asm",
            "remu64/tests/fixtures/fixed_whp/worker.c",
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

    /// A scratch directory under TEMP, named per process and thread, removed
    /// on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Scratch {
            let path = std::env::temp_dir().join(format!(
                "{name}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("scratch tree");
            Scratch(path)
        }

        fn put(&self, rel: &str, bytes: &[u8]) {
            let path = rel
                .split('/')
                .fold(self.0.clone(), |path, part| path.join(part));
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("scratch tree");
            std::fs::write(&path, bytes).expect("write");
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Task TREE-DIGEST-WORKTREE: the same commit checked out twice, once
    /// with LF on disk and once with CRLF (a `core.autocrlf` checkout made
    /// before `.gitattributes` pinned LF), at paths of different length,
    /// digests alike. It did not: the main checkout and a linked worktree of
    /// one commit printed `35e409e002207b67` and `935072b3d66572a1`. A
    /// binary input is not normalised, so a byte of it still moves the
    /// digest even when that byte is a `\r` before a `\n`.
    #[test]
    fn two_checkouts_of_one_commit_digest_alike_whatever_their_line_endings() {
        let lf_tree = Scratch::new("xtask-eol-a");
        let crlf_tree = Scratch::new("xtask-eol-checkout-b");
        let text: [(&str, &[u8]); 3] = [
            ("remu64/src/a.rs", b"fn a() {}\nfn b() {}\n"),
            (
                "remu64/tests/x.expected",
                b"CODE64 Nop_rm16 Executes\nCODE32 Nop_rm16 Executes\n",
            ),
            ("Cargo.toml", b"[workspace]\nmembers = []\n"),
        ];
        let crlf = |bytes: &[u8]| -> Vec<u8> {
            bytes
                .iter()
                .flat_map(|&b| {
                    if b == b'\n' {
                        vec![b'\r', b'\n']
                    } else {
                        vec![b]
                    }
                })
                .collect()
        };
        for (rel, bytes) in text {
            lf_tree.put(rel, bytes);
            crlf_tree.put(rel, &crlf(bytes));
        }
        let binary = "rdex/tests/fuzz_seeds/t/s.bin";
        let binary_bytes = b"\x00MZ\r\n\x1a\r\n\xff";
        lf_tree.put(binary, binary_bytes);
        crlf_tree.put(binary, binary_bytes);

        let a = tree_digest(&lf_tree.0).expect("digest");
        let b = tree_digest(&crlf_tree.0).expect("digest");
        assert_eq!((a.rs, a.data), (1, 3), "{:?}", a.files);
        assert!(
            a.same_as(&b),
            "one commit checked out with LF and with CRLF must digest alike, but {:016x} against {:016x}; what moved: {}",
            a.hash,
            b.hash,
            a.what_moved(&b)
        );
        assert_eq!(a.files, b.files, "and so must every file's own hash");

        // The binary's CRLF made LF is a different binary.
        crlf_tree.put(binary, b"\x00MZ\n\x1a\n\xff");
        let moved = tree_digest(&crlf_tree.0).expect("digest");
        assert!(
            !b.same_as(&moved),
            "a binary input is hashed raw, so its `\\r\\n` made `\\n` must move the digest"
        );
        assert_eq!(b.what_moved(&moved), format!("{binary} changed"));
    }

    /// Every path and every content is fed with its length first, so where
    /// one ends and the next begins is part of what is hashed.
    #[test]
    fn a_path_and_its_content_are_length_prefixed() {
        assert_ne!(
            file_hash(FNV_OFFSET, "remu64/ab.rs", b"c"),
            file_hash(FNV_OFFSET, "remu64/a", b"b.rsc"),
            "a path and its content run together must not hash alike"
        );
        assert_ne!(
            file_hash(file_hash(FNV_OFFSET, "a.rs", b"x"), "b.rs", b"y"),
            file_hash(FNV_OFFSET, "a.rs", b"xb.rsy"),
            "two files must not hash as one file whose content is the second"
        );
        // Fix round 1, m3: one pair of inputs per prefix, each colliding
        // when only that prefix is gone, so removing either one is red.
        let le = |n: usize| (n as u64).to_le_bytes().to_vec();
        let (r1, c1, r2, c2) = ("a.rs", &b"x"[..], "b.rs", &b"y"[..]);
        let two = file_hash(file_hash(FNV_OFFSET, r1, c1), r2, c2);
        // Without the path's length: one file whose path swallows the first
        // file's content length, content and the second path.
        let mut path = r1.as_bytes().to_vec();
        path.extend(le(c1.len()));
        path.extend(c1);
        path.extend(r2.as_bytes());
        let path = String::from_utf8(path).expect("ASCII and small lengths are UTF-8");
        assert_ne!(
            two,
            file_hash(FNV_OFFSET, &path, c2),
            "without the path-length prefix these collide"
        );
        // Without the content's length: one file whose content swallows the
        // second file's path length, path and content.
        let mut content = c1.to_vec();
        content.extend(le(r2.len()));
        content.extend(r2.as_bytes());
        content.extend(c2);
        assert_ne!(
            two,
            file_hash(FNV_OFFSET, r1, &content),
            "without the content-length prefix these collide"
        );
    }

    /// Fix round 1, m2: git's rule, modelled as git applies it. Under
    /// `text=auto`, a blob already holding CRLF in the index is left as it
    /// is (the "CRLF already in index" rule), so git does not normalise it.
    #[test]
    fn the_model_of_gits_normalisation_keeps_a_crlf_blob_under_text_auto() {
        assert!(git_normalises("i/lf", "text eol=lf"));
        assert!(git_normalises("i/-text", "text eol=lf"));
        assert!(git_normalises("i/crlf", "text eol=lf"));
        assert!(git_normalises("i/lf", "text=auto eol=lf"));
        assert!(!git_normalises("i/-text", "text=auto eol=lf"));
        assert!(!git_normalises("i/crlf", "text=auto eol=lf"));
        assert!(!git_normalises("i/mixed", "text=auto eol=lf"));
        assert!(!git_normalises("i/lf", "-text"));
        assert!(!git_normalises("i/lf", ""));
    }

    /// The digest's binary rule is git's. For every digested file whose
    /// content has a line ending at all (`git ls-files --eol` `i/` not
    /// `none`), git normalises it on commit exactly when the digest does:
    /// `attr/text` (set explicitly), or `attr/text=auto` with content git
    /// detects as text. A new binary fixture kind, or a text file named
    /// `.bin`, is then red here rather than silently hashed the wrong way.
    #[test]
    fn the_digests_binary_rule_is_gits() {
        let workspace = workspace_root();
        let tree = tree_digest(&workspace).expect("digesting the real workspace");
        let output = crate::util::git_in(&workspace)
            .args(["ls-files", "--eol", "-z", "--"])
            .args(DIGESTED_ROOTS)
            .args(DIGESTED_FILES)
            .output()
            .expect("git runs");
        assert!(output.status.success(), "git ls-files --eol failed");
        let listing = String::from_utf8_lossy(&output.stdout);
        let mut classes = std::collections::BTreeMap::new();
        for record in listing.split('\0').filter(|r| !r.is_empty()) {
            let (fields, path) = record.split_once('\t').expect("<classes>\\t<path>");
            classes.insert(path.to_string(), fields.to_string());
        }
        let mut checked = (0usize, 0usize);
        let mut wrong = Vec::new();
        for (rel, _) in &tree.files {
            let Some(fields) = classes.get(rel) else {
                continue; // untracked: named by `untracked_inputs`, not here
            };
            let index = fields.split_whitespace().next().unwrap_or("");
            if index == "i/none" {
                continue; // no line ending: either rule hashes it alike
            }
            let attr = fields
                .split_once("attr/")
                .map(|(_, attr)| attr.trim())
                .unwrap_or("");
            let git_normalises = git_normalises(index, attr);
            let binary = is_binary(rel);
            if binary {
                checked.1 += 1;
            } else {
                checked.0 += 1;
            }
            if git_normalises == binary {
                wrong.push(format!("{rel} ({fields})"));
            }
        }
        let shown = &wrong[..wrong.len().min(8)];
        assert!(
            wrong.is_empty(),
            "the digest's binary rule ({BINARY_EXTENSIONS:?}) disagrees with git on {} file(s), first: {shown:?}",
            wrong.len()
        );
        assert!(
            checked.0 > 0 && checked.1 > 0,
            "both rules must have been exercised: {checked:?}"
        );
    }

    /// A digested file git does not track is named, so a published green
    /// run cannot be about an input that is not in the commit.
    #[test]
    fn an_untracked_input_under_a_root_is_named() {
        let tree = Scratch::new("xtask-untracked");
        let git = |args: &[&str]| {
            let output = crate::util::git_in(&tree.0)
                .args(args)
                .output()
                .expect("git runs");
            assert!(
                output.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        };
        git(&["init", "-q"]);
        tree.put("remu64/src/tracked.rs", b"fn a() {}\n");
        git(&["add", "remu64/src/tracked.rs"]);
        tree.put("remu64/src/untracked.rs", b"fn b() {}\n");
        let digest = tree_digest(&tree.0).expect("digest");
        assert_eq!(
            digest.untracked_inputs(),
            Ok(&["remu64/src/untracked.rs".to_string()][..])
        );
        assert_eq!(
            digest.untracked_clause(),
            ", 1 untracked input(s): remu64/src/untracked.rs"
        );

        // Fix round 1, m5: the clause reaches the gate's pass line.
        let marker = crate::facts::MarkerOutcome {
            line: String::new(),
            brief: "facts marker not moved".to_string(),
        };
        let pass = crate::gate::gate_pass_line(
            6,
            1.0,
            digest.hash,
            &digest.pass_counted(),
            "r",
            "l",
            &marker,
        );
        assert!(
            pass.contains(
                ", 1 untracked input(s): remu64/src/untracked.rs, unchanged across the run)"
            ),
            "{pass}"
        );

        // A tree nested inside another checkout is not a checkout of its
        // own: git's answer there would be about the outer one (fix round 1,
        // probe P3).
        let nested = tree.0.join("nested");
        std::fs::create_dir_all(nested.join("remu64").join("src")).expect("nested tree");
        std::fs::write(
            nested.join("remu64").join("src").join("a.rs"),
            b"fn a() {}\n",
        )
        .expect("write");
        let inner = tree_digest(&nested).expect("digest");
        assert_eq!(
            inner.untracked_inputs(),
            Err("the workspace is not the top of its git checkout")
        );

        // Outside a git checkout of its own, git cannot answer: a note, not
        // a failure, and no file is claimed untracked.
        let bare = Scratch::new("xtask-untracked-nogit");
        bare.put("remu64/src/a.rs", b"fn a() {}\n");
        let digest = tree_digest(&bare.0).expect("digest");
        assert!(digest.untracked_inputs().is_err(), "{:?}", digest.untracked);
        assert!(
            digest
                .untracked_clause()
                .starts_with(", untracked inputs not checked ("),
            "{}",
            digest.untracked_clause()
        );
    }
}
