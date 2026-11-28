//! The `api` step: `cargo semver-checks` against the baseline commit, and the
//! facts record and marker that step and a green gate on `main` keep.

use crate::gate::preflight::published_ref_present;
use crate::gate::steps::Step;
use crate::util::{abnormal_exit_detail, git_in, run_command_tee};
use std::path::Path;
use std::process::Command;

/// The crates the `api` step holds to the baseline: the two VectRE
/// consumes (`docs/VECTRE-HANDOFF.md` §1 names `rdex`'s readers and
/// `remu64::{Engine, Register, Permission, EngineMode, Flags}` and
/// `remu64::memory::*`). `remu64-protocol` and `remu64-tui` have no
/// consumer contract; `xtask` and `remu64-coverage` are `publish = false`
/// tools.
const API_PACKAGES: &[&str] = &["rdex", "remu64"];

/// Where the `api` step's baseline commit is written: one hash, one line.
///
/// Moved forward by the commit that breaks the API (to its parent, since a
/// commit cannot name itself), and by the next commit after it to that
/// commit — the step compares against whichever it holds, and says which.
const SEMVER_BASELINE_FILE: &str = "rdex/semver-baseline.rev";

/// How much of the baseline hash is handed to `--baseline-rev`.
///
/// `cargo-semver-checks` names its baseline build directory after the rev
/// it was given — `target/semver-checks/git-<rev>/local-rdex-0_1_0-x86_64_
/// pc_windows_msvc-<hash>/target/debug/build/<crate>-<hash>/…` — and with
/// the full forty characters that path put `link.exe` past `MAX_PATH` on a
/// build script (LNK1104, measured 2026-09-19 under a 50-character
/// workspace path). Twelve hex digits are unambiguous in a repository this
/// size and thirty characters shorter.
const SEMVER_BASELINE_ABBREV: usize = 12;

/// The baseline hash [`SEMVER_BASELINE_FILE`] holds, validated as a hash
/// and abbreviated to [`SEMVER_BASELINE_ABBREV`] digits for the command
/// line.
fn read_semver_baseline(workspace: &Path) -> Result<String, String> {
    let path = workspace.join(SEMVER_BASELINE_FILE);
    let text = std::fs::read_to_string(&path)
        .map_err(|error| format!("could not read {SEMVER_BASELINE_FILE}: {error}"))?;
    parse_semver_baseline(&text)
}

/// The first non-comment line of the baseline file, abbreviated for the
/// command line; see [`parse_semver_baseline_full`].
fn parse_semver_baseline(text: &str) -> Result<String, String> {
    let hash = parse_semver_baseline_full(text)?;
    Ok(hash[..SEMVER_BASELINE_ABBREV].to_string())
}

/// The first non-comment line of the baseline file, which must be a full
/// 40-digit commit hash (R11 fix round 2: `rdex/facts.recorded` records it
/// per block and compares by equality, so the two files name a commit one
/// way).
fn parse_semver_baseline_full(text: &str) -> Result<String, String> {
    let hash = text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))
        .ok_or_else(|| format!("{SEMVER_BASELINE_FILE} names no commit"))?;
    if hash.len() != 40 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "{SEMVER_BASELINE_FILE} holds `{hash}`, which is not a full 40-digit git commit hash"
        ));
    }
    Ok(hash.to_string())
}

/// How the baseline file moved since the baseline commit: the fact the
/// `api` step's rule turns on when the tool reports a break.
#[derive(Clone, Debug, PartialEq, Eq)]
enum BaselineMoved {
    /// No commit in `<baseline>..HEAD` touched the file, and the working
    /// tree matches `HEAD`.
    No,
    /// The file differs from `HEAD`: an uncommitted move, which no commit
    /// message can vouch for. Red — the gate judges commits.
    InWorkingTree,
    /// The commits in `<baseline>..HEAD` that touched the file, oldest
    /// first, each with whether its message carries a `breaking:` line.
    /// A break is declared when every one of them does.
    Committed(Vec<BaselineMove>),
}

/// One commit that moved the baseline file.
#[derive(Clone, Debug, PartialEq, Eq)]
struct BaselineMove {
    /// The full hash; [`BaselineMove::short`] is what messages print.
    commit: String,
    /// Its message carries a line starting `breaking:`.
    declared: bool,
    /// The hash the file names is the one its parent named: the commit
    /// edited the file (a comment, whitespace) without moving it. R11 fix
    /// round 2: such an edit is refused, `breaking:` line or not.
    keeps_hash: bool,
}

impl BaselineMove {
    fn short(&self) -> &str {
        &self.commit[..self.commit.len().min(SEMVER_BASELINE_ABBREV)]
    }
}

/// Ask git how the baseline file moved since `baseline`.
///
/// `git log <baseline>..HEAD -- <file>` rather than `HEAD~1..HEAD`: the
/// commit *after* a declared break is otherwise red with "did not move"
/// unless its author knows to advance the baseline, and the range is the
/// question actually being asked — "is every move since the baseline a
/// declaration?".
fn baseline_moved(workspace: &Path, baseline: &str) -> Result<BaselineMoved, String> {
    let git = |args: &[&str]| {
        git_in(workspace)
            .args(args)
            .output()
            .map_err(|error| format!("git could not be run: {error}"))
    };
    let dirty = !git(&["diff", "--quiet", "HEAD", "--", SEMVER_BASELINE_FILE])?
        .status
        .success();
    if dirty {
        return Ok(BaselineMoved::InWorkingTree);
    }
    let range = format!("{baseline}..HEAD");
    // `--diff-filter=M`: the commit that *created* the file is not a move
    // (the baseline it wrote is the one being compared against), and
    // without the filter it would be judged as one the first time a break
    // lands after it.
    let output = git(&[
        "log",
        "--reverse",
        "--diff-filter=M",
        "--format=%H%x00%B%x01",
        &range,
        "--",
        SEMVER_BASELINE_FILE,
    ])?;
    if !output.status.success() {
        return Err(format!(
            "git log {range} -- {SEMVER_BASELINE_FILE} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let mut moved = parse_baseline_moves(&String::from_utf8_lossy(&output.stdout));
    if let BaselineMoved::Committed(moves) = &mut moved {
        // The hash each mover names against its parent's. `--diff-filter=M`
        // means the parent has the file. A side that does not parse is not
        // "the same hash": that is a different refusal, made where the file
        // is read.
        let hash_at = |spec: String| -> Result<Option<String>, String> {
            let shown = git(&["show", &spec])?;
            Ok(shown
                .status
                .success()
                .then(|| parse_semver_baseline_full(&String::from_utf8_lossy(&shown.stdout)).ok())
                .flatten())
        };
        for mv in moves.iter_mut() {
            let after = hash_at(format!("{}:{SEMVER_BASELINE_FILE}", mv.commit))?;
            let before = hash_at(format!("{}^:{SEMVER_BASELINE_FILE}", mv.commit))?;
            mv.keeps_hash = after.is_some() && after == before;
        }
    }
    Ok(moved)
}

/// The `%H%x00%B%x01` records of [`baseline_moved`]'s `git log`.
fn parse_baseline_moves(log: &str) -> BaselineMoved {
    let moves: Vec<BaselineMove> = log
        .split('\x01')
        .filter_map(|record| {
            let (commit, message) = record.trim_start_matches('\n').split_once('\0')?;
            Some(BaselineMove {
                commit: commit.trim().to_string(),
                declared: message_has_breaking_line(message),
                keeps_hash: false,
            })
        })
        .collect();
    if moves.is_empty() {
        BaselineMoved::No
    } else {
        BaselineMoved::Committed(moves)
    }
}

/// A commit message declares a break with a line that starts `breaking:`.
fn message_has_breaking_line(message: &str) -> bool {
    message
        .lines()
        .any(|line| line.trim_start().starts_with("breaking:"))
}

/// What `cargo semver-checks` said, read from its `Summary` line rather
/// than its exit code.
///
/// A version bump requested by the tool is not itself a tool failure. The
/// gate classifies the textual summary and the child status together before
/// applying project policy (in particular, an additive minor bump is allowed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SemverOutcome {
    /// `Summary no semver update required`.
    Compatible,
    /// `Summary semver requires new major version`.
    Breaking,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SemverSummary {
    NoUpdate,
    Minor,
    Major,
}

/// Each invocation selects one package. Two summaries, even identical ones,
/// cannot unambiguously attest to that single comparison.
fn parse_semver_summary(output: &str) -> Result<SemverSummary, String> {
    let mut summaries = output
        .lines()
        .map(str::trim)
        .filter_map(|line| line.strip_prefix("Summary "));
    let summary = summaries.next().ok_or_else(|| {
        "cargo semver-checks did not finish (no `Summary` line in its output); nothing was measured. This is a tool failure, not a verdict on the API: read its output above, and if it says the rustdoc format is unsupported, update the tool (`cargo install cargo-semver-checks --locked`)".to_string()
    })?;
    if summaries.next().is_some() {
        return Err("cargo semver-checks printed multiple `Summary` lines for one package; nothing was measured".to_string());
    }
    // The bump verdict may be followed by counts after a colon.
    let verdict = summary.split_once(": ").map_or(summary, |(label, _)| label);
    if summary == "no semver update required" {
        Ok(SemverSummary::NoUpdate)
    } else if verdict == "semver requires new major version" {
        Ok(SemverSummary::Major)
    } else if verdict == "semver requires new minor version" {
        Ok(SemverSummary::Minor)
    } else {
        Err(format!(
            "cargo semver-checks printed a `Summary` this gate does not know how to read: `{summary}`; nothing was measured. Teach parse_semver_summary the new wording rather than guessing"
        ))
    }
}

/// What the `api` step compares HEAD against, decided from git before the
/// tool runs — fix round 2, R1.
///
/// The reference is the **later** of the baseline file's hash and the last
/// commit that modified the file (the last declared move). A declared break
/// at commit A moves the file to A's parent; without this, every later
/// undeclared break was checked against that parent, found the movers all
/// declared, and passed as "declared" — A shielded everything after it until
/// someone advanced the baseline, which nothing enforced.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ApiReference {
    /// Compare against the file's hash. `movers` are the declared moves in
    /// `<baseline>..HEAD`, the last of which is HEAD itself (a break found
    /// here is the one HEAD declares); empty when nothing moved (a break
    /// found here is undeclared).
    Baseline { rev: String, movers: Vec<String> },
    /// HEAD is later than the last declared move: compare against that
    /// move, so a second break after it must declare itself too.
    LastMove { rev: String },
    /// HEAD is the last declared move **and the working tree differs from
    /// it**: compare the working tree against HEAD itself. HEAD's
    /// declaration covers HEAD's break; an uncommitted change on top of it
    /// is vouched for by no message, so a break it adds is red (wave 6 task
    /// 11: the first declared break under this rule showed that, compared
    /// against the file's hash, an uncommitted break at such a HEAD passed
    /// as "declared" — `the_api_step_reds_on_breaking_changes_in_a_scratch_copy`
    /// went red at that HEAD).
    UncommittedOnDeclared { rev: String },
}

impl ApiReference {
    fn rev(&self) -> &str {
        match self {
            ApiReference::Baseline { rev, .. }
            | ApiReference::LastMove { rev }
            | ApiReference::UncommittedOnDeclared { rev } => rev,
        }
    }
}

/// [`api_reference`], then: when HEAD is the last declared move and the
/// working tree differs from HEAD, the working tree is compared against
/// HEAD ([`ApiReference::UncommittedOnDeclared`]). Pure, so every branch is
/// a unit test.
fn api_reference_for_tree(
    reference: ApiReference,
    head: &str,
    tree_differs_from_head: bool,
) -> ApiReference {
    match reference {
        ApiReference::Baseline { movers, .. } if !movers.is_empty() && tree_differs_from_head => {
            ApiReference::UncommittedOnDeclared {
                rev: head[..head.len().min(SEMVER_BASELINE_ABBREV)].to_string(),
            }
        }
        other => other,
    }
}

/// Whether any tracked file differs from HEAD (`git diff --quiet HEAD`).
fn tree_differs_from_head(workspace: &Path) -> Result<bool, String> {
    let status = git_in(workspace)
        .args(["diff", "--quiet", "HEAD"])
        .status()
        .map_err(|error| format!("git could not be run: {error}"))?;
    Ok(!status.success())
}

/// The reference, or the red that git alone decides: an uncommitted move,
/// or a mover without the line.
fn api_reference(
    baseline: &str,
    moved: &BaselineMoved,
    head: &str,
) -> Result<ApiReference, String> {
    match moved {
        BaselineMoved::InWorkingTree => Err(format!(
            "{SEMVER_BASELINE_FILE} is modified in the working tree — an uncommitted move that no commit message vouches for. Commit the move with a `breaking:` line naming what broke and that VectRE does not use it, then re-run: the gate judges commits."
        )),
        BaselineMoved::No => Ok(ApiReference::Baseline {
            rev: baseline.to_string(),
            movers: Vec::new(),
        }),
        BaselineMoved::Committed(moves) => {
            let kept: Vec<&str> = moves
                .iter()
                .filter(|m| m.keeps_hash)
                .map(BaselineMove::short)
                .collect();
            if !kept.is_empty() {
                return Err(format!(
                    "{SEMVER_BASELINE_FILE} was edited by {} without changing the hash it names; a `breaking:` line with no baseline change declares nothing, and `rdex/facts.recorded` (which records the hash per FACTS_VERSION) would not hear of it. Move the file to the parent of the breaking commit, or revert the edit.",
                    kept.join(", ")
                ));
            }
            let undeclared: Vec<&str> = moves
                .iter()
                .filter(|m| !m.declared)
                .map(BaselineMove::short)
                .collect();
            if !undeclared.is_empty() {
                return Err(format!(
                    "{SEMVER_BASELINE_FILE} moved since {baseline}, but {} of the {} commit(s) that moved it carry no `breaking:` line ({}) — a break is declared by both the file and the message, so a reviewer reading `git log` sees it without opening the diff. Amend, or restore the baseline and keep the API.",
                    undeclared.len(),
                    moves.len(),
                    undeclared.join(", ")
                ));
            }
            let last = moves.last().expect("Committed carries at least one move");
            if head.starts_with(&last.commit) || last.commit.starts_with(head) {
                Ok(ApiReference::Baseline {
                    rev: baseline.to_string(),
                    movers: moves.iter().map(|m| m.short().to_string()).collect(),
                })
            } else {
                Ok(ApiReference::LastMove {
                    rev: last.short().to_string(),
                })
            }
        }
    }
}

/// The `api` step's rule, as a pure function of what `cargo semver-checks`
/// said and what git said, so every branch is a unit test.
///
/// * Compatible with the reference: green.
/// * Breaking against the file's hash, and HEAD is the last of the declared
///   movers: green, naming them — that is the declaration.
/// * Breaking against the file's hash and nothing moved: red, naming the
///   file and the rule.
/// * Breaking against the last declared move: red — a second break after a
///   declared one, undeclared.
///
/// (An uncommitted move and an undeclared mover are red before the tool
/// runs — [`api_reference`].)
fn api_verdict(
    package: &str,
    outcome: SemverOutcome,
    reference: &ApiReference,
) -> Result<String, String> {
    match (outcome, reference) {
        (SemverOutcome::Compatible, ApiReference::Baseline { rev, .. }) => {
            Ok(format!("{package}'s public API is compatible with {rev}"))
        }
        (SemverOutcome::Compatible, ApiReference::LastMove { rev }) => Ok(format!(
            "{package}'s public API is compatible with {rev}, the last declared baseline move"
        )),
        (SemverOutcome::Breaking, ApiReference::Baseline { rev, movers }) if !movers.is_empty() => {
            Ok(format!(
                "{package}'s public API breaks against {rev}, declared: every commit that moved {SEMVER_BASELINE_FILE} since ({}) carries a `breaking:` line, and HEAD is the last of them",
                movers.join(", ")
            ))
        }
        (SemverOutcome::Breaking, ApiReference::Baseline { rev, .. }) => Err(format!(
            "{package}'s public API breaks against {rev} (cargo semver-checks lists what, above) and {SEMVER_BASELINE_FILE} did not move. A change that must break the API moves the baseline in the same commit and says `breaking: <what> — VectRE does not use it (grep on <date>)` in its message; anything else keeps the old item and adds beside it (see docs/VECTRE-HANDOFF.md section 5)."
        )),
        (SemverOutcome::Compatible, ApiReference::UncommittedOnDeclared { rev }) => Ok(format!(
            "{package}'s public API in the working tree is compatible with HEAD ({rev}), whose own break is declared"
        )),
        (SemverOutcome::Breaking, ApiReference::UncommittedOnDeclared { rev }) => Err(format!(
            "{package}'s public API in the working tree breaks against HEAD ({rev}) (cargo semver-checks lists what, above). HEAD's `breaking:` line declares HEAD's break; {SEMVER_BASELINE_FILE} did not move for this one, and no commit message vouches for an uncommitted change. Commit it with the baseline moved and a `breaking:` line, or keep the API."
        )),
        (SemverOutcome::Breaking, ApiReference::LastMove { rev }) => Err(format!(
            "{package}'s public API breaks against {rev}, the last declared baseline move (cargo semver-checks lists what, above): a second break after a declared one, undeclared. Move {SEMVER_BASELINE_FILE} again in the same commit with a `breaking:` line, or keep the API."
        )),
    }
}

/// Compare rdex's feature-gated execution API as well as its default API.
fn semver_args<'a>(step_args: &[&'a str], package: &'a str, baseline: &'a str) -> Vec<&'a str> {
    let mut args = step_args.to_vec();
    args.extend(["-p", package, "--baseline-rev", baseline]);
    if package == "rdex" {
        args.extend(["--features", "oracle"]);
    }
    args
}

/// One `cargo semver-checks check-release -p <package> --baseline-rev
/// <baseline>` in `workspace`, teed, read by its `Summary` line.
fn semver_check(
    workspace: &Path,
    cargo: &str,
    step_args: &[&str],
    package: &str,
    baseline: &str,
) -> Result<(SemverOutcome, String), String> {
    let args = semver_args(step_args, package, baseline);
    eprintln!("$ cargo {}", args.join(" "));
    let mut command = Command::new(cargo);
    command.args(&args).current_dir(workspace);
    // semver-checks reads the baseline through git: by `workspace`, never by
    // an inherited GIT_DIR naming another repository (2026-10-19).
    for var in crate::util::GIT_LOCAL_ENV_VARS {
        command.env_remove(var);
    }
    let (status, captured) = run_command_tee(&mut command)
        .map_err(|error| format!("could not launch `{cargo}`: {error}"))?;
    semver_child_outcome(status.code(), &captured).map(|outcome| (outcome, captured))
}

fn semver_child_outcome(code: Option<i32>, captured: &str) -> Result<SemverOutcome, String> {
    if let Some(detail) = abnormal_exit_detail(code) {
        return Err(format!(
            "`cargo semver-checks` {detail}; the API comparison did not complete."
        ));
    }
    let summary = parse_semver_summary(captured)?;
    // 0.51 uses 100 for lint findings and 101 for tool failures. Older
    // releases used 1 for both: require a bump summary as well in that case.
    match (code, summary) {
        (Some(0), SemverSummary::NoUpdate) | (Some(1 | 100), SemverSummary::Minor) => {
            Ok(SemverOutcome::Compatible)
        }
        (Some(1 | 100), SemverSummary::Major) => Ok(SemverOutcome::Breaking),
        _ => Err(format!(
            "cargo semver-checks status {code:?} disagrees with summary {summary:?}; nothing was measured"
        )),
    }
}

/// `git rev-parse HEAD` in `workspace`.
fn head_commit(workspace: &Path) -> Result<String, String> {
    let output = git_in(workspace)
        .args(["rev-parse", "HEAD"])
        .output()
        .map_err(|error| format!("git could not be run: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "git rev-parse HEAD failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Run the `api` step over `packages`: the reference from git
/// ([`api_reference`]), each package through [`semver_check`] against it,
/// each verdict through [`api_verdict`]; the first red wins. Returns the
/// lines to print on success, and beside either the tool's captured output
/// (so a test can quote the lints).
fn api_step_over_detailed(
    workspace: &Path,
    cargo: &str,
    step_args: &[&str],
    packages: &[&str],
) -> (Result<String, String>, String) {
    let mut printed = String::new();
    let result = (|| {
        let baseline = read_semver_baseline(workspace)?;
        let moved = baseline_moved(workspace, &baseline)?;
        let head = head_commit(workspace)?;
        let reference = api_reference_for_tree(
            api_reference(&baseline, &moved, &head)?,
            &head,
            tree_differs_from_head(workspace)?,
        );
        if let ApiReference::UncommittedOnDeclared { rev } = &reference {
            eprintln!(
                "reference: HEAD {rev} — HEAD declares a break and the working tree differs from it, so the uncommitted change is checked against HEAD"
            );
        }
        if let ApiReference::LastMove { rev } = &reference {
            eprintln!(
                "reference: {rev}, the last declared move of {SEMVER_BASELINE_FILE} (later than the file's {baseline})"
            );
        }
        let mut lines = Vec::new();
        for package in packages {
            let (outcome, output) =
                semver_check(workspace, cargo, step_args, package, reference.rev())?;
            printed.push_str(&output);
            lines.push(api_verdict(package, outcome, &reference)?);
        }
        Ok(lines.join("\n"))
    })();
    (result, printed)
}

/// [`api_step_over_detailed`] without the captured output.
fn api_step_over(
    workspace: &Path,
    cargo: &str,
    step_args: &[&str],
    packages: &[&str],
) -> Result<String, String> {
    api_step_over_detailed(workspace, cargo, step_args, packages).0
}

/// The `api` step as the gate runs it: [`API_PACKAGES`] in `workspace`,
/// after [`check_facts_record`].
pub(crate) fn run_api_step(workspace: &Path, cargo: &str, step: &Step) -> Result<String, String> {
    let facts = check_facts_record(workspace)?;
    api_step_over(workspace, cargo, step.args, API_PACKAGES)
        .map(|lines| format!("{lines}\n{facts}"))
}

/// The history of `rdex::facts` (VectRE request R11): one block per
/// `FACTS_VERSION`, read by `rdex/tests/facts_test.rs`.
const FACTS_RECORD_FILE: &str = "rdex/facts.recorded";

/// The ref a **green** `cargo xtask gate` on `main` moves to the commit it
/// gated (R11 fix round 4): what the gate announced as `main`, and so what
/// VectRE's path dependency may have read and pinned. It moves by success,
/// not by movement — a fast-forward, a probe and a reset leave it alone —
/// and only forward ([`advance_facts_marker`]). The deliberate override is
/// `git update-ref refs/facts/published <commit>` (docs/VECTRE-HANDOFF.md
/// section 6).
pub(crate) const FACTS_MARKER_REF: &str = "refs/facts/published";

/// The refs whose copy of [`FACTS_RECORD_FILE`], at the merge base with
/// `HEAD`, the working tree must extend: `origin/main` is what was pushed,
/// and [`FACTS_MARKER_REF`] is what the last green gate on `main`
/// published. A block on local `main` past the marker is not yet final.
const FACTS_GUARD_REFS: &[&str] = &["origin/main", FACTS_MARKER_REF];

/// The refs the pre-flight requires one of ([`HostFacts::published_ref`]):
/// a clone with neither has no `main` a gate could ever publish from and
/// nothing pushed to compare with. A missing [`FACTS_MARKER_REF`] alone is
/// not a refusal: before the first green gate on `main` nothing was
/// published through it.
pub(crate) const FACTS_CLONE_REFS: &[&str] = &["origin/main", "main"];

/// Whether `tree` extends `published`: every byte of the published record,
/// in order, then anything. Line endings are compared as LF, so a checkout
/// that converts to CRLF is not a false red.
///
/// `facts_test` checks that the record, the facade and `FACTS_VERSION`
/// agree, and it cannot see a block that was edited rather than appended:
/// the edited file is self-consistent, and the number VectRE pinned now
/// means something else. That edit is only visible against a copy the
/// consumer may have read, which is git's to give, so the check lives here,
/// in the step that already runs git and never skips (task R11, fix round 1).
fn facts_record_extends(published: &str, tree: &str, reference: &str) -> Result<(), String> {
    let published = published.replace("\r\n", "\n");
    let tree = tree.replace("\r\n", "\n");
    if let Some(appended) = tree.strip_prefix(&published) {
        // A byte prefix alone would let a line be added to the *last*
        // published block (at the end of the file, so after every published
        // byte): the appended text must open a new block before it says
        // anything.
        let first = appended
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with('#'));
        return match first {
            Some(line) if !line.starts_with("version ") => Err(format!(
                "{FACTS_RECORD_FILE} adds `{line}` to the last block published on {reference}, after its last line: a published block is closed, so a change opens a new `version` block with a new number (docs/VECTRE-HANDOFF.md section 6)."
            )),
            _ => Ok(()),
        };
    }
    let same = published
        .bytes()
        .zip(tree.bytes())
        .take_while(|(a, b)| a == b)
        .count();
    let line = published.as_bytes()[..same]
        .iter()
        .filter(|b| **b == b'\n')
        .count()
        + 1;
    Err(format!(
        "{FACTS_RECORD_FILE} does not extend its copy on {reference}: the first difference is on line {line}. A block already on {reference} may be the FACTS_VERSION VectRE pinned, so it is never edited or removed; restore it and append a new block with a new number instead (docs/VECTRE-HANDOFF.md section 6)."
    ))
}

/// [`facts_record_extends`] against the record this branch **inherited**
/// from each of [`FACTS_GUARD_REFS`]: the file at `merge-base HEAD <ref>`,
/// not at the ref's tip (fix round 2). The tip is wrong twice: a branch cut
/// before a record was published inherited none and would be told to
/// restore blocks it never saw, and a branch behind the ref would be held
/// to blocks appended after it forked. The merge base is what the branch
/// was given, so a block it changed is a block it had.
///
/// Why a marker and not `main` (fix round 4). On `main` the merge base with
/// `main` is `HEAD`, so a `main` leg sees only uncommitted edits; and
/// `main`'s reflog confuses "main pointed here for a moment" with
/// "published": the merge cycle fast-forwards `main` to a task, resets it
/// after a red probe, and fast-forwards again to a fix on top, so a copy
/// that was never published is back in `HEAD`'s history. What was
/// published is what a green gate on `main` announced, and that is
/// [`FACTS_MARKER_REF`]: an edit committed on `main` after it is red,
/// naming the marker; a rewrite before it is green.
///
/// Each ref ends one of three ways, each named in the printed line: the
/// ref is absent (a missing marker is not a refusal: no green gate on
/// `main` has published anything yet); the ref exists and the merge base
/// holds no record (a pass: nothing was published to this branch, so there
/// is nothing to edit); the record there is extended. When neither
/// `origin/main` nor `main` exists the step is red, the same refusal the
/// pre-flight makes at `[1/6]`: that clone has nothing to compare with.
fn check_facts_record(workspace: &Path) -> Result<String, String> {
    let git = |args: &[&str]| {
        git_in(workspace)
            .args(args)
            .output()
            .map_err(|error| format!("git could not be run: {error}"))
    };
    if !published_ref_present(workspace) {
        return Err(format!(
            "{FACTS_RECORD_FILE}: neither origin/main nor main exists in this clone, so there is no published record to hold it to and nothing was measured. Fetch or create main (`git fetch origin main:main`) and re-run."
        ));
    }
    let tree = std::fs::read_to_string(workspace.join(FACTS_RECORD_FILE)).unwrap_or_default();
    let mut compared = Vec::new();
    for reference in FACTS_GUARD_REFS {
        let resolved = git(&[
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{reference}^{{commit}}"),
        ])?;
        if !resolved.status.success() {
            compared.push(format!("{reference}: ref absent"));
            continue;
        }
        let base = git(&["merge-base", "HEAD", reference])?;
        if !base.status.success() {
            // Exit 1 with nothing on stderr is git's "no common ancestor".
            let stderr = String::from_utf8_lossy(&base.stderr).trim().to_string();
            return Err(if stderr.is_empty() {
                format!(
                    "{FACTS_RECORD_FILE}: HEAD has no common ancestor with {reference}, so the record it inherited cannot be found: a shallow clone? `git fetch --unshallow`, then re-run."
                )
            } else {
                format!("git merge-base HEAD {reference} failed: {stderr}")
            });
        }
        let base = String::from_utf8_lossy(&base.stdout).trim().to_string();
        let short = &base[..base.len().min(SEMVER_BASELINE_ABBREV)];
        let spec = format!("{base}:{FACTS_RECORD_FILE}");
        if !git(&["cat-file", "-e", &spec])?.status.success() {
            compared.push(format!("{reference}: no record at the merge base {short}"));
            continue;
        }
        let shown = git(&["show", &spec])?;
        if !shown.status.success() {
            return Err(format!(
                "git show {spec} failed: {}",
                String::from_utf8_lossy(&shown.stderr).trim()
            ));
        }
        let at = if *reference == FACTS_MARKER_REF {
            format!(
                "{reference} (the merge base {short}; the marker a green gate on main moves to what it published)"
            )
        } else {
            format!("{reference} (the merge base {short})")
        };
        facts_record_extends(&String::from_utf8_lossy(&shown.stdout), &tree, &at)?;
        compared.push(format!("{reference}: extended (merge base {short})"));
    }
    Ok(format!("{FACTS_RECORD_FILE}: {}", compared.join(", ")))
}

/// What a green `cargo xtask gate` does last (R11 fix round 4): move
/// [`FACTS_MARKER_REF`] to the commit it gated, **forward only**, and only
/// when that commit is what `main` is. Called from exactly one place, the
/// arm of `run_gate` that has just proved every step passed and the tree
/// unchanged across the run; a red gate, or one whose tree moved, never
/// reaches it.
///
/// `head_at_start` is `HEAD` as the gate read it before the first step.
/// The marker is left where it is, with the reason as the returned line,
/// when: `HEAD` is not `refs/heads/main` (a task branch's green gate
/// publishes nothing); `HEAD` is not the commit read at the start; a
/// tracked file differs from `HEAD` (the gate measured the working tree,
/// so it did not measure that commit); or the marker is not an ancestor of
/// `HEAD` (`main` was rewritten behind it: moving it back or sideways is
/// the deliberate `git update-ref refs/facts/published <commit>`, never
/// the gate's). `Err` only when git itself fails: a green run whose
/// publication was not recorded must not look like one that was.
pub(crate) fn advance_facts_marker(
    workspace: &Path,
    head_at_start: Option<&str>,
    untracked: Result<&[String], &str>,
) -> Result<MarkerOutcome, String> {
    let git = |args: &[&str]| {
        git_in(workspace)
            .args(args)
            .output()
            .map_err(|error| format!("git could not be run: {error}"))
    };
    let text =
        |output: &std::process::Output| String::from_utf8_lossy(&output.stdout).trim().to_string();
    let not_moved = |brief: String, why: String| {
        Ok(MarkerOutcome {
            line: format!("{FACTS_MARKER_REF}: not moved, {why}"),
            brief: format!("facts marker not moved: {brief}"),
        })
    };
    let short = |commit: &str| commit[..commit.len().min(12)].to_string();

    let branch = git(&["symbolic-ref", "-q", "HEAD"])?;
    let branch = if branch.status.success() {
        text(&branch)
    } else {
        "a detached HEAD".to_string()
    };
    if branch != "refs/heads/main" {
        return not_moved(
            format!("HEAD is {branch}, not main"),
            format!("HEAD is {branch}, not refs/heads/main: only a green gate on main publishes"),
        );
    }
    let head = git(&["rev-parse", "--verify", "HEAD^{commit}"])?;
    if !head.status.success() {
        return Err(format!(
            "git rev-parse HEAD failed: {}",
            String::from_utf8_lossy(&head.stderr).trim()
        ));
    }
    let head = text(&head);
    match head_at_start {
        Some(start) if start == head => {}
        Some(start) => {
            return not_moved(
                "HEAD moved during the run".to_string(),
                format!(
                    "HEAD moved during the run ({start} at the start, {head} now), so the commit now on main is not the one gated"
                ),
            );
        }
        None => {
            return not_moved(
                "HEAD was not read before the first step".to_string(),
                "HEAD could not be read before the first step, so which commit was gated is unknown".to_string(),
            );
        }
    }
    let dirty = git(&["status", "--porcelain", "--untracked-files=no"])?;
    if !dirty.status.success() {
        return Err(format!(
            "git status failed: {}",
            String::from_utf8_lossy(&dirty.stderr).trim()
        ));
    }
    if !text(&dirty).is_empty() {
        return not_moved(
            "tracked files differ from HEAD".to_string(),
            format!(
                "tracked files differ from {head}: the gate measured the working tree, not that commit. Commit, re-run the gate"
            ),
        );
    }
    // Task TREE-DIGEST-WORKTREE: `--untracked-files=no` above cannot see a
    // digested input git does not track, and cargo builds it all the same.
    match untracked {
        Ok([]) => {}
        Ok(files) => {
            let named = files.iter().take(6).cloned().collect::<Vec<_>>().join(", ");
            let more = if files.len() > 6 {
                format!(" and {} more", files.len() - 6)
            } else {
                String::new()
            };
            return not_moved(
                format!("untracked inputs under the digested roots ({named}{more})"),
                format!(
                    "untracked inputs under the digested roots ({named}{more}): the gate measured files {head} does not hold. Commit or remove them, re-run the gate"
                ),
            );
        }
        Err(why) => {
            return not_moved(
                "untracked inputs not checked".to_string(),
                format!(
                    "whether any digested input is untracked could not be checked ({why}), so the gate may have measured files {head} does not hold"
                ),
            );
        }
    }
    let marker = git(&[
        "rev-parse",
        "--verify",
        "--quiet",
        &format!("{FACTS_MARKER_REF}^{{commit}}"),
    ])?;
    let old = if marker.status.success() {
        let old = text(&marker);
        if old == head {
            return Ok(MarkerOutcome {
                line: format!("{FACTS_MARKER_REF}: already at {head}"),
                brief: format!("facts marker already at {}", short(&head)),
            });
        }
        let forward = git(&["merge-base", "--is-ancestor", &old, &head])?;
        match forward.status.code() {
            Some(0) => {}
            Some(1) => {
                // The stranded marker: main was reset or rewritten behind it.
                // Named in the pass line itself, not only on a line above it.
                return not_moved(
                    format!(
                        "stranded at {}, not an ancestor of HEAD (`git update-ref {FACTS_MARKER_REF} <commit>`)",
                        short(&old)
                    ),
                    format!(
                        "it is at {old}, which is not an ancestor of {head}: it only moves forward. If main was rewritten on purpose, move it deliberately: `git update-ref {FACTS_MARKER_REF} <commit>`"
                    ),
                );
            }
            _ => {
                return Err(format!(
                    "git merge-base --is-ancestor {old} {head} failed: {}",
                    String::from_utf8_lossy(&forward.stderr).trim()
                ));
            }
        }
        old
    } else {
        // All zeros as the old value: update only if the ref does not exist.
        "0".repeat(head.len())
    };
    let updated = git(&[
        "update-ref",
        "-m",
        "xtask gate: green on main",
        FACTS_MARKER_REF,
        &head,
        &old,
    ])?;
    if !updated.status.success() {
        return Err(format!(
            "git update-ref {FACTS_MARKER_REF} {head} failed: {}",
            String::from_utf8_lossy(&updated.stderr).trim()
        ));
    }
    Ok(if old.bytes().all(|b| b == b'0') {
        MarkerOutcome {
            line: format!(
                "{FACTS_MARKER_REF}: created at {head} (published by this green gate on main)"
            ),
            brief: format!("facts marker created at {}", short(&head)),
        }
    } else {
        MarkerOutcome {
            line: format!(
                "{FACTS_MARKER_REF}: moved {old} -> {head} (published by this green gate on main)"
            ),
            brief: format!("facts marker moved to {}", short(&head)),
        }
    })
}

/// What [`advance_facts_marker`] did (R11 fix round 5): `line`, the full
/// account printed above the pass line, and `brief`, the clause the pass
/// line itself ends with, so a marker left behind (stranded by a reset of
/// `main`, or not moved for any other reason) shows in the one line people
/// read rather than only on the line above it.
#[derive(Debug)]
pub(crate) struct MarkerOutcome {
    pub(crate) line: String,
    pub(crate) brief: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::gate_pass_line;
    use crate::gate::steps::GATE;
    use crate::test_support::step;
    use crate::util::{GIT_LOCAL_ENV_VARS, cargo_bin, workspace_root};
    use std::path::PathBuf;

    /// The child role of `a_scratch_repo_ignores_an_inherited_repo_env`.
    const GIT_ENV_CHILD: &str = "XTASK_GIT_ENV_CHILD";

    /// `git -C <dir> <args>` through the shared helper, trimmed stdout.
    fn git_out(dir: &Path, args: &[&str]) -> String {
        let output = git_in(dir).args(args).output().expect("git runs");
        assert!(
            output.status.success(),
            "git {args:?} in {}: {}",
            dir.display(),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    }

    #[test]
    fn semver_status_and_single_package_summary_must_agree() {
        let clean = "Summary no semver update required";
        let major = "Summary semver requires new major version: 2 major and 0 minor checks failed";
        let minor = "Summary semver requires new minor version: 0 major and 1 minor checks failed";
        for code in [1, 100] {
            assert_eq!(
                semver_child_outcome(Some(code), major),
                Ok(SemverOutcome::Breaking)
            );
            assert_eq!(
                semver_child_outcome(Some(code), minor),
                Ok(SemverOutcome::Compatible)
            );
            assert!(semver_child_outcome(Some(code), clean).is_err());
        }
        for code in [2, 101] {
            for summary in [clean, minor, major] {
                assert!(semver_child_outcome(Some(code), summary).is_err());
            }
        }
        assert!(semver_child_outcome(Some(0), major).is_err());
        assert!(semver_child_outcome(Some(0), minor).is_err());
        for second in [clean, major] {
            assert!(semver_child_outcome(Some(0), &format!("{clean}\n{second}")).is_err());
        }
    }

    #[test]
    fn abnormal_semver_exit_is_not_an_api_verdict() {
        let summary = "Summary no semver update required";
        for code in [
            Some(0xC000_0005_u32 as i32),
            Some(0xC000_0142_u32 as i32),
            None,
        ] {
            for captured in ["", "partial output", summary] {
                let error = semver_child_outcome(code, captured).unwrap_err();
                assert!(error.contains("API comparison did not complete"), "{error}");
            }
        }
        assert_eq!(
            semver_child_outcome(Some(0), summary),
            Ok(SemverOutcome::Compatible)
        );
        assert_eq!(
            semver_child_outcome(Some(1), "Summary semver requires new major version"),
            Ok(SemverOutcome::Breaking)
        );
    }

    /// The hook leak, held hermetically (2026-10-19): a child that inherits
    /// `GIT_DIR`, `GIT_WORK_TREE` and `GIT_INDEX_FILE` pointing at a decoy
    /// repository this test made runs a `ScratchRepo` and commits in it. The
    /// decoy must come out unchanged (its HEAD, its refs, `core.bare`, its
    /// index) and the scratch repository must hold the commit. Nothing here
    /// names the real repository.
    #[test]
    fn a_scratch_repo_ignores_an_inherited_repo_env() {
        const NAME: &str = "facts::tests::a_scratch_repo_ignores_an_inherited_repo_env";
        if std::env::var_os(GIT_ENV_CHILD).is_some() {
            let scratch = ScratchRepo::new("xtask-git-env-child");
            scratch.write("rdex/file.txt", "child");
            let head = scratch.commit("child commit");
            // Read back with every repo variable removed: did the commit
            // land in the scratch repository?
            assert_eq!(git_out(&scratch.path, &["rev-parse", "HEAD"]), head);
            return;
        }
        let decoy =
            std::env::temp_dir().join(format!("xtask-git-env-decoy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&decoy);
        std::fs::create_dir_all(&decoy).expect("decoy dir");
        git_out(&decoy, &["init", "-q"]);
        git_out(&decoy, &["config", "user.email", "t@t"]);
        git_out(&decoy, &["config", "user.name", "t"]);
        git_out(&decoy, &["config", "commit.gpgsign", "false"]);
        std::fs::write(decoy.join("decoy.txt"), "decoy").expect("write");
        git_out(&decoy, &["add", "-A"]);
        git_out(&decoy, &["commit", "-q", "-m", "decoy"]);
        // Read leniently: a decoy the child damaged may not answer as a
        // whole repository does, and that is the difference to report.
        let read = |dir: &Path, args: &[&str]| {
            let output = git_in(dir).args(args).output().expect("git runs");
            format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout).trim(),
                String::from_utf8_lossy(&output.stderr).trim()
            )
        };
        let state = |dir: &Path| {
            (
                read(dir, &["rev-parse", "HEAD"]),
                read(dir, &["for-each-ref"]),
                read(dir, &["config", "--get", "core.bare"]),
                std::fs::read(dir.join(".git").join("index")).unwrap_or_default(),
            )
        };
        let before = state(&decoy);
        let git_dir = decoy.join(".git");
        let mut child = Command::new(std::env::current_exe().expect("this test binary"));
        for var in GIT_LOCAL_ENV_VARS {
            child.env_remove(var);
        }
        let out = child
            .args([NAME, "--exact", "--nocapture", "--test-threads=1"])
            .env(GIT_ENV_CHILD, "1")
            .env("GIT_DIR", &git_dir)
            .env("GIT_WORK_TREE", &decoy)
            .env("GIT_INDEX_FILE", git_dir.join("index"))
            .output()
            .expect("the child runs");
        let after = state(&decoy);
        let _ = std::fs::remove_dir_all(&decoy);
        assert!(
            before == after,
            "a ScratchRepo run with GIT_DIR, GIT_WORK_TREE and GIT_INDEX_FILE inherited changed the decoy those name: HEAD {} -> {}, refs {:?} -> {:?}, core.bare {} -> {}",
            before.0,
            after.0,
            before.1,
            after.1,
            before.2,
            after.2
        );
        assert!(
            out.status.success(),
            "the child (a ScratchRepo commit with the decoy's repo env inherited) failed: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// [`GIT_LOCAL_ENV_VARS`] is the list this host's git gives.
    #[test]
    fn the_local_env_list_is_what_git_lists() {
        let output = Command::new("git")
            .args(["rev-parse", "--local-env-vars"])
            .output()
            .expect("git runs");
        let listed: Vec<String> = String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(listed, GIT_LOCAL_ENV_VARS, "git rev-parse --local-env-vars");
    }

    /// A scratch git repository under TEMP, named per process and test,
    /// removed on drop.
    struct ScratchRepo {
        path: PathBuf,
    }

    impl ScratchRepo {
        fn new(name: &str) -> ScratchRepo {
            let path = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(path.join("rdex")).expect("scratch repo");
            let repo = ScratchRepo { path };
            repo.git(&["init", "-q"]);
            repo.git(&["symbolic-ref", "HEAD", "refs/heads/main"]);
            repo.git(&["config", "user.email", "t@t"]);
            repo.git(&["config", "user.name", "t"]);
            repo.git(&["config", "commit.gpgsign", "false"]);
            repo
        }

        fn git(&self, args: &[&str]) -> String {
            let output = git_in(&self.path).args(args).output().expect("git runs");
            assert!(
                output.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8_lossy(&output.stdout).trim().to_string()
        }

        fn write(&self, rel: &str, text: &str) {
            std::fs::write(self.path.join(rel), text).expect("write");
        }

        fn commit(&self, message: &str) -> String {
            self.git(&["add", "-A"]);
            self.git(&["commit", "-q", "-m", message]);
            self.git(&["rev-parse", "HEAD"])
        }
    }

    impl Drop for ScratchRepo {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    /// What `run_gate` does on a green run on `main`, in a scratch repo: move
    /// the marker to `HEAD` (`advance_facts_marker` with the `HEAD` read at
    /// the start).
    fn green_gate(repo: &ScratchRepo) -> String {
        green_gate_outcome(repo).line
    }

    fn green_gate_outcome(repo: &ScratchRepo) -> MarkerOutcome {
        let head = repo.git(&["rev-parse", "HEAD"]);
        advance_facts_marker(&repo.path, Some(&head), Ok(&[]))
            .expect("git works in the scratch repo")
    }

    /// The pass line a green gate in `repo` prints, with fixed timings.
    fn green_gate_pass_line(repo: &ScratchRepo) -> String {
        gate_pass_line(
            6,
            1.0,
            0xabc,
            "1 .rs + 1 data files",
            "records 0123456789abcdef (4 files under RDEX_DUMP_FOLDER_RECORDS D:\\r, unchanged across the run)",
            "host lock waited 0.0s over 2 test run(s)",
            &green_gate_outcome(repo),
        )
    }

    fn marker(repo: &ScratchRepo) -> String {
        repo.git(&["rev-parse", FACTS_MARKER_REF])
    }

    /// R11 fix round 2: the guard compares with the record the branch
    /// *inherited* (at its merge base with each ref), not with the ref's tip.
    /// Against the tip, a branch cut before R11 merged has no record, and
    /// the step went red telling its author to restore a block they never
    /// touched. Fix round 4: the published ref is the marker a green gate on
    /// `main` moves.
    #[test]
    fn the_facts_record_is_compared_with_the_copy_the_branch_inherited() {
        let v1 = "version 1 additive 2026-09-24\nbaseline: 1111\n+ a::Alpha\n";
        let repo = ScratchRepo::new("rdex-facts-inherited");
        repo.write("a.txt", "a");
        repo.commit("base");
        repo.git(&["branch", "stale"]);
        let unmarked = check_facts_record(&repo.path)
            .expect("no marker yet is not a refusal: nothing was published through it");
        assert!(
            unmarked.contains("origin/main: ref absent")
                && unmarked.contains("refs/facts/published: ref absent"),
            "{unmarked}"
        );
        repo.write(FACTS_RECORD_FILE, v1);
        repo.commit("the record");
        green_gate(&repo);

        let on_main = check_facts_record(&repo.path).expect("main's own record extends itself");
        assert!(
            on_main.contains("origin/main: ref absent")
                && on_main.contains("refs/facts/published: extended"),
            "{on_main}"
        );

        repo.git(&["checkout", "-q", "stale"]);
        let stale = check_facts_record(&repo.path)
            .expect("a branch cut before the record existed inherited none, and is not red");
        assert!(
            stale.contains("refs/facts/published: no record at the merge base"),
            "{stale}"
        );

        repo.git(&["checkout", "-q", "main"]);
        repo.git(&["checkout", "-q", "-b", "edits"]);
        repo.write(FACTS_RECORD_FILE, &v1.replace("a::Alpha", "a::Gamma"));
        let edited = check_facts_record(&repo.path)
            .expect_err("a branch that edits the block it inherited is red");
        assert!(edited.contains("line 3"), "{edited}");
        repo.commit("edit the published block");
        check_facts_record(&repo.path).expect_err("committed, it is still red");

        repo.write(
            FACTS_RECORD_FILE,
            &format!("{v1}version 2 additive 2026-09-25\nbaseline: 1111\n+ a::Beta\n"),
        );
        check_facts_record(&repo.path).expect("an appended block is green");

        // A clone with neither origin/main nor main measures nothing, and
        // says so as a red, marker or not.
        repo.git(&["branch", "-m", "main", "trunk"]);
        let neither = check_facts_record(&repo.path)
            .expect_err("with neither origin/main nor main there is nothing to compare with");
        assert!(
            neither.contains("neither origin/main nor main"),
            "{neither}"
        );
    }

    /// R11 fix round 4: the controller's merge cycle. `main` is
    /// fast-forwarded to a task, the probe fails, `main` is reset back, the
    /// task adds a fix commit **on top** of the commit that was reset away,
    /// and `main` is fast-forwarded again. The reset-away commit is back in
    /// `HEAD`'s history and its copy of the record was never published (no
    /// green gate on `main` held it), so the fix that rewrote it is green.
    /// The fix round 3 design (every copy in `main`'s reflog) was red here,
    /// and stayed red for the reflog's 90 days. Then the gate is green, the
    /// marker moves, and an edit committed on `main` after that is red.
    #[test]
    fn the_probe_reset_fix_on_top_cycle_is_green() {
        let v1 = "version 1 additive 2026-09-24\nbaseline: 1111\n+ a::Alpha\n";
        let repo = ScratchRepo::new("rdex-facts-probe-cycle");
        repo.write("a.txt", "a");
        let base = repo.commit("base");
        green_gate(&repo);
        repo.git(&["checkout", "-q", "-b", "task"]);
        repo.write(FACTS_RECORD_FILE, v1);
        repo.commit("the task creates the record");
        repo.git(&["checkout", "-q", "main"]);
        repo.git(&["merge", "-q", "--ff-only", "task"]);
        // The probe on main is red: the marker stays, main goes back.
        repo.git(&["reset", "-q", "--hard", &base]);
        repo.git(&["checkout", "-q", "task"]);
        let fixed = v1.replace("a::Alpha", "a::Gamma");
        repo.write(FACTS_RECORD_FILE, &fixed);
        repo.commit("the fix round rewrites version 1, on top");
        repo.git(&["checkout", "-q", "main"]);
        repo.git(&["merge", "-q", "--ff-only", "task"]);
        let cycle = check_facts_record(&repo.path).expect(
            "a record main held only between a fast-forward and a reset was never published",
        );
        assert!(
            cycle.contains("origin/main: ref absent")
                && cycle.contains(&format!(
                    "refs/facts/published: no record at the merge base {}",
                    &base[..SEMVER_BASELINE_ABBREV]
                )),
            "{cycle}"
        );

        // The merge gate is green: what main holds is published.
        let moved = green_gate(&repo);
        assert!(moved.contains(&format!("moved {base} -> ")), "{moved}");
        repo.write(FACTS_RECORD_FILE, &fixed.replace("a::Gamma", "a::Delta"));
        repo.commit("a later task edits version 1 in place, on main");
        let red = check_facts_record(&repo.path)
            .expect_err("an edit of a block a green gate on main published is red");
        assert!(
            red.contains("line 3")
                && red.contains("does not extend its copy on refs/facts/published"),
            "{red}"
        );
    }

    /// R11 fix round 4: an edit committed on `main` **before** a green gate
    /// published it is not yet final (the docs say so: VectRE pins at or
    /// behind the marker), so it is green; the same edit after the marker
    /// moved is red, naming the marker. A history with no common ancestor
    /// with the marker is named, not an empty `failed:`.
    #[test]
    fn an_edit_on_main_past_the_marker_is_not_final_and_one_behind_it_is_red() {
        let v1 = "version 1 additive 2026-09-24\nbaseline: 1111\n+ a::Alpha\n";
        let repo = ScratchRepo::new("rdex-facts-on-main");
        repo.write("a.txt", "a");
        repo.commit("base");
        green_gate(&repo);
        repo.write(FACTS_RECORD_FILE, v1);
        repo.commit("a record on main, not yet gated");
        repo.write(FACTS_RECORD_FILE, &v1.replace("a::Alpha", "a::Gamma"));
        repo.commit("rewritten before any green gate");
        check_facts_record(&repo.path).expect("past the marker nothing is final yet");
        green_gate(&repo);
        repo.write(FACTS_RECORD_FILE, v1);
        repo.commit("an edit after the green gate");
        let red = check_facts_record(&repo.path)
            .expect_err("an edit of what the marker published is red");
        assert!(
            red.contains("line 3") && red.contains(FACTS_MARKER_REF),
            "{red}"
        );

        repo.git(&["checkout", "-q", "--orphan", "lone"]);
        repo.commit("an unrelated root");
        let lone = check_facts_record(&repo.path).expect_err("no merge base, no comparison");
        assert!(
            lone.contains("no common ancestor with refs/facts/published")
                && lone.contains("git fetch --unshallow"),
            "{lone}"
        );
    }

    /// R11 fix round 4: a branch **behind** the marker is held to the copy
    /// at its merge base with it — its own `HEAD` — not to blocks the marker
    /// published after the branch forked; an edit of a block it did inherit
    /// is still red.
    #[test]
    fn a_branch_behind_the_marker_is_held_to_its_merge_base_with_it() {
        let v1 = "version 1 additive 2026-09-24\nbaseline: 1111\n+ a::Alpha\n";
        let v2 = format!("{v1}version 2 additive 2026-09-25\nbaseline: 1111\n+ a::Beta\n");
        let repo = ScratchRepo::new("rdex-facts-behind");
        repo.write(FACTS_RECORD_FILE, v1);
        let first = repo.commit("version 1");
        repo.write(FACTS_RECORD_FILE, &v2);
        repo.commit("version 2");
        green_gate(&repo);
        repo.git(&["checkout", "-q", "-b", "behind", &first]);
        let behind = check_facts_record(&repo.path)
            .expect("a branch without version 2 is not told to restore it");
        assert!(
            behind.contains(&format!(
                "refs/facts/published: extended (merge base {})",
                &first[..SEMVER_BASELINE_ABBREV]
            )),
            "{behind}"
        );
        repo.write(FACTS_RECORD_FILE, &v1.replace("a::Alpha", "a::Gamma"));
        repo.commit("edits the version 1 it inherited");
        let red = check_facts_record(&repo.path).expect_err("version 1 was published to it");
        assert!(
            red.contains("line 3") && red.contains(&first[..SEMVER_BASELINE_ABBREV]),
            "{red}"
        );
    }

    /// R11 fix round 4: the marker moves by a green gate on `main` only, and
    /// only forward. Each refusal leaves it where it was and says why.
    #[test]
    fn the_marker_moves_forward_only_and_only_from_a_green_gate_on_main() {
        let repo = ScratchRepo::new("rdex-facts-marker");
        repo.write("a.txt", "a");
        let base = repo.commit("base");
        let created = green_gate(&repo);
        assert!(created.contains(&format!("created at {base}")), "{created}");
        assert_eq!(marker(&repo), base);
        let again = green_gate(&repo);
        assert!(again.contains(&format!("already at {base}")), "{again}");

        // A green gate on a task branch publishes nothing.
        repo.git(&["checkout", "-q", "-b", "task"]);
        repo.write("a.txt", "b");
        let task = repo.commit("task");
        let off_main = green_gate(&repo);
        assert!(
            off_main.contains("not moved") && off_main.contains("refs/heads/task"),
            "{off_main}"
        );
        assert_eq!(marker(&repo), base);
        repo.git(&["checkout", "-q", "--detach", &task]);
        let detached = green_gate(&repo);
        assert!(detached.contains("a detached HEAD"), "{detached}");
        assert_eq!(marker(&repo), base);

        // On main: HEAD that moved mid-run, or a working tree that is not
        // HEAD, is not the commit that was gated.
        repo.git(&["checkout", "-q", "main"]);
        repo.git(&["merge", "-q", "--ff-only", "task"]);
        let moved_mid_run = advance_facts_marker(&repo.path, Some(&base), Ok(&[]))
            .unwrap()
            .line;
        assert!(
            moved_mid_run.contains("HEAD moved during the run"),
            "{moved_mid_run}"
        );
        let unread = advance_facts_marker(&repo.path, None, Ok(&[]))
            .unwrap()
            .line;
        assert!(unread.contains("not moved"), "{unread}");
        repo.write("a.txt", "dirty");
        let dirty = green_gate(&repo);
        assert!(dirty.contains("tracked files differ"), "{dirty}");
        assert_eq!(marker(&repo), base);
        repo.git(&["checkout", "--", "a.txt"]);

        // Task TREE-DIGEST-WORKTREE: a digested input git does not track is
        // not in the commit, so the gate did not measure that commit; nor
        // when git could not say whether there was one.
        let head = repo.git(&["rev-parse", "HEAD"]);
        let untracked = ["rdex/tests/new_test.rs".to_string()];
        let outcome = advance_facts_marker(&repo.path, Some(&head), Ok(&untracked)).unwrap();
        assert!(
            outcome.line.contains(
                "not moved, untracked inputs under the digested roots (rdex/tests/new_test.rs)"
            ),
            "{}",
            outcome.line
        );
        assert_eq!(
            outcome.brief,
            "facts marker not moved: untracked inputs under the digested roots (rdex/tests/new_test.rs)"
        );
        let unchecked =
            advance_facts_marker(&repo.path, Some(&head), Err("not a git checkout")).unwrap();
        assert_eq!(
            unchecked.brief,
            "facts marker not moved: untracked inputs not checked"
        );
        assert_eq!(marker(&repo), base);

        let forward = green_gate(&repo);
        assert!(
            forward.contains(&format!("moved {base} -> {task}")),
            "{forward}"
        );
        assert_eq!(marker(&repo), task);

        // Backward (main reset behind the marker) and sideways (main
        // rewritten) are refused; the override is `git update-ref`.
        repo.git(&["reset", "-q", "--hard", &base]);
        let backward = green_gate(&repo);
        assert!(
            backward.contains("not an ancestor")
                && backward.contains("git update-ref refs/facts/published <commit>"),
            "{backward}"
        );
        assert_eq!(marker(&repo), task);
        repo.write("a.txt", "c");
        repo.commit("a rewrite of main");
        green_gate(&repo);
        assert_eq!(marker(&repo), task);
        repo.git(&["update-ref", FACTS_MARKER_REF, &base]);
        let after_override = green_gate(&repo);
        assert!(
            after_override.contains(&format!("moved {base} -> ")),
            "{after_override}"
        );
    }

    /// R11 fix round 5: the pass line itself ends with what the facts marker
    /// did, so a marker stranded behind a reset of `main` is in the one line
    /// people read, not only on the stderr line above it.
    #[test]
    fn the_gate_pass_line_ends_with_the_facts_marker_state() {
        let repo = ScratchRepo::new("rdex-facts-pass-line");
        repo.write("a.txt", "a");
        let base = repo.commit("base");
        let prefix = "gate: all 6 steps passed in 1.0s (tree 0000000000000abc, 1 .rs + 1 data files, unchanged across the run), records 0123456789abcdef (4 files under RDEX_DUMP_FOLDER_RECORDS D:\\r, unchanged across the run), host lock waited 0.0s over 2 test run(s), ";
        assert_eq!(
            green_gate_pass_line(&repo),
            format!("{prefix}facts marker created at {}", &base[..12])
        );
        assert_eq!(
            green_gate_pass_line(&repo),
            format!("{prefix}facts marker already at {}", &base[..12])
        );
        repo.write("a.txt", "b");
        let next = repo.commit("next");
        assert_eq!(
            green_gate_pass_line(&repo),
            format!("{prefix}facts marker moved to {}", &next[..12])
        );
        // main reset behind the marker: stranded, and the pass line says so.
        repo.git(&["reset", "-q", "--hard", &base]);
        assert_eq!(
            green_gate_pass_line(&repo),
            format!(
                "{prefix}facts marker not moved: stranded at {}, not an ancestor of HEAD (`git update-ref refs/facts/published <commit>`)",
                &next[..12]
            )
        );
        repo.git(&["checkout", "-q", "-b", "task"]);
        assert_eq!(
            green_gate_pass_line(&repo),
            format!("{prefix}facts marker not moved: HEAD is refs/heads/task, not main")
        );
    }

    /// R11 fix round 2: an edit of the baseline file that leaves the hash it
    /// names alone (a comment, say) is not a move, `breaking:` line or not.
    #[test]
    fn a_declared_move_that_keeps_the_hash_declares_nothing() {
        let repo = ScratchRepo::new("rdex-baseline-same-hash");
        repo.write("a.txt", "a");
        let base = repo.commit("base");
        repo.write(SEMVER_BASELINE_FILE, &format!("{base}\n"));
        repo.commit("create the baseline file");
        repo.write(SEMVER_BASELINE_FILE, &format!("{base}\n# a comment\n"));
        let nudge = repo.commit("rdex: break\n\nbreaking: X re-typed; VectRE does not use it");
        let moved = baseline_moved(&repo.path, &base[..SEMVER_BASELINE_ABBREV]).unwrap();
        let red = api_reference(&base[..SEMVER_BASELINE_ABBREV], &moved, &nudge)
            .expect_err("a comment-only edit declares nothing");
        assert!(
            red.contains("declares nothing") && red.contains(&nudge[..SEMVER_BASELINE_ABBREV]),
            "{red}"
        );
        // The file moved to a new hash, declared: accepted.
        let parent = repo.git(&["rev-parse", "HEAD"]);
        repo.write(SEMVER_BASELINE_FILE, &format!("{parent}\n"));
        repo.commit("rdex: break again\n\nbreaking: Y re-typed; VectRE does not use it");
        let moved = baseline_moved(&repo.path, &base[..SEMVER_BASELINE_ABBREV]).unwrap();
        let red = api_reference(
            &base[..SEMVER_BASELINE_ABBREV],
            &moved,
            &repo.git(&["rev-parse", "HEAD"]),
        )
        .expect_err("the earlier comment-only move is still in the range");
        assert!(red.contains(&nudge[..SEMVER_BASELINE_ABBREV]), "{red}");
        let moved = baseline_moved(&repo.path, &nudge[..SEMVER_BASELINE_ABBREV]).unwrap();
        api_reference(
            &parent[..SEMVER_BASELINE_ABBREV],
            &moved,
            &repo.git(&["rev-parse", "HEAD"]),
        )
        .expect("a move to a new hash with a `breaking:` line is a declaration");
    }

    /// Task R11, fix round 1: the `api` step's guard on `rdex/facts.recorded`,
    /// on synthetic pairs — a record that appends is green, one that edits
    /// or drops a published line is red and says on which line.
    #[test]
    fn a_facts_record_that_edits_a_published_block_is_red_and_one_that_appends_is_green() {
        let published = "# history\nversion 1 additive 2026-09-24\nbaseline: 1111\n+ a::Alpha\n";
        facts_record_extends(published, published, "main").expect("the same record extends itself");
        let appended =
            format!("{published}version 2 additive 2026-09-25\nbaseline: 1111\n+ a::Beta\n");
        facts_record_extends(published, &appended, "main").expect("an appended block extends it");
        let crlf = appended.replace('\n', "\r\n");
        facts_record_extends(published, &crlf, "main")
            .expect("CRLF in the checkout is not an edit");
        let commented = format!("{published}\n# a note\n{}", &appended[published.len()..]);
        facts_record_extends(published, &commented, "main")
            .expect("a comment before the new block is fine");
        // The case a byte prefix alone lets through: a line added to the last
        // published block, after every published byte.
        let extended = published.replace("+ a::Alpha\n", "+ a::Alpha\n+ a::Beta\n");
        let e = facts_record_extends(published, &extended, "main")
            .expect_err("the last published block is closed");
        assert!(e.contains("adds `+ a::Beta` to the last block"), "{e}");
        let in_place = published.replace("+ a::Alpha", "+ a::Gamma");
        let e = facts_record_extends(published, &in_place, "origin/main")
            .expect_err("an edited block is red");
        assert!(e.contains("on origin/main") && e.contains("line 4"), "{e}");
        let renumbered = published.replace("version 1 additive", "version 1 breaking: x");
        let e = facts_record_extends(published, &renumbered, "main")
            .expect_err("an edited header is red");
        assert!(e.contains("line 2"), "{e}");
        let truncated = &published[..published.len() - 3];
        let e =
            facts_record_extends(published, truncated, "main").expect_err("a dropped line is red");
        assert!(e.contains("line 4"), "{e}");
        let e = facts_record_extends(published, "", "main").expect_err("a deleted record is red");
        assert!(e.contains("line 1"), "{e}");
    }

    // -----------------------------------------------------------------
    // The `api` step (wave 6, task 0)
    // -----------------------------------------------------------------

    /// The step is `cargo semver-checks check-release -p rdex --baseline-rev
    /// <hash>`, the hash appended at run time from the baseline file.
    #[test]
    fn the_api_step_is_semver_checks_against_the_baseline_file() {
        let api = step("api");
        assert_eq!(api.args, &["semver-checks", "check-release"]);
        assert_eq!(
            semver_args(api.args, "rdex", "base"),
            [
                "semver-checks",
                "check-release",
                "-p",
                "rdex",
                "--baseline-rev",
                "base",
                "--features",
                "oracle"
            ]
        );
        assert_eq!(
            semver_args(api.args, "remu64", "base"),
            [
                "semver-checks",
                "check-release",
                "-p",
                "remu64",
                "--baseline-rev",
                "base"
            ]
        );
        assert_eq!(API_PACKAGES, &["rdex", "remu64"]);
        assert!(api.env.is_empty());
        assert_eq!(
            GATE.last().map(|s| s.name),
            Some("api"),
            "the api step runs last: a broken API is a finding to read after the suite, not instead of it"
        );
    }

    /// The baseline file in this tree parses and names a commit in this
    /// repository's history — `--baseline-rev` on a hash git cannot check
    /// out fails inside cargo-semver-checks with a message about cloning,
    /// which is not the message anyone should have to decode.
    #[test]
    fn the_checked_in_baseline_names_an_ancestor_of_head() {
        let workspace = workspace_root();
        let baseline = read_semver_baseline(&workspace)
            .unwrap_or_else(|why| panic!("{SEMVER_BASELINE_FILE}: {why}"));
        let status = git_in(&workspace)
            .args(["merge-base", "--is-ancestor", &baseline, "HEAD"])
            .status()
            .expect("git runs");
        assert!(
            status.success(),
            "{SEMVER_BASELINE_FILE} names {baseline}, which is not an ancestor of HEAD; the api step would compare against a commit this branch never had"
        );
    }

    #[test]
    fn a_baseline_file_is_one_hash_and_comments() {
        assert_eq!(
            parse_semver_baseline("# the baseline\ncf5178a2d02742de54a344aaf889362b04fc8eaf\n")
                .unwrap(),
            "cf5178a2d027",
            "abbreviated to SEMVER_BASELINE_ABBREV digits for the command line"
        );
        // R11 fix round 2: the full hash only. `rdex/facts.recorded` records
        // the baseline each block was written against and compares it by
        // equality, so an abbreviation here would make the two files name
        // one commit two ways.
        assert!(
            parse_semver_baseline("cf5178a\n")
                .unwrap_err()
                .contains("not a full 40-digit"),
            "an abbreviated hash is refused"
        );
        assert!(
            parse_semver_baseline("# nothing\n")
                .unwrap_err()
                .contains("names no commit")
        );
        assert!(
            parse_semver_baseline("main\n")
                .unwrap_err()
                .contains("not a full 40-digit")
        );
        assert!(
            parse_semver_baseline("cf51\n").is_err(),
            "too short to be a hash"
        );
    }

    #[test]
    fn a_breaking_line_is_a_line_that_starts_with_the_word() {
        assert!(message_has_breaking_line(
            "rdex: re-type ModuleHit\n\nbreaking: ModuleHit gained a field; VectRE does not use it (grep on 2026-09-18)\n"
        ));
        assert!(message_has_breaking_line(
            "  breaking: indented still counts\n"
        ));
        assert!(!message_has_breaking_line(
            "this is not breaking: the word is mid-line\n"
        ));
        assert!(!message_has_breaking_line("nothing here\n"));
    }

    /// Every branch of the rule, from the two pure functions.
    #[test]
    fn the_api_verdict_is_green_when_compatible_or_declared_and_red_otherwise() {
        let b = "cf5178a2d027";
        let a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let c = "cccccccccccccccccccccccccccccccccccccccc";
        let mv = |commit: &str, declared: bool| BaselineMove {
            commit: commit.into(),
            declared,
            keeps_hash: false,
        };
        let no = BaselineMoved::No;
        let declared_head = BaselineMoved::Committed(vec![mv(a, true)]);
        let mixed = BaselineMoved::Committed(vec![mv(a, true), mv(c, false)]);

        // git alone decides these two.
        let in_tree = api_reference(b, &BaselineMoved::InWorkingTree, a).unwrap_err();
        assert!(
            in_tree.contains("modified in the working tree"),
            "{in_tree}"
        );
        assert!(
            in_tree.contains("Commit the move with a `breaking:` line"),
            "{in_tree}"
        );
        let undeclared = api_reference(b, &mixed, c).unwrap_err();
        assert!(
            undeclared.contains("1 of the 2 commit(s)") && undeclared.contains(&c[..12]),
            "{undeclared}"
        );
        assert!(
            !undeclared.contains(&format!("{}, {}", &a[..12], &c[..12])),
            "{undeclared}"
        );

        // The reference: the file when nothing moved or HEAD is the last
        // mover; the last mover when HEAD is later than it (R1).
        let plain = api_reference(b, &no, c).unwrap();
        assert_eq!(
            plain,
            ApiReference::Baseline {
                rev: b.into(),
                movers: vec![]
            }
        );
        let at_mover = api_reference(b, &declared_head, a).unwrap();
        assert_eq!(
            at_mover,
            ApiReference::Baseline {
                rev: b.into(),
                movers: vec![a[..12].into()]
            }
        );
        let after_mover = api_reference(b, &declared_head, c).unwrap();
        assert_eq!(
            after_mover,
            ApiReference::LastMove {
                rev: a[..12].into()
            }
        );

        // Verdicts.
        for reference in [&plain, &at_mover, &after_mover] {
            assert!(api_verdict("rdex", SemverOutcome::Compatible, reference).is_ok());
        }
        let green = api_verdict("rdex", SemverOutcome::Breaking, &at_mover).unwrap();
        assert!(
            green.contains("declared")
                && green.contains(&a[..12])
                && green.contains("HEAD is the last"),
            "{green}"
        );
        let broke = api_verdict("rdex", SemverOutcome::Breaking, &plain).unwrap_err();
        assert!(
            broke.contains(SEMVER_BASELINE_FILE) && broke.contains("did not move"),
            "{broke}"
        );
        assert!(broke.contains("VECTRE-HANDOFF"), "{broke}");
        let again = api_verdict("remu64", SemverOutcome::Breaking, &after_mover).unwrap_err();
        assert!(
            again.starts_with("remu64's public API breaks against"),
            "{again}"
        );
        assert!(
            again.contains(&a[..12]) && again.contains("second break after a declared one"),
            "{again}"
        );
    }

    /// The `Summary` line is the measurement; its absence is not a verdict.
    #[test]
    fn the_semver_summary_is_read_and_its_absence_is_no_measurement() {
        assert_eq!(
            parse_semver_summary(
                "    Checked [0.06s] 196 checks\n     Summary no semver update required\n    Finished [63s] rdex\n"
            ),
            Ok(SemverSummary::NoUpdate)
        );
        assert_eq!(
            parse_semver_summary(
                "--- failure function_missing ---\n     Summary semver requires new major version: 3 major and 0 minor checks failed\n"
            ),
            Ok(SemverSummary::Major)
        );
        assert_eq!(
            parse_semver_summary(
                "     Summary semver requires new minor version: 0 major and 1 minor checks failed\n"
            ),
            Ok(SemverSummary::Minor)
        );
        let crash = parse_semver_summary(
            "     Cloning deadbeefdead\nerror: failed to clone: revision not found\n",
        )
        .unwrap_err();
        assert!(crash.contains("nothing was measured"), "{crash}");
        assert!(crash.contains("no `Summary` line"), "{crash}");
        let unknown = parse_semver_summary("     Summary something new\n").unwrap_err();
        assert!(unknown.contains("nothing was measured"), "{unknown}");
    }

    #[test]
    fn baseline_moves_are_parsed_from_the_log_records() {
        assert_eq!(parse_baseline_moves(""), BaselineMoved::No);
        let log = "abc1234abc1234abc1234abc1234abc1234abc12\0rdex: break ModuleHit\n\nbreaking: ModuleHit re-typed\n\x01\ndef5678def5678def5678def5678def5678def56\0docs: advance the baseline\n\x01\n";
        assert_eq!(
            parse_baseline_moves(log),
            BaselineMoved::Committed(vec![
                BaselineMove {
                    commit: "abc1234abc1234abc1234abc1234abc1234abc12".into(),
                    declared: true,
                    keeps_hash: false
                },
                BaselineMove {
                    commit: "def5678def5678def5678def5678def5678def56".into(),
                    declared: false,
                    keeps_hash: false
                },
            ])
        );
    }

    /// Git on a scratch repository, both ways: a committed move without a
    /// `breaking:` line is `Committed[undeclared]`, one with it is
    /// `Committed[declared]`, an uncommitted edit is `InWorkingTree`, and the
    /// commit that *created* the file is not a move.
    #[test]
    fn baseline_moved_reads_every_commit_that_modified_the_file_since_the_baseline() {
        let repo = std::env::temp_dir().join(format!("rdex-baseline-moved-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&repo);
        std::fs::create_dir_all(repo.join("rdex")).expect("scratch repo");
        let git = |args: &[&str]| {
            let output = git_in(&repo).args(args).output().expect("git runs");
            assert!(
                output.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8_lossy(&output.stdout).trim().to_string()
        };
        git(&["init", "-q"]);
        git(&["config", "user.email", "t@t"]);
        git(&["config", "user.name", "t"]);
        git(&["config", "commit.gpgsign", "false"]);
        std::fs::write(repo.join("a.txt"), "a").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "base"]);
        let base = git(&["rev-parse", "HEAD"]);
        std::fs::write(repo.join(SEMVER_BASELINE_FILE), format!("{base}\n")).unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "create the baseline file"]);
        assert_eq!(
            baseline_moved(&repo, &base).unwrap(),
            BaselineMoved::No,
            "creating the file is not a move"
        );
        std::fs::write(
            repo.join(SEMVER_BASELINE_FILE),
            format!("{base}\n# edited\n"),
        )
        .unwrap();
        assert_eq!(
            baseline_moved(&repo, &base).unwrap(),
            BaselineMoved::InWorkingTree
        );
        git(&["commit", "-q", "-am", "move without the line"]);
        let undeclared = git(&["rev-parse", "HEAD"]);
        assert_eq!(
            baseline_moved(&repo, &base).unwrap(),
            BaselineMoved::Committed(vec![BaselineMove {
                commit: undeclared.clone(),
                declared: false,
                keeps_hash: true
            }])
        );
        std::fs::write(
            repo.join(SEMVER_BASELINE_FILE),
            format!("{base}\n# edited twice\n"),
        )
        .unwrap();
        git(&[
            "commit",
            "-q",
            "-am",
            "rdex: break\n\nbreaking: X re-typed; VectRE does not use it",
        ]);
        let declared = git(&["rev-parse", "HEAD"]);
        assert_eq!(
            baseline_moved(&repo, &base).unwrap(),
            BaselineMoved::Committed(vec![
                BaselineMove {
                    commit: undeclared,
                    declared: false,
                    keeps_hash: true
                },
                BaselineMove {
                    commit: declared,
                    declared: true,
                    keeps_hash: true
                },
            ])
        );
        let _ = std::fs::remove_dir_all(&repo);
    }

    /// A detached scratch worktree of `HEAD` under the system temp directory,
    /// named per process, removed on drop — assertion failures included, so a
    /// red leaves no worktree registered in the repository and no hundreds of
    /// megabytes in TEMP (fix round 2, R2). Under TEMP and not `target/`: a
    /// worktree under a worktree under `target/` put `link.exe` past
    /// MAX_PATH (measured, exit 1104).
    struct ScratchWorktree {
        workspace: PathBuf,
        path: PathBuf,
    }

    impl ScratchWorktree {
        fn of_head(workspace: &Path) -> ScratchWorktree {
            let path =
                std::env::temp_dir().join(format!("rdex-api-injection-{}", std::process::id()));
            let scratch = ScratchWorktree {
                workspace: workspace.to_path_buf(),
                path,
            };
            scratch.discard();
            let added = git_in(workspace)
                .args(["worktree", "add", "--detach"])
                .arg(&scratch.path)
                .arg("HEAD")
                .status()
                .expect("git runs");
            assert!(added.success(), "could not add the scratch worktree");
            scratch
        }

        /// A directory left by an interrupted run is not a worktree git
        /// knows, and `worktree add` refuses an existing directory: remove
        /// both ways.
        fn discard(&self) {
            let _ = git_in(&self.workspace)
                .args(["worktree", "remove", "--force"])
                .arg(&self.path)
                .status();
            let _ = std::fs::remove_dir_all(&self.path);
            let _ = git_in(&self.workspace).args(["worktree", "prune"]).status();
        }

        fn git(&self, args: &[&str]) -> String {
            let output = git_in(&self.path).args(args).output().expect("git runs");
            assert!(
                output.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8_lossy(&output.stdout).trim().to_string()
        }

        /// Apply `edits` to `rel`, each `from` required to be present once.
        fn inject(&self, rel: &str, edits: &[(&str, &str)]) {
            let path = self.path.join(rel);
            let mut text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{rel}: {e}"));
            for (from, to) in edits {
                assert!(
                    text.contains(from),
                    "the injection site `{from}` moved in {rel}"
                );
                text = text.replacen(from, to, 1);
            }
            std::fs::write(&path, text).expect("inject");
        }

        /// Move the baseline file to `to`, a full hash. A real move: since
        /// R11 fix round 2 an edit that keeps the hash (the comment this
        /// helper used to append) is refused as declaring nothing.
        fn move_baseline(&self, to: &str) {
            let path = self.path.join(SEMVER_BASELINE_FILE);
            std::fs::write(&path, format!("{to}\n")).expect("move the baseline");
        }

        fn api(&self) -> (Result<String, String>, String) {
            api_step_over_detailed(&self.path, &cargo_bin(), step("api").args, &["rdex"])
        }
    }

    impl Drop for ScratchWorktree {
        fn drop(&mut self) {
            self.discard();
        }
    }

    /// The step reds on real breaking changes, watched rather than
    /// reasoned, through the same path the gate runs: a scratch worktree of
    /// `HEAD` with three injections into `rdex` — `#[non_exhaustive]`
    /// **added** to `PeExportTarget` (exhaustive in the baseline, matched
    /// exhaustively by any consumer), `read_pe_exports_with_notes` made
    /// private (and dropped from the crate-root re-export), and a parameter
    /// added to `read_pe_load_config` (its two internal callers updated) —
    /// every one an item the **baseline** has, which is what makes it a
    /// break: the first draft injected into `rdex::demangle`, a module the
    /// baseline does not have, and the tool rightly saw nothing missing.
    /// Checked against the checked-in baseline by [`api_step_over`], which
    /// must red naming the file and the rule while the tool names all three
    /// lints. Then, in the same scratch, every branch of the rule in turn:
    ///
    /// 1. the break with an undeclared committed move → red naming the commit;
    /// 2. the same commit amended with a `breaking:` line → green, declared;
    /// 3. (R1) a compatible commit after the declared move → green against
    ///    the move;
    /// 4. (R1) a second, undeclared break after the declared move → red,
    ///    "second break after a declared one";
    /// 5. (R1) that break declared by a second move → green, declared by
    ///    **one** mover: the move names `first_move`, so the range since the
    ///    baseline holds only the declaring commit (a real move since R11
    ///    fix round 2; several movers in one range are covered by the unit
    ///    tests of `api_reference` and `baseline_moved`);
    /// 6. (M1) a rev the tool cannot check out → "nothing was measured".
    ///
    /// The direction of the first injection matters and was measured the
    /// wrong way first: the plan's rule-3 line said "remove
    /// `#[non_exhaustive]` from an enum", and a scratch copy with it removed
    /// from `DebugPayload` **passed** (`196 checks: 196 pass`) — correctly,
    /// because removing the attribute only widens what a consumer may
    /// write. Adding it is the break.
    ///
    /// Not `#[ignore]`d: six tool runs in the scratch's own `target/` (about
    /// two and a half minutes on the reference host, measured), which is
    /// what it costs for the one test that proves the api step can go red
    /// to run every time the gate does. A test nobody runs is a discipline,
    /// not a ratchet.
    #[test]
    fn the_api_step_reds_on_breaking_changes_in_a_scratch_copy() {
        let scratch = ScratchWorktree::of_head(&workspace_root());
        scratch.git(&["config", "user.email", "t@t"]);
        scratch.git(&["config", "user.name", "t"]);
        scratch.git(&["config", "commit.gpgsign", "false"]);

        scratch.inject(
            "rdex/src/pe_exports.rs",
            &[
                (
                    "\npub enum PeExportTarget {",
                    "\n#[non_exhaustive]\npub enum PeExportTarget {",
                ),
                (
                    "pub fn read_pe_exports_with_notes(",
                    "fn read_pe_exports_with_notes(",
                ),
            ],
        );
        scratch.inject(
            "rdex/src/lib.rs",
            // The re-export wherever rustfmt put it on its line: the site
            // is the name and its comma, not a line of its own (wave 6 task
            // 1 fix round 1 — the line reflowed when the `_typed` doors
            // joined it, and this test went red at the next HEAD).
            &[("read_pe_exports_with_notes,", "")],
        );
        // And from the facade, which re-exports it since task R25.2.
        scratch.inject("rdex/src/facts.rs", &[("read_pe_exports_with_notes,", "")]);
        scratch.inject(
            "rdex/src/pe_load_config.rs",
            &[
                (
                    "pub fn read_pe_load_config(image: &PeImage)",
                    "pub fn read_pe_load_config(image: &PeImage, _lenient: bool)",
                ),
                (
                    "read_pe_load_config(&image)",
                    "read_pe_load_config(&image, false)",
                ),
            ],
        );
        scratch.inject(
            "rdex/src/pe_process.rs",
            &[(
                "read_pe_load_config(image)",
                "read_pe_load_config(image, false)",
            )],
        );

        // Through the gate's own path, the tool's output captured so the
        // lints can be quoted.
        let (verdict, printed) = scratch.api();
        let red = verdict.expect_err("the api step must red a tree with three breaking changes");
        for lint in [
            "enum_marked_non_exhaustive",
            "function_missing",
            "function_parameter_count_changed",
        ] {
            assert!(
                printed.contains(lint),
                "the tool must name `{lint}`:\n{printed}"
            );
        }
        assert!(printed.contains("PeExportTarget"), "{printed}");
        // Which undeclared red depends on the HEAD the scratch is taken of
        // (wave 6 task 11): nothing moved since the baseline, or HEAD
        // declares a break itself ("did not move for this one"), or HEAD
        // is later than a declared move ("a second break after a declared
        // one"). Each names the baseline file; none is a green.
        assert!(
            red.contains(SEMVER_BASELINE_FILE)
                && (red.contains("did not move")
                    || red.contains("second break after a declared one")),
            "{red}"
        );
        eprintln!("api step red, as expected: {red}");

        // 1. The same break with an undeclared committed move.
        // To the parent of the commit that carries the break, as §5 says:
        // the scratch's HEAD, since the injections are not committed yet.
        let parent = scratch.git(&["rev-parse", "HEAD"]);
        scratch.move_baseline(&parent);
        scratch.git(&[
            "commit",
            "-q",
            "-am",
            "inject: move the baseline without the line",
        ]);
        let undeclared = scratch
            .api()
            .0
            .expect_err("a break with an undeclared move is red");
        assert!(undeclared.contains("no `breaking:` line"), "{undeclared}");
        eprintln!("undeclared move, as expected: {undeclared}");

        // 2. Amended with the line: declared.
        scratch.git(&[
            "commit",
            "-q",
            "--amend",
            "-m",
            "inject: move the baseline\n\nbreaking: PeExportTarget non-exhaustive, read_pe_exports_with_notes private, read_pe_load_config re-typed — an injection, VectRE uses none of it",
        ]);
        let declared = scratch
            .api()
            .0
            .expect("a break every mover declares is green");
        assert!(
            declared.contains("declared") && declared.contains("HEAD is the last"),
            "{declared}"
        );
        eprintln!("declared move, as expected: {declared}");
        let first_move = scratch.git(&["rev-parse", "HEAD"]);

        // 3. R1: a compatible commit after the declared move is green,
        //    checked against the move rather than the file.
        scratch.inject(
            "rdex/src/lib.rs",
            &[(
                "//! `deny` rather than `forbid`",
                "//! (an injected doc line)\n//! `deny` rather than `forbid`",
            )],
        );
        scratch.git(&["commit", "-q", "-am", "inject: a doc line, compatible"]);
        let compatible = scratch
            .api()
            .0
            .expect("a compatible change after a declared move is green");
        assert!(
            compatible.contains("the last declared baseline move")
                && compatible.contains(&first_move[..12]),
            "{compatible}"
        );
        eprintln!("compatible change after the declared move, as expected: {compatible}");

        // 4. R1: a second break after the declared move, undeclared: red.
        scratch.inject(
            "rdex/src/pe_imports.rs",
            &[(
                "\npub enum ThunkWidth {",
                "\n#[non_exhaustive]\npub enum ThunkWidth {",
            )],
        );
        scratch.git(&["commit", "-q", "-am", "inject: a second break, undeclared"]);
        let (second, printed) = scratch.api();
        let second = second.expect_err("a second break after a declared move must be red");
        assert!(printed.contains("ThunkWidth"), "{printed}");
        assert!(
            second.contains("second break after a declared one")
                && second.contains(&first_move[..12]),
            "{second}"
        );
        eprintln!("undeclared second break, as expected: {second}");

        // 5. R1: the second break declared by a second move: green, one mover
        //    (the range starts at the hash the file now names).
        // To the first move, which predates the second break: a hash the
        // file has not named before, so a real move.
        scratch.move_baseline(&first_move);
        scratch.git(&[
            "commit",
            "-q",
            "-am",
            "inject: declare the second break\n\nbreaking: ThunkWidth non-exhaustive — an injection",
        ]);
        let twice = scratch
            .api()
            .0
            .expect("a second break declared by a second move is green");
        let second_move = scratch.git(&["rev-parse", "HEAD"]);
        assert!(
            twice.contains(&format!(
                "breaks against {}, declared: every commit that moved {SEMVER_BASELINE_FILE} since ({})",
                &first_move[..12],
                &second_move[..12]
            )),
            "checked against the first move, declared by the one commit since it: {twice}"
        );
        eprintln!("second declared move, as expected: {twice}");

        // 6. M1: a rev the tool cannot check out is a crash, not a verdict.
        let crash = semver_check(
            &scratch.path,
            &cargo_bin(),
            step("api").args,
            "rdex",
            "deadbeefdead",
        )
        .expect_err("a bad --baseline-rev must not produce a verdict");
        assert!(crash.contains("nothing was measured"), "{crash}");
        eprintln!("bad baseline rev, as expected: {crash}");
    }

    /// Wave 6 task 11: at a HEAD that is itself the last declared move, a
    /// clean tree is judged against the baseline (HEAD's declaration covers
    /// it), and a tree that differs from HEAD is judged against HEAD — an
    /// uncommitted break is declared by nobody.
    #[test]
    fn an_uncommitted_change_on_a_declared_head_is_checked_against_head() {
        let head = "6fa3f78aed2b0000000000000000000000000000";
        let declared = ApiReference::Baseline {
            rev: "ce453bcdfd58".to_string(),
            movers: vec!["6fa3f78aed2b".to_string()],
        };
        assert_eq!(
            api_reference_for_tree(declared.clone(), head, false),
            declared,
            "a clean tree at the declaring HEAD is judged against the baseline"
        );
        let dirty = api_reference_for_tree(declared, head, true);
        assert_eq!(
            dirty,
            ApiReference::UncommittedOnDeclared {
                rev: "6fa3f78aed2b".to_string()
            }
        );
        let red = api_verdict("rdex", SemverOutcome::Breaking, &dirty).unwrap_err();
        assert!(
            red.contains("did not move") && red.contains(SEMVER_BASELINE_FILE),
            "{red}"
        );
        assert!(api_verdict("rdex", SemverOutcome::Compatible, &dirty).is_ok());
        // Nothing moved, or HEAD after the last move: the tree state does
        // not change the reference.
        for reference in [
            ApiReference::Baseline {
                rev: "ce453bcdfd58".to_string(),
                movers: Vec::new(),
            },
            ApiReference::LastMove {
                rev: "6fa3f78aed2b".to_string(),
            },
        ] {
            assert_eq!(
                api_reference_for_tree(reference.clone(), head, true),
                reference
            );
        }
    }
}
