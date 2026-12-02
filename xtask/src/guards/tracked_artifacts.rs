//! What an agent produces about its work stays out of git (CLAUDE.md, "Never
//! track"): checkpoints under an openspec change and opaque evidence archives.
//!
//! Between 2026-11-16 and 2026-12-02, 143 checkpoint files and 24 `.zip`
//! archives were committed to `main` and pushed, 15 of the archives naming
//! this machine's paths. The rule was in the prose and nothing checked it.
//! The files were taken out of the index (they stay on disk) and this guard
//! keeps them out: it asks git, not the file system, so a file that exists
//! locally but is untracked passes, and one added with `git add -f` fails.

#![cfg(test)]

use crate::util::{git_in, workspace_root};

/// A tracked path this rule refuses, with the reason, or `None`.
fn refused(path: &str) -> Option<&'static str> {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".zip") {
        return Some("an archive cannot be reviewed in a diff; keep it local");
    }
    let mut parts = path.split('/');
    if parts.next() == Some("openspec")
        && parts.next() == Some("changes")
        && parts.next().is_some()
        && parts.next() == Some("checkpoints")
    {
        return Some("an agent checkpoint is a report, not a deliverable; keep it local");
    }
    None
}

#[test]
fn no_agent_checkpoint_or_evidence_archive_is_tracked() {
    let listed = git_in(&workspace_root())
        .args(["ls-files", "-z"])
        .output()
        .expect("git runs");
    assert!(listed.status.success(), "git ls-files failed");
    let stdout = String::from_utf8_lossy(&listed.stdout);
    let tracked: Vec<&str> = stdout.split('\0').filter(|p| !p.is_empty()).collect();
    assert!(
        tracked.len() > 500,
        "git listed {} files; a scan of nothing proves nothing",
        tracked.len()
    );
    let offences: Vec<String> = tracked
        .iter()
        .filter_map(|p| refused(p).map(|why| format!("{p}: {why}")))
        .collect();
    assert!(
        offences.is_empty(),
        "{} tracked file(s) that CLAUDE.md says never to track. Remove them from the index with `git rm --cached` (the file stays on disk):\n{}",
        offences.len(),
        offences.join("\n")
    );
}

#[test]
fn the_rule_refuses_both_shapes_and_nothing_else() {
    assert!(refused("docs/evidence/run.zip").is_some());
    assert!(refused("a/B.ZIP").is_some());
    assert!(refused("openspec/changes/harden/checkpoints/x.md").is_some());
    assert!(refused("openspec/changes/harden/checkpoints/sub/x.json").is_some());
    assert!(refused("openspec/changes/harden/tasks.md").is_none());
    assert!(refused("openspec/changes/harden/specs/a/spec.md").is_none());
    assert!(refused("openspec/checkpoints/x.md").is_none());
    assert!(refused("docs/evidence/README.md").is_none());
    assert!(refused("remu64/src/zip.rs").is_none());
}
