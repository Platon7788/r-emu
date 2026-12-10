//! `cargo xtask docs-check [<base> [<head>]]`: a push that changes the
//! product must change its documentation too, or say why not.
//!
//! The owner's rule (2026-12-10): documentation is brought up to date with
//! every push, so that it trails the code as little as possible. A rule that
//! is only remembered is the one that slips, so this checks it, as the
//! engine-digest line in `perf.recorded` checks the bench rule:
//!
//! - the range is `<base>...<head>` (default `origin/main...HEAD`), what a
//!   push of `<head>` onto `<base>` would add;
//! - when it changes a product file (a source file or the manifest of one of
//!   the four published crates), it must also change a document: a README,
//!   or a Markdown file under `docs/`;
//! - or one of its commit messages carries a line
//!   `Docs-unchanged: <reason>`, which makes the decision a line in a
//!   reviewed commit rather than a silence.
//!
//! It cannot tell whether the documents changed say the right thing; review
//! does that. It makes forgetting impossible to do quietly.

use std::path::Path;
use std::process::ExitCode;

/// The crates whose behaviour a reader of the documents relies on.
const PRODUCT_CRATES: &[&str] = &["remu64", "rdex", "remu64-protocol", "remu64-tui"];

/// The trailer that records a decision to leave the documents as they are.
pub(crate) const TRAILER: &str = "Docs-unchanged:";

pub(crate) fn is_product(path: &str) -> bool {
    PRODUCT_CRATES.iter().any(|krate| {
        path.strip_prefix(krate)
            .and_then(|rest| rest.strip_prefix('/'))
            .is_some_and(|rest| rest.starts_with("src/") || rest == "Cargo.toml")
    })
}

pub(crate) fn is_document(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    if name == "README.md" || name == "README.ru.md" {
        return true;
    }
    // FULL-REPORT.md is a local report that is never committed.
    path.starts_with("docs/") && path.ends_with(".md") && path != "docs/FULL-REPORT.md"
}

/// The reason a commit message gives for leaving the documents alone, if any.
pub(crate) fn stated_reason(message: &str) -> Option<&str> {
    message
        .lines()
        .filter_map(|line| line.trim().strip_prefix(TRAILER))
        .map(str::trim)
        .find(|reason| !reason.is_empty())
}

/// The verdict on one range: `Ok` with a line saying why it passes, or `Err`
/// naming the product files that changed without a document.
pub(crate) fn judge(changed: &[String], messages: &[String]) -> Result<String, String> {
    let product: Vec<&String> = changed.iter().filter(|p| is_product(p)).collect();
    if product.is_empty() {
        return Ok("no product file changed".into());
    }
    let documents: Vec<&String> = changed.iter().filter(|p| is_document(p)).collect();
    if !documents.is_empty() {
        let names: Vec<&str> = documents.iter().map(|p| p.as_str()).collect();
        return Ok(format!(
            "{} product file(s) changed, documents updated: {}",
            product.len(),
            names.join(", ")
        ));
    }
    if let Some(reason) = messages.iter().find_map(|m| stated_reason(m)) {
        return Ok(format!(
            "{} product file(s) changed, documents left as they are: {reason}",
            product.len()
        ));
    }
    let shown: Vec<&str> = product.iter().take(10).map(|p| p.as_str()).collect();
    let more = product.len().saturating_sub(shown.len());
    let tail = if more > 0 {
        format!(" and {more} more")
    } else {
        String::new()
    };
    Err(format!(
        "{} product file(s) changed and no document did: {}{tail}. Update the documents this change makes stale (docs/VECTRE-HANDOFF.md for anything a consumer sees, docs/*-STATUS.md, README.md/README.ru.md, docs/ROADMAP.md, docs/CLAIMS.md), or, when none is, add a line `{TRAILER} <reason>` to a commit message in the range.",
        product.len(),
        shown.join(", ")
    ))
}

fn git_lines(root: &Path, args: &[&str]) -> Result<String, String> {
    let output = crate::util::git_in(root)
        .args(args)
        .output()
        .map_err(|e| format!("git could not be started: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

pub(crate) fn check_range(root: &Path, base: &str, head: &str) -> Result<String, String> {
    let range = format!("{base}...{head}");
    let changed: Vec<String> = git_lines(root, &["diff", "--name-only", &range])?
        .lines()
        .map(str::to_owned)
        .collect();
    let log = git_lines(
        root,
        &["log", "--format=%B%x00", &format!("{base}..{head}")],
    )?;
    let messages: Vec<String> = log.split('\0').map(str::to_owned).collect();
    judge(&changed, &messages)
}

pub(crate) fn run_docs_check(args: &[String]) -> ExitCode {
    if args.len() > 2 {
        eprintln!("xtask: docs-check takes at most <base> and <head>");
        return ExitCode::from(2);
    }
    let base = args.first().map_or("origin/main", String::as_str);
    let head = args.get(1).map_or("HEAD", String::as_str);
    let root = crate::util::workspace_root();
    match check_range(&root, base, head) {
        Ok(line) => {
            println!("docs-check {base}...{head}: ok, {line}");
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("docs-check {base}...{head}: RED. {why}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|i| (*i).to_owned()).collect()
    }

    #[test]
    fn product_files_are_the_four_crates_sources_and_manifests() {
        for path in [
            "remu64/src/memory.rs",
            "rdex/src/emulate/program_file.rs",
            "remu64-protocol/src/client.rs",
            "remu64-tui/src/ui.rs",
            "rdex/Cargo.toml",
        ] {
            assert!(is_product(path), "{path} is product");
        }
        for path in [
            "remu64/tests/fault_leaves_state_test.rs",
            "remu64/benches/perf.recorded",
            "xtask/src/main.rs",
            "remu64-coverage/src/main.rs",
            "vendor/undname/src/lib.rs",
            "remu64src/x.rs",
            "Cargo.toml",
        ] {
            assert!(!is_product(path), "{path} is not product");
        }
    }

    #[test]
    fn documents_are_readmes_and_markdown_under_docs_but_not_the_local_report() {
        for path in [
            "README.md",
            "README.ru.md",
            "remu64/README.md",
            "docs/VECTRE-HANDOFF.md",
        ] {
            assert!(is_document(path), "{path} is a document");
        }
        for path in [
            "docs/FULL-REPORT.md",
            "docs/evidence/x.json",
            "CLAUDE.md",
            "notes.md",
        ] {
            assert!(!is_document(path), "{path} is not a document");
        }
    }

    #[test]
    fn a_product_change_without_a_document_or_a_reason_is_red_and_named() {
        let err = judge(
            &s(&["remu64/src/memory.rs", "remu64/tests/t.rs"]),
            &s(&["Fix it\n"]),
        )
        .unwrap_err();
        assert!(err.contains("remu64/src/memory.rs"), "{err}");
        assert!(err.contains(TRAILER), "{err}");
    }

    #[test]
    fn a_document_in_the_range_passes() {
        let ok = judge(&s(&["rdex/src/a.rs", "docs/VECTRE-HANDOFF.md"]), &s(&["x"])).unwrap();
        assert!(ok.contains("docs/VECTRE-HANDOFF.md"), "{ok}");
    }

    #[test]
    fn a_stated_reason_passes_and_an_empty_one_does_not() {
        let changed = s(&["remu64/src/engine.rs"]);
        let ok = judge(
            &changed,
            &s(&["Respell a constant\n\nDocs-unchanged: same value, nothing observable\n"]),
        )
        .unwrap();
        assert!(ok.contains("same value"), "{ok}");
        assert!(judge(&changed, &s(&["x\n\nDocs-unchanged:   \n"])).is_err());
    }

    #[test]
    fn a_range_without_product_changes_passes() {
        assert!(judge(&s(&["xtask/src/main.rs", "remu64/tests/t.rs"]), &[]).is_ok());
        assert!(judge(&[], &[]).is_ok());
    }
}
