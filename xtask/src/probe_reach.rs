//! Dependency-free launcher for the offline R21 reach measurement.
use crate::util::{cargo_bin, exit_code_byte};
use std::{
    collections::BTreeMap,
    process::{Command, ExitCode},
};
const ARGS: &[&str] = &[
    "test",
    "-p",
    "rdex",
    "--features",
    "oracle",
    "--test",
    "probe_reach",
    "measured_reach_floor_cap_and_frame_cross_checks",
    "--",
    "--test-threads",
    "1",
    "--nocapture",
];
fn parse(args: &[String]) -> Result<BTreeMap<&'static str, String>, String> {
    let mut env = BTreeMap::new();
    env.insert("RDEX_PROBE_REACH_OFFLINE", "1".into());
    let (pairs, remainder) = args.as_chunks::<2>();
    for pair in pairs {
        if pair[1].is_empty() || pair[1].starts_with('-') {
            return Err(format!("{} requires a value, not a flag", pair[0]));
        }
        let key = match pair[0].as_str() {
            "--images" => "RDEX_PROBE_REACH_IMAGES",
            "--per-image" => {
                if !pair[1].bytes().all(|b| b.is_ascii_digit()) {
                    return Err("--per-image requires unsigned digits 1..400".into());
                }
                let n = pair[1]
                    .parse::<usize>()
                    .map_err(|_| "--per-image requires 1..400")?;
                if !(1..=400).contains(&n) {
                    return Err("--per-image requires 1..400".into());
                }
                "RDEX_PROBE_REACH_PER_IMAGE"
            }
            "--starts" => "RDEX_PROBE_REACH_STARTS",
            "--vectre-corpus" => "RDEX_PROBE_REACH_VECTRE_CORPUS",
            other => return Err(format!("unknown probe-reach option {other}")),
        };
        if pair[1].is_empty() || env.insert(key, pair[1].clone()).is_some() {
            return Err(format!("empty or repeated option {}", pair[0]));
        }
    }
    if !remainder.is_empty() {
        return Err("probe-reach options require values".into());
    }
    if env.contains_key("RDEX_PROBE_REACH_STARTS")
        && !env.contains_key("RDEX_PROBE_REACH_VECTRE_CORPUS")
    {
        return Err("--starts requires --vectre-corpus".into());
    }
    if env.contains_key("RDEX_PROBE_REACH_STARTS")
        && (env.contains_key("RDEX_PROBE_REACH_IMAGES")
            || env.contains_key("RDEX_PROBE_REACH_PER_IMAGE"))
    {
        return Err("--starts cannot be combined with --images or --per-image".into());
    }
    Ok(env)
}
pub(crate) fn run_probe_reach(args: &[String]) -> ExitCode {
    let env = match parse(args) {
        Ok(env) => env,
        Err(e) => {
            eprintln!(
                "{e}; cargo xtask probe-reach [--images comma,separated,list] [--per-image 1..400] [--vectre-corpus dir [--starts population.tsv]]"
            );
            return ExitCode::from(2);
        }
    };
    let status = Command::new(cargo_bin())
        .args(ARGS)
        .env_remove("RDEX_REQUIRE_PROBE_REACH")
        .env_remove("RDEX_PROBE_REACH_STARTS")
        .env_remove("RDEX_PROBE_REACH_IMAGES")
        .env_remove("RDEX_PROBE_REACH_PER_IMAGE")
        .env_remove("RDEX_PROBE_REACH_VECTRE_CORPUS")
        .envs(env)
        .status();
    match status {
        Ok(s) if s.success() => ExitCode::SUCCESS,
        Ok(s) => ExitCode::from(exit_code_byte(s.code().unwrap_or(1))),
        Err(e) => {
            eprintln!("cannot launch probe-reach: {e}");
            ExitCode::from(1)
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn probe_reach_arguments_map_only_to_offline_child_configuration() {
        assert_eq!(
            ARGS,
            &[
                "test",
                "-p",
                "rdex",
                "--features",
                "oracle",
                "--test",
                "probe_reach",
                "measured_reach_floor_cap_and_frame_cross_checks",
                "--",
                "--test-threads",
                "1",
                "--nocapture"
            ]
        );
        let env = parse(
            &[
                "--images",
                "ntdll.dll,kernel32.dll",
                "--per-image",
                "137",
                "--vectre-corpus",
                "fixtures/corpus",
            ]
            .map(String::from),
        )
        .unwrap();
        assert_eq!(env["RDEX_PROBE_REACH_IMAGES"], "ntdll.dll,kernel32.dll");
        assert_eq!(env["RDEX_PROBE_REACH_PER_IMAGE"], "137");
        assert_eq!(env["RDEX_PROBE_REACH_VECTRE_CORPUS"], "fixtures/corpus");
        assert_eq!(env["RDEX_PROBE_REACH_OFFLINE"], "1");
        assert_eq!(parse(&[]).unwrap().len(), 1);
        assert_eq!(
            parse(&["--vectre-corpus", "x", "--starts", "a.tsv"].map(String::from)).unwrap()["RDEX_PROBE_REACH_STARTS"],
            "a.tsv"
        );
        for bad in [
            vec!["--per-image", "0"],
            vec!["--per-image", "401"],
            vec!["--per-image", "NaN"],
            vec!["--per-image", "+2"],
            vec!["--per-image", "-2"],
            vec!["--images", "--per-image"],
            vec!["--vectre-corpus", "--starts"],
            vec!["--starts", "a.tsv"],
            vec![
                "--starts",
                "a.tsv",
                "--vectre-corpus",
                "x",
                "--per-image",
                "10",
            ],
            vec!["--images"],
            vec!["--unknown", "x"],
            vec!["--images", "a", "--images", "b"],
        ] {
            assert!(parse(&bad.into_iter().map(String::from).collect::<Vec<_>>()).is_err());
        }
    }
}

#[cfg(test)]
mod ratchet_guard {
    use crate::corpus::json::{self, Json};
    use std::{collections::BTreeMap, path::Path, process::Command};
    const RECORD: &str = "rdex/tests/probe_reach.recorded";
    fn number(value: &Json) -> Option<f64> {
        match value {
            Json::Int(n) => Some(*n as f64),
            Json::Float(n) => Some(*n),
            _ => None,
        }
    }
    fn ratchets(value: &Json) -> BTreeMap<(String, String), f64> {
        let mut out = BTreeMap::new();
        for mode in ["full", "gate"] {
            let Some(section) = value.get(mode) else {
                continue;
            };
            for field in ["floor_percent", "baseline_reach_percent"] {
                if let Some(n) = section.get(field).and_then(number) {
                    out.insert(("total".into(), format!("{mode}/{field}")), n);
                }
            }
            if let Some(images) = section.get("images").and_then(Json::as_array) {
                for row in images {
                    let Some(label) = row.get("label").and_then(Json::as_str) else {
                        continue;
                    };
                    for field in ["floor_percent", "baseline_reach_percent"] {
                        if let Some(n) = row.get(field).and_then(number) {
                            out.entry((label.to_ascii_lowercase(), format!("{mode}/{field}")))
                                .and_modify(|old| *old = f64::max(*old, n))
                                .or_insert(n);
                        }
                    }
                }
            }
        }
        out
    }
    fn declared(message: &str, target: &str) -> bool {
        message
            .lines()
            .filter_map(|line| line.trim_start().strip_prefix("ratchet-lowered: "))
            .filter_map(|line| line.split_once(char::is_whitespace))
            .any(|(name, reason)| name.eq_ignore_ascii_case(target) && !reason.trim().is_empty())
    }
    fn compare(before: &str, after: &str, messages: &str) -> Result<(), String> {
        let before_value = json::parse(before)?;
        let after_value = json::parse(after)?;
        let before = ratchets(&before_value);
        let after = ratchets(&after_value);
        let mut lowered = vec![];
        for ((target, path), n) in before {
            let now = after.get(&(target.clone(), path.clone())).copied();
            if now.is_none_or(|v| v < n) && !declared(messages, &target) {
                lowered.push(format!(
                    "{target} {path}: {n} -> {now:?}; requires ratchet-lowered: {target} <reason>"
                ));
            }
        }
        if let Some(old) = before_value
            .get("registration_audit")
            .and_then(|a| a.get("unaudited"))
            .and_then(number)
        {
            let now = after_value
                .get("registration_audit")
                .and_then(|a| a.get("unaudited"))
                .and_then(number);
            if now.is_none_or(|n| n > old) && !declared(messages, "registration_audit") {
                lowered.push(format!("registration_audit.unaudited {old} -> {now:?}; requires ratchet-lowered: registration_audit <reason>"));
            }
        }
        if let Some(review) = before_value
            .get("nested_review")
            .filter(|r| matches!(r, Json::Object(_)))
        {
            let now = after_value.get("nested_review");
            let changed = now.is_none_or(|now| {
                number(now.get("percent").unwrap_or(&Json::Null)).unwrap_or(f64::INFINITY)
                    > number(review.get("percent").unwrap_or(&Json::Null)).unwrap_or(0.0)
                    || ["date", "sampled"]
                        .iter()
                        .any(|field| now.get(field) != review.get(field))
                    || now
                        .get("endings")
                        .and_then(Json::as_array)
                        .is_none_or(|kinds| {
                            kinds.iter().any(|kind| {
                                !review
                                    .get("endings")
                                    .and_then(Json::as_array)
                                    .is_some_and(|old| old.contains(kind))
                            })
                        })
            });
            let date = now
                .and_then(|r| r.get("date"))
                .and_then(Json::as_str)
                .unwrap_or("<missing>");
            let declared = date.len() == 10
                && date.bytes().enumerate().all(|(index, byte)| {
                    if index == 4 || index == 7 {
                        byte == b'-'
                    } else {
                        byte.is_ascii_digit()
                    }
                })
                && messages
                    .lines()
                    .filter_map(|line| line.trim_start().strip_prefix("nested-review: "))
                    .filter_map(|line| line.split_once(char::is_whitespace))
                    .any(|(named, reason)| named == date && !reason.trim().is_empty());
            if changed && !declared {
                lowered.push(format!(
                    "nested_review changed: requires nested-review: {date} <reason> in this commit"
                ));
            }
        }
        if lowered.is_empty() {
            Ok(())
        } else {
            Err(lowered.join("\n"))
        }
    }
    fn merge_base_failure(code: Option<i32>, stderr: &str, shallow: bool) -> String {
        if code == Some(1) && stderr.trim().is_empty() {
            if shallow {
                "git merge-base found no common ancestor in shallow history; fetch the missing history before checking reach ratchets".into()
            } else {
                "reference and HEAD have no common ancestor".into()
            }
        } else {
            format!("git merge-base failed (exit {code:?}): {}", stderr.trim())
        }
    }
    #[test]
    fn merge_base_failures_distinguish_shallow_history_and_git_errors() {
        assert_eq!(
            merge_base_failure(Some(1), "", false),
            "reference and HEAD have no common ancestor"
        );
        assert!(merge_base_failure(Some(1), "", true).contains("shallow history"));
        let error = merge_base_failure(Some(128), "fatal: invalid object", false);
        assert!(error.contains("128") && error.contains("invalid object"));
        assert!(!error.contains("no common ancestor"));
        assert!(merge_base_failure(None, "interrupted", false).contains("interrupted"));
    }
    fn workspace_guard(workspace: &Path) -> Result<String, String> {
        let git = |args: &[&str]| {
            Command::new("git")
                .current_dir(workspace)
                .args(args)
                .output()
                .map_err(|e| e.to_string())
        };
        let reference = ["refs/facts/published", "origin/main"]
            .into_iter()
            .find(|r| git(&["rev-parse", "--verify", r]).is_ok_and(|o| o.status.success()))
            .ok_or("no published reference for reach ratchets")?;
        let checked = || -> Result<String, String> {
            let run = |args: &[&str]| -> Result<String, String> {
                let output = git(args)?;
                if !output.status.success() {
                    return Err(format!(
                        "git {args:?}: {}",
                        String::from_utf8_lossy(&output.stderr)
                    ));
                }
                Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
            };
            let ancestor = run(&["rev-parse", reference])?;
            let head = run(&["rev-parse", "HEAD"])?;
            let ancestry = git(&["merge-base", "--is-ancestor", reference, "HEAD"])?;
            let base = if ancestry.status.success() {
                ancestor.clone()
            } else {
                if ancestry.status.code() != Some(1) {
                    return Err(format!(
                        "git merge-base --is-ancestor failed ({}): {}",
                        ancestry.status,
                        String::from_utf8_lossy(&ancestry.stderr).trim()
                    ));
                }
                let output = git(&["merge-base", reference, "HEAD"])?;
                if !output.status.success() {
                    let shallow = run(&["rev-parse", "--is-shallow-repository"])? == "true";
                    return Err(merge_base_failure(
                        output.status.code(),
                        &String::from_utf8_lossy(&output.stderr),
                        shallow,
                    ));
                }
                String::from_utf8_lossy(&output.stdout).trim().to_string()
            };
            let record_at = |revision: &str| -> Result<String, String> {
                let listing = run(&["ls-tree", "--name-only", revision, "--", RECORD])?;
                if listing.is_empty() {
                    Ok("{}".into())
                } else {
                    run(&["show", &format!("{revision}:{RECORD}")])
                }
            };
            let commits = run(&[
                "rev-list",
                "--reverse",
                "--topo-order",
                &format!("{base}..HEAD"),
            ])?;
            let mut count = 0;
            for commit in commits.lines() {
                let after = record_at(commit)?;
                let message = run(&["show", "-s", "--format=%B", commit])?;
                for parent in run(&["show", "-s", "--format=%P", commit])?.split_whitespace() {
                    if run(&["diff", "--name-only", parent, commit, "--", RECORD])?.is_empty() {
                        continue;
                    }
                    let before = record_at(parent)?;
                    compare(&before, &after, &message)
                        .map_err(|error| format!("commit {commit}, parent {parent}: {error}"))?;
                    count += 1;
                }
            }
            let current =
                std::fs::read_to_string(workspace.join(RECORD)).map_err(|e| e.to_string())?;
            compare(&record_at("HEAD")?, &current, "")
                .map_err(|error| format!("uncommitted record: {error}"))?;
            Ok(format!(
                "merge-base {base} (reference {ancestor}, HEAD {head}): {count} record-changing parent comparisons and working tree checked"
            ))
        };
        checked()
            .map(|pass| format!("reference {reference}: {pass}"))
            .map_err(|error| format!("reference {reference}: {error}"))
    }
    #[test]
    fn published_reach_ratchets_cannot_silently_decrease() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        eprintln!(
            "reach ratchet guard: {}",
            workspace_guard(root).unwrap_or_else(|error| panic!("reach ratchet guard: {error}"))
        );
    }
    #[test]
    fn lowering_guard_checks_total_images_missing_fields_and_scoped_declarations() {
        let before = r#"{"gate":{"floor_percent":33.8,"baseline_reach_percent":36.8,"images":[{"label":"System32/a.dll","key":"old","baseline_reach_percent":50.0}]}}"#;
        assert!(compare(before, before, "").is_ok());
        let rotated = before.replace("old", "new");
        assert!(compare(before, &rotated, "").is_ok());
        let lower = rotated.replace("50.0", "49.9");
        assert!(compare(before, &lower, "").is_err());
        assert!(
            compare(
                before,
                &lower,
                "ratchet-lowered: System32/a.dll reviewed cause"
            )
            .is_ok()
        );
        assert!(compare(before, &lower, "ratchet-lowered: total wrong scope").is_err());
        assert!(compare(before, &lower, "ratchet-lowered: System32/a.dll ").is_err());
        let lower = before.replace("33.8", "28.0");
        assert!(compare(before, &lower, "").is_err());
        assert!(compare(before, &lower, "ratchet-lowered: total reviewed cause").is_ok());
        assert!(compare(before, "{}", "").is_err());
        assert!(json::parse("1.2e-3").is_ok());
        for bad in ["1.", "01", "1e", "1e999"] {
            assert!(json::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn nested_review_expansion_or_replacement_requires_this_reviews_date() {
        let old = r#"{"nested_review":{"percent":6.7,"date":"2026-10-24","sampled":63,"endings":["Returned"]}}"#;
        for changed in [
            old.replace("6.7", "7.0"),
            old.replace("63", "64"),
            old.replace("2026-10-24", "2026-10-25"),
            old.replace("[\"Returned\"]", "[\"Returned\",\"FastFail\"]"),
            "{}".into(),
        ] {
            assert!(compare(old, &changed, "").is_err(), "{changed}");
            assert!(compare(old, &changed, "nested-review: 2026-10-23 wrong date").is_err());
            let date = if changed.contains("2026-10-25") {
                "2026-10-25"
            } else if changed == "{}" {
                "<missing>"
            } else {
                "2026-10-24"
            };
            if date != "<missing>" {
                assert!(
                    compare(
                        old,
                        &changed,
                        &format!("nested-review: {date} independently reviewed changed runs")
                    )
                    .is_ok()
                );
            }
        }
        assert!(compare(old, old, "").is_ok());
    }

    struct GuardRepo(std::path::PathBuf);
    impl GuardRepo {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            // Two tests can read the same time.
            let serial = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "reach-guard-{}-{}-{serial}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(path.join("rdex/tests")).unwrap();
            let repo = Self(path);
            repo.git(&["init", "-q"]);
            repo.git(&["config", "user.email", "test@example.invalid"]);
            repo.git(&["config", "user.name", "test"]);
            repo.git(&["config", "commit.gpgsign", "false"]);
            repo
        }
        fn git(&self, args: &[&str]) -> String {
            let result = Command::new("git")
                .current_dir(&self.0)
                .args(args)
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&result.stderr)
            );
            String::from_utf8_lossy(&result.stdout).trim().to_string()
        }
        fn commit(&self, record: &str, message: &str) -> String {
            std::fs::write(self.0.join(RECORD), record).unwrap();
            self.git(&["add", "-A"]);
            self.git(&["commit", "--allow-empty", "-q", "-m", message]);
            self.git(&["rev-parse", "HEAD"])
        }
    }
    impl Drop for GuardRepo {
        fn drop(&mut self) {
            let path = self.0.canonicalize().unwrap();
            let temporary = std::env::temp_dir().canonicalize().unwrap();
            assert!(
                path.starts_with(temporary)
                    && path
                        .file_name()
                        .unwrap()
                        .to_string_lossy()
                        .starts_with("reach-guard-")
            );
            let _ = std::fs::remove_dir_all(path);
        }
    }

    #[test]
    fn registration_audit_cannot_silently_allow_more_unaudited_calls() {
        let old = r#"{"registration_audit":{"unaudited":0}}"#;
        for now in [r#"{"registration_audit":{"unaudited":1}}"#, "{}"] {
            assert!(compare(old, now, "").is_err());
            assert!(compare(old, now, "ratchet-lowered: total wrong target").is_err());
            assert!(
                compare(
                    old,
                    now,
                    "ratchet-lowered: registration_audit reviewed evidence"
                )
                .is_ok()
            );
        }
    }

    #[test]
    fn a_branch_behind_the_marker_uses_the_common_ancestor() {
        let repo = GuardRepo::new();
        let record = r#"{"gate":{"floor_percent":34}}"#;
        let base = repo.commit(record, "fork");
        repo.git(&["checkout", "-b", "published"]);
        let marker = repo.commit(record, "published elsewhere");
        repo.git(&["update-ref", "refs/facts/published", &marker]);
        repo.git(&["checkout", "-b", "topic", &base]);
        repo.commit(record, "topic work");
        let pass = workspace_guard(&repo.0).unwrap();
        assert!(pass.contains(&format!("merge-base {base}")), "{pass}");
        repo.commit(&record.replace("34", "33"), "unauthorized topic lowering");
        assert!(
            workspace_guard(&repo.0)
                .unwrap_err()
                .contains("ratchet-lowered")
        );
    }

    #[test]
    fn a_merge_is_compared_with_each_record_bearing_parent() {
        let repo = GuardRepo::new();
        let record = r#"{"gate":{"floor_percent":34}}"#;
        let base = repo.commit(record, "fork");
        repo.git(&["update-ref", "refs/facts/published", &base]);
        repo.git(&["checkout", "-b", "higher"]);
        repo.commit(&record.replace("34", "35"), "higher parent");
        repo.git(&["checkout", "-b", "lower", &base]);
        repo.commit(record, "first parent");
        // 'ours' preserves the first parent's lower record: comparing only
        // commit^ would miss the lowering relative to the second parent.
        repo.git(&[
            "merge",
            "--no-ff",
            "-s",
            "ours",
            "higher",
            "-m",
            "merge without declaration",
        ]);
        let error = workspace_guard(&repo.0).unwrap_err();
        assert!(error.contains("parent") && error.contains("35"), "{error}");
    }

    #[test]
    fn reference_is_named_and_ancestor_and_declarations_cannot_authorize_later_commits() {
        let repo = GuardRepo::new();
        let record = r#"{"gate":{"floor_percent":34,"baseline_reach_percent":37}}"#;
        let base = repo.commit(record, "published");
        repo.git(&["update-ref", "refs/facts/published", &base]);
        let pass = workspace_guard(&repo.0).unwrap();
        assert!(pass.contains("refs/facts/published") && pass.contains("0 record-changing"));
        repo.git(&["update-ref", "refs/remotes/origin/main", &base]);
        repo.git(&["update-ref", "-d", "refs/facts/published"]);
        assert!(workspace_guard(&repo.0).unwrap().contains("origin/main"));
        std::fs::write(repo.0.join(RECORD), record.replace("34", "33")).unwrap();
        assert!(
            workspace_guard(&repo.0)
                .unwrap_err()
                .contains("uncommitted record")
        );
        std::fs::write(repo.0.join(RECORD), record).unwrap();
        repo.git(&["update-ref", "refs/facts/published", &base]);
        repo.commit(record, "unrelated descendant");
        assert!(
            workspace_guard(&repo.0)
                .unwrap()
                .contains("refs/facts/published")
        );
        repo.git(&["update-ref", "refs/remotes/origin/main", &base]);
        repo.git(&["update-ref", "-d", "refs/facts/published"]);
        assert!(workspace_guard(&repo.0).unwrap().contains("origin/main"));
        let lower = record.replace("34", "33");
        repo.commit(
            &lower,
            "reviewed lowering\n\nratchet-lowered: total reviewed change",
        );
        assert!(workspace_guard(&repo.0).is_ok());
        repo.commit(
            &lower.replace("33", "32"),
            "later lowering without its own declaration",
        );
        let error = workspace_guard(&repo.0).unwrap_err();
        assert!(error.contains("origin/main") && error.contains("ratchet-lowered"));
        // A detached reference with no ancestry must fail even when the
        // record there is byte-identical to this working tree.
        repo.git(&["checkout", "--orphan", "unrelated"]);
        let unrelated = repo.commit(record, "unrelated root");
        repo.git(&["update-ref", "refs/facts/published", &base]);
        let error = workspace_guard(&repo.0).unwrap_err();
        assert!(
            error.contains("refs/facts/published") && error.contains("no common ancestor"),
            "{unrelated}: {error}"
        );
    }
}
