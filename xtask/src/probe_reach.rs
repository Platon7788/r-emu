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
        let before = ratchets(&json::parse(before)?);
        let after = ratchets(&json::parse(after)?);
        let mut lowered = vec![];
        for ((target, path), n) in before {
            let now = after.get(&(target.clone(), path.clone())).copied();
            if now.is_none_or(|v| v < n) && !declared(messages, &target) {
                lowered.push(format!(
                    "{target} {path}: {n} -> {now:?}; requires ratchet-lowered: {target} <reason>"
                ));
            }
        }
        if lowered.is_empty() {
            Ok(())
        } else {
            Err(lowered.join("\n"))
        }
    }
    fn workspace_guard(workspace: &Path) -> Result<(), String> {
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
        let listing = git(&["ls-tree", "--name-only", reference, "--", RECORD])?;
        if !listing.status.success() {
            return Err("cannot inspect published reach record".into());
        }
        if listing.stdout.is_empty() {
            return Ok(());
        }
        let shown = git(&["show", &format!("{reference}:{RECORD}")])?;
        if !shown.status.success() {
            return Err("cannot read published reach record".into());
        }
        let messages = git(&["log", "--format=%B", &format!("{reference}..HEAD")])?;
        if !messages.status.success() {
            return Err("cannot inspect ratchet-lowered declarations".into());
        }
        let current = std::fs::read_to_string(workspace.join(RECORD)).map_err(|e| e.to_string())?;
        compare(
            &String::from_utf8_lossy(&shown.stdout),
            &current,
            &String::from_utf8_lossy(&messages.stdout),
        )
    }
    #[test]
    fn published_reach_ratchets_cannot_silently_decrease() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        workspace_guard(root).unwrap_or_else(|error| panic!("reach ratchet guard: {error}"));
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
}
