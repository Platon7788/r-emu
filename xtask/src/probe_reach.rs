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
