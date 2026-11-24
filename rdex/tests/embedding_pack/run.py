"""Run from the remu64 root. Stdout: one JSON receipt. Exit 0 only on acceptance."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

COMPILED = "compiled_win64_consumer"
PE = "pe_process_test"
EXAMPLE = "compiled_win64_calls"
CASES = {
    COMPILED: ["four_returns_from_a_compiled_win64_pe",
               "wrong_machine_and_missing_exports_are_not_successful_calls"],
    PE: ["a_function_in_a_pe_calls_an_import_and_returns_the_right_answer",
         "calling_an_import_with_no_shim_fails_at_the_call_site_naming_the_api",
         "the_answer_survives_reset_for_reuse",
         "embedding_reset_after_refused_readback_drops_all_frame_outputs",
         "readback_failed_win64_call_does_not_publish_partial_outputs",
         "readback_win32_marshalling_failure_has_no_previous_aggregate",
         "readback_win32_stack_discipline_failure_has_no_aggregate"],
}


def checked_cases(output, required):
    passed = re.findall(r"^test (\S+) \.\.\. ok$", output, re.MULTILINE)
    missing = [name for name in required if passed.count(name) != 1]
    if missing:
        raise ValueError(f"missing or duplicate executed case(s): {missing}")
    return passed


def fixture_record(stderr):
    rows = re.findall(r"^compiled Win64 fixture: (.+?\.dll) \((.+)\)$", stderr, re.MULTILINE)
    if len(rows) != 1:
        raise ValueError("expected exactly one compiled fixture witness")
    path, tool = rows[0]
    return Path(path), tool


def checked_returns(stdout):
    expected = ["probe_leaf=4294925000", "probe_sd5=331", "probe_sd5=344", "probe_leaf=42259"]
    if stdout.splitlines() != [value + " returned=true" for value in expected]:
        raise ValueError("standalone consumer did not return the four known values in order")


def sha(path):
    with Path(path).open("rb") as stream:
        digest = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
        return digest.hexdigest()


def artifact(rows, name, kind):
    found = [r for r in rows if r.get("reason") == "compiler-artifact"
             and r["target"]["name"] == name and kind in r["target"]["kind"]]
    if len(found) != 1:
        raise ValueError(f"expected exactly one Cargo {kind} artifact for {name}")
    return found[0]


def execute(profile, report):
    root = Path.cwd()
    if not (root / "rdex/tests/probe_fixture/probe_fns.c").is_file():
        raise ValueError("run from the remu64 repository root")
    env = dict(os.environ, RDEX_REQUIRE_PROBE_ORACLE="1")

    def command(args, cargo_json=False):
        argv = list(map(str, args))
        proc = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", env=env, check=False)
        record = {"command": argv, "exit": proc.returncode, "stderr": proc.stderr}
        if not cargo_json or proc.returncode:
            record["stdout"] = proc.stdout
        report["steps"].append(record)
        if proc.returncode:
            raise ValueError(f"{argv[0]} failed with exit {proc.returncode}; see steps")
        return proc

    def cargo(*args):
        proc = command(["cargo", "+stable", "build", "--locked", "--offline", "--jobs", "1",
                        "--message-format=json", *args], cargo_json=True)
        rows = [json.loads(line) for line in proc.stdout.splitlines()]
        if not rows or rows[-1] != {"reason": "build-finished", "success": True}:
            raise ValueError("no successful Cargo build-finished event")
        return rows

    pins = {}

    def pin(path):
        path = Path(path).resolve(strict=True)
        key = str(path)
        current = sha(path)
        if key in pins and pins[key] != current:
            raise ValueError(f"input changed during acceptance: {path}")
        pins[key] = current
        return path

    head = command(["git", "rev-parse", "HEAD"]).stdout.strip()
    report.update(commit=head, tracked_status=command(
        ["git", "status", "--short", "--untracked-files=no"]).stdout, sha256=pins)
    report["rustc"] = command(["rustc", "+stable", "-vV"]).stdout
    for source in [__file__, "Cargo.lock", "rdex/tests/probe_fixture/probe_fns.c",
                   "rdex/tests/pe_fixture/mod.rs", "rdex/tests/compiled_win64_consumer.rs",
                   "rdex/tests/pe_process_test.rs", "rdex/examples/compiled_win64_calls/main.rs",
                   "rdex/examples/compiled_win64_calls/consumer.rs"]:
        pin(source)
    runner = pin(artifact(cargo("-p", "xtask", "--bin", "xtask"), "xtask", "bin")["executable"])
    flags = ["--no-default-features"] if profile == "minimal" else []
    rows = cargo("-p", "rdex", "--profile", "test", *flags, "--test", COMPILED, "--test", PE,
                 "--example", EXAMPLE)
    lib = artifact(rows, "rdex", "lib")
    features = sorted(lib["features"])
    if (profile == "minimal" and features) or (profile == "default" and "default" not in features):
        raise ValueError(f"unexpected rdex features for {profile}: {features}")
    libraries = [f for f in lib["filenames"] if f.endswith(".rlib")]
    if len(libraries) != 1:
        raise ValueError("expected one compiled rdex rlib")
    report.update(rdex=str(pin(libraries[0])), features=features)
    programs = {n: pin(artifact(rows, n, "test")["executable"]) for n in CASES}
    example = pin(artifact(rows, EXAMPLE, "example")["executable"])
    report["passed"] = {}
    for name, required in CASES.items():
        proc = command([runner, "host-lock", "--", programs[name], "--test-threads=1",
                        "--color", "never", "--nocapture"])
        report["passed"][name] = checked_cases(proc.stdout, required)
        if name == COMPILED:
            path, compiler = fixture_record(proc.stderr)
            fixture = pin(path)
            report.update(fixture=str(fixture), fixture_compiler=compiler)
    proc = command([runner, "host-lock", "--", example, pin(report["fixture"])])
    checked_returns(proc.stdout)
    for path in list(pins):
        pin(path)
    if command(["git", "rev-parse", "HEAD"]).stdout.strip() != head:
        raise ValueError("checkout moved during acceptance")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--features", choices=["minimal", "default"], default="minimal")
    args = parser.parse_args()
    report = {"schema": 1, "accepted": False, "profile": args.features, "steps": []}
    try:
        execute(args.features, report)
        report["accepted"] = True
    except (OSError, ValueError, KeyError) as error:
        report["error"] = str(error)
    print(json.dumps(report, indent=2))
    return 0 if report["accepted"] else 1


if __name__ == "__main__":
    sys.exit(main())
