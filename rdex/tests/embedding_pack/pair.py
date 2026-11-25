"""Verify a minimal/default pair of local embedding pack receipts; never execute their commands."""
import argparse
import hashlib
import json
from pathlib import Path, PureWindowsPath
import re

from run import (CASES, CONTROLLER_CASES, CORE_MANIFEST, REP_ARGS, REP_CASE, SCHEMA, SOURCES,
                 checked_cases, checked_downstream, checked_rep_trace,
                 checked_returns, checked_snapshot, checked_win32)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def unique(items, label):
    found = list(items)
    require(len(found) == 1, f"expected one {label}; found {len(found)}")
    return found[0]


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def load(path):
    # json.loads(bytes) accepts UTF-8 and PowerShell's UTF-16/BOM redirection.
    return json.loads(path.read_bytes(), object_pairs_hook=unique_keys)


def profile(j, name, commit):
    require(j["schema"] == SCHEMA and j["accepted"] is True and j["profile"] == name,
            f"not an accepted schema-{SCHEMA} {name} receipt")
    require(j["commit"] == commit and j["tracked_status"] == "", "wrong commit or dirty checkout")
    client = j["downstream"]
    features = j["features"]
    require(isinstance(features, list) and features == sorted(set(features)) and
            features == client["features"] and
            (features == [] if name == "minimal" else "default" in features), "wrong resolved features")

    # The pack runs on Windows. Treat recorded paths lexically, even on another OS.
    pins = {PureWindowsPath(path): digest for path, digest in j["sha256"].items()}
    require(len(pins) == len(j["sha256"]) and all(re.fullmatch(r"[0-9a-f]{64}", v) for v in pins.values()),
            "ambiguous path or invalid SHA-256")
    def pin(path):
        key = PureWindowsPath(path)
        require(key in pins, f"missing pin for {key.name}")
        return pins[key]

    manifest = PureWindowsPath(client["manifest"])
    root = manifest.parents[2]
    require(manifest.is_absolute() and manifest == root / "examples/rdex-downstream/Cargo.toml"
            and PureWindowsPath(client["lockfile"]) == manifest.with_name("Cargo.lock"),
            "unexpected downstream manifest or lockfile")
    sources = {p: pin(root / p) for p in SOURCES}
    fixtures = {key: pin(j[key]) for key in ("fixture", "varargs_fixture", "win32_fixture")}
    require(PureWindowsPath(j["snapshot"]["fixture"]) == manifest.parent / "fixtures/snapshot.txt",
            "wrong snapshot input")
    pin(j["rdex"])
    pin(client["rdex"])

    steps = j["steps"]
    require(steps and all(type(s["exit"]) is int and s["exit"] == 0 for s in steps), "failed step")
    heads = [s["stdout"].strip() for s in steps if s["command"] == ["git", "rev-parse", "HEAD"]]
    require(heads == [commit, commit], "missing start/end commit witnesses")
    status = [s["stdout"] for s in steps if s["command"] == ["git", "status", "--short", "--untracked-files=no"]]
    require(status and all(v == "" for v in status), "missing clean checkout witness")
    rustc = unique((s["stdout"] for s in steps if s["command"] == ["rustc", "+stable", "-vV"]), "toolchain")
    require(rustc and rustc == j["rustc"], "inconsistent toolchain")

    # Check the two Cargo invocations as well as the reported feature lists.
    # Merely relabelling a minimal build as default must not make a pair.
    builds = [s["command"] for s in steps if s["command"][:3] == ["cargo", "+stable", "build"]]
    library = unique((a for a in builds if any(a[i:i+2] == ["-p", "rdex"] for i in range(len(a)))),
                     "rdex build")
    external = unique((a for a in builds if "--manifest-path" in a and
                       a[a.index("--manifest-path") + 1] == client["manifest"]), "downstream build")

    def switches(args):
        result = []
        for i, arg in enumerate(args):
            if arg == "--features":
                result.append((arg, args[i + 1]))
            elif arg.startswith(("--features=", "--no-default-features", "--all-features")) or arg == "-F":
                result.append(arg)
        return result

    require(switches(library) == (["--no-default-features"] if name == "minimal" else []),
            "wrong rdex build profile")
    require(switches(external) == ([] if name == "minimal" else [("--features", "rdex-defaults")]),
            "wrong downstream build profile")

    launches = []
    for s in steps:
        a = s["command"]
        if a[1:3] == ["host-lock", "--"]:
            pin(a[0])
            pin(a[3])
            launches.append((a[3:], s["stdout"]))

    def output(args):
        return unique((out for argv, out in launches if argv == args), f"execution of {args[0]}")

    require(set(j["passed"]) == set(CASES), "missing workspace suite")
    for suite, required in CASES.items():
        # Use stdout, not just the producer's summary: a successful invocation
        # with a filter that ran zero cases is not evidence.
        out = unique((out for argv, out in launches if f"test {required[0]} ... ok" in out.splitlines()),
                     f"executed suite {suite}")
        require(checked_cases(out, required) == j["passed"][suite], f"inconsistent case list: {suite}")

    core = j["core_rep_trace"]
    require(PureWindowsPath(core["manifest"]) == root / CORE_MANIFEST, "wrong core consumer")
    pin(core["library"])
    unique((a for a in builds if "--manifest-path" in a and a[a.index("--manifest-path") + 1] == core["manifest"]
            and "--test" in a and a[a.index("--test") + 1] == "rep_restart"), "core consumer build")
    step = unique((s for s in steps if s["command"][1:] == ["host-lock", "--", core["executable"], *REP_ARGS]),
                  "core trace execution")
    require(checked_cases(step["stdout"], [REP_CASE]) == core["passed"] == [REP_CASE],
            "missing executed core trace case")
    require(checked_rep_trace(step["stderr"]) == core["witness"], "incorrect core trace evidence")

    typed = j["controller_causes"]
    out = output([typed["executable"], "--test-threads=1", "--color", "never"])
    require(checked_cases(out, CONTROLLER_CASES) == typed["passed"], "inconsistent controller cases")
    checked_returns(unique((out for argv, out in launches if argv[1:] == [j["fixture"]]), "compiled example"))
    checked_downstream(output([client["executable"], j["fixture"], j["varargs_fixture"]]))
    for key, fixture, check in (("snapshot", j["snapshot"]["fixture"], checked_snapshot),
                                ("win32", j["win32_fixture"], checked_win32)):
        out = output([j[key]["executable"], fixture])
        require(out == j[key]["stdout"], f"inconsistent {key} output")
        check(out)
    return {"features": features, "tests": {k: len(v) for k, v in j["passed"].items()},
            "controller_tests": len(typed["passed"]), "core_rep_trace": core["witness"]}, (rustc, sources, fixtures)


def verify(commit, minimal, default):
    require(re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", commit), "expected a full commit ID")
    summaries = {}
    identities = {}
    for name, receipt in (("minimal", minimal), ("default", default)):
        try:
            summaries[name], identities[name] = profile(receipt, name, commit)
        except (KeyError, TypeError, AttributeError, IndexError, ValueError) as error:
            raise ValueError(f"{name}: {error}") from error
    for label, left, right in zip(("toolchain", "source pins", "compiled fixtures"),
                                  identities["minimal"], identities["default"]):
        require(left == right, f"different {label}")
    return {"schema": 1, "accepted": True, "commit": commit, "profiles": summaries,
            "source_sha256": identities["minimal"][1], "fixture_sha256": identities["minimal"][2]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit", required=True, help="full expected Git commit ID")
    parser.add_argument("minimal", type=Path)
    parser.add_argument("default", type=Path)
    args = parser.parse_args()
    try:
        # Bind output hashes to exactly the bytes parsed, without reopening the files.
        inputs = [p.read_bytes() for p in (args.minimal, args.default)]
        report = verify(args.commit, *(json.loads(v, object_pairs_hook=unique_keys) for v in inputs))
        report["receipt_sha256"] = {k: hashlib.sha256(v).hexdigest()
                                    for k, v in zip(("minimal", "default"), inputs)}
    except (OSError, ValueError, RecursionError) as error:
        report = {"schema": 1, "accepted": False, "error": str(error)}
    print(json.dumps(report, indent=2))
    return 0 if report["accepted"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
