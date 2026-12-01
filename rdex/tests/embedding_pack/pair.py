"""Verify a minimal/default pair of local embedding pack receipts; never execute their commands."""
import argparse
import hashlib
import json
from pathlib import Path, PureWindowsPath
import re

from hook_rows import checked_memory_hooks
from run import CHECKED_TEST_ARGS, CHECKED_TESTS, cache_args, checkout_target
from run import CAPTURE_INPUTS, CAPTURE_SOURCE, checked_capture_calls
from run import (CANCEL_SOURCE, checked_guest_cancel, BUDGET_SOURCE, checked_resource_budget, HOOK_SOURCE, CASES, CONTROLLER_CASES, CORE_MANIFEST, FORK_ARGS, FORK_SOURCE, REP_ARGS, SCHEMA, SOURCES,
                 checked_cases, checked_downstream, checked_fork_reset, checked_rep_trace,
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


def checked_cache(root, base, steps):
    base = PureWindowsPath(base)
    require(base.is_absolute() and ".." not in base.parts, "invalid Cargo cache base")
    directory = checkout_target(root, base)
    target, path, config, setting = cache_args(directory)
    builds = 0
    for step in steps:
        args = step["command"]
        if args[:3] == ["cargo", "+stable", "build"]:
            builds += 1
            for flag, value in ((target, path), (config, setting)):
                require(args.count(flag) == 1 and not any(a.startswith(flag + "=") for a in args)
                        and args[args.index(flag) + 1:args.index(flag) + 2] == [value],
                        f"build must use the checkout-specific {flag}")
        if args[1:3] == ["host-lock", "--"]:
            paths = [PureWindowsPath(p) for p in (args[0], args[3])]
            require(all(directory in p.parents and ".." not in p.parts for p in paths),
                    "launch outside the checkout cache")
    require(builds > 0, "no scoped Cargo build")


def checked_build_order(j, steps, runner_build, library, external, probe_build, core_build):
    # A cache can contain an executable left by an earlier invocation. Correct
    # stdout and a later successful build do not connect that build to the run.
    # Require only the two actual prerequisites, not the collector's total order.
    producers = {}
    for producer, roles in (
        (external, ("downstream", "snapshot", "win32", "capture_calls", "resource_budget",
                    "pe_import_model", "masked_simd", "selected_snapshot_calls", "controller_causes")),
        (probe_build, ("guest_cancel",)),
        (core_build, ("core_rep_trace", "core_fork_reset", "core_memory_hooks")),
    ):
        for role in roles:
            path = PureWindowsPath(j[role]["executable"])
            require(path not in producers, f"same executable claimed by multiple clients: {role}")
            producers[path] = producer
    built = set()
    for step in steps:
        argv = step["command"]
        if argv[:3] == ["cargo", "+stable", "build"]:
            built.add(tuple(argv))
        elif argv[1:3] == ["host-lock", "--"]:
            # Workspace suites and the compiled example have no named client receipt.
            producer = producers.get(PureWindowsPath(argv[3]), library)
            require(tuple(runner_build) in built and tuple(producer) in built,
                    f"launched before its runner or target build: {PureWindowsPath(argv[3]).name}")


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
    checked_cache(root, j["cargo_cache_base"], steps)
    require(steps and all(type(s["exit"]) is int and s["exit"] == 0 for s in steps), "failed step")
    heads = [s["stdout"].strip() for s in steps if s["command"] == ["git", "rev-parse", "HEAD"]]
    require(heads == [commit, commit], "missing start/end commit witnesses")
    status = [s["stdout"] for s in steps if s["command"] == ["git", "status", "--short", "--untracked-files=no"]]
    require(status == ["", ""], "missing start/end clean checkout witnesses")
    boundary = [["git", "rev-parse", "HEAD"], ["git", "status", "--short", "--untracked-files=no"]]
    require([s["command"] for s in steps[:2]] == boundary == [s["command"] for s in steps[-2:]],
            "checkout witnesses must bracket the execution")
    rustc = unique((s["stdout"] for s in steps if s["command"] == ["rustc", "+stable", "-vV"]), "toolchain")
    require(rustc and rustc == j["rustc"], "inconsistent toolchain")

    # Check the two Cargo invocations as well as the reported feature lists.
    # Merely relabelling a minimal build as default must not make a pair.
    builds = [s["command"] for s in steps if s["command"][:3] == ["cargo", "+stable", "build"]]
    library = unique((a for a in builds if any(a[i:i+2] == ["-p", "rdex"] for i in range(len(a)))),
                     "rdex build")
    clients = [a for a in builds if "--manifest-path" in a and
               a[a.index("--manifest-path") + 1] == client["manifest"]]
    external = unique((a for a in clients if "guest_cancel" not in a), "ordinary downstream build")
    probe_build = unique((a for a in clients if "guest_cancel" in a), "opt-in probe build")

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

    probe_feature = "probe-oracle" if name == "minimal" else "probe-oracle,rdex-defaults"
    require(switches(probe_build) == [("--features", probe_feature)] and
            [v for k, v in zip(probe_build, probe_build[1:]) if k == "--example"] == ["guest_cancel"],
            "wrong optional probe target or build profile")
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

    core, fork = j["core_rep_trace"], j["core_fork_reset"]
    require(PureWindowsPath(core["manifest"]) == root / CORE_MANIFEST, "wrong core consumer")
    require(all(core[k] == fork[k] for k in ("manifest", "library", "package_id", "dependency")),
            "core cases are not from the same consumer build")
    require(PureWindowsPath(core["executable"]) != PureWindowsPath(fork["executable"]),
            "expected distinct core test programs")
    pin(core["library"])
    build = unique((a for a in builds if "--manifest-path" in a and
                    a[a.index("--manifest-path") + 1] == core["manifest"]), "core consumer build")
    runner_build = unique((a for a in builds if any(x == "--bin" and y == "xtask"
                                                    for x, y in zip(a, a[1:]))), "host-lock runner build")
    checked_build_order(j, steps, runner_build, library, external, probe_build, build)
    require([b for a, b in zip(build, build[1:]) if a == "--test"] == ["rep_restart", "forked_calls"],
            "missing or unexpected core build targets")
    for receipt, src, args, check in (
        (core, "remu64/tests/common/rep_restart.rs", REP_ARGS, checked_rep_trace),
        (fork, FORK_SOURCE, FORK_ARGS, checked_fork_reset),
    ):
        require(PureWindowsPath(receipt["source"]) == root / src, "wrong core test source")
        step = unique((s for s in steps if s["command"][1:] ==
                       ["host-lock", "--", receipt["executable"], *args]), f"execution of {args[0]}")
        require(checked_cases(step["stdout"], [args[0]]) == receipt["passed"] == [args[0]],
                "missing executed core case")
        require(check(step["stderr"]) == receipt["witness"], "incorrect core state evidence")

    hook = j["core_memory_hooks"]
    require([b for a, b in zip(build, build[1:]) if a == "--example"] == ["memory_hooks"],
            "missing standalone memory hook example build")
    require(PureWindowsPath(hook["source"]) == root / HOOK_SOURCE and
            hook["package_id"] == core["package_id"] and hook["library"] == core["library"],
            "wrong memory hook source or library")
    require(PureWindowsPath(hook["executable"]) not in
            (PureWindowsPath(core["executable"]), PureWindowsPath(fork["executable"])),
            "missing distinct memory hook example")
    hook_counts = checked_memory_hooks(output([hook["executable"]]))
    require(hook_counts == hook["events"], "incorrect memory hook summary")

    cap = j["capture_calls"]
    exe, folder = PureWindowsPath(cap["executable"]), PureWindowsPath(cap["directory"])
    build_step = unique((s for s in steps if s["command"] == external), "ordinary consumer build")
    lib, demo = build_step["capture_artifacts"]
    require([v for k, v in zip(external, external[1:]) if k == "--example"].count("capture_calls") == 1
            and cap["package_id"] == client["package_id"] and cap["library"] == client["rdex"]
            and folder == PureWindowsPath(external[external.index("--target-dir")+1]) / "capture-calls-v1"
            and folder.is_absolute() and exe.is_absolute() and exe.name == "capture_calls.exe"
            and PureWindowsPath(cap["source"]) == root / CAPTURE_SOURCE, "wrong dump-backed client")
    require(lib["reason"] == demo["reason"] == "compiler-artifact" and lib["target"]["name"] == "rdex"
            and lib["target"]["kind"] == ["lib"] and lib["package_id"] == client["dependency"]
            and sorted(lib["features"]) == features and
            [PureWindowsPath(p) for p in lib["filenames"] if p.endswith(".rlib")] == [PureWindowsPath(cap["library"])]
            and demo["target"]["name"] == "capture_calls" and demo["target"]["kind"] == ["example"]
            and demo["profile"]["test"] is False and demo["package_id"] == cap["package_id"]
            and PureWindowsPath(demo["target"]["src_path"]) == root / CAPTURE_SOURCE
            and PureWindowsPath(demo["executable"]) == exe, "wrong dump example Cargo artifacts")
    require(set(cap["inputs"]) == set(CAPTURE_INPUTS), "missing required capture inputs")
    for filename, (_, expected) in CAPTURE_INPUTS.items():
        path = cap["inputs"][filename]
        require(PureWindowsPath(path) == folder / filename and pin(path) == expected, "substituted dump bytes or path")
        fixtures[filename] = expected
    commands = [[cap["executable"], flag, cap["directory"]] for flag in ("--emit", "--check")]
    require([s["command"][3:] for s in steps[steps.index(build_step)+1:]
             if s["command"][1:4] == ["host-lock", "--", cap["executable"]]] == commands,
            "missing or unordered dump generation/execution")
    dump_rows = checked_capture_calls(*(output(a) for a in commands))
    require(json.dumps(dump_rows, sort_keys=True) == json.dumps(cap["witness"], sort_keys=True),
            "capture summary disagrees with execution")
    budget = j["resource_budget"]
    exe = PureWindowsPath(budget["executable"])
    require([b for a, b in zip(external, external[1:]) if a == "--example"].count("resource_budget") == 1,
            "expected one downstream resource-budget example build")
    require(PureWindowsPath(budget["source"]) == root / BUDGET_SOURCE and
            budget["package_id"] == client["package_id"] and budget["library"] == client["rdex"],
            "wrong resource-budget source, package or library")
    require(exe.is_absolute() and exe.name == "resource_budget.exe" and exe not in
            {PureWindowsPath(j[k]["executable"]) for k in ("controller_causes", "downstream", "win32", "snapshot")},
            "wrong resource-budget executable")
    result = checked_resource_budget(output([budget["executable"]]))
    # Python equality otherwise considers true and 1 equivalent.
    require(json.dumps(result, sort_keys=True) == json.dumps(budget["witness"], sort_keys=True),
            "resource-budget summary differs from launched example")
    fixtures["resource_budget_pe"] = result["fixture_sha256"]
    probe = j["guest_cancel"]
    require("oracle" not in features and probe["features"] == sorted([*features, "oracle"])
            and PureWindowsPath(probe["source"]) == root / CANCEL_SOURCE
            and probe["dependency"] == client["dependency"] and probe["package_id"] == client["package_id"],
            "wrong cancellation source, dependency or opt-in feature set")
    opt_lib = PureWindowsPath(probe["library"])
    opt_exe = PureWindowsPath(probe["executable"])
    require(opt_lib.is_absolute() and opt_lib.suffix == ".rlib" and opt_lib != PureWindowsPath(client["rdex"])
            and opt_exe.is_absolute() and opt_exe.name == "guest_cancel.exe",
            "wrong oracle library or executable")
    probe_step = unique((s for s in steps if s["command"] == probe_build), "probe build event")
    artifacts = probe_step["probe_artifacts"]
    require(len(artifacts) == 2, "expected two probe Cargo artifact rows")
    lib, demo = artifacts
    require(lib["reason"] == demo["reason"] == "compiler-artifact"
            and lib["package_id"] == probe["dependency"] and lib["target"]["name"] == "rdex"
            and lib["target"]["kind"] == ["lib"] and sorted(lib["features"]) == probe["features"]
            and [PureWindowsPath(p) for p in lib["filenames"] if p.endswith(".rlib")] == [opt_lib]
            and demo["package_id"] == probe["package_id"] and demo["target"]["name"] == "guest_cancel"
            and demo["target"]["kind"] == ["example"] and demo["profile"]["test"] is False
            and PureWindowsPath(demo["target"]["src_path"]) == root / CANCEL_SOURCE
            and PureWindowsPath(demo["executable"]) == opt_exe,
            "wrong Cargo artifacts for optional probe")
    pin(probe["library"])
    cancel = checked_guest_cancel(output([probe["executable"]]))
    require(json.dumps(cancel, sort_keys=True) == json.dumps(probe["witness"], sort_keys=True),
            "cancellation summary differs from launched example")
    for width, outcome in cancel.items():
        fixtures["guest_cancel_pe" + width] = outcome["fixture_sha256"]
    checked = {}
    for key, target, field, source, check in CHECKED_TESTS:
        receipt = j[key]
        binary = PureWindowsPath(receipt["executable"])
        row = build_step[field]
        require([v for k, v in zip(external, external[1:]) if k == "--test"].count(target) == 1
                and row["reason"] == "compiler-artifact" and row["profile"]["test"] is True
                and row["package_id"] == client["package_id"] and row["target"]["kind"] == ["test"]
                and row["features"] == ([] if name == "minimal" else ["rdex-defaults"])
                and row["target"]["name"] == target and PureWindowsPath(row["target"]["src_path"]) == root / source
                and PureWindowsPath(row["executable"]) == binary and binary.is_absolute()
                and re.fullmatch(re.escape(target) + r"-[0-9a-f]+\.exe", binary.name)
                and PureWindowsPath(external[external.index("--target-dir") + 1]) in binary.parents
                and receipt["library"] == client["rdex"], f"wrong ordinary build or target: {target}")
        # Count all launches (even a filtered duplicate before the build).
        invocation = [receipt["executable"], *CHECKED_TEST_ARGS]
        idx, step = unique(((i, s) for i, s in enumerate(steps)
                            if s["command"][1:4] == ["host-lock", "--", receipt["executable"]]),
                           f"ordinary execution of {target}")
        require(idx > steps.index(build_step) and step["command"][3:] == invocation,
                f"expected an unfiltered {target} execution after its build")
        checked[key] = check(step["stdout"])
        require(checked[key] == receipt["witness"], f"{target} summary disagrees with process")
    fixtures["pe_import_model"] = checked["pe_import_model"]["fixture_sha256"]
    fixtures["selected_snapshot"] = checked["selected_snapshot_calls"]["fixture_sha256"]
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
            **checked, "controller_tests": len(typed["passed"]), "core_rep_trace": core["witness"],
            "core_fork_reset": fork["witness"], "core_memory_hooks": hook_counts,
            "capture_calls": dump_rows, "resource_budget": result, "guest_cancel": cancel, "guest_cancel_features": probe["features"]}, (rustc, sources, fixtures)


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
