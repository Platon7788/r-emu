"""Run from the remu64 root. Stdout: one JSON receipt. Exit 0 only on acceptance."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from hook_rows import checked_memory_hooks

COMPILED = "compiled_win64_consumer"
PE = "pe_process_test"
EXAMPLE = "compiled_win64_calls"
VARIADIC = "win64_variadic"
WIN32 = "win32_abi_test"
CONSUMER = "rdex-downstream-smoke"
CASES = {
    WIN32: ["compiled_win32_scores_publish_both_exports",
            "a_callee_that_pops_more_than_the_frame_holds_is_caught_by_esp_alone",
            "a_cdecl_callee_pops_nothing_and_the_check_expects_nothing"],
    VARIADIC: ["compiled_va_list_agrees_with_its_own_caller"],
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

# Shared with the offline receipt-pair verifier. Generated binaries have separate pins.
SCHEMA = 18
SIMD_SOURCE = "examples/rdex-downstream/tests/masked_simd.rs"
SNAPSHOT_CALL_SOURCE = "examples/rdex-downstream/tests/snapshot_call.rs"
CHECKED_TEST_ARGS = ["--test-threads=1", "--color", "never", "--show-output"]
SIMD_CASES = (
    "ordinary_calls_preserve_the_existing_unchecked_policy",
    "checked_refusal_keeps_the_exact_boundary_and_other_errors_keep_their_type",
    "nested_shim_cannot_swallow_a_real_profile_refusal_and_report_success",
    "variadic_refusal_invalidates_the_previous_hidden_return",
)

CAPTURE_SOURCE = "examples/rdex-downstream/examples/capture_calls.rs"
# Byte length and SHA-256 of the authored Memory64List captures.
CAPTURE_INPUTS = {
    "capture-32-7-full.dmp": (21760, "9407c50cef47fffee6bad738332c3854a7cfbe469b1653384cf3c49a64294a20"),
    "capture-32-19-full.dmp": (21760, "08e4051e9a4f19fd9ab9bc5d90b1432dce279800b065044b8538359df402b55c"),
    "capture-32-7-partial.dmp": (17648, "fd81d7b56519cfa5e82982ef33f35a7adfa931b7ed2e7c271d24cb4e70099be5"),
    "capture-64-7-full.dmp": (22276, "9e76458a5a095d92566d5df6b56c686ee0b06828a4655c6cbf98057248d7b29a"),
    "capture-64-19-full.dmp": (22276, "463e7b732b55a5a27fbca5833671b2bbc3e575849cd4a8eca593baf4687673ac"),
    "capture-64-7-partial.dmp": (18164, "2fbf70eeb33186ce1b20ad44e205040e9f907b028ed9680cc35f4318feb315c9"),
}
CANCEL_SOURCE = "examples/rdex-downstream/examples/guest_cancel.rs"
CANCEL_IMAGES = {"32": "5318a47254b47fa3f59ad93a2c5cb541f9069d7d076a6d5fc503bcc96304cc0a", "64": "63ff037cd27e17ac42cb2c9ef0135d0dd0cf1112bf462e0447c67c97d6bb5f43"}
BUDGET_SOURCE = "examples/rdex-downstream/examples/resource_budget.rs"
# The two-section synthetic PE is part of the contract, not a path supplied by the caller.
BUDGET_PE_SHA256 = "06cc2473611419a7910da546c24e0fb97f572dc1355f771e6f71db55a8e9115f"
CORE_MANIFEST = "examples/remu64-downstream/Cargo.toml"
REP_CASE = "rep_trace_separates_pause_fault_and_resume_at_the_same_rip"
CORE_FLAGS = ["--exact", "--test-threads=1", "--color", "never", "--nocapture"]
REP_ARGS = [REP_CASE, *CORE_FLAGS]
FORK_CASE = "forks_inherit_current_overlay_but_not_each_others_results"
FORK_SOURCE = "remu64/tests/common/forked_calls.rs"
FORK_ARGS = [FORK_CASE, *CORE_FLAGS]
HOOK_SOURCE = "examples/remu64-downstream/examples/memory_hooks.rs"
IMPORT_SOURCE = "examples/rdex-downstream/tests/pe_import_model.rs"
SOURCES = (
    IMPORT_SOURCE,
    SIMD_SOURCE,
    SNAPSHOT_CALL_SOURCE,
    CAPTURE_SOURCE,
    "rdex/tests/synth_dump/mod.rs",
    CANCEL_SOURCE,
    BUDGET_SOURCE,
    HOOK_SOURCE,
    "remu64/tests/common/memory_hook_workload.rs",
    "rdex/tests/embedding_pack/hook_rows.py",
    FORK_SOURCE,
    CORE_MANIFEST,
    "examples/remu64-downstream/Cargo.lock",
    "remu64/tests/common/rep_restart.rs",
    "remu64/tests/common/rep_trace_support.rs",
    "rdex/tests/embedding_pack/run.py",
    "Cargo.lock",
    "rdex/tests/probe_fixture/probe_fns.c",
    "rdex/tests/pe_fixture/mod.rs",
    "rdex/tests/compiled_win64_consumer.rs",
    "rdex/tests/pe_process_test.rs",
    "rdex/examples/compiled_win64_calls/main.rs",
    "rdex/examples/compiled_win64_calls/consumer.rs",
    "examples/rdex-downstream/Cargo.toml",
    "examples/rdex-downstream/src/main.rs",
    "examples/rdex-downstream/tests/controller_causes.rs",
    "rdex/tests/typed_engine_cause_regression/downstream.rs",
    "rdex/tests/typed_engine_cause_regression/aggregate_readback.rs",
    "rdex/tests/typed_engine_cause_regression/trace_output.rs",
    "examples/rdex-downstream/examples/win32_calls.rs",
    "rdex/tests/win32_abi_test.rs",
    "rdex/tests/cxx_fixture/src/win32_scores.c",
    "examples/rdex-downstream/examples/snapshot_origins.rs",
    "examples/rdex-downstream/Cargo.lock",
    "rdex/tests/win64_variadic.rs",
    "rdex/tests/cxx_fixture/src/variadic_score.c",
    "examples/rdex-downstream/fixtures/snapshot.txt",
)
CONTROLLER_CASES = (
    "downstream::aggregate_readback::same_buffer_receives_current_bytes_on_both_abis",
    "downstream::aggregate_readback::missing_stale_and_wrong_size_do_not_touch_the_destination",
    "downstream::aggregate_readback::read_fault_has_the_same_typed_cause_as_owned_readback",
    "downstream::downstream_identifies_unsupported_instruction",
    "downstream::downstream_identifies_unmapped_read",
    "downstream::downstream_does_not_classify_success_as_a_fault",
    "downstream::executor_preserves_budget_resource_after_recovery",
    "downstream::executor_distinguishes_guest_exception_after_recovery",
    "downstream::published_exception_frame_is_constructible_and_exhaustively_matchable",
    "downstream::published_unknown_layout_is_exhaustively_constructible_and_matchable",
    "downstream::frame_reporting::both_plain_hook_readers_take_the_same_report_exactly_once",
    "downstream::frame_reporting::direct_detailed_and_legacy_dispatch_agree_on_an_authored_leaf",
    "downstream::trace_output::executor_routes_and_restores_trace_without_changing_mode_or_counter",
    "downstream::trace_output::executor_reports_trace_write_error_and_reuses_a_working_sink",
)


def checked_capture_calls(emitted, observed):
    if emitted.splitlines() != [f"fixture {name} bytes={size}" for name, (size, _) in CAPTURE_INPUTS.items()]:
        raise ValueError("missing or incorrect authored dump fixture listing")
    lines, result = [], {}
    for bits in (32, 64):
        for seed, complete in ((7, True), (19, True), (7, False)):
            tail = "returned:0" if complete else "missing-fetch:0x401000"
            retired = 2 if complete else 1
            name = f"capture-{bits}-{seed}-{'full' if complete else 'partial'}.dmp"
            first = 35 + seed
            lines.append(f"capture bits={bits} seed={seed} first={first} overlay={seed+1} second={first+1} "
                         f"nx=0x500000/0 tail={tail} retired={retired} reuse={first+2} fresh={first} source={seed}")
            result[name] = dict(first=first, overlay=seed+1, second=first+1, nx_retired=0, tail=tail,
                                retired=retired, reuse=first+2, fresh=first, source=seed)
    if observed.splitlines() != lines:
        raise ValueError("missing or incorrect dump-backed guest result")
    return result


def checked_guest_cancel(stdout):
    rows = stdout.splitlines()
    if len(rows) != 8:
        raise ValueError("expected two complete guest cancellation runs")
    result = {}
    for i, bits in ((0, "32"), (4, "64")):
        raw = re.fullmatch(rf"image bits={bits} hex=([0-9a-f]{{4096}})", rows[i])
        if not raw or hashlib.sha256(bytes.fromhex(raw[1])).hexdigest() != CANCEL_IMAGES[bits]:
            raise ValueError(f"incorrect PE{bits} cancellation fixture")
        expected = [f"cancel bits={bits} prefix={cut-1} marker_step=4 next_cap={cut} poll={k} result=Cancelled"
                    for k, cut in ((2, 64), (3, 128))]
        expected.append(f"reuse bits={bits} polls=5 steps=306 returned=107 fresh_marker=true "
                        "same_report=true plain_equal=true source=7")
        if rows[i+1:i+4] != expected:
            raise ValueError(f"missing in-flight cancellation or intact reuse for PE{bits}")
        result[bits] = {"fixture_sha256": CANCEL_IMAGES[bits], "prefixes": [63, 127],
                        "marker_step": 4, "steps": 306, "return": 107, "source": 7}
    return result


def checked_resource_budget(stdout):
    rows = stdout.splitlines()
    if len(rows) != 3:
        raise ValueError("expected fixture and two resource-budget execution rows")
    fixture = re.fullmatch(r"fixture\.hex=([0-9a-f]{4096})", rows[0])
    if not fixture or hashlib.sha256(bytes.fromhex(fixture[1])).hexdigest() != BUDGET_PE_SHA256:
        raise ValueError("incorrect resource-budget PE bytes")
    if rows[1] != "instructions limit=1 spent=1 ready=true atomic=true raised=3 cleared=3 final=5":
        raise ValueError("incorrect instruction-budget recovery or policy transition")
    # The payload gauge depends on the backing, not a fixed memory-size policy.
    # Require a real, nonzero u64 and a refusal at that exact gauge.
    host = re.fullmatch(r"host limit=([1-9][0-9]{0,19}) spent=([1-9][0-9]{0,19}) "
                        r"retired_prefix=1 terminal=true reset_refused=true fresh=7 written=42", rows[2])
    if not host or host[1] != host[2] or int(host[1]) >= 1 << 64:
        raise ValueError("incorrect host-budget refusal or worker disposition")
    return dict(fixture_sha256=BUDGET_PE_SHA256, host_bytes=int(host[1]), retired=[1, 3, 3, 5],
                retired_prefix=1, fresh_read=7, fresh_written=42)


def checked_cases(output, required):
    passed = re.findall(r"^test (\S+) \.\.\. ok$", output, re.MULTILINE)
    missing = [name for name in required if passed.count(name) != 1]
    if missing:
        raise ValueError(f"missing or duplicate executed case(s): {missing}")
    return passed


def checked_masked_simd(stdout):
    checked_cases(stdout, SIMD_CASES)
    expected = [f"simd legacy bits={bits} returned=42 mxcsr=0x1f00" for bits in (32, 64)]
    expected += [f"simd checked bits={bits} windows={win} offset=14 mxcsr=0x1f00 retired=3"
                 for bits in (32, 64) for win in ("false", "true")]
    expected += ["simd nested offset=14 recovery=73", "simd variadic before=42 stale=false after=42"]
    rows = sorted(line for line in stdout.splitlines() if line.startswith("simd "))
    if rows != sorted(expected):
        raise ValueError("incorrect or missing masked SIMD execution evidence")
    return rows


def checked_snapshot_calls(stdout):
    checked_cases(stdout, ["fresh_calls_keep_thread_world_and_origin_policy_together"])
    rows = [line for line in stdout.splitlines() if line.startswith("selected-call ")]
    expected = [
        "selected-call tid=13 bits=32 origins=image_static teb=0x30000 return=20",
        "selected-call tid=35 bits=32 origins=image_static teb=0x31000 return=42",
        "selected-call tid=35 bits=32 origins=current teb=0x31000 unmapped_read=0x410040 size=4",
        "selected-call tid=35 bits=64 origins=current teb=0x100030000 return=42",
        "selected-call tid=13 bits=64 origins=current teb=0x30000 wrong_width=32",
    ]
    if rows != expected:
        raise ValueError("missing or incorrect selected-thread snapshot call evidence")
    # The test reads back its small authored backing before constructing any snapshot.
    fixture = [line for line in stdout.splitlines() if line.startswith("selected-fixture ")]
    prefix = "selected-fixture bytes=20480 nonzero="
    if len(fixture) != 1 or not fixture[0].startswith(prefix):
        raise ValueError("missing selected snapshot fixture or wrong size")
    data = bytearray(20480)
    entries = json.loads(fixture[0][len(prefix):])
    previous = -1
    if not isinstance(entries, list):
        raise ValueError("invalid sparse snapshot fixture")
    for entry in entries:
        if (not isinstance(entry, list) or len(entry) != 2 or not all(type(n) is int for n in entry)
                or not previous < entry[0] < len(data) or not 0 < entry[1] <= 255):
            raise ValueError("invalid sparse snapshot fixture entry")
        previous, byte = entry
        data[previous] = byte
    digest = hashlib.sha256(data).hexdigest()
    if digest != "81135d1c21d046b199dfc38fe476a0af2e3af15a90eb0286414c49e132714b82":
        raise ValueError("unexpected selected snapshot fixture bytes")
    return {"fixture_sha256": digest, "calls": rows}


# These tests must be built with the ordinary client, not the optional probe.
def checked_import_model(stdout):
    checked_cases(stdout, ["a_declared_import_without_a_model_has_a_typed_refusal_and_rebinds"])
    files = [line.removeprefix("import-fixture ") for line in stdout.splitlines() if line.startswith("import-fixture ")]
    if len(files) != 1 or not re.fullmatch(r"[0-9a-f]{4096}", files[0]):
        raise ValueError("missing or malformed 2048-byte PE import fixture")
    digest = hashlib.sha256(bytes.fromhex(files[0])).hexdigest()
    if digest != "aee6fb3bfbc76e569646cf4d5dcfd1652c50448cf2c39551213880d65f5463a2":
        raise ValueError("unexpected PE import fixture identity")
    rows = [line for line in stdout.splitlines() if line.startswith("import-call ")]
    pattern = (r"import-call before=4100 name=FixtureMissingModel library=KERNEL32\.dll "
               r"typed_site=(0x[0-9a-f]{1,16}) bound=(0x[0-9a-f]{1,16}) entry_rsp=(0x[0-9a-f]{1,16}) "
               r"pristine=0x206e reset=0x206e rebound=(0x[0-9a-f]{1,16}) after=4100")
    match = re.fullmatch(pattern, rows[0]) if len(rows) == 1 else None
    if not match:
        raise ValueError("missing or incorrect typed import/refusal/reset witness")
    site, bound, rsp, rebound = (int(v, 16) for v in match.groups())
    # Check relationships, not an internal handler registration index. Both
    # bindings are ordinary 64-bit synthetic addresses, not file hint/name RVAs.
    if site != bound or not all(2**32 <= v < 2**47 for v in (bound, rebound, rsp)) or rsp % 16 != 8 or rsp in (bound, rebound):
        raise ValueError("inconsistent import binding, refusal site, or Win64 entry stack")
    return dict(fixture_sha256=digest, call=rows[0])


CHECKED_TESTS = (
    ("pe_import_model", "pe_import_model", "import_model_artifact", IMPORT_SOURCE, checked_import_model),
    ("masked_simd", "masked_simd", "simd_artifact", SIMD_SOURCE, checked_masked_simd),
    ("selected_snapshot_calls", "snapshot_call", "snapshot_call_artifact", SNAPSHOT_CALL_SOURCE, checked_snapshot_calls),
)


def checked_rep_trace(stderr):
    rows = [line for line in stderr.splitlines() if line.startswith("rep-trace ")]
    tail = ": remaining=3/2/0; destination=[11, 0]/[11, 22]/[11, 22, 55, 44]; records=3"
    if rows != ["rep-trace " + backing + tail for backing in ("owned", "cow")]:
        raise ValueError("missing or incorrect REP pause/fault/restart witness")
    return rows


def checked_fork_reset(stderr):
    rows = [line for line in stderr.splitlines() if line.startswith("fork-reset ")]
    if rows != ["fork-reset fail_first=false first=6 base=1 reset_out=0x55aa sibling=3 parent=24",
                "fork-reset fail_first=true first=3 base=1 reset_out=0x55aa sibling=6 parent=24"]:
        raise ValueError("missing or incorrect fork isolation/reset witness")
    return rows


def fixture_record(stderr, prefix="compiled Win64 fixture: "):
    rows = re.findall("^" + re.escape(prefix) + r"(.+?\.dll) \((.+)\)$", stderr, re.MULTILINE)
    if len(rows) != 1:
        raise ValueError("expected exactly one compiled fixture witness")
    path, tool = rows[0]
    return Path(path), tool


def checked_returns(stdout):
    expected = ["probe_leaf=4294925000", "probe_sd5=331", "probe_sd5=344", "probe_leaf=42259"]
    if stdout.splitlines() != [value + " returned=true" for value in expected]:
        raise ValueError("standalone consumer did not return the four known values in order")


def checked_downstream(stdout):
    if stdout.splitlines() != ["probe_double.bits=0x405ee80000000000",
                               "variadic_score=87 reference_score=87"]:
        raise ValueError("unexpected downstream scalar bits or variadic result")


def checked_win32(stdout):
    expected = ["Cdecl32: eax=56 callee_pop=0", "Stdcall32: eax=146 callee_pop=12",
                "wrong Stdcall32: esp_delta=-12", "wrong Cdecl32: esp_delta=+12"]
    if stdout.splitlines() != expected:
        raise ValueError("unexpected Win32 result, cleanup or typed stack difference")


def checked_snapshot(stdout):
    expected = ["image=abCdEFGHijklmnop", "current=j restored=refused",
                "cross_edit=refused rva=3 len=2"]
    if stdout.splitlines() != expected:
        raise ValueError("unexpected snapshot bytes, origin policy or typed refusal")


def isolated_package(meta, directory, library, *, defaults=False):
    if Path(meta["workspace_root"]).resolve() != directory or len(meta["workspace_members"]) != 1:
        raise ValueError("consumer must be its own single-member workspace")
    packages = meta["packages"]
    if len(packages) != 1 or packages[0]["name"] != library.name + "-downstream-smoke" or packages[0]["id"] != meta["workspace_members"][0]:
        raise ValueError("unexpected downstream package identity")
    deps = packages[0]["dependencies"]
    if len(deps) != 1:
        raise ValueError("consumer must have just one direct dependency")
    dep = deps[0]
    if (dep["name"] != library.name or dep["kind"] is not None or dep["source"] is not None
            or dep["uses_default_features"] != defaults or Path(dep["path"]).resolve() != library):
        raise ValueError("consumer must select the intended local library as a normal dependency")
    return packages[0]["id"]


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


def checkout_target(root, base):
    # Local Cargo package identities can match in different checkouts. Keep
    # both compiler intermediates and final binaries private to one checkout.
    key = hashlib.sha256(root.as_posix().encode("utf-8")).hexdigest()[:20]
    return base / "rdex-embed" / key


def cache_args(directory):
    return ["--target-dir", str(directory), "--config",
            "build.build-dir=" + json.dumps(directory.as_posix(), ensure_ascii=False)]


def execute(profile, report):
    root = Path.cwd().resolve()
    if not (root / "rdex/tests/probe_fixture/probe_fns.c").is_file():
        raise ValueError("run from the remu64 repository root")
    env = dict(os.environ, RDEX_REQUIRE_PROBE_ORACLE="1", RDEX_REQUIRE_CXX_FIXTURES="1")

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
                        "--message-format=json", *cache_args(target_dir), *args], cargo_json=True)
        rows = [json.loads(line) for line in proc.stdout.splitlines()]
        if not rows or rows[-1] != {"reason": "build-finished", "success": True}:
            raise ValueError("no successful Cargo build-finished event")
        for row in rows:
            if row["reason"] == "compiler-artifact":
                paths = list(row["filenames"])
                if row.get("executable"):
                    paths.append(row["executable"])
                if any(not Path(p).resolve().is_relative_to(target_dir) for p in paths):
                    raise ValueError("Cargo selected an artifact outside the checkout cache")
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
    pin(__file__)
    for source in SOURCES:
        pin(root / source)
    directory = root / "examples/rdex-downstream"
    manifest = directory / "Cargo.toml"

    def metadata(path):
        return json.loads(command(["cargo", "+stable", "metadata", "--locked", "--offline",
                                   "--no-deps", "--format-version", "1", "--manifest-path", path],
                                  cargo_json=True).stdout)

    base = Path(metadata(root / "Cargo.toml")["target_directory"]).resolve()
    report["cargo_cache_base"] = str(base)
    target_dir = checkout_target(root, base)
    env.update(CARGO_TARGET_DIR=str(target_dir), CARGO_BUILD_BUILD_DIR=str(target_dir))
    meta = metadata(manifest)
    consumer_id = isolated_package(meta, directory, root / "rdex")
    runner = pin(artifact(cargo("-p", "xtask", "--bin", "xtask"), "xtask", "bin")["executable"])
    flags = ["--no-default-features"] if profile == "minimal" else []
    rows = cargo("-p", "rdex", "--profile", "test", *flags, "--test", COMPILED, "--test", PE,
                 "--test", VARIADIC, "--test", WIN32, "--example", EXAMPLE)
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
        if name == WIN32:
            path, compiler = fixture_record(proc.stderr, "compiled Win32 fixture: ")
            report.update(win32_fixture=str(pin(path)), win32_compiler=compiler)
        if name == VARIADIC:
            path, compiler = fixture_record(proc.stderr, "compiled varargs fixture: ")
            report.update(varargs_fixture=str(pin(path)), varargs_compiler=compiler)
    proc = command([runner, "host-lock", "--", example, pin(report["fixture"])])
    checked_returns(proc.stdout)
    opts = ["--features", "rdex-defaults"] if profile == "default" else []
    external = cargo("--bin", CONSUMER, "--example", "snapshot_origins", "--example", "win32_calls",
                     "--example", "resource_budget", "--example", "capture_calls", "--test", "controller_causes",
                     *(arg for _, target, *_ in CHECKED_TESTS for arg in ("--test", target)),
                     "--manifest-path", manifest, *opts)
    captured = artifact(external, "capture_calls", "example")
    build_step = report["steps"][-1]
    for _, target, field, source, _ in CHECKED_TESTS:
        row = artifact(external, target, "test")
        if (row["package_id"] != consumer_id or row["profile"]["test"] is not True
                or Path(row["target"]["src_path"]).resolve() != root / source):
            raise ValueError(f"unexpected ordinary downstream test artifact: {target}")
        build_step[field] = row
    linked = artifact(external, "rdex", "lib")
    report["steps"][-1]["capture_artifacts"] = [linked, captured]
    if linked["package_id"] != lib["package_id"] or sorted(linked["features"]) != features:
        raise ValueError("different rdex package or features in the downstream build")
    def external_ids(events):
        return {row["package_id"] for row in events if row.get("reason") == "compiler-artifact"
                and row["package_id"].startswith(("registry+", "git+"))}

    unexpected = external_ids(external) - external_ids(rows)
    if unexpected:
        raise ValueError(f"downstream resolved different external packages: {sorted(unexpected)}")
    exe = artifact(external, CONSUMER, "bin")
    if exe["package_id"] != consumer_id or exe["profile"]["test"]:
        raise ValueError("expected a downstream binary, not a workspace test")
    rlibs = [f for f in linked["filenames"] if f.endswith(".rlib")]
    if len(rlibs) != 1:
        raise ValueError("expected one downstream rdex rlib")
    program = pin(exe["executable"])
    report["downstream"] = dict(package_id=consumer_id, workspace=meta["workspace_root"],
                                dependency=linked["package_id"], features=sorted(linked["features"]),
                                manifest=str(manifest), lockfile=str(directory / "Cargo.lock"),
                                resolved_external_packages=sorted(external_ids(external)),
                                rdex=str(pin(rlibs[0])), executable=str(program))
    result = command([runner, "host-lock", "--", program, pin(report["fixture"]), pin(report["varargs_fixture"])])
    checked_downstream(result.stdout)
    sample = pin(directory / "fixtures/snapshot.txt")
    snapshot = artifact(external, "snapshot_origins", "example")
    if snapshot["package_id"] != consumer_id or snapshot["profile"]["test"]:
        raise ValueError("snapshot example must belong to the independent consumer")
    reader = pin(snapshot["executable"])
    proc = command([runner, "host-lock", "--", reader, sample])
    checked_snapshot(proc.stdout)
    report["snapshot"] = dict(executable=str(reader), fixture=str(sample), stdout=proc.stdout)
    win32 = artifact(external, "win32_calls", "example")
    if win32["package_id"] != consumer_id or win32["profile"]["test"]:
        raise ValueError("Win32 example must belong to the independent consumer")
    win32_program = pin(win32["executable"])
    proc = command([runner, "host-lock", "--", win32_program, pin(report["win32_fixture"])])
    checked_win32(proc.stdout)
    report["win32"] = dict(executable=str(win32_program), stdout=proc.stdout)
    if (captured["package_id"] != consumer_id or captured["profile"]["test"]
            or Path(captured["target"]["src_path"]).resolve() != root / CAPTURE_SOURCE):
        raise ValueError("unexpected dump-backed consumer example")
    cap = pin(captured["executable"])
    directory = Path(target_dir) / "capture-calls-v1"
    emitted = command([runner, "host-lock", "--", cap, "--emit", directory])
    inputs = {}
    for name, (length, digest) in CAPTURE_INPUTS.items():
        path = pin(directory / name)
        if path.stat().st_size != length or pins[str(path)] != digest:
            raise ValueError(f"wrong authored capture: {name}")
        inputs[name] = str(path)
    observed = command([runner, "host-lock", "--", cap, "--check", directory])
    report["capture_calls"] = dict(package_id=consumer_id, library=str(pin(rlibs[0])), executable=str(cap),
                                   source=str(pin(root / CAPTURE_SOURCE)), directory=str(directory), inputs=inputs,
                                   witness=checked_capture_calls(emitted.stdout, observed.stdout))
    budget = artifact(external, "resource_budget", "example")
    if (budget["package_id"] != consumer_id or budget["profile"]["test"]
            or Path(budget["target"]["src_path"]).resolve() != root / BUDGET_SOURCE):
        raise ValueError("wrong standalone resource-budget artifact")
    budget_program = pin(budget["executable"])
    proc = command([runner, "host-lock", "--", budget_program])
    report["resource_budget"] = dict(source=str(pin(root / BUDGET_SOURCE)), executable=str(budget_program),
                                     package_id=consumer_id, library=str(pin(rlibs[0])),
                                     witness=checked_resource_budget(proc.stdout))
    for key, _, field, _, check in CHECKED_TESTS:
        program_path = pin(build_step[field]["executable"])
        proc = command([runner, "host-lock", "--", program_path, *CHECKED_TEST_ARGS])
        report[key] = dict(executable=str(program_path), library=str(pin(rlibs[0])), witness=check(proc.stdout))
    causes = artifact(external, "controller_causes", "test")
    if causes["package_id"] != consumer_id or not causes["profile"]["test"]:
        raise ValueError("expected the independent consumer's controller tests")
    cause_program = pin(causes["executable"])
    proc = command([runner, "host-lock", "--", cause_program, "--test-threads=1", "--color", "never"])
    report["controller_causes"] = dict(executable=str(cause_program), passed=checked_cases(proc.stdout, CONTROLLER_CASES))
    # The execution probe is an optional rdex door. Do not enable oracle on
    # the ordinary consumer or mislabel an oracle-enabled run as minimal.
    option = "probe-oracle" if profile == "minimal" else "probe-oracle,rdex-defaults"
    extra = cargo("--example", "guest_cancel", "--manifest-path", manifest,
                  "--features", option)
    optional = artifact(extra, "rdex", "lib")
    opt_features = sorted(optional["features"])
    if (optional["package_id"] != linked["package_id"] or "oracle" in features
            or opt_features != sorted([*features, "oracle"]) or external_ids(extra) - external_ids(rows)):
        raise ValueError("unexpected optional probe library, features or dependencies")
    opt_libs = [p for p in optional["filenames"] if p.endswith(".rlib")]
    demo = artifact(extra, "guest_cancel", "example")
    if (len(opt_libs) != 1 or opt_libs[0] == rlibs[0] or demo["package_id"] != consumer_id
            or demo["profile"]["test"] or Path(demo["target"]["src_path"]).resolve() != root / CANCEL_SOURCE):
        raise ValueError("wrong optional probe example or library")
    # Keep the two Cargo-selected artifact rows on this exact build step.
    # The offline verifier can then bind the launch and rlib to the build,
    # rather than merely trusting labels in the human-facing summary.
    report["steps"][-1]["probe_artifacts"] = [optional, demo]
    demo_program = pin(demo["executable"])
    observed = command([runner, "host-lock", "--", demo_program])
    report["guest_cancel"] = dict(source=str(pin(root / CANCEL_SOURCE)), executable=str(demo_program),
                                  package_id=consumer_id, dependency=optional["package_id"],
                                  library=str(pin(opt_libs[0])), features=opt_features,
                                  witness=checked_guest_cancel(observed.stdout))
    # This is a separate, core-only consumer: no rdex or workspace dev dependencies.
    core_manifest = root / CORE_MANIFEST
    core_id = isolated_package(metadata(core_manifest), core_manifest.parent, root / "remu64", defaults=True)
    core_build = cargo("--test", "rep_restart", "--test", "forked_calls", "--example", "memory_hooks",
                       "--manifest-path", core_manifest)
    core_lib = artifact(core_build, "remu64", "lib")
    workspace_core = artifact(rows, "remu64", "lib")
    if (core_lib["package_id"] != workspace_core["package_id"]
            or core_lib["features"] != workspace_core["features"]
            or external_ids(core_build) - external_ids(rows)):
        raise ValueError("unexpected core consumer, library or resolved dependencies")
    libs = [path for path in core_lib["filenames"] if path.endswith(".rlib")]
    if len(libs) != 1:
        raise ValueError("expected one core library")
    # Both tests must come from this normal-dependency client, not an
    # identically named workspace binary. Pin the Cargo-selected source, too.
    for target, source, key, args, check in (
        ("rep_restart", "remu64/tests/common/rep_restart.rs", "core_rep_trace", REP_ARGS, checked_rep_trace),
        ("forked_calls", FORK_SOURCE, "core_fork_reset", FORK_ARGS, checked_fork_reset),
    ):
        test = artifact(core_build, target, "test")
        if (test["package_id"] != core_id or not test["profile"]["test"]
                or Path(test["target"]["src_path"]).resolve() != root / source):
            raise ValueError(f"wrong standalone test artifact for {target}")
        program = pin(test["executable"])
        proc = command([runner, "host-lock", "--", program, *args])
        report[key] = dict(manifest=str(core_manifest), package_id=core_id, source=str(pin(root / source)),
                           library=str(pin(libs[0])), dependency=core_lib["package_id"],
                           executable=str(program), passed=checked_cases(proc.stdout, [args[0]]),
                           witness=check(proc.stderr))
    hook = artifact(core_build, "memory_hooks", "example")
    if (hook["package_id"] != core_id or hook["profile"]["test"]
            or Path(hook["target"]["src_path"]).resolve() != root / HOOK_SOURCE):
        raise ValueError("wrong standalone memory hook example")
    program = pin(hook["executable"])
    proc = command([runner, "host-lock", "--", program])
    report["core_memory_hooks"] = dict(executable=str(program), source=str(pin(root / HOOK_SOURCE)),
                                       library=str(pin(libs[0])), package_id=core_id,
                                       events=checked_memory_hooks(proc.stdout))
    for path in list(pins):
        pin(path)
    if command(["git", "rev-parse", "HEAD"]).stdout.strip() != head:
        raise ValueError("checkout moved during acceptance")
    if command(["git", "status", "--short", "--untracked-files=no"]).stdout != report["tracked_status"]:
        raise ValueError("tracked worktree status changed during acceptance")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--features", choices=["minimal", "default"], default="minimal")
    args = parser.parse_args()
    report = {"schema": SCHEMA, "accepted": False, "profile": args.features, "steps": []}
    try:
        execute(args.features, report)
        report["accepted"] = True
    except (OSError, ValueError, KeyError) as error:
        report["error"] = str(error)
    print(json.dumps(report, indent=2))
    return 0 if report["accepted"] else 1


if __name__ == "__main__":
    sys.exit(main())
