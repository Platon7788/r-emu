"""Exercise the pair checker against real embedding pack receipts and corrupt copies."""
import argparse
import copy
import json
from pathlib import Path

from pair import load, verify


def exercise(minimal, default):
    commit = minimal["commit"]
    verify(commit, minimal, default)
    checks = 0

    def reject(label, change, expected=commit, *, profile="default"):
        nonlocal checks
        pair = [minimal, default]
        side = 0 if profile == "minimal" else 1
        pair[side] = copy.deepcopy(pair[side])
        change(pair[side])
        try:
            verify(expected, *pair)
        except ValueError:
            checks += 1
        else:
            raise AssertionError(f"accepted invalid evidence: {label}")

    reject("wrong expected commit", lambda j: None, "f" * 40 if commit != "f" * 40 else "0" * 40)
    reject("two minimal profiles", lambda j: j.update(profile="minimal"))
    reject("different candidate", lambda j: j.update(commit="a" * 40))
    reject("dirty tree", lambda j: j.update(tracked_status=" M rdex/src/lib.rs"))
    reject("failed run", lambda j: j.update(accepted=False))
    reject("downstream features", lambda j: j["downstream"].update(features=[]))
    def no_default_client(j):
        build = next(s["command"] for s in j["steps"]
                     if "build" in s["command"] and "rdex-defaults" in s["command"])
        i = build.index("--features")
        del build[i:i + 2]

    reject("default claimed but minimal client built", no_default_client)
    reject("default claimed but minimal library built", lambda j: next(
        s["command"] for s in j["steps"] if "build" in s["command"] and "rdex" in s["command"]
    ).append("--no-default-features"))
    reject("missing fixture pin", lambda j: j["sha256"].pop(j["fixture"]))
    reject("changed fixture bytes", lambda j: j["sha256"].update({j["fixture"]: "a" * 64}))
    reject("source missing in both comparisons", lambda j: j["sha256"].pop(j["downstream"]["lockfile"]))
    reject("changed source bytes", lambda j: j["sha256"].update({j["downstream"]["lockfile"]: "0" * 64}))
    reject("missing controller case", lambda j: j["controller_causes"]["passed"].pop())
    reject("failed journal step", lambda j: j["steps"][-1].update(exit=1))
    reject("missing executed cases", lambda j: next(
        s for s in j["steps"] if "test four_returns_from_a_compiled_win64_pe ... ok" in s.get("stdout", "")
    ).update(stdout="test result: ok. 0 passed"))
    reject("wrong scalar answer", lambda j: next(
        s for s in j["steps"] if s.get("stdout", "").startswith("probe_double.bits")
    ).update(stdout="probe_double.bits=0"))
    reject("missing compiled example", lambda j: j["steps"].remove(next(
        s for s in j["steps"] if s.get("stdout", "").startswith("probe_leaf="))))
    reject("missing snapshot result", lambda j: j.pop("snapshot"))
    reject("missing core trace", lambda j: j.pop("core_rep_trace"))
    reject("no actual core test", lambda j: next(
        s for s in j["steps"] if j["core_rep_trace"]["executable"] in s["command"]
    ).update(stdout="test result: ok. 0 passed"))
    reject("incorrect resumed byte", lambda j: next(
        s for s in j["steps"] if j["core_rep_trace"]["executable"] in s["command"]
    ).update(stderr="rep-trace cow: incorrect destination"))
    reject("missing final clean checkout", lambda j: j["steps"].pop())
    def move_end_checks_before_build(j):
        steps = j["steps"]
        last = steps[-2:]
        del steps[-2:]
        steps[2:2] = last
    reject("checkout checks ended before execution", move_end_checks_before_build)

    # Saved outputs may be valid even when they came from a previous build.
    # Moving a run immediately before its *own* producer must invalidate it;
    # some other build having already completed is not sufficient.
    def before_producer(j, key, build_arg):
        steps = j["steps"]
        build = next(s for s in steps if s["command"][:3] == ["cargo", "+stable", "build"]
                     and build_arg in s["command"])
        run = next(s for s in steps if s["command"][1:3] == ["host-lock", "--"] and
                   (j[key]["executable"] == s["command"][3] if key else
                    "test four_returns_from_a_compiled_win64_pe ... ok" in s["stdout"]))
        if build_arg == "xtask":
            # The workspace build still precedes this run: only the runner is late.
            steps.remove(build)
            steps.insert(steps.index(run) + 1, build)
        else:
            steps.remove(run)
            steps.insert(steps.index(build), run)

    for profile in ("minimal", "default"):
        for key, arg in ((None, "compiled_win64_consumer"), (None, "xtask"),
                         ("downstream", "rdex-downstream-smoke"), ("snapshot", "rdex-downstream-smoke"),
                         ("win32", "rdex-downstream-smoke"), ("controller_causes", "rdex-downstream-smoke"),
                         ("resource_budget", "rdex-downstream-smoke"), ("guest_cancel", "guest_cancel"),
                         ("core_rep_trace", "forked_calls"), ("core_fork_reset", "forked_calls"),
                         ("core_memory_hooks", "forked_calls")):
            reject(f"{profile}: {key or 'workspace suite'} ran before {arg} build",
                   lambda j: before_producer(j, key, arg), profile=profile)

    # Relative ordering of independent consumers is not an acceptance criterion.
    permuted = copy.deepcopy(default)
    steps = permuted["steps"]
    first, last = (next(i for i, s in enumerate(steps) if s["command"][1:4] ==
                        ["host-lock", "--", permuted[key]["executable"]])
                   for key in ("core_rep_trace", "core_memory_hooks"))
    steps[first], steps[last] = steps[last], steps[first]
    verify(commit, minimal, permuted)

    def fork_step(j):
        return next(s for s in j["steps"] if j["core_fork_reset"]["executable"] in s["command"])

    reject("old receipt", lambda j: j.update(schema=7))
    reject("missing fork result", lambda j: j.pop("core_fork_reset"))
    reject("fork target never built", lambda j: next(s["command"] for s in j["steps"]
           if "forked_calls" in s["command"]).remove("forked_calls"))
    reject("fork test not launched", lambda j: j["steps"].remove(fork_step(j)))
    reject("zero fork cases", lambda j: fork_step(j).update(stdout="test result: ok. 0 passed"))
    reject("wrong reset value", lambda j: fork_step(j).update(stderr=fork_step(j)["stderr"].replace("base=1", "base=12")))
    reject("summary disagrees with execution", lambda j: j["core_fork_reset"]["witness"].pop())
    reject("wrong fork source", lambda j: j["core_fork_reset"].update(source=j["core_rep_trace"]["source"]))
    reject("wrong fork library", lambda j: j["core_fork_reset"].update(library=j["downstream"]["rdex"]))
    reject("reused REP executable", lambda j: j["core_fork_reset"].update(executable=j["core_rep_trace"]["executable"]))
    def hook_step(j):
        return next(s for s in j["steps"] if j["core_memory_hooks"]["executable"] in s["command"])

    def damage_hook_row(j, index, damage):
        step = hook_step(j)
        rows = step["stdout"].splitlines()
        row = json.loads(rows[index])
        damage(row)
        rows[index] = json.dumps(row)
        step["stdout"] = "\n".join(rows)

    reject("no observer toggle witness", lambda j: j.pop("core_memory_hooks"))
    reject("unexecuted hook example", lambda j: j["steps"].remove(hook_step(j)))
    reject("missing example build", lambda j: next(s["command"] for s in j["steps"]
           if "memory_hooks" in s["command"]).remove("memory_hooks"))
    reject("read/write order swapped", lambda j: damage_hook_row(j, 2, lambda r: r["events"].reverse()))
    reject("write value corrupted", lambda j: damage_hook_row(j, 5, lambda r: r["events"][-1].__setitem__(3, 0)))
    reject("off case changed memory", lambda j: damage_hook_row(j, 0, lambda r: r["destination"].pop()))
    reject("missing prefix stop", lambda j: damage_hook_row(j, 4, lambda r: r.update(pause_rip=None)))
    reject("lost first resumed callback", lambda j: damage_hook_row(j, 6, lambda r: r["events"].pop(0)))
    # Editing both the execution log and producer summary must not turn a
    # skipped required downstream API contract into accepted evidence.
    def omit_controller_case(j, case):
        typed = j["controller_causes"]
        count = len(typed["passed"])
        typed["passed"].remove(case)
        step = next(s for s in j["steps"] if typed["executable"] in s["command"])
        step["stdout"] = "\n".join(line for line in step["stdout"].splitlines()
                                   if line != f"test {case} ... ok")
        step["stdout"] = step["stdout"].replace(f"running {count} tests", f"running {count-1} tests")
        step["stdout"] = step["stdout"].replace(f"{count} passed;", f"{count-1} passed;")


    for profile in ("minimal", "default"):
        for case in (
            "downstream::published_exception_frame_is_constructible_and_exhaustively_matchable",
            "downstream::published_unknown_layout_is_exhaustively_constructible_and_matchable",
            "downstream::frame_reporting::both_plain_hook_readers_take_the_same_report_exactly_once",
            "downstream::frame_reporting::direct_detailed_and_legacy_dispatch_agree_on_an_authored_leaf",
        ):
            reject(f"{profile}: missing {case}",
                   lambda j, case=case: omit_controller_case(j, case), profile=profile)

    reject("missing trace writer recovery", lambda j: omit_controller_case(j, "downstream::trace_output::executor_reports_trace_write_error_and_reuses_a_working_sink"))
    reject("pre-readback schema", lambda j: j.update(schema=14))
    for case in (
        "downstream::aggregate_readback::same_buffer_receives_current_bytes_on_both_abis",
        "downstream::aggregate_readback::missing_stale_and_wrong_size_do_not_touch_the_destination",
        "downstream::aggregate_readback::read_fault_has_the_same_typed_cause_as_owned_readback",
    ):
        reject("missing " + case, lambda j, case=case: omit_controller_case(j, case))
    def budget_step(j):
        return next(s for s in j["steps"] if s["command"][1:] == ["host-lock", "--", j["resource_budget"]["executable"]])

    reject("pre-budget schema", lambda j: j.update(schema=10))
    reject("no budget section", lambda j: j.pop("resource_budget"))
    reject("no budget build", lambda j: next(s["command"] for s in j["steps"] if "resource_budget" in s["command"]).remove("resource_budget"))
    reject("budget example never ran", lambda j: j["steps"].remove(budget_step(j)))
    reject("duplicated budget launch", lambda j: j["steps"].insert(-2, budget_step(j)))
    reject("budget library substituted", lambda j: j["resource_budget"].update(library=j["core_rep_trace"]["library"]))
    reject("budget source substituted", lambda j: j["resource_budget"].update(source=j["core_rep_trace"]["source"]))
    def both(j, before, after, **summary):
        s = budget_step(j)
        s["stdout"] = s["stdout"].replace(before, after)
        j["resource_budget"]["witness"].update(summary)

    reject("fabricated unbounded counter", lambda j: both(j, "final=5", "final=2", retired=[1, 3, 3, 2]))
    reject("terminal worker retried", lambda j: both(j, "reset_refused=true", "reset_refused=false"))
    reject("foreign fixture substituted", lambda j: both(j, "fixture.hex=4d", "fixture.hex=4e"))
    reject("boolean rather than one retirement", lambda j: j["resource_budget"]["witness"].update(retired_prefix=True))
    def optional_step(j):
        return next(s for s in j["steps"] if s["command"][1:] == ["host-lock", "--", j["guest_cancel"]["executable"]])

    def wrong_switch(j):
        cmd = next(s["command"] for s in j["steps"] if "guest_cancel" in s["command"])
        cmd[cmd.index("--features")+1] = "rdex-defaults"

    reject("oracle not explicitly built", wrong_switch)
    reject("plain rdex library claimed for oracle", lambda j: j["guest_cancel"].update(library=j["downstream"]["rdex"]))
    reject("unrelated pinned rlib", lambda j: j["guest_cancel"].update(library=j["core_rep_trace"]["library"]))
    reject("no probe Cargo artifacts", lambda j: next(s for s in j["steps"] if "probe_artifacts" in s).pop("probe_artifacts"))
    reject("optional example missing", lambda j: j.pop("guest_cancel"))
    reject("optional example not run", lambda j: j["steps"].remove(optional_step(j)))
    reject("wrong optional library features", lambda j: j["guest_cancel"].update(features=j["features"]))
    reject("missing guest marker", lambda j: optional_step(j).update(stdout=optional_step(j)["stdout"].replace("marker_step=4","marker_step=0")))
    reject("early cancellation is not mid-run", lambda j: optional_step(j).update(stdout=optional_step(j)["stdout"].replace("prefix=63","prefix=0")))
    reject("wrong guest source byte", lambda j: optional_step(j).update(stdout=optional_step(j)["stdout"].replace("source=7","source=8")))
    reject("only one architecture", lambda j: j["guest_cancel"]["witness"].pop("32"))
    def capture_step(j, flag):
        cap = j["capture_calls"]
        return next(s for s in j["steps"] if s["command"][1:] ==
                    ["host-lock", "--", cap["executable"], flag, cap["directory"]])

    reject("pre-dump schema", lambda j: j.update(schema=12))
    reject("absent dump example", lambda j: j.pop("capture_calls"))
    reject("omitted dump check", lambda j: j["steps"].remove(capture_step(j, "--check")))
    reject("reused PE fixture", lambda j: j["capture_calls"]["inputs"].update({"capture-32-7-full.dmp": j["fixture"]}))
    reject("altered dump memory", lambda j: j["sha256"].update({j["capture_calls"]["inputs"]["capture-64-7-full.dmp"]: "f"*64}))
    reject("wrong executable artifact", lambda j: next(s for s in j["steps"] if "capture_artifacts" in s)["capture_artifacts"][1].update(executable=j["downstream"]["executable"]))
    reject("unrelated dump rlib", lambda j: j["capture_calls"].update(library=j["guest_cancel"]["library"]))
    reject("missing fetch reported as return", lambda j: capture_step(j,"--check").update(
        stdout=capture_step(j,"--check")["stdout"].replace("missing-fetch:0x401000","returned:0")))
    reject("no independent capture seed", lambda j: capture_step(j,"--check").update(
        stdout=capture_step(j,"--check")["stdout"].replace("first=54","first=42")))
    reject("capture summary edited", lambda j: j["capture_calls"]["witness"]["capture-64-7-full.dmp"].update(source=8))
    def simd_run(j):
        return next(s for s in j["steps"] if s["command"][1:4] == ["host-lock", "--", j["masked_simd"]["executable"]])

    reject("schema before checked SIMD", lambda j: j.update(schema=13))
    reject("missing checked SIMD", lambda j: j.pop("masked_simd"))
    reject("not a SIMD test", lambda j: next(s for s in j["steps"] if "simd_artifact" in s)["simd_artifact"]["profile"].update(test=False))
    reject("missing SIMD source pin", lambda j: j["sha256"].pop(next(k for k in j["sha256"] if k.endswith("masked_simd.rs"))))
    reject("wrong SIMD library", lambda j: j["masked_simd"].update(library=j["guest_cancel"]["library"]))
    reject("filtered SIMD cases", lambda j: simd_run(j)["command"].append("ordinary_calls"))
    reject("no SIMD execution", lambda j: j["steps"].remove(simd_run(j)))
    reject("SIMD run before build", lambda j: j["steps"].insert(3, j["steps"].pop(j["steps"].index(simd_run(j)))))
    reject("incorrect SIMD boundary", lambda j: simd_run(j).update(stdout=simd_run(j)["stdout"].replace("offset=14", "offset=15")))
    reject("stale variadic output", lambda j: simd_run(j).update(stdout=simd_run(j)["stdout"].replace("stale=false", "stale=true")))
    reject("outer shim claims success", lambda j: simd_run(j).update(stdout=simd_run(j)["stdout"].replace("recovery=73", "recovery=0")))
    reject("altered SIMD summary", lambda j: j["masked_simd"]["witness"].pop())
    def snapshot_build(j):
        return next(s for s in j["steps"] if "snapshot_call_artifact" in s)

    def snapshot_run(j):
        return next(s for s in j["steps"] if s["command"][1:4] ==
                    ["host-lock", "--", j["selected_snapshot_calls"]["executable"]])

    def wrong_observation(j, old, new):
        # Even a consistent edit to both summary and stdout is not a successful run.
        step = snapshot_run(j)
        assert old in step["stdout"]
        step["stdout"] = step["stdout"].replace(old, new)
        receipt = j["selected_snapshot_calls"]
        receipt["witness"]["calls"] = [line.replace(old, new) for line in receipt["witness"]["calls"]]

    reject("pre-selected-call schema", lambda j: j.update(schema=15))
    reject("absent selected-call summary", lambda j: j.pop("selected_snapshot_calls"))
    reject("omitted selected-call build target", lambda j: snapshot_build(j)["command"].remove("snapshot_call"))
    reject("absent selected-call artifact", lambda j: snapshot_build(j).pop("snapshot_call_artifact"))
    reject("wrong selected-call source", lambda j: snapshot_build(j)["snapshot_call_artifact"]["target"].update(src_path="snapshot_call.rs"))
    reject("wrong selected-call feature", lambda j: snapshot_build(j)["snapshot_call_artifact"].update(features=["probe-oracle"]))
    reject("different selected-call library", lambda j: j["selected_snapshot_calls"].update(library=j["guest_cancel"]["library"]))
    reject("missing selected-call source pin", lambda j: j["sha256"].pop(next(k for k in j["sha256"] if k.endswith("snapshot_call.rs"))))
    reject("omitted selected-call run", lambda j: j["steps"].remove(snapshot_run(j)))
    reject("selected-call was filtered", lambda j: snapshot_run(j)["command"].append("one_case"))
    reject("duplicate selected-call run", lambda j: j["steps"].insert(3, copy.deepcopy(snapshot_run(j))))
    reject("selected-call run before build", lambda j: j["steps"].insert(3, j["steps"].pop(j["steps"].index(snapshot_run(j)))))
    reject("wrong selected-call summary", lambda j: j["selected_snapshot_calls"]["witness"]["calls"].pop())
    reject("missing selected-call case", lambda j: snapshot_run(j).update(stdout=snapshot_run(j)["stdout"].replace(
        "test fresh_calls_keep_thread_world_and_origin_policy_together ... ok", "test unrelated ... ok")))
    reject("wrong snapshot fixture size", lambda j: snapshot_run(j).update(stdout=snapshot_run(j)["stdout"].replace(
        "selected-fixture bytes=20480", "selected-fixture bytes=4096")))
    reject("altered snapshot fixture", lambda j: snapshot_run(j).update(stdout=snapshot_run(j)["stdout"].replace(
        "nonzero=[[0, 100]", "nonzero=[[0, 101]")))
    reject("altered snapshot fixture summary", lambda j: j["selected_snapshot_calls"]["witness"].update(fixture_sha256="0"*64))
    for label, old, new in (
        ("first thread returned the second result", "return=20", "return=42"),
        ("incorrect 64-bit TEB", "teb=0x100030000", "teb=0x31000"),
        ("restored read attributed to current", "origins=image_static", "origins=current"),
        ("wrong captured-only address", "unmapped_read=0x410040", "unmapped_read=0x410044"),
        ("wrong captured-only access width", "size=4", "size=1"),
        ("missing wrong-world refusal", "wrong_width=32", "return=20"),
    ):
        reject(label, lambda j: wrong_observation(j, old, new))
    def edit_import(j, old, new):
        receipt = j["pe_import_model"]
        step = next(s for s in j["steps"] if receipt["executable"] in s["command"])
        assert old in step["stdout"]
        step["stdout"] = step["stdout"].replace(old, new, 1)
    reject("no ordinary import witness", lambda j: j.pop("pe_import_model"))
    reject("import witness used another library", lambda j: j["pe_import_model"].update(library="other"))
    reject("altered import summary", lambda j: j["pe_import_model"]["witness"].update(call="success"))
    for old, new in (("import-fixture 4d5a", "import-fixture 4d5b"),
                     ("before=4100", "before=0"), ("after=4100", "after=0"),
                     ("name=FixtureMissingModel", "name=Other"), ("library=KERNEL32.dll", "library=OTHER.dll"),
                     ("typed_site=0x", "typed_site=0x1"), ("entry_rsp=0x", "entry_rsp=0x0 "),
                     ("reset=0x206e", "reset=0x1234"), ("rebound=0x", "rebound=0x2 "),
                     ("test a_declared_import_without_a_model_has_a_typed_refusal_and_rebinds ... ok",
                      "test unrelated ... ok")):
        reject("incorrect import model evidence: " + old, lambda j: edit_import(j, old, new))
    print(f"1 real pair accepted; {checks} invalid pairs rejected")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("minimal", type=Path)
    parser.add_argument("default", type=Path)
    args = parser.parse_args()
    exercise(load(args.minimal), load(args.default))
