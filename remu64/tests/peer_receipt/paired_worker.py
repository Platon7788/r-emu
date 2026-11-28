"""Same-process qualification (default) and optional, admission-gated criterion/Hot timing.
Only builds a specific local release example; no DLL or executable path is taken from a receipt.
"""
import argparse
import ctypes as C
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time

from paired_timing import Busy, Window, collect_hot, states_digest, summarize
from windows_load import reader

from collect_unicorn_shapes import approved_backend, file_digest
from peer_shapes import compare, read_bounded, reference, sha
from shapes import GPRS, same, unique

ROOT = Path(__file__).resolve().parents[3]
EVIDENCE = ROOT / "docs/evidence/unicorn-2.1.4-win64"
MANIFEST = ROOT / "examples/remu64-downstream/Cargo.toml"
SOURCE = MANIFEST.parent / "bench-support/paired_shapes.rs"
CORE = "010d85dce84b8f6ffaec3d5420f1b5f7768f859eb831be574c7da23e656ee8f1"
SHAPES = ("Hot", "Straight", "Cold")
ARGS = (C.c_void_p, C.c_uint64, C.c_uint64, C.c_uint64, C.c_size_t)


def build_bridge(dest):
    dest = dest.resolve()
    if not dest.is_relative_to((ROOT / "target/verification").resolve()):
        raise ValueError("build directory must be in target/verification")
    env = dict(os.environ, CARGO_TARGET_DIR=str(dest), CARGO_BUILD_BUILD_DIR=str(dest),
               CARGO_NET_OFFLINE="true", CARGO_INCREMENTAL="0")
    command = ["cargo", "+stable", "build", "--release", "--locked", "--offline",
               "--manifest-path", str(MANIFEST), "--example", "paired_shapes",
               "--message-format=json-render-diagnostics"]
    output = subprocess.check_output(command, env=env, cwd=ROOT)
    messages = [json.loads(line) for line in output.splitlines()]
    artifacts = [m for m in messages if m.get("reason") == "compiler-artifact"
                 and Path(m["manifest_path"]).resolve() == MANIFEST
                 and Path(m["target"]["src_path"]).resolve() == SOURCE
                 and m["target"]["name"] == "paired_shapes"
                 and m["target"]["crate_types"] == ["cdylib"]]
    if len(artifacts) != 1 or messages[-1] != {"reason": "build-finished", "success": True}:
        raise ValueError("missing named release artifact")
    artifact = artifacts[0]
    if artifact["profile"]["opt_level"] != "3" or artifact["profile"]["debug_assertions"] or artifact["profile"]["test"]:
        raise ValueError("not the reference release profile")
    paths = [Path(f).resolve(strict=True) for f in artifact["filenames"] if f.endswith(".dll")]
    if len(paths) != 1 or paths[0] != dest / "release/examples/paired_shapes.dll":
        raise ValueError("unexpected artifact location (requires native Windows x64 Cargo)")
    return paths[0], command


def loaded_path(library):
    module_name = C.WinDLL("kernel32", use_last_error=True).GetModuleFileNameW
    module_name.argtypes = (C.c_void_p, C.c_wchar_p, C.c_uint32)
    module_name.restype = C.c_uint32
    buf = C.create_unicode_buffer(32768)
    n = module_name(library._handle, buf, len(buf))
    if not 0 < n < len(buf):
        raise OSError("cannot verify loaded module")
    return Path(buf.value).resolve(strict=True)


def bind(lib, name, args, ret):
    f = getattr(lib, name)
    f.argtypes, f.restype = args, ret
    return f


def bridge_api(lib):
    return dict(prepare=bind(lib, "pair_prepare", (C.c_size_t,), C.c_int32),
                start=bind(lib, "pair_start", ARGS, C.c_int32),
                reg=bind(lib, "pair_reg", (C.c_size_t,), C.c_uint64),
                spent=bind(lib, "pair_spent", (), C.c_uint64),
                image_len=bind(lib, "pair_image_len", (), C.c_size_t),
                image=bind(lib, "pair_image", (), C.c_void_p),
                release=bind(lib, "pair_release", (), None))


def snapshot_remu(api, n):
    same(api["image_len"](), n, "Remu mapped image size")
    ptr = api["image"]()
    if not ptr:
        raise ValueError("Remu mapping or permissions changed")
    regs = [api["reg"](i) for i in range(18)]
    return dict(gprs=regs[:16], rip=regs[16], rflags=regs[17], memory_sha256=sha(C.string_at(ptr, n)))


def snapshot_peer(engine, ids, row, n):
    base = row["base"]
    same(engine.ctl_get_page_size(), row["page_size"], "peer page size")
    same([list(region) for region in engine.mem_regions()], [[base, base+n-1, 7]], "peer map")
    return dict(gprs=[engine.reg_read(ids[k]) for k in GPRS], rip=engine.reg_read(ids["rip"]),
                rflags=engine.reg_read(ids["rflags"]), memory_sha256=sha(engine.mem_read(base, n)))


def native_region(call, args, tick=None):
    """Only the prebound foreign call is inside the two ticks; a dry run reads no clock."""
    if tick is None:
        return call(*args), None
    begin = tick()
    status = call(*args)
    end = tick()
    if end <= begin:
        raise ValueError("nonpositive native-call interval")
    return status, end - begin


def pair(row, image, order, api, new, ids, peer_call, tick=None):
    tag = row["profile"] + "/" + row["shape"]
    case = SHAPES.index(row["shape"]) + 3 * ("criterion" == row["profile"])
    same(api["prepare"](case), 0, tag + " Remu prepare")
    try:
        e = new()
        e.mem_map(row["base"], len(image), 7)
        e.mem_write(row["base"], image)
        for reg, value in zip(GPRS, row["initial"]["gprs"], strict=True):
            e.reg_write(ids[reg], value)
        for reg in ("rip", "rflags"):
            e.reg_write(ids[reg], row["initial"][reg])
        # Prebind identical five-argument native call shapes. No Python
        # emu_start wrapper, CLI launch, hook, mapping, or memory read in a start.
        common = (row["begin"], row["until"], row["timeout"], row["count"])
        calls = {"remu": (api["start"], (None, *common)), "unicorn": (peer_call, (e._uch, *common))}
        observations, intervals = [], []
        for index, state in enumerate([row["initial"], *row["after"]]):
            if index:
                phase = {}
                for name in order:
                    call, args = calls[name]
                    rc, duration = native_region(call, args, tick)
                    same(rc, 0, f"{tag} pass {index} {name} native return")
                    if tick is not None:
                        phase[name] = duration
                if tick is not None:
                    intervals.append(phase)
            expected = dict(state, memory_sha256=row["mapped_sha256"])
            same(api["spent"](), index * row["count"], f"{tag} {index} charged instructions")
            remu = snapshot_remu(api, len(image))
            peer = snapshot_peer(e, ids, row, len(image))
            same(remu, expected, f"{tag} {index} remu state")
            same(peer, expected, f"{tag} {index} unicorn state")
            observations.append({"remu": remu, "unicorn": peer})
        entry = dict(workload=tag, order=list(order), starts_per_engine=2, states=observations)
        # Never hand intervals to a caller until all three snapshots passed.
        if tick is not None:
            entry["intervals"] = intervals
        return entry
    finally:
        api["release"]()


def trial_orders(n):
    if n < 2 or n % 2:
        raise ValueError("expected a positive, balanced pair count")
    return [("remu", "unicorn") if i % 2 == 0 else ("unicorn", "remu") for i in range(n)]


def clean_head():
    # Untracked project-local tool/session notes are not build inputs.
    build_inputs = ["Cargo.toml", "Cargo.lock", ".cargo", "rust-toolchain.toml", "remu64",
                    MANIFEST.parent.relative_to(ROOT).as_posix(),
                    EVIDENCE.relative_to(ROOT).as_posix()]
    if (subprocess.check_output(["git", "diff", "HEAD", "--name-only"], cwd=ROOT)
            or subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard",
                                        "--", *build_inputs], cwd=ROOT)):
        raise ValueError("timing requires clean tracked files and no extra build inputs")
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()


def qualify(dest, rehearse=False, *, measure=False):
    if sys.platform != "win32" or C.sizeof(C.c_void_p) != 8 or platform.machine().upper() not in ("AMD64", "X86_64"):
        raise ValueError("requires Windows x64")
    if measure and rehearse:
        raise ValueError("choose rehearsal or measurement")
    if measure:
        changed = [key for key, val in os.environ.items() if val and (
            key in {"RUSTC", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_WRAPPER",
                    "RUSTC_WORKSPACE_WRAPPER", "CARGO_BUILD_RUSTFLAGS", "CARGO_BUILD_TARGET"}
            or key.startswith(("CARGO_PROFILE_RELEASE_", "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_")))]
        if changed:
            raise ValueError(f"unexpected timing toolchain overrides: {sorted(changed)}")
        read_load = reader(ROOT)
        Window(read_load, time.sleep).take()  # refuse before building on a busy machine
        commit = clean_head()
        # A fresh target makes an old path dependency fingerprint or DLL
        # impossible to mistake for this commit. Do not remove user data.
        dest = dest.resolve()
        root = (ROOT / "target/verification").resolve()
        if root not in dest.parents:
            raise ValueError("timing build must be under target/verification")
        dest.mkdir(parents=True, exist_ok=False)
    ref, contract, images = reference(EVIDENCE / "shapes.jsonl")
    archive = json.loads(read_bounded(EVIDENCE / "peer.json"), object_pairs_hook=unique)
    compare(ref, contract, archive, CORE)
    dll, cmd = build_bridge(dest)
    bridge_hash = file_digest(dll)
    identity, new, ids, core = approved_backend(CORE)
    from unicorn.unicorn_py3.unicorn import uclib
    # Restrict bridge dependencies to its own build directory and System32.
    bridge = C.CDLL(str(dll), winmode=0x900)
    if loaded_path(bridge) != dll or loaded_path(uclib) != core:
        raise ValueError("loaded modules differ from checked files")
    api = bridge_api(bridge)
    # The wheel's validated native entry point, not a Python wrapper.
    native_start = uclib.uc_emu_start
    if tuple(native_start.argtypes) != ARGS or C.sizeof(native_start.restype) != 4:
        raise ValueError("wheel has a different native call ABI")
    rows = []
    for row in contract["workloads"]:
        for order in trial_orders(2):
            rows.append(pair(row, images[row["image_file"]], order, api, new, ids, native_start))
    campaign = []
    hot = next(r for r in contract["workloads"] if (r["profile"], r["shape"]) == ("criterion", "Hot"))
    if rehearse:
        for phase, n in (("warmup", 2), ("sample", 30)):
            for i, order in enumerate(trial_orders(n)):
                trial = pair(hot, images[hot["image_file"]], order, api, new, ids, native_start)
                campaign.append(dict(phase=phase, index=i, workload=trial["workload"], order=trial["order"],
                                     states_sha256=sha(json.dumps(trial["states"], sort_keys=True).encode())))
    if file_digest(dll) != bridge_hash or file_digest(core) != CORE:
        raise ValueError("a measured module changed during qualification")
    qualification = dict(schema="remu64.native-pair-qualification.v1", timed=False, speed_ratios={},
                host=platform.platform(), target="x86_64-pc-windows-msvc", engine=identity,
                reference_sha256=ref, bridge_sha256=bridge_hash, build=cmd,
                inputs_sha256={p.relative_to(ROOT).as_posix(): file_digest(p) for p in
                               (SOURCE, MANIFEST, MANIFEST.with_name("Cargo.lock"), Path(__file__).resolve(),
                                Path(__file__).with_name("paired_timing.py"), Path(__file__).with_name("windows_load.py"))},
                commit=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
                tracked_changes=bool(subprocess.check_output(["git", "diff", "HEAD", "--name-only"], cwd=ROOT)),
                rustc=subprocess.check_output(["rustc", "+stable", "-vV"], text=True).strip(),
                pairs=rows, unclocked_campaign=campaign)
    if not measure:
        return qualification
    audit_schedule(qualification, contract, False)
    if qualification["commit"] != commit or clean_head() != commit:
        raise ValueError("checkout changed during unclocked qualification")
    window = Window(read_load, time.sleep)
    expected = next(row["states"] for row in rows if row["workload"] == "criterion/Hot")
    def one(order, tick):
        return pair(hot, images[hot["image_file"]], order, api, new, ids, native_start, tick)
    began = datetime.now(timezone.utc).isoformat()
    samples = collect_hot(one, window, time.perf_counter_ns, expected)
    ended = datetime.now(timezone.utc).isoformat()
    if file_digest(dll) != bridge_hash or file_digest(core) != CORE or clean_head() != commit:
        raise ValueError("candidate or loaded module changed during measurement")
    return dict(schema="remu64.native-hot-timing.v1", timed=True, workload="criterion/Hot",
                instruction_count=hot["count"], qualification=qualification, unit="ns",
                clock="perf_counter_ns", clock_resolution_s=time.get_clock_info("perf_counter").resolution,
                logical_cpus=os.cpu_count(), processor=platform.processor(), begin_utc=began, end_utc=ended,
                samples=samples, load=window.observations,
                summary=summarize(samples, states_digest(expected)))



def audit_schedule(doc, contract, full_campaign):
    """Check every saved pair against the independent shape states; does not authenticate origin."""
    same(doc["schema"], "remu64.native-pair-qualification.v1", "pair schema")
    same((doc["timed"], doc["speed_ratios"]), (False, {}), "clock-off report")
    same(doc["engine"]["core_sha256"], CORE, "release peer identity")
    pairs = iter(doc["pairs"])
    hot_digest = None
    for row in contract["workloads"]:
        tag = row["profile"] + "/" + row["shape"]
        states = [dict(st, memory_sha256=row["mapped_sha256"]) for st in (row["initial"], *row["after"])]
        expected = [{"remu": state, "unicorn": state} for state in states]
        for order in trial_orders(2):
            item = next(pairs, None)
            same(item, dict(workload=tag, order=list(order), starts_per_engine=2, states=expected),
                 tag + " qualification pair")
        if tag == "criterion/Hot":
            hot_digest = sha(json.dumps(expected, sort_keys=True).encode())
    same(list(pairs), [], "extra pairs")
    planned = []
    if full_campaign:
        for phase, count in (("warmup", 2), ("sample", 30)):
            for i, order in enumerate(trial_orders(count)):
                planned.append(dict(phase=phase, index=i, workload="criterion/Hot", order=list(order),
                                    states_sha256=hot_digest))
    same(doc["unclocked_campaign"], planned, "balanced clock-off schedule")
    return dict(qualification_pairs=len(doc["pairs"]), campaign_pairs=len(planned),
                native_starts=4*(len(doc["pairs"])+len(planned)), timed=False)


def audit_hot(doc, ref, contract):
    """Recheck the saved observations; not authentication of their origin."""
    same((doc["schema"], doc["timed"], doc["workload"], doc["unit"], doc["clock"]),
         ("remu64.native-hot-timing.v1", True, "criterion/Hot", "ns", "perf_counter_ns"), "timing scope")
    hot = next(r for r in contract["workloads"] if (r["profile"], r["shape"]) == ("criterion", "Hot"))
    same(doc["instruction_count"], hot["count"], "Hot instruction count")
    qual = doc["qualification"]
    audit_schedule(qual, contract, False)
    same((qual["reference_sha256"], qual["tracked_changes"]), (ref, False), "qualification provenance")
    same(len(doc["load"]), 42, "ten admission and 32 trial readings")
    for sample in doc["load"]:
        if (not isinstance(sample, dict) or set(sample) != {"ns","total","idle","own","builders"}
                or any(type(sample[k]) is not int or sample[k] < 0 for k in ("ns","total","idle","own"))
                or sample["idle"] > sample["total"] or sample["builders"] != []):
            raise ValueError("invalid load observation")
    replay = Window(iter(doc["load"]).__next__, lambda _: None)
    try:
        replay.admit()
        for i in range(32):
            replay.checkpoint(final=i == 31)
    except Busy as exc:
        raise ValueError(f"saved campaign has unacceptable load: {exc}") from exc
    expected = next(row["states"] for row in qual["pairs"] if row["workload"] == "criterion/Hot")
    computed = summarize(doc["samples"], states_digest(expected))
    for i, trial in enumerate(doc["samples"][2:], start=2):
        elapsed = doc["load"][10+i]["ns"] - doc["load"][9+i]["ns"]
        if sum(sum(p.values()) for p in trial["intervals"]) > elapsed:
            raise ValueError("native intervals exceed the observed trial duration")
    same(doc["summary"], computed, "paired summaries")
    return computed


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--build-dir", type=Path, default=ROOT / "target/verification/paired-build")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--check-host", action="store_true", help="check the quiet window only; never load either engine")
    mode.add_argument("--measure-hot", action="store_true", help="time only the admitted criterion/Hot public native calls")
    mode.add_argument("--verify-hot", type=Path, help="recheck a saved timing report offline; never run its commands")
    mode.add_argument("--rehearse", action="store_true", help="also execute two warm-up and 30 balanced criterion/Hot pairs with the clock OFF")
    args = p.parse_args()
    try:
        if args.check_host:
            window = Window(reader(ROOT), time.sleep)
            window.admit()
            report = dict(status="quiet_at_check", timed=False, speed_ratios={}, load=window.observations)
        else:
            if args.verify_hot is not None:
                ref, contract, _ = reference(EVIDENCE / "shapes.jsonl")
                data = json.loads(read_bounded(args.verify_hot), object_pairs_hook=unique)
                report = dict(offline_replay=True, origin_authenticated=False,
                              verified_summary=audit_hot(data, ref, contract))
            elif args.measure_hot:
                report = qualify(args.build_dir, measure=True)
                ref, contract, _ = reference(EVIDENCE / "shapes.jsonl")
                audit_hot(report, ref, contract)
            else:
                report = qualify(args.build_dir, args.rehearse)
                _, contract, _ = reference(EVIDENCE / "shapes.jsonl")
                report["verified"] = audit_schedule(report, contract, args.rehearse)
        print(json.dumps(report, separators=(",", ":")))
        return 0
    except Busy as exc:
        print(json.dumps(dict(status="discarded" if exc.clocked_pairs else "not_measured",
                              clocked_pairs=exc.clocked_pairs, speed_ratios={}, reason=str(exc),
                              load=exc.observations)))
        return 75
    except (ValueError, TypeError, KeyError, OSError, subprocess.CalledProcessError, ImportError, RuntimeError) as exc:
        print(exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
