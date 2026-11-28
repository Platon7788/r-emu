"""Verify the current consumer against archived *data*, without loading Unicorn.

Exit 0 means a complete functional audit, not permission to benchmark. A
caller deciding whether to time a row must use --require-timing-row ID.
"""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TABLE = HERE.parent / "fixtures" / "unicorn-2.1.4-state.tsv"
FLAGS = TABLE.with_name("unicorn-2.1.4-preserved-flags.tsv")
INPUT_SHA = "43224646e0e597ae6df14bac5a5eec34f7449b369241bdd5419fce445d7746c9"
OUTPUT_SHA = "85b46a6a9daa60b06b3d8fc3c37420780bc154474e3ab4b3d991c81c55daed5d"
PEER = "Unicorn_2.1.4_quarantined_debugCRT"
SIMD = ("third_nearest", "third_up", "exact_tiny", "flush_exact",
        "round_up_to_normal", "flush_tiny_before_round", "same_normal_not_tiny",
        "invalid_zero_times_inf")
CARGO = ["cargo", "+stable", "test", "--offline", "--locked", "--jobs", "1",
         "--manifest-path", "examples/remu64-downstream/Cargo.toml", "--test",
         "peer_state", "--", "--show-output", "--test-threads=1"]


def pinned(path, digest):
    data = gzip.decompress(path.read_bytes())
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"{path.name}: SHA-256 mismatch")
    return data


def columns(path):
    return [line.split("\t") for line in path.read_text(encoding="utf-8").splitlines()
            if line and not line.startswith("#")]


def page(patches, size):
    result = bytearray(size)
    if patches != "-":
        for patch in patches.split(","):
            offset, value = patch.split(":")
            start, data = int(offset, 16), bytes.fromhex(value)
            if not 0 <= start <= size - len(data):
                raise ValueError("page patch out of bounds")
            result[start:start + len(data)] = data
    return result.hex()


def scalar_evidence(table=TABLE):
    fixtures = json.loads(pinned(HERE / "fixtures.json.gz", INPUT_SHA))
    outputs = [json.loads(line) for line in
               pinned(HERE / "unicorn.jsonl.gz", OUTPUT_SHA).splitlines()]
    flags, cases = columns(FLAGS), columns(table)
    if not len(fixtures["rows"]) == len(outputs) == len(flags) == len(cases) == 4:
        raise ValueError("expected four measured scalar rows in each source")
    result = []
    for f, o, (flag_id, raw), row in zip(fixtures["rows"], outputs, flags, cases):
        (name, code, initial_flags, initial_regs, data, end, mask,
         expected_flags, expected_regs, final_data) = row

        def equal(field, left, right):
            if left != right:
                raise ValueError(f"{name}: {field} differs from pinned evidence")

        regs = fixtures["compared_registers"]
        size = fixtures["page_size"]
        equal("identity", (name, flag_id, o["id"]), (f["id"],) * 3)
        equal("provenance", (o["fixture_sha256"], o["backend"]), (INPUT_SHA, PEER))
        equal("code", code, f["code_hex"])
        equal("initial_gprs", [int(v, 16) for v in initial_regs.split(",")],
              [f["initial_registers"][k] for k in regs])
        equal("initial_flags", int(initial_flags, 16), f["initial_rflags"])
        equal("initial_data", page(data, size), f["initial_data_hex"])
        equal("end/termination", (int(end, 16), True, 0),
              (o["RIP"], o["normal_completion"], o["return_code"]))
        equal("flags_mask", int(mask, 16), f["defined_flags_mask"])
        equal("expected_flags", int(expected_flags, 16), o["rflags"] & int(mask, 16))
        equal("raw_flags", int(raw, 16), o["rflags"])
        equal("final_gprs", [int(v, 16) for v in expected_regs.split(",")],
              [o["registers"][k] for k in regs])
        equal("final_data", page(final_data, size), o["data_hex"])
        equal("final_code", bytes.fromhex(code).ljust(size, b"\0").hex(), o["code_hex"])
        result.append(name)
    return result


def unmeasured(stdout):
    # These are Remu64 observations checked against native SSE2, not peer data.
    keys = "id code lhs rhs mxcsr_in xmm0 xmm1 mxcsr_out rip".split()
    reference = columns(HERE / "simd-state.tsv")
    if [r[0] for r in reference] != list(SIMD):
        raise ValueError("missing, duplicate or reordered SIMD reference rows")
    expected = {r[0]: dict(zip(keys, r, strict=True), backend="remu64", peer="unmeasured")
                for r in reference}
    rows = []
    for line in stdout.splitlines():
        if line.startswith("backend=remu64 "):
            tokens = line.split()
            fields = dict(token.split("=", 1) for token in tokens)
            name = fields.get("id")
            if len(fields) != len(tokens) or name not in expected or fields.keys() != expected[name].keys():
                raise ValueError(f"{name}: invalid SIMD observation fields")
            for key, value in expected[name].items():
                if fields[key] != value:
                    raise ValueError(f"{name}: SIMD {key} differs from reference")
            rows.append(name)
    if sorted(rows) != sorted(SIMD):
        raise ValueError("missing, unknown or duplicate SIMD observations")
    return rows


def profile(stdout):
    rows = [line for line in stdout.splitlines() if line.startswith("peer_profile ")]
    if len(rows) != 1:
        raise ValueError("expected exactly one scalar run profile")
    tokens = rows[0].split()[1:]
    fields = dict(token.split("=", 1) for token in tokens)
    if len(fields) != len(tokens):
        raise ValueError("duplicate scalar run profile field")
    return fields


def audit():
    scalar = scalar_evidence()
    run = subprocess.run(CARGO, cwd=ROOT, capture_output=True, text=True)
    if run.returncode:
        print(run.stdout + run.stderr, file=sys.stderr)
        raise ValueError(f"consumer exited {run.returncode}")
    passed = re.findall(r"^test (\S+) \.\.\. ok$", run.stdout, re.MULTILINE)
    for case in ["current_engine_matches_frozen_unicorn_states",
                 "fp_state_rows::remu64_simd_state_frontier"]:
        if passed.count(case) != 1:
            raise ValueError(f"missing or duplicate consumer test: {case}")
    setup = profile(run.stdout)
    fixtures = json.loads(pinned(HERE / "fixtures.json.gz", INPUT_SHA))
    expected = {k: str(fixtures[k]) for k in
                ("code_base", "data_base", "page_size", "code_permissions",
                 "data_permissions", "api_timeout", "count_fuse")}
    expected["mode"] = f"Mode{fixtures['mode']}"
    if setup != expected:
        raise ValueError(f"scalar run profile differs: {setup}, expected {expected}")
    simd = unmeasured(run.stdout)
    rows = [{"id": i, "peer_state": "matched", "timing_eligible": False,
             "reason": "functional-only debug CRT peer"} for i in scalar]
    rows.extend({"id": i, "peer_state": "unmeasured", "timing_eligible": False,
                 "reason": "no measured Unicorn XMM/MXCSR"} for i in simd)
    return {"schema": "remu64.peer-state.v1", "audit_ok": True, "peer": PEER,
            "fixture_sha256": INPUT_SHA, "stdout_sha256": OUTPUT_SHA, "rows": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--require-timing-row", metavar="ID")
    required = parser.parse_args().require_timing_row
    try:
        result = audit()
    except (OSError, EOFError, ValueError, KeyError) as e:
        print(json.dumps({"audit_ok": False, "error": str(e)}))
        return 1
    if required is not None:
        allowed = any(r["id"] == required and r["timing_eligible"] for r in result["rows"])
        result.update(requested_row=required, timing_allowed=allowed)
        if not allowed:
            print(json.dumps(result))
            return 2
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
