"""Offline state comparator for the six fixed arithmetic shapes. Never loads a native library."""
import argparse
import hashlib
import json
import re
from pathlib import Path

from shapes import GPRS, same, unique, verify

SCHEMA = "remu64.unicorn-shapes.v1"
VERSION = "2.1.4"
# uc_version in the pinned release encodes major/minor/patch/release byte.
CORE_VERSION = 0x020104ff


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_bounded(path):
    # These are compact JSON documents, not binary snapshots.
    with path.open("rb") as stream:
        data = stream.read(262145)
    if len(data) > 262144:
        raise ValueError(f"oversized state receipt: {path.name}")
    return data


def reference(path):
    data = read_bounded(path)
    rows = [json.loads(line, object_pairs_hook=unique) for line in data.decode("utf-8-sig").splitlines()]
    contract, images = verify(rows)
    return sha(data), contract, images


def digest(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ValueError("expected a trusted lowercase SHA-256")
    return value


def collector_digest():
    return sha(Path(__file__).with_name("collect_unicorn_shapes.py").read_bytes())


def keys(obj, expected, label):
    if not isinstance(obj, dict) or set(obj) != set(expected):
        raise ValueError(f"missing or unexpected {label} fields")


def compare(ref_hash, contract, peer, core_sha256):
    """Compare a trusted acquisition record, not an authenticity signature or a speed measurement."""
    keys(peer, ("schema", "engine", "collector_sha256", "reference_sha256", "gpr_order", "workloads"), "peer receipt")
    same(peer["schema"], SCHEMA, "peer schema")
    same(peer["engine"], dict(name="Unicorn", binding=VERSION, native_version=CORE_VERSION,
                              core_sha256=digest(core_sha256), arch="x86-64"), "peer identity")
    same(peer["reference_sha256"], ref_hash, "reference file identity")
    same(peer["collector_sha256"], collector_digest(), "collector identity")
    same(peer["gpr_order"], GPRS, "register order")
    expected = {(row["profile"], row["shape"]): row for row in contract["workloads"]}
    if not isinstance(peer["workloads"], list) or len(peer["workloads"]) != len(expected):
        raise ValueError("expected all six peer workloads")
    matched = []
    for obs in peer["workloads"]:
        keys(obs, ("profile", "shape", "page_size", "initial", "passes"), "workload")
        key = obs["profile"], obs["shape"]
        if key not in expected:
            raise ValueError(f"unknown or duplicate peer workload {key}")
        row = expected.pop(key)
        tag = "/".join(key)
        same(obs["page_size"], row["page_size"], f"{tag} page size")
        regions = [[row["base"], row["base"] + row["pages"] * row["page_size"] - 1, 7]]
        def check_state(obs_state, state, phase):
            where = f"{tag} {phase}"
            keys(obs_state, ("rip", "gprs", "rflags", "regions", "memory_sha256"), where)
            for field in ("rip", "gprs", "rflags"):
                same(obs_state[field], state[field], f"{where} {field}")
            same(obs_state["regions"], regions, f"{where} mapped regions/rights")
            same(obs_state["memory_sha256"], row["mapped_sha256"], f"{where} memory including padding")
        check_state(obs["initial"], row["initial"], "initial")
        if not isinstance(obs["passes"], list) or len(obs["passes"]) != 2:
            raise ValueError(f"{tag}: two consecutive starts required")
        for n, (step, state) in enumerate(zip(obs["passes"], row["after"]), 1):
            keys(step, ("start", "outcome", "after"), f"{tag} pass {n}")
            same(step["outcome"], "completed", f"{tag} pass {n} completion")
            same(step["start"], {k: row[k] for k in ("begin","until","timeout","count")}, f"{tag} pass {n} start")
            check_state(step["after"], state, f"pass {n}")
        matched.append(tag)
    return dict(accepted=True, mode="functional-only", reference_sha256=ref_hash,
                core_sha256=core_sha256, workloads=sorted(matched), matched_starts=2*len(matched),
                timing_eligible=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("peer", type=Path)
    parser.add_argument("--core-sha256", required=True, help="approved core digest, obtained outside the receipt")
    args = parser.parse_args()
    try:
        ref, contract, _ = reference(args.reference)
        data = read_bounded(args.peer)
        result = compare(ref, contract, json.loads(data, object_pairs_hook=unique), args.core_sha256)
        result["peer_receipt_sha256"] = sha(data)
    except (OSError, ValueError, TypeError, KeyError, RuntimeError) as error:
        print(json.dumps(dict(accepted=False, error=str(error), timing_eligible=False)))
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
