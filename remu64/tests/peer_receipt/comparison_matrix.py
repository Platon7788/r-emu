"""Replay the fixed Windows x64 release-peer comparison set before scheduling any timing.
A match here proves a named functional observation, not an equivalent timed harness.
"""
from collections import Counter
import json
from pathlib import Path
import sys

import compiled_mix
import memory_hooks
import peer_shapes
import simd_peer
from peer_shapes import read_bounded, sha
from shapes import same, unique

EVIDENCE = Path(__file__).resolve().parents[3] / "docs/evidence/unicorn-2.1.4-win64"
# Digests of the published records with LF newlines. Acquisition and release
# approval are outside this offline replay. No evidence path is executed.
PINS = {
    "memory-hooks-peer.json": "99214d57a2e82d2d93f46a6546e65d1d8267ebfebac402d9217c34eb4f15a29d",
    "memory-hooks-remu.jsonl": "6c11057b5623e9e9ea157953cea7be8cfdf528efcdd1f3d340442f77a04bde2c",
    "mix-peer.json": "37fef59e1825dc00d5097208d65686bb2e60d3ab4bf610be99744e71a620609c",
    "mix-reference.json": "ea162aa6209d4ebe7711aec5413705f4dbe7dc6ab492eb699c68d7eae5b28343",
    "peer.json": "50f01db61ab4e776dbf3b259025c8b3386dcd9a1b50dc74e5a71c38888590bd8",
    "shapes.jsonl": "3a9a778f012886ae137ab70e07bda91fcc4cfa73a9a4938879edc0b0243c9585",
    "sse2-guest.json": "da05fdf8b8b8cb39f6d1fef67f1a79665a1c560c2c4a2eb8d3219a2ae3b76e74",
    "sse2-register.json": "8d58bbd940d7f1b0341f829db757dfbe05cb2304efc53740a837344298525f13",
}
DLL = "28fa7f8cd5fcd05a0942073351cdb72cb750046d630423a6f13dc900869329f7"


def replay(root):
    records = {}
    for name, pin in PINS.items():
        raw = read_bounded(root / name)
        same(sha(raw.replace(b"\r\n", b"\n")), pin, f"{name} published digest")
        if name.endswith(".json"):
            records[name] = json.loads(raw, object_pairs_hook=unique)

    rows = {}
    ref, contract, _ = peer_shapes.reference(root / "shapes.jsonl")
    shapes = peer_shapes.compare(ref, contract, records["peer.json"], memory_hooks.CORE)
    rows.update({n: "equivalent" for n in shapes["workloads"]})

    mix = records["mix-reference.json"]
    compiled_mix.validate(mix, DLL)
    compiled_mix.compare(mix, PINS["mix-reference.json"], records["mix-peer.json"], memory_hooks.CORE)
    rows.update({f"probe_mix/{a:08x},{b:08x}": "equivalent" for a, b in compiled_mix.CASES})

    for access in ("register", "guest"):
        doc = records[f"sse2-{access}.json"]
        same(doc["access"], access, "SSE2 access method")
        simd = simd_peer.compare(doc)
        rows.update({f"sse2/{access}/{n}": "equivalent" for n in simd["matched"]})
        rows.update({f"sse2/{access}/{n}": "different" for n in simd["differences"]})

    hooks = memory_hooks.compare(records["memory-hooks-peer.json"],
                                 memory_hooks.reference(root / "memory-hooks-remu.jsonl"))
    rows.update({f"memory/{n}": row["status"] for n, row in hooks["modes"].items()})
    return dict(peer="Unicorn 2.1.4 Windows x64", core_sha256=memory_hooks.CORE,
                contracts=rows, counts=dict(Counter(rows.values())), timed=False,
                speed_ratios={}, unpaired="No timing for unlisted profiles, including trace serialization and Windows modeling.")


if __name__ == "__main__":
    try:
        print(json.dumps(replay(EVIDENCE), indent=2))
    except (OSError, ValueError, TypeError, KeyError, IndexError) as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(2)
