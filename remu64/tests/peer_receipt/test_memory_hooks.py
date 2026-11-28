"""Offline regressions for raw callback equivalence; no Unicorn import required."""
import copy
import json
from pathlib import Path
import unittest

import memory_hooks as hooks

EVIDENCE = Path(__file__).resolve().parents[3] / "docs/evidence/unicorn-2.1.4-win64"


class HookComparison(unittest.TestCase):
    def setUp(self):
        self.refs = hooks.reference(EVIDENCE / "memory-hooks-remu.jsonl")
        self.peer = json.loads((EVIDENCE / "memory-hooks-peer.json").read_bytes(),
                               object_pairs_hook=hooks.unique)

    def result(self):
        return hooks.compare(self.peer, self.refs)["modes"]

    def test_supported_subset_is_not_full_equivalence(self):
        modes = self.result()
        self.assertEqual(modes["off"]["status"], "equivalent")
        for mode, counts in (("on", (96, 64)), ("on-off", (3, 2)), ("off-on", (93, 62))):
            row = modes[mode]
            self.assertEqual((row["required"], row["observed"]), counts)
            self.assertEqual(row["comparable_events"], counts[1])
            self.assertEqual((row["status"], row["different"], row["missing"]),
                             ("unavailable", [], ["read"]))

    def test_order_value_and_pause_state_each_matter(self):
        original = copy.deepcopy(self.peer)
        for damage, field in (("order", "events"), ("value", "events"),
                              ("flags", "pause"), ("memory", "pause"), ("count", "pause")):
            self.peer = copy.deepcopy(original)
            row = self.peer["rows"][2]
            if damage == "order":
                row["events"].reverse()
            elif damage == "value":
                row["events"][1][3] ^= 1
            elif damage == "memory":
                row["pause"]["pages"][-1] = row["before"]["pages"][-1]
            elif damage == "count":
                row["pause"]["events"] -= 1
            else:
                row["pause"]["rflags"] ^= 1
            result = self.result()["on-off"]
            self.assertEqual((result["status"], result["different"]), ("different", [field]))

    def test_missing_event_or_register_is_not_ignored(self):
        self.peer["rows"][1]["registration"]["read"] = 0
        self.assertEqual(self.result()["on"]["status"], "different")
        del self.peer["rows"][1]["registration"]["read"]
        with self.assertRaises(ValueError):
            self.result()

    def test_no_coercion_of_false_to_zero(self):
        self.peer["rows"][0]["after"]["events"] = False
        self.assertEqual(self.result()["off"]["different"], ["after"])
