"""Regression coverage for the functional-only SSE2 peer report (no native backend needed)."""
import copy
import json
from pathlib import Path
import unittest

import simd_peer as peer

EVIDENCE = Path(__file__).resolve().parents[3] / "docs/evidence/unicorn-2.1.4-win64"


def receipt(method):
    return json.loads((EVIDENCE / f"sse2-{method}.json").read_bytes(), object_pairs_hook=peer.unique)


class Replay(unittest.TestCase):
    def test_recorded_mismatches_are_not_full_state_agreement(self):
        for method in ("register", "guest"):
            result = peer.compare(receipt(method))
            self.assertEqual(result["matched"], ["exact_tiny"])
            self.assertFalse(result["timing_eligible"])
            differences = result["differences"]
            self.assertEqual(len(differences), 7)
            for name, diff in differences.items():
                fields = {"mxcsr"}
                if name in {"flush_exact", "flush_tiny_before_round"}:
                    fields.add("ymm0")
                if method == "guest":
                    fields.add("stored_mxcsr")
                    self.assertEqual(diff["mxcsr"], diff["stored_mxcsr"])
                self.assertEqual(set(diff), fields, name)

    def test_additional_wrong_simd_bit_is_attributed_to_the_right_row(self):
        doc = receipt("guest")
        row = next(row for row in doc["rows"] if row["id"] == "exact_tiny")
        word = int(row["after"]["ymm0"], 16) ^ 1
        row["after"]["ymm0"] = f"{word:064x}"
        result = peer.compare(doc)
        self.assertFalse(result["matched"])
        self.assertEqual(set(result["differences"]["exact_tiny"]), {"ymm0"})

    def test_reject_wrong_input_incomplete_reordered_or_ambiguous_evidence(self):
        doc = receipt("register")
        for field in ("before", "id", "code", "after"):
            malformed = copy.deepcopy(doc)
            del malformed["rows"][0][field]
            with self.assertRaises(ValueError):
                peer.compare(malformed)
        for rows in (doc["rows"][1:], doc["rows"][::-1], doc["rows"] + doc["rows"][-1:]):
            with self.assertRaises(ValueError):
                peer.compare(dict(doc, rows=rows))
        with self.assertRaises(ValueError):
            json.loads('{"a":0,"a":1}', object_pairs_hook=peer.unique)
