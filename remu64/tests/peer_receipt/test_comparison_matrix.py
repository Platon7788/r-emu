"""The pre-timing inventory must neither hide bad rows nor bless a changed capture."""
import shutil
import tempfile
import unittest
from pathlib import Path

from comparison_matrix import EVIDENCE, PINS, replay


class Matrix(unittest.TestCase):
    def test_all_named_profiles_have_separate_outcomes(self):
        result = replay(EVIDENCE)
        self.assertEqual(result["counts"], dict(equivalent=14, different=14, unavailable=3))
        self.assertEqual(len(result["contracts"]), 31)
        self.assertFalse(result["speed_ratios"])

    def test_changed_or_absent_capture_fails_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name in PINS:
                shutil.copyfile(EVIDENCE / name, root / name)
            changed = root / "memory-hooks-peer.json"
            changed.write_bytes(changed.read_bytes() + b" ")
            with self.assertRaisesRegex(ValueError, "memory-hooks-peer.json"):
                replay(root)
            changed.unlink()
            with self.assertRaises(OSError):
                replay(root)
