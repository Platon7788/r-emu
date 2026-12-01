"""Data-only regression tests for the pinned, historical MSVC evidence bundle."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile


HERE = Path(__file__).resolve().parent


class FrozenEvidence(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "snapshot"
        self.root.mkdir()
        for name in ("verify.py", "compare.py", "arith.c", "native.c", "client.rs",
                     "receipt.json", "observations.zip"):
            shutil.copyfile(HERE / name, self.root / name)

    def verify(self, accepted):
        result = subprocess.run(
            [sys.executable, "-IB", str(self.root / "verify.py")],
            capture_output=True, text=True, check=False,
        )
        if accepted:
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("40 calls", result.stdout)
        else:
            self.assertNotEqual(result.returncode, 0, "accepted misidentified historical data")
            self.assertIn("ValueError: historical snapshot", result.stderr)

    def receipt(self, change):
        path = self.root / "receipt.json"
        value = json.loads(path.read_bytes())
        change(value)
        # Reordering and transport-level whitespace are intentionally insignificant.
        path.write_text(json.dumps(value, sort_keys=True), encoding="utf-8")

    def archive(self, change):
        path = self.root / "observations.zip"
        with zipfile.ZipFile(path) as old:
            data = {n: old.read(n) for n in old.namelist()}
        change(data)
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as out:
            for n in sorted(data, reverse=True):
                out.writestr(n, data[n])

    def test_repack_and_reformat_preserve_identity(self):
        self.receipt(lambda _: None)
        self.archive(lambda _: None)
        self.verify(True)

    def test_same_numbers_are_not_a_different_engine_revision(self):
        self.receipt(lambda r: r.update(engine="0"*40))
        self.verify(False)

    def change_both_reports(self, change):
        self.receipt(lambda r: change(r["report"]))
        def archive_change(data):
            obj = json.loads(data["final-comparison.json"])
            change(obj)
            data["final-comparison.json"] = json.dumps(obj).encode()
        self.archive(archive_change)

    def test_valid_record_cannot_be_promoted_to_a_release_or_timing(self):
        self.change_both_reports(lambda r: r.update(release=True, timing=True))
        self.verify(False)

    def test_consistent_peer_relabel_is_not_a_pinned_peer(self):
        self.change_both_reports(lambda r: r["unicorn"].update(core_sha256="0" * 64))
        self.verify(False)

    def test_duplicate_revision_is_ambiguous_even_if_last_value_is_original(self):
        path = self.root / "receipt.json"
        text = path.read_text(encoding="utf-8")
        path.write_text(text.replace("{", '{"engine": "wrong",', 1), encoding="utf-8")
        self.verify(False)

    def test_export_listing_is_part_of_the_observation(self):
        def change(data):
            name = "32-Od/exports.txt"
            data[name] = data[name].replace(b"arith_mix", b"other_mix")
            self.assertIn(b"other_mix", data[name])
        self.archive(change)
        self.verify(False)


if __name__ == "__main__":
    unittest.main()
