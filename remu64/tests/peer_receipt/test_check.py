"""Negative controls for the offline peer receipt. No bench or peer runtime."""
import tempfile
import unittest
from pathlib import Path

import check


class ReceiptTests(unittest.TestCase):
    def test_overwritten_initial_register_is_still_part_of_the_fixture(self):
        source = check.TABLE.read_text().splitlines()
        for index, line in enumerate(source):
            if line.startswith("scalar_imul\t"):
                cells = line.split("\t")
                self.assertTrue(cells[3].startswith("0,"))
                cells[3] = "1" + cells[3][1:]  # MOV overwrites RAX before any read
                source[index] = "\t".join(cells)
                break
        with tempfile.TemporaryDirectory() as tmp:
            changed = Path(tmp) / "state.tsv"
            changed.write_text("\n".join(source))
            with self.assertRaisesRegex(ValueError, "scalar_imul: initial_gprs"):
                check.scalar_evidence(table=changed)

    def test_archives_are_not_interchangeable(self):
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            check.pinned(check.HERE / "unicorn.jsonl.gz", check.INPUT_SHA)

    def test_no_missing_duplicate_or_relabelled_simd_rows(self):
        rows = [f"backend=remu64 id={i} peer=unmeasured" for i in check.SIMD]
        for invalid in (rows[:-1], rows + rows[:1], [r.replace("unmeasured", "measured") for r in rows]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                check.unmeasured("\n".join(invalid))


if __name__ == "__main__":
    unittest.main()
