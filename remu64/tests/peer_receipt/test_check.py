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

    def test_scalar_profile_rejects_duplicate_keys_even_if_values_agree(self):
        valid = "peer_profile mode=Mode64 count_fuse=100000"
        self.assertEqual(check.profile(valid), {"mode": "Mode64", "count_fuse": "100000"})
        for extra in ("mode=Mode32", "mode=Mode64", "count_fuse=0", "count_fuse=100000"):
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, "duplicate scalar"):
                check.profile(valid.replace("peer_profile ", f"peer_profile {extra} ", 1))

    def test_archives_are_not_interchangeable(self):
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            check.pinned(check.HERE / "unicorn.jsonl.gz", check.INPUT_SHA)

    def test_no_missing_duplicate_or_relabelled_simd_rows(self):
        rows = self.rows()
        self.assertEqual(check.unmeasured("\n".join(rows)), list(check.SIMD))
        for invalid in (rows[:-1], rows + rows[:1], [r.replace("unmeasured", "measured") for r in rows]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                check.unmeasured("\n".join(invalid))

    @staticmethod
    def rows():
        fields = "id code lhs rhs mxcsr_in xmm0 xmm1 mxcsr_out rip".split()
        return ["backend=remu64 " + " ".join(f"{k}={v}" for k, v in zip(fields, row, strict=True))
                + " peer=unmeasured" for row in check.columns(check.HERE / "simd-state.tsv")]

    def test_each_input_and_result_field_is_required_and_checked(self):
        rows = self.rows()
        original = rows[0].split()
        for idx in range(2, 10):  # opcode through RIP
            key, value = original[idx].split("=")
            changed = f"{key}={int(value, 16) ^ 1:0{len(value)}x}"
            for replacement in ([changed], [], [changed, original[idx]]):
                tokens = original[:idx] + replacement + original[idx + 1:]
                with self.subTest(key=key, replacement=replacement), self.assertRaises(ValueError):
                    check.unmeasured("\n".join([" ".join(tokens), *rows[1:]]))


if __name__ == "__main__":
    unittest.main()
