"""Data-only receipt tests. No emulator, native assembly or Unicorn required."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from compare import DEFAULT_SEED, input_lines, qualify

HERE = Path(__file__).resolve().parent
OLD = HERE / "rows.txt.gz"
NEW = HERE / "seed-12345.rows.gz"


class Contract(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "case.rows"

    def put(self, lines):
        self.path.write_text("\n".join(lines)+"\n",encoding="ascii")
        return self.path

    def test_distinct_seeds_have_independent_witnesses_and_scope(self):
        _, old = qualify(OLD)
        _, new = qualify(NEW,12345,["DF"])
        self.assertNotEqual(old["input_sha256"],new["input_sha256"])
        self.assertEqual(new["selector_counts"]["bextr"]["unclamped"],7)
        self.assertNotIn("DF",old["native_fields"])
        self.assertFalse(new["full_strict_evidence"])
        for args in [(OLD,12345,()),(NEW,DEFAULT_SEED,()),(NEW,999,()),
                     (OLD,DEFAULT_SEED,["DF"]),(NEW,12345,["scratch"])]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                qualify(*args)

    def test_every_selector_class_is_required(self):
        lines = input_lines(NEW)
        removed = 0
        for i,line in enumerate(lines):
            if not line.startswith("BMI32 1 "):
                continue
            row = line.split()
            control = int(row[4],16)
            start, length = control & 255, (control >> 8) & 255
            if length and start + length <= 32:
                row[4] = row[-3] = "00000000"
                lines[i] = " ".join(row)
                removed += 1
        self.assertEqual(removed,7)
        with self.assertRaisesRegex(ValueError,"unclamped"):
            qualify(self.put(lines),12345)

    def test_shape_alone_and_self_declared_seed_are_insufficient(self):
        lines = input_lines(NEW)
        idx = next(i for i,s in enumerate(lines) if s.startswith("BMI32 0 0 "))
        words=lines[idx].split()
        words[3]=f"{int(words[3],16)^1:08x}"
        lines[idx]=" ".join(words)
        with self.assertRaisesRegex(ValueError,"operand stream"):
            qualify(self.put(lines),12345)

    def test_missing_duplicate_unrecognized_and_truncated_records(self):
        base=input_lines(NEW)
        header=next(i for i,s in enumerate(base) if s.startswith("BMI32FORM 0 "))
        bad_header=base.copy()
        bad_header[header]=bad_header[header].replace("andn","other")
        for bad in [base[:-1],base+[base[-1]],base+[base[0]],base[:-1]+[base[-1].rsplit(" ",1)[0]],bad_header]:
            with self.assertRaises(ValueError):
                qualify(self.put(bad),12345)

    def test_vector_capture_is_seeded_and_complete(self):
        source=HERE/"vectors-12345.rows.gz"
        _,contract=qualify(source,12345,["8 XMMs","MXCSR","DF"])
        self.assertFalse(contract["full_strict_evidence"])
        with self.assertRaisesRegex(ValueError,"scratch"):
            qualify(source,12345,["scratch"])
        for old,seed in [(OLD,DEFAULT_SEED),(NEW,12345)]:
            with self.assertRaisesRegex(ValueError,"no native observation"):
                qualify(old,seed,["8 XMMs","MXCSR"])
        lines=input_lines(source)
        idx=next(i for i,l in enumerate(lines) if l.startswith("BMI32V 0 0 "))
        with self.assertRaisesRegex(ValueError,"missing vector draw"):
            qualify(self.put(lines[:idx]+lines[idx+1:]),12345)
        with self.assertRaisesRegex(ValueError,"duplicate"):
            qualify(self.put(lines+[lines[idx]]),12345)
        for field,reason in [(4,"MXCSR mismatch"),(6,"independent draw schedule"),
                             (14,"native XMM0"),(29,"guest XMM7")]:
            with self.subTest(field=field):
                bad=lines.copy()
                words=bad[idx].split()
                words[field]=f"{int(words[field],16)^1:x}"
                bad[idx]=" ".join(words)
                with self.assertRaisesRegex(ValueError,reason):
                    qualify(self.put(bad),12345)

    def test_output_mutation_is_not_hidden_by_an_input_hash(self):
        lines=input_lines(NEW)
        i=next(i for i,s in enumerate(lines) if s.startswith("BMI32 0 0 "))
        words=lines[i].split()
        words[-4]=f"{int(words[-4],16)^1:08x}"
        lines[i]=" ".join(words)
        _,altered=qualify(self.put(lines),12345)
        _,pristine=qualify(NEW,12345)
        self.assertEqual(altered["input_sha256"],pristine["input_sha256"])
        self.assertNotEqual(altered["rows_sha256"],pristine["rows_sha256"])

    def test_cli_invalid_is_not_a_peer_difference_or_stale_success(self):
        result=Path(self.tmp.name)/"result.json"
        args=[sys.executable,"-B",str(HERE/"compare.py"),str(NEW),str(result),"--contract-only"]
        good=subprocess.run(args+["--seed","12345"],capture_output=True)
        self.assertEqual(good.returncode,0,good.stderr)
        bad=subprocess.run(args,capture_output=True)
        self.assertEqual(bad.returncode,2,bad.stderr)
        refused=json.loads(result.read_text())
        self.assertEqual(refused["status"],"unqualified")
        self.assertNotIn("input_sha256",refused)


if __name__ == "__main__":
    unittest.main()
