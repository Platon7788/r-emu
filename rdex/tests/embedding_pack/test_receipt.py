"""Negative controls for successful processes that did not run the required evidence."""
import unittest

from run import checked_cases, fixture_record, checked_returns, checked_downstream, checked_snapshot, checked_win32, isolated_package


class ReceiptTests(unittest.TestCase):
    def test_fork_reset_requires_both_orders_and_the_base_not_the_fork_point(self):
        from run import checked_fork_reset
        good = ["fork-reset fail_first=false first=6 base=1 reset_out=0x55aa sibling=3 parent=24",
                "fork-reset fail_first=true first=3 base=1 reset_out=0x55aa sibling=6 parent=24"]
        self.assertEqual(checked_fork_reset("\n".join(good)), good)
        for rows in ([], good[:1], good[::-1], good + good, [good[0].replace("base=1", "base=12"), good[1]]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                checked_fork_reset("\n".join(rows))

    def test_rep_trace_requires_both_observed_backings_and_the_retried_value(self):
        from run import checked_rep_trace
        tail = ": remaining=3/2/0; destination=[11, 0]/[11, 22]/[11, 22, 55, 44]; records=3"
        rows = ["rep-trace " + backing + tail for backing in ("owned", "cow")]
        self.assertEqual(checked_rep_trace("\n".join(rows)), rows)
        for bad in (rows[:1], rows[::-1], rows + [rows[-1]], [rows[0], rows[1].replace("55", "33")]):
            with self.assertRaises(ValueError):
                checked_rep_trace("\n".join(bad))

    def test_downstream_needs_the_exact_scalar_bits_and_compiler_score(self):
        good = "probe_double.bits=0x405ee80000000000\nvariadic_score=87 reference_score=87\n"
        checked_downstream(good)
        for bad in [good.replace("405ee8", "405ee9"), good.replace("reference_score=87", "reference_score=8")]:
            with self.assertRaises(ValueError):
                checked_downstream(bad)

    def test_workspace_example_is_not_a_separate_cargo_root(self):
        from pathlib import Path
        root = Path.cwd()
        with self.assertRaises(ValueError):
            isolated_package({"workspace_root": str(root), "workspace_members": ["rdex", "consumer"]},
                             root / "consumer", root / "rdex")

    def test_scalar_marker_does_not_count_as_a_variadic_fixture(self):
        with self.assertRaises(ValueError):
            fixture_record("compiled Win64 fixture: A.dll (cl)", "compiled varargs fixture: ")

    def test_snapshot_needs_returned_bytes_and_both_refusals(self):
        good = "image=abCdEFGHijklmnop\ncurrent=j restored=refused\ncross_edit=refused rva=3 len=2\n"
        checked_snapshot(good)
        for bad in [good.replace("CdE", "CDE"), good.replace("restored=refused", "restored=read"),
                    good.replace("rva=3", "rva=4"), good.splitlines()[0]]:
            with self.assertRaises(ValueError):
                checked_snapshot(bad)

    def test_win32_refuses_the_wrong_sign_even_with_correct_return_values(self):
        good = "Cdecl32: eax=56 callee_pop=0\nStdcall32: eax=146 callee_pop=12\nwrong Stdcall32: esp_delta=-12\nwrong Cdecl32: esp_delta=+12\n"
        checked_win32(good)
        for bad in [good.replace("-12", "+12"), good.replace("eax=146", "eax=56"), good.splitlines()[0]]:
            with self.assertRaises(ValueError):
                checked_win32(bad)

    def test_zero_tests_is_not_a_pass(self):
        with self.assertRaises(ValueError):
            checked_cases("test result: ok. 0 passed; 0 failed", ["needed"])

    def test_ignored_or_similarly_named_case_is_not_a_pass(self):
        with self.assertRaises(ValueError):
            checked_cases("test needed ... ignored\ntest needed_extra ... ok", ["needed"])

    def test_executed_case_matches_literally(self):
        self.assertEqual(checked_cases("test needed ... ok\n", ["needed"]), ["needed"])

    def test_compiler_skip_has_no_fixture(self):
        with self.assertRaises(ValueError):
            fixture_record("compiler unavailable: skipping compiled fixture")

    def test_fixture_path_can_include_spaces_and_parentheses(self):
        path, compiler = fixture_record("compiled Win64 fixture: C:/A (test)/probe.dll (cl (x64))\n")
        self.assertEqual((str(path).replace("\\", "/"), compiler), ("C:/A (test)/probe.dll", "cl (x64)"))

    def test_wrong_fifth_argument_result_is_rejected(self):
        with self.assertRaises(ValueError):
            checked_returns("probe_leaf=4294925000 returned=true\nprobe_sd5=123 returned=true\n"
                            "probe_sd5=344 returned=true\nprobe_leaf=42259 returned=true\n")


if __name__ == "__main__":
    unittest.main()
