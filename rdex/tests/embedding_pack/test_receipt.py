"""Negative controls for successful processes that did not run the required evidence."""
import unittest

from run import checked_cases, fixture_record, checked_returns


class ReceiptTests(unittest.TestCase):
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
