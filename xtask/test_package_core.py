"""Exercise the checked-in builder, not a previously produced archive."""
import hashlib
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import unittest
import zipfile

import package_core as kit


class OfflineKit(unittest.TestCase):
    def test_commit_identifies_the_builder_that_ran(self):
        scratch = kit.ROOT / "target/verification/kit-tests"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as tmp:
            repo = Path(tmp)
            source = repo / "xtask/package_core.py"
            source.parent.mkdir()
            pristine = Path(kit.__file__).read_bytes()
            source.write_bytes(pristine)

            def git(*args):
                return subprocess.check_output(["git", *args], cwd=repo)

            git("init", "--quiet")
            git("add", "xtask/package_core.py")
            git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                "-c", "commit.gpgsign=false", "-c", "core.hooksPath=unused-hooks",
                "commit", "-qm", "builder fixture")
            head = git("rev-parse", "HEAD").decode().strip()

            def probe(file):
                return subprocess.run([sys.executable, "-B", "-c",
                    "import runpy,sys; print(runpy.run_path(sys.argv[1])['clean_revision']())",
                    str(file)], cwd=repo, capture_output=True, text=True)

            self.assertEqual(probe(source).stdout.strip(), head)
            copy = repo / "copy.py"
            copy.write_bytes(pristine)
            self.assertEqual(probe(copy).stdout.strip(), head)
            changed = pristine.replace(b"This is a source kit", b"Changed kit description")
            self.assertNotEqual(pristine, changed)
            for file in (copy, source):
                with self.subTest(file=file.name):
                    file.write_bytes(changed)
                    result = probe(file)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("running kit builder differs", result.stderr)
            # An alternate clean copy must not hide a staged canonical change.
            git("add", "xtask/package_core.py")
            copy.write_bytes(pristine)
            result = probe(copy)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("commit changes", result.stderr)

    def test_invalid_vendor_rebase_writes_no_partial_configs(self):
        scratch = kit.ROOT / "target/verification/kit-tests"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as tmp:
            engine, host = (Path(tmp) / n for n in ("engine-kit", "host"))
            engine.mkdir()
            host.mkdir()
            bad = (b'[source.crates-io]\nreplace-with = "kit"\n'
                   b'[source.kit]\ndirectory = "/different/vendor"\n')
            with self.assertRaisesRegex(ValueError, "relocatable"):
                kit.install_vendor_configs(engine, host, bad)
            for root in (engine, host):
                self.assertFalse((root / ".cargo").exists())

    def test_contract_manifest_is_not_silently_weakened(self):
        scratch = kit.ROOT / "target/verification/kit-tests"
        scratch.mkdir(parents=True, exist_ok=True)
        source = kit.ROOT / kit.CLIENT
        row = {"name": "call_budget", "path": "../../remu64/tests/call_budget_test.rs"}
        with tempfile.TemporaryDirectory(dir=scratch) as tmp:
            packaged = Path(tmp)
            (packaged / "tests").mkdir()
            dst = packaged / "tests/call_budget_test.rs"
            dst.write_bytes((source / row["path"]).read_bytes())
            self.assertEqual(kit.public_contracts({"test": [row]}, source, packaged),
                             {"call_budget": "../engine-kit/remu64/tests/call_budget_test.rs"})
            for cases in ([], [row, row], [dict(row, harness=False)],
                          [dict(row, path="../../remu64/src/lib.rs")]):
                with self.assertRaises(ValueError):
                    kit.public_contracts({"test": cases}, source, packaged)
            dst.write_bytes(b"not the declared test")
            with self.assertRaisesRegex(ValueError, "does not match packaged source"):
                kit.public_contracts({"test": [row]}, source, packaged)

    def test_rebuild_and_relocate(self):
        scratch = kit.ROOT / "target" / "verification" / "kit-tests"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch, prefix="kit-test-") as tmp:
            work = Path(tmp)
            first, second = work / "a.zip", work / "b.zip"
            kit.make_kit(first)
            kit.make_kit(second)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            with self.assertRaises(FileExistsError):
                kit.make_kit(first)
            relocated = work / "different location"
            with zipfile.ZipFile(first) as archive:
                self.assertIsNone(archive.testzip())
                archive.extractall(relocated)
            status = json.loads((relocated / "STATUS.json").read_bytes())
            self.assertEqual(status["commit"], kit.clean_revision())
            self.assertFalse(status["release_accepted"])
            self.assertIn(kit.RUN, (relocated / "README.md").read_text(encoding="utf-8"))
            self.assertIn(kit.RUN + " --example memory_hooks",
                          (relocated / "README.md").read_text(encoding="utf-8"))
            home, target = work / "empty-home", work / "build"
            home.mkdir()
            env = dict(os.environ, CARGO_HOME=str(home), CARGO_TARGET_DIR=str(target),
                       CARGO_BUILD_BUILD_DIR=str(target), CARGO_NET_OFFLINE="true",
                       CARGO_INCREMENTAL="0", CARGO_PROFILE_DEV_DEBUG="0")
            client = relocated / "host"
            args = ["cargo", "+stable"]
            meta = json.loads(subprocess.check_output(
                args + ["metadata", "--format-version=1", "--locked", "--offline"],
                cwd=client, env=env))
            # Built-in commands still accept the documented external caller flag.
            # Compare full resolved package identities, not just the engine version.
            explicit = json.loads(subprocess.check_output(
                args + ["--config", str(relocated / "engine-kit/.cargo/config.toml"),
                        "metadata", "--manifest-path", str(client / "Cargo.toml"),
                        "--format-version=1", "--locked", "--offline"], cwd=work, env=env))
            self.assertCountEqual([p["id"] for p in meta["packages"]],
                                  [p["id"] for p in explicit["packages"]])
            # Unlike a built-in Cargo command, Clippy starts another Cargo
            # process. It too must find the vendor without a global config.
            subprocess.run(args + ["clippy", "--locked", "--offline", "--bin",
                                   "remu64-downstream-smoke", "--", "-D", "warnings"],
                           cwd=client, env=env, check=True)
            for pkg in meta["packages"]:
                self.assertTrue(Path(pkg["manifest_path"]).resolve().is_relative_to(relocated),
                                pkg["manifest_path"])
            stdout = subprocess.check_output(args + ["run", "--locked", "--offline"],
                                             cwd=client, env=env, text=True)
            self.assertEqual(stdout.splitlines(), [
                "completed eax=42", "declined rip=0x1003 mxcsr=0x1f00 prior_eax=41",
                "unmapped fetch at 0x2000",
            ])
            hooks = subprocess.check_output(
                args + ["run", "--locked", "--offline", "--example", "memory_hooks"],
                cwd=client, env=env, text=True)
            rows = [json.loads(line) for line in hooks.splitlines()]
            counts = {"off": 0, "on": 96, "on-off": 3, "off-on": 93}
            self.assertCountEqual(
                [(row["backing"], row["observer"], len(row["events"])) for row in rows],
                [(backing, observer, count) for backing in ("owned", "cow")
                 for observer, count in counts.items()])
            paused = subprocess.check_output(
                args + ["run", "--locked", "--offline", "--example", "memory_hooks",
                        "--", "--pause-state"], cwd=client, env=env, text=True)
            recorded = kit.ROOT / "docs/evidence/unicorn-2.1.4-win64/memory-hooks-remu.jsonl"
            self.assertEqual([json.loads(s) for s in paused.splitlines()],
                             [json.loads(s) for s in recorded.read_bytes().splitlines()])
            self.assertTrue(all("pause_state" not in row for row in rows))
            self.assertIn(kit.RUN + " --example cumulative_budget",
                          (relocated / "README.md").read_text(encoding="utf-8"))
            budgets = subprocess.check_output(
                args + ["run", "--locked", "--offline", "--example", "cumulative_budget"],
                cwd=client, env=env, text=True)
            self.assertEqual(budgets.splitlines(), [
                f"{mode}: slice -> budget(2/2) -> until; eax=42 retired=3"
                for mode in ("Mode32", "Mode64")])
            # The fixed performance adapter belongs to the benchmark checkout, not the kit.
            client_package, = (p for p in meta["packages"] if p["name"] == "remu64-downstream-smoke")
            self.assertNotIn("paired_shapes", [t["name"] for t in client_package["targets"]])
            expected_tests = {t["name"] for t in tomllib.loads(
                (kit.ROOT / kit.CLIENT / "Cargo.toml").read_text(encoding="utf-8"))["test"]}
            self.assertTrue(expected_tests)
            self.assertEqual(expected_tests, {t["name"] for t in client_package["targets"]
                                               if "test" in t["kind"]})
            self.assertCountEqual(status["public_test_targets"], expected_tests)
            self.assertIn(status["public_test_command"], (relocated / "README.md").read_text("utf-8"))
            contracts = subprocess.check_output(
                args + ["test", "--locked", "--offline", "--tests", "--", "--test-threads=1"],
                cwd=client, env=env, text=True)
            summaries = re.findall(
                r"^test result: ok\. (\d+) passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;",
                contracts, re.MULTILINE)
            self.assertEqual(sum(int(n) > 0 for n in summaries), len(expected_tests))
            self.assertEqual(hashlib.sha256((client / "Cargo.lock").read_bytes()).hexdigest(),
                             status["consumer_lock_sha256"])
            self.assertFalse((home / "registry/cache").exists())
            self.assertFalse((home / "registry/src").exists())


if __name__ == "__main__":
    unittest.main()
