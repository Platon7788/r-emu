"""Offline checks for the Cargo commands emitted by the embedding pack."""
import json
import os
from pathlib import Path, PureWindowsPath
from subprocess import CompletedProcess
import tempfile
import unittest
from unittest.mock import patch

import pair
import run


class FirstBuild(Exception):
    """Stop after capturing the first actual producer build request."""


def capture(root, base, artifact_outside=False):
    """Only the cmd routing is under test, not source pins or consumer metadata."""
    marker = root / "rdex/tests/probe_fixture/probe_fns.c"
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.touch()
    seen = {}

    def command(argv, **kw):
        if argv[:3] == ["cargo", "+stable", "build"]:
            seen.update(argv=argv, env=kw["env"].copy())
            if artifact_outside:
                rows = [{"reason": "compiler-artifact", "filenames": [str(base / "other.rlib")]},
                        {"reason": "build-finished", "success": True}]
                return CompletedProcess(argv, 0, "\n".join(map(json.dumps, rows)), "")
            raise FirstBuild
        if argv[:3] == ["cargo", "+stable", "metadata"]:
            return CompletedProcess(argv, 0, json.dumps({"target_directory": str(base)}), "")
        return CompletedProcess(argv, 0, "", "")

    with patch.object(Path, "cwd", return_value=root), patch.object(run, "SOURCES", ()), \
            patch.object(run, "isolated_package", return_value="local-client"), \
            patch.object(run.subprocess, "run", side_effect=command):
        try:
            run.execute("minimal", {"steps": []})
        except FirstBuild:
            return seen
        raise AssertionError("no Cargo build captured")


class CacheTests(unittest.TestCase):
    def test_pack_overrides_both_cache_paths_and_reuses_only_the_same_checkout(self):
        with tempfile.TemporaryDirectory() as tmp:
            top = Path(tmp).resolve()
            base = top / "shared store"
            paths = []
            with patch.dict(os.environ, {"CARGO_TARGET_DIR": str(base),
                                         "CARGO_BUILD_BUILD_DIR": str(top / "wrong intermediate tree")}):
                for label in ("first", "second", "first"):
                    root = top / label
                    seen = capture(root, base)
                    path = run.checkout_target(root, base)
                    self.assertEqual(seen["env"]["CARGO_TARGET_DIR"], str(path))
                    self.assertEqual(seen["env"]["CARGO_BUILD_BUILD_DIR"], str(path))
                    for flag in ("--target-dir", "--config"):
                        self.assertEqual(seen["argv"].count(flag), 1)
                    self.assertIn(str(path), seen["argv"])
                    self.assertIn("build.build-dir=" + json.dumps(path.as_posix(), ensure_ascii=False),
                                  seen["argv"])
                    paths.append(path)
            self.assertNotEqual(paths[0], paths[1])
            self.assertEqual(paths[0], paths[2])

    def test_producer_refuses_foreign_artifacts_before_launch(self):
        with tempfile.TemporaryDirectory() as tmp:
            top = Path(tmp).resolve()
            with self.assertRaisesRegex(ValueError, "outside the checkout cache"):
                capture(top / "one", top / "shared", artifact_outside=True)

    def test_offline_receipt_requires_scoped_builds_and_scoped_launches(self):
        root = PureWindowsPath("D:/sources/one")
        base = PureWindowsPath("D:/cache")
        dest = run.checkout_target(root, base)
        flags = run.cache_args(dest)
        build = ["cargo", "+stable", "build", *flags, "--bin", "demo"]
        launch = [str(dest / "debug/xtask.exe"), "host-lock", "--", str(dest / "debug/demo.exe")]
        def check(*commands):
            pair.checked_cache(root, str(base), [{"command": cmd} for cmd in commands])
        check(build, launch)
        foreign = run.cache_args(run.checkout_target(root.parent / "two", base))
        for cmd in [build[:3], build[:3] + flags[:2], build[:3] + foreign, build + flags,
                    build + ["--config=build.build-dir='other'"]]:
            with self.subTest(cmd=cmd), self.assertRaises(ValueError):
                check(cmd, launch)
        for idx in (0, 3):
            wrong = launch.copy()
            wrong[idx] = str(dest / ".." / "another" / "demo.exe")
            with self.assertRaises(ValueError):
                check(build, wrong)
        with self.assertRaises(ValueError):
            check(launch)


if __name__ == "__main__":
    unittest.main()
