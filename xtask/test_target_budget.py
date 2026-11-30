"""Regression tests for the checkout's post-build cache policy."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import target_budget as b


class Budget(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.t = self.root / "target"
        self.prof = self.t / "debug"

    def put(self, path, data=b"x"):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def cache(self):
        self.put(self.t / "CACHEDIR.TAG", b.TAG + b"\n")
        for lock in (".cargo-build-lock", ".cargo-artifact-lock", ".cargo-lock"):
            self.put(self.prof / lock, b"")
        return self.put(self.prof / "incremental/demo-012abc/s-1234-5678-abc/dep-graph.bin", b"x" * 200)

    def sweep(self, high=100, low=40):
        return b.sweep(self.root, high, low)

    def test_policy_and_build_exit(self):
        self.assertEqual((b.HIGH, b.LOW), (75_000_000_000, 65_000_000_000))
        order = []
        def cargo(args):
            self.assertEqual(args, ["cargo", "test"])
            order.append("build")
            return 37
        with mock.patch.object(b.subprocess, "call", cargo), mock.patch.object(
                b, "maintenance", side_effect=lambda _: order.append("cleanup")):
            self.assertEqual(b.main(["--cargo", "test"]), 37)
        self.assertEqual(order, ["build", "cleanup"])

    def test_running_windows_build_defers_even_size_scan(self):
        with mock.patch.object(b, "windows_building", return_value=True), mock.patch.object(b, "sweep") as sweep:
            b.maintenance()
        sweep.assert_not_called()

    def test_bench_cache_is_managed_but_nested_proofs_are_not(self):
        x = self.cache()
        cache = self.t / "bench-cache"
        cache.mkdir()
        self.prof.rename(cache / "release")
        (self.t / "CACHEDIR.TAG").rename(cache / "CACHEDIR.TAG")
        kept = self.put(self.t / "verification" / "bench-cache" / x.relative_to(self.t))
        final = self.put(cache / "release" / "ratios.exe")
        self.sweep()
        self.assertFalse((cache / "release" / x.relative_to(self.prof)).exists())
        self.assertTrue(kept.exists())
        self.assertTrue(final.exists())

    def test_shared_qa_cache_and_evidence_separate(self):
        x = self.cache()
        qa = self.t / "qa-cache"
        qa.mkdir()
        self.prof.rename(qa / "debug")
        (self.t / "CACHEDIR.TAG").rename(qa / "CACHEDIR.TAG")
        e = self.put(self.t / "verification/build/debug/out/result.zip", b"x" * 100)
        self.sweep()
        self.assertFalse((qa / x.relative_to(self.t)).exists())
        self.assertTrue(e.exists())

    def test_only_owned_cross_profiles_are_pruned(self):
        from shutil import copytree
        own = self.cache()
        qa = self.t / "qa-cache"
        self.put(qa / "CACHEDIR.TAG", b.TAG)
        targets = {
            "i686-pc-windows-msvc": (True, True),
            "x86_64-pc-windows-msvc": (False, False),
            "isolated-perf-4657ff17-01": (True, False),
            "identity-workspace-15b44633": (False, False),
        }
        for name, (tagged, _) in targets.items():
            copytree(self.prof, qa / name / "debug")
            if tagged:
                self.put(qa / name / "CACHEDIR.TAG", b.TAG)
        paths = [qa / name / "debug" / own.relative_to(self.prof) for name in targets]
        self.sweep()
        self.assertEqual([p.exists() for p in paths], [not remove for _, remove in targets.values()])
        self.assertFalse(own.exists())

    def test_invalid_marker_object_does_not_enable_fingerprint_fallback(self):
        own = self.cache()
        marker = self.t / "CACHEDIR.TAG"
        marker.unlink()
        marker.mkdir()
        self.put(self.t / ".rustc_info.json", b'{"rustc_fingerprint":1}')
        self.sweep()
        self.assertTrue(own.exists())

    def test_absent_no_creation(self):
        self.assertEqual(self.sweep()["after"], 0)
        self.assertFalse(self.t.exists())

    def test_exact_threshold_no_cleanup(self):
        x = self.cache()
        size = b.size(self.t)
        self.sweep(size, size - 10)
        self.assertTrue(x.exists())

    def test_only_cache_is_removed(self):
        x = self.cache()
        keep = self.put(self.t / "verification/proof/sdk.zip", b"k" * 150)
        exe = self.put(self.prof / "app.exe")
        res = self.sweep()
        self.assertFalse(x.exists())
        self.assertEqual(res["before"] - res["after"], 200)
        self.assertEqual(res["status"], "over-budget")
        self.assertTrue(keep.exists() and exe.exists())
        self.assertEqual(self.sweep()["removed"], 0)

    def test_busy(self):
        x = self.cache()
        with b.profile_lock(self.prof):
            self.assertGreater(self.sweep()["busy"], 0)
        self.assertTrue(x.exists())

    def test_no_marker(self):
        x = self.cache()
        (self.t / "CACHEDIR.TAG").unlink()
        self.sweep()
        self.assertTrue(x.exists())

    def test_old_duplicate_only(self):
        self.cache()
        d = self.prof / "deps"
        old = self.put(d / "app-0123456789abcdef.exe", b"x" * 200)
        new = self.put(d / "app-0123456789abcdee.exe", b"y" * 200)
        for path in (old, new):
            self.put(path.with_suffix(".d"))
        os.utime(old, (1, 1))
        self.sweep()
        self.assertTrue(new.exists())
        self.assertFalse(old.exists())

    def test_modern_cargo_layout_in_preexisting_target(self):
        x = self.cache()
        (self.t / "CACHEDIR.TAG").unlink()
        self.put(self.t / ".rustc_info.json", b'{"rustc_fingerprint":1,"outputs":{}}')
        self.put(x.parent / "thin-lto-past-keys.bin")
        for ident in ("0000000000000001", "0000000000000002"):
            unit = self.prof / "build/demo" / ident
            self.put(unit / "fingerprint/bin-demo")
            self.put(unit / "out/demo.d")
            exe = self.put(unit / "out/demo.exe", b"x" * 200)
            if ident.endswith("1"):
                old = exe
                os.utime(old, (1, 1))
        self.sweep()
        self.assertFalse(x.exists() or old.exists())
        self.assertTrue(exe.exists())

    def graph(self, *, mode="ok"):
        import time
        recent = int(time.time()) - 500  # isolate this rule from day-old duplicate retention
        import json
        self.cache()
        name, ph, ch = "demo", "0000000000000011", "0000000000000022"
        last = 100
        profile = self.prof
        if mode == "release":
            profile = self.t / "release"
            for lock in (".cargo-build-lock", ".cargo-artifact-lock", ".cargo-lock"):
                self.put(profile / lock)
        self.put(self.root / "rdex/tests/demo.rs")
        libfp = "1234567890abcdef"
        def stamp(p, raw, when):
            self.put(p, raw)
            os.utime(p, (recent + when, recent + when))
            return p
        def lib(unit):
            q = profile / "build/remu64" / unit
            f = q / "fingerprint/lib-remu64"
            stamp(f, libfp.encode(), 200 if mode != "old-marker" else last)
            stamp(f.with_suffix(".json"),json.dumps({"rustc":1234}).encode(),200)
            stamp(q / "out" / ("remu64-"+unit+".d"), b"dep", 200)
            return stamp(q / "out" / ("libremu64-"+unit+".rlib"), b"!<arch>\n...", 200)
        provider = lib(ph)
        if mode in ("ambiguous", "incomplete"):
            other = lib("0000000000000033")
            if mode == "incomplete":
                other.unlink()
                (other.parent.parent / "fingerprint/lib-remu64.json").unlink()
        u = profile / "build/rdex" / ch
        fp = u / "fingerprint" / ("test-integration-test-"+name)
        val = int.from_bytes(bytes.fromhex(libfp),"little")
        deps = [[1,"remu64",False,val+(mode == "other-graph")]]
        stamp(fp, b"0011223344556677", last)
        stamp(fp.with_name("dep-"+fp.name), b"dep", last)
        stamp(fp.with_suffix(".json"),json.dumps({"rustc":1234+(mode == "other-rustc"),"deps":deps}).encode(),last)
        out = u / "out" / (name+"-"+ch)
        dep = stamp(out.with_suffix(".d"), b"demo: src\nrdex/tests/"+(b"demo" if mode != "wrong-source" else b"demo_copy")+b".rs:\n",last)
        exe=stamp(out.with_suffix(".exe"), b"MZ"+b"x"*32, last if mode!="fresh" else 202)
        pdb=stamp(out.with_suffix(".pdb"),b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"+b"x"*80,last)
        if mode == "hardlink":
            os.link(pdb, self.root/"retained.pdb")
        if mode == "foreign":
            pdb.write_bytes(b"not a debug symbol")
        return exe,pdb,provider,dep

    def test_superseded_linked_test_pair_not_new_library_or_evidence(self):
        exe,pdb,lib,dep = self.graph()
        self.sweep()
        self.assertFalse(exe.exists() or pdb.exists())
        self.assertTrue(lib.exists() and dep.exists())

    def test_profile_lock_and_size_threshold_preserve_stale_link(self):
        exe,pdb,_,_ = self.graph()
        self.sweep(high=10**8)
        self.assertTrue(exe.exists() and pdb.exists())
        with b.profile_lock(self.prof):
            self.assertGreater(self.sweep()["busy"], 0)
        self.assertTrue(exe.exists() and pdb.exists())

    def test_uncertain_or_current_link_graph_is_preserved(self):
        for mode in ("old-marker","release","ambiguous","incomplete","other-graph","other-rustc","wrong-source","fresh","hardlink","foreign"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as sub:
                self.root=Path(sub); self.t=self.root/"target"; self.prof=self.t/"debug"
                exe,pdb,_,_=self.graph(mode=mode)
                self.sweep()
                self.assertTrue(exe.exists() and pdb.exists())


    def test_link_preserved(self):
        self.cache()
        dst = self.root / "outside"
        saved = self.put(dst / "dep-graph.bin", b"a" * 200)
        try:
            (self.prof / "incremental/alias").symlink_to(dst, target_is_directory=True)
        except OSError:
            self.skipTest("requires symlink privilege")
        self.sweep()
        self.assertTrue(saved.exists())


if __name__ == "__main__":
    unittest.main()
