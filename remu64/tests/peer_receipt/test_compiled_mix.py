"""Controls for compiled_mix.py. Scripted observations are never native measurements."""
from copy import deepcopy
import json
from pathlib import Path
import sys
from types import SimpleNamespace
from unittest.mock import patch

import compiled_mix as mix


class Scripted:
    def __init__(self, row):
        self.row = row
        self.pages = {}
        self.regs = {}
        self.called = False

    def mem_map(self, a, n, p):
        assert n == 4096 and p == 3 and a not in self.pages
        self.pages[a] = [p, None]

    def mem_write(self, a, data):
        assert not self.called and len(data) == 4096 and self.pages[a] == [3, None]
        self.pages[a][1] = data

    def mem_protect(self, a, n, p):
        assert n == 4096 and not self.called
        self.pages[a][0] = p

    def mem_regions(self):
        return [(a, a+4095, p) for a, (p, _) in self.pages.items()]

    def mem_read(self, a, n):
        assert n == 4096
        return self.pages[a][1]

    def reg_write(self, k, v):
        assert not self.called and k not in self.regs
        self.regs[k] = v

    def reg_read(self, k):
        return self.regs[k]

    def hook_add(self, hook, callback):
        assert hook == 4
        self.callback = callback

    def emu_start(self, *, begin, until, timeout, count):
        assert not self.called and begin == self.row["initial"]["rip"] and until == self.row["until"]
        assert timeout == 0 and count == 4
        self.called = True
        for offset, n in [(0, 3), (3, 2), (5, 2), (7, 1)]:
            self.callback(self, begin+offset, n, None)
        after = self.row["abi_end"]
        self.regs.update(zip(mix.GPRS, after["gprs"]))
        self.regs.update(rip=after["rip"], rflags=after["rflags"] ^ 16)

    def ctl_get_page_size(self):
        return 4096


def exercise(path):
    data = path.read_bytes()
    ref = json.loads(data)
    rh = mix.sha(data)
    fp = ref["fixture_sha256"]
    images = mix.validate(ref, fp)
    rows = iter(ref["rows"])
    ch = "0" * 64
    ident = dict(name="Unicorn", binding=mix.VERSION, native_version=mix.CORE_VERSION, core_sha256=ch, arch="x86-64")
    backend = (ident, lambda: Scripted(next(rows)), {r: r for r in [*mix.GPRS, "rip", "rflags"]}, path)
    with patch.object(mix, "approved_backend", return_value=backend), patch.object(mix, "file_digest", return_value=ch), patch.dict(sys.modules, unicorn=SimpleNamespace(UC_HOOK_CODE=4)):
        peer = mix.collect(ref, images, rh, ch)
    mix.compare(ref, rh, peer, ch)
    rejected = 0

    def refuse(obj, change, check):
        nonlocal rejected
        copy = deepcopy(obj)
        change(copy)
        try:
            check(copy)
        except (ValueError, KeyError):
            rejected += 1
        else:
            raise AssertionError("corrupted record accepted")

    def bad_ref(f):
        refuse(ref, f, lambda o: mix.validate(o, fp))

    def bad_peer(f):
        refuse(peer, f, lambda o: mix.compare(ref, rh, o, ch))

    bad_ref(lambda j: j.update(timing_eligible=True))
    bad_ref(lambda j: j.update(image_base=j["image_base"]+1))
    bad_ref(lambda j: j.update(fixture_sha256="a"*64))
    bad_ref(lambda j: j["rows"].pop())
    bad_ref(lambda j: j["rows"][0].update(until=0))
    bad_ref(lambda j: j["rows"][0].update(raw_retired=True))
    bad_ref(lambda j: j["rows"][0]["pages"][0].update(permissions=7))
    bad_ref(lambda j: j["rows"][0]["core_end"]["gprs"].__setitem__(3, 111))
    bad_ref(lambda j: j["rows"][0]["abi_end"].update(rflags=2))
    bad_ref(lambda j: j["blobs"].update({next(iter(j["blobs"])): "00"*4096}))
    bad_peer(lambda j: j.update(reference_sha256="a"*64))
    bad_peer(lambda j: j["engine"].update(core_sha256="a"*64))
    bad_peer(lambda j: j.update(collector={}))
    bad_peer(lambda j: j["calls"].reverse())
    bad_peer(lambda j: j["calls"].pop())
    bad_peer(lambda j: j["calls"][0]["trace"].pop())
    bad_peer(lambda j: j["calls"][1]["trace"][2].__setitem__(1, 3))
    bad_peer(lambda j: j["calls"][0].update(page_size=8192))
    for phase in ("before", "after"):
        bad_peer(lambda j: j["calls"][0][phase]["regions"][0].__setitem__(2, 7))
        bad_peer(lambda j: j["calls"][0][phase]["pages"].__setitem__(1, "a"*64))
        bad_peer(lambda j: j["calls"][0][phase]["cpu"]["gprs"].__setitem__(15, True))
    bad_peer(lambda j: j["calls"][0]["after"]["cpu"].update(rip=0))
    bad_peer(lambda j: j["calls"][0]["after"]["cpu"].update(rflags=2))
    print(f"5 scripted collection sequences, {rejected} altered records refused; final AF difference allowed; no peer measured")


if __name__ == "__main__":
    exercise(Path(sys.argv[1]))
