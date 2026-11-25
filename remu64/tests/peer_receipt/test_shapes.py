"""Negative controls against an actual --replay-jsonl export; no peer or timer."""
import copy
from pathlib import Path
import sys

from shapes import load, verify


def exercise(rows):
    report, images = verify(rows)
    assert len(images) == len(report["workloads"]) == 6 and not report["timing_eligible"]
    def reject(label, change):
        altered = copy.deepcopy(rows)
        change(altered)
        try:
            verify(altered)
        except ValueError:
            return
        raise AssertionError(f"accepted invalid replay: {label}")

    reject("lost workload", lambda a: a.pop())
    reject("duplicate workload", lambda a: a.append(a[0]))
    reject("count fuse", lambda a: a[0].update(count=0))
    reject("end address", lambda a: a[0].update(until=4104))
    reject("wrong timeout type", lambda a: a[0].update(timeout=False))
    reject("wrong permissions", lambda a: a[0].update(permissions="rx"))
    reject("extra page", lambda a: a[-1].update(pages=a[-1]["pages"]+1))
    reject("different instruction", lambda a: a[0]["image"]["unit"].pop())
    reject("different back edge", lambda a: a[0]["image"]["tail"].pop())
    reject("oversized input", lambda a: a[-1]["image"].update(repeat=10**24))
    reject("dirty initial register", lambda a: a[0]["initial"]["gprs"].__setitem__(15, 1))
    reject("lost second-pass register", lambda a: a[0]["after"][1]["gprs"].__setitem__(0, 0))
    reject("wrong RIP", lambda a: a[1]["after"][0].update(rip=0))
    reject("wrong flags", lambda a: a[2]["after"][0].update(rflags=0))
    print("6 complete workloads accepted; 14 invalid replays rejected")


if __name__ == "__main__":
    from test_peer_shapes import exercise_peer
    path = Path(sys.argv[1])
    exercise(load(path))
    exercise_peer(path)
