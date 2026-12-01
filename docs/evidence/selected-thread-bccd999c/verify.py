"""Replay the literal native test outputs, not the two programs."""
import hashlib
import json
from pathlib import Path
import sys
import zipfile

here = Path(__file__).resolve().parent
root = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else here.parents[2]
sys.path.insert(0, str(root / "rdex/tests/embedding_pack"))
from run import checked_snapshot_calls

receipt = json.loads((here / "receipt.json").read_bytes())
targets = receipt["targets"]
assert set(targets) == {"i686-pc-windows-msvc", "x86_64-pc-windows-msvc"}
assert len({r["exe_sha256"] for r in targets.values()}) == 2
with zipfile.ZipFile(here / "native.zip") as archive:
    assert sorted(archive.namelist()) == sorted(t + ".stdout" for t in targets)
    for target, row in targets.items():
        raw = archive.read(target + ".stdout")
        assert hashlib.sha256(raw).hexdigest() == row["stdout_sha256"]
        assert row["exit"] == 0 and row["features"] == [] and row["fresh"] is False
        out = raw.decode("utf-8")
        checked = checked_snapshot_calls(out)
        assert checked == {"calls": row["calls"], "fixture_sha256": row["fixture_sha256"]}
        for before, after in (("return=20", "return=21"), ("size=4", "size=3"),
                              ("wrong_width=32", "wrong_width=64"), ("[0, 100]", "[0, 101]")):
            assert out.count(before) == 1
            try:
                checked_snapshot_calls(out.replace(before, after))
            except ValueError:
                continue
            raise ValueError(f"{target}: checker accepted altered {before}")
        print(f"{target}: {len(checked['calls'])} observations; corrupted return, size, width, fixture rejected")
