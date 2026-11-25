"""Contract controls only. No control observation in this file is a Unicorn measurement."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from collect_unicorn_shapes import observe
from peer_shapes import CORE_VERSION, SCHEMA, VERSION, compare, reference, sha, collector_digest
from shapes import GPRS

# A non-production sentinel for all the in-memory checker tests.
CONTROL_HASH = "0" * 64


class ScriptedReadback:
    """Exercise the collector's actual call order with scripted state, not another CPU."""
    def __init__(self, row):
        self.row = row
        self.regs = {}
        self.starts = 0
        self.readbacks = 0

    def mem_map(self, address, size, rights):
        assert address == self.row["base"] and size == self.row["pages"] * 4096 and rights == 7
        self.region = (address, address+size-1, rights)

    def mem_write(self, address, data):
        assert address == self.region[0] and not hasattr(self, "image")
        self.image = data

    def mem_regions(self):
        return [self.region]

    def mem_read(self, address, size):
        assert address == self.region[0] and size == len(self.image)
        self.readbacks += 1
        return self.image

    def ctl_get_page_size(self):
        return 4096

    def reg_write(self, reg, value):
        assert not self.starts and reg not in self.regs
        self.regs[reg] = value

    def reg_read(self, reg):
        return self.regs[reg]

    def emu_start(self, **args):
        assert args == {k:self.row[k] for k in ("begin", "until", "timeout", "count")}
        assert self.readbacks == self.starts+1
        state = self.row["after"][self.starts]
        self.regs.update(zip(GPRS, state["gprs"]))
        self.regs.update(rip=state["rip"], rflags=state["rflags"])
        self.starts += 1


def exercise_peer(path):
    ref, contract, images = reference(path)
    results = []
    for row in contract["workloads"]:
        engines = []
        def factory():
            engines.append(ScriptedReadback(row))
            return engines[-1]
        results.append(observe(row, images[row["image_file"]], factory,
                               {n:n for n in (*GPRS, "rip", "rflags")}))
        assert len(engines) == 1 and engines[0].starts == 2 and engines[0].readbacks == 3
    control = dict(schema=SCHEMA, engine=dict(name="Unicorn", binding=VERSION, native_version=CORE_VERSION,
                                              arch="x86-64", core_sha256=CONTROL_HASH),
                   collector_sha256=collector_digest(), reference_sha256=ref, gpr_order=GPRS, workloads=results)
    good = compare(ref, contract, control, CONTROL_HASH)
    assert good["matched_starts"] == 12 and good["timing_eligible"] is False

    checks = 0
    def reject(edit):
        nonlocal checks
        altered = copy.deepcopy(control)
        edit(altered)
        try:
            compare(ref, contract, altered, CONTROL_HASH)
        except ValueError:
            checks += 1
        else:
            raise AssertionError("accepted corrupted peer evidence")

    # Read back the actual final byte, including the part past the guest code.
    class ChangedPadding(ScriptedReadback):
        def mem_read(self, address, size):
            data = super().mem_read(address, size)
            return data[:-1] + bytes([data[-1] ^ 1]) if self.starts == 2 else data

    i = next(i for i, row in enumerate(contract["workloads"]) if row["shape"] == "Hot")
    hot = contract["workloads"][i]
    observed = observe(hot, images[hot["image_file"]], lambda: ChangedPadding(hot),
                       {n: n for n in (*GPRS, "rip", "rflags")})
    assert observed["passes"][0] == results[i]["passes"][0]
    assert observed["passes"][1]["after"]["memory_sha256"] != hot["mapped_sha256"]
    reject(lambda j: j["workloads"].__setitem__(i, observed))

    reject(lambda j: j.update(schema=1))
    reject(lambda j: j.update(timing_eligible=True))
    reject(lambda j: j.update(reference_sha256="1"*64))
    reject(lambda j: j.update(collector_sha256="1"*64))
    reject(lambda j: j["engine"].update(name="remu64"))
    reject(lambda j: j["engine"].update(core_sha256="f"*64))
    reject(lambda j: j["engine"].update(native_version=0x02010400))
    reject(lambda j: j["engine"].update(binding="2.1.3"))
    reject(lambda j: j["engine"].update(arch="x86-32"))
    reject(lambda j: j["gpr_order"].reverse())
    reject(lambda j: j["workloads"].pop())
    reject(lambda j: j["workloads"].__setitem__(1,j["workloads"][0]))
    def first(j):
        return j["workloads"][0]
    reject(lambda j: first(j).update(page_size=8192))
    reject(lambda j: first(j)["initial"]["gprs"].__setitem__(15,7))
    reject(lambda j: first(j)["initial"].update(memory_sha256="f"*64))
    reject(lambda j: first(j)["passes"].pop())
    for n in (0,1):
        def step(j):
            return first(j)["passes"][n]
        reject(lambda j: step(j).update(outcome="error"))
        for key,value in (("begin",0x10000),("until",0x1000),("count",0),("timeout",False)):
            reject(lambda j: step(j)["start"].update({key:value}))
        reject(lambda j: step(j)["after"].update(rip=0))
        reject(lambda j: step(j)["after"].update(rflags=2))
        reject(lambda j: step(j)["after"]["gprs"].__setitem__(15,False))
        reject(lambda j: step(j)["after"]["regions"][0].__setitem__(2,5))
        reject(lambda j: step(j)["after"]["regions"].append([0,4095,7]))
        reject(lambda j: step(j)["after"].update(memory_sha256="f"*64))
    reject(lambda j: first(j)["passes"][1].update(after=first(j)["passes"][0]["after"]))

    # Exercise the real command-line parser without leaving a mock peer receipt
    # in the evidence store. The synthetic bytes exist only in a temporary folder.
    with tempfile.TemporaryDirectory(prefix="shape-controls-") as tmp:
        peer = Path(tmp)/"synthetic.json"
        argv = [sys.executable, "-B", str(Path(__file__).with_name("peer_shapes.py")),
                str(path), str(peer), "--core-sha256", CONTROL_HASH]
        def cli(want):
            p = subprocess.run(argv, capture_output=True)
            assert p.returncode == want, (p.stdout, p.stderr)
            return json.loads(p.stdout)
        peer.write_text(json.dumps(control), encoding="utf-8")
        assert cli(0)["peer_receipt_sha256"] == sha(peer.read_bytes())
        for raw in ['{"schema":1,"schema":2}', '[]', 'x'*262145]:
            peer.write_text(raw, encoding="utf-8")
            assert not cli(1)["accepted"]
            checks += 1
    print(f"synthetic controls only: 6 collection sequences, 12 starts, {checks} invalid inputs rejected; no peer measured")


if __name__ == "__main__":
    exercise_peer(Path(sys.argv[1]))
