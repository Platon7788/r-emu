"""Untimed comparison for only the eight-byte MSVC probe_mix Win64 leaf.
A trusted reference hash identifies the originating local export. Neither this
file nor a receipt authenticates who acquired a native measurement.
"""
import argparse
import json
from pathlib import Path

from collect_unicorn_shapes import approved_backend, file_digest
from peer_shapes import CORE_VERSION, VERSION, digest, keys, read_bounded, sha
from shapes import GPRS, same, unique

BODY = bytes.fromhex("c1c91933ca8bc1c3")
CASES = [(0, 0), (1, 0), (0x80000000, 7), (0xffffffff, 0x12345678), (0xdeadbeef, 0x55aa55aa)]
MASK = (1 << 64) - 1


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def state(s):
    keys(s, ("rip", "rflags", "gprs"), "CPU state")
    need(isinstance(s["gprs"], list) and len(s["gprs"]) == 16, "wrong GPR count")
    need(all(type(v) is int and 0 <= v <= MASK for v in [s["rip"], s["rflags"], *s["gprs"]]), "invalid register")


def final(actual, expected):
    state(actual)
    # XOR's AF is undefined. Preserve the observed raw flags in the receipt.
    same(actual | {"rflags": actual["rflags"] & ~16},
         expected | {"rflags": expected["rflags"] & ~16}, "defined final state")


def load_pinned(path, pin):
    data = read_bounded(path)
    same(sha(data), digest(pin), "trusted file digest")
    return json.loads(data, object_pairs_hook=unique)


def validate(j, fixture_pin):
    keys(j, ("schema", "mode", "fixture_sha256", "export", "image_base", "rva", "body", "gpr_order",
             "undefined_final_rflags_bits", "page_size", "blobs", "rows", "peer", "timing_eligible"), "reference")
    same([j[k] for k in ("schema", "mode", "fixture_sha256", "export", "body", "gpr_order",
                         "page_size", "undefined_final_rflags_bits", "peer", "timing_eligible")],
         ["rdex.compiled-mix.v1", "functional-only", digest(fixture_pin), "probe_mix", BODY.hex(),
          [r.upper() for r in GPRS], 4096, 16, "unmeasured", False], "reference contract")
    need(type(j["rva"]) is int and 0 <= j["rva"] <= 0xffffffff, "invalid export RVA")
    blobs = j["blobs"]
    need(isinstance(blobs, dict) and len(blobs) == 2, "expected two unique page images")
    images = {}
    for pin, text in blobs.items():
        need(isinstance(text, str) and len(text) == 8192, "invalid page encoding")
        data = bytes.fromhex(text)
        need(len(data) == 4096 and sha(data) == digest(pin), "wrong page bytes")
        images[pin] = data
    need(isinstance(j["rows"], list) and len(j["rows"]) == len(CASES), "expected five calls")
    first = j["rows"][0]
    for row, (x, y) in zip(j["rows"], CASES):
        keys(row, ("args", "until", "initial", "pages", "abi_end", "core_end", "raw_retired", "stop",
                   "both_page_images_and_permissions_unchanged"), "call")
        same(row["args"], [x, y], "arguments")
        same([row["raw_retired"], row["stop"], row["both_page_images_and_permissions_unchanged"]],
             [4, "until", True], "completion")
        before = row["initial"]
        state(before)
        ip, rsp, until = before["rip"], before["gprs"][7], row["until"]
        need(type(until) is int and 0 < until <= MASK and rsp % 16 == 8, "invalid return frame")
        same([ip, rsp, until, row["pages"]], [first["initial"]["rip"], first["initial"]["gprs"][7],
                                             first["until"], first["pages"]], "common layout")
        same([before["gprs"][2], before["gprs"][3]], [x, y], "Win64 argument registers")
        need(len(row["pages"]) == 2, "expected code and stack pages")
        code, stack = row["pages"]
        a, b = ip & ~4095, rsp & ~4095
        same([code["base"], code["permissions"], stack["base"], stack["permissions"]], [a, 5, b, 3], "RX/RW mappings")
        need(type(j["image_base"]) is int and 0 <= j["image_base"] <= MASK
             and j["image_base"] + j["rva"] == ip and a != b and (until & ~4095) not in (a, b)
             and {code["sha256"], stack["sha256"]} == set(images), "unexpected leaf layout")
        need(images[code["sha256"]][ip-a:ip-a+8] == BODY, "not the pinned leaf")
        need(images[stack["sha256"]][rsp-b:rsp-b+8] == until.to_bytes(8, "little"), "wrong return slot")
        value = (((x << 7) | (x >> 25)) & 0xffffffff) ^ y
        regs = before["gprs"].copy()
        regs[0] = regs[2] = value
        regs[7] += 8
        flags = (before["rflags"] & ~0x8d5) | ((value >> 31) << 7) | ((value == 0) << 6) | (((value & 255).bit_count() % 2 == 0) << 2)
        expected = dict(gprs=regs, rflags=flags, rip=until)
        for k in ("abi_end", "core_end"):
            final(row[k], expected)
    return images


def collector_id():
    here = Path(__file__).resolve()
    return {p.name: sha(p.read_bytes()) for p in
            (here, here.with_name("collect_unicorn_shapes.py"), here.with_name("peer_shapes.py"), here.with_name("shapes.py"))}


def collect(ref, images, ref_pin, core_pin):
    identity, new_engine, registers, core = approved_backend(core_pin)
    # Import only after checking the trusted installed native core identity.
    from unicorn import UC_HOOK_CODE
    calls = []
    for row in ref["rows"]:
        e = new_engine()
        for page in row["pages"]:
            addr = page["base"]
            e.mem_map(addr, 4096, 3)
            e.mem_write(addr, images[page["sha256"]])
            e.mem_protect(addr, 4096, page["permissions"])
        start = row["initial"]
        for k, val in zip(GPRS, start["gprs"]):
            e.reg_write(registers[k], val)
        for k in ("rip", "rflags"):
            e.reg_write(registers[k], start[k])

        def snapshot():
            return dict(cpu=dict(gprs=[e.reg_read(registers[k]) for k in GPRS],
                                 rip=e.reg_read(registers["rip"]), rflags=e.reg_read(registers["rflags"])),
                        pages=[sha(e.mem_read(p["base"], 4096)) for p in row["pages"]],
                        regions=sorted(list(r) for r in e.mem_regions()))
        before = snapshot()
        trace = []
        e.hook_add(UC_HOOK_CODE, lambda _e, addr, size, _: trace.append([addr, size]))
        try:
            e.emu_start(begin=start["rip"], until=row["until"], timeout=0, count=4)
        except Exception as err:
            raise ValueError(f"peer could not complete {row['args']}: {err}") from err
        calls.append(dict(args=row["args"], page_size=e.ctl_get_page_size(), before=before,
                          after=snapshot(), trace=trace))
    need(file_digest(core) == core_pin, "core changed during acquisition")
    return dict(schema="unicorn.compiled-mix.v1", engine=identity, collector=collector_id(),
                reference_sha256=ref_pin, calls=calls)


def compare(ref, ref_pin, peer, core_pin):
    keys(peer, ("schema", "engine", "collector", "reference_sha256", "calls"), "peer")
    same(peer["schema"], "unicorn.compiled-mix.v1", "peer schema")
    same(peer["engine"], dict(name="Unicorn", binding=VERSION, native_version=CORE_VERSION,
                             core_sha256=digest(core_pin), arch="x86-64"), "peer core")
    same(peer["collector"], collector_id(), "collector identity")
    same(peer["reference_sha256"], ref_pin, "reference identity")
    need(isinstance(peer["calls"], list) and len(peer["calls"]) == len(CASES), "missing peer calls")
    for row, obs in zip(ref["rows"], peer["calls"]):
        same(obs["args"], row["args"], "peer arguments")
        same(obs["page_size"], 4096, "peer page size")
        ip = row["initial"]["rip"]
        same(obs["trace"], [[ip, 3], [ip+3, 2], [ip+5, 2], [ip+7, 1]], "four instruction boundaries")
        for when in ("before", "after"):
            s = obs[when]
            same(s["regions"], sorted([p["base"], p["base"]+4095, p["permissions"]] for p in row["pages"]), "actual peer map")
            same(s["pages"], [p["sha256"] for p in row["pages"]], "actual peer page bytes")
        same(obs["before"]["cpu"], row["initial"], "peer entry")
        final(obs["after"]["cpu"], row["core_end"])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("reference", type=Path)
    p.add_argument("--reference-sha256", required=True)
    p.add_argument("--fixture-sha256", required=True)
    p.add_argument("--core-sha256")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--collect", action="store_true", help="approved Unicorn installation only")
    mode.add_argument("--peer", type=Path, help="compare an existing receipt without loading a native library")
    a = p.parse_args()
    try:
        ref = load_pinned(a.reference, a.reference_sha256)
        images = validate(ref, a.fixture_sha256)
        if a.collect or a.peer:
            pin = digest(a.core_sha256)
            peer = (collect(ref, images, a.reference_sha256, pin) if a.collect else
                    json.loads(read_bounded(a.peer), object_pairs_hook=unique))
            compare(ref, a.reference_sha256, peer, pin)
            out = peer if a.collect else dict(matched_peer_calls=5, timing_eligible=False)
        else:
            out = dict(reference_calls=5, peer="unmeasured", timing_eligible=False)
    except (ValueError, OSError, RuntimeError, ImportError, TypeError, KeyError, IndexError) as err:
        print(json.dumps(dict(accepted=False, error=str(err), timing_eligible=False)))
        return 1
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
