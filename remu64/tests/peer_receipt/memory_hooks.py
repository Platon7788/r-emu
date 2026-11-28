"""Raw callback compatibility for the fixed public memory_hooks example (never a timer)."""
import argparse
import json
from pathlib import Path
import sys

from collect_unicorn_shapes import approved_backend
from peer_shapes import CORE_VERSION, read_bounded, sha
from shapes import GPRS, same, unique

CORE = "010d85dce84b8f6ffaec3d5420f1b5f7768f859eb831be574c7da23e656ee8f1"
REFERENCE = "29ac9dba3e72febdd5a504a9048abcbc6bbc83f51652b58e1c65bab8f0720704"
SCHEMA = "remu64.memory-hooks.v1"
MODES = ("off", "on", "on-off", "off-on")
PAGE, PC, SRC, DST = 4096, 0x1000, 0x3ffd, 0x6ffe
CODE = bytes.fromhex("8b0601d08907ffc24883c6044883c704ffc975ec")
END = PC + len(CODE)
HIGH = 0x1234_0000_0000_0000
BIAS = 0xfffffff8
MAPS = [(PC, 5), (0x3000, 3), (0x4000, 3), (0x6000, 3), (0x7000, 3)]


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def reference(path):
    data = read_bounded(path).decode("utf-8-sig")
    rows = [json.loads(line, object_pairs_hook=unique) for line in data.splitlines()]
    same(sha(canonical(rows)), REFERENCE, "public client reference; run with --pause-state")
    return {row["observer"]: row for row in rows if row["backing"] == "owned"}


def source_words():
    for n in range(32):
        v = (0, 1, 0xffffffff, 0x80000000, 0x7fffffff)[n % 5]
        yield ((v << n) | (v >> (32 - n))) & 0xffffffff


def image(address, words):
    data = bytearray(b"\xa5" * (2 * PAGE))
    start = address % PAGE
    packed = b"".join(v.to_bytes(4, "little") for v in words)
    data[start:start + len(packed)] = packed
    return bytes(data)


def seed():
    result = [HIGH + i for i in range(16)]
    result[2:6] = [32, BIAS, SRC, DST]
    return result


def observe(mode, new, regs):
    import unicorn as u
    e = new()
    for addr, perm in MAPS:
        e.mem_map(addr, PAGE, perm)
    e.mem_write(PC, CODE)
    e.mem_write(0x3000, image(SRC, source_words()))
    e.mem_write(0x6000, image(DST, ()))
    for reg, val in zip(GPRS, seed(), strict=True):
        e.reg_write(regs[reg], val)
    e.reg_write(regs["rip"], PC)
    e.reg_write(regs["rflags"], 0x603)
    events, handles, registration = [], [], {}
    tags = {u.UC_MEM_READ: "attempt", u.UC_MEM_WRITE: "write", u.UC_MEM_READ_AFTER: "read"}

    def record(_, kind, addr, size, value, unused):
        events.append([tags[kind], addr, size, None if kind == u.UC_MEM_READ else value])

    def attach():
        for tag, mask in (("attempt", u.UC_HOOK_MEM_READ), ("read", u.UC_HOOK_MEM_READ_AFTER),
                          ("write", u.UC_HOOK_MEM_WRITE)):
            try:
                handles.append(e.hook_add(mask, record))
                registration[tag] = 0
            except u.UcError as error:
                registration[tag] = error.errno

    def snapshot():
        return dict(rip=e.reg_read(regs["rip"]), rflags=e.reg_read(regs["rflags"]),
                    gprs=[e.reg_read(regs[n]) for n in GPRS], events=len(events),
                    pages=[sha(e.mem_read(addr, size)) for addr, size in
                           ((PC, PAGE), (0x3000, 2 * PAGE), (0x6000, 2 * PAGE))],
                    maps=[list(m) for m in sorted(e.mem_regions())])

    before, pause = snapshot(), None
    if mode in ("on", "on-off"):
        attach()
    if mode in ("on-off", "off-on"):
        e.emu_start(PC, END, timeout=0, count=3)
        pause = snapshot()
        if mode == "on-off":
            for handle in handles:
                e.hook_del(handle)
        else:
            attach()
        e.emu_start(pause["rip"], END, timeout=0, count=253)
    else:
        e.emu_start(PC, END, timeout=0, count=256)
    return dict(mode=mode, registration=registration, before=before, pause=pause,
                after=snapshot(), events=events)


def collect():
    if sys.platform != "win32" or sys.maxsize <= 2**32:
        raise ValueError("requires pinned Windows x64 wheel")
    engine, new, regs, core = approved_backend(CORE)
    rows = [observe(mode, new, regs) for mode in MODES]
    same(sha(core.read_bytes()), CORE, "loaded core identity after acquisition")
    return dict(schema=SCHEMA, engine=engine, reference=REFERENCE, rows=rows)


def expected_state(regs, rip, flags, written, event_count):
    return dict(rip=rip, rflags=flags, gprs=regs, events=event_count,
                pages=[sha(CODE.ljust(PAGE, b"\0")), sha(image(SRC, source_words())),
                       sha(image(DST, written))],
                maps=[[addr, addr + PAGE - 1, perm] for addr, perm in MAPS])


def compare(doc, refs):
    same(sorted(doc), sorted(("schema", "engine", "reference", "rows")), "receipt fields")
    same(doc["schema"], SCHEMA, "receipt version")
    same(doc["reference"], REFERENCE, "reference identity")
    same(doc["engine"], dict(name="Unicorn", binding="2.1.4", native_version=CORE_VERSION,
                             arch="x86-64", core_sha256=CORE), "peer")
    results = {}
    for mode, row in zip(MODES, doc["rows"], strict=True):
        same(sorted(row), sorted(("mode", "registration", "before", "pause", "after", "events")),
             "row fields")
        same(row["mode"], mode, "hook schedule")
        reg = row["registration"]
        same(sorted(reg), [] if mode == "off" else ["attempt", "read", "write"], "registrations")
        if any(type(v) is not int or v < 0 for v in reg.values()):
            raise ValueError("invalid hook registration result")
        ref = refs[mode]
        available = [event for event in ref["events"] if reg[event[0]] == 0]
        snap = ref["pause_state"]
        at_pause = None if snap is None else expected_state(
            snap["gprs"], snap["rip"], snap["rflags"], snap["destination_prefix"][:1],
            sum(reg[e[0]] == 0 for e in ref["events"][:snap["events"]]))
        expected = dict(before=expected_state(seed(), PC, 0x603, [], 0), pause=at_pause,
                        after=expected_state(ref["gprs"], ref["rip"], ref["rflags"],
                                             ref["destination"], len(available)), events=available)
        different = [key for key, value in expected.items() if canonical(row[key]) != canonical(value)]
        missing = [key for key, errno in reg.items() if errno]
        status = "different" if different else "unavailable" if missing else "equivalent"
        results[mode] = dict(status=status, different=different, missing=missing,
                             required=len(ref["events"]), observed=len(row["events"]),
                             comparable_events=len(available))
    return dict(modes=results, timed=False)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("--collect", action="store_true")
    group.add_argument("--compare", type=Path)
    p.add_argument("--remu", type=Path, help="public example JSONL (with --pause-state)")
    args = p.parse_args()
    try:
        if args.collect:
            if args.remu:
                p.error("--remu is for offline comparison")
            print(json.dumps(collect(), separators=(",", ":")))
            return 0
        if not args.remu:
            p.error("--compare requires --remu")
        receipt = json.loads(read_bounded(args.compare), object_pairs_hook=unique)
        result = compare(receipt, reference(args.remu))
        print(json.dumps(result, indent=2))
        return int(any(row["status"] != "equivalent" for row in result["modes"].values()))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
