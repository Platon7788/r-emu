"""Independent scalar oracle for the eight standalone memory_hooks JSON lines."""
import json


def object_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate memory hook field {key}")
        result[key] = value
    return result


def checked_memory_hooks(stdout):
    words = []
    mask = (1 << 32) - 1
    for i in range(32):
        value = (0, 1, mask, 1 << 31, (1 << 31) - 1)[i % 5]
        words.append(((value << i) | (value >> (32 - i))) & mask)
    destination = [(v - 8 + i) & mask for i, v in enumerate(words)]
    src, dst = 0x3ffd, 0x6ffe
    events = []
    for i, (before, after) in enumerate(zip(words, destination)):
        events.extend([["attempt", src + 4*i, 4, None], ["read", src + 4*i, 4, before],
                       ["write", dst + 4*i, 4, after]])
    regs = [0x1234000000000000 + i for i in range(16)]
    regs[0], regs[2:6] = destination[-1], [0, 24, src + 128, dst + 128]
    rows = [json.loads(line, object_pairs_hook=object_fields) for line in stdout.splitlines()]
    if len(rows) != 8:
        raise ValueError("expected eight memory hook executions")
    counts = {}
    for observer, trace, pause in (("off", [], None), ("on", events, None),
                                   ("on-off", events[:3], 0x1006), ("off-on", events[3:], 0x1006)):
        for backing in ("owned", "cow"):
            actual = rows.pop(0)
            expected = dict(backing=backing, observer=observer, rip=0x1014, rflags=0x646,
                            gprs=regs, destination=destination, pause_rip=pause, events=trace)
            # JSON comparison also distinguishes bool/float from integer.
            if json.dumps(actual, sort_keys=True) != json.dumps(expected, sort_keys=True):
                raise ValueError(f"wrong memory, registers, pause or event stream: {backing}/{observer}")
            counts[f"{backing}/{observer}"] = len(actual["events"])
    return counts
