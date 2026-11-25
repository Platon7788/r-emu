"""Validate untimed engine benchmark witnesses; optionally materialize their guest pages."""
import argparse
import hashlib
import json
from pathlib import Path

GPRS = "rax rbx rcx rdx rsi rdi rbp rsp r8 r9 r10 r11 r12 r13 r14 r15".split()
BASE, PAGE = 4096, 4096
# Payload hashes, independent of the exporter. Padding is verified separately.
PINS = {
    "Hot": "ef29026977cec0cf60bc6bd9a63915eb3026421e42da717cdd7bdb14902b2679",
    "Straight": "972799adbb4def74664ae3db3cf5b97e07f3409b80b17d0375d0384f50a12c2c",
    3_000_000: "1604eca260ed19b783d5b3eb9a3f8bd5096ad5d69d30d20bf6ff64ac4776f4df",
    1_000_000: "7a018169f839881b88d4e743fdc2351b7a77f0e80215902b1769362e76c65131",
}


def same(actual, expected, field):
    # Unlike Python equality this does not treat false or 0.0 as integer zero.
    if json.dumps(actual, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise ValueError(f"unexpected {field}")


def unique(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate key: {k}")
        obj[k] = v
    return obj


def verify(rows):
    """Only reconstruct the six known input shapes; never execute receipt content."""
    expected = {(p, s): (3_000_000 if p == "ratios" else 1_000_000 if s == "Cold" else 100_000)
                for p in ("ratios", "criterion") for s in ("Hot", "Straight", "Cold")}
    checked, images = [], {}
    for row in rows:
        fields = {"schema", "profile", "shape", "mode", "page_size", "base", "pages",
                  "permissions", "image", "begin", "until", "timeout", "count", "initial", "after"}
        if not isinstance(row, dict) or row.keys() != fields:
            raise ValueError("missing or unexpected workload fields")
        key = row["profile"], row["shape"]
        if key not in expected:
            raise ValueError(f"unknown or duplicate workload {key}")
        count = expected.pop(key)
        profile, shape = key
        if shape == "Hot":
            repeats, tail = 1, bytes.fromhex("48ffc3ebf8")
            loops, rest = divmod(count, 3)
            a, b, offset = loops + (rest >= 1), loops + (rest == 2), 3 * rest
        elif shape == "Straight":
            repeats, tail = 1024, bytes.fromhex("e9fbf3ffff")
            jumps, rest = divmod(count, 1025)
            a, b, offset = count - jumps, 0, rest * 3
        else:
            repeats, tail = count, b""
            a, b, offset = count, 0, count * 3
        recipe = {"unit": [72, 255, 192], "repeat": repeats, "tail": list(tail)}
        same(row["image"], recipe, "instruction image")
        code = bytes(recipe["unit"]) * repeats + tail
        digest = hashlib.sha256(code).hexdigest()
        same(digest, PINS[count if shape == "Cold" else shape], "payload SHA-256")
        memory = code + bytes(-len(code) % PAGE)
        layout = dict(schema=1, base=BASE, page_size=PAGE, pages=len(memory)//PAGE,
                      mode=64, permissions="rwx", begin=BASE, until=0, timeout=0, count=count)
        same({k: row[k] for k in layout}, layout, "mapping or run arguments")
        same(row["initial"], dict(rip=0, gprs=[0]*16, rflags=0x202), "initial state")
        after = []
        for n in (1, 2):
            # Count-limited starts reset RIP to BASE, not the registers.
            ra, rb = a*n, b*n
            last = rb if shape == "Hot" and count % 3 != 1 else ra
            flags = 0x202 | (4 if bin(last & 255).count("1") % 2 == 0 else 0) | (16 if last % 16 == 0 else 0)
            after.append(dict(rip=BASE+offset, gprs=[ra, rb]+[0]*14, rflags=flags))
        same(row["after"], after, "post-pass GPRs, RIP or flags")
        filename = f"{profile}-{shape}.bin"
        images[filename] = memory
        checked.append(dict(row, image_file=filename, code_bytes=len(code), code_sha256=digest,
                            mapped_sha256=hashlib.sha256(memory).hexdigest()))
    if expected:
        raise ValueError(f"missing workloads: {sorted(expected)}")
    return dict(schema="remu64.shape-replay.v1", mode="functional-only", gpr_order=GPRS,
                restart="begin on the same engine; keep registers, flags and memory",
                mapped_bytes_after_each_pass="unchanged, including zero padding",
                target_peer="Unicorn 2.1.4 x86-64", completed_passes=12, peer="unmeasured", timing_eligible=False, workloads=checked), images


def load(path):
    with path.open(encoding="utf-8-sig") as stream:
        return [json.loads(line, object_pairs_hook=unique) for line in stream]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("jsonl", type=Path)
    parser.add_argument("--images", type=Path, help="new directory for six page-padded guest images")
    args = parser.parse_args()
    try:
        report, images = verify(load(args.jsonl))
        if args.images is not None:
            args.images.mkdir()  # existing files are never overwritten
            for name, data in images.items():
                with (args.images / name).open("xb") as stream:
                    stream.write(data)
    except (OSError, ValueError, TypeError, KeyError) as e:
        print(json.dumps({"accepted": False, "error": str(e)}))
        return 1
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
