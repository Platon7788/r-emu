"""Validate the ordered output of the fixed PE32 x87 state probe (stdin)."""
import re
import sys


def main():
    rows = iter(sys.stdin)
    for path in range(7):
        for mask in range(64):
            for flags in range(64):
                for extra in range(8):
                    raw = 0x7d00 | flags | ((extra & 1) << 6)
                    before = raw | (0x8080 if flags & ~mask else 0)
                    cw = 0x1f40 | mask
                    want = (cw, before, before, raw, cw | 63)
                    line = next(rows, "").rstrip("\r\n")
                    if not re.fullmatch(r"[0-9a-f]{4}( [0-9a-f]{4}){4}", line):
                        sys.exit(f"missing/malformed row: {path=} {mask=} {flags=} {extra=}")
                    got = tuple(int(x, 16) for x in line.split())
                    if got != want:
                        sys.exit(f"{path=} {mask=} {flags=} {extra=}: {got=} {want=}")
    if next(rows, None) is not None:
        sys.exit("extra data after final row")
    print("7 paths, 229376 rows, five fields matched per row")


if __name__ == "__main__":
    main()
