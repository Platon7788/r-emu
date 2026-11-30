"""Check the full fixed AMD PE32 FCMOV receipt without host floating point."""
import hashlib
from itertools import product
from pathlib import Path
import sys


def check(path):
    rows = path.read_text(encoding="ascii").splitlines()
    if len(rows) != 4096:
        raise ValueError(f"{len(rows)} rows; expected 4096")
    counts = [0, 0, 0]
    for i, (op, f, top, empty, im) in enumerate(
        product(range(8), range(8), range(8), range(4), range(2))
    ):
        cf, pf, zf = (bool(f & n) for n in (1, 2, 4))
        taken = (cf, not cf, zf, not zf, cf or zf, not (cf or zf), pf, not pf)[op]
        flags = cf | (pf << 2) | (zf << 6)
        before = (top << 11) | (0x4300 if empty & 1 else 0x0600)
        after = before
        lhs = 3 if empty & 1 else 0
        rhs = 3 if empty & 2 else 0
        value = "0200000000000080ffbf"
        if empty:
            after = (before & ~0x200) | 0x41
            if im:
                value = "00000000000000c0ffff"
                lhs = 2
                counts[1] += 1
            else:
                after |= 0x8080
                counts[2] += 1
        else:
            if taken:
                value = "0100000000000080ff3f"
            counts[0] += 1
        tags = (lhs << (top*2)) | (rhs << (((top+3) % 8)*2))
        expected = f"{op} {f} {top} {empty} {im} {before:04x} {after:04x} {flags:04x} {tags:04x} {value}"
        if rows[i] != expected:
            raise ValueError(f"row {i}: expected {expected}; observed {rows[i]}")
    digest = hashlib.sha256(("\n".join(rows) + "\n").encode("ascii")).hexdigest()
    print(f"valid={counts[0]} masked={counts[1]} pending={counts[2]} sha256_lf={digest}")


if __name__ == "__main__":
    check(Path(sys.argv[1]))
