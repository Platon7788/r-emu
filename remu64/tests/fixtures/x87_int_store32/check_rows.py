"""Check the AMD x86 capture using exact rational arithmetic, not host floats."""
from fractions import Fraction
from itertools import product
from pathlib import Path
import hashlib
import math
import sys


# Describe finite inputs mathematically, independently of the C literals.
# Require exact encodings as well for zeros, special values and denormals.
HALF = Fraction(1, 2)
EPS = Fraction(1, 1 << 63)
VALUES = [0, 0, 1, -1, HALF, -HALF, 3*HALF, -3*HALF, 5*HALF, -5*HALF,
          None, None, 1+EPS, -1-EPS, None, None, None, None,
          (1<<15)-HALF, -(1<<15)-HALF, (1<<31)-HALF, -(1<<31)-HALF,
          (1<<63)-HALF, -(1<<63), -(1<<63)-1, -3*HALF]
RAW = {0: (0,0), 1: (0,0x8000), 10: (1,0), 11: (1,0x8000),
       14: (0xc00000000000001f,0x7fff), 15: ((1<<63)+1,0x7fff),
       16: (1<<63,0x7fff), 17: (1,0x4000)}


def check(path):
    rows = path.read_text(encoding="ascii").splitlines()
    if len(rows) != 8 * 4 * 4 * 26:
        raise ValueError(f"unexpected number of rows: {len(rows)}")
    inputs = []
    counts = [0, 0, 0]
    for i, (op, rc, profile, index) in enumerate(product(range(8), range(4), range(4), range(26))):
        fields = rows[i].split()
        sig, se = (int(s, 16) for s in fields[4:6])
        if i < 26:
            exp = se & 0x7fff
            if index in RAW:
                same = (sig, se) == RAW[index]
            else:
                value = (-1 if se >> 15 else 1) * sig * Fraction(2)**(exp-16383-63)
                same = 0 < exp < 0x7fff and sig >> 63 == 1 and value == VALUES[index]
            if not same:
                raise ValueError(f"wrong binary80 operand at index {index}")
            inputs.append((sig, se))
        if fields[:4] != list(map(str, (op, rc, profile, index))) or (sig, se) != inputs[index]:
            raise ValueError(f"case identity differs: row {i}")
        width = [2, 4, 2, 4, 8, 2, 4, 8][op]
        limit = 1 << (width * 8 - 1)
        sign, exp = se >> 15, se & 0x7fff
        empty = index == 25
        nonfinite = exp == 0x7fff or bool(exp and not sig >> 63)
        cls = (0x4100 if empty else (0x100 if sig != 1 << 63 else 0x500)
               if exp == 0x7fff else 0 if nonfinite else 0x4000 if not sig
               else 0x4400 if not exp else 0x400)
        before = 0x3800 | cls | (sign << 9) | (0x21 if profile == 3 else 0)
        invalid, inexact, inc = nonfinite or empty, False, False
        value = -limit
        if not invalid:
            source = (-1 if sign else 1) * sig * Fraction(2) ** (max(exp, 1) - 16383 - 63)
            rounded = (round, math.floor, math.ceil, math.trunc)[3 if op >= 5 else rc](source)
            invalid = not -limit <= rounded < limit
            if not invalid:
                value, inexact, inc = rounded, rounded != source, abs(rounded) > abs(source)
        invalid_pending = invalid and profile == 1
        precision_pending = inexact and profile == 2
        pending = invalid_pending or precision_pending
        popped = op >= 2 and not invalid_pending
        after = (before & ~0x3a00) | (0 if popped else 0x3800) | (int(inc) << 9)
        after |= int(invalid) | (int(inexact) << 5) | (int(empty) << 6) | (0x8080 if pending else 0)
        tag = 3 if popped or empty else 1 if not sig else 2 if nonfinite or not exp else 0
        tags = 0x3fff | tag << 14
        stored = bytes([0xa5]) * 8 if invalid_pending else value.to_bytes(width,"little",signed=True) + bytes([0xa5])*(8-width)
        expected = f"{before:04x} {after:04x} {tags:04x} {stored.hex()}"
        if " ".join(fields[6:]) != expected:
            raise ValueError(f"row {i}: expected {expected}; observed {rows[i]}")
        counts[1 if invalid_pending else 2 if precision_pending else 0] += 1
    print(f"rows={len(rows)} completed={counts[0]} pending_invalid={counts[1]} pending_precision={counts[2]} sha256_lf="
          + hashlib.sha256(("\n".join(rows)+"\n").encode("ascii")).hexdigest())


if __name__ == "__main__":
    check(Path(sys.argv[1]))
