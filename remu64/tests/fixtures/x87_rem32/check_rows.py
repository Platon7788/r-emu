"""Independently check the fixed PE32 capture; no emulator or third-party modules."""
from fractions import Fraction
from itertools import product
from pathlib import Path
import sys

J = 1 << 63
VALUES = [(0, 0), (0, 0x8000), (J, 0x3fff), (J, 0xbfff), (J, 0x7fff),
          (J, 0xffff), (J | (1 << 62) | 0x33, 0x7fff), (J+2, 0x7fff),
          (1, 0), (J | (3 << 61), 0x4001), (J | (1 << 60), 0xc001),
          (J+1, 0), (1, 0x3fff), (1, 0x7fff), (0, 0x7fff), (J, 0),
          (J, 1), (J+1, 1), (J-1, 0), (2, 0), (0, 0)]
MASKS = [0x037f, 0x037e, 0x037d, 0x037c, 0x036f, 0x036d, 0x035f]

def number(sig, se):
    return (-1 if se >> 15 else 1) * sig * Fraction(2)**(max(1, se & 0x7fff)-16383-63)

def check(path):
    lines = path.read_text().splitlines()
    for ids, line in zip(product(range(2), range(21), range(21), range(7)), lines, strict=True):
        f = line.split()
        assert tuple(map(int, f[:4])) == ids and len(f) == 8, line
        op, i, j, p = ids
        sw, sig, se, tags = (int(t, 16) for t in f[4:])
        empty = 20 in (i, j)
        unsupported = i in (12, 13, 14) or j in (12, 13, 14)
        nan = i in (6, 7) or j in (6, 7)
        invalid = empty or unsupported or 7 in (i, j) or (not nan and (i in (4, 5) or j in (0, 1)))
        denormal = not invalid and not nan and (i in (8, 11, 15, 18, 19) or j in (8, 11, 15, 18, 19))
        flags = (0x41 if empty else 1) if invalid else (2 if denormal else 0)
        pre = bool(flags & 3 & ~MASKS[p])
        expected_tags = (0x80 if j != 20 else 0) | (0x40 if i != 20 or not pre else 0)
        assert tags == expected_tags and sw & 0x3800 == 0x3000, line
        if pre:
            if i != 20:
                assert (sig, se) == VALUES[i], line
        elif empty or unsupported or (invalid and not nan):
            assert (sig, se) == (J | J >> 1, 0xffff) and not sw & 0x400, line
        elif nan:
            n = 6 if 6 in (i, j) else 7
            assert (sig, se) == (VALUES[n][0] | J >> 1, 0x7fff), line
        else:
            a = number(*VALUES[i])
            b = None if j in (4, 5) else number(*VALUES[j])
            partial = bool(sw & 0x400)
            if not partial:
                q = (int(a / b) if op == 0 else round(a / b)) if b is not None else 0
                expected = a - q*b if b is not None else a
                qbits = abs(q) & 7
                actual_q = (sw >> 9 & 1) | ((sw >> 14 & 1) << 1) | ((sw >> 8 & 1) << 2)
                assert actual_q == qbits, line
                if expected and abs(expected) < Fraction(2)**-16382 and not MASKS[p] & 16:
                    flags |= 16
                scale = 24576 if flags & 16 else 0
                assert number(sig, se) == expected * Fraction(2)**scale, line
                if expected == 0:
                    assert se == VALUES[i][1] & 0x8000, line
            else:
                assert b is not None and b != 0 and a != 0, line
                # A partial step subtracts an integer multiple of the divisor;
                # implementation-dependent low quotient bits are not an answer.
                # If an intermediate wraps for unmasked underflow, unscale it.
                if sw & 16:
                    assert not MASKS[p] & 16, line
                    flags |= 16
                rem = number(sig, se) * Fraction(2)**(-24576 if flags & 16 else 0)
                q = (a-rem)/b
                assert q.denominator == 1 and abs(rem)*2**31 <= abs(a), line
        if flags & 0x3f & ~MASKS[p]:
            flags |= 0x8080
        assert sw & 0x80ff == flags, line
    print(f"{len(lines)} native observations verified")

if __name__ == "__main__":
    check(Path(sys.argv[1]))
