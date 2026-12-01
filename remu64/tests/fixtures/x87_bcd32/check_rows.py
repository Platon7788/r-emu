"""Check the AMD x86 capture using exact rational arithmetic, not host floats."""
from fractions import Fraction
from itertools import product
from pathlib import Path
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


LIMIT = 10**18
VALUES[25:25] = [sign * (LIMIT - Fraction(k, 16)) for k in (24,16,8,1,0) for sign in (1,-1)]


def check(path):
    rows = path.read_text(encoding="ascii").splitlines()
    if len(rows) != 4*4*36:
        raise ValueError(f"unexpected number of rows: {len(rows)}")
    counts = [0]*3
    for i, (rc, profile, index) in enumerate(product(range(4),range(4),range(36))):
        fields = rows[i].split()
        if len(fields)!=9 or fields[:3]!=list(map(str,(rc,profile,index))):
            raise ValueError(f"bad row identity: {i}")
        sig, se = (int(s,16) for s in fields[3:5])
        sign, exp = se >> 15, se & 0x7fff
        nonfinite = exp==0x7fff or bool(exp and not sig>>63)
        val = (-1 if sign else 1)*sig*Fraction(2)**(max(exp,1)-16383-63)
        if index in RAW:
            right = (sig,se)==RAW[index]
        else:
            right = exp not in (0,0x7fff) and sig>>63==1 and val==VALUES[index]
        if not right:
            raise ValueError(f"wrong input: row {i}")
        empty = index==35
        cls = (0x4100 if empty else (0x100 if sig != 1 << 63 else 0x500)
               if exp == 0x7fff else 0 if nonfinite else 0x4000 if not sig
               else 0x4400 if not exp else 0x400)
        before = 0x3800 | cls | (sign<<9) | (0x21 if profile==3 else 0)
        rounded = (round,math.floor,math.ceil,math.trunc)[rc](val)
        invalid = nonfinite or empty or abs(rounded)>=LIMIT
        inexact = not invalid and val!=rounded
        up = inexact and abs(rounded)>abs(val)
        nopop = invalid and profile==1
        pending = nopop or (inexact and profile==2)
        after = (before & ~0x3a00) | (0x3800 if nopop else 0) | (int(up)<<9)
        after |= int(invalid) | (int(inexact)<<5) | (int(empty)<<6) | (0x8080 if pending else 0)
        tag = 3 if not nopop or empty else 1 if not sig else 2 if nonfinite or not exp else 0
        tags = 0x3fff | (tag<<14)
        digits = bytes.fromhex(f"{abs(rounded):018d}")[::-1]+bytes([sign<<7]) if not invalid else bytes.fromhex("00000000000000c0ffff")
        stored = bytes([0xa5])*10 if nopop else digits
        expected = f"{before:04x} {after:04x} {tags:04x} {stored.hex()}"
        if " ".join(fields[5:])!=expected:
            raise ValueError(f"row {i}: expected {expected}; observed {fields[5:]}")
        counts[1 if nopop else 2 if pending else 0]+=1
    print(f"{len(rows)} rows; completed, invalid pending, precision pending: {counts}")


def check_access(path):
    rows = path.read_text(encoding="ascii").splitlines()
    if len(rows) != 270:
        raise ValueError(f"expected 270 destination probes, got {len(rows)}")
    for number, (op,ro,mask,idx) in enumerate(product(range(9),range(2),range(3),range(5))):
        fields=rows[number].split()
        if len(fields)!=7 or fields[:4]!=list(map(str,(op,ro,mask,idx))):
            raise ValueError(f"wrong identity on access row {number}")
        code,sw,first=fields[4:]
        if code!=("c0000005" if ro else "00000000"):
            raise ValueError(f"unexpected exception {code} at {number}")
        if (ro or (mask==1 and idx>=2)) and first!="a5":
            raise ValueError(f"data changed despite suppressed store at {number}")
    print("270 native access rows; 135 read-only faults")


if __name__=="__main__":
    if len(sys.argv)==3 and sys.argv[1]=="--access":
        check_access(Path(sys.argv[2]))
    else:
        check(Path(sys.argv[1]))
