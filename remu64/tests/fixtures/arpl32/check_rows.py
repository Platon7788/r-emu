"""Independently verify all identities, access details and results of the ARPL PE32 capture."""
from itertools import product
from pathlib import Path
import sys

def verify(path):
    counters = [0, 0, 0]
    for ids, line in zip(product(range(2), range(4), range(2), range(3), range(4),
                                 range(4), range(2)), path.read_text().splitlines(), strict=True):
        f = line.split()
        assert len(f) == 13 and tuple(map(int, f[:7])) == ids, line
        _, pos, page, perm, dst, src, seed = ids
        address = (64, 4094, 4095, 4096)[pos]
        denied = next((b for b in (address, address+1) if b//4096 == page), None)
        adjust = dst < src
        kind = (0 if perm == 2 else 1) if denied is not None and (perm == 2 or (perm == 1 and adjust)) else None
        before = 0 if seed else 0x44
        expected = 0x5a5ac000 | (src if kind is None and adjust else dst)
        after = (before & ~0x40) | (0x40 if adjust else 0) if kind is None else before
        assert int(f[7], 16) == (0xc0000005 if kind is not None else 0), line
        assert (int(f[8]), int(f[9])) == ((kind, denied) if kind is not None else (0, 0)), line
        assert [int(x, 16) for x in f[10:]] == [before, after, expected], line
        counters[0 if kind is None else 1+kind] += 1
    print("1536 rows: success/read fault/write fault =", counters)
if __name__ == "__main__":
    verify(Path(sys.argv[1]))
