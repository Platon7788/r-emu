"""Print observations from the three fixed Win32 subjects (no external code input)."""
import struct
import subprocess
import sys

MAGIC = 0x32504552
SOURCES = (0, 7, 0xfff7, 0xfff8, 0xfffc, 0xffff, 0x1234fffc,
           0xffff0000, 0xfffffff8, 0xffffffff)
FLAGS = (0x202, 0x6d7, 0xa02, 0xed7)
ENCODINGS = (b'\xce', bytes.fromhex('648d4608'), bytes.fromhex('64678d4408'))

def requests():
    for op in range(3):
        for si in SOURCES:
            for flags in FLAGS:
                yield op, si ^ 0x6ee6ff00, si ^ 0xa5a5a5a5, si, si ^ 0x7f7f7f7f, flags

def main(exe):
    rows = list(requests())
    frames = b''.join(struct.pack('<8I', MAGIC, i, *row) for i, row in enumerate(rows))
    data = subprocess.run([exe], input=frames, capture_output=True, check=True, timeout=30).stdout
    assert len(data) == 16 + 72*len(rows) + 8
    assert struct.unpack_from('<4I', data) == (MAGIC, 0x18000000, 0x14c, 0x8664)
    assert struct.unpack_from('<2I', data, len(data)-8) == (MAGIC, len(rows))
    for i, (op, ax, cx, si, di, flags) in enumerate(rows):
        offset = 16+i*72
        r = struct.unpack_from('<18I', data, offset)
        expected = ENCODINGS[op]
        assert r[:4] == (MAGIC, i, op, len(expected))
        assert data[offset+64:offset+64+len(expected)] == expected
        site, record, pc, code = r[4:8]
        assert pc == site + len(expected)
        assert (code,record) == ((0xc0000095,site) if op == 0 and flags & 0x800 else (0,0))
        assert r[13] == 0 and (r[14]&3, r[15]&3) == (3,3)
        print(op, expected.hex(), ax,cx,si,di,flags,site,record,pc,code,*r[8:13])

if __name__ == '__main__':
    main(sys.argv[1])
