"""Verify the bounded MSVC buffer-mix experiment, not arbitrary PE images.

Run after the four source-built variants and native/Remu rows have been collected.
The only guest bytes mapped as code here are this fixture's compiled .text section.
"""
import argparse
import csv
import hashlib
import json
import struct
import sys
from pathlib import Path

KEYS = (0, 1, 31, 0x80000000, 0xFFFFFFFF)
SIZES = (0, 1, 7, 16)
MASK = 2**32 - 1
PIN = "010d85dce84b8f6ffaec3d5420f1b5f7768f859eb831be574c7da23e656ee8f1"
DATA, STACK, STOP = 0x26000FF8, 0x27000000, 0x28000000
TAGS = ("32-Od", "32-O2", "64-Od", "64-O2")


def digest(b):
    return hashlib.sha256(b).hexdigest()


def seeds(key):
    return [(i * 0x10203041 & MASK) ^ key for i in range(18)]


def model(words, key, n):
    total = key ^ 0xA5C39E17
    for i, word in enumerate(words[1:n + 1]):
        v = (total + word) & MASK
        # Rotate using a doubled word and a single right shift.
        rot = (((v << 32) | v) >> (32 - ((i + key) % 32))) & MASK
        words[1 + i] = rot ^ 0x9E3779B9 if ((v ^ key) % 2) else (rot + 0x7F4A7C15) & MASK
        total = ((total ^ words[1 + i]) * 33 + i) & MASK
    return total


def expected_rows():
    rows = {}
    for k, seed in enumerate(KEYS):
        for s, length in enumerate(SIZES):
            key, n, words = seed, length, seeds(seed)
            for step in (0, 1):
                result = model(words, key, n)
                rows[k, s, step] = (result, *words)
                key, n = result ^ 0x55555555, 16 - n
    return rows


def load_rows(path):
    rows = {}
    for row in csv.reader(path.read_text().splitlines()):
        if len(row) != 22:
            raise ValueError(f"{path.name}: incomplete state")
        key = tuple(map(int, row[:3]))
        if key in rows or any(len(x) != 8 or any(c not in "0123456789abcdef" for c in x) for x in row[3:]):
            raise ValueError(f"{path.name}: duplicated row or invalid word")
        rows[key] = tuple(int(x, 16) for x in row[3:])
    return rows


def match(tag, want, got):
    if got.keys() != want.keys():
        raise ValueError(f"{tag}: case set mismatch")
    for pos, ref in want.items():
        if got[pos] != ref:
            raise ValueError(f"{tag}: incorrect return or buffer at {pos}")


def text_fixture(blob, width, rva):
    pe, = struct.unpack_from("<I", blob, 0x3c)
    if blob[pe:pe+4] != b"PE\0\0":
        raise ValueError("not a PE fixture")
    machine, count = struct.unpack_from("<HH", blob, pe + 4)
    opt_size, = struct.unpack_from("<H", blob, pe + 20)
    opt = pe + 24
    magic, = struct.unpack_from("<H", blob, opt)
    if (machine, magic) != ((0x14c, 0x10b) if width == 32 else (0x8664, 0x20b)):
        raise ValueError("wrong machine")
    base, = struct.unpack_from("<I" if width == 32 else "<Q", blob, opt + (28 if width == 32 else 24))
    sections = [blob[opt+opt_size+i*40:opt+opt_size+(i+1)*40] for i in range(count)]
    [sec] = [s for s in sections if s[:8] == b".text\0\0\0"]
    size, va, raw_size, offset = struct.unpack_from("<IIII", sec, 8)
    if not (0 < size <= raw_size and va <= rva < va + size and offset + raw_size <= len(blob)):
        raise ValueError("entry outside initialized fixture code")
    code = blob[offset:offset+size]
    return base+va, base+rva, code


def peer(blob, width, rva):
    import unicorn as u
    from unicorn import x86_const as x
    start, entry, code = text_fixture(blob, width, rva)
    e = u.Uc(u.UC_ARCH_X86, u.UC_MODE_32 if width == 32 else u.UC_MODE_64)
    e.mem_map(start, (len(code) + 4095) & ~4095, u.UC_PROT_READ | u.UC_PROT_EXEC)
    e.mem_write(start, code)
    e.mem_map(DATA & ~4095, 8192, u.UC_PROT_READ | u.UC_PROT_WRITE)
    e.mem_map(STACK, 0x10000, u.UC_PROT_READ | u.UC_PROT_WRITE)
    e.mem_map(STOP, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
    sp0 = STACK + 0x8000 - width // 8
    rows = {}
    for k, seed in enumerate(KEYS):
        for s, length in enumerate(SIZES):
            e.mem_write(DATA, struct.pack("<18I", *seeds(seed)))
            key, n = seed, length
            for step in (0, 1):
                if width == 32:
                    sp, ip = x.UC_X86_REG_ESP, x.UC_X86_REG_EIP
                    e.mem_write(sp0, struct.pack("<4I", STOP, DATA + 4, n, key))
                else:
                    sp, ip = x.UC_X86_REG_RSP, x.UC_X86_REG_RIP
                    e.mem_write(sp0, struct.pack("<Q", STOP) + bytes(32))
                    for reg, arg in zip((x.UC_X86_REG_RCX, x.UC_X86_REG_RDX, x.UC_X86_REG_R8), (DATA+4, n, key)):
                        e.reg_write(reg, arg)
                e.reg_write(sp, sp0)
                e.emu_start(entry, STOP, count=10000)
                if e.reg_read(ip) != STOP or e.reg_read(sp) != sp0 + width // 8:
                    raise ValueError("did not return through expected ABI frame")
                ret = e.reg_read(x.UC_X86_REG_EAX)
                rows[k, s, step] = (ret, *struct.unpack("<18I", e.mem_read(DATA, 72)))
                key, n = ret ^ 0x55555555, 16 - n
    return rows, code


def main():
    p = argparse.ArgumentParser()
    for name in ("repo", "site", "run"):
        p.add_argument(name, type=Path)
    a = p.parse_args()
    sys.path[:0] = [str(a.site.resolve()), str((a.repo/"remu64/tests/peer_receipt").resolve())]
    from collect_unicorn_shapes import approved_backend
    identity, *_ = approved_backend(PIN)
    build = json.loads((a.run/"build.json").read_bytes())
    if set(build["variants"]) != set(TAGS):
        raise ValueError("missing compiler variant")
    want, report = expected_rows(), {}
    source = Path(__file__).resolve().parent
    for tag in TAGS:
        width = int(tag[:2])
        info = build["variants"][tag]
        blob = (a.run/tag/"arith_fixture.dll").read_bytes()
        if digest(blob) != info["dll"]:
            raise ValueError("DLL changed since native run")
        before = json.loads((a.run/tag/"native-identity.json").read_bytes())
        pins = {
            "dll": a.run/tag/"arith_fixture.dll", "runner": a.run/tag/"native.exe",
            "exports": a.run/tag/"exports.txt", "compile_recipe": a.run/tag/"compile.cmd",
            "c_source": source/"arith.c", "caller_source": source/"native.c",
            "stdout": a.run/(tag+"-native.out"),
        }
        if before != {key: digest(path.read_bytes()) for key, path in pins.items()}:
            raise ValueError(f"{tag}: native-run inputs or output changed")
        if (info["native"] != before["runner"] or info["native_stdout"] != before["stdout"]
                or info["remu_stdout"] != digest((a.run/(tag+"-remu.out")).read_bytes())):
            raise ValueError(f"{tag}: build receipt did not pin the observed caller outputs")
        uc, code = peer(blob, width, info["rva"])
        def table(engine):
            return load_rows(a.run/(tag+"-"+engine+".out"))
        match(tag+"/native", want, table("native"))
        match(tag+"/remu", want, table("remu"))
        match(tag+"/unicorn", want, uc)
        out = "".join(",".join([*map(str, k), *(f"{n:08x}" for n in v)])+"\n" for k,v in uc.items())
        (a.run/(tag+"-unicorn.csv")).write_text(out, encoding="ascii")
        report[tag] = dict(dll=info["dll"], text_sha256=digest(code), text_bytes=len(code), calls=len(uc))
    if len({v["text_sha256"] for v in report.values()}) != len(TAGS):
        raise ValueError("did not exercise four different compiler outputs")
    bad = (0, 0, 1)
    # Test the comparison itself: corrupt the result, an untouched guard, a
    # middle output word, and the final guard of the second, nonempty call.
    for index in (0, 1, 9, 18):
        altered = uc.copy()
        v = list(altered[bad]); v[index] ^= 1; altered[bad] = tuple(v)
        try:
            match("negative", want, altered)
        except ValueError as exc:
            if str(bad) not in str(exc):
                raise
        else:
            raise RuntimeError("comparator accepted corrupted state")
    print(json.dumps(dict(variants=report, unicorn=identity, negative_controls=4,
                          projection="uint32 return and all 18 buffer/guard words after each call",
                          timing=False, release=False), indent=2))


if __name__ == "__main__":
    main()
