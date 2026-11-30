"""Compare fixed arithmetic on pinned Unicorn/Haswell (not a speed test).

From repository root, with the pinned Windows x64 Unicorn Python environment:
  compare.py <REMU64_PRINT_BMI32_ROWS test output> <output.json>
No instruction stream from the capture is executed; only these literals.
"""
import argparse
import hashlib
import gzip
import json
from pathlib import Path
import sys

PIN = "010d85dce84b8f6ffaec3d5420f1b5f7768f859eb831be574c7da23e656ee8f1"
FORMS = [
    ("andn", 0x8c1, "c4e278f2d9"), ("bextr", 0x841, "c4e270f7d8"),
    ("blsi", 0x8c1, "c4e260f3d8"), ("blsmsk", 0x8c1, "c4e260f3d0"),
    ("blsr", 0x8c1, "c4e260f3c8"), ("bzhi", 0x8c1, "c4e270f5d8"),
    ("mulx", 0x8d5, "c4e273f6de"), ("pdep", 0x8d5, "c4e27bf5d9"),
    ("pext", 0x8d5, "c4e27af5d9"), ("rorx", 0x8d5, "c4e37bf0d825"),
    ("sarx", 0x8d5, "c4e272f7d8"), ("shlx", 0x8d5, "c4e271f7d8"),
    ("shrx", 0x8d5, "c4e273f7d8"),
]
N = 320


def input_lines(path):
    # Both the opt-in Cargo log and the committed compressed rows fit comfortably.
    with (gzip.open if path.suffix == ".gz" else open)(path, "rb") as stream:
        data = stream.read(1024*1024 + 1)
    if len(data) > 1024*1024:
        raise ValueError("capture exceeds the fixed corpus limit")
    return data.decode("utf-8-sig").splitlines()


def capture(path):
    headers, rows = {}, {}
    for line in input_lines(path):
        if not line.startswith(("BMI32 ", "BMI32FORM ")):
            continue
        kind, key, *rest = line.split()
        i = int(key)
        if kind == "BMI32FORM":
            name, mask, op = rest
            if i in headers:
                raise ValueError(f"duplicate header {i}")
            headers[i] = name, int(mask, 16), op
        else:
            draw = int(rest.pop(0))
            nums = tuple(int(v, 16) for v in rest)
            if (i, draw) in rows or len(nums) != 13 or not all(0 <= n <= 0xffffffff for n in nums):
                raise ValueError(f"invalid row {i}:{draw}")
            rows[i, draw] = nums
    if headers != dict(enumerate(FORMS)) or rows.keys() != {(i,j) for i in headers for j in range(N)}:
        raise ValueError("incomplete or different BMI corpus")
    return rows


def compare(path):
    rows = capture(path)
    sys.path.insert(0, str(Path("remu64/tests/peer_receipt").resolve(strict=True)))
    from collect_unicorn_shapes import approved_backend
    approved_backend(PIN)
    import unicorn as uc
    from unicorn import x86_const as x
    regs = [x.UC_X86_REG_EAX,x.UC_X86_REG_ECX,x.UC_X86_REG_EDX,x.UC_X86_REG_EBX,
            x.UC_X86_REG_ESP,x.UC_X86_REG_EBP,x.UC_X86_REG_ESI,x.UC_X86_REG_EDI]
    result = dict(core_sha256=PIN,version=uc.__version__,mode="x86-32",cpu="Haswell",
                  rows_sha256=hashlib.sha256(("\n".join(s for s in input_lines(path) if s.startswith(("BMI32 ", "BMI32FORM ")))+"\n").encode()).hexdigest(),
                  compared="8 GPRs, EIP, defined arithmetic flags and DF", forms={})
    for i, (name, mask, hexcode) in enumerate(FORMS):
        code = bytes.fromhex(hexcode)
        engine = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_32)
        engine.ctl_set_cpu_model(x.UC_CPU_X86_HASWELL)
        engine.mem_map(0x1000,4096)
        engine.mem_write(0x1000,code)
        report = result["forms"][name] = dict(matched=0, mismatches=0, errors=0)
        for draw in range(N):
            row = rows[i,draw]
            initial = row[:8]
            flags, ebx, ecx, status, end = row[8:]
            if flags & ~0xed7 or flags & 0x202 != 0x202 or status & ~(mask|0x400) or end != 0x1000+len(code):
                raise ValueError(f"invalid flags or boundary at {i}:{draw}")
            expected = [*initial,end,status]
            expected[3], expected[1] = ebx, ecx
            for reg, v in zip(regs, initial):
                engine.reg_write(reg, v)
            engine.reg_write(x.UC_X86_REG_EFLAGS, flags)
            try:
                engine.emu_start(0x1000,end,count=1)
            except uc.UcError as err:
                report["errors"] += 1
                report.setdefault("first_error", {"draw":draw,"error":str(err)})
                continue
            actual = [engine.reg_read(reg) for reg in regs] + [
                engine.reg_read(x.UC_X86_REG_EIP), engine.reg_read(x.UC_X86_REG_EFLAGS) & (mask|0x400)]
            if actual == expected:
                report["matched"] += 1
            else:
                report["mismatches"] += 1
                report.setdefault("first_difference", {"draw":draw,"expected":expected,"actual":actual})
    result["matched"] = sum(v["matched"] for v in result["forms"].values())
    return result


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("capture",type=Path)
    ap.add_argument("result",type=Path)
    args = ap.parse_args()
    obs = compare(args.capture)
    args.result.write_text(json.dumps(obs,indent=2)+"\n",encoding="utf-8")
    print(f"matched {obs['matched']}/{len(FORMS)*N}, no timing")
    sys.exit(0 if obs["matched"] == len(FORMS)*N else 1)
