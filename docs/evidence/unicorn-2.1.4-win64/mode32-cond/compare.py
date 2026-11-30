"""Compare fixed Win32 conditional writes with an approved Unicorn 2.1.4 wheel.
Run at the repository root. Inputs are captured stdout from the named Rust test;
they are observations, not a source of instructions or dynamically loaded code.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

PIN = "010d85dce84b8f6ffaec3d5420f1b5f7768f859eb831be574c7da23e656ee8f1"
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("observations", type=Path)
parser.add_argument("receipt", type=Path)
args = parser.parse_args()
sys.path.insert(0, str(Path("remu64/tests/peer_receipt").resolve(strict=True)))
from collect_unicorn_shapes import approved_backend

identity, _, _, _ = approved_backend(PIN)
import unicorn as uc
from unicorn import x86_const as x

names = ["EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"]
regs = [getattr(x, "UC_X86_REG_" + n) for n in names]
observed = {}
for line in args.observations.read_text().splitlines():
    if not line.startswith("COND32 "):
        continue
    match = re.fullmatch(r"COND32 (\d+) (\d+) (\d+) (\d+) (\d+) (\d+) (\[[\d, ]+\]) (\d+) (\d+)", line)
    if match is None:
        raise ValueError("invalid COND32 row")
    cc, form, bits, sample, ip, flags = map(int, match.groups()[:6])
    key = cc, form, bits, sample
    if key in observed:
        raise ValueError(f"duplicate row {key}")
    observed[key] = [ip, flags, *json.loads(match[7]), int(match[8]), int(match[9])]
if len(observed) != 8192:
    raise ValueError(f"wanted 8192 unique rows, got {len(observed)}")

def mismatch(expected, actual):
    fields = ["EIP", "EFLAGS", *names, "native_EDX", "native_status"]
    return [k for k, a, b in zip(fields, expected, actual, strict=True) if a != b]

digest = hashlib.sha256()
controls = {}
checks = 0
for cc in range(16):
    for form, code in enumerate([bytes([15, 144+cc, 194]), bytes([15, 144+cc, 198]),
                                 bytes([102, 15, 64+cc, 209]), bytes([15, 64+cc, 209])]):
        # No rewriting translated instructions: each code image gets its own engine.
        u = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_32)
        u.mem_map(0x1000, 4096, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        u.mem_write(0x1000, code)
        for bits in range(64):
            flags = 0x202 | sum(1 << b for i, b in enumerate([0, 2, 4, 6, 7, 11]) if bits & (1 << i))
            for sample, (dst, src) in enumerate([(0xcafeabcd, 0x13572468), (0x80217fa5, 0x72bafe39)]):
                initial = [0xa5b6c000 + i for i in range(8)]
                initial[1:3] = [src, dst]
                for reg, value in zip(regs, initial, strict=True):
                    u.reg_write(reg, value)
                u.reg_write(x.UC_X86_REG_EFLAGS, flags)
                u.emu_start(0x1000, 0x1000 + len(code), count=1)
                ef = u.reg_read(x.UC_X86_REG_EFLAGS)
                gpr = [u.reg_read(reg) for reg in regs]
                row = [u.reg_read(x.UC_X86_REG_EIP), ef, *gpr, gpr[2], ef & 0x8d5]
                key = cc, form, bits, sample
                errors = mismatch(observed[key], row)
                if errors:
                    raise ValueError(f"mismatch {key} {errors}: native/Remu {observed[key]}, Unicorn {row}")
                if key == (4, 1, 8, 1):
                    for i, field in [(1, "EFLAGS"), (4, "EDX"), (10, "native_EDX")]:
                        changed = row.copy()
                        changed[i] ^= 0x100
                        if mismatch(observed[key], changed) != [field]:
                            raise ValueError("insensitive comparator: " + field)
                        controls[field] = "rejected"
                digest.update((" ".join(map(str, [*key, *row])) + "\n").encode("ascii"))
                checks += 1
if checks != 8192 or len(controls) != 3:
    raise ValueError("incomplete matrix")
result = dict(checks=checks, rows_sha256=digest.hexdigest(), binding=identity["binding"],
              core_sha256=PIN, guest_mode=32, fields=["EIP", "EFLAGS", *names],
              native_fields=["EDX", "EFLAGS & 0x8d5"], controls=controls, timed=False,
              limits="Register forms only; fixed operands, not the strict differential seeds or census.")
args.receipt.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
print(json.dumps(result))
