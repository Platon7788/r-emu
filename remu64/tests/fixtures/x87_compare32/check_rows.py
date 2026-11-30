"""Verify every fixed PE32 row, using known relations (no host floating-point).
The caller explicitly chooses which C1 profile is being tested. Do not retry
with the other profile upon failure. No measured field is excluded.
"""
import argparse
import hashlib
from pathlib import Path
import struct

INPUTS = [
    (0, 0), (0, 0x8000), (1 << 63, 0x3fff), (1 << 63, 0xbfff),
    (1 << 63, 0x7fff), (1 << 63, 0xffff),
    (0xc000000000000031, 0x7fff), (0xa000000000000021, 0x7fff),
    (0xc000000000000041, 0xffff), (0xa000000000000051, 0xffff),
]
RANK = [0, 0, 1, -1, 2, -2]  # ordered values: -infinity < -1 < zero < +1 < +infinity


def verify(path, profile):
    text = path.read_text(encoding="ascii")
    rows = text.splitlines()
    if len(rows) != 400:
        raise ValueError(f"{len(rows)} rows; expected 400")
    ones = 0
    for i, line in enumerate(rows):
        form, rem = divmod(i, 100)
        a, b = divmod(rem, 10)
        unordered = max(a, b) >= len(RANK)
        flags = (0x45 if unordered else
                 1 if RANK[a] < RANK[b] else 0x40 if RANK[a] == RANK[b] else 0)
        classify = 0x4000 if a < 2 else 0x400 if a < 4 else 0x500 if a < 6 else 0x100
        sign = (INPUTS[a][1] >> 15) << 9
        before = (6 << 11) | classify | sign
        invalid = unordered and (form < 2 or a in (7, 9) or b in (7, 9))
        after = ((6 + (form % 2)) << 11) | classify | (sign if profile == "preserve" else 0) | invalid
        next_value = INPUTS[b if form % 2 else a]
        expected = (f"{form} {a} {b} {before:04x} {after:04x} {flags:04x} "
                    + struct.pack("<QH", *next_value).hex())
        if line != expected:
            raise ValueError(f"row {i}: expected {expected}; observed {line}")
        ones += bool(sign)
    print(f"rows={len(rows)} incoming_c1_set={ones} profile={profile} sha256_lf="
          + hashlib.sha256(text.encode("ascii")).hexdigest())


def verify_empty(path, profile):
    text = path.read_text(encoding="ascii")
    rows = text.splitlines()
    if len(rows) != 256:
        raise ValueError(f"{len(rows)} rows; expected 256")
    faults = 0
    for i, line in enumerate(rows):
        form, rem = divmod(i, 64)
        top, freed = divmod(rem, 8)
        fault = bool(freed & 3)
        faults += fault
        # FXAM on the negated ST(0) reports either normal or empty, and sign.
        cls = 0x4100 if freed & 1 else 0x0400
        before = (top << 11) | cls | 0x0200
        after = (((top + form % 2) % 8) << 11) | cls
        after |= 0x0041 if fault else (0x0200 if profile == "preserve" else 0)
        tags = 0
        for empty_bit, logical_index in [(1, 0), (2, 3), (4, 1)]:
            if freed & empty_bit or (logical_index == 0 and form % 2):
                tags |= 3 << (2 * ((top + logical_index) % 8))
        flags = 0x45 if fault else 1
        expected = f"{form} {top} {freed} {before:04x} {after:04x} {flags:04x} {tags:04x}"
        if line != expected:
            raise ValueError(f"row {i}: expected {expected}; observed {line}")
    print(f"rows={len(rows)} masked_underflows={faults} valid={len(rows)-faults} profile={profile} sha256_lf="
          + hashlib.sha256(text.encode("ascii")).hexdigest())


def verify_unmasked_amd(path):
    # PE32 observation on this AMD host, including flags during a pending
    # exception; NOT a portable contract for the emulator or another CPU.
    text = path.read_text(encoding="ascii")
    rows = text.splitlines()
    if len(rows) != 400:
        raise ValueError(f"{len(rows)} rows; expected 400")
    pending = 0
    for i, line in enumerate(rows):
        form, rem = divmod(i, 100)
        a, b = divmod(rem, 10)
        unordered = max(a, b) >= len(RANK)
        invalid = unordered and (form < 2 or a in (7, 9) or b in (7, 9))
        pending += invalid
        pops = bool(form % 2 and not invalid)
        flags = (0x45 if unordered else
                 1 if RANK[a] < RANK[b] else 0x40 if RANK[a] == RANK[b] else 0)
        classify = 0x4000 if a < 2 else 0x400 if a < 4 else 0x500 if a < 6 else 0x100
        before = (6 << 11) | classify | ((INPUTS[a][1] >> 15) << 9)
        after = before + (int(pops) << 11)
        if invalid:
            after |= 0x8081  # IE + ES + B (pending)
        tag = lambda index: 1 if index < 2 else 0 if index < 4 else 2
        tags = 0x0fff | ((3 if pops else tag(a)) << 12) | (tag(b) << 14)
        expected = f"{form} {a} {b} {before:04x} {after:04x} {flags:04x} {tags:04x}"
        if line != expected:
            raise ValueError(f"row {i}: expected {expected}; observed {line}")
    print(f"rows={len(rows)} pending_invalid={pending} completed={400-pending} sha256_lf="
          + hashlib.sha256(text.encode("ascii")).hexdigest())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rows", type=Path)
    parser.add_argument("--c1", choices=("preserve", "clear"), required=True)
    parser.add_argument("--empty", action="store_true", help="check the freed-tag witness")
    parser.add_argument("--unmasked-amd", action="store_true", help="check the AMD IM=0 capture")
    args = parser.parse_args()
    if args.unmasked_amd:
        if args.empty or args.c1 != "preserve":
            parser.error("--unmasked-amd requires --c1 preserve without --empty")
        verify_unmasked_amd(args.rows)
    else:
        (verify_empty if args.empty else verify)(args.rows, args.c1)
