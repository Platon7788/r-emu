"""Replay the opt-in Win32 BCD observations on the pinned peer. No timing."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

PIN = "010d85dce84b8f6ffaec3d5420f1b5f7768f859eb831be574c7da23e656ee8f1"
FORMS = [(bytes.fromhex(op), mask) for op, mask in
         [("37", 0x11), ("3f", 0x11), ("27", 0xd5), ("2f", 0xd5),
          ("d4 0a", 0xc4), ("d4 07", 0xc4), ("d5 0a", 0xc4), ("d5 07", 0xc4)]]


def read_rows(path):
    rows = {}
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        if not line.startswith("BCD32 "):
            continue
        form, flags, eax, result, out_flags, ip = map(int, line.split()[1:])
        key = form, flags, eax & 255
        if key in rows:
            raise ValueError(f"duplicate {key}")
        rows[key] = (eax, result, out_flags, ip)
    expected = {(f, c, al) for f in range(8) for c in (0, 1, 16, 17) for al in range(256)}
    if rows.keys() != expected:
        raise ValueError("missing or unexpected BCD32 inputs")
    return rows


def compare(path):
    rows = read_rows(path)
    sys.path.insert(0, str(Path("remu64/tests/peer_receipt").resolve(strict=True)))
    from collect_unicorn_shapes import approved_backend
    identity, _, _, _ = approved_backend(PIN)
    import unicorn
    from unicorn import x86_const as x
    digest = hashlib.sha256()
    mismatches = [0] * len(FORMS)
    first = []
    for form, (code, mask) in enumerate(FORMS):
        u = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_32)
        u.mem_map(0x1000, 4096)
        u.mem_write(0x1000, code)
        for incoming in (0, 1, 16, 17):
            for al in range(256):
                ax = ((37 * al + 11) % 256) << 8 | al
                eax = ((((ax << 7 | ax >> 9) & 65535) ^ 0xa55a) << 16) | ax
                initial, result, status, ip = rows[form, incoming, al]
                if initial != eax or status & ~mask or ip != 0x1000 + len(code):
                    raise ValueError(f"unexpected input, mask, or endpoint: {(form, incoming, al)}")
                u.reg_write(x.UC_X86_REG_EAX, eax)
                u.reg_write(x.UC_X86_REG_EFLAGS, 0x202 | incoming)
                u.emu_start(0x1000, ip, count=1)
                peer = (u.reg_read(x.UC_X86_REG_EAX), u.reg_read(x.UC_X86_REG_EFLAGS) & mask,
                        u.reg_read(x.UC_X86_REG_EIP))
                if peer != (result, status, ip):
                    if not mismatches[form]:
                        first.append(dict(form=form, eax=eax, incoming=incoming,
                                          native_and_remu=[result, status, ip], peer=peer))
                    mismatches[form] += 1
                digest.update(f"{form} {incoming} {eax} {result} {status} {ip} {peer}\n".encode())
    return dict(inputs=len(rows), matched=len(rows)-sum(mismatches), mismatch_by_form=mismatches,
                first_mismatches=first, rows_sha256=digest.hexdigest(), core_sha256=PIN,
                timed=False, scope="EAX, architecturally defined status flags and guest EIP; not the full differential context")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("observations", type=Path)
    parser.add_argument("receipt", type=Path)
    args = parser.parse_args()
    result = compare(args.observations)
    args.receipt.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result))
    sys.exit(0 if result["matched"] == result["inputs"] else 1)
