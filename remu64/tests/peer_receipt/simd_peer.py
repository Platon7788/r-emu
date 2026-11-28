"""Measure eight fixed legacy SSE2 operations or replay a saved Windows peer receipt.
A reported disagreement is data, not permission to time the workload.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys

from collect_unicorn_shapes import approved_backend

HERE = Path(__file__).resolve().parent
TABLE = HERE / "simd-state.tsv"
TABLE_SHA = "8dddd93536836054e6e46b130e1cf25cdc7b8b350b85ba815932c8ff54a259c0"
CORE = "010d85dce84b8f6ffaec3d5420f1b5f7768f859eb831be574c7da23e656ee8f1"
BASE = 0x10000
HIGH = 0x13579bdf2468ace0
MASK64 = (1 << 64) - 1
MASK128 = (1 << 128) - 1
SCHEMA = "remu64.fixed-sse2-peer.v1"


def fixtures():
    text = TABLE.read_text(encoding="utf-8")
    if hashlib.sha256(text.encode()).hexdigest() != TABLE_SHA:
        raise ValueError("unexpected numerical fixture")
    for line in text.splitlines():
        if line and not line.startswith("#"):
            name, code, *values = line.split("\t")
            if code not in ("f20f59c1", "f20f5ec1"):
                raise ValueError("not a fixed scalar SSE2 instruction")
            lhs, rhs, csr, xmm0, xmm1, out_csr, rip = map(lambda v: int(v, 16), values)
            initial = state((MASK128 << 128) | (HIGH << 64) | lhs,
                            (0x5678 << 128) | ((HIGH ^ MASK64) << 64) | rhs, csr, BASE, 0xed7)
            expected = state((MASK128 << 128) | xmm0, (0x5678 << 128) | xmm1, out_csr, rip, 0xed7)
            yield name, bytes.fromhex(code), initial, expected


def state(y0, y1, csr, ip, flags):
    return dict(ymm0=f"{y0:064x}", ymm1=f"{y1:064x}", mxcsr=f"{csr:04x}",
                rip=f"{ip:x}", rflags=f"{flags:x}")


def collect(access):
    if sys.platform != "win32" or sys.maxsize <= 2**32:
        raise ValueError("requires Windows x64 and the pinned wheel")
    identity, new_engine, _, _ = approved_backend(CORE)
    from unicorn import x86_const as x
    regs = [x.UC_X86_REG_YMM0, x.UC_X86_REG_YMM1, x.UC_X86_REG_MXCSR,
            x.UC_X86_REG_RIP, x.UC_X86_REG_RFLAGS]
    rows = []
    for name, code, initial, _ in fixtures():
        e = new_engine()
        e.mem_map(BASE, 4096, 5)
        e.mem_write(BASE, code)
        if access == "guest":
            data = BASE + 0x10000
            e.mem_map(data, 4096, 3)
            e.mem_write(data, int(initial["mxcsr"], 16).to_bytes(4, "little") + bytes.fromhex("efbeadde"))
            for at, modrm, address in [(BASE+16, 0x15, data), (BASE+4, 0x1d, data+4)]:
                e.mem_write(at, bytes([0x0f, 0xae, modrm]) + (address-at-7).to_bytes(4, "little", signed=True))
            e.emu_start(BASE+16, BASE+23, timeout=0, count=1)
        for reg, val in zip(regs, initial.values(), strict=True):
            if access == "guest" and reg == x.UC_X86_REG_MXCSR:
                continue
            e.reg_write(reg, int(val, 16))
        def snapshot():
            return state(*(e.reg_read(reg) for reg in regs))

        before = snapshot()
        if before != initial:
            raise ValueError(f"{name}: initial state not representable")
        e.emu_start(BASE, BASE + 4, timeout=0, count=1)
        row = dict(id=name, code=code.hex(), before=before, after=snapshot())
        if access == "guest":
            e.emu_start(BASE+4, BASE+11, timeout=0, count=1)
            if e.reg_read(x.UC_X86_REG_RIP) != BASE+11 or int.from_bytes(e.mem_read(data, 4), "little") != int(initial["mxcsr"], 16):
                raise ValueError(f"{name}: guest store did not finish with input intact")
            row["stored_mxcsr"] = f"{int.from_bytes(e.mem_read(data+4, 4), 'little'):04x}"
        rows.append(row)
    return dict(schema=SCHEMA, access=access, fixture_sha256=TABLE_SHA, engine=identity, rows=rows)


def unique(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError(f"duplicate key: {k}")
        result[k] = v
    return result


def compare(receipt):
    from peer_shapes import CORE_VERSION
    engine = dict(name="Unicorn", binding="2.1.4", native_version=CORE_VERSION,
                  arch="x86-64", core_sha256=CORE)
    if (not isinstance(receipt, dict) or set(receipt) != {"schema", "access", "engine", "fixture_sha256", "rows"}
            or receipt["access"] not in ("register", "guest") or receipt["schema"] != SCHEMA or receipt["fixture_sha256"] != TABLE_SHA
            or receipt["engine"] != engine or not isinstance(receipt["rows"], list)):
        raise ValueError("wrong receipt schema, fixture or engine")
    differences = {}
    matches = []
    for (name, code, initial, expected), row in zip(fixtures(), receipt["rows"], strict=True):
        guest = receipt["access"] == "guest"
        keys = {"id", "code", "before", "after"} | ({"stored_mxcsr"} if guest else set())
        if (not isinstance(row, dict) or set(row) != keys or row["id"] != name
                or row["code"] != code.hex() or row["before"] != initial
                or not isinstance(row["after"], dict) or set(row["after"]) != set(expected)):
            raise ValueError(f"{name}: malformed row or mismatched input")
        diff = {}
        observed = dict(row["after"])
        if guest:
            expected["stored_mxcsr"] = expected["mxcsr"]
            observed["stored_mxcsr"] = row["stored_mxcsr"]
        for k, want in expected.items():
            got = observed[k]
            width = {"ymm0": 64, "ymm1": 64, "rip": 16, "rflags": 16, "mxcsr": 8, "stored_mxcsr": 8}[k]
            if (not isinstance(got, str) or not 1 <= len(got) <= width
                    or any(ch not in "0123456789abcdef" for ch in got)):
                raise ValueError(f"{name}: invalid {k}")
            canonical = {"ymm0": "064x", "ymm1": "064x", "mxcsr": "04x", "stored_mxcsr": "04x"}.get(k, "x")
            if got != format(int(got, 16), canonical):
                raise ValueError(f"{name}: noncanonical {k}")
            if got != want:
                diff[k] = {"reference": want, "peer": got}
        if diff:
            differences[name] = diff
        else:
            matches.append(name)
    return dict(matched=matches, differences=differences, timing_eligible=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--collect", action="store_true")
    group.add_argument("--compare", type=Path)
    parser.add_argument("--access", choices=["register", "guest"], default="register", help="collection method")
    args = parser.parse_args()
    try:
        if args.collect:
            result = collect(args.access)
        else:
            result = compare(json.loads(args.compare.read_bytes(), object_pairs_hook=unique))
        print(json.dumps(result, indent=2))
        return 1 if result.get("differences") else 0
    except (ValueError, OSError, TypeError, KeyError) as error:
        print(str(error), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
