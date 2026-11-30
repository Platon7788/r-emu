"""Independent integer-math replay for the fixed Mode32 worker (Windows x64).
Run in an x64 Developer Command Prompt under the repository host lock.
Uses only the checked-in worker source; no samples, network or timing.
"""
import hashlib
import json
from pathlib import Path
import random
import struct
import subprocess
import tempfile

MAGIC = 0x37574858
INC32, INC16, GROUP1, BCD = 31, 47, 63, 71
ESP = 0x20000C00
ROW_SIZE = 3308


def arithmetic(lhs, rhs, carry_in, bits, subtract):
    """Result, carry/borrow, signed overflow, and nibble carry/borrow."""
    modulus = 1 << bits
    sign = modulus >> 1

    def signed(x):
        return x - modulus if x & sign else x

    def widened(a, b):
        return a - b - carry_in if subtract else a + b + carry_in

    wide = widened(lhs, rhs)
    return (wide % modulus, not 0 <= wide < modulus,
            not -sign <= widened(signed(lhs), signed(rhs)) < sign,
            not 0 <= widened(lhs & 15, rhs & 15) <= 15)


def inputs():
    for form in range(INC32, GROUP1):
        bits = 32 if form < INC16 else 16
        sign = 1 << (bits - 1)
        edges = [0, 1, 14, 15, 16, 127, 128, sign - 1, sign, 2 * sign - 2, 2 * sign - 1]
        # The worker always installs its fixed guest ESP, also for INC/DEC ESP.
        for value in ([ESP] if (form - INC32) % 8 == 4 else edges):
            for carry in (0, 1):
                yield form, value, carry
    for form in range(GROUP1, BCD):
        for cl in range(256):
            for carry in (0, 1):
                yield form, cl, carry


def observation(index, form, raw, carry_in, rng):
    regs = [rng.getrandbits(32) for _ in range(8)]
    regs[4] = ESP
    flags = 0x202 | (rng.getrandbits(16) & 0xCD4) | carry_in
    mxcsr = 0x1F80 | (rng.getrandbits(16) & 0x603F)
    xmm = rng.randbytes(128)
    window = rng.randbytes(3072)
    counter = form < GROUP1
    if counter:
        bits = 32 if form < INC16 else 16
        op = (form - INC32) % 16
        reg = op % 8
    else:
        bits, op, reg = 8, form - GROUP1, 1
    mask = (1 << bits) - 1
    if reg != 4:
        regs[reg] = (regs[reg] & ~mask) | (raw & mask)
    request = struct.pack("<13I", MAGIC, index, form, *regs, flags, mxcsr) + xmm + window

    lhs = regs[reg] & mask
    defined = 0xFFFFFFFF
    if counter:
        result, _, overflow, aux = arithmetic(lhs, 1, 0, bits, op >= 8)
        carry = carry_in
        code = (b"\x66" if bits == 16 else b"") + bytes([0x40 + op])
    else:
        rhs = 0x5A
        code = bytes([0x82, 0xC1 | (op << 3), rhs])
        if op in (1, 4, 6):
            result = {1: lhs | rhs, 4: lhs & rhs, 6: lhs ^ rhs}[op]
            carry = overflow = aux = 0
            defined &= ~0x10  # logical instructions leave AF undefined
        else:
            result, carry, overflow, aux = arithmetic(
                lhs, rhs, carry_in if op in (2, 3) else 0, bits, op in (3, 5, 7))
    if counter or op != 7:  # CMP produces only flags
        regs[reg] = (regs[reg] & ~mask) | result
    flags &= ~0x8D5
    flags |= carry | (overflow << 11) | (aux << 4)
    flags |= ((result == 0) << 6) | ((result >> (bits - 1)) << 7)
    flags |= (((result & 255).bit_count() % 2 == 0) << 2)
    return request, (form, regs, flags, defined, mxcsr, xmm, window, code)


def verify(exe):
    rng = random.Random(30112026)
    request, expected = bytearray(), []
    for index, (form, value, cf) in enumerate(inputs()):
        data, state = observation(index, form, value, cf, rng)
        request.extend(data)
        expected.append(state)
    child = subprocess.run([str(exe)], input=request, cwd=exe.parent,
                           capture_output=True, timeout=45)
    if child.returncode:
        raise RuntimeError(f"worker exit {child.returncode}: {child.stderr!r}")
    output = child.stdout
    assert len(output) == 12 + ROW_SIZE * len(expected) + 8
    # v4 permits appending immutable forms after this arithmetic catalogue.
    magic, version, count = struct.unpack_from("<III", output)
    assert (magic, version) == (MAGIC, 4) and count >= 79
    assert struct.unpack_from("<II", output, len(output) - 8) == (MAGIC, len(expected))
    counts = [0, 0]
    for index, (form, regs, flags, mask, mxcsr, xmm, window, code) in enumerate(expected):
        start = 12 + ROW_SIZE * index
        frame = memoryview(output)[start:start + ROW_SIZE]
        header = struct.unpack_from("<14I", frame)
        assert header[:4] == (MAGIC, index, form, 0x10000 + len(code)), index
        assert list(header[4:12]) == regs, (index, "GPR")
        assert (header[12] ^ flags) & mask == 0, (index, "EFLAGS")
        assert header[13] == mxcsr and frame[56:184] == xmm, (index, "SIMD")
        assert frame[184:3256] == window, (index, "memory")
        assert struct.unpack_from("<I", frame, 3256)[0] == len(code), index
        assert frame[3260:] == code.ljust(48, b"\0"), (index, "fixture")
        counts[int(form >= GROUP1)] += 1
    assert counts == [624, 4096]
    print(json.dumps({"hardware_incdec_edges": counts[0], "hardware_group1_all_cl_cf": counts[1],
                      "total": len(expected), "request_sha256": hashlib.sha256(request).hexdigest(),
                      "reply_sha256": hashlib.sha256(output).hexdigest()}))


def main():
    if not __debug__:
        raise RuntimeError("Run without -O: comparison assertions must be active")
    root = Path(__file__).resolve().parents[3]
    target = root / "target"
    target.mkdir(exist_ok=True)
    source = root / "remu64/tests/fixtures/fixed_whp/worker.c"
    with tempfile.TemporaryDirectory(prefix="fixed-arith-", dir=target) as td:
        scratch = Path(td)
        subprocess.run(["cl", "/nologo", "/O2", "/W4", "/WX", str(source),
                        "/Feworker.exe", "/link", "/DELAYLOAD:WinHvPlatform.dll",
                        "delayimp.lib", "WinHvPlatform.lib"], cwd=scratch, check=True)
        verify(scratch / "worker.exe")


if __name__ == "__main__":
    main()
