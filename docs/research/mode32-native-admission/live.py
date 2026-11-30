"""Windows x64 pilot. Feed the two locally built, fixed SALC witnesses data only."""
import csv
import ctypes
from ctypes import wintypes as W
import hashlib
import json
from pathlib import Path
import subprocess
import sys


def require(ok, message):
    if not ok:
        raise ValueError(message)


def encode(rows):
    return "".join(f"{i} {eax} {flags}\n" for i, eax, flags in rows).encode("ascii")


def run_fixture(path, expected_machine, data):
    # Verify the live child before supplying its inputs (PE headers alone don't
    # establish that we are measuring x86 hardware rather than an ARM host).
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.OpenProcess.argtypes = [W.DWORD, W.BOOL, W.DWORD]
    k.OpenProcess.restype = W.HANDLE
    k.CloseHandle.argtypes = [W.HANDLE]
    k.IsWow64Process2.argtypes = [W.HANDLE, ctypes.POINTER(W.WORD), ctypes.POINTER(W.WORD)]
    with subprocess.Popen([path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as p:
        try:
            h = k.OpenProcess(0x1000, False, p.pid)  # PROCESS_QUERY_LIMITED_INFORMATION
            if not h:
                raise ctypes.WinError(ctypes.get_last_error())
            guest, native = W.WORD(), W.WORD()
            try:
                if not k.IsWow64Process2(h, ctypes.byref(guest), ctypes.byref(native)):
                    raise ctypes.WinError(ctypes.get_last_error())
            finally:
                k.CloseHandle(h)
            require((guest.value, native.value) == (expected_machine, 0x8664), "unexpected runtime architecture")
            out, err = p.communicate(data, timeout=30)
        finally:
            if p.poll() is None:
                p.kill()
                p.communicate()
    require(p.returncode == 0, f"child exit {p.returncode}: {err[:300]!r}")
    return out


def compare(raw, expected):
    lines = raw.decode("ascii").splitlines()
    require(len(lines) == len(expected), f"expected {len(expected)} rows, got {len(lines)}")
    for index, (line, want) in enumerate(zip(lines, expected, strict=True)):
        got = line.split()
        require(len(got) == 3 and all(n.isascii() and n.isdecimal() for n in got), f"malformed row {index}")
        require(tuple(map(int, got)) == want, f"mismatch at row {index}")


def main(pe, remu):
    root = Path(__file__).resolve().parents[3]
    table = root / "openspec/changes/harden-emulator-for-vectre/checkpoints/fixed-salc-64427fe9/rows.tsv"
    with table.open() as f:
        inputs = [tuple(int(r[k]) for k in ("draw", "eax", "flags")) for r in csv.DictReader(f, delimiter="\t")]
    data = encode(inputs)
    require(len(inputs) == 320 and hashlib.sha256(data).hexdigest() ==
            "6ea007c19572e0e0ec395442a8b1fd79f1925c9524d52ad042510869d349ebe5", "input roster changed")
    expected = [(i, (x & ~255) | (255 if f & 1 else 0), f) for i, x, f in inputs]
    cpu = run_fixture(pe, 0x14c, data)
    emu = run_fixture(remu, 0, data)
    compare(cpu, expected)
    compare(emu, expected)
    # This real native child returns success even for an incomplete stream.
    short = run_fixture(pe, 0x14c, encode(inputs[:-1]))
    controls = {"short_exit_zero": short}
    lines = cpu.splitlines()
    controls["duplicate"] = b"\n".join(lines[:17] + [lines[16]] + lines[18:])
    changed = list(expected)
    i, x, f = changed[17]
    changed[17] = (i, x ^ 1, f)
    controls["wrong_bit"] = encode(changed)
    rejected = {}
    for name, raw in controls.items():
        try:
            compare(raw, expected)
        except ValueError as e:
            rejected[name] = str(e)
        else:
            raise ValueError(f"accepted negative control: {name}")
    print(json.dumps({"rows": len(inputs), "fields": ["EAX", "flags & 0xcd5"], "rejected": rejected,
                      "pe32_sha256": hashlib.sha256(pe.read_bytes()).hexdigest(),
                      "remu_sha256": hashlib.sha256(remu.read_bytes()).hexdigest()}, indent=2))


if __name__ == "__main__":
    main(*(Path(s).resolve(strict=True) for s in sys.argv[1:]))
