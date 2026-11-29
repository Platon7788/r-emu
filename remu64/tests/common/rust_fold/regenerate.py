"""Regenerate the two *known* bounded arithmetic fixtures; default is verification only.

From the checkout root, with both Rust MSVC targets installed:
  cargo +stable xtask host-lock -- python -B remu64/tests/common/rust_fold/regenerate.py
Use --write deliberately after reviewing a compiler change. The integration test
uses the checked-in bytes and needs neither Python nor a cross compiler.
"""
import argparse
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
TARGETS = [("WIN32", "i686-pc-windows-msvc", 0x14C),
           ("WIN64", "x86_64-pc-windows-msvc", 0x8664)]

def function_bytes(obj, wanted_machine):
    """The compiler must emit an isolated, relocation-free code section."""
    machine, count, _, sym, nsyms, optional, _ = struct.unpack_from("<HHIIIHH", obj)
    if machine != wanted_machine or optional or sym + 18*nsyms + 4 > len(obj):
        raise ValueError("unexpected COFF header")
    strings = obj[sym + 18*nsyms:]
    length = int.from_bytes(strings[:4], "little")
    if not 4 <= length <= len(strings):
        raise ValueError("invalid COFF string table")
    strings = strings[:length]
    symbols = []
    i = 0
    while i < nsyms:
        at = sym + i*18
        raw = obj[at:at+8]
        if raw[:4] == bytes(4):
            start = int.from_bytes(raw[4:], "little")
            if not 4 <= start < length:
                raise ValueError("invalid name offset")
            name = strings[start:strings.index(0, start)]
        else:
            name = raw.split(b"\0")[0]
        off, section, typ, storage, aux = struct.unpack_from("<IhHBB", obj, at+8)
        if name in (b"remu_fold", b"_remu_fold") and storage == 2:
            symbols.append((section, off, typ))
        i += aux + 1
    if len(symbols) != 1 or i != nsyms:
        raise ValueError("missing or ambiguous remu_fold symbol")
    section, off, typ = symbols[0]
    if off or not 0 < section <= count or not (typ & 0x20):
        raise ValueError("function does not start a code section")
    at = 20 + (section-1)*40
    size, raw = struct.unpack_from("<II", obj, at+16)
    relocations = struct.unpack_from("<H", obj, at+32)[0]
    flags = struct.unpack_from("<I", obj, at+36)[0]
    if not 0 < size < 3072 or not flags & 0x20 or relocations or raw+size > len(obj):
        raise ValueError("fixture must be small, executable and relocation-free")
    return obj[raw:raw+size]

def render(tmp):
    version = subprocess.check_output(["rustc", "+stable", "--version"], text=True).strip()
    lines = ["// Generated from guest.rs by regenerate.py; do not edit by hand.",
             "// " + version]
    for label, triple, machine in TARGETS:
        obj = tmp / (label + ".obj")
        subprocess.run(["rustc", "+stable", "--target", triple, "--edition", "2024",
                        "--crate-name", "remu_fold", "--crate-type", "lib", "-C", "opt-level=2",
                        "-C", "panic=abort", "--emit=obj", "-o", str(obj), str(HERE/"guest.rs")],
                       check=True)
        code = function_bytes(obj.read_bytes(), machine)
        lines += ["", "// " + triple + " SHA-256 " + hashlib.sha256(code).hexdigest(),
                  "#[rustfmt::skip]", f"pub(super) const {label}: &[u8] = &["]
        for start in range(0, len(code), 12):
            lines.append("    " + ", ".join(f"0x{x:02x}" for x in code[start:start+12]) + ",")
        lines.append("];")
    return "\n".join(lines) + "\n"

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    scratch = Path.cwd() / "target/verification"
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch) as tmp:
        result = render(Path(tmp))
    dest = HERE / "bodies.rs"
    if args.write:
        dest.write_text(result, encoding="utf-8", newline="\n")
    elif result != dest.read_text(encoding="utf-8"):
        raise SystemExit("compiler or object code differs from the checked-in fixture")
