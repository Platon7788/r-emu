"""Compare fixed Mode32 counter loops. Log files supply observations, never code."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

ROOT = Path(__file__).resolve().parents[3]
CORE = "010d85dce84b8f6ffaec3d5420f1b5f7768f859eb831be574c7da23e656ee8f1"
FORMS = {
    ("Always", 0): "8d400139d0e2f9", ("Always", 1): "8d400139d067e2f8",
    ("Equal", 0): "8d400139d0e1f9", ("Equal", 1): "8d400139d067e1f8",
    ("NotEqual", 0): "8d400139d0e0f9", ("NotEqual", 1): "8d400139d067e0f8",
}
INPUTS = [(1, 1), (2, 1), (3, 3), (3, 0), (0x10001, 1), (0x10002, 3),
          (0x10000, 0x80000000), (1, 0x80000000), (2, 0x80000000), (0, 1)]
ROSTER = [(op, short, count, stop) for op, short in FORMS for count, stop in INPUTS
          if not (op == "Always" and short == 0 and count == 0)]
SHA = lambda data: hashlib.sha256(data).hexdigest()


def observations(path, sources):
    pattern = re.compile(r"COUNTER32 (\w+) (\w+) ([01]) (\d+) (\d+) (\d+) (\d+) (\d+)$")
    out = {name: {} for name in sources}
    lines = path.read_text(encoding="utf8").splitlines()
    required = {"backward_counter_mode32_matches_closed_form"}
    if "native" in sources:
        required.add("backward_counter_native_i686_matches_closed_form")
    passed = [m.group(1) for line in lines
              if (m := re.fullmatch(r"test (backward_counter_\w+) \.\.\. ok", line))]
    summaries = [line for line in lines if line.startswith("test result:")]
    if (len(passed) != len(required) or set(passed) != required or len(summaries) != 1
            or not summaries[0].startswith(f"test result: ok. {len(required)} passed; 0 failed; 0 ignored;")):
        raise ValueError("expected successful filtered test run")
    for line in lines:
        if "COUNTER32 " not in line:
            continue
        m = pattern.search(line)
        if not m:
            raise ValueError(f"invalid observation: {line}")
        name, op, short, count, stop, *state = m.groups()
        key = (op, int(short), int(count), int(stop))
        if name not in out or key not in ROSTER or key in out[name]:
            raise ValueError(f"unexpected or duplicate {name} {key}")
        out[name][key] = list(map(int, state))
    if any(set(t) != set(ROSTER) for t in out.values()):
        raise ValueError("missing observations")
    return out


def check_pe32(path):
    # Use the test executable actually named by Cargo, not an object file.
    data = path.read_bytes()
    pe, = struct.unpack_from("<I", data, 0x3c)
    machine, sections = struct.unpack_from("<HH", data, pe + 4)
    optional, = struct.unpack_from("<H", data, pe + 20)
    if (data[:2], data[pe:pe+4], machine, struct.unpack_from("<H", data, pe+24)[0]) != (b"MZ", b"PE\0\0", 0x14c, 0x10b):
        raise ValueError("not an i686 PE32 image")
    texts = []
    for n in range(sections):
        s = pe + 24 + optional + 40*n
        if data[s:s+8].rstrip(b"\0") == b".text":
            size, off = struct.unpack_from("<II", data, s+16)
            attr, = struct.unpack_from("<I", data, s+36)
            if off + size > len(data) or not (attr & 0x20000000):
                raise ValueError("invalid executable text")
            texts.append(data[off:off+size])
    if len(texts) != 1 or any(bytes.fromhex(h+"9c5a") not in texts[0] for h in FORMS.values()):
        raise ValueError("fixed native loop or its flags snapshot missing")
    return SHA(data)


def collect(i686, x64, pe):
    i = observations(i686, ("native", "remu", "remu_snapshot"))
    x = observations(x64, ("remu", "remu_snapshot"))
    image_hash = check_pe32(pe)
    sys.path.insert(0, str(ROOT/"remu64/tests/peer_receipt"))
    from collect_unicorn_shapes import approved_backend
    identity, _, _, core = approved_backend(CORE)
    import unicorn as uc
    from unicorn import x86_const as regs
    rows = []
    for key in ROSTER:
        op, short, count, stop = key
        code = bytes.fromhex(FORMS[op, short])
        start = 0x1000
        peer = {}
        for snapshot in (False, True):
            for limited in (False, True):
                # Every run starts fresh. No instruction stream comes from a
                # receipt. All starting counters come from the bounded roster.
                u = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_32)
                u.mem_map(start, 4096, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
                u.mem_map(start+4096, 4096, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
                program = code + (bytes.fromhex("9c5a") if snapshot else b"")
                u.mem_write(start, program)
                for reg, val in [(regs.UC_X86_REG_EAX, 0), (regs.UC_X86_REG_ECX, count),
                                 (regs.UC_X86_REG_EDX, stop), (regs.UC_X86_REG_EFLAGS, 2),
                                 (regs.UC_X86_REG_ESP, start+8192)]:
                    u.reg_write(reg, val)
                u.emu_start(start, start+len(program), count=3*65_538+3 if limited else 0)
                flags_reg = regs.UC_X86_REG_EDX if snapshot else regs.UC_X86_REG_EFLAGS
                state = [u.reg_read(regs.UC_X86_REG_EAX), u.reg_read(regs.UC_X86_REG_ECX),
                         u.reg_read(flags_reg) & 0x8d5]
                if (u.reg_read(regs.UC_X86_REG_EIP) != start+len(program)
                        or u.reg_read(regs.UC_X86_REG_ESP) != start+8192
                        or (not snapshot and u.reg_read(regs.UC_X86_REG_EDX) != stop)):
                    raise ValueError(f"unexpected peer stop or register change: {key}")
                peer[("pushfd" if snapshot else "api")+("_capped" if limited else "_uncapped")] = state
        rows.append(dict(case=key, native=i["native"][key], remu_i686=i["remu"][key],
                         remu_x64=x["remu"][key], remu_pushfd_i686=i["remu_snapshot"][key],
                         remu_pushfd_x64=x["remu_snapshot"][key], peer=peer))
    if SHA(core.read_bytes()) != CORE:
        raise ValueError("peer identity changed")
    return dict(peer=identity, pe32_sha256=image_hash, i686_log_sha256=SHA(i686.read_bytes()),
                x64_log_sha256=SHA(x64.read_bytes()), timed=False,
                case_fields=["op","short","count","stop"],
                state=["eax_visits","ecx_remaining","cmp_flags_0x8d5"], rows=rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ["i686", "x64", "pe32"]:
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    try:
        report = collect(args.i686, args.x64, args.pe32)
    except (OSError, ImportError, ValueError, RuntimeError, struct.error) as error:
        parser.exit(2, f"invalid evidence: {error}\n")
    print(json.dumps(report, separators=(",", ":")))
    sys.exit(0 if all(all(value == row["native"] for value in (row["remu_i686"], row["remu_x64"], row["remu_pushfd_i686"], row["remu_pushfd_x64"], *row["peer"].values())) for row in report["rows"]) else 1)
