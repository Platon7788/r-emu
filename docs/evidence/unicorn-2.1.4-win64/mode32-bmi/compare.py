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
import struct
from collections import Counter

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
        data = stream.read(3*1024*1024 + 1)
    if len(data) > 3*1024*1024:
        raise ValueError("capture exceeds the fixed corpus limit")
    return data.decode("utf-8-sig").splitlines()


# Independently generated from the differential state generator and original
# per-form names. Hash input *only*: a wrong output must reach the comparator.
DEFAULT_SEED = 0x5eed0000c0ffee01
INPUTS = {
    DEFAULT_SEED: "a879067cead6769bad06fcb10e7c8a5b0b57b38a10346a9f42ded6b774950009",
    12345: "b70d332e90f168767c6ca4df6215faf54f8766067307dfb587556663c2cfb078",
}
FROZEN_V0 = "da961b1b1358faa7fdddaffd10c6a6285a32ce8c100ce0fe4134de63e23fe680"


VECTOR_INPUTS = {
    DEFAULT_SEED: "054abd4cdfcaea5a22c84217008ad1c2f85954608b3d2d7b21b38a0b4e50d56e",
    12345: "28cc5aa2d9e2604c64c187b8d76fcebcd3b28aed76495437d8ce17baab9fca1f",
}


def vector_receipt(lines, keys, seed, schema):
    # A zero XOR delta per lane is a lossless before/after equality, unlike a
    # checksum of the register bank where two changed lanes could cancel out.
    vectors = {}
    measured = {}
    for line in lines:
        if not line.startswith("BMI32V "):
            continue
        parts = line.split()
        if schema != 2 or len(parts) != 30:
            raise ValueError("unexpected or incomplete native vector record")
        key = int(parts[1]), int(parts[2])
        if key in vectors or key not in keys:
            raise ValueError(f"duplicate or out-of-range vector draw {key}")
        before, after, guest = [int(x,16) for x in parts[3:6]]
        if before != 0x1f80 or after != before or guest != after:
            raise ValueError(f"native/guest MXCSR mismatch at {key}")
        xmm = tuple(int(x,16) for x in parts[6:14])
        if any(not 0 <= n < 1 << 128 for n in xmm):
            raise ValueError("invalid XMM input")
        for stage, values in (("native",parts[14:22]),("guest",parts[22:30])):
            for lane,v in enumerate(values):
                if int(v,16):
                    raise ValueError(f"{stage} XMM{lane} mismatch at {key}")
        vectors[key] = xmm, before
        measured[key] = line
    if schema != 2:
        return {}, {}
    if vectors.keys() != keys:
        raise ValueError("missing vector draw")
    witness = hashlib.sha256()
    record = hashlib.sha256()
    for key in sorted(vectors):
        xmm, mxcsr = vectors[key]
        witness.update(struct.pack("<II",*key))
        for lane in xmm:
            witness.update(lane.to_bytes(16,"little"))
        witness.update(struct.pack("<I",mxcsr))
        record.update((measured[key]+"\n").encode("ascii"))
    if witness.hexdigest() != VECTOR_INPUTS[seed]:
        raise ValueError("XMM/MXCSR inputs disagree with independent draw schedule")
    return vectors, dict(vector_inputs_sha256=witness.hexdigest(),vector_rows_sha256=record.hexdigest())


def selector_coverage(rows):
    # These are input obligations of the five selecting Mode32 BMI rows.
    observed = {}
    for i in (1,5,10,11,12):
        counts = Counter()
        for draw in range(N):
            c = rows[i,draw][1]
            if i == 1:
                start, length = c & 255, (c >> 8) & 255
                bucket = ("length_zero" if length == 0 else "start_past" if start >= 32
                          else "clamped" if start + length > 32 else "unclamped")
                counts[bucket] += 1
                counts["upper_bits"] += int(c >> 16 != 0)
            elif i == 5:
                counts["inside" if (c & 255) < 32 else "past"] += 1
                counts["upper_bits"] += int(c >> 8 != 0)
            else:
                counts["masked"] += int(c != (c & 31))
        required = (("length_zero","start_past","clamped","unclamped","upper_bits") if i == 1
                    else ("inside","past","upper_bits") if i == 5 else ("masked",))
        missing = [key for key in required if counts[key] == 0]
        if missing:
            raise ValueError(f"{FORMS[i][0]} missing selector classes: {missing}")
        observed[FORMS[i][0]] = dict(counts)
    return observed


def _validated(path, expected_seed, required_native):
    if expected_seed not in INPUTS:
        raise ValueError("no independent input witness for this seed")
    lines = input_lines(path)
    metadata = [line.split() for line in lines if line.startswith("BMI32META")]
    schema = 0
    if metadata:
        if len(metadata) != 1 or len(metadata[0]) != 4 or metadata[0][1] not in ("1","2"):
            raise ValueError("wrong capture schema or duplicate metadata")
        schema = int(metadata[0][1])
        if metadata[0] != ["BMI32META",str(schema),f"{expected_seed:016x}",str(N)]:
            raise ValueError("wrong seed, count or version in capture metadata")
    headers, rows = {}, {}
    for line in lines:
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
    coverage = selector_coverage(rows)
    stream = hashlib.sha256()
    for (i, draw), values in sorted(rows.items()):
        stream.update(struct.pack("<11I",i,draw,*values[:9]))
        incoming, _, other, status, end = values[8:]
        mask = FORMS[i][1] | 0x400
        if (incoming & ~0xed7 or incoming & 0x202 != 0x202 or status & ~mask
                or end != 0x1000 + len(bytes.fromhex(FORMS[i][2]))
                or (i != 6 and other != values[1])):
            raise ValueError(f"invalid observation at {i}:{draw}")
    digest = stream.hexdigest()
    if digest != INPUTS[expected_seed]:
        raise ValueError("operand stream does not match the independently scheduled seed")
    canonical = ("\n".join(s for s in lines if s.startswith(("BMI32 ", "BMI32FORM ")))+"\n").encode()
    row_hash = hashlib.sha256(canonical).hexdigest()
    if not metadata and (expected_seed != DEFAULT_SEED or row_hash != FROZEN_V0):
        raise ValueError("only the exact historical archive may omit capture metadata")
    fields = ["arithmetic destinations","defined arithmetic flags"]
    if metadata:
        fields.append("DF")
    vectors, extra = vector_receipt(lines,rows.keys(),expected_seed,schema)
    guest_only = ["other GPRs","8 XMMs","MXCSR","scratch","EIP"]
    if schema == 2:
        fields.extend(["8 XMMs","MXCSR"])
        guest_only = ["other GPRs","scratch","EIP"]
    missing = set(required_native).difference(fields)
    if missing:
        raise ValueError(f"no native observation of {sorted(missing)}")
    return rows, dict(seed=f"{expected_seed:016x}",draws_per_form=N,input_sha256=digest,
                      rows_sha256=row_hash,selector_counts=coverage,native_fields=fields,
                      guest_contract_fields=guest_only, full_strict_evidence=False, **extra), vectors


def qualify(path, expected_seed=DEFAULT_SEED, required_native=()):
    rows, contract, _ = _validated(path,expected_seed,required_native)
    return rows, contract


def capture(path, expected_seed=DEFAULT_SEED):
    return qualify(path, expected_seed)[0]


def compare(path, expected_seed=DEFAULT_SEED, required_native=()):
    rows, contract, vectors = _validated(path,expected_seed,required_native)
    sys.path.insert(0, str(Path("remu64/tests/peer_receipt").resolve(strict=True)))
    from collect_unicorn_shapes import approved_backend
    approved_backend(PIN)
    import unicorn as uc
    from unicorn import x86_const as x
    regs = [x.UC_X86_REG_EAX,x.UC_X86_REG_ECX,x.UC_X86_REG_EDX,x.UC_X86_REG_EBX,
            x.UC_X86_REG_ESP,x.UC_X86_REG_EBP,x.UC_X86_REG_ESI,x.UC_X86_REG_EDI]
    result = dict(core_sha256=PIN,version=uc.__version__,mode="x86-32",cpu="Haswell",
                  rows_sha256=contract["rows_sha256"], contract=contract,
                  compared="8 GPRs, EIP, defined arithmetic flags and DF", forms={})
    if vectors:
        result["compared"] += ", 8 XMMs and MXCSR"
        result["vector_mismatches"] = 0
        xmm_regs = [getattr(x,f"UC_X86_REG_XMM{i}") for i in range(8)]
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
            if vectors:
                xmm, mxcsr = vectors[i,draw]
                for reg,v in zip(xmm_regs,xmm):
                    engine.reg_write(reg,v)
                engine.reg_write(x.UC_X86_REG_MXCSR,mxcsr)
            try:
                engine.emu_start(0x1000,end,count=1)
            except uc.UcError as err:
                report["errors"] += 1
                report.setdefault("first_error", {"draw":draw,"error":str(err)})
                continue
            actual = [engine.reg_read(reg) for reg in regs] + [
                engine.reg_read(x.UC_X86_REG_EIP), engine.reg_read(x.UC_X86_REG_EFLAGS) & (mask|0x400)]
            if vectors:
                expected.extend([*xmm,mxcsr])
                observed = [engine.reg_read(reg) for reg in xmm_regs]+[engine.reg_read(x.UC_X86_REG_MXCSR)]
                result["vector_mismatches"] += int(observed != [*xmm,mxcsr])
                actual.extend(observed)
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
    ap.add_argument("--seed",type=lambda s:int(s,0),default=DEFAULT_SEED)
    ap.add_argument("--contract-only",action="store_true",help="check evidence without loading Unicorn")
    ap.add_argument("--require-native",action="append",default=[],metavar="FIELD",
                    help="refuse unless this field was directly measured by the native reference")
    args = ap.parse_args()
    if args.capture.resolve() == args.result.resolve():
        ap.error("capture and result must be distinct")
    try:
        if args.contract_only:
            _, obs = qualify(args.capture,args.seed,args.require_native)
            rc = 0
        else:
            obs = compare(args.capture,args.seed,args.require_native)
            print(f"matched {obs['matched']}/{len(FORMS)*N}, no timing")
            rc = 0 if obs["matched"] == len(FORMS)*N else 1
    except (ValueError, OSError, EOFError, ImportError) as err:
        # Do not leave an old successful report at this path on a bad rerun.
        obs, rc = {"status":"unqualified","reason":str(err)}, 2
        print(f"unqualified: {err}",file=sys.stderr)
    args.result.write_text(json.dumps(obs,indent=2)+"\n",encoding="utf-8")
    sys.exit(rc)
