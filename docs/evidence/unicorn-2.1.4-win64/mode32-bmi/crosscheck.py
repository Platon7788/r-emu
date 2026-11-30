"""Cross-check three measured BMI differences without relying on the peer flag API."""
from collections import Counter
import json
from pathlib import Path
import sys
from compare import capture, DEFAULT_SEED, FORMS, N, PIN


def reference(i, a, c, incoming):
    if i == 1:  # extract the requested subrange (including length 0 or past the end)
        value = (a >> (c & 255)) & ((1 << ((c >> 8) & 255)) - 1)
        flags = int(value == 0) << 6
    elif i == 2:  # lowest set bit
        value = a & -a
        flags = int(a != 0) | (int(value == 0) << 6) | ((value >> 31) << 7)
    elif i == 5:  # zero bits starting at the low 8-bit index
        index = c & 255
        value = a & ((1 << index) - 1)
        flags = int(index >= 32) | (int(value == 0) << 6) | ((value >> 31) << 7)
    else:
        raise ValueError(i)
    return value, flags | (incoming & 0x400)


def audit(source, seed=DEFAULT_SEED):
    rows = capture(source,seed)
    sys.path.insert(0,str(Path("remu64/tests/peer_receipt").resolve(strict=True)))
    from collect_unicorn_shapes import approved_backend
    approved_backend(PIN)
    import unicorn as uc
    from unicorn import x86_const as x
    def fresh(code):
        u = uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_32)
        u.ctl_set_cpu_model(x.UC_CPU_X86_HASWELL)
        u.mem_map(0x1000,4096); u.mem_write(0x1000,code)
        u.mem_map(0x7000,4096); u.reg_write(x.UC_X86_REG_ESP,0x7c00)
        return u
    u = fresh(bytes.fromhex("0fa2"))
    u.reg_write(x.UC_X86_REG_EAX,7); u.reg_write(x.UC_X86_REG_ECX,0)
    u.emu_start(0x1000,0x1002,count=1)
    features = u.reg_read(x.UC_X86_REG_EBX)
    report = {"core_sha256":PIN,"cpu_model":"Haswell","cpuid_7_0_ebx":hex(features),
              "bmi1":bool(features & 8),"bmi2":bool(features & 256),"forms":{}}
    for i in (1,2,5):
        name, mask, encoding = FORMS[i]
        # Fixed PUSHFD; POP EDI exposes status as a guest integer; independent
        # of both the one-instruction stop and uc_reg_read(EFLAGS).
        code = bytes.fromhex(encoding+"9c5f")
        counts = Counter()
        example = None
        for draw in reversed(range(N)):
            row=rows[i,draw]; a,c=row[:2]; flags,ebx,_,status,_=row[8:]
            value,defined=reference(i,a,c,flags)
            if (value,defined)!=(ebx,status):
                raise ValueError(f"hardware/Remu row {name}:{draw} disagrees with pure integer model")
            counts["hardware_remu_formula_equal"] += 1
            u=fresh(code)
            u.reg_write(x.UC_X86_REG_EAX,a);u.reg_write(x.UC_X86_REG_ECX,c)
            u.reg_write(x.UC_X86_REG_EBX,row[3]);u.reg_write(x.UC_X86_REG_EFLAGS,flags)
            u.emu_start(0x1000,0x1000+len(code),count=3)
            if u.reg_read(x.UC_X86_REG_EIP)!=0x1000+len(code) or u.reg_read(x.UC_X86_REG_ESP)!=0x7c00:
                raise ValueError("incomplete status materialization")
            pair=u.reg_read(x.UC_X86_REG_EBX),u.reg_read(x.UC_X86_REG_EDI)&(mask|0x400)
            if pair!=(value,defined):
                counts["peer_different"]+=1
                example=dict(draw=draw,eax=hex(a),ecx=hex(c),input_flags=hex(flags),
                             expected=[hex(value),hex(defined)],peer=[hex(n) for n in pair])
        report["forms"][name]=dict(counts=counts,first_by_index=example)
    return report


if __name__=="__main__":
    import argparse
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("source",type=Path)
    ap.add_argument("report",type=Path)
    ap.add_argument("--seed",type=lambda s:int(s,0),default=DEFAULT_SEED)
    args=ap.parse_args()
    obs=audit(args.source,args.seed)
    args.report.write_text(json.dumps(obs,indent=2)+"\n",encoding="utf-8")
    print(json.dumps(obs))
