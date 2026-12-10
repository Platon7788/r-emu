#!/usr/bin/env python3
"""Generate the calling-convention witness corpus (x86-parity B.10).

For each toolchain and width this writes one DLL whose exports are the same
signatures in every convention that toolchain offers, plus truth.tsv:

    toolchain  arch  export  convention  return  params

Every function body is written so the arguments all matter (each one is
mixed into the result), so a reader that drops or misplaces an argument
changes the answer. The function names are `<conv>_<sig>`. Nothing in this
file runs a sample; it only compiles our own sources.
"""
import os
import subprocess
import sys

OUT = sys.argv[1] if len(sys.argv) > 1 else "out"
os.makedirs(OUT, exist_ok=True)

# (name, return type, param types)
SIGS = [
    ("v0", "int", []),
    ("i1", "int", ["int"]),
    ("i2", "int", ["int", "int"]),
    ("i3", "int", ["int", "int", "int"]),
    ("i5", "int", ["int", "int", "int", "int", "int"]),
    ("q2", "long long", ["long long", "int"]),
    ("d2", "double", ["double", "int"]),
    ("f2", "float", ["float", "float"]),
    ("p2", "void*", ["void*", "int"]),
    ("n2", "void", ["int*", "int"]),
    ("m4", "int", ["char", "short", "int", "long long"]),
    ("dmix", "double", ["int", "double", "float", "int"]),
    ("s8", "struct S8", ["int", "int"]),
    ("s24", "struct S24", ["int", "int", "int"]),
]

PRELUDE = """
struct S8 { int a, b; };
struct S24 { long long a, b, c; };
"""


def body(ret, params):
    names = [f"a{i}" for i in range(len(params))]
    mix = " + ".join(
        f"(long long)({n}) * {i + 3}" if not t.endswith("*") else f"(long long)(long)({n}) * {i + 3}"
        for i, (n, t) in enumerate(zip(names, params))
    ) or "7"
    if ret == "void":
        return f"{{ *a0 = (int)({mix}); }}"
    if ret == "void*":
        return f"{{ return (char*)a0 + a1; }}"
    if ret == "struct S8":
        return f"{{ struct S8 r; r.a = a0 * 3; r.b = a1 * 5; return r; }}"
    if ret == "struct S24":
        return f"{{ struct S24 r; r.a = a0; r.b = (long long)a1 * 7; r.c = (long long)a2 * 11; return r; }}"
    return f"{{ return ({ret})({mix}); }}"


def decl(ret, conv_kw, name, params):
    ps = ", ".join(f"{t} a{i}" for i, t in enumerate(params)) or "void"
    return f"{ret} {conv_kw} {name}({ps})"


def c_unit(convs, export_kw, wide=False):
    lines = [PRELUDE]
    truth = []
    for conv, kw, ok in convs:
        for sig, ret, params in SIGS:
            if not ok(ret, params):
                continue
            name = f"{conv}_{sig}"
            lines.append(f"{export_kw} {decl(ret, kw, name, params)} {body(ret, params)}")
            truth.append((name, conv, ret, ",".join(params) or "-"))
    # cdecl varargs, all toolchains
    lines.append(
        f"#include <stdarg.h>\n{export_kw} int {'' if wide else '__cdecl'} cdecl_va(int n, ...) "
        "{ va_list ap; int s = 0; int i; va_start(ap, n); for (i = 0; i < n; i++) s += va_arg(ap, int) * (i + 3); va_end(ap); return s; }"
    )
    truth.append(("cdecl_va", "win64" if wide else "cdecl", "int", "int,..."))
    return "\n".join(lines) + "\n", truth


def every(ret, params):
    return True


def no_struct(ret, params):
    return not ret.startswith("struct")


def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        print("FAILED:", " ".join(cmd), r.stderr[-2000:], file=sys.stderr)
        return False
    return True


TRUTH = []


def emit(toolchain, arch, source_ext, source, truth, cmd):
    stem = f"{toolchain}-{arch}"
    src = os.path.join(OUT, f"{stem}.{source_ext}")
    with open(src, "w") as f:
        f.write(source)
    dll = os.path.join(OUT, f"{stem}.dll")
    if run(cmd(src, dll)):
        for name, conv, ret, params in truth:
            TRUTH.append((toolchain, arch, name, conv, ret, params))
        print("built", dll)


# ---- MinGW gcc -------------------------------------------------------------
X86_GCC = [
    ("cdecl", "__attribute__((cdecl))", every),
    ("stdcall", "__attribute__((stdcall))", every),
    ("fastcall", "__attribute__((fastcall))", every),
    ("thiscall", "__attribute__((thiscall))", every),
    ("regparm3", "__attribute__((regparm(3)))", every),
]
X64_GCC = [
    ("win64", "", every),
    ("sysv", "__attribute__((sysv_abi))", every),
]
EXP = "__declspec(dllexport)"
for arch, convs, cc in [
    ("x86", X86_GCC, "i686-w64-mingw32-gcc"),
    ("x64", X64_GCC, "x86_64-w64-mingw32-gcc"),
]:
    src, truth = c_unit(convs, EXP, wide=arch == "x64")
    emit("mingw", arch, "c", src, truth,
         lambda s, d, cc=cc: [cc, "-O1", "-shared", "-s", "-Wl,--kill-at" if "i686" in cc else "-s", "-o", d, s])

# ---- clang (vectorcall) ----------------------------------------------------
for arch, target, extra in [
    ("x86", "i686-w64-windows-gnu", [("cdecl", "__cdecl", every), ("stdcall", "__stdcall", every),
                                     ("fastcall", "__fastcall", every), ("vectorcall", "__vectorcall", every)]),
    ("x64", "x86_64-w64-windows-gnu", [("win64", "", every), ("vectorcall", "__vectorcall", every)]),
]:
    src, truth = c_unit(extra, EXP, wide=arch == "x64")
    emit("clang", arch, "c", src, truth,
         lambda s, d, target=target: ["clang", f"--target={target}", "-O1", "-shared", "-fuse-ld=lld", "-s", "-o", d, s])

# ---- Open Watcom (x86 only) ------------------------------------------------
WAT = [
    ("watcall", "__watcall", no_struct),
    ("cdecl", "__cdecl", every),
    ("stdcall", "__stdcall", every),
    ("pascal", "__pascal", no_struct),
    ("fortran", "__fortran", no_struct),
    ("syscall", "__syscall", every),
    ("fastcall", "__fastcall", no_struct),
]
src, truth = c_unit(WAT, "__declspec(dllexport)")
src = src.replace("long long)(long)", "long long)(long)")
emit("watcom", "x86", "c", src, truth,
     lambda s, d: ["sh", "-c", f"cd {os.path.dirname(os.path.abspath(d))} && owcc -bnt_dll -O1 -o {os.path.basename(d)} {os.path.abspath(s)}"])

# ---- Free Pascal -----------------------------------------------------------
NL = chr(10)
PAS_TYPES = {"int": "LongInt", "long long": "Int64", "double": "Double", "float": "Single", "void*": "Pointer"}
PAS_SIGS = [(n, r, p) for n, r, p in SIGS if r in PAS_TYPES and all(t in PAS_TYPES for t in p)]


def pas_unit(convs):
    out = ["library cc;", "{$mode objfpc}", ""]
    names, truth = [], []
    for conv, kw in convs:
        for sig, ret, params in PAS_SIGS:
            name = f"{conv}_{sig}"
            ps = "; ".join(f"a{i}: {PAS_TYPES[t]}" for i, t in enumerate(params))
            mix = " + ".join(f"{PAS_TYPES[ret]}(PtrInt(a{i})) * {i + 3}" if t == "void*" else f"a{i} * {i + 3}"
                             for i, t in enumerate(params)) or "7"
            if ret == "void*":
                expr = "Pointer(PtrUInt(a0) + PtrUInt(a1))"
            elif ret in ("double", "float"):
                expr = mix
            else:
                expr = f"{PAS_TYPES[ret]}({mix})"
            head = f"function {name}({ps}): {PAS_TYPES[ret]}; {kw};" if ps else f"function {name}: {PAS_TYPES[ret]}; {kw};"
            out.append(head + NL + "begin" + NL + "  Result := " + expr + ";" + NL + "end;" + NL)
            names.append(name)
            truth.append((name, conv, ret, ",".join(params) or "-"))
    out.append("exports" + NL + "  " + ("," + NL + "  ").join(names) + ";" + NL + NL + "begin" + NL + "end." + NL)
    return NL.join(out), truth


FPC = os.environ.get("FPC_CROSS_LIB", "/usr/local/fpc-cross/lib/fpc/3.2.2")
for arch, comp, target, unit_dir, convs in [
    ("x86", "ppcross386", "win32", "i386-win32",
     [("register", "register"), ("pascal", "pascal"), ("cdecl", "cdecl"), ("stdcall", "stdcall")]),
    ("x64", "ppcrossx64", "win64", "x86_64-win64", [("win64", "MS_ABI_DEFAULT"), ("vectorcall", "vectorcall")]),
]:
    src, truth = pas_unit(convs)
    emit("fpc", arch, "pas", src, truth,
         lambda s, d, comp=comp, target=target, unit_dir=unit_dir: [
             "sh", "-c",
             f"cd {os.path.dirname(os.path.abspath(d))} && cp {os.path.abspath(s)} cc_{target}.pas && "
             f"{FPC}/{comp} -T{target} '-Fu{FPC}/units/{unit_dir}/*' -O1 -Xs -o{os.path.basename(d)} cc_{target}.pas"])

with open(os.path.join(OUT, "truth.tsv"), "w") as f:
    f.write("toolchain\tarch\texport\tconvention\treturn\tparams\n")
    for row in TRUTH:
        f.write("\t".join(row) + "\n")
print(len(TRUTH), "rows")
