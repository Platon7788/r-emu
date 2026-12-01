"""Build and run four bounded Windows arithmetic fixtures in a fresh directory."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("repo", "out", "vcvarsall"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    root = args.repo.resolve(strict=True)
    source = Path(__file__).resolve().parent
    vc = args.vcvarsall.resolve(strict=True)
    out = args.out.resolve()
    # The only batch step is entering the requested MSVC toolchain. Variable
    # expansion in the two quoted paths would not describe the supplied files.
    if any(c in str(p) for c in '%"\r\n' for p in (vc, source)):
        raise ValueError("unsupported path for the MSVC batch command")
    out.mkdir(parents=True, exist_ok=False)
    env = dict(os.environ, LC_ALL="C", LANG="C.UTF-8", VSLANG="1033",
               CARGO_TARGET_DIR=str(out/"cache"), CARGO_BUILD_BUILD_DIR=str(out/"cache"))

    def run(tag, cmd, cwd):
        output, error = out/(tag+".out"), out/(tag+".err")
        with output.open("wb") as o, error.open("wb") as e:
            proc = subprocess.run(list(map(str, cmd)), cwd=cwd, env=env, stdout=o, stderr=e)
        with (out/"commands.jsonl").open("a", encoding="utf-8") as log:
            log.write(json.dumps(dict(tag=tag, args=list(map(str,cmd)), exit=proc.returncode,
                                      stdout=sha(output), stderr=sha(error)))+"\n")
        proc.check_returncode()
        return output

    head = subprocess.check_output(["git","rev-parse","HEAD"], cwd=root).decode().strip()
    if subprocess.check_output(["git","status","--porcelain","--untracked-files=no"], cwd=root):
        raise ValueError("use a clean tracked checkout for the receipt")
    apps = {}
    for width, arch in [(32, "x64_x86"), (64, "x64")]:
        for opt in ("Od","O2"):
            tag = f"{width}-{opt}"
            app = out/tag
            app.mkdir()
            batch = app/"compile.cmd"
            batch.write_text(
                f'@echo off\ncall "{vc}" {arch} >nul || exit /b 1\ncl /Bv 2>&1\n'
                f'cl /nologo /W4 /WX /c /{opt} /Foarith.obj "{source/"arith.c"}" || exit /b 1\n'
                'link /nologo /dll /noentry /nodefaultlib /incremental:no /Brepro '
                '/out:arith_fixture.dll arith.obj || exit /b 1\n'
                f'cl /nologo /W4 /WX /O2 /Fenative.exe "{source/"native.c"}" '
                'arith_fixture.lib /link /incremental:no || exit /b 1\n'
                'dumpbin /exports arith_fixture.dll > exports.txt || exit /b 1\n',
                encoding="ascii")
            inputs = {"c_source":source/"arith.c", "caller_source":source/"native.c", "compile_recipe":batch}
            source_pins = {k:sha(p) for k,p in inputs.items()}
            run(tag+"-compile", ["cmd","/d","/c",batch], app)
            inputs.update(dll=app/"arith_fixture.dll", runner=app/"native.exe", exports=app/"exports.txt")
            before = {k:sha(p) for k,p in inputs.items()}
            if not source_pins.items() <= before.items():
                raise RuntimeError("inputs changed during compilation")
            raw = run(tag+"-native", [inputs["runner"]], app)
            if before != {k:sha(p) for k,p in inputs.items()}:
                raise RuntimeError("inputs changed during native call")
            pins = dict(**before, stdout=sha(raw))
            (app/"native-identity.json").write_text(json.dumps(pins,indent=2))
            apps[tag] = (app, width, pins)

    client = out/"consumer"
    (client/"src").mkdir(parents=True)
    shutil.copyfile(source/"client.rs",client/"src/main.rs")
    (client/"Cargo.toml").write_text(
        '[package]\nname="rdex-downstream-smoke"\nversion="0.0.0"\nedition="2024"\n'
        '[workspace]\nresolver="3"\n[dependencies]\n'
        f'rdex={{path={json.dumps((root/"rdex").as_posix())},default-features=false}}\n'
        '[features]\nrdex-defaults=["rdex/default"]\nprobe-oracle=["rdex/oracle"]\n')
    shutil.copyfile(root/"examples/rdex-downstream/Cargo.lock",client/"Cargo.lock")
    build = run("consumer-build",["cargo","+stable","build","--offline","--locked","--message-format=json"],client)
    [exe] = [Path(row["executable"]) for row in map(json.loads,build.read_bytes().splitlines())
             if row.get("executable") and row["target"]["name"] == "rdex-downstream-smoke"]
    binary = sha(exe)
    variants = {}
    for tag, (app, width, pins) in apps.items():
        dll, exports = app/"arith_fixture.dll", app/"exports.txt"
        if (sha(dll),sha(exports)) != (pins["dll"],pins["exports"]):
            raise RuntimeError("changed fixture after native run")
        [rva] = re.findall(r"^\s*\d+\s+[0-9A-Fa-f]+\s+([0-9A-Fa-f]+)\s+_?arith_mix\s*$",
                           exports.read_text(),re.M)
        raw = run(tag+"-remu",[exe,width,dll,rva],app)
        if sha(dll) != pins["dll"] or sha(exe) != binary:
            raise RuntimeError("changed client or DLL during Remu call")
        variants[tag] = dict(rva=int(rva,16), dll=pins["dll"], native=pins["runner"],
                             native_stdout=pins["stdout"], remu_stdout=sha(raw))
    (out/"build.json").write_text(json.dumps(dict(head=head,consumer=binary,variants=variants),indent=2))


if __name__ == "__main__":
    main()
