"""Collect untimed observations for six pinned arithmetic fixtures on an approved Unicorn installation."""
import argparse
import hashlib
from importlib import metadata, util
import json
import os
from pathlib import Path
import sys

from peer_shapes import CORE_VERSION, SCHEMA, VERSION, collector_digest, compare, digest, reference, sha
from shapes import GPRS


def file_digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def approved_backend(approved_hash):
    # Do not install packages, load a library named in a receipt, or fall back
    # to a local SDK/archive. Use a trusted Python environment and wheel.
    try:
        dist = metadata.distribution("unicorn")
    except metadata.PackageNotFoundError as error:
        raise ValueError("Unicorn 2.1.4 is not installed in this interpreter") from error
    if dist.version != VERSION:
        raise ValueError(f"expected unicorn {VERSION}, found {dist.version}")
    if not approved_hash:
        raise ValueError("supply the independently approved wheel core SHA-256")
    digest(approved_hash)
    if os.environ.get("LIBUNICORN_PATH"):
        raise ValueError("native library search override is not supported")
    names = {"win32": "unicorn.dll", "linux": "libunicorn.so.2", "darwin": "libunicorn.2.dylib"}
    if sys.platform not in names:
        raise ValueError("unsupported wheel platform")
    spec = util.find_spec("unicorn")
    init = Path(dist.locate_file("unicorn/__init__.py")).resolve(strict=True)
    if not spec or not spec.origin or Path(spec.origin).resolve() != init:
        raise ValueError("import path disagrees with installed distribution")
    rel = "unicorn/lib/" + names[sys.platform]
    if rel not in {str(f).replace("\\", "/") for f in dist.files or ()}:
        raise ValueError("this distribution does not contain the expected packaged native core")
    core = Path(dist.locate_file(rel)).resolve(strict=True)
    if core.parent != init.parent / "lib" or file_digest(core) != approved_hash:
        raise ValueError("packaged native core does not match the approved identity")

    import unicorn as uc
    from unicorn import x86_const
    from unicorn.unicorn_py3.unicorn import uclib
    # The fixed 2.1.4 binding exposes the CDLL it actually selected. A search
    # fallback, even to a library with the same version string, is not evidence.
    loaded = Path(uclib._name)
    version = uc.uc_version()
    if (not loaded.is_absolute() or loaded.resolve(strict=True) != core
            or version != (2, 1, CORE_VERSION)):
        raise ValueError("unexpected loaded native core path or API version")
    regs = {name: getattr(x86_const, "UC_X86_REG_" + name.upper()) for name in (*GPRS, "rip", "rflags")}
    engine_id = dict(name="Unicorn", binding=dist.version, native_version=version[2],
                     arch="x86-64", core_sha256=approved_hash)
    return engine_id, lambda: uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64), regs, core


def observe(row, image, new_engine, regs):
    engine = new_engine()
    base = row["base"]
    engine.mem_map(base, len(image), 7)
    engine.mem_write(base, image)
    for name, value in zip(GPRS, row["initial"]["gprs"]):
        engine.reg_write(regs[name], value)
    for name in ("rip", "rflags"):
        engine.reg_write(regs[name], row["initial"][name])

    def snapshot():
        return dict(rip=engine.reg_read(regs["rip"]), rflags=engine.reg_read(regs["rflags"]),
                    gprs=[engine.reg_read(regs[name]) for name in GPRS],
                    regions=[list(region) for region in engine.mem_regions()],
                    memory_sha256=sha(engine.mem_read(base, len(image))))

    result = dict(profile=row["profile"], shape=row["shape"], page_size=engine.ctl_get_page_size(),
                  initial=snapshot(), passes=[])
    current = result["initial"]
    for _ in range(2):
        if current["memory_sha256"] != row["mapped_sha256"] or current["regions"] != [[base, base+len(image)-1, 7]]:
            raise ValueError("unexpected peer mapping or contents before start")
        start = {k: row[k] for k in ("begin", "until", "timeout", "count")}
        engine.emu_start(**start)
        current = snapshot()
        result["passes"].append(dict(start=start, outcome="completed", after=current))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("--core-sha256", help="independently approved packaged native core")
    args = parser.parse_args()
    try:
        ref, contract, images = reference(args.reference)
        identity, new_engine, regs, core = approved_backend(args.core_sha256)
        results = []
        for row in contract["workloads"]:
            try:
                results.append(observe(row, images[row["image_file"]], new_engine, regs))
            except Exception as error:
                raise ValueError(f'{row["profile"]}/{row["shape"]}: {error}') from error
        if file_digest(core) != identity["core_sha256"]:
            raise ValueError("core changed during acquisition")
        receipt = dict(schema=SCHEMA, collector_sha256=collector_digest(), reference_sha256=ref, engine=identity, gpr_order=GPRS, workloads=results)
    except (OSError, ImportError, ValueError, TypeError, KeyError, RuntimeError) as error:
        print(json.dumps(dict(accepted=False, error=str(error), peer="unverified", timing_eligible=False)))
        return 1
    # Keep divergent observed state for diagnosis, but never return success for it.
    print(json.dumps(receipt, indent=2))
    try:
        compare(ref, contract, receipt, args.core_sha256)
    except ValueError as error:
        print(str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
