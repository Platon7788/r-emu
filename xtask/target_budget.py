"""Post-build retention. No build admission, whole-directory clean or external target paths."""
import argparse
from collections import defaultdict
from contextlib import ExitStack, contextmanager
import csv
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
HIGH = 75_000_000_000
LOW = 65_000_000_000
TAG = b"Signature: 8a477f597d28d172789f06886806bc55"
HASHED = re.compile(r"(lib)?([\w-]+)-([a-f0-9]{16})\.(exe|pdb|rlib|rmeta)")
DAY = 24 * 60 * 60
# Cross-target roots explicitly built by the release gate. A nested cache
# with a hyphenated name is not a target triple or a cleanup authorization.
MANAGED_CROSS = ("i686-pc-windows-msvc", "x86_64-pc-windows-msvc")


def linked(st):
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & 0x400)


def regular(path, directory=False):
    try:
        st = path.lstat()
    except FileNotFoundError:
        return False
    return not linked(st) and (stat.S_ISDIR if directory else stat.S_ISREG)(st.st_mode)


def size(root):
    """Logical file lengths (not free space). Never follow links/reparse points."""
    if not regular(root, True):
        return 0
    stack, total = [root], 0
    while stack:
        with os.scandir(stack.pop()) as entries:
            for entry in entries:
                st = entry.stat(follow_symlinks=False)
                if linked(st):
                    continue
                if stat.S_ISDIR(st.st_mode):
                    stack.append(entry.path)
                elif stat.S_ISREG(st.st_mode):
                    total += st.st_size
    return total


@contextmanager
def profile_lock(profile):
    # Cargo on the project's stable toolchain uses both build and artifact
    # locks (these can live in different directories with a split layout).
    # Only maintain co-located caches; don't create lock files for Cargo.
    with ExitStack() as stack:
        for name in (".cargo-build-lock", ".cargo-artifact-lock", ".cargo-lock"):
            path = profile / name
            if name == ".cargo-lock" and not path.exists():
                continue
            if not regular(path):
                raise OSError("missing or linked Cargo lock")
            f = stack.enter_context(path.open("r+b"))
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def tagged(root):
    marker = root / "CACHEDIR.TAG"
    if not regular(marker):
        return False
    with marker.open("rb") as f:
        return f.read(len(TAG)) == TAG


def profiles(target):
    # Never discover cleanup roots by recursively looking for a folder named
    # "build" or "incremental": target/verification may contain unique proofs.
    for root in (target, target / "qa-cache", target / "bench-cache"):
        marker = root / "CACHEDIR.TAG"
        if not regular(root, True):
            continue
        if os.path.lexists(marker):
            if not tagged(root):
                continue
        else:
            # Cargo does not always tag a target which existed before the build.
            info = root / ".rustc_info.json"
            if not regular(info) or info.stat().st_size > 1024 * 1024:
                continue
            try:
                meta = json.loads(info.read_bytes())
            except (UnicodeError, ValueError):
                continue
            if not isinstance(meta, dict) or not isinstance(meta.get("rustc_fingerprint"), int):
                continue
        parents = [root] + [root / name for name in MANAGED_CROSS
                            if regular(root / name, True) and tagged(root / name)]
        for parent in parents:
            for name in ("debug", "release"):
                profile = parent / name
                if regular(profile, True):
                    yield profile


def candidates(profile):
    """Groups of reproducible files. Keep final outputs and unknown contents."""
    inc = profile / "incremental"
    if regular(inc, True):
        for crate in inc.iterdir():
            if not regular(crate, True) or not re.fullmatch(r"[\w-]+-[a-z0-9]+", crate.name):
                continue
            for session in crate.iterdir():
                if not regular(session, True) or not re.fullmatch(r"s-[a-z0-9-]+", session.name):
                    continue
                files = list(session.iterdir())
                if not regular(session / "dep-graph.bin") or not all(
                    regular(f) and (f.name in {"dep-graph.bin", "query-cache.bin", "work-products.bin", "thin-lto-past-keys.bin"}
                                    or f.suffix in {".o", ".obj", ".bc", ".rmeta"}) for f in files
                ):
                    continue
                yield max(f.stat().st_mtime for f in files), files, session
    # Stable Cargo also uses build/<crate>/<unit hash>/{fingerprint,out}.
    # Never remove a unit or a build script directory wholesale.
    build = profile / "build"
    if regular(build, True):
        for crate in build.iterdir():
            if not regular(crate, True):
                continue
            outputs = defaultdict(list)
            for unit in crate.iterdir():
                out = unit / "out"
                if (not regular(unit, True) or not re.fullmatch(r"[0-9a-f]{16}", unit.name)
                        or not regular(unit / "fingerprint", True) or not regular(out, True)):
                    continue
                for f in out.iterdir():
                    if not regular(f) or f.suffix not in {".exe", ".pdb", ".rlib", ".rmeta"}:
                        continue
                    stem = f.stem.removeprefix("lib") if f.suffix in {".rlib", ".rmeta"} else f.stem
                    if regular(out / (stem + ".d")):
                        key = (re.sub(r"-[0-9a-f]{16}$", "", stem), f.suffix)
                        outputs[key].append((f.stat().st_mtime, f))
            yield from obsolete(outputs)
    deps = profile / "deps"
    if not regular(deps, True):
        return
    groups = defaultdict(list)
    for f in deps.iterdir():
        m = HASHED.fullmatch(f.name)
        if not m or not regular(f):
            continue
        # .d identifies a compiler-produced unit, not just a matching suffix.
        stem = f.stem.removeprefix("lib") if f.suffix in {".rlib", ".rmeta"} else f.stem
        if regular(deps / (stem + ".d")):
            groups[(m[1], m[2], m[4])].append((f.stat().st_mtime, f))
    yield from obsolete(groups)


def obsolete(groups):
    for group in groups.values():
        for stamp, path in sorted(group)[:-1]:
            if stamp < time.time() - DAY:
                yield stamp, [path], None


def _small(path, limit):
    if not regular(path) or path.stat().st_size > limit:
        return b""
    with path.open("rb") as f:
        data = f.read(limit + 1)
    return data if len(data) <= limit else b""


def _header(path, magic):
    if not regular(path):
        return False
    with path.open("rb") as f:
        return f.read(len(magic)) == magic


def _meta(path):
    try:
        obj = json.loads(_small(path, 65536))
    except (ValueError, UnicodeError, RecursionError):
        return {}
    return obj if isinstance(obj, dict) and type(obj.get("rustc")) is int else {}


def superseded_test_pairs(profile, root):
    """Native split-layout integration test intermediates, after a genuine relink is due.

    A Cargo fingerprint is a graph identity, not a source-content hash. Match a
    direct dependency to exactly one library unit, *then* require the library
    and its build marker to postdate the finished test. Mere age, the name of
    a crate or a change in the source tree is not evidence of a stale link.
    """
    target = root / "target"
    if profile not in (target / "debug", target / "qa-cache/debug"):
        return
    build = profile / "build"
    if not regular(build, True):
        return
    units = []
    for pkg in ("rdex", "remu64"):
        folder = build / pkg
        if not regular(folder, True):
            continue
        units.extend((pkg, u, u / "out", u / "fingerprint") for u in folder.iterdir()
                     if re.fullmatch(r"[a-f0-9]{16}", u.name) and regular(u, True)
                     and regular(u / "fingerprint", True))
    libs = defaultdict(list)
    for pkg, u, out, fp in units:
        marker = fp / ("lib-" + pkg)
        graph = _small(marker, 16)
        if not re.fullmatch(b"[0-9a-f]{16}", graph):
            continue
        meta = _meta(marker.with_suffix(".json"))
        key = pkg, int.from_bytes(bytes.fromhex(graph.decode("ascii")), "little")
        archive = out / f"lib{pkg}-{u.name}.rlib"
        # Even an incomplete second unit makes the lookup ambiguous.
        witness = None
        if (meta and regular(out, True) and regular(out / f"{pkg}-{u.name}.d")
                and _header(archive, b"!<arch>\n")):
            witness = meta["rustc"], min(archive.stat().st_mtime_ns, marker.stat().st_mtime_ns)
        libs[key].append(witness)
    for pkg, u, out, fp in units:
        if not regular(out, True):
            continue
        for j in fp.glob("test-integration-test-*.json"):
            name = j.stem.removeprefix("test-integration-test-")
            if not re.fullmatch(r"[a-zA-Z0-9_]+", name):
                continue
            marker = j.with_suffix("")
            if not re.fullmatch(b"[0-9a-f]{16}", _small(marker, 16)) or not regular(fp / ("dep-" + j.stem)):
                continue
            meta = _meta(j)
            deps = meta.get("deps")
            if not isinstance(deps, list) or len(deps) > 512:
                continue
            stem = out / f"{name}-{u.name}"
            exe, pdb = stem.with_suffix(".exe"), stem.with_suffix(".pdb")
            if not (regular(exe) and regular(pdb)) or (exe.stat().st_nlink, pdb.stat().st_nlink) != (1, 1):
                continue
            done = max(f.stat().st_mtime_ns for f in (exe, pdb, marker, j))
            stale = False
            for dep in deps:
                if (not isinstance(dep, list) or len(dep) != 4 or not isinstance(dep[1], str)
                        or dep[2] is not False or type(dep[3]) is not int):
                    continue
                matches = libs.get((dep[1], dep[3]), ())
                if (len(matches) == 1 and matches[0] is not None
                        and matches[0][0] == meta["rustc"]
                        and done + 2_000_000_000 < matches[0][1] <= time.time_ns()):
                    stale = True
                    break
            if not stale:
                continue
            src = root / pkg / "tests" / (name + ".rs")
            line = f"{pkg}/tests/{name}.rs:".encode()
            if (not regular(root / pkg, True) or not regular(src.parent, True) or not regular(src)
                    or line not in _small(stem.with_suffix(".d"), 262144).replace(b"\\", b"/").splitlines()
                    or not _header(exe, b"MZ") or not _header(pdb, b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0")):
                continue
            # Remove the executable first: an in-use Windows image refuses
            # unlink. Leave Cargo's graph/dep-info and the replacement library.
            yield done / 1e9, [exe, pdb], None


def sweep(root, high=HIGH, low=LOW):
    target = root.resolve() / "target"
    if target.is_symlink() or (target.exists() and not regular(target, True)):
        raise OSError("target is not a plain directory")
    before = size(target)
    result = dict(before=before, after=before, removed=0, busy=0, status="within-budget")
    if before <= high:
        return result
    estimated = before
    for profile in profiles(target):
        if estimated <= low:
            break
        try:
            with profile_lock(profile):
                stale = list(superseded_test_pairs(profile, target.parent))
                claimed = {f for _, group, _ in stale for f in group}
                groups = stale + [g for g in candidates(profile) if not claimed.intersection(g[1])]
                for _, group, session in sorted(groups, key=lambda g: g[0]):
                    if estimated <= low:
                        break
                    for f in group:
                        if (target not in f.parents or not regular(f)
                                or not all(regular(d, True) for d in f.parents if d == target or target in d.parents)):
                            raise OSError("invalid cleanup path")
                        length = f.stat().st_size
                        f.unlink()
                        estimated -= length
                        result["removed"] += 1
                    if session is not None:
                        session.rmdir()
        except OSError as exc:
            result["busy"] += 1
            print(f"target-budget: skipped {profile}: {exc}", file=sys.stderr)
    result["after"] = size(target)
    result["status"] = "over-budget" if result["after"] > high else "within-budget"
    return result


def windows_building():
    if os.name != "nt":
        return False
    exe = Path(os.environ["SystemRoot"]) / "System32/tasklist.exe"
    data = subprocess.check_output([str(exe), "/FO", "CSV", "/NH"])
    names = {row[0].lower() for row in csv.reader(data.decode(errors="replace").splitlines()) if row}
    return bool(names & {"cargo.exe", "rustc.exe", "rustdoc.exe", "link.exe", "clippy-driver.exe"})


def maintenance(scheduled=False):
    try:
        if windows_building():
            print("target-budget: deferred while a build is running", file=sys.stderr)
            return
        result = sweep(ROOT)
        print("target-budget:", json.dumps(result), file=sys.stderr)
        target = ROOT / "target"
        if scheduled and regular(target, True):
            # Replace the report, never append indefinitely or follow a report link.
            with tempfile.NamedTemporaryFile("w", dir=target, delete=False) as tmp:
                json.dump(dict(result, checked_epoch=time.time()), tmp)
            os.replace(tmp.name, target / ".target-budget-last.json")
    except (OSError, subprocess.SubprocessError) as exc:
        print("target-budget: maintenance deferred:", exc, file=sys.stderr)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cargo", nargs=argparse.REMAINDER, help="run Cargo, then maintain the checkout")
    parser.add_argument("--scheduled", action="store_true", help="record the last idle sweep")
    args = parser.parse_args(argv)
    code = 0
    if args.cargo is not None:
        code = subprocess.call(["cargo", *args.cargo])
    maintenance(args.scheduled)
    return code


if __name__ == "__main__":
    sys.exit(main())
