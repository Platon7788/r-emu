"""Check a stock bench log against the intended Git commit, not the runner's checkout.

Use at the repository root. This checks the printed source identity. It does not
establish executable provenance: retain the build paths, binary SHA-256 and log.
"""
import argparse
import io
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import zipfile


def digest(commit):
    if not re.fullmatch(r"[0-9a-f]{7,40}", commit):
        raise ValueError("expected a hexadecimal commit ID")
    archive = subprocess.check_output(
        ["git", "archive", "--format=zip", commit, "remu64/src"]
    )
    value = 0xcbf2_9ce4_8422_2325
    with zipfile.ZipFile(io.BytesIO(archive)) as tree:
        sources = sorted(
            (name for name in tree.namelist() if name.endswith(".rs")),
            key=lambda name: PurePosixPath(name).parts,
        )
        for name in sources:
            content = tree.read(name).decode("utf-8")
            lines = (line.strip() for line in content.split("\n"))
            data = name.encode() + b"".join(
                line.encode() + b"\n" for line in lines if line and not line.startswith("//")
            )
            # Deliberately the project's legacy multiplier, not standard FNV-64.
            for byte in data:
                value = ((value ^ byte) * 0x1000_0000_01b3) & 0xffff_ffff_ffff_ffff
    return f"{value:016x}", len(sources)


def check(commit, log):
    expected = digest(commit)
    lines = re.findall(r"^-- engine-digest: ([0-9a-f]{16}) (\d+) --$", log, re.MULTILINE)
    if len(lines) != 1:
        raise ValueError(f"expected one source digest, found {len(lines)}")
    observed = (lines[0][0], int(lines[0][1]))
    if observed != expected:
        raise ValueError(f"{commit}: expected {expected}, observed {observed}")
    return expected


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("commit")
    parser.add_argument("log", type=Path)
    args = parser.parse_args()
    try:
        result = check(args.commit, args.log.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, subprocess.CalledProcessError, zipfile.BadZipFile) as exc:
        sys.exit(f"source identity check failed: {exc}")
    print(f"{args.commit}: {result[0]} ({result[1]} Rust sources)")
