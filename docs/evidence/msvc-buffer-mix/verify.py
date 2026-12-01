"""Reconcile saved observations against independent arithmetic; run no guest code."""
import json
from pathlib import Path
import runpy
import zipfile


def main():
    root = Path(__file__).resolve().parent
    c = runpy.run_path(str(root / "compare.py"))
    receipt = json.loads((root / "receipt.json").read_bytes())
    expected = c["expected_rows"]()
    if len(expected) != 40 or set(receipt["report"]["variants"]) != set(c["TAGS"]):
        raise ValueError("wrong case or variant set")
    with zipfile.ZipFile(root / "observations.zip") as z:
        if z.testzip() is not None or len(z.namelist()) != len(set(z.namelist())):
            raise ValueError("ambiguous or damaged archive")
        for name in ("arith.c", "native.c", "client.rs", "compare.py"):
            if c["digest"]((root / name).read_bytes()) != receipt["files"][name]:
                raise ValueError(f"{name}: source digest mismatch")
        build = json.loads(z.read("build.json"))
        report = json.loads(z.read("final-comparison.json"))
        if build != receipt["build"] or report != receipt["report"]:
            raise ValueError("inconsistent receipt")
        for tag in c["TAGS"]:
            ident = json.loads(z.read(f"{tag}/native-identity.json"))
            info = build["variants"][tag]
            if not (ident["dll"] == info["dll"] == report["variants"][tag]["dll"]
                    and info["native"] == ident["runner"]
                    and ident["stdout"] == info["native_stdout"]
                    and ident["c_source"] == receipt["files"]["arith.c"]
                    and ident["caller_source"] == receipt["files"]["native.c"]):
                raise ValueError(f"{tag}: native identity mismatch")
            for engine, ext in (("native", "out"), ("remu", "out"), ("unicorn", "csv")):
                name = f"{tag}-{engine}.{ext}"
                raw = zipfile.Path(z, name)
                h = c["digest"](raw.read_bytes())
                if h != receipt["files"][name] or (engine != "unicorn" and h != info[engine + "_stdout"]):
                    raise ValueError(f"{name}: stream digest mismatch")
                c["match"](name, expected, c["load_rows"](raw))
    print("Verified 4 compiler variants x 40 calls x 3 saved execution streams, each against math.")


if __name__ == "__main__":
    main()
