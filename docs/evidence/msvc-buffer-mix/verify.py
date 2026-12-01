"""Reconcile saved observations against independent arithmetic; run no guest code."""
import hashlib
import json
from pathlib import Path
import runpy
import zipfile


# Frozen observation from commit 195838d5. Keep live collection separate:
# two equal outputs do not establish which binary produced either of them.
# These seals detect drift against the published bundle, not who authored it.
RECEIPT_SEAL = "6ed68302812cf9353187f0b92ab1239a928f7c0feb26cac70f8b3999d3ba5515"
MEMBERS_SEAL = "eec5a1bcf4ceb74b7e220b2e46708cee246e3626b26f46db6f2d37353a0d4e70"


def canonical_hash(value):
    data = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(data.encode("ascii")).hexdigest()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"historical snapshot has a repeated key: {key}")
        result[key] = value
    return result


def main():
    root = Path(__file__).resolve().parent
    receipt = json.loads((root / "receipt.json").read_bytes(), object_pairs_hook=unique_object)
    if canonical_hash(receipt) != RECEIPT_SEAL:
        raise ValueError("historical snapshot receipt differs from the published measurement")
    for name in ("arith.c", "native.c", "client.rs", "compare.py"):
        if hashlib.sha256((root / name).read_bytes()).hexdigest() != receipt["files"][name]:
            raise ValueError(f"{name}: source digest mismatch")

    with zipfile.ZipFile(root / "observations.zip") as z:
        names = z.namelist()
        if len(names) != len(set(names)):
            raise ValueError("historical snapshot contains duplicate members")
        # ZipFile.read also checks the member CRC. Hash the uncompressed data
        # so a change of timestamps, ordering or compression is immaterial.
        members = sorted((name, hashlib.sha256(z.read(name)).hexdigest()) for name in names)
        if canonical_hash(members) != MEMBERS_SEAL:
            raise ValueError("historical snapshot member contents differ from the published measurement")
        c = runpy.run_path(str(root / "compare.py"))
        expected = c["expected_rows"]()
        if len(expected) != 40 or set(receipt["report"]["variants"]) != set(c["TAGS"]):
            raise ValueError("wrong case or variant set")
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
