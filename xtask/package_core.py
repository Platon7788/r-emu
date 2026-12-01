"""Build a relocatable Remu64 source kit using Git, Python 3.11+ and stable Cargo."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import tarfile
import tempfile
import tomllib
import zipfile


ROOT = Path(subprocess.check_output(
    ["git", "-C", str(Path(__file__).resolve().parent), "rev-parse", "--show-toplevel"],
    text=True).strip()).resolve()
CLIENT = Path("examples/remu64-downstream")
RUN = "cargo +stable run --locked --offline"
TEST = "cargo +stable test --locked --offline --tests"
README = f"""# Remu64 integration kit

This is a source kit, not a certified release. Install stable Rust and a native
linker first. Extract the entire archive, then run from the host/ directory:

    {RUN}

The example distinguishes normal completion, refusal and an unmapped fetch.
To check cross-page data access, data hook order, stop and resume, run:

    {RUN} --example memory_hooks
    {RUN} --example memory_hooks -- --pause-state

Expect eight JSON lines, covering owned and copy-on-write memory.

To see a slice, an exhausted cumulative instruction limit and a successful
resume after raising the limit in both guest modes, run:

    {RUN} --example cumulative_budget

To check the public contracts on the machine where you will embed Remu64,
run the following from host/. The test targets use the packaged engine,
the same locked dependencies as the client, and no maintainer-only tools:

    {TEST} -- --test-threads=1

To exercise an x87 CPU checkpoint followed by a ten-byte store across two
mapped pages, run just the downstream context contract:

    cargo +stable test --locked --offline --test x87_context

To inspect a deferred x87 integer/BCD store fault, clear it in guest code,
and resume without replaying the store, run from host/:

    cargo +stable test --locked --offline --test x87_store_retry

Restoring registers does not restore memory. Supply the destination engine
with the code and data it should see before resuming at the saved RIP.

Cargo and installed subcommands such as Clippy discover host/.cargo/config.toml
when launched from host/ or its subdirectories. For example, with Clippy installed:

    cargo +stable clippy --locked --offline --bin remu64-downstream-smoke

STATUS.json lists the public test targets. This is not the full release gate.

To embed the core in another project, add remu64 as a path dependency pointing
at engine-kit/remu64. Cargo reads source configuration from the caller, not
from a dependency. For Cargo's built-in commands you can pass --config with the
path to engine-kit/.cargo/config.toml. For external subcommands, merge the source
replacement into your own workspace's .cargo/config.toml and adjust the vendor
path to suit that workspace. This kit does not vendor your other dependencies.
The engine package retains its upstream tests; the offline lock and vendor set
are for building the engine as a dependency, not for running its maintainer suite.
"""


def run(*args, cwd=ROOT):
    return subprocess.check_output(args, cwd=cwd)


def clean_revision():
    # The builder generates shipped files (including README.md and Cargo.toml).
    # Checking only the engine and consumer would let an edited copy of this
    # script stamp a different ZIP with the same clean Git revision.
    head = run("git", "rev-parse", "HEAD").decode().strip()
    builder = "xtask/package_core.py"
    expected = run("git", "rev-parse", f"{head}:{builder}").strip()
    actual = run("git", "hash-object", f"--path={builder}", "--",
                 str(Path(__file__).resolve())).strip()
    if actual != expected:
        raise ValueError("running kit builder differs from the committed builder")
    inputs = ("Cargo.toml", "Cargo.lock", "remu64", CLIENT.as_posix(), builder)
    if run("git", "status", "--porcelain=v1", "--untracked-files=all", "--", *inputs):
        raise ValueError("commit changes to engine, consumer and builder inputs before packaging")
    return head


def unpack_crate(archive, destination, head):
    with tarfile.open(archive, "r:gz") as tar:
        for entry in tar:
            name = PurePosixPath(entry.name)
            if (len(name.parts) < 2 or name.parts[0] != archive.stem
                    or ".." in name.parts or ":" in entry.name or "\\" in entry.name):
                raise ValueError(f"unexpected package path: {entry.name}")
            path = destination.joinpath(*name.parts[1:])
            if entry.isdir():
                continue
            if not entry.isfile():
                raise ValueError(f"non-file in package: {entry.name}")
            path.parent.mkdir(parents=True, exist_ok=True)
            with tar.extractfile(entry) as source, path.open("xb") as output:
                shutil.copyfileobj(source, output)
    vcs = json.loads((destination / ".cargo_vcs_info.json").read_bytes())["git"]
    if vcs.get("dirty") or vcs["sha1"] != head:
        raise ValueError("Cargo package provenance differs from source revision")


def public_contracts(manifest, source, packaged):
    """Resolve the standalone client's explicit test roots into the packaged crate."""
    roots = {}
    for spec in manifest.get("test", []):
        # Never turn a feature-gated or custom-harness target into a different test.
        if set(spec) != {"name", "path"}:
            raise ValueError(f"unsupported public test target declaration: {spec!r}")
        name = spec["name"]
        if not name or name in roots:
            raise ValueError(f"empty or duplicate public test name: {name!r}")
        original = (source / spec["path"]).resolve(strict=True)
        rel = original.relative_to(ROOT / "remu64" / "tests")
        target = packaged / "tests" / rel
        if not target.is_file() or target.read_bytes() != original.read_bytes():
            raise ValueError(f"public test does not match packaged source: {name}")
        roots[name] = (Path("../engine-kit/remu64/tests") / rel).as_posix()
    if not roots:
        raise ValueError("no public contract tests declared")
    return roots


def install_vendor_configs(engine, host, config):
    """Let Cargo and its subcommands discover the source map from host/.

    Keep the engine-local config usable independently (and via --config).
    Only the vendor path is relative to a different root in the host copy.
    """
    config = config.replace(b"\r\n", b"\n")
    expected = tomllib.loads(config.decode())
    sources = expected["source"]
    vendor = sources[sources["crates-io"]["replace-with"]]
    if vendor.get("directory") != "vendor":
        raise ValueError("Cargo did not emit a relocatable vendor configuration")
    vendor["directory"] = "../engine-kit/vendor"
    host_config = config.replace(b'directory = "vendor"', b'directory = "../engine-kit/vendor"')
    if tomllib.loads(host_config.decode()) != expected:
        raise ValueError("cannot rebase Cargo's vendor configuration for the host")
    for root, content in ((engine, config), (host, host_config)):
        (root / ".cargo").mkdir()
        (root / ".cargo/config.toml").write_bytes(content)


def make_kit(output):
    if not output.resolve().is_relative_to(ROOT):
        raise ValueError("write the kit inside the checkout, then copy it to its destination")
    if output.exists():
        raise FileExistsError(f"refusing to replace {output}")
    head = clean_revision()
    scratch = ROOT / "target" / "verification" / "kit-packing"
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch, prefix="build-") as tmp:
        work = Path(tmp)
        kit = work / "kit"
        engine = kit / "engine-kit"
        host = kit / "host"
        (host / "src").mkdir(parents=True)
        run("cargo", "+stable", "package", "-p", "remu64", "--locked", "--offline",
            "--no-verify", "--target-dir", str(work / "package-build"))
        archive, = (work / "package-build/package").glob("remu64-*.crate")
        unpack_crate(archive, engine / "remu64", head)

        source = ROOT / CLIENT
        manifest = tomllib.loads((source / "Cargo.toml").read_text(encoding="utf-8"))
        meta = manifest["package"]
        contracts = public_contracts(manifest, source, engine / "remu64")
        test_targets = "".join(
            f"\n[[test]]\nname = {json.dumps(name)}\npath = {json.dumps(path)}\n"
            for name, path in contracts.items())
        package = "\n".join(f"{k} = {json.dumps(meta[k])}"
                            for k in ("name", "version", "edition", "rust-version"))
        # Preserve the example's module path into the Cargo-packaged engine tests.
        example = CLIENT / "examples" / "memory_hooks.rs"
        target = engine / example
        target.parent.mkdir(parents=True)
        shutil.copyfile(ROOT / example, target)
        (host / "Cargo.toml").write_text(
            f"[package]\n{package}\npublish = false\n\n[workspace]\nresolver = \"3\"\n"
            '\n[dependencies]\nremu64 = { path = "../engine-kit/remu64" }\n'
            f'\n[[example]]\nname = "memory_hooks"\npath = "../engine-kit/{example.as_posix()}"\n' + test_targets,
            encoding="utf-8", newline="\n")
        shutil.copyfile(source / "Cargo.lock", host / "Cargo.lock")
        shutil.copyfile(source / "examples/checked_run.rs", host / "src/main.rs")
        # This standalone example has no out-of-tree modules: Cargo can
        # discover it by name directly in the relocated client.
        (host / "examples").mkdir()
        shutil.copyfile(source / "examples/cumulative_budget.rs", host / "examples/cumulative_budget.rs")
        config = run("cargo", "+stable", "vendor", "--offline", "--locked",
                     "--manifest-path", str(host / "Cargo.toml"), "vendor", cwd=engine)
        install_vendor_configs(engine, host, config)
        (kit / "README.md").write_text(README, encoding="utf-8", newline="\n")
        (kit / "STATUS.json").write_text(json.dumps({
            "commit": head, "release_accepted": False, "host_command": RUN,
            "public_test_targets": list(contracts), "public_test_command": TEST,
            "consumer_lock_sha256": hashlib.sha256((host / "Cargo.lock").read_bytes()).hexdigest(),
        }, indent=2) + "\n", encoding="utf-8", newline="\n")
        if clean_revision() != head:
            raise ValueError("source revision changed during packaging")
        built = work / "kit.zip"
        with zipfile.ZipFile(built, "w") as out:
            for p in sorted(kit.rglob("*"), key=lambda f: f.relative_to(kit).as_posix()):
                if p.is_symlink():
                    raise ValueError(f"cannot ship a link: {p}")
                if p.is_file():
                    entry = zipfile.ZipInfo(p.relative_to(kit).as_posix())
                    entry.create_system = 3
                    entry.external_attr = 0o100644 << 16
                    out.writestr(entry, p.read_bytes(), compress_type=zipfile.ZIP_DEFLATED)
        # Exclusive creation, including on filesystems without hard links.
        with built.open("rb") as src, output.open("xb") as dst:
            try:
                shutil.copyfileobj(src, dst)
                dst.flush()
            except BaseException:
                dst.close()
                output.unlink()
                raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new ZIP path in an existing directory")
    try:
        make_kit(parser.parse_args().output.absolute())
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"package_core: {error}\n")
