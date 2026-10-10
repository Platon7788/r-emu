//! `cargo xtask class-witness` and `cargo xtask class-eval` (task CLASS-EVAL,
//! plan P0 of `docs/superpowers/plans/2026-09-29-class-recovery.md`).
//!
//! * `class-witness` compiles the two witness programs under
//!   `rdex/tests/class_witness/src/` — `witness.cpp` (an executable) and
//!   `exports.cpp` (a DLL that exports whole classes by name, as Unreal
//!   Engine 2 modules do) — with cl.exe for each of {x86, x64} x {/GR, /GR-}
//!   x {/Od, /O2}, with /Zi and /DEBUG:FULL, into
//!   `target/class-witness/<config>/`; and `globals.cpp` (an executable with
//!   global objects, CRT tables, `atexit` and a TLS callback, task K3a) in
//!   each of those configurations with /MD and with /MT. It has `rdex`'s
//!   `class_eval` example
//!   read each PDB into `rdex/tests/class_witness/truth/<config>.tsv`, copies
//!   the [`PINNED`] binaries to `rdex/tests/class_witness/bin/<config>.bin`,
//!   and writes `rdex/tests/class_witness/manifest.tsv` (the compiler and
//!   linker versions, the flags, each binary's size and SHA-256, which are
//!   pinned). The PDBs and the unpinned binaries stay under `target/`, which
//!   git ignores. `--program <stem>` rebuilds one program's configurations
//!   and keeps every other committed binary, truth file and manifest line as
//!   it is (a rebuild changes the binaries' digests, see `Config::cl_flags`).
//!   Task K3h: it then writes the stripped witness (`--variants` alone
//!   does only that, see [`write_variants`]).
//!   Off-line and Windows-only: it needs Visual Studio. The gate
//!   replays the pinned binaries against their committed truth
//!   (`rdex/tests/class_witness_replay.rs`) and needs no compiler.
//! * `class-eval` is a launcher for the `class_eval` example, like
//!   `funcpeval`: the measurement needs `rdex` and its PDB reader, and
//!   `xtask` stays dependency-free.

// Task K3h: the stripped witness's transformations, one file shared with
// the `class_eval` example and `rdex/tests/class_witness_replay.rs`.
#[path = "../../rdex/tests/class_witness/strip.rs"]
#[allow(dead_code)]
mod strip;

use crate::gate::sha256::sha256_hex;
use crate::util::{cargo_bin, exit_code_byte, workspace_root};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const WITNESS_DIR: &str = "rdex/tests/class_witness";

/// The `cargo` invocation behind both commands' use of the example.
/// `--release`: the real corpus's PDBs are hundreds of megabytes.
const CLASS_EVAL: &[&str] = &[
    "run",
    "--release",
    "-p",
    "rdex",
    "--example",
    "class_eval",
    "--",
];

/// The configurations whose binaries are committed and replayed by the gate.
/// Every x86 /GR- build of both programs first (the owner's targets are
/// Unreal Engine 2 x86 modules built with /GR-), then the x86 /GR /O2 build
/// of each program, and the executable's x64 /GR /Od, /GR /O2 and /GR- /O2
/// builds, so the replay holds both RTTI settings, both widths and both
/// opt levels at each width. Task K3h adds the smallest `globals` build
/// (x86 /GR- /O2 /MD, 12,800 bytes), so the gate replays the data map's
/// metric and holds its floors. 209,408 bytes in all at most
/// (`tests/class_witness_replay.rs` holds the sum); the rest are rebuilt
/// by this command, and their truth is committed all the same.
pub(crate) const PINNED: &[&str] = &[
    "witness-x86-nogr-od",
    "witness-x86-nogr-o2",
    "exports-x86-nogr-od",
    "exports-x86-nogr-o2",
    "witness-x86-gr-o2",
    "exports-x86-gr-o2",
    "witness-x64-gr-od",
    "witness-x64-gr-o2",
    "witness-x64-nogr-o2",
    "globals-x86-nogr-o2-md",
];

/// One of the witness programs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Program {
    /// `witness`, `exports` or `globals`: the source's stem and the output's.
    stem: &'static str,
    /// Built with `/LD`.
    dll: bool,
    /// The CRT flags it is built with. A program built with more than one
    /// carries the CRT in its configuration names (`-md`, `-mt`).
    crts: &'static [&'static str],
    /// cl.exe flags of this program only.
    extra: &'static [&'static str],
}

const PROGRAMS: &[Program] = &[
    Program {
        stem: "witness",
        dll: false,
        crts: &["/MD"],
        extra: &[],
    },
    Program {
        stem: "exports",
        dll: true,
        crts: &["/MD"],
        extra: &[],
    },
    // Task K3a: the global objects. `/MT` as well, because a static CRT has
    // no `_initterm` import to anchor its tables on (the K3 design's T2);
    // C++20 for `constinit`, the decoy object initialised at compile time.
    Program {
        stem: "globals",
        dll: false,
        crts: &["/MD", "/MT"],
        extra: &["/std:c++20"],
    },
];

/// One configuration of the witness matrix.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Config {
    program: Program,
    /// `x64` or `x86`.
    arch: &'static str,
    /// `/GR` or `/GR-`.
    gr: &'static str,
    /// `/Od` or `/O2`.
    opt: &'static str,
    /// `/MD` or `/MT`.
    crt: &'static str,
}

impl Config {
    /// `witness-x64-gr-o2`, `exports-x86-nogr-od`: the file names under
    /// `bin/` and `truth/`.
    fn name(&self) -> String {
        let gr = if self.gr == "/GR" { "gr" } else { "nogr" };
        let opt = if self.opt == "/O2" { "o2" } else { "od" };
        let crt = if self.program.crts.len() > 1 {
            format!("-{}", self.crt.trim_start_matches('/').to_ascii_lowercase())
        } else {
            String::new()
        };
        format!("{}-{}-{gr}-{opt}{crt}", self.program.stem, self.arch)
    }

    /// The output's file name.
    fn output(&self) -> String {
        format!(
            "{}.{}",
            self.program.stem,
            if self.program.dll { "dll" } else { "exe" }
        )
    }

    /// The `vcvarsall.bat` argument: an x64 host, this target.
    fn vcvars_arg(&self) -> &'static str {
        if self.arch == "x64" { "x64" } else { "x64_x86" }
    }

    /// cl.exe's flags. `/MD` keeps the CRT's own classes out of the image
    /// (the static CRT would add dozens); `globals` is built with `/MT` as
    /// well. `/Brepro` is asked for but does not
    /// make the image a function of the input (measured 2026-09-29, cl
    /// 19.51): two builds differ in 69 bytes, the `TimeDateStamp`s and the
    /// `RSDS` GUID, and in nothing the truth reads. So a rebuild changes the
    /// committed digests; the truth it re-extracts is the same, which
    /// `git diff` over `truth/` shows.
    fn cl_flags(&self) -> Vec<&'static str> {
        let mut flags = vec![
            "/nologo", "/EHsc", self.crt, "/Zi", "/Brepro", self.gr, self.opt,
        ];
        flags.extend(self.program.extra);
        if self.program.dll {
            flags.push("/LD");
        }
        flags
    }

    /// link.exe's flags: full PDB, no incremental padding, `/OPT:REF,ICF` at
    /// `/O2` (identical-COMDAT folding, which can merge the twin classes'
    /// vftables) and `/OPT:NOICF` at `/Od`; the PDB's path in the image is
    /// its bare name, so the image does not depend on the checkout's path.
    fn link_flags(&self) -> Vec<String> {
        let opt = if self.opt == "/O2" {
            "/OPT:REF,ICF"
        } else {
            "/OPT:NOICF"
        };
        vec![
            "/DEBUG:FULL".to_string(),
            "/INCREMENTAL:NO".to_string(),
            "/Brepro".to_string(),
            opt.to_string(),
            format!("/PDB:{}.pdb", self.program.stem),
            format!("/PDBALTPATH:{}.pdb", self.program.stem),
        ]
    }
}

/// The thirty-two configurations, in the order the manifest lists them:
/// eight of `witness`, eight of `exports`, sixteen of `globals`.
fn matrix() -> Vec<Config> {
    let mut out = Vec::new();
    for &program in PROGRAMS {
        for arch in ["x64", "x86"] {
            for gr in ["/GR", "/GR-"] {
                for opt in ["/Od", "/O2"] {
                    for &crt in program.crts {
                        out.push(Config {
                            program,
                            arch,
                            gr,
                            opt,
                            crt,
                        });
                    }
                }
            }
        }
    }
    out
}

/// The environment `vcvarsall.bat <arg>` sets, read back through `set`. The
/// call goes through a one-line batch file in `scratch`: `cmd /c` with a
/// quoted path inside a quoted command line is not something Rust's argument
/// quoting and cmd's parser agree on.
pub(crate) fn vcvars_env(
    vcvarsall: &Path,
    arg: &str,
    scratch: &Path,
) -> Result<BTreeMap<String, String>, String> {
    let bat = scratch.join(format!("vcvars-{arg}.bat"));
    std::fs::write(
        &bat,
        format!(
            "@call \"{}\" {arg} >nul 2>&1 && set
",
            vcvarsall.display()
        ),
    )
    .map_err(|e| format!("{}: {e}", bat.display()))?;
    let out = Command::new("cmd")
        .args(["/d", "/c"])
        .arg(&bat)
        .output()
        .map_err(|e| format!("cmd: {e}"))?;
    if !out.status.success() {
        return Err(format!("vcvarsall.bat {arg} failed"));
    }
    let env: BTreeMap<String, String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    if !env.keys().any(|k| k.eq_ignore_ascii_case("VCToolsVersion")) {
        return Err(format!(
            "vcvarsall.bat {arg} set no VCToolsVersion: no MSVC toolset for this target"
        ));
    }
    Ok(env)
}

pub(crate) fn vcvarsall() -> Result<PathBuf, String> {
    if let Some(explicit) = std::env::var_os("VCVARSALL") {
        return Ok(PathBuf::from(explicit));
    }
    let vswhere =
        Path::new(r"C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe");
    let out = Command::new(vswhere)
        .args([
            "-latest",
            "-products",
            "*",
            "-requires",
            "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
            "-property",
            "installationPath",
        ])
        .output()
        .map_err(|e| format!("{}: {e}; set VCVARSALL", vswhere.display()))?;
    let root = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if root.is_empty() {
        return Err("vswhere found no Visual Studio with the C++ tools; set VCVARSALL".into());
    }
    Ok(Path::new(&root).join(r"VC\Auxiliary\Build\vcvarsall.bat"))
}

/// `tool` on the `Path` of `env`: the one vcvarsall put first.
pub(crate) fn tool_in(env: &BTreeMap<String, String>, tool: &str) -> Result<PathBuf, String> {
    let path = env
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("PATH"))
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    std::env::split_paths(path)
        .map(|dir| dir.join(tool))
        .find(|candidate| candidate.is_file())
        .ok_or_else(|| format!("{tool} is on no directory of the toolset's PATH"))
}

/// The first line of a tool's banner that carries its version.
fn banner(tool: &Path, env: &BTreeMap<String, String>) -> String {
    Command::new(tool)
        .env_clear()
        .envs(env)
        .env("VSLANG", "1033")
        .output()
        .ok()
        .and_then(|o| {
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&o.stderr),
                String::from_utf8_lossy(&o.stdout)
            );
            text.lines()
                .find(|l| l.contains("Version"))
                .map(|l| l.trim().to_string())
        })
        .unwrap_or_else(|| format!("{}: no version banner", tool.display()))
}

pub(crate) fn run_class_witness(args: &[String]) -> ExitCode {
    if let [flag] = args
        && flag == "--variants"
    {
        return match write_variants() {
            Ok(summary) => {
                println!("{summary}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("xtask class-witness --variants: {e}");
                ExitCode::from(1)
            }
        };
    }
    let only = match args {
        [] => None,
        [flag, stem] if flag == "--program" && PROGRAMS.iter().any(|p| p.stem == stem) => {
            Some(stem.as_str())
        }
        _ => {
            let stems: Vec<&str> = PROGRAMS.iter().map(|p| p.stem).collect();
            eprintln!(
                "xtask: `class-witness` takes no arguments, `--program <{}>` or `--variants`, got {args:?}",
                stems.join("|")
            );
            return ExitCode::from(2);
        }
    };
    match build_witness(only) {
        Ok(summary) => {
            println!("{summary}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("xtask class-witness: {e}");
            ExitCode::from(1)
        }
    }
}

/// The committed manifest's binary lines, by configuration name: what a
/// `--program` run keeps for the programs it does not rebuild.
fn committed_lines(witness: &Path) -> BTreeMap<String, String> {
    std::fs::read_to_string(witness.join("manifest.tsv"))
        .unwrap_or_default()
        .lines()
        .filter(|l| l.starts_with("binary\t"))
        .filter_map(|l| Some((l.split('\t').nth(1)?.to_string(), format!("{l}\n"))))
        .collect()
}

fn build_witness(only: Option<&str>) -> Result<String, String> {
    let root = workspace_root();
    let witness = root.join(WITNESS_DIR);
    let vcvarsall = vcvarsall()?;
    let scratch = root.join("target").join("class-witness");
    std::fs::create_dir_all(&scratch).map_err(|e| format!("{}: {e}", scratch.display()))?;
    // Everything is written to a staging directory first and swapped in
    // only once every configuration built and read back: a failed run
    // leaves the committed witness exactly as it was.
    let staging = scratch.join("staging");
    if staging.exists() {
        std::fs::remove_dir_all(&staging).map_err(|e| format!("{}: {e}", staging.display()))?;
    }
    let bin_dir = staging.join("bin");
    let truth_dir = staging.join("truth");
    std::fs::create_dir_all(&bin_dir).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&truth_dir).map_err(|e| e.to_string())?;
    let committed = committed_lines(&witness);
    let mut envs: BTreeMap<&str, BTreeMap<String, String>> = BTreeMap::new();
    let mut manifest = String::from(
        "# The class witness's manifest (task CLASS-EVAL): written by `cargo xtask class-witness`. Each binary line names a configuration, the flags it was built with, the tools that built it, its size and SHA-256, and whether it is pinned (committed as bin/<config>.bin and replayed by tests/class_witness_replay.rs, which checks the digest before it trusts truth/<config>.tsv). An unpinned binary is rebuilt by the command; its truth is committed all the same.\n",
    );
    let mut built = 0usize;
    let mut pinned_bytes = 0usize;
    for config in matrix() {
        let name = config.name();
        if only.is_some_and(|stem| stem != config.program.stem) {
            // Kept as committed: its line, its truth and its pinned binary.
            let line = committed.get(&name).ok_or_else(|| {
                format!("{name}: not in the committed manifest; run without `--program` once")
            })?;
            // A line written before the CRT was a field gains it (`/MD`, the
            // only CRT those builds had).
            if line.contains("\tcrt=") {
                manifest.push_str(line);
            } else {
                manifest.push_str(&line.replacen(
                    "\tpinned=",
                    &format!("\tcrt={}\tpinned=", config.crt),
                    1,
                ));
            }
            let truth = witness.join("truth").join(format!("{name}.tsv"));
            std::fs::copy(&truth, truth_dir.join(format!("{name}.tsv")))
                .map_err(|e| format!("{}: {e}", truth.display()))?;
            if PINNED.contains(&name.as_str()) {
                let bin = witness.join("bin").join(format!("{name}.bin"));
                std::fs::copy(&bin, bin_dir.join(format!("{name}.bin")))
                    .map_err(|e| format!("{}: {e}", bin.display()))?;
                pinned_bytes += std::fs::metadata(&bin).map_or(0, |m| m.len() as usize);
            }
            continue;
        }
        let arg = config.vcvars_arg();
        if !envs.contains_key(arg) {
            envs.insert(arg, vcvars_env(&vcvarsall, arg, &scratch)?);
        }
        let env = &envs[arg];
        let source = witness
            .join("src")
            .join(format!("{}.cpp", config.program.stem));
        let dir = scratch.join(&name);
        // A fresh directory every time: cl appends a compile's types to the
        // `/Fd` PDB already there, and the linker then carries a stale
        // definition beside the new one (measured: a class edited between two
        // runs had both field lists in the PDB, and the truth read the old).
        if dir.exists() {
            std::fs::remove_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let cl_exe = tool_in(env, "cl.exe")?;
        let link_exe = tool_in(env, "link.exe")?;
        let output = config.output();
        let out = Command::new(&cl_exe)
            .args(config.cl_flags())
            .arg(format!("/Fe{output}"))
            .arg(format!("/Fd{}.cl.pdb", config.program.stem))
            .arg(&source)
            .arg("/link")
            .args(config.link_flags())
            .current_dir(&dir)
            .env_clear()
            .envs(env)
            .env("VSLANG", "1033")
            .output()
            .map_err(|e| format!("cl: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "{name}: cl failed:\n{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        let image = dir.join(&output);
        let bytes = std::fs::read(&image).map_err(|e| format!("{}: {e}", image.display()))?;
        let pinned = PINNED.contains(&name.as_str());
        if pinned {
            let bin = bin_dir.join(format!("{name}.bin"));
            std::fs::write(&bin, &bytes).map_err(|e| format!("{}: {e}", bin.display()))?;
            pinned_bytes += bytes.len();
        }
        let truth = truth_dir.join(format!("{name}.tsv"));
        let status = Command::new(cargo_bin())
            .args(CLASS_EVAL)
            .arg("--extract")
            .arg(&image)
            .arg("--pdb")
            .arg(dir.join(format!("{}.pdb", config.program.stem)))
            .arg("--source")
            .arg(&source)
            .args(["--label", &name, "--out"])
            .arg(&truth)
            .current_dir(&root)
            .status()
            .map_err(|e| format!("cargo: {e}"))?;
        if !status.success() {
            return Err(format!("{name}: the truth extraction failed"));
        }
        manifest.push_str(&format!(
            "binary\t{name}\tprogram={}\tarch={}\tgr={}\topt={}\tcrt={}\tpinned={}\tsize={}\tsha256={}\tcl={}\tlink={}\tcflags={}\tlflags={}\n",
            config.program.stem,
            config.arch,
            config.gr,
            config.opt,
            config.crt,
            u8::from(pinned),
            bytes.len(),
            sha256_hex(&bytes),
            banner(&cl_exe, env),
            banner(&link_exe, env),
            config.cl_flags().join(" "),
            config.link_flags().join(" "),
        ));
        built += 1;
    }
    let path = staging.join("manifest.tsv");
    std::fs::write(&path, manifest).map_err(|e| format!("{}: {e}", path.display()))?;
    swap_in(&staging, &witness, &scratch)?;
    // Task K3h: the stripped variants of the globals builds just made.
    if only.is_none_or(|stem| stem == "globals") {
        println!("{}", write_variants()?);
    }
    Ok(format!(
        "{built} configurations built ({} kept as committed), {} pinned ({pinned_bytes} bytes) in {WITNESS_DIR}/bin; truth in {WITNESS_DIR}/truth, manifest {WITNESS_DIR}/manifest.tsv; PDBs and unpinned binaries under target/class-witness/",
        matrix().len() - built,
        PINNED.len()
    ))
}

/// The stripped witness (task K3h, the K3 design's "The stripped witness"):
/// each `globals` build transformed by [`strip::strip`] into every
/// [`strip::VARIANTS`], written beside the build as
/// `target/class-witness/<config>/variants/globals~<variant>.exe`, with a
/// `variants.tsv` naming each file's SHA-256 and what was taken out. The
/// pinned build is read from `bin/`, the rest from where this command built
/// them; a build that is not there is named and skipped. The variants share
/// their build's truth: nothing moves, so every RVA it names is the same
/// byte. The `class_eval` example and the replay apply the same
/// transformation in memory, from this one file.
fn write_variants() -> Result<String, String> {
    let root = workspace_root();
    let witness = root.join(WITNESS_DIR);
    let scratch = root.join("target").join("class-witness");
    let mut written = 0usize;
    let mut skipped = Vec::new();
    for config in matrix().into_iter().filter(|c| c.program.stem == "globals") {
        let name = config.name();
        let source = if PINNED.contains(&name.as_str()) {
            witness.join("bin").join(format!("{name}.bin"))
        } else {
            scratch.join(&name).join(config.output())
        };
        let Ok(bytes) = std::fs::read(&source) else {
            skipped.push(name);
            continue;
        };
        let dir = scratch.join(&name).join("variants");
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let mut tsv = String::from(
            "# The stripped variants of this build (task K3h), written by `cargo xtask class-witness --variants` from rdex/tests/class_witness/strip.rs; they share the build's truth.\n",
        );
        for variant in strip::VARIANTS {
            let stripped = strip::strip(&bytes, variant).map_err(|e| format!("{name}: {e}"))?;
            let file = format!("globals~{}.exe", variant.key());
            let path = dir.join(&file);
            std::fs::write(&path, &stripped.bytes)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            tsv.push_str(&format!(
                "variant\t{}\tfile={file}\tsha256={}\tdebug_entries={}\trelocation_bytes={}\tdescriptors={}\n",
                variant.key(),
                sha256_hex(&stripped.bytes),
                stripped.debug_entries,
                stripped.relocation_bytes,
                stripped.descriptors
            ));
            written += 1;
        }
        let path = dir.join("variants.tsv");
        std::fs::write(&path, tsv).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    let skipped = if skipped.is_empty() {
        String::new()
    } else {
        format!(
            "; not built, so not transformed: {} (run `cargo xtask class-witness --program globals`)",
            skipped.join(", ")
        )
    };
    Ok(format!(
        "{written} stripped variants written under target/class-witness/<config>/variants/{skipped}"
    ))
}

/// Replace `bin/`, `truth/` and `manifest.tsv` under `witness` with the
/// staged ones. Each committed directory is first moved aside (never
/// deleted before its replacement is in place) and removed only after the
/// staged one took its name; a failed rename moves it back.
fn swap_in(staging: &Path, witness: &Path, scratch: &Path) -> Result<(), String> {
    for dir in ["bin", "truth"] {
        let live = witness.join(dir);
        let aside = scratch.join(format!("replaced-{dir}"));
        if aside.exists() {
            std::fs::remove_dir_all(&aside).map_err(|e| format!("{}: {e}", aside.display()))?;
        }
        if live.exists() {
            std::fs::rename(&live, &aside).map_err(|e| format!("{}: {e}", live.display()))?;
        }
        if let Err(e) = std::fs::rename(staging.join(dir), &live) {
            if aside.exists() {
                let _ = std::fs::rename(&aside, &live);
            }
            return Err(format!("{}: {e}", live.display()));
        }
        if aside.exists() {
            std::fs::remove_dir_all(&aside).map_err(|e| format!("{}: {e}", aside.display()))?;
        }
    }
    std::fs::copy(staging.join("manifest.tsv"), witness.join("manifest.tsv"))
        .map_err(|e| format!("manifest.tsv: {e}"))?;
    Ok(())
}

/// The full `cargo` argument list for `class-eval`, with the caller's
/// arguments forwarded verbatim after `--`.
fn class_eval_args(forwarded: &[String]) -> Vec<String> {
    let mut args: Vec<String> = CLASS_EVAL.iter().map(|s| s.to_string()).collect();
    args.extend(forwarded.iter().cloned());
    args
}

/// `cargo xtask class-eval [args...]` — shell out to `rdex`'s `class_eval`
/// example. The child's exit code is passed through: a run that measured
/// nothing is non-zero, never a green result.
pub(crate) fn run_class_eval(forwarded: &[String]) -> ExitCode {
    let cargo = cargo_bin();
    let args = class_eval_args(forwarded);
    eprintln!("$ cargo {}", args.join(" "));
    let status = match Command::new(&cargo).args(&args).status() {
        Ok(status) => status,
        Err(err) => {
            eprintln!("xtask: could not launch `{cargo}`: {err}");
            return ExitCode::from(1);
        }
    };
    if status.success() {
        return ExitCode::SUCCESS;
    }
    ExitCode::from(exit_code_byte(status.code().unwrap_or(1)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::steps::GATE;

    #[test]
    fn the_matrix_is_every_program_arch_rtti_setting_opt_level_and_crt() {
        let names: Vec<String> = matrix().iter().map(Config::name).collect();
        assert_eq!(names.len(), 32);
        assert_eq!(names[0], "witness-x64-gr-od");
        assert_eq!(names[15], "exports-x86-nogr-o2");
        assert_eq!(names[16], "globals-x64-gr-od-md");
        assert_eq!(names[17], "globals-x64-gr-od-mt");
        assert_eq!(names[31], "globals-x86-nogr-o2-mt");
        for c in matrix() {
            assert!(c.cl_flags().contains(&"/Zi"));
            assert!(c.link_flags().iter().any(|f| f == "/DEBUG:FULL"));
            assert!(c.cl_flags().contains(&c.gr) && c.cl_flags().contains(&c.opt));
            let icf = c.link_flags().iter().any(|f| f == "/OPT:REF,ICF");
            assert_eq!(icf, c.opt == "/O2", "{}: ICF at /O2 only", c.name());
            assert_eq!(c.cl_flags().contains(&"/LD"), c.program.dll);
            assert!(c.cl_flags().contains(&c.crt));
        }
        // Task K3a: the globals witness is built with the static CRT too.
        let static_crt = matrix()
            .iter()
            .filter(|c| c.program.stem == "globals" && c.crt == "/MT")
            .count();
        assert_eq!(static_crt, 8);
        for pinned in PINNED {
            assert!(names.iter().any(|n| n == pinned), "{pinned} is not built");
        }
    }

    /// Every configuration the matrix builds is one the manifest lists, with
    /// its truth; exactly the pinned ones have a committed binary. A
    /// configuration dropped from one of them would leave a binary nobody
    /// measures, or a replay of a binary nobody rebuilds.
    #[test]
    fn the_committed_manifest_lists_the_matrix_and_pins_the_pinned() {
        let root = workspace_root().join(WITNESS_DIR);
        let manifest =
            std::fs::read_to_string(root.join("manifest.tsv")).expect("the committed manifest");
        let lines: Vec<&str> = manifest
            .lines()
            .filter(|l| l.starts_with("binary\t"))
            .collect();
        let listed: Vec<&str> = lines.iter().filter_map(|l| l.split('\t').nth(1)).collect();
        let names: Vec<String> = matrix().iter().map(Config::name).collect();
        assert_eq!(listed, names);
        for (line, name) in lines.iter().zip(&names) {
            let pinned = PINNED.contains(&name.as_str());
            assert!(
                line.contains(&format!("\tpinned={}\t", u8::from(pinned))),
                "{line}"
            );
            assert_eq!(
                root.join("bin").join(format!("{name}.bin")).is_file(),
                pinned,
                "{name}"
            );
            assert!(
                root.join("truth").join(format!("{name}.tsv")).is_file(),
                "{name}"
            );
        }
        let committed = std::fs::read_dir(root.join("bin")).expect("bin/").count();
        assert_eq!(
            committed,
            PINNED.len(),
            "bin/ holds exactly the pinned binaries"
        );
    }

    /// Task K3h: the stripped variants of the pinned globals build are
    /// deterministic, keep every byte in place, and take out what each
    /// says: the debug entries, the relocation blocks (and mark the image
    /// stripped), both together.
    #[test]
    fn the_stripped_variants_are_deterministic_and_take_out_their_source() {
        let pinned = PINNED
            .iter()
            .find(|p| p.starts_with("globals-"))
            .expect("a pinned globals build");
        let bytes = std::fs::read(
            workspace_root()
                .join(WITNESS_DIR)
                .join("bin")
                .join(format!("{pinned}.bin")),
        )
        .expect("the pinned globals build");
        for variant in strip::VARIANTS {
            let once = strip::strip(&bytes, variant).expect("strips");
            assert_eq!(once, strip::strip(&bytes, variant).expect("strips"));
            assert_eq!(once.bytes.len(), bytes.len());
            assert_eq!(once.debug_entries > 0, variant.removes_debug());
            assert_eq!(once.relocation_bytes > 0, variant.removes_relocations());
            // IMAGE_FILE_HEADER.Characteristics & IMAGE_FILE_RELOCS_STRIPPED.
            let pe = u32::from_le_bytes(bytes[0x3c..0x40].try_into().expect("4 bytes")) as usize;
            let stripped_flag = once.bytes[pe + 4 + 18] & 1 != 0;
            assert_eq!(stripped_flag, variant.removes_relocations());
        }
        assert_eq!(
            strip::Variant::of_key("stripped"),
            Some(strip::Variant::Stripped)
        );
        assert!(strip::strip(b"MZ not a PE", strip::Variant::NoDebug).is_err());
    }

    #[test]
    fn class_eval_forwards_its_arguments_after_the_separator() {
        let forwarded = vec!["--witness".to_string(), WITNESS_DIR.to_string()];
        let args = class_eval_args(&forwarded);
        let separator = args.iter().position(|a| a == "--").expect("`--` is needed");
        assert_eq!(&args[separator + 1..], &["--witness", WITNESS_DIR]);
        assert!(args.contains(&"--release".to_string()));
        assert_eq!(class_eval_args(&[]), CLASS_EVAL);
    }

    /// Both need what the gate must not: Visual Studio, and PDBs that are
    /// not in the repository. The gate replays the committed witness.
    #[test]
    fn class_witness_and_class_eval_are_not_gate_steps() {
        assert!(!GATE.iter().any(|step| {
            step.name == "class-witness"
                || step.name == "class-eval"
                || step.args.contains(&"class_eval")
        }));
    }
}
