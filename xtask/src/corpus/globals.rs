//! The globals witness in the dump corpus (task K3g): `dump-corpus` dumps
//! the global-objects witness of task K3a at `main`, and `corpus-check`
//! holds rdex's data map of each dump to the witness's PDB truth.
//!
//! # The legs
//!
//! * **The sixteen executables** `cargo xtask class-witness` builds from
//!   `rdex/tests/class_witness/src/globals.cpp` ({x64, x86} × {/GR, /GR-} ×
//!   {/Od, /O2} × {/MD, /MT}), taken from `target/class-witness/<config>/`
//!   only when their SHA-256 is the one `rdex/tests/class_witness/
//!   manifest.tsv` records, so the committed truth
//!   (`truth/<config>.tsv`) is theirs. Each is started by `dump_at`
//!   (`rdex/tests/dump_corpus/dump_at.c`) and dumped at `main`, where every
//!   dynamic initializer has run and no `atexit` function has.
//! * **Two DLL legs**, the same source built as a DLL (x64 and x86, `/GR
//!   /O2 /MD`) and loaded by `rdex/tests/dump_corpus/globals_host.c`,
//!   dumped at `host_loaded`: a DLL keeps its `atexit` registrations in its
//!   module-local onexit table, which the data map decodes from the dump.
//!   Its truth is extracted from the DLL's own PDB
//!   (`examples/class_eval.rs --extract`).
//!
//! Each leg is dumped twice, `MiniDumpWithFullMemory` and `MiniDumpNormal`
//! (whose data sections are not captured: the map's `NotCaptured` side).
//!
//! # What `corpus-check` holds them to
//!
//! `examples/globals_dump_eval.rs` reads each dump (census, data map) and
//! prints its counts; [`violations`] is the rule:
//!
//! * no class claim is wrong, at any tier, on any dump;
//! * no item is contested by the census and no `PE0252` is raised: at
//!   `main` no global has been destroyed or reassigned;
//! * on a full-memory dump, **every** class claim is `Observed` (the
//!   census joined it), and a `/GR` leg makes at least one;
//! * an executable built `/MD` gets its `PE0255` (a `/MT` one carries the
//!   CRT's own table and calls no CRT import: the door locates no table
//!   there and says nothing, a limit of K3g's static location); a DLL
//!   leg's full dump decodes its
//!   onexit table to exactly the truth's registrations, none wrong, no
//!   `PE0254`.
//!
//! Under `--inject`, one right `Observed` claim of a full dump is turned
//! into a wrong one in the parsed counts, and the rule must report it. And
//! (task K3h) three defects are made in copies of the real inputs, every
//! full-memory leg that can hold one, and the data map must report each by
//! its code ([`INJECTIONS`], [`judge_injection`]): a class global's vptr
//! word overwritten in the dump with another class's vtable (`PE0252`), the
//! POGO record that opens a CRT table moved by one slot in the module's
//! file (`PE0248` when the sources' bounds disagree, or `PE0246` when the
//! moved record overlaps its neighbour and is ignored), and that table's
//! opening bracket moved one slot (`PE0248`). A file injection that leaves
//! the map holding the table at other bounds is not reported, whatever the
//! codes say. A leg with nothing to inject into says so and is not
//! counted; a kind no leg could hold is a skip, which fails the run.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use super::check::{InjectOutcome, Totals};
use super::manifest::{self, Row};
use crate::class_eval::{tool_in, vcvars_env, vcvarsall};
use crate::util::{cargo_bin, workspace_root};

/// The comparator's name in the totals.
pub(crate) const C_GLOBALS: &str = "globals data map vs truth";

/// The dumps of a leg: MiniDumpWriteDump's flags by the manifest's name.
const DUMP_FLAGS: [(&str, u32); 2] = [("full", 0x2), ("normal", 0x0)];

const DUMP_TIMEOUT: Duration = Duration::from_secs(300);
const EVAL_TIMEOUT: Duration = Duration::from_secs(600);

/// One leg of the globals witness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Leg {
    /// `globals-x64-gr-o2-md`, `globals-dll-x64-gr-o2-md`.
    pub label: String,
    /// `x64` or `x86`.
    pub arch: &'static str,
    /// The DLL leg.
    pub dll: bool,
    /// Built with `/GR`.
    pub rtti: bool,
    /// Built with `/MD`: the CRT is a DLL.
    pub crt_dll: bool,
}

/// Every leg, in the order `dump-corpus` takes them.
pub(crate) fn legs() -> Vec<Leg> {
    let mut legs = Vec::new();
    for arch in ["x64", "x86"] {
        for gr in ["gr", "nogr"] {
            for opt in ["od", "o2"] {
                for crt in ["md", "mt"] {
                    legs.push(Leg {
                        label: format!("globals-{arch}-{gr}-{opt}-{crt}"),
                        arch,
                        dll: false,
                        rtti: gr == "gr",
                        crt_dll: crt == "md",
                    });
                }
            }
        }
    }
    for arch in ["x64", "x86"] {
        legs.push(Leg {
            label: format!("globals-dll-{arch}-gr-o2-md"),
            arch,
            dll: true,
            rtti: true,
            crt_dll: true,
        });
    }
    legs
}

fn writer(arch: &str) -> &'static str {
    if arch == "x64" {
        "dbghelp64"
    } else {
        "dbghelp32"
    }
}

/// The matrix cells of the globals legs.
pub(crate) fn cells() -> Vec<manifest::Cell> {
    let mut cells = Vec::new();
    for leg in legs() {
        for (name, flags) in DUMP_FLAGS {
            cells.push((
                format!("witness:{}", leg.label),
                writer(leg.arch).to_string(),
                format!("{name}={flags:#x}"),
                "mid".to_string(),
                format!("{}/native", leg.arch),
            ));
        }
    }
    cells
}

// ===========================================================================
// dump-corpus
// ===========================================================================

/// Build, dump and record every leg (or the one `only` names) under `out`.
pub(crate) fn run(out: &Path, only: Option<&str>) -> Result<Vec<Row>, String> {
    let root = workspace_root();
    let scratch = root.join("target").join("dump-corpus").join("globals");
    std::fs::create_dir_all(&scratch).map_err(|e| format!("{}: {e}", scratch.display()))?;
    let vcvarsall = vcvarsall()?;
    let mut envs: BTreeMap<&'static str, BTreeMap<String, String>> = BTreeMap::new();
    for (arch, arg) in [("x64", "x64"), ("x86", "x64_x86")] {
        envs.insert(arch, vcvars_env(&vcvarsall, arg, &scratch)?);
    }
    let dump_at = build_dump_at(&scratch, &envs)?;
    let extractor = build_example("class_eval")?;
    let recorded = recorded_digests(&root)?;
    let mut rows = Vec::new();
    for leg in legs() {
        if only.is_some_and(|o| o != leg.label) {
            continue;
        }
        let dir = out.join("witness").join(&leg.label);
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let truth = dir.join("truth.tsv");
        let (exe, function, args) = if leg.dll {
            let built = build_dll_leg(&scratch, &leg, &envs[leg.arch])?;
            extract_truth(&extractor, &built, &truth, &leg.label)?;
            (
                built.join("host.exe"),
                "host_loaded",
                vec![built.join("globals.dll").display().to_string()],
            )
        } else {
            let config = leg.label.as_str();
            let exe = root
                .join("target")
                .join("class-witness")
                .join(config)
                .join("globals.exe");
            let bytes = std::fs::read(&exe).map_err(|e| {
                format!(
                    "{}: {e}; run `cargo xtask class-witness` first",
                    exe.display()
                )
            })?;
            let digest = crate::gate::sha256::sha256_hex(&bytes);
            if recorded.get(config) != Some(&digest) {
                return Err(format!(
                    "{}: its SHA-256 is not the one rdex/tests/class_witness/manifest.tsv records, so the committed truth is not its truth; run `cargo xtask class-witness`",
                    exe.display()
                ));
            }
            let committed = root
                .join("rdex/tests/class_witness/truth")
                .join(format!("{config}.tsv"));
            std::fs::copy(&committed, &truth)
                .map_err(|e| format!("{}: {e}", committed.display()))?;
            (exe, "main", Vec::new())
        };
        for (i, (name, flags)) in DUMP_FLAGS.iter().enumerate() {
            let file = format!("{:02}-{}-{name}-mid.dmp", i * 2, writer(leg.arch));
            let dump = dir.join(&file);
            let _ = std::fs::remove_file(&dump);
            let mut command = Command::new(&dump_at[leg.arch]);
            command
                .arg(&dump)
                .arg(format!("{flags:x}"))
                .arg(function)
                .arg(&exe)
                .args(&args)
                .stdout(Stdio::null());
            let mut child = command
                .spawn()
                .map_err(|e| format!("{}: {e}", dump_at[leg.arch].display()))?;
            let code = super::run::wait_or_kill(&mut child, DUMP_TIMEOUT, "dump_at")?;
            if code != 0 || !dump.is_file() {
                return Err(format!("dump_at exited {code} for {} {name}", leg.label));
            }
            let bytes = std::fs::read(&dump).map_err(|e| format!("{}: {e}", dump.display()))?;
            let relative = |p: &Path| {
                p.strip_prefix(out)
                    .unwrap_or(p)
                    .display()
                    .to_string()
                    .replace('\\', "/")
            };
            rows.push(Row {
                path: relative(&dump),
                sha256: crate::gate::sha256::sha256_hex(&bytes),
                size: bytes.len() as u64,
                writer: writer(leg.arch).to_string(),
                flags: format!("{name}={flags:#x}"),
                process: format!("witness:{}", leg.label),
                arch: format!("{}/native", leg.arch),
                moment: "mid".to_string(),
                truth: relative(&truth),
            });
            println!("{}: {name}: {} bytes", leg.label, bytes.len());
        }
    }
    Ok(rows)
}

/// `config -> sha256` of every binary the class witness's manifest records.
fn recorded_digests(root: &Path) -> Result<BTreeMap<String, String>, String> {
    let path = root.join("rdex/tests/class_witness/manifest.tsv");
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(text
        .lines()
        .filter(|l| l.starts_with("binary\t"))
        .filter_map(|l| {
            let mut fields = l.split('\t');
            let config = fields.nth(1)?.to_string();
            let digest = fields.find_map(|f| f.strip_prefix("sha256="))?.to_string();
            Some((config, digest))
        })
        .collect())
}

/// `cl` in `env`, run in `dir`, `VSLANG` English.
fn cl(env: &BTreeMap<String, String>, dir: &Path, args: &[String]) -> Result<(), String> {
    let out = Command::new(tool_in(env, "cl.exe")?)
        .current_dir(dir)
        .env_clear()
        .envs(env)
        .env("VSLANG", "1033")
        .args(args)
        .output()
        .map_err(|e| format!("cl: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "cl failed in {}: {}",
            dir.display(),
            String::from_utf8_lossy(&out.stdout)
        ))
    }
}

/// `dump_at.exe` for each architecture.
fn build_dump_at(
    scratch: &Path,
    envs: &BTreeMap<&'static str, BTreeMap<String, String>>,
) -> Result<BTreeMap<&'static str, PathBuf>, String> {
    let source = workspace_root().join("rdex/tests/dump_corpus/dump_at.c");
    let mut built = BTreeMap::new();
    for (arch, env) in envs {
        let dir = scratch.join(format!("dump_at-{arch}"));
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        cl(
            env,
            &dir,
            &[
                "/nologo".into(),
                "/W3".into(),
                "/O2".into(),
                "/Fedump_at.exe".into(),
                source.display().to_string(),
            ],
        )?;
        built.insert(*arch, dir.join("dump_at.exe"));
    }
    Ok(built)
}

/// The globals witness built as a DLL, and its host, in its own directory.
fn build_dll_leg(
    scratch: &Path,
    leg: &Leg,
    env: &BTreeMap<String, String>,
) -> Result<PathBuf, String> {
    let root = workspace_root();
    let dir = scratch.join(&leg.label);
    if dir.exists() {
        std::fs::remove_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let source = root.join("rdex/tests/class_witness/src/globals.cpp");
    let host = root.join("rdex/tests/dump_corpus/globals_host.c");
    let words = |s: &str| s.split(' ').map(str::to_string).collect::<Vec<_>>();
    let mut args = words("/nologo /EHsc /MD /Zi /Brepro /GR /O2 /std:c++20 /LD /Feglobals.dll");
    args.push(source.display().to_string());
    args.extend(words(
        "/link /DEBUG:FULL /INCREMENTAL:NO /Brepro /OPT:REF,ICF /PDB:globals.pdb /PDBALTPATH:globals.pdb",
    ));
    cl(env, &dir, &args)?;
    let mut args = words("/nologo /W3 /MD /O2 /Zi /Fehost.exe");
    args.push(host.display().to_string());
    args.extend(words("/link /DEBUG:FULL /INCREMENTAL:NO"));
    cl(env, &dir, &args)?;
    Ok(dir)
}

/// One of rdex's examples, built once in release.
pub(crate) fn build_example(name: &str) -> Result<PathBuf, String> {
    let root = workspace_root();
    let status = Command::new(cargo_bin())
        .args(["build", "--release", "-p", "rdex", "--example", name])
        .current_dir(&root)
        .status()
        .map_err(|e| format!("cargo: {e}"))?;
    if !status.success() {
        return Err(format!("building rdex's {name} example failed"));
    }
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target"));
    let exe = target
        .join("release")
        .join("examples")
        .join(format!("{name}.exe"));
    if !exe.is_file() {
        return Err(format!("{} was not built", exe.display()));
    }
    Ok(exe)
}

/// The DLL leg's truth, from its own PDB.
fn extract_truth(extractor: &Path, built: &Path, truth: &Path, label: &str) -> Result<(), String> {
    let source = workspace_root().join("rdex/tests/class_witness/src/globals.cpp");
    let status = Command::new(extractor)
        .arg("--extract")
        .arg(built.join("globals.dll"))
        .arg("--pdb")
        .arg(built.join("globals.pdb"))
        .arg("--source")
        .arg(&source)
        .arg("--out")
        .arg(truth)
        .arg("--label")
        .arg(label)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| format!("{}: {e}", extractor.display()))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("the truth of {label} was not extracted"))
    }
}

// ===========================================================================
// corpus-check
// ===========================================================================

/// The injections made in copies of the real inputs (task K3h): the name
/// `globals_dump_eval --inject` takes, and the code that must report it.
pub(crate) const INJECTIONS: [(&str, &str); 3] = [
    ("vptr-word", "PE0252"),
    ("pogo-range", "PE0248 or PE0246"),
    ("crt-bracket", "PE0248"),
];

/// What one `globals_dump_eval --inject <kind>` printed: `None` when the
/// leg had nothing to inject into (the reason), else whether the map
/// reported it by its code, with the evidence.
pub(crate) fn judge_injection(
    kind: &str,
    text: &str,
) -> Result<Result<(bool, String), String>, String> {
    let line = text
        .lines()
        .find(|l| l.starts_with("inject\t"))
        .ok_or("no inject line")?;
    let fields: Vec<&str> = line.split('\t').collect();
    if fields.get(1) != Some(&kind) {
        return Err(format!(
            "the inject line names {:?}, not {kind}",
            fields.get(1)
        ));
    }
    match fields.get(2) {
        Some(&"skipped") => Ok(Err(fields.get(3).unwrap_or(&"").to_string())),
        Some(&"made") => {
            if kind == "vptr-word" {
                let counts = parse(text)?;
                Ok(Ok((
                    counts.pe0252 > 0,
                    format!("PE0252 {} (clean dumps hold 0)", counts.pe0252),
                )))
            } else {
                let value = |key: &str| {
                    fields
                        .iter()
                        .find_map(|f| f.strip_prefix(key)?.strip_prefix('='))
                        .ok_or_else(|| format!("no {key} in {line:?}"))
                };
                let number = |key: &str| -> Result<usize, String> {
                    value(key)?
                        .parse()
                        .map_err(|_| format!("{key} in {line:?}"))
                };
                let (clean, injected) = (number("clean-pe0248")?, number("pe0248")?);
                let (clean_46, injected_46) = (number("clean-pe0246")?, number("pe0246")?);
                let picked = value("picked-other-bounds")? == "true";
                let tier = value("tier")?;
                let coded = injected > clean || (kind == "pogo-range" && injected_46 > clean_46);
                Ok(Ok((
                    coded && !picked,
                    format!(
                        "PE0248 {clean} -> {injected}, PE0246 {clean_46} -> {injected_46}, the table {tier}{}",
                        if picked { ", other bounds picked" } else { "" }
                    ),
                )))
            }
        }
        other => Err(format!("the inject line's status is {other:?}")),
    }
}

/// One dump's counts, as `globals_dump_eval` prints them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Counts {
    pub claims: usize,
    pub observed: usize,
    pub right: usize,
    pub wrong: usize,
    pub contested: usize,
    pub pe0252: usize,
    pub pe0254: usize,
    pub pe0255: usize,
    pub pe0259: usize,
    pub pe0261: usize,
    pub onexit_found: usize,
    pub onexit_truth: usize,
    pub onexit_wrong: usize,
    pub values: String,
}

/// The `globals-dump` line of `text`.
pub(crate) fn parse(text: &str) -> Result<Counts, String> {
    let line = text
        .lines()
        .find(|l| l.starts_with("globals-dump\t"))
        .ok_or("no globals-dump line")?;
    let mut c = Counts::default();
    for field in line.split('\t').skip(2) {
        let (key, value) = field
            .split_once('=')
            .ok_or_else(|| format!("field {field:?}"))?;
        let number = || {
            value
                .parse::<usize>()
                .map_err(|_| format!("{key}={value:?}"))
        };
        match key {
            "claims" => c.claims = number()?,
            "observed" => c.observed = number()?,
            "right" => c.right = number()?,
            "wrong" => c.wrong = number()?,
            "contested" => c.contested = number()?,
            "pe0252" => c.pe0252 = number()?,
            "pe0254" => c.pe0254 = number()?,
            "pe0255" => c.pe0255 = number()?,
            "pe0259" => c.pe0259 = number()?,
            "pe0261" => c.pe0261 = number()?,
            "onexit" => {
                let (found, truth) = value
                    .split_once('/')
                    .ok_or_else(|| format!("onexit={value:?}"))?;
                c.onexit_found = found.parse().map_err(|_| format!("onexit={value:?}"))?;
                c.onexit_truth = truth.parse().map_err(|_| format!("onexit={value:?}"))?;
            }
            "onexit-wrong" => c.onexit_wrong = number()?,
            "values" => c.values = value.to_string(),
            _ => {}
        }
    }
    Ok(c)
}

/// What one dump's counts break of the rule (see the module docs).
pub(crate) fn violations(label: &str, full: bool, leg: &Leg, c: &Counts) -> Vec<String> {
    let mut v = Vec::new();
    if c.wrong > 0 {
        v.push(format!("{label}: {} class claim(s) wrong", c.wrong));
    }
    if c.contested > 0 || c.pe0252 > 0 {
        v.push(format!(
            "{label}: {} global(s) contested by the census, {} PE0252 at main, where no global is destroyed",
            c.contested, c.pe0252
        ));
    }
    if full {
        if c.observed != c.claims {
            v.push(format!(
                "{label}: {} of {} class claims Observed on a full-memory dump",
                c.observed, c.claims
            ));
        }
        if leg.rtti && c.claims == 0 {
            v.push(format!("{label}: a /GR leg made no class claim"));
        }
        if leg.dll
            && (c.onexit_found != c.onexit_truth
                || c.onexit_truth == 0
                || c.onexit_wrong > 0
                || c.pe0254 > 0)
        {
            v.push(format!(
                "{label}: the onexit table decoded {}/{} registrations, {} wrong, {} PE0254",
                c.onexit_found, c.onexit_truth, c.onexit_wrong, c.pe0254
            ));
        }
    }
    if !leg.dll && leg.crt_dll && c.pe0255 == 0 {
        v.push(format!(
            "{label}: an executable's onexit table was not noted foreign (PE0255)"
        ));
    }
    v
}

/// Every globals row of the manifest, judged.
pub(crate) fn check(
    corpus: &Path,
    rows: &[Row],
    out: &mut String,
    totals: &mut Totals,
    injecting: bool,
) -> Result<(), String> {
    if rows.is_empty() {
        return Ok(());
    }
    let eval = build_example("globals_dump_eval")?;
    let legs: BTreeMap<String, Leg> = legs()
        .into_iter()
        .map(|l| (format!("witness:{}", l.label), l))
        .collect();
    let _ = writeln!(out, "\n== globals witness: {} dumps", rows.len());
    let mut sums = Counts::default();
    let mut injected = None;
    for row in rows {
        let leg = legs
            .get(&row.process)
            .ok_or_else(|| format!("{}: not a globals leg", row.process))?;
        let label = format!(
            "{} {}",
            row.process.trim_start_matches("witness:"),
            row.flags
        );
        let dump = corpus.join(&row.path);
        let truth = corpus.join(&row.truth);
        let module = if leg.dll {
            "globals.dll"
        } else {
            "globals.exe"
        };
        let mut child = Command::new(&eval)
            .arg("--dump")
            .arg(&dump)
            .arg("--truth")
            .arg(&truth)
            .arg("--module")
            .arg(module)
            .arg("--label")
            .arg(&label)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("{}: {e}", eval.display()))?;
        let mut text = String::new();
        if let Some(mut stdout) = child.stdout.take() {
            use std::io::Read as _;
            let _ = stdout.read_to_string(&mut text);
        }
        let code = super::run::wait_or_kill(&mut child, EVAL_TIMEOUT, "globals_dump_eval")?;
        if code != 0 {
            totals.skip(C_GLOBALS, format!("globals_dump_eval exited {code}"));
            totals
                .flags
                .push(format!("{label}: globals_dump_eval exited {code}"));
            continue;
        }
        let counts = parse(&text).map_err(|e| format!("{label}: {e}"))?;
        let full = row.flags.starts_with("full=");
        let _ = writeln!(
            out,
            "  {label}: claims {} observed {} right {} wrong {} contested {} PE0252 {} PE0254 {} PE0255 {} PE0259 {} PE0261 {} onexit {}/{} ({} wrong) values {}",
            counts.claims,
            counts.observed,
            counts.right,
            counts.wrong,
            counts.contested,
            counts.pe0252,
            counts.pe0254,
            counts.pe0255,
            counts.pe0259,
            counts.pe0261,
            counts.onexit_found,
            counts.onexit_truth,
            counts.onexit_wrong,
            counts.values
        );
        for line in text.lines().filter(|l| l.starts_with("WRONG\t")) {
            let _ = writeln!(out, "  {line}");
        }
        totals.compared(C_GLOBALS, counts.claims.max(1));
        totals.flags.extend(violations(&label, full, leg, &counts));
        if full && injected.is_none() && counts.observed > 0 && counts.right > 0 {
            injected = Some((label.clone(), leg.clone(), counts.clone()));
        }
        sums.claims += counts.claims;
        sums.observed += counts.observed;
        sums.right += counts.right;
        sums.wrong += counts.wrong;
        sums.pe0252 += counts.pe0252;
        if leg.dll && full {
            sums.onexit_found += counts.onexit_found;
            sums.onexit_truth += counts.onexit_truth;
        }
    }
    let _ = writeln!(
        out,
        "  totals: {} class claims, {} Observed, {} right, {} wrong, {} PE0252; the DLL legs' full dumps' onexit tables {}/{}",
        sums.claims,
        sums.observed,
        sums.right,
        sums.wrong,
        sums.pe0252,
        sums.onexit_found,
        sums.onexit_truth
    );
    if injecting {
        let outcome = match injected {
            None => {
                InjectOutcome::Skipped("no full-memory dump with a right Observed claim".into())
            }
            Some((label, leg, mut counts)) => {
                counts.right -= 1;
                counts.observed -= 1;
                counts.wrong += 1;
                if violations(&label, true, &leg, &counts).is_empty() {
                    InjectOutcome::NotReported
                } else {
                    InjectOutcome::Reported
                }
            }
        };
        let _ = writeln!(out, "  inject flip-global-class: {C_GLOBALS}: {outcome:?}");
        totals
            .injections
            .push(("globals".into(), C_GLOBALS, "flip-global-class", outcome));
        inject_into_copies(&eval, corpus, rows, &legs, out, totals)?;
    }
    Ok(())
}

/// Task K3h: each of [`INJECTIONS`] made in a copy of every full-memory
/// leg's dump or module file, judged by [`judge_injection`].
fn inject_into_copies(
    eval: &Path,
    corpus: &Path,
    rows: &[Row],
    legs: &BTreeMap<String, Leg>,
    out: &mut String,
    totals: &mut Totals,
) -> Result<(), String> {
    for (kind, code) in INJECTIONS {
        let mut made = 0usize;
        let mut missed = Vec::new();
        for row in rows.iter().filter(|r| r.flags.starts_with("full=")) {
            let Some(leg) = legs.get(&row.process) else {
                continue;
            };
            let label = row.process.trim_start_matches("witness:");
            let module = if leg.dll {
                "globals.dll"
            } else {
                "globals.exe"
            };
            let mut child = Command::new(eval)
                .arg("--dump")
                .arg(corpus.join(&row.path))
                .arg("--truth")
                .arg(corpus.join(&row.truth))
                .arg("--module")
                .arg(module)
                .arg("--label")
                .arg(label)
                .arg("--inject")
                .arg(kind)
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| format!("{}: {e}", eval.display()))?;
            let mut text = String::new();
            if let Some(mut stdout) = child.stdout.take() {
                use std::io::Read as _;
                let _ = stdout.read_to_string(&mut text);
            }
            let exit = super::run::wait_or_kill(&mut child, EVAL_TIMEOUT, "globals_dump_eval")?;
            if exit != 0 {
                missed.push(format!(
                    "{label}: globals_dump_eval --inject {kind} exited {exit}"
                ));
                continue;
            }
            match judge_injection(kind, &text) {
                Err(e) => missed.push(format!("{label}: {e}")),
                Ok(Err(why)) => {
                    let _ = writeln!(
                        out,
                        "  inject {kind} into {label}: nothing to inject into: {why}"
                    );
                }
                Ok(Ok((reported, evidence))) => {
                    made += 1;
                    let _ = writeln!(
                        out,
                        "  inject {kind} into {label}: {evidence}: {}",
                        if reported { "REPORTED" } else { "NOT REPORTED" }
                    );
                    if !reported {
                        missed.push(format!("{label}: {evidence}"));
                    }
                }
            }
        }
        let outcome = if !missed.is_empty() {
            InjectOutcome::NotReported
        } else if made == 0 {
            InjectOutcome::Skipped(format!("no full-memory leg could hold a {kind} injection"))
        } else {
            InjectOutcome::Reported
        };
        let _ = writeln!(
            out,
            "  inject {kind}: {C_GLOBALS}: made in {made} leg(s), each to be reported by {code}: {outcome:?}{}",
            if missed.is_empty() {
                String::new()
            } else {
                format!(" ({})", missed.join("; "))
            }
        );
        totals
            .injections
            .push(("globals".into(), C_GLOBALS, kind, outcome));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &str = "globals-dump\tx\tclaims=6\tobserved=6\tright=6\twrong=0\tcontested=0\tpe0252=0\tpe0254=0\tpe0255=1\tpe0259=0\tpe0261=0\tonexit=0/8\tonexit-wrong=0\tvalues=dump-differs:72,dump-equals-file:214\n";

    fn exe_leg() -> Leg {
        legs()
            .into_iter()
            .find(|l| l.label == "globals-x64-gr-o2-md")
            .expect("a leg")
    }

    #[test]
    fn the_legs_are_the_sixteen_executables_and_two_dlls_each_dumped_twice() {
        let legs = legs();
        assert_eq!(legs.len(), 18);
        assert_eq!(legs.iter().filter(|l| l.dll).count(), 2);
        assert_eq!(cells().len(), 36);
        assert!(cells().iter().all(|c| c.0.starts_with("witness:globals-")));
    }

    #[test]
    fn a_line_parses_and_a_clean_full_dump_breaks_nothing() {
        let c = parse(LINE).expect("parses");
        assert_eq!((c.claims, c.observed, c.pe0255), (6, 6, 1));
        assert_eq!(c.values, "dump-differs:72,dump-equals-file:214");
        assert!(violations("x", true, &exe_leg(), &c).is_empty());
    }

    #[test]
    fn an_injection_is_judged_by_its_code_and_a_leg_without_one_is_named() {
        let made = format!(
            "inject\tvptr-word\tmade\tx\n{}",
            LINE.replace("pe0252=0", "pe0252=1")
        );
        assert_eq!(
            judge_injection("vptr-word", &made).expect("parses"),
            Ok((true, "PE0252 1 (clean dumps hold 0)".to_string()))
        );
        let silent = format!("inject\tvptr-word\tmade\tx\n{LINE}");
        assert!(matches!(
            judge_injection("vptr-word", &silent).expect("parses"),
            Ok((false, _))
        ));
        let line = |kind: &str, c46: u32, c48: u32, picked: bool| {
            format!(
                "inject\t{kind}\tmade\tm\tclean-pe0246=0\tpe0246={c46}\tclean-pe0248=0\tpe0248={c48}\tpicked-other-bounds={picked}\ttier=proven->inferred\n"
            )
        };
        let reported = |kind: &str, text: &str| {
            matches!(judge_injection(kind, text).expect("parses"), Ok((true, _)))
        };
        assert!(reported("pogo-range", &line("pogo-range", 0, 1, false)));
        assert!(
            reported("pogo-range", &line("pogo-range", 2, 0, false)),
            "PE0246"
        );
        assert!(
            !reported("crt-bracket", &line("crt-bracket", 2, 0, false)),
            "PE0246 is not a bracket's code"
        );
        assert!(
            !reported("crt-bracket", &line("crt-bracket", 0, 1, true)),
            "other bounds picked"
        );
        assert!(
            !reported("crt-bracket", &line("crt-bracket", 0, 0, false)),
            "silent"
        );
        let skipped = "inject\tvptr-word\tskipped\tno class global is Observed\n";
        assert_eq!(
            judge_injection("vptr-word", skipped).expect("parses"),
            Err("no class global is Observed".to_string())
        );
        assert!(
            judge_injection("pogo-range", skipped).is_err(),
            "another kind's line"
        );
    }

    #[test]
    fn each_rule_reports_its_own_breach() {
        let clean = parse(LINE).expect("parses");
        let leg = exe_leg();
        let wrong = Counts {
            wrong: 1,
            ..clean.clone()
        };
        assert_eq!(violations("x", false, &leg, &wrong).len(), 1);
        let unobserved = Counts {
            observed: 5,
            ..clean.clone()
        };
        assert_eq!(violations("x", true, &leg, &unobserved).len(), 1);
        assert!(
            violations("x", false, &leg, &unobserved).is_empty(),
            "a normal dump captures no data: not observed is no breach"
        );
        let contested = Counts {
            pe0252: 1,
            ..clean.clone()
        };
        assert_eq!(violations("x", false, &leg, &contested).len(), 1);
        let no_note = Counts {
            pe0255: 0,
            ..clean.clone()
        };
        assert_eq!(violations("x", false, &leg, &no_note).len(), 1);
        let dll = Leg {
            dll: true,
            ..leg.clone()
        };
        let undecoded = Counts {
            onexit_found: 0,
            onexit_truth: 7,
            pe0255: 0,
            ..clean
        };
        assert_eq!(violations("x", true, &dll, &undecoded).len(), 1);
    }
}
