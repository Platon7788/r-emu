//! `cargo xtask dump-corpus` (task DUMP-CORPUS): the witnesses parked and
//! dumped by every writer, cdb's heap walk of each dump, rdex's facts of
//! each dump, and the manifest.
//!
//! Every child this command starts is waited for under a timeout and, past
//! it, killed by its own handle: the PID it started. Nothing is stopped by
//! image name. A process started for `--real-start` is closed by its PID.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use super::cdb;
use super::manifest::{self, Row};
use crate::class_eval::{tool_in, vcvars_env, vcvarsall};
use crate::util::{cargo_bin, workspace_root};

/// The corpus directory when `--out` is not given.
pub(crate) const DEFAULT_CORPUS: &str = r"D:\rdex-corpus";

/// MiniDumpWriteDump's flags, by the name the manifest gives them.
pub(crate) const FLAGS: &[(&str, u32)] = &[
    ("normal", 0x0),
    ("full", 0x2),
    ("filter", 0x8),
    ("privrw", 0x200),
];

fn flag(name: &str) -> u32 {
    FLAGS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|&(_, f)| f)
        .expect("a flag the table names")
}

/// One witness of the matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WitnessKind {
    pub label: &'static str,
    /// `x64` or `x86`.
    pub arch: &'static str,
    pub segment_heap: bool,
    /// cl.exe's optimisation flag: the object set's code (inlined
    /// destructors, vftable stores the optimiser may drop) differs by it.
    pub opt: &'static str,
}

const fn witness(
    label: &'static str,
    arch: &'static str,
    segment_heap: bool,
    opt: &'static str,
) -> WitnessKind {
    WitnessKind {
        label,
        arch,
        segment_heap,
        opt,
    }
}

/// The witnesses: x64 and WOW64 x86 at `/O1` (the K1 witness's level), at
/// `/Od` and at `/O2`, and x64 with the segment heap.
pub(crate) const WITNESSES: &[WitnessKind] = &[
    witness("x64", "x64", false, "/O1"),
    witness("x86", "x86", false, "/O1"),
    witness("x64-segment", "x64", true, "/O1"),
    witness("x64-od", "x64", false, "/Od"),
    witness("x64-o2", "x64", false, "/O2"),
    witness("x86-od", "x86", false, "/Od"),
    witness("x86-o2", "x86", false, "/O2"),
];
const PARK_TIMEOUT: Duration = Duration::from_secs(120);
const WRITER_TIMEOUT: Duration = Duration::from_secs(300);
const CDB_TIMEOUT: Duration = Duration::from_secs(600);

struct Options {
    out: PathBuf,
    only: Option<String>,
    manual_slot: bool,
    cdb: bool,
    real_pid: Option<u32>,
    real_start: Option<PathBuf>,
    real_image: Option<String>,
    real_label: Option<String>,
    /// Arguments for `--real-start`'s program (`--arg`, repeated).
    real_args: Vec<String>,
}

fn parse_args(args: &[String]) -> Result<Options, String> {
    let mut o = Options {
        out: PathBuf::from(DEFAULT_CORPUS),
        only: None,
        manual_slot: false,
        cdb: true,
        real_pid: None,
        real_start: None,
        real_image: None,
        real_label: None,
        real_args: Vec::new(),
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = || it.next().cloned().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "--out" => o.out = PathBuf::from(value()?),
            "--only" => o.only = Some(value()?),
            "--manual-slot" => o.manual_slot = true,
            "--no-cdb" => o.cdb = false,
            "--real" => {
                let v = value()?;
                o.real_pid = Some(
                    v.parse()
                        .map_err(|_| format!("--real takes a PID, got {v}"))?,
                );
            }
            "--real-start" => {
                let exe = PathBuf::from(value()?);
                // A game is the owner's to start; attach with `--real <pid>`.
                if exe
                    .file_name()
                    .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("ut2004.exe"))
                {
                    return Err(
                        "refusing to start UT2004: run it yourself and pass `--real <pid>`".into(),
                    );
                }
                o.real_start = Some(exe);
            }
            "--image" => o.real_image = Some(value()?),
            "--label" => o.real_label = Some(value()?),
            "--arg" => o.real_args.push(value()?),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    if let Some(only) = &o.only
        && !WITNESSES.iter().any(|w| w.label == only)
    {
        return Err(format!("--only {only}: not a witness of the matrix"));
    }
    Ok(o)
}

pub(crate) fn run_dump_corpus(args: &[String]) -> ExitCode {
    // `--write-spec` alone: the committed matrix spec, from the matrix this
    // command takes, and nothing else.
    if args == ["--write-spec"] {
        let path = workspace_root().join(manifest::SPEC);
        return match std::fs::write(&path, manifest::render_spec(&matrix_cells())) {
            Ok(()) => {
                println!(
                    "{} cells written to {}",
                    matrix_cells().len(),
                    path.display()
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("xtask dump-corpus: {}: {e}", path.display());
                ExitCode::from(1)
            }
        };
    }
    let options = match parse_args(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("xtask dump-corpus: {e}");
            return ExitCode::from(2);
        }
    };
    match dump_corpus(&options) {
        Ok(summary) => {
            println!("{summary}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("xtask dump-corpus: {e}");
            ExitCode::from(1)
        }
    }
}

fn dump_corpus(o: &Options) -> Result<String, String> {
    std::fs::create_dir_all(&o.out).map_err(|e| format!("{}: {e}", o.out.display()))?;
    let facts_exe = build_facts_extractor()?;
    let builds = WitnessBuilds::new()?;
    let mut rows = Vec::new();
    if o.real_pid.is_some() || o.real_start.is_some() {
        rows.extend(real_process(o, &builds, &facts_exe)?);
    } else {
        for w in WITNESSES {
            if o.only.as_deref().is_some_and(|only| only != w.label) {
                continue;
            }
            rows.extend(witness_run(o, &builds, *w, &facts_exe)?);
        }
    }
    let path = o.out.join("manifest.tsv");
    let mut all = manifest::read(&path).unwrap_or_default();
    let processes: std::collections::BTreeSet<String> =
        rows.iter().map(|r| r.process.clone()).collect();
    all.retain(|r| !processes.contains(&r.process));
    all.extend(rows.iter().cloned());
    manifest::write(&path, &all)?;
    let bytes: u64 = all.iter().map(|r| r.size).sum();
    Ok(format!(
        "{} dumps written this run; the corpus holds {} dumps, {} bytes ({:.1} GiB), manifest {}",
        rows.len(),
        all.len(),
        bytes,
        bytes as f64 / f64::from(1u32 << 30),
        path.display()
    ))
}

/// `rdex`'s facts extractor, built once in release.
pub(crate) fn build_facts_extractor() -> Result<PathBuf, String> {
    let root = workspace_root();
    let status = Command::new(cargo_bin())
        .args([
            "build",
            "--release",
            "-p",
            "rdex",
            "--example",
            "corpus_facts",
        ])
        .current_dir(&root)
        .status()
        .map_err(|e| format!("cargo: {e}"))?;
    if !status.success() {
        return Err("building rdex's corpus_facts example failed".into());
    }
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target"));
    let exe = target
        .join("release")
        .join("examples")
        .join("corpus_facts.exe");
    if !exe.is_file() {
        return Err(format!("{} was not built", exe.display()));
    }
    Ok(exe)
}

/// The witness builds, compiled on demand with the host's MSVC.
struct WitnessBuilds {
    vcvarsall: PathBuf,
    scratch: PathBuf,
    built: std::cell::RefCell<BTreeMap<(String, bool, String), PathBuf>>,
}

impl WitnessBuilds {
    fn new() -> Result<Self, String> {
        let scratch = workspace_root().join("target").join("dump-corpus");
        std::fs::create_dir_all(&scratch).map_err(|e| format!("{}: {e}", scratch.display()))?;
        Ok(WitnessBuilds {
            vcvarsall: vcvarsall()?,
            scratch,
            built: std::cell::RefCell::new(BTreeMap::new()),
        })
    }

    /// The witness with the object set for `arch`, with or without the
    /// segment-heap manifest. `/Zi` and a full PDB beside it.
    fn get(&self, arch: &str, segment_heap: bool, opt: &str) -> Result<PathBuf, String> {
        let key = (arch.to_string(), segment_heap, opt.to_string());
        if let Some(p) = self.built.borrow().get(&key) {
            return Ok(p.clone());
        }
        let vc_arg = if arch == "x64" { "x64" } else { "x64_x86" };
        let env = vcvars_env(&self.vcvarsall, vc_arg, &self.scratch)?;
        let name = format!(
            "{arch}{}-{}",
            if segment_heap { "-segment" } else { "" },
            opt.trim_start_matches('/').to_ascii_lowercase()
        );
        let dir = self.scratch.join("build").join(&name);
        if dir.exists() {
            std::fs::remove_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let src = workspace_root().join("rdex/tests/heap_witness");
        let cl = tool_in(&env, "cl.exe")?;
        let mut command = Command::new(&cl);
        command
            .args([
                "/nologo",
                "/W3",
                "/MD",
                opt,
                "/EHsc",
                "/Zi",
                "/DRDEX_WITNESS_OBJECTS",
                "/Fdheap_witness.cl.pdb",
                "/Feheap_witness.exe",
            ])
            .arg(src.join("heap_witness.c"))
            .arg(src.join("objects.cpp"));
        if segment_heap {
            // As heap_host_oracle.rs: the manifest as resource 1 of type 24.
            let rc_file = dir.join("segment_heap.rc");
            let manifest = src.join("segment_heap.manifest");
            let quoted = manifest.display().to_string().replace('\\', "\\\\");
            std::fs::write(&rc_file, format!("1 24 \"{quoted}\"\n")).map_err(|e| e.to_string())?;
            let rc = tool_in(&env, "rc.exe")?;
            let status = Command::new(rc)
                .env_clear()
                .envs(&env)
                .current_dir(&dir)
                .args(["/nologo", "/fosegment_heap.res"])
                .arg(&rc_file)
                .status()
                .map_err(|e| format!("rc.exe: {e}"))?;
            if !status.success() {
                return Err(format!("rc.exe exited {status}"));
            }
            command.arg(dir.join("segment_heap.res"));
        }
        command.args([
            "/link",
            "/DEBUG:FULL",
            "/INCREMENTAL:NO",
            "/PDB:heap_witness.pdb",
        ]);
        if segment_heap {
            command.arg("/MANIFEST:NO");
        }
        let out = command
            .current_dir(&dir)
            .env_clear()
            .envs(&env)
            .env("VSLANG", "1033")
            .output()
            .map_err(|e| format!("cl: {e}"))?;
        let exe = dir.join("heap_witness.exe");
        if !out.status.success() || !exe.is_file() {
            return Err(format!(
                "the witness did not build for {name}:\n{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        self.built.borrow_mut().insert(key, exe.clone());
        Ok(exe)
    }
}

/// Wait for `child` under `timeout`; past it, kill it (its own handle).
fn wait_or_kill(child: &mut Child, timeout: Duration, what: &str) -> Result<i32, String> {
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status.code().unwrap_or(-1)),
            Ok(None) if started.elapsed() > timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "{what}: timed out after {}s, killed",
                    timeout.as_secs()
                ));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(e) => return Err(format!("{what}: {e}")),
        }
    }
}

/// A process parked by the witness: its PID and the pipes that release it.
struct Parked {
    child: Child,
    pid: u32,
    started: Instant,
}

fn park(exe: &Path, truth: &Path) -> Result<Parked, String> {
    let mut child = Command::new(exe)
        .arg("--park")
        .arg(truth)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("{}: {e}", exe.display()))?;
    let stdout = child.stdout.take().expect("piped");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let _ = BufReader::new(stdout).read_line(&mut line);
        let _ = tx.send(line);
    });
    let line = match rx.recv_timeout(PARK_TIMEOUT) {
        Ok(line) => line,
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err("the witness did not park in time; killed".into());
        }
    };
    let fields: Vec<&str> = line.trim_end().split('\t').collect();
    let pid = match fields.as_slice() {
        ["parked", pid, _arch] => pid.parse::<u32>().ok(),
        _ => None,
    };
    let Some(pid) = pid.filter(|&p| p == child.id()) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("the witness said {line:?}, not `parked <its pid>`"));
    };
    Ok(Parked {
        child,
        pid,
        started: Instant::now(),
    })
}

fn release(mut p: Parked) -> Result<(), String> {
    if let Some(mut stdin) = p.child.stdin.take() {
        let _ = stdin.write_all(b"\n");
    }
    let code = wait_or_kill(&mut p.child, PARK_TIMEOUT, "the witness after release")?;
    if code != 0 {
        return Err(format!("the witness exited {code} after release"));
    }
    Ok(())
}

/// One dump to take.
#[derive(Debug, Clone)]
enum Writer {
    /// A witness build's `--write`, `bits` its width.
    Dbghelp {
        exe: PathBuf,
        bits: u32,
        flags: &'static str,
    },
    /// cdb `-pv`, one session writing `/ma` and `/mf`.
    Cdb { arch: &'static str },
    /// The owner's tool, run by hand.
    Manual,
}

struct Taken {
    path: PathBuf,
    writer: String,
    flags: String,
    moment: String,
}

fn take(
    writer: &Writer,
    pid: u32,
    dir: &Path,
    moment: &str,
    seq: usize,
) -> Result<Vec<Taken>, String> {
    match writer {
        Writer::Dbghelp { exe, bits, flags } => {
            let name = format!("{seq:02}-dbghelp{bits}-{flags}-{moment}.dmp");
            let path = dir.join(&name);
            let mut child = Command::new(exe)
                .arg("--write")
                .arg(pid.to_string())
                .arg(&path)
                .arg(format!("{:x}", flag(flags)))
                .spawn()
                .map_err(|e| format!("{}: {e}", exe.display()))?;
            let code = wait_or_kill(&mut child, WRITER_TIMEOUT, &name)?;
            if code != 0 || !path.is_file() {
                return Err(format!("{name}: the writer exited {code}"));
            }
            Ok(vec![Taken {
                path,
                writer: format!("dbghelp{bits}"),
                flags: format!("{flags}=0x{:x}", flag(flags)),
                moment: moment.to_string(),
            }])
        }
        Writer::Cdb { arch } => {
            let exe = cdb::cdb_path(arch);
            if !exe.is_file() {
                eprintln!("SKIPPED: cdb-{arch}: {} is absent", exe.display());
                return Ok(Vec::new());
            }
            let ma = dir.join(format!("{seq:02}-cdb{arch}-ma-{moment}.dmp"));
            let mf = dir.join(format!("{:02}-cdb{arch}-mf-{moment}.dmp", seq + 1));
            let script = dir.join(format!("cdb-{arch}-dump.txt"));
            std::fs::write(
                &script,
                format!(
                    ".dump /ma \"{}\"\n.dump /mf \"{}\"\nqd\n",
                    ma.display(),
                    mf.display()
                ),
            )
            .map_err(|e| e.to_string())?;
            let log = dir.join(format!("cdb-{arch}-dump.log"));
            let outcome = cdb::run(
                &exe,
                &[
                    "-pv".into(),
                    "-p".into(),
                    pid.to_string(),
                    "-cf".into(),
                    script.display().to_string(),
                ],
                &log,
                CDB_TIMEOUT,
            );
            if let Some(reason) = outcome.skip_reason() {
                eprintln!("SKIPPED: cdb-{arch} live dump: {reason}");
                return Ok(Vec::new());
            }
            let mut out = Vec::new();
            for (path, flags) in [(ma, "/ma"), (mf, "/mf")] {
                if path.is_file() {
                    out.push(Taken {
                        path,
                        writer: format!("cdb-{arch}"),
                        flags: flags.to_string(),
                        moment: moment.to_string(),
                    });
                } else {
                    eprintln!(
                        "SKIPPED: cdb-{arch} {flags}: no dump written (see {})",
                        log.display()
                    );
                }
            }
            Ok(out)
        }
        Writer::Manual => {
            let slot = dir.join("manual");
            std::fs::create_dir_all(&slot).map_err(|e| e.to_string())?;
            println!(
                "\nMANUAL SLOT: the process is parked.\n  PID: {pid}\n  folder: {}\nWrite a .dmp of PID {pid} into that folder with your tool, then press Enter (or wait: the first .dmp that appears and stops growing is taken).",
                slot.display()
            );
            let (tx, rx) = mpsc::channel();
            std::thread::spawn(move || {
                let mut s = String::new();
                let _ = std::io::stdin().read_line(&mut s);
                let _ = tx.send(());
            });
            let mut last: Option<(PathBuf, u64)> = None;
            loop {
                if rx.try_recv().is_ok() {
                    break;
                }
                let found = std::fs::read_dir(&slot)
                    .ok()
                    .into_iter()
                    .flatten()
                    .flatten()
                    .map(|e| e.path())
                    .find(|p| p.extension().is_some_and(|x| x.eq_ignore_ascii_case("dmp")));
                if let Some(p) = found {
                    let len = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                    if last
                        .as_ref()
                        .is_some_and(|(q, l)| *q == p && *l == len && len > 0)
                    {
                        break;
                    }
                    last = Some((p, len));
                }
                std::thread::sleep(Duration::from_secs(2));
            }
            let dumps: Vec<Taken> = std::fs::read_dir(&slot)
                .map_err(|e| e.to_string())?
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x.eq_ignore_ascii_case("dmp")))
                .map(|path| Taken {
                    path,
                    writer: "manual".into(),
                    flags: "-".into(),
                    moment: moment.to_string(),
                })
                .collect();
            if dumps.is_empty() {
                eprintln!("SKIPPED: the manual slot: no .dmp was written");
            }
            Ok(dumps)
        }
    }
}

/// A real process's writers, in order: the 64-bit writer's full dump (t0,
/// whose view says whether the process is WOW64), its pair a second later,
/// normal, privrw and filter, the 32-bit writer's four for a WOW64
/// process, cdb `/ma` and `/mf` of the process's own width, and the closing
/// full dump.
fn real_plan(x64: &Path, x86: Option<&Path>) -> Vec<(Writer, &'static str)> {
    let w = |exe: &Path, bits: u32, flags: &'static str| Writer::Dbghelp {
        exe: exe.to_path_buf(),
        bits,
        flags,
    };
    let mut plan = vec![(w(x64, 64, "full"), "t0"), (w(x64, 64, "full"), "t1")];
    for f in ["normal", "privrw", "filter"] {
        plan.push((w(x64, 64, f), "mid"));
    }
    if let Some(x86) = x86 {
        for f in ["full", "normal", "privrw", "filter"] {
            plan.push((w(x86, 32, f), "mid"));
        }
    }
    plan.push((
        Writer::Cdb {
            arch: if x86.is_some() { "x86" } else { "x64" },
        },
        "mid",
    ));
    plan.push((w(x64, 64, "full"), "t2"));
    plan
}

/// The real targets the matrix names, all x64 on this host: Notepad++,
/// 7-Zip File Manager, Windows 11 Notepad and Calculator (started by the
/// command), and UT2004 (attached to by `--real <pid>` only, when the owner
/// runs it).
pub(crate) const REAL_TARGETS: &[&str] = &["notepadpp", "7zfm", "notepad", "calculator", "ut2004"];

/// The cells of `plan` for `process`, whose dumps read as `arch` (`x64`
/// or `x86`): a 64-bit writer's dump of an x86 process is its native view.
fn plan_cells(process: &str, arch: &str, plan: &[(Writer, &'static str)]) -> Vec<manifest::Cell> {
    let view = |bits: u32| {
        if arch == "x86" && bits == 64 {
            format!("{arch}/native-of-wow64")
        } else {
            format!("{arch}/native")
        }
    };
    let mut cells = Vec::new();
    for (w, moment) in plan {
        match w {
            Writer::Dbghelp { bits, flags, .. } => cells.push((
                process.to_string(),
                format!("dbghelp{bits}"),
                format!("{flags}=0x{:x}", flag(flags)),
                moment.to_string(),
                view(*bits),
            )),
            Writer::Cdb { arch: cdb } => {
                let bits = if *cdb == "x64" { 64 } else { 32 };
                for f in ["/ma", "/mf"] {
                    cells.push((
                        process.to_string(),
                        format!("cdb-{cdb}"),
                        f.to_string(),
                        moment.to_string(),
                        view(bits),
                    ));
                }
            }
            Writer::Manual => {}
        }
    }
    cells
}

/// Every cell of the matrix `dump-corpus` takes: the witnesses' and the
/// real targets'. The committed spec (`manifest::SPEC`) is this list.
pub(crate) fn matrix_cells() -> Vec<manifest::Cell> {
    let (own, x64) = (Path::new("witness.exe"), Path::new("witness64.exe"));
    let mut cells = Vec::new();
    for w in WITNESSES {
        let bits = if w.arch == "x64" { 64 } else { 32 };
        let other = (w.arch == "x86").then_some(x64);
        let cdb_arches: &[&'static str] = if w.arch == "x86" {
            &["x86", "x64"]
        } else {
            &["x64"]
        };
        let plan = schedule(own, bits, other, cdb_arches, false);
        cells.extend(plan_cells(&format!("witness:{}", w.label), w.arch, &plan));
    }
    for target in REAL_TARGETS {
        cells.extend(plan_cells(
            &format!("real:{target}"),
            "x64",
            &real_plan(x64, None),
        ));
    }
    cells
}

/// The writers of one park, in order: the first full-memory dump (the
/// opening bracket and the first of the stability pair), the second a
/// second later, every other writer, then the closing bracket.
fn schedule(
    own: &Path,
    own_bits: u32,
    other64: Option<&Path>,
    cdb_arches: &[&'static str],
    manual: bool,
) -> Vec<(Writer, &'static str)> {
    let w = |exe: &Path, bits: u32, flags: &'static str| Writer::Dbghelp {
        exe: exe.to_path_buf(),
        bits,
        flags,
    };
    let mut s = vec![
        (w(own, own_bits, "full"), "t0"),
        (w(own, own_bits, "full"), "t1"),
    ];
    for f in ["normal", "privrw", "filter"] {
        s.push((w(own, own_bits, f), "mid"));
    }
    if let Some(x64) = other64 {
        for f in ["full", "normal", "privrw", "filter"] {
            s.push((w(x64, 64, f), "mid"));
        }
    }
    for &arch in cdb_arches {
        s.push((Writer::Cdb { arch }, "mid"));
    }
    if manual {
        s.push((Writer::Manual, "mid"));
    }
    s.push((w(own, own_bits, "full"), "t2"));
    s
}

fn witness_run(
    o: &Options,
    builds: &WitnessBuilds,
    w: WitnessKind,
    facts_exe: &Path,
) -> Result<Vec<Row>, String> {
    let exe = builds.get(w.arch, w.segment_heap, w.opt)?;
    let x64 = if w.arch == "x86" {
        Some(builds.get("x64", false, "/O1")?)
    } else {
        None
    };
    let dir = o.out.join("witness").join(w.label);
    if dir.exists() {
        std::fs::remove_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let truth = dir.join("truth.json");
    let bits = if w.arch == "x64" { 64 } else { 32 };
    let cdb_arches: &[&'static str] = if w.arch == "x86" {
        &["x86", "x64"]
    } else {
        &["x64"]
    };
    let plan = schedule(&exe, bits, x64.as_deref(), cdb_arches, o.manual_slot);
    let parked = park(&exe, &truth)?;
    eprintln!("{}: parked as PID {}", w.label, parked.pid);
    let mut taken = Vec::new();
    let mut result = Ok(());
    for (seq, (writer, moment)) in plan.iter().enumerate() {
        if *moment == "t1" {
            // The stability pair: one second after the first.
            std::thread::sleep(Duration::from_secs(1));
        }
        match take(writer, parked.pid, &dir, moment, seq * 2) {
            Ok(t) => taken.extend(t),
            Err(e) => {
                result = Err(e);
                break;
            }
        }
    }
    let elapsed = parked.started.elapsed();
    let released = release(parked);
    result?;
    released?;
    if !truth.is_file() {
        return Err("the witness wrote no truth.json".into());
    }
    eprintln!(
        "{}: {} dumps in {:.1}s of park",
        w.label,
        taken.len(),
        elapsed.as_secs_f64()
    );
    let t = super::truth::read(&std::fs::read_to_string(&truth).map_err(|e| e.to_string())?)?;
    let probe = dir.join("probe.txt");
    std::fs::write(&probe, probe_addresses(&t)).map_err(|e| e.to_string())?;
    let process = format!("witness:{}", w.label);
    finish(
        o,
        &dir,
        &taken,
        facts_exe,
        Some(&probe),
        t.pointer_bytes,
        &process,
        w.arch,
        Some("truth.json"),
    )
}

/// Each class's vfptr offsets, from the truth's vftable table (and its live
/// objects, for a truth that has no table).
pub(crate) fn class_offsets(t: &super::truth::Truth) -> BTreeMap<&str, Vec<u64>> {
    let mut offsets: BTreeMap<&str, Vec<u64>> = BTreeMap::new();
    for v in &t.vftables {
        let e = offsets.entry(v.class.as_str()).or_default();
        if !e.contains(&v.offset) {
            e.push(v.offset);
        }
    }
    for o in &t.objects {
        offsets
            .entry(o.class.as_str())
            .or_insert_with(|| o.vfptrs.iter().map(|v| v.offset).collect());
    }
    offsets
}

/// Every address whose word the object census will want: each live
/// object's vfptrs, each freed object's former address and the offsets its
/// class's vfptrs had, each decoy.
pub(crate) fn probe_addresses(t: &super::truth::Truth) -> String {
    let offsets = class_offsets(t);
    let mut s = String::new();
    for o in &t.objects {
        for v in &o.vfptrs {
            s.push_str(&format!("{:x}\n", o.address + v.offset));
        }
    }
    for f in &t.freed {
        for off in offsets
            .get(f.class.as_str())
            .map_or(&[0][..], |v| v.as_slice())
        {
            s.push_str(&format!("{:x}\n", f.address + off));
        }
    }
    for d in &t.decoys {
        s.push_str(&format!("{:x}\n", d.address));
    }
    s
}

/// Facts and cdb for every dump taken, and the manifest rows.
#[allow(clippy::too_many_arguments)]
fn finish(
    o: &Options,
    dir: &Path,
    taken: &[Taken],
    facts_exe: &Path,
    probe: Option<&Path>,
    word_bytes: u64,
    process: &str,
    arch: &str,
    truth: Option<&str>,
) -> Result<Vec<Row>, String> {
    let mut rows = Vec::new();
    for t in taken {
        let facts = facts_path(&t.path);
        extract_facts(facts_exe, &t.path, &facts, probe, word_bytes)?;
        let f =
            super::dumpfacts::parse(&std::fs::read_to_string(&facts).map_err(|e| e.to_string())?)?;
        if o.cdb {
            let fallback: Vec<u64> = f.heaps.iter().map(|h| h.base).collect();
            cdb_heaps(&o.out, &t.path, &f.sha256, &fallback);
        }
        let relative = t
            .path
            .strip_prefix(&o.out)
            .unwrap_or(&t.path)
            .display()
            .to_string()
            .replace('\\', "/");
        let truth_rel = truth.map(|name| {
            dir.join(name)
                .strip_prefix(&o.out)
                .map(|p| p.display().to_string().replace('\\', "/"))
                .unwrap_or_default()
        });
        rows.push(Row {
            path: relative,
            sha256: f.sha256.clone(),
            size: f.size,
            writer: t.writer.clone(),
            flags: t.flags.clone(),
            process: process.to_string(),
            arch: format!("{arch}/{}", f.view),
            moment: t.moment.clone(),
            truth: truth_rel.unwrap_or_else(|| "-".into()),
        });
    }
    Ok(rows)
}

pub(crate) fn facts_path(dump: &Path) -> PathBuf {
    let mut s = dump.as_os_str().to_owned();
    s.push(".facts.tsv");
    PathBuf::from(s)
}

pub(crate) fn extract_facts(
    exe: &Path,
    dump: &Path,
    out: &Path,
    probe: Option<&Path>,
    word_bytes: u64,
) -> Result<(), String> {
    let mut c = Command::new(exe);
    c.arg(dump).arg("--out").arg(out);
    if let Some(p) = probe {
        c.arg("--probe")
            .arg(p)
            .arg("--word-bytes")
            .arg(word_bytes.to_string());
    }
    let mut child = c.spawn().map_err(|e| format!("{}: {e}", exe.display()))?;
    let code = wait_or_kill(&mut child, WRITER_TIMEOUT, "corpus_facts")?;
    if code != 0 {
        return Err(format!("corpus_facts exited {code} on {}", dump.display()));
    }
    Ok(())
}

/// cdb's two runs over one dump, kept beside it with the key they were
/// taken under (`<sha256>\t<symbol path>\tlist=<cdb|rdex>`). A run that is
/// a named skip leaves its reason in `<dump>.cdb-skip.txt` instead.
/// `fallback` is rdex's heap list, walked when cdb cannot list the heaps.
pub(crate) fn cdb_heaps(corpus: &Path, dump: &Path, sha256: &str, fallback: &[u64]) {
    cdb_heaps_with(&cdb::cdb_path("x64"), corpus, dump, sha256, fallback);
}

/// The first line of `<dump>.cdb-skip.txt`: the skip answers only for the
/// same dump, symbol path and cdb (`absent` when cdb was not installed).
pub(crate) fn skip_key(sha256: &str, symbols: &str, version: Option<&str>) -> String {
    format!("{sha256}\t{symbols}\t{}", version.unwrap_or("absent"))
}

/// [`cdb_heaps`] with the debugger given.
pub(crate) fn cdb_heaps_with(
    exe: &Path,
    corpus: &Path,
    dump: &Path,
    sha256: &str,
    fallback: &[u64],
) {
    let with = |ext: &str| {
        let mut s = dump.as_os_str().to_owned();
        s.push(ext);
        PathBuf::from(s)
    };
    let (list, walk, key, skip) = (
        with(".cdb-list.txt"),
        with(".cdb-walk.txt"),
        with(".cdb-key.txt"),
        with(".cdb-skip.txt"),
    );
    // The key goes first and is written last: a refresh that fails
    // part-way leaves no key, so the old text is never read as its answer.
    let _ = std::fs::remove_file(&key);
    let _ = std::fs::remove_file(&skip);
    let symbols = cdb::symbol_path(corpus);

    let base = vec![
        "-z".to_string(),
        dump.display().to_string(),
        "-y".into(),
        symbols.clone(),
    ];
    let mut args = base.clone();
    // `lmvm ntdll` names the ntdll PDB cdb loaded, for the cache key.
    args.extend(["-c".into(), "!heap; lmvm ntdll; q".into()]);
    // The skip is keyed like the cache: the dump, the symbols, the cdb.
    let skip_key = skip_key(sha256, &symbols, cdb::installed_version(exe).as_deref());
    let note = |reason: String| {
        eprintln!("SKIPPED: cdb on {}: {reason}", dump.display());
        let _ = std::fs::write(&skip, format!("{skip_key}\n{reason}"));
    };
    if let Some(reason) = cdb::run(exe, &args, &list, CDB_TIMEOUT).skip_reason() {
        return note(reason);
    }
    let text = match cdb::read_bounded(&list) {
        Ok(t) => t,
        Err(e) => return note(e),
    };
    let mut heaps: Vec<u64> = cdb::parse_heap_list(&text)
        .into_iter()
        .map(|(h, _)| h)
        .collect();
    // cdb lists no heap when the dump lacks ntdll's data ("the array of
    // process heaps is inaccessible": Normal, PrivateReadWrite); it then
    // walks the heaps it is given. The addresses are rdex's, the walk
    // cdb's own, and the key says so (`list=rdex`).
    let mut source = "cdb";
    if heaps.is_empty()
        && text.contains("array of process heaps is inaccessible")
        && !fallback.is_empty()
    {
        heaps = fallback.to_vec();
        source = "rdex";
    }
    let script = with(".cdb-walk-script.txt");
    if std::fs::write(&script, cdb::walk_script(&heaps)).is_err() {
        return note("could not write the walk script".into());
    }
    let mut args = base;
    args.extend(["-cf".into(), script.display().to_string()]);
    if let Some(reason) = cdb::run(exe, &args, &walk, CDB_TIMEOUT).skip_reason() {
        return note(reason);
    }
    match cdb::read_bounded(&walk) {
        Ok(text) if cdb::walk_complete(&text) => {}
        Ok(_) => return note("the walk was cut short: no end marker".into()),
        Err(e) => return note(e),
    }
    let key_text = cdb::CacheKey {
        sha256: sha256.to_string(),
        symbols,
        version: cdb::version_line(&text).unwrap_or_else(|| "unknown".into()),
        ntdll_pdb: cdb::loaded_ntdll_pdb(&text).unwrap_or_else(|| "none".into()),
        list: source.to_string(),
    }
    .render();
    let _ = std::fs::write(&key, key_text);
}

/// The PIDs of `image` running now, from `tasklist` (its CSV rows).
fn pids_of(image: &str) -> Vec<u32> {
    let out = Command::new("tasklist")
        .args(["/FI", &format!("IMAGENAME eq {image}"), "/FO", "CSV", "/NH"])
        .output();
    let Ok(out) = out else { return Vec::new() };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| l.starts_with('"'))
        .filter_map(|l| l.split("\",\"").nth(1).and_then(|p| p.parse().ok()))
        .collect()
}

/// When `pid` started, as a Windows FILETIME (100 ns since 1601, UTC), from
/// PowerShell's `Get-Process`; `None` when it cannot be read.
fn start_filetime(pid: u32) -> Option<u64> {
    let out = Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!("(Get-Process -Id {pid}).StartTime.ToFileTimeUtc()"),
        ])
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout).trim().parse().ok()
}

/// Now as a Windows FILETIME.
fn now_filetime() -> u64 {
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    since.as_secs() * 10_000_000 + u64::from(since.subsec_nanos() / 100) + 116_444_736_000_000_000
}

/// Close a process this command started, by its PID: a polite close, then
/// a forced one if it is still there three seconds later.
fn close_pid(pid: u32) {
    let _ = Command::new("taskkill")
        .args(["/PID", &pid.to_string()])
        .status();
    std::thread::sleep(Duration::from_secs(3));
    if pids_of_alive(pid) {
        let _ = Command::new("taskkill")
            .args(["/F", "/PID", &pid.to_string()])
            .status();
    }
}

/// Which of the new processes of an image are this command's: started at or
/// after the launch (FILETIMEs, one second of slack for the clocks' grain),
/// and not the launcher itself. A process whose start cannot be read is not
/// claimed: a user-started one must never be closed.
fn ours(
    new_pids: &[u32],
    launcher: u32,
    launched: u64,
    started: impl Fn(u32) -> Option<u64>,
) -> Vec<u32> {
    new_pids
        .iter()
        .copied()
        .filter(|&p| p != launcher && started(p).is_some_and(|t| t + 10_000_000 >= launched))
        .collect()
}

fn real_process(o: &Options, builds: &WitnessBuilds, facts_exe: &Path) -> Result<Vec<Row>, String> {
    let mut started: Option<Child> = None;
    let mut also_ours: Vec<u32> = Vec::new();
    let pid = match (o.real_pid, &o.real_start) {
        (Some(pid), _) => pid,
        (None, Some(exe)) => {
            let image = o.real_image.clone().unwrap_or_else(|| {
                exe.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default()
            });
            // A game is the owner's to start: this command attaches to it
            // (`--real <pid>`) and never starts it.
            let file = exe
                .file_name()
                .map(|n| n.to_string_lossy().to_ascii_lowercase());
            if file.as_deref() == Some("ut2004.exe") || image.eq_ignore_ascii_case("ut2004.exe") {
                return Err(
                    "refusing to start UT2004: run it yourself and pass `--real <pid>`".into(),
                );
            }
            let before = pids_of(&image);
            let launched = now_filetime();
            let child = Command::new(exe)
                .args(&o.real_args)
                .spawn()
                .map_err(|e| format!("{}: {e}", exe.display()))?;
            let own = child.id();
            started = Some(child);
            // A packaged app's launcher exits and the app is a new process
            // of `image`, started after the launch. The launcher can share
            // the app's image name (Windows 11's System32\notepad.exe starts
            // the packaged Notepad.exe), so it is never a candidate while
            // another new PID exists; a process started before the launch
            // (the user's) is never one.
            let deadline = Instant::now() + Duration::from_secs(20);
            let mut candidates = Vec::new();
            while Instant::now() < deadline {
                let new: Vec<u32> = pids_of(&image)
                    .into_iter()
                    .filter(|p| !before.contains(p))
                    .collect();
                candidates = ours(&new, own, launched, start_filetime);
                if candidates.len() == 1 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(500));
            }
            let pid = match candidates.as_slice() {
                [pid] => *pid,
                [] if pids_of_alive(own) => own,
                [] => {
                    if let Some(mut child) = started.take() {
                        let _ = child.kill();
                        let _ = child.wait();
                    }
                    return Err(format!(
                        "no new process of {image} appeared, and the launcher exited"
                    ));
                }
                many => {
                    // Several of ours persist: which one to dump is not
                    // known. Close every one of them, by PID, and say so.
                    for &p in many {
                        close_pid(p);
                    }
                    if let Some(mut child) = started.take() {
                        let _ = child.kill();
                        let _ = child.wait();
                    }
                    return Err(format!(
                        "{} new processes of {image} started after the launch and stayed; all closed by PID",
                        many.len()
                    ));
                }
            };
            also_ours = candidates.into_iter().filter(|&p| p != pid).collect();
            std::thread::sleep(Duration::from_secs(3));
            eprintln!("started {} as PID {pid} (launcher {own})", exe.display());
            pid
        }
        _ => unreachable!(),
    };
    let result = dump_real(o, builds, facts_exe, pid);
    if let Some(mut child) = started {
        // Close what this command started, by PID only, on every path.
        close_pid(pid);
        for p in also_ours {
            close_pid(p);
        }
        if child.id() != pid {
            let _ = child.kill();
        }
        let _ = child.wait();
    }
    result
}

fn dump_real(
    o: &Options,
    builds: &WitnessBuilds,
    facts_exe: &Path,
    pid: u32,
) -> Result<Vec<Row>, String> {
    let label = o.real_label.clone().unwrap_or_else(|| format!("pid{pid}"));
    let dir = o.out.join("real").join(&label);
    if dir.exists() {
        std::fs::remove_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let x64 = builds.get("x64", false, "/O1")?;
    // The first dump says whether the process is WOW64.
    let first = take(
        &Writer::Dbghelp {
            exe: x64.clone(),
            bits: 64,
            flags: "full",
        },
        pid,
        &dir,
        "t0",
        0,
    )?;
    let facts = facts_path(&first[0].path);
    extract_facts(facts_exe, &first[0].path, &facts, None, 8)?;
    let view =
        super::dumpfacts::parse(&std::fs::read_to_string(&facts).map_err(|e| e.to_string())?)?.view;
    let wow64 = view == "native-of-wow64";
    let mut taken = first;
    std::thread::sleep(Duration::from_secs(1));
    let x86 = if wow64 {
        Some(builds.get("x86", false, "/O1")?)
    } else {
        None
    };
    // t0 is taken above; the rest of the real plan follows it.
    let plan: Vec<(Writer, &'static str)> = real_plan(&x64, x86.as_deref())
        .into_iter()
        .skip(1)
        .collect();
    let mut result = Ok(());
    for (i, (w, moment)) in plan.iter().enumerate() {
        match take(w, pid, &dir, moment, (i + 1) * 2) {
            Ok(t) => taken.extend(t),
            Err(e) => {
                result = Err(e);
                break;
            }
        }
    }
    result?;
    let arch = if wow64 { "x86" } else { "x64" };
    finish(
        o,
        &dir,
        &taken,
        facts_exe,
        None,
        8,
        &format!("real:{label}"),
        arch,
        None,
    )
}

fn pids_of_alive(pid: u32) -> bool {
    let out = Command::new("tasklist")
        .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
        .output();
    out.is_ok_and(|o| {
        String::from_utf8_lossy(&o.stdout)
            .lines()
            .any(|l| l.starts_with('"'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A refresh that fails leaves no key behind: the old cache is never
    /// read as the answer of a run that did not finish (DUMP-CORPUS fix
    /// round 1, I1). The debugger here is absent, so the run fails at once.
    #[test]
    fn a_failed_cdb_refresh_removes_the_old_key() {
        let dir = std::env::temp_dir().join(format!("xtask-cdb-key-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dump = dir.join("x.dmp");
        std::fs::write(&dump, b"MDMP").unwrap();
        let key = dir.join("x.dmp.cdb-key.txt");
        std::fs::write(&key, "stale key").unwrap();
        cdb_heaps_with(&dir.join("no-cdb.exe"), &dir, &dump, "ab", &[]);
        assert!(!key.exists(), "the stale key survived a failed refresh");
        assert!(
            dir.join("x.dmp.cdb-skip.txt").is_file(),
            "the failure is named"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `--real-start` never starts the game, and claims as its own only the
    /// new processes started at or after its launch, never the launcher
    /// and never one whose start cannot be read (DUMP-CORPUS fix round 1).
    #[test]
    fn real_start_refuses_the_game_and_claims_only_its_own_processes() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let e = parse_args(&args(&[
            "--real-start",
            r"E:\UnrealTournament2004\System\UT2004.exe",
        ]))
        .err()
        .expect("refused");
        assert!(e.contains("UT2004"), "{e}");
        assert!(parse_args(&args(&["--real-start", r"C:\Windows\System32\notepad.exe"])).is_ok());
        let launched = 1_000_000_000u64;
        let start = |p: u32| match p {
            1 => Some(launched + 5_000_000),  // ours
            2 => Some(launched - 50_000_000), // the user's, five seconds before
            3 => None,                        // unreadable: not claimed
            _ => Some(launched),              // the launcher
        };
        assert_eq!(ours(&[1, 2, 3, 4], 4, launched, start), vec![1]);
        assert_eq!(ours(&[1, 5], 4, launched, start), vec![1, 5]);
    }

    #[test]
    fn every_park_opens_and_closes_with_a_full_memory_bracket_and_has_its_pair() {
        let own = Path::new("w.exe");
        for (other, cdb_arches, manual) in [
            (None, &["x64"][..], false),
            (Some(Path::new("w64.exe")), &["x86", "x64"][..], true),
        ] {
            let s = schedule(own, 32, other, cdb_arches, manual);
            let moments: Vec<&str> = s.iter().map(|(_, m)| *m).collect();
            assert_eq!(&moments[..2], &["t0", "t1"]);
            assert_eq!(moments.last(), Some(&"t2"));
            for (w, m) in &s {
                if *m != "mid" {
                    assert!(
                        matches!(w, Writer::Dbghelp { flags: "full", .. }),
                        "{m}: {w:?}"
                    );
                }
            }
            for f in ["normal", "privrw", "filter"] {
                assert!(
                    s.iter()
                        .any(|(w, _)| matches!(w, Writer::Dbghelp { flags, .. } if *flags == f))
                );
            }
            assert_eq!(
                s.iter()
                    .filter(|(w, _)| matches!(w, Writer::Cdb { .. }))
                    .count(),
                cdb_arches.len()
            );
            assert_eq!(s.iter().any(|(w, _)| matches!(w, Writer::Manual)), manual);
            if other.is_some() {
                assert!(
                    s.iter()
                        .any(|(w, _)| matches!(w, Writer::Dbghelp { bits: 64, .. })),
                    "a 64-bit writer of the x86 witness"
                );
            }
        }
    }

    #[test]
    fn the_flag_table_is_minidump_write_dumps() {
        assert_eq!(flag("normal"), 0);
        assert_eq!(flag("full"), 2);
        assert_eq!(flag("filter"), 8);
        assert_eq!(flag("privrw"), 0x200);
    }
}
