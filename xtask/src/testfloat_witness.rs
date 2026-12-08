//! `cargo xtask testfloat-witness`: Berkeley TestFloat's cases for the x87
//! 80-bit arithmetic, written as a file the gate replays with no compiler
//! (task x87 4.2).
//!
//! TestFloat's `testfloat_gen` writes, for one operation and one set of
//! options, the operands and the result and flags its Berkeley SoftFloat gives
//! them. This command builds `testfloat_gen` with `cl.exe` from a clone of each
//! of SoftFloat and TestFloat, the object lists read from upstream's own
//! `Win64-MinGW-w64` makefiles and SoftFloat specialized for `8086-SSE` as that
//! build is; then runs it for every operation of [`FUNCTIONS`] and writes
//! `remu64/tests/testfloat/extF80.witness`, which
//! `remu64/tests/x87_testfloat_test.rs` drives through the engine's real
//! instructions.
//!
//! Every function of one operand type is given the same operands (checked
//! here), so the file holds each operand stream once and, per function, the
//! results in its order. Of the 46,464 two-operand cases of level 1 the file
//! keeps one in `--stride` (31 by default), so it stays near 2.5 MB. The
//! stride is odd on purpose: the generator places some kinds of case at odd
//! positions only, every divisor of zero among them, and with 32 the file held
//! not one division by zero. `--stride 1 --out
//! <file>` writes the whole set for an off-line run of the same test, through
//! `REMU64_TESTFLOAT_WITNESS`.
//!
//! Off-line and Windows-only, not a gate step: it needs Visual Studio and the
//! two clones (`--clones <dir>` holding `berkeley-softfloat-3` and
//! `berkeley-testfloat-3`). The file names both commits and the compiler.

use crate::class_eval::{tool_in, vcvars_env, vcvarsall};
use crate::util::{fail_with, git_in, workspace_root};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const OUTPUT: &str = "remu64/tests/testfloat/extF80.witness";

/// The four x87 rounding modes, as `testfloat_gen` names them.
const MODES: [&str; 4] = ["-rnear_even", "-rmin", "-rmax", "-rminMag"];
/// The three x87 precision controls.
const PRECISIONS: [&str; 3] = ["-precision32", "-precision64", "-precision80"];

/// How the options of one function vary.
#[derive(Clone, Copy)]
enum Vary {
    /// Exact or not rounded: one run.
    Once,
    /// Every rounding mode.
    Modes,
    /// Every rounding mode, rounded to an integer with inexact raised.
    ModesExact,
    /// Every rounding mode and precision control.
    ModesPrecisions,
}

/// Each function, the operand stream it takes, and how its options vary.
const FUNCTIONS: &[(&str, &str, Vary)] = &[
    ("extF80_add", "extF80 2", Vary::ModesPrecisions),
    ("extF80_sub", "extF80 2", Vary::ModesPrecisions),
    ("extF80_mul", "extF80 2", Vary::ModesPrecisions),
    ("extF80_div", "extF80 2", Vary::ModesPrecisions),
    ("extF80_rem", "extF80 2", Vary::Once),
    ("extF80_eq", "extF80 2", Vary::Once),
    ("extF80_le", "extF80 2", Vary::Once),
    ("extF80_lt", "extF80 2", Vary::Once),
    ("extF80_eq_signaling", "extF80 2", Vary::Once),
    ("extF80_le_quiet", "extF80 2", Vary::Once),
    ("extF80_lt_quiet", "extF80 2", Vary::Once),
    ("extF80_sqrt", "extF80 1", Vary::ModesPrecisions),
    ("extF80_roundToInt", "extF80 1", Vary::ModesExact),
    ("extF80_to_f32", "extF80 1", Vary::Modes),
    ("extF80_to_f64", "extF80 1", Vary::Modes),
    ("extF80_to_i32", "extF80 1", Vary::ModesExact),
    ("extF80_to_i64", "extF80 1", Vary::ModesExact),
    ("f32_to_extF80", "f32 1", Vary::Once),
    ("f64_to_extF80", "f64 1", Vary::Once),
    ("i32_to_extF80", "i32", Vary::Once),
    ("i64_to_extF80", "i64", Vary::Once),
];

/// The option sets one function is run with, after `-level 1 -tininessafter`.
fn option_sets(vary: Vary) -> Vec<Vec<&'static str>> {
    match vary {
        Vary::Once => vec![vec![]],
        Vary::Modes => MODES.iter().map(|m| vec![*m]).collect(),
        Vary::ModesExact => MODES.iter().map(|m| vec![*m, "-exact"]).collect(),
        Vary::ModesPrecisions => MODES
            .iter()
            .flat_map(|m| PRECISIONS.iter().map(move |p| vec![*m, *p]))
            .collect(),
    }
}

/// The number of operands of a stream: `extF80 2` has two, every other one.
fn arity(stream: &str) -> usize {
    if stream.ends_with(" 2") { 2 } else { 1 }
}

/// The lines of one run: operands, then the result and the flags.
fn run_gen(generator: &Path, options: &[&str], function: &str) -> Result<Vec<String>, String> {
    let out = Command::new(generator)
        .args(["-level", "1", "-tininessafter"])
        .args(options)
        .arg(function)
        .output()
        .map_err(|e| format!("{}: {e}", generator.display()))?;
    if !out.status.success() {
        return Err(format!(
            "testfloat_gen {} {function} failed: {}",
            options.join(" "),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_string)
        .collect())
}

/// The witness for the generator's runs: each stream's operands once, then each
/// function's results, keeping one case in `stride` of a two-operand stream.
fn witness(generator: &Path, stride: usize, header: &str) -> Result<String, String> {
    let mut operands: BTreeMap<&str, (Vec<String>, usize)> = BTreeMap::new();
    let mut results = String::new();
    for &(function, stream, vary) in FUNCTIONS {
        let n = arity(stream);
        let keep = if n == 2 { stride } else { 1 };
        for options in option_sets(vary) {
            let lines = run_gen(generator, &options, function)?;
            let mut these = Vec::new();
            let _ = writeln!(results, "function {function} {}", options.join(" "));
            for line in lines.iter().step_by(keep) {
                let fields: Vec<&str> = line.split_whitespace().collect();
                if fields.len() != n + 2 {
                    return Err(format!(
                        "{function}: a line of {} fields: {line}",
                        fields.len()
                    ));
                }
                these.push(fields[..n].join(" "));
                let _ = writeln!(results, "{} {}", fields[n], fields[n + 1]);
            }
            match operands.get(stream) {
                None => {
                    operands.insert(stream, (these, lines.len()));
                }
                Some((known, _)) if *known == these => {}
                Some(_) => {
                    return Err(format!(
                        "{function} {}: its operands are not the other `{stream}` functions'",
                        options.join(" ")
                    ));
                }
            }
        }
    }
    let mut out = String::from(header);
    for (stream, (lines, total)) in &operands {
        let _ = writeln!(out, "operands {stream}: {} of {total}", lines.len());
        for line in lines {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str(&results);
    Ok(out)
}

/// The names of a makefile variable's objects (`$(OBJS_...)` references left out).
fn objects(makefile: &str, name: &str) -> Result<Vec<String>, String> {
    let joined = makefile.replace("\\\r\n", " ").replace("\\\n", " ");
    let line = joined
        .lines()
        .find(|l| l.split('=').next().is_some_and(|k| k.trim() == name))
        .ok_or_else(|| format!("no {name} in the makefile"))?;
    let (_, list) = line.split_once('=').expect("found by its `=`");
    Ok(list
        .split_whitespace()
        .filter(|w| !w.starts_with("$(OBJS"))
        .map(|w| w.trim_end_matches("$(OBJ)").to_string())
        .collect())
}

/// SoftFloat's and TestFloat's platform header for MSVC.
const PLATFORM_H: &str = "#define LITTLEENDIAN 1\n#define INLINE static __inline\n";

/// Build `testfloat_gen.exe` under `work` from the two clones; its path, and the
/// compiler's banner.
fn build(clones: &Path, work: &Path) -> Result<(PathBuf, String), String> {
    let softfloat = clones.join("berkeley-softfloat-3");
    let testfloat = clones.join("berkeley-testfloat-3");
    std::fs::create_dir_all(work).map_err(|e| format!("{}: {e}", work.display()))?;
    std::fs::write(work.join("platform.h"), PLATFORM_H).map_err(|e| e.to_string())?;
    let env = vcvars_env(&vcvarsall()?, "x64", work)?;
    let cl = tool_in(&env, "cl.exe")?;
    let link = tool_in(&env, "link.exe")?;
    let read =
        |p: PathBuf| std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()));
    let sf_make = read(softfloat.join("build/Win64-MinGW-w64/Makefile"))?;
    let tf_make = read(testfloat.join("build/Win64-MinGW-w64/Makefile"))?;
    let sf_src = softfloat.join("source");
    let tf_src = testfloat.join("source");
    let mut objs = Vec::new();
    let mut compile = |source: PathBuf, options: &[&str], includes: &[PathBuf]| {
        let obj = work.join(format!(
            "{}.obj",
            source.file_stem().unwrap_or_default().to_string_lossy()
        ));
        let mut command = Command::new(&cl);
        command.env_clear().envs(&env).env("VSLANG", "1033");
        command.args(["/nologo", "/c", "/O2", "/W0"]).args(options);
        for include in includes {
            command.arg(format!("/I{}", include.display()));
        }
        command.arg(format!("/Fo{}", obj.display())).arg(&source);
        let out = command.output().map_err(|e| format!("cl.exe: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "cl.exe {}: {}",
                source.display(),
                String::from_utf8_lossy(&out.stdout)
            ));
        }
        objs.push(obj);
        Ok(())
    };
    let sf_options = [
        "/DSOFTFLOAT_FAST_INT64",
        "/DSOFTFLOAT_ROUND_ODD",
        "/DINLINE_LEVEL=5",
        "/DSOFTFLOAT_FAST_DIV32TO16",
        "/DSOFTFLOAT_FAST_DIV64TO32",
    ];
    let sf_includes = [
        work.to_path_buf(),
        sf_src.join("8086-SSE"),
        sf_src.join("include"),
    ];
    for name in ["OBJS_PRIMITIVES", "OBJS_SPECIALIZE", "OBJS_OTHERS"] {
        for object in objects(&sf_make, name)? {
            let mut source = sf_src.join(format!("{object}.c"));
            if !source.is_file() {
                source = sf_src.join("8086-SSE").join(format!("{object}.c"));
            }
            compile(source, &sf_options, &sf_includes)?;
        }
    }
    let tf_options = [
        "/DFLOAT16",
        "/DFLOAT64",
        "/DEXTFLOAT80",
        "/DFLOAT128",
        "/DFLOAT_ROUND_ODD",
    ];
    let tf_includes = [
        work.to_path_buf(),
        tf_src.join("subj-C"),
        tf_src.clone(),
        sf_src.join("include"),
    ];
    let mut tf_objects = Vec::new();
    for name in ["OBJS_GENCASES", "OBJS_WRITECASE", "OBJS_TEST", "OBJS_LIB"] {
        tf_objects.extend(objects(&tf_make, name)?);
    }
    tf_objects.extend(["genLoops".to_string(), "testfloat_gen".to_string()]);
    for object in tf_objects {
        compile(
            tf_src.join(format!("{object}.c")),
            &tf_options,
            &tf_includes,
        )?;
    }
    let exe = work.join("testfloat_gen.exe");
    let rsp = work.join("objects.rsp");
    let list: Vec<String> = objs
        .iter()
        .map(|o| format!("\"{}\"", o.display()))
        .collect();
    std::fs::write(&rsp, list.join("\n")).map_err(|e| e.to_string())?;
    let out = Command::new(&link)
        .env_clear()
        .envs(&env)
        .arg("/nologo")
        .arg(format!("/OUT:{}", exe.display()))
        .arg(format!("@{}", rsp.display()))
        .output()
        .map_err(|e| format!("link.exe: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "link.exe: {}",
            String::from_utf8_lossy(&out.stdout)
        ));
    }
    let banner = Command::new(&cl)
        .env_clear()
        .envs(&env)
        .env("VSLANG", "1033")
        .output()
        .ok()
        .and_then(|o| {
            String::from_utf8_lossy(&o.stderr)
                .lines()
                .find(|l| l.contains("Version"))
                .map(|l| l.trim().to_string())
        })
        .unwrap_or_else(|| "cl.exe (no version banner)".to_string());
    Ok((exe, banner))
}

/// The commit `clone` has checked out, refusing a clone with local changes.
fn commit(clone: &Path) -> Result<String, String> {
    let head = git_in(clone)
        .args(["rev-parse", "HEAD"])
        .output()
        .map_err(|e| format!("git: {e}"))?;
    let status = git_in(clone)
        .args(["status", "--porcelain", "--untracked-files=no"])
        .output()
        .map_err(|e| format!("git: {e}"))?;
    if !head.status.success() || !status.status.success() {
        return Err(format!("{} is not a git clone", clone.display()));
    }
    if !status.stdout.is_empty() {
        return Err(format!("{} has local changes", clone.display()));
    }
    Ok(String::from_utf8_lossy(&head.stdout).trim().to_string())
}

const USAGE: &str = "usage: cargo xtask testfloat-witness --clones <dir> [--stride n] [--out file]";

pub(crate) fn run_testfloat_witness(args: &[String]) -> ExitCode {
    let mut clones = None;
    let mut stride = 31usize;
    let mut out = workspace_root().join(OUTPUT);
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match (arg.as_str(), it.next()) {
            ("--clones", Some(dir)) => clones = Some(PathBuf::from(dir)),
            ("--stride", Some(n)) => match n.parse() {
                Ok(n) if n >= 1 => stride = n,
                _ => return fail_with("testfloat-witness", USAGE, 2),
            },
            ("--out", Some(path)) => out = PathBuf::from(path),
            _ => return fail_with("testfloat-witness", USAGE, 2),
        }
    }
    let Some(clones) = clones else {
        return fail_with("testfloat-witness", USAGE, 2);
    };
    match write(&clones, stride, &out) {
        Ok(bytes) => {
            println!("testfloat-witness: wrote {} ({bytes} bytes)", out.display());
            ExitCode::SUCCESS
        }
        Err(why) => fail_with("testfloat-witness", &why, 1),
    }
}

/// Build, run and write; the size of what was written.
fn write(clones: &Path, stride: usize, out: &Path) -> Result<usize, String> {
    let softfloat = commit(&clones.join("berkeley-softfloat-3"))?;
    let testfloat = commit(&clones.join("berkeley-testfloat-3"))?;
    let work = workspace_root().join("target").join("testfloat");
    let (generator, banner) = build(clones, &work)?;
    let header = [
        "# Berkeley TestFloat cases for the x87 80-bit arithmetic (task x87 4.2).".to_string(),
        "# Written by `cargo xtask testfloat-witness`; read by remu64/tests/x87_testfloat_test.rs."
            .to_string(),
        format!("# github.com/ucb-bar/berkeley-softfloat-3 {softfloat}, specialized 8086-SSE."),
        format!("# github.com/ucb-bar/berkeley-testfloat-3 {testfloat}."),
        format!("# Built with {banner}."),
        "# Each run: testfloat_gen -level 1 -tininessafter <options> <function>.".to_string(),
        format!("# Two-operand streams keep one case in {stride}; the others keep all."),
    ]
    .join("\n")
        + "\n";
    let text = witness(&generator, stride, &header)?;
    if let Some(dir) = out.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    std::fs::write(out, &text).map_err(|e| format!("{}: {e}", out.display()))?;
    Ok(text.len())
}
