//! Workspace maintenance tasks, run as `cargo xtask <task>`.
//!
//! # Why this exists
//!
//! Every green result this project has ever reported rested on someone
//! remembering to type three commands in the right order. `cargo xtask gate`
//! is that memory, written down and executable: it runs the formatter check,
//! then clippy as a hard error, then the whole test suite with the differential
//! oracle's skip turned into a failure — and it stops at the first step that
//! fails, naming it, with a non-zero exit code.
//!
//! # Why a Rust binary and not a shell script
//!
//! This repo is developed on Windows from both PowerShell and Git Bash, and the
//! gate is invoked from a `pre-push` hook, which Git runs under its own bundled
//! `sh`. A script would have to be written for whichever of those three it
//! expected. A binary is the same program in all of them, and — the part that
//! actually mattered here — the decisions it makes can be unit-tested, which is
//! why the step list and the host pre-flight below are pure data and pure
//! functions with tests underneath them rather than a sequence of statements.
//!
//! # Why the pre-flight refuses to run on the wrong host
//!
//! `remu64/tests/differential/` is this project's defining asset, and it is
//! `#![cfg(all(windows, target_arch = "x86_64"))]` with a further `host_has_avx()`
//! check inside. On a host that fails any of those three, it does not report a
//! problem — it reports `ok`, having compared nothing. That is the exact failure
//! `REMU64_REQUIRE_AVX=1` was introduced to prevent, and a gate that can pass
//! without the oracle having run is not a gate. So the pre-flight makes the
//! host's capability an explicit, loud precondition instead of a silent
//! subtraction from coverage.

// `deny`, not `forbid`, since task HOSTGUARD. Six `#[expect(unsafe_code,
// reason = ...)]` items, each with its `// SAFETY:` argument, as the owner's
// policy of 2026-09-23 asks: free disk space (`gate/room.rs`, a declaration
// and one call; std has no API for it), and the host lock's kill-on-close
// job (`job.rs`, a declaration and three calls; task GATELOCK fix round 1,
// I3). Every other line stays unsafe-free, and the count stays greppable.
#![deny(unsafe_code)]

mod bench;
mod class_eval;
mod corpus;
mod coverage;
mod demangle_eval;
mod demangle_witness;
mod docs_check;
mod facts;
mod funcpeval;
mod fuzz;
mod gate;
mod guards;
mod host_lock;
mod job;
mod mutants;
mod probe_reach;
mod test_support;
mod testfloat_witness;
mod util;
mod worktrees;

use crate::bench::run_bench;
use crate::class_eval::{run_class_eval, run_class_witness};
use crate::coverage::run_coverage;
use crate::demangle_eval::run_demangle_eval;
use crate::demangle_witness::run_demangle_witness;
use crate::funcpeval::run_funcpeval;
use crate::fuzz::run_fuzz;
use crate::gate::run_gate;
use crate::mutants::run_mutants;
use std::process::ExitCode;

fn usage() {
    eprintln!(
        "usage: cargo xtask <task> [args...]\n\
         \n\
         tasks:\n\
         \x20 gate      fmt --check, clippy -D warnings, then the suite with \
         REMU64_REQUIRE_AVX=1;\n\
         \x20           stops at the first failure and exits non-zero. Each\n\
         \x20           `cargo test` is built with --no-run, then run under the\n\
         \x20           host lock (see host-lock); `gate --no-host-lock` skips the\n\
         \x20           lock, for task GATELOCK's own tests, and its pass line\n\
         \x20           says \"ran without the host lock\"\n\
         \x20 gate-host  check gate host prerequisites only; no tests, benchmarks or gate pass.\n\
         \x20 coverage  measure instruction coverage against real shipped binaries.\n\
         \x20           With no arguments, runs the checked-in reference sample in\n\
         \x20           remu64-coverage/samples/; further arguments are forwarded:\n\
         \x20             cargo xtask coverage C:/Windows/System32/ntdll.dll\n\
         \x20             cargo xtask coverage @some/other.list\n\
         \x20           Deliberately NOT part of `gate`: it reads ~100 files from\n\
         \x20           outside the repository that exist only on a Windows host,\n\
         \x20           so it is a command someone runs, not a cost every push pays.\n\
         \x20 probe-reach report function reach: [--images list] [--per-image 1..400] [--vectre-corpus dir [--starts population.tsv]]\n\
         \x20 funcpeval measure rdex's function-start precision and recall against a\n\
         \x20           corpus whose ground truth came from PDBs. Precision and recall\n\
         \x20           are separate numbers and coverage-per-mille is recall, not\n\
         \x20           precision. Arguments are forwarded:\n\
         \x20             cargo xtask funcpeval --corpus <dir>\n\
         \x20             cargo xtask funcpeval --corpus <dir> --only x86-64\n\
         \x20           Deliberately NOT part of `gate`: the corpus is gigabytes of\n\
         \x20           binaries that are not in this repository, one half of it is\n\
         \x20           malware, and the record it produces is dated rather than\n\
         \x20           compared. See rdex/tests/funcpeval.recorded.\n\
         \x20 demangle-eval\n\
         \x20           rdex's MSVC demangler against dbghelp's UnDecorateSymbolName\n\
         \x20           over a DEMANGLE-EVAL corpus of names (not in this\n\
         \x20           repository); prints the verdicts and each disagreement's\n\
         \x20           cause, and can write the gate's sample:\n\
         \x20             cargo xtask demangle-eval --corpus D:/wdem/corpus --out D:/o\n\
         \x20             cargo xtask demangle-eval --corpus D:/wdem/corpus\n\
         \x20                 --write-sample rdex/tests/demangle_oracle\n\
         \x20           Deliberately NOT part of `gate`: the gate compares the pinned\n\
         \x20           sample (rdex/tests/demangle_host_oracle.rs); the full run is\n\
         \x20           dated in docs/demangle-eval-2026-09.md.\n\
         \x20 class-witness [--program witness|exports|globals | --variants]\n\
         \x20           compile the witness programs under\n\
         \x20           rdex/tests/class_witness/src/ with cl.exe for\n\
         \x20           {{x86, x64}} x {{/GR, /GR-}} x {{/Od, /O2}} (globals.cpp with\n\
         \x20           /MD and /MT), full PDBs under target/class-witness/, and\n\
         \x20           write the committed binaries, the truth read from each PDB,\n\
         \x20           and manifest.tsv. `--program` rebuilds one program only.\n\
         \x20           `--variants` writes only the stripped witness: each globals\n\
         \x20           build without its debug directory, its relocations, its\n\
         \x20           RTTI names, and all three (task K3h).\n\
         \x20           Deliberately NOT part of `gate`: it needs Visual Studio; the\n\
         \x20           gate replays the committed witness\n\
         \x20           (rdex/tests/class_witness_replay.rs).\n\
         \x20 class-eval\n\
         \x20           C++ class recovery against PDB truth: precision and recall\n\
         \x20           per metric and source. Arguments are forwarded:\n\
         \x20             cargo xtask class-eval --witness rdex/tests/class_witness\n\
         \x20             cargo xtask class-eval --corpus <label-image-pdb.tsv>\n\
         \x20                 --record rdex/tests/class_eval.recorded\n\
         \x20           Deliberately NOT part of `gate`: the real corpus is not in\n\
         \x20           this repository and the record is dated, not compared.\n\
         \x20 demangle-witness\n\
         \x20           compile vendor/undname/tests/witness/declarations.cpp with\n\
         \x20           cl.exe (CL_EXE, or the newest vswhere finds), read the\n\
         \x20           manglings back with dumpbin, and write witness/cl.tsv,\n\
         \x20           the compiler witness tests/compiler_witness.rs reads.\n\
         \x20           Deliberately NOT part of `gate`: it needs Visual Studio;\n\
         \x20           the gate reads the committed cl.tsv.\n\
         \x20 testfloat-witness\n\
         \x20           build Berkeley TestFloat's testfloat_gen with cl.exe from\n\
         \x20           `--clones <dir>` (berkeley-softfloat-3, berkeley-testfloat-3)\n\
         \x20           and write remu64/tests/testfloat/extF80.witness, the cases\n\
         \x20           tests/x87_testfloat_test.rs drives through the engine.\n\
         \x20           `--stride 1 --out <file>` writes the whole level-1 set for\n\
         \x20           an off-line run (REMU64_TESTFLOAT_WITNESS=<file>).\n\
         \x20           Deliberately NOT part of `gate`: it needs Visual Studio;\n\
         \x20           the gate replays the committed witness.\n\
         \x20 dump-corpus\n\
         \x20           park the heap witnesses (x64, WOW64 x86, x64 segment heap)\n\
         \x20           with their known object set, dump each with every writer\n\
         \x20           (MiniDumpWriteDump Normal/Full/PrivateReadWrite/Filter, 32-\n\
         \x20           and 64-bit; cdb .dump /ma and /mf), run cdb !heap on each\n\
         \x20           dump, and write D:/rdex-corpus/manifest.tsv:\n\
         \x20             cargo xtask dump-corpus [--only x86] [--manual-slot]\n\
         \x20             cargo xtask dump-corpus --write-spec\n\
         \x20             cargo xtask dump-corpus --real <pid> --label np\n\
         \x20             cargo xtask dump-corpus --real-start <exe> [--image n]\n\
         \x20           Deliberately NOT part of `gate`: it needs MSVC, cdb and\n\
         \x20           gigabytes of disk outside the repository.\n\
         \x20 corpus-check\n\
         \x20           every dump of the manifest against the witness's truth,\n\
         \x20           cdb's !heap and the other writers; counts only:\n\
         \x20             cargo xtask corpus-check [--inject all] [--refresh-cdb]\n\
         \x20 mutants   run cargo-mutants over the written-down scope and check the\n\
         \x20           result against remu64/tests/mutants.recorded. A survivor the\n\
         \x20           record does not name fails the command, naming it.\n\
         \x20             cargo xtask mutants              every file in the scope\n\
         \x20             cargo xtask mutants evex         one file, by slug or path\n\
         \x20             cargo xtask mutants --recheck    re-compare the last run's\n\
         \x20                                              output without re-running it\n\
         \x20             cargo xtask mutants --jobs 3 evex   fewer parallel mutants than\n\
         \x20                                              the measured 4, on a host with\n\
         \x20                                              less memory per core\n\
         \x20           A file the record accounts for with a `not-measured:` line\n\
         \x20           can be named too: a full run of it is how a sweep is started,\n\
         \x20           and --recheck of it answers with the recorded reason it has\n\
         \x20           not been measured instead of erroring.\n\
         \x20             cargo xtask mutants control_flow   start its sweep\n\
         \x20             cargo xtask mutants --recheck engine.rs\n\
         \x20           Deliberately NOT part of `gate`: one mutant costs a rebuild\n\
         \x20           plus the whole suite, so a full run is tens of minutes to\n\
         \x20           hours. It is a periodic step with its scope written down.\n\
         \x20 bench     measure the interpreter's per-instruction cost and check the\n\
         \x20           dimensionless ratios against remu64/benches/perf.recorded.\n\
         \x20           A ratio outside its recorded band is measured a second\n\
         \x20           time, and fails only if it moves again: a transient is not\n\
         \x20           reproduced and a regression is.\n\
         \x20             cargo xtask bench            nine passes, ~20 s\n\
         \x20             cargo xtask bench --quick    three passes; a smoke test of\n\
         \x20                                          the harness, not a result\n\
         \x20           Deliberately NOT part of `gate`: it wants the machine idle\n\
         \x20           and its result is a number, not a pass/fail about the tree.\n\
         \x20           For exploring a change by hand, criterion is next door:\n\
         \x20             cargo bench -p remu64 --bench engine\n\
         \x20 fuzz      run one of rdex's fuzz targets (rdex/fuzz/, cargo-fuzz on\n\
         \x20           nightly) for a stated time, 4 workers unless --jobs says\n\
         \x20           otherwise:\n\
         \x20             cargo xtask fuzz clr_metadata --time 3600\n\
         \x20             cargo xtask fuzz pointer_tables --time 3600 --jobs 2\n\
         \x20           The corpus and the findings stay under target/fuzz/<target>/.\n\
         \x20           A finding is committed under rdex/tests/fuzz_regressions/.\n\
         \x20           Deliberately NOT part of `gate`: fuzzing is open-ended. The\n\
         \x20           gate replays the committed findings (tests/fuzz_regressions.rs).\n\
         \x20 worktrees list every git worktree: branch, HEAD, whether main contains\n\
         \x20           it, whether it is locked, and its target/ size, with a total.\n\
         \x20             cargo xtask worktrees --clean <name>    one worktree's target/\n\
         \x20             cargo xtask worktrees --clean --merged  every unlocked merged one\n\
         \x20             cargo xtask worktrees --clean --main    the main checkout's\n\
         \x20           A target/ whose cargo build lock is held is refused by name;\n\
         \x20           nothing but a real target/ directory is ever removed.\n\
         \x20 docs-check [<base> [<head>]]\n\
         \x20           a range that changes a product file (src/ or Cargo.toml of\n\
         \x20           remu64, rdex, remu64-protocol, remu64-tui) must change a\n\
         \x20           document (a README, docs/*.md) or carry a line\n\
         \x20           `Docs-unchanged: <reason>` in a commit message. Default\n\
         \x20           origin/main...HEAD; the pre-push hook runs it before the gate.\n\
         \x20 host-lock -- <cmd> [args...]\n\
         \x20           run <cmd> under the machine-wide host lock the gate takes\n\
         \x20           around its test runs (%ProgramData%\\remu64\\host.lock,\n\
         \x20           REMU64_HOST_LOCK overrides), waiting as long as it takes and\n\
         \x20           naming the holder every 60 s. For whatever wants an idle\n\
         \x20           host: the release cancel_latency runs, before/after timings.\n\
         \x20           `bench` takes the lock itself.\n\
         \n\
         The pre-push hook in .githooks/ runs `cargo xtask gate`. Enable it with:\n\
         \x20 git config core.hooksPath .githooks"
    );
}

/// The recorded digest is read relative to this binary's compiled workspace,
/// whereas Cargo resolves build inputs from the invocation directory. With a
/// shared target cache those can be different worktrees, even one below the
/// other. Refuse before preflight, building, timing, or publishing a marker.
fn check_workspace_binding(from: &std::path::Path) -> Result<(), String> {
    let output = std::process::Command::new(crate::util::cargo_bin())
        .args(["locate-project", "--workspace", "--message-format", "plain"])
        .current_dir(from)
        .output()
        .map_err(|e| format!("cannot locate Cargo workspace from {}: {e}", from.display()))?;
    if !output.status.success() {
        return Err(format!(
            "cannot locate Cargo workspace from {}: {}",
            from.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let manifest = std::str::from_utf8(&output.stdout)
        .map_err(|e| format!("Cargo workspace manifest path is not UTF-8: {e}"))?
        .trim_end_matches(['\r', '\n']);
    if !std::path::Path::new(manifest).is_absolute() {
        return Err("Cargo did not return an absolute workspace manifest".to_owned());
    }
    let resolve = |p: &std::path::Path| {
        p.canonicalize()
            .map_err(|e| format!("cannot resolve workspace manifest {}: {e}", p.display()))
    };
    let compiled = resolve(&crate::util::workspace_root().join("Cargo.toml"))?;
    let selected = resolve(std::path::Path::new(manifest))?;
    if compiled != selected {
        return Err(format!(
            "workspace mismatch: xtask was built for {}, but Cargo selected {}. Use a separate Cargo target/build directory for each checkout and rebuild xtask.",
            compiled.display(),
            selected.display()
        ));
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if matches!(args.first().map(String::as_str), Some("gate" | "bench")) {
        let check = std::env::current_dir()
            .map_err(|e| format!("cannot determine invocation directory: {e}"))
            .and_then(|cwd| check_workspace_binding(&cwd));
        if let Err(why) = check {
            eprintln!("xtask: {why}");
            return ExitCode::FAILURE;
        }
    }
    match args.first().map(String::as_str) {
        // `--no-host-lock` is for task GATELOCK's own tests only: the pass
        // line says so, and such a gate never moves the facts marker.
        Some("gate-host") => {
            if args.len() != 1 {
                eprintln!("xtask: gate-host takes no arguments");
                return ExitCode::from(2);
            }
            crate::gate::run_gate_host()
        }
        Some("gate") => match crate::gate::gate_mode(&args[1..]) {
            Ok(mode) => run_gate(mode),
            Err(why) => {
                eprintln!("xtask: {why}");
                ExitCode::from(2)
            }
        },
        // Unlike `gate`, this one forwards whatever follows: a path, a `@list`,
        // or nothing at all for the checked-in reference sample.
        Some("coverage") => run_coverage(&args[1..]),
        // Forwards `--corpus <dir>`, `--only <substring>` and `--quiet`; the
        // corpus is not in this repository and never will be.
        Some("funcpeval") => run_funcpeval(&args[1..]),
        Some("probe-reach") => probe_reach::run_probe_reach(&args[1..]),
        // Forwards `--corpus <dir>`, `--out <dir>`, `--write-sample <dir>` and
        // `--sample-size <n>`; task DEMANGLE-UNDNAME.
        Some("demangle-eval") => run_demangle_eval(&args[1..]),
        // No arguments; cl.exe from CL_EXE or vswhere. Task DEMANGLE-UNDNAME.
        Some("demangle-witness") => run_demangle_witness(&args[1..]),
        Some("testfloat-witness") => testfloat_witness::run_testfloat_witness(&args[1..]),
        // No arguments; cl.exe through vcvarsall. Task CLASS-EVAL.
        Some("class-witness") => run_class_witness(&args[1..]),
        // Forwards `--witness`, `--corpus`, `--census`, `--record`,
        // `--write-replay`, `--extract`; task CLASS-EVAL.
        Some("class-eval") => run_class_eval(&args[1..]),
        // Also forwards: `--recheck`, and any subset of the scope by slug.
        Some("mutants") => run_mutants(&args[1..]),
        // Forwards `--quick` and nothing else; the protocol is the record's.
        Some("bench") => run_bench(&args[1..]),
        // `<target> --time <seconds>`, and `--jobs` and `--corpus`; task FUZZ.
        Some("fuzz") => run_fuzz(&args[1..]),
        // Hidden: the gate's pre-flight runs this as a child (GATELOCK fix
        // round 2, m2).
        Some(crate::job::PROBE_ARG) => crate::job::run_probe(),
        // `-- <cmd> [args]`: the command under the host lock; task GATELOCK.
        Some("host-lock") => crate::host_lock::run_host_lock(&args[1..]),
        // `--clean <name>`, `--clean --merged`, `--clean --main`; task HOSTGUARD.
        Some("worktrees") => crate::worktrees::run_worktrees(&args[1..]),
        // `[<base> [<head>]]`, default `origin/main HEAD`; the pre-push hook
        // runs it on every pushed range before the gate.
        Some("docs-check") => crate::docs_check::run_docs_check(&args[1..]),
        // `--out`, `--only`, `--manual-slot`, `--no-cdb`, `--real <pid>`, `--write-spec`,
        // `--real-start <exe> [--arg a]... [--image <name>] [--label <l>]`; task DUMP-CORPUS.
        Some("dump-corpus") => crate::corpus::run::run_dump_corpus(&args[1..]),
        // `--corpus`, `--inject <kind|all>`, `--refresh-cdb`; task DUMP-CORPUS.
        Some("corpus-check") => crate::corpus::check::run_corpus_check(&args[1..]),
        Some("help" | "-h" | "--help") => {
            usage();
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("xtask: unknown task `{other}`");
            usage();
            ExitCode::from(2)
        }
        None => {
            eprintln!("xtask: no task given");
            usage();
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod workspace_binding_tests {
    use super::check_workspace_binding;

    #[test]
    fn member_and_nested_independent_workspace_are_not_confused() {
        let root = crate::util::workspace_root();
        check_workspace_binding(&root).unwrap();
        check_workspace_binding(&root.join("remu64")).unwrap();
        let error = check_workspace_binding(&root.join("examples/remu64-downstream")).unwrap_err();
        assert!(error.contains("workspace mismatch:"), "{error}");
    }
}
