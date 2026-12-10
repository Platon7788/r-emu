//! `cargo xtask mutants` and the record it is held to.

use crate::gate::strict_env::ORACLE_STRICT_ENV;
use crate::usage;
use crate::util::{cargo_bin, fail_with, workspace_root};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Instant;

// ---------------------------------------------------------------------------
// `cargo xtask mutants` — the machine behind rule 4
// ---------------------------------------------------------------------------
//
// This project's fourth rule is that the dangerous defect is a test that
// *cannot fail* — MPSADBW's roster ran exactly the two `imm8` values on which
// the bug was invisible, and an assertion of `contains("x86")` was satisfied by
// the message's own trailing "x86-64 only". A surviving mutant is the
// mechanical definition of that: source changed, suite still green.
//
// The reason this is a command with a checked-in record and not a note in a
// wiki is that a *count* is a diary. "136 survivors over the Stage 2 surface"
// ages into a number nobody re-takes. What makes it a gate is the recorded
// **identity** of each survivor: a run whose survivor set is a subset of the
// record passes, and a run that produces a survivor the record does not name
// fails, naming it. So a change that quietly blinds an existing test is caught,
// while the known-and-argued survivors do not cry wolf on every run.
//
// It is deliberately *not* a `GATE` step — see `mutants_is_not_a_gate_step`.

/// One file in the mutation scope, and the reason it is worth the wall clock.
///
/// A scope with no reasons written next to it is a habit rather than a
/// decision, and habits are what this file exists to replace.
struct MutantsTarget {
    /// Path from the workspace root, forward slashes, exactly as the record
    /// spells it and as `cargo mutants --file` takes it.
    path: &'static str,
    /// Short name: what the user types to run one file, and the directory the
    /// run's output lands in under `target/mutants/`.
    slug: &'static str,
    /// Why this file is in the scope.
    because: &'static str,
}

/// The scope of the mutation run, in the order it runs.
///
/// Small on purpose. One mutant costs a full rebuild of `remu64` plus its whole
/// test suite, so the scope is a list of files somebody argued for, not a
/// wildcard. Growing it is a deliberate edit with a reason attached, and the
/// record below has to grow a block or a `not-measured:` line with it.
const MUTANTS_SCOPE: &[MutantsTarget] = &[
    MutantsTarget {
        path: "remu64/src/engine/evex.rs",
        slug: "evex",
        because: "the P1.6 guard, and the highest-value file in the workspace for this: \
                  it is a default-deny decision, so a mutation that makes it admit \
                  something without a test noticing puts the engine back to running EVEX \
                  encodings on VEX handlers — the exact bug P1.6 was written to remove",
    },
    MutantsTarget {
        path: "remu64/src/engine/instructions/packed_misc.rs",
        slug: "packed_misc",
        because: "carries the PSLLDQ/PSRLDQ shared helper, whose byte-shift edge cases \
                  are precisely the shape that a roster of two convenient immediates \
                  fails to see",
    },
    MutantsTarget {
        path: "remu64/src/engine/instructions/data_transfer.rs",
        slug: "data_transfer",
        because: "carries the VMOVD/VMOVQ handler, whose whole correctness is one \
                  accessor choice and one zero-extension width",
    },
    MutantsTarget {
        path: "remu64/src/cpu.rs",
        slug: "cpu",
        because: "holds `try_write_xmm` and `try_write_xmm_legacy`, the pair that is one \
                  identifier apart and decides whether bits 255:128 are zeroed or \
                  preserved for *every* vector instruction at once. \
                  tests/differential/legacy_sse_wide.rs exists because that distinction \
                  was got wrong across ~135 call sites and nothing noticed; a mutation \
                  inside the accessors themselves is the same bug one level lower, where \
                  no per-instruction case can see it",
    },
    MutantsTarget {
        path: "remu64/src/memory.rs",
        slug: "memory",
        because: "the workspace's other default-deny decision, and evex.rs is in this \
                  scope precisely because default-deny decisions fail *open* and \
                  silently: a mutated permission check or region split admits an access \
                  that should have faulted, and every test that was not asking about \
                  permissions still passes",
    },
    MutantsTarget {
        path: "remu64/src/engine/instructions/arithmetic.rs",
        slug: "arithmetic",
        because: "the first file here chosen by a measurement rather than by size. Task \
                  94 gave the integer rosters their first reach tally, and on its first \
                  honest run `alu_forms` reported that 92 of its 137 rows had never once \
                  produced a zero result — so this is the roster that was *just* shown \
                  to be running on a narrower slice of the input space than anyone \
                  believed. It also sits over the family that supplied this project's \
                  founding blind spot: the ADC carry-out that lived through a whole \
                  green suite because nothing ever made the carry-out differ. A roster \
                  with a fresh blind spot, over the family with the canonical one, is \
                  where a mutation of the engine is most likely to survive",
    },
    MutantsTarget {
        path: "remu64/src/engine/instructions/bitwise.rs",
        slug: "bitwise",
        because: "the second file chosen by a measurement, and chosen the same way \
                  arithmetic.rs was: instrument the roster, then mutate the engine under \
                  it. Task 98 gave the shift and bit-manipulation rosters their first \
                  reach tally — 52 rows and 146 class claims over the *operand that \
                  selects the behaviour*, a shift count of zero, a count at and past the \
                  operand width, the double-shift directions, the BMI control extremes — \
                  so this is the roster whose blind spots have just been enumerated, and \
                  this file is the engine underneath it. It is also the file where the \
                  suite is structurally least able to see a wrong answer: every shift and \
                  rotate here computes flags the architecture leaves *undefined* — OF at \
                  any count but one, AF after a logical, CF past the operand width — and \
                  an oracle that correctly refuses to compare an undefined flag cannot \
                  notice a mutation in how that flag is computed. Four of its rules \
                  (BLSMSK's CF and ZF, BLSR's CF, BZHI's CF) were written inverted here \
                  and asserted inverted beside them until the differential oracle put the \
                  question to silicon, which is this file's own evidence that its \
                  hand-written tests have agreed with it rather than checked it",
    },
    MutantsTarget {
        path: "remu64/src/engine/instructions/control_flow.rs",
        slug: "control_flow",
        because: "the first file here chosen by a generated signal rather than by a \
                  person — task 110 attributed the census's own gap list to handler \
                  files and 46 of the 74 CODE32 residue rows landed in this one — but \
                  it stays in the scope for what the sweep then found, which was not \
                  that. This is the file where an instruction's *width* is a value \
                  computed from its opcode: three helpers at its head turn a `Code` \
                  variant into 2, 4 or 8, and all three end in a defensive wildcard \
                  equal to the widest arm, so in all three the widest arm is shadowed \
                  and cannot be observed by any test whatever. Three of its eight \
                  survivors are exactly that, and a fourth width added tomorrow would \
                  be unobservable the same way, which makes this the file that teaches \
                  the idiom. It is also the only one in the engine that can make the \
                  suite *hang* rather than fail — five of its 85 mutants are \
                  non-terminating LOOP forms, the same 5.9 % memory.rs has — so a \
                  re-run of it costs 900 s a mutant where other files cost 400, and a \
                  controller sizing one has to know that before starting. And the gap \
                  it really hid is the shape a hand-written roster produces by \
                  construction: `execute_port_io` has six operand-width arms and had \
                  five tests, so a 16-bit OUT had quietly stopped being routable to a \
                  device hook while every other port form still passed",
    },
    MutantsTarget {
        path: "remu64/src/engine/instructions/mmx.rs",
        slug: "mmx",
        because: "a whole instruction family that went from refused to computing in one \
                  task, on registers it shares with x87, so its routing is the risk: \
                  the sweep's two real survivors were in the classifier that sends an \
                  instruction here ahead of every dispatch, which the oracle cannot see \
                  because a wrong route still lands on a correct handler",
    },
];

/// The fixed part of the `cargo mutants` invocation, with the argument for
/// every flag that is not obvious.
///
/// Pure data for the same reason `GATE` and `COVERAGE` are: what the run
/// actually did is the thing the record is a record *of*, so it is asserted on
/// below rather than assembled inline where checking it costs an hour.
const MUTANTS: &[&str] = &[
    "mutants",
    // What may be copied into each parallel build directory, and the answer is
    // "whatever this repository tracks".
    //
    // This was `--copy-target=false` until 2026-09-07, which excludes the
    // workspace's own `target/` **and nothing else**. This repository keeps
    // agent git worktrees under `.claude/`, each with a full build directory of
    // its own, and those are not the workspace's `target/`: measured, a sweep
    // spent **380 s copying `.claude/worktrees/**/target/sweep/incremental/`**
    // before dying on a file that moved under it.
    //
    // `--gitignore=true` is the broader rule and **subsumes the old flag** —
    // `/target` is itself the first line of `.gitignore` — which is why
    // cargo-mutants refuses the two together. Stating the rule as "copy what is
    // tracked" also means the next ignored directory somebody adds is excluded
    // by construction, instead of needing a second list kept in step with the
    // first. The record depends on this, so it is written out rather than left
    // to a default.
    "--gitignore=true",
    // Only the mutated package's tests. Every file in the scope is `remu64`'s,
    // and `remu64`'s own suite — the differential oracle included — is what
    // covers them; rdex's and the TUI's would add minutes per mutant to prove
    // nothing about the mutation. This is cargo-mutants' default; it is written
    // out because the record depends on it.
    "--test-workspace=false",
    // A mutation can turn a bounded loop into an unbounded one. The unmutated
    // suite takes about four minutes, and up to four of these run at once, so
    // this is a ceiling well above the honest worst case rather than a target.
    // A mutant that hits it is reported as a timeout, which is its own outcome
    // and is *not* "caught".
    "--timeout",
    "900",
    // Four build directories, each a full unoptimised build of remu64 and its
    // ~120 test binaries.
    //
    // **Four is the top of the curve, not a compromise** — measured 2026-09-13,
    // not argued. One fixed 16-mutant shard of `arithmetic.rs`
    // (`--sharding round-robin --shard 3/14`) run at `-j 1`, `4` and `8`; every
    // run produced the same 16 verdicts and no timeout anywhere. Paired on the
    // 12 mutants that were warm in all three runs, the mean per-mutant
    // build+test cost and the throughput `j / D` it implies:
    //
    //     -j 1    179 s    1.00x
    //     -j 4    354 s    2.03x
    //     -j 8    788 s    1.82x
    //
    // Eight jobs are **10% slower than four**, because four inflate each mutant
    // 1.97x and eight inflate it 4.39x — worse than linear. Raising this number
    // does not trade correctness for speed; it loses both.
    //
    // The number was right and the reason given for it was not, so the reason
    // is replaced. It used to say more jobs would "contend for the same disk".
    // They do contend — at `-j 8` the `D:` queue goes from 2.1 to 5.1 while
    // write bandwidth stays at 38-40 MB/s, which is what a saturated device
    // looks like — but **the disk is not what caps the throughput**. Moving all
    // four build directories to this host's idle NVMe drops the disk queue to
    // 0.02 and lifts write bandwidth 42%, and buys **3.5%** of wall clock,
    // because the CPU immediately takes over at 97%.
    //
    // What actually caps it is that **one job is not one core**. `cargo test`
    // builds with `num_cpus` codegen jobs and runs each test binary with
    // `num_cpus` harness threads, so a single `-j 1` job already holds 63.6% of
    // this 8-core/16-thread host; four reach 88%. There is no room for eight.
    // That is a fact about the core count, so on a host with materially more
    // cores this is the number to re-measure rather than inherit — the recipe
    // is a 16-mutant shard at two values of `-j`, about an hour.
    //
    // Two secondary costs of raising it, both measured. Each build directory
    // settles at 4.6-5.5 GB, so `-j 8` holds 37-42 GB against `-j 4`'s ~22 GB,
    // and this host has ~63 GB free when a sweep starts. And the longest single
    // build phase went from 373 s at `-j 4` to **893 s** at `-j 8`, against the
    // 900 passed above — whose own `--help` text calls it the maximum for "all
    // cargo commands". It did not trip, so this cannot prove the flag gates a
    // build phase; 7 s of margin is not a margin either way.
    "-j",
    "4",
    // The workspace `Cargo.toml`'s `[profile.sweep]`, and the reason the
    // sweep is affordable at all: `dev` builds remu64 *and its 109 integration
    // test binaries* at `opt-level = 3`, which costs 300-412 s of rebuild per
    // mutant to save 105 s of suite runtime. A mutant builds once and runs the
    // suite once, so that trade runs the wrong way here: measured on a 16-core
    // Windows host, one changed line, `dev` is 307 s build + 113 s test = 420 s
    // and this profile is 41 s + 211 s = 252 s. The full table, and the two
    // levers that turned out *not* to help, are in the profile's own comment.
    //
    // It is part of what the record is a record of: a mutant scored under a
    // different profile was scored by a different build of the same suite. The
    // profile deliberately keeps `overflow-checks` and `debug-assertions` on
    // for exactly that reason.
    "--profile",
    "sweep",
];

/// The full `cargo` argument list for one file's run.
/// Why a run that generated no mutants must be refused rather than reported.
///
/// [`runs_that_never_happened`] cannot see this one, and the reason is worth
/// stating: it looks for per-mutant logs showing a mutant the compiler never ran
/// on, so an **empty** log directory is zero such mutants and reads as clean.
///
/// Measured 2026-09-07. A sweep of `memory.rs` died during its tree copy, left
/// an empty log directory, and this command printed
/// `generated=0 caught=0 missed=0 unviable=0 timeout=0` followed by a
/// paste-ready block. The record's parser would have accepted that block: its
/// counts sum to `generated`, and naming no survivor satisfies `missed=0`.
/// `memory.rs` would then have read as measured, with nothing behind it.
fn a_run_that_generated_nothing(path: &str, generated: usize, dir: &Path) -> Option<String> {
    if generated != 0 {
        return None;
    }
    Some(format!(
        "{path}: cargo mutants generated 0 mutants, so this run measured NOTHING. It is \
         not a clean result and there is no block to paste — the counts sum correctly \
         only because they are all zero. Look at the run's own output for why it ended \
         early; a failed tree copy and a full disk both look exactly like this. Output \
         directory: {}",
        dir.display()
    ))
}

/// `jobs` replaces [`MUTANTS`]' `-j 4` for one run. Four is the measured top
/// of the curve on the Windows gate host; a host with less memory per core
/// (the 29 GB Linux mini PC, where four jobs peak above 20 GB) runs fewer. The
/// value changes how long a sweep takes, not what it measures: every mutant
/// still builds and runs the same suite under the same profile and timeout.
fn mutants_args(path: &str, out_dir: &Path, jobs: Option<u32>) -> Vec<String> {
    let mut args: Vec<String> = MUTANTS.iter().map(|s| (*s).to_string()).collect();
    if let Some(jobs) = jobs
        && let Some(at) = args.iter().position(|a| a == "-j")
    {
        args[at + 1] = jobs.to_string();
    }
    args.push("--file".to_string());
    args.push(path.to_string());
    args.push("--output".to_string());
    args.push(out_dir.display().to_string());
    args
}

/// Where the record lives, from the workspace root.
///
/// Beside `isa_surface.expected`, following that file's precedent: a measured
/// fact is checked in next to the thing it measures.
const RECORD_PATH: &str = "remu64/tests/mutants.recorded";

/// [`RECORD_PATH`] resolved against the workspace root, one component at a
/// time so the result is spelled with the platform's separator throughout
/// rather than half one and half the other.
fn record_path() -> PathBuf {
    RECORD_PATH
        .split('/')
        .fold(workspace_root(), |path, part| path.join(part))
}

/// How one file's mutants came out.
///
/// The four outcomes are kept apart on purpose. **A compile error is not a
/// caught mutant**: `unviable` means the mutated tree did not build, which says
/// nothing at all about whether a test would have noticed the change. Folding
/// it into `caught` — which is what a single "killed" number does — inflates the
/// score with mutants no test ever ran against.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Counts {
    generated: usize,
    caught: usize,
    missed: usize,
    unviable: usize,
    timeout: usize,
}

impl Counts {
    /// `generated` must be the other four summed. Enforced when a record is
    /// parsed, so a record cannot quietly lose a category.
    fn adds_up(&self) -> bool {
        self.generated == self.caught + self.missed + self.unviable + self.timeout
    }

    fn render(&self) -> String {
        format!(
            "generated={} caught={} missed={} unviable={} timeout={}",
            self.generated, self.caught, self.missed, self.unviable, self.timeout
        )
    }
}

/// A survivor in the record: the mutant, and the argument for it being there.
#[derive(Clone, Debug, PartialEq, Eq)]
struct RecordedSurvivor {
    /// The line `cargo mutants` prints, verbatim: `file:line:col: mutation`.
    mutant: String,
    /// Either "this is a real gap, and here is the test that should exist" or
    /// "this mutation is unobservable, and here is why". The parser refuses a
    /// survivor without one, because an unexplained survivor in the record is
    /// this whole command's failure mode one level up.
    reason: String,
}

/// One measured file's block in the record.
#[derive(Clone, Debug, PartialEq, Eq)]
struct RecordedFile {
    path: String,
    measured: String,
    counts: Counts,
    survivors: Vec<RecordedSurvivor>,
}

/// A file in the scope that has deliberately *not* been measured, and why.
///
/// The point of carrying these is honesty about coverage: a record that names
/// what it has not covered can be trusted about what it has.
#[derive(Clone, Debug, PartialEq, Eq)]
struct NotMeasured {
    path: String,
    why: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Record {
    files: Vec<RecordedFile>,
    not_measured: Vec<NotMeasured>,
}

impl Record {
    fn file(&self, path: &str) -> Option<&RecordedFile> {
        self.files.iter().find(|f| f.path == path)
    }

    fn is_not_measured(&self, path: &str) -> bool {
        self.not_measured.iter().any(|n| n.path == path)
    }
}

/// Put a mutant line into the one spelling the record and the run both use.
///
/// `cargo mutants` prints the path with the platform's separator, so the same
/// mutant is `remu64\src\...` on Windows and `remu64/src/...` in the checked-in
/// record. Only the path is rewritten — the mutation text after the first
/// `": "` is left exactly as printed, because a backslash there would belong to
/// the mutated expression and not to a directory.
fn normalize_mutant(line: &str) -> String {
    let line = line.trim();
    match line.find(": ") {
        Some(cut) => format!("{}{}", line[..cut].replace('\\', "/"), &line[cut..]),
        None => line.replace('\\', "/"),
    }
}

/// Parse the checked-in record.
///
/// Strict by design. Every rejection below is a way the record could otherwise
/// come to say something it has not measured:
///
/// * a `survivor:` with no `reason:` — the unexplained survivor;
/// * `counts:` whose parts do not sum to `generated` — a lost category, which
///   is how `unviable` gets quietly counted as `caught`;
/// * a block naming fewer survivors than its own `missed:` count — a record
///   that claims a gate it does not hold;
/// * an unknown key — a typo that would otherwise be silently ignored, taking
///   whatever it was carrying with it.
fn parse_record(text: &str) -> Result<Record, String> {
    let mut record = Record::default();
    let mut block: Option<(RecordedFile, bool, bool)> = None;
    let mut pending: Option<String> = None;

    // A survivor is only recorded once its reason has been read; this closes
    // the one that is open, and refuses if there is nothing to close it with.
    fn close_pending(pending: &mut Option<String>, line_no: usize) -> Result<(), String> {
        match pending.take() {
            None => Ok(()),
            Some(mutant) => Err(format!(
                "line {line_no}: the survivor `{mutant}` has no `reason:` line. Every \
                 recorded survivor must say either why it is a real gap and what test \
                 should exist, or why the mutation is unobservable."
            )),
        }
    }

    fn close_block(
        record: &mut Record,
        block: &mut Option<(RecordedFile, bool, bool)>,
    ) -> Result<(), String> {
        let Some((file, has_measured, has_counts)) = block.take() else {
            return Ok(());
        };
        if !has_measured {
            return Err(format!("`file: {}` has no `measured:` line", file.path));
        }
        if !has_counts {
            return Err(format!("`file: {}` has no `counts:` line", file.path));
        }
        if file.survivors.len() != file.counts.missed {
            return Err(format!(
                "`file: {}` records missed={} but names {} survivor(s). The identities \
                 are what makes this a gate; a count without them is a diary.",
                file.path,
                file.counts.missed,
                file.survivors.len()
            ));
        }
        record.files.push(file);
        Ok(())
    }

    for (index, raw) in text.lines().enumerate() {
        let line_no = index + 1;
        let line = raw.trim_end_matches('\r').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = match line.split_once(':') {
            Some((key, value)) => (key.trim(), value.trim()),
            None => return Err(format!("line {line_no}: no `key: value` on `{line}`")),
        };
        match key {
            "file" => {
                close_pending(&mut pending, line_no)?;
                close_block(&mut record, &mut block)?;
                if record.files.iter().any(|f| f.path == value) {
                    return Err(format!("line {line_no}: `{value}` is recorded twice"));
                }
                block = Some((
                    RecordedFile {
                        path: value.to_string(),
                        measured: String::new(),
                        counts: Counts::default(),
                        survivors: Vec::new(),
                    },
                    false,
                    false,
                ));
            }
            "measured" => {
                let Some((file, has_measured, _)) = block.as_mut() else {
                    return Err(format!("line {line_no}: `measured:` before any `file:`"));
                };
                if *has_measured {
                    return Err(format!(
                        "line {line_no}: a second `measured:` for `{}`",
                        file.path
                    ));
                }
                if value.is_empty() {
                    return Err(format!("line {line_no}: `measured:` is empty"));
                }
                file.measured = value.to_string();
                *has_measured = true;
            }
            "counts" => {
                let Some((file, _, has_counts)) = block.as_mut() else {
                    return Err(format!("line {line_no}: `counts:` before any `file:`"));
                };
                if *has_counts {
                    return Err(format!(
                        "line {line_no}: a second `counts:` for `{}`",
                        file.path
                    ));
                }
                file.counts =
                    parse_counts(value).map_err(|why| format!("line {line_no}: {why}"))?;
                *has_counts = true;
            }
            "survivor" => {
                close_pending(&mut pending, line_no)?;
                let Some((file, _, _)) = block.as_mut() else {
                    return Err(format!("line {line_no}: `survivor:` before any `file:`"));
                };
                let mutant = normalize_mutant(value);
                if mutant.is_empty() {
                    return Err(format!("line {line_no}: `survivor:` is empty"));
                }
                if file.survivors.iter().any(|s| s.mutant == mutant) {
                    return Err(format!("line {line_no}: `{mutant}` is recorded twice"));
                }
                pending = Some(mutant);
            }
            "reason" => {
                let Some(mutant) = pending.take() else {
                    return Err(format!(
                        "line {line_no}: `reason:` with no `survivor:` above it"
                    ));
                };
                if value.is_empty() {
                    return Err(format!("line {line_no}: `reason:` for `{mutant}` is empty"));
                }
                let (file, _, _) = block
                    .as_mut()
                    .expect("a pending survivor implies an open block");
                file.survivors.push(RecordedSurvivor {
                    mutant,
                    reason: value.to_string(),
                });
            }
            "not-measured" => {
                close_pending(&mut pending, line_no)?;
                close_block(&mut record, &mut block)?;
                let Some((path, why)) = value.split_once("--") else {
                    return Err(format!(
                        "line {line_no}: `not-measured:` needs `<path> -- <why it was not \
                         measured>`; a file left out without a reason is exactly the \
                         silence this record exists to break"
                    ));
                };
                let (path, why) = (path.trim(), why.trim());
                if path.is_empty() || why.is_empty() {
                    return Err(format!(
                        "line {line_no}: `not-measured:` needs both a path and a reason"
                    ));
                }
                record.not_measured.push(NotMeasured {
                    path: path.to_string(),
                    why: why.to_string(),
                });
            }
            other => {
                return Err(format!(
                    "line {line_no}: unknown key `{other}`. Known keys: file, measured, \
                     counts, survivor, reason, not-measured."
                ));
            }
        }
    }

    close_pending(&mut pending, text.lines().count())?;
    close_block(&mut record, &mut block)?;
    Ok(record)
}

/// `generated=28 caught=27 missed=1 unviable=0 timeout=0`, in any order, all
/// five required, and they must add up.
fn parse_counts(value: &str) -> Result<Counts, String> {
    let mut counts = Counts::default();
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for field in value.split_whitespace() {
        let Some((name, number)) = field.split_once('=') else {
            return Err(format!("`{field}` is not `name=number`"));
        };
        let number: usize = number
            .parse()
            .map_err(|_| format!("`{number}` in `{field}` is not a number"))?;
        if !seen.insert(name) {
            return Err(format!("`{name}` given twice"));
        }
        match name {
            "generated" => counts.generated = number,
            "caught" => counts.caught = number,
            "missed" => counts.missed = number,
            "unviable" => counts.unviable = number,
            "timeout" => counts.timeout = number,
            other => return Err(format!("unknown count `{other}`")),
        }
    }
    for required in ["generated", "caught", "missed", "unviable", "timeout"] {
        if !seen.contains(required) {
            return Err(format!("`counts:` is missing `{required}`"));
        }
    }
    if !counts.adds_up() {
        return Err(format!(
            "generated={} but caught+missed+unviable+timeout={}. An unviable mutant did \
             not build, so no test ran against it; it is not caught, and it must not \
             vanish either.",
            counts.generated,
            counts.caught + counts.missed + counts.unviable + counts.timeout
        ));
    }
    Ok(counts)
}

/// What `--recheck` should do with one addressed file, decided from its path,
/// the parsed record and the flag alone — no filesystem, no subprocess — so
/// the decision can be unit-tested directly rather than only through the
/// multi-hour command it gates.
///
/// The bug this exists to prevent: `--recheck` skips *running* `cargo mutants`
/// and goes straight to reading an outcome directory. For a file the record
/// records `not-measured:`, that directory was never populated, so the read is
/// a `could not read ... (os error 3)` reported as a record mismatch against a
/// record that is entirely correct. The friendlier "this file is recorded
/// not-measured" message lives *after* that read, so it never gets reached.
/// Deciding before the read, from data the parsed record already carries, is
/// what makes the skip reachable.
///
/// **The subject of that sentence changed on 2026-09-13, and the old one was
/// the defect.** It used to read "with no file argument, `selected` defaults to
/// the whole [`MUTANTS_SCOPE`], which includes files recorded `not-measured:`
/// on purpose" — but a scope entry *cannot* be recorded `not-measured:`:
/// `every_file_in_the_scope_is_actually_measured` fails if one ever is, and a
/// file joins the scope with its sweep rather than before it. So the condition
/// this arm tests was false for every input the command could construct, its
/// test iterated the scope and never entered its own loop body, and the two
/// checks guaranteed each other's silence — this project's fourth rule, in its
/// own toolchain. The arm is reachable now because [`address`] resolves a name
/// against the record's `not-measured:` queue as well as against the scope, so
/// `cargo xtask mutants --recheck engine.rs` is a question somebody can ask and
/// this is the answer to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecheckDecision {
    /// Run the normal path: launch `cargo mutants` (unless `--recheck`), then
    /// read and compare its outcome directory.
    Proceed,
    /// `--recheck` was asked for a file the record says was never measured.
    /// There is no outcome directory to compare in good faith — the record
    /// already says so — so this is a skip, not a mismatch.
    SkipNotMeasured,
}

/// The pure decision behind the fix above: given one file's path, the parsed
/// record, and whether `--recheck` was asked, what should happen to it.
///
/// It takes the path rather than a [`MutantsTarget`] because the files this
/// arm is *for* are the ones with no `MutantsTarget` — the 32 the record holds
/// in its `not-measured:` queue.
///
/// Only `--recheck` triggers the skip. A full run (no `--recheck`) naming a
/// `not-measured:` file by slug is the deliberate way to *start* measuring
/// it, and must still run the campaign.
fn recheck_decision(path: &str, record: &Record, recheck: bool) -> RecheckDecision {
    if recheck && record.is_not_measured(path) {
        RecheckDecision::SkipNotMeasured
    } else {
        RecheckDecision::Proceed
    }
}

/// One file this command can address on the command line.
///
/// Two kinds, and what separates them is which document argues for the file: a
/// scope entry carries the `because:` whoever added it to [`MUTANTS_SCOPE`]
/// wrote, and a queued file carries the `not-measured:` reason the record
/// already holds. Both are arguments; only one of them has been acted on.
///
/// Before 2026-09-13 only the first kind existed, and `cargo xtask mutants`
/// answered every other name with "is not in the mutation scope" plus a list of
/// the files in it. That was right while the record described only those. It
/// stopped being right when task 110 made the record tree-relative: the record
/// now has an argued, ordered opinion about all 39 files in `remu64/src`, and a
/// command that can only speak about the swept handful cannot deliver it. Asking
/// `--recheck engine.rs` and being told the file does not exist — when the
/// record has a paragraph about why it has not been swept and what it would
/// cost — is the record's own knowledge held behind the command's vocabulary.
enum Addressed {
    /// A file in [`MUTANTS_SCOPE`]: swept, argued for, and re-runnable.
    InScope(&'static MutantsTarget),
    /// A file the record accounts for with a `not-measured:` line. It has no
    /// `MutantsTarget` — by construction, because
    /// `every_file_in_the_scope_is_actually_measured` requires a scope entry to
    /// be a measured block, so a file joins the scope *with* its sweep.
    Queued {
        path: String,
        slug: String,
        why: String,
    },
}

impl Addressed {
    fn path(&self) -> &str {
        match self {
            Addressed::InScope(target) => target.path,
            Addressed::Queued { path, .. } => path,
        }
    }

    fn slug(&self) -> &str {
        match self {
            Addressed::InScope(target) => target.slug,
            Addressed::Queued { slug, .. } => slug,
        }
    }

    /// The line printed under the file's name: the argument for running it, or
    /// the argument the record already records for not having run it.
    fn header(&self) -> String {
        match self {
            Addressed::InScope(target) => format!("in scope because: {}", target.because),
            Addressed::Queued { why, .. } => format!("not yet measured -- {why}"),
        }
    }
}

/// The name a queued file answers to: its file stem.
///
/// `remu64/src/engine/instructions/control_flow.rs` is `control_flow`, which is
/// the same shape as every hand-written slug in [`MUTANTS_SCOPE`] and is what a
/// user types without being told. `addressable_names_are_unambiguous` checks
/// that no two files in the tree, and no file and scope slug, collide on it.
fn queued_slug(path: &str) -> &str {
    path.rsplit('/')
        .next()
        .unwrap_or(path)
        .strip_suffix(".rs")
        .unwrap_or(path)
}

/// Does this command-line name mean this file?
///
/// Three spellings, because all three are things a person types and none of
/// them is ambiguous: the slug (`control_flow`), the workspace-relative path
/// (`remu64/src/engine/instructions/control_flow.rs`), and the bare file name
/// (`control_flow.rs`), which is how the record's prose and mutation reports
/// refer to these files.
/// `addressable_names_are_unambiguous` is what keeps the short two from
/// colliding.
fn names_file(name: &str, path: &str, slug: &str) -> bool {
    name == slug || name == path || path.rsplit('/').next() == Some(name)
}

/// Resolve one command-line name against the scope first and the record's
/// queue second.
///
/// Both kinds accept all three spellings — the scope has always taken a slug or
/// a path, and the queue should not be stricter than the scope.
fn address(name: &str, record: &Record) -> Option<Addressed> {
    if let Some(target) = MUTANTS_SCOPE
        .iter()
        .find(|t| names_file(name, t.path, t.slug))
    {
        return Some(Addressed::InScope(target));
    }
    record
        .not_measured
        .iter()
        .find(|n| names_file(name, &n.path, queued_slug(&n.path)))
        .map(|n| Addressed::Queued {
            path: n.path.clone(),
            slug: queued_slug(&n.path).to_string(),
            why: n.why.clone(),
        })
}

/// What a run says about the record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Verdict {
    /// Survivors the run produced that the record does not name. **This is the
    /// failure**: something in this tree can now be changed without a test
    /// noticing, and nobody has argued for it.
    unrecorded: Vec<String>,
    /// Survivors the record names that the run did not produce. Deliberately
    /// **not** a failure: it means a gap got closed, and failing the run for
    /// that would punish the fix. It is reported so the stale line gets deleted.
    fixed: Vec<String>,
}

impl Verdict {
    fn passes(&self) -> bool {
        self.unrecorded.is_empty()
    }
}

fn compare(recorded: &[RecordedSurvivor], produced: &[String]) -> Verdict {
    let recorded_set: BTreeSet<&str> = recorded.iter().map(|s| s.mutant.as_str()).collect();
    let produced_set: BTreeSet<&str> = produced.iter().map(String::as_str).collect();
    Verdict {
        unrecorded: produced_set
            .difference(&recorded_set)
            .map(|s| (*s).to_string())
            .collect(),
        fixed: recorded_set
            .difference(&produced_set)
            .map(|s| (*s).to_string())
            .collect(),
    }
}

/// Read one of `cargo mutants`' outcome files into normalised mutant lines.
///
/// A missing file is an error rather than an empty list: "no survivors" and
/// "the run never got far enough to say" must not look the same.
fn read_outcome(dir: &Path, name: &str) -> Result<Vec<String>, String> {
    let path = dir.join(name);
    let text = std::fs::read_to_string(&path).map_err(|err| {
        format!(
            "could not read {}: {err}\nThe run did not produce an outcome file, so there \
             is nothing to compare. Re-run without --recheck.",
            path.display()
        )
    })?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(normalize_mutant)
        .collect())
}

/// The `mutants.out` directory `cargo mutants` writes under `--output`.
fn outcome_dir(out_dir: &Path) -> PathBuf {
    out_dir.join("mutants.out")
}

fn read_counts(dir: &Path) -> Result<(Counts, Vec<String>), String> {
    let caught = read_outcome(dir, "caught.txt")?;
    let missed = read_outcome(dir, "missed.txt")?;
    let unviable = read_outcome(dir, "unviable.txt")?;
    let timeout = read_outcome(dir, "timeout.txt")?;
    let counts = Counts {
        generated: caught.len() + missed.len() + unviable.len() + timeout.len(),
        caught: caught.len(),
        missed: missed.len(),
        unviable: unviable.len(),
        timeout: timeout.len(),
    };
    Ok((counts, missed))
}

// ---------------------------------------------------------------------------
// "Did this run actually happen?" — the check that `unviable` is a measurement
// ---------------------------------------------------------------------------
//
// [`Counts`] above argues at length that an `unviable` mutant must not be
// folded into `caught`, because a mutant that did not compile is one no test
// ever ran against. That argument has a hole, and a run on 2026-09-06 fell
// straight through it.
//
// The host's system drive filled to 635 MB free. Windows could then no longer
// start a process, so **192 consecutive mutants failed with
// `STATUS_DLL_INIT_FAILED` (-1073741502) before `rustc` was reached**.
// cargo-mutants correctly reported "the build did not succeed", which it scores
// as `unviable` — the only category it has for that. The outcome files then
// said `caught=3 missed=0 unviable=193`, which *adds up*, contains no survivor
// the record does not name, and would have made `cargo xtask mutants` print
// `ok: every survivor is one the record names and argues for`.
//
// A green verdict over 192 mutants that were never compiled is precisely this
// project's fourth rule — a test that cannot fail — reappearing inside the
// machine built to enforce it. So the distinction `Counts` draws needs one more
// notch:
//
//   * `caught`   — it compiled, a test ran, the test failed. Measured.
//   * `missed`   — it compiled, every test ran, all passed. Measured.
//   * `unviable` — it was compiled and **rejected**. Measured, differently.
//   * *nothing at all* — the compiler never ran. **Not a measurement**, and
//     not a category cargo-mutants has, so this is where it has to be caught.
//
// The evidence is in the per-mutant logs, which cargo-mutants ends with
// `*** result: {Exit:?}` for each phase. Its `Exit` enum is `Success`,
// `Failure(i32)`, `Timeout`, `Signalled(i32)` and `Other`, so the rule below
// reads off it directly rather than pattern-matching on prose.

/// cargo's exit status when it ran to completion and something *underneath* it
/// failed — a compile error, or a failing test.
///
/// This is the one failing code that means the measurement happened. Every
/// other one means cargo, or the toolchain under it, never got far enough to
/// judge anything.
const CARGO_RAN_AND_JUDGED: &str = "101";

/// Whether one `*** result:` value means the tool it names **never ran**.
///
/// `Timeout` is deliberately *not* a never-ran: it is cargo-mutants' own
/// outcome for a mutant that built and then hung, which is a real measurement
/// and is counted in its own column. `Signalled(..)` and `Other` are, because
/// neither is a verdict about the mutant.
fn phase_never_ran(status: &str) -> bool {
    match status.trim() {
        "Success" | "Timeout" => false,
        other => match other
            .strip_prefix("Failure(")
            .and_then(|rest| rest.strip_suffix(')'))
        {
            Some(code) => code.trim() != CARGO_RAN_AND_JUDGED,
            // `Signalled(9)`, `Other`, and anything a future cargo-mutants
            // adds. Unknown is treated as never-ran on purpose: the safe
            // default for a gate is to refuse and be told, not to pass.
            None => true,
        },
    }
}

/// The first phase in one mutant's log whose tool never ran, if any.
fn log_never_ran(log: &str) -> Option<&str> {
    log.lines()
        .filter_map(|line| line.trim().strip_prefix("*** result: "))
        .find(|status| phase_never_ran(status))
}

/// Every log in a finished run whose cargo never ran, as `(log file, status)`.
///
/// Reads the whole `log/` directory rather than only the logs of mutants scored
/// `unviable`, because the mutant-to-filename mapping is cargo-mutants' own
/// business and guessing it is how a check like this quietly stops matching. A
/// launch failure anywhere in the run is worth refusing over regardless of
/// which column it landed in — including in `baseline.log`.
fn runs_that_never_happened(log_dir: &Path) -> Result<Vec<(String, String)>, String> {
    let entries = std::fs::read_dir(log_dir).map_err(|err| {
        format!(
            "could not read {}: {err}\nWithout the per-mutant logs there is no way to \
             tell a mutant that was compiled and rejected from one the compiler never \
             ran on, so the run cannot be adjudicated.",
            log_dir.display()
        )
    })?;
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| format!("reading {}: {err}", log_dir.display()))?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("log") {
            continue;
        }
        let text = std::fs::read_to_string(&path)
            .map_err(|err| format!("could not read {}: {err}", path.display()))?;
        if let Some(status) = log_never_ran(&text) {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.display().to_string());
            found.push((name, status.to_string()));
        }
    }
    found.sort();
    Ok(found)
}

/// The message for a run that did not happen. Separate from the IO above so the
/// wording — which is the whole point of the check — is testable.
fn never_ran_failure(path: &str, never: &[(String, String)]) -> String {
    let mut detail = format!(
        "{path}: {} of this run's phases never ran at all.\n\n",
        never.len()
    );
    for (name, status) in never.iter().take(5) {
        detail.push_str(&format!("  {name}: *** result: {status}\n"));
    }
    if never.len() > 5 {
        detail.push_str(&format!("  ... and {} more\n", never.len() - 5));
    }
    detail.push_str(
        "\nThese are not `unviable` mutants. An unviable mutant was compiled and \
         rejected; these were never compiled, because cargo — or the toolchain under \
         it — could not be started. cargo-mutants has no column for that, so it scores \
         them `unviable`, the counts add up, no survivor appears, and this command \
         would otherwise print `ok` over mutants nothing was ever run against. That is \
         a test that cannot fail, which is the one defect this whole record exists to \
         find.\n\nThe run is void. Fix the host — on Windows, exit -1073741502 is \
         STATUS_DLL_INIT_FAILED, which a full system drive produces because the \
         pagefile cannot grow — and measure it again. Do not record it.",
    );
    detail
}

/// A block a human can paste into the record, for a file that has none yet.
fn suggest_block(path: &str, counts: &Counts, missed: &[String]) -> String {
    let mut out = format!(
        "file: {path}\nmeasured: <date> commit <sha>\ncounts: {}\n",
        counts.render()
    );
    for mutant in missed {
        out.push_str(&format!(
            "survivor: {mutant}\nreason: <a real gap and the test that should exist, or \
             why this mutation is unobservable>\n"
        ));
    }
    out
}

/// `cargo xtask mutants [--recheck] [slug...]`.
pub(crate) fn run_mutants(args: &[String]) -> ExitCode {
    let mut recheck = false;
    let mut jobs: Option<u32> = None;
    let mut wanted: Vec<&str> = Vec::new();
    let mut args_iter = args.iter();
    while let Some(arg) = args_iter.next() {
        match arg.as_str() {
            "--recheck" => recheck = true,
            "--jobs" => match args_iter.next().and_then(|n| n.parse::<u32>().ok()) {
                Some(n) if n > 0 => jobs = Some(n),
                _ => {
                    eprintln!("xtask: `--jobs` takes a positive number");
                    usage();
                    return ExitCode::from(2);
                }
            },
            other if other.starts_with('-') => {
                eprintln!("xtask: `mutants` does not take `{other}`");
                usage();
                return ExitCode::from(2);
            }
            other => wanted.push(other),
        }
    }

    let root = workspace_root();
    let record_path = record_path();
    let text = match std::fs::read_to_string(&record_path) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("xtask: could not read {}: {err}", record_path.display());
            return ExitCode::from(1);
        }
    };
    let record = match parse_record(&text) {
        Ok(record) => record,
        Err(why) => {
            return fail_with(
                "MUTATION RECORD MALFORMED",
                &format!("{} is malformed:\n  {why}", record_path.display()),
                1,
            );
        }
    };

    // Selection happens after the record is parsed, and that ordering is the
    // whole of this command's new vocabulary: a name is resolved against the
    // scope *and* against the record's `not-measured:` queue, so the files
    // the record argues about are things the command can be asked about.
    //
    // With no argument the selection is still the scope alone, deliberately.
    // The queue is thousands of mutants and over a hundred hours; a bare `cargo xtask
    // mutants` must not be able to start it by accident.
    let selected: Vec<Addressed> = if wanted.is_empty() {
        MUTANTS_SCOPE.iter().map(Addressed::InScope).collect()
    } else {
        let mut selected = Vec::new();
        for name in &wanted {
            match address(name, &record) {
                Some(target) => selected.push(target),
                None => {
                    eprintln!(
                        "xtask: `{name}` is neither in the mutation scope nor accounted for \
                         in {}. The scope holds:",
                        record_path.display()
                    );
                    for target in MUTANTS_SCOPE {
                        eprintln!("  {:<14} {}", target.slug, target.path);
                    }
                    eprintln!("and the record's not-measured queue holds, in its own order:");
                    for entry in &record.not_measured {
                        eprintln!("  {:<20} {}", queued_slug(&entry.path), entry.path);
                    }
                    return ExitCode::from(2);
                }
            }
        }
        selected
    };

    let cargo = cargo_bin();
    let mut failures: Vec<String> = Vec::new();
    // What the summary line is allowed to claim. A `--recheck` of a queued file
    // skips, and a run in which *everything* skipped compared nothing -- so it
    // must not print the same "every survivor is accounted for" line a real
    // comparison prints. A pass line that appears whether or not anything was
    // measured is this project's fourth rule in the reporting layer.
    let mut compared = 0usize;
    let mut skipped = 0usize;

    for target in &selected {
        let out_dir = root.join("target").join("mutants").join(target.slug());
        eprintln!("\n== {} ==", target.path());
        eprintln!("{}", target.header());

        if recheck_decision(target.path(), &record, recheck) == RecheckDecision::SkipNotMeasured {
            eprintln!(
                "skip: --recheck was asked and the record has no run to compare. The record \
                 says this file was never measured, and why."
            );
            skipped += 1;
            continue;
        }

        if !recheck {
            // cargo-mutants requires the parent of --output to exist.
            if let Err(err) = std::fs::create_dir_all(&out_dir) {
                eprintln!("xtask: could not create {}: {err}", out_dir.display());
                return ExitCode::from(1);
            }
            // Its build directories are this workspace's build artifacts, and
            // there are four of them at several gigabytes each. Keeping them
            // beside `target/` rather than on the system drive is what stops a
            // multi-hour sweep from dying on a full C:.
            let scratch = root.join("target").join("mutants").join("scratch");
            if let Err(err) = std::fs::create_dir_all(&scratch) {
                eprintln!("xtask: could not create {}: {err}", scratch.display());
                return ExitCode::from(1);
            }

            let args = mutants_args(target.path(), &out_dir, jobs);
            eprintln!("$ cargo {}", args.join(" "));
            let started = Instant::now();
            let mut command = Command::new(&cargo);
            command.args(&args);
            for (key, value) in ORACLE_STRICT_ENV {
                command.env(key, value);
            }
            for key in ["TMP", "TEMP", "TMPDIR"] {
                command.env(key, &scratch);
            }
            // And the one environment variable that silently voids the whole
            // run, removed rather than trusted.
            //
            // cargo-mutants copies the source tree into N build directories and
            // runs one mutant in each. That only means anything if each build
            // directory builds into its own `target/`. `CARGO_TARGET_DIR` (and
            // `CARGO_BUILD_TARGET_DIR`) is inherited by every one of those
            // cargos, and points all N at the *same* directory — and cargo's
            // artifact hashes do not include the source path, so all N write
            // the same `differential-<hash>.exe`. The four jobs then serialise
            // on "Blocking waiting for file lock on build directory", and,
            // worse, `cargo test --no-run` for one mutant and `cargo test` for
            // it are two separate commands: another mutant's build lands
            // between them and the test phase runs *that* mutant's binaries.
            //
            // Every phase starts, every phase exits 0, nothing is `unviable`,
            // and the verdicts are of a suite built from a source nobody
            // scored. On 2026-09-06 that produced a full 197-mutant run of
            // data_transfer.rs reporting caught=193 missed=4 unviable=0 whose
            // four survivors were re-injected by hand afterwards and were all
            // caught by `stack32::pusha_and_popa` in seconds. `runs_that_never_
            // happened` cannot see this one: those runs really happened.
            for key in ["CARGO_TARGET_DIR", "CARGO_BUILD_TARGET_DIR"] {
                if let Ok(value) = std::env::var(key) {
                    eprintln!(
                        "xtask: {key} is set to {value} and has been removed from this run's \
                         environment. All of cargo-mutants' build directories would otherwise \
                         share one target directory, and a shared target directory makes the \
                         run's verdicts meaningless without making it fail."
                    );
                }
                command.env_remove(key);
            }
            // The exit code is deliberately not treated as the verdict:
            // cargo-mutants exits non-zero merely because mutants survived,
            // which is the normal case here and is what the record adjudicates.
            match command.status() {
                Ok(status) => eprintln!(
                    "-- cargo mutants exited {} in {:.1}s --",
                    status.code().unwrap_or(-1),
                    started.elapsed().as_secs_f64()
                ),
                Err(err) => {
                    eprintln!("xtask: could not launch `{cargo}`: {err}");
                    return ExitCode::from(1);
                }
            }
        }

        let dir = outcome_dir(&out_dir);

        // Before any count is believed: did this run happen? A host that cannot
        // start a process scores every mutant `unviable`, which adds up and
        // names no survivor. See `runs_that_never_happened`.
        match runs_that_never_happened(&dir.join("log")) {
            Ok(never) if !never.is_empty() => {
                failures.push(never_ran_failure(target.path(), &never));
                continue;
            }
            Ok(_) => {}
            Err(why) => {
                failures.push(format!("{}: {why}", target.path()));
                continue;
            }
        }

        let (counts, missed) = match read_counts(&dir) {
            Ok(pair) => pair,
            Err(why) => {
                failures.push(format!("{}: {why}", target.path()));
                continue;
            }
        };
        eprintln!("run:      {}", counts.render());

        // A run that generated nothing measured nothing, and must not be
        // offered as a block anybody could paste.
        //
        // `runs_that_never_happened` cannot see this one, and the reason is
        // worth stating: it looks for per-mutant logs showing a mutant the
        // compiler never ran on, so an **empty** log directory is zero such
        // mutants and reads as clean. Measured 2026-09-07 — a sweep died during
        // its tree copy, left an empty log directory, and this command printed
        // `generated=0 caught=0 missed=0 unviable=0 timeout=0` followed by a
        // paste-ready block. The record's parser would have accepted it: the
        // counts sum to `generated`, and a block naming no survivor satisfies
        // `missed=0`. `memory.rs` would then have been "measured".
        if let Some(why) = a_run_that_generated_nothing(target.path(), counts.generated, &dir) {
            failures.push(why);
            continue;
        }

        let Some(recorded) = record.file(target.path()) else {
            let extra = if record.is_not_measured(target.path()) {
                format!(
                    "\n{} is currently listed under `not-measured:`. This run measured \
                     it, so remove that line and paste the block below in its place.",
                    target.path()
                )
            } else {
                String::new()
            };
            failures.push(format!(
                "{} has no block in {}.{extra}\n\nPaste and fill in:\n\n{}",
                target.path(),
                record_path.display(),
                suggest_block(target.path(), &counts, &missed)
            ));
            continue;
        };
        eprintln!(
            "recorded: {}  ({})",
            recorded.counts.render(),
            recorded.measured
        );
        if recorded.counts != counts {
            eprintln!(
                "note: the recorded counts are stale — refresh them and the `measured:` \
                 line. Only the survivor identities decide the verdict."
            );
        }

        let verdict = compare(&recorded.survivors, &missed);
        for mutant in &verdict.fixed {
            eprintln!(
                "note: recorded survivor no longer survives — delete its two lines from \
                 the record:\n        {mutant}"
            );
        }
        if verdict.passes() {
            compared += 1;
            eprintln!("ok: every survivor is one the record names and argues for");
        } else {
            let mut detail = format!(
                "{} produced {} survivor(s) the record does not name:\n",
                target.path(),
                verdict.unrecorded.len()
            );
            for mutant in &verdict.unrecorded {
                detail.push_str(&format!("  {mutant}\n"));
            }
            detail.push_str(
                "\nEach of these is source that can be changed with the whole suite still green. Either write the test that notices it, or add it to remu64/tests/mutants.recorded with the argument for why the mutation is unobservable. Adding it with no argument is the thing this record exists to prevent.",
            );
            failures.push(detail);
        }
    }

    if failures.is_empty() {
        match (compared, skipped) {
            (0, 0) => eprintln!("\nmutants: nothing was selected, so nothing was compared"),
            (0, n) => eprintln!(
                "\nmutants: nothing was compared -- all {n} file(s) selected are recorded \
                 `not-measured:` and --recheck has no run of them to read"
            ),
            (c, 0) => {
                eprintln!("\nmutants: every survivor is accounted for, over {c} measured file(s)")
            }
            (c, n) => eprintln!(
                "\nmutants: every survivor is accounted for, over {c} measured file(s); \
                 {n} not-measured file(s) skipped"
            ),
        }
        return ExitCode::SUCCESS;
    }
    fail_with("MUTATION RECORD MISMATCH", &failures.join("\n\n"), 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::steps::GATE;
    use crate::gate::tree::workspace_relative;

    // -----------------------------------------------------------------
    // `mutants`
    // -----------------------------------------------------------------

    /// The checked-in record, as the tests see it. Read at compile time so a
    /// malformed record fails `cargo test` and not only the hour-long command.
    const RECORD: &str = include_str!("../../remu64/tests/mutants.recorded");

    fn scope(slug: &str) -> &'static MutantsTarget {
        MUTANTS_SCOPE
            .iter()
            .find(|t| t.slug == slug)
            .expect("slug must be in the scope")
    }

    /// The same reason `coverage_is_not_a_gate_step` exists, an order of
    /// magnitude more so: a full run is tens of minutes to hours. A push gate
    /// nobody can afford to wait for is a push gate that gets bypassed.
    #[test]
    fn mutants_is_not_a_gate_step() {
        assert!(
            !GATE.iter().any(|step| step.name == "mutants"),
            "mutation testing is a periodic step, not a cost every push pays for"
        );
    }

    // -----------------------------------------------------------------
    // "Did this run actually happen?"
    //
    // The regression these pin is a real void run: the host's system drive
    // filled, Windows stopped being able to start a process, and 192 mutants
    // were scored `unviable` having never reached `rustc`. The counts added
    // up and no survivor appeared, so the command said `ok`.
    // -----------------------------------------------------------------

    /// The exact status the void run wrote 192 times, and the ones that must
    /// keep passing beside it.
    #[test]
    fn a_phase_that_could_not_start_is_not_a_measurement() {
        // STATUS_DLL_INIT_FAILED: the process could not be created at all.
        assert!(phase_never_ran("Failure(-1073741502)"));
        // cargo ran and judged: a compile error, or a failing test.
        assert!(!phase_never_ran("Failure(101)"));
        assert!(!phase_never_ran("Success"));
        // A mutant that built and then hung is a real outcome with its own
        // column, not a run that never happened.
        assert!(!phase_never_ran("Timeout"));
        // Anything else, including whatever a future cargo-mutants adds:
        // refuse and be told, rather than pass.
        assert!(phase_never_ran("Failure(1)"));
        assert!(phase_never_ran("Signalled(9)"));
        assert!(phase_never_ran("Other"));
        assert!(phase_never_ran("SomethingNew(3)"));
    }

    /// A log carries one `*** result:` per phase, so the check has to look at
    /// all of them: a build that never started is followed by no test at all.
    #[test]
    fn a_log_is_read_phase_by_phase() {
        let healthy = "*** cargo test --no-run\n*** result: Success\n\
                       *** cargo test\n*** result: Failure(101)\n";
        assert_eq!(log_never_ran(healthy), None);

        let void = "*** remu64/src/x.rs:1:1: replace foo with 0\n\
                    *** cargo test --no-run\n*** result: Failure(-1073741502)\n";
        assert_eq!(log_never_ran(void), Some("Failure(-1073741502)"));

        // Nothing to say about a log with no result line yet — the run is
        // still going, and `read_counts` is what reports an unfinished run.
        assert_eq!(log_never_ran("*** cargo test --no-run\n"), None);
    }

    /// The message has to say the run is void and must not be recorded,
    /// because the failure mode is that somebody records it.
    #[test]
    fn the_never_ran_message_refuses_the_run_rather_than_reporting_a_count() {
        let never = vec![(
            "data_transfer.rs_line_996_col_17.log".to_string(),
            "Failure(-1073741502)".to_string(),
        )];
        let message = never_ran_failure("remu64/src/engine/instructions/data_transfer.rs", &never);
        assert!(message.contains("never ran"), "{message}");
        assert!(message.contains("not `unviable`"), "{message}");
        assert!(message.contains("Do not record it"), "{message}");
        assert!(
            message.contains("data_transfer.rs_line_996_col_17.log"),
            "{message}"
        );
    }

    /// A run that generated nothing is the one void shape `runs_that_never_
    /// happened` is blind to, because it looks for logs and there are none.
    #[test]
    fn a_run_that_generated_no_mutants_is_refused_rather_than_reported() {
        let dir = Path::new("target/mutants/memory");
        let refused = a_run_that_generated_nothing("remu64/src/memory.rs", 0, dir)
            .expect("a run that generated nothing must be refused");
        assert!(refused.contains("measured NOTHING"), "{refused}");
        assert!(
            refused.contains("no block to paste"),
            "the message must refuse the paste, because pasting it is the failure: {refused}"
        );
        // And a real run must pass straight through, or every sweep is refused.
        assert_eq!(
            a_run_that_generated_nothing("remu64/src/memory.rs", 390, dir),
            None
        );
        assert_eq!(a_run_that_generated_nothing("x", 1, dir), None);
    }

    #[test]
    fn jobs_replaces_only_the_parallelism() {
        let out = Path::new("target/mutants/evex");
        let default = mutants_args(scope("evex").path, out, None);
        let three = mutants_args(scope("evex").path, out, Some(3));
        let at = default.iter().position(|a| a == "-j").unwrap();
        assert_eq!(default[at + 1], "4");
        assert_eq!(three[at + 1], "3");
        let differing: Vec<usize> = (0..default.len())
            .filter(|&i| default[i] != three[i])
            .collect();
        assert_eq!(differing, vec![at + 1], "{three:?}");
    }

    #[test]
    fn mutants_args_name_the_file_and_the_output_and_nothing_else_moves() {
        let args = mutants_args(scope("evex").path, Path::new("target/mutants/evex"), None);
        assert_eq!(args[0], "mutants");
        // Measured 2026-09-07: without this, a sweep spent 380 s copying the
        // `target/` directories of agent worktrees under `.claude/` — which
        // `--copy-target=false` does not reach, because they are not the
        // workspace's own — and then died on a file that moved under it.
        assert!(
            args.iter().any(|a| a == "--gitignore=true"),
            "the copy must honour .gitignore, or it copies whatever the \
             repository declines to track: {args:?}"
        );
        // The two flags the record's meaning depends on.
        assert!(
            args.iter().any(|a| a == "--test-workspace=false"),
            "{args:?}"
        );
        // `--copy-target` and `--gitignore` are mutually exclusive in
        // cargo-mutants, because the second subsumes the first: `/target` is
        // the first line of this repository's `.gitignore`. Passing both is a
        // hard error from the tool, so the old flag must stay gone.
        assert!(
            !args.iter().any(|a| a.starts_with("--copy-target")),
            "--copy-target cannot be combined with --gitignore: {args:?}"
        );
        // A timeout must be present: an infinite loop is a mutation outcome,
        // not a reason for the sweep to hang.
        let timeout = args
            .iter()
            .position(|a| a == "--timeout")
            .expect("--timeout");
        assert!(args[timeout + 1].parse::<u32>().expect("seconds") >= 600);
        // The profile is part of what the record records: a mutant scored under
        // `dev` was scored against a differently-built suite than one scored
        // under `mutants`, and the workspace `Cargo.toml` documents the
        // measured difference. Losing this flag would not fail anything at
        // runtime — it would silently make the sweep four hours longer per file
        // and quietly change the thing being measured.
        let profile = args
            .iter()
            .position(|a| a == "--profile")
            .expect("--profile");
        assert_eq!(args[profile + 1], "sweep");
        let file = args.iter().position(|a| a == "--file").expect("--file");
        assert_eq!(args[file + 1], "remu64/src/engine/evex.rs");
        let output = args.iter().position(|a| a == "--output").expect("--output");
        assert_eq!(args[output + 1], "target/mutants/evex");
    }

    /// A scope is a decision, and a decision has a reason and no duplicates.
    #[test]
    fn every_scope_entry_is_a_real_file_with_a_reason_and_a_unique_slug() {
        let mut slugs = BTreeSet::new();
        let mut paths = BTreeSet::new();
        for target in MUTANTS_SCOPE {
            assert!(slugs.insert(target.slug), "duplicate slug {}", target.slug);
            assert!(paths.insert(target.path), "duplicate path {}", target.path);
            assert!(
                !target.path.contains('\\'),
                "scope paths are spelled with forward slashes: {}",
                target.path
            );
            assert!(
                target.because.len() > 40,
                "{} is in the scope without saying why",
                target.path
            );
            assert!(
                workspace_root().join(target.path).is_file(),
                "{} is in the scope but is not a file",
                target.path
            );
        }
    }

    #[test]
    fn the_checked_in_record_parses() {
        parse_record(RECORD).expect("remu64/tests/mutants.recorded must parse");
    }

    /// The honesty property. Every file in the scope is either measured or
    /// explicitly recorded as *not* measured with a reason. A record that
    /// silently omits a file it never ran is the failure this task exists to
    /// prevent, one level up from the survivors themselves.
    #[test]
    fn every_scope_file_is_either_measured_or_recorded_as_not_measured() {
        let record = parse_record(RECORD).expect("record parses");
        for target in MUTANTS_SCOPE {
            let measured = record.file(target.path).is_some();
            let excused = record.is_not_measured(target.path);
            assert!(
                measured ^ excused,
                "{} must appear in the record exactly once, as a `file:` block or as a \
                 `not-measured:` line (measured={measured}, not-measured={excused})",
                target.path
            );
        }
    }

    /// The tree the record accounts for, and where that boundary comes from.
    ///
    /// `remu64/src` — the engine — and deliberately not the whole workspace.
    /// The boundary is not wherever a glob happened to land; it is where the
    /// *measurement* stops. [`MUTANTS`] passes `--test-workspace=false`, so a
    /// sweep scores every mutant with `remu64`'s own suite and nothing else. A
    /// mutant in `rdex`, `remu64-tui`, `remu64-protocol`, `remu64-coverage` or
    /// `xtask` would be run against a suite that never loads the mutated crate,
    /// so it would survive by construction: the record would fill with
    /// survivors that say nothing about any test, which is the opposite of what
    /// it is for. `cargo mutants --list` counts 4,505 of them against
    /// `remu64/src`'s 11,280 (measured 2026-09-13), so this is a real omission
    /// and not a rounding error — it is a *different command*, not a wider glob
    /// of this one, and `a_crate_added_to_the_workspace_has_to_revisit_the_
    /// records_boundary` below is what stops that argument from going stale in
    /// silence.
    const ACCOUNTED_TREE: &str = "remu64/src";

    /// Every `.rs` file under [`ACCOUNTED_TREE`], workspace-relative and spelled
    /// with forward slashes — the way the record and `cargo mutants --file`
    /// both spell them.
    fn engine_source_files() -> Vec<String> {
        let root = workspace_root();
        let mut paths = Vec::new();
        collect_engine_sources(&root.join(ACCOUNTED_TREE), &root, &mut paths);
        // A walk that finds nothing makes every check built on it pass
        // vacuously, which is this project's fourth rule exactly: the dangerous
        // defect is the check that cannot fail. The engine has had more than
        // thirty source files since Stage 2 and is not going to shrink past it.
        assert!(
            paths.len() > 30,
            "found only {} source files under {ACCOUNTED_TREE}; the walk is broken, and \
             every check built on it would pass by finding nothing to check",
            paths.len()
        );
        paths.sort();
        paths
    }

    fn collect_engine_sources(dir: &Path, root: &Path, out: &mut Vec<String>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_engine_sources(&path, root, out);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                out.push(workspace_relative(root, &path));
            }
        }
    }

    /// The honesty property, one level up from the scope — and the one that was
    /// missing.
    ///
    /// Every other check here is **scope-relative**:
    /// `every_file_in_the_scope_is_actually_measured`,
    /// `every_scope_file_is_either_measured_or_recorded_as_not_measured` and the
    /// test below all compare the record against [`MUTANTS_SCOPE`], and nothing
    /// compared the list against the tree. So the record could open with a
    /// header calling itself a gate, show every file in the list measured, and have no
    /// way whatever to say that the other 30,000-odd lines of the engine were
    /// never asked — `engine.rs`, the largest file in the workspace and the
    /// dispatcher every instruction goes through, appeared nowhere in it. Three
    /// checks that cannot fail for a file nobody added to the list.
    ///
    /// This one is tree-relative, so the tree is the authority and the list is
    /// an opinion about it.
    #[test]
    fn every_file_in_the_engine_tree_is_accounted_for_by_the_record() {
        let record = parse_record(RECORD).expect("record parses");
        let (mut unaccounted, mut both) = (Vec::new(), Vec::new());
        for path in engine_source_files() {
            match (record.file(&path).is_some(), record.is_not_measured(&path)) {
                (false, false) => unaccounted.push(path),
                (true, true) => both.push(path),
                _ => {}
            }
        }
        assert!(
            unaccounted.is_empty(),
            "{} file(s) under {ACCOUNTED_TREE} appear nowhere in {RECORD_PATH}. Each must \
             be either a `file:` block or a `not-measured: <path> -- <why it has not been \
             measured>` line, because a record that can only describe a curated list \
             cannot say what that list leaves out: {}",
            unaccounted.len(),
            unaccounted.join(", ")
        );
        assert!(
            both.is_empty(),
            "{} file(s) are both measured and excused in {RECORD_PATH}, which are \
             contradictory claims: {}",
            both.len(),
            both.join(", ")
        );
    }

    /// Everything the record names is a real file in the tree it accounts for.
    ///
    /// **This assertion was inverted on 2026-09-13, and the old one was wrong.**
    /// It read `MUTANTS_SCOPE.iter().any(|t| t.path == path)` — every path in
    /// the record had to be in the scope — which made the curated list the
    /// authority over the measurement, and this project's first rule is that a
    /// list is never the authority. It is also the specific thing that made the
    /// record structurally unable to admit what it had not covered: the moment
    /// somebody writes the `not-measured:` line saying `engine.rs` was never
    /// swept, the old test fails, so the only way to keep it green was to stay
    /// silent. A check whose green state requires the record to say less is
    /// worse than no check.
    ///
    /// The property actually worth having is the anti-drift one, and it
    /// survives here intact and slightly stronger: a path the record names that
    /// is not a file under [`ACCOUNTED_TREE`] is a rename, a typo or a deleted
    /// file, and still fails — now against the tree rather than against another
    /// hand-maintained list.
    #[test]
    fn the_record_describes_only_files_that_exist_in_the_engine_tree() {
        let record = parse_record(RECORD).expect("record parses");
        let tree: BTreeSet<String> = engine_source_files().into_iter().collect();
        for path in record
            .files
            .iter()
            .map(|f| f.path.as_str())
            .chain(record.not_measured.iter().map(|n| n.path.as_str()))
        {
            assert!(
                tree.contains(path),
                "{path} is named in {RECORD_PATH} but is not a file under \
                 {ACCOUNTED_TREE}; the record and the tree have drifted"
            );
        }
    }

    /// A crate added to the workspace has to revisit the record's boundary.
    ///
    /// The argument on [`ACCOUNTED_TREE`] is an argument about *this* set of
    /// crates: the record stops at the engine because a sweep runs the engine's
    /// suite and nothing else. An argument nothing checks is prose, and prose
    /// about a boundary is exactly how a boundary ends up being wherever the
    /// glob landed. A ninth member — or a rename of one of these eight — makes
    /// this fail and puts the question back in front of whoever is adding it:
    /// is the new crate covered by a sweep of `remu64`, and if not, what
    /// measures it? Cheap, and it can fail, which is the whole point.
    #[test]
    fn a_crate_added_to_the_workspace_has_to_revisit_the_records_boundary() {
        let manifest = std::fs::read_to_string(workspace_root().join("Cargo.toml"))
            .expect("the workspace Cargo.toml");
        let list = manifest
            .split_once("members")
            .and_then(|(_, rest)| rest.split_once('['))
            .and_then(|(_, rest)| rest.split_once(']'))
            .map(|(list, _)| list.to_string())
            .expect("[workspace] members = [ ... ]");
        let members: BTreeSet<&str> = list
            .split(',')
            .map(|m| m.trim().trim_matches('"'))
            .filter(|m| !m.is_empty())
            .collect();
        assert_eq!(
            members,
            BTreeSet::from([
                "rdex",
                "remu64",
                "remu64-coverage",
                "remu64-protocol",
                "remu64-tui",
                "vendor/cpp_demangle",
                "vendor/undname",
                "xtask",
            ]),
            "the workspace members changed. {RECORD_PATH} accounts for {ACCOUNTED_TREE} only, because a sweep passes --test-workspace=false and scores every mutant with remu64's suite. vendor/undname and vendor/cpp_demangle are not in that sweep: their own tests, rdex's demangle oracle and the demangle fuzz target measure them (vendor/undname also has its own sweep, recorded in vendor/undname/mutants.recorded). Decide what measures the next member before updating this list"
        );
    }

    // -----------------------------------------------------------------
    // `recheck_decision` — `--recheck` against a file the record says was
    // never measured, which must answer with the recorded reason rather than
    // with a mismatch against an outcome directory that was never populated.
    // -----------------------------------------------------------------

    /// Every `not-measured:` file in the checked-in record must be skippable
    /// by `--recheck`, and this test iterates **the record**.
    ///
    /// **It used to iterate [`MUTANTS_SCOPE`], and that is why it never ran.**
    /// Its body sat inside `if record.is_not_measured(target.path)`, while
    /// `every_file_in_the_scope_is_actually_measured` twenty lines below
    /// asserts that no scope member is *ever* recorded `not-measured:`. Two
    /// checks whose premises contradict: the second one passing is exactly what
    /// guarantees the first one's loop body is unreachable, so this test could
    /// not fail, and `recheck_decision`'s `SkipNotMeasured` arm was dead in
    /// production for the same reason — the only thing the command could
    /// address was a scope entry. That is this project's fourth rule inside its
    /// own toolchain, and it was invisible until task 110 put 32 real
    /// `not-measured:` entries in the record and the machinery still could not
    /// see one of them.
    ///
    /// The subject is now the record's own queue, which is 32 entries and not
    /// zero, and `address` is what makes each of them a thing the command can
    /// be handed. `the_not_measured_queue_is_not_empty` below pins the one
    /// property this test cannot state about itself: that it iterated
    /// something. Losing that would return it to exactly where it was.
    #[test]
    fn recheck_skips_every_not_measured_file_in_the_record_instead_of_failing() {
        let record = parse_record(RECORD).expect("record parses");
        for entry in &record.not_measured {
            assert_eq!(
                recheck_decision(&entry.path, &record, true),
                RecheckDecision::SkipNotMeasured,
                "{} is recorded not-measured, so --recheck must skip it rather than \
                 read an outcome directory it never had",
                entry.path
            );
            let addressed = address(queued_slug(&entry.path), &record)
                .unwrap_or_else(|| panic!("{} must be addressable by its slug", entry.path));
            assert_eq!(
                addressed.path(),
                entry.path,
                "a queued file's slug must address the file it is the slug of"
            );
            assert_eq!(
                recheck_decision(addressed.path(), &record, true),
                RecheckDecision::SkipNotMeasured,
                "{} must skip when reached the way the command reaches it",
                entry.path
            );
        }
    }

    /// The guard on the test above, and the reason the pair is not the same
    /// defect in a new shape: a loop over an empty collection asserts nothing,
    /// and the previous version of that test was green for precisely that
    /// reason for months.
    ///
    /// This is deliberately a statement about the record rather than about the
    /// scope. If the queue ever empties — every file in `remu64/src` measured —
    /// this fails, and that failure is the right one to get: it is the moment
    /// the test above stops having a subject, and whoever empties the queue
    /// should delete both rather than leave a check that cannot fail behind.
    #[test]
    fn the_not_measured_queue_is_not_empty() {
        let record = parse_record(RECORD).expect("record parses");
        assert!(
            record.not_measured.len() > 20,
            "the record's not-measured queue is {} entries. \
             `recheck_skips_every_not_measured_file_in_the_record_instead_of_failing` \
             iterates it, so an empty queue makes that test vacuous the way iterating \
             MUTANTS_SCOPE did",
            record.not_measured.len()
        );
    }

    /// The file this whole record exists to gate: `--recheck` against a
    /// measured file must still take the normal path, because that comparison
    /// is the entire point of `--recheck`.
    #[test]
    fn recheck_against_a_measured_file_still_proceeds() {
        let record = parse_record(RECORD).expect("record parses");
        let evex = scope("evex");
        assert!(!record.is_not_measured(evex.path));
        assert_eq!(
            recheck_decision(evex.path, &record, true),
            RecheckDecision::Proceed
        );
    }

    /// A name the command is handed resolves to the scope first and the
    /// record's queue second, by slug or by path either way.
    #[test]
    fn a_queued_file_is_addressable_by_slug_and_by_path_and_a_scope_entry_still_wins() {
        let record = parse_record(RECORD).expect("record parses");
        let queued = record
            .not_measured
            .first()
            .expect("the queue is not empty")
            .path
            .clone();
        let slug = queued_slug(&queued);
        assert_eq!(address(slug, &record).expect("by slug").path(), queued);
        assert_eq!(address(&queued, &record).expect("by path").path(), queued);
        let file_name = format!("{slug}.rs");
        assert_eq!(
            address(&file_name, &record).expect("by file name").path(),
            queued,
            "{file_name} is how the record's own prose names this file"
        );
        assert!(matches!(
            address(slug, &record).expect("by slug"),
            Addressed::Queued { .. }
        ));
        assert!(matches!(
            address("evex", &record).expect("a scope slug"),
            Addressed::InScope(_)
        ));
        assert!(
            address("no_such_file", &record).is_none(),
            "a name in neither document must be refused, not guessed at"
        );
    }

    /// Slugs are what a user types, so two files must not answer to the same
    /// one. The scope's are hand-written and the queue's are derived from the
    /// file name, so nothing stops them colliding except this.
    #[test]
    fn addressable_names_are_unambiguous() {
        let record = parse_record(RECORD).expect("record parses");
        let mut seen: std::collections::BTreeMap<String, String> =
            std::collections::BTreeMap::new();
        for target in MUTANTS_SCOPE {
            seen.insert(target.slug.to_string(), target.path.to_string());
        }
        for entry in &record.not_measured {
            let slug = queued_slug(&entry.path).to_string();
            if let Some(other) = seen.insert(slug.clone(), entry.path.clone()) {
                panic!(
                    "`{slug}` addresses two different files, {other} and {}. \
                     A slug is what somebody types to spend hours on one file",
                    entry.path
                );
            }
        }
    }

    /// Without `--recheck`, naming a `not-measured:` file by slug is the
    /// deliberate way to *start* measuring it — it must still launch the
    /// campaign, not silently skip.
    ///
    /// This used to read the rule off the checked-in record, which named
    /// `packed_misc.rs`. Since 2026-09-09 that file has a block of its own and
    /// the record carries **no** `not-measured:` line, so there is no longer a
    /// real subject to state the rule over. Stating it against a record built
    /// for the purpose is what keeps this a test of the *rule* — the one the
    /// sixth file added to `MUTANTS_SCOPE` will meet on its first run — rather
    /// than a test of which files happen to be measured today, which would
    /// have to be rewritten every time one of them is. The path still comes
    /// from the real scope, so a slug that stops existing still fails here.
    #[test]
    fn a_full_run_of_a_not_measured_file_still_proceeds() {
        let target = scope("packed_misc");
        let record = parse_record(&format!(
            "not-measured: {} -- the sixth file, on the day before it is run\n",
            target.path
        ))
        .expect("record parses");
        assert!(record.is_not_measured(target.path));
        assert_eq!(
            recheck_decision(target.path, &record, false),
            RecheckDecision::Proceed
        );
    }

    /// The record now measures the whole scope, and that is a claim worth
    /// pinning rather than a fact to notice: `every_scope_file_is_either_
    /// measured_or_recorded_as_not_measured` above is satisfied by an excuse
    /// as well as by a measurement, so on its own it cannot tell the two
    /// apart. This one says which of the two the tree is in today, and turns a
    /// silent regression to `not-measured:` into a failure that names it.
    #[test]
    fn every_file_in_the_scope_is_actually_measured() {
        let record = parse_record(RECORD).expect("record parses");
        let excused: Vec<&str> = MUTANTS_SCOPE
            .iter()
            .map(|t| t.path)
            .filter(|p| record.is_not_measured(p))
            .collect();
        assert!(
            excused.is_empty(),
            "the mutation scope is no longer fully measured; \
             {} file(s) fell back to `not-measured:`: {}",
            excused.len(),
            excused.join(", ")
        );
    }

    const ONE_BLOCK: &str = "\
file: remu64/src/engine/evex.rs
measured: 2026-09-03 commit deadbee
counts: generated=3 caught=2 missed=1 unviable=0 timeout=0
survivor: remu64/src/engine/evex.rs:1:1: replace a with b
reason: unobservable — b is what a already is
";

    #[test]
    fn a_well_formed_block_parses_into_its_parts() {
        let record = parse_record(ONE_BLOCK).expect("parses");
        let file = record.file("remu64/src/engine/evex.rs").expect("the block");
        assert_eq!(file.counts.generated, 3);
        assert_eq!(file.counts.caught, 2);
        assert_eq!(file.survivors.len(), 1);
        assert_eq!(
            file.survivors[0].mutant,
            "remu64/src/engine/evex.rs:1:1: replace a with b"
        );
        assert!(file.survivors[0].reason.contains("unobservable"));
    }

    /// The rule the record exists to enforce on itself.
    #[test]
    fn a_survivor_without_a_reason_is_refused() {
        let text = ONE_BLOCK.replace("reason: unobservable — b is what a already is\n", "");
        let err = parse_record(&text).expect_err("an unexplained survivor must not parse");
        assert!(err.contains("no `reason:`"), "{err}");
    }

    /// `unviable` folded into `caught` is the specific arithmetic this refuses:
    /// a mutant that did not compile had no test run against it.
    #[test]
    fn counts_that_do_not_add_up_are_refused() {
        let text = ONE_BLOCK.replace(
            "counts: generated=3 caught=2 missed=1 unviable=0 timeout=0",
            "counts: generated=3 caught=3 missed=1 unviable=0 timeout=0",
        );
        let err = parse_record(&text).expect_err("a lost category must not parse");
        assert!(err.contains("not caught"), "{err}");
    }

    #[test]
    fn a_missing_count_is_refused() {
        let text = ONE_BLOCK.replace(" unviable=0", "");
        let err = parse_record(&text).expect_err("a missing category must not parse");
        assert!(err.contains("unviable"), "{err}");
    }

    /// A block claiming survivors it does not name is a count, and a count is a
    /// diary.
    #[test]
    fn a_missed_count_without_matching_identities_is_refused() {
        let text = ONE_BLOCK
            .replace("missed=1", "missed=2")
            .replace("counts: generated=3", "counts: generated=4");
        let err = parse_record(&text).expect_err("a count without identities must not parse");
        assert!(err.contains("names 1 survivor"), "{err}");
    }

    #[test]
    fn an_unknown_key_is_refused_rather_than_ignored() {
        let text = format!("{ONE_BLOCK}surviver: typo\n");
        let err = parse_record(&text).expect_err("a typo must not be silently dropped");
        assert!(err.contains("unknown key"), "{err}");
    }

    #[test]
    fn a_not_measured_line_without_a_reason_is_refused() {
        let err = parse_record("not-measured: remu64/src/engine/evex.rs\n")
            .expect_err("a file left out silently must not parse");
        assert!(err.contains("not-measured"), "{err}");
    }

    #[test]
    fn a_file_recorded_twice_is_refused() {
        let text = format!("{ONE_BLOCK}{ONE_BLOCK}");
        let err = parse_record(&text).expect_err("two blocks for one file must not parse");
        assert!(err.contains("recorded twice"), "{err}");
    }

    /// Windows prints the mutant with backslashes; the record is checked in
    /// with forward ones. Only the path is rewritten — a backslash after the
    /// location belongs to the mutated expression.
    #[test]
    fn a_windows_spelled_mutant_matches_the_recorded_one() {
        assert_eq!(
            normalize_mutant("remu64\\src\\engine\\evex.rs:1:1: replace a with b"),
            "remu64/src/engine/evex.rs:1:1: replace a with b"
        );
        assert_eq!(
            normalize_mutant("a\\b.rs:1:1: replace x with \"c\\\\d\""),
            "a/b.rs:1:1: replace x with \"c\\\\d\""
        );
    }

    fn survivor(mutant: &str) -> RecordedSurvivor {
        RecordedSurvivor {
            mutant: mutant.to_string(),
            reason: "argued for elsewhere".to_string(),
        }
    }

    /// The gate, in the direction that matters: a survivor nobody has argued
    /// for fails the run and is named.
    #[test]
    fn a_survivor_the_record_does_not_name_fails_the_run() {
        let verdict = compare(&[survivor("f.rs:1:1: a")], &["f.rs:2:2: b".to_string()]);
        assert!(!verdict.passes());
        assert_eq!(verdict.unrecorded, vec!["f.rs:2:2: b".to_string()]);
        assert_eq!(verdict.fixed, vec!["f.rs:1:1: a".to_string()]);
    }

    /// The other direction, and it is a deliberate decision rather than an
    /// oversight: a recorded survivor that no longer survives means somebody
    /// closed the gap. Failing the run for that would punish the fix. It is
    /// reported so the stale line gets deleted, and it passes.
    #[test]
    fn a_recorded_survivor_that_no_longer_survives_still_passes() {
        let verdict = compare(&[survivor("f.rs:1:1: a")], &[]);
        assert!(verdict.passes());
        assert_eq!(verdict.fixed, vec!["f.rs:1:1: a".to_string()]);
    }

    #[test]
    fn a_run_matching_the_record_exactly_passes_with_nothing_to_say() {
        let verdict = compare(&[survivor("f.rs:1:1: a")], &["f.rs:1:1: a".to_string()]);
        assert_eq!(verdict, Verdict::default());
        assert!(verdict.passes());
    }
}
