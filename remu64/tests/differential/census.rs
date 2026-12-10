//! What this suite actually runs — how much of it in 32-bit mode, and which
//! of remu64's dispatching encodings have a comparison behind them — counted
//! from the run rather than from what a `grep` finds.
//!
//! "From the run" is two different strengths for the two censuses, and the
//! difference is stated here rather than glossed. The Mode32 count is taken
//! from **executions**: [`record`] is called from inside the function that runs
//! a Mode32 case, so a case that never ran is never counted. The `Code` count
//! is taken from **the bytes a case hands both engines**, decoded by
//! [`record_codes`] at the top of `Harness::run_all` — that is, from what is
//! about to be dispatched, a moment before it is. See [`record_codes`] for what
//! that does and does not entitle a reader to conclude.
//!
//! # Why this file exists
//!
//! The plan that opened the 32-bit work recorded the coverage as **8 of 269**
//! tests. Eight is the number of `Case::mode32` / `Case::string_mode32`
//! *constructor call sites* in this directory — one of which is inside a
//! comment. It is not the number of tests: `strings.rs` reaches its constructor
//! from four tests through one helper, and `decode.rs` from two through
//! another. The real number was nine, and it was established by instrumenting
//! [`Harness::run_mode32_case`](crate::Harness) and printing the thread each
//! call arrived on — that is, **by execution**.
//!
//! A tracker that counted call sites would repeat the defect it was written to
//! prevent, so this one counts executions. Every Mode32 case in this binary,
//! whatever roster it comes from and whatever helper assembled it, is run by
//! `Harness::run_mode32_case` and by nothing else; [`record`] sits at the top
//! of that function. So the census cannot be satisfied by a constructor no test
//! reaches (nothing calls the constructor's way into the harness, so nothing
//! prints), and cannot be defeated by a helper two tests share (the name comes
//! from the thread libtest is running the *test* on, not from the helper).
//!
//! # The shape
//!
//! `cargo test` has no "after all tests" hook, so a test cannot observe its
//! siblings. This one re-runs the binary instead:
//!
//! 1. spawn this same executable with `REMU64_DIFF_ITERS=1` — one draw is all
//!    a census needs, and it takes a tenth of a second where the real run takes
//!    thirteen — and [`CENSUS_ENV`] pointing at a fresh file, which is what
//!    makes [`record`] write and what stops the child from recursing into this
//!    test;
//! 2. read the file and count the **distinct** test names, and separately the
//!    distinct `test`+`case` pairs;
//! 3. ask the same executable for `--list` to get the denominator, less this
//!    module's own rows — the meter is not part of what it measures;
//! 4. report them, and fail if either count has *fallen*.
//!
//! The child writes to a file rather than to its own stderr, and that is not
//! an arbitrary choice — it was the first version and it was wrong. libtest's
//! panic hook writes to stderr in pieces, and at one iteration per case most of
//! this binary's tests panic, so a census line landed inside a panic line often
//! enough to lose a name roughly one run in three. A count that quietly drops a
//! test is the exact defect this file exists to prevent, and it does not become
//! acceptable for being caused by a stream race. Nothing else writes the census
//! file, and [`record`] holds a mutex across its one line.
//!
//! The child's exit status is deliberately ignored. At one iteration per case
//! most of this suite's coverage checks are unmet and their tests fail, which
//! is correct and irrelevant: what is being counted is which tests reached the
//! Mode32 path, not whether the comparison they then ran had enough draws
//! behind it. What is *not* ignored is the child having run at all — if it
//! produced no test-result line, that is a failure and says so.
//!
//! # Two floors, because one was not enough
//!
//! The first version counted **tests** only, and the review falsified its own
//! description by experiment: replacing `stack32.rs`'s `h.run_all(cases)` with
//! `run_all(cases.into_iter().take(1).collect())` deletes twenty of the
//! twenty-one Mode32 cases in `the_stack_slot_is_four_bytes` — every `POP`,
//! every `PUSH imm`, `PUSHFD` and both `POPFD` images — and the count stayed at
//! fourteen and passed, because the test still reached the path once. A ratchet
//! that catches a roster being unhooked but not a roster being hollowed out is
//! most of the defect it was written to prevent, since hollowing out is the
//! likelier regression.
//!
//! So [`record`] writes the **case** name beside the test's, and there are two
//! floors: one on distinct tests and one on distinct `test`+`case` pairs. The
//! second is the one that moves when a roster shrinks.
//!
//! # Why a floor and not a pin
//!
//! An exact-equality assertion fails on every honest addition, gets re-blessed
//! reflexively, and within a few commits means nothing. A floor fails only when
//! coverage is *removed*, which is the event worth catching. When the count
//! rises above the floor this test says so and asks for the floor to be raised;
//! that is a note in the output, not a failure, because a contributor who adds
//! a Mode32 case should not have their unrelated build go red for it.
//!
//! # Why not a `cargo xtask` subcommand
//!
//! It was the other candidate, and `xtask`'s `ORACLE_STRICT_ENV` pinning test
//! is the model this file's *spirit* comes from. It is not where the mechanism
//! belongs, for two reasons. The number is a property of this test binary, and
//! an xtask subcommand could only get at it by shelling out to `cargo test`
//! anyway — a second full suite run in the gate to learn something the first
//! one already knew. And a check that lives in `xtask` runs when someone runs
//! `xtask`; this one runs on every `cargo test`, which is what everyone runs.
//!
//! # The second census: which encodings the oracle actually runs
//!
//! Everything above is about one question — how much of this suite runs in
//! 32-bit mode — and P1.12 asks a wider one with the same shape.
//!
//! `tests/isa_surface.expected` recorded, at the commit that added this file's
//! second half, **2,402 `Code` variants as `Executes` at `CODE64`** — and that
//! file's own header says what `Executes` means and what it does not: *a
//! handler ran and did not fall through*, deliberately not a correctness
//! claim. Which of those 2,402 has a differential comparison
//! behind it, and which merely dispatches, was a question nobody in this tree
//! could answer without reading every roster by hand — a list beside a
//! generated artefact, which is this project's most-repeated defect.
//!
//! So [`record_codes`] sits at the top of [`Harness::run_all`](crate::Harness),
//! the one public way into the harness, and decodes the bytes each case is
//! about to hand both engines. [`the_oracle_covers_what_it_claims_to`] re-reads
//! that record against `isa_surface.expected` and partitions the `Executes`
//! set three ways: covered, not covered, and — the one that should be empty —
//! executed by this suite while the file calls it something other than
//! `Executes`.
//!
//! ## Why the unit is the `Code` variant
//!
//! It is the same lesson as the two floors above, one level along. A census
//! that counted **rosters** would report full coverage while a roster was
//! hollowed out; a census that counted **tests** would report full coverage
//! while a test's roster shrank to one case. A census of `Code` variants
//! reports exactly the encodings that stopped being executed, whatever else
//! stayed the same — and it is also the unit `isa_surface.expected` is keyed
//! on, so the comparison is a set operation on identical strings rather than a
//! translation nobody checks.
//!
//! ## What a covered row does and does not promise
//!
//! Three limitations, all known, all measured, and none fixed here. They lie on
//! different axes and closing one closes none of the others: the **unit** is
//! coarser than a case, the **record** is of dispatch rather than completion,
//! and — the one the whole-branch review added — a case can be **weakened**
//! without being deleted, which nothing here can see at all.
//!
//! **The unit is coarser than a case.** A `Code` row goes from uncovered to
//! covered the moment *one* case executes it, and 315 of the covered CODE64
//! rows have two or more cases behind them. So deleting cases can be invisible
//! to this census even when it deletes real comparisons: cutting `aes.rs`'s six
//! `RCONS` values to one deletes **ten of the twelve** AESKEYGENASSIST cases
//! and ten of the twelve VAESKEYGENASSIST ones — measured, by doing it — and
//! **no number in this report moves**, because both families are a single
//! `Code` row apiece (`Aeskeygenassist_xmm_xmmm128_imm8` and
//! `VEX_Vaeskeygenassist_xmm_xmmm128_imm8`, twelve cases each) and the
//! survivors still execute them. The [`SOLO_MARKER`]
//! floor narrows this — it catches a row losing its *last* case-as-subject —
//! but it cannot catch a roster going from twelve cases to two. A case-level
//! census is a different mechanism and its own task; until then, "covered"
//! means *at least one comparison exists*, not *the encoding is well covered*.
//!
//! **A case can be weakened without being deleted, and that is invisible on
//! every axis above.** The unit-and-count limitation is about cases going away;
//! this one is about a case staying, keeping its name and its bytes, and
//! comparing less. Two reproductions, both measured by the whole-branch review
//! on this tree, both leaving **every** census number byte-identical and the
//! whole suite green:
//!
//! * deleting `.wide()` from `avx.rs`'s `vex128_int` — after which every YMM
//!   upper half enters the case as zero, so "VEX.128 zeroes bits 255:128" and
//!   "leaves them alone" produce the same state and the comparison decides
//!   nothing. `avx.rs`'s own doc says so, thirteen lines above the call;
//! * turning `floats.rs`'s `Case::float(` into `Case::packed(` — which clears
//!   `ieee_inputs`, and that flag both selects the IEEE input distribution
//!   *and* gates the `FloatTally` demanding a NaN, an infinity and a denormal
//!   actually reached the instruction. Both vanish together, so ADDPS/SUBPS/
//!   MULPS/DIVPS quietly stop being fuzzed with special classes.
//!
//! Neither deletes a case, so a case-level census would not catch them either.
//! The axis is case **strength** — input distribution, transfer width, tally
//! flags — and a mechanism for it would have to know what each case is *for*,
//! which is a different kind of artefact from anything here. Recorded rather
//! than fixed, so that "covered" is never read as "well covered".
//!
//! **The record is of dispatch, not of completion.** [`record_codes`] runs
//! before the case does. Nothing here would notice a case whose blob decoded
//! and then failed to execute, and the word "covered" would still be printed
//! for its rows. What stops that mattering in this tree is not this file: it is
//! that such a case *fails*, loudly, in the roster that owns it. That is an
//! argument from the suite being green, not a property this census enforces,
//! and it is written down rather than assumed.
//!
//! It follows that the denominator must not contain rows that cannot be in the
//! numerator, which was the other correction the Mode32 review made. Two things
//! do that work here. The partition is taken over the **claimed** set only —
//! `isa_surface.expected` lists nothing else, so an encoding behind a CPUID bit
//! remu64 does not answer is absent from both sides. And the [`Exemption`]
//! channel subtracts the rows for which a case cannot be *written*: MMX, the
//! instructions that fault inside the stub, and the ones whose right answer is
//! that the two engines disagree. EVEX used to be a fourth, and the review that
//! deleted it is the reason the word is *written* rather than *convenient*: the
//! 500 rows it removed were the plain EVEX.128/256 forms `engine/evex.rs`
//! executes on purpose, for which a case can be written on any AVX-512VL host.
//!
//! ## Why exemptions carry a reason, and where they live
//!
//! An exemption list with no reasons is an allowlist beside a generated
//! artefact — the defect again, in a hat. So [`Exemption`] carries a `reason`
//! string, every exemption is printed with its count on every run, and a unit
//! test refuses one whose reason is a label.
//!
//! They live in the module that owns the fact — MMX in `packed.rs`, the
//! faulting and host-state families in `oracle.rs` — because each
//! is exempt for something already argued at length there, and a copy of that
//! argument here is a second list to drift from the first.
//!
//! A predicate over `Code` is stronger than a list of names for classes that
//! are hundreds of rows wide, and weaker in exactly one way: it can be widened
//! until it swallows the gap it was meant to describe. Four things hold it
//! down. Every exemption must capture at least one row the surface file calls
//! `Executes` — capturing a `NoArm` row exempts nothing and is a decision that
//! has quietly stopped being one; no two may capture the same variant; none may
//! capture a row this suite demonstrably executes, which would make the claim
//! "no case can be written" false by inspection; and the exempt totals are held
//! under **ceilings**, which are the floors' dual — a floor catches coverage
//! being removed, and only a ceiling catches an exemption being widened.
//!
//! There is a ceiling for **each bitness**, and the second one is not
//! decoration. This tree's CODE32 gap list is three times the size of its
//! CODE64 one and 156 rows `Execute` at CODE32 that do not at CODE64, so a
//! CODE64-only ceiling leaves a predicate free to grow along the axis with more
//! room in it: adding three CODE32-only rows to a predicate took the CODE32
//! exempt count 584 → 587 and the gap list 1618 → 1615 with the whole suite
//! green. (Those figures are from the commit *before* the EVEX exemption was
//! deleted; the counts are 96 and 2106 now. The experiment is quoted at the
//! numbers it was run at rather than restated at today's, because an undated
//! quoted measurement is what goes stale silently.)
//!
//! ## Why the census must run strict, and what happens if it does not
//!
//! A case that *skips* on a missing host capability executes nothing, so its
//! encodings would move silently from partition 1 to partition 2 and the report
//! would call them uncovered. The child is therefore spawned with every
//! [`STRICT_ENV`] variable set, which makes the child *say* which capability
//! was absent; and [`first_missing_feature`] is what stops the floors from
//! being compared against a number taken on a machine that could not reach
//! them. On a host that has the features — which is the host `cargo xtask gate`
//! insists on — running without them changes nothing at all, and that is the
//! point: the floor, not the environment, is what makes a shrinking partition 1
//! loud.

#![cfg(test)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{self, Command, Stdio};
use std::sync::{Mutex, OnceLock};

use iced_x86::{Code, Decoder, DecoderOptions};

use crate::census_record::{self, Outcome, percent, whole};
use crate::mode32::host_supports_mode32;

/// Serialises every append to the census file.
///
/// Module-level rather than a `static` inside [`record`], because [`record`]
/// is no longer the only writer: [`record_codes`] appends to the same file
/// from the same threads, and two independent mutexes over one file is the
/// interleaving hazard this file's header already argues about, moved one
/// level down.
///
/// It also holds the census file, opened once and kept for the life of the
/// process (task GATEFLAKE-A): an open per append made every case another
/// chance for a transient refusal on Windows, such as a scanner holding a new
/// file.
static WRITING: Mutex<Option<std::fs::File>> = Mutex::new(None);

/// Prefix of the line [`append`] writes to the process's real stderr when a
/// census line could not be written to the file (task GATEFLAKE-A).
///
/// The failure used to be discarded, and the file is the only thing the
/// parent reads, so a lost line read as a case that never ran. The parent
/// already pipes the child's stderr; [`census_run`] fails naming what was
/// lost.
const LOST_MARKER: &str = "mode32-census-lost:";

/// Append one already-formatted census line to the census file, if there is
/// one. The single point at which anything is written.
fn append(text: &str) {
    let Some(path) = std::env::var_os(CENSUS_ENV) else {
        return;
    };
    let mut held = WRITING.lock().unwrap_or_else(|e| e.into_inner());
    let written = match held.take() {
        Some(file) => Ok(file),
        None => std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path),
    }
    .and_then(|mut file| file.write_all(text.as_bytes()).map(|()| file));
    match written {
        Ok(file) => *held = Some(file),
        Err(error) => {
            // A failed write drops the handle, so the next append opens the
            // file afresh.
            let mut lost = String::new();
            for line in text.lines() {
                lost.push_str(&format!("{LOST_MARKER} {line}\t{error}\n"));
            }
            let _ = std::io::stderr().lock().write_all(lost.as_bytes());
        }
    }
}

/// The census lines a child said on stderr it could not write
/// ([`LOST_MARKER`]), each with the reason.
fn census_lost_lines(stderr: &str) -> Vec<String> {
    stderr
        .lines()
        .filter_map(|line| line.trim_end().strip_prefix(LOST_MARKER))
        .map(|rest| rest.trim().to_string())
        .collect()
}

/// Set on the child to the path of the census file, and read by [`record`].
/// Its presence does two things and only two: it makes `record` write, and it
/// makes the census test below return immediately, so the child does not spawn
/// a grandchild.
///
/// **It changes nothing about what any case compares.** That is deliberate to
/// the point of being the reason the census is a subprocess at all: an
/// environment variable that could switch the oracle into a cheaper mode would
/// be a way for every Mode32 comparison in this binary to quietly stop
/// happening, which is the exact class of defect this directory exists to
/// catch.
pub(crate) const CENSUS_ENV: &str = "REMU64_MODE32_CENSUS";

/// Set by the parent on the child it spawns, and by nothing else.
///
/// [`CENSUS_ENV`] alone used to do double duty — the recursion guard *and* the
/// switch that makes [`record`] write — so a value exported in an ambient shell
/// turned the whole ratchet into a silent no-op and pointed every ordinary
/// `cargo test` at whatever path it named. Requiring this second variable means
/// a stray `CENSUS_ENV` can no longer disable the check: this test steps aside
/// only when it is *the child*, and a child is what the parent marks.
pub(crate) const CENSUS_CHILD_ENV: &str = "REMU64_MODE32_CENSUS_CHILD";

/// Prefix of the census lines. The file holds nothing else, so this is belt and
/// braces: a name can only be read out of a line that was written as one.
const MARKER: &str = "mode32-census:";

/// The census line [`record_finished`] writes: a test's name, once its
/// harness ran every case with no divergence and only the reach tallies were
/// left (task GATEFLAKE-A fix round 1, M4).
const FINISHED_MARKER: &str = "mode32-census-finished:";

/// Prefix of the `Code` census lines, which share the file with the Mode32
/// ones. A distinct marker rather than a second file, because a second file is
/// a second thing to leave behind, a second thing to forget to delete between
/// runs, and a second chance for one of the two to describe a tree the other
/// does not.
///
/// The rest of the line is `CODE64 <Code>` or `CODE32 <Code>` — deliberately
/// the exact key shape `isa_surface.expected` uses, so the comparison below is
/// a set operation on identical strings rather than a translation nobody
/// checks.
const CODE_MARKER: &str = "code-census:";

/// Prefix of the lines that say a variant was executed **alone** — the case's
/// whole blob was that one instruction.
///
/// It qualifies partition 1 rather than defining it. Every byte of every case's
/// blob runs on both engines and its effect on architectural state is compared,
/// so a `Code` reached only inside a sequence is genuinely covered — a wrong
/// `Mov_r64_imm64` fails the branch case that sets its witness with one. But it
/// is covered *as scaffolding for something else*, with whatever operands that
/// case happened to need, and a reader deciding what to work on next is
/// entitled to know which rows those are. Without this the headline number
/// would quietly conflate the two.
const SOLO_MARKER: &str = "code-census-solo:";

/// Prefix of the lines that carry the **bytes** of a variant executed alone.
///
/// The rest of the line is `<TAG> <Code> <hex>`, and it is written only where
/// [`SOLO_MARKER`] is written — for a case whose whole blob is that one
/// instruction. That coupling is not an optimisation, it is the mechanism:
/// [`twin_bytes`] is the *only* source of encodings the mode-equivalence probe
/// runs, so a `CODE64` row that stops being a case's own subject stops having
/// bytes here and its `CODE32` twin cannot be twin-covered on the next run.
/// There is no table to fall out of step, because there is no table.
///
/// The hex is the case's own blob rather than something re-encoded here, so the
/// probe runs the same bytes the `CODE64` case ran against silicon. That is
/// what makes twin-coverage a *composition* — hardware verified the bytes at
/// `CODE64`, the probe shows `Mode32` does the same thing with them — rather
/// than two separate claims that happen to share a `Code` name.
const BYTES_MARKER: &str = "code-census-bytes:";

/// The floor on distinct **tests**. Raise it — never lower it.
///
/// Nine was the state before task X1: one BCD test, four decode tests, four
/// string tests. Fourteen is that plus `stack32.rs`'s three and
/// `counters32.rs`'s two. Nineteen is that plus `shift_cond32.rs`'s five, which
/// carry the 128 `CODE32` shift, rotate, `CMOVcc` and `SETcc` rows. Twenty is
/// that plus `bmi_forms.rs`'s one, which carries the 13 `CODE32` BMI1/BMI2
/// rows. Twenty-one is that plus `vex_vector_forms.rs`'s one, which carries the
/// 39 `CODE32` vector-VEX rows — and with them the first VSIB memory operand
/// this suite has decoded in 32-bit mode at all.
///
/// Twenty-two is that plus `final_forms.rs`'s one, which carries the 55
/// `CODE32` rows of the final gap batch.
///
/// Twenty-eight is that plus `mode32_forms.rs`'s six, which carry the 51
/// `CODE32` rows X9's census generated as having **no `CODE64` twin at all** —
/// the sixteen conditional branches at two widths, the eight `82` group-1
/// aliases, `INC`/`DEC r16`, the `r/m32` stack forms, the near transfers and
/// the `66`-prefixed `ARPL`.
///
/// **43 is that plus `x87_mode32.rs`'s fifteen**, which carry 146 `CODE32` x87
/// rows — the largest single block of the residue X9 left, and the one the twin
/// rule provably cannot reach: every x87 case in `x87.rs` is a *sequence*,
/// because the oracle transfers no FPU state and a case has to build the stack
/// it operates on, so no x87 `CODE64` row is ever a case's own subject and
/// every `CODE32` x87 row was `twin-scaffolding-only`.
/// **45 after task 114**: `mode32_forms.rs` gained `the_absolute_accumulator_moves`
/// and `the_segment_pushes`.
/// **52 after `mode32_residue.rs`'s five**: the faulting rows, `LDMXCSR`, the
/// two mask-destination compares, the XSAVE trips and the FXSAVE round trip.
/// **58 after `mode32_blind.rs`'s six**: the `67`-prefixed string operations,
/// the other 16-bit addresses, `LEA` under `67`, the two register-number bits
/// that have three bits at bitness 32, `VZEROUPPER`/`VZEROALL` in the mode,
/// and `POPFD` at CPL 3.
/// **59 after `mode32_blind.rs`'s `cli_and_sti_fault_at_cpl3_in_the_mode`**
/// (hardening wave 3, task 1): the two IOPL-gated instructions refused in the
/// mode, the first privileged rows the oracle has compared at all.
/// 60 suites / 669 cases after the four native Win32 MOVBE cases.
const MODE32_FLOOR: usize = 65;

/// The floor on distinct **cases**, which is the one that notices a roster
/// being hollowed out rather than unhooked. See the header.
///
/// 104 before `shift_cond32.rs`, which added 128 in one batch — more Mode32
/// cases than the whole directory had run until then, which is what a `CODE32`
/// covered count of 55 out of 2,257 meant in practice. 245 after
/// `bmi_forms.rs`'s thirteen. 284 after `vex_vector_forms.rs`'s thirty-nine.
///
/// 339 after `final_forms.rs`'s fifty-five. 402 after `mode32_forms.rs`'s
/// sixty-three — more cases than rows, because both `INC r16` and `DEC r16`
/// run all eight registers of their opcode-embedded field rather than a sample
/// of it.
///
/// **544 after `x87_mode32.rs`'s 140 and `stack32.rs`'s two new `POPFW` rows**
/// — fewer cases than the 146 rows they carry, because an x87 sequence
/// executes several encodings and several of them are the subject of no case at
/// all here (`FLD m64fp` is scaffolding in forty of these and the subject of
/// two).
///
/// **546 after task 100's two `CODE32` double shifts at a count of 1.**
/// `shld ebx,eax,1` and `shrd ebx,eax,1` claim no encoding the file did not
/// already claim — both are `imm8` forms `shift_cond32.rs` already ran at a
/// count of 37 — so the `Code` census does not move for them and this number
/// does. That is the right way round: `OF` is architecturally defined for a
/// double shift at a count of 1 and at no other count, the roster excluded it
/// from every row, and `ae06a7e` is the handler bug that exclusion hid. Two
/// more cases against the same two encodings is exactly what closing it costs.
/// **564 after task 114**: six `moffs` cases and twelve `PUSH Sreg` cases, both
/// rosters in `mode32_forms.rs`.
/// **621 after `mode32_residue.rs`'s nine**: three faulting, one `LDMXCSR`,
/// two `EVEX` compares, two XSAVE trips and one FXSAVE round trip.
/// **663 after `mode32_blind.rs`'s 42**: eighteen a16 string operations (eight
/// bare, eight `rep`/`repe`, two `repne`), five more a16 faulting cases
/// (`XLATB`, three ModRM forms, `MASKMOVDQU`), twelve `LEA` forms, two
/// register-number-bit cases, two `VZERO*` and three `POPF` sequences. More
/// cases than rows by a wide margin, and on purpose: every string row was
/// already covered at address size 32 by `strings.rs`, so what these 42 add
/// is the address size the twin rule could not see, not the `Code`.
/// **665 after hardening wave 3's `mode32 cli at CPL 3` and `mode32 sti at
/// CPL 3`**, two faulting cases in `mode32_blind.rs` whose rows are outside
/// the claimed set altogether -- rule 3 drops privileged encodings from the
/// surface -- so the `Code` census counts them under
/// [`PRIVILEGED_REFUSAL_FLOOR`] rather than as `CODE32` coverage, and this
/// number is the one that says the cases ran in the mode.
const MODE32_CASE_FLOOR: usize = 692;

/// Note that the calling test executed a Mode32 case.
///
/// The test name is the *thread's*, which under libtest is the name of the test
/// being run — so two tests sharing a helper are two names, and a helper called
/// twice by one test is one. `case` is the case's own name, so a roster that
/// shrinks is visible even when the test running it still reaches this
/// function. Called from `Harness::run_mode32_case`, the single point every
/// Mode32 case in this binary passes through.
pub(crate) fn record(case: &str) {
    if std::env::var_os(CENSUS_ENV).is_none() {
        return;
    }
    let thread = std::thread::current();
    let name = thread.name().unwrap_or("<unnamed thread>").to_string();
    // The child runs its tests in parallel, so the append is serialised in
    // `append` rather than left to the file system's opinion about concurrent
    // writes to the same handle.
    append(&format!("{MARKER} {name}\t{case}\n"));
}

/// Note that the calling test's harness ran every case it was handed, with
/// no divergence, and has only its reach tallies left to check.
///
/// Called from `Harness::finish` at exactly that point. One iteration per
/// case leaves most tallies unmet, so a census child's test that fails
/// *after* this line fails by design; one that fails before it crashed or
/// diverged partway through its roster, and the cases after that point never
/// wrote their rows. [`census_run`] names every failed test of the second
/// kind (task GATEFLAKE-A fix round 1, M4).
pub(crate) fn record_finished() {
    if std::env::var_os(CENSUS_ENV).is_none() {
        return;
    }
    let thread = std::thread::current();
    let name = thread.name().unwrap_or("<unnamed thread>").to_string();
    append(&format!("{FINISHED_MARKER} {name}\n"));
}

/// The census child's failed tests that did not reach [`record_finished`]:
/// each crashed, diverged or failed before its roster ended, so the rows its
/// later cases would have written are missing. `output` is the child's
/// stdout and stderr; `census` its census file.
fn failed_before_finishing(output: &str, census: &str) -> Vec<String> {
    let finished: BTreeSet<&str> = census
        .lines()
        .filter_map(|line| line.trim_end().strip_prefix(FINISHED_MARKER))
        .map(str::trim)
        .collect();
    let mut failed: Vec<String> = output
        .lines()
        .filter_map(|line| {
            line.strip_prefix("test ")?
                .strip_suffix(" ... FAILED")
                .map(str::trim)
        })
        .filter(|name| !finished.contains(name))
        .map(str::to_string)
        .collect();
    failed.sort();
    failed.dedup();
    failed
}

/// Keep the reason beside the failing test, rather than picking an unrelated
/// (expected) one-draw reach-tally panic elsewhere in the child output.
fn early_panic_excerpt(output: &str, name: &str) -> String {
    let prefix = format!("thread '{name}' ");
    let mut lines = output.lines().skip_while(|line| !line.starts_with(&prefix));
    let reason = lines.next().and_then(|_| {
        lines
            .map(str::trim)
            .take_while(|line| !line.starts_with("---- ") && !line.starts_with("thread '"))
            .find(|line| !line.is_empty())
    });
    match reason {
        Some(line) => format!("{name}: {}", line.chars().take(240).collect::<String>()),
        None => name.to_owned(),
    }
}

/// Note the `Code` variants a case is about to execute.
///
/// Called from [`Harness::run_all`](crate::Harness), which is the only public
/// way into the harness and therefore the single point every case in this
/// binary passes through — the same argument [`record`] rests on, one level
/// up so that it catches the 64-bit cases too.
///
/// It decodes **the bytes the case hands both engines**, at the bitness the
/// case runs at, and records every instruction in them. Three consequences,
/// each deliberate:
///
/// * A roster nobody registered anywhere is still counted, because there is no
///   registry — the record is taken from the bytes.
/// * A branch or x87 *sequence* records its scaffolding as well as the
///   instruction it is named for. That is not padding of the number: every
///   byte in a case's blob executes on both engines and its effect on
///   architectural state is compared, so a wrong `Mov_r64_imm64` fails the case
///   that uses one. It is nonetheless weaker coverage, so a variant executed as
///   a case's *whole* blob is marked with [`SOLO_MARKER`] as well, and the
///   report prints both numbers rather than one that conflates them.
/// * The bitness decides the tag, so a Mode32 case's `Code` is compared against
///   `isa_surface.expected`'s `CODE32` rows and a 64-bit case's against
///   `CODE64`. The same bytes are a different `Code` at the two bitnesses,
///   which is the whole subject of `decode.rs`.
pub(crate) fn record_codes(insn: &[u8], mode32: bool) {
    if std::env::var_os(CENSUS_ENV).is_none() {
        return;
    }
    append(&code_census_lines(insn, mode32));
}

/// The census lines one case's blob produces — [`record_codes`] with the file
/// taken out of it.
///
/// Split out so the **marking** can be unit-tested, which is the hole the
/// review found: nothing exercised `record_codes` at all, and changing
/// `rows.len() == 1` to a bare `true` marked every row solo, took `solo64` up
/// to equal the covered count, made the third floor permanently vacuous — and
/// left all nineteen census tests passing. Only the *deflating* direction was
/// guarded: `false` failed loudly, `true` did not, and `true` is the direction
/// someone making a red build green would reach for.
///
/// [`tests::a_lone_instruction_is_marked_solo_and_a_sequence_is_not`] is the
/// unit test that now fails for that mutation, and the non-empty check on the
/// sequence-only set in [`the_oracle_covers_what_it_claims_to`] is the second,
/// end-to-end guard on the same property.
fn code_census_lines(insn: &[u8], mode32: bool) -> String {
    let (bitness, tag) = if mode32 {
        (32, "CODE32")
    } else {
        (64, "CODE64")
    };
    let mut decoder = Decoder::with_ip(bitness, insn, 0, DecoderOptions::NONE);
    let mut rows = Vec::new();
    while decoder.can_decode() {
        let decoded = decoder.decode();
        // A blob that does not decode cleanly is a bug in the case, not a
        // coverage row: `INVALID` names no encoding, so recording it would put
        // a name in the census that no `isa_surface.expected` row can match.
        if decoded.code() != Code::INVALID {
            rows.push(format!("{tag} {:?}", decoded.code()));
        }
    }
    let alone = rows.len() == 1;
    let mut text = String::new();
    for row in rows {
        text.push_str(&format!("{CODE_MARKER} {row}\n"));
        if alone {
            text.push_str(&format!("{SOLO_MARKER} {row}\n"));
            let hex: String = insn.iter().map(|b| format!("{b:02x}")).collect();
            text.push_str(&format!("{BYTES_MARKER} {row} {hex}\n"));
        }
    }
    text
}

/// Write straight to the process's stderr rather than through `eprintln!`.
///
/// libtest captures the print macros and swallows a passing test's output;
/// this file's whole purpose is to *report a number*, so the report has to
/// survive being emitted by a test that passes.
fn report(text: &str) {
    let _ = std::io::stderr().lock().write_all(text.as_bytes());
}

/// The command that re-takes this file's section of the census record.
///
/// Every remu64 test binary has to be built first (`cargo test -p remu64
/// --no-run`), because the hand-written census re-runs them and refuses to
/// write a number over a population it could not measure.
const BLESS_COMMAND: &str = "REMU64_CENSUS_BLESS=1 REMU64_REQUIRE_HANDWRITTEN_CENSUS=1 cargo test -p remu64 --test differential census";

/// This file's section of `remu64/tests/census.recorded` — the numbers the
/// READMEs quote — blessed from `figures` under `REMU64_CENSUS_BLESS=1`, and
/// otherwise checked against them.
///
/// Three tests here each own a subset of the section's keys (the Mode32
/// counts, the Code census, the hand-written census), so a bless merges
/// rather than replaces: `census_record::with_section_blessed` rewrites the
/// keys handed to it and keeps the rest, under one lock across the binary's
/// threads. **Every caller guards this on the host having run every case**
/// — `first_missing_feature().is_none() && host_supports_mode32()` — for the
/// reason the drift note above the floors gives: a host that skipped a roster
/// measures a smaller number that is not a regression, and a bless there
/// would write it into the authority the READMEs are held to.
///
/// A check that fails is the record disagreeing with the tree: a floor moved
/// and the record did not follow. The message quotes [`BLESS_COMMAND`], and
/// the xtask test `the_readme_numbers_are_the_recorded_ones` then names the
/// README cells that have to move with it.
fn record_figures(figures: &[(&str, String)]) {
    let path = census_record::record_path(env!("CARGO_MANIFEST_DIR"));
    let bless = std::env::var_os(census_record::REMU64_BLESS).is_some();
    match census_record::bless_or_check(
        &path,
        census_record::DIFFERENTIAL_SECTION,
        bless,
        BLESS_COMMAND,
        figures,
    ) {
        Ok(Outcome::Blessed { keys }) => report(&format!(
            "  blessed {keys} key(s) of [{}] into {}\n",
            census_record::DIFFERENTIAL_SECTION,
            path.display()
        )),
        Ok(Outcome::Checked { keys }) => report(&format!(
            "  {keys} key(s) of [{}] agree with {}\n",
            census_record::DIFFERENTIAL_SECTION,
            census_record::RECORD_RELATIVE
        )),
        Err(error) => panic!("{error}"),
    }
}

/// The note a test prints instead of touching the record on a host that did
/// not run every case.
///
/// Every path that leaves a record site without reaching [`record_figures`]
/// prints this; `no_return_leaves_the_record_unchecked_in_silence` is the
/// test that reads this file and refuses a host-feature return that does not.
fn record_not_checked(why: &str) -> String {
    format!(
        "  note: the census record ({}) was neither checked nor blessed by this test, because {why}; its numbers are taken on a host that runs every case.\n",
        census_record::RECORD_RELATIVE
    )
}

/// The distinct `test`+`case` pairs in a census file.
///
/// Split out from the spawning so the parsing can be tested against text
/// instead of against a subprocess: the properties that matter — a pair reached
/// twice counts once, a line that is not a census line is not a pair, and a
/// line with no case name still yields its test — are properties of this
/// function.
fn census_pairs(text: &str) -> BTreeSet<String> {
    text.lines()
        .filter_map(|line| line.trim_end().strip_prefix(MARKER))
        .map(|rest| rest.trim().to_string())
        .filter(|pair| !pair.is_empty())
        .collect()
}

/// The distinct test names in a census file — the pairs with the case dropped.
fn census_names(text: &str) -> BTreeSet<String> {
    census_pairs(text)
        .into_iter()
        .map(|pair| match pair.split_once(TAB_CH) {
            Some((test, _)) => test.trim().to_string(),
            None => pair,
        })
        .filter(|name| !name.is_empty())
        .collect()
}

/// The separator between a test's name and its case's, in a census line.
const TAB_CH: char = '\t';

/// How many tests `--list` says this binary has, **not counting this file's**.
///
/// libtest lists one `<name>: test` line each and then a summary line, so the
/// suffix is what identifies a row. `None` means the output was not a listing
/// at all, which is a failure rather than a count of zero.
///
/// This module's own rows are excluded because the meter is not part of what it
/// measures: none of them can ever execute a Mode32 case, so counting them
/// dilutes the printed fraction, and the dilution would get *worse* every time
/// someone added a unit test to the parser below. The review caught it as
/// "the denominator counts the meter".
fn listed_tests(stdout: &str) -> Option<usize> {
    let rows = stdout
        .lines()
        .map(str::trim_end)
        .filter(|line| line.ends_with(": test"));
    let total = rows.clone().count();
    let mine = rows.filter(|line| line.starts_with("census::")).count();
    (total > 0).then_some(total - mine)
}

/// Did the child actually run a suite? Its exit status cannot answer that —
/// one iteration per case makes most of this binary's coverage checks unmet, so
/// a *correct* census run exits non-zero — but libtest's result line can.
///
/// Both census paths require at least one completed test, not merely libtest
/// starting. A hand-written sibling additionally has to pass, and [`crate::census_sibling::child_failed`]
/// holds it to a pass.
fn ran_a_suite(text: &str) -> bool {
    text.lines().any(|line| {
        let Some(counts) = line
            .strip_prefix("test result: ok. ")
            .or_else(|| line.strip_prefix("test result: FAILED. "))
        else {
            return false;
        };
        let mut fields = counts.split("; ");
        let count =
            |field: Option<&str>, suffix: &str| field?.strip_suffix(suffix)?.parse::<usize>().ok();
        matches!(
            (count(fields.next(), " passed"), count(fields.next(), " failed")),
            (Some(passed), Some(failed)) if passed > 0 || failed > 0
        )
    })
}

/// The rows a child said on stderr it could not write to its census file
/// (`remu64::insn_census::INSN_LOST_MARKER`), each with the reason, keyed as
/// [`census_rows`] keys the rows it did write.
fn census_lost_rows(stderr: &str) -> BTreeMap<String, String> {
    stderr
        .lines()
        .filter_map(|line| {
            line.trim_end()
                .strip_prefix(remu64::insn_census::INSN_LOST_MARKER)
        })
        .filter_map(|rest| {
            let (row, why) = rest.trim().split_once(TAB_CH)?;
            let why = why.split_once(TAB_CH).map_or(why, |(_, why)| why);
            Some((row.trim().to_string(), why.trim().to_string()))
        })
        .collect()
}

/// The strict-mode variables the census sets on its child.
///
/// Derived from `xtask`'s `ORACLE_STRICT_ENV` by dropping the one entry that
/// belongs to another crate's oracle (`RDEX_REQUIRE_WIN64_ORACLE`); the
/// pinning test in `xtask` is what keeps that list honest, and
/// `every_strict_variable_this_binary_reads_is_set` below is what keeps *this*
/// one honest — it greps the directory for `REMU64_REQUIRE_` and fails if a
/// roster starts reading a variable the census does not set.
///
/// **Why the census must run strict.** A case that skips on a missing host
/// capability executes nothing, so its `Code` variants silently move from
/// partition 1 to partition 2 and the report says "not covered" about an
/// encoding that is covered on every machine that can run it. Strict mode does
/// not *make* the case run — nothing can — but it makes the child say out loud
/// which capability was absent, and [`host_has_every_gated_feature`] is what
/// stops the floor below from being compared against a number taken on a
/// machine that could not reach it.
const STRICT_ENV: &[&str] = &[
    "REMU64_REQUIRE_AVX",
    // `vex_vector_forms.rs`'s gate. A second name beside `REMU64_REQUIRE_AVX`
    // rather than a widening of it, because the 32 gather and `VPMASKMOV` rows
    // that batch closes are AVX2 while its `VMASKMOV` and plain-move rows are
    // AVX1, and a host with one and not the other would otherwise be reported
    // as missing something it has.
    "REMU64_REQUIRE_AVX2",
    // `fma.rs`'s gate, which that file had to grow: its 96 encodings went
    // through `avx::run` and so were gated on AVX, which is a different CPUID
    // bit and a generation earlier. A third name beside the two above for the
    // reason the second one is a separate name from the first.
    "REMU64_REQUIRE_FMA",
    "REMU64_REQUIRE_MODE32",
    "REMU64_REQUIRE_SSE3",
    "REMU64_REQUIRE_SSE41",
    "REMU64_REQUIRE_SSE42",
    "REMU64_REQUIRE_AVX512F",
    // `evex_forms.rs`'s per-row gate. Three names rather than one because that
    // roster derives each row's requirement from `Code::cpuid_features()`, so a
    // single variable could not say which of the four AVX-512 bits a slice was
    // missing -- and 500 rows of this census's covered count now depend on
    // them, which is the largest thing a silent skip could take away from it.
    "REMU64_REQUIRE_AVX512VL",
    "REMU64_REQUIRE_AVX512BW",
    "REMU64_REQUIRE_AVX512DQ",
    "REMU64_REQUIRE_PCLMULQDQ",
    "REMU64_REQUIRE_VPCLMULQDQ",
    "REMU64_REQUIRE_ADX",
    "REMU64_REQUIRE_MOVBE",
    "REMU64_REQUIRE_F16C",
    // `bmi_forms.rs`'s two gates. BMI1 and BMI2 are two CPUID bits and a host
    // can have one without the other, so a single name could not say which of
    // the two a skipped roster was missing.
    "REMU64_REQUIRE_BMI1",
    "REMU64_REQUIRE_BMI2",
    "REMU64_REQUIRE_SHA",
    "REMU64_REQUIRE_AES",
    "REMU64_REQUIRE_VAES",
    // `final_forms.rs`'s CX16 gate. Its own name because CX16 is its own CPUID
    // bit and a virtual machine can mask it while passing AVX through, which is
    // the one configuration where the two `CMPXCHG16B` rows silently vanish.
    "REMU64_REQUIRE_CMPXCHG16B",
    // `the_population_nothing_checks`'s gate, and the one entry here that is
    // not about a host capability at all: it turns "the sibling test binaries
    // were never built, so nothing was re-run" into a failure instead of a
    // silent no-number. It is carried on the child for the same reason as the
    // rest — the child steps aside from that test, so setting it there changes
    // nothing, and leaving it out would make this list disagree with `xtask`'s.
    REQUIRE_HANDWRITTEN_CENSUS,
];

/// What one re-run of this binary produced. Both censuses read the same run.
struct CensusRun {
    /// Every line [`record`] and [`record_codes`] wrote in the child.
    census: String,
    /// The child's `--list` output, which is the Mode32 denominator.
    listing: String,
}

/// Re-run this binary once, with one draw per case, and hand both censuses the
/// same record.
///
/// One spawn rather than one per census: a second spawn is a second population
/// to explain when the two disagree, and there is no question either census
/// asks that the other's run could not answer.
fn census_run() -> &'static CensusRun {
    static RUN: OnceLock<Result<CensusRun, String>> = OnceLock::new();
    shared_census(&RUN, collect_census)
}

fn shared_census(
    cache: &OnceLock<Result<CensusRun, String>>,
    collect: impl FnOnce() -> Result<CensusRun, String>,
) -> &CensusRun {
    // Panic at the reader, not inside the initializer: OnceLock retries a
    // panicking initializer. A refused population is a result all readers share.
    cache.get_or_init(collect).as_ref().unwrap_or_else(|error| {
        panic!("cannot use the differential census: {error}");
    })
}

fn collect_census() -> Result<CensusRun, String> {
    let exe = std::env::current_exe().map_err(|e| format!("locating the test binary: {e}"))?;
    let path = std::env::temp_dir().join(format!("remu64-census-{}.txt", process::id()));
    match std::fs::remove_file(&path) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(format!("removing stale census {}: {e}", path.display())),
    }

    let mut command = Command::new(&exe);
    command
        .env(CENSUS_ENV, &path)
        .env(CENSUS_CHILD_ENV, "1")
        // Coverage of the roster needs one draw per case, not a timing run.
        .env("REMU64_DIFF_ITERS", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for key in STRICT_ENV {
        command.env(key, "1");
    }
    let run = command
        .output()
        .map_err(|e| format!("starting the census: {e}"))?;
    let stderr = String::from_utf8_lossy(&run.stderr);
    let stdout = String::from_utf8_lossy(&run.stdout);
    let census = std::fs::read_to_string(&path);
    let _ = std::fs::remove_file(&path);
    // A one-draw run can fail reach tallies (libtest 101), but must finish.
    if !run.status.success() && run.status.code() != Some(101) {
        return Err(format!(
            "the census child exited {} instead of completing a test run",
            run.status
        ));
    }
    let lost = census_lost_lines(&stderr);
    if !lost.is_empty() {
        return Err(format!(
            "the census child could not write {} census line(s):\n  {}",
            lost.len(),
            lost.join("\n  ")
        ));
    }
    if !(ran_a_suite(&stdout) || ran_a_suite(&stderr)) {
        return Err(format!(
            "the census child exited {} but reported no completed libtest tests.\nstdout:\n{stdout}\nstderr:\n{stderr}",
            run.status
        ));
    }
    let census = census.map_err(|e| format!("reading census {}: {e}", path.display()))?;
    let combined = format!("{stdout}\n{stderr}");
    let unfinished = failed_before_finishing(&combined, &census);
    if !unfinished.is_empty() {
        let detail = unfinished
            .iter()
            .map(|name| early_panic_excerpt(&combined, name))
            .collect::<Vec<_>>()
            .join("\n  ");
        // One-draw reach tallies legitimately fail *after* the roster. Save
        // the original streams only for an early failure, not those tallies.
        let saved = crate::census_sibling::child_failed_saved(
            "remu64-diff-census",
            "early-roster",
            run.status.success(),
            &stdout,
            &stderr,
        )
        .unwrap_or_default();
        return Err(format!(
            "these tests of the census child failed before their harness finished its roster, so their remaining cases were never counted:\n  {detail}\n{saved}"
        ));
    }

    let listing = Command::new(&exe)
        .arg("--list")
        .env(CENSUS_ENV, &path)
        .env(CENSUS_CHILD_ENV, "1")
        .output()
        .map_err(|e| format!("starting the census test listing: {e}"))?;
    let _ = std::fs::remove_file(&path);
    if !listing.status.success() {
        return Err(format!(
            "census --list exited {}: {}",
            listing.status,
            String::from_utf8_lossy(&listing.stderr)
        ));
    }
    let listing = String::from_utf8(listing.stdout)
        .map_err(|e| format!("invalid census --list output: {e}"))?;
    if listed_tests(&listing).unwrap_or(0) == 0 {
        return Err("census --list reported no non-census test rows".into());
    }
    Ok(CensusRun { census, listing })
}

/// The census, and the ratchet under it.
///
/// Skipped on a host with no 32-bit code segment, exactly as every other
/// Mode32 test in this directory is: there the count is legitimately zero and
/// `REMU64_REQUIRE_MODE32=1` — which `cargo xtask gate` sets — is what makes
/// that loud instead of quiet.
#[test]
fn mode32_coverage_does_not_regress() {
    if std::env::var_os(CENSUS_CHILD_ENV).is_some() {
        // This *is* the census run. Counting from inside itself would recurse.
        // Keyed on the child marker rather than on `CENSUS_ENV`, because that
        // one used to be both the guard and `record`'s on-switch: exporting it
        // in a shell turned this whole check into a silent no-op. Only the
        // parent sets the marker, so a stray `CENSUS_ENV` can no longer
        // disable the ratchet — at worst it makes `record` also write to a
        // second file nobody reads.
        return;
    }
    if !host_supports_mode32() {
        return;
    }

    let run = census_run();
    let census = &run.census;
    let total = listed_tests(&run.listing)
        .expect("`--list` did not produce a listing, so there is no denominator");

    let names = census_names(census);
    let pairs = census_pairs(census);
    let count = names.len();
    let cases = pairs.len();

    let mut text = format!(
        "\nMode32 coverage: {count} of {total} differential tests execute a case \
         in EngineMode::Mode32 (floor {MODE32_FLOOR}), running {cases} distinct \
         cases between them (floor {MODE32_CASE_FLOOR}).\n"
    );
    for name in &names {
        let mine = pairs
            .iter()
            .filter(|p| p.split_once(TAB_CH).map(|(t, _)| t) == Some(name.as_str()))
            .count();
        text.push_str(&format!("  {name}  ({mine} cases)\n"));
    }
    if count > MODE32_FLOOR || cases > MODE32_CASE_FLOOR {
        text.push_str(&format!(
            "  note: census.rs's floors are {MODE32_FLOOR}/{MODE32_CASE_FLOOR} \
             and should be raised to {count}/{cases}.\n"
        ));
    }
    report(&text);

    assert!(
        count >= MODE32_FLOOR,
        "Mode32 coverage fell to {count} tests, below the floor of \
         {MODE32_FLOOR}. Something that used to run a case in 32-bit mode no \
         longer does; the tests that still do are:\n{}",
        names
            .iter()
            .map(|n| format!("  {n}"))
            .collect::<Vec<_>>()
            .join("\n")
    );

    // The floor the review had to add. A test can go on reaching the Mode32
    // path while its roster is gutted, and the count above cannot see that:
    // twenty of twenty-one cases were deleted from one test and it stayed
    // green. This is the one that moves when a roster shrinks.
    assert!(
        cases >= MODE32_CASE_FLOOR,
        "Mode32 case coverage fell to {cases} distinct cases, below the floor \
         of {MODE32_CASE_FLOOR}, while {count} tests still reach the path — so a \
         roster was hollowed out rather than unhooked. The cases that still run \
         are:\n{}",
        pairs
            .iter()
            .map(|p| format!("  {}", p.replace(TAB_CH, " :: ")))
            .collect::<Vec<_>>()
            .join("\n")
    );

    // The record, after the floors have had their say. The two numbers are
    // the `59 / 665` the READMEs quote beside the CODE32 covered count.
    match first_missing_feature() {
        None => record_figures(&[
            ("mode32_tests", whole(count)),
            ("mode32_cases", whole(cases)),
        ]),
        Some(missing) => report(&record_not_checked(&format!(
            "this host has no {missing}, so a roster that needs it ran no Mode32 case"
        ))),
    }
}

// ---------------------------------------------------------------------------
// The `Code` census: which of `isa_surface.expected`'s `Executes` rows have an
// oracle case behind them
// ---------------------------------------------------------------------------

/// The `Code` rows a census file records, as `isa_surface.expected` keys.
///
/// Split out from the spawning for the same reason [`census_pairs`] is: the
/// properties that matter — a variant reached by twenty cases is one row, a
/// line that is not a code-census line is not a row, and the two bitnesses do
/// not merge — are properties of this function and are tested against text.
fn code_rows(text: &str) -> BTreeSet<String> {
    rows_marked(text, CODE_MARKER)
}

/// The rows some case executed as its **whole** blob. A subset of
/// [`code_rows`] by construction. See [`SOLO_MARKER`].
fn solo_rows(text: &str) -> BTreeSet<String> {
    rows_marked(text, SOLO_MARKER)
}

/// The `CODE64` encodings a case ran **as its own subject**, keyed by `Code`
/// name and holding every distinct blob that did so.
///
/// This is the twin relation, and it is generated: the key is the same `Code`
/// string `isa_surface.expected` uses at both bitnesses, so a reader follows
/// `CODE32 Add_rm32_r32` to `CODE64 Add_rm32_r32` by reading it, and the value
/// is the bytes that `CODE64` case handed the silicon.
///
/// A `Code` with several cases contributes several blobs and the probe must
/// agree on **all** of them, capped at [`TWIN_BLOBS_PROBED`] so that a family
/// with a hundred cases cannot make the census cost a hundred times more than
/// its neighbour. Sorted, so the cap takes the same blobs on every run.
fn twin_bytes(text: &str) -> BTreeMap<String, BTreeSet<Vec<u8>>> {
    let mut out: BTreeMap<String, BTreeSet<Vec<u8>>> = BTreeMap::new();
    for line in text.lines() {
        let Some(rest) = line.trim_end().strip_prefix(BYTES_MARKER) else {
            continue;
        };
        let mut it = rest.trim().split(' ');
        let (Some(tag), Some(name), Some(hex)) = (it.next(), it.next(), it.next()) else {
            continue;
        };
        if tag != "CODE64" || hex.len() % 2 != 0 || hex.is_empty() {
            continue;
        }
        let Some(bytes) = (0..hex.len() / 2)
            .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok())
            .collect::<Option<Vec<u8>>>()
        else {
            continue;
        };
        out.entry(name.to_string()).or_default().insert(bytes);
    }
    out
}

/// How many distinct blobs of one `Code` the probe runs before it stops. See
/// [`twin_bytes`].
const TWIN_BLOBS_PROBED: usize = 4;

/// The depth at which a row counts as *deeply* probed, for
/// [`TWIN_DEEP_ROWS_FLOOR`].
///
/// Written out as a literal rather than spelled [`TWIN_BLOBS_PROBED`] on
/// purpose, and this is the whole point of it: a count of "rows probed **to the
/// cap**" where the cap is the constant being ratcheted moves with that constant
/// and therefore measures nothing. Lowering `TWIN_BLOBS_PROBED` has to fail
/// against a number that does not follow it down.
///
/// Four because that is what the probe was doing when this floor was measured.
/// Raising `TWIN_BLOBS_PROBED` without raising this leaves the floor merely
/// slack, which is safe; raising this without a measurement is not, so the floor
/// below carries the number it was measured at.
const TWIN_DEEP_DEPTH: usize = 4;

/// The floor on `(row, blob)` executions of the mode-equivalence probe.
///
/// **Why this exists.** Task 91 cut [`TWIN_BLOBS_PROBED`] from 4 to 1 and every
/// number this file prints came back byte-identical, with every test green: at
/// `0` the probe fires through [`BOUNDARY_REACHED_FLOOR`], so the ratchet family
/// separated "the probe ran nothing" from "the probe ran", and nothing separated
/// "ran once" from "ran four times". Three quarters of the probing work could be
/// deleted — to make a slow suite faster, say — with every instrument in this
/// repository reporting the coverage unchanged. Every number beside this one is
/// about *which rows were asked*, never about how hard each was asked.
///
/// A total rather than a per-row depth: most `Code`s have fewer than four
/// recorded blobs, so a per-row floor of four would be false on the majority of
/// rows. `min(blobs.len(), TWIN_BLOBS_PROBED)` summed over the probed rows —
/// less the blobs after an early disagreement, which the loop stops at and which
/// were therefore not executed — is the honest total.
///
/// **1,868 as this lands**, over the 1,575 rows the probe was asked about — so
/// the average row is asked with 1.19 blobs and the cap is what the minority
/// with more of them are carried to. That ratio is the reason a *second* floor
/// follows this one. A floor rather than a pin for [`CODE32_COVERED_FLOOR`]'s
/// reason.
///
/// **1,872 after task 97.** Six three-operand `IMUL` rows joined
/// `cases.rs::multiply` to put the product exactly on the overflow boundary
/// — see that roster's comment — and four of them are new *blobs* for
/// `Imul_r16_rm16_imm8` and `Imul_r32_rm32_imm8`, two rows that have a `CODE32`
/// twin and were previously carried to fewer blobs than the cap. No row and no
/// encoding was added to the covered set, which is exactly the distinction this
/// floor exists to make visible: the same rows, asked harder.
///
/// **1,863 after `mode32_residue.rs`**, down by nine: one execution each for
/// the nine rows [`CODE32_PROBED_FLOOR`] stopped asking. A floor that counts
/// how hard the uncovered rows were asked comes down when uncovered rows are
/// covered, and the trade is the right way round.
///
/// **1,879 after `vex_shift_count.rs`**, up by sixteen: the eight VEX
/// scalar-count shifts at xmm and ymm, each a `Code` that `avx.rs` already
/// covers with a register count and that now has a second blob with the count
/// in memory — `vpsllw xmm0, xmm1, [rsp+X87_SRC_A]` against `vpsllw xmm0,
/// xmm0, xmm1`. Same shape of move as task 97's: no row and no encoding joined
/// the covered set, and the sixteen `CODE32` twins are asked with one more
/// blob apiece, this one exercising the memory-operand path in both modes.
/// Sixteen rather than fifteen, which is what a first reading of the run
/// said: the "before" that read 1,864 had been taken with a probe module in
/// the tree whose one blob was already the `Vpsllw_xmm` half of this delta.
///
/// **1,872 after `mode32_blind.rs` landed beside it**, down by seven from the
/// 1,879 above for the rule the 1,863 step states: one execution each for the
/// seven rows that file covers with Mode32 cases and the probe therefore
/// stops asking. The two waves moved this number in opposite directions in
/// the same day — sixteen up for blobs added, seven down for rows closed —
/// and the merged tree is where the census measured 1,872.
///
/// **1,880 after `legacy_shift_count.rs`**, up by eight: the eight legacy
/// `P{SLL,SRL,SRA}{W,D,Q} xmm, xmm/m128` rows, each a `Code` that
/// `packed.rs::packed_shift` already covers with a register count and that
/// now has a second blob with the count in memory — `psllw xmm0,
/// [rsp+X87_SRC_A]` against `psllw xmm0, xmm1`. The `vex_shift_count.rs`
/// step again, for the other reader — the eight legacy forms go through
/// `packed_misc.rs::packed_shift_count`, not `read_vex_shift_count`, and had
/// no memory-count blob of their own: no row and no encoding joined the
/// covered set, and the eight `CODE32` twins are asked with one more blob
/// apiece, this one exercising the memory-operand path in both modes.
const TWIN_PROBE_EXECUTIONS_FLOOR: usize = 1880;

/// The floor on rows the probe ran to [`TWIN_DEEP_DEPTH`] blobs or more.
///
/// The execution total above can in principle be held up by breadth — more rows
/// asked, each asked shallowly — which is the substitution that would make the
/// depth loss invisible again. This one cannot be: it counts rows individually
/// carried to four distinct blobs, and no number of one-blob rows adds to it.
/// It is the ratchet that speaks for itself, in task 91's §4 sense: it is not
/// merely sensitive to a lowered cap, it is *the* thing a lowered cap moves.
///
/// **33 as this lands** — every row in the population that has four distinct
/// recorded blobs and agreed on all four. Small, and load-bearing precisely
/// because it is: 33 is the entire difference between a cap of 4 and a cap of 3,
/// and at a cap of 3 this number is **zero**, because no row can then be carried
/// to four. It is the one quantity in this file that a lowered cap cannot leave
/// standing.
const TWIN_DEEP_ROWS_FLOOR: usize = 33;

fn rows_marked(text: &str, marker: &str) -> BTreeSet<String> {
    text.lines()
        .filter_map(|line| line.trim_end().strip_prefix(marker))
        .map(|rest| rest.trim().to_string())
        .filter(|row| row.contains(' '))
        .collect()
}

/// Where `isa_surface.expected` is, from this test binary.
///
/// `pub(crate)` because `evex_forms.rs` reads the same file for the same reason
/// this module does: its roster is the census's own EVEX gap list, and a second
/// copy of the path would be a second thing to keep in step.
pub(crate) fn expected_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("isa_surface.expected")
}

/// `isa_surface.expected`'s rows, keyed exactly as [`code_rows`] keys the
/// census's: `"<TAG> <Code>"` mapped to the classification word.
///
/// Only the first word of the classification is kept, because that is the part
/// the partition depends on: `RefusedByGuard [Avx512F]` and
/// `DecoderRejects [encode]` differ from each other in ways this file has no
/// opinion about, and both differ from `Executes` in the one way it does.
fn expected_surface(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut it = line.splitn(4, ' ');
        let (Some(tag), Some(key), Some(class)) = (it.next(), it.next(), it.next()) else {
            continue;
        };
        if tag != "CODE64" && tag != "CODE32" {
            continue;
        }
        out.insert(format!("{tag} {key}"), class.to_string());
    }
    out
}

/// One reason a `Code` that dispatches will never have an oracle case behind
/// it.
///
/// The point of the type is the `reason` field. An exemption list with no
/// reasons is a second allowlist beside a generated artefact — this project's
/// most-repeated defect — so every row this mechanism removes from the gap list
/// has to say, in the report it prints, what removed it and why. `covers` is a
/// predicate over `Code` rather than a list of names because the classes are
/// hundreds of rows wide (200-odd MMX encodings, by iced's own operand
/// metadata) and a hand-typed list of those is precisely the artefact that
/// decays. The mirror hazard is why `avx.rs` now holds an *empty* list: a
/// predicate is also the cheapest way to remove five hundred rows on a reason
/// that fits none of them.
///
/// The predicate's hazard is the mirror of the list's: a predicate that is too
/// broad quietly exempts a real gap. Three things hold it down, and all three
/// are checked below — every exemption must capture at least one row, no two
/// may capture the same row, and the total is under a **ceiling** that a
/// widened predicate walks straight into.
pub(crate) struct Exemption {
    /// Short name of the class, for the report.
    pub(crate) label: &'static str,
    /// Why no oracle case can ever cover these.
    pub(crate) reason: &'static str,
    /// Which `Code` variants it captures.
    pub(crate) covers: fn(Code) -> bool,
}

/// Every exemption in the tree, collected from the module that owns the fact.
///
/// Deliberately not written here: each class is exempt because of something
/// that is *true of a roster*, and the roster is where that truth is already
/// argued at length. Putting the reasons here instead would create the second
/// list beside the first that this directory keeps being bitten by.
pub(crate) fn exemptions() -> Vec<&'static Exemption> {
    crate::oracle::ORACLE_EXEMPTIONS
        .iter()
        .chain(crate::packed::ORACLE_EXEMPTIONS)
        .chain(crate::avx::ORACLE_EXEMPTIONS)
        .chain(crate::final_forms::ORACLE_EXEMPTIONS)
        .chain(crate::x87::ORACLE_EXEMPTIONS)
        .chain(crate::xsave::ORACLE_EXEMPTIONS)
        .collect()
}

/// Every `Code` variant, by the debug name `isa_surface.expected` keys on.
fn codes_by_name() -> BTreeMap<String, Code> {
    Code::values().map(|c| (format!("{c:?}"), c)).collect()
}

/// The host features some roster in this directory gates its cases on, and
/// whether this machine has each.
///
/// **This list is derived, not remembered.** A feature belongs here exactly
/// when some file in this directory gates a case on it — that is what the
/// sentence above says, and
/// [`first_missing_feature_lists_exactly_the_features_this_directory_gates_on`]
/// is what makes it true, by walking the directory for
/// `is_x86_feature_detected!` the way a human would `grep` before editing this
/// array. It also requires a `REMU64_REQUIRE_*` variable behind each name, for
/// the reason the whole skip-is-loud design exists.
///
/// Both halves are there because both had already broken. `"fma"` was checked
/// here with **no** `REMU64_REQUIRE_FMA` anywhere in the tree and no roster
/// skip in front of it: `fma.rs` went through `avx::run`, which gates on AVX.
/// So on a host with AVX and without FMA the strongest CODE64 floors were
/// skipped and no variable existed that could make that loud — measured, by
/// forcing `("fma", false)` and setting [`CODE64_COVERED_FLOOR`] to 999999, at
/// which the test reported the real 2,283 and **passed**. That is `9b9e0c9`'s
/// AVX-512 defect again under a different feature name. In the other
/// direction, `"adx"` gates a real roster in `cases.rs` with a real
/// `REMU64_REQUIRE_ADX` and was **absent** from this array, so an ADX-less host
/// compared the floors against a count that was legitimately short.
fn gated_features() -> [(&'static str, bool); 21] {
    [
        ("avx", is_x86_feature_detected!("avx")),
        // `final_forms.rs`'s two `CMPXCHG16B` rows. Universal on silicon that
        // has AVX and *not* universal on a virtual machine, which can mask CX16
        // and pass AVX through.
        ("cmpxchg16b", is_x86_feature_detected!("cmpxchg16b")),
        // The two `bmi_forms.rs` gates its 39 rows on. Same reason as every
        // other entry: 26 CODE64 and 13 CODE32 rows of the floors below are
        // unreachable on a host without them.
        ("bmi1", is_x86_feature_detected!("bmi1")),
        ("bmi2", is_x86_feature_detected!("bmi2")),
        ("avx2", is_x86_feature_detected!("avx2")),
        // `fma.rs`'s 96 encodings, in all four rounding modes. It has a gate of
        // its own — `host_has_fma` — because it had to grow one: this entry
        // named a feature nothing skipped on, so the FMA cases ran on a host
        // without FMA and the only thing switching off was the census's floors.
        ("fma", is_x86_feature_detected!("fma")),
        // `cases.rs`'s `ADCX`/`ADOX` roster. Added here by the test below,
        // which found it gated with its own `REMU64_REQUIRE_ADX` and missing
        // from this array — the mirror of the `fma` entry's defect.
        ("adx", is_x86_feature_detected!("adx")),
        ("movbe", is_x86_feature_detected!("movbe")),
        ("f16c", is_x86_feature_detected!("f16c")),
        // The four `evex_forms.rs` gates its 500 rows on, per row. They are
        // here for this function's stated reason and no other: the covered
        // floors below moved by 500 when that roster landed, and a host without
        // AVX-512 legitimately cannot reach any of them, so comparing against
        // the floor there would be red for a reason that is not a regression.
        ("avx512f", is_x86_feature_detected!("avx512f")),
        ("avx512vl", is_x86_feature_detected!("avx512vl")),
        ("avx512bw", is_x86_feature_detected!("avx512bw")),
        ("avx512dq", is_x86_feature_detected!("avx512dq")),
        ("sse3", is_x86_feature_detected!("sse3")),
        ("sse4.1", is_x86_feature_detected!("sse4.1")),
        ("sse4.2", is_x86_feature_detected!("sse4.2")),
        ("aes", is_x86_feature_detected!("aes")),
        ("vaes", is_x86_feature_detected!("vaes")),
        ("sha", is_x86_feature_detected!("sha")),
        ("pclmulqdq", is_x86_feature_detected!("pclmulqdq")),
        ("vpclmulqdq", is_x86_feature_detected!("vpclmulqdq")),
    ]
}

/// The first feature of [`gated_features`] this machine does not have that is
/// **not** an AVX-512 bit.
///
/// The floors above the census's first return are there because of one
/// sentence, from the EVEX review (`9b9e0c9`): no CODE32 row and no non-EVEX
/// CODE64 row needs AVX-512, so a host without it must not be able to switch
/// them off. That sentence is about four of the seventeen names in
/// [`gated_features`] and was implemented as a hoist above *all* of them, which
/// is a different and false claim — "not an EVEX encoding" is not "gated on
/// nothing". `bmi_forms.rs` closes 26 CODE64 and 13 CODE32 non-EVEX rows behind
/// `REMU64_REQUIRE_BMI1`, `vex_vector_forms.rs` 68 and 39 behind AVX2 and
/// `strings.rs` its `PCMPxSTRx` family behind SSE4.2. Measured, by forcing the
/// BMI1 gate absent the way the review forced AVX-512 absent: the non-EVEX
/// floor goes red at 1,773 against 1,781 and the CODE32 floor at 483 against
/// 496, on a host that is merely older. Red for a reason that is not a
/// regression, which is the whole thing `first_missing_feature` exists to
/// prevent — and which the hoist re-created for every feature but the four it
/// was about.
///
/// So this is the predicate those floors actually wanted: everything present
/// except, possibly, AVX-512.
fn first_missing_non_avx512_feature() -> Option<&'static str> {
    gated_features()
        .into_iter()
        .filter(|(name, _)| !name.starts_with("avx512"))
        .find(|(_, present)| !present)
        .map(|(name, _)| name)
}

/// The first feature of [`gated_features`] this machine does not have.
///
/// The floors below are a statement about a machine that can run every case.
/// On a machine that cannot, the covered set is legitimately smaller and
/// comparing it against a floor would be red for a reason that is not a
/// regression — the same argument `avx.rs` and `mode32.rs` already make one
/// roster at a time, made once for the whole census.
fn first_missing_feature() -> Option<&'static str> {
    gated_features()
        .into_iter()
        .find(|(_, present)| !present)
        .map(|(name, _)| name)
}

/// The floor on distinct `CODE64` `Code` variants the oracle executes.
///
/// **Not** a floor on rosters, tests or cases, and that distinction is the
/// whole reason this number exists rather than a count of files: a roster can
/// be hollowed out to one case and still reach every test in it, which is the
/// mutation that falsified the first version of this file's Mode32 counterpart.
/// A floor on `Code` variants moves the moment an encoding stops being
/// executed, whatever else stays the same.
///
/// Raise it — never lower it.
///
/// 1,374 after the ALU operand-form batch; 1,472 after `shift_cond_forms.rs`
/// closed the 98-row shift/rotate, `CMOVcc` and `SETcc` gap; 1,972 after
/// `evex_forms.rs` closed all 500 plain EVEX.128/256 rows in one wave — the
/// largest single movement this floor has had, and the reason `avx512f`,
/// `avx512vl`, `avx512bw` and `avx512dq` had to join `first_missing_feature`
/// above. 2,000 after `bmi_forms.rs` closed all 26 `CODE64` BMI1/BMI2 rows —
/// 28, in fact, because two rows nothing had ever run solo (`Mov_r32_imm32` and
/// `Pushq_imm32`) are covered as scaffolding by that file's sequence preambles.
/// 2,068 after `vex_vector_forms.rs` closed all 68 `CODE64` vector-VEX rows —
/// the gathers, the mask-moves, the `r64` sign-mask forms and the memory forms
/// of the plain VEX moves — in one wave.
///
/// **2,264, and that is every `Executes` row at `CODE64` that is not exempt.**
/// The final gap batch closed the remaining 196 - 166 in `final_forms.rs` and
/// 30 in `x87.rs` - and the `CODE64` gap list is empty for the first time. So
/// this floor and the exempt ceiling below now partition the whole claimed set,
/// and any future `Executes` row lands in the gap list the moment it appears.
///
/// **2,271 after the review of that batch**, which is the only way this number
/// and the ceiling below ever move together: seven rows came *out* of an
/// exemption because its reason was measurably false for them, and were covered
/// instead. They are the read direction of the segment registers -- `PUSH FS`,
/// `PUSH GS` at both widths and `MOV r/m, Sreg` at all three operand sizes --
/// and `final_forms.rs`'s `the_segment_reads` is what runs them.
///
/// **And 2,271 still, over a claimed set that grew to 2,409 — so the partition
/// no longer held and the gap list was no longer empty.** P1.14 set
/// `CPUID.(01H):ECX` bit 26 and `CPUID.(0DH,1):EAX` bit 1, which brought the
/// XSAVE family in at once: `Xsave_mem`, `Xsave64_mem`, `Xsavec_mem`,
/// `Xsavec64_mem`, `Xrstor_mem`, `Xrstor64_mem` and `Xgetbv` are seven
/// `Executes` rows that arrived with no case behind them. **This floor was
/// deliberately not raised for that** — it is a floor on rows *covered*, and
/// nothing was covered; raising it would have been inventing coverage, and
/// lowering it would be the thing a floor exists to prevent. What the seven
/// rows did instead is appear in the gap list, which is where an unwritten
/// case belongs, and the alternative — leaving a CPUID bit clear over four
/// instructions that dispatch — is the dishonesty the bit exists to prevent.
///
/// **2,277, and the CODE64 gap list is empty again.** P1.15 wrote six of those
/// seven: `xsave.rs` runs `XSAVE`, `XSAVE64`, `XSAVEC`, `XSAVEC64`, `XRSTOR`
/// and `XRSTOR64` through the save/destroy/restore/save round trip that makes
/// an 832-byte image comparable, with the erasure bisected down to `FIP[31:0]`
/// and the request mask varied across the save, the restore and the second
/// save. The seventh, `Xgetbv`, is an exemption in the same file and moves the
/// ceiling below by one — which is the only way this floor and that ceiling
/// move together in the same direction, and it is why 2,277 + 132 is again the
/// whole claimed set. Six covered, one exempt, seven rows.
///
/// **2,281 after P1.16**, and this is the third time the floor and the ceiling
/// below have moved together. Like the first of the three — the segment reads —
/// they move in *opposite* directions, rows leaving an exemption and becoming
/// covered, rather than P1.15's split of a family. What is new is the reason:
/// the first two exemptions were falsified about the *instructions*, and this
/// one was falsified about the **harness**. `UD2`
/// and the three `IRET` widths were four of the seven `CODE64` rows of the
/// `faults inside the stub` exemption, whose reason was that an exception
/// raised by the stub kills the test process. `veh.rs` catches it instead and
/// `faults.rs` runs the four; the covered floor moves by four and the exempt
/// ceiling by the same four.
///
/// **2,279, and the exemption ceiling 130, when the FPU stack widened to eighty
/// bits.** `FLD m80fp` and `FSTP m80fp` moved from the exemptions to the covered
/// rows in one change — the second time this floor and that ceiling have moved
/// together, and the first time in *opposite* directions by the same two rows.
/// That is the shape to want: the exemption's reason was a property of remu64
/// (an `f64` register cannot round-trip an 80-bit value), and it came off by
/// changing remu64 rather than by writing a case that had always been possible.
///
/// **2,283 with both landed in the same batch.** The two waves moved this floor for
/// unrelated reasons -- four rows out of a harness exemption, two out of an
/// engine-shaped one -- and the sum is what the census measures, not what either
/// wave predicted alone.
///
/// **2,410 since task MMX**: 103 MMX rows, the 91 the MMX exemption held and
/// the twelve that `CPUID.(01H):EDX[23]` brought into the claimed set.
const CODE64_COVERED_FLOOR: usize = 2410;

/// The part of [`CODE64_COVERED_FLOOR`] that does **not** depend on AVX-512, and
/// therefore holds on every host this suite runs on.
///
/// It is a floor on the rows whose `Code` is **not** `EVEX_*`, and 1472 is what
/// that count is today — which happens to equal the total before the EVEX batch,
/// because that batch added only EVEX rows. Counting this way rather than
/// lowering the total is deliberate and was measured: a lowered total leaves
/// slack, because on a host missing only `avx512f` some EVEX rows still run.
/// See the assertion at the bottom of this file.
///
/// 1,500 after `bmi_forms.rs`: BMI1 and BMI2 are not AVX-512, so all 28 of its
/// `CODE64` rows are non-EVEX and every one of them belongs here.
///
/// 1,568 after `vex_vector_forms.rs`, for the same reason: all 68 of its rows
/// are `VEX_*`, so every one of them holds on a host with AVX2 and no AVX-512.
///
/// 1,764 after the final gap batch: not one of its 196 rows is an EVEX
/// encoding - they are the `moffs` moves, the fences, the divides, the stack
/// forms, the legacy SSE transfers and the x87 tail - so every one of them
/// belongs here and the two floors move by the same 196.
///
/// 1,771 after that batch's review added the seven segment-read rows, which are
/// not EVEX either and are gated on nothing at all. Measured, not derived: the
/// floor was set to an impossible number on purpose and the assertion at the
/// bottom of this file reported the count back as 1,771.
///
/// 1,777 after `xsave.rs`'s six. None of them is an EVEX encoding and none
/// needs an AVX-512 bit — what those cases do need is AVX, for the `.wide()`
/// transfer that seeds all sixteen upper halves, and `avx` is the first name
/// in `first_missing_feature` rather than one of the four that gate only the
/// EVEX roster. Measured the same way as the 1,771: the floor was raised and
/// the assertion at the bottom of this file reported the count back.
///
/// 1,781 after `faults.rs`'s four. `UD2` and the three `IRET` widths are legacy
/// one- and two-byte encodings; none of them is EVEX and none needs any host
/// feature at all, so both floors move by the same four.
///
/// **Raise this only onto a number measured where it is checked**, which is a
/// host missing nothing but AVX-512 -- not this one, unless this one is that.
/// It is checked above the `first_missing_feature` return, so it must sit on a
/// figure a machine without the EVEX rosters still reaches. The census's drift
/// note leaves it out for exactly that reason: the note is taken on a complete
/// host, and a complete host's number is an upper bound here, not a target.
///
/// **1,783, which is that figure, measured**: with all four AVX-512 bits forced
/// absent -- the weakest host in the class, since a host missing only `avx512vl`
/// still runs 36 of the EVEX rows -- the non-EVEX covered count is 1,783,
/// exactly what a complete host measures, because no EVEX case contributes a
/// non-EVEX row. It sat at 1,781 against that, which is two rows of loss this
/// floor would have tolerated. A floor and not a pin, so a wave that raises the
/// number is not a red build -- and a wave that moves this one owes the reader
/// the machine the new number came off.
const CODE64_COVERED_FLOOR_ANY_HOST: usize = 1783;

/// The same for `CODE32`, which only a Mode32 case can reach.
///
/// 55 until `shift_cond32.rs` ran the `CODE32` twins of that batch — 128 rows,
/// which is why this moved further in one commit than it had in every commit
/// before it. 196 after `bmi_forms.rs` ran the thirteen `CODE32` BMI rows.
///
/// 235 after `vex_vector_forms.rs` ran the 39 `CODE32` vector-VEX twins its
/// batch has — 39 rows and 40 encodings, the extra being the `Mov_rm32_imm32`
/// preamble of its `VLDMXCSR` sequence, which nothing had run in this mode.
/// Not 68: a compatibility-mode excursion carries no YMM upper half, so every
/// 256-bit row of that batch is out of reach until the Mode32 oracle grows
/// one. That file's `mode32_roster` names the boundary in full.
///
/// 290 after `final_forms.rs`'s 55 `CODE32` twins - the fences and their
/// aliases, the flag instructions, the accumulator sign-extensions, the `NOP`s,
/// `NOT`, `XCHG`, `XLAT` and the six divides. The divides are the ones that
/// matter beyond the count: they are what makes "`Case::divides` is honoured in
/// both modes" a measurement rather than a claim.
///
/// **345 after `mode32_forms.rs`**, which is X9's no-twin batch: 51 rows the
/// twin rule can never reach because there is no `CODE64` row of the same
/// `Code` to compose with, plus four scaffolding rows its sequences pick up
/// (`Add_EAX_imm32`, `Sub_rm32_imm8`, `Xor_rm32_r32` and `Mov_rm32_imm32` in
/// this mode).
///
/// **496 after `x87_mode32.rs` and `stack32.rs`'s `POPFW` pair.** 146 of the
/// 151 are x87 rows and were the largest block of X9's residue; the other five
/// are `POPFW` and the four rows the x87 sequences pick up as scaffolding
/// (`Fnstsw_AX`, `Fnstcw_m2byte`, `And_AX_imm16` and `Mov_rm16_imm16`), which
/// were twin-covered before and are covered now — see
/// [`CODE32_TWIN_FLOOR`], which had to come *down* by exactly those four.
/// **514 after task 114**, which closed 16 of the 74 residue rows with cases
/// that run in the mode. Six are the `moffs` block — the whole of the census's
/// `not-the-same-encoding` class, which is now empty — and ten are `PUSH Sreg`:
/// `Pushd_CS`/`SS`/`DS`/`ES`/`FS`/`GS` and `Pushw_CS`/`SS`/`DS`/`ES`. The other
/// two rows of the 18 (`Pushw_FS`, `Pushw_GS`) were twin-covered already and
/// moved up into this count; see [`CODE32_TWIN_FLOOR`], which is the floor they
/// left.
/// **577 after `mode32_residue.rs`**, which ran the last nine reachable residue
/// rows in the mode -- `Ud2`, `Iretd`, `Iretw`, `Ldmxcsr_m32`, `Xsave_mem`,
/// `Xsavec_mem`, `Xrstor_mem` and the two `EVEX_Vpcmpeqb_kr_k1_*` rows -- and
/// added `Fxsave_m512byte`/`Fxrstor_m512byte` in the mode on purpose although
/// they were twin-covered, because the twin rule provably cannot see what the
/// SDM says those do differently outside 64-bit mode (it did not: both were
/// wrong, and both are fixed). The other six of the fifteen are the
/// scaffolding those sequences execute, which were twin-covered before and
/// covered now; see [`CODE32_TWIN_FLOOR`]. The residue is **empty**.
/// **584 after `mode32_blind.rs`**, by seven rows that were all twin-covered
/// and are covered now, and the seven are the file's argument in miniature.
/// `VEX_Vzeroupper` and `VEX_Vzeroall` were twin-covered and wrong -- the SDM
/// confines both to `YMM0`-`YMM7` outside 64-bit mode and the handlers zeroed
/// sixteen -- and the moment the handlers were fixed the probe **rejected**
/// both rows (`CPU state differs`), which is the rule declining to close a
/// row it can now see differs; the Mode32 cases are what closed it again.
/// `Lea_r16_m` and `VEX_Vpblendvb_xmm_xmm_xmmm128_xmm` are the two whose
/// 32-bit reading differs from their 64-bit one in a register number the
/// probe never varies. `Maskmovdqu_rDI_xmm_xmm`, `Pcmpeqb_xmm_xmmm128` and
/// `Push_imm16` are the scaffolding those blobs execute. The residue is still
/// empty; what the seven measure is that the twin rule's blind spot has
/// members beyond the two `mode32_residue.rs` found.
///
/// **The residue was 98 at task MMX and is empty again since task MMX 4.1.**
/// The 98 were the MMX rows, out from under the "no MM registers" exemption
/// once MMX computed and `twin-scaffolding-only` while every MMX case was a
/// sequence. `x87_image.rs` lets an MMX instruction be a case's whole blob (an
/// `FRSTOR` of a drawn image before it, an `FNSAVE` the scratch page compares
/// after it), and the mode probe seeds the x87 file, so the twin rule reaches
/// all 98. This floor does not move: they are twin-covered, not covered.
/// **590 on 2026-12-10**, by two: `Clflush_m8` and `Clflushopt_m8`, which
/// `faults.rs`'s unmapped-line cases took off the twin rule (a pair of
/// refusals is nothing the probe compares) and `mode32_residue.rs` gives a
/// case of their own, as it did `Ud2`/`Iretd`/`Iretw`.
const CODE32_COVERED_FLOOR: usize = 590;

/// The ceiling on exempted `CODE64` rows — the floor's dual.
///
/// A floor catches coverage being removed. Nothing in a floor catches an
/// *exemption* being widened until it swallows the gap it was meant to
/// describe, which is the cheaper way to make this file report good news. So
/// the exempt count is pinned from above: widen a predicate and this fails.
///
/// It was 609 at the commit that added it, and 500 of those 609 were an EVEX
/// exemption whose stated reason was true of a different set of rows than the
/// one it removed — see `avx.rs`, which now holds the empty list and the
/// argument. Deleting it moved the ceiling by 500 and the CODE64 gap list from
/// 541 to 1041, which is the correction rather than a regression. Splitting
/// DIV/IDIV out of the faults exemption (`oracle.rs`) accounts for the rest.
///
/// **138 after the final gap batch, and 131 after the review of it.** That
/// batch is the wave that had to decide the tail rather than only cover it, and
/// every item below says *a case cannot be written*, not *we did not*. The
/// review is the wave that made one of them true: it measured the reasons, and
/// where a reason described a different set of rows than it removed, the rows
/// it did not describe left.
///
/// * **segment-register loads, 7** (`final_forms.rs`) - `MOV Sreg, r/m` and
///   `POP FS`/`GS` at both widths. This oracle transfers no segment register
///   and `X86State` has no field for one, so the *load* a case would be about
///   is invisible to it and the only thing left to compare is the stack pointer
///   a `POP` moved. **Fourteen until the review**: the read direction --
///   `PUSH FS`/`GS` and `MOV r/m, Sreg` -- was exempt on the same sentence, and
///   the sentence was false for it. Neither engine executes a selector load
///   there, the host's selectors are process constants, and seeding remu64 with
///   what the host reports is `Harness::data_base`'s shape. All seven of those
///   rows are covered now, by `the_segment_reads`, and the covered floor above
///   moved by the same seven.
/// * **far transfers, 12** (`final_forms.rs`) - `CALL`/`JMP m16:16/32/64` and
///   every width of `RETF`. The same fact at the control-flow end of it: they
///   load CS, and neither engine has anywhere to load it from.
/// * **`SGDT` and `SIDT`, 2** (`oracle.rs`) - they join `CPUID` and `RDTSC`
///   rather than staying in the gap list, and measurably: the host stores a
///   live kernel descriptor-table base that moves between boots and threads,
///   against remu64's zeroed `gdtr`/`idtr`, on every draw. That is the `RDTSC`
///   argument verbatim.
/// * **`SLDT` and `SMSW`, 6** (`oracle.rs`) - **a separate item, because the
///   fact is the opposite one.** They were counted with `SGDT`/`SIDT` on a
///   reason that said no input makes remu64's invented `CR0` equal this
///   machine's; measured, the two are *equal on every draw* -- host and remu64
///   both answer `sldt = 0x0000`, `smsw = 0x80050033`. They stay exempt because
///   the agreement is between two constants nobody is obliged to keep equal, so
///   a case would pin remu64 to this host. One exemption string covering two
///   opposite facts is the shape this branch took a Critical for, which is why
///   it is now two.
/// * **`BSWAP r16`, 1** (`final_forms.rs`) - the SDM leaves the *result*
///   undefined, and `compare` has no `Case::defined` for a register.
/// * ~~**the 80-bit x87 memory operands, 2** (`x87.rs`)~~ - **retired.**
///   `FLD m80fp` and `FSTP m80fp` were exempt because their round trip through
///   an `f64` stack was known to lose eleven bits of significand. The stack is
///   the 80-bit format itself now, the round trip is a pair of byte copies, and
///   both rows are covered by `x87::eighty_bit_memory_operands`. `x87.rs`'s
///   exemption slice is empty.
///
///   Worth keeping the entry visible: this is the only exemption on the list so
///   far that came off by **changing the engine** rather than by writing a case
///   that had always been possible. An exemption whose reason is a property of
///   remu64 is a defect with paperwork, and the paperwork is what made it
///   findable.
///
/// Nothing else moved it, and two things that might have been expected to did
/// not: `DIV`/`IDIV` were already in the gap list rather than exempt, and
/// `FNCLEX`, `FNINIT`, `FDECSTP`, `FINCSTP`, `FNSTENV m14byte`, `FXSAVE` and
/// `FXRSTOR` were prose on `x87.rs`'s "Not covered" list rather than
/// exemptions. All nine are covered now; none of them was ever counted here.
///
/// **132 after P1.15, and the one row is `XGETBV`** (`xsave.rs`), then **130**
/// when the 80-bit x87 memory forms came off — see the struck-through bullet
/// above. It is the
/// seventh of the rows `CPUID.(01H):ECX` bit 26 brought in, and the only one
/// of the seven that is here rather than covered: `XGETBV` returns `XCR0`,
/// which neither engine computes — this host's OS enabled `0xFF` and remu64
/// answers the invented `0x7` of the components it holds. That is
/// `SLDT`/`SMSW` one register along, and the exemption says so, including why
/// the obvious escape (`xgetbv; and eax, 7`, green on any host with AVX)
/// is the same defect rather than a case. **One row, not the family**: the
/// other six are oracle-covered in the file the exemption lives in, and the
/// covered floor above moved by exactly those six in the same commit. That is
/// the second time this ceiling and that floor have moved together, and both
/// times for the same reason — a wave that decided each row of a family
/// separately instead of writing one sentence over all of them.
///
/// **128 after P1.16, and the four rows are `UD2`, `IRETW`, `IRETD` and
/// `IRETQ`** (`faults.rs`). They were four of the seven `CODE64` rows of the
/// `faults inside the stub` exemption, and that exemption's reason —
/// *the stub is executed in-process, so an exception it raises kills the test
/// process instead of failing a case* — was a statement about the harness that
/// nobody had tried to falsify. A vectored exception handler (`veh.rs`)
/// falsifies it: it catches the exception, names it, and resumes at a recovery
/// pad, so "the hardware refused this encoding" is a value a case can compare
/// against remu64's `Err`. The covered floor above moved by exactly those
/// four.
///
/// **The remaining three did not move, and their reason is now a different
/// one.** `INT3`, `INT imm8` and `SYSCALL` are caught by the same handler —
/// measured, `0x80000003` and `0xC0000005`, with `SYSCALL` not faulting at all
/// — and remain uncomparable because *remu64 delegates interrupts to a hook
/// and continues*, which is a design decision rather than a missing case.
/// `INTO` is the one CODE32-only row still on the exemption list: the net is
/// now armed around the excursion, and what remains unwritten is the Mode32
/// faulting case itself. One sentence covering three different
/// facts is what this ceiling's `SLDT`/`SMSW` entry above already had to be
/// split for, and this is the same repair.
///
/// **126 once the FPU stack widened to eighty bits in the same batch.** `FLD m80fp`
/// and `FSTP m80fp` came off this list too, and they came off the way this project
/// most wants an exemption to: the reason was a property of remu64 -- an `f64`
/// register cannot round-trip an 80-bit value -- and it was removed by changing
/// remu64, not by writing a case that had always been possible. Four rows falsified
/// about the harness and two about the engine, in one batch.
///
/// **135 after task 113 implemented `LFS`, `LGS` and `LSS` (4B.6).** This is the
/// one direction a ceiling may move for a reason that is not a measurement of
/// slack: nine encodings that answered `NoArm` yesterday answer `Executes`
/// today, so nine rows entered the claimed set, and the "segment-register
/// loads" exemption already covers the two other spellings of exactly this
/// load. It is not the ceiling being loosened around a widened predicate — the
/// predicate is a named list of `Code` variants and the nine names are in the
/// diff — and the covered floor above did not move, which is the pair of facts
/// that tells the two apart. The reason those nine cannot be oracle-covered is
/// the strongest in this file, because it was measured rather than argued: the
/// sampler ran one on the host and the host kept the change.
///
/// **44 since task MMX**: the 91 MMX rows the exemption "MMX: remu64 has no MM
/// registers" held left it, because MMX computes and `mmx.rs` covers every one
/// of them. That exemption is gone; the covered floor above rose with it.
const CODE64_EXEMPT_CEILING: usize = 44;

/// The same ceiling for `CODE32`, and it is not decoration.
///
/// A ceiling on one bitness leaves a predicate free to grow along the other,
/// and the other is the bigger one here: CODE32 carries twice the gap
/// rows and 156 encodings that `Execute` at CODE32 and not at CODE64. The
/// review demonstrated it — three CODE32-only rows added to a predicate moved
/// the CODE32 exempt count and the gap list and nothing went red.
///
/// 96 is measured, not derived: 584 at the previous commit, less the 482 CODE32
/// EVEX rows the deleted exemption removed and the 6 CODE32 DIV/IDIV rows that
/// moved to the gap list.
///
/// **143 after the final gap batch, and 129 after the review of it.** The 47
/// that took it to 143 are the CODE32 halves of the same decisions the CODE64
/// ceiling above argues. An exemption is a predicate over `Code` and applies at
/// both bitnesses, so exempting `POP FS` in 64-bit mode and not in 32-bit would
/// not be a decision anybody made - which is why `final_forms.rs`'s two lists
/// name the `CODE32`-only members (`Popd_ES`, `Call_ptr1632` and their
/// neighbours) explicitly rather than leaving them to a pattern.
///
/// **The 14 that took it back down are the CODE32 read direction of the segment
/// registers**: `PUSH FS`/`GS`/`ES`/`CS`/`SS`/`DS` at both widths, and
/// `MOV r/m16, Sreg` and `MOV r32m16, Sreg`. Their CODE64 twins are covered
/// now, and the reason that had removed them was measured false, so they are
/// **gap-list rows** here rather than exempt ones - a case that is merely
/// unwritten belongs in the gap list, and the CODE32 count in
/// [`GAP_LIST_HEADER`] moved from 1,824 to 1,838 to say so. Both numbers are
/// measured from the census's own report on this tree.
///
/// **130 after P1.15's `XGETBV` exemption.** An exemption is a predicate over
/// `Code` and applies at both bitnesses, and `Xgetbv` is an `Executes` row in
/// both, so exempting it in 64-bit mode and not in 32-bit would not be a
/// decision anybody made. The reason - `XCR0` is a constant on both sides and
/// not the same one - is bitness-independent in every word of it. The family's
/// other three CODE32 rows (`Xsave_mem`, `Xrstor_mem`, `Xsavec_mem`) are **not**
/// exempt and did not move this number: they are gap-list rows, which is where
/// a case that is merely unwritten belongs. What changed for them is only
/// their reason - their CODE64 twins are covered now, so the residue calls
/// them `twin-scaffolding-only` rather than `twin-not-a-subject`.
///
/// **127 after P1.16**, and the three that left are the CODE32 rows of the
/// four `faults.rs` covers: `Ud2`, `Iretw` and `Iretd`. Not four — `Iretq` is
/// not encodable at CODE32 — which is the same name-count-versus-row-count
/// distinction the old `FAULTS_INSIDE_THE_STUB` comment had to be corrected
/// for. The three are **gap-list rows** here rather than covered ones: the
/// fault net is armed around `NativeOracle::run` and no Mode32 case can reach
/// it, so their CODE64 twins are covered and these are merely unwritten, which
/// is exactly what the gap list is for.
/// **125 once the 80-bit FPU stack retired the two `m80fp` rows here too.** A
/// ceiling that sits above the measurement is slack an exemption can grow into
/// unnoticed, so it comes down whenever the measurement does.
///
/// **131 after task 113's `LFS`/`LGS`/`LSS`.** Six rather than the CODE64 side's
/// nine, and the difference is the whole of the arithmetic: there is no 64-bit
/// destination register at bitness 32, so `Lfs_r64_m1664` and its two siblings
/// have no CODE32 row to exempt. Counting nine on both sides would have been the
/// name-count-versus-row-count mistake this file has had to correct twice.
///
/// **132 after `mode32_residue.rs`**, and the two are `Sgdt_m1632_16` and
/// `Sidt_m1632_16`: the `66`-prefixed descriptor-table stores, which exist at
/// CODE32 only and were the census's last two `no-twin-row` residue rows.
/// They joined `oracle.rs`'s `reads_host_state_remu64_does_not_model`, whose
/// argument -- a live kernel GDT/IDT base on the host against remu64's zeroed
/// one, on every draw -- is the same with a `66` in front of it and a 24-bit
/// base instead of a 32- or 64-bit one. The CODE64 ceiling did not move
/// because the two have no CODE64 row, which is why they were residue.
///
/// **46 since task MMX**: the 86 CODE32 MMX rows left the exemption with their
/// CODE64 twins. They did not become covered — see [`CODE32_COVERED_FLOOR`]
/// for where they went.
const CODE32_EXEMPT_CEILING: usize = 46;

/// What the gap list is, and the two things a planner must not read into it.
///
/// It ships at the top of the generated file rather than in a commit message,
/// because the commit message that first shipped this list got the narrative
/// wrong in a way the list itself refutes: it described the 51 shift-and-rotate
/// rows as the forms "where only the `_CL` form runs", and `Sal_rm8_CL`,
/// `Sal_rm16_CL`, `Sal_rm32_CL` and `Sal_rm64_CL` are themselves in the list.
/// A correction that lives anywhere but beside the rows is a correction the
/// next reader does not get.
///
/// Both counts below were re-taken from this tree's own gap list.
const GAP_LIST_HEADER: &str = "\
# remu64 oracle gap list: Executes rows with no differential case behind them.
#
# THE CODE64 HALF IS EMPTY. Every Executes row at CODE64 is either
# oracle-covered or carries a named exemption -- 2,281 and 128 of 2,409. If a
# CODE64 line appears below, it is a new encoding that started dispatching
# without a case, and it is the whole reason this list is still generated.
#
# It has been empty twice, and the gap between the two is the mechanism
# working rather than the list coming undone. The final gap wave emptied it at
# 2,271 and 131 of 2,402; P1.14 then set CPUID.(01H):ECX bit 26 over four
# instructions that dispatch, seven XSAVE-family rows appeared here with no
# case behind them, and P1.15 covered six of them and exempted XGETBV.
#
# P1.16 moved four rows from the second number to the first without the total
# changing: UD2 and the three IRET widths were exempt on the sentence 'a fault
# inside the stub kills the test process', and veh.rs's vectored handler makes
# that sentence false. Three of the four CODE32 twins moved the other way, out
# of the exemption and into the residue below, because the fault net is armed
# around the 64-bit stub only.
#
# The rest of the list is CODE32. It is 1,640 rows, and **74 of them are the
# work** -- the other 1,566 are TWIN-COVERED and are listed separately at the
# bottom, under their own heading, so that nobody sizes the work off a list that
# includes them.
#
# It was 1,789 and 221 before task 76. What left is x87: 146 rows, every one of
# them twin-scaffolding-only and every one of them unreachable by the twin rule
# for a structural reason rather than an accidental one -- see
# x87_mode32.rs, which runs them in the mode instead. What that wave did NOT
# move is the CODE32 solo count, and CODE32_SOLO_FLOOR says why in full: an x87
# blob of one instruction has nowhere to put its answer that this harness reads.
#
# A TWIN-COVERED row has no case of its own. What it has is a CODE64 row of the
# identical Code covered as a case's own subject -- hardware-verified, by that
# case -- plus a mode-equivalence probe that ran that case's own bytes at Mode32
# and at Mode64 in THIS RUN and found identical state. See mode_probe.rs. It is
# not coverage and it is not an exemption; it is the composition of the two
# halves, and either half failing puts the row back in the residue the same run.
#
# Each residue row carries the reason the rule does not reach it, generated:
#   no-twin-row           no CODE64 Executes row of this Code exists at all, so
#                         there is nothing to compose with. mode32_forms.rs is
#                         where the writable part of this set gets written.
#   twin-scaffolding-only the CODE64 twin is covered, but only inside somebody
#                         else's blob. Sequence-only coverage is weak coverage
#                         -- CODE64_SOLO_FLOOR exists to say so -- and leaning a
#                         second bitness on it would launder that weakness. The
#                         fix is usually to make the CODE64 twin a subject,
#                         which closes both rows at once. It is NOT always
#                         available: a family whose CODE64 cases can only be
#                         sequences -- x87, whose operands arrive through memory
#                         because the stub transfers no FPU state -- has no
#                         subject to promote, and the only way to close its
#                         CODE32 rows is to run them in the mode. That is what
#                         task 76 did with 146 of them.
#   not-the-same-encoding the bytes are not one encoding in the two modes, so
#                         the twin is a different instruction. The moffs rows
#                         live here: their absolute address is 64 bits wide at
#                         CODE64 and 32 at CODE32.
#   probe-rejected        the probe ran and remu64 does something different in
#                         the two modes. This row needs a Mode32 case.
#   probe-inconclusive    both engines refused, so nothing was compared.
#
# Read the residue with two corrections, both of which were written for the
# CODE64 half and both of which still apply here:
#
# (a) Some rows are alias noise and should be discounted before anyone sizes
#     the work: the fence rows (LFENCE/MFENCE/SFENCE, each with seven ModRM
#     aliases), the Sal_* rows (the /6 alias of SHL, the same instruction), and
#     Prefetchreserved3..7. Closing an alias closes its siblings for free, or
#     does nothing at all. Note that this correction no longer sizes anything
#     at CODE64: those 24 fence rows are covered there, and their CODE32 twins
#     are covered too.
#
# (b) Some rows are architecturally DISTINCT, not another operand form of a
#     covered row, and batching them with the operand-form work would be
#     wrong. Known members, most of which are now covered at CODE64 and remain
#     open at CODE32: Movsxd_r16_rm16 and Movsxd_r32_rm32 (which do not
#     sign-extend at all); Bswap_r16 (result undefined per the SDM, and now an
#     exemption -- see final_forms.rs); Cmpxchg16b_m128 and Cmpxchg8b_m64;
#     Lea_r16_m and Lea_r32_m (address truncated to the operand size);
#     Enterq_imm16_imm8;
#     the 12 CODE64 RCL/RCR rows (all of them the _1 and _imm8 count sources:
#     the D0/D1 _1 forms *define* OF, where the imm8 and CL forms leave it
#     undefined for a count other than 1 -- not the modulo-9/17 reduction,
#     which cases.rs already covers through the CL forms); the 16-bit stack
#     forms; and the Loop/Jecxz counter-register pairs.
#     THE 16-BIT STACK FORMS HAVE BEEN MEASURED AND THE ENTRY ABOVE IS WRONG
#     ABOUT THEM. X9 expected stack_width to separate the modes for Push_r16,
#     Pop_r16, Leavew, Enterw and their neighbours, and ran the probe instead of
#     assuming: it separates none of them. An encoding whose Code is the same at
#     both bitnesses and whose operand size is 16 moves the stack pointer by two
#     in BOTH modes, so the four-versus-eight slot never enters into it, and
#     stack_width's only effect -- masking RSP to the mode's width -- is
#     invisible for any RSP a 32-bit program could hold. The rows where the slot
#     really does differ (PUSH r32 against PUSH r64) are a different Code at the
#     two bitnesses and appear here as no-twin-row instead. See
#     mode_probe.rs::the_sixteen_bit_stack_forms_do_not_diverge.
#     VEX_Vmovsd_xmm_xmm_xmm_0F11 was on this list and has been taken off it:
#     its 0F10 twin is covered and merges identically, so the merging is
#     already hardware-proven, and the 0F11 memory form is a *store* that
#     zeroes nothing. What that row adds is which ModRM field holds the
#     destination -- operand decode, which is exactly the bulk category.
#
# SEQUENCE-ONLY rows are covered, but only as scaffolding inside some other
# case's blob, never as a case's own subject.
#
";

/// The floor on rows covered **as a case's own subject** — its whole blob —
/// rather than anywhere at all.
///
/// The covered floors above cannot see a case being deleted when the same
/// encoding also appears as scaffolding in somebody else's sequence, and that
/// is not hypothetical: removing `cases.rs`'s `add r8,r8`, the only case whose
/// whole blob is `Add_rm8_r8`, changed **nothing** — a `setter` in
/// `branches.rs` issues the same instruction on its way to setting flags. This
/// is the count that shrinks in that case. Same lesson as X1's second floor: a
/// ratchet only ratchets on the unit it counts.
///
/// 1,796 after `evex_forms.rs`: 498 of its 500 rows are a case's whole blob,
/// and the two that are not are `EVEX_Vpcmpeqb_kr_k1_{xmm,ymm}*`, whose
/// destination is a **mask register** the oracle does not transfer. Those two
/// are followed by a merge-masked `VPXORQ` so that `k1` reaches a register the
/// harness compares, which makes them sequences on purpose rather than by
/// accident. The 498/2 split is exactly why this floor is separate from the
/// covered one.
///
/// 1,822 after `bmi_forms.rs`: 26 of the 28 `CODE64` rows it added are a case's
/// whole blob, and the two that are not — `Mov_r32_imm32` and `Pushq_imm32` —
/// are its sequence preambles rather than any case's subject, which is the same
/// 498/2 distinction one wave later.
///
/// 1,889 after `vex_vector_forms.rs`: 67 of its 68 rows are a case's whole
/// blob, and the one that is not is `VEX_Vldmxcsr_m32`, which cannot be — a
/// solo `VLDMXCSR` would load MXCSR from the scratch page's RNG noise, and a
/// reserved bit set there is `#GP` on the host and a dead test process. Its row
/// is a write-load-store sequence, and the store is what makes the load
/// observable at all. The 67/1 split is again why this floor is separate.
///
/// 2,046 after the final gap batch, which is 196 rows covered and only 157 of
/// them solo - the widest split any wave has had, and deliberately so. Thirty
/// of the thirty-nine that are not solo are `x87.rs`'s, where nothing can be a
/// case's whole blob because the stack has to be built before it can be read;
/// the rest are `final_forms.rs`'s sequence rows - the eight counter branches,
/// `LDMXCSR`, and the sign-forced `MOVSX`/`MOVZX` pairs whose `or` preamble is
/// what puts the sign bit where the fill becomes observable.
///
/// 2,053 after the seven segment-read rows, every one of which is a case's
/// whole blob: a `push fs` and a `mov word [rsp+d], fs` need no preamble,
/// because the input they read is seeded into remu64 before the draw rather
/// than built by an instruction in front of them.
/// **2,058 after X9**, which is the shape of promotion this project prefers to
/// a second case: five rows that were covered only as scaffolding
/// (`And_AX_imm16`, `Test_rm8_imm8` in `alu_forms.rs`; `Mov_rm16_imm16`,
/// `Pushfw` and `Wait` in `final_forms.rs`) became a case's own subject, which
/// closes a `CODE64` solo row and its `CODE32` twin row at the same time. The
/// covered floor above does not move with them: they were already covered.
/// **2,062 after P1.16**, and all four of `faults.rs`'s rows are solo — which
/// is what [`Case::zeroing`](crate::Case::zeroing) was added for. The three
/// `IRET` cases need a null CS in the frame they pop, and the obvious way to
/// put one there is a `mov` in front of the `IRET`; that works, and it makes
/// all three sequence-only rows over a store that is part of the *input*
/// rather than part of the subject. As a post-draw constraint on the drawn
/// stack — the same shape as `Case::implicit_pointer` and `DivPlan` — the
/// blob is the instruction and this floor moves with the covered one instead
/// of lagging it.
///
/// **2,064 after task 61**, and the two rows are the same shape one family
/// along: `Fxsave_m512byte` and `Fxrstor_m512byte` were covered only inside
/// `x87.rs`'s `fxsave; fninit; fxrstor; fxsave` round trip, which is
/// scaffolding coverage of a state-save pair whose subject is the round trip
/// rather than either instruction. `faults.rs`'s two alignment rows are each
/// one instruction over an address the hardware refuses, so both rows became a
/// case's own subject. The covered floor again does not move: they were
/// already covered.
///
/// **Raise this in the same commit that moves the number.** It sits on the
/// measurement, and the report names this floor outright whenever the run
/// measures more. A floor left below its measurement
/// still passes while tolerating the loss of exactly the distance between the
/// two -- `rdex/tests/api_census.rs`'s `BINARY_FLOOR` sat at 19 against a
/// measured 21 for two commits, and writing the rule on the constant is what
/// that defect's fix did. A floor and not a pin, so a wave that raises the
/// number is not a red build.
/// **2,188 after task MMX 4.1**, by a hundred: `mmx.rs`'s
/// `mmx_alone_with_an_x87_image` runs every MMX encoding as a case's whole
/// blob between an `FRSTOR` and an `FNSAVE` (`x87_image.rs`), so rows that
/// were covered only inside sequences are now covered as subjects.
const CODE64_SOLO_FLOOR: usize = 2188;

/// The CODE32 counterpart of [`CODE64_SOLO_FLOOR`].
///
/// Historically 165, not 167: the word CL double shifts had only a
/// two-instruction case which bounded the count to 0..=15. Counts above 16
/// give an undefined result; exactly 16 is defined. The supplemental
/// `shift_cond32::word_double_shifts_at_defined_counts` now executes each
/// solo for 0..=16. The whole-suite floor requires a whole-suite measurement.
///
/// 178 after `bmi_forms.rs`, whose thirteen `CODE32` rows are each a case's
/// whole blob.
///
/// 216 after `vex_vector_forms.rs`: 38 of its 39 `CODE32` rows are a case's
/// whole blob, and the one that is not is `VEX_Vldmxcsr_m32` — for the reason
/// its `CODE64` twin is not either, set out on [`CODE64_SOLO_FLOOR`].
///
/// 271 after `final_forms.rs`'s 55 `CODE32` twins, every one of which is a
/// single-instruction blob: that roster has no sequences at all, because the
/// one thing in it that needed a preamble in 64-bit mode - the counter
/// branches - is `counters32.rs`'s subject in this mode already.
///
/// 282 after `mode32_forms.rs`. Eleven of its 51 rows are a case's whole blob —
/// the eight `82` aliases, `INC r16`, `DEC r16` and the `66`-prefixed `ARPL` —
/// and the other forty are not, because a branch needs arms to record which way
/// it went and an indirect transfer needs the `call $+0; pop` that reads its own
/// EIP. That 11/40 split is the widest any wave has had and is why this floor
/// is separate from the covered one.
///
/// **Still 282 after task 76, and deliberately.** That wave closed 151 `CODE32`
/// rows and not one of them is a case's own subject, because for the family it
/// closed there is no such case to write: the oracle transfers no FPU state, so
/// a blob consisting of one x87 instruction starts from `FNINIT`'s empty stack
/// and ends with its result still on the stack, where nothing this harness
/// compares can see it. Every x87 case has to build its operand and store its
/// answer, which makes the instruction under test one encoding of several in
/// the blob. That is the same fact that put those rows in the residue in the
/// first place — their `CODE64` twins are `twin-scaffolding-only` for exactly
/// this reason — so a wave closing them can move the covered floor and not this
/// one. Moving this one needs an FPU state transfer in the stub, which is a
/// change to `oracle.rs` rather than a roster.
///
/// **Raise this in the same commit that moves the number.** It sits on the
/// measurement, and the report names this floor outright whenever the run
/// measures more. A floor left below its measurement
/// still passes while tolerating the loss of exactly the distance between the
/// two -- `rdex/tests/api_census.rs`'s `BINARY_FLOOR` sat at 19 against a
/// measured 21 for two commits, and writing the rule on the constant is what
/// that defect's fix did. A floor and not a pin, so a wave that raises the
/// number is not a red build.
/// **300 after task 114**, and all eighteen of the rows it added here are a
/// case's whole blob: a `moffs` load or store carries its address in the
/// encoding and a `PUSH Sreg` reads an input the harness seeds, so neither
/// family needs a preamble to be observable. That is the same fact
/// `the_segment_reads` records one bitness up.
/// **351 after `mode32_residue.rs`**: `Ud2`, `Iretd` and `Iretw`, each a
/// `.faulting()` case whose blob is the instruction alone -- the `IRET` frames
/// plant their null CS by `Case::zeroing`, as `faults.rs` does one bitness up.
/// The file's other six rows are sequences by construction and are not here.
/// **357 after `mode32_blind.rs`**, by six: `Lea_r32_m` and `Push_rm32`, which
/// were sequence-only and are a case's whole blob under `67`; `Lea_r16_m`,
/// `VEX_Vpblendvb_xmm_xmm_xmmm128_xmm`, `VEX_Vzeroupper` and `VEX_Vzeroall`,
/// which were twin-covered and are their own subject now. The string rows are
/// not here: they were subjects already, at address size 32, and a second
/// case at address size 16 is a second case and not a second row.
/// **366 on 2026-12-10**: the two cache-line flushes, their own subject now.
const CODE32_SOLO_FLOOR: usize = 366;

/// The floor on `CODE32` rows that are **twin-covered** — X9's rule.
///
/// A third population, deliberately not folded into
/// [`CODE32_COVERED_FLOOR`]. A twin-covered row has **no case of its own**;
/// what it has is a `CODE64` twin of the identical `Code` covered as a case's
/// own subject, plus a mode-equivalence probe that ran *that case's own bytes*
/// at `Mode32` and at `Mode64` in this run and found identical state. See
/// `mode_probe.rs`.
///
/// It gets its own floor for the reason the solo floors are separate from the
/// covered ones: a ratchet only ratchets on the unit it counts, and merging
/// this into the covered number would make twin-coverage shrinking indis-
/// tinguishable from case-coverage shrinking — and would let the weaker claim
/// be read as the stronger one.
///
/// **A twin-covered row is not exempt and is not covered.** An exemption says
/// no case can be written; coverage says a comparison against silicon exists.
/// This says: a comparison against silicon exists *at the other bitness*, and
/// the two bitnesses were measured to do the same thing. If either half stops
/// being true the row is back in the gap list the same run — the `CODE64` case
/// disappearing takes its bytes with it, and a handler that gains a mode
/// dependence diverges in the probe.
///
/// 1,570 after task 61: the two `CODE64` rows that became solo subjects
/// (`Fxsave_m512byte`, `Fxrstor_m512byte` — see [`CODE64_SOLO_FLOOR`]) carry
/// their `CODE32` twins with them, because twin-coverage is computed from the
/// bytes a `CODE64` case recorded as its own subject.
///
/// **1,566 after task 76, and this is the one direction in which lowering this
/// number is not a regression.** Twin-coverage is computed over the rows that
/// are *uncovered*, so a row that gains a case of its own leaves this
/// population — upward, into [`CODE32_COVERED_FLOOR`], which moved by 151 in
/// the same run. The four are named, and each is scaffolding inside an
/// `x87_mode32.rs` sequence: `Fnstsw_AX` and `Fnstcw_m2byte` (every status- and
/// control-word read there), `And_AX_imm16` (the mask on the status word) and
/// `Mov_rm16_imm16` (the control-word store an `FLDCW` needs). They are now
/// hardware-compared *in this mode* rather than composed from the other one,
/// which is strictly the stronger claim.
///
/// The rule for the next reader, because this is the exception and not the
/// pattern: lower this floor **only** when every row that left is named and is
/// shown to have arrived in the covered set. A twin-covered row that vanished
/// any other way — a `CODE64` case that stopped being its row's own subject, or
/// a handler that gained a mode dependence the probe can see — is a regression,
/// and the assertion's own message says so.
///
/// **Raise this in the same commit that moves the number.** It sits on the
/// measurement, and the report names this floor outright whenever the run
/// measures more. A floor left below its measurement
/// still passes while tolerating the loss of exactly the distance between the
/// two -- `rdex/tests/api_census.rs`'s `BINARY_FLOOR` sat at 19 against a
/// measured 21 for two commits, and writing the rule on the constant is what
/// that defect's fix did. A floor and not a pin, so a wave that raises the
/// number is not a red build.
/// **1,564 after task 114, and this is the sanctioned direction again.** The
/// rule three paragraphs above is: lower this floor only when every row that
/// left is named and is shown to have arrived in the covered set. Two rows
/// left, they are `Pushw_FS` and `Pushw_GS`, and they are in
/// `mode32_forms.rs`'s `the_segment_pushes` — hardware-compared in this mode
/// now rather than composed from the other one. [`CODE32_COVERED_FLOOR`] moved
/// by 18 in the same run, and those two are two of the 18.
///
/// They were in that roster on purpose rather than by accident: `PUSH FS` and
/// `PUSH GS` exist in 64-bit mode and so have twins, where the other ten
/// `PUSH Sreg` rows do not, and a roster that stopped at the ten would have
/// covered four of the six segment registers at 16-bit operand size and left
/// the reader to work out why.
///
/// **1,558 after `mode32_residue.rs`**, down by six for the rule above: six
/// rows that were twin-covered are covered now, as scaffolding inside that
/// file's sequences -- `Fxsave_m512byte` and `Fxrstor_m512byte` (run in the
/// mode on purpose; see [`CODE32_COVERED_FLOOR`]), `Stmxcsr_m32`,
/// `VEX_Vmovups_ymm_ymmm256`, and the `mov`/`fld` forms those blobs use. All
/// six are in [`CODE32_COVERED_FLOOR`], which moved by fifteen in the same run:
/// nine residue rows plus these six.
/// **1,551 after `mode32_blind.rs`**, down by seven, all seven in
/// [`CODE32_COVERED_FLOOR`], which names them. Two of the seven left this set
/// *before* a case existed for them: the fixed `VZEROUPPER`/`VZEROALL`
/// handlers made the probe reject its own twin, and for one census run the
/// residue was two rather than zero. That is the shape a future engine fix
/// to a per-mode rule will take, and the answer is the one this file gave:
/// a case in the mode, not a wider exemption.
/// **1,667 after task MMX 4.1**, by the 98 MMX rows that were the whole
/// residue: their `CODE64` twins became cases' own subjects on the x87 image,
/// and the probe, which now seeds the x87 file, found every one of them
/// mode-independent. The residue is empty again.
/// **1,665 on 2026-12-10**, down two and not a loss: `Clflush_m8` and
/// `Clflushopt_m8` are in [`CODE32_COVERED_FLOOR`] now.
const CODE32_TWIN_FLOOR: usize = 1665;

/// The part of [`CODE32_TWIN_FLOOR`] that does not depend on AVX-512, and so
/// holds on every host this suite runs on.
///
/// The same argument as [`CODE64_COVERED_FLOOR_ANY_HOST`], one population
/// along, and it is needed for the same reason: twin-coverage is computed from
/// bytes recorded by `CODE64` cases, so a host missing an AVX-512 bit loses the
/// EVEX twins along with the EVEX cases, and a single number over the whole set
/// could only ever be as strong as the weakest host. Every non-EVEX twin's
/// bytes come from a case that needs no AVX-512 bit at all.
///
/// 1,090 after task 61, and the two rows it gains belong here rather than only
/// in the strict number: `FXSAVE` and `FXRSTOR` are baseline on every x86-64
/// processor — no CPUID gate in this suite covers them, and `faults.rs`'s two
/// alignment rows are ungated for that reason — so a host missing every
/// AVX-512 bit still records their bytes.
///
/// **1,086 after task 76**, by the same four rows and for the same reason
/// [`CODE32_TWIN_FLOOR`] gives: none of `Fnstsw_AX`, `Fnstcw_m2byte`,
/// `And_AX_imm16` or `Mov_rm16_imm16` is an EVEX encoding, so both numbers move
/// by the same amount.
///
/// **Raise this only onto a number measured where it is checked**, which is a
/// host missing nothing but AVX-512 -- not this one, unless this one is that.
/// It is checked above the `first_missing_feature` return, so it must sit on
/// a figure a machine without the EVEX rosters still reaches, and the
/// distance between it and what a complete host measures is that margin
/// rather than drift. The census's drift note leaves it out for exactly that
/// reason. A floor and not a pin, so a wave that raises the number is not a
/// red build -- and a wave that moves this one owes the reader the machine
/// the new number came off.
/// **1,084 after task 114**, by the same two rows and for the same reason
/// [`CODE32_TWIN_FLOOR`] gives: neither `Pushw_FS` nor `Pushw_GS` is an EVEX
/// encoding, so both numbers move by the same amount.
/// **1,080 after `mode32_residue.rs`**: four of the six rows that left
/// [`CODE32_TWIN_FLOOR`] are non-EVEX; the other two are the `VEX` `vmovups`
/// forms, which this any-host count excludes with the rest of the VEX/EVEX
/// rows.
/// **1,073 after `mode32_blind.rs`**, by the same seven rows as
/// [`CODE32_TWIN_FLOOR`] -- and three of the seven are `VEX_` rows, which
/// says something the sentence above does not: the filter behind this number
/// is `!name.starts_with("EVEX_")`, so a VEX row counts here and only an
/// EVEX one is left out. The measurement (1,080 to 1,073 for seven rows) is
/// what settles it, not either paragraph.
const CODE32_TWIN_FLOOR_ANY_HOST: usize = 1073;

/// The floor on twin-covered rows whose probe reached [`Regime::Boundary`] —
/// the ones for which the address-size mask was **exercised** rather than
/// merely not contradicted.
///
/// It is the ratchet under the trap X9 was written against: "the address-size
/// axis is one implementation, not 1,573 rows" is true, and it is exactly the
/// kind of true statement that turns into a declaration that the axis is
/// covered. This number says how many rows put a real wrapping effective
/// address through the engine, and it goes red if that stops happening.
///
/// It is much smaller than the twin-covered count, and deliberately not padded
/// to look better: reaching the wrap needs a `base + index*scale` whose sum
/// crosses 4 GiB with both registers inside 32 bits, so an encoding whose only
/// case is `[rsp+0x40]` cannot reach it at all — not because the probe is weak
/// but because such an address cannot wrap in 32-bit mode either.
///
/// [`Regime::Boundary`]: crate::mode_probe
///
/// **Raise this only onto a number measured where it is checked**, which is a
/// host missing nothing but AVX-512 -- not this one, unless this one is that.
/// It is checked above the `first_missing_feature` return, so it must sit on
/// a figure a machine without the EVEX rosters still reaches, and the
/// distance between it and what a complete host measures is that margin
/// rather than drift. The census's drift note leaves it out for exactly that
/// reason. A floor and not a pin, so a wave that raises the number is not a
/// red build -- and a wave that moves this one owes the reader the machine
/// the new number came off.
///
/// **221 is that figure, measured**, with all four AVX-512 bits forced absent:
/// a complete host reaches 261, and the 40 between them are EVEX rows whose
/// twins a host without the bits never covers. It sat at 204 against 221, which
/// is 17 rows of the address-size axis this floor would have let go quietly.
const BOUNDARY_REACHED_FLOOR: usize = 221;

/// The floor on `CODE32` rows the probe **actually ran** — the ones that had a
/// `CODE64` twin covered as a subject, so bytes existed to run.
///
/// [`CODE32_TWIN_FLOOR`] counts the rows that *passed*; this one counts the
/// rows that were *asked*, and the two catch different losses. If the bytes
/// marker stopped being written, or `Harness::run_all` stopped being the single
/// way in, every row would fall to `twin-not-a-subject` and the twin floor
/// would go red for a reason that has nothing to do with the engine's
/// behaviour. This floor is what names that case in the failure message
/// instead.
///
/// **What no floor here can catch, said out loud rather than papered over.** A
/// probe rewritten to answer `Equivalent` unconditionally is the cheapest way
/// to make this file report good news, and it moves every number in this module
/// *upwards*: a floor cannot see a count go up. A floor on rejections was tried
/// and is worse than nothing — measured, the probe rejects **zero** rows on
/// this tree, because remu64's three mode-dependent sites turn out not to be
/// reachable by any encoding that decodes identically at both bitnesses (see
/// `mode_probe.rs`'s header on `stack_width`), so such a floor would be a
/// permanent zero pretending to be a ratchet.
///
/// What guards that direction is `mode_probe.rs`'s own unit tests, and they
/// guard it end to end rather than only at the pre-checks:
/// `a_mode_dependent_execution_is_caught` runs the probe's own comparison over
/// two engines that genuinely differ and requires it to say so. Stub the probe
/// out and that test fails, along with the four that pin the pre-checks. Same
/// shape as `a_lone_instruction_is_marked_solo_and_a_sequence_is_not` guarding
/// the solo marking this rule is built on.
///
/// **1,575, and it is checked only on a host that ran every case.** It used to
/// be checked above the `first_missing_feature` return, among the floors that
/// hold without AVX-512, and it is not one of them: the rows the probe is asked
/// about are the rows a CODE64 case covers as a subject, and 500 of those are
/// EVEX. Forced absent, this number is 1,095 — so the floor of 1,574 made this
/// test red on every host without AVX-512, which is most of them. The
/// assertion's new home is beside [`CODE64_COVERED_FLOOR`], below the return,
/// and the argument is at the assertion.
///
/// **Raise this in the same commit that moves the number.** It sits on the
/// measurement, and the report names this floor outright whenever the run
/// measures more. A floor left below its measurement still passes while
/// tolerating the loss of exactly the distance between the two --
/// `rdex/tests/api_census.rs`'s `BINARY_FLOOR` sat at 19 against a measured 21
/// for two commits, and writing the rule on the constant is what that defect's
/// fix did. A floor and not a pin, so a wave that raises the number is not a
/// red build.
/// **1,567 after task 114, and this floor comes down whenever a probed row is
/// closed with a case.** The probe is run over the rows that are *uncovered*,
/// so a row that gains a case of its own stops being asked — which is the
/// [`CODE32_TWIN_FLOOR`] rule one population out, and it applies here to eight
/// rows rather than two. Six are the `moffs` block, which the probe was running
/// and **rejecting** every run as `not-the-same-encoding`; the other two are
/// `Pushw_FS` and `Pushw_GS`. All eight are in [`CODE32_COVERED_FLOOR`] now,
/// which is what makes this a promotion rather than a loss.
/// **1,558 after `mode32_residue.rs`**, by nine, for the same rule: the nine
/// probed rows it closed with cases -- six `twin-scaffolding-only` rows the
/// probe was running and *declining* every run, and the three faulting rows --
/// are in [`CODE32_COVERED_FLOOR`] and are not asked any more. The number now
/// equals [`CODE32_TWIN_FLOOR`], which is what an empty residue looks like
/// from this side: every uncovered row was probed and every probed row passed.
/// **1,551 after `mode32_blind.rs`**, by the same seven, and still equal to
/// [`CODE32_TWIN_FLOOR`]: the two `VZERO*` rows the probe rejected mid-way
/// through that file are covered by cases in the mode, so no probed row is
/// left standing rejected.
/// **1,667 after task MMX 4.1**, by the same 98, and equal to
/// [`CODE32_TWIN_FLOOR`] again: every probed row passed.
/// **1,665 on 2026-12-10**, by the same two, and equal to
/// [`CODE32_TWIN_FLOOR`] again.
const CODE32_PROBED_FLOOR: usize = 1665;

/// The floor on rows the oracle executed that are **outside the claimed set
/// because they are privileged**, each the whole blob of a `.faulting()` case
/// that both engines refused.
///
/// `tests/isa_surface.rs`'s rule 3 drops every `Code::is_privileged()`
/// encoding from the claimed set -- the CPL-0 instructions and the IOPL-gated
/// ones, `IN`/`OUT`/`CLI`/`STI` -- on the argument that all of them are
/// illegal at CPL 3, which is the privilege this engine models. That is the
/// right rule for the *surface*: a file of what dispatches has no row for an
/// encoding whose whole answer is `#GP`. It is the wrong rule for the
/// *oracle*, whose `faults.rs` exists to compare exactly that answer against
/// the silicon's, and whose fault net catches `STATUS_PRIVILEGED_INSTRUCTION`
/// like any other exception. So a privileged row the oracle executed is not
/// one of the two measurements being wrong -- the `stray` partition's
/// sentence -- it is the one class of row the two are *defined* to disagree
/// about, and this is where it is counted instead.
///
/// The count is a floor rather than a listing because of what it took to get
/// the first four: `execute_cli` and `execute_sti` flipped `IF` from the day
/// they were added until hardening wave 3, the only privileged handlers that
/// ran as if the guest were ring 0, and nothing in this file could see it
/// because rule 3 had put the rows out of the census's sight along with out
/// of the surface's. A privileged row that reaches this count was executed on
/// the host too, and the host refuses every one of them from user mode, so
/// the only way the case was green is that it declared `.faulting()` and
/// remu64 refused as well -- the pairing `faults.rs`'s header describes.
///
/// **What "refused" does and does not mean here, and the rule it puts on the
/// next row.** The harness's fault comparison accepts *any* remu64 `Err`
/// against a host fault -- `fault_divergence`'s `(true, Some(_), Some(_))`
/// arm -- and this partition sees only that a case ran the row. Neither can
/// tell `FaultsInUserMode` from `UnsupportedInstruction`: a `.faulting()` case
/// for `hlt` would be green today with remu64 answering "no handler", and
/// this line would count it beside `cli`. So **every privileged row added
/// here owes a hand-written test that pins the `FaultsInUserMode` variant**,
/// the way `tests/x86_legacy_opcodes_test.rs` does for these four; the
/// differential binary cannot see the variant and this number does not claim
/// to.
///
/// A row is counted only when the privileged encoding is the case's **whole
/// blob** (the `solo` marker): a privileged mnemonic decoded *after* the
/// instruction that actually faulted would have been run by the census's
/// decoder and compared by nobody, and a blob that faults on its first byte
/// never reaches its second. All four rows are one byte long, and the
/// requirement is asserted rather than assumed -- a privileged row that is
/// not solo is reported as such and fails the test.
///
/// **4 as this lands**: `Cli` and `Sti`, at both bitnesses
/// (`faults.rs::the_interrupt_flag_instructions`,
/// `mode32_blind.rs::cli_and_sti_fault_at_cpl3_in_the_mode`). `IN`/`OUT` are
/// not here yet: their register forms consult a hook before faulting, so the
/// row would compare a refusal the harness's `NoHooks` happens to produce, and
/// that argument has to be made in `faults.rs` before the number moves.
const PRIVILEGED_REFUSAL_FLOOR: usize = 4;

/// The `CODE64` half of [`PRIVILEGED_REFUSAL_FLOOR`], which no host capability
/// gates: a 64-bit host that can run the oracle at all can fault on `cli`.
/// **2 as this lands** -- `Cli` and `Sti` at `CODE64` -- and the reason it is a
/// separate number is [`CODE64_COVERED_FLOOR_ANY_HOST`]'s: a single floor over
/// both bitnesses could only be checked where Mode32 runs, and a floor that
/// steps aside on a host is one that has gone quiet there. Unlike that
/// precedent it **is** in the drift list: `CODE64_COVERED_FLOOR_ANY_HOST`'s
/// number must be taken on the weakest host because the EVEX rosters move it,
/// while no privileged encoding needs a CPUID feature, so the count this host
/// measures is the count every host measures.
const PRIVILEGED_REFUSAL_FLOOR_ANY_HOST: usize = 2;

/// Partition the `Executes` set by whether an oracle case executes it, and
/// hold the covered half to a floor.
///
/// This is P1.12's second half. Its first half is `tests/isa_surface.rs`: every
/// claimed `Code` classifies, and the classification matches a checked-in file.
/// `Executes` there means only "a handler ran and did not fall through" — the
/// file's own header says so, and says it is deliberately not a correctness
/// claim. This test is what says which of those rows a differential comparison
/// stands behind.
#[test]
fn the_oracle_covers_what_it_claims_to() {
    if std::env::var_os(CENSUS_CHILD_ENV).is_some() {
        return;
    }

    let run = census_run();
    let recorded = code_rows(&run.census);
    let solo = solo_rows(&run.census);
    let expected_text =
        std::fs::read_to_string(expected_path()).expect("reading tests/isa_surface.expected");
    let surface = expected_surface(&expected_text);
    let by_name = codes_by_name();
    let rules = exemptions();

    let mut text = String::from("\nOracle Code census\n");
    let mut sizes: BTreeMap<&str, (usize, usize, usize)> = BTreeMap::new();
    let mut exempt_by_rule: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let mut uncovered_rows: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let mut non_evex: BTreeMap<&str, usize> = BTreeMap::new();
    let mut stray: Vec<String> = Vec::new();
    // Rows outside the claimed set that are outside it *because they are
    // privileged*, and so are the oracle's to compare as a refusal. See
    // `PRIVILEGED_REFUSAL_FLOOR`.
    let mut privileged: Vec<String> = Vec::new();
    // Privileged rows that were run but never as a case's whole blob, which is
    // the shape a comparison cannot have reached. See the floor's doc.
    let mut privileged_in_sequence: Vec<String> = Vec::new();
    let mut contradicted: Vec<String> = Vec::new();
    let mut sequence_rows: BTreeMap<&str, Vec<String>> = BTreeMap::new();

    for tag in ["CODE64", "CODE32"] {
        let executes: BTreeSet<&String> = surface
            .iter()
            .filter(|(key, class)| key.starts_with(tag) && *class == "Executes")
            .map(|(key, _)| key)
            .collect();
        let mine: BTreeSet<&String> = recorded.iter().filter(|r| r.starts_with(tag)).collect();

        let mut covered = 0usize;
        // Covered rows that are **not** EVEX, counted separately so a floor can
        // be put under them that no host capability gates. See
        // `CODE64_COVERED_FLOOR_ANY_HOST`: every EVEX row needs some AVX-512
        // bit, every non-EVEX row needs none, and a single number over the
        // whole set can only be as strong as the weakest host.
        let mut covered_non_evex = 0usize;
        let mut sequence_only: Vec<String> = Vec::new();
        for key in executes.iter().filter(|k| mine.contains(*k)) {
            covered += 1;
            if !key.contains(" EVEX_") {
                covered_non_evex += 1;
            }
            // Covered, but never as a case's whole blob. See `SOLO_MARKER`.
            if !solo.contains(*key) {
                sequence_only.push(
                    key.split_once(' ')
                        .map(|(_, n)| n)
                        .unwrap_or("")
                        .to_string(),
                );
            }
            // An exemption says *no case can be written* for the rows it
            // captures. One that captures a row a case demonstrably executes
            // is not a narrow claim that turned out to be broad — it is a
            // false one, and it would be removing real rows from the gap list
            // somewhere else.
            let name = key.split_once(' ').map(|(_, n)| n).unwrap_or("");
            if let Some(code) = by_name.get(name).copied()
                && let Some(rule) = rules.iter().find(|r| (r.covers)(code))
            {
                contradicted.push(format!("{key} -- exempted as \"{}\"", rule.label));
            }
        }
        let mut exempt = 0usize;
        let mut uncovered: Vec<String> = Vec::new();
        for key in executes.iter().filter(|k| !mine.contains(*k)) {
            let name = key.split_once(' ').map(|(_, n)| n).unwrap_or("");
            let code = by_name.get(name).copied();
            let rule = code.and_then(|c| rules.iter().find(|r| (r.covers)(c)));
            match rule {
                Some(r) => {
                    exempt += 1;
                    if tag == "CODE64" {
                        exempt_by_rule
                            .entry(r.label)
                            .or_default()
                            .push(name.to_string());
                    }
                }
                None => uncovered.push(name.to_string()),
            }
        }
        sizes.insert(tag, (covered, uncovered.len(), exempt));
        non_evex.insert(tag, covered_non_evex);
        sequence_rows.insert(tag, sequence_only);
        uncovered_rows.insert(tag, uncovered);

        // Partition 3: something this oracle executed that the file does not
        // call `Executes`. It should be empty, and if it is not, one of the two
        // measurements is wrong about the same encoding.
        //
        // Partition 4, split off it: a row the file has no line for because
        // `is_privileged()` put it outside the claimed set. That is the one
        // absence the two measurements are *defined* to disagree about, and it
        // is counted under `PRIVILEGED_REFUSAL_FLOOR` rather than as a stray.
        // Only the privileged test moves a row from 3 to 4: an unclaimed row
        // that is unclaimed for any other reason is still one of the two
        // being wrong. And a privileged row counts only as a case's whole
        // blob: the decoder that writes these rows reads every instruction in
        // a blob, while a faulting blob is compared up to the byte that faulted
        // and no further, so a privileged mnemonic behind that byte was run by
        // the census and compared by nobody.
        for key in &mine {
            match surface.get(*key) {
                Some(class) if class == "Executes" => {}
                Some(class) => stray.push(format!("{key} -- expected says {class}")),
                None => {
                    let name = key.split_once(' ').map(|(_, n)| n).unwrap_or("");
                    if by_name.get(name).is_some_and(|code| code.is_privileged()) {
                        if solo.contains(*key) {
                            privileged.push(key.to_string());
                        } else {
                            privileged_in_sequence.push(key.to_string());
                        }
                    } else {
                        stray.push(format!("{key} -- absent from the claimed set"));
                    }
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // X9: the twin relation, and the probe that turns it from a claim into a
    // measurement. See `mode_probe.rs` for the rule and for what each regime
    // exercises; what happens *here* is only the bookkeeping, and the reason
    // that bookkeeping is in this function is that both halves of the rule are
    // already in scope: `executes64_names` is the surface file's own CODE64
    // half, and `twins` is the record of what ran as a case's own subject.
    //
    // Nothing below is allowed to make a row look covered. The twin-covered
    // set is kept as its own population, printed as its own line, floored by
    // its own number, and subtracted from nothing.
    // -----------------------------------------------------------------------
    let executes64_names: BTreeSet<String> = surface
        .iter()
        .filter(|(key, class)| key.starts_with("CODE64") && *class == "Executes")
        .filter_map(|(key, _)| key.split_once(' ').map(|(_, n)| n.to_string()))
        .collect();
    let twins = twin_bytes(&run.census);
    let mut twin_verdict: BTreeMap<String, String> = BTreeMap::new();
    let mut twin_detail: BTreeMap<String, String> = BTreeMap::new();
    // Rows for which the probe could actually steer an effective address past
    // 4 GiB, so the address-size mask was exercised rather than merely not
    // contradicted. Reported separately: see `mode_probe::reaches_the_boundary`.
    let mut boundary_reached: BTreeSet<String> = BTreeSet::new();
    // How much work the probe actually did, as against how many rows it was
    // asked about. See [`TWIN_PROBE_EXECUTIONS_FLOOR`].
    let mut probe_executions = 0usize;
    let mut deep_rows = 0usize;
    for name in &uncovered_rows["CODE32"] {
        if !executes64_names.contains(name) {
            twin_verdict.insert(name.clone(), "no-twin-row".to_string());
            continue;
        }
        let Some(blobs) = twins.get(name) else {
            // The strict reading, taken deliberately: a `CODE64` twin that is
            // covered only as scaffolding inside somebody else's blob is not a
            // twin. `CODE64_SOLO_FLOOR` exists as a separate ratchet precisely
            // because sequence-only coverage is weak coverage, and leaning a
            // second bitness on it would launder that weakness into a
            // stronger-sounding claim.
            let why = if recorded.contains(&format!("CODE64 {name}")) {
                "twin-scaffolding-only"
            } else {
                "twin-not-a-subject"
            };
            twin_verdict.insert(name.clone(), why.to_string());
            continue;
        };
        // Every blob must agree. A `Code` whose cases include one form the
        // probe rejects is not mode-independent just because its other forms
        // are, and picking the agreeable one would be the assumed
        // classification this whole item is written against.
        let mut worst: Option<crate::mode_probe::Verdict> = None;
        let mut ran_here = 0usize;
        for bytes in blobs.iter().take(TWIN_BLOBS_PROBED) {
            if crate::mode_probe::reaches_the_boundary(bytes) {
                boundary_reached.insert(name.clone());
            }
            let verdict = crate::mode_probe::probe(bytes);
            // Counted after the probe returned, so this is executions and not
            // intentions: a blob the loop breaks before reaching was never run.
            ran_here += 1;
            if verdict != crate::mode_probe::Verdict::Equivalent {
                worst = Some(verdict);
                break;
            }
            worst.get_or_insert(verdict);
        }
        probe_executions += ran_here;
        if ran_here >= TWIN_DEEP_DEPTH {
            deep_rows += 1;
        }
        let verdict = worst.unwrap_or(crate::mode_probe::Verdict::Inconclusive(
            "no blob recorded".to_string(),
        ));
        twin_verdict.insert(name.clone(), verdict.label().to_string());
        if !verdict.detail().is_empty() {
            twin_detail.insert(name.clone(), verdict.detail().to_string());
        }
    }
    let mut twin_tally: BTreeMap<&str, usize> = BTreeMap::new();
    for label in twin_verdict.values() {
        *twin_tally.entry(label.as_str()).or_default() += 1;
    }
    let twin_covered: BTreeSet<&String> = twin_verdict
        .iter()
        .filter(|(_, label)| label.as_str() == "twin-covered")
        .map(|(name, _)| name)
        .collect();
    let t32 = twin_covered.len();
    let t32_non_evex = twin_covered
        .iter()
        .filter(|name| !name.starts_with("EVEX_"))
        .count();
    let residue32 = uncovered_rows["CODE32"].len() - t32;
    // The rows the probe was actually *asked about* — those with a twin covered
    // as a subject, so bytes existed to run. Everything else was decided before
    // an engine started.
    let probed32 = twin_verdict
        .values()
        .filter(|label| {
            !matches!(
                label.as_str(),
                "no-twin-row" | "twin-scaffolding-only" | "twin-not-a-subject"
            )
        })
        .count();

    let (c64, u64_, x64) = sizes["CODE64"];
    let (c32, u32_, x32) = sizes["CODE32"];
    // Covered as a case's own subject: the covered rows less the ones only ever
    // reached as scaffolding. See [`CODE64_SOLO_FLOOR`].
    let solo64 = c64 - sequence_rows["CODE64"].len();
    let solo32 = c32 - sequence_rows["CODE32"].len();
    text.push_str(&format!(
        "  CODE64: {c64} of {} Executes rows are oracle-covered; {u64_} are \
         not; {x64} carry a named exemption (floor {CODE64_COVERED_FLOOR}, \
         exempt ceiling {CODE64_EXEMPT_CEILING}).\n",
        c64 + u64_ + x64
    ));
    text.push_str(&format!(
        "  CODE32: {c32} of {} Executes rows are oracle-covered; {u32_} are \
         not; {x32} carry a named exemption (floor {CODE32_COVERED_FLOOR}, \
         exempt ceiling {CODE32_EXEMPT_CEILING}).\n",
        c32 + u32_ + x32
    ));
    // The three populations, kept visibly apart. A single merged "covered"
    // number would make the twin rule look like the coverage it is standing in
    // for, which is the whole failure mode X9 was written against.
    text.push_str(&format!(
        "  of those {u32_} uncovered CODE32 rows, {t32} are TWIN-COVERED \
         (floor {CODE32_TWIN_FLOOR}; {t32_non_evex} of them non-EVEX, floor \
         {CODE32_TWIN_FLOOR_ANY_HOST}) and {residue32} are the residue. \
         Twin-covered is NOT covered: the row has no case of its own, its \
         CODE64 twin is covered as a case's own subject, and the \
         mode-equivalence probe ran at Mode32 and Mode64 in this run, from \
         identical state, and found identical state — on that case's own bytes \
         for the semantics, and on the same Code with an index register added \
         for the address-size mask.\n"
    ));
    text.push_str(&format!(
        "  the probe was run for {probed32} of them (floor \
         {CODE32_PROBED_FLOOR}); the rest were decided before an engine \
         started, for want of a CODE64 twin covered as a subject. Of those, \
         {} reached the Boundary regime (floor {BOUNDARY_REACHED_FLOOR}) — the \
         encodings whose effective address the probe could steer past 4 GiB \
         with every register still inside 32 bits, which is the only shape in \
         which the address-size mask does anything at all.\n",
        boundary_reached.len()
    ));
    text.push_str(&format!(
        "  and it did {probe_executions} (row, blob) probe executions to do it \
         (floor {TWIN_PROBE_EXECUTIONS_FLOOR}), {deep_rows} of those rows \
         carried to {TWIN_DEEP_DEPTH} distinct blobs or more (floor \
         {TWIN_DEEP_ROWS_FLOOR}) — how *hard* each row was asked, as against \
         how many were asked, which is what every other number on these lines \
         counts. A blob after an early disagreement is not counted: the loop \
         stops there and did not run it.\n"
    ));
    text.push_str("  residue, by the reason the rule does not reach it:\n");
    for (label, count) in &twin_tally {
        if *label == "twin-covered" {
            continue;
        }
        text.push_str(&format!("    {count:>5}  {label}\n"));
    }
    for (label, rows) in &exempt_by_rule {
        let reason = rules
            .iter()
            .find(|r| r.label == *label)
            .map(|r| r.reason)
            .unwrap_or("");
        text.push_str(&format!(
            "  exempt: {label} — {} CODE64 rows — {reason}\n",
            rows.len()
        ));
    }
    text.push_str(&format!(
        "  of those covered rows, {} CODE64 and {} CODE32 are only ever \
         executed inside a multi-instruction sequence, never as a case's whole \
         blob — real coverage, but of scaffolding rather than of a case's \
         subject. That leaves {solo64} CODE64 (floor {CODE64_SOLO_FLOOR}) and \
         {solo32} CODE32 (floor {CODE32_SOLO_FLOOR}) covered as a subject.\n",
        sequence_rows["CODE64"].len(),
        sequence_rows["CODE32"].len()
    ));
    let privileged64 = privileged
        .iter()
        .filter(|k| k.starts_with("CODE64"))
        .count();
    let privileged32 = privileged.len() - privileged64;
    text.push_str(&format!(
        "  and {} rows outside the claimed set are privileged encodings, each the whole blob of a .faulting() case that both engines refused (floor {PRIVILEGED_REFUSAL_FLOOR}; {privileged64} CODE64, floor {PRIVILEGED_REFUSAL_FLOOR_ANY_HOST}): {}. Rule 3 keeps them out of the surface because they are illegal at CPL 3; which Err remu64 refused with is pinned by hand, not here.\n",
        privileged.len(),
        privileged.join(", ")
    ));
    // **Every floor this function computes, against its own measurement.**
    //
    // Two of them printed this note and the other seven did not, which is the
    // difference between a floor that is known to have drifted and one that
    // has drifted in silence: a floor sitting below its measurement still
    // passes while tolerating the loss of exactly the distance between them.
    // `rdex/tests/api_census.rs`'s `BINARY_FLOOR` is the precedent — it sat at
    // 19 against a measured 21 for two commits — and its answer was to write
    // the rule on the constant. This is the same rule, taken every run.
    //
    // Only on a machine that ran every case. On a host that skipped a roster
    // the covered numbers are legitimately short, and — less obviously — the
    // twin, probe and boundary numbers are legitimately *long*: a CODE32 row
    // that loses its own case becomes a row the twin rule is asked about, so a
    // segment-less host measures 1,806 twin-covered against a floor of 1,566
    // and telling anyone to raise it there would be advice to pin a number no
    // complete run can reach.
    //
    // **And only the floors this run's conditions are the conditions of.** The
    // four with `ANY_HOST` in the name, and the two probe floors beside them,
    // are checked on a host missing AVX-512, where the numbers are smaller by
    // whatever the EVEX rosters contributed. Their distance below the figure
    // *this* host measures is the margin they are for, not drift — which is
    // why they are not in this list and why their own doc comments say what a
    // legitimate number for them is measured on. Listing them here would be
    // advice to pin a floor to a machine, and this file has already made that
    // mistake once, in the sentence that said every non-EVEX row runs
    // everywhere. The one `ANY_HOST` floor that *is* listed —
    // `PRIVILEGED_REFUSAL_FLOOR_ANY_HOST` — is the exception that proves the
    // rule: a privileged encoding's refusal depends on no host feature, so
    // the CODE64 half measures the same on every host and can be drifted.
    if first_missing_feature().is_none() && host_supports_mode32() {
        let drifted: Vec<String> = [
            ("CODE64_COVERED_FLOOR", CODE64_COVERED_FLOOR, c64),
            ("CODE32_COVERED_FLOOR", CODE32_COVERED_FLOOR, c32),
            ("CODE64_SOLO_FLOOR", CODE64_SOLO_FLOOR, solo64),
            ("CODE32_SOLO_FLOOR", CODE32_SOLO_FLOOR, solo32),
            ("CODE32_TWIN_FLOOR", CODE32_TWIN_FLOOR, t32),
            ("CODE32_PROBED_FLOOR", CODE32_PROBED_FLOOR, probed32),
            (
                "PRIVILEGED_REFUSAL_FLOOR",
                PRIVILEGED_REFUSAL_FLOOR,
                privileged.len(),
            ),
            (
                "PRIVILEGED_REFUSAL_FLOOR_ANY_HOST",
                PRIVILEGED_REFUSAL_FLOOR_ANY_HOST,
                privileged64,
            ),
        ]
        .into_iter()
        .filter(|(_, floor, measured)| measured > floor)
        .map(|(name, floor, measured)| format!("    {name} is {floor}, measured {measured}\n"))
        .collect();
        if !drifted.is_empty() {
            text.push_str(
                "  note: these floors sit below what this run measured, and a \
                 floor below its measurement tolerates losing the difference \
                 in silence. Raise each onto its number, in the commit that \
                 moved it:\n",
            );
            text.extend(drifted);
        }
    }
    if let Some(missing) = first_missing_feature() {
        // Which floors is not rhetorical: the non-EVEX and CODE32 floors are
        // checked on a host whose only absence is AVX-512, and not on one that
        // is missing anything else, so a reader deciding what this run proved
        // needs the distinction the two returns below make.
        let which = match first_missing_non_avx512_feature() {
            Some(outside) if outside == missing => format!(
                "{outside} is not an AVX-512 bit, so every coverage floor is \
                 skipped"
            ),
            Some(outside) => format!(
                "this host is also missing {outside}, which is not an AVX-512 \
                 bit, so every coverage floor is skipped"
            ),
            None => "AVX-512 is the only thing it is missing, so the non-EVEX \
                     CODE64 floor, the two CODE32 floors, the boundary floor \
                     and the non-EVEX twin floor still apply — what is skipped \
                     is the floors whose number the EVEX rosters move"
                .to_string(),
        };
        text.push_str(&format!(
            "  note: this host has no {missing}, so the counts above are a \
             floor on a floor, and {which}. The two exemption ceilings always \
             apply: they measure the predicates, not the host.\n"
        ));
    }
    if !host_supports_mode32() {
        text.push_str(
            "  note: this host has no 32-bit code segment, so no Mode32 case \
             ran, the CODE32 covered counts above are legitimately zero, and \
             the two CODE32 floors are skipped.\n",
        );
    }
    // The gap list itself, which is the point of the whole mechanism. Written
    // to a file rather than to the report, because it is thousands of lines on
    // a tree with work left in it and nobody reads a thousand lines of stderr.
    //
    // Per-pid, and the previous name removed first, for the reason the census
    // file three functions above is per-pid: a fixed name means two checkouts
    // overwrite each other's list, and a run that dies before this point leaves
    // the *last* run's list sitting at the path this report names. A gap list
    // describing a tree that no longer exists is the exact defect this file is
    // an argument against.
    //
    // Unlike the census file it is **not** deleted afterwards: it is the
    // artefact a reader is being pointed at, and deleting it would leave the
    // path in the report naming nothing.
    sweep_old_reports(&std::env::temp_dir(), "remu64-oracle-gaps-");
    let gaps = std::env::temp_dir().join(format!("remu64-oracle-gaps-{}.txt", process::id()));
    let _ = std::fs::remove_file(&gaps);
    let mut dump = String::from(GAP_LIST_HEADER);
    for (tag, rows) in &uncovered_rows {
        for row in rows {
            // The verdict map is keyed on the `Code` name alone, because the
            // twin relation is exactly "the same name at the other bitness".
            // So a CODE64 row must not read its twin's label off it: when the
            // CODE64 gap list stops being empty, the reason is that a CODE64
            // encoding lost its case, not anything about the rule.
            match twin_verdict.get(row).filter(|_| *tag == "CODE32") {
                // Twin-covered rows are listed separately, below the residue,
                // so that nobody sizes the work off a list that includes them
                // and nobody mistakes the list for coverage.
                Some(label) if label == "twin-covered" => {}
                Some(label) => {
                    let detail = twin_detail.get(row).map(String::as_str).unwrap_or("");
                    if detail.is_empty() {
                        dump.push_str(&format!("{tag} {row}\t[{label}]\n"));
                    } else {
                        dump.push_str(&format!("{tag} {row}\t[{label}: {detail}]\n"));
                    }
                }
                None => dump.push_str(&format!("{tag} {row}\n")),
            }
        }
    }
    for row in &twin_covered {
        dump.push_str(&format!("TWIN-COVERED CODE32 {row}\n"));
    }
    for (tag, rows) in &sequence_rows {
        for row in rows {
            dump.push_str(&format!("SEQUENCE-ONLY {tag} {row}\n"));
        }
    }
    // The exempt rows, by name and by the rule that captured them.
    //
    // The report above prints each exemption's *count* and its reason, and
    // that was all there was: the rows themselves existed only as a set inside
    // this function. P1.15 is an audit of exactly those rows — they are the
    // half of the population where the oracle has said in writing that it
    // cannot come and help, so a hand-written test is the only thing that can
    // check them — and an audit needs the names, not the total. Dumped here
    // rather than into the report for the same reason the gap list is: it is
    // hundreds of lines and nobody reads that on stderr.
    for (label, rows) in &exempt_by_rule {
        for row in rows {
            dump.push_str(&format!("EXEMPT CODE64 {row}\t[{label}]\n"));
        }
    }
    if std::fs::write(&gaps, &dump).is_ok() {
        text.push_str(&format!("  gap list: {}\n", gaps.display()));
    }
    report(&text);

    assert!(
        contradicted.is_empty(),
        "{} exemption(s) claim no case can be written for an encoding this \
         suite executes. An exemption that captures a covered row is not a \
         narrow claim that turned out broad — it is a false one, and it is \
         silently removing rows from the gap list elsewhere:\n{}",
        contradicted.len(),
        contradicted.join("\n")
    );

    assert!(
        stray.is_empty(),
        "the oracle executed {} encoding(s) that tests/isa_surface.expected \
         does not classify as Executes. The two measurements disagree about \
         the same encoding, which means one of them is wrong:\n{}",
        stray.len(),
        stray.join("\n")
    );

    // Checked beside the stray assertion rather than under the host guard,
    // because the rows it counts are hardware refusals the fault net catches on
    // any x86-64 host. The `CODE32` half needs a 32-bit code segment, so the
    // full floor applies where the Mode32 floors do and the `_ANY_HOST` one
    // holds everywhere -- the same split as `CODE64_COVERED_FLOOR_ANY_HOST`,
    // and for the same reason: a floor that steps aside on a host is a floor
    // that has gone quiet, and this file has already been caught by that once.
    assert!(
        privileged_in_sequence.is_empty(),
        "{} privileged encoding(s) were run by an oracle case but never as the case's whole blob. A privileged encoding inside a multi-instruction blob is never a whole-blob comparison, wherever it sits: at the front, the fault ends the run there and every encoding behind it was decoded by the census and run by nobody; further in, a faulting blob is compared up to the byte that faulted and no further, so the privileged encoding itself was decoded and never compared. Give each its own one-instruction .faulting() case:\n{}",
        privileged_in_sequence.len(),
        privileged_in_sequence.join("\n")
    );
    assert!(
        privileged64 >= PRIVILEGED_REFUSAL_FLOOR_ANY_HOST,
        "{privileged64} privileged CODE64 encoding(s) were each the whole blob of a .faulting() case, below the floor of {PRIVILEGED_REFUSAL_FLOOR_ANY_HOST}. A privileged row leaves this count only when its faulting case stops running; the handlers it pins are the ones that flipped IF as if the guest were ring 0 before hardening wave 3, so this is the number that says they still refuse:\n{}",
        privileged.join("\n")
    );
    if host_supports_mode32() {
        let short32 = PRIVILEGED_REFUSAL_FLOOR.saturating_sub(PRIVILEGED_REFUSAL_FLOOR_ANY_HOST);
        assert!(
            privileged.len() >= PRIVILEGED_REFUSAL_FLOOR,
            "{} privileged encoding(s) were each the whole blob of a .faulting() case, below the floor of {PRIVILEGED_REFUSAL_FLOOR}, on a host that can run the Mode32 half: {privileged64} CODE64 (floor {PRIVILEGED_REFUSAL_FLOOR_ANY_HOST}) and {privileged32} CODE32 (floor {short32}). Whichever half is under its number is the one whose faulting case stopped running:\n{}",
            privileged.len(),
            privileged.join("\n")
        );
    }

    // Both ceilings run **before** the host guard below, and that placement is
    // the point rather than an accident.
    //
    // A ceiling measures the *predicates*, not the host: the exempt count is
    // taken over rows no case covered, `contradicted` has already been asserted
    // empty so no covered row is exempt, and losing coverage cannot lower the
    // number. So a host missing a feature has no bearing on whether somebody
    // widened an exemption.
    //
    // They used to sit after the return, and the whole-branch review measured
    // what that cost: `first_missing_feature` listed `avx2` and `fma`, and
    // **no `REMU64_REQUIRE_` variable existed for either**. So on a host with
    // AVX but without FMA or AVX2 the early return switched off the entire
    // ratchet — four floors and two ceilings — and `cargo xtask gate` still
    // passed, because nothing turned those two rosters' skips into loud
    // failures either. A guard that silently disables the check it guards is
    // the shape of defect this whole file is an argument against.
    //
    // `REMU64_REQUIRE_AVX2` closed the first half of that; the `fma` half stayed
    // open for another eleven months, because `fma.rs` had no gate of its own
    // and so no variable to name. Both are closed now, and
    // [`first_missing_feature_lists_exactly_the_features_this_directory_gates_on`]
    // is what stops the pair drifting again — the hand-maintained repair is the
    // one this file has already watched fail twice.
    assert!(
        x64 <= CODE64_EXEMPT_CEILING,
        "the exemptions now capture {x64} CODE64 rows, above the ceiling of \
         {CODE64_EXEMPT_CEILING}. An exemption predicate was widened, and a \
         widened exemption removes rows from the gap list without anyone \
         deciding to."
    );
    // The second ceiling, and the reason it is not redundant: CODE32 is the
    // bitness with twice the gap rows and 156 encodings that exist only there,
    // so it is where a widened predicate has room to hide.
    assert!(
        x32 <= CODE32_EXEMPT_CEILING,
        "the exemptions now capture {x32} CODE32 rows, above the ceiling of \
         {CODE32_EXEMPT_CEILING}. An exemption predicate was widened along the \
         bitness the CODE64 ceiling cannot see."
    );

    // **The floors that hold on every host, and why they exist separately.**
    //
    // The EVEX batch added `avx512f`/`vl`/`bw`/`dq` to `first_missing_feature`,
    // because its 500 rows genuinely cannot run without them. But that guard
    // gates *every* floor below, so adding those four names quietly turned the
    // whole ratchet off on any host without AVX-512 — which is every AMD Zen
    // through Zen 4 and every consumer Intel since Alder Lake. On such a machine
    // a contributor could have deleted an entire roster and `cargo test` would
    // have stayed green. The review that caught it proved it: with
    // `avx512f` forced absent and the covered floor set to 999999, this test
    // reported the real 1972 and **passed**.
    //
    // That is exactly the defect the paragraph above the ceilings argues
    // against, committed by the commit that wrote the paragraph.
    //
    // **The floor is over the non-EVEX rows, not over a lower total.** The
    // obvious repair — keep the pre-EVEX total, 1472, as an unconditional floor
    // — was tried first and measured to be too weak: on a host without
    // `avx512f` only 464 of the 500 EVEX rows skip (the rest need `vl`/`bw`/`dq`
    // only), so the covered count lands at 1508 and unhooking a whole
    // 122-row roster still passes. Counting the rows that need **no** AVX-512
    // bit at all and flooring *that* has no such slack.
    //
    // **"Every host" means every host that is missing nothing but AVX-512**, and
    // that is [`first_missing_non_avx512_feature`] rather than nothing at all.
    // The sentence this block used to end on — "every non-EVEX row is executable
    // on every host this suite runs on" — is false, and measurably: `ANDN` is
    // not an EVEX encoding and needs BMI1, `VPGATHERDD` is not one and needs
    // AVX2. With the BMI1 gate forced absent the way the EVEX review forced
    // AVX-512 absent, this floor goes red at 1,773 against 1,781 and the CODE32
    // floor below it at 483 against 496 — on a host that is merely older than
    // Haswell. The hoist that put these floors above the return was right about
    // AVX-512 and was written as though it were right about all seventeen names.
    //
    // Both returns below say so about the record as well: a return that
    // leaves the record neither checked nor blessed without a line saying
    // so is a silent "not checked", and the other two record sites in this
    // file print the same note on the same path.
    if let Some(missing) = first_missing_non_avx512_feature() {
        report(&record_not_checked(&format!(
            "this host has no {missing}, which is not an AVX-512 bit, so rosters that need it ran no case"
        )));
        return;
    }

    let ne64 = non_evex["CODE64"];
    assert!(
        ne64 >= CODE64_COVERED_FLOOR_ANY_HOST,
        "oracle Code coverage of the **non-EVEX** rows fell to {ne64} CODE64 \
         variants, below the floor of {CODE64_COVERED_FLOOR_ANY_HOST}. Not one \
         of those rows is an EVEX encoding, so this floor holds on every host \
         that is missing nothing but AVX-512 — which this one is — and this is \
         a real loss of coverage wherever you are reading it."
    );
    // **The two CODE32 floors, and the one host condition they do depend on.**
    //
    // They are checked here — above the `first_missing_feature` return —
    // because no CODE32 row needs AVX-512, which is what the EVEX review
    // (`9b9e0c9`) established: a host without AVX-512 must not be allowed to
    // switch them off. That is the whole of what "so this floor is not gated
    // on the host either" was entitled to say, and that sentence, which used
    // to stand here, said more than that. Not needing AVX-512 makes a floor
    // independent of `first_missing_feature`; it does not make it independent
    // of the *host*.
    //
    // Every CODE32 row this census can cover comes from a Mode32 case, and a
    // host with no 32-bit code segment at RPL=3 runs none of them — which
    // `mode32.rs` argues at length is entitled to a quiet skip, and which
    // every other Mode32 test in this directory already treats that way.
    // Without that half, a plain `cargo test --workspace` on such a host goes
    // red with "oracle Code coverage fell to 0 CODE32 variants", which is not
    // a regression and not this test's news to break. It went red there
    // regardless for the whole life of the two guards, because the hoist that
    // answered the first half left a `return` answering the second half a
    // hundred lines below, where these two assertions could no longer reach
    // it — and below which two dominated copies of them sat, unable to fail.
    // Both halves are conditions on the same two assertions, so both are
    // written on the same two assertions, in one place.
    //
    // `REMU64_REQUIRE_MODE32=1` — which `cargo xtask gate` sets, and which the
    // census sets on its own child — is what turns that skip back into a loud
    // failure on a machine that is supposed to have the segment.
    if host_supports_mode32() {
        assert!(
            c32 >= CODE32_COVERED_FLOOR,
            "oracle Code coverage fell to {c32} CODE32 variants, below the \
             floor of {CODE32_COVERED_FLOOR}. No CODE32 row needs AVX-512, so \
             this floor is not gated on the AVX-512 features — it is gated on \
             the 32-bit code segment, which this host has, and on the thirteen \
             other features, which this host also has."
        );
        assert!(
            solo32 >= CODE32_SOLO_FLOOR,
            "oracle Code coverage as a case's *subject* fell to {solo32} \
             CODE32 variants, below the floor of {CODE32_SOLO_FLOOR}."
        );
    }

    // X9's two ratchets, and the third that keeps them honest. They sit here,
    // above the `first_missing_feature` return and below the AVX-512-only one,
    // because that is exactly how far their independence from the host goes:
    // the probe needs no host feature at all, but the rows it is *asked* about
    // are the rows a CODE64 case covered as a subject, so a roster that skips
    // takes its rows out of all three of these numbers. AVX-512 is the
    // exception the EVEX floors are built on — the EVEX rows are excluded from
    // `t32_non_evex` by name — and it is the only one.
    assert!(
        boundary_reached.len() >= BOUNDARY_REACHED_FLOOR,
        "the probe steered an effective address past 4 GiB for only {} rows, below the floor of {BOUNDARY_REACHED_FLOOR}. The address-size mask is one implementation shared by every memory operand, which is exactly why it is easy to declare covered without measuring: this number is the measurement, and it has fallen.",
        boundary_reached.len()
    );
    assert!(
        t32_non_evex >= CODE32_TWIN_FLOOR_ANY_HOST,
        "twin-coverage of the **non-EVEX** CODE32 rows fell to {t32_non_evex}, \
         below the floor of {CODE32_TWIN_FLOOR_ANY_HOST}. Not one of those rows \
         leans on an AVX-512 case, so this floor holds on every host that is \
         missing nothing but AVX-512: either a CODE64 case stopped being its \
         row's own subject, or a handler gained a mode dependence the probe \
         can see."
    );

    if let Some(missing) = first_missing_feature() {
        report(&record_not_checked(&format!(
            "this host has no {missing}, so the EVEX rosters ran no case and the counts are a floor on a floor"
        )));
        return;
    }

    // **The probe floor, and why it is on this side of the return.**
    //
    // It used to be three lines above, beside the two that genuinely hold
    // without AVX-512, and it does not belong there: `probed32` counts the
    // CODE32 rows the probe was *asked* about, and a row is asked about only if
    // its CODE64 twin is covered as a case's own subject. The 500 EVEX rows are
    // such subjects, so the number moves with them. Measured, with all four
    // AVX-512 bits forced absent the way the EVEX review forced `avx512f`
    // absent: **1,095 against a floor of 1,574** — this test went red, with
    // that message, on every AMD Zen through Zen 4 and every consumer Intel
    // since Alder Lake, for a reason that is not a regression. It is the defect
    // `9b9e0c9` was written to fix, in a floor added after it.
    //
    // What still guards the same failure on such a host is
    // [`CODE32_TWIN_FLOOR_ANY_HOST`] three lines above: rows that lose the bytes
    // they are probed with stop being twin-covered too, and 1,086 of them are
    // non-EVEX.
    assert!(
        probed32 >= CODE32_PROBED_FLOOR,
        "the mode-equivalence probe was run for only {probed32} CODE32 rows, \
         below the floor of {CODE32_PROBED_FLOOR}. That is not a divergence — \
         it is rows losing the bytes they are probed with, so look at the \
         CODE64 solo count and at the bytes marker in this file before looking \
         at any handler."
    );

    // **How hard the probe was run, not only how widely.** On this side of the
    // `first_missing_feature` return for `CODE32_PROBED_FLOOR`'s reason exactly:
    // both count work over the rows the probe is *asked* about, and that set
    // moves with the 500 EVEX rows on a host missing AVX-512.
    assert!(
        probe_executions >= TWIN_PROBE_EXECUTIONS_FLOOR,
        "the mode-equivalence probe did only {probe_executions} (row, blob) \
         executions, below the floor of {TWIN_PROBE_EXECUTIONS_FLOOR}, while it \
         was still asked about {probed32} rows (floor {CODE32_PROBED_FLOOR}). \
         So the same rows were probed less hard. Look at TWIN_BLOBS_PROBED \
         first: cutting it from 4 to 1 used to leave every number in this \
         report byte-identical, which is the defect this floor was added for. \
         If the depth is meant to fall, the coverage claim on these lines falls \
         with it and this number is the one to argue with."
    );
    assert!(
        deep_rows >= TWIN_DEEP_ROWS_FLOOR,
        "only {deep_rows} CODE32 rows were probed to {TWIN_DEEP_DEPTH} distinct \
         blobs or more, below the floor of {TWIN_DEEP_ROWS_FLOOR}. A total of \
         executions can be held up by asking more rows more shallowly; this \
         number cannot, which is why both are here. TWIN_BLOBS_PROBED is the \
         first thing to look at."
    );

    assert!(
        c64 >= CODE64_COVERED_FLOOR,
        "oracle Code coverage fell to {c64} CODE64 variants, below the floor \
         of {CODE64_COVERED_FLOOR}. An encoding that used to be executed by a \
         differential case no longer is."
    );

    // **The claim itself: the CODE64 gap list is empty.**
    //
    // That sentence is in this file's doc comments, in `docs/plans/`, and in
    // `CLAUDE.md` as a checked fact, and until this assertion it was checked by
    // nothing — `u64_` was bound and printed and never compared. The floor and
    // the ceiling above do **not** imply it: `c64 >= 2283` and `x64 <= 126` are
    // satisfied by 125 exempt rows and one uncovered one, because the total can
    // grow and an exemption can be *narrowed*. The ceiling only guards an
    // exemption being widened. Measured, not reasoned: deleting the
    // `architecturally undefined result` rule from `final_forms.rs` leaves
    // `Bswap_r16` covered by nothing, and every census test stayed green. The
    // file's own history says the same — see the P1.14 paragraph on
    // [`CODE64_COVERED_FLOOR`], where seven rows arrived with no case behind
    // them and no ratchet moved.
    //
    // It is **not** a claim about the predicates alone, so it sits below the
    // `first_missing_feature` return rather than beside the two ceilings: a row
    // is uncovered when no case executed it, and on a host that cannot run the
    // AVX-512 rosters 464 rows are uncovered for the host's reason rather than
    // for a regression. That is the same argument the floor above it makes.
    //
    // The names, not the count. A gap list that is supposed to be empty and is
    // not has one useful output — which rows fell in — and whoever reads this
    // message is being asked to decide whether the row lost a case or never had
    // one. The first twenty are inline; the rest are in the gap-list file this
    // run just wrote, whose path the report above prints.
    let gap64 = &uncovered_rows["CODE64"];
    assert!(
        gap64.is_empty(),
        "{} CODE64 row(s) this suite claims to execute are covered by no case \
         and carry no exemption, and the CODE64 gap list is documented as \
         empty — in this file, in docs/plans/production.md and in CLAUDE.md. \
         Either a case was lost, an exemption was narrowed and left its rows \
         behind, or the claimed set grew and nobody covered the new rows:\n{}{}",
        gap64.len(),
        gap64
            .iter()
            .take(20)
            .map(|row| format!("  {row}\n"))
            .collect::<String>(),
        if gap64.len() > 20 {
            format!(
                "  ... and {} more; the full list is the gap list named in the \
                 report above.\n",
                gap64.len() - 20
            )
        } else {
            String::new()
        }
    );

    // A row that no case executes as its whole blob is the only thing that
    // makes the solo floors mean anything, and the marking that produces them
    // had no test at all: `let alone = true` in `code_census_lines` marked
    // every row solo, made `solo64` equal `c64`, and left the third floor
    // permanently satisfied with all nineteen census tests green. The unit test
    // beside `code_census_lines` catches that at the source; this catches it
    // end to end, on the real run.
    assert!(
        !sequence_rows["CODE64"].is_empty(),
        "no covered CODE64 row is sequence-only, which makes the \
         {CODE64_SOLO_FLOOR}-row solo floor identical to the covered floor and \
         therefore vacuous. Either the solo marking in `code_census_lines` \
         stopped distinguishing a lone instruction from a sequence — check that \
         first — or every multi-instruction case in this suite gained a \
         single-instruction sibling, in which case say so here and delete this \
         assertion on purpose."
    );

    // The floor the controller had to add, for the same reason X1 needed a
    // second one: a floor only ratchets on the unit it counts. `c64` counts a
    // row as covered wherever it executed, **including as scaffolding inside
    // somebody else's sequence** — so deleting `cases.rs`'s `add r8,r8`, the
    // only case whose whole blob is `Add_rm8_r8`, moved nothing at all: a
    // `setter` in `branches.rs` still runs the instruction on its way to
    // setting flags. A row can therefore lose its only real case in silence.
    // This floors the rows covered *as a case's own subject*, which is the
    // count that shrinks when a case is deleted.
    assert!(
        solo64 >= CODE64_SOLO_FLOOR,
        "oracle Code coverage as a case's *subject* fell to {solo64} CODE64 \
         variants, below the floor of {CODE64_SOLO_FLOOR}, while the overall \
         covered count is {c64} (floor {CODE64_COVERED_FLOOR}). An encoding \
         that used to be the subject of a case is now reached only as \
         scaffolding inside a sequence — which is coverage of the sequence, \
         not of the encoding."
    );
    // The two CODE32 floors used to be repeated here, under a
    // `if !host_supports_mode32() { return; }` guard, and both copies were
    // dominated by the copies above: same predicate, same constants, reached
    // later on every path, so nothing could ever fail them. The guard they sat
    // under could not do its job either — the copies above ran first and
    // panicked with exactly the message the guard exists to prevent. The guard
    // is now written as a condition *on* those two assertions, at the place
    // they are made; see the paragraph there.
    //
    // The twin floor is not one of them, and it does not want that guard: it
    // is a floor on rows the **probe** covered, and `mode_probe::probe` runs
    // both bitnesses inside remu64 and needs no host segment at all. Measured
    // with the segment forced absent, twin-coverage does not fall — it *rises*,
    // to 1,806 against this floor of 1,566, because every CODE32 row that
    // loses its own case becomes a row the twin rule is asked about. So the
    // guard would only have been skipping a floor that holds. Its
    // AVX-512-independent half, `CODE32_TWIN_FLOOR_ANY_HOST`, has run above
    // both returns since X9 for the same reason.
    assert!(
        t32 >= CODE32_TWIN_FLOOR,
        "twin-coverage fell to {t32} CODE32 rows, below the floor of \
         {CODE32_TWIN_FLOOR}. A row is twin-covered only because a probe ran \
         and passed in this run, so the loss is one of two things and the \
         residue breakdown above says which: a CODE64 case stopped being its \
         encoding's own subject and took its bytes with it, or a handler gained \
         a Mode32 dependence and the probe measured it."
    );

    // **The record, last.** Below every floor, so a floor that fell is
    // reported as the floor and not as "the record disagrees"; and past the
    // `first_missing_feature` return, so the numbers written are the ones a
    // host that ran every case measures. The keys are the two README rows —
    // the three CODE64 partitions and the four CODE32 ones, each with its
    // total and the percentages the bars print — spelled the way the cells
    // spell them, which is what lets `xtask` hold the cells to this file
    // without a regex that ages.
    if host_supports_mode32() {
        let total64 = c64 + u64_ + x64;
        let total32 = c32 + u32_ + x32;
        record_figures(&[
            ("code64_covered", whole(c64)),
            ("code64_uncovered", whole(u64_)),
            ("code64_exempt", whole(x64)),
            ("code64_total", whole(total64)),
            ("code64_covered_pct", percent(c64, total64)),
            ("code64_exempt_pct", percent(x64, total64)),
            ("code64_accounted_pct", percent(c64 + x64, total64)),
            ("code32_covered", whole(c32)),
            ("code32_twin_covered", whole(t32)),
            ("code32_exempt", whole(x32)),
            ("code32_residue", whole(residue32)),
            ("code32_total", whole(total32)),
            ("code32_covered_or_twin_pct", percent(c32 + t32, total32)),
            ("code32_exempt_pct", percent(x32, total32)),
            ("code32_accounted_pct", percent(c32 + t32 + x32, total32)),
        ]);
    } else {
        report(&record_not_checked(
            "this host has no 32-bit code segment, so the CODE32 half measured nothing",
        ));
    }
}

// ---------------------------------------------------------------------------
// P1.15: the complement — what checks the rows this oracle does not.
//
// Everything above measures the oracle. The exposure is the complement: the
// rows the oracle does not cover as a case's own subject, where a hand-written
// test is the only thing that can be checking anything. Until this section
// existed, how many of those rows had a hand-written test at all was a guess,
// and the guess was being made about the sharpest set in the tree — the named
// exemptions, which say in writing that no oracle case can ever come and help.
//
// The number is taken the way every other number in this file is: from a run.
// `remu64::insn_census` records, from inside the engine, every encoding an
// emulation dispatches; this section re-runs the *sibling test binaries* that
// `cargo test` has already built, with that recorder pointed at a file, and
// partitions the census's own three populations against what came back.
// ---------------------------------------------------------------------------

/// A test binary whose executing an encoding is **not** evidence that anything
/// checks it, and why.
///
/// The type exists for the same reason [`Exemption`] does: a bare list of
/// excluded binaries beside a generated number is an allowlist, and the whole
/// value of the number below is that a reader can see what it counted. Every
/// entry here makes the reported number *larger*, which is the direction that
/// needs an argument — excluding a binary that really does check something
/// would overstate the gap.
///
/// The shared property is that each of these takes its population from the
/// `Code` space itself rather than from a decision about an instruction, and
/// asserts a property computed the same way for every row. That is a real
/// check and this section says so where it prints the number; it is not a
/// check of what the instruction *computes*, which is what the rest of the
/// population is missing.
struct NotAHandWrittenCheck {
    /// The test target's name — its file's stem under `remu64/tests/`.
    binary: &'static str,
    /// Why executing an encoding here is not a check of it.
    reason: &'static str,
}

/// The four binaries that execute encodings without checking any of them
/// individually.
///
/// Measured rather than assumed: on the run that established this section's
/// numbers, `isa_surface` executed 7,273 rows, `differential` 6,834,
/// `shape_equivalence` 3,293 and `alignment_rule` 1,027, against 1,023 for
/// **every other test binary in the crate put together**. Leaving any of the
/// four in makes the answer to "what does nothing check" identically zero for
/// its whole population, by construction rather than by evidence.
const NOT_A_HAND_WRITTEN_CHECK: &[NotAHandWrittenCheck] = &[
    NotAHandWrittenCheck {
        binary: "differential",
        reason: "the oracle itself. Counting it would make every row it covers \
                 check itself, and the population below is defined as the rows \
                 it does not cover.",
    },
    NotAHandWrittenCheck {
        binary: "isa_surface",
        reason: "its population IS the claimed set: it builds every claimed \
                 encoding from iced's own operand metadata and executes it, so \
                 every row in the census appears here by construction. What it \
                 pins is the dispatch class -- Executes / NoArm / \
                 RefusedByGuard / DecoderRejects -- which its own header says \
                 is deliberately not a correctness claim. Every row this \
                 section reports as unchecked is therefore still classified \
                 there, and that is stated where the number is printed.",
    },
    NotAHandWrittenCheck {
        binary: "shape_equivalence",
        reason: "the same shape one axis along: its population is every claimed \
                 encoding with a second operand shape, and what it asserts is \
                 that the memory shape agrees with the register shape -- a \
                 relation between two runs of the same encoding, which holds \
                 just as well when both are wrong.",
    },
    NotAHandWrittenCheck {
        binary: "alignment_rule",
        reason: "one bit per encoding -- does it raise the alignment #GP -- \
                 asked of the host and compared. That bit IS hardware-checked, \
                 and it is the strongest thing many of these rows have; it is \
                 excluded because it says nothing about what the instruction \
                 computes, and a population of a thousand rows answering one \
                 shared question is not a thousand checks. The count of \
                 population rows it reaches is printed below rather than \
                 dropped.",
    },
];

/// Turn "the sibling test binaries are not built" into a loud failure.
///
/// This section can only measure what `cargo test` has already built. Run as
/// `cargo test -p remu64 --test differential`, cargo builds *this* binary and
/// nothing else, so the siblings are absent or stale and the honest answer is
/// "not measured" — which is a skip, and a skip is exactly how a mechanism
/// stops meaning anything quietly. Setting this variable makes the skip a
/// failure, and `cargo xtask gate` sets it, on a step that runs
/// `cargo test --workspace` and therefore has every sibling.
const REQUIRE_HANDWRITTEN_CENSUS: &str = "REMU64_REQUIRE_HANDWRITTEN_CENSUS";

/// What re-running the sibling test binaries found.
struct HandWritten {
    /// `"<TAG> <Code>"` rows, keyed exactly as [`code_rows`] keys the oracle's.
    rows: BTreeSet<String>,
    /// The same rows with the bitness dropped — the weaker relation, for the
    /// second number below.
    names: BTreeSet<String>,
    /// How many sibling binaries were run.
    binaries: usize,
    /// How many distinct rows **each** binary executed on its own.
    ///
    /// The merged `rows` above cannot answer the question the ceiling below
    /// asks — "is one of these a whole-population sweep?" — because a sweep and
    /// a hundred hand-written tests look identical in a total.
    per_binary: BTreeMap<String, usize>,
    /// Test targets with no built binary. Must be empty: a missing binary is
    /// an un-measured population, not an empty one.
    missing: Vec<String>,
    /// Test targets whose built binary is **older than its own source**, or
    /// older than the library it links. Must be empty for the same reason
    /// `missing` must: a stale binary describes a tree that no longer exists.
    ///
    /// Found, not feared. `cargo test -p remu64 --test differential` builds
    /// *this* target and nothing else, so a sibling edited and reverted an hour
    /// earlier still has yesterday's executable on disk, and this section
    /// happily re-runs it. That is exactly what happened while this field was
    /// being written: one sibling was left built from an injected source, and
    /// the reported number moved from 1,052 executed encodings to 1,051 and
    /// pushed `unchecked_any_bitness_total` from 1,509 to 1,510 — over its
    /// ceiling, which is the only reason anyone noticed. With a ceiling one
    /// higher, a number taken over a tree that no longer exists would have been
    /// reported as the tree's own.
    stale: Vec<String>,
    /// Binaries that did not report any completed libtest tests.
    /// Must be empty, for the reason [`census_run`] gives about its own child.
    silent: Vec<String>,
    /// Binaries that ran but did not pass, each with why
    /// ([`crate::census_sibling::child_failed`]). Must be empty: a failing test stops
    /// at its panic, so what it would have executed after it is missing
    /// from the count, and that is a failure to name, not a smaller
    /// population (task GATEFLAKE-A).
    failed: Vec<String>,
    /// Rows a binary executed but could not write to its census file, which
    /// it said on stderr and which the file still lacks at the end. Must be
    /// empty, for the same reason (task GATEFLAKE-A).
    unwritten: Vec<String>,
}

/// Every test target under `remu64/tests/`, less the ones
/// [`NOT_A_HAND_WRITTEN_CHECK`] argues out.
///
/// Taken from the directory rather than from a list, so a test file added
/// tomorrow is measured tomorrow. `tests/differential/` is a directory and so
/// contributes no `.rs` stem here; it is named in the exclusion list anyway,
/// because the reason it is not a hand-written check is worth reading beside
/// the other three.
fn hand_written_targets() -> Vec<String> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut out = Vec::new();
    for entry in std::fs::read_dir(&dir).expect("remu64/tests") {
        let path = entry.expect("a directory entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if NOT_A_HAND_WRITTEN_CHECK.iter().any(|n| n.binary == stem) {
            continue;
        }
        out.push(stem.to_string());
    }
    out.sort();
    out
}

/// The directories a sibling test binary of this one can have been written to.
///
/// Until cargo 1.100 every test binary of a profile shared
/// `target/<profile>/deps`. Cargo 1.100's build-dir layout gives each its own
/// `target/<profile>/build/<package>/<hash>/out`, so there the siblings are the
/// `out` directories of every hash beside this binary's own. Both layouts are
/// read, so the census holds on either side of the toolchain move.
fn sibling_binary_dirs() -> Vec<PathBuf> {
    let own = std::env::current_exe()
        .expect("this test binary's own path")
        .parent()
        .expect("a test binary lives in a directory")
        .to_path_buf();
    let mut dirs = vec![own.clone()];
    if own.file_name().and_then(|n| n.to_str()) == Some("out")
        && let Some(package) = own.parent().and_then(std::path::Path::parent)
        && let Ok(entries) = std::fs::read_dir(package)
    {
        for entry in entries.flatten() {
            let out = entry.path().join("out");
            if out != own && out.is_dir() {
                dirs.push(out);
            }
        }
    }
    dirs
}

/// The newest built binary for each named test target, from the directories
/// [`sibling_binary_dirs`] names.
///
/// **Newest** rather than "the one binary", because the build directory
/// accumulates one executable per build hash and an old one left behind would
/// otherwise be run in place of the tree under test — the "a green gate can be
/// green about a tree that no longer exists" hazard, at the level of a single
/// file. Cargo rebuilds every target it runs, so the current build is the most
/// recently written one.
fn newest_sibling_binaries(stems: &[String]) -> (BTreeMap<String, PathBuf>, Vec<String>) {
    let wanted: BTreeSet<&str> = stems.iter().map(String::as_str).collect();
    let mut best: BTreeMap<String, (std::time::SystemTime, PathBuf)> = BTreeMap::new();
    for dir in sibling_binary_dirs() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != EXE_EXTENSION {
                continue;
            }
            let Some(file) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            // `<target>-<hash>`, and the hash half must be a hash: without
            // that, `sse_test` would claim `sse_test_extra-<hash>` too.
            let Some((stem, hash)) = file.rsplit_once('-') else {
                continue;
            };
            if !wanted.contains(stem)
                || hash.is_empty()
                || !hash.bytes().all(|b| b.is_ascii_hexdigit())
            {
                continue;
            }
            let Ok(when) = entry.metadata().and_then(|m| m.modified()) else {
                continue;
            };
            let slot = best.entry(stem.to_string());
            match slot {
                std::collections::btree_map::Entry::Vacant(v) => {
                    v.insert((when, path));
                }
                std::collections::btree_map::Entry::Occupied(mut o) => {
                    if when > o.get().0 {
                        o.insert((when, path));
                    }
                }
            }
        }
    }
    let found: BTreeMap<String, PathBuf> = best.into_iter().map(|(k, (_, p))| (k, p)).collect();
    let missing = stems
        .iter()
        .filter(|s| !found.contains_key(*s))
        .cloned()
        .collect();
    (found, missing)
}

/// The extension a built test binary has on this platform.
#[cfg(windows)]
const EXE_EXTENSION: Option<&str> = Some("exe");
/// The extension a built test binary has on this platform.
#[cfg(not(windows))]
const EXE_EXTENSION: Option<&str> = None;

/// The newest modification time anywhere under `dir`, recursively.
///
/// Used to date the library every sibling test binary links: a binary older
/// than `remu64/src/` was not built from this tree, whatever its own source
/// says.
fn newest_mtime_under(dir: &Path) -> Option<std::time::SystemTime> {
    let mut newest: Option<std::time::SystemTime> = None;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return newest;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let when = if path.is_dir() {
            newest_mtime_under(&path)
        } else {
            entry.metadata().and_then(|m| m.modified()).ok()
        };
        if let Some(when) = when
            && newest.is_none_or(|best| when > best)
        {
            newest = Some(when);
        }
    }
    newest
}

/// The test targets whose executable predates the source it was built from.
///
/// The rule is per target rather than "newer than the newest file in the
/// crate", because cargo legitimately does not relink `foo_test` when
/// `bar_test.rs` changes. What it never does is leave `foo_test`'s executable
/// older than `foo_test.rs` — or older than the library both link — while
/// claiming to have built it.
fn stale_sibling_binaries(found: &BTreeMap<String, PathBuf>) -> Vec<String> {
    let crate_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let lib = newest_mtime_under(&crate_root.join("src"));
    let tests = crate_root.join("tests");
    let mut stale = Vec::new();
    for (stem, exe) in found {
        let Ok(built) = std::fs::metadata(exe).and_then(|m| m.modified()) else {
            // Unreadable metadata is not evidence of freshness.
            stale.push(stem.clone());
            continue;
        };
        let source = std::fs::metadata(tests.join(format!("{stem}.rs")))
            .and_then(|m| m.modified())
            .ok();
        if [lib, source]
            .into_iter()
            .flatten()
            .any(|input| input > built)
        {
            stale.push(stem.clone());
        }
    }
    stale
}

/// The `"<TAG> <Code>"` rows in one instruction-census file's text.
///
/// Split out of [`hand_written_census`] when the read moved inside the loop:
/// the same parse now runs once per binary rather than once for all of them,
/// and it is a named function so the unit tests below can hold it to the two
/// properties that make it a count of encodings rather than of lines.
fn census_rows(text: &str) -> BTreeSet<String> {
    text.lines()
        .filter_map(|line| {
            line.trim_end()
                .strip_prefix(remu64::insn_census::INSN_MARKER)
        })
        .filter_map(|rest| rest.trim().split_once(TAB_CH).map(|(row, _)| row.trim()))
        .map(str::to_string)
        .collect()
}

/// Re-run every hand-written test binary with the engine's instruction census
/// pointed at one file, and read back what they executed.
///
/// Cached, because two tests below read it and spawning a hundred processes
/// twice would be a minute of nothing.
fn hand_written_census() -> &'static HandWritten {
    static RUN: OnceLock<HandWritten> = OnceLock::new();
    RUN.get_or_init(|| {
        let stems = hand_written_targets();
        let (found, missing) = newest_sibling_binaries(&stems);
        let stale = stale_sibling_binaries(&found);

        let mut silent = Vec::new();
        let mut failed = Vec::new();
        let mut unwritten = Vec::new();
        let mut rows: BTreeSet<String> = BTreeSet::new();
        let mut per_binary: BTreeMap<String, usize> = BTreeMap::new();
        for (stem, exe) in &found {
            // One file per binary rather than one shared file appended to by a
            // hundred processes. The ceiling below needs to know *which* binary
            // executed what, and a shared file cannot say; giving each its own
            // also removes the question of what a failed `remove_file` between
            // two children would have done to the count.
            let path = std::env::temp_dir()
                .join(format!("remu64-handwritten-{}-{stem}.txt", process::id()));
            let _ = std::fs::remove_file(&path);
            let run = Command::new(exe)
                .env(remu64::insn_census::INSN_CENSUS_ENV, &path)
                // Belt and braces: none of these binaries is this one, but a
                // future one that links this directory must not be able to
                // recurse into the census.
                .env(CENSUS_CHILD_ENV, "1")
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output();
            let mut lost = BTreeMap::new();
            match run {
                Ok(out) => {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    if !ran_a_suite(&stdout) && !ran_a_suite(&stderr) {
                        silent.push(stem.clone());
                    } else if let Some(why) = crate::census_sibling::child_failed_saved(
                        "remu64-handwritten-census",
                        stem,
                        out.status.success(),
                        &stdout,
                        &stderr,
                    ) {
                        failed.push(format!("{stem}: {why}"));
                    }
                    lost = census_lost_rows(&stderr);
                }
                Err(_) => silent.push(stem.clone()),
            }
            // The attribution is the whole of the ceiling below: a
            // whole-population sweep is not distinguishable from a hundred
            // hand-written tests in a single merged number, and it is exactly
            // what that number must not silently absorb.
            let mine = census_rows(&std::fs::read_to_string(&path).unwrap_or_default());
            let _ = std::fs::remove_file(&path);
            // A row the child could not write at first may have been written
            // when it executed that encoding again; only one still missing
            // from the file is lost.
            for (row, why) in lost {
                if !mine.contains(&row) {
                    unwritten.push(format!("{stem}: {row} ({why})"));
                }
            }
            per_binary.insert(stem.clone(), mine.len());
            rows.extend(mine);
        }

        let names = rows
            .iter()
            .filter_map(|row| row.split_once(' ').map(|(_, n)| n.to_string()))
            .collect();
        HandWritten {
            rows,
            names,
            binaries: found.len(),
            per_binary,
            missing,
            stale,
            silent,
            failed,
            unwritten,
        }
    })
}

/// The floor on how many hand-written test binaries this section runs.
///
/// 104 at the commit that added it — every `.rs` under `remu64/tests/` less the
/// three whole-population sweeps. It is a floor and not a pin so that adding a
/// test file is not a red build; it exists because the whole measurement is
/// "what did these binaries execute", and a version of it that ran three of
/// them would answer confidently and mean nothing.
///
/// **117 now**, taken from the line the section prints rather than from an `ls`,
/// and it sat at 100 against that: fifteen test binaries could have been deleted
/// with this ratchet green. It then sat at 116 against a measured 117 while
/// tasks 100-103 added `mxcsr_sticky_probe.rs`, which is the slack this rule
/// exists to stop and is why the rule is worth restating rather than trusting. **Raise this in the same commit that adds a test
/// file under `remu64/tests/`** — that is the rule
/// `rdex/tests/api_census.rs`'s `BINARY_FLOOR` carries for the same reason,
/// after sitting at 19 against a measured 21 for two commits. The report names
/// this floor outright whenever the run measures more, so the number to move it
/// to is in front of whoever moved it. The step from 115 is
/// `tests/decode_cache_test.rs`, added with the decode cache in P4.1.
/// **121, measured on 2026-09-17** -- four binaries of slack the report had
/// been naming since the 2026-09-13 waves added test files without owning this
/// line, which is the shape the paragraph above says to expect.
/// **123, measured on 2026-09-18**: 122 after `tests/vzero_mode32_scope_test.rs`
/// (hardening wave 2, task 4, which added the file and not this line -- one
/// binary of the slack the paragraph above describes, for one commit), and
/// 123 after `tests/popf_rf_clear_test.rs`, the hand-written pin for the
/// `POPFD`/`POPFQ` `RF` clear the oracle cannot see, added with this line.
/// **124, measured on 2026-09-23**: `tests/budget_types_test.rs`, the pin on
/// the budget vocabulary wave 6 task H2-0 added, raised with the commit that
/// added the file rather than a commit or two later — which is the whole of
/// what the paragraph above asks for.
///
/// **135, measured on 2026-11-23**: a source-bound re-run of all hand-written
/// binaries; pin the observed population instead of allowing nine to disappear.
/// **136, measured on 2026-11-24**: `tests/trace_fpu_top_regression.rs` pins
/// trace TOP validation; it adds a binary, not an instruction encoding.
/// 152 binaries / 1,294 distinct encodings in the complete 2026-11-26 run.
/// Measured with the packed FMA memory test in the eligible population.
/// A complete Cargo-selected census measured 161 nonempty binaries after the RORX test fix.
/// Measured on f8d6fe21: all 162 binaries ran, including vmaskmovdqu_test.
/// All 175 eligible binaries ran on the 9cdbf7f6-based complete census.
/// Includes the new gather partial-state, x87 fault FIP, and fetch geometry suites.
/// 179 with `tests/x87_host_matrix.rs`.
/// 180 with `tests/x87_testfloat_test.rs` (task x87 4.2), raised in the commit that adds it.
/// 181 with `tests/fault_leaves_state_test.rs` (review of task 1.2, 2026-12-10).
const HAND_WRITTEN_BINARY_FLOOR: usize = 181;

/// The floor on how many distinct `<TAG> <Code>` rows those binaries execute.
///
/// The binary floor above catches the runner breaking; this one catches the
/// binaries being hollowed out, which is the same pair of floors, for the same
/// reason, as [`MODE32_FLOOR`] and [`MODE32_CASE_FLOOR`].
///
/// **1,079 now**, taken from the line the section prints. It sat at 1,000,
/// which is 70 rows of hollowing-out this floor would have tolerated — and the
/// round number is the tell: it was never a measurement. It then sat at 1,070
/// against a measured 1,079 across tasks 100-103, nine rows of slack that
/// accumulated precisely because each of those waves was adding hand-written
/// coverage and none of them owned this file. **Raise this in the
/// same commit that moves the number**; the report names this floor outright
/// whenever the run measures more. The step from 1,068 is the two encodings
/// `tests/decode_cache_test.rs` executes that nothing hand-written did before
/// it, which is a side effect of the file rather than its point.
/// **1,124, measured on 2026-09-17**, with the binary floor above and for the
/// same reason: 45 rows of slack over four commits.
/// **1,129, measured on 2026-09-18**, in two steps that were attributed by
/// re-running every hand-written binary with the census sink and taking the
/// rows only one of them executes. 1,127 is the three rows
/// `tests/vzero_mode32_scope_test.rs` executes that no hand-written test ran
/// before it: `VEX_Vzeroupper` and `VEX_Vzeroall` at `CODE32` -- the two the
/// census's twin probe refused to twin-cover once the handlers followed the
/// mode rule -- and `VEX_Vzeroall` at `CODE64`. 1,129 is the two from
/// `tests/popf_rf_clear_test.rs`: `Popfw` at `CODE32` and `Push_imm16` at
/// `CODE64` -- the 16-bit pop, and the word push that feeds it, each at the
/// one bitness no hand-written test had executed it at before.
/// **1,131, measured on 2026-09-18** (hardening wave 3, task 2): the `Mode16`
/// arm of `tests/vzero_mode32_scope_test.rs` executes `VEX_Vzeroupper` and
/// `VEX_Vzeroall` at `CODE16`, a tag the sink writes for a `Mode16` engine and
/// that no hand-written test had put those two encodings under before. The
/// oracle has no Mode16 excursion, so these two rows are hand-written coverage
/// only, which is what this floor counts.
/// **1,132, measured on 2026-09-18** (hardening wave 4, task 1): the PUSHFD
/// pin in `tests/popf_rf_clear_test.rs` executes `Pushfd` at `CODE32` on a
/// `Mode32` engine -- the 32-bit push the wave-3 pins had not run, added to
/// pin that the stored image clears RF and VM.
/// **1,140, measured on 2026-09-22** (wave 6 task FAR, from the merged gate's
/// printout): `tests/far_branch_test.rs` runs the far `JMP`/`CALL`/`RETF`
/// forms at both bitnesses to reach the width refusal and the RPL rules,
/// eight encodings under tags no hand-written test had put them under.
/// **1,142, measured on 2026-09-22** (wave 6 task H2-R, two rows in two
/// commits, both from `tests/x86_string_ops_mode_test.rs`): `CODE64 Std` —
/// the backwards-REP fault test's `std`, the first one any hand-written test
/// has executed in 64-bit mode, the only other one being a `Mode32` test in
/// the same file — and `CODE64 Stosw_m16_AX`, the straddling-store test's
/// `rep stosw`, a width that file had at `CODE32` and not at `CODE64`.
/// Measured rather than attributed: every other hand-written binary was run
/// with `REMU64_INSN_CENSUS` pointed at one file and the rows this binary
/// alone contributes were taken from the difference. Neither is a string
/// encoding the oracle does not already cover, which is why
/// `handwritten_unchecked` did not move for either.
///
/// **1,166, measured on 2026-11-23**: the same complete 135-binary census;
/// pin the observed encodings instead of tolerating eighteen rows of silent loss.
/// The same 154 binaries executed 1,308 distinct encodings.
/// The same 161-binary census recorded 1,383 distinct (bitness, encoding) pairs.
/// Measured on f8d6fe21: 1,387 rows, adding VMASKMOVDQU in both modes and
/// 16-bit INC/DEC in long mode; no previously recorded row disappeared.
/// **1,669, measured on 2026-12-03**: seven rows from the two x87 regressions
/// in `tests/x87_test.rs` (unmasked arithmetic exceptions, C1 after a
/// rounding store); `handwritten_unchecked` fell by the same seven.
/// **1,762 since task MMX**, measured 2026-12-09: the MMX encodings
/// `mmx_refusal_test.rs` now executes, and the twelve new claimed rows.
const HAND_WRITTEN_ROW_FLOOR: usize = 1762;

/// The ceiling on how many distinct encodings any **one** hand-written test
/// binary may execute.
///
/// This is the guard on the *denominator* of the number below, and it is the
/// half [`the_binaries_argued_out_of_the_count_are_exactly_these_four`] cannot
/// cover. That test pins the four sweeps that are argued out **by name**; it
/// says nothing about a *fifth* sweep appearing under a name nobody has argued
/// about, and [`hand_written_targets`] takes everything not on the list, so a
/// new whole-population sweep is silently counted as a hand-written check of
/// every row it touches.
///
/// Measured rather than argued, and by the same injection that established the
/// hazard: adding one whole-population sweep to the hand-written set takes
/// "rows nothing checks" from **1,973 to 0** and "at any bitness" from 1,509 to
/// 0, with **every** existing ratchet still green — the two ceilings are upper
/// bounds and 0 is under them, the binary floor *rises* (106 → 107) because a
/// sweep is a binary, and the row floor rises with it (1,052 → 7,348). That is
/// defect 5 of this project's own audit, one step removed: the list was pinned,
/// the population it is a list *of* was not.
///
/// A ceiling per binary rather than on the total, because a sweep and a hundred
/// hand-written tests are indistinguishable in a total. It is the shape that
/// tells them apart, and the two are an order of magnitude apart: the four
/// argued-out sweeps execute 7,273 / 6,834 / 3,293 / 1,027 rows each, while the
/// busiest genuinely hand-written binary in the crate is `mmx_refusal_test` at
/// **247**, then `cpuid_honesty_test` at 201, then a drop to 54 and a long tail
/// of tens. **500** is where the ceiling sits: twice the busiest real test, so
/// ordinary growth does not cry wolf, and half the *smallest* of the four
/// sweeps, so anything that walks the claimed set walks into it. Both halves of
/// that gap are measured, and the assertion prints the offending binary and its
/// count so a legitimate raise has the number in front of it.
const HAND_WRITTEN_PER_BINARY_CEILING: usize = 500;

/// The ceiling on rows in the oracle's own three populations that **no**
/// hand-written test executes at their own bitness.
///
/// This is the number P1.15 asked for, and it is a ceiling rather than a floor
/// because the direction that must not happen quietly is *growth*: a new
/// encoding that dispatches, gets an exemption or a scaffolding-only case, and
/// has nothing else looking at it, is exactly the thing this counts.
///
/// **2,002 when it was first taken**, of a population of 2,324. The split it
/// arrived in is the finding, not the total: the 251 named exemptions — the set
/// that says in writing that no oracle case can ever be written — had **46**
/// rows with nothing looking at them, 24 of them `CODE64`; the scaffolding-only
/// rows had 276 of 282; and the uncovered `CODE32` rows 1,736 of 1,791.
///
/// P1.15 closed the exemptions: 24 `CODE64` rows and 5 more `CODE32` ones got
/// hand-written pins (`far_branch_test.rs`, `system_state_test.rs`,
/// `segment_load_test.rs`, `string_ops_extended_test.rs`), which is why the
/// number is 1,973 now and why both exempt buckets read zero at the "any
/// bitness" relation below. The remainder is the other two buckets, and their
/// fix is oracle work — a scaffolding-only row wants to be a case's own
/// subject, not a hand-written test.
const NOTHING_CHECKS_CEILING: usize = 1973;

/// The same ceiling under the weaker relation: the row's `Code` is executed by
/// no hand-written test at **any** bitness.
///
/// Two numbers rather than one because they answer different questions and the
/// gap between them is itself a finding. `Sldt_r32m16` is checked at `CODE32`
/// by `system_state_test.rs` and at `CODE64` by nothing — strictly a gap, since
/// nothing in the tree showed the 64-bit form storing anything; loosely, the
/// handler had been looked at. The strict number leads because the census's
/// unit is the row, not the handler.
///
/// 1,540 when first taken and 1,509 now. **Every one of the 251 named
/// exemptions is above this line**: the 17 `CODE32` exempt rows still short of
/// the strict relation all have a `CODE64` pin of the same `Code`, and the
/// remainder of this number is the scaffolding-only and uncovered buckets.
const NOTHING_CHECKS_ANY_BITNESS_CEILING: usize = 1509;

/// The head of the file [`the_population_nothing_checks`] writes.
const NOTHING_CHECKS_HEADER: &str = "\
# Rows the differential oracle does not cover as a case's own subject, and
# which no hand-written test in this crate executes either. Generated by
# remu64/tests/differential/census.rs::the_population_nothing_checks -- do not
# hand-edit, and do not treat as a work list without reading the two
# qualifications below.
#
# 'Nothing checks it' means: no test binary under remu64/tests/ executed this
# encoding, other than the four in NOT_A_HAND_WRITTEN_CHECK -- the oracle
# itself and the three whole-population sweeps, which execute rows by
# construction rather than because someone decided the instruction was worth a
# test. So every row below IS still executed and class-pinned by
# tests/isa_surface.rs, and many are also asked one hardware question by
# tests/alignment_rule.rs. What none of them has is a check of what the
# instruction computes.
#
# The bracketed label is the reason the oracle does not cover it:
#   exempt            a named exemption says no oracle case can be written.
#                     These are the sharpest rows here: the oracle has said in
#                     writing that it cannot come and help, so a hand-written
#                     test is the only thing that could ever check them.
#   scaffolding-only  a case executes it, but only inside somebody else's blob.
#                     The fix is usually to make it a case's own subject, which
#                     is oracle work rather than hand-written work.
#   uncovered         no case executes it at all. At CODE32 most of these are
#                     twin-covered (see the gap list) and are X9's work, not
#                     this list's.
#
# A row marked 'the same Code is executed at the other bitness' has a
# hand-written test for its encoding in the other mode. That is weaker than a
# check of this row and stronger than nothing, and it is marked rather than
# filtered so that a reader can choose.
";

/// How many of the population's rows the four excluded sweeps do reach.
///
/// Not a ratchet — it is printed so that "nothing checks it" is never read as
/// "nothing has ever executed it", which would be false: `isa_surface` executes
/// and classifies every claimed row by construction.
fn sweep_note(population: usize) -> String {
    format!(
        "  every one of those {population} rows is nonetheless executed and \
         class-pinned by tests/isa_surface.rs, which is why this number is \
         about checks of what an instruction computes rather than about \
         execution. See NOT_A_HAND_WRITTEN_CHECK.\n"
    )
}

/// P1.15's number: of the rows this oracle does not cover as a case's own
/// subject, how many has nothing else in the crate even executed.
///
/// The three populations are the census's own, recomputed here from the same
/// two inputs the report above uses, so there is no list to fall out of step
/// with: the exempt rows, the covered-only-as-scaffolding rows, and the
/// uncovered rows. What is new is the second measurement they are partitioned
/// against.
/// The exclusion set is the one input to the number above that no ratchet
/// guards, and dropping one entry makes the answer *flattering* rather than
/// alarming.
///
/// Measured rather than argued: deleting the `isa_surface` entry takes
/// "executed by no hand-written test" from **1,973 to 0** — the best possible
/// answer — and every ratchet still passes, because they are the wrong shape
/// for this failure. The two ceilings are upper bounds and 0 is under them;
/// the binary floor *rises* (106 → 107) because an exclusion removed is a
/// binary added; the row floor rises with it (1,052 → 7,348); and the
/// zero-caps on "no check at all" are satisfied trivially once nothing is
/// unchecked.
///
/// A floor under the headline number is the wrong fix — that number is
/// supposed to fall as work lands. What must not change quietly is *which
/// binaries are argued out*, so that is what is pinned: the set, by name. A
/// wave that wants to add or drop one writes the argument in
/// [`NOT_A_HAND_WRITTEN_CHECK`] and updates this list in the same change,
/// which is the same rule every exemption ceiling in this file already carries.
#[test]
fn the_binaries_argued_out_of_the_count_are_exactly_these_four() {
    let mut named: Vec<&str> = NOT_A_HAND_WRITTEN_CHECK.iter().map(|n| n.binary).collect();
    named.sort_unstable();
    assert_eq!(
        named,
        [
            "alignment_rule",
            "differential",
            "isa_surface",
            "shape_equivalence"
        ],
        "the set of binaries argued out of `the_population_nothing_checks` changed. \
         Each one removed makes the reported number smaller with no ratchet firing \
         -- dropping `isa_surface` alone takes it from 1973 to 0 -- so the set is \
         pinned here and a change to it needs the argument written beside it in \
         NOT_A_HAND_WRITTEN_CHECK"
    );

    // Each named binary must still exist, or it is arguing out nothing and the
    // reason beside it has quietly stopped describing the tree. `differential`
    // is the directory rather than a `.rs` file, which is why both shapes count.
    let tests = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests");
    for entry in NOT_A_HAND_WRITTEN_CHECK {
        let as_file = tests.join(format!("{}.rs", entry.binary));
        let as_dir = tests.join(entry.binary);
        assert!(
            as_file.is_file() || as_dir.is_dir(),
            "`{}` is argued out of the count but no such test target exists: \
             neither {} nor {}/",
            entry.binary,
            as_file.display(),
            as_dir.display()
        );
    }
}

#[test]
fn the_population_nothing_checks() {
    if std::env::var_os(CENSUS_CHILD_ENV).is_some() {
        return;
    }

    let hand = hand_written_census();
    let strict = std::env::var_os(REQUIRE_HANDWRITTEN_CENSUS).is_some();
    if (!hand.missing.is_empty() || !hand.stale.is_empty()) && !strict {
        report(&format!(
            "\nthe population nothing checks: NOT MEASURED — {} of this \
             crate's test binaries are not built and {} are older than the \
             source they were built from, so no number is reported. Run \
             `cargo test -p remu64` (or the whole workspace) rather than \
             `--test differential` alone; {REQUIRE_HANDWRITTEN_CENSUS}=1 makes \
             this a failure, and `cargo xtask gate` sets it.\n",
            hand.missing.len(),
            hand.stale.len()
        ));
        return;
    }
    assert!(
        hand.missing.is_empty(),
        "{REQUIRE_HANDWRITTEN_CENSUS} is set, so a test target with no built \
         binary is a failure rather than a smaller population: {:?}",
        hand.missing
    );
    assert!(
        hand.stale.is_empty(),
        "{REQUIRE_HANDWRITTEN_CENSUS} is set, and these test binaries are older \
         than the source they were built from, so the number below would be \
         taken over a tree that no longer exists: {:?}",
        hand.stale
    );
    assert!(
        hand.silent.is_empty(),
        "these test binaries reported no completed libtest tests, so they did not \
         run and the encodings they would have executed are being reported as \
         checked by nothing: {:?}",
        hand.silent
    );
    assert!(
        hand.failed.is_empty(),
        "these hand-written test binaries ran but did not pass, so each stopped its failing tests at the panic and the encodings after it are missing from the count below. A failing sibling is its own finding, not a smaller population. Each is quoted from its own output as it failed here, where it ran beside the others; it may pass on its own:\n  {}",
        hand.failed.join("\n  ")
    );
    assert!(
        hand.unwritten.is_empty(),
        "these hand-written test binaries executed encodings they could not write to their census file (they said so on stderr), so the count below would report them as executed by nothing:\n  {}",
        hand.unwritten.join("\n  ")
    );
    assert!(
        hand.binaries >= HAND_WRITTEN_BINARY_FLOOR,
        "only {} hand-written test binaries were re-run, below the floor of \
         {HAND_WRITTEN_BINARY_FLOOR}. The number below is taken from what they \
         executed, so a runner that finds three of them reports a confident \
         and meaningless answer.",
        hand.binaries
    );
    assert!(
        hand.rows.len() >= HAND_WRITTEN_ROW_FLOOR,
        "the hand-written test binaries executed {} distinct encodings, below \
         the floor of {HAND_WRITTEN_ROW_FLOOR}. The binary floor catches the \
         runner breaking; this one catches the tests being hollowed out.",
        hand.rows.len()
    );
    // The third of the trio, and the one that guards the *denominator*. The two
    // floors above catch the hand-written set shrinking; this catches it
    // swallowing a whole-population sweep, which is the direction that makes
    // the number below flattering rather than alarming.
    let busiest: Vec<String> = hand
        .per_binary
        .iter()
        .filter(|(_, n)| **n > HAND_WRITTEN_PER_BINARY_CEILING)
        .map(|(stem, n)| format!("  {stem}: {n} distinct encodings"))
        .collect();
    assert!(
        busiest.is_empty(),
        "these hand-written test binaries each execute more than \
         {HAND_WRITTEN_PER_BINARY_CEILING} distinct encodings, which is the \
         shape of a whole-population sweep rather than of a test somebody wrote \
         about an instruction. Counting one as a hand-written check makes every \
         row it touches stop being 'checked by nothing' without anybody \
         deciding that. Either argue it out in NOT_A_HAND_WRITTEN_CHECK (and \
         update `the_binaries_argued_out_of_the_count_are_exactly_these_four` \
         in the same change), or raise this ceiling with the reason:\n{}",
        busiest.join("\n")
    );

    let run = census_run();
    let recorded = code_rows(&run.census);
    let solo = solo_rows(&run.census);
    let expected_text =
        std::fs::read_to_string(expected_path()).expect("reading tests/isa_surface.expected");
    let surface = expected_surface(&expected_text);
    let by_name = codes_by_name();
    let rules = exemptions();

    // The population: every `Executes` row this oracle does not cover as a
    // case's own subject, split by *why* — which is the split that decides what
    // a reader should do about it.
    let mut population: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (key, class) in &surface {
        if class != "Executes" {
            continue;
        }
        let (tag, name) = key.split_once(' ').unwrap_or(("", ""));
        let bucket = if !recorded.contains(key) {
            let exempt = by_name
                .get(name)
                .copied()
                .is_some_and(|c| rules.iter().any(|r| (r.covers)(c)));
            if exempt { "exempt" } else { "uncovered" }
        } else if !solo.contains(key) {
            "scaffolding-only"
        } else {
            continue;
        };
        population
            .entry(format!("{tag} {bucket}"))
            .or_default()
            .push(key.clone());
    }

    let mut text = String::from("\nThe population nothing checks (P1.15)\n");
    let mut dump = String::from(NOTHING_CHECKS_HEADER);
    let mut unchecked_total = 0usize;
    let mut unchecked_any_bitness_total = 0usize;
    let mut population_total = 0usize;
    // The zero-cap. See the assertion below for why it is over the exemptions
    // and not over the whole population.
    let mut exempt_and_unchecked: Vec<String> = Vec::new();
    for (bucket, rows) in &population {
        let unchecked: Vec<&String> = rows.iter().filter(|r| !hand.rows.contains(*r)).collect();
        for row in &unchecked {
            let elsewhere = row
                .split_once(' ')
                .is_some_and(|(_, n)| hand.names.contains(n));
            let note = if elsewhere {
                "\t[the same Code is executed at the other bitness]"
            } else {
                ""
            };
            dump.push_str(&format!("{row}\t[{bucket}]{note}\n"));
        }
        let unchecked_any: Vec<&String> = rows
            .iter()
            .filter(|r| {
                r.split_once(' ')
                    .is_none_or(|(_, n)| !hand.names.contains(n))
            })
            .collect();
        if bucket.ends_with("exempt") {
            exempt_and_unchecked.extend(unchecked_any.iter().map(|r| (*r).clone()));
        }
        let unchecked_any = unchecked_any.len();
        population_total += rows.len();
        unchecked_total += unchecked.len();
        unchecked_any_bitness_total += unchecked_any;
        text.push_str(&format!(
            "  {bucket}: {} rows, {} of which no hand-written test executes at \
             their own bitness ({unchecked_any} at any bitness).\n",
            rows.len(),
            unchecked.len()
        ));
    }
    text.push_str(&format!(
        "  total: {population_total} rows the oracle does not cover as a \
         case's own subject; {unchecked_total} of them are executed by no \
         hand-written test in this crate (ceiling {NOTHING_CHECKS_CEILING}), \
         and {unchecked_any_bitness_total} by none at any bitness (ceiling \
         {NOTHING_CHECKS_ANY_BITNESS_CEILING}).\n"
    ));
    text.push_str(&format!(
        "  measured by re-running {} hand-written test binaries (floor \
         {HAND_WRITTEN_BINARY_FLOOR}), which between them executed {} distinct \
         encodings (floor {HAND_WRITTEN_ROW_FLOOR}).\n",
        hand.binaries,
        hand.rows.len()
    ));
    // The same drift note the Code census prints, for the same reason: these
    // two floors sat at 100 and 1,000 against 115 and 1,068, and nothing said
    // so. Unconditional here — neither number depends on a host capability,
    // since every hand-written binary that skips still runs and still records.
    let hand_drift: Vec<String> = [
        (
            "HAND_WRITTEN_BINARY_FLOOR",
            HAND_WRITTEN_BINARY_FLOOR,
            hand.binaries,
        ),
        (
            "HAND_WRITTEN_ROW_FLOOR",
            HAND_WRITTEN_ROW_FLOOR,
            hand.rows.len(),
        ),
    ]
    .into_iter()
    .filter(|(_, floor, measured)| measured > floor)
    .map(|(name, floor, measured)| format!("    {name} is {floor}, measured {measured}\n"))
    .collect();
    if !hand_drift.is_empty() {
        text.push_str(
            "  note: these floors sit below what this run measured, and a floor \
             below its measurement tolerates losing the difference in silence. \
             Raise each onto its number, in the commit that moved it:\n",
        );
        text.extend(hand_drift);
    }
    text.push_str(&sweep_note(unchecked_total));
    // The list itself, per-pid and rewritten every run, for the same reason
    // the gap list is a file: it is two thousand lines and it is the artefact
    // the next wave works from.
    sweep_old_reports(&std::env::temp_dir(), "remu64-nothing-checks-");
    let list = std::env::temp_dir().join(format!("remu64-nothing-checks-{}.txt", process::id()));
    let _ = std::fs::remove_file(&list);
    if std::fs::write(&list, &dump).is_ok() {
        text.push_str(&format!("  the rows themselves: {}\n", list.display()));
    }
    for skipped in NOT_A_HAND_WRITTEN_CHECK {
        text.push_str(&format!(
            "  not counted as a check: {} — {}\n",
            skipped.binary, skipped.reason
        ));
    }
    report(&text);

    // **The same segment guard the Code census carries, for the same reason.**
    //
    // Every number below is "rows no hand-written binary executed", and a host
    // with no 32-bit code segment at RPL=3 runs no Mode32 case in any of the
    // 115 binaries either — `mode32_disassembly_test`, `stack32`, the x87
    // Mode32 rosters, all of them skip exactly as this directory's own Mode32
    // cases do. So the population nothing checks is legitimately larger there,
    // and by a lot: measured with the segment forced absent, `unchecked_total`
    // is **2,211 against the ceiling of 1,973** and this test went red on a
    // machine that has lost nothing. That is the defect this file's Code census
    // had at its two CODE32 floors, one section along, and it is the same
    // answer — `REMU64_REQUIRE_MODE32=1`, which `cargo xtask gate` sets, is
    // what turns the skip back into a loud failure on a machine that is
    // supposed to have the segment.
    //
    // It guards the whole section rather than the CODE32 half of each number,
    // because the numbers are aggregates over both bitnesses and splitting them
    // would mean two more ceilings, each needing a figure measured on a machine
    // this project does not have.
    if !host_supports_mode32() {
        return;
    }

    // The zero-cap, and it is deliberately over the **exempt** rows alone.
    //
    // A ceiling on the whole population can only catch growth; it cannot say
    // that any particular row matters more than another, and most of that
    // population is scaffolding-only or uncovered rows whose right fix is an
    // oracle case rather than a hand-written test. The exemptions are the
    // opposite: each one is a written statement that **no oracle case can ever
    // be written**, so a hand-written test is the only thing that could check
    // it, and an exemption with nothing behind it is a decision that has
    // quietly stopped being observed by anything at all. That set was 46 rows
    // when P1.15 measured it and is empty now, so the honest ratchet is zero
    // rather than a number — the same shape as the `contradicted` check above,
    // which is the exemption predicate's other failure mode.
    assert!(
        exempt_and_unchecked.is_empty(),
        "{} rows carry a named exemption — the census's own statement that no \
         oracle case can ever cover them — and no hand-written test in this \
         crate executes them at any bitness, so nothing whatsoever checks what \
         they do. Write the pin (see far_branch_test.rs, system_state_test.rs \
         and segment_load_test.rs for the four shapes P1.15 wrote) or withdraw \
         the exemption:\n{}",
        exempt_and_unchecked.len(),
        exempt_and_unchecked.join("\n")
    );
    assert!(
        unchecked_total <= NOTHING_CHECKS_CEILING,
        "{unchecked_total} rows of the population have no hand-written test \
         executing them at their own bitness, above the ceiling of \
         {NOTHING_CHECKS_CEILING}. A row entered a population the oracle does \
         not reach and nothing else looked at it either; either write the \
         check, or raise this number with the argument for why it may grow."
    );
    assert!(
        unchecked_any_bitness_total <= NOTHING_CHECKS_ANY_BITNESS_CEILING,
        "{unchecked_any_bitness_total} rows of the population have no \
         hand-written test executing their encoding at any bitness, above the \
         ceiling of {NOTHING_CHECKS_ANY_BITNESS_CEILING}."
    );

    // The record: the README's "hand-written checks" row, which quotes the
    // unchecked rows over the population, the binaries re-run and the
    // encodings they executed, and prints the checked fraction as its bar.
    // Past the segment guard above, and on a host missing no feature, for the
    // reason `record_figures` gives.
    match first_missing_feature() {
        None => record_figures(&[
            ("handwritten_unchecked", whole(unchecked_total)),
            ("handwritten_population", whole(population_total)),
            ("handwritten_binaries", whole(hand.binaries)),
            ("handwritten_encodings", whole(hand.rows.len())),
            (
                "handwritten_checked_pct",
                percent(population_total - unchecked_total, population_total),
            ),
        ]),
        Some(missing) => report(&record_not_checked(&format!(
            "this host has no {missing}, so the hand-written binaries that need it skipped"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_population_is_collected_only_once() {
        use std::sync::{
            Barrier,
            atomic::{AtomicUsize, Ordering},
        };

        let cache = OnceLock::new();
        let starts = AtomicUsize::new(0);
        let barrier = Barrier::new(4);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    barrier.wait();
                    let refused = std::panic::catch_unwind(|| {
                        shared_census(&cache, || {
                            starts.fetch_add(1, Ordering::Relaxed);
                            Err("refused fixture".to_string())
                        });
                    });
                    assert!(refused.is_err());
                });
            }
        });
        assert_eq!(starts.into_inner(), 1);
        assert!(matches!(cache.get(), Some(Err(e)) if e == "refused fixture"));
    }

    /// The two properties that make this a count of *tests* rather than of
    /// anything else: one test that reached the path twice is one, and two
    /// tests that reached it through the same helper are two.
    #[test]
    fn a_name_reached_twice_is_counted_once() {
        let stderr = "\
mode32-census: strings::string_rep_mode32
mode32-census: strings::string_rep_mode32
mode32-census: strings::string_repe_mode32
";
        assert_eq!(census_names(stderr).len(), 2);
    }

    /// Nothing but `record` writes the census file, but the marker is what
    /// makes that a property of the parser rather than an assumption about the
    /// file system: text the census did not write is not a name.
    #[test]
    fn unmarked_output_is_not_a_name() {
        let stderr = "\
running 269 tests
skipping: this host has no 32-bit code segment at selector 0x23
mode32-census: bcd::bcd_adjusts
test result: FAILED. 84 passed; 185 failed
";
        let names = census_names(stderr);
        assert_eq!(names.len(), 1);
        assert!(names.contains("bcd::bcd_adjusts"));
    }

    /// An empty census is a count of zero, not a parse error — and zero is
    /// below any floor, which is how a suite that stopped running its Mode32
    /// cases altogether reports itself.
    #[test]
    fn no_census_lines_is_zero_names() {
        assert!(census_names("running 0 tests\n").is_empty());
    }

    #[test]
    fn a_listing_is_counted_by_its_test_rows() {
        let stdout = "\
bcd::bcd_adjusts: test
decode::arpl_is_not_movsxd: test
strings::string_rep_mode32: test

3 tests, 0 benchmarks
";
        assert_eq!(listed_tests(stdout), Some(3));
    }

    /// The meter is not part of what it measures: this module's own rows come
    /// out of the denominator, or the printed fraction gets worse every time
    /// someone adds a unit test to the parser above.
    #[test]
    fn the_census_does_not_count_itself() {
        let stdout = "\
bcd::bcd_adjusts: test
census::mode32_coverage_does_not_regress: test
census::tests::a_name_reached_twice_is_counted_once: test

3 tests, 0 benchmarks
";
        assert_eq!(listed_tests(stdout), Some(1));
    }

    /// A case reached twice is one pair, and two cases under one test are two
    /// pairs while still being one name. This is the distinction the test-level
    /// floor could not make: a roster hollowed out from four cases to one keeps
    /// its name and loses three pairs.
    #[test]
    fn cases_are_counted_separately_from_the_tests_that_run_them() {
        let stderr = "\
mode32-census: stack32::the_stack_slot_is_four_bytes\tpush eax
mode32-census: stack32::the_stack_slot_is_four_bytes\tpush eax
mode32-census: stack32::the_stack_slot_is_four_bytes\tpop ecx
mode32-census: counters32::the_loop_family_counts_in_ecx\tloop
";
        assert_eq!(census_names(stderr).len(), 2);
        assert_eq!(census_pairs(stderr).len(), 3);
    }

    /// A line written before the case name existed still yields its test, so
    /// the name-level floor cannot be broken by a malformed line.
    #[test]
    fn a_line_without_a_case_is_still_a_name() {
        let stderr = "mode32-census: bcd::bcd_adjusts\n";
        let names = census_names(stderr);
        assert_eq!(names.len(), 1);
        assert!(names.contains("bcd::bcd_adjusts"));
    }

    /// Output that is not a listing must not be read as a denominator of zero,
    /// which would make `count of 0` and pass unnoticed.
    #[test]
    fn output_that_is_not_a_listing_has_no_count() {
        assert_eq!(listed_tests("error: could not run\n"), None);
    }

    /// A failed test of the census child is by design only if its harness
    /// finished its roster first (task GATEFLAKE-A fix round 1, M4).
    #[test]
    fn a_failed_census_test_that_did_not_finish_its_roster_is_named() {
        let output = "test a::x ... FAILED\ntest b::y ... FAILED\ntest c::z ... ok\n";
        let census = format!("{FINISHED_MARKER} a::x\n{FINISHED_MARKER} c::z\n");
        assert_eq!(
            failed_before_finishing(output, &census),
            vec!["b::y".to_string()]
        );
        assert!(
            failed_before_finishing(output, &format!("{census}{FINISHED_MARKER} b::y\n"))
                .is_empty()
        );
    }

    #[test]
    fn early_panic_names_the_unfinished_test_not_another_tests_tally() {
        let log = "thread 'a::tally' (1) panicked at x:1:\nexpected one-draw tally\n\nthread 'a::early' (2) panicked at x:2:\n\nwrong observation PC\nthread 'a::empty' (3) panicked at x:3:\n---- next stdout ----\nunrelated";
        assert_eq!(
            early_panic_excerpt(log, "a::early"),
            "a::early: wrong observation PC"
        );
        assert_eq!(early_panic_excerpt(log, "a::empty"), "a::empty");
        assert_eq!(early_panic_excerpt(log, "a::absent"), "a::absent");
    }

    /// A census line the child could not write is read back from its
    /// stderr, with the reason; nothing else there is such a line.
    #[test]
    fn a_census_line_the_child_could_not_write_is_read_from_its_stderr() {
        let stderr =
            format!("noise\n{LOST_MARKER} {MARKER} bcd::t\tcase\tAccess is denied. (os error 5)\n");
        let lost = census_lost_lines(&stderr);
        assert_eq!(lost.len(), 1, "{lost:?}");
        assert!(lost[0].contains("Access is denied"), "{lost:?}");
    }

    /// A result must count executed tests; ignored or filtered tests do not count.
    #[test]
    fn a_result_line_is_what_proves_the_child_ran() {
        assert!(ran_a_suite("test result: FAILED. 84 passed; 185 failed\n"));
        assert!(ran_a_suite(
            "test result: ok. 1 passed; 0 failed; 0 ignored"
        ));
        assert!(ran_a_suite("test result: FAILED. 0 passed; 1 failed"));
        assert!(!ran_a_suite(
            "test result: ok. 0 passed; 0 failed; 2 ignored; 9 filtered out"
        ));
        assert!(!ran_a_suite("test result: ok. invalid passed; 1 failed"));
        assert!(!ran_a_suite("error[E0432]: unresolved import\n"));
    }

    /// A row the child reported it could not write is read back with its
    /// reason; any other stderr line is not such a row.
    #[test]
    fn a_row_the_child_could_not_write_is_read_from_its_stderr() {
        let marker = remu64::insn_census::INSN_LOST_MARKER;
        let stderr = format!(
            "noise\n{marker} CODE64 Aaa\tlegacy_bcd_test-0123\tD:\\x could not be written: Access is denied. (os error 5)\n"
        );
        let lost = census_lost_rows(&stderr);
        assert_eq!(lost.len(), 1, "{lost:?}");
        let why = lost
            .get("CODE64 Aaa")
            .expect("the row, keyed as census_rows keys it");
        assert!(why.contains("Access is denied"), "{why}");
    }

    // -----------------------------------------------------------------------
    // The `Code` census
    // -----------------------------------------------------------------------

    /// The property that makes this a count of **encodings** and not of cases:
    /// a variant twenty cases execute is one row. It is the whole reason the
    /// gap list is a set of `Code` names rather than a set of rosters — a
    /// roster hollowed out to one case keeps its name, and only the encodings
    /// it stopped running disappear from here.
    #[test]
    fn a_variant_executed_by_many_cases_is_one_row() {
        let census = "\
code-census: CODE64 Add_rm8_r8
code-census: CODE64 Add_rm8_r8
code-census: CODE64 Xor_rm64_r64
";
        assert_eq!(code_rows(census).len(), 2);
    }

    /// The two bitnesses do not merge. `27` is DAA in 32-bit code and #UD in
    /// 64-bit; a census that pooled them would credit a `CODE64` row to a case
    /// that only ever ran in the excursion.
    #[test]
    fn the_two_bitnesses_are_separate_rows() {
        let census = "\
code-census: CODE64 Inc_rm32
code-census: CODE32 Inc_rm32
";
        let rows = code_rows(census);
        assert_eq!(rows.len(), 2);
        assert!(rows.contains("CODE64 Inc_rm32"));
        assert!(rows.contains("CODE32 Inc_rm32"));
    }

    /// Text the census did not write is not a row — the same belt and braces
    /// [`census_names`] has, and for the same reason: at one draw per case most
    /// of this binary's tests panic, and a panic message is arbitrary text.
    #[test]
    fn unmarked_output_is_not_a_code_row() {
        let census = "\
running 284 tests
mode32-census: bcd::bcd_adjusts\tdaa
code-census: CODE64 Daa
thread 'x' panicked at CODE64 Nothing
";
        let rows = code_rows(census);
        assert_eq!(rows.len(), 1);
        assert!(rows.contains("CODE64 Daa"));
    }

    /// The marking itself, which had no test at all until the review found
    /// that only one of its two failure directions was loud.
    ///
    /// `let alone = rows.len() == 1` → `let alone = false` fails everywhere,
    /// noisily. `→ true` marked all 1,252 covered CODE64 rows solo, made the
    /// solo floor identical to the covered floor and so permanently satisfied,
    /// and **passed all nineteen census tests**. The inflating direction is the
    /// one someone reaches for to make a red build green, and it was the one
    /// nothing guarded. This is the property, tested against bytes:
    ///
    /// * one instruction alone → a `Code` row *and* a solo row;
    /// * two instructions in one blob → two `Code` rows and **no** solo row.
    #[test]
    fn a_lone_instruction_is_marked_solo_and_a_sequence_is_not() {
        // 48 31 C0 = xor rax,rax
        let solo = code_census_lines(&[0x48, 0x31, 0xC0], false);
        assert_eq!(
            solo.lines().filter(|l| l.starts_with(CODE_MARKER)).count(),
            1,
            "one instruction is one code row: {solo:?}"
        );
        assert_eq!(
            solo.lines().filter(|l| l.starts_with(SOLO_MARKER)).count(),
            1,
            "a case whose whole blob is one instruction covers it as a \
             subject: {solo:?}"
        );

        // The same instruction twice: a sequence, so neither row is solo.
        let seq = code_census_lines(&[0x48, 0x31, 0xC0, 0x48, 0x31, 0xC0], false);
        assert_eq!(
            seq.lines().filter(|l| l.starts_with(CODE_MARKER)).count(),
            2,
            "two instructions are two code rows: {seq:?}"
        );
        assert_eq!(
            seq.lines().filter(|l| l.starts_with(SOLO_MARKER)).count(),
            0,
            "a row reached inside a multi-instruction blob is scaffolding, not \
             a case's subject, and must not be marked solo: {seq:?}"
        );
    }

    /// The bitness decides the tag, and it is not cosmetic: the same three
    /// bytes are a different `Code` at the two bitnesses, which is the whole
    /// subject of `decode.rs`.
    #[test]
    fn the_recorded_tag_follows_the_bitness() {
        assert!(code_census_lines(&[0x48, 0x31, 0xC0], false).contains("CODE64 "));
        // 0x48 is DEC EAX in 32-bit mode, so this is two instructions there.
        let m32 = code_census_lines(&[0x48, 0x31, 0xC0], true);
        assert!(m32.contains("CODE32 "), "{m32:?}");
        assert!(!m32.contains("CODE64 "), "{m32:?}");
    }

    /// A blob that does not decode is not a row. `INVALID` names no encoding,
    /// so recording it would put a name in the census that no
    /// `isa_surface.expected` row can ever match.
    #[test]
    fn bytes_that_do_not_decode_are_not_rows() {
        // 0x06 is PUSH ES, which does not exist in 64-bit mode.
        assert!(
            code_census_lines(&[0x06], false).is_empty(),
            "an undecodable blob is a bug in the case, not a coverage row"
        );
        assert!(code_census_lines(&[], false).is_empty());
    }

    /// The census's keys must be `isa_surface.expected`'s keys, or every row
    /// lands in partition 2 and the report says the oracle covers nothing.
    /// Checked against the real file rather than against a sample of it.
    #[test]
    fn the_census_keys_the_way_the_expectation_file_does() {
        let text = std::fs::read_to_string(expected_path()).expect("isa_surface.expected");
        let surface = expected_surface(&text);
        assert!(surface.contains_key("CODE64 Add_rm8_r8"));
        assert_eq!(
            surface.get("CODE64 Add_rm8_r8").map(String::as_str),
            Some("Executes")
        );
        // And the classification word is the first one, so a reason in
        // brackets does not turn `RefusedByGuard [x]` into a class of its own.
        assert!(
            surface.values().all(|c| matches!(
                c.as_str(),
                "Executes" | "RefusedByGuard" | "NoArm" | "DecoderRejects"
            )),
            "expected_surface kept more than the classification word"
        );
    }

    /// The `Code` variants `isa_surface.expected` calls `Executes`, in either
    /// bitness — the only rows an exemption can actually remove from anything.
    fn executing_codes() -> BTreeSet<Code> {
        let text = std::fs::read_to_string(expected_path()).expect("isa_surface.expected");
        let by_name = codes_by_name();
        expected_surface(&text)
            .into_iter()
            .filter(|(_, class)| class == "Executes")
            .filter_map(|(key, _)| {
                key.split_once(' ')
                    .and_then(|(_, n)| by_name.get(n).copied())
            })
            .collect()
    }

    /// An exemption that captures nothing is a dead row: it names a reason for
    /// encodings that no longer exist under those names, and it will go on
    /// looking like a decision long after it has stopped being one.
    ///
    /// Counted over the **`Executes`** set, not over `Code::values()`, and the
    /// difference is the whole strength of the test. A predicate that captures
    /// only `NoArm` or `RefusedByGuard` rows subtracts nothing from any gap
    /// list while reading, in the report, exactly like a decision — and the
    /// weaker version could not tell the two apart.
    #[test]
    fn no_exemption_is_dead() {
        let executes = executing_codes();
        for rule in exemptions() {
            let hits = executes.iter().filter(|c| (rule.covers)(**c)).count();
            assert!(
                hits > 0,
                "the exemption {:?} captures no Code variant that \
                 isa_surface.expected calls Executes, in either bitness, so it \
                 removes nothing from any gap list and is a decision only in \
                 appearance",
                rule.label
            );
        }
    }

    /// The entry-level check `no_exemption_is_dead` cannot make.
    ///
    /// That test iterates *rules*, so a name inside a list-shaped predicate can
    /// stop matching any live row and hide behind its neighbours. `Code::Int1`
    /// did precisely that: `NoArm` in both bitnesses, exempting zero rows, and
    /// the suite green — while `oracle.rs`'s comment claimed "`census.rs` fails
    /// if any entry here stops matching anything, so a rename cannot leave a
    /// dead row behind". This is that claim, made true.
    #[test]
    fn every_faulting_encoding_named_is_a_live_row() {
        let executes = executing_codes();
        // Both of the list-shaped predicates, because splitting one list
        // into two is exactly the move that would let a name slip out from
        // under this test while the code still compiles.
        let dead: Vec<String> = crate::oracle::DELEGATED_TO_AN_INTERRUPT_HOOK
            .iter()
            .chain(crate::oracle::FAULTS_INSIDE_THE_EXCURSION)
            .filter(|c| !executes.contains(c))
            .map(|c| format!("{c:?}"))
            .collect();
        assert!(
            dead.is_empty(),
            "these names in oracle.rs's list-shaped fault exemptions exempt no \
             row that isa_surface.expected calls Executes, in either bitness, \
             so they are decisions only in appearance and belong deleted: \
             {dead:?}"
        );
    }

    /// Two exemptions that capture the same row make the per-class counts in
    /// the report a lie — the row is subtracted once and attributed to
    /// whichever rule happened to be first in the chain.
    #[test]
    fn exemptions_do_not_overlap() {
        let rules = exemptions();
        let mut clashes = Vec::new();
        for code in Code::values() {
            let hit: Vec<&str> = rules
                .iter()
                .filter(|r| (r.covers)(code))
                .map(|r| r.label)
                .collect();
            if hit.len() > 1 {
                clashes.push(format!("{code:?} -- {}", hit.join(" and ")));
            }
        }
        assert!(
            clashes.is_empty(),
            "exemptions overlap, so the report's per-class counts do not add \
             up:\n{}",
            clashes.join("\n")
        );
    }

    /// Every exemption must say **why**, and say it in more than a label.
    ///
    /// An exemption list with no reasons is the same defect in a different
    /// hat, so the reason being non-empty is a property worth asserting rather
    /// than a convention worth hoping for.
    #[test]
    fn every_exemption_carries_a_reason() {
        for rule in exemptions() {
            assert!(
                rule.reason.len() > 60,
                "the exemption {:?} carries no real reason: {:?}",
                rule.label,
                rule.reason
            );
        }
    }

    /// Every `REMU64_REQUIRE_*` variable any file in this directory reads must
    /// be one the census sets on its child.
    ///
    /// This is the local counterpart of `xtask`'s `ORACLE_STRICT_ENV` pinning
    /// test, and it exists because the failure it prevents is silent: a roster
    /// added tomorrow that gates on a new capability would skip inside the
    /// census child, its encodings would move from partition 1 to partition 2,
    /// and the report would call them uncovered when they are covered on every
    /// machine that can run them.
    #[test]
    fn the_census_sets_every_strict_variable_this_directory_reads() {
        let dir = differential_dir();
        let read = strict_variables_read_in_this_directory();
        assert!(
            !read.is_empty(),
            "no strict-mode variable was found in {}, so this test is \
             measuring nothing",
            dir.display()
        );
        let set: BTreeSet<&str> = STRICT_ENV.iter().copied().collect();
        let missing: Vec<&String> = read.iter().filter(|v| !set.contains(v.as_str())).collect();
        assert!(
            missing.is_empty(),
            "these strict-mode variables are read in tests/differential but \
             are not set on the census child, so the cases they gate skip \
             inside the census and their encodings are reported as \
             uncovered: {missing:?}"
        );
    }

    /// This directory, which is the population every source walk below is over.
    fn differential_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("differential")
    }

    /// **A host-feature return in a test that records is never silent.**
    ///
    /// Three tests in this file end in `record_figures`, and each has at
    /// least one `return` before it that a missing host feature takes. The
    /// first version of this file had one such return — the
    /// `first_missing_feature` one in the Code census — with no line saying
    /// the record was left alone, while the other two sites printed
    /// `record_not_checked`. A "not checked" that prints nothing is the
    /// instrument this project refuses, so this reads the file: every `if`
    /// on `first_missing_feature()` / `first_missing_non_avx512_feature()`
    /// whose block returns has to call `record_not_checked` in that block.
    #[test]
    fn no_return_leaves_the_record_unchecked_in_silence() {
        let text = std::fs::read_to_string(differential_dir().join("census.rs"))
            .expect("reading census.rs");
        let lines: Vec<&str> = text.lines().collect();
        let mut gated_returns = 0usize;
        let mut silent = Vec::new();
        for (index, line) in lines.iter().enumerate() {
            let trimmed = line.trim_start();
            let opens = trimmed.starts_with("if ")
                && (trimmed.contains("first_missing_feature()")
                    || trimmed.contains("first_missing_non_avx512_feature()"))
                && trimmed.ends_with('{');
            if !opens {
                continue;
            }
            // The block is every line up to the `}` at the `if`'s own indent.
            let closer = format!("{}}}", " ".repeat(line.len() - trimmed.len()));
            let block: Vec<&str> = lines[index + 1..]
                .iter()
                .take_while(|body| !body.starts_with(closer.as_str()))
                .copied()
                .collect();
            if !block.iter().any(|body| body.trim() == "return;") {
                continue;
            }
            gated_returns += 1;
            if !block
                .iter()
                .any(|body| body.contains("record_not_checked("))
            {
                silent.push(format!("census.rs:{}: {trimmed}", index + 1));
            }
        }
        assert!(
            gated_returns >= 2,
            "found only {gated_returns} host-feature return(s) in census.rs; the scan is not reading the shape it is about"
        );
        assert!(
            silent.is_empty(),
            "these host-feature returns leave the census record neither checked nor blessed without saying so; print `record_not_checked` before returning:\n{}",
            silent.join("\n")
        );
    }

    /// The note names the record and the reason, so a reader of the
    /// printout knows what was not done and why.
    #[test]
    fn the_not_checked_note_names_the_record_and_the_reason() {
        let note = record_not_checked("this host has no avx512f");
        assert!(note.contains(census_record::RECORD_RELATIVE), "{note}");
        assert!(note.contains("neither checked nor blessed"), "{note}");
        assert!(note.contains("because this host has no avx512f;"), "{note}");
    }

    /// Every `.rs` file in this directory, as text, with `census.rs` optionally
    /// left out — a walk that read this file would be deriving a list from
    /// itself.
    fn sources_here(include_census: bool) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(differential_dir()).expect("the differential directory") {
            let path = entry.expect("a directory entry").path();
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .expect("a file name")
                .to_string();
            if !include_census && name == "census.rs" {
                continue;
            }
            out.push((name, std::fs::read_to_string(&path).expect("a source file")));
        }
        assert!(
            !out.is_empty(),
            "no sources found in the differential directory"
        );
        out
    }

    /// Every `REMU64_REQUIRE_*` name any file in this directory mentions.
    ///
    /// The bare prefix is excluded: `REMU64_REQUIRE_*` in prose names the
    /// family, not a member of it, and so does the literal a scanner like this
    /// one has to hold in order to find the family at all.
    fn strict_variables_read_in_this_directory() -> BTreeSet<String> {
        let mut read: BTreeSet<String> = BTreeSet::new();
        for (_, text) in sources_here(true) {
            let mut rest = text.as_str();
            while let Some(at) = rest.find("REMU64_REQUIRE_") {
                rest = &rest[at..];
                let end = rest
                    .find(|c: char| !c.is_ascii_uppercase() && !c.is_ascii_digit() && c != '_')
                    .unwrap_or(rest.len());
                if end > "REMU64_REQUIRE_".len() {
                    read.insert(rest[..end].to_string());
                }
                rest = &rest[end..];
            }
        }
        read
    }

    /// Every host feature some roster in this directory gates a case on, and
    /// the file it gates in.
    ///
    /// The rule is `is_x86_feature_detected!("name")`, which is the only way a
    /// file here asks about a CPUID bit — `mode32.rs`'s 32-bit code segment is
    /// not a CPUID bit and is deliberately not in this population, which is why
    /// `first_missing_feature` has never listed it and the census guards it
    /// separately. `census.rs` itself is left out: it is the list being
    /// checked.
    ///
    /// The macro name written in prose is not a gate; the macro name written in
    /// prose **with a string literal after it** is indistinguishable from one
    /// and is counted as one. That is the same over-collection `xtask`'s
    /// `strict_env_names_in` accepts, and this directory already writes the
    /// macro bare when it means it in prose.
    fn features_gated_in_this_directory() -> BTreeMap<String, String> {
        let mut gated: BTreeMap<String, String> = BTreeMap::new();
        for (name, text) in sources_here(false) {
            let mut rest = text.as_str();
            while let Some(at) = rest.find("is_x86_feature_detected!(\"") {
                rest = &rest[at + "is_x86_feature_detected!(\"".len()..];
                let Some(end) = rest.find('"') else { break };
                gated.entry(rest[..end].to_string()).or_insert(name.clone());
                rest = &rest[end..];
            }
        }
        gated
    }

    /// The strict-mode variable that makes a skip on `feature` loud. `.` is not
    /// a character an environment variable name carries, which is the whole of
    /// the difference between `sse4.2` and `REMU64_REQUIRE_SSE42`.
    fn strict_variable_for(feature: &str) -> String {
        format!("REMU64_REQUIRE_{}", feature.to_uppercase().replace('.', ""))
    }

    /// [`gated_features`] must be exactly the features this directory gates on,
    /// and every one of them must have a strict-mode variable behind it.
    ///
    /// This is the local counterpart of `xtask`'s
    /// `the_mutant_test_command_carries_every_oracle_strict_mode_variable`,
    /// which derives `ORACLE_STRICT_ENV` from a source walk for the same
    /// reason: two hand-maintained lists that must agree will drift, and these
    /// two already had — in both directions at once, `"fma"` checked with no
    /// variable and no gate behind it, `"adx"` gated with a variable and
    /// unchecked. A hand repair would have been the second one.
    ///
    /// What each half prevents:
    ///
    /// * **A feature gated but not checked.** Its roster skips, the rows it
    ///   covers leave the covered count, and the floors are compared against a
    ///   number that is short for the host's reason. Red for a reason that is
    ///   not a regression, which is the thing `first_missing_feature` exists to
    ///   prevent.
    /// * **A feature checked but not gated.** Nothing skips, so the only thing
    ///   the entry can do is switch the CODE64 ratchets *off* on a host that
    ///   would have run every case. That is `9b9e0c9`'s defect, and it is worse
    ///   than the first because it is silent.
    /// * **A feature with no variable.** The skip cannot be made loud, so
    ///   `cargo xtask gate` cannot tell "this host ran everything" from "this
    ///   host ran what it could". The whole strict-mode design is that
    ///   distinction.
    #[test]
    fn first_missing_feature_lists_exactly_the_features_this_directory_gates_on() {
        let gated = features_gated_in_this_directory();
        assert!(
            gated.len() > 8,
            "only {} feature gates found in this directory, so this walk is \
             measuring nothing: {gated:?}",
            gated.len()
        );
        let checked: BTreeSet<String> = gated_features()
            .into_iter()
            .map(|(name, _)| name.to_string())
            .collect();
        let gated_names: BTreeSet<String> = gated.keys().cloned().collect();

        let unchecked: Vec<String> = gated_names
            .difference(&checked)
            .map(|f| format!("{f} (gated in {})", gated[f]))
            .collect();
        assert!(
            unchecked.is_empty(),
            "these host features are gated on by a roster in this directory \
             and are not in `gated_features`, so on a host without one the \
             census compares its floors against a covered count that is \
             legitimately short: {unchecked:?}"
        );

        let ungated: Vec<&String> = checked.difference(&gated_names).collect();
        assert!(
            ungated.is_empty(),
            "`gated_features` names these host features and no roster in this \
             directory gates a case on any of them, so the only thing their \
             absence can do is switch the CODE64 ratchets off on a host that \
             would have run every case — silently, which is exactly the \
             defect `9b9e0c9` was fixing when it introduced this one: \
             {ungated:?}"
        );

        let read = strict_variables_read_in_this_directory();
        let voiceless: Vec<String> = checked
            .iter()
            .map(|f| strict_variable_for(f))
            .filter(|v| !read.contains(v))
            .collect();
        assert!(
            voiceless.is_empty(),
            "these strict-mode variables do not exist anywhere in this \
             directory, so the skip of the feature each names cannot be made \
             loud and `cargo xtask gate` cannot tell a host that ran every \
             case from one that ran what it could: {voiceless:?}"
        );
    }

    /// The two scanners above, against text rather than against the directory,
    /// so the rules they encode are checked rather than assumed.
    #[test]
    fn the_scanners_read_a_gate_and_not_a_mention() {
        assert_eq!(strict_variable_for("sse4.2"), "REMU64_REQUIRE_SSE42");
        assert_eq!(strict_variable_for("avx512vl"), "REMU64_REQUIRE_AVX512VL");
        // Every name `gated_features` carries must survive the round trip into
        // a variable name and back into this directory's own spelling of it.
        for (feature, _) in gated_features() {
            let var = strict_variable_for(feature);
            assert!(
                var.starts_with("REMU64_REQUIRE_") && var.len() > "REMU64_REQUIRE_".len(),
                "{feature:?} produced the bare family prefix, which is not a \
                 variable anything can set"
            );
        }
    }
}

/// How long a report this file leaves in `TEMP` is kept for a reader before
/// a later run removes it (task FLAKE-ROOT): a day.
const REPORT_KEPT: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

/// Remove the reports named `<prefix><pid>.txt` in `dir` older than
/// [`REPORT_KEPT`] (task FLAKE-ROOT). The gap list and the nothing-checks
/// list are left in `TEMP` on purpose, one per process, and nothing ever
/// removed them: `D:\w8t` held 78 and 77 of them from 2026-09-25 on.
fn sweep_old_reports(dir: &Path, prefix: &str) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(pid) = name
            .strip_prefix(prefix)
            .and_then(|rest| rest.strip_suffix(".txt"))
        else {
            continue;
        };
        if pid.is_empty() || !pid.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let old = entry
            .metadata()
            .and_then(|meta| meta.modified())
            .is_ok_and(|modified| {
                now.duration_since(modified)
                    .is_ok_and(|age| age > REPORT_KEPT)
            });
        if old {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// A day-old report of this file's goes; a fresh one and a file whose name
/// only starts the same stay (task FLAKE-ROOT).
#[test]
fn a_day_old_report_is_removed_and_a_fresh_one_kept() {
    let dir = std::env::temp_dir().join(format!("remu64-report-sweep-{}", process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let file = |name: &str, hours: u64| {
        let path = dir.join(name);
        let f = std::fs::File::create(&path).expect("a scratch file");
        f.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(hours * 3600))
            .expect("set its mtime");
        path
    };
    let old = file("remu64-oracle-gaps-123.txt", 30);
    let fresh = file("remu64-oracle-gaps-456.txt", 1);
    let other = file("remu64-oracle-gaps-notes.txt", 30);
    sweep_old_reports(&dir, "remu64-oracle-gaps-");
    let left = (old.exists(), fresh.exists(), other.exists());
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(left, (false, true, true), "(old, fresh, other) still there");
}

// ---------------------------------------------------------------------------
// rdex's CRT helper certificates (task R22 S0b, design §3.5)
// ---------------------------------------------------------------------------

/// Every encoding a certified CRT helper run executed in `rdex`'s sandbox,
/// by mode, with the prefixes that change what it decodes to or does. Written
/// by `rdex/tests/crt_helpers_oracle.rs` (`RDEX_CRT_HELPERS_BLESS=1`), read
/// here: a helper's effect is *observed in remu64*, so it is worth what
/// remu64's instructions on that path are worth, and this is where that is
/// asked of the census.
const CRT_HELPER_ENCODINGS: &str = "../rdex/tests/crt_helpers_encodings.recorded";

/// The lines of [`CRT_HELPER_ENCODINGS`] this suite has no comparison
/// behind, each named with why: (mode, `Code`, prefixes, reason). Exactly
/// these, both ways: a gap the census now covers is stale and red, and so
/// is one the record no longer holds.
///
/// A prefixed line is always here or red: the census's keys are
/// `isa_surface.expected`'s, `<TAG> <Code>`, which do not separate a
/// prefix, so a covered `Code` says nothing about its prefixed form.
const CRT_HELPER_ENCODING_GAPS: &[(&str, &str, &str, &str)] = &[(
    "CODE64",
    "Mov_r64_rm64",
    "seg",
    "a load through gs (x64 __chkstk reads the thread block's StackLimit): the host oracle cannot give remu64 the host thread's gs base, so no case compares a gs-relative load; rdex's sandbox tests pin the value read (sandbox::tests::the_x64_thread_block_names_its_stack_itself_and_a_process_block)",
)];

/// How each line of the CRT helper record stands against the census:
/// `covered`, `twin-covered`, or why neither.
fn crt_helper_encoding_status(
    mode: &str,
    code: &str,
    prefixes: &str,
    covered: &BTreeSet<String>,
    twins: &BTreeMap<String, BTreeSet<Vec<u8>>>,
) -> Result<&'static str, String> {
    if prefixes != "-" {
        return Err(format!(
            "prefixed ({prefixes}): the census does not separate prefixes"
        ));
    }
    if covered.contains(&format!("{mode} {code}")) {
        return Ok("covered");
    }
    if mode == "CODE32" {
        let Some(blobs) = twins.get(code) else {
            return Err(
                "no case at CODE32, and no CODE64 twin covered as a case's subject".to_string(),
            );
        };
        let verdicts: Vec<crate::mode_probe::Verdict> = blobs
            .iter()
            .take(TWIN_BLOBS_PROBED)
            .map(|bytes| crate::mode_probe::probe(bytes))
            .collect();
        if verdicts
            .iter()
            .all(|v| *v == crate::mode_probe::Verdict::Equivalent)
        {
            return Ok("twin-covered");
        }
        return Err(format!(
            "no case at CODE32, and the mode probe did not find its CODE64 twin equivalent: {}",
            verdicts
                .iter()
                .map(|v| v.label())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    Err(format!("no case at {mode}"))
}

/// Each line of [`CRT_HELPER_ENCODINGS`] is covered in its mode,
/// twin-covered at `CODE32`, exempted by this suite's own rules (printed
/// with the rule's reason, never counted as covered), or named in
/// [`CRT_HELPER_ENCODING_GAPS`] — and the gap list is exactly the lines
/// that are none of these.
#[test]
fn census_holds_the_crt_helper_encodings() {
    if std::env::var_os(CENSUS_CHILD_ENV).is_some() {
        return;
    }
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(CRT_HELPER_ENCODINGS);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "{} cannot be read ({e}): a missing record asks the census nothing, so it is red",
            path.display()
        )
    });
    let lines: BTreeSet<(String, String, String)> = text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let fields: Vec<&str> = l.trim_end().split('\t').collect();
            match fields.as_slice() {
                [mode, code, prefixes] if matches!(*mode, "CODE64" | "CODE32") => {
                    (mode.to_string(), code.to_string(), prefixes.to_string())
                }
                _ => panic!("{}: a line this test does not read: {l:?}", path.display()),
            }
        })
        .collect();
    assert!(
        !lines.is_empty(),
        "{} holds no encoding, so this check could not fail",
        path.display()
    );
    let run = census_run();
    let covered = code_rows(&run.census);
    let twins = twin_bytes(&run.census);
    let by_name = codes_by_name();
    let rules = exemptions();
    let mut red = Vec::new();
    let mut text =
        String::from("\nCRT helper encodings (rdex/tests/crt_helpers_encodings.recorded)\n");
    let mut tally: BTreeMap<&str, usize> = BTreeMap::new();
    let mut host_checked: BTreeSet<(String, String, String)> = BTreeSet::new();
    for (mode, code, prefixes) in &lines {
        let status = crt_helper_encoding_status(mode, code, prefixes, &covered, &twins);
        let gap = CRT_HELPER_ENCODING_GAPS
            .iter()
            .find(|(m, c, p, _)| (*m, *c, *p) == (mode.as_str(), code.as_str(), prefixes.as_str()));
        if status.is_ok() {
            host_checked.insert((mode.clone(), code.clone(), prefixes.clone()));
        }
        match (&status, gap) {
            (Ok(how), None) => {
                *tally.entry(how).or_default() += 1;
            }
            (Ok(how), Some(_)) => red.push(format!(
                "{mode} {code} {prefixes} is {how} and still in CRT_HELPER_ENCODING_GAPS: take it out"
            )),
            (Err(_), Some((.., reason))) => {
                *tally.entry("named gap").or_default() += 1;
                text.push_str(&format!("  gap: {mode} {code} {prefixes}: {reason}\n"));
            }
            // Not covered, and already named by this suite's own exemptions
            // (`int 29h`: delegated to an interrupt hook, which remu64 does
            // deliberately and the hardware does not): the rule's label and
            // reason are the gap's, printed, never counted as covered.
            (Err(why), None) => match prefixes
                .as_str()
                .eq("-")
                .then(|| by_name.get(code.as_str()).copied())
                .flatten()
                .and_then(|c| rules.iter().find(|r| (r.covers)(c)))
            {
                Some(rule) => {
                    *tally.entry("exempt by the suite's rule").or_default() += 1;
                    text.push_str(&format!(
                        "  exempt: {mode} {code}: {} -- {}\n",
                        rule.label, rule.reason
                    ));
                }
                None => red.push(format!(
                    "{mode} {code} {prefixes}: {why}; add a differential case, or name it in CRT_HELPER_ENCODING_GAPS with why"
                )),
            },
        }
    }
    for (mode, code, prefixes, _) in CRT_HELPER_ENCODING_GAPS {
        if !lines.contains(&(mode.to_string(), code.to_string(), prefixes.to_string())) {
            red.push(format!(
                "CRT_HELPER_ENCODING_GAPS names {mode} {code} {prefixes}, which the record does not hold: take it out"
            ));
        }
    }
    // rdex names a run's `uncovered` encodings from its own list of the
    // host-checked ones: that list is exactly what this census found
    // covered or twin-covered here, both ways.
    let listed = rdex_host_checked();
    for line in host_checked.difference(&listed) {
        red.push(format!(
            "{} {} {} is host-checked here and missing from {RDEX_HOST_CHECKED}: add it",
            line.0, line.1, line.2
        ));
    }
    for line in listed.difference(&host_checked) {
        red.push(format!(
            "{} {} {} is in {RDEX_HOST_CHECKED}, and this census does not find it covered or twin-covered in the record: take it out",
            line.0, line.1, line.2
        ));
    }
    text.push_str(&format!(
        "  {} lines: {tally:?}; {} host-checked, as {RDEX_HOST_CHECKED} lists\n",
        lines.len(),
        host_checked.len()
    ));
    report(&text);
    assert!(
        red.is_empty(),
        "{} CRT helper encoding(s) the census does not hold:\n{}",
        red.len(),
        red.join("\n")
    );
}

/// rdex's list of the encodings a certificate run may execute that this
/// census checks against the host (`HOST_CHECKED`): what makes a run's
/// `uncovered` empty in rdex.
const RDEX_HOST_CHECKED: &str = "../rdex/src/crt_helpers/host_checked.rs";

/// The `("MODE", "Code", "prefixes"),` lines of [`RDEX_HOST_CHECKED`].
fn rdex_host_checked() -> BTreeSet<(String, String, String)> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(RDEX_HOST_CHECKED);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{} cannot be read ({e})", path.display()));
    let lines: BTreeSet<(String, String, String)> = text
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("(\"CODE"))
        .map(|l| {
            let fields: Vec<&str> = l.split('"').collect();
            match fields.as_slice() {
                [_, mode, _, code, _, prefixes, _] => {
                    (mode.to_string(), code.to_string(), prefixes.to_string())
                }
                _ => panic!("{}: a line this test does not read: {l:?}", path.display()),
            }
        })
        .collect();
    assert!(
        !lines.is_empty(),
        "{} lists no encoding, so this check could not fail",
        path.display()
    );
    lines
}

#[cfg(test)]
mod floor_maintenance_tests {
    use super::{HAND_WRITTEN_BINARY_FLOOR, hand_written_targets};

    #[test]
    fn the_static_binary_floor_has_no_source_population_slack() {
        let targets = hand_written_targets();
        assert!(
            HAND_WRITTEN_BINARY_FLOOR >= targets.len(),
            "HAND_WRITTEN_BINARY_FLOOR ({HAND_WRITTEN_BINARY_FLOOR}) is weaker than the eligible source population ({}); run the complete strict census and raise the floor with the added test binary",
            targets.len()
        );
    }
}
