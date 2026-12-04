//! What does nothing check, for the surface where `rdex` has a choke point?
//!
//! The x86 discovery diagnostic vocabulary is counted separately by
//! `x86_discovery_diagnostic_population`: registry rows are metadata, not
//! guest API calls, and never inflate the Win32 call population below.
//!
//! # The asymmetry this file exists to close
//!
//! `remu64` can answer "what does nothing check?" — `remu64/tests/differential/census.rs`
//! re-runs every hand-written test binary with the engine's instruction census
//! switched on and partitions the claimed encodings against what they executed.
//! It can do that because the engine has **one choke point**: every instruction
//! is decoded exactly once, in `ExecutionContext::step_inner`.
//!
//! `rdex` has no equivalent for its functions, and this file does not pretend
//! otherwise. Its population is not "every function in `rdex/src`" — see
//! *What the population is, and what it is not* below, which reports the three
//! candidate denominators and says why the one chosen is the one that can be
//! answered honestly today.
//!
//! What `rdex` *does* have is one surface where the `remu64` property holds
//! exactly. Every guest call to an emulated Windows API arrives, from a `call`
//! to a trampoline address, at `WindowsEnvironment::service_trampoline` and is
//! dispatched by one private function, `invoke`. There is exactly one of those
//! and no other way in. So [`crate::api_census`](rdex::api_census) records
//! there, this file re-runs the sibling test binaries with it switched on, and
//! the question becomes a measurement:
//!
//! > **Of the APIs this crate registers, how many does no test binary ever
//! > call?**
//!
//! # What the population is, and what it is not
//!
//! Four denominators were counted before this one was picked. All are
//! defensible and they give very different numbers. The counts are from the
//! tree at the commit that added this file.
//!
//! | Candidate | Count | Why not |
//! |---|---|---|
//! | every `fn` in `rdex/src`, `#[cfg(test)]` excluded | **643** | not answerable — below |
//! | every `pub fn` in `rdex/src` | **457** | not answerable — below |
//! | the public API surface: `pub fn` reachable from the crate root | **446** | not answerable — below |
//! | the item names `lib.rs` re-exports | **58** | types and functions mixed; not a unit |
//! | **registered Windows APIs** | **165** | *this file* |
//!
//! The public-API figure is 457 less the **11** `pub fn`s that sit inside
//! private inline modules of `winapi/mod.rs` (`heap_api`, `tls_api`,
//! `last_error_api`) and are therefore not reachable from outside the crate at
//! all. It is nearly the same number as "every `pub fn`" because almost every
//! module here is `pub mod` — which is itself the finding that makes the
//! public-API denominator uninteresting for this crate.
//!
//! "Not answerable" is a measurement, not an opinion. A function-level answer
//! needs to know which functions *ran*, and there are exactly two ways to know
//! that: instrument the compiler, or instrument every function. The first is
//! unavailable — this workspace pins a stable toolchain and neither
//! `cargo-llvm-cov` nor the `llvm-tools` component is present, so a checked-in
//! ratchet built on `-C instrument-coverage` would be a permanent skip on a
//! default clone, which is the exact failure mode every strict-mode variable in
//! this workspace exists to prevent. The second is 643 edits to a crate that is
//! `#![deny(unsafe_code)]` and has no macro through which to do it.
//!
//! The static substitute — *reachability* rather than execution, over a call
//! graph built from the source — was built and thrown away, and the reason is
//! worth writing down because it is the trap this whole exercise is about. A
//! name-matching call graph over-approximates edges, so its unreached set is a
//! sound lower bound on "checked by nothing". Measured on this tree it puts
//! **605 of 643** functions "reached", leaving 38. That number is not wrong; it
//! is *useless*, because `fn new`, `fn read`, `fn size` and `fn load` are
//! defined many times over and every call site matches all of them. A number
//! that cannot be made much worse is not a measurement of anything.
//!
//! The 165 registered APIs are the part of the crate that **carries the
//! claims**. `WindowsEnvironment::implemented_names()` is what
//! `remu64-coverage --imports --have <list>` is driven from, and the fraction
//! of a real binary corpus's entry points that never meet a missing API is
//! quoted from that list. A name on it that nothing calls is a claim with
//! nothing behind it, and that is precisely the thing this file counts.
//!
//! It is also, by a long way, the largest single thing in the crate:
//! `rdex/src/winapi/**` is **291 of the 643** functions, 45 % of it, and the
//! 165 names are the surface through which every one of them is reached by a
//! guest. The remainder — the PE loader, the minidump loader, the Win32/Win64
//! ABI, the PEB — is ranked in this task's report, with the choke point each
//! one would need, rather than guessed at here.
//!
//! # What counts as a check, and the sweep this shape is vulnerable to
//!
//! Two relations, because the gap between them is the finding:
//!
//! - **called** — some counted test binary made a guest call to the API. This
//!   is what the recorder sees, and it is deliberately weak: a call may be
//!   scaffolding for some other question entirely.
//! - **named and called** — the same, by a binary whose own source *names* the
//!   API. That is the difference between a test somebody wrote about an API and
//!   a loop over the environment's own list.
//!
//! The second relation exists because of the defect `remu64`'s own audit found
//! in the equivalent number: adding one whole-population sweep to the
//! hand-written set took "rows nothing checks" from 1,973 to **0** with every
//! ratchet still green. The same attack here is four lines —
//! `for name in environment.implemented_names() { call_api(name) }` — and it
//! was **run**, not imagined: it takes "called by nothing" from 18 to 0.
//! [`PER_BINARY_UNNAMED_CEILING`] catches that one, because a sweep takes its
//! names from the environment instead of writing them down.
//!
//! Then the same attack was run again with the names written down — nineteen
//! string literals and a loop, calling each once and asserting nothing — and
//! **it got past every ratchet in the first version of this file**. What
//! catches it is [`PER_TEST_API_CEILING`]: each recorded call carries the name
//! of the *test* that made it, because libtest runs every test on a thread it
//! names after the test, so one test that touches nineteen APIs is a different
//! shape from nineteen tests that touch one each however the names are spelled.
//! Both injections are in this task's report, with what each moved.
//!
//! None of this makes the number un-gameable, and the file does not claim it
//! does. What no ratchet here can see is whether a call *asserted* anything;
//! that is why the printed text says "called" and not "checked", and it is the
//! same residual `remu64`'s census states about its own.
//!
//! # Host
//!
//! The two ceilings are gated on a Windows x86-64 host, because roughly half
//! the calls come from `winapi_host_oracle.rs`, whose comparisons are removed
//! by `#[cfg]` everywhere else. The gate is `cfg!(...)` — a runtime bool — and
//! **not** a module-level `#[cfg]`, deliberately: Task 64 found that one false
//! term in such an attribute collapsed four rdex oracle binaries to three tests
//! each while every one of them reported `ok`. Nothing here is removed from any
//! build, so nothing here can silently vanish from one. `RDEX_REQUIRE_API_CENSUS=1`
//! turns the skip into a failure.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::sync::OnceLock;

use anyhow::Result;
use rdex::process_trait::VmMemory;
use rdex::{FunctionExecutor, ModuleInfo, ProcessArchitecture, ProcessTrait};
use remu64::memory::OwnedMemory;

// ===========================================================================
// The population: the APIs this crate registers, asked of a live environment
// ===========================================================================

/// A process with no modules and no memory of its own — the minimum
/// [`FunctionExecutor::new`] needs to stand up a [`rdex::WindowsEnvironment`].
///
/// Nothing here executes guest code; the environment is built only so the
/// registered set can be *asked for* rather than transcribed. A second copy of
/// the shim list in this file would be free to keep agreeing with itself while
/// `register_defaults` moved, which is the failure this whole file is about.
struct BareProcess;

/// Where the fixture's TEB would live. Never read: nothing runs.
const TEB: u64 = 0x7fff_0000_0000;

impl ProcessTrait for BareProcess {
    fn get_module_by_name(&self, _name: &str) -> Option<ModuleInfo> {
        None
    }

    fn get_module_base_address(&self, _name: &str) -> Option<u64> {
        None
    }

    fn list_modules(&self) -> Vec<ModuleInfo> {
        Vec::new()
    }

    fn find_module_for_address(&self, _address: u64) -> Option<rdex::ModuleHit> {
        None
    }

    fn create_memory(&self) -> Result<VmMemory> {
        Ok(std::sync::Arc::new(OwnedMemory::new()))
    }

    fn get_teb_address(&self) -> Result<u64> {
        Ok(TEB)
    }

    fn get_architecture(&self) -> ProcessArchitecture {
        ProcessArchitecture::X64
    }
}

static PROCESS: BareProcess = BareProcess;

/// Every API `register_defaults` implements, upper-cased.
///
/// Upper-cased because that is how `WindowsEnvironment` keys its handler map
/// and therefore how [`rdex::api_census`] records: `HeapAlloc` and `HEAPALLOC`
/// are one API to the dispatcher and must be one row here.
fn population() -> &'static BTreeMap<String, String> {
    static POPULATION: OnceLock<BTreeMap<String, String>> = OnceLock::new();
    POPULATION.get_or_init(|| {
        let mut executor =
            FunctionExecutor::new(&PROCESS).expect("an executor over a bare process");
        executor
            .install_windows_environment()
            .expect("the default Windows environment installs over a bare process");
        let environment = executor
            .windows_environment()
            .expect("install_windows_environment just succeeded");
        environment
            .implemented_names()
            .into_iter()
            .map(|name| (name.to_uppercase(), name.to_string()))
            .collect()
    })
}

// ===========================================================================
// Which sibling binaries count, and which are argued out
// ===========================================================================

/// A test target excluded from the count, and the argument for excluding it.
///
/// Same shape, and the same rule, as `NOT_A_HAND_WRITTEN_CHECK` in
/// `remu64/tests/differential/census.rs`: a set that can be shortened quietly
/// is a number that can be made flattering quietly, so the set is pinned by
/// name in [`the_binaries_argued_out_of_the_count_are_exactly_these_three`] and a
/// change to it needs the argument written beside it here.
struct NotACheck {
    /// The test target's name — its file's stem under `rdex/tests/`.
    binary: &'static str,
    /// Why a call recorded from it is not a check of the API called.
    reason: &'static str,
}

/// The binaries argued out of the count.
///
/// **Three**, and the asymmetry with `remu64` — which had to argue out four — is
/// itself a finding worth recording. `remu64`'s exclusions are whole-population
/// sweeps: `isa_surface` builds and executes every claimed encoding from
/// iced's own metadata, so leaving it in makes the answer zero by construction.
/// Measured on this tree, `rdex` has no such harness on this surface. The
/// closest thing is `win32_abi_test.rs`, which *enumerates* the shim set with
/// `registered_abis()` — but what it does with each row is compare a stack
/// discipline, and it calls only the handful it also names. The first exclusion
/// below is this file itself, for the reason the census gives about its own
/// child: the meter is not part of what it measures.
///
/// [`PER_BINARY_UNNAMED_CEILING`] is what keeps that emptiness honest, because
/// a sweep added tomorrow would not be on this list. Task R21's `probe_reach`
/// was that sweep: the ceiling refused it (12 APIs called, none named) in the
/// first gate over R21, and it is argued out below.
const NOT_A_CHECK: &[NotACheck] = &[
    NotACheck {
        binary: "api_census",
        reason: "this file. It stands up an environment to read the population out \
                 of it and runs no guest code at all, so it calls nothing -- but a \
                 meter that counted itself would be one edit away from calling \
                 everything.",
    },
    NotACheck {
        binary: "probe_reach",
        reason: "a reach measurement, not a check of any API. It probes up to 400 \
                 function starts in each shipped image and counts how many return; \
                 which APIs those functions call is decided by the images, not by \
                 the file, and no call's result is compared with anything. Counted, \
                 it would mark whatever the corpus happens to call as checked.",
    },
    NotACheck {
        binary: "whole_programs",
        reason: "whole programs run from their entry point. What they print is compared \
                 with Windows, but most of the APIs they call are the C runtime's start \
                 and end, and no result of those is compared.",
    },
];

/// Every test target under `rdex/tests/`, less the ones [`NOT_A_CHECK`] argues
/// out.
///
/// Taken from the directory rather than from a list, so a test file added
/// tomorrow is measured tomorrow. Sub-directories contribute no stem: they hold
/// `mod` bodies and separately-compiled 32-bit fixtures, neither of which is a
/// test target.
fn census_targets() -> Vec<String> {
    let dir = tests_dir();
    let mut out = Vec::new();
    for entry in std::fs::read_dir(&dir).expect("rdex/tests") {
        let path = entry.expect("a directory entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if NOT_A_CHECK.iter().any(|n| n.binary == stem) {
            continue;
        }
        out.push(stem.to_string());
    }
    out.sort();
    out
}

fn tests_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests")
}

/// The extension a built test binary has on this platform.
#[cfg(windows)]
const EXE_EXTENSION: Option<&str> = Some("exe");
/// The extension a built test binary has on this platform.
#[cfg(not(windows))]
const EXE_EXTENSION: Option<&str> = None;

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
        && let Some(package) = own.parent().and_then(Path::parent)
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
/// otherwise be run in place of the tree under test.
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
            // that, `pe_image_test` would claim `pe_image_test_extra-<hash>`.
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
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert((when, path));
                }
                std::collections::btree_map::Entry::Occupied(mut slot) => {
                    if when > slot.get().0 {
                        slot.insert((when, path));
                    }
                }
            }
        }
    }
    let found: BTreeMap<String, PathBuf> = best.into_iter().map(|(k, (_, p))| (k, p)).collect();
    let missing = stems
        .iter()
        .filter(|stem| !found.contains_key(*stem))
        .cloned()
        .collect();
    (found, missing)
}

/// The newest modification time anywhere under `dir`, recursively.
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
/// Found rather than feared, in `remu64`: `cargo test -p remu64 --test differential`
/// builds *that* target and nothing else, so a sibling edited and reverted an
/// hour earlier still has yesterday's executable on disk and the census happily
/// re-runs it. The same is true here, one crate over.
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

/// How many tests a child's libtest summary says it ran.
///
/// `test result: ok. 110 passed; 0 failed; 0 ignored; ...` — passed plus failed
/// plus ignored, because all three are tests that exist.
///
/// Without a summary we cannot count a completed suite. That does not mean
/// the child never started: it may have printed individual results and exited.
fn tests_in_summary(text: &str) -> Option<usize> {
    let line = text.lines().find(|line| line.starts_with("test result:"))?;
    let mut total = 0usize;
    for field in ["passed", "failed", "ignored"] {
        let Some(at) = line.find(&format!(" {field}")) else {
            continue;
        };
        let head = line[..at].trim_end();
        let digits: String = head
            .chars()
            .rev()
            .take_while(char::is_ascii_digit)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        total += digits.parse::<usize>().unwrap_or(0);
    }
    Some(total)
}

/// The `(upper-cased API, test name)` rows in one census file's text.
///
/// Split out of the spawning so the parse can be tested against text rather
/// than against a subprocess: the properties that matter — a pair recorded
/// twice is one pair, and a line the recorder did not write is not a row — are
/// properties of this function.
fn census_rows(text: &str) -> BTreeSet<(String, String)> {
    text.lines()
        .filter_map(|line| line.trim_end().strip_prefix(rdex::api_census::API_MARKER))
        .filter_map(|rest| {
            let mut fields = rest.trim_start().split('\t');
            let api = fields.next()?.trim();
            let _exe = fields.next()?;
            let test = fields.next()?.trim();
            if api.is_empty() || test.is_empty() {
                return None;
            }
            Some((api.to_string(), test.to_string()))
        })
        .collect()
}

/// The rows a child said on stderr it could not write to its census file
/// (`rdex::api_census::API_LOST_MARKER`), keyed as [`census_rows`] keys the
/// rows it did write, each with the reason (task GATEFLAKE-A).
fn census_lost_rows(stderr: &str) -> BTreeMap<(String, String), String> {
    stderr
        .lines()
        .filter_map(|line| {
            line.trim_end()
                .strip_prefix(rdex::api_census::API_LOST_MARKER)
        })
        .filter_map(|rest| {
            let mut fields = rest.trim_start().split('\t');
            let api = fields.next()?.trim();
            let _exe = fields.next()?;
            let test = fields.next()?.trim();
            let why = fields.next().unwrap_or("").trim();
            Some(((api.to_string(), test.to_string()), why.to_string()))
        })
        .collect()
}

// ===========================================================================
// Which binaries *name* which APIs
// ===========================================================================

/// Whether `haystack` contains `needle` as a whole token.
///
/// Whole-token rather than substring, because `HeapAlloc` is a substring of
/// `HeapAllocFoo` and of nothing this file wants to credit. Both sides are
/// upper-cased by the caller, so `"HeapAlloc"`, `HEAPALLOC` and a `heap_alloc`
/// spelled with the API's own capitalisation all match, while `heap_alloc`
/// does not — and should not.
fn names_token(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let n = needle.len();
    let mut from = 0usize;
    while let Some(at) = haystack[from..].find(needle) {
        let start = from + at;
        let end = start + n;
        let before_ok = start == 0 || !is_word_byte(bytes[start - 1]);
        let after_ok = end == bytes.len() || !is_word_byte(bytes[end]);
        if before_ok && after_ok {
            return true;
        }
        from = start + 1;
    }
    false
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// The whole source of one test target: its own `.rs` file plus every
/// `mod <name>;` it pulls in from `rdex/tests/`.
///
/// The `mod` resolution is not decoration — `pe_imports_test`, `pe_process_test`
/// and `peb_cross_format_oracle` all say `mod pe_fixture;`, and a name written
/// only in the fixture would otherwise read as a call from a binary that never
/// names it, which is the bucket this file treats as *weaker than a check*.
fn target_source(stem: &str) -> String {
    let dir = tests_dir();
    let own = dir.join(format!("{stem}.rs"));
    let mut text = std::fs::read_to_string(&own).unwrap_or_default();
    for line in text.clone().lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("mod ") else {
            continue;
        };
        let Some(name) = rest.strip_suffix(';') else {
            continue;
        };
        let name = name.trim();
        if name.is_empty() || !name.bytes().all(is_word_byte) {
            continue;
        }
        for candidate in [
            dir.join(format!("{name}.rs")),
            dir.join(name).join("mod.rs"),
        ] {
            if let Ok(extra) = std::fs::read_to_string(&candidate) {
                text.push('\n');
                text.push_str(&extra);
            }
        }
    }
    text.to_uppercase()
}

// ===========================================================================
// The run
// ===========================================================================

/// Set on every child so a future test binary that links this directory cannot
/// recurse into the census.
const CENSUS_CHILD_ENV: &str = "RDEX_API_CENSUS_CHILD";

/// Turn "the sibling test binaries are not built, or are older than their
/// source" into a loud failure, and turn a non-Windows host into one too.
///
/// This file can only measure what `cargo test` has already built. Run as
/// `cargo test -p rdex --test api_census`, cargo builds *this* binary and
/// nothing else, so the siblings are absent or stale and the honest answer is
/// "not measured" — which is a skip, and a skip is exactly how a mechanism
/// stops meaning anything quietly.
const REQUIRE_API_CENSUS: &str = "RDEX_REQUIRE_API_CENSUS";

/// Running a child with a deadline, or until it stops making progress —
/// shared with `dump_writer_test.rs` and the host oracles.
mod child_run;

/// How long a re-run sibling may go **without progress** before it is
/// judged hung, killed and named (task GATEFLAKE-A fix round 1, I2).
///
/// Progress is either of two things: the CPU time of everything in the
/// child's kill-on-close job (the sibling and whatever it started, user plus
/// kernel) moved, or a line of its output arrived. A busy host slows a
/// sibling down but does not stop it: it still gets CPU. A sibling hung on
/// a wait (a deadlock, a pipe, a lock nobody releases) gets none and says
/// nothing. A sibling hung in a *spin* (a guest loop with no instruction cap,
/// a busy-wait on a condition that never comes) burns CPU, which is progress
/// by this definition: only [`CHILD_BACKSTOP`] catches it. So this asks the
/// question the old 900 s wall-clock
/// deadline answered badly. That deadline also asked whether the host was
/// busy, and on a loaded run (24 spinning threads on 16) the slowest sibling
/// reached 568 s of it from 125 s quiet.
///
/// **420 s, from the longest silence a live sibling can have.** A sibling's
/// longest stretch with no CPU and no output is a dump: its own threads are
/// suspended by `MiniDumpWriteDump`, and a helper that stalls inside the
/// write is ended by its watchdog at [`writer_mutex::HELPER_WATCHDOG`], or
/// the sibling's own [`writer_mutex::HELPER_TIMEOUT`] fires (300 s), and the
/// sibling fails by name. The writer-lock waits say so on stderr every
/// [`writer_mutex::PROGRESS_EVERY`], which is output. So the stall window
/// sits one [`CHILD_MARGIN`] above the helper's timeout, and a `const`
/// assertion below holds it there: the census must not kill a sibling
/// before the sibling's own named failure.
const CHILD_STALL: std::time::Duration = std::time::Duration::from_secs(420);

/// The wall-clock ceiling behind [`CHILD_STALL`]: for a sibling whose
/// progress never stops but never ends either, a loop that prints or a hang
/// that spins (GATEFLAKE-A fix round 2, N1). Those are the one kind of hang
/// that now holds the gate until this fires, where the old 900 s deadline
/// named it in 15 minutes.
///
/// **Four hours, chosen over one** (the re-review's alternative). The whole
/// strict suite took 94 minutes on the loaded run above and its slowest
/// sibling 568 s, so one hour is only about six times that sibling, and a
/// host twice as loaded as that run (two lanes' gates at once, or the thirty
/// foreign `rustc` of the case-2 incident) could bring a live sibling to
/// it. The trade is written down: a spinning hang costs up to four hours of
/// gate before it is named, and in exchange no load this host has seen can
/// reach the backstop with a sibling that was only slow. A verdict that
/// load can move is the defect this task exists to remove; a slow report of
/// a real hang is not.
const CHILD_BACKSTOP: std::time::Duration = std::time::Duration::from_secs(4 * 3600);

/// What a child needs above one writer's worst case: its slowest measured
/// quiet run (46.2 s on 2026-09-23), rounded up.
const CHILD_MARGIN: std::time::Duration = std::time::Duration::from_secs(120);

/// The machine-wide dump-writer mutex's constants, shared by path with
/// `dump_fixture` so this file's deadline is checked against the same
/// numbers the writers use.
#[cfg(windows)]
#[path = "dump_fixture/writer_mutex.rs"]
mod writer_mutex;

#[cfg(windows)]
const _: () = assert!(
    CHILD_STALL.as_secs() >= writer_mutex::HELPER_TIMEOUT.as_secs() + CHILD_MARGIN.as_secs(),
    "CHILD_STALL must sit above a dump helper's timeout plus CHILD_MARGIN, or the census kills a sibling suspended by a stalled dump before the sibling's own named failure"
);

#[cfg(windows)]
const _: () = assert!(
    CHILD_STALL.as_secs() >= writer_mutex::PROGRESS_EVERY.as_secs() + CHILD_MARGIN.as_secs(),
    "CHILD_STALL must sit above the writer-lock wait's progress interval, or a sibling waiting its turn for the dump-writer mutex is killed as silent"
);

#[cfg(windows)]
const _: () = assert!(
    CHILD_BACKSTOP.as_secs() >= writer_mutex::WRITER_WORST_CASE.as_secs() + CHILD_MARGIN.as_secs(),
    "CHILD_BACKSTOP must sit above one dump writer's worst case plus CHILD_MARGIN"
);

/// How often a child still running says so on the census's stderr: the
/// gate's log shows which binary is slow, and its last line, while it runs.
const CHILD_HEARTBEAT: std::time::Duration = std::time::Duration::from_secs(60);

/// What re-running the sibling test binaries found.
struct Called {
    /// Upper-cased API name -> the binaries that made a guest call to it.
    by_api: BTreeMap<String, BTreeSet<String>>,
    /// `"<binary>::<test>"` -> the APIs that one test called.
    ///
    /// The per-binary total cannot express the ratchet this file needs: a sweep
    /// and a file of per-API tests look identical in it. It is the *shape* that
    /// tells them apart, and the shape lives one level down.
    by_test: BTreeMap<String, BTreeSet<String>>,
    /// Rows that arrived attributed to no test — a call from a thread the test
    /// spawned itself, or from a runner that does not name its threads.
    ///
    /// A zero-cap rather than a ceiling. Such a call is outside
    /// [`PER_TEST_API_CEILING`]'s reach entirely, and a sweep that ran its calls
    /// on a thread of its own would arrive exactly this way — so the honest
    /// answer is none, not few.
    unattributed: Vec<String>,
    /// How many tests each binary's own libtest summary said it ran.
    tests_run: BTreeMap<String, usize>,
    /// How many binaries were run.
    binaries: usize,
    /// Siblings that never started or never reported a completed suite, with the reason.
    silent: Vec<String>,
    /// Binaries that ran but did not pass, each with why ([`census_sibling::child_failed`]).
    /// Must be empty: a failing test stops at its panic, so the calls after
    /// it are missing, and that is a failure to name rather than a smaller
    /// population (task GATEFLAKE-A).
    failed: Vec<String>,
    /// Rows a binary made but could not write to its census file, which it
    /// said on stderr and which the file still lacks at the end. Must be
    /// empty, for the same reason.
    unwritten: Vec<String>,
    /// Children that did not end cleanly, each as the full failure text
    /// `child_run` wrote, naming the binary: killed after [`CHILD_STALL`] without progress (the
    /// time and its last lines), killed because it could not be waited for,
    /// or exited with its pipes still held by something it started. Must be
    /// empty.
    ended_badly: Vec<String>,
    /// Children the host would not put in a kill-on-close job, with the
    /// reason. Under [`REQUIRE_API_CENSUS`] this must be empty (G1 fix round
    /// 1, #4): without the job, "no child outlives the census" is a hope.
    no_job: Vec<String>,
    /// The three slowest children and how long each took — printed, so the
    /// time a sibling takes is a number in the log, not a guess.
    slowest: Vec<(std::time::Duration, String)>,
}

/// A missing or stale sibling makes the whole measurement inadmissible.
#[derive(Debug)]
struct IncompleteRoster {
    missing: Vec<String>,
    stale: Vec<String>,
}

fn measure_if_current<T>(
    found: &BTreeMap<String, PathBuf>,
    missing: Vec<String>,
    stale: Vec<String>,
    measure: impl FnOnce(&BTreeMap<String, PathBuf>) -> T,
) -> Result<T, IncompleteRoster> {
    if missing.is_empty() && stale.is_empty() {
        Ok(measure(found))
    } else {
        Err(IncompleteRoster { missing, stale })
    }
}

/// Re-run every counted test binary with the API census switched on, and read
/// back which emulated APIs each one called.
///
/// Cached, because more than one test below reads it and spawning the suite
/// twice would be minutes of nothing.
fn api_census(found: &BTreeMap<String, PathBuf>) -> &'static Called {
    static RUN: OnceLock<Called> = OnceLock::new();
    RUN.get_or_init(|| {
        let mut silent = Vec::new();
        let mut failed = Vec::new();
        let mut unwritten = Vec::new();
        let mut ended_badly = Vec::new();
        let mut no_job = Vec::new();
        let mut elapsed: Vec<(std::time::Duration, String)> = Vec::new();
        let mut by_api: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut by_test: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut unattributed: Vec<String> = Vec::new();
        let mut tests_run: BTreeMap<String, usize> = BTreeMap::new();
        for (stem, exe) in found {
            // One file per binary rather than one shared file appended to by
            // twenty processes. The per-binary attribution is the whole of
            // `PER_BINARY_UNNAMED_CEILING`, and a shared file cannot say who
            // called what.
            let path = std::env::temp_dir().join(format!("rdex-api-{}-{stem}.txt", process::id()));
            let _ = std::fs::remove_file(&path);
            let mut command = Command::new(exe);
            command
                .env(rdex::api_census::API_CENSUS_ENV, &path)
                .env(CENSUS_CHILD_ENV, "1");
            // A deadline per child (wave 6 task G1): `.output()` waited for
            // ever, and one stuck dump oracle held a merge gate for an hour.
            let mut lost = BTreeMap::new();
            match child_run::run_until_stalled(
                command,
                stem,
                CHILD_STALL,
                CHILD_BACKSTOP,
                CHILD_HEARTBEAT,
            ) {
                child_run::Outcome::Finished(out) => {
                    lost = census_lost_rows(&out.stderr);
                    elapsed.push((out.elapsed, stem.clone()));
                    if let Some(why) = out.job_refused {
                        no_job.push(format!("{stem}: {why}"));
                    }
                    if let Some(text) = out.pipes_left_open {
                        report(&format!("\napi_census: {text}\n"));
                        ended_badly.push(text);
                    }
                    match finished_sibling(stem, out.status, &out.stdout, &out.stderr) {
                        Ok((n, failure)) => {
                            tests_run.insert(stem.clone(), n);
                            if let Some(why) = failure {
                                failed.push(why);
                            }
                        }
                        Err(why) => silent.push(why),
                    }
                }
                child_run::Outcome::TimedOut {
                    report: text,
                    job_refused,
                    ..
                } => {
                    if let Some(why) = job_refused {
                        no_job.push(format!("{stem}: {why}"));
                    }
                    report(&format!("\napi_census: {text}\n"));
                    ended_badly.push(text);
                }
                child_run::Outcome::WaitFailed { report: text, .. } => {
                    report(&format!("\napi_census: {text}\n"));
                    ended_badly.push(text);
                }
                // The reason is kept (fix round 1, M2): "did not run" and
                // "could not be started, because …" are different findings.
                child_run::Outcome::NotStarted(why) => silent.push(format!("{stem} ({why})")),
            }
            let mine = census_rows(&std::fs::read_to_string(&path).unwrap_or_default());
            let _ = std::fs::remove_file(&path);
            // A row the child could not write at first may have been written
            // on a later call; only one the file still lacks is lost.
            for ((api, test), why) in lost {
                if !mine.contains(&(api.clone(), test.clone())) {
                    unwritten.push(format!("{stem}: {api} in {test} ({why})"));
                }
            }
            for (api, test) in mine {
                if test == rdex::api_census::UNATTRIBUTED {
                    unattributed.push(format!("{stem}: {api}"));
                }
                by_api.entry(api.clone()).or_default().insert(stem.clone());
                by_test
                    .entry(format!("{stem}::{test}"))
                    .or_default()
                    .insert(api);
            }
        }

        Called {
            by_api,
            by_test,
            unattributed,
            tests_run,
            binaries: found.len(),
            silent,
            failed,
            unwritten,
            ended_badly,
            no_job,
            slowest: {
                elapsed.sort();
                elapsed.into_iter().rev().take(3).collect()
            },
        }
    })
}

fn report(text: &str) {
    let _ = std::io::stderr().lock().write_all(text.as_bytes());
}

/// Keep the process status and both output streams even when libtest never
/// reached its summary. Incomplete suites do not acquire a test count.
fn finished_sibling(
    stem: &str,
    status: process::ExitStatus,
    stdout: &str,
    stderr: &str,
) -> Result<(usize, Option<String>), String> {
    let why = census_sibling::child_failed_saved(
        "rdex-api-census",
        stem,
        status.success(),
        stdout,
        stderr,
    )
    .map(|why| format!("{stem} ({status}): {why}"));
    match tests_in_summary(stdout).or_else(|| tests_in_summary(stderr)) {
        Some(n) => Ok((n, why)),
        None => Err(why.unwrap_or_else(|| format!("{stem} ({status}): missing libtest summary"))),
    }
}

/// The census record's writer — `remu64/tests/census_record/mod.rs`, shared
/// by path with the differential census and `structure_census.rs`, for the
/// reason its header gives. This file writes the record's `[api-census]`
/// section under `RDEX_CENSUS_BLESS=1` and checks it on every other run.
#[path = "../../remu64/tests/census_record/mod.rs"]
mod census_record;

/// Whether a re-run sibling passed, and why not, quoted from its output:
/// one copy shared with `remu64`'s hand-written census (follow-up review F3).
#[path = "../../remu64/tests/census_sibling/mod.rs"]
mod census_sibling;
use census_record::{percent, whole};

/// The command that re-takes this file's section of the census record.
///
/// Every rdex test binary has to be built first (`cargo test -p rdex
/// --no-run`), because the census re-runs them and refuses to write a
/// number over a population it could not measure.
const BLESS_COMMAND: &str =
    "RDEX_CENSUS_BLESS=1 RDEX_REQUIRE_API_CENSUS=1 cargo test -p rdex --test api_census";

/// This file's section of `remu64/tests/census.recorded`, blessed from
/// `figures` under `RDEX_CENSUS_BLESS=1` and otherwise checked against them.
/// The variable is the crate's — `structure_census.rs` reads the same one for
/// its own section — and each test rewrites only its own section, so
/// blessing here leaves `[structure-census]` byte for byte.
fn record_figures(figures: &[(&str, String)]) {
    let path = census_record::record_path(env!("CARGO_MANIFEST_DIR"));
    let bless = std::env::var_os(census_record::RDEX_BLESS).is_some();
    match census_record::bless_or_check(
        &path,
        census_record::API_SECTION,
        bless,
        BLESS_COMMAND,
        figures,
    ) {
        Ok(census_record::Outcome::Blessed { keys }) => report(&format!(
            "  blessed {keys} key(s) of [{}] into {}\n",
            census_record::API_SECTION,
            path.display()
        )),
        Ok(census_record::Outcome::Checked { keys }) => report(&format!(
            "  {keys} key(s) of [{}] agree with {}\n",
            census_record::API_SECTION,
            census_record::RECORD_RELATIVE
        )),
        Err(error) => panic!("{error}"),
    }
}

// ===========================================================================
// The ratchets
// ===========================================================================

/// The floor on the population itself.
///
/// **126** when this was written, **141** after X10's Tier 3, **165** after
/// the kernel object table, and **174** after hardening wave 4 (2026-09-18:
/// `RtlLookupFunctionEntry` from task 3, then task 6's eight resource shims
/// `FindResource[Ex][A/W]`, `LoadResource`, `SizeofResource`, `LockResource`,
/// `FreeResource` — measured, see below), and the floor sits
/// *exactly* on the measurement rather than below it. That is deliberate,
/// and it is the one place this file departs from `winapi_test.rs`'s weaker
/// version of the same idea (`names.len() >= 60`).
///
/// The floor is the guard on the *denominator*, and slack in a denominator
/// guard is slack in the direction of a flattering answer. With a floor of 120
/// — which is what this constant said first — deleting six shims makes the
/// build green, and if the six deleted are six of the eighteen nothing calls,
/// [`NEVER_CALLED_CEILING`] falls from 18 to 12 and the answer *improves*.
/// Removing a shim is removing a claim: it is a row out of the list
/// `remu64-coverage --imports --have` is driven from. So it is red, and a
/// deliberate removal moves this number with the reason beside it.
///
/// **166** since hardening wave 4 task 3 (2026-09-18), which registered
/// `RtlLookupFunctionEntry`; **174** since task 6 merged on top of it the
/// same day, with its eight resource shims (`FindResource[Ex][A/W]`,
/// `LoadResource`, `SizeofResource`, `LockResource`, `FreeResource`);
/// measured by this file's own printout in the same change, and
/// [`NEVER_CALLED_CEILING`] did not move because each shim's host oracle
/// calls it by name.
///
/// **178** since hardening wave 5 task 2 (2026-09-18): the unwinder made
/// guest-visible as `RtlVirtualUnwind`, `RtlUnwindEx`, `RtlCaptureContext`
/// and `RtlRestoreContext`, each called by name through its trampoline in
/// `unwind_host_oracle.rs` against the host's own, so
/// [`NEVER_CALLED_CEILING`] did not move; measured by this file's printout
/// in the same change.
///
/// **184** since hardening wave 5 task 3 (2026-09-18): the exception
/// dispatcher's surface — `AddVectoredExceptionHandler`,
/// `RemoveVectoredExceptionHandler`, `RaiseException`,
/// `SetUnhandledExceptionFilter`, `UnhandledExceptionFilter` and
/// `__C_specific_handler` (one name, one slot; `ntdll` and `vcruntime140`
/// both export it and `GetProcAddress` here keys on the name) — each
/// called by name through its trampoline in `seh_host_oracle.rs`, the
/// first five against the host's own and the sixth as the language handler
/// the host's `RtlDispatchException` reaches through the same thunk, so
/// [`NEVER_CALLED_CEILING`] did not move; measured by this file's printout
/// in the same change.
///
/// **185** since hardening wave 5 task 6 (2026-09-18): `RtlUnwind`, the
/// x86 unwind pass over the `FS:[0]` chain (`_RtlUnwind@16` in the SDK's
/// x86 `kernel32.lib`), called by name from the i686 child's own handler
/// under the emulator in `seh32_host_oracle.rs` and compared with the host
/// running the same handler; [`NEVER_CALLED_CEILING`] did not move.
const POPULATION_FLOOR: usize = 185;

/// The floor on how many sibling test binaries this file re-runs.
///
/// **19** at the commit that added it, **21** two commits later, **39** now —
/// every `.rs` under `rdex/tests/` less this file — and, like [`POPULATION_FLOOR`], it sits on
/// the measurement. A floor and not a pin, so adding a test file is not a red
/// build; on the measurement rather than below it, so *losing* one is, because
/// the whole number is "what did these binaries call" and a version of it that
/// found three of them would answer confidently and mean nothing.
///
/// It sat at 19 against a measured 21 for two commits, which is the failure the
/// rule above exists to prevent: a floor that has drifted below the measurement
/// still passes while silently tolerating the loss of two binaries. The two are
/// `mode32_disassembly_test` and `handler_trace_loop`. Raise this in the same
/// commit that adds a test file under `rdex/tests/`.
///
/// And it sat at 21 against a measured 28 at the base of hardening wave 4
/// (`d85cd43`): seven test files had been added since without this line
/// moving — the same drift, seven binaries wide. 29 since wave 4 task 3
/// (2026-09-18), which added `unwind_host_oracle.rs`; 32 since tasks 4 and 5
/// merged the same day (`pe_certificates_test`, `pe_certificates_host_oracle`,
/// `pe_load_config_test`); 34 since task 6 (`pe_resources_test`,
/// `pe_resources_host_oracle`); 35 since task 7 (`minidump_streams_test`);
/// 36 since task 8 (`minidump_handles_token_test`); 38 since wave 5
/// task 1 (`unwind_test`, `virtual_unwind_host_oracle`); 39 since wave 5
/// task 3 (`seh_host_oracle`); 41 since wave 5 tasks 6 and 7, merged
/// the same day (`seh32_host_oracle`, `pe_debug_test` — each task measured 40
/// alone, the union is what main runs); 44 since wave 5 task 8
/// (2026-09-18: `loader_parity_oracle`, `pe_relocations_test`,
/// `pe_parsers_never_panic`); 46 since wave 6 task 0 (2026-09-19:
/// `cxx_fixture_test`, `demangle_host_oracle`); 47 since wave 6 task 1
/// (2026-09-19: `pe_load_lenient_test`); **49** since wave 6 task 2
/// (2026-09-19: `pe_seeds_test`, `pe_seeds_host_oracle`); **51** since wave 6
/// task 4, merged the same day (2026-09-19: `pe_provenance_test`,
/// `pe_provenance_host_oracle` — each task measured 49 alone, the union is
/// what main runs); **52** since the blind fixtures for type recovery
/// (2026-09-19: `blind_fixtures_selfcheck`, the review protocol's seat 2,
/// written before any scanner exists); **53** since wave 6 task 5
/// (2026-09-19: `pe_anomalies_test`); **55** since task 3 (2026-09-21:
/// `pe_cxx_eh_test`, `pe_cxx_eh_host_oracle`); **57** since task 7
/// (2026-09-21: `apiset_host_oracle`, `imports_rebuild_test`); **62**
/// since task 6 (2026-09-21: `rtti_msvc_test`, `rtti_itanium_test`,
/// `rtti_rust_test`, `rtti_host_oracle`, and `rtti_hostile_test` — the
/// adversarial seat's 60,000-link and layered-diamond images, kept as
/// tests); **64** since task 6b (2026-09-21: `pointer_tables_test`,
/// `pointer_tables_host_oracle`, measured 64 in its worktree over
/// `b385839`); **65** since task 6b's fix round 1 (2026-09-22:
/// `pointer_tables_budget_test`, the counting allocator's own binary);
/// **67** since task 11 (2026-09-22: `function_map_test`,
/// `function_map_host_oracle`, measured 67 in its worktree over
/// `ce453bc`). Wave B's three tasks each measured their own number over
/// `f742bd8` and the merge sets the union, because a `>=` floor left at
/// any one side's number passes while under-counting and the ratchet
/// loses a notch (task 3 fix round 1 M2, task 7 review H1); the number
/// is the printout's "measured by re-running N sibling test binaries"
/// in the same change, and the two numbers are meant to be read
/// together.
/// **68** since task H1 (2026-09-22: `hostile_input_test` — hostile dumps
/// and demangler names built from recipes), measured over `4a6cc98` as 63;
/// the union with task 6b (65 on `ce453bc`) was first set to 66 by
/// addition and the merged gate printed 68, so the floor is the printout.
/// **70** since task 11 (2026-09-22: `function_map_test`,
/// `function_map_host_oracle`), measured 67 over `ce453bc`; the merged
/// gate over H1 printed 70, and the floor is that printout.
/// **73** since task 12 (2026-09-22: `clr_metadata_test`,
/// `clr_metadata_host_oracle`, `clr_metadata_memory`), from the merged
/// gate's printout over FAR — measured, not added.
/// **74** since task 11b (2026-09-23: `pe_seh_host_oracle`), from the
/// merged gate's printout over task 12 — measured, not added.
/// **85** since task R9 slice T0 (2026-09-24: `win32_metadata_store`),
/// the printout of `RDEX_REQUIRE_API_CENSUS=1 cargo test -p rdex --test
/// api_census` over `a3f1020`. The floor had drifted again: it said 74
/// while `402648d` held 84 sibling binaries, ten test files added since
/// task 11b without this line moving.
/// **86** since task R8 (2026-09-24: `cancel_latency`), the printout of
/// `RDEX_REQUIRE_API_CENSUS=1 cargo test -p rdex --test api_census` over
/// `4f8b32d` with the task's tree ("measured by re-running 86 sibling test
/// binaries").
const BINARY_FLOOR: usize = 86;

/// The ceiling on registered APIs that **no** counted test binary calls.
///
/// This is the headline, and it is a ceiling rather than a floor because the
/// direction that must not happen quietly is *growth*: a shim registered,
/// counted by `remu64-coverage --imports --have`, and called by nothing, is
/// exactly the thing this counts.
///
/// **18** when it was first taken, of a population of 126. The composition is
/// the finding rather than the total: thirteen are `Rtl*` aliases of a
/// `kernel32` name that *is* called (`RtlAllocateHeap` for `HeapAlloc`) or the
/// SRW-lock family, and five are the `_o_*` UCRT forwarders. An alias shares
/// its handler with a checked name, so what has no check is the *registration
/// row* — that this spelling reaches that handler with that stack discipline —
/// rather than the behaviour behind it. That is weaker than nothing checking
/// the code at all and stronger than a name with no implementation, and it is
/// the same distinction `remu64`'s census draws when it marks a row whose
/// `Code` is executed at the other bitness.
///
/// **Still 18 at a population of 141.** X10's Tier 3 added fifteen shims and
/// none of them landed in this bucket, which is the ratchet doing the job it
/// was built for: a wave that adds names faster than it adds tests moves this
/// number, and moving it is red rather than a note in a report.
///
/// **Still 18 at a population of 165.** The kernel object table added
/// twenty-four names in one design, which is exactly the shape this ceiling
/// exists to catch — a burst of registrations outrunning the tests behind
/// them. It did not rise, and it was **not raised to make room**: every one of
/// the twenty-four is called by a test in `winapi_test.rs` that names it, and
/// seven of them by a host comparison as well.
const NEVER_CALLED_CEILING: usize = 18;

/// The ceiling on registered APIs that no binary **which names them** calls.
///
/// The weaker half of the pair, and the gap between the two is the finding: an
/// API in this bucket but not the one above is reached by some fixture without
/// anybody having decided it was worth a test. Marked rather than filtered, so
/// a reader can choose — the same choice `remu64`'s census offers with "the
/// same Code is executed at the other bitness".
///
/// **19** when first taken: the eighteen above plus `GetModuleHandleExA`, which
/// `win32_abi_test.rs` calls without naming because its arity sweep takes one
/// name per registered argument count out of `registered_abis()`.
///
/// **It reads 18 now, and how it got there is the ratchet's best day so far.**
/// X10's Tier 3 registered `EtwEventEnabled`, which is also `__stdcall(3)` and
/// sorts ahead of `GetModuleHandleExA` — so the arity sweep started picking it
/// instead and `GetModuleHandleExA` fell out of the *called* set entirely,
/// taking [`NEVER_CALLED_CEILING`] from 18 to 19 and turning the build red. The
/// gap it exposed was real and had been invisible: the sweep measures the pop
/// and nothing else, so the ANSI string read — the only thing that differs
/// between `GetModuleHandleExA` and `GetModuleHandleExW` — had no check at all.
/// `winapi_test.rs` now has one, and the ceiling here stays at 19 with the
/// measurement one below it rather than being raised to fit.
const UNNAMED_CEILING: usize = 19;

/// The ceiling on how many APIs any **one** binary calls without naming.
///
/// This is the first of the two anti-flattery guards, and it exists because of
/// a defect found somewhere else. `remu64`'s equivalent number could be driven
/// from 1,973 to **0** by adding a single whole-population sweep to the counted
/// set, with every ratchet still green: the ceilings were upper bounds and 0 is
/// under them, and the floors *rose*, because a sweep is a binary and its rows
/// are rows.
///
/// The same attack here is four lines in any test file:
/// `for name in environment.implemented_names() { call_api(&mut ex, name, vec![]) }`.
/// It would take [`NEVER_CALLED_CEILING`] to zero and lift both floors while
/// checking nothing whatsoever.
///
/// What it cannot do is *name* the APIs, because it took them from the
/// environment. So the ceiling is on the unnamed count per binary rather than
/// on any total: a sweep maximises exactly that quantity and a hand-written
/// test minimises it. Both halves of the gap are measured. The largest
/// legitimate value on this tree is **1** — `win32_abi_test.rs`, whose
/// `the_pop_matches_the_registered_count_for_every_arity` picks one name per
/// registered argument count out of `registered_abis()`, and there are six
/// distinct stdcall arities (0 to 5), so that pattern's structural maximum is
/// six. **8** is where the ceiling sits: above the structural maximum of the
/// one legitimate pattern with room to spare, and a fifteenth of the
/// population, so anything that walks the registered set walks into it.
const PER_BINARY_UNNAMED_CEILING: usize = 8;

/// The ceiling on how many distinct APIs any **one test** calls.
///
/// The second anti-flattery guard, and the one that catches what the first
/// cannot. [`PER_BINARY_UNNAMED_CEILING`] is defeated by a sweep that also
/// writes the names down: nineteen string literals and a loop, calling each API
/// once and asserting nothing, takes the headline from 18 to 0 with every other
/// ratchet green. That was measured, not imagined — the injection is in this
/// task's report.
///
/// A sweep cannot stop being **one test**, though, and that is what this looks
/// at. The recorder carries the name of the test that made each call — libtest
/// names each test's thread after the test, so it is exact and it is free — so
/// "one test that touched the whole set" and "a file of tests each written
/// about an API" stop being the same number.
///
/// Both halves of the gap are measured, and the distribution is printed on
/// every run so a raise is argued against a measurement rather than a guess.
/// Of the **136** tests in this crate that call any emulated API, the busiest
/// is `winapi_host_oracle`'s `a_local_realloc_that_may_move_keeps_what_the_block_held`
/// at **8** — a `LocalReAlloc` test and the `LocalAlloc`/`LocalLock`/`LocalSize`
/// scaffolding around it — then a tier at 6 and a long tail of one and two.
/// **10** is where it sits: clear of the busiest real test and well clear of the
/// tier below it, and a twelfth of the population.
///
/// It is worth being exact about what this does and does not buy, because the
/// honest answer is not "the number cannot be gamed". It cannot be gamed by
/// *one* test, which is what a sweep is; an attacker willing to write two tests
/// of ten calls each is still under it. What no ratchet in this file can do is
/// tell a call that checks something from a call that does not — the same
/// residual `remu64`'s census carries and states, and the reason the printed
/// text says "called" rather than "checked".
const PER_TEST_API_CEILING: usize = 10;

// ===========================================================================
// The tests
// ===========================================================================

/// The exclusion set is the one input to the number below that no ratchet
/// guards, and dropping or adding an entry makes the answer *flattering*
/// rather than alarming.
///
/// Pinned by name, for the reason
/// `the_binaries_argued_out_of_the_count_are_exactly_these_four` gives one
/// crate over: a wave that wants to add or drop one writes the argument in
/// [`NOT_A_CHECK`] and updates this list in the same change.
#[test]
fn the_binaries_argued_out_of_the_count_are_exactly_these_three() {
    let mut named: Vec<&str> = NOT_A_CHECK.iter().map(|n| n.binary).collect();
    named.sort_unstable();
    assert_eq!(
        named,
        ["api_census", "probe_reach", "whole_programs"],
        "the set of binaries argued out of `the_population_nothing_calls` changed. \
         Each one added makes the reported number smaller with no ratchet firing, \
         so the set is pinned here and a change to it needs the argument written \
         beside it in NOT_A_CHECK"
    );

    // Each named binary must still exist, or it is arguing out nothing and the
    // reason beside it has quietly stopped describing the tree.
    for entry in NOT_A_CHECK {
        let as_file = tests_dir().join(format!("{}.rs", entry.binary));
        assert!(
            as_file.is_file(),
            "`{}` is argued out of the count but no such test target exists: {}",
            entry.binary,
            as_file.display()
        );
    }
}

/// Every `RDEX_REQUIRE_*` gate reads its own name, in its own file.
///
/// Task 64 probed all nine strict variables and found three inert on a Windows
/// x86-64 host: their `host_can_run_the_oracle()` is called only from a
/// `#[cfg(not(all(windows, target_arch = "x86_64")))]` test that does not exist
/// here, so setting the variable on this host produces no failure of any kind.
/// That is correct behaviour — on a Linux runner the module-level `#[cfg]`
/// removes the comparisons, the gate test appears, and the variable does its
/// job — but it leaves one thing unchecked on **every host that can run the
/// gate**: that each file reads *its own* variable rather than a neighbour's.
/// A gate reading the wrong name would be invisible everywhere.
///
/// So it is checked statically, which is the one way that does work: an oracle
/// file's `std::env::var("RDEX_REQUIRE_...")` reads must be exactly one name,
/// and the panic text beside it must print that same name. This is Task 64's
/// recommendation R2(b), written where the crate it belongs to lives.
///
/// A read has two shapes. The older one is the literal call; the newer one,
/// since `dump_fixture` took over the host gate in hardening wave 3, is
/// `const REQUIRE_X: &str = "RDEX_REQUIRE_…";` handed to
/// `dump_fixture::skip_unless_windows_x64(REQUIRE_X)` — the fixture makes the
/// call and the constant is its name. Until wave 3 task 6 only the first
/// shape counted, and the two files that had already moved to the second
/// (`structure_census.rs`, `minidump_streams_host_oracle.rs`) fell out of
/// this count without it noticing: the pinned total stayed at nine on a tree
/// with eleven distinct gates, which is exactly the blindness the pin exists
/// to catch. [`strict_names_read`] now reads both shapes.
#[test]
fn every_strict_gate_reads_its_own_variable_name() {
    let mut found: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for entry in std::fs::read_dir(tests_dir()).expect("rdex/tests") {
        let path = entry.expect("a directory entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .expect("a .rs file has a stem")
            .to_string();
        // This file is excluded for the reason it excludes itself from the
        // count: the meter is not part of what it measures. It reads one more
        // variable, `RDEX_REQUIRE_API_CENSUS`, through a named constant — the
        // shape the scan below now counts for every other file — and every
        // message it prints interpolates that same constant, so there is no
        // second copy to drift; excluding it by name keeps the pinned number
        // about the oracles, not about their meter.
        if stem == "api_census" {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("a test source");
        let names = strict_names_read(&text);
        if names.is_empty() {
            continue;
        }
        assert_eq!(
            names.len(),
            1,
            "`{stem}.rs` reads {} different RDEX_REQUIRE_* variables ({:?}). A gate \
             that reads more than one cannot say which capability it is asserting, \
             and a gate that reads a neighbour's name is invisible on every host \
             that can run it.",
            names.len(),
            names
        );
        let name = names.into_iter().next().expect("exactly one");
        // The panic text is what a contributor reads when the gate fires, and if
        // it prints a different variable than the one the gate reads, the
        // instruction is wrong in exactly the way nobody notices until they
        // follow it. So the name must appear somewhere **besides** the
        // `env::var` call that reads it — at least twice in the file. Counting
        // occurrences rather than asserting `text.contains(&name)`, which the
        // read itself makes trivially true: an assertion that cannot fail is
        // the thing this whole file is about. (A gate that reads through a
        // `const` has the fixture print the constant, so its second mention
        // is the module doc that tells the contributor which variable this
        // file answers to; the requirement is the same.)
        let mentions = text.matches(&name).count();
        assert!(
            mentions >= 2,
            "`{stem}.rs` reads `{name}` and mentions it {mentions} time(s) -- only \
             in the read itself -- so nothing it prints when the gate fires can \
             tell a contributor which variable to set"
        );
        found.entry(name).or_default().insert(stem);
    }

    // Sixteen, measured 2026-09-18 on the tree that merged hardening wave 4
    // tasks 4 and 6, which added `RDEX_REQUIRE_PE_CERTIFICATES_ORACLE` (the
    // certificate-table comparison against imagehlp) and
    // `RDEX_REQUIRE_PE_RESOURCES_ORACLE` (the resource directory's oracle),
    // both literal reads; fourteen after task 3, thirteen on the merged tree
    // of hardening wave 3. The count is pinned rather than floored because
    // these are gates on comparisons that already exist: a seventeenth is a
    // new claim and a fifteenth is a comparison that stopped being gated. Was
    // nine — the nine literal `env::var` reads — until the `const` shape
    // started counting
    // (see the doc above), which brought in `RDEX_REQUIRE_STRUCTURE_CENSUS`
    // and `RDEX_REQUIRE_MINIDUMP_STREAMS_ORACLE` — already there when the
    // detector was extended (`STRUCTURE_CENSUS` since wave 2, `STREAMS` from
    // wave 3 task 5) and invisible to the old one; wave 3 also added
    // `RDEX_REQUIRE_PE_EXCEPTION_ORACLE` (a literal read) and
    // `RDEX_REQUIRE_MINIDUMP_EXCEPTION_ORACLE` (a const). Hardening wave 4
    // widened the `const` shape to `pub const` / `static` / `pub static`
    // and moved `peb_cross_format_oracle.rs` from a literal read of
    // `RDEX_REQUIRE_MINIDUMP_ORACLE` to a const of the same name: thirteen
    // before and after, measured. Fourteen since wave 4 task 3:
    // `RDEX_REQUIRE_UNWIND_ORACLE` (a literal read), the gate of the
    // `RtlLookupFunctionEntry` shim's host comparison; sixteen since tasks 4
    // and 6 (above). Seventeen since hardening wave 5 task 1:
    // `RDEX_REQUIRE_VIRTUAL_UNWIND_ORACLE` (a literal read), the gate of the
    // x64 unwinder's frame-by-frame comparison with the host's
    // `RtlVirtualUnwind`. **Eighteen since hardening wave 5 task 3
    // (2026-09-18):** `RDEX_REQUIRE_SEH_ORACLE` (a literal read in
    // `seh_host_oracle.rs`), the gate of the exception dispatcher's
    // comparison with Windows dispatching the same hand-assembled bytes —
    // vectored handlers, `__C_specific_handler` scope tables,
    // `RaiseException`, the unhandled filter. **Nineteen since hardening
    // wave 5 task 6 (2026-09-18):** `RDEX_REQUIRE_SEH32_ORACLE` (a literal
    // read in `seh32_host_oracle.rs`), the gate of the 32-bit dispatcher's
    // comparison with a real WoW64 child running the same `FS:[0]`
    // handlers — it needs the `i686-pc-windows-msvc` target for the pinned
    // toolchain and a Windows host that can start the child. **Twenty since
    // hardening wave 5 task 8 (2026-09-18):** `RDEX_REQUIRE_LOADER_PARITY_ORACLE`
    // (a `const` in `loader_parity_oracle.rs`, read once), the gate of the
    // loader-parity oracle — `PeImage::load` and both export readers
    // against `LoadLibraryExW(DONT_RESOLVE_DLL_REFERENCES)` and
    // `GetProcAddress` over every DLL the host loads from `System32` and
    // `SysWOW64` (through an i686 child) and `RDEX_PE_CORPUS`, plus fifteen
    // leniency fixtures measured at both widths through children of both
    // widths. **Twenty-two since wave 6 task 0 (2026-09-19):**
    // `RDEX_REQUIRE_CXX_FIXTURES` (a `const` in `cxx_fixture_test.rs`), the
    // gate of the C/C++ fixture builder — four checked-in sources compiled
    // at test time by this host's `cl.exe` (x64 and x86) and clang, each
    // DLL loaded through `PeImage::load` and its PDB through the
    // symbolizer — and `RDEX_REQUIRE_DEMANGLE_ORACLE` (a `const` in
    // `demangle_host_oracle.rs`), the gate of the three canonical demangler
    // crates behind `rdex::demangle` held to `UnDecorateSymbolName` on 1,198
    // type descriptors, to the fixtures' sources, and to a measured record
    // of what dbghelp does with a Rust name (nothing, on this host).
    // **Twenty-three since wave 6 task 2 (2026-09-19):**
    // `RDEX_REQUIRE_PE_SEEDS_ORACLE` (a `const` in
    // `pe_seeds_host_oracle.rs`), the gate of the function-seed readers —
    // entry point, TLS callbacks, the four Guard tables with their stride
    // and XFG hashes, the PE32 SafeSEH table, `__C_specific_handler` and
    // `__GSHandlerCheck_SEH` scope tables — held to `seeds.c` and `seh.c`
    // compiled by this host's `cl.exe` and really loaded (the callbacks'
    // own hit counters, the guarded call, the `longjmp`, the `__except`),
    // and to seven shipped DLLs' tables against the loaded modules.
    // **Twenty-four since wave 6 task 4 (2026-09-19, merged with task 2 the same day — each measured 23 alone, the union is 24):** `RDEX_REQUIRE_PE_PROVENANCE_ORACLE`
    // (a `const` in `pe_provenance_host_oracle.rs`), the gate of the
    // provenance and identity readers held to `imagehlp`'s checksum,
    // `dbghelp`'s COM-descriptor lookup on a mapped `mscorlib.dll`, the
    // digest inside every Authenticode signature with `WinVerifyTrust`
    // accepting the file, `pefile`'s import hash and Rich header, `dumpbin`'s
    // DVRT listing, and ten `seh.c` builds with and without each mitigation
    // switch. Measured 24 on main. **Twenty-five since wave 6 task 3
    // (2026-09-19; +1 from this task, measured 25 in its worktree over
    // f742bd8):** `RDEX_REQUIRE_CXX_EH_ORACLE` (a `const` in
    // `pe_cxx_eh_host_oracle.rs`), the gate of the C++ EH readers —
    // `FuncInfo` v3 and the compressed v4, the funclet seeds, the handler
    // identification by code shape — held to `hierarchy.cpp` and
    // `cxx_eh.cpp` compiled by this host's `cl.exe` in both handler
    // versions, to their PDBs, to `dumpbin /unwindinfo` field for field,
    // and to the four CRT images really loaded.
    // switch. Measured 24 on main. **Twenty-five since wave 6 task 7
    // (2026-09-19, +1 from this task, measured on its worktree — a
    // sibling merged first re-measures the union):**
    // `RDEX_REQUIRE_APISET_ORACLE` (a `const` in `apiset_host_oracle.rs`
    // and in `imports_rebuild_test.rs` — one variable for the task's two
    // files, as `RDEX_REQUIRE_MINIDUMP_ORACLE` is for its two), the gate
    // of the API-set map read out of this process's PEB and out of
    // `apisetschema.dll` (equal on 981 entries, the hash table verified),
    // `resolve` against `LoadLibraryW` + `GetModuleFileNameW` on 24
    // contracts, 411 forwarders of kernel32/kernelbase/advapi32 followed
    // to where `GetProcAddress` ends, a full dump's `Memory64List` served
    // as slices of the mapping, and — in the second file — every System32
    // module of a full dump rebuilding its imports by address from the IAT
    // alone, the IAT found again with its directory gone, and the host
    // loader snapping a DLL whose import directory the builder rebuilt.
    // switch. Measured 24 on main. **Twenty-five since wave 6 task 6
    // (2026-09-19; +1 from this task):** `RDEX_REQUIRE_RTTI_ORACLE` (a
    // `const` in `rtti_host_oracle.rs`), the gate of the type-recovery
    // oracle — MSVC, Itanium and Rust RTTI/vtables held to the compiled
    // fixtures' PDBs (every computed `??_7`/`??_R*`/`_ZTV`/`_ZTC` name
    // equal to the linker's), to seven shipped DLLs at both widths, to a
    // MinGW `libstdc++-6.dll`'s export table and to this test binary's
    // own fat pointers.
    // **Twenty-eight since wave 6 task 8 (2026-09-21):**
    // `RDEX_REQUIRE_CALL_STACK_ORACLE` (a `const` in
    // `call_stack_host_oracle.rs` and in `hidden_modules_test.rs` — one
    // variable for the task's two files), the gate of call stacks out of a
    // dump held to the host's own `RtlVirtualUnwind` walk and
    // `RtlCaptureStackBackTrace`, `ntdll.dll` from disk held to a full
    // dump, and the hidden-module evidence on a manual map and an unlink
    // this process performs itself. **Twenty-nine since wave 6 task 6b
    // (2026-09-22; each task measured 28 on its own tree over a pin of 27,
    // and the union is re-measured here, not added):**
    // `RDEX_REQUIRE_POINTER_TABLES_ORACLE` (a `const` in
    // `pointer_tables_host_oracle.rs`), the gate of the pointer-table
    // oracle — this binary's `&dyn` vtables held to its methods' addresses,
    // the compiled fixtures' vtables held to their PDBs' symbols, the
    // known-interface table held to the Windows SDK, the COM rule held to
    // `combase.dll`, and `switches.c` built four ways and executed by the
    // engine for every index of every jump table decoded. **Thirty since
    // wave 6 task 11 (2026-09-22, measured 30 on its tree over 29):**
    // `RDEX_REQUIRE_FUNCTION_MAP_ORACLE` (a `const` in
    // `function_map_host_oracle.rs`), the gate of the symbol map without a
    // PDB measured against the PDBs of the host's own DLLs, the compiled
    // fixtures' full PDBs and the host's loaded copies of three modules.
    // **Thirty-one since wave 6 task 12 (2026-09-22, measured 31 on its tree
    // over 30):** `RDEX_REQUIRE_CLR_ORACLE` (a `const` in
    // `clr_fixture/mod.rs`, read by `clr_metadata_test.rs` and
    // `clr_metadata_host_oracle.rs`), the gate of the .NET metadata reader
    // held to the C# fixture's source and to System.Reflection.Metadata.
    // **Thirty-two since task R2 (2026-09-23, measured 32 on its tree over
    // 31):** `RDEX_REQUIRE_PE_IMPORTS_MEMORY_ORACLE` (a `const` in
    // `pe_imports_memory_host_oracle.rs`), the gate of the import and
    // delay-load readers over guest memory held to the files' readers over
    // every System32 module of a full dump of this process, to a
    // `MiniDumpNormal` dump that holds no module image, and to a fixture DLL
    // with no lookup table that the host loader binds.
    // **Thirty-three since task R1 (2026-09-24, measured 33 on its tree over
    // 32):** `RDEX_REQUIRE_PARSED_IMAGE_ORACLE` (a `const` in
    // `parsed_image_host_oracle.rs`), the gate of the seed and pointer-table
    // readers over one parsed-image context held to the old readers' seeds,
    // tables, diagnostics and errors over this host's System32 images.
    // **Thirty-four since wave 6 task H2-CD (2026-09-24, rebased onto R1;
    // measured 33 on its own tree over 32, and 34 on the union):**
    // `RDEX_REQUIRE_GUEST_LIMITS_ORACLE` (a `const` in
    // `guest_limits_host_oracle.rs`), the gate of the guest limits held to
    // this host in child processes: the vectored-handler list under a
    // dispatch, the process handle table filled to its limit and the ETW
    // registration pool.
    // **Thirty-five since task R8 (2026-09-24, measured 35 on its tree over
    // 34):** `RDEX_REQUIRE_CANCEL_ORACLE` (a `const` in
    // `cancel_latency.rs`), the gate of the cancellable doors held to their
    // doors without options, to a cancel at the first, middle and last ask,
    // and to a token set during the last ask, over `mshtml.dll` and a full
    // dump of this process.
    // **Thirty-six since task K1 (2026-10-02, measured 36 on its tree over
    // 35):** `RDEX_REQUIRE_HEAP_ORACLE` (a `const` in
    // `heap_host_oracle.rs`), the gate of the dump heap walker held to a
    // witness process's own `HeapWalk`, x64 and WOW64 x86, block for block.
    // **Thirty-seven since task MODSRC (2026-10-05, measured 37 on its tree over
    // 36):** `RDEX_REQUIRE_MODULE_SET_ORACLE` (a `const` in
    // `module_set_host_oracle.rs`), the gate of the authoritative module set held
    // to this process's own loader and to byte-edited dumps of it.
    // **Thirty-eight since task ARCH-AUDIT-3a (2026-10-12, measured 38 on its
    // tree over 37):** `RDEX_REQUIRE_MODULE_SOURCE_PARITY_ORACLE` (a literal
    // read in `module_source_parity_oracle.rs`), the gate of the file and
    // memory doors of the ported readers held to each other over the coverage
    // samples, whole and with one page under a directory removed.
    // **Thirty-nine since task ARCH-AUDIT-2a0 (2026-10-13, measured 39 on its
    // tree over 38):** `RDEX_REQUIRE_LOADED_IMAGE_ORACLE` (a `const` in
    // `loaded_image_host_oracle.rs`), the gate of every loaded module of three
    // live processes compared with its relocated file.
    // **Forty since task R38.2 (2026-10-16, measured 40 on its tree over
    // 39):** `RDEX_REQUIRE_IMPORT_TERMINATOR_ORACLE` (a `const` in
    // `import_terminator_host_oracle.rs`), the gate of the host loader and
    // the OS's delay-load resolver over descriptors with no name or no IAT.
    // **Forty-three since task ARCH-AUDIT-2a1 merged after R38 (2026-10-16,
    // measured 43 on the merged tree over 40):** `RDEX_REQUIRE_OLD_DISK_VIEW_PIN`
    // (the pin of the deprecated old disk view),
    // `RDEX_REQUIRE_SNAPSHOT_PARITY_ORACLE` (the process snapshot's dump leg)
    // and `RDEX_REQUIRE_CROSS_CAPTURE_ORACLE` (ORC-1a). The crate reads a
    // forty-fourth, `RDEX_REQUIRE_ADMIN_SHARE` (fix round 2), in a unit test
    // under `src/` (`piece_memory`), outside this census's scan of `tests/`;
    // `ORACLE_STRICT_ENV` carries it, and xtask's strict-env derivation, which
    // walks `src/` too, holds it there. **Forty-four since task ARCH-AUDIT-2a2
    // (2026-10-19, measured 44 on its tree over 43):**
    // `RDEX_REQUIRE_DUMP_FOLDER_CORPUS` (a literal read in each of
    // `dump_folder_corpus.rs`, `dump_folder_parity.rs`,
    // `dump_folder_states_test.rs` and `dump_folder_open_cost.rs`), the gate of
    // the dumper-folder door's tests on the owner's vex0r corpus.
    // **Forty-five since task R40 (2026-10-20, measured 45 on its tree over
    // 44):** `RDEX_REQUIRE_RESOURCE_FACTS_ORACLE` (a literal read in
    // `pe_resource_facts_host_oracle.rs`), the gate of the resource languages
    // and `Translation` pairs held to the host's loader and `VerQueryValueW`
    // over System32 and SysWOW64.
    // **Forty-seven since task FACADE4 (2026-10-21, not yet measured: the
    // host was held while it was written; 45 plus two):**
    // `RDEX_REQUIRE_FRAME_FACTS_ORACLE` (a `const` in
    // `frame_facts_host_oracle.rs`), the frame facts against rdex's and the
    // host's unwinders and the `/GS` witness, and
    // `RDEX_REQUIRE_MAPPED_SECTIONS_ORACLE` (a `const` in
    // `mapped_sections_host_oracle.rs`), the mapped section table against the
    // files System32 and SysWOW64 modules were mapped from.
    // **Forty-eight since task R22 slice S0a (2026-10-23, not measured here:
    // the host was held, and this test needs every sibling binary built;
    // 47 plus one):** `RDEX_REQUIRE_CRT_HELPERS_ORACLE` (a `const` in
    // `crt_helpers_oracle.rs`), the CRT helpers by role against the PDBs of
    // the gate images, ntdll's exports and the C fixtures.
    // Forty-nine since R21 S6: RDEX_REQUIRE_PROBE_ORACLE compares the
    // function probe with native MSVC functions at both widths.
    // Fifty since R21 S7: RDEX_REQUIRE_PROBE_REACH floors system reach.
    // Fifty-one since X86-RECALL C1d (2026-10-28, measured 51 on its tree
    // over 50): `RDEX_REQUIRE_X86_OPTOUT_HOST` (a `const` in
    // `x86_optout_sets.rs`), the gate of the opt-out's host rows.
    // Fifty-two since X86-PUBLISH-DOCS (adversarial review Low 4):
    // `RDEX_REQUIRE_X86_COUNTED_BYTES_HOST` (a `const` in
    // `x86_counted_bytes.rs`), the gate of its SysWOW64 inputs.
    // Fifty-three since R-RICH (2026-12-02): `RDEX_REQUIRE_TOOLCHAIN_ORACLE`
    // (a `const` in `rich_toolchain_host_oracle.rs`), the Rich passport held
    // to the banners of every installed MSVC toolset and to clang-cl.
    let mut summary: Vec<String> = found
        .iter()
        .map(|(name, files)| {
            format!(
                "  {name}: {}",
                files.iter().cloned().collect::<Vec<_>>().join(", ")
            )
        })
        .collect();
    summary.sort();
    report(&format!(
        "\nRDEX_REQUIRE_* gates, one variable per file:\n{}\n",
        summary.join("\n")
    ));
    assert_eq!(
        found.len(),
        53,
        "this crate reads {} distinct RDEX_REQUIRE_* variables, not 53. Add the new one to xtask's ORACLE_STRICT_ENV in the same change, or say why a gate stopped being gated:
{}",
        found.len(),
        summary.join("\n")
    );
}

/// The `RDEX_REQUIRE_*` names one source actually *reads*, as opposed to
/// mentions in prose.
///
/// A doc comment naming a neighbour's variable is documentation and is fine;
/// what the test above is about is the read itself, in either of its shapes:
/// the literal `std::env::var("RDEX_REQUIRE_…")` call, or a
/// `const NAME: &str = "RDEX_REQUIRE_…";` declaration whose value the file
/// hands to `dump_fixture::skip_unless_windows_x64` (the fixture reads it;
/// the constant is what names it). The second shape is recognised by the
/// declaration alone — a file that declares the constant and never passes it
/// anywhere would still count, but such a constant is dead code, and the
/// compiler's `dead_code` warning is what refuses that under `-D warnings`.
///
/// The declaration is read by what it *is*, not by how it is spelled: `pub
/// const`, `pub(crate) const`, `static` and `pub static` are the same item to
/// the fixture that receives it, and `&'static str` is the same type as
/// `&str`. Until hardening wave 4 only the bare `const NAME: &str` spelling
/// counted, and a gate written as `pub const` — the spelling a test file
/// would reach for the day two of its modules share the constant — would have
/// dropped out of the count exactly the way the `const` shape itself once
/// did (see [`every_strict_gate_reads_its_own_variable_name`]). No file
/// uses those spellings today (`grep` on 2026-09-18: every gate is a bare
/// `const`), so the pinned count did not move; the point is that it *would*
/// have moved silently.
fn strict_names_read(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for line in text.lines() {
        let Some(rest) = strict_declaration_value(line) else {
            continue;
        };
        let Some(close) = rest.find('"') else {
            continue;
        };
        let name = &rest[..close];
        if name.starts_with("RDEX_REQUIRE_") {
            out.insert(name.to_string());
        }
    }
    let mut from = 0usize;
    while let Some(at) = text[from..].find("env::var") {
        let start = from + at;
        from = start + 1;
        let rest = &text[start..];
        let Some(open) = rest.find('"') else { continue };
        // Only a literal immediately inside the call parentheses counts: a
        // quote further away belongs to something else on the same line.
        if !rest[..open].contains('(') || rest[..open].contains(')') {
            continue;
        }
        let Some(close) = rest[open + 1..].find('"') else {
            continue;
        };
        let name = &rest[open + 1..open + 1 + close];
        if name.starts_with("RDEX_REQUIRE_") {
            out.insert(name.to_string());
        }
    }
    out
}

/// If `line` declares a string constant or static — `const`, `static`, with
/// or without a `pub` / `pub(…)` in front, typed `&str` or `&'static str` —
/// the text just after its opening quote; otherwise `None`. The name is not
/// inspected: what makes a declaration a gate is its *value*, which the caller
/// checks.
fn strict_declaration_value(line: &str) -> Option<&str> {
    let mut rest = line.trim_start();
    if let Some(after_pub) = rest.strip_prefix("pub") {
        // `pub(crate)`, `pub(super)`, `pub(in path)` — skip the restriction.
        let after_pub = match after_pub.strip_prefix('(') {
            Some(inside) => &inside[inside.find(')')? + 1..],
            None => after_pub,
        };
        // `pub` must be a whole word: `pubconst` or `public_x` is not it.
        if !after_pub.starts_with(char::is_whitespace) {
            return None;
        }
        rest = after_pub.trim_start();
    }
    let after_keyword = rest
        .strip_prefix("const ")
        .or_else(|| rest.strip_prefix("static "))?;
    let colon = after_keyword.find(':')?;
    let after_type = after_keyword[colon + 1..].trim_start();
    let after_type = after_type
        .strip_prefix("&'static str")
        .or_else(|| after_type.strip_prefix("&str"))?;
    after_type
        .trim_start()
        .strip_prefix('=')?
        .trim_start()
        .strip_prefix('"')
}

/// The number: of the APIs this crate registers, how many does nothing call?
#[test]
fn the_population_nothing_calls() {
    if std::env::var_os(CENSUS_CHILD_ENV).is_some() {
        return;
    }

    let population = population();
    let strict = std::env::var_os(REQUIRE_API_CENSUS).is_some();

    assert!(
        population.len() >= POPULATION_FLOOR,
        "the environment registers {} APIs, below the floor of {POPULATION_FLOOR}. \
         Every number below is a fraction of that, so a hollowed-out denominator \
         makes them small rather than red.",
        population.len()
    );

    let stems = census_targets();
    let (found, missing) = newest_sibling_binaries(&stems);
    let stale = stale_sibling_binaries(&found);
    let called = match measure_if_current(&found, missing, stale, api_census) {
        Ok(called) => called,
        Err(incomplete) if !strict => {
            report(&format!(
                "\nthe population nothing calls: NOT MEASURED — {} of this crate's \
             test binaries are not built and {} are older than the source they \
             were built from, so no number is reported. Run `cargo test -p rdex` \
             (or the whole workspace) rather than `--test api_census` alone; \
             {REQUIRE_API_CENSUS}=1 makes this a failure, and `cargo xtask gate` \
             sets it.\n",
                incomplete.missing.len(),
                incomplete.stale.len()
            ));
            return;
        }
        Err(incomplete) if !incomplete.missing.is_empty() => panic!(
            "{REQUIRE_API_CENSUS} is set, so a test target with no built binary is a \
         failure rather than a smaller population: {:?}",
            incomplete.missing
        ),
        Err(incomplete) => panic!(
            "{REQUIRE_API_CENSUS} is set, and these test binaries are older than the \
         source they were built from, so the number below would be taken over a \
         tree that no longer exists: {:?}",
            incomplete.stale
        ),
    };
    report(&format!(
        "\napi_census: the slowest re-run children (each killed only after {} s without progress, or at a {} s backstop): {}\n",
        CHILD_STALL.as_secs(),
        CHILD_BACKSTOP.as_secs(),
        called
            .slowest
            .iter()
            .map(|(took, stem)| format!("{stem} {:.1} s", took.as_secs_f64()))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    assert!(
        called.ended_badly.is_empty(),
        "{} sibling test binaries did not end cleanly ({} s without progress, or the {} s backstop), so what they would have called is unmeasured:\n{}",
        called.ended_badly.len(),
        CHILD_STALL.as_secs(),
        CHILD_BACKSTOP.as_secs(),
        called.ended_badly.join("\n")
    );
    assert!(
        !strict || called.no_job.is_empty(),
        "{REQUIRE_API_CENSUS} is set, and {} sibling test binaries could not be put in a kill-on-close job, so what they started was not guaranteed to die with them: {:?}",
        called.no_job.len(),
        called.no_job
    );
    assert!(
        called.silent.is_empty(),
        "these sibling suites did not start or did not report a libtest result, \
         so their API coverage is unmeasured:\n  {}",
        called.silent.join("\n  ")
    );
    assert!(
        called.failed.is_empty(),
        "these sibling test binaries ran but did not pass, so each stopped its failing tests at the panic and the calls after it are missing from the count below. A failing sibling is its own finding, not a smaller population. Each is quoted from its own output as it failed here, where it ran beside the others; it may pass on its own:\n  {}",
        called.failed.join("\n  ")
    );
    assert!(
        called.unwritten.is_empty(),
        "these sibling test binaries made calls they could not write to their census file (they said so on stderr), so the count below would report them as called by nothing:\n  {}",
        called.unwritten.join("\n  ")
    );
    assert!(
        called.binaries >= BINARY_FLOOR,
        "only {} sibling test binaries were re-run, below the floor of \
         {BINARY_FLOOR}. The number below is taken from what they called, so a \
         runner that finds three of them reports a confident and meaningless \
         answer.",
        called.binaries
    );

    // Which binary names which API. Read once per binary rather than once per
    // (binary, API) pair.
    let sources: BTreeMap<String, String> = census_targets()
        .into_iter()
        .map(|stem| {
            let text = target_source(&stem);
            (stem, text)
        })
        .collect();

    let mut never_called: Vec<&String> = Vec::new();
    let mut called_unnamed: Vec<String> = Vec::new();
    let mut checked = 0usize;
    // Per binary: how many APIs it called that its own source never names.
    let mut unnamed_per_binary: BTreeMap<String, usize> = BTreeMap::new();
    // Per binary: how many APIs it is *credited* with checking — called and
    // named by the same binary. Printed rather than ratcheted: it was a ratchet
    // for one revision of this file ("a binary may not be credited with more
    // APIs than it has tests") and the named sweep of §5 walked straight past
    // it at 36 credited against 38 tests. Per *test* is where the shape shows,
    // so that is where the ceiling went; this stays because it is the number a
    // reader wants beside it.
    let mut credited_per_binary: BTreeMap<String, usize> = BTreeMap::new();
    for (upper, spelled) in population {
        let Some(callers) = called.by_api.get(upper) else {
            never_called.push(spelled);
            continue;
        };
        let namers: Vec<&String> = callers
            .iter()
            .filter(|stem| {
                sources
                    .get(*stem)
                    .is_some_and(|text| names_token(text, upper))
            })
            .collect();
        if namers.is_empty() {
            called_unnamed.push(format!(
                "{spelled}\t[called by {} but named by none of them]",
                callers.iter().cloned().collect::<Vec<_>>().join(", ")
            ));
            for stem in callers {
                *unnamed_per_binary.entry(stem.clone()).or_default() += 1;
            }
        } else {
            checked += 1;
            for stem in namers {
                *credited_per_binary.entry(stem.clone()).or_default() += 1;
            }
        }
    }

    let unnamed_total = never_called.len() + called_unnamed.len();
    let mut text = String::from("\nThe population nothing calls (rdex, Task 66)\n");
    text.push_str(&format!(
        "  population: {} registered Windows APIs (floor {POPULATION_FLOOR}), \
         measured by re-running {} sibling test binaries (floor {BINARY_FLOOR}).\n",
        population.len(),
        called.binaries
    ));
    text.push_str(&format!(
        "  {checked} are called by a test binary that also names them.\n"
    ));
    text.push_str(&format!(
        "  {} are called only by binaries that never name them (ceiling on the \
         sum below).\n",
        called_unnamed.len()
    ));
    text.push_str(&format!(
        "  {} are called by nothing at all (ceiling {NEVER_CALLED_CEILING}); \
         {unnamed_total} have no test binary that both names and calls them \
         (ceiling {UNNAMED_CEILING}).\n",
        never_called.len()
    ));
    if !never_called.is_empty() {
        text.push_str("  called by nothing:\n");
        for name in &never_called {
            text.push_str(&format!("    {name}\n"));
        }
    }
    if !called_unnamed.is_empty() {
        text.push_str("  called but never named:\n");
        for row in &called_unnamed {
            text.push_str(&format!("    {row}\n"));
        }
    }
    text.push_str(
        "  every registered API's *stack discipline* is separately checked \
         against the Windows SDK's own x86 import libraries by \
         win32_abi_oracle.rs, which asks the environment for the list rather \
         than keeping a copy. What the rows above have no check of is what the \
         shim computes.\n",
    );
    text.push_str("  unnamed calls per binary (see PER_BINARY_UNNAMED_CEILING):\n");
    if unnamed_per_binary.is_empty() {
        text.push_str("    none\n");
    }
    for (stem, n) in &unnamed_per_binary {
        text.push_str(&format!("    {stem}: {n}\n"));
    }
    text.push_str("  APIs credited per binary, and the tests it ran:\n");
    for (stem, n) in &credited_per_binary {
        text.push_str(&format!(
            "    {stem}: {n} credited, {} tests\n",
            called.tests_run.get(stem).copied().unwrap_or(0)
        ));
    }
    let mut busiest_tests: Vec<(&String, usize)> = called
        .by_test
        .iter()
        .map(|(test, apis)| (test, apis.len()))
        .collect();
    busiest_tests.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    text.push_str(&format!(
        "  the five tests that call the most APIs (ceiling \
         {PER_TEST_API_CEILING} each), of {} tests that called any, {} rows \
         unattributed (must be none):\n",
        called.by_test.len(),
        called.unattributed.len()
    ));
    for (test, n) in busiest_tests.iter().take(5) {
        text.push_str(&format!("    {test}: {n}\n"));
    }
    for skipped in NOT_A_CHECK {
        text.push_str(&format!(
            "  not counted as a check: {} — {}\n",
            skipped.binary, skipped.reason
        ));
    }
    report(&text);

    let busiest: Vec<String> = unnamed_per_binary
        .iter()
        .filter(|(_, n)| **n > PER_BINARY_UNNAMED_CEILING)
        .map(|(stem, n)| format!("  {stem}: {n} APIs called but never named"))
        .collect();
    assert!(
        busiest.is_empty(),
        "these test binaries each call more than {PER_BINARY_UNNAMED_CEILING} \
         emulated APIs whose names appear nowhere in their own source, which is \
         the shape of a loop over `implemented_names()` rather than of a test \
         somebody wrote about an API. Counting one as a check makes every API it \
         touches stop being 'called by nothing' without anybody deciding that. \
         Either argue it out in NOT_A_CHECK (and update \
         `the_binaries_argued_out_of_the_count_are_exactly_these_three` in the same \
         change), or raise this ceiling with the reason:\n{}",
        busiest.join("\n")
    );

    // The second anti-flattery guard, and the sharper of the two, because it is
    // the one the *named* sweep does not get past.
    //
    // Measured, not feared. A nineteen-line test that names the nineteen APIs
    // nothing calls and calls each once, asserting nothing, takes the headline
    // from 18 to 0 and leaves [`PER_BINARY_UNNAMED_CEILING`] untouched — the
    // names are right there in the source, so none of the calls is "unnamed".
    // Every ratchet above stays green. That injection is in this task's report.
    //
    // What it cannot look like is many tests, and that is what this asks. The
    // recorder carries the name of the test that made each call, so a sweep is
    // visible as **one test that touches the whole set**, which is a different
    // shape from a file of tests each written about an API however the names are
    // spelled.
    let overloaded: Vec<String> = called
        .by_test
        .iter()
        .filter(|(_, apis)| apis.len() > PER_TEST_API_CEILING)
        .map(|(test, apis)| {
            let mut names: Vec<&str> = apis.iter().map(String::as_str).collect();
            names.sort_unstable();
            format!("  {test}: {} APIs — {}", apis.len(), names.join(", "))
        })
        .collect();
    assert!(
        overloaded.is_empty(),
        "these single tests each call more than {PER_TEST_API_CEILING} distinct \
         emulated APIs, which is the shape of one test walking the registered set \
         rather than of a test somebody wrote about an API. Counting one as a \
         check makes every API it touches stop being 'called by nothing' without \
         anybody deciding that. Split it, argue it out in NOT_A_CHECK (and update \
         `the_binaries_argued_out_of_the_count_are_exactly_these_three` in the same \
         change), or raise this ceiling with the reason:\n{}",
        overloaded.join("\n")
    );
    assert!(
        called.unattributed.is_empty(),
        "{} recorded calls could not be attributed to a test. The ceiling above \
         is per test, so a call that belongs to no test is a call outside its \
         reach -- and a sweep that ran its calls on a thread of its own would \
         arrive exactly this way:\n{}",
        called.unattributed.len(),
        called.unattributed.join("\n")
    );

    // The two ceilings are host-gated: roughly half the calls come from
    // `winapi_host_oracle.rs`, whose comparisons `#[cfg]` removes on a
    // non-Windows host. `cfg!` rather than `#[cfg]` on purpose — see the module
    // header.
    let host_can_measure = cfg!(all(windows, target_arch = "x86_64"));
    if !host_can_measure {
        if strict {
            panic!(
                "{REQUIRE_API_CENSUS} is set but this is not a Windows x86-64 host, \
                 so roughly half of this crate's API calls come from comparisons \
                 that `#[cfg]` removed and the two ceilings below would be \
                 measuring the host rather than the tree"
            );
        }
        report(
            "  the two ceilings are NOT CHECKED on this host: winapi_host_oracle's \
             comparisons are removed by #[cfg] off Windows x86-64. \
             RDEX_REQUIRE_API_CENSUS=1 makes that a failure.\n",
        );
        return;
    }

    assert!(
        never_called.len() <= NEVER_CALLED_CEILING,
        "{} of the {} registered Windows APIs are called by no test binary in \
         this crate, above the ceiling of {NEVER_CALLED_CEILING}. Each one is a \
         name on the list `remu64-coverage --imports --have` is driven from with \
         nothing whatsoever behind it. Write the test, or raise this number with \
         the argument for why it may grow:\n{}",
        never_called.len(),
        population.len(),
        never_called
            .iter()
            .map(|s| format!("  {s}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert!(
        unnamed_total <= UNNAMED_CEILING,
        "{unnamed_total} of the {} registered Windows APIs have no test binary \
         that both names and calls them, above the ceiling of {UNNAMED_CEILING}.",
        population.len()
    );

    // The record, last: the README's shims row quotes the population, the
    // called-but-unnamed count, the called-by-nothing count, and prints the
    // fraction called by a test that names it as its bar. Below every
    // ceiling, so a ceiling that moved is reported as itself, and past the
    // host return above, so the numbers are a Windows x86-64 host's.
    record_figures(&[
        ("api_population", whole(population.len())),
        ("api_called_unnamed", whole(called_unnamed.len())),
        ("api_never_called", whole(never_called.len())),
        ("api_called_pct", percent(checked, population.len())),
    ]);
}

/// Which part a start of this binary plays in
/// [`a_child_that_outlives_its_deadline_is_killed_and_named`].
const DEADLINE_ROLE_ENV: &str = "RDEX_API_CENSUS_DEADLINE_ROLE";

/// Where that test's sleeper and grandchild hold their lock files: a path
/// prefix, `-sleeper.lock` and `-grandchild.lock` appended.
const DEADLINE_LOCKS_ENV: &str = "RDEX_API_CENSUS_DEADLINE_LOCKS";

/// The stall window the sleeper is given: it is killed once it has made no
/// progress (no CPU in its job, no output) for this long, through
/// [`child_run::run_until_stalled`], the path the census itself takes (task
/// GATEFLAKE-A fix round 1, I2). **A hang detector, not a race**
/// (task GATEFLAKE-A).
///
/// It was 3 s. The sleeper has to be *ready* before it passes: started,
/// its grandchild started and holding its lock, its line printed. Only then
/// does a kill at the deadline test anything. How long that takes is how
/// long the host takes to schedule two process starts, which a loaded host
/// decides and this test cannot. At 3 s the test asserted that the host was
/// quick, not that the runner was right. 60 s is several hundred times the
/// quiet start (about 0.1 s here), so a sleeper not ready by then is a hang
/// and not a busy host. If it is not ready, the test says that, rather than
/// failing on a missing line as if the runner had lost it. The cost is 60 s
/// of one test thread, run beside the census, which takes minutes anyway.
const DEADLINE: std::time::Duration = std::time::Duration::from_secs(60);

/// How long the sleeper and its grandchild would live if nothing killed
/// them: long past [`DEADLINE`] and [`GONE_CEILING`], so that a runner that
/// waited instead of killing, or a grandchild the kill missed, is still
/// there when the test looks.
const OUTLIVES: std::time::Duration = std::time::Duration::from_secs(600);

/// How long the test waits for the killed processes to let go of their lock
/// files. Termination is asynchronous. The wait ends as soon as both are
/// gone, so this bound decides only how long a *survivor* is waited for, and
/// a survivor lives [`OUTLIVES`], ten times longer: raising it cannot turn a
/// surviving process green, and a busy host's slow teardown cannot turn a
/// dead one red.
const GONE_CEILING: std::time::Duration = std::time::Duration::from_secs(60);

/// This role's lock file, created and held with no sharing for as long as
/// the process lives, so another process can open it only once this one is
/// gone.
///
/// This replaces "is the pid still running". A pid is reused as soon as the
/// process is gone and its last handle closed, and a busy host starts
/// processes all the time: a new process on the grandchild's old pid made
/// "is it running" true about a process that had nothing to do with the test
/// (task GATEFLAKE-A). A file held open belongs to the one process that
/// opened it.
#[cfg(windows)]
fn hold_deadline_lock(role: &str) -> Option<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt as _;
    let prefix = std::env::var_os(DEADLINE_LOCKS_ENV)?;
    let path = PathBuf::from(format!("{}-{role}.lock", prefix.to_string_lossy()));
    Some(
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .share_mode(0)
            .open(&path)
            .unwrap_or_else(|e| panic!("the {role} could not create {}: {e}", path.display())),
    )
}

/// Whether nothing holds `path` open any more. `false` while the process
/// that created it without sharing is alive.
#[cfg(windows)]
fn lock_released(path: &Path) -> bool {
    std::fs::OpenOptions::new().read(true).open(path).is_ok()
}

/// **A re-run child that does not finish is killed and named, and so is
/// everything it started** (wave 6 task G1).
///
/// The census's runner, [`child_run::run`], on a child built to overrun: this
/// binary again, as a "sleeper" that starts a grandchild (this binary once
/// more, sleeping too), waits until the grandchild holds its lock, prints both
/// pids and a line to be quoted, and sleeps for [`OUTLIVES`]. After
/// [`DEADLINE`] with no progress (no CPU in its job, no output), the runner
/// the census uses must kill it and come back with a failure that names the
/// child, says it made no progress and quotes its last line. Both the child and the
/// grandchild must then be gone, which is read from their lock files rather
/// than from their pids.
#[test]
fn a_child_that_outlives_its_deadline_is_killed_and_named() {
    const NAME: &str = "a_child_that_outlives_its_deadline_is_killed_and_named";
    let this = std::env::current_exe().expect("this test binary");
    let as_role = |role: &str| {
        let mut command = Command::new(&this);
        command
            .args([NAME, "--exact", "--nocapture", "--test-threads=1"])
            .env(DEADLINE_ROLE_ENV, role);
        command
    };
    match std::env::var(DEADLINE_ROLE_ENV).as_deref() {
        Ok("grandchild") => {
            #[cfg(windows)]
            let _held = hold_deadline_lock("grandchild");
            std::thread::sleep(OUTLIVES);
            return;
        }
        Ok("sleeper") => {
            #[cfg(windows)]
            let _held = hold_deadline_lock("sleeper");
            let mut grandchild = as_role("grandchild")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("the grandchild starts");
            // Ready means the grandchild holds its lock: from then on, "the
            // lock is released" can only mean "the grandchild is gone". No
            // bound here: the runner's deadline is the bound, and the test
            // below says so if it passed first.
            #[cfg(windows)]
            if let Some(prefix) = std::env::var_os(DEADLINE_LOCKS_ENV) {
                let lock = PathBuf::from(format!("{}-grandchild.lock", prefix.to_string_lossy()));
                while !lock.exists() {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            }
            println!(
                "SLEEPER: pid {} started grandchild {}; now sleeping past the deadline",
                process::id(),
                grandchild.id()
            );
            let _ = std::io::stdout().flush();
            std::thread::sleep(OUTLIVES);
            // Never reached under the test: the runner kills both first.
            let _ = grandchild.kill();
            let _ = grandchild.wait();
            return;
        }
        _ => {}
    }

    let locks = std::env::temp_dir().join(format!("rdex-api-census-deadline-{}", process::id()));
    let lock_of = |role: &str| PathBuf::from(format!("{}-{role}.lock", locks.display()));
    for role in ["sleeper", "grandchild"] {
        let _ = std::fs::remove_file(lock_of(role));
    }
    let mut sleeper = as_role("sleeper");
    sleeper.env(DEADLINE_LOCKS_ENV, &locks);
    let started = std::time::Instant::now();
    let outcome = child_run::run_until_stalled(
        sleeper,
        "the sleeper",
        DEADLINE,
        OUTLIVES,
        std::time::Duration::from_secs(10),
    );
    let returned_after = started.elapsed();
    let (elapsed, last_lines, report) = match outcome {
        child_run::Outcome::TimedOut {
            name,
            elapsed,
            last_lines,
            report,
            job_refused,
            ..
        } => {
            assert_eq!(name, "the sleeper");
            assert_eq!(
                job_refused, None,
                "the sleeper was not put in a kill-on-close job, so this test cannot show that nothing it started survives"
            );
            (elapsed, last_lines, report)
        }
        other => panic!(
            "a child sleeping {} s against a {} s deadline came back as {other:?}",
            OUTLIVES.as_secs(),
            DEADLINE.as_secs()
        ),
    };
    assert!(
        returned_after < OUTLIVES,
        "the runner came back after {returned_after:?}: it waited for the child instead of killing it"
    );
    assert!(
        elapsed >= DEADLINE,
        "killed after {elapsed:?}, before its deadline"
    );
    assert!(
        report.starts_with("the sleeper (pid ")
            && report.contains(&format!(
                "made no progress for {} s (no CPU time in its job and no line of output",
                DEADLINE.as_secs()
            )),
        "the failure must name the child and its deadline: {report}"
    );
    // The precondition, apart from the runner: a sleeper that never got as
    // far as its line was not ready, and nothing below would test anything.
    // Which of the two it is, the lock file says.
    #[cfg(windows)]
    assert!(
        lock_of("sleeper").exists(),
        "the sleeper never created its lock file within {} s of being started: the host did not run it, so this test checked nothing (a hang, at this deadline, not a busy host). The runner's report: {report}",
        DEADLINE.as_secs()
    );
    let sleeper_line = last_lines
        .iter()
        .find_map(|line| {
            line.split_once("SLEEPER: ")
                .map(|(_, rest)| rest.trim_end().to_string())
        })
        .unwrap_or_else(|| {
            panic!(
                "the failure must quote the child's last lines; it quoted {last_lines:?} (a sleeper that had not printed its line within {} s would be a hang, not a busy host)",
                DEADLINE.as_secs()
            )
        });
    assert!(report.contains(&sleeper_line), "{report}");
    #[cfg(windows)]
    {
        let gone = std::time::Instant::now();
        while !(lock_released(&lock_of("sleeper")) && lock_released(&lock_of("grandchild")))
            && gone.elapsed() < GONE_CEILING
        {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(
            lock_released(&lock_of("sleeper")),
            "the timed-out child still holds its lock file {} s after the kill: it is still running",
            GONE_CEILING.as_secs()
        );
        assert!(
            lock_released(&lock_of("grandchild")),
            "the timed-out child's own child still holds its lock file {} s after the kill: it outlived it, and the job did not take it",
            GONE_CEILING.as_secs()
        );
        for role in ["sleeper", "grandchild"] {
            let _ = std::fs::remove_file(lock_of(role));
        }
    }
    self::report(&format!("api_census deadline test: {report}\n"));
}

/// Which part a start of this binary plays in the two progress tests below.
const PROGRESS_ROLE_ENV: &str = "RDEX_API_CENSUS_PROGRESS_ROLE";

/// The stall window the two progress tests give their child. Short, so the
/// tests are quick; what they show does not depend on its size, because the
/// staller has no CPU and no output at all, and the two slow children have
/// progress every second or so for [`SLOW_FOR`], two and a half windows.
const PROGRESS_STALL: std::time::Duration = std::time::Duration::from_secs(10);

/// How long each slow child runs: longer than [`PROGRESS_STALL`], so the
/// wall-clock judgement the census used to make would have killed it.
const SLOW_FOR: std::time::Duration = std::time::Duration::from_secs(25);

/// This binary again, as `role`, on its own test `name`.
fn progress_child(name: &str, role: &str) -> Command {
    let mut command = Command::new(std::env::current_exe().expect("this test binary"));
    command
        .args([name, "--exact", "--nocapture", "--test-threads=1"])
        .env(PROGRESS_ROLE_ENV, role);
    command
}

/// [`progress_child`] as `role`, run under [`PROGRESS_STALL`] by the
/// census's runner and named `label`, with one retry for a child that
/// **never began** (task SEH-FLAKE fix 2).
///
/// A child killed before it printed a single line never reached the code
/// these tests are about: libtest prints `running 1 test` before any test
/// runs. Under a loaded gate (pub-0421 publish, parallel fuzz and compiles) a
/// talker was killed at 41 s with no line and 0.0 s of CPU, its job's CPU
/// growing by a few milliseconds at a time while it started, and the test
/// called it a slow child "not left to finish". That collapsed two states:
/// a child killed while it progressed refutes the claim; one the host never
/// started does not test it. So such a child is started once more, and if
/// the second never begins either, the failure names that state. A kill
/// after any line, the verdict missing, is returned as it was, for the
/// caller to judge.
fn run_progress_role(name: &str, role: &str, label: &str) -> child_run::Outcome {
    let run = || {
        child_run::run_until_stalled(
            progress_child(name, role),
            label,
            PROGRESS_STALL,
            OUTLIVES,
            std::time::Duration::from_secs(60),
        )
    };
    let first = run();
    let child_run::Outcome::TimedOut {
        lines_seen: 0,
        elapsed: first_elapsed,
        report: first_report,
        ..
    } = &first
    else {
        return first;
    };
    self::report(&format!(
        "api_census progress test ({role}): the child never began (no line in {first_elapsed:?}), so it is started once more: {first_report}\n"
    ));
    match run() {
        child_run::Outcome::TimedOut {
            lines_seen: 0,
            elapsed,
            report: again,
            ..
        } => panic!(
            "the host did not start the {role} child within {first_elapsed:?}, nor a fresh one within {elapsed:?}: neither printed a line, not even libtest's `running 1 test`, before {PROGRESS_STALL:?} without progress ended it, so the claim is untested (not refuted). First: {first_report} Then: {again}"
        ),
        other => other,
    }
}

/// **A child that makes no progress is killed and named** (task GATEFLAKE-A
/// fix round 1, I2): it prints one line and then sleeps, so its job's CPU
/// time and its output both stop. The runner must kill it one stall window
/// after that, long before it would end, and say it made no progress.
#[test]
fn a_child_that_makes_no_progress_is_killed_and_named() {
    const NAME: &str = "a_child_that_makes_no_progress_is_killed_and_named";
    if std::env::var(PROGRESS_ROLE_ENV).as_deref() == Ok("staller") {
        println!("STALLER: ready, and now silent");
        let _ = std::io::stdout().flush();
        std::thread::sleep(OUTLIVES);
        return;
    }
    let outcome = run_progress_role(NAME, "staller", "the staller");
    let (elapsed, report) = match outcome {
        child_run::Outcome::TimedOut {
            elapsed, report, ..
        } => (elapsed, report),
        other => panic!("a child that stops making progress came back as {other:?}"),
    };
    assert!(
        report.starts_with("the staller (pid ")
            && report.contains(&format!(
                "made no progress for {} s (no CPU time in its job and no line of output",
                PROGRESS_STALL.as_secs()
            ))
            && report.contains("STALLER: ready, and now silent"),
        "the failure must name the child, say it made no progress, and quote its last line: {report}"
    );
    assert!(
        elapsed >= PROGRESS_STALL && elapsed < OUTLIVES,
        "the staller was killed after {elapsed:?}: not one stall window of silence, or not before it would have ended"
    );
    self::report(&format!("api_census progress test (staller): {report}\n"));
}

/// **A slow child that keeps making progress is not killed** (task
/// GATEFLAKE-A fix round 1, I2): two children each run [`SLOW_FOR`], two and
/// a half stall windows. One spins on the CPU and prints nothing; the other
/// uses no CPU to speak of and prints a line every second. Each shows one
/// half of progress, and each must run to its end. A child killed after its
/// end, while its process was exiting, still ran to its end: the exit is
/// not progress, and on a loaded host it can take longer than a window
/// (pub-0421), so that kill is accepted, and only one a whole window after
/// the end of the run.
#[test]
fn a_slow_child_that_keeps_making_progress_is_not_killed() {
    const NAME: &str = "a_slow_child_that_keeps_making_progress_is_not_killed";
    match std::env::var(PROGRESS_ROLE_ENV).as_deref() {
        Ok("spinner") => {
            let from = std::time::Instant::now();
            let mut x = 1u64;
            while from.elapsed() < SLOW_FOR {
                for _ in 0..100_000 {
                    x = std::hint::black_box(x.wrapping_mul(6364136223846793005).wrapping_add(1));
                }
            }
            return;
        }
        Ok("talker") => {
            let from = std::time::Instant::now();
            while from.elapsed() < SLOW_FOR {
                println!("TALKER: {} s", from.elapsed().as_secs());
                let _ = std::io::stdout().flush();
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            return;
        }
        _ => {}
    }
    for role in ["spinner", "talker"] {
        // A child that never began is started once more, and named if the
        // second never begins either (`run_progress_role`); what reaches
        // the match below printed at least one line.
        let outcome = run_progress_role(NAME, role, role);
        match outcome {
            child_run::Outcome::Finished(done) => {
                assert!(
                    done.status.success(),
                    "the {role} exited {}: {}{}",
                    done.status,
                    done.stdout,
                    done.stderr
                );
                assert!(
                    done.elapsed >= SLOW_FOR,
                    "the {role} ended after {:?}, before the {SLOW_FOR:?} it runs for, so this test showed nothing",
                    done.elapsed
                );
            }
            // Its work done and its harness's verdict printed, then silent
            // for a stall window without being reaped: killed while it was
            // exiting, which a loaded host can make slow (pub-0421: the
            // talker's "test result: ok" at 25.8 s, no exit by 35.8 s). The
            // claim stands, because the kill came one whole window after the
            // child's last progress at the end of its run, and a clock that
            // its progress did not reset would have fired one window after
            // the start, its run unfinished. What this does not accept is a
            // kill before the verdict line, or one sooner than SLOW_FOR plus
            // a window.
            child_run::Outcome::TimedOut {
                elapsed,
                last_lines,
                report,
                ..
            } if report.contains(&format!(
                "made no progress for {} s",
                PROGRESS_STALL.as_secs()
            )) && last_lines
                .iter()
                .any(|line| line.starts_with("test result: ok. 1 passed")) =>
            {
                assert!(
                    elapsed >= SLOW_FOR + PROGRESS_STALL,
                    "the {role} was killed after {elapsed:?}, sooner than its {SLOW_FOR:?} run plus one {PROGRESS_STALL:?} stall window: {report}"
                );
                self::report(&format!(
                    "api_census progress test ({role}): ran its {SLOW_FOR:?} to the end, then was slow to exit and was killed one stall window after its last line: {report}\n"
                ));
            }
            other => panic!(
                "the {role}, making progress for {SLOW_FOR:?} against a {PROGRESS_STALL:?} stall window, was not left to finish: {other:?}"
            ),
        }
    }
}

/// The two shapes by which a source reaches `MiniDumpWriteDump`: the export
/// lookup by C string, and a link-time declaration. Prose and messages name
/// the function freely; these are what a *call* needs.
const DUMP_WRITER_REACHES: [&str; 2] = [
    concat!("c\"", "MiniDumpWriteDump\""),
    concat!("fn ", "MiniDumpWriteDump("),
];

/// The directories whose sources are allowed to reach it: the shared fixture,
/// and the two i686 child programs, which are separate 32-bit binaries built
/// by `rustc` at test time and dump through their own `SysWOW64` `dbghelp`
/// because that is the 32-bit view the WOW64 and join oracles compare.
const DUMP_WRITER_HOMES: [&str; 3] = ["dump_fixture", "win32_fixture", "wow64_probe"];

/// Every `.rs` under `rdex/tests/`, recursively, as `(relative path, text)`.
fn every_test_source() -> Vec<(String, String)> {
    fn walk(dir: &Path, prefix: &str, out: &mut Vec<(String, String)>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            let rel = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if path.is_dir() {
                walk(&path, &rel, out);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                let text = std::fs::read_to_string(&path).unwrap_or_default();
                out.push((rel, text));
            }
        }
    }
    let mut out = Vec::new();
    walk(&tests_dir(), "", &mut out);
    out.sort();
    out
}

/// **Every dump an `rdex` test binary writes is written by `dump_fixture`.**
///
/// The fixture exists because four private copies of one FFI block whose one
/// real hazard is a packing mistake were four places to make it, and the last
/// private copy — `wow64_host_oracle.rs`'s, which dumped a child process —
/// joined in hardening wave 5. This is what keeps the count at one: a source
/// under `rdex/tests/` that reaches `MiniDumpWriteDump` by either shape in
/// [`DUMP_WRITER_REACHES`] is in one of [`DUMP_WRITER_HOMES`], or this names
/// it. The two i686 homes are checked to still reach it, so the exception is
/// a live one rather than a path nobody would notice going stale.
#[test]
fn only_the_dump_fixture_and_the_i686_children_reach_minidumpwritedump() {
    let sources = every_test_source();
    assert!(
        sources.len() > 30,
        "the walk found only {} sources under rdex/tests, so it is not walking the tree",
        sources.len()
    );
    let reaches = |text: &str| DUMP_WRITER_REACHES.iter().any(|shape| text.contains(shape));
    let mut strays = Vec::new();
    let mut homes_reaching: BTreeSet<&str> = BTreeSet::new();
    for (rel, text) in &sources {
        if !reaches(text) {
            continue;
        }
        match DUMP_WRITER_HOMES
            .iter()
            .find(|home| rel.starts_with(&format!("{home}/")))
        {
            Some(home) => {
                homes_reaching.insert(home);
            }
            None => strays.push(rel.clone()),
        }
    }
    assert!(
        strays.is_empty(),
        "these sources reach MiniDumpWriteDump on their own rather than through dump_fixture (write_dump, write_dump_with_exception, write_dump_of): {strays:?}. A private writer is a second copy of a packed FFI block; use the fixture's, or extend it."
    );
    assert_eq!(
        homes_reaching.len(),
        DUMP_WRITER_HOMES.len(),
        "only {homes_reaching:?} of {DUMP_WRITER_HOMES:?} still reach MiniDumpWriteDump; an exception nothing uses is a path a stray could hide under"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_zero_without_a_summary_keeps_evidence_but_does_not_count() {
        let stem = format!("no_summary_control_{}", process::id());
        let status = process::ExitStatus::default();
        let out = "running 2 tests\ntest first ... ok\n";
        let err = "stopped before second result\n";
        let refusal = finished_sibling(&stem, status, out, err).unwrap_err();
        let path = refusal
            .lines()
            .find_map(|line| line.trim().strip_prefix("full output: "))
            .expect("incomplete child's output path");
        let saved = std::fs::read_to_string(path).unwrap();
        std::fs::remove_file(path).unwrap();
        assert!(
            refusal.starts_with(&format!("{stem} ({status})")),
            "{refusal}"
        );
        assert!(saved.contains(out) && saved.contains(err), "{saved}");
        assert_eq!(
            finished_sibling(
                &stem,
                status,
                "test result: ok. 2 passed; 0 failed; 0 ignored",
                ""
            )
            .unwrap(),
            (2, None)
        );
    }

    #[test]
    fn sibling_roster_stops_before_dispatch_unless_complete() {
        let found = BTreeMap::from([("ready".into(), PathBuf::from("ready.exe"))]);
        for (missing, stale) in [(false, false), (false, true), (true, false), (true, true)] {
            let names = |present: bool, name: &str| {
                present
                    .then(|| name.to_owned())
                    .into_iter()
                    .collect::<Vec<_>>()
            };
            let mut calls = 0;
            let result = measure_if_current(
                &found,
                names(missing, "absent"),
                names(stale, "old"),
                |map| {
                    calls += 1;
                    assert_eq!(map, &found);
                    17
                },
            );
            assert_eq!(calls, usize::from(!missing && !stale));
            match result {
                Ok(value) => assert_eq!(value, 17),
                Err(e) => {
                    assert!(missing || stale);
                    assert_eq!(e.missing, names(missing, "absent"));
                    assert_eq!(e.stale, names(stale, "old"));
                }
            }
        }
    }

    /// A row the child reported it could not write is read back with its
    /// reason, keyed as `census_rows` keys a written one.
    #[test]
    fn a_row_the_child_could_not_write_is_read_from_its_stderr() {
        let marker = rdex::api_census::API_LOST_MARKER;
        let stderr = format!(
            "noise\n{marker} HEAPALLOC\twinapi_test\tan_allocation\tD:\\x could not be written: Access is denied. (os error 5)\n"
        );
        let lost = census_lost_rows(&stderr);
        assert_eq!(lost.len(), 1, "{lost:?}");
        let why = lost
            .get(&("HEAPALLOC".to_string(), "an_allocation".to_string()))
            .expect("the row, keyed as census_rows keys it");
        assert!(why.contains("Access is denied"), "{why}");
    }

    /// The properties that make this a count of `(API, test)` pairs rather than
    /// of anything else: a pair recorded twice is one, and the same API from two
    /// tests is two.
    #[test]
    fn a_pair_recorded_twice_is_counted_once() {
        let text = "\
api-census: HEAPALLOC\twinapi_test\tan_allocation_round_trips
api-census: HEAPALLOC\twinapi_test\tan_allocation_round_trips
api-census: HEAPALLOC\twinapi_test\ta_second_test
api-census: HEAPFREE\twinapi_test\tan_allocation_round_trips
";
        let rows = census_rows(text);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows.iter().filter(|(api, _)| api == "HEAPALLOC").count(), 2);
    }

    #[test]
    fn text_the_recorder_did_not_write_is_not_a_row() {
        let text = "\
running 3 tests
HEAPALLOC\twinapi_test\tsome_test
api-census: HEAPFREE\twinapi_test\tsome_test
api-census: NOTENOUGHFIELDS\twinapi_test
test result: ok. 3 passed
";
        let rows = census_rows(text);
        assert_eq!(rows.len(), 1);
        assert!(rows.contains(&("HEAPFREE".to_string(), "some_test".to_string())));
    }

    /// A name is named only as a whole token: the guard that stops
    /// `HeapAlloc` being credited to a file that only mentions `HeapAllocFoo`.
    #[test]
    fn a_name_is_matched_as_a_whole_token() {
        assert!(names_token("CALL \"HEAPALLOC\" HERE", "HEAPALLOC"));
        assert!(names_token("HEAPALLOC", "HEAPALLOC"));
        assert!(!names_token("HEAPALLOCFOO", "HEAPALLOC"));
        assert!(!names_token("MY_HEAPALLOC", "HEAPALLOC"));
    }

    /// A strict variable is "read" only where `env::var` reads it; a doc
    /// comment naming a neighbour's variable is documentation.
    #[test]
    fn a_variable_is_read_only_where_env_var_reads_it() {
        let text = "\
//! See RDEX_REQUIRE_WINAPI_ORACLE for the neighbouring gate.
fn gate() -> bool {
    std::env::var(\"RDEX_REQUIRE_PE_LOAD_ORACLE\").as_deref() == Ok(\"1\")
}
";
        let names = strict_names_read(text);
        assert_eq!(names.len(), 1);
        assert!(names.contains("RDEX_REQUIRE_PE_LOAD_ORACLE"));
    }

    /// The other shape of a read: the constant handed to the shared gate.
    /// The doc comment's mention of a neighbour is still prose, and a
    /// constant of another type, or one whose value is not a strict variable,
    /// is not a gate.
    #[test]
    fn a_variable_is_read_where_a_const_names_it_for_the_shared_gate() {
        let text = "\
//! See RDEX_REQUIRE_WINAPI_ORACLE for the neighbouring gate.
const REQUIRE_STRUCTURE_CENSUS: &str = \"RDEX_REQUIRE_STRUCTURE_CENSUS\";
const PREFIX: &str = \"rdex-structure-census-\";
const REQUIRE_COUNT: usize = 3;
fn gate() -> bool {
    !dump_fixture::skip_unless_windows_x64(REQUIRE_STRUCTURE_CENSUS)
}
";
        let names = strict_names_read(text);
        assert_eq!(
            names.into_iter().collect::<Vec<_>>(),
            vec!["RDEX_REQUIRE_STRUCTURE_CENSUS".to_string()]
        );
    }

    /// A file that reads one name both ways still reads one name; two
    /// constants naming two variables are two.
    #[test]
    fn both_shapes_in_one_file_are_unioned() {
        let same = "\
const REQUIRE_CENSUS: &str = \"RDEX_REQUIRE_STRUCTURE_CENSUS\";
fn a() { std::env::var(\"RDEX_REQUIRE_STRUCTURE_CENSUS\").is_ok() }
";
        assert_eq!(strict_names_read(same).len(), 1);
        let two = "\
const REQUIRE_CENSUS: &str = \"RDEX_REQUIRE_STRUCTURE_CENSUS\";
const REQUIRE_STREAMS: &str = \"RDEX_REQUIRE_MINIDUMP_STREAMS_ORACLE\";
";
        assert_eq!(strict_names_read(two).len(), 2);
    }

    /// The declaration counts by what it is, not how it is spelled: a gate
    /// written `pub const` counts like one written `const`.
    ///
    /// These fixtures spell *real* variables (as the two tests above do)
    /// because `xtask`'s `the_mutant_test_command_carries_every_oracle_strict_mode_variable`
    /// collects every `RDEX_REQUIRE_*` identifier under `rdex/tests/`, prose
    /// included, and requires each to be carried in `ORACLE_STRICT_ENV`: an
    /// invented name here would be a gate that test demands of the gate runner.
    #[test]
    fn a_pub_const_gate_counts_like_a_const_one() {
        let text = "pub const REQUIRE_X: &str = \"RDEX_REQUIRE_WIN64_ORACLE\";\n";
        assert_eq!(
            strict_names_read(text).into_iter().collect::<Vec<_>>(),
            vec!["RDEX_REQUIRE_WIN64_ORACLE".to_string()]
        );
    }

    /// … and one written `static`, with or without the lifetime the type
    /// would carry in older code.
    #[test]
    fn a_static_gate_counts_like_a_const_one() {
        let bare = "static REQUIRE_X: &str = \"RDEX_REQUIRE_WIN32_ABI_ORACLE\";\n";
        assert_eq!(
            strict_names_read(bare).into_iter().collect::<Vec<_>>(),
            vec!["RDEX_REQUIRE_WIN32_ABI_ORACLE".to_string()]
        );
        let lifetime = "static REQUIRE_X: &'static str = \"RDEX_REQUIRE_WOW64_ORACLE\";\n";
        assert_eq!(
            strict_names_read(lifetime).into_iter().collect::<Vec<_>>(),
            vec!["RDEX_REQUIRE_WOW64_ORACLE".to_string()]
        );
    }

    /// … and `pub static`, and a restricted `pub(crate) const`.
    #[test]
    fn a_pub_static_and_a_restricted_pub_const_gate_count_too() {
        let text = "\
pub static REQUIRE_A: &str = \"RDEX_REQUIRE_WIN32_JOIN_ORACLE\";
pub(crate) const REQUIRE_B: &str = \"RDEX_REQUIRE_PE_PROCESS_ORACLE\";
";
        let names = strict_names_read(text);
        assert_eq!(names.len(), 2, "{names:?}");
        assert!(names.contains("RDEX_REQUIRE_WIN32_JOIN_ORACLE"));
        assert!(names.contains("RDEX_REQUIRE_PE_PROCESS_ORACLE"));
    }

    /// What is still not a gate: a constant of another type, a `pub` that is
    /// part of a longer word, a string whose value is not a strict variable,
    /// and a `const fn`. Widening the spellings must not widen what a gate is.
    #[test]
    fn the_wider_spellings_do_not_admit_a_non_gate() {
        let text = "\
pub const REQUIRE_COUNT: usize = 3;
pubconst X: &str = \"RDEX_REQUIRE_WINAPI_ORACLE\";
pub static PREFIX: &str = \"rdex-structure-census-\";
const fn gate() -> &'static str { \"RDEX_REQUIRE_WINAPI_ORACLE\" }
static NAMES: &[&str] = &[\"RDEX_REQUIRE_WINAPI_ORACLE\"];
";
        assert!(
            strict_names_read(text).is_empty(),
            "{:?}",
            strict_names_read(text)
        );
    }
}

/// Registry population for the x86 discovery facade, independent of the
/// Win32 invocation census. Every exported code must have exactly one row.
#[test]
fn x86_discovery_diagnostic_population() {
    use rdex::facts::*;
    let codes = [
        X86_DISCOVERY_SUMMARY,
        X86_SCOPE_TABLE_READ,
        X86_SCOPE_TABLE_REFUSED,
        X86_JUMP_TABLE_CEILING,
        X86_PROMOTION_DEMOTED,
        X86_PROMOTION_ROUNDS_CEILING,
        X86_DISCOVERY_NO_RELOCATIONS,
    ];
    let distinct: std::collections::BTreeSet<_> = codes.iter().copied().collect();
    assert_eq!(distinct.len(), codes.len());
    for code in codes {
        assert_eq!(
            rdex::diagnostics::REGISTRY
                .iter()
                .filter(|row| row.code == code)
                .count(),
            1,
            "{code}"
        );
    }
    println!(
        "x86 discovery diagnostics: {} registered codes",
        distinct.len()
    );
}
