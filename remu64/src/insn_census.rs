//! Which encodings a *hand-written* test actually executes — recorded from the
//! run, at the one point every instruction in this engine passes through.
//!
//! # Why this is in the engine rather than in a test
//!
//! `tests/differential/census.rs` answers "which encodings does the oracle
//! run" by decoding the bytes each case hands the harness, and it can do that
//! from inside the test binary because every oracle case passes through one
//! function in that binary. The complementary question — **which encodings does
//! anything else in this workspace run** — cannot be answered that way, because
//! `remu64/tests/` is a hundred separate binaries with no shared entry point.
//! What they *do* share is this engine: every one of them writes bytes into
//! emulator memory and calls `emu_start`, and every instruction so executed is
//! decoded exactly once, in `ExecutionContext::step_inner`. That is the only
//! choke point there is, so the recorder is here.
//!
//! It exists to make one number derivable rather than guessed:
//! `census.rs`'s `the_population_nothing_checks` partitions the rows the
//! differential oracle does **not** reach — the named exemptions, the rows
//! covered only as scaffolding, the `CODE32` residue — into the ones some
//! hand-written test at least *executes* and the ones nothing in the workspace
//! runs at all. Before this, that second set was a guess; P1.15 asks for a
//! number with a ceiling on it, and a number about executions has to be taken
//! from executions.
//!
//! # What it costs when it is off, and why it is not a cargo feature
//!
//! Off is the default and is one already-initialised [`OnceLock`] load per
//! instruction — a relaxed atomic beside a decode. The environment is read
//! once, not per instruction.
//!
//! A `#[cfg(feature)]` was the other candidate and it is the wrong instrument
//! here, for a reason this project has been bitten by: the ratchet has to run
//! under the plain `cargo test` everybody runs, and it works by re-running the
//! *sibling test binaries* that `cargo test` just built. Those are built
//! without any feature this crate could name, so a feature-gated recorder would
//! make the ratchet skip — and a check whose whole population falls into a skip
//! class stays green while meaning nothing, which is the failure mode
//! `docs/plans/production.md` records under "two per new mechanism".
//!
//! # What a recorded row does and does not claim
//!
//! It claims that some test binary decoded that encoding and was about to
//! dispatch it. It does **not** claim the test asserted anything about it — the
//! encoding may be scaffolding there exactly as it may be scaffolding in an
//! oracle case. So the partition it supports is deliberately asymmetric: a row
//! nothing executes is checked by nothing, *definitively*; a row something
//! executes is only *possibly* checked. The number this file exists to produce
//! is the first kind, and `census.rs` says so where it prints it.

use std::collections::HashSet;
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

/// Set to the path of the census file by whatever is measuring; unset
/// everywhere else, which is every ordinary run of this crate.
///
/// Deliberately the same shape as `tests/differential/census.rs`'s
/// `REMU64_MODE32_CENSUS`: presence is the switch, and the value is where to
/// write.
pub const INSN_CENSUS_ENV: &str = "REMU64_INSN_CENSUS";

/// Prefix of every line this module writes. The file collects lines from many
/// processes at once, so a line is only read back as a row if it was written as
/// one.
pub const INSN_MARKER: &str = "insn-census:";

/// Read once. `None` means "not measuring", which is the fast path.
static SINK: OnceLock<Option<PathBuf>> = OnceLock::new();

/// The `(bitness, code)` pairs this process has already written.
///
/// The dedupe is not an optimisation, it is what makes the recorder usable at
/// all: a test that runs a loop a million times would otherwise append a
/// million identical lines. With it a process writes at most one line per
/// distinct encoding it executes, bounded by the `Code` space.
static SEEN: Mutex<Option<HashSet<u32>>> = Mutex::new(None);

/// Note that this engine is about to dispatch `code` at `bitness`.
///
/// Called from `ExecutionContext::step_inner` immediately after the decode and
/// before the code hook, so it records what was decoded rather than what
/// completed — the same choice, and the same limitation, as `record_codes` in
/// the differential census.
pub(crate) fn record(code: iced_x86::Code, bitness: u32) {
    let Some(path) = SINK.get_or_init(|| std::env::var_os(INSN_CENSUS_ENV).map(PathBuf::from))
    else {
        return;
    };
    let key = (bitness << 16) | code as u32;
    let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    let seen = seen.get_or_insert_with(HashSet::new);
    if !seen.insert(key) {
        return;
    }
    let tag = match bitness {
        16 => "CODE16",
        32 => "CODE32",
        _ => "CODE64",
    };
    let exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_stem().map(|s| s.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "<unknown>".to_string());
    // The lock above is held across the write, so two threads of this process
    // cannot interleave halves of a line; two *processes* can only interleave
    // whole appends, which is why each line is written with one `write_all`.
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = file.write_all(format!("{INSN_MARKER} {tag} {code:?}\t{exe}\n").as_bytes());
    }
}
