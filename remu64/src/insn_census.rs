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
use std::path::{Path, PathBuf};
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

/// Prefix of the line this module writes to the process's **stderr** when a
/// row could not be written to the census file, followed by the row, the
/// binary and the error (task GATEFLAKE-A).
///
/// A row that cannot be written is lost to the file, and the file is the
/// only thing the census reads. So the loss has to be said somewhere the
/// census also reads, or a failed open looks like an encoding nobody
/// executes. The census pipes each child's stderr and fails naming every
/// row reported here that the file does not hold in the end. The line goes
/// to the real stderr, past libtest's capture, which only takes `print!`
/// and `eprint!`.
pub const INSN_LOST_MARKER: &str = "insn-census-lost:";

/// Read once. `None` means "not measuring", which is the fast path.
static SINK: OnceLock<Option<PathBuf>> = OnceLock::new();

/// What this process has written, and where.
///
/// The dedupe is not an optimisation, it is what makes the recorder usable at
/// all: a test that runs a loop a million times would otherwise append a
/// million identical lines. With it a process writes at most one line per
/// distinct encoding it executes, bounded by the `Code` space.
static RECORDER: Mutex<Option<Recorder>> = Mutex::new(None);

/// The `(bitness, code)` pairs this process has written, and the census file,
/// opened once and held for the life of the process.
#[derive(Default)]
struct Recorder {
    seen: HashSet<u32>,
    file: Option<std::fs::File>,
}

impl Recorder {
    /// Append `line` for `key` to the file at `path`, unless `key` is already
    /// written. `Ok(true)` if it wrote now, `Ok(false)` if it had before.
    ///
    /// **A key is marked seen only after its line is written** (task
    /// GATEFLAKE-A). It was marked first, and a failed open or write was
    /// discarded, so one failure lost the row for good: the key was never
    /// tried again, and nothing said so. Now a failure leaves the key
    /// unwritten, so the next execution of that encoding tries again, and the
    /// error goes back to the caller, which says so on stderr.
    ///
    /// The file is opened once, not once per row. An open per row made every
    /// row another chance for a transient refusal on Windows, such as a
    /// scanner holding a new file. A write that fails drops the handle, so
    /// the next row opens the file afresh.
    fn note(&mut self, key: u32, line: &str, path: &Path) -> std::io::Result<bool> {
        if self.seen.contains(&key) {
            return Ok(false);
        }
        let mut file = match self.file.take() {
            Some(file) => file,
            None => std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)?,
        };
        file.write_all(line.as_bytes())?;
        self.file = Some(file);
        self.seen.insert(key);
        Ok(true)
    }
}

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
    let mut recorder = RECORDER.lock().unwrap_or_else(|e| e.into_inner());
    let recorder = recorder.get_or_insert_with(Recorder::default);
    if recorder.seen.contains(&key) {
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
    let line = format!("{INSN_MARKER} {tag} {code:?}\t{exe}\n");
    if let Err(error) = recorder.note(key, &line, path) {
        // Nothing else is left to report it with: if stderr fails too, the
        // census reads the missing row as a smaller population, as before.
        let _ = std::io::stderr().lock().write_all(
            format!(
                "{INSN_LOST_MARKER} {tag} {code:?}\t{exe}\t{} could not be written: {error}\n",
                path.display()
            )
            .as_bytes(),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::Recorder;

    /// A failed write leaves the row unwritten and unseen, so the next
    /// execution of the encoding writes it; only a written row is seen.
    #[test]
    fn a_row_is_seen_only_once_it_is_written() {
        let dir =
            std::env::temp_dir().join(format!("remu64-insn-census-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a scratch directory");
        let good = dir.join("census.txt");
        let mut recorder = Recorder::default();

        // A directory cannot be opened for append: the write fails.
        assert!(recorder.note(7, "row seven\n", &dir).is_err());
        assert!(
            !recorder.seen.contains(&7),
            "a row that was not written is not seen, or it is never tried again"
        );

        assert!(matches!(recorder.note(7, "row seven\n", &good), Ok(true)));
        assert!(matches!(recorder.note(7, "row seven\n", &good), Ok(false)));
        assert!(matches!(recorder.note(8, "row eight\n", &good), Ok(true)));
        drop(recorder);
        assert_eq!(
            std::fs::read_to_string(&good).expect("the census file"),
            "row seven\nrow eight\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
