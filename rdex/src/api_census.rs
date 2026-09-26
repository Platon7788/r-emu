//! Which emulated Windows APIs a test actually *calls* — recorded from the
//! run, at the one point every such call passes through.
//!
//! # Why this exists, and why it is here rather than in a test
//!
//! `remu64` can answer "what does nothing check?" because the engine has a
//! single choke point — every instruction is decoded exactly once, in
//! `ExecutionContext::step_inner` — so a recorder there turns a guess into a
//! measurement (see `remu64/src/insn_census.rs`, which this file is modelled
//! on line for line).
//!
//! `rdex` has no equivalent for its *functions*: it is a library of ordinary
//! Rust called directly by ten separate test binaries, with no shared entry
//! point and nothing that interprets anything. What it does have is one
//! surface where the same property holds exactly: the emulated Windows API
//! layer. Every guest call to a shim — from a `call` to a trampoline address,
//! which is how compiled guest code reaches an import — arrives at
//! [`WindowsEnvironment::service_trampoline`](crate::winapi::WindowsEnvironment)
//! and is dispatched by one private function, `invoke`. There is exactly one
//! of those and there is no other way in, so a recorder there answers, for the
//! 126-name shim set, the question `rdex` could not previously ask: **which of
//! the APIs this crate claims to implement does no test binary ever call?**
//!
//! The number that surface carries is not small. `implemented_names()` is what
//! `remu64-coverage --imports --have <list>` is driven from, and the fraction
//! of real entry points that never meet a missing API is quoted from it. A
//! name on that list that nothing calls is a claim with nothing behind it.
//!
//! # What it costs when it is off, and why it is not a cargo feature
//!
//! Off is the default and is one already-initialised [`OnceLock`] load per
//! *API call* — not per instruction, so it is cheaper here than the recorder
//! it copies. The environment is read once, not per call.
//!
//! A `#[cfg(feature)]` was the other candidate and it is the wrong instrument,
//! for the reason `remu64/src/insn_census.rs` gives: the ratchet works by
//! re-running the *sibling test binaries* that `cargo test` just built, and
//! those are built without any feature this crate could name. A feature-gated
//! recorder would make the ratchet skip, and a check whose whole population
//! falls into a skip class stays green while meaning nothing.
//!
//! # What a recorded row does and does not claim
//!
//! It claims that some test binary made a guest call to that API and the
//! dispatcher was about to run its handler. It does **not** claim the test
//! asserted anything about what came back — the call may be scaffolding, or
//! part of a fixture set up for some other question entirely. So the partition
//! `rdex/tests/api_census.rs` builds on top of this is deliberately
//! asymmetric, exactly as the instruction census's is: **a shim nothing calls
//! is checked by nothing, definitively; a shim something calls is only
//! *possibly* checked**, and the second half of that measurement — did the
//! calling binary's own source name the API — is what separates a test
//! somebody wrote about an API from a loop over the environment's own list.
//!
//! # Which *test* called it
//!
//! Each row carries the name of the test that made the call, and it costs
//! nothing to know: libtest runs every test on a thread it names after the
//! test, so `std::thread::current().name()` at the point of dispatch *is* the
//! test's name. The alternative was re-running each binary once per test with
//! `--exact`, which is several hundred extra processes for the same answer.
//!
//! It is not free of caveats — a call made from a thread the test spawned
//! itself is attributed to that thread, and one from a runner that does not
//! name its threads to [`UNATTRIBUTED`] — which is why the reader caps how much
//! of its population may arrive unattributed rather than assuming the
//! attribution is total. What it buys is the ratchet that a per-binary count
//! cannot express: **one test that calls twenty APIs is a sweep, and twenty
//! tests that call one each are twenty tests.**

use std::collections::HashSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

/// Set to the path of the census file by whatever is measuring; unset
/// everywhere else, which is every ordinary run of this crate.
///
/// Deliberately the same shape as `remu64::insn_census::INSN_CENSUS_ENV`:
/// presence is the switch, and the value is where to write.
pub const API_CENSUS_ENV: &str = "RDEX_API_CENSUS";

/// Prefix of every line this module writes. The file can collect lines from
/// more than one process, so a line is only read back as a row if it was
/// written as one.
pub const API_MARKER: &str = "api-census:";

/// Prefix of the line this module writes to the process's **stderr** when a
/// row could not be written to the census file: the row's API, the binary,
/// the test and the error, tab-separated (task GATEFLAKE-A).
///
/// The file is the only thing the census reads, so a row that cannot be
/// written has to be reported somewhere the census also reads, or a failed
/// open reads as an API nothing calls. `rdex/tests/api_census.rs` pipes each
/// child's stderr and fails naming every row reported here that the file
/// does not hold in the end. The line goes to the real stderr, past
/// libtest's capture, which only takes `print!` and `eprint!`.
pub const API_LOST_MARKER: &str = "api-census-lost:";

/// What a caller sees when the recorder could not attribute a call to a named
/// thread — a call made from a thread the test spawned itself, or from a runner
/// that does not name its threads.
///
/// It is a value rather than an omission because the reader must be able to
/// tell "this call belongs to no single test" from "this call belongs to a test
/// called nothing", and because a ratchet on calls-per-test has to be able to
/// see — and refuse — the rows that fell outside its reach. `rdex/tests/api_census.rs`
/// holds that count at zero.
pub const UNATTRIBUTED: &str = "<unattributed>";

/// Read once. `None` means "not measuring", which is the fast path.
static SINK: OnceLock<Option<PathBuf>> = OnceLock::new();

/// What this process has written, and where.
///
/// The dedupe is not an optimisation, it is what makes the recorder usable at
/// all: a guest loop that allocates a million times would otherwise append a
/// million identical lines. With it a process writes at most one line per
/// distinct API *per test*, bounded by the registered set times the suite.
static RECORDER: Mutex<Option<Recorder>> = Mutex::new(None);

/// The `(API, thread)` pairs this process has written, the API upper-cased,
/// and the census file, opened once and held for the life of the process.
#[derive(Default)]
struct Recorder {
    seen: HashSet<String>,
    file: Option<std::fs::File>,
}

impl Recorder {
    /// Append `line` for `key` to the file at `path`, unless `key` is already
    /// written. `Ok(true)` if it wrote now, `Ok(false)` if it had before.
    ///
    /// **A key is marked seen only after its line is written** (task
    /// GATEFLAKE-A). It was marked first, and a failed open or write was
    /// discarded, so one failure lost the row for good and nothing said so.
    /// Now a failure leaves the key unwritten, so the next call tries again,
    /// and the error goes back to the caller, which says so on stderr. The
    /// file is opened once rather than once per row, so a transient refusal
    /// of an open (a scanner holding a new file) has one chance to happen
    /// rather than one per row; a write that fails drops the handle, and the
    /// next row opens the file afresh.
    fn note(&mut self, key: &str, line: &str, path: &Path) -> std::io::Result<bool> {
        if self.seen.contains(key) {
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
        self.seen.insert(key.to_string());
        Ok(true)
    }
}

/// Note that this environment is about to dispatch a guest call to `name`.
///
/// Called from `WindowsEnvironment::invoke` **before** the handler lookup, so
/// it records what the guest asked for rather than what succeeded — the same
/// choice, and the same limitation, as `record` in the instruction census. A
/// call to an API this layer does not implement is therefore recorded too; it
/// simply matches no row in the population, which is `implemented_names()`.
///
/// The name is upper-cased because that is how `WindowsEnvironment` keys its
/// handler map: `HeapAlloc` and `HEAPALLOC` are one API to the dispatcher and
/// must be one row here.
pub(crate) fn record(name: &str) {
    let Some(path) = SINK.get_or_init(|| std::env::var_os(API_CENSUS_ENV).map(PathBuf::from))
    else {
        return;
    };
    // libtest runs each test on a thread it names after the test, so the name
    // of the current thread *is* the test's name — exactly, and for nothing.
    // The alternative was re-running each binary once per test with `--exact`,
    // which is a few hundred extra processes for the same answer.
    //
    // It is not guaranteed: a test that spawns its own thread is recorded
    // against that thread's name, or against `UNATTRIBUTED` if it has none.
    // That is why the reader caps how much of its population may arrive that
    // way rather than assuming the attribution is total.
    let test = std::thread::current()
        .name()
        .filter(|name| !name.is_empty() && *name != "main")
        .unwrap_or(UNATTRIBUTED)
        .to_string();
    // Tabs separate the fields of a row and newlines end one, and an API name
    // is not always this crate's to choose: `declare` takes it from a PE's
    // import table, which is a hostile file. A name carrying either would let
    // that file write a row of its own into the census. Replaced rather than
    // rejected, so such a call is still counted -- as a name that matches no
    // row in the population, which is the truth about it.
    let key: String = name
        .to_uppercase()
        .chars()
        .map(|c| {
            if c == '\t' || c == '\n' || c == '\r' {
                ' '
            } else {
                c
            }
        })
        .collect();
    let pair = format!("{key}\t{test}");
    let mut recorder = RECORDER.lock().unwrap_or_else(|e| e.into_inner());
    let recorder = recorder.get_or_insert_with(Recorder::default);
    if recorder.seen.contains(&pair) {
        return;
    }
    let exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_stem().map(|s| s.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "<unknown>".to_string());
    // The lock above is held across the write, so two threads of this process
    // cannot interleave halves of a line; two *processes* can only interleave
    // whole appends, which is why each line is written with one `write_all`.
    let line = format!("{API_MARKER} {key}\t{exe}\t{test}\n");
    if let Err(error) = recorder.note(&pair, &line, path) {
        // Nothing else is left to report it with: if stderr fails too, the
        // census reads the missing row as an API nothing calls, as before.
        let _ = std::io::stderr().lock().write_all(
            format!(
                "{API_LOST_MARKER} {key}\t{exe}\t{test}\t{} could not be written: {error}\n",
                path.display()
            )
            .as_bytes(),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::Recorder;

    /// A failed write leaves the row unwritten and unseen, so the next call
    /// writes it; only a written row is seen.
    #[test]
    fn a_row_is_seen_only_once_it_is_written() {
        let dir = std::env::temp_dir().join(format!("rdex-api-census-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a scratch directory");
        let good = dir.join("census.txt");
        let mut recorder = Recorder::default();

        // A directory cannot be opened for append: the write fails.
        assert!(recorder.note("A\tt", "row a\n", &dir).is_err());
        assert!(
            !recorder.seen.contains("A\tt"),
            "a row that was not written is not seen, or it is never tried again"
        );

        assert!(matches!(recorder.note("A\tt", "row a\n", &good), Ok(true)));
        assert!(matches!(recorder.note("A\tt", "row a\n", &good), Ok(false)));
        assert!(matches!(recorder.note("B\tt", "row b\n", &good), Ok(true)));
        drop(recorder);
        assert_eq!(
            std::fs::read_to_string(&good).expect("the census file"),
            "row a\nrow b\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
