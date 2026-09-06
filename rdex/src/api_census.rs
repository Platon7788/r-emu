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
use std::path::PathBuf;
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

/// The `(API, thread)` pairs this process has already written, the API
/// upper-cased.
///
/// The dedupe is not an optimisation, it is what makes the recorder usable at
/// all: a guest loop that allocates a million times would otherwise append a
/// million identical lines. With it a process writes at most one line per
/// distinct API *per test*, bounded by the registered set times the suite.
static SEEN: Mutex<Option<HashSet<String>>> = Mutex::new(None);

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
    let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    let seen = seen.get_or_insert_with(HashSet::new);
    if !seen.insert(format!("{key}\t{test}")) {
        return;
    }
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
        let _ = file.write_all(format!("{API_MARKER} {key}\t{exe}\t{test}\n").as_bytes());
    }
}
