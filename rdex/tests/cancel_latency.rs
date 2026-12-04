//! Cancellation of every long rdex API — task R8, VectRE request R8
//! (`VectRE/docs/handoff/2026-09-23-remu64-requests.md` §R8): closing a tab
//! must stop the work in under 100 ms.
//!
//! # What is held, and where
//!
//! Every door that takes a [`rdex::cancel::CancelProbe`] is a [`Door`] below,
//! over the real inputs it was measured on, and each has two tests named
//! after it:
//!
//! * **`<door>_is_unchanged_and_never_partial`** (every build, the gate's
//!   debug one included). Asks are counted, not timed, so nothing here
//!   depends on the host's speed:
//!   - the door with options and no probe, and with a probe that never says
//!     `true`, answer exactly what the door without options answers (the
//!     same digest of the whole result, or the same refusal) — the
//!     checkpoints change nothing;
//!   - a probe that says `true` from its first ask, from the middle ask and
//!     from the last ask of a full run makes the door answer `Cancelled` —
//!     never an `Ok` built in part, never another refusal;
//!   - a token set *during* the last ask — the tab closed while the door was
//!     finishing — is not a cancel: the door answers its complete result
//!     (the checkpoint never asks again after its last piece of work).
//! * **`<door>_stops_within_100_ms`** (release only; in a debug build they
//!   are `ignore`d with the command that runs them): a full run with a probe
//!   that records when it is asked, whose largest gap between two asks —
//!   the start of the call to the first ask included — must be under
//!   [`BOUND`]; and cancels at [`POINTS`] instants spread over the run, each
//!   of which must return `Cancelled` under [`BOUND`] after the instant. The
//!   gap bounds the latency at *every* instant of the run, the cancels
//!   measure what a caller sees, the drop of what was built included. Each
//!   prints one `LATENCY` line — the distribution the HANDOFF row records.
//!
//! and `a_never_cancelling_probe_costs_under_one_percent` (release only).
//!
//! ```text
//! cargo xtask host-lock -- cargo test --release -p rdex --test cancel_latency -- --nocapture --test-threads 1
//! ```
//!
//! Through `cargo xtask host-lock` (task GATELOCK): the bound is 100 ms and
//! the host's other work is not this code's, so the run waits for every
//! gate's test run and every other `host-lock` measurement to finish first.
//!
//! # The inputs
//!
//! `mshtml.dll` from System32 (24 MB, 74k functions, MSVC C++ with RTTI,
//! CFG, delay imports) in every build, and in a release build the largest
//! Chromium image the host has — `RDEX_CANCEL_CHROMIUM` names one, else the
//! largest `msedge.dll` under Edge's or WebView's install directory or
//! `chrome.dll` under Chrome's (348 MB on the host this was measured on, the
//! Chromium build Edge 153 ships; the FuncPEval `chrome.dll` the R7 figures
//! used is 187 MB and is not on this host). The dump doors read a
//! full-memory dump of this process with `mshtml.dll` loaded and, in
//! release, the Chromium image mapped too (`DONT_RESOLVE_DLL_REFERENCES`:
//! mapped and listed, its `DllMain` not run), through `dump_fixture`.
//!
//! One door runs at `MAX_X86_WORK_SCALE` on a committed hostile seed instead
//! (task X86-DUMP-BOUNDS): the images above fit the default limits, so at any
//! scale they would measure the default's run. See [`SCALED_SEED`].
//!
//! `RDEX_REQUIRE_CANCEL_ORACLE=1` (which `cargo xtask gate` sets) turns a
//! host that cannot run these — not Windows on x86-64, no `mshtml.dll`, or in
//! a release build no Chromium image — into a failure naming what is
//! missing.

mod host_files;
#[cfg(feature = "emulate")]
mod pe_fixture;

#[allow(dead_code)]
mod dump_fixture;

/// The calibrated cycle clocks (moved here from this file, GATEFLAKE-A fix
/// round 1, M1).
mod thread_clock;

use std::fmt;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use rdex::cancel::{CancelProbe, ReadOptions, probe_from_flag};
use rdex::facts::{FunctionMap, ParsedImage, PeImage, ProcessTrait};
use rdex::function_map::FunctionMapOptions;
use rdex::limits::MAX_X86_WORK_SCALE;
use rdex::minidump_loader::MinidumpLoader;
use rdex::pe_exception::PeRuntimeFunction;
use rdex::pointer_tables::{PointerTableOptions, PointerTablesError};
use rdex::process_trait::ModuleInfo;
use rdex::rtti::{PeRttiError, RecoverOptions};

const STRICT: &str = "RDEX_REQUIRE_CANCEL_ORACLE";

/// VectRE's requirement: from the token turning `true` to the call
/// returning.
const BOUND: Duration = Duration::from_millis(100);

/// How many instants of a run a latency test cancels at.
const POINTS: u32 = 8;

fn strict() -> bool {
    std::env::var(STRICT).as_deref() == Ok("1")
}

/// A host that cannot run the doors: a failure under [`STRICT`], a printed
/// skip otherwise.
fn missing(what: &str) {
    assert!(
        !strict(),
        "{STRICT}=1 but {what}: the cancellation tests did not run, so they verified nothing"
    );
    eprintln!("skipping: {what}");
}

// ===========================================================================
// What a door answers
// ===========================================================================

/// A door's answer, reduced to what the tests compare.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// A result, by the digest of all of it — taken when first compared,
    /// so a latency measurement never counts the digest of a result.
    Done(Digest),
    /// A refusal other than a cancel, by its sentence.
    Refused(String),
    /// The typed cancel.
    Cancelled,
}

/// The digest of a result, taken when first asked for: the result is held
/// until then, and dropped after.
struct Digest {
    value: std::cell::OnceCell<u64>,
    pending: std::cell::RefCell<Option<Box<dyn FnOnce() -> u64>>>,
}

impl Digest {
    fn later<T: 'static>(value: T, digest: impl Fn(&T) -> u64 + 'static) -> Digest {
        Digest {
            value: std::cell::OnceCell::new(),
            pending: std::cell::RefCell::new(Some(Box::new(move || digest(&value)))),
        }
    }

    fn get(&self) -> u64 {
        *self.value.get_or_init(|| {
            let take = self.pending.borrow_mut().take();
            take.expect("a digest is taken once")()
        })
    }
}

impl PartialEq for Digest {
    fn eq(&self, other: &Self) -> bool {
        self.get() == other.get()
    }
}

impl Eq for Digest {}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#018x}", self.get())
    }
}

/// A 64-bit digest of `value`'s `Debug` form, streamed: the form of a map of
/// half a million functions is never held whole.
fn digest(value: &impl fmt::Debug) -> u64 {
    struct Writer(std::collections::hash_map::DefaultHasher);
    impl fmt::Write for Writer {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            s.hash(&mut self.0);
            Ok(())
        }
    }
    let mut writer = Writer(std::collections::hash_map::DefaultHasher::new());
    fmt::write(&mut writer, format_args!("{value:?}")).expect("a Debug form is written");
    writer.0.finish()
}

/// A mapped image's digest: its bytes, sections and diagnostics (its
/// `Debug` would print a third of a gigabyte byte by byte).
fn image_digest(image: &PeImage) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for (rva, bytes) in image.image().extents() {
        (rva, bytes).hash(&mut hasher);
    }
    image.image().len().hash(&mut hasher);
    digest(&(image.base(), image.sections(), image.diagnostics())).hash(&mut hasher);
    hasher.finish()
}

fn map_digest(map: &FunctionMap) -> u64 {
    digest(&(map.fingerprint(), map.diagnostics(), map))
}

/// An `anyhow` door's answer.
fn from_anyhow<T: 'static>(
    result: anyhow::Result<T>,
    done: impl Fn(&T) -> u64 + 'static,
) -> Outcome {
    match result {
        Ok(value) => Outcome::Done(Digest::later(value, done)),
        Err(error) if rdex::cancel::is_cancelled(&error) => Outcome::Cancelled,
        Err(error) => Outcome::Refused(format!("{error:#}")),
    }
}

/// A typed door's answer.
fn from_typed<T: 'static, E: fmt::Display>(
    result: Result<T, E>,
    cancelled: impl Fn(&E) -> bool,
    done: impl Fn(&T) -> u64 + 'static,
) -> Outcome {
    match result {
        Ok(value) => Outcome::Done(Digest::later(value, done)),
        Err(error) if cancelled(&error) => Outcome::Cancelled,
        Err(error) => Outcome::Refused(error.to_string()),
    }
}

/// One cancellable door over one input: the door without options, and the
/// door with them.
struct Door {
    /// `<door> on <input>`, for every message.
    name: String,
    plain: Box<dyn Fn() -> Outcome>,
    with: Box<dyn Fn(Option<CancelProbe>) -> Outcome>,
    /// Whether `cancel_asks.expected` pins its ask count (a fixed input).
    pinned: bool,
    /// A dump door: its latency test adds a cold run (fix round 1, F6).
    dump: bool,
}

impl Door {
    fn new(
        door: &str,
        input: &str,
        plain: impl Fn() -> Outcome + 'static,
        with: impl Fn(Option<CancelProbe>) -> Outcome + 'static,
    ) -> Door {
        Door {
            name: format!("{door} on {input}"),
            plain: Box::new(plain),
            with: Box::new(with),
            pinned: false,
            dump: false,
        }
    }
}

// ===========================================================================
// The two properties
// ===========================================================================

/// A probe that counts its asks and answers `true` from ask `from` on
/// (`usize::MAX`: never). An ask made by a wait on the reaper is not counted:
/// how long a free takes is the host's, and what is pinned is the input's.
fn counting(from: usize) -> (CancelProbe, Arc<AtomicUsize>) {
    let asked = Arc::new(AtomicUsize::new(0));
    let seen = asked.clone();
    let probe: CancelProbe = Arc::new(move || {
        if rdex::cancel::asked_by_a_wait() {
            return seen.load(Ordering::SeqCst) >= from;
        }
        seen.fetch_add(1, Ordering::SeqCst) + 1 >= from
    });
    (probe, asked)
}

/// Unchanged without a probe or with one that never says `true`; cancelled
/// at the first, middle and last ask; complete when the token is set
/// during the last ask. See the module doc.
fn unchanged_and_never_partial(door: &Door) {
    let name = &door.name;
    let plain = (door.plain)();
    assert!(
        !matches!(plain, Outcome::Cancelled),
        "{name}: the door without options answered Cancelled"
    );
    assert_eq!(
        (door.with)(None),
        plain,
        "{name}: the door with options and no probe answered otherwise than the door without options"
    );
    let (probe, asked) = counting(usize::MAX);
    assert_eq!(
        (door.with)(Some(probe)),
        plain,
        "{name}: a probe that never says true changed the answer"
    );
    let asks = asked.load(Ordering::SeqCst);
    assert!(
        asks > 0,
        "{name}: the probe was never asked — the door cannot be cancelled at all"
    );
    for from in [1, asks.div_ceil(2), asks] {
        let (probe, _) = counting(from);
        let answer = (door.with)(Some(probe));
        assert_eq!(
            answer,
            Outcome::Cancelled,
            "{name}: a probe saying true from ask {from} of {asks} answered {answer:?} — a cancelled call returns Cancelled, never a result built in part and never another refusal"
        );
    }
    // Sticky: a probe that says `true` once, at ask `at`, and `false` ever
    // after still cancels the call — the first `true` is the answer.
    for at in [1, asks.div_ceil(2)] {
        let count = AtomicUsize::new(0);
        let once: CancelProbe = Arc::new(move || {
            !rdex::cancel::asked_by_a_wait() && count.fetch_add(1, Ordering::SeqCst) + 1 == at
        });
        let answer = (door.with)(Some(once));
        assert_eq!(
            answer,
            Outcome::Cancelled,
            "{name}: a probe that said true once, at ask {at} of {asks}, and false after it answered {answer:?} — the first true must cancel the call"
        );
    }
    // The token set while the last ask is answered `false`: the work that
    // remains is the door's tail, after its last checkpoint, and a cancel
    // that fires there is not an error.
    let flag = Arc::new(AtomicBool::new(false));
    let token = probe_from_flag(flag.clone());
    let count = AtomicUsize::new(0);
    let late: CancelProbe = Arc::new(move || {
        let answer = token();
        if !rdex::cancel::asked_by_a_wait() && count.fetch_add(1, Ordering::SeqCst) + 1 == asks {
            flag.store(true, Ordering::SeqCst);
        }
        answer
    });
    assert_eq!(
        (door.with)(Some(late)),
        plain,
        "{name}: the token set during the last of {asks} asks — after the door's last piece of work was checked — turned a finished call into another answer"
    );
    eprintln!(
        "{name}: unchanged; cancelled from asks 1, {0}, {asks} of {asks} and by a single true at 1 and {0}",
        asks.div_ceil(2)
    );
}

/// When a timing probe was asked, for the largest gap.
struct Asks {
    start: Instant,
    last: Duration,
    largest: Duration,
    largest_ends: Duration,
    count: usize,
    /// Each thread's last ask (fix round 1, F5): a worker's own gaps.
    threads: std::collections::HashMap<std::thread::ThreadId, Duration>,
    largest_on_one_thread: Duration,
    /// Each thread's cycle count at its last ask, and how much of the
    /// largest gap on one thread was that thread's own CPU time (fix round
    /// 2; fix round 3, R1: the cycle clock, not the scheduler's 15.6 ms
    /// tick): a gap the code made and a gap a loaded host made by
    /// descheduling the thread look the same on the wall clock; the
    /// thread's CPU clock tells them apart. `None` where the host has no
    /// thread clock.
    threads_cpu: std::collections::HashMap<std::thread::ThreadId, u64>,
    largest_on_one_thread_cpu: Option<Duration>,
    /// The thread of the last ask, and how much of the largest gap (any
    /// thread) was CPU time (fix round 4: the gap's CPU-backed part is what
    /// the bound asserts): without `parallel`, the asking thread's own (every
    /// gap there is on one thread); under `parallel`, the whole process's for
    /// every gap, one thread or two (fix round 5, N5: a thread that asked on
    /// both sides of a rayon section sat in its join meanwhile), which bounds
    /// any one thread's from above (a worker that ran 100 ms without asking puts at least 100 ms
    /// into the process's count), so it can only read high.
    last_thread: Option<std::thread::ThreadId>,
    last_process: Option<u64>,
    largest_cpu: Option<Duration>,
    /// Under `RDEX_LATENCY_WHERE=1` (task K2 fix round G5b): the stack of
    /// the last ask, kept unresolved, and — for the largest gap — the rdex
    /// frames of the ask that began it and of the one that ended it, with
    /// their ask numbers: *where* the uncancellable stretch is, which a
    /// loaded host cannot move.
    prev_stack: Option<Arc<std::backtrace::Backtrace>>,
    /// Resolved after the run (a symbol lookup inside it is itself a gap).
    largest_where: Option<Located>,
    /// Under `RDEX_LATENCY_WHERE_MIN=<ms>` as well: every gap at least that
    /// long, with both ends (at most 32), so a stretch split by new asks can
    /// be followed.
    long_gaps: Vec<(Duration, Located)>,
    /// The stretch from the last ask to the call's return, and its
    /// CPU-backed part as for a gap (task CANCEL-COLD-GAPS): a token set
    /// there is answered by the finished result, so a long tail is a cancel
    /// that waits for a `Done`, which the gaps between asks do not see.
    tail: Duration,
    tail_cpu: Option<Duration>,
}

/// A gap's ask number and the stacks at its two ends.
type Located = (
    usize,
    Option<Arc<std::backtrace::Backtrace>>,
    Arc<std::backtrace::Backtrace>,
);

impl Asks {
    /// Every recorded long gap, resolved now that the run is over.
    fn long_gaps(&self) -> Vec<String> {
        self.long_gaps
            .iter()
            .map(|(gap, (count, began, ended))| {
                let began = began
                    .as_deref()
                    .map_or_else(|| "(the call's start)".to_string(), rdex_frames);
                format!(
                    "{:.2} ms from ask {count} at [{began}] to [{}]",
                    gap.as_secs_f64() * 1e3,
                    rdex_frames(ended)
                )
            })
            .collect()
    }

    /// Where the largest gap ran, resolved now that the run is over.
    fn largest_where(&self) -> Option<String> {
        let (count, began, ended) = self.largest_where.as_ref()?;
        let began = began
            .as_deref()
            .map_or_else(|| "(the call's start)".to_string(), rdex_frames);
        Some(format!(
            "from ask {count} at [{began}] to ask {} at [{}]",
            count + 1,
            rdex_frames(ended)
        ))
    }
}

/// The rdex frames of `stack`, innermost first, the probe's own left out.
fn rdex_frames(stack: &std::backtrace::Backtrace) -> String {
    let text = stack.to_string();
    let mut frames: Vec<String> = Vec::new();
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        let line = line.trim();
        let Some((_, name)) = line.split_once(": ") else {
            continue;
        };
        // The innermost rdex frame's source line: which ask it was.
        if frames.is_empty()
            && name.starts_with("rdex::")
            && !name.starts_with("rdex::cancel")
            && let Some(at) = lines.peek().and_then(|l| l.trim().strip_prefix("at "))
        {
            let at = at.rsplit(['/', '\\']).next().unwrap_or(at);
            frames.push(at.to_string());
        }
        if name.starts_with("rdex::") && !name.starts_with("rdex::cancel") {
            let short = name.rsplit_once("::h").map_or(name, |(n, _)| n);
            if frames.last().is_none_or(|f| f != short) {
                frames.push(short.to_string());
            }
        }
        if frames.len() == 4 {
            break;
        }
    }
    frames.join(" < ")
}

/// The wall-clock ceiling no gap and no cancel may pass, host or not (fix
/// round 4, the controller's ruling): a gap whose CPU-backed part is under
/// [`BOUND`] but whose wall time is over it is host starvation, recorded by
/// name, not a pass of the 100 ms contract and not a failure of the code; a
/// wait past this ceiling is red whatever the CPU figure says, so a runaway
/// wait — a lock, a sleep, a stall the thread clock cannot see — still
/// fails.
const CEILING: Duration = Duration::from_millis(400);

/// What a wall-clock stretch and its CPU-backed part say against the bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// Under [`BOUND`] on the wall clock.
    Within,
    /// Over [`BOUND`] on the wall clock, its CPU-backed part under it and
    /// the wall time under [`CEILING`]: the host held the thread off.
    Starved,
    /// Over [`BOUND`] with the CPU to show for it, or with no CPU figure, or
    /// over [`CEILING`]: red.
    Over,
}

/// `wall` against the bound, with `cpu` its CPU-backed part (the asking
/// thread's cycle clock over the same stretch without `parallel`, the
/// process's under it — an upper bound on any one thread's; `None` where
/// the host has no cycle clock).
fn judge(wall: Duration, cpu: Option<Duration>) -> Verdict {
    if wall < BOUND {
        Verdict::Within
    } else if wall < CEILING && cpu.is_some_and(|cpu| cpu < BOUND) {
        Verdict::Starved
    } else {
        Verdict::Over
    }
}

/// Every host-starvation verdict of this binary, printed at each `LATENCY`
/// line and in the summary the report quotes.
static STARVED: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn starved(what: String) {
    eprintln!("HOST STARVATION: {what}");
    STARVED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(what);
}

// The cycle clocks, their calibration and its tolerance live in
// `thread_clock`, shared with the ceilings task GATEFLAKE-A moved off the
// wall clock (fix round 1, M1): one copy, unchanged, so the two cannot drift.
use thread_clock::{
    CYCLE_RATE_TOLERANCE, cycle_rate, cycles_to_cpu, process_cycles, thread_cycles,
};

/// One recorded run of `door`: its asks and its duration.
fn recorded_run(door: &Door) -> (Asks, Duration) {
    reaper_idle();
    let asks = Arc::new(Mutex::new(Asks {
        start: Instant::now(),
        last: Duration::ZERO,
        largest: Duration::ZERO,
        largest_ends: Duration::ZERO,
        count: 0,
        threads: std::collections::HashMap::new(),
        largest_on_one_thread: Duration::ZERO,
        threads_cpu: std::collections::HashMap::new(),
        largest_on_one_thread_cpu: None,
        last_thread: None,
        last_process: None,
        largest_cpu: None,
        prev_stack: None,
        largest_where: None,
        long_gaps: Vec::new(),
        tail: Duration::ZERO,
        tail_cpu: None,
    }));
    let long_min = std::env::var("RDEX_LATENCY_WHERE_MIN")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .map(Duration::from_millis);
    let locate = std::env::var_os("RDEX_LATENCY_WHERE").is_some_and(|v| v == "1");
    // Calibrated before the run, so the calibration's wait is not inside it.
    let _ = cycle_rate();
    let seen = asks.clone();
    let recording: CancelProbe = Arc::new(move || {
        let cpu = thread_cycles();
        let process = process_cycles();
        let stack = locate.then(|| Arc::new(std::backtrace::Backtrace::force_capture()));
        let mut asks = seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = asks.start.elapsed();
        let gap = now.saturating_sub(asks.last);
        let this = std::thread::current().id();
        if let (Some(min), Some(end)) = (long_min, &stack)
            && gap >= min
            && asks.long_gaps.len() < 32
        {
            let entry = (gap, (asks.count, asks.prev_stack.clone(), end.clone()));
            asks.long_gaps.push(entry);
        }
        if gap > asks.largest {
            if let Some(end) = &stack {
                asks.largest_where = Some((asks.count, asks.prev_stack.clone(), end.clone()));
            }
            asks.largest = gap;
            asks.largest_ends = now;
            asks.largest_cpu = match (cpu, asks.threads_cpu.get(&this)) {
                // The thread's own cycles only where the work is one thread
                // (VectRE's shape). Under `parallel` the asking thread may have
                // sat in a rayon join while workers ran the stretch, so every
                // gap takes the process's cycles, which can only read high (fix
                // round 5, N5: a 150 ms stall in a worker read 0.3–0.6 ms on
                // the joining thread and passed as host starvation).
                (Some(now), Some(&then))
                    if !cfg!(feature = "parallel") && asks.last_thread == Some(this) =>
                {
                    cycles_to_cpu(now.saturating_sub(then)).map(|cpu| cpu.min(gap))
                }
                _ => match (process, asks.last_process) {
                    (Some(now), Some(then)) => {
                        cycles_to_cpu(now.saturating_sub(then)).map(|cpu| cpu.min(gap))
                    }
                    _ => None,
                },
            };
        }
        let own = now.saturating_sub(asks.threads.get(&this).copied().unwrap_or_default());
        if own > asks.largest_on_one_thread {
            asks.largest_on_one_thread = own;
            asks.largest_on_one_thread_cpu = match (cpu, asks.threads_cpu.get(&this)) {
                // Capped at the gap: a calibration read slightly low (the
                // bracketing's error, or a descheduled spin where there is no
                // stopless counter) converts a fully-running stretch to a
                // little more CPU time than wall time. Equal to the gap
                // means all of it was the thread's own time.
                (Some(now), Some(&then)) => {
                    cycles_to_cpu(now.saturating_sub(then)).map(|cpu| cpu.min(own))
                }
                _ => None,
            };
        }
        asks.threads.insert(this, now);
        if let Some(cpu) = cpu {
            asks.threads_cpu.insert(this, cpu);
        }
        asks.last = now;
        asks.last_thread = Some(this);
        asks.last_process = process;
        asks.count += 1;
        if stack.is_some() {
            asks.prev_stack = stack;
        }
        false
    });
    {
        // The call's first stretch — its start to the first ask — is the
        // calling thread's: its clock starts here.
        let mut asks = asks.lock().unwrap();
        let this = std::thread::current().id();
        asks.last_thread = Some(this);
        if let Some(cycles) = thread_cycles() {
            asks.threads_cpu.insert(this, cycles);
        }
        asks.last_process = process_cycles();
        asks.start = Instant::now();
    }
    let start = Instant::now();
    let answer = (door.with)(Some(recording));
    let total = start.elapsed();
    let returned = Instant::now();
    let (cycles_end, process_end) = (thread_cycles(), process_cycles());
    assert!(
        matches!(answer, Outcome::Done(_) | Outcome::Refused(_)),
        "{}: a probe that never says true answered {answer:?}",
        door.name
    );
    drop(answer);
    let mut asks = Arc::try_unwrap(asks)
        .ok()
        .expect("the door kept no probe")
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // The tail, timed as a gap is: the returning thread's own cycles where
    // the work is one thread and it made the last ask, else the process's.
    let tail = returned
        .saturating_duration_since(asks.start)
        .saturating_sub(asks.last);
    let this = std::thread::current().id();
    asks.tail = tail;
    asks.tail_cpu = match (cycles_end, asks.threads_cpu.get(&this)) {
        (Some(now), Some(&then))
            if !cfg!(feature = "parallel") && asks.last_thread == Some(this) =>
        {
            cycles_to_cpu(now.saturating_sub(then)).map(|cpu| cpu.min(tail))
        }
        _ => match (process_end, asks.last_process) {
            (Some(now), Some(then)) => {
                cycles_to_cpu(now.saturating_sub(then)).map(|cpu| cpu.min(tail))
            }
            _ => None,
        },
    };
    (asks, total)
}

/// The latency of `door`: the largest gap between two asks over a full warm
/// run (and, for a dump door, over its first run on a fresh mapping), and cancels at
/// [`POINTS`] instants — see the module doc.
fn stops_within_the_bound(door: &Door) {
    let name = &door.name;
    let ms = |d: Duration| d.as_secs_f64() * 1e3;
    // How much of the largest gap on one thread was that thread's own CPU
    // time: what tells a stretch the code made from a thread the host
    // descheduled (fix round 2; the host these are measured on runs a
    // virus scanner at full load during the suite). From the cycle clock
    // through a calibrated rate, so a tolerance goes with it (fix round 3,
    // R1).
    let cpu = |asks: &Asks| match asks.largest_on_one_thread_cpu {
        Some(cpu) => format!(
            "{:.2} ms of the largest on one thread was that thread's CPU time, cycle clock {CYCLE_RATE_TOLERANCE}",
            ms(cpu)
        ),
        None => "no CPU time known for the largest on one thread".to_string(),
    };
    let cpu_part = |cpu: Option<Duration>| match cpu {
        Some(cpu) => format!("{:.2} ms of it CPU", ms(cpu)),
        None => "its CPU part unknown: this host has no cycle clock".to_string(),
    };
    // The bound is asserted on a stretch's CPU-backed part, the wall clock
    // on a ceiling (fix round 4, the controller's ruling): a gap over 100 ms
    // whose CPU part is under it is the host holding the thread off —
    // recorded by name as starvation, neither a pass nor a failure of the
    // code. Under `parallel` every gap takes the process's CPU time as its
    // part, which bounds every thread's from above (fix round 5, N5).
    let judge_gap = |wall: Duration, part: Option<Duration>, what: String| match judge(wall, part) {
        Verdict::Within => {}
        Verdict::Starved => starved(format!(
            "{name}: {what}: {:.1} ms on the wall clock, {} — over the {} ms bound only by the time the host did not run the thread",
            ms(wall),
            cpu_part(part),
            BOUND.as_millis()
        )),
        Verdict::Over => panic!(
            "{name}: {what}: {:.1} ms on the wall clock, {} — a cancel in that stretch waits at least that long; the bound is {} ms on the CPU-backed part (the wall clock where the part is unknown) and {} ms on the wall clock",
            ms(wall),
            cpu_part(part),
            BOUND.as_millis(),
            CEILING.as_millis()
        ),
    };
    let within = |asks: &Asks, total: Duration, run: &str| {
        judge_gap(
            asks.largest,
            asks.largest_cpu,
            format!(
                "the largest gap between two asks of the probe, ending {:.1} ms into a {:.1} ms {run} run of {} asks ({:.2} ms on one thread, and {})",
                ms(asks.largest_ends),
                ms(total),
                asks.count,
                ms(asks.largest_on_one_thread),
                cpu(asks)
            ),
        );
        // The gap on one thread is the work's own gap only where the work is
        // one thread: VectRE's shape, without `parallel`. Under `parallel` a
        // section fans out on rayon's pool and the thread that asked before
        // it is the one that joins it, so its "gap" is the join's wait, not
        // a stretch without an ask; a worker silent for the whole section
        // would show there only through the any-thread figure above (fix
        // round 3, R4; the per-worker recording that would close that is
        // not in this round).
        if !cfg!(feature = "parallel") {
            judge_gap(
                asks.largest_on_one_thread,
                asks.largest_on_one_thread_cpu,
                format!(
                    "the largest gap on the one thread of a {run} run without the parallel feature"
                ),
            );
        }
    };
    // A dump door's first run is on a mapping of the dump made for this
    // test (`dumped()` loads the file afresh for every family), so its
    // pages are faulted in by that run: the tab-close case, a cancel
    // during the first scan (fix round 1, F6). They come back from the file
    // cache, not the disk — evicting that takes a privilege a test does not
    // have — so this is the page-fault cost of a fresh mapping, not a cold
    // disk. (Trimming the whole process with `EmptyWorkingSet` was tried
    // and dropped: it pushed the test's own image copies to the pagefile
    // and made the doors that ran next measure the disk.)
    let cold = if door.dump {
        let (asks, total) = recorded_run(door);
        if let Some(at) = asks.largest_where() {
            eprintln!(
                "LATENCY WHERE {name} (cold): the largest gap ({:.2} ms) runs {at}",
                ms(asks.largest)
            );
        }
        within(&asks, total, "cold");
        Some((asks, total))
    } else {
        // One run first, unmeasured: the cancel instants are spread over a
        // warm run.
        drop((door.with)(None));
        None
    };
    let (asks, total) = recorded_run(door);
    if let Some(at) = asks.largest_where() {
        eprintln!(
            "LATENCY WHERE {name}: the largest gap ({:.2} ms) runs {at}",
            ms(asks.largest)
        );
    }
    for gap in asks.long_gaps() {
        eprintln!("LATENCY GAP {name}: {gap}");
    }
    within(&asks, total, "warm");
    let mut latencies: Vec<(Duration, Option<Duration>)> = Vec::new();
    let mut after_completion = 0usize;
    for point in 1..=POINTS {
        let at = total * point / (POINTS + 1);
        reaper_idle();
        let started = Instant::now();
        // The thread and cycle count of the last ask that answered `false`,
        // frozen at the first `true`: the cancel's CPU-backed part is the
        // returning thread's cycles since then — from before the instant,
        // so it can only read high, never excuse a stretch the code made.
        type Mark = (Option<(std::thread::ThreadId, u64)>, Option<u64>, bool);
        let before_true: Arc<Mutex<Mark>> = Arc::new(Mutex::new((None, None, false)));
        let mark = before_true.clone();
        // Under `RDEX_LATENCY_WHERE=1` (fix round G5b): the stack of the
        // ask that first answered `true`, resolved after the call.
        let locate = std::env::var_os("RDEX_LATENCY_WHERE").is_some_and(|v| v == "1");
        let first_true: Arc<Mutex<Option<std::backtrace::Backtrace>>> = Arc::new(Mutex::new(None));
        let first = first_true.clone();
        let timed: CancelProbe = Arc::new(move || {
            let cancel = started.elapsed() >= at;
            let mut mark = mark
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if cancel {
                if locate && !mark.2 {
                    *first
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) =
                        Some(std::backtrace::Backtrace::force_capture());
                }
                mark.2 = true;
            } else if !mark.2 {
                mark.0 = thread_cycles().map(|cycles| (std::thread::current().id(), cycles));
                mark.1 = process_cycles();
            }
            cancel
        });
        let answer = (door.with)(Some(timed));
        let returned = started.elapsed();
        let cycles_now = thread_cycles();
        let process_now = process_cycles();
        match answer {
            Outcome::Cancelled => {
                let latency = returned.saturating_sub(at);
                let mark = *before_true
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                // The returning thread's cycles when it made the last
                // `false` ask; else the process's, an upper bound. Under
                // `parallel` always the process's: the returning thread may
                // have waited in a join while a worker ran (fix round 5, N5).
                let part = match (mark.0, cycles_now, mark.1, process_now) {
                    (Some((thread, then)), Some(now), _, _)
                        if !cfg!(feature = "parallel") && thread == std::thread::current().id() =>
                    {
                        cycles_to_cpu(now.saturating_sub(then)).map(|cpu| cpu.min(latency))
                    }
                    (_, _, Some(then), Some(now)) => {
                        cycles_to_cpu(now.saturating_sub(then)).map(|cpu| cpu.min(latency))
                    }
                    _ => None,
                };
                match judge(latency, part) {
                    Verdict::Within => {}
                    Verdict::Starved => starved(format!(
                        "{name}: cancelled {:.1} ms into the run, it returned {:.1} ms later, {} — over the {} ms bound only by the time the host did not run the thread",
                        ms(at),
                        ms(latency),
                        cpu_part(part),
                        BOUND.as_millis()
                    )),
                    Verdict::Over => panic!(
                        "{name}: cancelled {:.1} ms into the run, it returned {:.1} ms later, {}; the bound is {} ms on the CPU-backed part (the wall clock where the part is unknown) and {} ms on the wall clock",
                        ms(at),
                        ms(latency),
                        cpu_part(part),
                        BOUND.as_millis(),
                        CEILING.as_millis()
                    ),
                }
                if let Some(stack) = first_true
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .as_ref()
                {
                    eprintln!(
                        "LATENCY WHERE {name}: a cancel at {:.1} ms returned {:.2} ms later ({}); its first true was asked at [{}]",
                        ms(at),
                        ms(latency),
                        cpu_part(part),
                        rdex_frames(stack)
                    );
                }
                latencies.push((latency, part));
            }
            // The run was faster this time and ended before the instant.
            Outcome::Done(_) | Outcome::Refused(_) if returned <= at + BOUND => {
                after_completion += 1;
            }
            other => panic!(
                "{name}: cancelled {:.1} ms into the run, it answered {other:?} {:.1} ms later",
                ms(at),
                ms(returned)
            ),
        }
    }
    latencies.sort();
    let two = |d: &(Duration, Option<Duration>)| format!("{:.2}", ms(d.0));
    let bracket = |part: Option<Duration>| match part {
        Some(cpu) => format!("[{:.2} ms CPU]", ms(cpu)),
        None => "[CPU unknown]".to_string(),
    };
    eprintln!(
        "LATENCY [{SHAPE}] {name}: run {:.1} ms, {} asks, largest gap {:.2} ms {} (ending at {:.1} ms), last ask to return {:.2} ms {}, largest on one thread {:.2} ms ({}){}; {} cancels: worst {} ms {}, median {} ms, all [{}]{}{}",
        ms(total),
        asks.count,
        ms(asks.largest),
        bracket(asks.largest_cpu),
        ms(asks.largest_ends),
        ms(asks.tail),
        bracket(asks.tail_cpu),
        ms(asks.largest_on_one_thread),
        cpu(&asks),
        match &cold {
            Some((cold, cold_total)) => format!(
                "; cold run {:.1} ms, largest gap {:.2} ms {}, last ask to return {:.2} ms {}, on one thread {:.2} ms ({})",
                ms(*cold_total),
                ms(cold.largest),
                bracket(cold.largest_cpu),
                ms(cold.tail),
                bracket(cold.tail_cpu),
                ms(cold.largest_on_one_thread),
                cpu(cold)
            ),
            None => String::new(),
        },
        latencies.len(),
        latencies.last().map(two).unwrap_or_default(),
        latencies
            .last()
            .map(|worst| bracket(worst.1))
            .unwrap_or_default(),
        latencies
            .get(latencies.len() / 2)
            .map(two)
            .unwrap_or_default(),
        latencies.iter().map(two).collect::<Vec<_>>().join(", "),
        if after_completion > 0 {
            format!("; {after_completion} instant(s) after the run had finished")
        } else {
            String::new()
        },
        {
            let starved = STARVED
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .filter(|what| what.starts_with(name.as_str()))
                .count();
            if starved > 0 {
                format!("; HOST STARVATION recorded {starved} time(s) for this door")
            } else {
                String::new()
            }
        }
    );
    eprintln!(
        "  (longest wait for the reaper so far: {:.1} ms)",
        LONGEST_REAPER_WAIT.load(Ordering::Relaxed) as f64 / 1e3
    );
}

/// The feature shape this binary was built in, for the `LATENCY` lines.
const SHAPE: &str = if cfg!(feature = "parallel") {
    "parallel"
} else {
    "no parallel"
};

/// The longest wait for the reaper so far, in microseconds, for the report.
static LONGEST_REAPER_WAIT: AtomicUsize = AtomicUsize::new(0);

/// Wait until the reaper has freed every batch handed to it: a free in
/// flight shares the heap with the run about to be timed. The test cancels
/// Chromium-sized builds back to back, which no caller does; measured
/// without this wait, the frees of the cancel before stretched the next
/// run's gaps to 140–290 ms.
fn reaper_idle() {
    let start = Instant::now();
    while rdex::cancel::reaper_backlog() > 0 {
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "the reaper has not drained in a minute"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    let waited = usize::try_from(start.elapsed().as_micros()).unwrap_or(usize::MAX);
    LONGEST_REAPER_WAIT.fetch_max(waited, Ordering::Relaxed);
}

/// One latency test at a time: each is a timing.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

// ===========================================================================
// The inputs
// ===========================================================================

const MSHTML: &str = "C:/Windows/System32/mshtml.dll";

/// The largest Chromium image on this host — see the module doc.
fn chromium() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("RDEX_CANCEL_CHROMIUM") {
        return Some(PathBuf::from(path));
    }
    let roots = [
        ("C:/Program Files (x86)/Microsoft/EdgeCore", "msedge.dll"),
        (
            "C:/Program Files (x86)/Microsoft/Edge/Application",
            "msedge.dll",
        ),
        (
            "C:/Program Files (x86)/Microsoft/EdgeWebView/Application",
            "msedge.dll",
        ),
        ("C:/Program Files/Google/Chrome/Application", "chrome.dll"),
    ];
    let mut found: Vec<(u64, PathBuf)> = Vec::new();
    for (root, file) in roots {
        let Ok(versions) = std::fs::read_dir(root) else {
            continue;
        };
        for version in versions.flatten() {
            let path = version.path().join(file);
            if let Ok(meta) = std::fs::metadata(&path) {
                found.push((meta.len(), path));
            }
        }
    }
    found.into_iter().max().map(|(_, path)| path)
}

/// One image the file doors read.
struct Input {
    name: String,
    file: Vec<u8>,
    /// `None` for a managed image, which the loader refuses (`PE0006`).
    image: Option<PeImage>,
    pdata: Vec<PeRuntimeFunction>,
    kind: Kind,
    /// Whether the input is a fixed file whose ask counts `cancel_asks.expected`
    /// pins (every input but the Chromium image, which is found by search).
    pinned: bool,
}

/// Which paths of the doors an input takes (fix round 1, F3).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// PE32+ native: every door.
    X64,
    /// PE32 native: no `.pdata`, so the x86 branches — the straight-line
    /// descent's candidates, the pointer-table scan over the caller's
    /// ranges, the loader's PE32 copy.
    X86,
    /// A managed image: the map of its metadata (`of_file`), and the file
    /// readers.
    Managed,
}

impl Input {
    fn image(&self) -> &PeImage {
        self.image
            .as_ref()
            .expect("a native input has its image loaded")
    }
}

/// The inputs beyond the dump's: `SysWOW64\mshtml.dll` (PE32) and the
/// .NET Framework's `mscorlib.dll` (managed), in every build — the two paths
/// of the doors no x64 native image reaches (fix round 1, F3).
const X86_MSHTML: &str = "C:/Windows/SysWOW64/mshtml.dll";
const MANAGED: &str = "C:/Windows/Microsoft.NET/Framework64/v4.0.30319/mscorlib.dll";

/// The paths of the images: `mshtml.dll`, and in release the Chromium
/// image. `None` (after the skip or the strict failure) when the host has
/// neither.
fn image_paths() -> Option<Vec<PathBuf>> {
    if dump_fixture::skip_unless_windows_x64(STRICT) {
        return None;
    }
    let mut paths = Vec::new();
    if Path::new(MSHTML).exists() {
        paths.push(PathBuf::from(MSHTML));
    } else {
        missing("this host has no System32 mshtml.dll");
    }
    if !cfg!(debug_assertions) {
        match chromium() {
            Some(path) => paths.push(path),
            None => missing(
                "this host has no Chromium image (msedge.dll or chrome.dll; RDEX_CANCEL_CHROMIUM names one)",
            ),
        }
    }
    (!paths.is_empty()).then_some(paths)
}

/// The images, read and loaded once per test binary.
fn inputs() -> &'static [Input] {
    static INPUTS: OnceLock<Vec<Input>> = OnceLock::new();
    INPUTS.get_or_init(|| {
        // The dump first, before this process reads the inputs: the dump
        // captures what the process holds, and written after the inputs'
        // copies it was 1.2 GB instead of 0.4 GB (fix round 1).
        let _ = full_dump();
        let Some(native) = image_paths() else {
            return Vec::new();
        };
        let mut paths: Vec<(PathBuf, Kind)> =
            native.into_iter().map(|path| (path, Kind::X64)).collect();
        for (path, kind, what) in [
            (X86_MSHTML, Kind::X86, "SysWOW64 mshtml.dll"),
            (MANAGED, Kind::Managed, "the .NET Framework's mscorlib.dll"),
        ] {
            if Path::new(path).exists() {
                paths.push((PathBuf::from(path), kind));
            } else {
                missing(&format!("this host has no {what} ({path})"));
            }
        }
        paths
            .into_iter()
            .map(|(path, kind)| {
                let file = crate::host_files::read_or_panic(&path);
                let image = match kind {
                    Kind::Managed => None,
                    _ => Some(
                        PeImage::load(&file)
                            .unwrap_or_else(|error| panic!("{}: {error:#}", path.display())),
                    ),
                };
                let pdata = image
                    .as_ref()
                    .and_then(|image| rdex::pe_exception::read_pe_exception_directory(image).ok())
                    .unwrap_or_default();
                let file_name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                Input {
                    name: match kind {
                        Kind::X86 => format!("SysWOW64/{file_name}"),
                        _ => file_name,
                    },
                    file,
                    image,
                    pdata,
                    kind,
                    pinned: kind != Kind::X64 || path == Path::new(MSHTML),
                }
            })
            .collect()
    })
}

#[cfg(all(windows, target_arch = "x86_64"))]
unsafe extern "system" {
    fn LoadLibraryExW(
        name: *const u16,
        file: *mut std::ffi::c_void,
        flags: u32,
    ) -> *mut std::ffi::c_void;
}

/// `LoadLibraryExW`'s flag that maps and lists a DLL without running its
/// `DllMain` or resolving its imports.
#[cfg(all(windows, target_arch = "x86_64"))]
const DONT_RESOLVE_DLL_REFERENCES: u32 = 0x1;

/// A full-memory dump of this process with the input images loaded,
/// written once per test binary.
#[cfg(all(windows, target_arch = "x86_64"))]
fn full_dump() -> Option<&'static Path> {
    static DUMP: OnceLock<Option<PathBuf>> = OnceLock::new();
    DUMP.get_or_init(|| {
        let paths = image_paths()?;
        for path in &paths {
            let wide: Vec<u16> = path
                .as_os_str()
                .to_string_lossy()
                .encode_utf16()
                .chain(Some(0))
                .collect();
            // mshtml is loaded as a program loads it, so its IAT is bound
            // (what `find_iat_candidates` looks for); the Chromium image is
            // mapped without its `DllMain`.
            let flags = if path == Path::new(MSHTML) {
                0
            } else {
                DONT_RESOLVE_DLL_REFERENCES
            };
            // SAFETY: the name is NUL-terminated by construction; the handle
            // is checked, and the module stays loaded for the process.
            let handle = unsafe { LoadLibraryExW(wide.as_ptr(), std::ptr::null_mut(), flags) };
            assert!(
                !handle.is_null(),
                "{} loads into this process",
                path.display()
            );
        }
        let dump = dump_fixture::dump_directory("rdex-cancel-").join("full.dmp");
        dump_fixture::write_dump(
            &dump,
            dump_fixture::MINIDUMP_WITH_FULL_MEMORY | dump_fixture::MINIDUMP_WITH_FULL_MEMORY_INFO,
            Vec::new(),
        );
        Some(dump)
    })
    .as_deref()
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
fn full_dump() -> Option<&'static Path> {
    dump_fixture::skip_unless_windows_x64(STRICT);
    None
}

/// The dump, opened for one test: the loader, its memory, its modules, and
/// the input images as the dump holds them (`(name, base)`).
struct Dumped {
    loader: MinidumpLoader<'static>,
    memory: rdex::facts::VmMemory,
    modules: Vec<ModuleInfo>,
    targets: Vec<(String, u64)>,
}

fn dumped() -> Option<Arc<Dumped>> {
    let path = full_dump()?;
    let loader = MinidumpLoader::load(path)
        .map(|loader| {
            loader.with_disk_images(rdex::minidump_modules::DiskImageOptions::searching())
        })
        .expect("the dump this binary wrote loads");
    let memory = loader.create_memory().expect("the dump's memory");
    let modules = ProcessTrait::list_modules(&loader);
    let targets = inputs()
        .iter()
        .filter(|input| input.kind == Kind::X64)
        .map(|input| {
            let module = modules
                .iter()
                .find(|m| {
                    m.name
                        .rsplit(['/', '\\'])
                        .next()
                        .is_some_and(|file| file.eq_ignore_ascii_case(&input.name))
                })
                .unwrap_or_else(|| panic!("the dump lists {}", input.name));
            (input.name.clone(), module.base_address)
        })
        .collect();
    Some(Arc::new(Dumped {
        loader,
        memory,
        modules,
        targets,
    }))
}

// ===========================================================================
// The doors
// ===========================================================================

fn map_options(probe: Option<CancelProbe>) -> FunctionMapOptions {
    match probe {
        Some(probe) => FunctionMapOptions::new().with_cancel(probe),
        None => FunctionMapOptions::new(),
    }
}

fn read_options(probe: Option<CancelProbe>) -> ReadOptions {
    match probe {
        Some(probe) => ReadOptions::new().with_cancel(probe),
        None => ReadOptions::new(),
    }
}

fn table_options(probe: Option<CancelProbe>) -> PointerTableOptions {
    match probe {
        Some(probe) => PointerTableOptions::new().with_cancel(probe),
        None => PointerTableOptions::new(),
    }
}

fn recover_options(probe: Option<CancelProbe>) -> RecoverOptions {
    match probe {
        Some(probe) => RecoverOptions::new().with_cancel(probe),
        None => RecoverOptions::new(),
    }
}

fn data_map_options(probe: Option<CancelProbe>) -> rdex::data_map::DataMapOptions {
    match probe {
        Some(probe) => rdex::data_map::DataMapOptions::new().cancel(probe),
        None => rdex::data_map::DataMapOptions::new(),
    }
}

fn data_map_outcome(result: Result<rdex::data_map::DataMap, rdex::cancel::Cancelled>) -> Outcome {
    match result {
        Ok(map) => Outcome::Done(Digest::later(map, digest)),
        Err(_) => Outcome::Cancelled,
    }
}

fn map_outcome(result: Result<FunctionMap, rdex::cancel::Cancelled>) -> Outcome {
    match result {
        Ok(map) => Outcome::Done(Digest::later(map, map_digest)),
        Err(_) => Outcome::Cancelled,
    }
}

fn is_rtti_cancel(error: &PeRttiError) -> bool {
    matches!(error, PeRttiError::Cancelled)
}

fn is_table_cancel(error: &PointerTablesError) -> bool {
    matches!(error, PointerTablesError::Cancelled)
}

/// The execution door over bounded loop fixtures, with environment construction
/// outside the measured call. Both widths exercise mid-run cancellation.
#[cfg(feature = "oracle")]
fn function_probe_doors() -> Vec<Door> {
    use rdex::function_probe::{
        ProbeAbi, ProbeEnvironment, ProbeInput, ProbeOptions, ProbeRefusal, ProbeReport,
        probe_function, probe_function_with,
    };
    use std::{cell::RefCell, rc::Rc};
    fn outcome(result: Result<ProbeReport, ProbeRefusal>) -> Outcome {
        match result {
            Ok(report) => Outcome::Done(Digest::later(report, digest)),
            Err(ProbeRefusal::Cancelled) => Outcome::Cancelled,
            Err(error) => Outcome::Refused(format!("{error:?}")),
        }
    }
    [false, true]
        .into_iter()
        .map(|wide| {
            let fixture = if wide {
                pe_fixture::Fixture::x64()
            } else {
                pe_fixture::Fixture::x86()
            };
            let bytes = fixture
                .section(pe_fixture::Section::text(vec![0xeb, 0xfe]))
                .build();
            let process = Box::leak(Box::new(
                rdex::PeProcess::from_bytes("probe-cancel.dll", &bytes).unwrap(),
            ));
            let environment = Rc::new(RefCell::new(
                ProbeEnvironment::new(process, process.image()).unwrap(),
            ));
            let mut input = ProbeInput::new(
                process.image().base() + u64::from(pe_fixture::TEXT_RVA),
                if wide {
                    ProbeAbi::Win64
                } else {
                    ProbeAbi::Cdecl
                },
            );
            input.limits.max_steps = if cfg!(debug_assertions) {
                250_000
            } else {
                2_000_000
            };
            let plain_environment = environment.clone();
            let plain_input = input.clone();
            Door::new(
                "probe_function_with",
                if wide {
                    "x64 bounded loop"
                } else {
                    "x86 bounded loop"
                },
                move || {
                    outcome(probe_function(
                        &mut plain_environment.borrow_mut(),
                        &plain_input,
                    ))
                },
                move |probe| {
                    let asks = Arc::new(std::sync::atomic::AtomicU64::new(0));
                    let checked = probe.is_some();
                    let options = match probe {
                        Some(probe) => {
                            let asks = asks.clone();
                            ProbeOptions::new().with_cancel(Arc::new(move || {
                                asks.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                probe()
                            }))
                        }
                        None => ProbeOptions::new(),
                    };
                    let started = Instant::now();
                    let result =
                        probe_function_with(&mut environment.borrow_mut(), &input, &options);
                    if let Ok(report) = &result
                        && checked
                    {
                        assert!(
                            asks.load(std::sync::atomic::Ordering::Relaxed)
                                >= (report.steps / 64).saturating_sub(2),
                            "the probe door skipped cancel checkpoints"
                        );
                        assert_eq!(
                            report.steps, input.limits.max_steps,
                            "the bounded fixture must complete its full step limit"
                        );
                        if !cfg!(debug_assertions) {
                            assert!(
                                started.elapsed() >= BOUND * 3,
                                "release loop must last several cancellation bounds"
                            );
                        }
                    }
                    outcome(result)
                },
            )
        })
        .collect()
}

/// `EmulationEnvironment::call` in a tight loop, inside one long `rep movsb` and
/// inside `memcpy` calls the API layer answers, at both widths.
#[cfg(feature = "emulate")]
fn emulate_doors() -> Vec<Door> {
    use pe_fixture::{Fixture, Library, Section, TEXT_RVA, Wanted, build_import_blob};
    use rdex::emulate::{Arg, Call, EmulateOptions, EmulationEnvironment};
    use rdex::function_probe::{ProbeAbi, ProbeEnding, ProbeRefusal};
    use std::{cell::RefCell, rc::Rc};
    let size: u32 = if cfg!(debug_assertions) {
        1 << 14
    } else {
        1 << 24
    };
    let mut doors = Vec::new();
    for wide in [false, true] {
        let pointer = if wide { 8 } else { 4 };
        let library = Library::new("vcruntime140.dll", &[Wanted::Name("memcpy")]);
        let imports = build_import_blob(0x2000, pointer, &[library]);
        let count = size.to_le_bytes();
        // f(to, from): the pointers are kept in rbx and rbp.
        let keep: &[u8] = if wide {
            &[0x48, 0x89, 0xCB, 0x48, 0x89, 0xD5]
        } else {
            &[0x8B, 0x5C, 0x24, 4, 0x8B, 0x6C, 0x24, 8]
        };
        // mov edi, ebx; mov esi, ebp; mov ecx, count; rep movsb; jmp $
        let copy: &[u8] = if wide {
            &[0x48, 0x89, 0xDF, 0x48, 0x89, 0xEE, 0xB9]
        } else {
            &[0x89, 0xDF, 0x89, 0xEE, 0xB9]
        };
        let rep = [keep, copy, &count, &[0xF3, 0xA4, 0xEB, 0xFE]].concat();
        // The arguments, `call [slot]`, and again.
        let mut api = if wide {
            let arguments = [0x48, 0x89, 0xD9, 0x48, 0x89, 0xEA, 0x41, 0xB8];
            [keep, &[0x48, 0x83, 0xEC, 0x28], &arguments, &count].concat()
        } else {
            [keep, &[0x68], &count, &[0x55, 0x53]].concat()
        };
        let again = keep.len() + if wide { 4 } else { 0 };
        let slot = imports.slot_of("memcpy");
        let operand = if wide {
            slot - (TEXT_RVA + api.len() as u32 + 6)
        } else {
            pe_fixture::PREFERRED_BASE_32 as u32 + slot
        };
        api.extend([0xFF, 0x15]);
        api.extend(operand.to_le_bytes());
        if !wide {
            api.extend([0x83, 0xC4, 12]);
        }
        let back = again as i32 - (api.len() as i32 + 2);
        api.extend([0xEB, back as u8]);
        for (what, code, steps) in [
            ("a tight loop", vec![0xEB, 0xFE], 2_000_000),
            ("one rep movsb", rep, 200_000),
            ("memcpy calls", api, 120),
        ] {
            let fixture = if wide { Fixture::x64() } else { Fixture::x86() };
            let bytes = fixture
                .section(Section::text(code))
                .imports(&imports)
                .build();
            let process = Box::leak(Box::new(
                rdex::PeProcess::from_bytes("emulate-cancel.dll", &bytes).unwrap(),
            ));
            let options = EmulateOptions::new();
            let environment = EmulationEnvironment::new(process, process.image(), &options);
            let environment = Rc::new(RefCell::new(environment.unwrap()));
            let abi = if wide {
                ProbeAbi::Win64
            } else {
                ProbeAbi::Cdecl
            };
            let entry = process.image().base() + u64::from(TEXT_RVA);
            let mut call = Call::new(entry, abi)
                .arg(Arg::out(size as usize))
                .arg(Arg::buffer(vec![7; size as usize]));
            call.limits.max_steps = if cfg!(debug_assertions) {
                steps.min(50_000)
            } else {
                steps
            };
            call.limits.max_accesses = 1 << 30;
            call.limits.max_bytes_written = 1 << 30;
            call.limits.max_returned = 64 << 20;
            let run =
                move |options: EmulateOptions| match environment.borrow_mut().call(&call, &options)
                {
                    Ok(run) => Outcome::Done(Digest::later(run, |run| {
                        assert!(
                            matches!(run.ending, ProbeEnding::StepLimit { .. }),
                            "{:?}",
                            run.ending
                        );
                        let mut hasher = std::collections::hash_map::DefaultHasher::new();
                        (run.steps, &run.buffers, run.written.len()).hash(&mut hasher);
                        hasher.finish()
                    })),
                    Err(ProbeRefusal::Cancelled) => Outcome::Cancelled,
                    // A refused run is over at once and would measure nothing.
                    Err(error) => panic!("{error:?}"),
                };
            let plain = run.clone();
            let input = format!("{} {what}", if wide { "x64" } else { "x86" });
            doors.push(Door::new(
                "EmulationEnvironment::call",
                &input,
                move || plain(EmulateOptions::new()),
                move |probe| {
                    run(match probe {
                        Some(probe) => EmulateOptions::new().with_cancel(probe),
                        None => EmulateOptions::new(),
                    })
                },
            ));
        }
    }
    doors
}

/// Every image input, as a door built by `make`.
fn over_kinds(kinds: &[Kind], make: impl Fn(&'static Input) -> Door) -> Vec<Door> {
    inputs()
        .iter()
        .filter(|input| kinds.contains(&input.kind))
        .map(|input| Door {
            pinned: input.pinned,
            ..make(input)
        })
        .collect()
}

/// Every native image, x64 and x86.
fn over_native(make: impl Fn(&'static Input) -> Door) -> Vec<Door> {
    over_kinds(&[Kind::X64, Kind::X86], make)
}

/// Every x64 image: the readers of `.pdata` (a PE32 image has none, and
/// they would ask nothing).
fn over_x64(make: impl Fn(&'static Input) -> Door) -> Vec<Door> {
    over_kinds(&[Kind::X64], make)
}

/// Every input file, the managed one included.
fn over_files(make: impl Fn(&'static Input) -> Door) -> Vec<Door> {
    over_kinds(&[Kind::X64, Kind::X86, Kind::Managed], make)
}

/// Every dump target, as a door built by `make`.
fn over_dump(make: impl Fn(Arc<Dumped>, String, u64) -> Door) -> Vec<Door> {
    let Some(dumped) = dumped() else {
        return Vec::new();
    };
    dumped
        .targets
        .clone()
        .into_iter()
        .map(|(name, base)| Door {
            dump: true,
            ..make(dumped.clone(), name, base)
        })
        .collect()
}

fn function_map_of() -> Vec<Door> {
    over_native(|input| {
        Door::new(
            "FunctionMap::of_with",
            &input.name,
            || map_outcome(Ok(FunctionMap::of(input.image(), None))),
            |probe| {
                map_outcome(FunctionMap::of_with(
                    input.image(),
                    None,
                    &map_options(probe),
                ))
            },
        )
    })
}

/// The input of the door at the largest work scale (task X86-DUMP-BOUNDS):
/// the hostile seed of the saved corpus that goes furthest past the default
/// limits in a few seconds. At the scale it spends 30 times the default's
/// instruction visits and 4.8 times its relation visits, and ends on the
/// scaled relation-entry limit itself, which
/// `the_maximum_scale_door_spends_the_scaled_limits` holds. It is a small
/// file: it spends almost no SCC work, proposals or slot reads, and its
/// graph is not a large module's.
const SCALED_SEED: &str = "zero-fill-reentered-by-every-root";

/// [`SCALED_SEED`]'s bytes, read once per test binary.
fn scaled_seed() -> &'static [u8] {
    static FILE: OnceLock<Vec<u8>> = OnceLock::new();
    FILE.get_or_init(|| {
        let home = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fuzz_seeds/x86_discovery");
        crate::host_files::read_or_panic(home.join(SCALED_SEED))
    })
}

fn scaled_map_options(probe: Option<CancelProbe>) -> FunctionMapOptions {
    map_options(probe).with_x86_work_scale(MAX_X86_WORK_SCALE)
}

/// Not in [`every_door`]: the authority pins the default's asks, and this
/// door's are a function of the limits' scale.
fn function_map_at_maximum_work_scale() -> Vec<Door> {
    let file = scaled_seed();
    vec![Door::new(
        "FunctionMap::of_file_with at the maximum work scale",
        SCALED_SEED,
        move || {
            from_anyhow(
                FunctionMap::of_file_with(file, &scaled_map_options(None)),
                map_digest,
            )
        },
        move |probe| {
            from_anyhow(
                FunctionMap::of_file_with(file, &scaled_map_options(probe)),
                map_digest,
            )
        },
    )]
}

fn function_map_of_parsed() -> Vec<Door> {
    over_native(|input| {
        Door::new(
            "FunctionMap::of_parsed_with",
            &input.name,
            || {
                map_outcome(Ok(FunctionMap::of_parsed(
                    &ParsedImage::new(input.image()),
                    None,
                )))
            },
            |probe| {
                map_outcome(FunctionMap::of_parsed_with(
                    &ParsedImage::new(input.image()),
                    None,
                    &map_options(probe),
                ))
            },
        )
    })
}

fn function_map_of_with_type_recovery() -> Vec<Door> {
    over_native(|input| {
        Door::new(
            "FunctionMap::of_with_type_recovery_with",
            &input.name,
            || map_outcome(Ok(FunctionMap::of_with_type_recovery(input.image()))),
            |probe| {
                map_outcome(FunctionMap::of_with_type_recovery_with(
                    input.image(),
                    &map_options(probe),
                ))
            },
        )
    })
}

fn function_map_of_file() -> Vec<Door> {
    over_files(|input| {
        Door::new(
            "FunctionMap::of_file_with",
            &input.name,
            || from_anyhow(FunctionMap::of_file(&input.file), map_digest),
            |probe| {
                from_anyhow(
                    FunctionMap::of_file_with(&input.file, &map_options(probe)),
                    map_digest,
                )
            },
        )
    })
}

fn type_recovery() -> Vec<Door> {
    over_native(|input| {
        Door::new(
            "rtti::recover_types_with",
            &input.name,
            || {
                from_typed(
                    rdex::rtti::recover_types_typed(input.image(), None),
                    is_rtti_cancel,
                    digest,
                )
            },
            |probe| {
                from_typed(
                    rdex::rtti::recover_types_with(input.image(), None, &recover_options(probe)),
                    is_rtti_cancel,
                    digest,
                )
            },
        )
    })
}

fn pointer_tables_over_pdata() -> Vec<Door> {
    over_native(|input| {
        Door::new(
            "pointer_tables_from_parsed_with (the .pdata functions)",
            &input.name,
            || {
                from_typed(
                    rdex::pointer_tables::pointer_tables_from_parsed(
                        &ParsedImage::new(input.image()),
                        None,
                        &input.pdata,
                    ),
                    is_table_cancel,
                    digest,
                )
            },
            |probe| {
                from_typed(
                    rdex::pointer_tables::pointer_tables_from_parsed_with(
                        &ParsedImage::new(input.image()),
                        None,
                        &input.pdata,
                        None,
                        &table_options(probe),
                    ),
                    is_table_cancel,
                    digest,
                )
            },
        )
    })
}

fn pointer_tables_without_functions() -> Vec<Door> {
    over_native(|input| {
        Door::new(
            "pointer_tables_from_parsed_with (no functions)",
            &input.name,
            || {
                from_typed(
                    rdex::pointer_tables::pointer_tables_from_parsed(
                        &ParsedImage::new(input.image()),
                        None,
                        &[],
                    ),
                    is_table_cancel,
                    digest,
                )
            },
            |probe| {
                from_typed(
                    rdex::pointer_tables::pointer_tables_from_parsed_with(
                        &ParsedImage::new(input.image()),
                        None,
                        &[],
                        None,
                        &table_options(probe),
                    ),
                    is_table_cancel,
                    digest,
                )
            },
        )
    })
}

fn no_names(_: u64) -> Option<String> {
    None
}

fn scope_seeds() -> Vec<Door> {
    over_x64(|input| {
        Door::new(
            "pe_seeds::scope_seeds_from_parsed_with",
            &input.name,
            || {
                from_anyhow(
                    rdex::pe_seeds::scope_seeds_from_parsed(
                        &ParsedImage::new(input.image()),
                        &no_names,
                    ),
                    digest,
                )
            },
            |probe| {
                from_anyhow(
                    rdex::pe_seeds::scope_seeds_from_parsed_with(
                        &ParsedImage::new(input.image()),
                        &no_names,
                        &read_options(probe),
                    ),
                    digest,
                )
            },
        )
    })
}

fn cxx_seeds() -> Vec<Door> {
    over_x64(|input| {
        Door::new(
            "pe_seeds::cxx_seeds_from_parsed_with",
            &input.name,
            || {
                from_anyhow(
                    rdex::pe_seeds::cxx_seeds_from_parsed(
                        &ParsedImage::new(input.image()),
                        &no_names,
                    ),
                    digest,
                )
            },
            |probe| {
                from_anyhow(
                    rdex::pe_seeds::cxx_seeds_from_parsed_with(
                        &ParsedImage::new(input.image()),
                        &no_names,
                        &read_options(probe),
                    ),
                    digest,
                )
            },
        )
    })
}

fn seh_targets() -> Vec<Door> {
    over_x64(|input| {
        Door::new(
            "pe_seh::read_pe_seh_targets_with_options",
            &input.name,
            || {
                from_anyhow(
                    rdex::pe_seh::read_pe_seh_targets_with(input.image(), &no_names),
                    digest,
                )
            },
            |probe| {
                from_anyhow(
                    rdex::pe_seh::read_pe_seh_targets_with_options(
                        input.image(),
                        &no_names,
                        &read_options(probe),
                    ),
                    digest,
                )
            },
        )
    })
}

fn authentihash() -> Vec<Door> {
    use rdex::pe_identity::DigestAlgorithm;
    over_files(|input| {
        Door::new(
            "pe_identity::authentihash_with (SHA-256)",
            &input.name,
            || {
                from_anyhow(
                    rdex::pe_identity::authentihash(&input.file, DigestAlgorithm::Sha256),
                    digest,
                )
            },
            |probe| {
                from_anyhow(
                    rdex::pe_identity::authentihash_with(
                        &input.file,
                        DigestAlgorithm::Sha256,
                        &read_options(probe),
                    ),
                    digest,
                )
            },
        )
    })
}

fn checksum() -> Vec<Door> {
    over_files(|input| {
        Door::new(
            "pe_image::checksum_matches_with",
            &input.name,
            || from_anyhow(rdex::pe_image::checksum_matches(&input.file), digest),
            |probe| {
                from_anyhow(
                    rdex::pe_image::checksum_matches_with(&input.file, &read_options(probe)),
                    digest,
                )
            },
        )
    })
}

/// `ByteSource::chunks_with` over a native image, with the work a caller
/// does per chunk (task FUZZ-F1 fix round 1, the R8 entry the controller's
/// addendum asks for): an ASCII strings scan of the whole image, which asks
/// the probe before every chunk. A held chunk is at most `CANCEL_CHUNK`
/// bytes, so the scan between two asks is bounded by it and not by a
/// section's size.
fn chunk_walk() -> Vec<Door> {
    over_native(|input| {
        Door::new(
            "ByteSource::chunks_with (a strings scan)",
            &input.name,
            move || strings_through_chunks(input, None),
            move |probe| strings_through_chunks(input, probe),
        )
    })
}

/// The ASCII runs of four or more printable bytes in `input`'s image,
/// walked through `chunks_with` under `probe` (never cancelled without one).
fn strings_through_chunks(input: &'static Input, probe: Option<CancelProbe>) -> Outcome {
    use rdex::facts::{ByteSource as _, Chunk};
    let Some(image) = &input.image else {
        return Outcome::Refused("the loader refuses this image".to_string());
    };
    let probe: CancelProbe = probe.unwrap_or_else(|| Arc::new(|| false));
    let (mut count, mut run) = (0u64, 0u64);
    for piece in image.chunks_with(0, image.size_of_image(), &probe) {
        let Ok(piece) = piece else {
            return Outcome::Cancelled;
        };
        match piece {
            Chunk::Held(bytes) => {
                for &byte in bytes.iter() {
                    if (0x20..0x7f).contains(&byte) {
                        run += 1;
                    } else {
                        count += u64::from(run >= 4);
                        run = 0;
                    }
                }
            }
            _ => {
                count += u64::from(run >= 4);
                run = 0;
            }
        }
    }
    count += u64::from(run >= 4);
    Outcome::Done(Digest::later(count, |count| *count))
}

fn anomalies() -> Vec<Door> {
    over_files(|input| {
        Door::new(
            "pe_anomalies::read_pe_anomalies_with",
            &input.name,
            || from_anyhow(rdex::pe_anomalies::read_pe_anomalies(&input.file), digest),
            |probe| {
                from_anyhow(
                    rdex::pe_anomalies::read_pe_anomalies_with(&input.file, &read_options(probe)),
                    digest,
                )
            },
        )
    })
}

fn image_from_memory() -> Vec<Door> {
    over_dump(|dumped, name, base| {
        let plain = dumped.clone();
        Door::new(
            "PeImage::from_mapped_memory_with",
            &format!("{name} in a full dump"),
            move || {
                from_anyhow(
                    PeImage::from_mapped_memory(&*plain.memory, base),
                    image_digest,
                )
            },
            move |probe| {
                from_anyhow(
                    PeImage::from_mapped_memory_with(&*dumped.memory, base, &read_options(probe)),
                    image_digest,
                )
            },
        )
    })
}

fn function_map_from_memory() -> Vec<Door> {
    over_dump(|dumped, name, base| {
        let plain = dumped.clone();
        Door::new(
            "FunctionMap::of_mapped_memory_with",
            &format!("{name} in a full dump"),
            move || {
                from_anyhow(
                    FunctionMap::of_mapped_memory(&*plain.memory, base, None),
                    map_digest,
                )
            },
            move |probe| {
                from_anyhow(
                    FunctionMap::of_mapped_memory_with(
                        &*dumped.memory,
                        base,
                        None,
                        &map_options(probe),
                    ),
                    map_digest,
                )
            },
        )
    })
}

fn type_recovery_from_memory() -> Vec<Door> {
    over_dump(|dumped, name, base| {
        let plain = dumped.clone();
        Door::new(
            "rtti::recover_types_from_memory_with",
            &format!("{name} in a full dump"),
            move || {
                from_typed(
                    rdex::rtti::recover_types_from_memory_typed(&*plain.memory, base, None),
                    is_rtti_cancel,
                    digest,
                )
            },
            move |probe| {
                from_typed(
                    rdex::rtti::recover_types_from_memory_with(
                        &*dumped.memory,
                        base,
                        None,
                        &recover_options(probe),
                    ),
                    is_rtti_cancel,
                    digest,
                )
            },
        )
    })
}

fn pointer_tables_from_memory() -> Vec<Door> {
    over_dump(|dumped, name, base| {
        let plain = dumped.clone();
        let pdata = rdex::read_pe_exception_directory_from_memory(&*dumped.memory, base)
            .unwrap_or_default();
        let pdata_plain = pdata.clone();
        Door::new(
            "pointer_tables_from_memory_with",
            &format!("{name} in a full dump"),
            move || {
                from_typed(
                    rdex::pointer_tables::pointer_tables_from_memory_with_diagnostics(
                        &*plain.memory,
                        base,
                        None,
                        &pdata_plain,
                    ),
                    is_table_cancel,
                    digest,
                )
            },
            move |probe| {
                from_typed(
                    rdex::pointer_tables::pointer_tables_from_memory_with(
                        &*dumped.memory,
                        base,
                        None,
                        &pdata,
                        None,
                        &table_options(probe),
                    ),
                    is_table_cancel,
                    digest,
                )
            },
        )
    })
}

fn iat_candidates() -> Vec<Door> {
    over_dump(|dumped, name, base| {
        let plain = dumped.clone();
        Door::new(
            "pe_imports_rebuild::find_iat_candidates_with",
            &format!("{name} in a full dump"),
            move || {
                let exports_of =
                    |module: u64| rdex::read_pe_exports_from_memory(&*plain.memory, module).ok();
                from_typed(
                    rdex::pe_imports_rebuild::find_iat_candidates_typed(
                        &*plain.memory,
                        base,
                        &plain.modules,
                        &exports_of,
                    ),
                    |error| {
                        matches!(
                            error,
                            rdex::pe_imports_rebuild::PeImportsRebuildError::Cancelled
                        )
                    },
                    digest,
                )
            },
            move |probe| {
                let exports_of =
                    |module: u64| rdex::read_pe_exports_from_memory(&*dumped.memory, module).ok();
                from_typed(
                    rdex::pe_imports_rebuild::find_iat_candidates_with(
                        &*dumped.memory,
                        base,
                        &dumped.modules,
                        &exports_of,
                        &read_options(probe),
                    ),
                    |error| {
                        matches!(
                            error,
                            rdex::pe_imports_rebuild::PeImportsRebuildError::Cancelled
                        )
                    },
                    digest,
                )
            },
        )
    })
}

/// Task P4: the virtual-call query's batch door. `mshtml.dll` states no RTTI
/// vtable (5 classes, none with a vtable: measured 2026-09-29), so the door
/// runs over the images with the most RTTI this host ships, `mfc140u.dll`
/// from System32 and SysWOW64 (892 classes, 762 vtables, 40,779 slots in
/// the x64 build). They are found, not pinned: the door is not in
/// `cancel_asks.expected`. The index of each image's RTTI with its code is
/// built once, outside the door (the door is the queries): every slot of
/// every class's primary vtable, and an unknown receiver (`limit` 256) at
/// each of the first 32 slots — the widest answers the index gives.
fn virtual_calls_resolve_all() -> Vec<Door> {
    use rdex::virtual_calls::{
        ClassKey, Receiver, SlotCode, SlotRef, VirtualCallIndex, VirtualCallQuery,
    };
    if dump_fixture::skip_unless_windows_x64(STRICT) {
        return Vec::new();
    }
    let mut doors = Vec::new();
    for (path, name) in [
        ("C:/Windows/System32/mfc140u.dll", "mfc140u.dll"),
        ("C:/Windows/SysWOW64/mfc140u.dll", "SysWOW64/mfc140u.dll"),
    ] {
        let file = match crate::host_files::read(path) {
            Ok(file) => file,
            Err(failure) => {
                missing(&format!("this host cannot read {failure}"));
                continue;
            }
        };
        let image = PeImage::load(&file).unwrap_or_else(|e| panic!("{path}: {e:#}"));
        let types = rdex::rtti::recover_types(&image, None).expect("the input's types");
        let index = Arc::new(
            VirtualCallIndex::builder()
                .module_with_code(&types, SlotCode::of_image(&image))
                .build(),
        );
        let mut queries = Vec::new();
        for class in &types.classes {
            let primary = class
                .vtables
                .iter()
                .map(|v| types.vtable(*v))
                .find(|v| v.subobject_offset == 0);
            let Some(primary) = primary else { continue };
            for slot in 0..primary.slots.len() as u32 {
                queries.push(VirtualCallQuery::new(
                    Receiver::Class(ClassKey::RttiName(class.raw_name.clone())),
                    SlotRef::Primary { index: slot },
                ));
            }
        }
        for slot in 0..32 {
            queries.push(VirtualCallQuery::new(
                Receiver::Unknown { limit: 256 },
                SlotRef::Primary { index: slot },
            ));
        }
        let queries = Arc::new(queries);
        let (plain_index, plain_queries) = (index.clone(), queries.clone());
        doors.push(Door::new(
            "VirtualCallIndex::resolve_all_with",
            name,
            move || {
                Outcome::Done(Digest::later(
                    plain_index.resolve_all(&plain_queries),
                    digest,
                ))
            },
            move |probe| {
                from_typed(
                    index.resolve_all_with(&queries, &read_options(probe)),
                    |_: &rdex::cancel::Cancelled| true,
                    digest,
                )
            },
        ));
    }
    doors
}

fn hidden_modules() -> Vec<Door> {
    let Some(dumped) = dumped() else {
        return Vec::new();
    };
    let plain = dumped.clone();
    vec![Door {
        dump: true,
        ..Door::new(
            "MinidumpLoader::hidden_modules_with",
            "a full dump",
            move || from_anyhow(plain.loader.hidden_modules_with_diagnostics(), digest),
            move |probe| {
                from_anyhow(
                    dumped.loader.hidden_modules_with(&read_options(probe)),
                    digest,
                )
            },
        )
    }]
}

/// Task FACADE4 (VectRE's R8 repeat): the imports of a dump module rebuilt
/// from its IAT, over every dump target. Found, not pinned: a dump of this
/// process is not the same bytes twice.
fn rebuild_imports() -> Vec<Door> {
    over_dump(|dumped, name, base| {
        let iat = rdex::pe_imports::iat_range_from_memory(&*dumped.memory, base)
            .expect("the target's headers")
            .expect("the target declares an IAT");
        let plain = dumped.clone();
        let is_cancel = |error: &rdex::pe_imports_rebuild::PeImportsRebuildError| {
            matches!(
                error,
                rdex::pe_imports_rebuild::PeImportsRebuildError::Cancelled
            )
        };
        Door::new(
            "pe_imports_rebuild::rebuild_imports_from_memory_with",
            &format!("{name} in a full dump"),
            move || {
                let exports_of =
                    |module: u64| rdex::read_pe_exports_from_memory(&*plain.memory, module).ok();
                from_typed(
                    rdex::facts::rebuild_imports_from_memory_typed(
                        &*plain.memory,
                        base,
                        iat,
                        &plain.modules,
                        &exports_of,
                    ),
                    is_cancel,
                    digest,
                )
            },
            move |probe| {
                let exports_of =
                    |module: u64| rdex::read_pe_exports_from_memory(&*dumped.memory, module).ok();
                from_typed(
                    rdex::facts::rebuild_imports_from_memory_with(
                        &*dumped.memory,
                        base,
                        iat,
                        &dumped.modules,
                        &exports_of,
                        &read_options(probe),
                    ),
                    is_cancel,
                    digest,
                )
            },
        )
    })
}

/// Task FACADE4: the delay-load imports of a dump module, likewise.
fn rebuild_delay_imports() -> Vec<Door> {
    over_dump(|dumped, name, base| {
        let plain = dumped.clone();
        let is_cancel = |error: &rdex::pe_imports_rebuild::PeImportsRebuildError| {
            matches!(
                error,
                rdex::pe_imports_rebuild::PeImportsRebuildError::Cancelled
            )
        };
        Door::new(
            "pe_imports_rebuild::rebuild_delay_imports_from_memory_with",
            &format!("{name} in a full dump"),
            move || {
                let exports_of =
                    |module: u64| rdex::read_pe_exports_from_memory(&*plain.memory, module).ok();
                from_typed(
                    rdex::facts::rebuild_delay_imports_from_memory_typed(
                        &*plain.memory,
                        base,
                        &plain.modules,
                        &exports_of,
                    ),
                    is_cancel,
                    digest,
                )
            },
            move |probe| {
                let exports_of =
                    |module: u64| rdex::read_pe_exports_from_memory(&*dumped.memory, module).ok();
                from_typed(
                    rdex::facts::rebuild_delay_imports_from_memory_with(
                        &*dumped.memory,
                        base,
                        &dumped.modules,
                        &exports_of,
                        &read_options(probe),
                    ),
                    is_cancel,
                    digest,
                )
            },
        )
    })
}

/// Task FACADE4: every thread's call stack of the full dump.
fn thread_stacks_all() -> Vec<Door> {
    let Some(dumped) = dumped() else {
        return Vec::new();
    };
    let plain = dumped.clone();
    vec![Door {
        dump: true,
        ..Door::new(
            "MinidumpLoader::thread_stacks_all_with",
            "a full dump",
            move || Outcome::Done(Digest::later(plain.loader.thread_stacks_all(256), digest)),
            move |probe| {
                from_typed(
                    dumped
                        .loader
                        .thread_stacks_all_with(256, &read_options(probe)),
                    |_: &rdex::cancel::Cancelled| true,
                    digest,
                )
            },
        )
    }]
}

/// Task MODSRC: the authoritative module set, whose expensive half is the same
/// header sweep `hidden_modules` pays for.
fn module_set() -> Vec<Door> {
    let Some(dumped) = dumped() else {
        return Vec::new();
    };
    let plain = dumped.clone();
    vec![Door {
        dump: true,
        ..Door::new(
            "MinidumpLoader::module_set_with",
            "a full dump",
            move || from_anyhow(plain.loader.module_set(), digest),
            move |probe| from_anyhow(dumped.loader.module_set_with(&read_options(probe)), digest),
        )
    }]
}

/// Task K1: every heap of the dump, walked from its own metadata.
fn dump_heaps() -> Vec<Door> {
    let Some(dumped) = dumped() else {
        return Vec::new();
    };
    let plain = dumped.clone();
    vec![Door {
        dump: true,
        ..Door::new(
            "dump_heap::walk_dump_heaps",
            "a full dump",
            move || {
                from_typed(
                    rdex::dump_heap::walk_dump_heaps(
                        &plain.loader,
                        &rdex::dump_heap::HeapWalkOptions::new(),
                    ),
                    |_| true,
                    digest,
                )
            },
            move |probe| {
                from_typed(
                    rdex::dump_heap::walk_dump_heaps(
                        &dumped.loader,
                        &rdex::dump_heap::HeapWalkOptions::from(&read_options(probe)),
                    ),
                    |_| true,
                    digest,
                )
            },
        )
    }]
}

/// Task K2: the object census of the dump, over heaps walked once before
/// any timed call (the heap walk is its own door, [`dump_heaps`]).
fn census_of_dump() -> Vec<Door> {
    let Some(dumped) = dumped() else {
        return Vec::new();
    };
    let heaps = Arc::new(
        rdex::dump_heap::walk_dump_heaps(&dumped.loader, &rdex::dump_heap::HeapWalkOptions::new())
            .expect("a walk without a probe is never cancelled"),
    );
    let census_options = |probe: Option<CancelProbe>| match probe {
        Some(probe) => rdex::objects::CensusOptions::new().with_cancel(probe),
        None => rdex::objects::CensusOptions::new(),
    };
    let (plain, plain_heaps) = (dumped.clone(), heaps.clone());
    vec![Door {
        dump: true,
        ..Door::new(
            "objects::census_of_dump",
            "a full dump",
            move || {
                from_typed(
                    rdex::objects::census_of_dump(
                        &plain.loader,
                        &plain_heaps,
                        &rdex::objects::CensusOptions::new(),
                    ),
                    |_| true,
                    digest,
                )
            },
            move |probe| {
                from_typed(
                    rdex::objects::census_of_dump(&dumped.loader, &heaps, &census_options(probe)),
                    |_| true,
                    digest,
                )
            },
        )
    }]
}

/// Task K3h: the data map of an image file (task K3b's first door), with
/// nothing handed in, so every reader it runs — type recovery, the function
/// map, the pointer-table scan, its own sources, the CRT search and its
/// emulation certificates, the initializer search, the arbiter — runs under
/// the one probe.
fn data_map_of_file() -> Vec<Door> {
    use rdex::data_map::{DataMapInputs, data_map};
    over_native(|input| {
        Door::new(
            "data_map::data_map",
            &input.name,
            || {
                data_map_outcome(data_map(
                    &ParsedImage::new(input.image()),
                    &DataMapInputs::new(),
                    &data_map_options(None),
                ))
            },
            |probe| {
                data_map_outcome(data_map(
                    &ParsedImage::new(input.image()),
                    &DataMapInputs::new(),
                    &data_map_options(probe),
                ))
            },
        )
    })
}

/// Task K3h: the data map of an image mapped in memory (VectRE sign-off item
/// 8): the input images as the full dump holds them.
fn data_map_of_memory() -> Vec<Door> {
    use rdex::data_map::{DataMapInputs, data_map_of_memory};
    over_dump(|dumped, name, base| {
        let plain = dumped.clone();
        Door::new(
            "data_map::data_map_of_memory",
            &format!("{name} in a full dump"),
            move || {
                data_map_outcome(data_map_of_memory(
                    &*plain.memory,
                    base,
                    &DataMapInputs::new(),
                    &data_map_options(None),
                ))
            },
            move |probe| {
                data_map_outcome(data_map_of_memory(
                    &*dumped.memory,
                    base,
                    &DataMapInputs::new(),
                    &data_map_options(probe),
                ))
            },
        )
    })
}

/// Task K3h: the data map of a module of a dump (task K3g's door): the
/// static map from the module's file, then each item's value read from the
/// dump and compared with the file, and the onexit table. No census is
/// joined: the census is its own door ([`census_of_dump`]).
fn data_map_of_dump_module() -> Vec<Door> {
    use rdex::data_map::data_map_of_dump_module;
    over_dump(|dumped, name, base| {
        let set = dumped
            .loader
            .module_set()
            .expect("the dump's module set, read without a probe");
        let module = Arc::new(
            set.modules
                .into_iter()
                .find(|m| m.base == base)
                .unwrap_or_else(|| panic!("the module set holds {name} at {base:#x}")),
        );
        let (plain, plain_module) = (dumped.clone(), module.clone());
        Door::new(
            "data_map::data_map_of_dump_module",
            &format!("{name} in a full dump"),
            move || {
                data_map_outcome(data_map_of_dump_module(
                    &plain.loader,
                    &plain_module,
                    None,
                    &data_map_options(None),
                ))
            },
            move |probe| {
                data_map_outcome(data_map_of_dump_module(
                    &dumped.loader,
                    &module,
                    None,
                    &data_map_options(probe),
                ))
            },
        )
    })
}

// ===========================================================================
// The tests: two per door
// ===========================================================================

/// The two tests of a door family: see the module doc.
macro_rules! door_tests {
    ($doors:ident, $unchanged:ident, $latency:ident) => {
        #[test]
        fn $unchanged() {
            for door in $doors() {
                unchanged_and_never_partial(&door);
            }
        }

        #[test]
        #[cfg_attr(
            debug_assertions,
            ignore = "latency is measured in release, on a host nothing else measures on: cargo xtask host-lock -- cargo test --release -p rdex --test cancel_latency -- --nocapture --test-threads 1"
        )]
        fn $latency() {
            let _serial = serial();
            for door in $doors() {
                stops_within_the_bound(&door);
            }
        }
    };
}

#[cfg(feature = "oracle")]
#[test]
fn function_probe_with_is_unchanged_and_never_partial() {
    for door in function_probe_doors() {
        unchanged_and_never_partial(&door);
    }
}

#[cfg(feature = "oracle")]
#[test]
#[cfg_attr(
    debug_assertions,
    ignore = "release cancellation measurement: cargo xtask host-lock -- cargo test --release -p rdex --features oracle --test cancel_latency function_probe_with_stops_within_100_ms -- --nocapture --test-threads 1"
)]
fn function_probe_with_stops_within_100_ms() {
    let _serial = serial();
    for door in function_probe_doors() {
        stops_within_the_bound(&door);
    }
}

#[cfg(feature = "emulate")]
#[test]
fn emulate_call_is_unchanged_and_never_partial() {
    for door in emulate_doors() {
        unchanged_and_never_partial(&door);
    }
}

#[cfg(feature = "emulate")]
#[test]
#[cfg_attr(
    debug_assertions,
    ignore = "release cancellation measurement: cargo xtask host-lock -- cargo test --release -p rdex --features oracle --test cancel_latency emulate_call_stops_within_100_ms -- --nocapture --test-threads 1"
)]
fn emulate_call_stops_within_100_ms() {
    let _serial = serial();
    for door in emulate_doors() {
        stops_within_the_bound(&door);
    }
}

door_tests!(
    function_map_of,
    function_map_of_is_unchanged_and_never_partial,
    function_map_of_stops_within_100_ms
);
door_tests!(
    function_map_at_maximum_work_scale,
    function_map_at_maximum_work_scale_is_unchanged_and_never_partial,
    function_map_at_maximum_work_scale_stops_within_100_ms
);

/// The door above measures the scale only while its input spends it: a seed
/// that stopped short of the default's limits would keep that door green and
/// say nothing. Counted, so it holds in every build.
#[test]
fn the_maximum_scale_door_spends_the_scaled_limits() {
    let build = |options: FunctionMapOptions| {
        FunctionMap::of_file_with(scaled_seed(), &options.with_x86_discovery_trace())
            .expect("no probe was given")
    };
    let default = build(FunctionMapOptions::new());
    let scaled = build(scaled_map_options(None));
    let default = default.x86_discovery_trace().expect("asked for");
    let scaled = scaled.x86_discovery_trace().expect("asked for");
    assert_eq!(scaled.work_scale, MAX_X86_WORK_SCALE);
    assert!(
        default.bounds["instruction_visits"].bound,
        "the seed is no longer cut at the default"
    );
    for row in ["instruction_visits", "relation_visits"] {
        let (used, limit) = (scaled.bounds[row].used, default.bounds[row].limit);
        assert!(
            used > limit,
            "{row}: {used} at the scale is within the default's limit of {limit}"
        );
    }
    let entries = &scaled.bounds["relation_entries"];
    assert!(
        entries.bound,
        "the run no longer ends on a scaled limit: {entries:?}"
    );
    assert_eq!(
        entries.limit,
        default.bounds["relation_entries"].limit * u64::from(MAX_X86_WORK_SCALE)
    );
}

door_tests!(
    function_map_of_parsed,
    function_map_of_parsed_is_unchanged_and_never_partial,
    function_map_of_parsed_stops_within_100_ms
);
door_tests!(
    function_map_of_with_type_recovery,
    function_map_of_with_type_recovery_is_unchanged_and_never_partial,
    function_map_of_with_type_recovery_stops_within_100_ms
);
door_tests!(
    function_map_of_file,
    function_map_of_file_is_unchanged_and_never_partial,
    function_map_of_file_stops_within_100_ms
);
door_tests!(
    type_recovery,
    type_recovery_is_unchanged_and_never_partial,
    type_recovery_stops_within_100_ms
);
door_tests!(
    pointer_tables_over_pdata,
    pointer_tables_over_pdata_is_unchanged_and_never_partial,
    pointer_tables_over_pdata_stops_within_100_ms
);
door_tests!(
    pointer_tables_without_functions,
    pointer_tables_without_functions_is_unchanged_and_never_partial,
    pointer_tables_without_functions_stops_within_100_ms
);
door_tests!(
    scope_seeds,
    scope_seeds_is_unchanged_and_never_partial,
    scope_seeds_stops_within_100_ms
);
door_tests!(
    cxx_seeds,
    cxx_seeds_is_unchanged_and_never_partial,
    cxx_seeds_stops_within_100_ms
);
door_tests!(
    seh_targets,
    seh_targets_is_unchanged_and_never_partial,
    seh_targets_stops_within_100_ms
);
door_tests!(
    authentihash,
    authentihash_is_unchanged_and_never_partial,
    authentihash_stops_within_100_ms
);
door_tests!(
    checksum,
    checksum_is_unchanged_and_never_partial,
    checksum_stops_within_100_ms
);
door_tests!(
    anomalies,
    anomalies_is_unchanged_and_never_partial,
    anomalies_stops_within_100_ms
);
door_tests!(
    image_from_memory,
    image_from_memory_is_unchanged_and_never_partial,
    image_from_memory_stops_within_100_ms
);
door_tests!(
    function_map_from_memory,
    function_map_from_memory_is_unchanged_and_never_partial,
    function_map_from_memory_stops_within_100_ms
);
door_tests!(
    type_recovery_from_memory,
    type_recovery_from_memory_is_unchanged_and_never_partial,
    type_recovery_from_memory_stops_within_100_ms
);
door_tests!(
    pointer_tables_from_memory,
    pointer_tables_from_memory_is_unchanged_and_never_partial,
    pointer_tables_from_memory_stops_within_100_ms
);
door_tests!(
    iat_candidates,
    iat_candidates_is_unchanged_and_never_partial,
    iat_candidates_stops_within_100_ms
);
door_tests!(
    hidden_modules,
    hidden_modules_is_unchanged_and_never_partial,
    hidden_modules_stops_within_100_ms
);
door_tests!(
    module_set,
    module_set_is_unchanged_and_never_partial,
    module_set_stops_within_100_ms
);
door_tests!(
    rebuild_imports,
    rebuild_imports_is_unchanged_and_never_partial,
    rebuild_imports_stops_within_100_ms
);
door_tests!(
    rebuild_delay_imports,
    rebuild_delay_imports_is_unchanged_and_never_partial,
    rebuild_delay_imports_stops_within_100_ms
);
door_tests!(
    thread_stacks_all,
    thread_stacks_all_is_unchanged_and_never_partial,
    thread_stacks_all_stops_within_100_ms
);
door_tests!(
    dump_heaps,
    dump_heaps_is_unchanged_and_never_partial,
    dump_heaps_stops_within_100_ms
);
door_tests!(
    census_of_dump,
    census_of_dump_is_unchanged_and_never_partial,
    census_of_dump_stops_within_100_ms
);
door_tests!(
    data_map_of_file,
    data_map_of_file_is_unchanged_and_never_partial,
    data_map_of_file_stops_within_100_ms
);
door_tests!(
    data_map_of_memory,
    data_map_of_memory_is_unchanged_and_never_partial,
    data_map_of_memory_stops_within_100_ms
);
door_tests!(
    data_map_of_dump_module,
    data_map_of_dump_module_is_unchanged_and_never_partial,
    data_map_of_dump_module_stops_within_100_ms
);
door_tests!(
    virtual_calls_resolve_all,
    virtual_calls_resolve_all_is_unchanged_and_never_partial,
    virtual_calls_resolve_all_stops_within_100_ms
);

// ===========================================================================
// The probe's cost, and the options' shape
// ===========================================================================

/// What a never-cancelling probe costs a `mshtml.dll` build in wall-clock
/// time: the same build with and without a probe, interleaved rounds, the
/// fastest of each compared. A **measurement**, printed and recorded in
/// HANDOFF §7, never asserted (fix round 1, F4): the quantity is about
/// 0.01 % and a non-idle host's noise is 1–2 %, so an assertion here was a
/// coin toss. The assertion is `the_asks_cost_under_one_percent_of_each_run`,
/// counted.
#[test]
#[ignore = "a measurement: cargo test --release -p rdex --test cancel_latency -- --ignored --nocapture measure_the_probe_cost"]
fn measure_the_probe_cost() {
    let _serial = serial();
    let Some(input) = inputs().iter().find(|input| input.name == "mshtml.dll") else {
        return;
    };
    // Fifteen, not nine: in one of two full-suite runs nine rounds each
    // left 1.6 % between the fastest of the two on a host that was not idle,
    // where run alone the same build measured 0.02 to 0.17 % (task R8).
    const ROUNDS: usize = 15;
    let flag = Arc::new(AtomicBool::new(false));
    let options = FunctionMapOptions::new().with_cancel(probe_from_flag(flag));
    let parsed = ParsedImage::new(input.image());
    let time = |f: &dyn Fn()| {
        let start = Instant::now();
        f();
        start.elapsed()
    };
    let plain = || drop(FunctionMap::of_parsed(&parsed, None));
    let probed = || drop(FunctionMap::of_parsed_with(&parsed, None, &options));
    // One of each first, so both paths are warm.
    plain();
    probed();
    let mut without: Vec<Duration> = Vec::new();
    let mut with: Vec<Duration> = Vec::new();
    for round in 0..ROUNDS {
        if round % 2 == 0 {
            without.push(time(&plain));
            with.push(time(&probed));
        } else {
            with.push(time(&probed));
            without.push(time(&plain));
        }
    }
    without.sort();
    with.sort();
    let (fast_without, fast_with) = (without[0], with[0]);
    let cost = (fast_with.as_secs_f64() - fast_without.as_secs_f64()) / fast_without.as_secs_f64();
    eprintln!(
        "PROBE COST FunctionMap::of_parsed on mshtml.dll: fastest of {ROUNDS} without {:.1} ms, with a probe {:.1} ms ({:+.2} %); medians {:.1} ms and {:.1} ms",
        fast_without.as_secs_f64() * 1e3,
        fast_with.as_secs_f64() * 1e3,
        cost * 100.0,
        without[ROUNDS / 2].as_secs_f64() * 1e3,
        with[ROUNDS / 2].as_secs_f64() * 1e3,
    );
}

/// The options are what the R9 design's I12 decided: owned, so they can
/// live in a salsa input — `'static + Send + Sync + Clone + Default`.
#[test]
fn every_options_type_is_an_owned_shareable_value() {
    fn pinned<T: 'static + Send + Sync + Clone + Default>() {}
    pinned::<FunctionMapOptions>();
    pinned::<PointerTableOptions>();
    pinned::<ReadOptions>();
    pinned::<RecoverOptions>();
    pinned::<rdex::dump_heap::HeapWalkOptions>();
    pinned::<rdex::dump_heap::HeapWalkLimits>();
    fn shareable<T: 'static + Send + Sync>() {}
    shareable::<CancelProbe>();
    shareable::<rdex::cancel::Cancelled>();
    // The answer a walk keeps, shared between a tab's threads (K1 fix
    // round 1, VectRE's condition), and what a lookup lends.
    shareable::<rdex::dump_heap::DumpHeaps>();
    fn lent<T: Send + Sync>() {}
    lent::<rdex::dump_heap::HeapPlace<'static>>();
}

/// The one-line adapter: an `Arc<AtomicBool>` token is a probe.
#[test]
fn an_atomic_flag_is_a_probe_in_one_line() {
    let flag = Arc::new(AtomicBool::new(false));
    let probe = probe_from_flag(flag.clone());
    assert!(!probe());
    flag.store(true, Ordering::Relaxed);
    assert!(probe());
}

// ===========================================================================
// The instrument that decided the scope
// ===========================================================================

/// The wall time of every public reader that could be long, uncancelled, on
/// the inputs above: what chose the doors (the task R8 report's table).
/// Everything over 100 ms on some input got a cancellable door; everything
/// else is under it with its input named. Not a check: run it by hand.
#[test]
#[ignore = "an instrument: cargo test --release -p rdex --test cancel_latency -- --ignored --nocapture measure_every_candidate"]
fn measure_every_candidate_reader() {
    fn time<T>(label: &str, input: &str, f: impl FnOnce() -> T) {
        let start = Instant::now();
        let out = f();
        let took = start.elapsed();
        drop(out);
        eprintln!(
            "SCOPE {:>9.1} ms  {label} on {input}",
            took.as_secs_f64() * 1e3
        );
    }
    for input in inputs().iter().filter(|input| input.kind != Kind::Managed) {
        let n = input.name.as_str();
        time("PeImage::load", n, || PeImage::load(&input.file).is_ok());
        time("ParsedImage: every cached directory", n, || {
            let parsed = ParsedImage::new(input.image());
            (
                parsed.exception_directory().is_ok(),
                parsed.exports().is_ok(),
                parsed.imports_with_notes().is_ok(),
                parsed.delay_imports().is_ok(),
            )
        });
        time("FunctionMap::of", n, || {
            FunctionMap::of(input.image(), None)
        });
        time("FunctionMap::of_file", n, || {
            FunctionMap::of_file(&input.file).is_ok()
        });
        time("rtti::recover_types", n, || {
            rdex::rtti::recover_types(input.image(), None).is_ok()
        });
        time("pointer_tables_with_diagnostics", n, || {
            rdex::pointer_tables::pointer_tables_with_diagnostics(input.image(), None, &input.pdata)
                .is_ok()
        });
        time("pe_seeds::scope_seeds", n, || {
            rdex::pe_seeds::scope_seeds(input.image(), &no_names).is_ok()
        });
        time("pe_seeds::cxx_seeds", n, || {
            rdex::pe_seeds::cxx_seeds(input.image(), &no_names).is_ok()
        });
        time("pe_seeds::entry_points_with_diagnostics", n, || {
            rdex::pe_seeds::entry_points_with_diagnostics(input.image()).is_ok()
        });
        time("pe_seh::read_pe_seh_targets", n, || {
            rdex::pe_seh::read_pe_seh_targets(input.image()).is_ok()
        });
        time("pe_identity::authentihash (SHA-256)", n, || {
            rdex::pe_identity::authentihash(&input.file, rdex::pe_identity::DigestAlgorithm::Sha256)
                .is_ok()
        });
        time("pe_identity::authentihash (SHA-1)", n, || {
            rdex::pe_identity::authentihash(&input.file, rdex::pe_identity::DigestAlgorithm::Sha1)
                .is_ok()
        });
        time("pe_identity::imphash", n, || {
            rdex::pe_identity::imphash(input.image()).is_ok()
        });
        time("pe_image::checksum_matches", n, || {
            rdex::pe_image::checksum_matches(&input.file).is_ok()
        });
        time("pe_image::overlay", n, || {
            rdex::pe_image::overlay(&input.file).is_ok()
        });
        time("pe_anomalies::read_pe_anomalies", n, || {
            rdex::pe_anomalies::read_pe_anomalies(&input.file).is_ok()
        });
        time("pe_security::security_features", n, || {
            rdex::pe_security::security_features(&input.file).is_ok()
        });
        time("pe_dvrt::read_dynamic_relocation_table", n, || {
            rdex::pe_dvrt::read_dynamic_relocation_table(&input.file).is_ok()
        });
        time("pe_rich::read_rich_header", n, || {
            rdex::pe_rich::read_rich_header(&input.file).is_some()
        });
        time("pe_certificates::read_pe_certificates", n, || {
            rdex::read_pe_certificates(&input.file).is_ok()
        });
        time("pe_resources::embedded_images", n, || {
            rdex::pe_resources::embedded_images(input.image()).is_ok()
        });
        time("pe_debug::read_pe_debug_directory", n, || {
            rdex::read_pe_debug_directory(input.image()).is_ok()
        });
        time("pe_load_config::read_guard_cf_function_table", n, || {
            rdex::pe_load_config::read_guard_cf_function_table(input.image()).is_ok()
        });
        time("pe_relocations::relocation_blocks", n, || {
            rdex::pe_relocations::relocation_blocks(input.image()).is_ok()
        });
        time(
            "FunctionMap::of_managed (a native image: its header)",
            n,
            || FunctionMap::of_managed(&input.file).is_ok(),
        );
    }
    let Some(dumped) = dumped() else {
        return;
    };
    time("MinidumpLoader::load", "the full dump", || {
        MinidumpLoader::load(full_dump().unwrap()).is_ok()
    });
    time("MinidumpLoader::captured_regions", "the full dump", || {
        dumped.loader.captured_regions().count()
    });
    time(
        "MinidumpLoader::hidden_modules_with_diagnostics",
        "the full dump",
        || dumped.loader.hidden_modules_with_diagnostics().is_ok(),
    );
    time(
        "MinidumpLoader::thread_stacks_all(256)",
        "the full dump",
        || dumped.loader.thread_stacks_all(256).len(),
    );
    time("MinidumpLoader::crash_summary", "the full dump", || {
        dumped.loader.crash_summary().is_some()
    });
    for (name, base) in &dumped.targets {
        let memory = &*dumped.memory;
        time("PeImage::from_mapped_memory", name, || {
            PeImage::from_mapped_memory(memory, *base).is_ok()
        });
        time("FunctionMap::of_mapped_memory", name, || {
            FunctionMap::of_mapped_memory(memory, *base, None).is_ok()
        });
        time("rtti::recover_types_from_memory", name, || {
            rdex::rtti::recover_types_from_memory(memory, *base, None).is_ok()
        });
        let exports_of = |module: u64| rdex::read_pe_exports_from_memory(memory, module).ok();
        time("pe_imports_rebuild::find_iat_candidates", name, || {
            rdex::pe_imports_rebuild::find_iat_candidates(
                memory,
                *base,
                &dumped.modules,
                &exports_of,
            )
            .is_ok()
        });
        if let Ok(Some(iat)) = rdex::pe_imports::iat_range_from_memory(memory, *base) {
            time(
                "pe_imports_rebuild::rebuild_imports_from_memory",
                name,
                || {
                    rdex::pe_imports_rebuild::rebuild_imports_from_memory(
                        memory,
                        *base,
                        iat,
                        &dumped.modules,
                        &exports_of,
                    )
                    .is_ok()
                },
            );
        }
        let pdata =
            rdex::read_pe_exception_directory_from_memory(memory, *base).unwrap_or_default();
        time("pointer_tables_from_memory_with_diagnostics", name, || {
            rdex::pointer_tables::pointer_tables_from_memory_with_diagnostics(
                memory, *base, None, &pdata,
            )
            .is_ok()
        });
    }
}

/// Where the largest gaps between two asks are in the code (fix round 4):
/// the re-review's technique — a backtrace at each of the two asks that
/// bound a gap — made one run and repeatable, so a stretch is named by the
/// lines that end it rather than guessed from a phase.
///
/// Every ask captures `Backtrace::force_capture()` (unresolved, a stack
/// walk); the gap is measured from the moment the previous ask's capture
/// had finished to the moment this ask was entered, so the capture's own
/// cost is outside every gap. The `RDEX_CANCEL_WHERE_TOP` largest gaps
/// (default 6) are kept with both backtraces and printed as the `rdex/src`
/// frames of each end, innermost first: the stretch runs from the line the
/// first names to the line the second names. The gap is the any-thread one
/// (in VectRE's shape, one thread, it is the only one; under `parallel` it is
/// the figure `stops_within_the_bound` asserts). A release build has
/// `debug = true`, so the frames resolve to file and line. Each gap whose two
/// asks were on one thread carries that thread's CPU time over it (the
/// cycle clock, capped at the gap): equal to the gap, the whole stretch was
/// the code's own work; far below it, the host held the thread off.
///
/// `RDEX_CANCEL_WHERE_TALLY=1` also counts the asks per site (its two
/// innermost `rdex/src` frames past the ask plumbing): which checkpoints a
/// moved count in `cancel_asks.expected` came from.
///
/// `RDEX_CANCEL_WHERE` picks the doors by a substring of their name
/// (default `pointer_tables`); each runs once unmeasured, then once
/// recorded.
#[test]
#[ignore = "an instrument: RDEX_CANCEL_WHERE=<door substring> cargo test --release -p rdex --test cancel_latency -- --ignored --nocapture where_the_largest_gaps_are"]
fn where_the_largest_gaps_are() {
    use std::backtrace::Backtrace;
    struct Gap {
        gap: Duration,
        ask: usize,
        same_thread: bool,
        /// The asking thread's CPU time over the gap, when both ends were
        /// on it (the cycle clock, as in `recorded_run`).
        cpu: Option<Duration>,
        from: Arc<Backtrace>,
        to: Arc<Backtrace>,
    }
    struct Seen {
        start: Instant,
        last_out: Duration,
        last: Option<(Arc<Backtrace>, std::thread::ThreadId, Option<u64>)>,
        count: usize,
        top: Vec<Gap>,
        /// Every ask's trace, for `RDEX_CANCEL_WHERE_TALLY`.
        every: Vec<Arc<Backtrace>>,
    }
    let pick = std::env::var("RDEX_CANCEL_WHERE").unwrap_or_else(|_| "pointer_tables".into());
    let keep: usize = std::env::var("RDEX_CANCEL_WHERE_TOP")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(6);
    let frames = |trace: &Backtrace| -> Vec<String> {
        let text = trace.to_string();
        let lines: Vec<&str> = text.lines().collect();
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            let line = line.trim();
            let Some(at) = line.strip_prefix("at ") else {
                continue;
            };
            // rdex's own frames: the package compiles with paths relative
            // to its manifest (`.\src\…`), a workspace build with the
            // package's directory in front.
            let at = at.replace('\\', "/");
            let at = match at.strip_prefix("./src/") {
                Some(rest) => format!("rdex/src/{rest}"),
                None => at,
            };
            let Some(from) = at.find("rdex/src/") else {
                continue;
            };
            let symbol = lines[..i]
                .iter()
                .rev()
                .map(|l| l.trim())
                .find(|l| !l.starts_with("at "))
                .map(|l| l.split_once(": ").map_or(l, |(_, s)| s))
                .unwrap_or("?");
            let symbol = symbol.rsplit("::").take(2).collect::<Vec<_>>();
            out.push(format!(
                "{} ({})",
                &at[from..],
                symbol.into_iter().rev().collect::<Vec<_>>().join("::")
            ));
        }
        out.dedup();
        out
    };
    // How many asks each site made, by its innermost `rdex/src` frames:
    // what attributes a moved count in `cancel_asks.expected` to the
    // checkpoints that moved it (fix round 4).
    let tally = std::env::var_os("RDEX_CANCEL_WHERE_TALLY").is_some();
    let _serial = serial();
    let families = [
        every_door as fn() -> Vec<Door>,
        image_from_memory,
        function_map_from_memory,
        type_recovery_from_memory,
        pointer_tables_from_memory,
        iat_candidates,
        rebuild_imports,
        rebuild_delay_imports,
        thread_stacks_all,
        hidden_modules,
        census_of_dump,
        module_set,
        data_map_of_memory,
        data_map_of_dump_module,
    ];
    for door in families
        .into_iter()
        .flat_map(|family| family())
        .filter(|door| door.name.contains(&pick))
    {
        drop((door.with)(None));
        reaper_idle();
        let seen = Arc::new(Mutex::new(Seen {
            start: Instant::now(),
            last_out: Duration::ZERO,
            last: None,
            count: 0,
            top: Vec::new(),
            every: Vec::new(),
        }));
        let inside = seen.clone();
        let probe: CancelProbe = Arc::new(move || {
            let entered = Instant::now();
            let cycles_in = thread_cycles();
            let trace = Arc::new(Backtrace::force_capture());
            let this = std::thread::current().id();
            let mut seen = inside
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let gap = entered
                .saturating_duration_since(seen.start)
                .saturating_sub(seen.last_out);
            seen.count += 1;
            if let Some((from, thread, cycles_out)) = seen.last.clone()
                && (seen.top.len() < keep || seen.top.last().is_some_and(|g| gap > g.gap))
            {
                let ask = seen.count;
                seen.top.push(Gap {
                    gap,
                    ask,
                    same_thread: thread == this,
                    cpu: match (cycles_in, cycles_out) {
                        (Some(now), Some(then)) if thread == this => {
                            cycles_to_cpu(now.saturating_sub(then)).map(|cpu| cpu.min(gap))
                        }
                        _ => None,
                    },
                    from,
                    to: trace.clone(),
                });
                seen.top.sort_by_key(|gap| std::cmp::Reverse(gap.gap));
                seen.top.truncate(keep);
            }
            if tally {
                seen.every.push(trace.clone());
            }
            seen.last = Some((trace, this, thread_cycles()));
            seen.last_out = seen.start.elapsed();
            false
        });
        seen.lock().unwrap().start = Instant::now();
        let start = Instant::now();
        drop((door.with)(Some(probe)));
        let total = start.elapsed();
        let seen = seen.lock().unwrap();
        eprintln!(
            "WHERE [{SHAPE}] {}: run {:.1} ms (the captures included), {} asks",
            door.name,
            total.as_secs_f64() * 1e3,
            seen.count
        );
        if tally {
            let mut sites: std::collections::BTreeMap<String, usize> =
                std::collections::BTreeMap::new();
            for trace in &seen.every {
                // The plumbing every ask goes through is not a site.
                let named: Vec<String> = frames(trace)
                    .into_iter()
                    .filter(|frame| {
                        ![
                            "(Checkpoint::poll)",
                            "(Checkpoint::check)",
                            "(Stride::tick)",
                            "(Stride::tick_by)",
                        ]
                        .iter()
                        .any(|plumbing| frame.ends_with(plumbing))
                    })
                    .collect();
                *sites
                    .entry(named.into_iter().take(2).collect::<Vec<_>>().join(" <- "))
                    .or_default() += 1;
            }
            for (site, asks) in &sites {
                eprintln!("  TALLY {asks:>7} {site}");
            }
        }
        for gap in &seen.top {
            eprintln!(
                "  {:.1} ms{}, ask {} -> {}{}",
                gap.gap.as_secs_f64() * 1e3,
                match gap.cpu {
                    Some(cpu) => format!(" ({:.1} CPU)", cpu.as_secs_f64() * 1e3),
                    None => String::new(),
                },
                gap.ask - 1,
                gap.ask,
                if gap.same_thread {
                    ""
                } else {
                    " (another thread)"
                }
            );
            for (end, trace) in [("from", &gap.from), ("to", &gap.to)] {
                let named = frames(trace);
                if std::env::var_os("RDEX_CANCEL_WHERE_RAW").is_some() {
                    eprintln!("{trace}");
                }
                eprintln!(
                    "    {end}: {}",
                    if named.is_empty() {
                        "(no rdex/src frame)".to_string()
                    } else {
                        named.into_iter().take(4).collect::<Vec<_>>().join(" <- ")
                    }
                );
            }
        }
    }
}

// ===========================================================================
// The ask counts, blessed — what the gate sees of the checkpoints
// ===========================================================================

/// Every door family over the image files, for the ask-count authority.
fn every_door() -> Vec<Door> {
    [
        function_map_of as fn() -> Vec<Door>,
        #[cfg(feature = "oracle")]
        function_probe_doors,
        function_map_of_parsed,
        function_map_of_with_type_recovery,
        function_map_of_file,
        type_recovery,
        pointer_tables_over_pdata,
        pointer_tables_without_functions,
        scope_seeds,
        cxx_seeds,
        seh_targets,
        authentihash,
        checksum,
        anomalies,
        chunk_walk,
        data_map_of_file,
    ]
    .into_iter()
    .flat_map(|family| family())
    .collect()
}

/// The authority: `rdex/tests/cancel_asks.expected`.
const ASKS_EXPECTED: &str = "tests/cancel_asks.expected";

/// Regenerates [`ASKS_EXPECTED`] after a deliberate change.
const ASKS_BLESS: &str = "RDEX_CANCEL_ASKS_BLESS";

/// The files that hold the checkpoints: a change to any of them without a
/// re-bless is red (fix round 1, F2 — the engine-digest pattern of
/// `remu64/benches/perf.recorded`).
const CHECKPOINT_SOURCES: &[&str] = &[
    "src/byte_source.rs",
    "src/cancel.rs",
    // Task K3h: the data map's checkpoints (its file door is pinned).
    "src/data_map.rs",
    "src/data_map/arbiter.rs",
    "src/data_map/certificate.rs",
    "src/data_map/crt.rs",
    "src/data_map/dump.rs",
    "src/data_map/globals.rs",
    "src/data_map/references.rs",
    "src/data_map/sources.rs",
    "src/function_map.rs",
    "src/function_map/discovery.rs",
    "src/function_map/fingerprint.rs",
    // Task X86-RECALL C1 (audit X3): x86 discovery's checkpoints, and those
    // of the readers it calls (EH4 and FuncInfo, the IAT intervals).
    // `validation.rs` ticks only in the tests and the private validation
    // build; it is listed so that every file of the tree that ticks is.
    "src/function_map/x86.rs",
    "src/function_map/x86/components.rs",
    "src/function_map/x86/judgement.rs",
    "src/function_map/x86/levels.rs",
    "src/function_map/x86/nodes.rs",
    "src/function_map/x86/r4.rs",
    // Task X86-BOUNDS-a: the register-switch guard search ticks per decode.
    "src/function_map/x86/reg_switch.rs",
    "src/function_map/x86/relations.rs",
    // Task X86-SUITE: the owned-source walks tick since `6821451e`.
    "src/function_map/x86/sources.rs",
    "src/function_map/x86/support.rs",
    "src/function_map/x86/validation.rs",
    "src/function_map/x86/views.rs",
    "src/pe_seh_x86.rs",
    "src/loader_written.rs",
    "src/minidump_modules.rs",
    // Task MODSRC: the module set's own checkpoints, in a submodule of
    // `minidump_modules` rather than in it.
    "src/minidump_modules/module_set.rs",
    "src/pe_anomalies.rs",
    "src/pe_identity.rs",
    "src/pe_image.rs",
    "src/pe_imports_rebuild.rs",
    "src/pe_seeds.rs",
    "src/pe_seh.rs",
    "src/pointer_tables.rs",
    "src/pointer_tables/com.rs",
    "src/pointer_tables/jump.rs",
    "src/pointer_tables/scan.rs",
    "src/rtti/itanium.rs",
    "src/rtti/mod.rs",
    "src/rtti/msvc.rs",
    "src/rtti/rust.rs",
    "src/rtti/scan.rs",
    // Task R22 S1: the certificate sandbox's run stride, moved out of
    // `data_map/certificate.rs`.
    "src/sandbox.rs",
    "src/virtual_calls.rs",
];

/// Task X86-RECALL C1 (audit X3): every file of the function map's tree
/// that ticks a stride or polls a checkpoint, and every reader x86
/// discovery calls that does, is in [`CHECKPOINT_SOURCES`], so a checkpoint
/// added or moved there moves the digest the asks authority pins. Before
/// this, x86 discovery's eight ticking files were missing from the list,
/// and its edits moved the asks with no digest change. Test files are
/// exempt: they are not built into the doors measured.
#[test]
fn every_function_map_file_that_ticks_is_a_checkpoint_source() {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())) {
            let path = entry.expect("a directory entry").path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = vec![root.join("src/function_map.rs")];
    walk(&root.join("src/function_map"), &mut files);
    // C1b part 3 (review finding 10): the readers x86 discovery calls are
    // derived from its sources, not named here: the file of every `crate::`
    // module (and submodule) its non-test files name. A ticking reader it
    // starts to call is then checked like its own files. C1c part 4: the
    // derivation follows those readers' own `crate::` paths in turn, to a
    // fixed point, so a ticking reader reached through another one is found
    // too.
    let mut readers = std::collections::BTreeSet::new();
    let mut queue: Vec<PathBuf> = files
        .iter()
        .filter(|path| {
            let name = path.to_string_lossy().replace('\\', "/");
            name.contains("src/function_map/x86")
                && !name.ends_with("tests.rs")
                && !name.contains("/tests/")
        })
        .cloned()
        .collect();
    while let Some(path) = queue.pop() {
        let name = path.to_string_lossy().replace('\\', "/");
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{name}: {e}"));
        // A reader's own test module names test-only paths, and a comment
        // or a doc link names a path it does not call: neither is followed.
        let text = text
            .split("#[cfg(test)]\nmod tests")
            .next()
            .unwrap_or(&text);
        let text: String = text
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        let ident = |s: &str| -> String {
            s.chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect()
        };
        for (at, _) in text.match_indices("crate::") {
            let rest = &text[at + "crate::".len()..];
            let paths: Vec<&str> = match rest.strip_prefix('{') {
                Some(group) => group[..group.find('}').unwrap_or(group.len())]
                    .split(',')
                    .map(str::trim)
                    .collect(),
                None => vec![rest],
            };
            for path in paths {
                let module = ident(path);
                let inner = path
                    .get(module.len()..)
                    .and_then(|s| s.strip_prefix("::"))
                    .map(ident)
                    .unwrap_or_default();
                for file in [
                    format!("src/{module}.rs"),
                    format!("src/{module}/mod.rs"),
                    format!("src/{module}/{inner}.rs"),
                ] {
                    if !module.is_empty()
                        && root.join(&file).is_file()
                        && readers.insert(file.clone())
                    {
                        queue.push(root.join(&file));
                    }
                }
            }
        }
    }
    assert!(
        readers.contains("src/pe_seh_x86.rs") && readers.contains("src/loader_written.rs"),
        "the readers x86 discovery calls were not found: {readers:?}"
    );
    files.extend(readers.iter().map(|file| root.join(file)));
    files.sort();
    files.dedup();
    let mut missing = Vec::new();
    let mut ticking = 0;
    for path in files {
        let name = path
            .strip_prefix(root)
            .expect("under the crate")
            .to_string_lossy()
            .replace('\\', "/");
        if name.ends_with("tests.rs") || name.contains("/tests/") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{name}: {e}"));
        if [".tick(", "tick_by(", ".poll()"]
            .iter()
            .any(|probe| text.contains(probe))
        {
            ticking += 1;
            if !CHECKPOINT_SOURCES.contains(&name.as_str()) {
                missing.push(name);
            }
        }
    }
    assert!(ticking >= 12, "only {ticking} ticking files found");
    assert!(
        missing.is_empty(),
        "these files tick but are not in CHECKPOINT_SOURCES, so the asks authority cannot see their checkpoints move: {missing:?}"
    );
}

/// SHA-256 over [`CHECKPOINT_SOURCES`], comments and blank lines stripped
/// (a comment edit does not move a checkpoint), each file named.
fn sources_digest() -> String {
    use sha2::{Digest as _, Sha256};
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut hasher = Sha256::new();
    for file in CHECKPOINT_SOURCES {
        let text = std::fs::read_to_string(root.join(file))
            .unwrap_or_else(|error| panic!("{file}: {error}"));
        hasher.update(file.as_bytes());
        hasher.update(b"\n");
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with("//") {
                continue;
            }
            hasher.update(line.as_bytes());
            hasher.update(b"\n");
        }
    }
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A file's identity for the authority: its length and SHA-256 prefix, so a
/// host whose image differs says so rather than blaming the checkpoints.
fn file_identity(file: &[u8]) -> String {
    use sha2::{Digest as _, Sha256};
    let hash: String = Sha256::digest(file)
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("{} bytes, sha256 {hash}", file.len())
}

/// A never-cancelling probe's asks over one full run of `door`.
fn asks_of(door: &Door) -> usize {
    let (probe, asked) = counting(usize::MAX);
    drop((door.with)(Some(probe)));
    asked.load(Ordering::SeqCst)
}

/// Every pinned door asks exactly as often as `cancel_asks.expected` says,
/// on the same input files, and the files that hold the checkpoints are the
/// ones that were blessed (fix round 1, F2). A checkpoint removed, added or
/// moved that fires on these inputs changes a count; any edit to those files
/// changes the digest. Either is red until `RDEX_CANCEL_ASKS_BLESS=1`
/// rewrites the file and the diff goes in front of a reviewer. Counted, not
/// timed: in every build, the gate's debug one included, and the same in
/// both feature shapes. The dump doors are not pinned: a dump of this
/// process is not the same bytes twice.
#[test]
fn every_door_asks_as_often_as_blessed() {
    let doors: Vec<Door> = every_door().into_iter().filter(|d| d.pinned).collect();
    if doors.is_empty() {
        return;
    }
    let mut lines = vec![
        "# How often each cancellable door asks its probe over one full run, on".to_string(),
        "# fixed inputs (task R8 fix round 1, F2). Generated: never edit by hand.".to_string(),
        format!("#   {ASKS_BLESS}=1 cargo test -p rdex --test cancel_latency every_door_asks"),
        format!("sources-digest: {}", sources_digest()),
    ];
    for input in inputs().iter().filter(|input| input.pinned) {
        lines.push(format!(
            "input {}: {}",
            input.name,
            file_identity(&input.file)
        ));
    }
    for door in &doors {
        lines.push(format!("{}: {} asks", door.name, asks_of(door)));
    }
    let now = lines.join("\n") + "\n";
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(ASKS_EXPECTED);
    if std::env::var(ASKS_BLESS).as_deref() == Ok("1") {
        std::fs::write(&path, &now).expect("the authority is written");
        eprintln!("blessed {}", path.display());
        return;
    }
    let recorded = std::fs::read_to_string(&path).unwrap_or_default();
    if let Err(why) = compare_asks(&recorded, &now) {
        panic!("{why}");
    }
}

/// The bless command, as the messages name it.
const ASKS_BLESS_COMMAND: &str =
    "RDEX_CANCEL_ASKS_BLESS=1 cargo test -p rdex --test cancel_latency every_door_asks";

/// `now` against `recorded`, the two texts of `cancel_asks.expected`, each
/// cause named apart (fix round 3, R6): a **pinned input file** that
/// changed on this host (a Windows update shipping a new `mshtml.dll` — the
/// counts after it are the new file's, not a checkpoint's fault), a
/// **checkpoint source** that changed (the digest), and the **counts**
/// themselves. `Ok(())` when the texts agree.
fn compare_asks(recorded: &str, now: &str) -> Result<(), String> {
    if recorded == now {
        return Ok(());
    }
    let recorded_lines: Vec<&str> = recorded.lines().collect();
    let key_of = |line: &str| -> Option<String> {
        let line = line.trim_end();
        if let Some(rest) = line.strip_prefix("input ") {
            rest.split_once(':')
                .map(|(file, _)| format!("input {file}"))
        } else if line.starts_with("sources-digest:") {
            Some("sources-digest".to_string())
        } else if line.starts_with('#') || line.is_empty() {
            None
        } else {
            line.rsplit_once(':').map(|(key, _)| key.to_string())
        }
    };
    let recorded_of = |key: &str| -> Option<&str> {
        recorded_lines
            .iter()
            .find(|r| key_of(r).as_deref() == Some(key))
            .copied()
    };
    let mut inputs: Vec<String> = Vec::new();
    let mut digest: Option<String> = None;
    let mut counts: Vec<String> = Vec::new();
    for line in now.lines() {
        let Some(key) = key_of(line) else {
            continue;
        };
        let was = recorded_of(&key);
        if was == Some(line) {
            continue;
        }
        let was = was.unwrap_or("(absent)");
        if let Some(file) = key.strip_prefix("input ") {
            let identity = |l: &str| {
                l.split_once(": ")
                    .map_or(l.to_string(), |(_, v)| v.to_string())
            };
            inputs.push(format!(
                "the pinned input {file} changed ({}; pinned {})",
                identity(line),
                identity(was)
            ));
        } else if key == "sources-digest" {
            digest = Some(format!("  now: {line}\n  was: {was}"));
        } else {
            counts.push(format!("  now: {line}\n  was: {was}"));
        }
    }
    // A pinned line the run no longer produced (fix round 4, N4): an input
    // this host no longer has — its doors go with it — or a door dropped
    // from the families. Walking only the new lines left these to the
    // catch-all sentence, which named nothing.
    let now_keys: std::collections::HashSet<String> = now.lines().filter_map(key_of).collect();
    for line in &recorded_lines {
        let Some(key) = key_of(line) else {
            continue;
        };
        if now_keys.contains(&key) {
            continue;
        }
        if let Some(file) = key.strip_prefix("input ") {
            let identity = line
                .split_once(": ")
                .map_or(line.to_string(), |(_, v)| v.to_string());
            inputs.push(format!(
                "the pinned input {file} is no longer present (pinned {identity})"
            ));
        } else if key == "sources-digest" {
            digest = Some(format!("  was: {line}\n  now: (no longer present)"));
        } else {
            counts.push(format!("  was: {line}\n  now: (no longer present)"));
        }
    }
    if !inputs.is_empty() {
        return Err(format!(
            "{}: this host's copy of the file is not the one {ASKS_EXPECTED} was blessed on (a Windows update ships a new one; a host without the file has none), so the counts below are the new file's, or gone with it, and say nothing about the checkpoints — re-bless with `{ASKS_BLESS_COMMAND}` after checking that the new counts are what the new file's size and tables explain{}{}",
            inputs.join("; "),
            if counts.is_empty() {
                String::new()
            } else {
                format!(":\n{}", counts.join("\n"))
            },
            match &digest {
                Some(digest) => format!(
                    "\nThe checkpoint sources changed as well, which the same bless re-accepts — review that diff on its own:\n{digest}"
                ),
                None => String::new(),
            }
        ));
    }
    let mut why = String::from("the cancellable doors are not what ");
    why.push_str(ASKS_EXPECTED);
    why.push_str(" blessed");
    if let Some(digest) = &digest {
        why.push_str(
            " — a file that holds a checkpoint changed (the checkpoint sources' digest):\n",
        );
        why.push_str(digest);
    }
    if !counts.is_empty() {
        why.push_str(if digest.is_some() {
            "\nand these doors ask otherwise than blessed"
        } else {
            " — a checkpoint was added, removed or moved: these doors ask otherwise than blessed, on the same inputs and the same sources"
        });
        why.push_str(":\n");
        why.push_str(&counts.join("\n"));
    }
    if digest.is_none() && counts.is_empty() {
        why.push_str(" (a line outside the pinned ones differs)");
    }
    why.push_str(&format!(
        "\nIf the change is deliberate, rerun with `{ASKS_BLESS_COMMAND}` and review the diff."
    ));
    Err(why)
}

/// N4 (fix round 4): a pinned line that is no longer produced — a door
/// dropped from the families, an input this host no longer has — is named,
/// not reported as "a line outside the pinned ones differs". An input that
/// vanished is an input's sentence (its doors go with it); a door that
/// vanished with its input still present is a count's.
#[test]
fn a_pinned_line_that_is_no_longer_present_is_named() {
    let recorded = "# head\nsources-digest: aaaa\ninput mshtml.dll: 100 bytes, sha256 0011\ninput SysWOW64/mshtml.dll: 50 bytes, sha256 4455\nFunctionMap::of_with on mshtml.dll: 10 asks\nFunctionMap::of_with on SysWOW64/mshtml.dll: 7 asks\n";
    // SysWOW64 is absent on this host: its input line and its door's line
    // are both gone.
    let no_wow64 = "# head\nsources-digest: aaaa\ninput mshtml.dll: 100 bytes, sha256 0011\nFunctionMap::of_with on mshtml.dll: 10 asks\n";
    let why = compare_asks(recorded, no_wow64).expect_err("a vanished input is red");
    assert!(
        why.starts_with("the pinned input SysWOW64/mshtml.dll is no longer present (pinned 50 bytes, sha256 4455)"),
        "{why}"
    );
    assert!(
        why.contains("FunctionMap::of_with on SysWOW64/mshtml.dll: 7 asks")
            && why.contains("no longer present"),
        "{why}"
    );
    assert!(!why.contains("a line outside the pinned ones"), "{why}");
    assert!(why.contains(ASKS_BLESS_COMMAND), "{why}");
    // A door no longer produced, its input still here: a count's sentence,
    // naming the door.
    let no_door = "# head\nsources-digest: aaaa\ninput mshtml.dll: 100 bytes, sha256 0011\ninput SysWOW64/mshtml.dll: 50 bytes, sha256 4455\nFunctionMap::of_with on mshtml.dll: 10 asks\n";
    let why = compare_asks(recorded, no_door).expect_err("a vanished door is red");
    assert!(
        why.contains("a checkpoint was added, removed or moved"),
        "{why}"
    );
    assert!(
        why.contains(
            "  was: FunctionMap::of_with on SysWOW64/mshtml.dll: 7 asks\n  now: (no longer present)"
        ),
        "{why}"
    );
    assert!(!why.contains("a line outside the pinned ones"), "{why}");
    // The digest line gone: named as the digest.
    let no_digest = "# head\ninput mshtml.dll: 100 bytes, sha256 0011\ninput SysWOW64/mshtml.dll: 50 bytes, sha256 4455\nFunctionMap::of_with on mshtml.dll: 10 asks\nFunctionMap::of_with on SysWOW64/mshtml.dll: 7 asks\n";
    let why = compare_asks(recorded, no_digest).expect_err("a vanished digest is red");
    assert!(
        why.contains("a file that holds a checkpoint changed"),
        "{why}"
    );
    assert!(why.contains("now: (no longer present)"), "{why}");
}

/// R6: an input that changed and a checkpoint source that changed are
/// named apart, each with its own sentence, and the bless command is in
/// both.
#[test]
fn a_changed_input_and_a_changed_source_are_named_apart() {
    let recorded = "# head\nsources-digest: aaaa\ninput mshtml.dll: 100 bytes, sha256 0011\nFunctionMap::of_with on mshtml.dll: 10 asks\n";
    assert_eq!(compare_asks(recorded, recorded), Ok(()));
    // Only the input changed (and, as it would, the count with it).
    let new_input = "# head\nsources-digest: aaaa\ninput mshtml.dll: 200 bytes, sha256 2233\nFunctionMap::of_with on mshtml.dll: 12 asks\n";
    let why = compare_asks(recorded, new_input).expect_err("an input mismatch is red");
    assert!(
        why.starts_with("the pinned input mshtml.dll changed (200 bytes, sha256 2233; pinned 100 bytes, sha256 0011)"),
        "{why}"
    );
    assert!(why.contains(ASKS_BLESS_COMMAND), "{why}");
    assert!(why.contains("12 asks") && why.contains("10 asks"), "{why}");
    assert!(!why.contains("checkpoint sources changed"), "{why}");
    // Only a source changed: the digest, the counts the same.
    let new_source = "# head\nsources-digest: bbbb\ninput mshtml.dll: 100 bytes, sha256 0011\nFunctionMap::of_with on mshtml.dll: 10 asks\n";
    let why = compare_asks(recorded, new_source).expect_err("a source change is red");
    assert!(
        why.contains("a file that holds a checkpoint changed"),
        "{why}"
    );
    assert!(!why.contains("pinned input"), "{why}");
    assert!(why.contains(ASKS_BLESS_COMMAND), "{why}");
    // A count moved with nothing else: a checkpoint moved.
    let new_count = "# head\nsources-digest: aaaa\ninput mshtml.dll: 100 bytes, sha256 0011\nFunctionMap::of_with on mshtml.dll: 11 asks\n";
    let why = compare_asks(recorded, new_count).expect_err("a moved count is red");
    assert!(
        why.contains("a checkpoint was added, removed or moved"),
        "{why}"
    );
    assert!(
        !why.contains("pinned input") && !why.contains("digest"),
        "{why}"
    );
    // Both the input and a source: the input's sentence leads, the digest is
    // named as its own diff.
    let both = "# head\nsources-digest: bbbb\ninput mshtml.dll: 200 bytes, sha256 2233\nFunctionMap::of_with on mshtml.dll: 12 asks\n";
    let why = compare_asks(recorded, both).expect_err("red");
    assert!(
        why.starts_with("the pinned input mshtml.dll changed"),
        "{why}"
    );
    assert!(
        why.contains("The checkpoint sources changed as well"),
        "{why}"
    );
}

/// The probe's cost, deterministically (fix round 1, F4): every door on
/// System32 `mshtml.dll` asks at most as often as 1 % of its recorded
/// release run, spent at `PER_ASK_CEILING` per ask, allows. Counted asks
/// against constants: it holds in every build and every shape. The
/// wall-clock comparison is `measure_the_probe_cost`, printed and not
/// asserted.
#[test]
fn the_asks_cost_under_one_percent_of_each_run() {
    // One ask on the release build: 1.23 ns, measured by
    // `rdex::cancel`'s `measure_the_cost_of_one_ask` (a `probe_from_flag`
    // probe: the sticky flag's load, an indirect call, the flag's load).
    // Fifty is twenty-odd times that: a probe with a lock in it still fits.
    const PER_ASK_CEILING: Duration = Duration::from_nanos(50);
    // The release runs on System32 `mshtml.dll`, 2026-09-24 (HANDOFF §7).
    const RECORDED_RELEASE_MS: &[(&str, f64)] = &[
        ("FunctionMap::of_with on mshtml.dll", 419.5),
        ("FunctionMap::of_parsed_with on mshtml.dll", 423.8),
        (
            "FunctionMap::of_with_type_recovery_with on mshtml.dll",
            489.1,
        ),
        ("FunctionMap::of_file_with on mshtml.dll", 488.2),
        ("rtti::recover_types_with on mshtml.dll", 66.2),
        (
            "pointer_tables_from_parsed_with (the .pdata functions) on mshtml.dll",
            556.4,
        ),
        (
            "pointer_tables_from_parsed_with (no functions) on mshtml.dll",
            643.0,
        ),
        ("pe_seeds::scope_seeds_from_parsed_with on mshtml.dll", 7.8),
        ("pe_seeds::cxx_seeds_from_parsed_with on mshtml.dll", 7.5),
        (
            "pe_seh::read_pe_seh_targets_with_options on mshtml.dll",
            16.8,
        ),
        (
            "pe_identity::authentihash_with (SHA-256) on mshtml.dll",
            12.5,
        ),
        ("pe_image::checksum_matches_with on mshtml.dll", 10.5),
        ("pe_anomalies::read_pe_anomalies_with on mshtml.dll", 6.2),
    ];
    let doors: Vec<Door> = every_door()
        .into_iter()
        .filter(|door| {
            RECORDED_RELEASE_MS
                .iter()
                .any(|(name, _)| *name == door.name)
        })
        .collect();
    if doors.is_empty() {
        return;
    }
    assert_eq!(
        doors.len(),
        RECORDED_RELEASE_MS.len(),
        "every recorded door has a door"
    );
    for door in &doors {
        let asks = asks_of(door);
        let run = RECORDED_RELEASE_MS
            .iter()
            .find(|(name, _)| *name == door.name)
            .map(|&(_, ms)| Duration::from_secs_f64(ms / 1e3))
            .expect("recorded");
        let cost = PER_ASK_CEILING * u32::try_from(asks).expect("asks fit");
        eprintln!(
            "{}: {asks} asks, at most {:.3} ms of a {:.1} ms run ({:.3} %)",
            door.name,
            cost.as_secs_f64() * 1e3,
            run.as_secs_f64() * 1e3,
            cost.as_secs_f64() / run.as_secs_f64() * 100.0
        );
        assert!(
            cost.as_secs_f64() < run.as_secs_f64() / 100.0,
            "{}: {asks} asks at {} ns each are {:.3} ms, over 1 % of its recorded {:.1} ms release run — the checkpoints are too dense",
            door.name,
            PER_ASK_CEILING.as_nanos(),
            cost.as_secs_f64() * 1e3,
            run.as_secs_f64() * 1e3
        );
    }
}

/// The controller's ruling (fix round 4): the bound is asserted on a
/// stretch's CPU-backed part; a wall-clock stretch over it with the CPU part
/// under it is host starvation, and the wall-clock ceiling holds whatever
/// the CPU says; a stretch with no CPU figure keeps the wall-clock bound.
#[test]
fn the_bound_holds_the_code_and_the_ceiling_holds_the_wait() {
    let ms = Duration::from_millis;
    assert_eq!(judge(ms(99), None), Verdict::Within);
    assert_eq!(judge(ms(99), Some(ms(99))), Verdict::Within);
    assert_eq!(judge(ms(116), Some(ms(4))), Verdict::Starved);
    assert_eq!(judge(ms(116), Some(ms(100))), Verdict::Over);
    assert_eq!(judge(ms(116), None), Verdict::Over);
    assert_eq!(judge(ms(400), Some(ms(1))), Verdict::Over);
}
