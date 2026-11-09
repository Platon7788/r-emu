//! Cancellation of the long readers — VectRE request R8 (task R8).
//!
//! VectRE ties every long rdex call to its session's `CancelToken`, and
//! closing a tab must stop the work **in under 100 ms**. This module is the
//! vocabulary every long reader shares for that:
//!
//! * [`CancelProbe`] — the caller's question "should I stop?", an owned
//!   `Arc<dyn Fn() -> bool + Send + Sync>`. Owned, so the options that carry
//!   it stay `'static + Send + Sync + Clone` and can live in a salsa input
//!   (the shape decided in the R9 design, §7 / I12; R9-T4's
//!   `PrototypeOptions` takes this same type). A caller holding an
//!   `Arc<AtomicBool>` adapts it in one line with [`probe_from_flag`]:
//!
//!   ```
//!   use std::sync::Arc;
//!   use std::sync::atomic::AtomicBool;
//!   let flag = Arc::new(AtomicBool::new(false));
//!   let options = rdex::function_map::FunctionMapOptions::new()
//!       .with_cancel(rdex::cancel::probe_from_flag(flag.clone()));
//!   # let _ = options;
//!   ```
//!
//!   which is `Arc::new(move || flag.load(Ordering::Relaxed))` written once.
//! * [`Cancelled`] — the typed refusal a cancelled call returns. A cancelled
//!   call **never** returns a result: not an empty one, not a partial one
//!   marked complete. The typed doors carry it as their error enum's
//!   `Cancelled` variant ([`crate::rtti::PeRttiError::Cancelled`],
//!   [`crate::pointer_tables::PointerTablesError::Cancelled`],
//!   [`crate::pe_imports_rebuild::PeImportsRebuildError::Cancelled`]) or as
//!   the error itself (`Result<FunctionMap, Cancelled>`); the `anyhow` doors
//!   carry it as the root of the `anyhow::Error`, so
//!   `error.is::<Cancelled>()` answers. Each such variant gives [`Cancelled`]
//!   as its `source()` and says only that its call was cancelled, so
//!   [`is_cancelled`] answers both shapes by finding [`Cancelled`] in the
//!   chain, and this module names none of those error types.
//! * [`ReadOptions`] — the options of a reader whose one setting is its
//!   probe (the seed, SEH and hash readers, the anomaly scan, the hidden-module
//!   sweep, the IAT-candidate scan, a module read back out of guest memory).
//!   The three builders with settings of their own have their own options:
//!   [`crate::function_map::FunctionMapOptions`],
//!   [`crate::pointer_tables::PointerTableOptions`] and
//!   [`crate::rtti::RecoverOptions`].
//!
//! # The contract every cancellable door keeps
//!
//! 1. **No probe, no change.** A door given options without a probe returns
//!    exactly what the door without options returns — the same value, the
//!    same diagnostics (pinned per door in `tests/cancel_latency.rs`).
//! 2. **A cancel is a refusal, never a partial result.** Once the probe has
//!    answered `true` the door returns [`Cancelled`], whatever it had built.
//! 3. **A cancel after the work is done is not an error.** The probe is
//!    asked while there is work left; a door whose work finished before the
//!    probe said `true` returns its complete result.
//! 4. **Sticky.** Once the probe has answered `true` the call is cancelled,
//!    even if a later ask would answer `false`.
//! 5. **Latency.** From the probe turning `true` to the door returning, the
//!    measured worst case on this host's largest images (`msedge.dll`, 348 MB,
//!    the Chromium build Edge ships, standing in for `chrome.dll`;
//!    `mshtml.dll`) and on a full-memory dump of a process holding both is
//!    recorded per door in `docs/VECTRE-HANDOFF.md` and held by
//!    `tests/cancel_latency.rs`. The bound is on the thread's own running
//!    time: a cancel returns within 100 ms of CPU-backed work, which the
//!    tests read from the cycle clock; a starved host adds its own
//!    descheduling time on top, which no library can bound (fix round 4).
//!
//! # How the work asks: one checkpoint, counted strides
//!
//! Inside, every door builds one private `Checkpoint` over its options'
//! probe. Loops ask it through a `Stride`: a counter decremented once per
//! iteration (or by a weight — bytes hashed, bytes decoded) that asks the
//! probe only when it reaches zero, so an inner loop pays a decrement and a
//! branch, never a clock read or an indirect call per iteration. Each stride
//! is argued at its site from the measured cost of one iteration; the target
//! is a probe asked at least every millisecond or so of work, which keeps
//! the probe's own cost far below the 1 % ceiling and the latency far below
//! 100 ms. A checkpoint is shared by `&` across rayon's workers (the flag is
//! an atomic), so a parallel sweep stops on every worker.
//!
//! Nothing lazily cached is ever computed under a checkpoint: a
//! [`crate::parsed_image::ParsedImage`]'s directories are read whole or not
//! at all, so a cancelled build cannot leave a truncated table behind for the
//! next caller of the same context.
//!
//! # Out of scope, by measurement or by owner
//!
//! * The emulator (`remu64`) — its runs stop through `count`, `until` and
//!   hooks today and through the H2-E budget later.
//! * `vsig::Matcher` (the signature database, not yet written) **gets
//!   cancellation at birth**: its options take a [`CancelProbe`] from its
//!   first commit.
//! * Every other reader measured under 100 ms on the inputs above; the
//!   table is in the task R8 report and the HANDOFF row.

use std::fmt;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// The caller's "should I stop?" — asked by a long reader between pieces of
/// work; `true` cancels the call (see the module doc). Owned and shareable:
/// one probe can serve every call a session makes.
pub type CancelProbe = Arc<dyn Fn() -> bool + Send + Sync>;

/// A [`CancelProbe`] that answers `flag`'s value: the one-line adapter for a
/// caller whose token is an `Arc<AtomicBool>`. Equivalent to
/// `Arc::new(move || flag.load(Ordering::Relaxed))`; `Relaxed` is enough,
/// because the flag publishes no data — the reader only needs to see it turn
/// `true` eventually, and an atomic store is visible to the next load on
/// every thread without further ordering.
pub fn probe_from_flag(flag: Arc<AtomicBool>) -> CancelProbe {
    Arc::new(move || flag.load(Ordering::Relaxed))
}

/// The refusal of a cancelled call: its [`CancelProbe`] answered `true`
/// before the work was done, and nothing the call had built is returned.
///
/// `#[non_exhaustive]`: built only by rdex, so a field (which phase was
/// running, say) can be added without a break; match it as `Cancelled { .. }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Cancelled;

impl fmt::Display for Cancelled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "cancelled: the caller's cancel probe answered true before the work was done, and nothing it had built is returned",
        )
    }
}

impl std::error::Error for Cancelled {}

/// Whether `error` is a cancellation: a [`Cancelled`] anywhere in its
/// chain. The typed errors' `Cancelled` variants give it as their
/// `source`, so one inside `error` is found too. The question an `anyhow`
/// door's caller asks before reporting an error.
pub fn is_cancelled(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| cause.is::<Cancelled>())
}

/// The options of a reader whose one setting is its [`CancelProbe`] — see
/// the module doc for which readers take it. Owned (`'static + Send + Sync`),
/// built with [`new`](Self::new) and the builder methods; the default asks
/// no probe and the reader behaves exactly as its door without options.
#[non_exhaustive]
#[derive(Clone, Default)]
pub struct ReadOptions {
    cancel: Option<crate::cancel::HeldProbe>,
}

impl ReadOptions {
    /// No probe: the reader runs to the end.
    pub fn new() -> Self {
        Self::default()
    }

    /// Ask `probe` between pieces of work, and return [`Cancelled`] once it
    /// answers `true`.
    pub fn with_cancel(mut self, probe: CancelProbe) -> Self {
        self.cancel = Some(crate::cancel::HeldProbe(probe));
        self
    }

    /// The probe, if one was given.
    pub fn cancel(&self) -> Option<&CancelProbe> {
        self.cancel.as_ref().map(crate::cancel::HeldProbe::get)
    }

    /// The checkpoint a reader asks.
    pub(crate) fn checkpoint(&self) -> Checkpoint<'_> {
        Checkpoint::new(self.cancel.as_ref().map(crate::cancel::HeldProbe::get))
    }
}

impl fmt::Debug for ReadOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadOptions")
            .field(
                "cancel",
                &probe_label(self.cancel.as_ref().map(crate::cancel::HeldProbe::get)),
            )
            .finish()
    }
}

/// A probe as an options type holds it: the [`CancelProbe`], asserted
/// unwind-safe.
///
/// `Arc<dyn Fn() -> bool + Send + Sync>` is neither `UnwindSafe` nor
/// `RefUnwindSafe` (a `dyn` type is not, unless it says so), and an options
/// type holding one would lose both — `cargo semver-checks` names that a
/// break of `RecoverOptions`, which had them. The assertion is true here: the
/// options only hand the probe to a call's checkpoint, which calls it and
/// reads its `bool`; a probe that panics leaves no state of ours half-written
/// (the sticky flag is set only after the probe returned `true`). What the
/// probe itself shares with the caller is the caller's, as with any closure
/// handed to `catch_unwind` through `AssertUnwindSafe`.
#[derive(Clone)]
pub(crate) struct HeldProbe(pub(crate) CancelProbe);

impl HeldProbe {
    pub(crate) fn get(&self) -> &CancelProbe {
        &self.0
    }
}

impl std::panic::UnwindSafe for HeldProbe {}
impl std::panic::RefUnwindSafe for HeldProbe {}

/// How an options type's `Debug` prints its probe: whether there is one
/// (a closure has no `Debug` of its own).
pub(crate) fn probe_label(probe: Option<&CancelProbe>) -> impl fmt::Debug {
    struct Label(bool);
    impl fmt::Debug for Label {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(if self.0 { "Some(<probe>)" } else { "None" })
        }
    }
    Label(probe.is_some())
}

// ===========================================================================
// Inside: the checkpoint every door asks, and the counted stride
// ===========================================================================

/// The stride of a loop whose iteration is bookkeeping: a map insert or
/// lookup, a binary search, a short clone — tens to hundreds of nanoseconds
/// each, so 1,024 of them are well under a millisecond.
pub(crate) const PER_ITEM: u32 = 1024;

/// The stride of a loop whose iteration reads the image: an `UNWIND_INFO`,
/// a filler decode, a table entry's bytes — about a microsecond each.
pub(crate) const PER_READ: u32 = 64;

/// The stride of a loop whose iteration is a walk: a function's decode, a
/// scope table with its records — up to tens of microseconds each.
pub(crate) const PER_WALK: u32 = 4;

/// The stride of a decode loop weighed by bytes: the probe is asked once
/// per 256 KiB decoded, a function counting at least 1 KiB. Decoding with
/// instruction info runs at about 25 ms a megabyte (task R8, the pointer
/// tables' jump-table pass on `msedge.dll`), so this is about 6 ms of work.
pub(crate) const PER_DECODED_KIB: u32 = 256;

/// One call's cancellation state: the caller's probe, a sticky flag, and
/// the graveyard — what a cancelled call built, freed off the caller's
/// thread (see [`bury`](Self::bury)). `Sync` — shared by `&` across rayon's
/// workers.
pub(crate) struct Checkpoint<'p> {
    probe: Option<&'p (dyn Fn() -> bool + Send + Sync)>,
    cancelled: AtomicBool,
    graveyard: Mutex<Vec<Box<dyn Send>>>,
    /// How many of the blocks this call handed the reaper by weight it has
    /// not freed ([`release_weighed`](Self::release_weighed)); made by the
    /// first.
    weighed: OnceLock<Arc<AtomicUsize>>,
    /// The sticky flag again, for a count that holds no checkpoint
    /// ([`stop_signal`](Self::stop_signal)); made by the first who asks.
    stop: OnceLock<Arc<AtomicBool>>,
}

impl<'p> Checkpoint<'p> {
    /// A checkpoint over `probe`.
    pub(crate) fn new(probe: Option<&'p CancelProbe>) -> Self {
        Checkpoint {
            probe: probe.map(|probe| &**probe),
            cancelled: AtomicBool::new(false),
            graveyard: Mutex::new(Vec::new()),
            weighed: OnceLock::new(),
            stop: OnceLock::new(),
        }
    }

    /// A checkpoint with no probe: every door without options runs on it.
    pub(crate) fn never() -> Checkpoint<'static> {
        Checkpoint::new(None)
    }

    /// Hand `value` — what a cancelled call built — to the graveyard: when
    /// the checkpoint is dropped, at the end of the door, everything buried
    /// goes to the reaper thread ([`reap`]) and is freed there, never on the
    /// caller's thread, in every feature shape. Freeing is the one piece of a cancelled call that grows with
    /// how far it got: half a million starts' evidence lists took 61 to
    /// 72 ms to free on Chromium x64 (task R8, measured), a finished map 61
    /// to 72 ms more — more than the whole latency budget once the probe
    /// had been asked every 30 ms. Moving a value here copies its handle, not
    /// its contents.
    pub(crate) fn bury<T: Send + 'static>(&self, value: T) {
        let mut graveyard = self
            .graveyard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        graveyard.push(Box::new(value));
    }

    /// `value`, which the call has finished with, freed now — on the reaper
    /// thread when the call has a probe, inline when it has none. For the
    /// few frees that are long in one piece on a call that finishes: a
    /// module's pages copied out of a dump, a third of a gigabyte for
    /// `msedge.dll`, took 31–52 ms to free between two asks on a loaded
    /// host (fix round 4, measured). Unlike [`bury`](Self::bury) it does not
    /// wait for the end of the door, so the memory is not held through the
    /// rest of the call; a call without a probe promised no latency and
    /// keeps the plain drop.
    pub(crate) fn release<T: Send + 'static>(&self, value: T) {
        if self.probe.is_some() {
            reap(vec![Box::new(value)], None);
        } else {
            drop(value);
        }
    }

    /// [`release`](Self::release) for a value of `bytes` bytes that a count
    /// is about to stop seeing while the call goes on growing. The caller
    /// [settles](Self::settle_frees) **before it takes them off its count**:
    /// that is what keeps a free that happens later inside the count. A
    /// block under [`INLINE_FREE_BYTES`] is freed here: such a free is short,
    /// and it is the many short lists a build outgrows, so the queue carries
    /// only what a free could stretch.
    pub(crate) fn release_weighed<T: Send + 'static>(&self, value: T, bytes: u64) {
        if self.probe.is_none() || bytes < INLINE_FREE_BYTES {
            drop(value);
            return;
        }
        reap(
            vec![Box::new(value)],
            Some(self.weighed.get_or_init(Arc::default).clone()),
        );
    }

    /// Wait, asking, until the reaper has freed all this call handed it by
    /// [`release_weighed`](Self::release_weighed). So a count that comes down
    /// only after this has never been short of what is live: the bytes stay
    /// counted while the reaper works, the time moves and no charge does. It
    /// asks only while the reaper is behind, and what it waits for is this
    /// call's own, so a concurrent call's frees do not hold it past the queue
    /// order. A call with no probe has handed nothing over, and returns.
    ///
    /// Two things end the wait early, and neither needs an answer from here.
    /// A cancel: the caller's count goes by [`stop_signal`](Self::stop_signal),
    /// which from then on lets it neither rise nor fall. And a panic: while
    /// the thread unwinds nothing grows after this, and the probe that may
    /// have panicked is not asked again. A reaper that died does not need a
    /// third: its jobs complete as they go ([`Job`]).
    pub(crate) fn settle_frees(&self) {
        let Some(pending) = self.weighed.get() else {
            return;
        };
        if std::thread::panicking() {
            return;
        }
        while pending.load(Ordering::Acquire) > 0 {
            let asking = WaitAsking::begin();
            let cancelled = self.poll();
            drop(asking);
            if cancelled {
                return;
            }
            std::thread::sleep(SETTLE_PAUSE);
        }
    }

    /// A flag that turns true with this call's sticky flag: what a count
    /// asks that holds no checkpoint. A count that reads it refuses every
    /// change once it is true, so a cancel ends a build's growth at the one
    /// place all its growth is admitted, and no site between an ask and the
    /// end of the door has a cancel to propagate.
    pub(crate) fn stop_signal(&self) -> Arc<AtomicBool> {
        self.stop
            .get_or_init(|| Arc::new(AtomicBool::new(self.was_cancelled())))
            .clone()
    }

    /// Whether the call has a probe: without one nothing can stop it, so a
    /// piece of work that is split only to ask may run whole.
    #[inline]
    pub(crate) fn has_probe(&self) -> bool {
        self.probe.is_some()
    }

    /// A [`SharedStride`] over this checkpoint asking the probe once every
    /// `every` ticks (at least 1).
    pub(crate) fn shared_stride(&self, every: u32) -> SharedStride<'_, 'p> {
        let every = if self.probe.is_some() {
            every.max(1)
        } else {
            u32::MAX
        };
        SharedStride {
            checkpoint: self,
            every,
            left: std::cell::Cell::new(every),
        }
    }

    /// How many values [`bury`](Self::bury) holds for the reaper: a test's
    /// proof that a cancel path buried what it built rather than dropping it
    /// on the returning thread (task CANCEL-COLD-GAPS fix round 1, M4).
    #[cfg(test)]
    pub(crate) fn buried(&self) -> usize {
        self.graveyard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Whether the call is cancelled: the sticky flag, or else the probe
    /// asked now (and its `true` made sticky).
    #[inline]
    pub(crate) fn poll(&self) -> bool {
        if self.cancelled.load(Ordering::Relaxed) {
            return true;
        }
        match self.probe {
            Some(probe) if probe() => {
                self.cancelled.store(true, Ordering::Relaxed);
                if let Some(stop) = self.stop.get() {
                    stop.store(true, Ordering::Relaxed);
                }
                true
            }
            _ => false,
        }
    }

    /// [`poll`](Self::poll) as a `Result`, for a phase boundary.
    #[inline]
    pub(crate) fn check(&self) -> Result<(), Cancelled> {
        if self.poll() { Err(Cancelled) } else { Ok(()) }
    }

    /// Whether some poll of this call has seen the probe answer `true` —
    /// the probe is **not** asked again: work that finished is kept.
    #[inline]
    pub(crate) fn was_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }

    /// `value`, unless the call was cancelled: the last line of every
    /// cancellable door, so a loop that stopped early can never hand its
    /// partial work out as the result. A refused value is
    /// [buried](Self::bury).
    #[inline]
    pub(crate) fn finish<T: Send + 'static>(&self, value: T) -> Result<T, Cancelled> {
        if self.was_cancelled() {
            self.bury(value);
            Err(Cancelled)
        } else {
            Ok(value)
        }
    }

    /// `result`, unless the call was cancelled: then `Cancelled`, whatever
    /// `result` was — an error that a stopped loop caused is not the
    /// input's, and an `Ok` built in part is not the answer. The last line
    /// of every cancellable door whose body can fail on its own. A refused
    /// `Ok` is [buried](Self::bury).
    pub(crate) fn settle<T: Send + 'static, E: From<Cancelled>>(
        &self,
        result: Result<T, E>,
    ) -> Result<T, E> {
        if !self.was_cancelled() {
            return result;
        }
        if let Ok(value) = result {
            self.bury(value);
        }
        Err(E::from(Cancelled))
    }

    /// `value` behind a guard that [buries](Self::bury) it if the call is
    /// cancelled while it is alive: for the large collections a build holds,
    /// so an early return at any checkpoint frees them off the caller's
    /// thread without each return naming them.
    pub(crate) fn heavy<T: Default + Send + 'static>(&self, value: T) -> Heavy<'_, 'p, T> {
        Heavy {
            value,
            checkpoint: self,
        }
    }

    /// `list` as a [`HeavyList`].
    pub(crate) fn heavy_list<E: Send + 'static>(&self, list: Vec<E>) -> HeavyList<'_, 'p, E> {
        HeavyList {
            list,
            checkpoint: self,
        }
    }

    /// A counted stride over this checkpoint asking the probe once every
    /// `every` ticks (at least 1).
    #[inline]
    pub(crate) fn stride(&self, every: u32) -> Stride<'_, 'p> {
        // Without a probe the counter never needs to reach zero: a poll is a
        // flag load that answers false, so the stride is as long as it goes.
        let every = if self.probe.is_some() {
            every.max(1)
        } else {
            u32::MAX
        };
        Stride {
            checkpoint: self,
            left: every,
            every,
            #[cfg(test)]
            units: 0,
        }
    }
}

impl Drop for Checkpoint<'_> {
    fn drop(&mut self) {
        let buried = std::mem::take(
            self.graveyard
                .get_mut()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        if buried.is_empty() {
            return;
        }
        reap(buried, None);
    }
}

/// What a call handed to the reaper — a cancelled call's work, or a large
/// value a probed call was done with ([`Checkpoint::release`]) — on its way.
type Buried = Vec<Box<dyn Send>>;

/// Hand `buried` to the reaper: one `std` thread, `rdex-cancel-reaper`,
/// that frees what cancelled calls built, and the large values a call with a
/// probe is done with ([`Checkpoint::release`], fix round 4), so the
/// caller's thread never pays for it — in every feature shape (fix round 1, F1: VectRE builds rdex with
/// `default-features = false`, and freeing inline there held a cancel on
/// `msedge.dll` to 75–101 ms).
///
/// * **Lifetime.** Started by the first batch — a cancel that buries
///   anything, or a probed call's release — never before: a process that
///   never passes a probe never has the thread. It then
///   lives as long as the process, blocked in `recv` between batches — no
///   CPU, one parked thread, about 64 KiB of reserved stack. Nothing stops
///   it: its sender is a `static` that is never dropped.
/// * **Bounded memory.** The queue holds only what calls had already
///   allocated — memory the caller would otherwise have held until it freed
///   it inline: a cancelled call's work, sent once when its checkpoint
///   drops, and since fix round 4 the two buffers a probed dump read is done
///   with (`Checkpoint::release`: a module's page copy and the image loaded
///   from it, a third of a gigabyte each for `msedge.dll`), sent the moment
///   the call no longer needs them, while the call goes on. So a successful
///   call's release, too, is memory it held a moment before, never more; it
///   stays allocated until the reaper reaches it, a few tens of milliseconds
///   behind (31–52 ms to free each on a loaded host, measured). The queue
///   grows only if calls hand over faster than the reaper frees; a batch is freed in at most the time its call took to
///   build it (freeing half a million entries is 61–72 ms, building them is
///   seconds), so one caller cannot outrun it, and memory in flight is at
///   most the sum of the builds cancelled in the last few hundred
///   milliseconds.
///   That is the reaper's own account. What x86 discovery hands over while
///   it goes on growing is held to more than that: `pending` is what the call
///   waits on before its count comes down ([`Checkpoint::release_weighed`]).
/// * **No leak at exit.** The graveyard holds values, never resources: what
///   rdex buries is heap memory (maps, tables, image copies, the
///   collections a build holds). At process exit the OS takes the thread and
///   the queue's pages with the rest of the address space; no destructor
///   there has an effect outside the process.
/// * **If the thread cannot be started** (the process is out of threads or
///   memory), the batch is freed inline: the one path on the caller's thread,
///   and the only alternative to leaking.
fn reap(buried: Buried, pending: Pending) {
    use std::sync::mpsc::{Sender, channel};
    static REAPER: OnceLock<Option<Sender<Job>>> = OnceLock::new();
    let job = Job::new(buried, pending);
    let reaper = REAPER.get_or_init(|| {
        let (sender, receiver) = channel::<Job>();
        std::thread::Builder::new()
            .name("rdex-cancel-reaper".to_string())
            .spawn(move || receiver.into_iter().for_each(drop))
            .ok()
            .map(|_| sender)
    });
    // A job the channel refuses comes back in the error and goes with it, here.
    if let Some(sender) = reaper {
        let _ = sender.send(job);
    }
}

/// The count of a call's weighed jobs not yet freed, for a job that has one.
type Pending = Option<Arc<AtomicUsize>>;

/// A batch on its way, which owns its own completion: **dropped is done**,
/// wherever that happens. On the reaper, after a refused send, with no reaper
/// at all, or in the queue's teardown should the reaper's thread ever end
/// (dropping a `Receiver` drops what it holds): so no path leaves a count
/// standing, a wait needs no news of the worker, and what a dead reaper held
/// is freed, not forgotten.
///
/// Dropping one never panics, so nothing a batch does can end the reaper. A
/// value whose `Drop` panics is caught (fix round 3, R7: no rdex type panics
/// in `Drop`, but a buried value is a caller's data shape too). The payload
/// of that panic is a caller's value as well, and its own `Drop` may panic,
/// so it is leaked rather than dropped. That leak has no bound: a payload can
/// own a buffer of any size, and each such panic leaks its own. It is an
/// exceptional path, one no rdex type reaches, and dropping the payload could
/// end the reaper.
struct Job {
    batch: Buried,
    pending: Pending,
}

impl Job {
    fn new(batch: Buried, pending: Pending) -> Self {
        BACKLOG.fetch_add(1, Ordering::AcqRel);
        if let Some(pending) = &pending {
            pending.fetch_add(1, Ordering::AcqRel);
        }
        Job { batch, pending }
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        // One value at a time: the rest of a `Vec` dropped during a panic
        // would be dropped during that panic, and a second one aborts.
        for value in std::mem::take(&mut self.batch) {
            let freed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(value)));
            if let Err(payload) = freed {
                std::mem::forget(payload);
            }
        }
        if let Some(pending) = &self.pending {
            pending.fetch_sub(1, Ordering::AcqRel);
        }
        BACKLOG.fetch_sub(1, Ordering::Release);
    }
}

/// Batches handed to the reaper and not yet freed.
static BACKLOG: AtomicUsize = AtomicUsize::new(0);

/// A block below this is freed where it stops being used: no stretch, against
/// 31-52 ms for a third of a gigabyte, and a list that doubles from nothing
/// then sends only its last blocks to the reaper.
const INLINE_FREE_BYTES: u64 = 1 << 20;

/// How long [`Checkpoint::settle_frees`] sleeps between asks: the wait gives the
/// reaper the core, and a cancel still lands within a few of these.
const SETTLE_PAUSE: std::time::Duration = std::time::Duration::from_micros(200);

std::thread_local! {
    /// Whether this thread's probe call is [`Checkpoint::settle_frees`]'s.
    static WAIT_ASKING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// [`WAIT_ASKING`] set for as long as this lives, and put back however it
/// ends: a probe may panic.
struct WaitAsking(bool);

impl WaitAsking {
    fn begin() -> Self {
        WaitAsking(WAIT_ASKING.replace(true))
    }
}

impl Drop for WaitAsking {
    fn drop(&mut self) {
        WAIT_ASKING.set(self.0);
    }
}

/// Whether the probe now running was called by a wait on the reaper, not by
/// the work: for the probe of a test that pins how often a door asks, since
/// how long a free takes is the host's and such an ask is on no input's
/// path. **Not part of the supported surface**, as [`reaper_backlog`].
#[doc(hidden)]
pub fn asked_by_a_wait() -> bool {
    WAIT_ASKING.get()
}

/// Stop the reaper until `go` turns true, behind what is already queued: a
/// slow reaper, made to order, for the memory tests. **Not part of the
/// supported surface**, as [`reaper_backlog`].
#[doc(hidden)]
pub fn stall_reaper(go: Arc<AtomicBool>) {
    struct Stall(Arc<AtomicBool>);
    impl Drop for Stall {
        fn drop(&mut self) {
            while !self.0.load(Ordering::Acquire) {
                std::thread::sleep(std::time::Duration::from_micros(100));
            }
        }
    }
    reap(vec![Box::new(Stall(go))], None);
}

/// How many batches the reaper has not freed yet — cancelled calls' work
/// and, since fix round 4, the large values probed calls released. For the
/// latency tests, which wait for zero before they time a run: a free in
/// flight shares the process heap with the run being timed, and back-to-back
/// cancels of Chromium-sized builds are the test's pattern, not a caller's
/// (fix round 1). **Not part of the supported surface and not in the
/// `rdex::facts` facade**: a test hook, `#[doc(hidden)]`, that a later
/// version may rename or remove without a facts version (fix round 3, R8).
/// Measured interference for a caller who does not wait (the re-review's
/// probe, release, VectRE's shape): a reaper freeing a cancelled Chromium
/// build added at most 8 ms to the largest gap of a concurrent build.
#[doc(hidden)]
pub fn reaper_backlog() -> usize {
    BACKLOG.load(Ordering::Acquire)
}

/// A collection a build holds, buried by its checkpoint if the call is
/// cancelled while it is alive (see [`Checkpoint::heavy`]). Dereferences to
/// the collection; [`into_inner`](Self::into_inner) takes it out.
pub(crate) struct Heavy<'c, 'p, T: Default + Send + 'static> {
    value: T,
    checkpoint: &'c Checkpoint<'p>,
}

impl<T: Default + Send + 'static> Heavy<'_, '_, T> {
    /// The collection, out of the guard.
    pub(crate) fn into_inner(mut self) -> T {
        std::mem::take(&mut self.value)
    }
}

impl<T: Default + Send + 'static> std::ops::Deref for Heavy<'_, '_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        &self.value
    }
}

impl<T: Default + Send + 'static> std::ops::DerefMut for Heavy<'_, '_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        &mut self.value
    }
}

impl<T: Default + Send + 'static> Drop for Heavy<'_, '_, T> {
    fn drop(&mut self) {
        let value = std::mem::take(&mut self.value);
        if self.checkpoint.was_cancelled() {
            self.checkpoint.bury(value);
        } else {
            // A finished piece of work frees its heavy values on the reaper
            // thread too when the call has a probe (task K2 fix round G5b:
            // the function map's index maps, dropped at the end of its build
            // on the building thread, were a 23 ms stretch without an ask,
            // located by `cancel_latency` under RDEX_LATENCY_WHERE).
            self.checkpoint.release(value);
        }
    }
}

/// A [`Heavy`] list inside a count: what it holds when it goes is weighed and
/// settled ([`Checkpoint::release_weighed`], [`Checkpoint::settle_frees`]), so a
/// caller that takes the list off its count after the drop is never short
/// of what is live. A list taken out or never filled sends nothing to the
/// reaper, where a [`Heavy`] sends its empty value.
pub(crate) struct HeavyList<'c, 'p, E: Send + 'static> {
    list: Vec<E>,
    checkpoint: &'c Checkpoint<'p>,
}

impl<E: Send + 'static> HeavyList<'_, '_, E> {
    /// The list, out of the guard.
    pub(crate) fn into_inner(mut self) -> Vec<E> {
        std::mem::take(&mut self.list)
    }
}

impl<E: Send + 'static> std::ops::Deref for HeavyList<'_, '_, E> {
    type Target = Vec<E>;
    #[inline]
    fn deref(&self) -> &Vec<E> {
        &self.list
    }
}

impl<E: Send + 'static> std::ops::DerefMut for HeavyList<'_, '_, E> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Vec<E> {
        &mut self.list
    }
}

impl<E: Send + 'static> Drop for HeavyList<'_, '_, E> {
    fn drop(&mut self) {
        if self.list.capacity() == 0 {
            return;
        }
        let list = std::mem::take(&mut self.list);
        let bytes = (list.capacity() * std::mem::size_of::<E>()) as u64;
        self.checkpoint.release_weighed(list, bytes);
        self.checkpoint.settle_frees();
    }
}

/// A list that grows a fixed-size chunk at a time and is never re-allocated
/// whole: the collection a long loop pushes an unknown number of elements
/// into between two asks (fix round 4, N1).
///
/// A `Vec` that outgrows its capacity copies everything it holds in one
/// piece, and the fresh block's pages are faulted in by that copy: 16 ms for
/// two million 16-byte boundaries on an idle host, measured, and each page
/// fault cost up to 60 µs on the loaded host the re-review ran on. A
/// `HashSet` that grows re-hashes everything into a fresh table in one piece
/// (32–66 ms for the pointer-table scan's entries, measured, 70–145 ms in the
/// re-review). Here a push fills the last chunk or starts a new one — as
/// large as the list already is, from 16 up to [`CHUNK`](Self::CHUNK)
/// elements: no element is ever moved, and the pages
/// are touched in the order the pushes reach them. The one copy is
/// [`gather_under`], which lays the chunks end to end under the checkpoint
/// once the count is known.
pub(crate) struct Chunked<T> {
    chunks: Vec<Vec<T>>,
    len: usize,
}

impl<T> Default for Chunked<T> {
    fn default() -> Self {
        Chunked {
            chunks: Vec::new(),
            len: 0,
        }
    }
}

impl<T> Chunked<T> {
    /// The largest chunk: 64 Ki elements, half a megabyte of `u64`s — large
    /// enough that the chunk headers are a few hundred bytes for millions of
    /// elements, small enough that a new chunk's allocation is one call.
    pub(crate) const CHUNK: usize = 1 << 16;

    /// The first chunk: a list of a few elements — a small image's — does not
    /// take half a megabyte. Each new chunk holds as many as the list does
    /// already, up to [`CHUNK`](Self::CHUNK), so the headers stay
    /// logarithmic while the list is small and linear in 64 Ki steps after.
    const FIRST: usize = 16;

    /// An empty list; no allocation until the first push.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// `value` at the end.
    #[inline]
    pub(crate) fn push(&mut self, value: T) {
        match self.chunks.last_mut() {
            Some(last) if last.len() < last.capacity() => last.push(value),
            _ => {
                let mut chunk = Vec::with_capacity(self.len.clamp(Self::FIRST, Self::CHUNK));
                chunk.push(value);
                self.chunks.push(chunk);
            }
        }
        self.len += 1;
    }

    /// Every element of `values` at the end, in order.
    pub(crate) fn extend(&mut self, values: impl IntoIterator<Item = T>) {
        for value in values {
            self.push(value);
        }
    }

    /// How many elements it holds.
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// The elements in push order, a chunk at a time.
    pub(crate) fn slices(&self) -> impl Iterator<Item = &[T]> {
        self.chunks.iter().map(Vec::as_slice)
    }
}

/// The elements of `parts` laid end to end in push order in one `Vec`
/// allocated once at its final length, with `checkpoint` asked every [`PER_ITEM`]` * 16` elements copied (a 16 Ki-element piece is
/// a memcpy of 128–256 KiB and its first-touch faults: 0.08 ms measured on an
/// idle host). `None` when the checkpoint stopped it. What turns the
/// [`Chunked`] lists a scan collected into the sorted, de-duplicated vectors
/// it looks things up in (fix round 4, N1).
pub(crate) fn gather_under<T: Copy>(
    parts: &[&Chunked<T>],
    checkpoint: &Checkpoint<'_>,
) -> Option<Vec<T>> {
    lay_out_under(
        parts.iter().map(|part| part.len()).sum(),
        parts.iter().flat_map(|part| part.slices()),
        checkpoint,
    )
}

/// `values` copied into a `Vec` whose capacity is its length, under the
/// checkpoint as in [`gather_under`], the old block freed after: for a list
/// sized for more than it kept (a de-duplicated one) that is held on
/// through a long pass. `Vec::shrink_to_fit` does the same copy in one
/// piece (3.4–4.0 ms for 9 MB on an idle host, measured).
pub(crate) fn compact_under<T: Copy>(
    values: Vec<T>,
    checkpoint: &Checkpoint<'_>,
) -> Option<Vec<T>> {
    if values.capacity() == values.len() {
        return Some(values);
    }
    lay_out_under(values.len(), std::iter::once(values.as_slice()), checkpoint)
}

/// `len` elements from `slices`, in order, into one `Vec` of capacity
/// `len`, asking every [`PER_ITEM`]` * 16` elements.
fn lay_out_under<'a, T: Copy + 'a>(
    len: usize,
    slices: impl Iterator<Item = &'a [T]>,
    checkpoint: &Checkpoint<'_>,
) -> Option<Vec<T>> {
    const PIECE: usize = PER_ITEM as usize * 16;
    let mut out = Vec::with_capacity(len);
    let mut stride = checkpoint.stride(PER_ITEM * 16);
    for slice in slices {
        for piece in slice.chunks(PIECE) {
            if stride.tick_by(piece.len() as u32) {
                return None;
            }
            out.extend_from_slice(piece);
        }
    }
    Some(out)
}

/// `values` given the capacity `capacity`, as `Vec::reserve_exact` gives it,
/// with `checkpoint` asked every [`PER_ITEM`]` * 16` elements copied. `false`
/// when the checkpoint stopped it, `values` then unchanged. For a list that
/// doubles while it is filled: `reserve_exact` moves the whole list in one
/// call, a stretch without an ask that grows with the list (task
/// X86-DUMP-BOUNDS fix round 5: 17 and 35 ms as a hostile seed's staged rows
/// passed 8 and 16 million). The old block is
/// [released](Checkpoint::release_weighed) and settled before this returns,
/// so its free is not such a stretch either and a caller that then takes it
/// off a count is not short of what is live; a cancel in that wait is the
/// count's to answer ([`Checkpoint::stop_signal`]). A short list takes
/// `reserve_exact` itself and never asks, and so does any list of a call
/// with no probe: there is nothing to ask, and the allocator may grow the
/// block where it stands.
pub(crate) fn grow_under<T: Copy + Send + 'static>(
    values: &mut Vec<T>,
    capacity: usize,
    checkpoint: &Checkpoint<'_>,
) -> bool {
    const PIECE: usize = PER_ITEM as usize * 16;
    if values.len() <= PIECE || !checkpoint.has_probe() {
        values.reserve_exact(capacity - values.len());
        return true;
    }
    let mut grown = checkpoint.heavy_list(Vec::with_capacity(capacity));
    let mut stride = checkpoint.stride(PER_ITEM * 16);
    for piece in values.chunks(PIECE) {
        if stride.tick_by(piece.len() as u32) {
            return false;
        }
        grown.extend_from_slice(piece);
    }
    let old = std::mem::replace(values, grown.into_inner());
    let bytes = (old.capacity() * std::mem::size_of::<T>()) as u64;
    checkpoint.release_weighed(old, bytes);
    checkpoint.settle_frees();
    true
}

/// `values` sorted by `key`, **stably** — the order `slice::sort_by_key`
/// gives, so a tie keeps its first-pushed element first — with `checkpoint`
/// asked between runs and during the merges: a bottom-up merge sort over
/// runs of 64 Ki elements, each run sorted by the standard library. `false`
/// when the checkpoint stopped it, `values` then in no promised order (the
/// caller refuses its call). For the sorts of millions of elements a build
/// holds, which in one piece held the probe off for longer than the whole
/// latency budget (task R8: 185 ms for two million on `msedge.dll`).
///
/// The tail a merge copies once one run is exhausted is ticked by its length
/// too (fix round 2): the boundaries of `msedge.dll` arrive nearly sorted,
/// so the last pass exhausted one half at once and copied the other — tens
/// of megabytes — between two asks (24.6 ms measured).
pub(crate) fn sort_by_key_under<T: Copy, K: Ord>(
    values: &mut Vec<T>,
    key: impl Fn(&T) -> K,
    checkpoint: &Checkpoint<'_>,
) -> bool {
    const RUN: usize = 1 << 16;
    for run in values.chunks_mut(RUN) {
        if checkpoint.poll() {
            return false;
        }
        run.sort_by_key(&key);
    }
    let len = values.len();
    let mut width = RUN;
    if len <= RUN {
        return true;
    }
    let mut merged: Vec<T> = Vec::with_capacity(len);
    let mut stride = checkpoint.stride(PER_ITEM * 16);
    while width < len {
        merged.clear();
        let mut start = 0;
        while start < len {
            let middle = (start + width).min(len);
            let end = (start + 2 * width).min(len);
            let (mut left, mut right) = (start, middle);
            while left < middle && right < end {
                if stride.tick() {
                    return false;
                }
                // `<`, not `<=`: on a tie the left run — pushed first — wins.
                if key(&values[right]) < key(&values[left]) {
                    merged.push(values[right]);
                    right += 1;
                } else {
                    merged.push(values[left]);
                    left += 1;
                }
            }
            for tail in [left..middle, right..end] {
                for piece in values[tail].chunks(PER_ITEM as usize * 16) {
                    if stride.tick_by(piece.len() as u32) {
                        return false;
                    }
                    merged.extend_from_slice(piece);
                }
            }
            start = end;
        }
        std::mem::swap(values, &mut merged);
        width *= 2;
    }
    true
}

/// `values` with every run of elements of equal `key` reduced to its first —
/// `Vec::dedup_by_key` — with `checkpoint` asked every [`PER_ITEM`] elements.
/// `false` when the checkpoint stopped it, `values` then partial (the caller
/// refuses its call). For the millions of boundaries the pointer-table scan
/// holds, whose dedup in one piece was 5 ms of a 24.6 ms stretch without an
/// ask on `msedge.dll` (fix round 2).
pub(crate) fn dedup_by_key_under<T: Copy, K: PartialEq>(
    values: &mut Vec<T>,
    key: impl Fn(&T) -> K,
    checkpoint: &Checkpoint<'_>,
) -> bool {
    if !checkpoint.has_probe() {
        values.dedup_by(|a, b| key(a) == key(b));
        return true;
    }
    let mut write = 0usize;
    let mut stride = checkpoint.stride(PER_ITEM);
    for read in 0..values.len() {
        if stride.tick() {
            values.truncate(write);
            return false;
        }
        if write == 0 || key(&values[read]) != key(&values[write - 1]) {
            values[write] = values[read];
            write += 1;
        }
    }
    values.truncate(write);
    true
}

/// The value of a call made on [`Checkpoint::never`]: the doors without
/// options share the cancellable body, and a checkpoint without a probe
/// never reports a cancel — its flag is set only by a probe's `true` — so
/// the `Err` arm is unreachable by construction.
pub(crate) fn uncancelled<T>(result: Result<T, Cancelled>) -> T {
    result.expect("a checkpoint without a probe never reports a cancel")
}

/// A countdown over a [`Checkpoint`]: an inner loop's tick costs a
/// decrement and a branch, and asks the probe once per stride.
pub(crate) struct Stride<'c, 'p> {
    checkpoint: &'c Checkpoint<'p>,
    left: u32,
    every: u32,
    /// Every unit ticked so far, counted inside the stride itself: a test
    /// compares two code paths by what they actually ticked.
    #[cfg(test)]
    pub(crate) units: u64,
}

impl<'c, 'p> Stride<'c, 'p> {
    /// The checkpoint it counts for.
    pub(crate) fn checkpoint(&self) -> &'c Checkpoint<'p> {
        self.checkpoint
    }

    /// One unit of work: `true` when the call is cancelled (asked once per
    /// stride; between asks, `false`).
    #[inline]
    pub(crate) fn tick(&mut self) -> bool {
        self.tick_by(1)
    }

    /// `units` of work at once — bytes hashed, bytes decoded.
    #[inline]
    pub(crate) fn tick_by(&mut self, units: u32) -> bool {
        #[cfg(test)]
        {
            self.units += u64::from(units);
        }
        if self.left > units {
            self.left -= units;
            return false;
        }
        self.left = self.every;
        self.checkpoint.poll()
    }

    /// Whether some ask of the checkpoint has seen the probe answer `true`,
    /// without asking again ([`Checkpoint::was_cancelled`]).
    #[inline]
    pub(crate) fn was_cancelled(&self) -> bool {
        self.checkpoint.was_cancelled()
    }
}

/// One count for many short passes, kept by whatever makes them. A [`Stride`]
/// made inside a query counts that query alone: a query of fewer ticks than
/// the stride never asks, however many of them a caller makes between its own
/// asks, and a caller's stride multiplies the callee's (task X86-DUMP-BOUNDS
/// fix round 5: a relation query inside a pass over live owners, 56 ms without
/// an ask on a real module and growing with the conflicts a hub holds).
pub(crate) struct SharedStride<'c, 'p> {
    checkpoint: &'c Checkpoint<'p>,
    every: u32,
    left: std::cell::Cell<u32>,
}

impl SharedStride<'_, '_> {
    /// One unit of work: the checkpoint's answer once a stride, else `false`.
    #[inline]
    pub(crate) fn tick(&self) -> bool {
        // No probe: nothing to count towards. A decrement here is a store
        // the next visit's load waits on, on every relation visit of every
        // call, for an ask that never comes.
        if self.every == u32::MAX {
            return false;
        }
        let left = self.left.get();
        if left > 1 {
            self.left.set(left - 1);
            return false;
        }
        self.left.set(self.every);
        self.checkpoint.poll()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Task X86-DUMP-BOUNDS fix round 5: the move of a long list is pieces
    /// with an ask each, the same list at the same capacity, and a short
    /// list's growth never asks.
    #[test]
    fn a_long_list_grows_in_asked_pieces_and_a_short_one_does_not_ask() {
        const PIECE: usize = PER_ITEM as usize * 16;
        let (probe, asks) = counting(usize::MAX);
        let checkpoint = Checkpoint::new(Some(&probe));
        let mut long: Vec<u32> = (0..4 * PIECE as u32 + 5).collect();
        let want = long.clone();
        assert!(grow_under(&mut long, want.len() * 2, &checkpoint));
        assert_eq!(long, want);
        assert_eq!(long.capacity(), want.len() * 2);
        assert_eq!(asks.load(Ordering::Relaxed), 4);
        let mut short: Vec<u32> = (0..PIECE as u32).collect();
        assert!(grow_under(&mut short, PIECE * 2, &checkpoint));
        assert_eq!(short.capacity(), PIECE * 2);
        assert_eq!(asks.load(Ordering::Relaxed), 4);
    }

    /// A block the reaper gets, and what it weighs.
    fn a_large_block() -> (Vec<u8>, u64) {
        (vec![0; INLINE_FREE_BYTES as usize], INLINE_FREE_BYTES)
    }

    fn pending(checkpoint: &Checkpoint<'_>) -> usize {
        checkpoint
            .weighed
            .get()
            .map_or(0, |p| p.load(Ordering::Acquire))
    }

    /// Task X86-DUMP-BOUNDS fix round 6, review finding 1: with the reaper
    /// held back a wait goes on asking, and a cancel ends it with the bytes
    /// still the reaper's.
    #[test]
    fn a_wait_on_the_reaper_asks_and_a_cancel_ends_it() {
        let go = Arc::new(AtomicBool::new(false));
        stall_reaper(go.clone());
        let (probe, asks) = counting(3);
        let checkpoint = Checkpoint::new(Some(&probe));
        let (block, bytes) = a_large_block();
        checkpoint.release_weighed(block, bytes);
        assert_eq!(pending(&checkpoint), 1);
        checkpoint.settle_frees();
        assert_eq!(asks.load(Ordering::Relaxed), 3);
        assert!(checkpoint.was_cancelled());
        assert_eq!(pending(&checkpoint), 1, "the wait gave up, no more");
        go.store(true, Ordering::Release);
    }

    /// Fix round 7, review finding 1: the flag a count reads turns with the
    /// sticky flag, made before the cancel or after it.
    #[test]
    fn the_stop_signal_is_the_sticky_flag() {
        let flag = Arc::new(AtomicBool::new(false));
        let probe = probe_from_flag(flag.clone());
        let checkpoint = Checkpoint::new(Some(&probe));
        let before = checkpoint.stop_signal();
        assert!(!before.load(Ordering::Relaxed));
        flag.store(true, Ordering::Relaxed);
        assert!(!before.load(Ordering::Relaxed), "asked by nobody yet");
        assert!(checkpoint.poll());
        assert!(before.load(Ordering::Relaxed));
        let probe = probe_from_flag(flag);
        let checkpoint = Checkpoint::new(Some(&probe));
        assert!(checkpoint.poll());
        assert!(checkpoint.stop_signal().load(Ordering::Relaxed));
    }

    /// Noted when it is dropped.
    struct Counted(Arc<AtomicUsize>);
    impl Drop for Counted {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// Fix round 7, review finding 2: a worker that dies with weighed jobs
    /// queued. They are freed and complete as the queue goes, so a call that
    /// never cancels is not left waiting, and a job sent after that completes
    /// too. The probe ends the wait at a deadline only so that the old
    /// behaviour is a red test rather than a hung one.
    #[test]
    fn a_dead_reaper_leaves_no_wait_standing() {
        let start = std::time::Instant::now();
        let probe: CancelProbe =
            Arc::new(move || start.elapsed() > std::time::Duration::from_secs(10));
        let checkpoint = Checkpoint::new(Some(&probe));
        let count = checkpoint.weighed.get_or_init(Arc::default).clone();
        let freed = Arc::new(AtomicUsize::new(0));
        let job =
            || -> Job { Job::new(vec![Box::new(Counted(freed.clone()))], Some(count.clone())) };
        let (sender, receiver) = std::sync::mpsc::channel::<Job>();
        for _ in 0..3 {
            sender.send(job()).expect("the receiver is alive");
        }
        let worker = std::thread::spawn(move || {
            drop(receiver.recv());
            // No hook, so no message: the unwinding is what is under test.
            std::panic::resume_unwind(Box::new("the worker dies"));
        });
        assert!(worker.join().is_err());
        checkpoint.settle_frees();
        assert!(!checkpoint.was_cancelled(), "the wait ran to its deadline");
        assert_eq!(freed.load(Ordering::Acquire), 3, "freed, not forgotten");
        assert_eq!(pending(&checkpoint), 0);
        assert!(sender.send(job()).is_err());
        assert_eq!(freed.load(Ordering::Acquire), 4);
        assert_eq!(pending(&checkpoint), 0);
    }

    /// Fix round 7, review finding 3: a probe that panics inside a wait
    /// leaves the marker as it found it, so the thread's later asks are the
    /// work's.
    #[test]
    fn a_panic_in_a_wait_restores_the_wait_marker() {
        let go = Arc::new(AtomicBool::new(false));
        stall_reaper(go.clone());
        let probe: CancelProbe = Arc::new(|| std::panic::resume_unwind(Box::new("probe")));
        let checkpoint = Checkpoint::new(Some(&probe));
        let (block, bytes) = a_large_block();
        checkpoint.release_weighed(block, bytes);
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            checkpoint.settle_frees();
        }));
        go.store(true, Ordering::Release);
        assert!(unwound.is_err());
        assert!(!asked_by_a_wait());
    }

    /// The test binary again, running only `test` with `RDEX_CANCEL_CHILD`
    /// set: an abort there is the child's exit, seen here, where in this
    /// process it would end every test.
    fn in_a_child(test: &str) -> Option<std::process::Output> {
        if std::env::var_os("RDEX_CANCEL_CHILD").is_some() {
            return None;
        }
        let exe = std::env::current_exe().expect("the running test binary");
        let output = std::process::Command::new(exe)
            .args([&format!("cancel::tests::{test}"), "--exact", "--nocapture"])
            .env("RDEX_CANCEL_CHILD", "1")
            .output()
            .expect("the child starts");
        Some(output)
    }

    /// Fix round 7, review finding 3, in a child so that an abort shows: a
    /// probe that panics in the middle of a long list's growth, with the
    /// reaper held back. The half-grown list goes while the thread unwinds;
    /// asking the probe again from there is a panic during a panic.
    #[test]
    fn a_probe_that_panics_in_a_growth_is_not_asked_while_unwinding() {
        const PIECE: usize = PER_ITEM as usize * 16;
        const TOLD: &str = "the caller caught it";
        if let Some(child) =
            in_a_child("a_probe_that_panics_in_a_growth_is_not_asked_while_unwinding")
        {
            let told = String::from_utf8_lossy(&child.stdout);
            assert!(
                child.status.success() && told.contains(TOLD),
                "{:?}: {told}{}",
                child.status,
                String::from_utf8_lossy(&child.stderr)
            );
            return;
        }
        let go = Arc::new(AtomicBool::new(false));
        stall_reaper(go.clone());
        let asks = Arc::new(AtomicUsize::new(0));
        let seen = asks.clone();
        let probe: CancelProbe = Arc::new(move || {
            if seen.fetch_add(1, Ordering::Relaxed) + 1 >= 2 {
                std::panic::resume_unwind(Box::new("probe"));
            }
            false
        });
        let checkpoint = Checkpoint::new(Some(&probe));
        let mut long: Vec<u64> = vec![1; 8 * PIECE];
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            grow_under(&mut long, 16 * PIECE, &checkpoint);
        }));
        assert!(unwound.is_err());
        assert_eq!(asks.load(Ordering::Relaxed), 2, "asked while unwinding");
        assert_eq!(pending(&checkpoint), 1, "the reaper's, and nobody waits");
        go.store(true, Ordering::Release);
        println!("{TOLD}");
    }

    /// A wait ends when the reaper has freed the call's bytes, not before:
    /// they are what the caller's count still holds.
    #[test]
    fn a_wait_on_the_reaper_ends_when_it_has_freed() {
        let go = Arc::new(AtomicBool::new(false));
        stall_reaper(go.clone());
        let release = go.clone();
        let probe: CancelProbe = Arc::new(move || {
            assert!(asked_by_a_wait());
            release.store(true, Ordering::Release);
            false
        });
        let checkpoint = Checkpoint::new(Some(&probe));
        let (block, bytes) = a_large_block();
        checkpoint.release_weighed(block, bytes);
        checkpoint.settle_frees();
        assert!(go.load(Ordering::Acquire), "it never waited");
        assert_eq!(pending(&checkpoint), 0);
        assert!(!asked_by_a_wait());
    }

    /// A block under the inline line never reaches the queue, and a call
    /// with no probe frees all it is handed where it stands and waits for
    /// nobody.
    #[test]
    fn a_short_block_and_a_call_without_a_probe_free_inline() {
        struct Noted(Arc<AtomicBool>);
        impl Drop for Noted {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let (probe, _) = counting(usize::MAX);
        let checkpoint = Checkpoint::new(Some(&probe));
        let freed = Arc::new(AtomicBool::new(false));
        checkpoint.release_weighed(Noted(freed.clone()), INLINE_FREE_BYTES - 1);
        assert!(freed.load(Ordering::Acquire));
        let never = Checkpoint::never();
        let freed = Arc::new(AtomicBool::new(false));
        never.release_weighed(Noted(freed.clone()), u64::MAX / 2);
        assert!(freed.load(Ordering::Acquire));
        never.settle_frees();
    }

    /// A call with no probe grows as `reserve_exact` grows, and asks nothing.
    #[test]
    fn a_list_of_a_call_without_a_probe_takes_reserve_exact() {
        const PIECE: usize = PER_ITEM as usize * 16;
        let mut long: Vec<u32> = (0..4 * PIECE as u32).collect();
        let want = long.clone();
        assert!(grow_under(&mut long, want.len() * 2, &Checkpoint::never()));
        assert_eq!(long, want);
        assert_eq!(long.capacity(), want.len() * 2);
    }

    #[test]
    fn a_cancelled_growth_leaves_the_list_as_it_was() {
        const PIECE: usize = PER_ITEM as usize * 16;
        let (probe, asks) = counting(2);
        let checkpoint = Checkpoint::new(Some(&probe));
        let mut long: Vec<u32> = (0..4 * PIECE as u32).collect();
        let (want, capacity) = (long.clone(), long.capacity());
        assert!(!grow_under(&mut long, want.len() * 2, &checkpoint));
        assert_eq!(long, want);
        assert_eq!(long.capacity(), capacity);
        assert_eq!(asks.load(Ordering::Relaxed), 2);
    }

    /// The count outlives the pass: short passes of fewer ticks than the
    /// stride ask as one long one would, which a stride made per pass never
    /// does.
    #[test]
    fn a_shared_stride_counts_across_short_passes() {
        let (probe, asks) = counting(usize::MAX);
        let checkpoint = Checkpoint::new(Some(&probe));
        let shared = checkpoint.shared_stride(PER_ITEM);
        for _ in 0..16 {
            for _ in 0..PER_ITEM / 2 {
                assert!(!shared.tick());
            }
        }
        assert_eq!(asks.load(Ordering::Relaxed), 8);
    }

    /// A typed door's `Cancelled` shows the cancel sentence once under
    /// `{:#}`: the variant's `Display` is its own short sentence and
    /// [`Cancelled`] is its `source()`, never both (ARCH-AUDIT-1 fix round
    /// 1). And [`is_cancelled`] finds it through that source.
    #[test]
    fn a_typed_cancel_says_the_cancel_sentence_once_and_is_cancelled() {
        let errors = [
            anyhow::Error::from(crate::rtti::PeRttiError::Cancelled),
            anyhow::Error::from(crate::pointer_tables::PointerTablesError::Cancelled),
            anyhow::Error::from(crate::pe_imports_rebuild::PeImportsRebuildError::Cancelled),
        ];
        for error in errors {
            let text = format!("{error:#}");
            assert_eq!(
                text.matches("the caller's cancel probe answered true")
                    .count(),
                1,
                "the cancel sentence must appear exactly once: {text}"
            );
            assert!(is_cancelled(&error), "not found as a cancellation: {text}");
        }
    }

    fn counting(answer_true_from: usize) -> (CancelProbe, Arc<AtomicUsize>) {
        let asked = Arc::new(AtomicUsize::new(0));
        let seen = asked.clone();
        let probe: CancelProbe =
            Arc::new(move || seen.fetch_add(1, Ordering::Relaxed) + 1 >= answer_true_from);
        (probe, asked)
    }

    #[test]
    fn a_stride_asks_the_probe_once_per_stride() {
        let (probe, asked) = counting(usize::MAX);
        let checkpoint = Checkpoint::new(Some(&probe));
        let mut stride = checkpoint.stride(64);
        for _ in 0..64 * 10 {
            assert!(!stride.tick());
        }
        assert_eq!(asked.load(Ordering::Relaxed), 10);
        let mut weighted = checkpoint.stride(1000);
        for _ in 0..10 {
            assert!(!weighted.tick_by(250));
        }
        // 2,500 units over a stride of 1,000: two asks (at 1,000 and 2,000).
        assert_eq!(asked.load(Ordering::Relaxed), 12);
    }

    #[test]
    fn the_first_true_is_sticky_and_finish_refuses_after_it() {
        let flag = Arc::new(AtomicBool::new(false));
        let probe = probe_from_flag(flag.clone());
        let checkpoint = Checkpoint::new(Some(&probe));
        assert!(!checkpoint.poll());
        assert_eq!(checkpoint.finish(7), Ok(7));
        flag.store(true, Ordering::Relaxed);
        // Not asked yet: the work that finished is kept.
        assert_eq!(checkpoint.finish(7), Ok(7));
        assert!(checkpoint.poll());
        flag.store(false, Ordering::Relaxed);
        assert!(checkpoint.poll(), "sticky");
        assert_eq!(checkpoint.finish(7), Err(Cancelled));
        assert_eq!(checkpoint.check(), Err(Cancelled));
    }

    /// Contract 5 in every feature shape: what a cancelled call buried is
    /// freed on the reaper thread, never on the caller's (fix round 1, F1).
    #[test]
    fn a_cancelled_calls_work_is_freed_on_the_reaper_thread() {
        struct Tell(std::sync::mpsc::Sender<Option<String>>);
        impl Drop for Tell {
            fn drop(&mut self) {
                let _ = self
                    .0
                    .send(std::thread::current().name().map(str::to_string));
            }
        }
        let (sender, receiver) = std::sync::mpsc::channel();
        {
            let probe: CancelProbe = Arc::new(|| true);
            let checkpoint = Checkpoint::new(Some(&probe));
            assert!(checkpoint.poll());
            checkpoint.bury(Tell(sender));
        }
        let freed_on = receiver
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the buried value is freed");
        assert_eq!(freed_on.as_deref(), Some("rdex-cancel-reaper"));
    }

    /// R7 (fix round 3): a buried value whose `Drop` panics does not take
    /// the reaper with it — the next cancelled call's work is still freed on
    /// the reaper thread, and the backlog returns to zero.
    #[test]
    fn a_panicking_drop_does_not_kill_the_reaper() {
        struct Bomb;
        impl Drop for Bomb {
            fn drop(&mut self) {
                panic!("a buried value whose Drop panics");
            }
        }
        // Fix round 7, review finding 2: and one whose panic's payload does.
        struct PayloadBomb;
        impl Drop for PayloadBomb {
            fn drop(&mut self) {
                std::panic::panic_any(Bomb);
            }
        }
        struct Tell(std::sync::mpsc::Sender<Option<String>>);
        impl Drop for Tell {
            fn drop(&mut self) {
                let _ = self
                    .0
                    .send(std::thread::current().name().map(str::to_string));
            }
        }
        // The panic's message would otherwise print on the reaper thread.
        let hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let probe: CancelProbe = Arc::new(|| true);
        {
            let checkpoint = Checkpoint::new(Some(&probe));
            assert!(checkpoint.poll());
            checkpoint.bury(Bomb);
            checkpoint.bury(PayloadBomb);
        }
        let (sender, receiver) = std::sync::mpsc::channel();
        {
            let checkpoint = Checkpoint::new(Some(&probe));
            assert!(checkpoint.poll());
            checkpoint.bury(Tell(sender));
        }
        let freed_on = receiver.recv_timeout(std::time::Duration::from_secs(10));
        std::panic::set_hook(hook);
        assert_eq!(
            freed_on
                .expect("the value buried after the bomb is freed")
                .as_deref(),
            Some("rdex-cancel-reaper"),
            "the reaper thread survived the panicking Drop and freed the next batch"
        );
        let start = std::time::Instant::now();
        while reaper_backlog() > 0 {
            assert!(
                start.elapsed() < std::time::Duration::from_secs(10),
                "the backlog is stuck at {} after a panicking Drop",
                reaper_backlog()
            );
            std::thread::yield_now();
        }
    }

    /// The cost of one ask on this build: what the per-ask ceiling of
    /// `tests/cancel_latency.rs::the_asks_cost_under_one_percent_of_each_run`
    /// (50 ns) is argued from (fix round 1, F4). An instrument, run by hand in
    /// release: `cargo test --release -p rdex --lib -- --ignored --nocapture
    /// measure_the_cost_of_one_ask`.
    #[test]
    #[ignore = "an instrument, run by hand in release"]
    fn measure_the_cost_of_one_ask() {
        const ASKS: u32 = 50_000_000;
        let flag = Arc::new(AtomicBool::new(false));
        let probe = probe_from_flag(flag);
        let checkpoint = Checkpoint::new(Some(&probe));
        let start = std::time::Instant::now();
        let mut seen = 0u32;
        for _ in 0..ASKS {
            seen += u32::from(std::hint::black_box(&checkpoint).poll());
        }
        let took = start.elapsed();
        assert_eq!(seen, 0);
        eprintln!(
            "ONE ASK: {:.2} ns ({ASKS} asks in {:.1} ms)",
            took.as_secs_f64() * 1e9 / f64::from(ASKS),
            took.as_secs_f64() * 1e3
        );
    }

    #[test]
    fn without_a_probe_nothing_is_ever_cancelled() {
        let checkpoint = Checkpoint::never();
        let mut stride = checkpoint.stride(1);
        for _ in 0..10_000 {
            assert!(!stride.tick());
        }
        assert!(!checkpoint.poll());
        assert_eq!(checkpoint.finish(()), Ok(()));
    }

    #[test]
    fn is_cancelled_sees_the_struct_and_every_typed_variant() {
        assert!(is_cancelled(&anyhow::Error::from(Cancelled)));
        assert!(is_cancelled(
            &anyhow::Error::from(Cancelled).context("building the map")
        ));
        assert!(is_cancelled(&anyhow::Error::from(
            crate::rtti::PeRttiError::Cancelled
        )));
        assert!(is_cancelled(&anyhow::Error::from(
            crate::pointer_tables::PointerTablesError::Cancelled
        )));
        assert!(is_cancelled(&anyhow::Error::from(
            crate::pe_imports_rebuild::PeImportsRebuildError::Cancelled
        )));
        assert!(!is_cancelled(&anyhow::anyhow!("not a cancel")));
    }

    #[test]
    fn the_cancellable_sort_is_the_standard_stable_sort() {
        // Keys with many ties, so stability is visible: (key, position).
        let mut state = 0x2545_f491_4f6c_dd1du64;
        for len in [0usize, 1, 7, (1 << 16) - 1, 1 << 16, (1 << 16) + 1, 300_001] {
            let values: Vec<(u32, usize)> = (0..len)
                .map(|i| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    ((state % 1000) as u32, i)
                })
                .collect();
            let mut expected = values.clone();
            expected.sort_by_key(|&(k, _)| k);
            let mut got = values;
            assert!(sort_by_key_under(
                &mut got,
                |&(k, _)| k,
                &Checkpoint::never()
            ));
            assert_eq!(got, expected, "{len} elements");
        }
    }

    /// The tails a merge copies are ticked: a nearly sorted input of two
    /// runs asks the probe during the copy, not only in the comparison loop.
    #[test]
    fn a_merge_that_copies_its_tail_asks_the_probe_while_copying() {
        let (probe, asked) = counting(usize::MAX);
        let checkpoint = Checkpoint::new(Some(&probe));
        // Two runs of 64 Ki, the first entirely below the second: the one
        // merge pass walks the left run through its comparison loop (64 Ki
        // ticks, 4 asks at PER_ITEM * 16) and then copies the whole right
        // run as a tail.
        let mut values: Vec<u32> = (0..(1 << 17)).collect();
        assert!(sort_by_key_under(&mut values, |&v| v, &checkpoint));
        let asks = asked.load(Ordering::Relaxed);
        // One poll per run, 4 asks in the comparison loop, and 4 for the
        // tail's 64 Ki elements in PER_ITEM * 16 pieces: 10. Without the
        // tail ticks it was 6.
        assert_eq!(asks, 10, "{asks} asks");
        assert!(values.windows(2).all(|w| w[0] <= w[1]));
    }

    #[test]
    fn the_cancellable_dedup_is_the_standard_dedup() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for len in [0usize, 1, 2, 5, 1023, 1024, 1025, 300_001] {
            let mut values: Vec<(u32, usize)> = (0..len)
                .map(|i| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    ((state % 7) as u32, i)
                })
                .collect();
            values.sort_by_key(|&(k, _)| k);
            let mut expected = values.clone();
            expected.dedup_by_key(|&mut (k, _)| k);
            let mut got = values;
            assert!(dedup_by_key_under(
                &mut got,
                |&(k, _)| k,
                &Checkpoint::never()
            ));
            assert_eq!(got, expected, "{len} elements");
        }
        let probe: CancelProbe = Arc::new(|| true);
        let checkpoint = Checkpoint::new(Some(&probe));
        let mut values: Vec<u32> = (0..10_000).map(|i| i / 3).collect();
        assert!(!dedup_by_key_under(&mut values, |&v| v, &checkpoint));
    }

    /// Fix round 4: a chunked list laid out is the `Vec` the same pushes
    /// build, element for element and in order, across chunk boundaries and
    /// over several lists; compacting keeps the elements and drops the
    /// spare capacity; a cancel stops both.
    #[test]
    fn a_chunked_list_lays_out_as_the_vec_of_the_same_pushes() {
        let chunk = Chunked::<u64>::CHUNK;
        for lens in [
            [0usize, 0],
            [1, 0],
            [0, 1],
            [chunk - 1, 1],
            [chunk, chunk],
            [chunk + 1, 2 * chunk + 7],
        ] {
            let mut lists = [Chunked::new(), Chunked::new()];
            let mut expected: Vec<u64> = Vec::new();
            for (which, &len) in lens.iter().enumerate() {
                let values = (0..len as u64).map(|i| i * 3 + which as u64);
                lists[which].extend(values.clone());
                expected.extend(values);
                assert_eq!(lists[which].len(), len);
            }
            let got = gather_under(&[&lists[0], &lists[1]], &Checkpoint::never())
                .expect("a checkpoint without a probe never stops it");
            assert_eq!(got, expected, "lists of {lens:?}");
            assert_eq!(got.capacity(), got.len(), "sized once, at its final length");
        }
        let mut spare: Vec<u32> = Vec::with_capacity(10_000);
        spare.extend(0..1_000);
        let compact = compact_under(spare.clone(), &Checkpoint::never()).expect("uncancelled");
        assert_eq!(compact, spare);
        assert_eq!(compact.capacity(), compact.len());

        let probe: CancelProbe = Arc::new(|| true);
        let checkpoint = Checkpoint::new(Some(&probe));
        let mut long = Chunked::new();
        long.extend(0..100_000u64);
        assert_eq!(gather_under(&[&long], &checkpoint), None);
        let mut spare: Vec<u32> = Vec::with_capacity(200_000);
        spare.extend(0..100_000);
        assert_eq!(compact_under(spare, &checkpoint), None);
    }

    /// Fix round 4: `release` frees on the reaper thread when the call has a
    /// probe — the latency it promised — and inline when it has none.
    #[test]
    fn a_released_value_is_freed_off_the_thread_only_under_a_probe() {
        struct Tell(std::sync::mpsc::Sender<Option<String>>);
        impl Drop for Tell {
            fn drop(&mut self) {
                let _ = self
                    .0
                    .send(std::thread::current().name().map(str::to_string));
            }
        }
        let (sender, receiver) = std::sync::mpsc::channel();
        let probe: CancelProbe = Arc::new(|| false);
        Checkpoint::new(Some(&probe)).release(Tell(sender.clone()));
        let freed_on = receiver
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the released value is freed");
        assert_eq!(freed_on.as_deref(), Some("rdex-cancel-reaper"));
        Checkpoint::never().release(Tell(sender));
        let freed_on = receiver
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the released value is freed");
        assert_eq!(freed_on, std::thread::current().name().map(str::to_string));
    }

    #[test]
    fn a_cancelled_sort_says_so() {
        let probe: CancelProbe = Arc::new(|| true);
        let checkpoint = Checkpoint::new(Some(&probe));
        let mut values: Vec<u32> = (0..200_000).rev().collect();
        assert!(!sort_by_key_under(&mut values, |&v| v, &checkpoint));
    }

    #[test]
    fn options_are_owned_shareable_values() {
        fn pinned<T: 'static + Send + Sync + Clone + Default>() {}
        pinned::<ReadOptions>();
        // `RecoverOptions` had both before task R8, and keeps them.
        fn unwind_safe<T: std::panic::UnwindSafe + std::panic::RefUnwindSafe>() {}
        unwind_safe::<ReadOptions>();
        unwind_safe::<crate::rtti::RecoverOptions>();
        unwind_safe::<crate::function_map::FunctionMapOptions>();
        unwind_safe::<crate::pointer_tables::PointerTableOptions>();
        let options = ReadOptions::new().with_cancel(Arc::new(|| false));
        assert_eq!(
            format!("{options:?}"),
            "ReadOptions { cancel: Some(<probe>) }"
        );
        assert_eq!(
            format!("{:?}", ReadOptions::new()),
            "ReadOptions { cancel: None }"
        );
    }
}
