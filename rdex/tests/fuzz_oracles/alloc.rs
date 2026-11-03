//! The counting allocator the fuzz oracles read their memory and work from.
//!
//! Each binary that runs an oracle — a fuzz target under `rdex/fuzz/`, the
//! regression replay `tests/fuzz_regressions.rs`, the reservation guard
//! `tests/declared_count_reservations.rs`, the per-row cost
//! `tests/clr_metadata_memory.rs` and the pointer-table budget
//! `tests/pointer_tables_budget_test.rs` — installs [`Counting`] as its
//! global allocator; [`measure`] then reports, for one call, the bytes held
//! at its peak above what was held when it began, and the bytes and
//! allocations it asked for in all. The counters are the process's, so a
//! binary that measures runs one measurement at a time (the replay holds a
//! lock; libFuzzer runs one input at a time per process).
//!
//! # Whose allocations count (task FUZZREG-FLAKE)
//!
//! One measurement at a time is not one *allocating thread* at a time. In a
//! `cargo test` binary libtest runs tests on threads of their own, and a test
//! that has released the lock is still running libtest's code: it copies the
//! output it captured (`to_vec` of the capture buffer, megabytes for a replay
//! that prints a line per input) and hands it to libtest's main thread, which
//! drops it. Both landed in whatever measurement held the lock: the copy as
//! a foreign peak (`minidump_streams`' object census read 1.2–2.2 MB over
//! its bound in 3 of 6 full runs), the drop as a foreign *release* that hid
//! as many bytes of the measured call's own peak.
//!
//! So the allocator attributes:
//!
//! * **A thread that has measured** and is not measuring now — a test
//!   thread after its replay, the only kind of thread that runs libtest's
//!   post-test copy — counts nothing: its allocations are *excluded*
//!   ([`Usage::excluded`] says how many bytes, for the record).
//! * **Every other thread counts**: the measuring thread, and the threads a
//!   measured call works on without ever measuring itself — rayon's workers
//!   (the RTTI sweep under `parallel`), `rdex::demangle`'s helper thread.
//!   Libtest's main thread is one of these; what it allocates while a test
//!   runs is a result line, not a buffer.
//! * **A release counts when the allocation did**, on whichever thread it
//!   happens: each block carries a one-byte mark, in a prefix ahead of the
//!   caller's bytes, saying whether its bytes are in the count, so a
//!   foreign drop of an uncounted block cannot lower it.
//! * **A release counts only in the measurement that counted the
//!   allocation** (task ALLOC-FLOOR): each block also carries the number of
//!   the measurement it was counted in, and a block counted before this
//!   measurement began leaves this one's count untouched when it is
//!   released ([`Usage::earlier_released`] says how many bytes, for the
//!   record). Without it a thread that never measured — libtest's main
//!   thread, a thread that is ending — freeing a few bytes it had allocated
//!   before the measurement lowered the count below where the measurement
//!   began, and the peak came in 55 and 109 bytes under the self-test's
//!   3 MiB floor on a shared host. A block counted earlier and grown during
//!   the measurement is charged its growth, and keeps its earlier number.
//!
//! The count is then the bytes the measurement's own blocks hold, and the
//! growth of earlier blocks: it starts at zero and never falls below it.
//! That is exact, not likely: the measurement's number and its count are
//! one atomic word ([`COUNT`]), so an allocation reads the number it is
//! stamped with in the same step that adds it, a release lowers the count
//! only in a step that finds its own number still there, and a measurement
//! starts with one step that takes the next number and zeroes the count.
//! So a call that frees blocks counted before it began has a peak that can
//! exceed its own by at most [`Usage::earlier_released`]; it is never under.
//! A number is never taken twice in one process: the measurement after the
//! last one [`EPOCH_MASK`] holds panics rather than wrap (review D LOW-2).
//!
//! What is left is what a thread that never measured allocates while
//! another measures: libtest spawning the next test's thread, and that test
//! before it reaches the lock — bytes, not megabytes, and only ever upward.
//! The self-tests `the_measure_counts_its_helpers_and_not_a_finished_measurer`
//! and `a_release_of_a_block_counted_before_the_measurement_does_not_lower_it`
//! in the replay pin all four rules.
//!
//! # `unsafe`
//!
//! `GlobalAlloc` is an `unsafe` trait. Every call is forwarded to `System`
//! with the caller's layout grown by the mark's prefix; the counters only
//! observe the caller's sizes. `tests/` and the fuzz crate are separate
//! crates, exempt from `rdex`'s `deny(unsafe_code)`.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::ptr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// Forwards to `System` and counts.
pub struct Counting;

/// The low bits of [`COUNT`] and [`PEAK`] hold bytes: 36 of them, 64 GiB,
/// which no measurement on this host holds at once (the largest bound an
/// oracle sets is a few hundred MB).
const COUNT_BITS: u32 = 36;
const COUNT_MASK: u64 = (1 << COUNT_BITS) - 1;
/// The high 28 bits hold the measurement's number, compared for equality
/// only. Number 0 is the one before any measurement; measurements take 1 to
/// 268,435,455, some thirty million `pe_image` inputs in one fuzzing
/// process, and the one after the last is refused ([`next_epoch`]): a
/// wrapped number would match blocks an earlier measurement counted and
/// still holds, and their release would lower the new measurement's peak
/// under its own (review D LOW-2). A campaign that long restarts its
/// process.
const EPOCH_MASK: u64 = (1 << (64 - COUNT_BITS)) - 1;

/// The last measurement number this process may take: [`EPOCH_MASK`], lower
/// only while a [`limit_measurements`] guard lives.
static LAST_EPOCH: AtomicU64 = AtomicU64::new(EPOCH_MASK);

/// The number after `current`, or none when `current` is `last`: numbers
/// are never reused.
fn next_epoch(current: u64, last: u64) -> Option<u64> {
    (current < last).then_some(current + 1)
}

/// Leaves this process `left` more measurement numbers until the guard
/// drops, so a test reaches the last number without 268 million
/// measurements. It never lowers the number now counting: the numbers taken
/// stay unique.
#[allow(
    dead_code,
    reason = "used by fuzz_regressions only; the other binaries include this file too"
)]
#[must_use = "the limit lasts while the guard lives"]
pub fn limit_measurements(left: u64) -> impl Drop {
    struct Limit;
    impl Drop for Limit {
        fn drop(&mut self) {
            LAST_EPOCH.store(EPOCH_MASK, Ordering::SeqCst);
        }
    }
    LAST_EPOCH.store((epoch() + left).min(EPOCH_MASK), Ordering::SeqCst);
    Limit
}

/// The number of the measurement now counting, above the bytes counted in
/// it: every counted allocation adds its size, and a release subtracts it
/// only in the measurement that counted it. One word, so that the number and
/// the count are read and changed together (see the module's last
/// paragraph).
static COUNT: AtomicU64 = AtomicU64::new(0);
/// A measurement's number above the most its count held: replaced, not
/// raised, when the number is not the current one.
static PEAK: AtomicU64 = AtomicU64::new(0);
static EARLIER_RELEASED: AtomicUsize = AtomicUsize::new(0);
static TOTAL: AtomicUsize = AtomicUsize::new(0);
static CALLS: AtomicUsize = AtomicUsize::new(0);
static EXCLUDED: AtomicUsize = AtomicUsize::new(0);

/// A thread that has never measured: counts.
const NEVER_MEASURED: u8 = 0;
/// A thread inside [`measure`]: counts.
const MEASURING: u8 = 1;
/// A thread that has measured and is not measuring now: excluded.
const MEASURED: u8 = 2;

thread_local! {
    // `const`-initialised and without a destructor: reading it never
    // allocates, so the allocator may read it.
    static ROLE: Cell<u8> = const { Cell::new(NEVER_MEASURED) };
}

/// Whether an allocation made on this thread now is in the count. A thread
/// whose slot is gone (being torn down) counts, as every thread did before.
fn counts_here() -> bool {
    ROLE.try_with(|role| role.get() != MEASURED).unwrap_or(true)
}

/// The block's mark: its bytes are in the count, or are not.
const COUNTED: u8 = 1;
const UNCOUNTED: u8 = 0;

/// The prefix ahead of the caller's bytes: at least 16, and a multiple of
/// the alignment (a power of two), so the caller's pointer keeps it. The
/// mark is its last byte, and the eight bytes from its sixteenth-last hold
/// the number of the measurement the block was counted in ([`COUNT`]).
fn prefix(align: usize) -> usize {
    align.max(16)
}

/// The layout asked of `System` for a caller's `size` at `align`, or none
/// when it does not exist.
fn outer(size: usize, align: usize) -> Option<Layout> {
    Layout::from_size_align(size.checked_add(prefix(align))?, align).ok()
}

/// The measurement number in a packed word.
fn epoch_of(word: u64) -> u64 {
    word >> COUNT_BITS
}

/// Adds `by` counted bytes and answers the number of the measurement they
/// were counted in, read in the same step.
fn grew(by: usize) -> u64 {
    let now = COUNT
        .fetch_add(by as u64, Ordering::SeqCst)
        .wrapping_add(by as u64);
    raise_peak(now);
    TOTAL.fetch_add(by, Ordering::Relaxed);
    epoch_of(now)
}

/// Raises [`PEAK`] to the packed count `now`, or replaces it when it holds
/// an earlier measurement's number; does nothing once `now` is not the
/// current measurement's (an add that a new measurement overtook), so a
/// late add never overwrites the current measurement's peak.
fn raise_peak(now: u64) {
    let mut seen = PEAK.load(Ordering::SeqCst);
    loop {
        let current = epoch();
        if epoch_of(now) != current
            || (epoch_of(seen) == current && seen & COUNT_MASK >= now & COUNT_MASK)
        {
            return;
        }
        match PEAK.compare_exchange_weak(seen, now, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return,
            Err(actual) => seen = actual,
        }
    }
}

/// The size [`allocations_of`] watches (`usize::MAX`: none), and how many
/// counted allocations (or reallocations to it) had that size.
static WATCHED: AtomicUsize = AtomicUsize::new(usize::MAX);
static WATCHED_HITS: AtomicUsize = AtomicUsize::new(0);

fn watched(size: usize) {
    if size == WATCHED.load(Ordering::Relaxed) {
        WATCHED_HITS.fetch_add(1, Ordering::Relaxed);
    }
}

/// The number of the measurement now counting.
fn epoch() -> u64 {
    epoch_of(COUNT.load(Ordering::SeqCst))
}

/// The measurement number in the prefix of the caller's block at `user`.
///
/// # Safety
///
/// `user` is a caller's pointer this allocator handed out, so the 16 bytes
/// ahead of it are its prefix.
unsafe fn stamp_of(user: *mut u8) -> u64 {
    // SAFETY: the prefix is at least 16 bytes (the caller's contract); the
    // stamp is the first eight of its last sixteen, read unaligned because
    // the block's alignment may be less than eight.
    unsafe { user.sub(16).cast::<u64>().read_unaligned() }
}

/// Writes `epoch` as the block's measurement number.
///
/// # Safety
///
/// As [`stamp_of`].
unsafe fn stamp(user: *mut u8, epoch: u64) {
    // SAFETY: as in `stamp_of`; only this allocator reads or writes the
    // prefix.
    unsafe { user.sub(16).cast::<u64>().write_unaligned(epoch) }
}

/// A counted block of `size` bytes stamped `stamp` is released, shrinks by
/// `size`, or leaves the count: the count goes down only in a step that
/// finds the block's own measurement still counting, and never below zero.
fn released(size: usize, stamp: u64) {
    let by = size as u64;
    let mut seen = COUNT.load(Ordering::SeqCst);
    while epoch_of(seen) == stamp && seen & COUNT_MASK >= by {
        match COUNT.compare_exchange_weak(seen, seen - by, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return,
            Err(actual) => seen = actual,
        }
    }
    EARLIER_RELEASED.fetch_add(size, Ordering::Relaxed);
}

/// Marks a block `System` just returned at `base` and answers the caller's
/// pointer; counts its `size` when this thread counts.
///
/// # Safety
///
/// `base` is a live block of at least `prefix(align) + size` bytes, aligned
/// to `align`.
unsafe fn admit(base: *mut u8, size: usize, align: usize) -> *mut u8 {
    let pad = prefix(align);
    // SAFETY: `pad` is inside the block (the caller's contract), so `user`
    // and the mark at `user - 1` are inside it too.
    let user = unsafe { base.add(pad) };
    let counted = counts_here();
    // The number the block is stamped with is the one its bytes were added
    // under, read in the same step (an uncounted block's is never read).
    let number = if counted {
        watched(size);
        grew(size)
    } else {
        EXCLUDED.fetch_add(size, Ordering::Relaxed);
        epoch()
    };
    CALLS.fetch_add(usize::from(counted), Ordering::Relaxed);
    // SAFETY: as above; the mark and the stamp are in the prefix, which
    // only this allocator reads or writes.
    unsafe {
        user.sub(1).write(if counted { COUNTED } else { UNCOUNTED });
        stamp(user, number);
    }
    user
}

// SAFETY: every call is forwarded to `System` with the caller's layout grown
// by `prefix(align)` bytes ahead (a multiple of the alignment, so the
// caller's pointer `base + prefix` keeps the alignment it asked for), and
// the caller is handed `base + prefix`; `dealloc` and `realloc` step back
// by the same prefix, computed from the same layout the caller passes back,
// and hand `System` the same grown layout. The one byte the allocator keeps
// in the prefix is never handed to the caller. The counters are atomics.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let Some(outer) = outer(layout.size(), layout.align()) else {
            return ptr::null_mut();
        };
        // SAFETY: `outer` has a non-zero size (the prefix).
        let base = unsafe { System.alloc(outer) };
        if base.is_null() {
            return base;
        }
        // SAFETY: `base` is a live block of `outer`'s size and alignment.
        unsafe { admit(base, layout.size(), layout.align()) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let Some(outer) = outer(layout.size(), layout.align()) else {
            return ptr::null_mut();
        };
        // SAFETY: as in `alloc`.
        let base = unsafe { System.alloc_zeroed(outer) };
        if base.is_null() {
            return base;
        }
        // SAFETY: as in `alloc`.
        unsafe { admit(base, layout.size(), layout.align()) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let pad = prefix(layout.align());
        // SAFETY: `ptr` came from `alloc`/`realloc` with this layout, so it
        // is `base + pad` of a block whose mark is at `ptr - 1` and whose
        // stamp is at `ptr - 16`, both in the prefix.
        let (base, mark, stamp) = unsafe { (ptr.sub(pad), ptr.sub(1).read(), stamp_of(ptr)) };
        // SAFETY: the block was allocated with exactly this grown layout,
        // which therefore exists.
        let outer =
            unsafe { Layout::from_size_align_unchecked(layout.size() + pad, layout.align()) };
        // SAFETY: `base` and `outer` are what `System` handed out.
        unsafe { System.dealloc(base, outer) };
        if mark == COUNTED {
            released(layout.size(), stamp);
        }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let pad = prefix(layout.align());
        if outer(new_size, layout.align()).is_none() {
            return ptr::null_mut();
        }
        // SAFETY: as in `dealloc`.
        let base = unsafe { ptr.sub(pad) };
        // SAFETY: as in `dealloc`.
        let old = unsafe { Layout::from_size_align_unchecked(layout.size() + pad, layout.align()) };
        // SAFETY: `base` and `old` are what `System` handed out, and the new
        // grown size forms a layout (checked above).
        let base = unsafe { System.realloc(base, old, new_size + pad) };
        if base.is_null() {
            // The block is untouched, and so are the counters.
            return base;
        }
        // SAFETY: `System.realloc` kept the prefix's bytes, mark included.
        let user = unsafe { base.add(pad) };
        // SAFETY: as above: the mark and the stamp are in the prefix, which
        // `System.realloc` kept.
        let (was, then) = unsafe { (user.sub(1).read() == COUNTED, stamp_of(user)) };
        let now = counts_here();
        CALLS.fetch_add(usize::from(now), Ordering::Relaxed);
        if now {
            watched(new_size);
        }
        // The number a block that enters the count is stamped with.
        let mut entered = None;
        match (was, now) {
            // A block counted earlier and grown keeps its number: its
            // growth is added here, and its release later lowers no count.
            (true, true) if new_size >= layout.size() => {
                grew(new_size - layout.size());
            }
            // A shrink lowers the count only in the measurement that
            // counted the block.
            (true, true) => released(layout.size() - new_size, then),
            // The block leaves the count, or enters it, whole.
            (true, false) => {
                released(layout.size(), then);
                EXCLUDED.fetch_add(new_size, Ordering::Relaxed);
            }
            (false, true) => entered = Some(grew(new_size)),
            (false, false) => {
                EXCLUDED.fetch_add(new_size.saturating_sub(layout.size()), Ordering::Relaxed);
            }
        }
        if was != now {
            // SAFETY: the mark and the stamp are in the prefix of the live
            // block.
            unsafe {
                user.sub(1).write(if now { COUNTED } else { UNCOUNTED });
                if let Some(number) = entered {
                    stamp(user, number);
                }
            }
        }
        user
    }
}

/// What one call allocated.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    /// The most bytes held at once during the call, above what was held
    /// when it began: never under the call's own, and over it by at most
    /// `earlier_released` (blocks counted before the call that it freed).
    pub peak: usize,
    /// The bytes it asked for in all (a `realloc` counts its growth).
    pub total: usize,
    /// How many allocations it made (a `realloc` counts as one).
    pub calls: usize,
    /// The bytes other threads that had measured allocated meanwhile, kept
    /// out of the three above (see the module's "Whose allocations count").
    pub excluded: usize,
    /// The bytes of blocks counted before the call began that were released
    /// (or shrank, or left the count) during it, on any thread: kept out of
    /// `peak`, which they would have lowered below where the call began
    /// (task ALLOC-FLOOR).
    pub earlier_released: usize,
}

/// Puts this thread's role back when the measured call returns or unwinds.
struct Role(u8);

impl Drop for Role {
    fn drop(&mut self) {
        let _ = ROLE.try_with(|role| role.set(self.0));
    }
}

/// Makes this thread the measuring one until the guard drops; then it is a
/// thread that has measured. A measurement nested in one stays measuring
/// when it returns.
fn measuring() -> Role {
    let before = ROLE.with(|role| role.replace(MEASURING));
    Role(if before == MEASURING {
        MEASURING
    } else {
        MEASURED
    })
}

/// Run `f` and report how many allocations of exactly `size` bytes it made
/// (a reallocation to `size` counts), under the same attribution as
/// [`measure`]; one such count at a time, and not inside a [`measure`] of
/// another thread.
#[allow(
    dead_code,
    reason = "used by pointer_tables_budget_test only; the other binaries include this file too"
)]
pub fn allocations_of<T>(size: usize, f: impl FnOnce() -> T) -> (T, usize) {
    let _role = measuring();
    WATCHED_HITS.store(0, Ordering::Relaxed);
    WATCHED.store(size, Ordering::Relaxed);
    let out = f();
    WATCHED.store(usize::MAX, Ordering::Relaxed);
    (out, WATCHED_HITS.load(Ordering::Relaxed))
}

/// Run `f` and report what it allocated. Meaningful only in a binary whose
/// global allocator is [`Counting`], one measurement at a time, and not
/// nested in another (or in [`allocations_of`]): a nested one could not
/// start its own count. From its first call on, this thread's allocations
/// outside a measurement are excluded from every other thread's.
///
/// It starts with one step that takes the next number and zeroes the count
/// ([`COUNT`]); from then on only an allocation stamped with that number,
/// added in the same step that read it, can be taken off again, so the count
/// never falls below zero and the peak is the call's own, plus at most
/// [`Usage::earlier_released`] (task ALLOC-FLOOR).
pub fn measure<T>(f: impl FnOnce() -> T) -> (T, Usage) {
    assert!(
        ROLE.with(|role| role.get()) != MEASURING,
        "alloc::measure nested in a measurement: the outer one's count would be the inner one's start"
    );
    let _role = measuring();
    let total = TOTAL.load(Ordering::Relaxed);
    let calls = CALLS.load(Ordering::Relaxed);
    let excluded = EXCLUDED.load(Ordering::Relaxed);
    let earlier_released = EARLIER_RELEASED.load(Ordering::Relaxed);
    // One step: the next number, and a count of zero.
    let mut seen = COUNT.load(Ordering::SeqCst);
    let number = loop {
        let last = LAST_EPOCH.load(Ordering::SeqCst);
        let Some(next) = next_epoch(epoch_of(seen), last) else {
            panic!(
                "alloc::measure: this process has taken its last measurement number ({last}); another would reuse a number that blocks still held may carry, and their release would lower its peak under its own: restart the process (review D LOW-2)"
            );
        };
        match COUNT.compare_exchange_weak(
            seen,
            next << COUNT_BITS,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => break next,
            Err(actual) => seen = actual,
        }
    };
    let out = f();
    let peak = PEAK.load(Ordering::SeqCst);
    let usage = Usage {
        peak: if epoch_of(peak) == number {
            (peak & COUNT_MASK) as usize
        } else {
            0
        },
        total: TOTAL.load(Ordering::Relaxed) - total,
        calls: CALLS.load(Ordering::Relaxed) - calls,
        excluded: EXCLUDED.load(Ordering::Relaxed) - excluded,
        earlier_released: EARLIER_RELEASED.load(Ordering::Relaxed) - earlier_released,
    };
    (out, usage)
}

/// Whether this binary's global allocator is [`Counting`]: a measurement in
/// a binary that forgot to install it reads zero and would pass any bound.
pub fn is_installed() -> bool {
    let (_, usage) = measure(|| std::hint::black_box(vec![0u8; 64]));
    usage.total >= 64
}

/// Panics unless [`is_installed`]: every oracle calls it before it
/// measures, so a binary that runs one without [`Counting`] as its global
/// allocator fails loudly instead of passing every memory bound (task FUZZ
/// fix round 1, review N2).
pub fn assert_installed(oracle: &str) {
    assert!(
        is_installed(),
        "the counting allocator is not this binary's global allocator: every memory bound of the {oracle} oracle would pass"
    );
}
