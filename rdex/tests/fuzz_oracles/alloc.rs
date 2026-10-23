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
//!   caller's bytes, saying whether its bytes are in the count. The count is
//!   then exactly the bytes of the counted blocks alive, and a foreign drop
//!   cannot lower it.
//!
//! What is left is what a thread that never measured allocates while
//! another measures: libtest spawning the next test's thread, and that test
//! before it reaches the lock — bytes, not megabytes. The self-test
//! `the_measure_counts_its_helpers_and_not_a_finished_measurer` in the
//! replay pins all three rules.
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
use std::sync::atomic::{AtomicUsize, Ordering};

/// Forwards to `System` and counts.
pub struct Counting;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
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
/// mark is its last byte.
fn prefix(align: usize) -> usize {
    align.max(16)
}

/// The layout asked of `System` for a caller's `size` at `align`, or none
/// when it does not exist.
fn outer(size: usize, align: usize) -> Option<Layout> {
    Layout::from_size_align(size.checked_add(prefix(align))?, align).ok()
}

fn grew(by: usize) {
    let now = CURRENT.fetch_add(by, Ordering::Relaxed) + by;
    PEAK.fetch_max(now, Ordering::Relaxed);
    TOTAL.fetch_add(by, Ordering::Relaxed);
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

fn shrank(by: usize) {
    CURRENT.fetch_sub(by, Ordering::Relaxed);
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
    // SAFETY: as above; the mark is in the prefix, which only this
    // allocator reads or writes.
    unsafe { user.sub(1).write(if counted { COUNTED } else { UNCOUNTED }) };
    CALLS.fetch_add(usize::from(counted), Ordering::Relaxed);
    if counted {
        grew(size);
        watched(size);
    } else {
        EXCLUDED.fetch_add(size, Ordering::Relaxed);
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
        // is `base + pad` of a block whose mark is at `ptr - 1`.
        let (base, mark) = unsafe { (ptr.sub(pad), ptr.sub(1).read()) };
        // SAFETY: the block was allocated with exactly this grown layout,
        // which therefore exists.
        let outer =
            unsafe { Layout::from_size_align_unchecked(layout.size() + pad, layout.align()) };
        // SAFETY: `base` and `outer` are what `System` handed out.
        unsafe { System.dealloc(base, outer) };
        if mark == COUNTED {
            shrank(layout.size());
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
        // SAFETY: as above.
        let was = unsafe { user.sub(1).read() } == COUNTED;
        let now = counts_here();
        CALLS.fetch_add(usize::from(now), Ordering::Relaxed);
        if now {
            watched(new_size);
        }
        match (was, now) {
            (true, true) if new_size >= layout.size() => grew(new_size - layout.size()),
            (true, true) => shrank(layout.size() - new_size),
            // The block leaves the count, or enters it, whole.
            (true, false) => {
                shrank(layout.size());
                EXCLUDED.fetch_add(new_size, Ordering::Relaxed);
            }
            (false, true) => grew(new_size),
            (false, false) => {
                EXCLUDED.fetch_add(new_size.saturating_sub(layout.size()), Ordering::Relaxed);
            }
        }
        if was != now {
            // SAFETY: the mark is in the prefix of the live block.
            unsafe { user.sub(1).write(if now { COUNTED } else { UNCOUNTED }) };
        }
        user
    }
}

/// What one call allocated.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    /// The most bytes held at once during the call, above what was held
    /// when it began.
    pub peak: usize,
    /// The bytes it asked for in all (a `realloc` counts its growth).
    pub total: usize,
    /// How many allocations it made (a `realloc` counts as one).
    pub calls: usize,
    /// The bytes other threads that had measured allocated meanwhile, kept
    /// out of the three above (see the module's "Whose allocations count").
    pub excluded: usize,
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
/// global allocator is [`Counting`], one measurement at a time. From its
/// first call on, this thread's allocations outside a measurement are
/// excluded from every other thread's.
pub fn measure<T>(f: impl FnOnce() -> T) -> (T, Usage) {
    let _role = measuring();
    let start = CURRENT.load(Ordering::Relaxed);
    PEAK.store(start, Ordering::Relaxed);
    let total = TOTAL.load(Ordering::Relaxed);
    let calls = CALLS.load(Ordering::Relaxed);
    let excluded = EXCLUDED.load(Ordering::Relaxed);
    let out = f();
    let usage = Usage {
        peak: PEAK.load(Ordering::Relaxed).saturating_sub(start),
        total: TOTAL.load(Ordering::Relaxed) - total,
        calls: CALLS.load(Ordering::Relaxed) - calls,
        excluded: EXCLUDED.load(Ordering::Relaxed) - excluded,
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
