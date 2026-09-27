//! The counting allocator the fuzz oracles read their memory and work from.
//!
//! Each binary that runs an oracle — a fuzz target under `rdex/fuzz/`, the
//! regression replay `tests/fuzz_regressions.rs` — installs [`Counting`] as
//! its global allocator; [`measure`] then reports, for one call, the bytes
//! held at its peak above what was held when it began, and the bytes and
//! allocations it asked for in all. The counters are the process's, so a
//! binary that measures runs one measurement at a time (the replay holds a
//! lock; libFuzzer runs one input at a time per process).
//!
//! # `unsafe`
//!
//! `GlobalAlloc` is an `unsafe` trait. Every call is forwarded to `System`
//! unchanged and the counters only observe the sizes. `tests/` and the fuzz
//! crate are separate crates, exempt from `rdex`'s `deny(unsafe_code)`.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

/// Forwards to `System` and counts.
pub struct Counting;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static TOTAL: AtomicUsize = AtomicUsize::new(0);
static CALLS: AtomicUsize = AtomicUsize::new(0);

fn grew(by: usize) {
    let now = CURRENT.fetch_add(by, Ordering::Relaxed) + by;
    PEAK.fetch_max(now, Ordering::Relaxed);
    TOTAL.fetch_add(by, Ordering::Relaxed);
}

// SAFETY: every call is forwarded to `System` with the arguments it was
// given, and its answer returned unchanged; the counters are atomics that
// only observe the sizes, so the allocator's contract is `System`'s.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded as received; the caller upholds `alloc`'s
        // contract for `layout`.
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            CALLS.fetch_add(1, Ordering::Relaxed);
            grew(layout.size());
        }
        p
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded as received.
        let p = unsafe { System.alloc_zeroed(layout) };
        if !p.is_null() {
            CALLS.fetch_add(1, Ordering::Relaxed);
            grew(layout.size());
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: forwarded as received; `ptr` came from this allocator,
        // which is `System`'s.
        unsafe { System.dealloc(ptr, layout) };
        CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: forwarded as received.
        let p = unsafe { System.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            CALLS.fetch_add(1, Ordering::Relaxed);
            if new_size >= layout.size() {
                grew(new_size - layout.size());
            } else {
                CURRENT.fetch_sub(layout.size() - new_size, Ordering::Relaxed);
            }
        }
        p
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
}

/// Run `f` and report what it allocated. Meaningful only in a binary whose
/// global allocator is [`Counting`], one measurement at a time.
pub fn measure<T>(f: impl FnOnce() -> T) -> (T, Usage) {
    let start = CURRENT.load(Ordering::Relaxed);
    PEAK.store(start, Ordering::Relaxed);
    let total = TOTAL.load(Ordering::Relaxed);
    let calls = CALLS.load(Ordering::Relaxed);
    let out = f();
    let usage = Usage {
        peak: PEAK.load(Ordering::Relaxed).saturating_sub(start),
        total: TOTAL.load(Ordering::Relaxed) - total,
        calls: CALLS.load(Ordering::Relaxed) - calls,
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
