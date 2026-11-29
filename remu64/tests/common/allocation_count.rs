//! Per-test-thread allocator requests. The allocator itself forwards to System.
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

thread_local! {
    static ALLOCATIONS: Cell<u64> = const { Cell::new(0) };
    static BYTES: Cell<u64> = const { Cell::new(0) };
    static PAGE_SIZED: Cell<u64> = const { Cell::new(0) };
}

fn note(size: usize) {
    // `try_with`: an allocation made while this thread's slots are being torn
    // down is not one any test here is measuring.
    let _ = ALLOCATIONS.try_with(|c| c.set(c.get() + 1));
    let _ = BYTES.try_with(|c| c.set(c.get() + size as u64));
    if size as u64 >= 4096 {
        let _ = PAGE_SIZED.try_with(|c| c.set(c.get() + 1));
    }
}

struct Counting;

// The forwarding `unsafe` a `GlobalAlloc` requires: each body only counts
// into const-initialised thread-locals (which allocate nothing) and then calls
// `System` with the arguments it was given, so `System`'s contract is the one
// upheld. Test crates are outside remu64's `forbid(unsafe_code)` on purpose.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note(new_size);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// What one closure allocated on this thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Spent {
    pub(super) allocations: u64,
    pub(super) bytes: u64,
    pub(super) page_sized: u64,
}

pub(super) fn spent<R>(f: impl FnOnce() -> R) -> (R, Spent) {
    let read = || {
        (
            ALLOCATIONS.with(Cell::get),
            BYTES.with(Cell::get),
            PAGE_SIZED.with(Cell::get),
        )
    };
    let (a0, b0, p0) = read();
    let result = f();
    let (a1, b1, p1) = read();
    (
        result,
        Spent {
            allocations: a1 - a0,
            bytes: b1 - b0,
            page_sized: p1 - p0,
        },
    )
}
