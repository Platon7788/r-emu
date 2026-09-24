//! What a `CowMemory` clone costs, counted rather than timed (task COWSNAP).
//!
//! A clone is how a consumer takes a snapshot (fork, reset, fuzzing) and how
//! VectRE gives each reader thread a private last-hit hint. Both are only
//! worth doing if the clone does not copy the overlay, so the claim pinned
//! here is structural: **a clone allocates the same whatever the overlay
//! holds**, and **a write after a clone copies one page, not the overlay**.
//!
//! The counts come from a global allocator that counts per thread. Every test
//! in this file measures only what its own thread allocated between two
//! points, so the harness running the tests side by side cannot pollute a
//! figure. Time would be the wrong instrument: the host is shared, and the
//! question is a shape, not a speed.
//!
//! Before COWSNAP a clone deep-copied every overlay page; the first test read
//! 10,000 page-sized allocations for a clone of a 10,000-page overlay.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::Arc;

use remu64::memory::MemoryTrait;
use remu64::{CowMemory, OwnedMemory, Permission};

const PS: u64 = 0x1000;
const BASE: u64 = 0x10_0000;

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
    if size as u64 >= PS {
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
struct Spent {
    allocations: u64,
    bytes: u64,
    page_sized: u64,
}

fn spent<R>(f: impl FnOnce() -> R) -> (R, Spent) {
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

type Cow = CowMemory<Arc<OwnedMemory<PS>>, PS>;

/// A `CowMemory` over a shared base of `pages` pages (so cloning the base is
/// one reference count, and the figure is the overlay's alone), with one byte
/// written into every page — `pages` separate overlay regions.
fn populated(pages: u64) -> Cow {
    let mut base = OwnedMemory::<PS>::new();
    base.map(
        BASE,
        (pages * PS) as usize,
        Permission::READ | Permission::WRITE,
    )
    .expect("the base maps");
    let mut cow = CowMemory::new(Arc::new(base));
    for page in 0..pages {
        cow.write(BASE + page * PS, &[page as u8 | 1])
            .expect("a writable base page takes a write");
    }
    assert_eq!(cow.overlay_regions().count() as u64, pages);
    cow
}

#[test]
fn a_clone_allocates_the_same_whatever_the_overlay_holds() {
    let small = populated(16);
    let large = populated(10_000);

    let (small_clone, small_cost) = spent(|| small.clone());
    let (large_clone, large_cost) = spent(|| large.clone());

    assert_eq!(
        large_cost, small_cost,
        "a clone of a 10,000-page overlay allocated differently from a clone of a 16-page one, so a clone is O(pages): 16 pages {small_cost:?}, 10,000 pages {large_cost:?}"
    );
    assert_eq!(
        large_cost.page_sized, 0,
        "a clone copied {} page-sized buffers; it must copy none",
        large_cost.page_sized
    );
    assert!(
        large_cost.bytes <= 1024,
        "a clone allocated {} bytes; it should allocate at most a few small objects",
        large_cost.bytes
    );

    // And the clones are the memories they were cloned from.
    let mut a = [0u8; 1];
    let mut b = [0u8; 1];
    for page in [0u64, 7, 15] {
        small.read(BASE + page * PS, &mut a).unwrap();
        small_clone.read(BASE + page * PS, &mut b).unwrap();
        assert_eq!(a, b);
    }
    for page in [0u64, 4_999, 9_999] {
        large.read(BASE + page * PS, &mut a).unwrap();
        large_clone.read(BASE + page * PS, &mut b).unwrap();
        assert_eq!(a, b);
    }
}

#[test]
fn a_write_after_a_clone_copies_one_page_and_not_the_overlay() {
    const PAGES: u64 = 10_000;
    let mut original = populated(PAGES);
    let mut clone = original.clone();
    let target = BASE + 4_321 * PS + 0x10;

    // The first write into the clone: its page is shared with the original,
    // so exactly one page is copied. The page map is copied too (it is shared
    // until someone writes), and that copy is pointers, not pages.
    let ((), first) = spent(|| clone.write(target, &[0xAB]).unwrap());
    assert_eq!(
        first.page_sized, 1,
        "the first write after a clone must copy exactly the one page it writes: {first:?}"
    );
    assert!(
        first.bytes < PAGES * PS / 16,
        "the first write after a clone allocated {} bytes, a sixteenth of the overlay's {} is the ceiling for copying pointers rather than pages",
        first.bytes,
        PAGES * PS
    );

    // The second write to the same page: nothing is shared any more.
    let ((), second) = spent(|| clone.write(target + 1, &[0xCD]).unwrap());
    assert_eq!(
        second.allocations, 0,
        "a write to a page this clone already owns allocated: {second:?}"
    );

    // The original still shares that page's old bytes with nobody — the
    // clone took its own copy — but every *other* page is still shared, so
    // a write there by the original copies exactly one page as well.
    let ((), original_write) = spent(|| original.write(BASE + 17 * PS, &[0xEF]).unwrap());
    assert_eq!(
        original_write.page_sized, 1,
        "a write by the original to a page its clone shares must copy that page: {original_write:?}"
    );

    // Isolation, both ways.
    let mut byte = [0u8; 2];
    original.read(target, &mut byte).unwrap();
    assert_eq!(
        byte,
        [0x00, 0x00],
        "the clone's write leaked into the original"
    );
    clone.read(target, &mut byte).unwrap();
    assert_eq!(byte, [0xAB, 0xCD]);
    let mut one = [0u8; 1];
    clone.read(BASE + 17 * PS, &mut one).unwrap();
    assert_eq!(one, [17 | 1], "the original's write leaked into the clone");
    original.read(BASE + 17 * PS, &mut one).unwrap();
    assert_eq!(one, [0xEF]);
}

#[test]
fn a_read_through_a_clone_allocates_nothing() {
    let original = populated(1_024);
    let clone = original.clone();
    let mut buf = [0u8; 16];
    let ((), cost) = spent(|| {
        for page in 0..1_024u64 {
            clone.read(BASE + page * PS, &mut buf).unwrap();
            clone.read(BASE + page * PS + 0x800, &mut buf).unwrap();
        }
    });
    assert_eq!(
        cost.allocations, 0,
        "reads through a clone allocated: {cost:?}"
    );
}
