//! A test binary that dumps itself and sweeps that dump for PE headers keeps
//! every heap block of its own off a page start (task FLAKE-ROOT-2).
//!
//! The header sweep (`header_sweep` in `rdex/src/minidump_modules.rs`) reads
//! a candidate at every page start of private memory and nowhere else. A
//! test that dumps its own process holds PE bytes on the heap while it
//! writes the dump: the file it read, the flat image it built, and the
//! copies a `PeImage` keeps inside itself. When the allocator happens to
//! place one of those blocks on a page boundary, the dump holds a PE header
//! at a page start that no module covers, and the sweep reports it —
//! correctly, by its own rule. Measured: `module_set_host_oracle` was red in
//! 3 of 100 runs and 4 of 123 on main, the same three tests every time; the
//! address reported was the fixture's own `file32` or `mapped32` `Vec` in
//! three of four, and a block between them in the fourth, which zeroing the
//! fixture's own buffers (FLAKE-ROOT's fix for `hidden_modules_test`) does
//! not reach.
//!
//! The allocator decides where a block starts, so the rule is kept there: no
//! block whose alignment is below a page begins on one. A freed block keeps
//! its bytes where they were, off a page start, until reused. Allocations
//! made outside Rust's allocator (`dbghelp`, the OS) are not covered; none
//! was seen.

use std::alloc::{GlobalAlloc, Layout, System};

const PAGE: usize = 0x1000;

/// Including this module installs it: the binary's every Rust allocation
/// below a page's alignment begins off a page start.
#[global_allocator]
static OFF_PAGE: OffPage = OffPage;

/// The system allocator, with each block moved off a page start.
///
/// A block of alignment `a` (below a page) is asked of [`System`] with
/// `2·s` bytes more, `s = max(a, 16)`, at alignment `s`, and handed out at
/// `inner + s`, or at `inner + 2·s` when `inner + s` is a page start. The
/// two differ by `s`, a power of two below a page, so at most one of them is
/// a page start. The offset is stored in the `usize` just below the block
/// handed out (inside the inner block, since the offset is at least 16), and
/// read back to free it. A block asked for at a page's alignment or more
/// goes to [`System`] unchanged: its caller asked for the page start.
pub struct OffPage;

impl OffPage {
    fn step(layout: Layout) -> usize {
        layout.align().max(16)
    }

    /// The block asked of [`System`] for `layout`; `None` when it would
    /// overflow.
    fn inner(layout: Layout) -> Option<Layout> {
        let step = Self::step(layout);
        Layout::from_size_align(layout.size().checked_add(2 * step)?, step).ok()
    }

    /// The block handed out inside `inner`, its offset recorded below it.
    ///
    /// # Safety
    /// `inner` is a live block of [`Self::inner`]`(layout)` from [`System`].
    unsafe fn place(inner: *mut u8, layout: Layout) -> *mut u8 {
        let step = Self::step(layout);
        let offset = if (inner as usize + step).is_multiple_of(PAGE) {
            2 * step
        } else {
            step
        };
        // SAFETY: `offset <= 2·step` and the inner block is `size + 2·step`
        // bytes, so `user .. user + size` is inside it; `user - 8` is at
        // least `inner + 8` (offset >= 16), inside it too, and 8-aligned
        // because `user` is `step`-aligned with `step >= 16`.
        unsafe {
            let user = inner.add(offset);
            user.sub(size_of::<usize>()).cast::<usize>().write(offset);
            user
        }
    }
}

// SAFETY: every block comes from `System` and goes back to it with the
// layout it was asked with (`inner`, recomputed from the caller's layout,
// which `GlobalAlloc` requires to be the one it allocated with), at the
// address it was returned at (`ptr - offset`, the offset `place` stored).
// The block handed out is aligned to `step`, a multiple of the caller's
// alignment, and holds `size` bytes.
unsafe impl GlobalAlloc for OffPage {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.align() >= PAGE {
            // SAFETY: the caller's contract, passed through.
            return unsafe { System.alloc(layout) };
        }
        let Some(inner) = Self::inner(layout) else {
            return std::ptr::null_mut();
        };
        // SAFETY: `inner` has a non-zero size (at least 32 bytes).
        let block = unsafe { System.alloc(inner) };
        if block.is_null() {
            return block;
        }
        // SAFETY: `block` is a live block of `inner` from `System`.
        unsafe { Self::place(block, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if layout.align() >= PAGE {
            // SAFETY: the caller's contract, passed through.
            return unsafe { System.alloc_zeroed(layout) };
        }
        let Some(inner) = Self::inner(layout) else {
            return std::ptr::null_mut();
        };
        // SAFETY: as in `alloc`.
        let block = unsafe { System.alloc_zeroed(inner) };
        if block.is_null() {
            return block;
        }
        // SAFETY: as in `alloc`; the offset `place` writes is below the
        // block handed out, which stays zero.
        unsafe { Self::place(block, layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if layout.align() >= PAGE {
            // SAFETY: the caller's contract, passed through.
            return unsafe { System.dealloc(ptr, layout) };
        }
        // SAFETY: `ptr` came from `alloc` with this layout, so `place`
        // wrote its offset just below it, and `inner(layout)` was `Some`.
        unsafe {
            let offset = ptr.sub(size_of::<usize>()).cast::<usize>().read();
            let inner = Self::inner(layout).unwrap_unchecked();
            System.dealloc(ptr.sub(offset), inner);
        }
    }
}

/// How many blocks the test asks for. On the system allocator, with sizes
/// stepped through the 16-byte granules of a page, a page-aligned block came
/// back long before this.
pub const TRIES: usize = 2048;

/// A heap copy of `bytes`: the first of up to [`TRIES`] copies, with
/// capacities stepped through a page's 16-byte granules, that the global
/// allocator placed at a page start, or the last one when none was. The
/// others are kept alive until the end so none is reused; only the one
/// returned outlives the call.
pub fn copy_at_a_page_start_if_any(bytes: &[u8]) -> Vec<u8> {
    let mut held: Vec<Vec<u8>> = Vec::with_capacity(TRIES);
    for i in 0..TRIES {
        let mut copy = Vec::with_capacity(bytes.len() + 16 * (i % 256));
        copy.extend_from_slice(bytes);
        if (copy.as_ptr() as usize).is_multiple_of(0x1000) {
            return copy;
        }
        held.push(copy);
    }
    held.pop().unwrap_or_default()
}

#[test]
fn no_heap_block_of_this_binary_begins_a_page() {
    let mut header = vec![0u8; 0x7130];
    header[..2].copy_from_slice(b"MZ");
    let copy = copy_at_a_page_start_if_any(&header);
    let address = copy.as_ptr() as usize;
    assert!(
        !address.is_multiple_of(0x1000),
        "a heap block of {:#x} bytes began at {address:#x}, a page start: a PE copy there is in this process's own dump where the header sweep reads, and a test that sweeps that dump would report it",
        copy.capacity()
    );
}

/// The allocator's own contract: every alignment below a page is honoured,
/// no block begins a page, a zeroed block is zero, and contents survive a
/// reallocation; a page-aligned request still gets its page start.
#[test]
fn the_off_page_allocator_keeps_alignment_contents_and_zeroes() {
    for align in [1usize, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048] {
        for size in [1usize, 7, 16, 0xff0, 0x1000, 0x7130, 0x10000] {
            let layout = Layout::from_size_align(size, align).unwrap();
            // SAFETY: a non-zero layout; each block is freed once with the
            // layout it was allocated with, and touched only within it.
            unsafe {
                let zeroed = OFF_PAGE.alloc_zeroed(layout);
                assert!(!zeroed.is_null());
                assert!((zeroed as usize).is_multiple_of(align), "{layout:?}");
                assert!(!(zeroed as usize).is_multiple_of(PAGE), "{layout:?}");
                assert!(
                    std::slice::from_raw_parts(zeroed, size)
                        .iter()
                        .all(|&b| b == 0)
                );
                for i in 0..size {
                    zeroed.add(i).write(i as u8);
                }
                let grown = OFF_PAGE.realloc(zeroed, layout, size * 3);
                assert!(!grown.is_null());
                assert!(!(grown as usize).is_multiple_of(PAGE), "{layout:?}");
                for i in 0..size {
                    assert_eq!(grown.add(i).read(), i as u8, "{layout:?} at {i}");
                }
                OFF_PAGE.dealloc(grown, Layout::from_size_align(size * 3, align).unwrap());
            }
        }
    }
    let page = Layout::from_size_align(0x2000, PAGE).unwrap();
    // SAFETY: as above.
    unsafe {
        let block = OFF_PAGE.alloc(page);
        assert!((block as usize).is_multiple_of(PAGE));
        OFF_PAGE.dealloc(block, page);
    }
}
