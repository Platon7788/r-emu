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
