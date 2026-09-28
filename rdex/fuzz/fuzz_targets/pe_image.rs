//! `pe_image` (task FUZZ-F1): a file of arbitrary bytes through
//! `PeImage::load`, the image read back out of memory and type recovery over
//! a module view, held to `fuzz_oracles::image::check` — a memory bound that
//! follows the bytes the loader copies, not the `SizeOfImage` the file
//! declares.

#![no_main]

#[path = "../../tests/fuzz_oracles/mod.rs"]
mod fuzz_oracles;

#[path = "crash_hook.rs"]
mod crash_hook;

#[path = "last_input.rs"]
mod last_input;

use libfuzzer_sys::fuzz_target;

#[global_allocator]
static ALLOCATOR: fuzz_oracles::alloc::Counting = fuzz_oracles::alloc::Counting;

fuzz_target!(init: crash_hook::install(), |bytes: &[u8]| {
    last_input::keep(bytes);
    if let Err(finding) = fuzz_oracles::image::check(bytes) {
        panic!("{finding}");
    }
});
