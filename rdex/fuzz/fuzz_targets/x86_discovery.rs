//! Synthetic PE32 files through the image and x86 discovery oracles.
#![no_main]

#[path = "crash_hook.rs"]
mod crash_hook;
#[path = "../../tests/fuzz_oracles/mod.rs"]
mod fuzz_oracles;
#[path = "last_input.rs"]
mod last_input;

use libfuzzer_sys::fuzz_target;

#[global_allocator]
static ALLOCATOR: fuzz_oracles::alloc::Counting = fuzz_oracles::alloc::Counting;

fuzz_target!(init: crash_hook::install(), |bytes: &[u8]| {
    last_input::keep(bytes);
    if let Err(finding) = fuzz_oracles::x86_discovery::check(bytes) {
        panic!("{finding}");
    }
});
