//! The 32-bit stack walk over hostile code and stack, through its oracle.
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
    if let Err(finding) = fuzz_oracles::stack32::x86_call_stack(bytes) {
        panic!("{finding}");
    }
});
