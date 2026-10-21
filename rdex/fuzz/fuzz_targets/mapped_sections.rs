//! `mapped_sections` (task FACADE4 fix round 1): a mapped module's section
//! table read out of the input as its header pages, held to
//! `fuzz_oracles::sections::mapped_sections` (no panic, a known code on every
//! refusal, an answer the loader's rules allow, bounded memory and work).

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
    if let Err(finding) = fuzz_oracles::sections::mapped_sections(bytes) {
        panic!("{finding}");
    }
});
