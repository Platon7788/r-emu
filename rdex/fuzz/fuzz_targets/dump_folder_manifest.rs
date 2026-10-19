//! `dump_folder_manifest` (task ARCH-AUDIT-2a2): the dump manifest's bytes
//! over a fixed folder, held to `fuzz_oracles::dump_folder` (no panic, every
//! refusal coded, memory and work linear in the input).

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

fuzz_target!(init: {
    crash_hook::install();
    // The fixed folder is written before the first input, outside its
    // measurement.
    fuzz_oracles::dump_folder::folder();
}, |bytes: &[u8]| {
    last_input::keep(bytes);
    if let Err(finding) = fuzz_oracles::dump_folder::dump_folder_manifest(bytes) {
        panic!("{finding}");
    }
});
