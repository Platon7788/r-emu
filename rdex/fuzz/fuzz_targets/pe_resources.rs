//! `pe_resources` (task R40): the resource walk and the resource facts —
//! language counts and the `VS_VERSIONINFO` read — over arbitrary bytes
//! through the byte seam, held to `fuzz_oracles::resources::resources`: no
//! panic, every refusal coded `PE0290`..`PE0304`, memory and CPU linear in
//! the input plus the constant the name ceiling allows.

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
    if let Err(finding) = fuzz_oracles::resources::resources(bytes) {
        panic!("{finding}");
    }
});
