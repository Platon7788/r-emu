//! `clr_metadata`: a mutated ECMA-335 metadata root through every reader and
//! decoder of `rdex::clr_metadata`, held to `fuzz_oracles::clr::check`.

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

fuzz_target!(init: crash_hook::install(), |root: &[u8]| {
    last_input::keep(root);
    if let Err(finding) = fuzz_oracles::clr::check(root) {
        panic!("{finding}");
    }
});
