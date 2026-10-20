//! `frame_facts` (task FACADE4): the frame facts of a `RUNTIME_FUNCTION`
//! the input names inside itself, held to `fuzz_oracles::frame::frame_facts`
//! (no panic, a known code on every refusal, every answer agreeing with
//! rdex's own unwinder, bounded memory and work).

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
    if let Err(finding) = fuzz_oracles::frame::frame_facts(bytes) {
        panic!("{finding}");
    }
});
