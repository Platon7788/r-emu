//! `crt_helpers` (task R22 S4): a file of arbitrary bytes through
//! `rdex::crt_helpers` on the named and the blind pass, held to
//! `fuzz_oracles::crt_helpers::check` — the instructions the certificates
//! executed within the per-image step budget and one certificate's
//! overshoot, the bodies each anchor shape answered within its cap, the
//! bytes read and instructions decoded within a bound linear in the bytes
//! the image holds plus the emulation bound, the peak heap linear in the
//! same, and this thread's CPU linear in the held bytes and the counted
//! work.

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
    if let Err(finding) = fuzz_oracles::crt_helpers::check(bytes) {
        panic!("{finding}");
    }
});
