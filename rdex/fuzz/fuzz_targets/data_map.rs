//! `data_map` (task K3h): a file of arbitrary bytes through the data map's
//! file and memory doors, held to `fuzz_oracles::data_map::check` — the work
//! the independent meter (`rdex::work_meter`) counted, bytes read,
//! instructions decoded and emulated, within a bound linear in the bytes the
//! image holds plus the budgets `rdex::limits` declares; the peak heap
//! within a bound linear in the same; and this thread's CPU within a bound
//! linear in the held bytes and the counted work, so the counter must
//! explain the time.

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
    if let Err(finding) = fuzz_oracles::data_map::check(bytes) {
        panic!("{finding}");
    }
});
