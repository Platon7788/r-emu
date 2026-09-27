//! `pointer_tables`: a generated x64 image whose `.text`, `.pdata` and
//! unwind information the fuzzer controls, through every door of
//! `rdex::pointer_tables`, held to `fuzz_oracles::pdata::check`.

#![no_main]

#[path = "../../tests/fuzz_oracles/mod.rs"]
mod fuzz_oracles;

use fuzz_oracles::pdata::PdataInput;
#[path = "crash_hook.rs"]
mod crash_hook;

use libfuzzer_sys::fuzz_target;

#[global_allocator]
static ALLOCATOR: fuzz_oracles::alloc::Counting = fuzz_oracles::alloc::Counting;

fuzz_target!(init: crash_hook::install(), |input: PdataInput| {
    if let Err(finding) = fuzz_oracles::pdata::check(&input) {
        panic!("{finding}");
    }
});
