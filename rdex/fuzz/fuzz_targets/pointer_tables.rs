//! `pointer_tables`: a generated x64 image whose `.text`, `.pdata` and
//! unwind information the fuzzer controls, through every door of
//! `rdex::pointer_tables`, held to `fuzz_oracles::pdata::check`.
//!
//! The target takes the bytes and decodes them itself, exactly as
//! libfuzzer-sys's typed form does (`PdataInput::from_bytes`, which is
//! `arbitrary_take_rest`), so the bytes it keeps (`last_input`) are the
//! bytes it ran.

#![no_main]

#[path = "../../tests/fuzz_oracles/mod.rs"]
mod fuzz_oracles;

#[path = "crash_hook.rs"]
mod crash_hook;

#[path = "last_input.rs"]
mod last_input;

use fuzz_oracles::pdata::PdataInput;
use libfuzzer_sys::fuzz_target;

#[global_allocator]
static ALLOCATOR: fuzz_oracles::alloc::Counting = fuzz_oracles::alloc::Counting;

fuzz_target!(init: crash_hook::install(), |bytes: &[u8]| {
    let Some(input) = PdataInput::from_bytes(bytes) else {
        return;
    };
    last_input::keep(bytes);
    if let Err(finding) = fuzz_oracles::pdata::check(&input) {
        panic!("{finding}");
    }
});
