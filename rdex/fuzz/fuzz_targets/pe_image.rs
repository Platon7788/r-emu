//! `pe_image` (task FUZZ-F1): a file of arbitrary bytes through
//! `PeImage::load`, the image read back out of memory and type recovery over
//! a module view, held to `fuzz_oracles::image::check` — a memory bound that
//! follows the file (`8 × its length + 256 × its section count + 8 MiB`),
//! never the `SizeOfImage` it declares, for every door.
//!
//! **CPU is charged per door's own input** (fix round 2, the controller's
//! ruling; `fuzz_oracles::image::cpu_unit`): the loads, the relocation walk
//! and the chunk walk per byte of the file; the image read back out of
//! memory and type recovery — from memory and over the image — per byte of
//! address space the sections map and a page per section, capped at 1 GiB,
//! the page reads and the scans each at their own slope (task ORACLE-CPU,
//! `fuzz_oracles::image::cpu_limit`). For those doors CPU is
//! linear in the mapped space, **not** in the file's size: sections that map
//! one raw range of the file make that space up to about 6,400 times the
//! file, and those doors read or scan all of it (memory stays bounded by the
//! file: each distinct page is held once).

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
    if let Err(finding) = fuzz_oracles::image::check(bytes) {
        panic!("{finding}");
    }
});
