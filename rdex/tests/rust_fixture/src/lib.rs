//! The Rust fixture of `function_map_host_oracle.rs` (wave 6 task 11b fix
//! round 1, review I5): built by this host's `rustc` as a `cdylib` with its
//! PDB, it holds the shape of the functions VectRE's audit found only as
//! data pointers — `core::any::type_name::<T>` monomorphs and a
//! `FnOnce::call_once` shim — each reachable **only** through a relocated
//! pointer in a read-only static, never through a call.

use std::hint::black_box;

pub struct Alpha;
pub struct Beta;
pub struct Gamma;

/// A table of `type_name` monomorphs, the shape of a salsa query table.
#[unsafe(no_mangle)]
pub static RDEX_FIXTURE_TYPE_NAMES: [fn() -> &'static str; 3] = [
    core::any::type_name::<Alpha>,
    core::any::type_name::<Beta>,
    core::any::type_name::<Gamma>,
];

/// A non-capturing closure coerced to a function pointer: rustc emits a
/// `FnOnce::call_once` shim for it.
#[unsafe(no_mangle)]
pub static RDEX_FIXTURE_SHIM: fn(i32) -> i32 = |x| black_box(x).wrapping_mul(7);

/// An export that reads the statics, so the linker keeps them.
#[unsafe(no_mangle)]
pub extern "C" fn rdex_fixture_touch(index: usize) -> usize {
    let names = black_box(&RDEX_FIXTURE_TYPE_NAMES);
    names[index % 3]().len() + black_box(RDEX_FIXTURE_SHIM)(index as i32) as usize
}
