//! Picking a sample of a host directory by name (task HOST-ORACLES).
//!
//! An oracle that cannot afford every file of `System32` takes a sample, and
//! "every Nth of the sorted listing" is the wrong one: each file's place
//! depends on every file before it. On 2026-11-04 a Visual Studio update
//! removed one DLL, the last 11 of a 40-image sweep moved one place over, and
//! the sweep lost `wmp.dll`, `wininet.dll` and `vssapi.dll` with no change to
//! any of them.
//!
//! Here whether a file is taken is a function of its own name and nothing
//! else, so a file added to the directory or removed from it can change the
//! sample by that one file. The hash is written out because std's
//! `DefaultHasher` promises no stability between releases; `host_sample_test.rs`
//! pins it to the published FNV-1a vectors, since a changed hash would redraw
//! every sample at once.

#![allow(dead_code)]

/// 64-bit FNV-1a of `bytes`.
pub fn fnv1a64(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// Whether the file called `name` is in the sample of one file in `modulus`:
/// its hash, over the name in ASCII lower case, is a multiple of `modulus`.
/// Lower case because the file system ignores case and a release may change
/// it. A sample of one in `a * b` is a subset of the sample of one in `a`.
pub fn takes(name: &str, modulus: u64) -> bool {
    fnv1a64(name.to_ascii_lowercase().as_bytes()).is_multiple_of(modulus)
}
