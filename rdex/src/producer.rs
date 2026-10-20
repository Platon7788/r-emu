//! What produced this rdex (task R39, VectRE's request): one digest a
//! consumer's cache can key what rdex answered, so that a stored answer is
//! not served by an rdex that would answer differently.

/// SHA-256 over everything this build of rdex is made of that decides what
/// it answers for a given input, computed by `rdex/build.rs` at build time.
///
/// # Covered
///
/// - every file under `src/` and `build/`, the `Cargo.toml` and the
///   `build.rs` of rdex and of each path dependency it has, transitively —
///   `remu64`, `vendor/cpp_demangle` and `vendor/undname` today; an xtask
///   guard holds that list to rdex's `Cargo.toml` files, so a new path
///   dependency cannot stay outside it. Line endings are normalised (CRLF is
///   read as LF) and the paths are taken below each crate's root, so two
///   checkouts of one commit give one digest wherever they are and however
///   git wrote their line endings;
/// - the features this build of rdex enables;
/// - the compiler's `rustc -vV` and the target triple.
///
/// # Not covered
///
/// - the exact versions of rdex's crates.io dependencies (`iced-x86`,
///   `object`, `rustc-demangle` and the rest): they are fixed by the
///   consumer's `Cargo.lock`, which a build script cannot read, so a
///   consumer keys its lock file beside this digest;
/// - anything about the input: this says which code answered, not what it
///   was asked.
///
/// Any change to a covered file moves it, comments included: it is a digest
/// of the sources, not a judgement of which edits can change an answer.
pub const PRODUCER_DIGEST: [u8; 32] = include!(concat!(env!("OUT_DIR"), "/producer_digest.rs"));
