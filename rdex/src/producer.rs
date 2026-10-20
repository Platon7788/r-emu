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
///   `remu64`, `vendor/cpp_demangle` and `vendor/undname` today. An xtask
///   guard holds that list to the path packages `cargo metadata` resolves
///   rdex to build from, in whatever spelling the manifests use (a literal
///   `path`, `workspace = true`, a `[patch]`), so a new path dependency
///   cannot stay outside it; it also refuses a path dependency with a
///   `build.rs` or `build/`, which the build script could not watch from
///   before it appears. Line endings are normalised (CRLF is read as LF) and
///   the paths are taken below each crate's root, so two checkouts of one
///   commit give one digest wherever they are and however git wrote their
///   line endings — as long as neither holds extra files: every file under
///   those directories is hashed, tracked by git or not, so an editor's
///   backup or a `.orig` left under `src/` moves it;
/// - the features this build of rdex enables;
/// - the compiler's `rustc -vV`, the target triple and the compiler flags
///   cargo passes (`CARGO_ENCODED_RUSTFLAGS`, which carries `RUSTFLAGS` and
///   a config's `build.rustflags`). A compiler that does not answer `-vV`,
///   or a value cargo did not set, fails the build by name rather than
///   hashing an empty string.
///
/// # Outside this workspace
///
/// The digest is computed from rdex's directory and its path dependencies'
/// directories beside it (`../remu64`, `../vendor/…`). Where one is not
/// there — rdex packaged alone, or a partial checkout — the build prints a
/// `cargo:warning` naming each, and the digest records each by name as
/// absent: it then covers rdex's own files and the absence of the others,
/// not their sources, and two layouts that lack different crates give two
/// digests. Today `cargo package -p rdex` fails for an unrelated reason
/// (`rdex-cpp-demangle` is not on crates.io), so the only consumer layout
/// is a path dependency on this workspace, where every root is present.
///
/// # Not covered
///
/// - the exact versions of rdex's crates.io dependencies (`iced-x86`,
///   `object`, `rustc-demangle` and the rest): they are fixed by the
///   consumer's `Cargo.lock`, which a build script cannot read, so a
///   consumer keys its lock file beside this digest;
/// - the workspace root's `Cargo.toml`: its `[profile.*]` settings and the
///   `[workspace.package]` fields rdex inherits, the edition among them;
/// - the rest of a `.cargo/config.toml` beyond the compiler flags (those
///   are covered: cargo keeps a build script's output per set of flags and
///   runs it for a set it has not seen, measured 2026-10-20 for a config
///   file's `build.rustflags` with and without `--target` and for
///   `RUSTFLAGS`);
/// - anything about the input: this says which code answered, not what it
///   was asked.
///
/// Any change to a covered file moves it, comments included: it is a digest
/// of the sources, not a judgement of which edits can change an answer.
pub const PRODUCER_DIGEST: [u8; 32] = include!(concat!(env!("OUT_DIR"), "/producer_digest.rs"));
