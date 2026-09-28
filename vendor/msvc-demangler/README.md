# rdex-msvc-demangler

Vendored [msvc-demangler 0.11.0](https://crates.io/crates/msvc-demangler/0.11.0).
Upstream repository: <https://github.com/mstange/msvc-demangler-rust>.
The upstream readme is `README.upstream.md`. The licence texts are
`LICENSE.MIT` and `LICENSE.LLVM` (MIT OR NCSA); both stay next to this file.

## Why this crate is vendored

The crates.io release has no recursion limit. A pointer chain whose spelling
fits in rdex's 4,096-byte MSVC name cap overflows the host stack, in a debug
build and in a release build. Depending on the registry crate would drop the
counter the moment a publish resolved the upstream name, so the package is
renamed `rdex-msvc-demangler`. The library name stays `msvc_demangler`.

## What changed from 0.11.0

No rendering change for a name the counter accepts. The parser grew a depth
counter, and one rule of the grammar moved: a string escape digit outside
`A`..`P`, which upstream turned into a wrong byte, is refused (the string
escape, below).

- `MAX_DEPTH` is 64. `parse`, `read_var_type`, `read_template_name` and
  `read_nested_array` each take one count on entry and release it on return.
  Those four are a hitting set of the parser's cycles: every pointer, function
  type and member pointer enters `read_var_type`; every array rank enters
  `read_nested_array`; every `?$` template enters `read_template_name`; every
  `??` nested name and every `?$TSS` guard enters `parse`. One past 64 is
  `Error::is_depth_exceeded` (display text names `MAX_DEPTH`).
- A back-reference does not re-parse. Before the replay, the counter adds
  the depth recorded for that slot and refuses if the sum would pass 64.
  The replay shares the stored parameter list and the stored scope
  (`NameSequence`, both `Rc`) instead of copying them, so a back-reference
  is a constant amount of work whichever store it reads. A copied name that
  is only a byte slice stays a byte slice. `AnonymousNamespace`'s hex id is
  an `Rc<str>`. What is still copied by value is a `Box` chain, and each of
  those chains is bounded by `MAX_DEPTH`: a pointer, reference, array or
  variable (`read_var_type` / `read_nested_array`), a function return, a
  template name (`read_template_name`), a nested `??` symbol (`parse`), and
  an `RTTITypeDescriptor`'s type. `ConstantString` is at most 64 bytes.
  While the ten memorised slots are filling, each new entry is compared
  with the ones already stored; a shared list is one step, and nothing is
  compared once the ten slots are full.
- `max_depth` reports the depth a name reached, under the same limit. It is
  not an unlimited parse.
- `MAX_OUTPUT` is 65,536 bytes, the same ceiling rdex calls
  `MAX_DEMANGLED_LEN`. The serializer (`OutputWriter`) refuses the write that
  would pass the cap, stops the walk, and returns `Error::is_output_exceeded`.
  The buffer starts small and doubles, clamped to the cap, so a short name
  does not reserve 65,536 bytes and a long one never passes the cap.
  `demangle_with_output_limit` takes the cap as a parameter; `demangle` uses
  `MAX_OUTPUT`. A node that writes no bytes still cannot be visited without
  a ceiling (`VISITS_PER_OUTPUT_BYTE`). `serialize` keeps the upstream
  contract: it writes the whole rendering (`usize::MAX`), does not panic,
  and replaces invalid UTF-8 the way `String::from_utf8_lossy` does.
  The bounded entry points are `demangle` and `demangle_with_output_limit`.
- The string escape. `?$XY` in an encoded string literal is one byte as two
  hex digits spelled `A` to `P`. Upstream subtracted `b'A'` from whatever
  byte came, which panicked in a debug build on a digit below `A` (rdex
  caught it and answered "the demangler panicked") and wrapped to a wrong
  byte in a release build. A digit outside `A`..`P` is now refused by name
  (`hex_digit_a_to_p`). Found by rdex's `demangle` fuzz target (task FUZZ,
  2026-09-27); `tests/test_basics.rs` pins it.
- `lib.rs` denies `unused_crate_dependencies` outside `cfg(test)` (task DEPS,
  2026-09-23), the same lint the workspace's own library crates carry. It changes
  no code.
- `Cargo.toml` renames the package and points `readme` here. `Cargo.toml.upstream`
  is the 0.11.0 manifest, unchanged.
- `tests/depth_limit.rs`, `output_limit.rs`, `replay_kinds.rs` and
  `replay_work.rs` are rdex's (task H1), and so is
  `tests/upstream_equivalence.rs` (task FUZZ fix round 1, below).

## The patch, and how it is held

This directory is the 0.11.0 release as crates.io ships it, with every
change rdex made to an upstream file in `rdex.patch` — a unified diff
against the release, every run of changed lines (maximal `-`/`+` lines between
context lines) adding at least one line that says `rdex` — per run, not per
hunk, so an unmarked edit next to a marked one is named (task FUZZ fix
round 2); a run that only deletes adds a `// rdex:` comment line.
xtask's `every_vendored_crate_is_its_upstream_release_plus_its_rdex_patch`
applies the patch to the registry's copy of the release (a dev-dependency,
below, so every workspace build has fetched it) and fails when a kept
upstream file is not exactly the release plus the patch, when a run of changes
carries no `rdex` marker, when an rdex file does not say it is one, or when a file
the release has is dropped without being named here.

`tests/upstream_equivalence.rs` demangles a real-name corpus with this crate
and with the release (`msvc-demangler = "=0.11.0"`, a dev-dependency under
its own name, so `cargo deny` sees the original crate and RustSec advisories
reach us) and requires the same answer for every name: the changes above
change no rendering a real name gets. The corpus, `upstream_equivalence.names`,
is 1,094 names extracted from the 20,657 distinct `?` names of
`combase.pdb` (the PDB task H1 measured on), pinned by its FNV-1a digest.
On 2026-09-27 the whole 20,657 were compared too
(`RDEX_VENDOR_EQUIVALENCE_NAMES`): 17,661 rendered, 0 differ.

## Dropped from the release

Not vendored, because nothing builds or reads them: `.cargo_vcs_info.json`,
`.github/workflows/rust.yml`, `.gitignore`, `.travis.yml`, `Cargo.lock`,
`Makefile`, `examples/msvc-demangle.rs` and `src/bin/undname.rs` (the
command-line tool; `autobins = false`).

## Re-applying on an upstream update

1. Unpack the new release (`cargo fetch` with the dev-dependency's version
   raised puts it in `~/.cargo/registry/src/*/msvc-demangler-<version>`).
2. Replace this directory's upstream files with the release's, keeping the
   rdex files named above, then apply the patch:
   `patch -p1 -d vendor/msvc-demangler < vendor/msvc-demangler/rdex.patch`.
   Resolve each rejected hunk by hand, keeping its `rdex:` marker.
3. Regenerate the patch from the result, one `diff` per patched file:
   `diff -u --label a/src/lib.rs --label b/src/lib.rs <release>/src/lib.rs vendor/msvc-demangler/src/lib.rs`
   (and `tests/test_basics.rs`), concatenated into `rdex.patch`.
4. Raise the version in `Cargo.toml`, `Cargo.toml.upstream` and the
   dev-dependency, the name in xtask's `VENDORED`, and run the xtask test and
   `tests/upstream_equivalence.rs`.
