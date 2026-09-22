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
counter, and nothing else in the grammar moved.

- `MAX_DEPTH` is 64. `parse`, `read_var_type`, `read_template_name` and
  `read_nested_array` each take one count on entry and release it on return.
  Those four are a hitting set of the parser's cycles: every pointer, function
  type and member pointer enters `read_var_type`; every array rank enters
  `read_nested_array`; every `?$` template enters `read_template_name`; every
  `??` nested name and every `?$TSS` guard enters `parse`. One past 64 is
  `Error::is_depth_exceeded` (display text names `MAX_DEPTH`).
- A back-reference does not re-parse. Before the clone, the counter adds the
  depth recorded for that slot and refuses if the sum would pass 64. The
  clone therefore never walks a tree deeper than the limit. Width is not
  capped: ten slots can still copy a type once per parameter digit.
- `max_depth` reports the depth a name reached, under the same limit. It is
  not an unlimited parse.
- `Cargo.toml` renames the package and points `readme` here. `Cargo.toml.upstream`
  is the 0.11.0 manifest, unchanged.
