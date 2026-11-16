# rdex-cpp-demangle

Vendored [cpp_demangle 0.6.0](https://crates.io/crates/cpp_demangle/0.6.0) (re-vendored from 0.5.1 on 2026-11-16; `rdex.patch` applied without a rejected hunk).
Upstream repository: <https://github.com/gimli-rs/cpp_demangle>.
The upstream readme is `README.upstream.md` and the upstream manifest is
`Cargo.toml.upstream`. The licence texts are `LICENSE-MIT` and
`LICENSE-APACHE` (MIT OR Apache-2.0); both stay next to this file.

## Why this crate is vendored

The crates.io release bounds how deep its parser recurses (96 levels) and
nothing else. Its parser backtracks: a production that fails is re-tried as
the next alternative, and the alternatives of each level are re-tried once
per failure of the levels inside it. A name whose alternatives fail deep
inside each other therefore costs a number of attempts that doubles or
triples with every level, and every attempt that succeeds before its parent
fails leaves an entry in the substitution table.

rdex's `demangle` fuzz target found it (task FUZZ, 2026-09-27). Measured on
`_ZoooMMN4_tf` followed by `IIIL2` repeated `k` times, through
`Symbol::new` in a debug build:

| `k` | bytes | time | peak heap |
|---|---|---|---|
| 8 | 52 | 0.21 s | 0.75 MB |
| 9 | 57 | 0.55 s | 3.0 MB |
| 10 | 62 | 1.6 s | 6.0 MB |
| 11 | 67 | 2.8 s | 12 MB |
| 12 | 72 | 5 ms | 23 KB (the depth limit refuses it early) |

The depth limit ends the growth only where it happens to refuse the name;
below that, the cost is exponential in the length. rdex demangles names read
from files it does not trust, so a 67-byte name costing seconds is a denial
of service. Depending on the registry crate would drop the budget the moment
a publish resolved the upstream name, so the package is renamed
`rdex-cpp-demangle`. The library name stays `cpp_demangle`.

## What changed from 0.6.0

No rendering change, and no parse or print change for a name within its
budgets (measured, and held by `tests/upstream_equivalence.rs`, below).

- **The step budget.** `ParseContext` counts every production it enters —
  every backtracking attempt included — in `enter_recursion`, the one place
  every `Parse` implementation passes through (`try_begin_parse!`). A parse
  that reaches its budget enters no further production: `enter_recursion`
  answers `Error::TooMuchWork`, `try_recurse!` passes it up as it passes up
  `TooMuchRecursion`, and `Symbol::new_with_options` and
  `BorrowedSymbol::with_tail_and_options` answer `Error::TooMuchWork` for any
  parse that was refused a step, even one that then found another path to a
  result (`within_step_budget`): a path taken only because the budget cut
  another short is not the symbol's parse.
- The budget is `ParseOptions::step_limit(n)`, or by default
  `STEPS_PER_BYTE` per byte of the symbol plus `STEPS_BASE`. Both are
  measured, below. `ParseContext::new` on options without a step limit is
  unbounded, as upstream; every `Symbol` constructor sets one.
- `ParseContext::steps()` and `ParseContext::out_of_steps()` report what
  the parse used.
- `Error::TooMuchWork` is a new variant. `Error` is still one byte
  (`size_of_error`).
- The crate root denies `unused_crate_dependencies` outside `cfg(test)`
  (task DEPS's lint on rdex's library roots). Upstream's one dependency,
  `cfg-if`, was unused and is dropped, with the `afl` fuzz feature, the
  `afl_runner` binary, the examples and `build.rs` (which only generated tests
  from `tests/` and `in/`, neither of which the published crate carries).
- The crate root allows, by name, the eleven clippy lints upstream's source
  trips under the workspace's `clippy -D warnings`, so the vendored source
  stays upstream's line for line outside the budgets.
- **The visit budget** on printing, below.
- `Cargo.toml` renames the package and adds the release as a
  dev-dependency; `Cargo.toml.upstream` is the 0.6.0 manifest
  (`Cargo.toml.orig` in the release) and `README.upstream.md` its README,
  both unchanged.

## How the budget was measured

On 2026-09-27, over the 7,063 distinct `_Z` exports of every DLL under Git
for Windows' `mingw64/bin` and `usr/bin` and ShareX's `exiftool_files`
(`libstdc++-6.dll` among them: `std::ranges`, `std::format`, `std::chrono`
names up to 305 bytes), the least step limit under which each name gets its
unbounded answer was found by bisection (`step_limit`):

- 7,051 parse (12 do not, with or without a budget);
- the most steps any name took is 1,210 (a 219-byte `std::format` name),
  and the most per byte is 17.8 (`_ZNSirsEPFRSiS_E`, 284 steps in 16
  bytes) — a short name's fixed cost; no name of 16 bytes or fewer took
  more than 284;
- the backtracking shape above: 324 steps at `k = 1`, 42,674 at `k = 6`,
  1,148,324 at `k = 9`, 5,166,948 at `k = 11` (1.5 s in a release build).

So `STEPS_BASE` is 4,096, over three times the most any real name took, and
`STEPS_PER_BYTE` is 64, over three times the worst ratio. A 67-byte name
now stops after 8,384 steps. The budget grows with the name, so the work is
linear in it: at rdex's longest Itanium name, `MAX_MANGLED_LENGTH` (65,536
bytes), it is at most 4,198,400 steps.

## The visit budget

Printing (`Symbol::demangle`, `structured_demangle`) had only upstream's
recursion limit (128), which bounds the depth and not the work: a node may be
visited and write nothing (an empty pack, a substitution of one), so the
64 KiB cap rdex's writer puts on the output did not bound the visits (task
FUZZ fix round 1, review M8). `DemangleContext::enter_recursion`, which every
`Demangle` implementation passes through (`try_begin_demangle!` and its
`_as_inner` twin), now also counts each node visited and refuses the visit
past `VISITS_PER_BYTE` (4) per byte written so far and per byte of the
symbol, plus `VISITS_BASE` (4,096); the print then fails with `fmt::Error`.
`DemangleOptions::visit_budget(per_byte, base)` sets another budget. With
rdex's 64 KiB output cap and 64 KiB name cap a print visits at most
4 × 131,072 + 4,096 nodes.

Measured on 2026-09-27 over the same 7,063 names (by bisection, as the step
budget): every one of the 7,051 that parse prints its whole answer at one
visit per byte and no base, and at a base alone of at most 539 (a 207-byte
`std::ranges` name printing 886 bytes). Four per byte and 4,096 are four and
seven times those. `tests/visit_budget.rs` pins the count: no budget refuses
the first node, and a name prints at exactly the budget it needs and is
refused one below.

rdex's `demangle` fuzz target and `tests/demangle_host_oracle.rs` measure
the crate as rdex uses it; `tests/step_budget.rs` pins the step budget.

## The patch, and how it is held

This directory is the 0.6.0 release as crates.io ships it, with every change
rdex made to an upstream file in `rdex.patch` — a unified diff against the
release (`src/ast.rs`, `src/error.rs`, `src/lib.rs`), every run of changed
lines (maximal `-`/`+` lines between context lines) adding at least one
line that says `rdex` — per run, not per hunk, so an unmarked edit next to
a marked one is named (task FUZZ fix round 2); a run that only deletes adds
a `// rdex:` comment line. xtask's
`every_vendored_crate_is_its_upstream_release_plus_its_rdex_patch` applies
the patch to the registry's copy of the release (a dev-dependency, below, so
every workspace build has fetched it) and fails when a kept upstream file is
not exactly the release plus the patch, when a run of changes carries no
`rdex` marker, when an rdex file does not say it is one, or when a file the release
has is dropped without being named here.

`tests/upstream_equivalence.rs` demangles a real-name corpus with this crate
and with the release (`cpp_demangle = "=0.6.0"`, a dev-dependency under its
own name, so `cargo deny` sees the original crate and RustSec advisories
reach us) and requires the same answer for every name: the budgets change no
answer a real name gets. The corpus, `upstream_equivalence.names`, is 1,603
of the 7,063 names measured above (every name of 120 bytes or more, and one
in five of the rest), pinned by its FNV-1a digest. On 2026-09-27 the whole
7,063 were compared too (`RDEX_VENDOR_EQUIVALENCE_NAMES`): 7,051 rendered,
0 differ.

## Dropped from the release

Not vendored, because nothing builds or reads them: `.cargo_vcs_info.json`,
`.github/dependabot.yml`, `.github/workflows/ci.yml`, `.gitignore`,
`CHANGELOG.md`, `CONTRIBUTING.md`, `Cargo.lock`, `build.rs` (it generated
tests from `tests/` and `in/`, which the release does not carry),
`examples/cppfilt.rs`, `examples/simple.rs` and `src/bin/afl_runner.rs`
(upstream's AFL harness; rdex fuzzes through its own `demangle` target).

## Re-applying on an upstream update

1. Unpack the new release (`cargo fetch` with the dev-dependency's version
   raised puts it in `~/.cargo/registry/src/*/cpp_demangle-<version>`).
2. Replace `src/` with the release's, then apply the patch:
   `patch -p1 -d vendor/cpp_demangle < vendor/cpp_demangle/rdex.patch`.
   Resolve each rejected hunk by hand, keeping its `rdex:` marker.
3. Regenerate the patch, one `diff` per patched file:
   `diff -u --label a/src/ast.rs --label b/src/ast.rs <release>/src/ast.rs vendor/cpp_demangle/src/ast.rs`
   (and `src/error.rs`, `src/lib.rs`), concatenated into `rdex.patch`.
4. Re-measure the budgets over the corpus (`README.md`, above), raise the
   version in `Cargo.toml`, `Cargo.toml.upstream` and the dev-dependency and
   in xtask's `VENDORED`, and run the xtask test and
   `tests/upstream_equivalence.rs`.
