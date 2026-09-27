# rdex-cpp-demangle

Vendored [cpp_demangle 0.5.1](https://crates.io/crates/cpp_demangle/0.5.1).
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

## What changed from 0.5.1

No rendering change, and no parse change for a name within its budget.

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
  stays upstream's line for line outside the step budget.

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

## Scope

Printing (`Symbol::demangle`, `structured_demangle`) is unchanged: rdex
prints through a writer that stops at `MAX_DEMANGLED_LEN`, and the printer's
own recursion limit (128) is upstream's. `tests/step_budget.rs` pins the
budget; rdex's `demangle` fuzz target and `tests/demangle_host_oracle.rs`
measure the crate as rdex uses it.
