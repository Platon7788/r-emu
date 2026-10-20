# rdex fuzz runs

Off-line runs of `cargo xtask fuzz <target> --time <s>`, dated. "No finding" means only that
none was found in that run. The committed findings and seeds are replayed on every
`cargo test -p rdex --test fuzz_regressions`.

This file was started by task ARCH-AUDIT-2a2. The earlier targets' runs are dated where their
tasks recorded them (`rdex/tests/fuzz_oracles/secondary.rs`, `docs/demangle-eval-2026-09.md`,
the wave plans).

| date | target | time | workers | executions | findings | slow units | coverage | corpus | host |
|---|---|---|---|---|---|---|---|---|---|
| 2026-10-19 | `dump_folder_manifest` | 3,623 s | 4 (`-fork`) | 124,160,645 | 0 | 0 | 5,209 edges, 12,675 features | 2,784 inputs (from 13 seeds) | under `cargo xtask host-lock`, at `7cfa7c81` |
| 2026-10-20 | `pe_resources` | 922 s | 4 (`-fork`) | 41,627,146 | 50 crashes, one defect: overlapping directory tables share entries (fixed, `PE0304`; `fuzz_regressions/pe_resources/overlapping_directories_share_entries`) | 0 | 622 edges, 1,982 features | 403 inputs (from 9 seeds) | under `cargo xtask host-lock`, at `7f18e2b3` (as `e0f288d8`, before the branch was rebased onto R39) |
| 2026-10-20 | `pe_resources` | 908 s | 4 (`-fork`) | 44,211,702 | 0 | 0 | 666 edges, 2,062 features | 353 inputs in the run (494 in the corpus with run 1's) | under `cargo xtask host-lock`, at `4754b17e` (as `fc059c7e`, before the rebase) |
