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
