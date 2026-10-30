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
| 2026-10-23 | `crt_helpers` | 600 s | 4 (`-fork`) | 235,997 | 2 crashes, one defect: the anchor scan read a code section's zero fill (fixed; `fuzz_regressions/crt_helpers/zero-fill-section-scanned-*`) | 7 (none over a bound on replay) | 7,791 edges, 28,013 features | 2,514 inputs (from 10 seeds) | not under the host lock, the only heavy job, at `2b63e2b6` |
| 2026-10-23 | `crt_helpers` | 600 s | 4 (`-fork`) | 159,153 | 2 crashes: an aligning probe whose stack pointer went up panicked (fixed; `aligned-probe-stack-pointer-up-*`), and the import walk's peak heap, about 2 KiB a held byte (oracle bound `IMPORT_PEAK_PER_BYTE`, ticket IMPORT-NAME-CLONES; `import-walk-name-clones-*`) | 2 | 8,180 edges, 29,945 features | 2,344 inputs in the run | not under the host lock, the only heavy job, at `5fd6fb63` |
| 2026-10-23 | `crt_helpers` | 600 s | 4 (`-fork`) | 172,500 | 0 | 0 | 8,600 edges, 32,008 features | 2,559 inputs in the run | not under the host lock, the only heavy job, at `88ef8568` |
| 2026-10-23 | `crt_helpers` | 600 s | 4 (`-fork`) | 48 | none; not a fuzzing run (under the 1/s floor): the oracle's new resolver and listed doors named every map start, so each input spent the step budget (fixed in `ca957e19`) | 3 | 8,951 edges, 33,539 features | 2,271 inputs loaded | under the host lock, at `ddd6ddea` |
| 2026-10-23 | `crt_helpers` | 600 s | 4 (`-fork`) | 33,065 | 0 | 17 over 2 s (the four doors; none over a bound) | 8,967 edges, 33,511 features | 2,476 inputs in the run | under the host lock, at `ca957e19`; the first run of the x86 prefilter and both named paths |
| 2026-10-29 | `x86_discovery` | 1,816 s | 4 (`-fork`) | 2,920,816 | 0 | 3 over 2 s (none over a bound on replay) | 11,268 edges, 33,909 features | 4,246 inputs (from 4 seeds) | under `cargo xtask host-lock`, on `f9db5ceb` with the S3-P2 work tree, before the six hostile seeds |
| 2026-10-29 | `x86_discovery` | 1,810 s | 4 (`-fork`) | 1,043,187 | 0 | 0 | 12,764 edges, 43,744 features | 5,319 inputs (2,542 loaded: the earlier run's corpus and all ten seeds; `-max_len=65536` keeps the first 64 KiB of `e8-stream-one-mib`) | under `cargo xtask host-lock`, on `f9db5ceb` with the S3-P2 work tree |
