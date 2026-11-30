# Disabled wall deadline: measured change on Windows x64

Compare `334b9c5c` with `18b2d055`. The engine still checks every configured deadline at the same boundary. The change moves the disabled test into its caller. No limits or release thresholds were altered. This is **Remu64 versus Remu64**, not a Unicorn measurement.

The same release workloads ran on the same machine. On logical CPU 16 the order was baseline/candidate/candidate/baseline; with normal Windows scheduling it was reversed. Each row is the change in time per instruction: mean of the two candidate minima divided by mean of the two baseline minima, minus one. Negative is faster. Raw nine-pass samples, identities and both stock-gate readings are in [samples.json](samples.json).

| Workload | CPU 16 | Normal scheduler | Interpretation |
|---|---:|---:|---|
| hot_loop | -6.41% | -6.56% | Less time in both pairs and scheduling modes. |
| straight_line | -4.60% | -5.28% | Less time in both pairs and scheduling modes. |
| cold_line | -9.88% | -9.82% | Less time in both pairs and scheduling modes. |
| decode | +0.05% | +0.58% | Isolated control; no repeatable win claimed. |
| fetch | -26.24% | +0.52% | Isolated control; no repeatable win claimed. |
| inst_bytes_buf | +0.06% | -2.29% | Isolated control; no repeatable win claimed. |
| exec_check | -0.89% | -2.54% | Isolated control; no repeatable win claimed. |

One pinned baseline fetch minimum was 15.45 ns; the other three arms were about 9 ns. The raw control delta is retained, not counted as a win. Independent runs of the short loop with an active one-hour deadline checked the retired register counts and next PC: neither pair was slower on that configuration. This does not predict hook-heavy, compiler-generated or other host workloads.

**Release outcome:** `cargo +stable xtask bench` on the candidate **exited 1**. Both decode-share readings were within band; straight/hot and modelled share exceeded their bands in both measurements. Cold/hot exceeded the band only on the first reading. The older Intel record was not refreshed or relaxed. A separate memory-region offset inlining trial was rejected: no repeatable 3% gain on any integrated workload.

To reproduce the stock decision, run `cargo +stable xtask bench` from the candidate checkout. For the paired experiment, build each revision with `cargo +stable bench --offline --locked -p remu64 --bench ratios --no-run`, retain both resulting binaries, and run the four arms serially with no other build running under the project host lock. Use the placement and pass rules above.

## Where the additional time appeared

On the same Ryzen 9 9950X3D, the stock straight-line workload reported these two medians (ns per guest instruction) per revision:

| Engine revision | Change | First | Confirmation |
|---|---|---:|---:|
| `4657ff17` | Historical record revision | 25.44 | 25.51 |
| `1ee81ee5` | Before the shared instruction budget | 26.12 | 27.14 |
| `5497eba7` | Shared instruction budget | 27.32 | 27.19 |
| `b6506392` | Before precise COW recovery | 28.24 | 28.54 |
| `7f5117e1` | Precise COW recovery | 31.93 | 31.99 |
| `02bb0fe9` | Cumulative resource budgets | 35.63 | 35.32 |
| `ca1a2c35` | Current engine at time of analysis | 32.72 | 32.70 |

The two adjacent changes to examine first are precise recovery and cumulative accounting. These are separate stock measurements: the interval narrows the search but does not isolate the cost of an individual check. The benchmark uses OwnedMemory, so this is not a measurement of copying COW pages. Do not remove fault recovery or stop counting unbounded work to match old times. The historical revision itself misses the old Intel straight/hot band on this Ryzen.

A shared-cache run labelled 7f5117e1 reused the preceding b6506392 executable and source digest. It is excluded above; only a fresh isolated build supplies the recovery row. Compare the executable hash, the printed source digest, and the intended Git revision before comparing timings. The separate parent/child ABBA campaign using the corrected executable did not pass the existing 2% idle criterion (zero accepted arms).

[Stock results for all seven workloads, identities and exclusion](../perf-history-ryzen/stock.json) · [Verify a stock log against its intended Git commit](../perf-history-ryzen/verify_identity.py). No change to the performance record, no peer timings and no release pass.
