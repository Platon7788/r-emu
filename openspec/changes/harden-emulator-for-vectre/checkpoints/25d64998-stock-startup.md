# Why the startup measurements need a separate control

The previous geometry screen on this Ryzen did not qualify. Across both binaries and all four stock pairs, all 56 workload/process minima fell in measured pass 1 or 2 of 9. In the retained eight distinct earlier within-host stock process outputs only 12 of 56 did. This is not a permanent property of the CPU.

To distinguish process age from guest warmup and workload ordering, built a separate diagnostic binary from engine 25d64998 and the unmodified stock workload functions. It emits observations only after all workloads finish. Each process runs two epochs, each with newly constructed engines, the same full guest counts, a discarded warm-up and nine measured passes. A balanced forward/reverse ordering uses three startup conditions (immediate; sleep eight seconds before constructing workloads; exercise *separate* workloads for at least eight seconds first), then reverses the order of the six processes. No machine settings, stock record, gate, executable under test in the old screen, or VectRE artifacts were changed. This experiment used only the unchanged baseline engine, not the optimization candidate.

| Startup condition | First epoch: wall minimum in first two passes | Second epoch, fresh engines |
|---|---:|---:|
| Immediate | 28/28 | 3/28 |
| Sleep | 3/28 | 5/28 |
| Separate prior work | 6/28 | 6/28 |

Each denominator counts seven workloads in four processes, not 28 independent machines. The immediate first epoch also had 28/28 early minima on thread cycle counts. No external compiler was observed in the sampled intervals; this does not prove complete host idleness. Sleeping before any warm-up displaced the effect, and recreating the engines in the same process did not restore it: guest warmup alone is not a sufficient explanation here. The data do **not** identify a Windows policy, a change in clock frequency, a thermal event, or a particular core as the cause. Neither sleeping nor omitting the early samples is an accepted shortcut to pass the original screen. Observed CPU numbers are endpoints, and thread cycles are not converted into elapsed time.

All 1,680 raw workload rows (including warm-ups), sources and protocol are in the sibling ZIP. This is a startup sensitivity diagnosis, not a speedup or a release result. Next discrimination: use the same untouched stock binary from the original screen to compare two controlled **diagnostic** startup conditions without changing the engine or crediting them as release runs. Any proposal to change the stock protocol needs separate validation on historical and current engines and must keep startup as well as steady performance visible.

Separately, on exact commit 25d64998 the same cargo-semver-checks comparisons used for rdex (including its oracle feature) and remu64 both exited 0 against the last declared API baseline move, 1502a869. Both printed "no semver update required"; literal stderr is in the ZIP. This checks API compatibility, not the complete release gate or its facts marker.
