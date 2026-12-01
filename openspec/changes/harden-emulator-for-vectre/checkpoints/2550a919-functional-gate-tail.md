# Functional acceptance on 2550a919, separate from the performance blocker

Tested commit: 2550a919e933326a71a99f13bdf4563b9bb6ae40. This is acceptance
from the Remu64 side. A separate Rust consumer resolves the source crate
directly; no SDK and no build, change or execution of VectRE.

| Check | Result | Scope |
| --- | --- | --- |
| Full strict gate | exit 101; 8,694 passed, 1 failed, 70 ignored in the workspace test step | Only the performance-record identity failed. The gate stopped before the remaining commands of that step and the final API step. |
| Hardware differential in that run | 645/645, no ignored rows | Mandatory Mode32 and other strict witnesses were enabled. |
| Commands not reached by the red run | Win32 48/48; MXCSR 24/24; paired_shapes 1/1 | Executed separately using the same commit and strict test variables; not a replacement for a single green gate. |
| API comparisons | rdex (with oracle) and remu64 both compatible | Actual gate baseline 1502a869b83e; both report no semver update required. |
| Direct Rust consumer | 150/150 on Windows x64, 150/150 on Windows x86 | 32 test targets per ABI. Public interface checks, not all VectRE workloads. |
| Fresh focused reruns | 140 passed across 16 suites, no failures or ignores | 76 workspace checks on x64, 32 direct-client checks on each ABI; counts are not added to the earlier totals. |

The focused selection re-executed the binaries identified in the verified
Cargo logs, without rebuilding. It checked the PE machine before running
each, compared bytes of the executable before and after, and pinned the
memory-model seed to 20261201. It covered the memory model, exact subpage
read/write materialization, ordinary page-boundary behavior, decode-cache
coherence, fault-state transactions, instruction counts and fetch-hook
ordering. The direct host tests covered COW, aggregate limits, fork/calls
and service-visible fault address. The direct memory example also gives
the same logged register state, flags, byte writes and call order on both
ABIs, with intentionally altered RIP rejected independently.

**Not closed by this checkpoint:** the named subpage execute-permission
boundary under arbitrary external backings (OpenSpec 1.2) is distinct
from read/write materialization and the ordinary page-aligned cache tests.
Full independent disposition of S0/S1 and remaining exclusions
(1.5, 2.1, 2.5) is not inferred from counts. The Remu64 maintainer owns
those claims. Performance, full gate, and push remain open (3.2, 3.3, 4.3,
5.2). This checkpoint is not a compatibility guarantee for unsupported
inputs or for the application on top of the crate.

Evidence in this checkout: target/verification/direct-main-2550a919,
gate-tail-2550a919, direct-matrix-2550a919, integration-status-2550a919, and
functional-final-2550a919 (see terminal.json, check.py and raw receipts).
The fully checked replay rejects an altered gate receipt. The documentation
commit does not change the engine, bench, record or tests; the recorded
test identity remains 2550a919, not the documentation commit. See
[manual Opus handoff](../../../../docs/REMU64-PERF-GATE-OPUS-HANDOFF.md).
