# Selected snapshot calls and scope of the initial audit findings (engine bccd999c)

AU-09: the ordinary external Rust path-dependency client was rebuilt offline from this source in two empty targets. Native Windows i686 and x64 processes both observed all five selected-thread results. The [consumer receipt](../../../../docs/evidence/selected-thread-bccd999c/README.md) includes replay and rebuild instructions. This is a fresh call on an authored snapshot, not captured-register resumption or a test of VectRE. Both temporary Cargo targets were cleaned. No change to production behavior.

Reconciled the initial findings against actual named passes in the last strict workspace test log. The JSON beside this file lists each test name, the gate revision and its stderr digest. The rdex/src and remu64/src Git trees match across 77d74b4c and bccd999c. These are historical results for those test sources, not 98 newly run tests or an independent review of every risk. Overall gate still exited 101.

| Finding / component owner | Named passes | Consumer boundary |
|---|---:|---|
| AU-01 / core | 1 | CMOV reads the memory source on either outcome; not a general conditional-instruction guarantee. |
| AU-02 / core | 25 | Tested flag, carry, stack and store refusal paths; no blanket fault-atomicity claim. |
| AU-03 / memory | 2 | Half-open overlap lookup and bounded fragment inspection only. Execution permission/cache questions are not covered by this row. |
| AU-04 / core | 20 | Per-call instruction count, distinct from an engine-owned cumulative budget. |
| AU-05 / core | 13 | Cumulative budgets and cooperative wall checkpoints; a blocking host callback cannot be preempted by them. |
| AU-06 / core | 6 | Specified segmented offset/address forms; no complete segment-system emulation claim. |
| AU-07 / rdex | 13 | Handler trace stop reasons; a partial trace is not a successful function return. |
| AU-08 / rdex + memory | 7 | Synthetic PEB byte provenance through tracked writes, not arbitrary raw mutable slices. |
| AU-09 / rdex | 8 | Snapshot calls and authored folder tests. See the separate, newly run native processes above. |
| Environment setup / rdex | 3 | Typed setup refusal and successful retry. Earlier allocations can remain: check the install Result before using the environment. |

Original red/green receipts under target/verification/emulator-readiness are not assumed retained. This reconciliation does not close broad tasks 1.5 or 2.5. The previous performance record, gate criteria, release/push status and VectRE are unchanged.
