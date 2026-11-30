# Handwritten instruction census: measured on f8d6fe21

The strict gate on f8d6fe21 confirmed that the x64 REP comparison passes but exited 101. Of its five differential census failures, one was independent of the Mode32 child: the maintained floor of 161 was below the eligible population of 162.

A Cargo workspace build selected the exact remu64 test executables for the gate feature set. With the full strict environment and the existing four exclusions, all **162** eligible binaries ran: **1,642 tests passed, zero failed, zero ignored**. The union contained **1,387** distinct (guest bitness, instruction encoding) rows. This is a handwritten-test union, not a count of hardware comparisons. No earlier row disappeared. The two new VMASKMOVDQU rows (CODE32 and CODE64) came from vmaskmovdqu_test; the CODE64 Inc_rm16 and Dec_rm16 rows came from auxiliary_flag_test.

Only the two maintained floors change: **161 -> 162 binaries; 1,383 -> 1,387 rows**. No exclusions, counters, runner, emulator behavior, benchmark records or pass conditions were relaxed. The old floor test failed before the change and on a restored worktree copy and passed with the new values. This neither repairs nor waives the four aggregate assertions which depend on a complete differential child.

Local evidence: target/verification/handwritten-f8d6fe21/verified.json and VERIFICATION.txt. The independent receipt check validated Cargo package and paths, the executable digests, all per-binary test summaries, row attribution and the union against the earlier measured set. SHA-256 of sorted union: bd45daa372358222d5a85a27c0ea8f712ed054497a8cbdf5f1086e00412f8aa5. The first build exited 1 without Cargo's build-finished marker; none of its partial metadata was used to justify the new floors.

Cache qualification: one overlapping worktree/main check under the same qa-cache waited for its build lock and reused a binary which still reported 161. That run is retained as a failure, not accepted as evidence. After the worktree checks stopped, a main-source rebuild under the normal cache passed. Use separate CARGO_TARGET_DIR and CARGO_BUILD_BUILD_DIR for future overlapping worktree builds.
A second main build in an initially empty private Cargo cache also passed the exact floor test.
