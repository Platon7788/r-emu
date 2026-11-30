# x64 REP comparison flags: qualify the reference before the scored matrix

Parent: b949c04e. Its strict gate stopped at test (101). The isolated x64 REP fault matrix reproduced the REPE SCASB mismatch, host 0x44 / emulator 0x891 after four completed equal comparisons. This was a test configuration error: the emulator already has both guest policies, but the scored test always used InstructionEntry.

Before the x64 matrix, two separate host-only SCASB probes complete one equal comparison and three unequal comparisons respectively. Neither count occurs in the scored matrix. Each probe requires the intended read, address, remaining count, pointers, accumulator and unchanged page. Only the exact pair of entry states or the exact pair of final subtraction states qualifies; mixed and unknown signatures fail. No per-row policy selection, vendor guess, changed comparison mask or waiver. The engine default, Mode32 tests and native runner are unchanged.

On this host the entire original x64 matrix passed (1,232 rows). Restoring the original code in the worktree returned the same mismatch and exit 101; reapplying the patch passed again. The classifier test rejected 28 one-bit corruptions and both mixed signatures. On local main both tests passed, plus workspace format and differential Clippy with warnings denied. Source and captured outputs: target/verification/rep-qual-b949c04e.

Not a green strict gate. Separate open items on the parent: 61 Mode32 setup failures (before guest), four incomplete census claims, one distinct static floor failure (161 vs 162), and a stale benchmark identity. Keep the original floor requirements; do not promote a partial census or rewrite a benchmark hash without measurement.
