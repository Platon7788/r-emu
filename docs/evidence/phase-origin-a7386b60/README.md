# Keeping an instruction origin in the caller rather than in every engine

**Status: measured layout candidate, not the shipped engine or a speed result.**
The regression in `remu64/tests/instruction_budget_test.rs` applies to both
implementations. The optional two-file [candidate patch](candidate.patch.gz)
is based on `a7386b60`; [observations](observations.json) preserve the toolchain,
artifact digests and literal guest results.

The optimized stock runner for `OwnedMemory` writes the instruction pointer
into the budget at each boundary. Its plain default path stores both a phase
tag and RIP, then marks the scalar phase, checks it after execution, and
saturating-increments the retired count. The two code copies in the current
binary are alternative default/masked SIMD paths, not two increments for one
instruction. Before `02bb0fe9`, boundary capture was conditional on metering
or a wall limit and scalar charging on metering. **Do not restore that shortcut:**
public `budget_spent()` must see unbounded work today.

The candidate passes the original RIP (not the fetch chunk) down the existing
fetch/protection rechecks. The phase tag and retirement remain. On this build
the tag's payload disappears from native code, the phase shrinks from 16 bytes
to 1, the budget from 40 to 32, and the owned engine from **1792 to 1776**
(the last figure was also measured by the running client). This is inline
object size, not total process RSS. Assembly layout changes elsewhere; fewer
stores at this site do not establish fewer cycles.

Both implementations executed `hot_loop` and `straight_line` for 3,000,000
instructions twice per engine, restarting at the base with no state reset.
RIP, RAX, RBX and public cumulative retirement matched independent formulas
on every pass. A nested child consuming the last slot while fetching or
repairing the second page left the parent at its instruction start. Passing
the chunk's address instead made the regression fail at 0x2000 vs 0x1fff.

To reproduce in a disposable checkout of the base, copy [phase_probe.rs](phase_probe.rs)
to `remu64/examples/phase_probe.rs` and run
`cargo +stable run --locked --release -p remu64 --example phase_probe`.
For the other arm decompress the patch, verify the SHA-256 in the observations
and use `git apply --check` followed by `git apply`. Use separate Cargo
target/build directories per checkout. The stock codegen command is in the
observations. Neither the fixed-state probe nor a busy-host timing is release
evidence. Keep the stock performance record and its bands unchanged.
