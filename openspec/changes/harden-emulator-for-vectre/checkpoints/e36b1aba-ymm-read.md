# Full-width YMM read after a mapping/protection repair (parent e36b1aba)

The baseline VMOVDQU loaded a stale low lane and a fresh high lane on a
16/16 page split when the fault hook refreshed the entire operand. Replacing
the two independent reads with one 32-byte guest read fixes the result without
heap storage. Reverting only the engine on a scratch checkout reproduced the
bad register, and reapplying the diff restored the passing result.

The public regression tests VMOVDQU and VPXOR, Mode32/64, five displacements,
missing and protected pages, repair and decline, and Owned/CoW backings.
All 160 combinations passed in each of the Windows x86 and x64 clients.
It checks the register and pre-read, fault and post-read events. As documented,
the protected CoW page belongs to the overlay: this is not a change to base
permissions. Eight adjacent targets passed 155 tests with no ignores, including
trace, FMA and masked operations. Targeted Clippy/format passed.

The independent Windows x64 witness accepted one read AV at the fixed load
on each of ten inputs, refreshed the source, and let the CPU retry with no
change to CONTEXT. All 32 new bytes arrived every time. A control leaving the
accessible prefix stale was rejected. Source: docs/evidence/ymm-page-store/.
Raw logs, test matrix, hashes and replay: target/verification/ymm-read-e36b1aba.

Separately, the prebuilt stock benchmark on the parent was not timed:
the native host lock was held, no competing builder was observed, but the
first five-second window was 2.5071% busy (limit 2%). No speed claim, change
to perf.recorded, strict-gate pass or push follows from this checkpoint.
