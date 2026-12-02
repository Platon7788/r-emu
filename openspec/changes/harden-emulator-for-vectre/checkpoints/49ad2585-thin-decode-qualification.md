# Thin external instruction windows — 49ad2585 qualification

Remu64-only change. The decoder now uses a readable prefix when a precise
fetch failure identifies an unneeded tail of the lookahead window. A failed
bulk read does not prove that the prefix bytes were written into its buffer.
Re-read the prefix, preserve any fresh error, and validate EXEC for the bytes
the instruction consumes. A required tail still offers one repair or stop;
an execute repair checks the original window again because it can change the
length of the instruction. A sparse source does not become a snapshot.

The original Windows x64 downstream witness refused a complete two-byte
instruction on both cold and warm runs; the incomplete instruction and the
Owned/COW controls behaved as expected. The candidate passed the same
functional contract plus exact-byte execute denial, a short confirmation
read that returns a new failure, replacement during execute repair, page
straddling and a Mode16 wrap with ordinary page geometry.

Actual targeted matrix: 105 passing tests on Windows x64 and 105 on i686;
no failures or skips. Five targets were exercised on each host: fetch
geometry, decoder buffer, decoder cache, memory faults and subpage COW
permissions. Strict targeted Clippy (`-D warnings`) passed on both hosts.
Local receipts: `target/verification/thin-lookahead-49ad2585/result.json`
and `target/verification/thin-lookahead-49ad2585/serial-matrix/state.json`.

Separate open case: for a logical page larger than the guest IP range, the
original fetch can use the consecutive high address instead of wrapping to
zero. The Windows x64 witness reproduced three wrong values. An independent
geometry probe checked the correction, but not a rebuilt engine. This
checkpoint does not qualify that separate case, a full gate, throughput,
hardware instruction coverage, an integration build of VectRE, or a push.
