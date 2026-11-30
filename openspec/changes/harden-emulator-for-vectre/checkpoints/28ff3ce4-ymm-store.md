# YMM page-crossing move: precise data-write refusal (parent 28ff3ce4)

The fixed Windows x64 hardware witness in docs/evidence/ymm-page-store accepts
only the faulting vector store, write direction and the first missing/protected
byte. At each of five displacements, both page states left all readable bytes
untouched and a retry after repair matched all 8192 bytes (ten runs).

Before the fix a public VMOVDQU store with 16 writable bytes committed bytes
1..16 and then failed. The fix uses one 32-byte guest write, without a new
dispatch or a new memory walk. The same regression on a restored test copy
returned the old prefix, and reapplying the patch restored the passing result.
The test spans Mode32/64, owned/unmetered CoW/metered CoW and checks the
error, write notification, original prefix, every retried byte and guards.
Five test binaries passed (112 total); targeted Clippy and rustfmt passed.
Logs, native executable and hashes: target/verification/ymm-store-28ff3ce4.

This does not address scalar fault RIP or the general Mode32 reference
startup failure. The prior strict gate and performance record are still red;
no threshold or corpus was changed.
