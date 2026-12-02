# Fetch window at a guest-IP boundary inside a backing page

Base `e16c7a26`. Sequential decode may cross a guest-IP boundary before
the logical page ends. Bound the fetch by the smaller aligned power-of-two
interval before converting its length to `usize`. The first host-provided
address is still used verbatim; continuation addresses and exact EXEC
metadata use the existing wrapped-address path. Ordinary page geometries
and Mode64 retain their previous limit.

A Windows x64 public client reproduced three wrong immediate values before
the change; a 4 KiB page was the passing control. On the candidate, all four
wrap controls passed on Windows x64 and i686, within 42 targeted tests on
each host (fetch geometry, decoder buffer, decoder cache). Strict targeted
Clippy passed on both hosts. The independent copy-only calculation also
matched a per-byte reference across 6,912 cases on each host. This is the
Remu64 guest-IP contract, not a claim about IA-32 segmentation on hardware.

Receipts: `target/verification/wide-ip-wrap-49ad2585/state.json`,
`target/verification/wide-ip-wrap-49ad2585/geometry-copy-v3/VERIFICATION.txt`,
`target/verification/wide-ip-wrap-49ad2585/isolated-runtime/VERIFICATION.txt`,
and `target/verification/wide-ip-wrap-49ad2585/final-clippy/VERIFICATION.txt`.
No full-gate, benchmark, or publication result is inferred.
