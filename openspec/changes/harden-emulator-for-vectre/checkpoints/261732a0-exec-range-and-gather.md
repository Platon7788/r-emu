# Exact instruction fetch authorization and one native AVX2 gather comparison

Base: 261732a0ad9fc78286283a38ae4b748d0cf64330. These are separate
functional checks. No change to the performance instrument, recorded
thresholds, VectRE or release acceptance.

## Execute permission over the decoded range

The defensive check uses the addresses returned by the fetch geometry,
including a recorded discontinuity where a later chunk starts at a wrapped
guest IP. Only consumed instruction bytes are checked. Cache hits, freshly
decoded instructions and decoder-invalid lengths share the check. A known
homogeneous permission span is used only while it actually covers the range;
otherwise a point query supplies each unproved byte. Existing reads and
page-start repair callbacks remain unchanged. An additional exact-range
refusal is terminal for that run; the caller can repair and explicitly
resume from the instruction address.

Metadata-only baseline: five failed tests with the original no-proof test
control; the revised implementation passes all six. Independent pure-model
comparison: 60,558 checked addresses across fetch geometries and 58,752
permission cases across three IP widths; not a native execution count.
Actual engine suites: 173 passed, 0 failed or ignored on each of Windows
x64 and i686; Clippy and format both passed. The patch reconstructed in both
directions, and the original byte sequence was restored on a disposable copy.
See target/verification/execution-rights-261732a0/VERIFICATION.txt and its
native outputs. Full strict gate has not been rerun on this patch.

## AVX2 partial completion (AU-11)

One fixed VEX.128 VPGATHERDD form in Mode64; no claim about the other width
or gather forms. A native Windows x64 process captured the destination and
mask at the fault and resumed the same instruction. The emulator ran bytes
assembled from the same fixture with the same data/repair flow. The captured
context is copied through volatile storage: an earlier capture lost the last
lane's log value and was not used. There were 16 enabled faults and 16
disabled controls, across all four lanes. At lane index 1, for example,
the CPU recorded data 100 with its mask element cleared for completed lane 0;
the emulator retained 700 and its active mask. After the backing value
changed during repair, the CPU retained 100, while the emulator reread 900.
This mismatch occurred in 12 of 32 rows; the disabled controls matched.
Independent replay rejected an altered native mask bit.

See target/verification/gather-partial-261732a0/comparison.json and
native-volatile/guest-run raw receipts. This is a confirmed, bounded
architectural mismatch, not a gather fix. Before altering implementation,
use the mandatory partial-state rule and allow implementation-dependent
completion of later lanes rather than pinning a full-vector fault snapshot
to one processor's optional choice.
