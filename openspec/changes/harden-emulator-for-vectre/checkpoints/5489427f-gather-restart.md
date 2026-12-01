# AU-11: commit the completed AVX2 gather elements

Baseline: 5489427f1ab91404f3858a58894b55250dfdc1c8. The earlier
[native fault observation](261732a0-exec-range-and-gather.md#avx2-partial-completion-au-11)
is the reference for this correction.

The shared VEX gather handler normalizes the sign-based mask, then visits
active elements from low to high. It makes each successful destination
element and its cleared mask visible before the next read and before
any subsequent memory repair callback. A read that exits the instruction
restores the default RIP to that instruction, while preserving a data
callback's explicit redirect to another address. Completed elements are
visible, but the instruction has not been retired. On an incomplete
VEX.128 gather the destination's high YMM half is retained; the normal
VEX zeroing takes place on completion. No new host-resource checkpoint
is committed by the handler. Optional completion of later lanes is not
required for correctness.

In the same 32 recorded VEX.128 VPGATHERDD cases, a repeat of the native
Windows x64 harness produced the original observations, and the changed
engine agreed in all 32 (12 mismatches before, zero after). This is one
instruction form, not a silicon release check on all eight mnemonics or
on YMM fault contexts. The portable tests exercise Mode32 and Mode64
guests, checked on both x64 and x86 hosts. They include no read for a
disabled lane, preserved completed progress across restart, and a
protection callback that sees the progress and requests a clean stop.
Three tests per host ABI, 58 related tests, formatter and Clippy passed.

Evidence: target/verification/gather-fix-5489427f/upper/comparison.json,
tested.json, VERIFICATION.txt and their captured logs. The forward
and reverse patch and byte restore use only a disposable copy. The
full strict gate must still be run on the intended publication commit;
no change to VectRE, the performance record, tolerances or Git remotes.
