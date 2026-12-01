# Configuring a live Windows environment does not discard its bookkeeping

On parent 96ac7151, a public client allocated 27 bytes, recorded its block
size and the address of GetProcessHeap, reapplied the existing heap region,
trampoline base or trampoline capacity and installed again. The engine reported
success but lost the block or service in all six cases (three setters on two
guest widths). The same client reports no loss with the fix; restoring only
the scratch copy reproduces all six. Forward and reverse patches and restored
file hashes were checked. No production rollback.

The builders now check the target mapping, not just global readiness. The
heap or table remains the same object on a valid live no-op. A move or resize
of a live resource returns InvalidArgument. Tests cover a directly installed
component, a host-byte refusal between the two mappings, a rounded slot count,
and completion of a previously refused installation with a relocated heap.
The restored client returns 42 from a guest function. A review of the initial
fix caught a compatibility regression: changing one dimension of a directly
configured but unmapped table must not reset its other dimension. The regression
was reproduced (4,096 rather than 1,024 slots) and corrected before merge.
The special relocation guard still runs in install, never in the builders.

Both feature profiles passed the public install tests, address-space tests and
Windows services suite on native x64. The first two suites also passed in a
native i686 process. An independent final source review found no remaining
merge blocker in this change. These are service-layer results, not a release gate.

## Separate measurements on the parent

The official external embedding pack accepted both clean 96ac7151 receipts
(32 steps each); its integrity check accepted the real pair and rejected 134
invalid pairs. This is not a receipt for the subsequent production change.

The sibling process-startup ZIP holds 16 raw benchmark streams and per-process
observations. The same two pinned images each ran four times per condition in
a balanced order. Both conditions rested for eight seconds; the only deliberate
change was whether the benchmark process already existed during the rest. No
benchmark thread ran during either rest. Without the process-age interval,
28/28 lane minima were early in both images; with it, 10/28 and 5/28 were early.
Even then, only one of four stock and three of four candidate processes met the
seven-lane repeatability test. Starting the process earlier changes this screen
on this host, but does not qualify performance, explain the operating-system
mechanism, or prove a speed advantage. No threshold or stored reference changed.
