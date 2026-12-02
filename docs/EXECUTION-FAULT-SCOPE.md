# Scoped execution and fault audit

The scope is the direct Remu64/rdex dependency, not a VectRE build, a
performance comparison, or a full release qualification.

| Area | Qualified scope | Do not infer |
|---|---|---|
| Win32 / Win64 call completion | Use the typed `FunctionExecutor` methods to distinguish reaching the return sentinel from a clean early stop. The shorter methods run the same path and refuse an incomplete call with `FunctionStoppedEarly`. A stopped call supplies an observed guest IP, not a return value. | The sentinel alone cannot identify the opcode that reached it. Registers and guest writes are diagnostic state, not a transaction that rolls back on stop. |
| AVX2 gather | Paired actual Win64 silicon and direct Remu64: 64 cases per side for VEX.L=1 `VPGATHERDD`, `VPGATHERDQ` and `VPGATHERQD`; an additional 192 cases per side for `VPGATHERQQ` and all four floating gather families at VEX.L=1. The extension covers both aligned and straddling elements. Required lanes, YMM masks, the first inaccessible byte and same-RIP resume after data changes were checked. | Optional progress above the faulting lane need not match hardware order. These particular Win64 receipts are narrower than the separate width and Win32 matrices below; no cross-vendor hardware qualification is implied. |
| x87 FIP | Native Win64 Ryzen observation: two forms, `FISTP m32int` to a read-only page and `FLD m64fp` from a no-access page, preserve the prior FIP on access failure and record their own on success. A deferred arithmetic exception is recorded by its producer; an instruction that merely encounters an already-pending `#MF` does not replace that producer's FIP. | The native data-access result is not a PE32 or cross-vendor hardware qualification. It does not claim support for x87 FDP/FOP and their selectors, a synthesized Windows x87 exception frame, or stronger snapshot guarantees from `FXSAVE`/XSAVE. |

For Remu64, a non-control x87 operation records its IP after its handler
succeeds. The fix is only to FIP commit: it does not change the generic RIP
policy on resolved or unresolved data access faults. Memory hooks see the prior
FIP during an attempted operation; callbacks can still mutate the engine.
The portable regression observes both `context_save()` and `FNSTENV` and covers
protection vs unmapped access, successful explicit retry, the pending
arithmetic control, and a stop vs successful repair in a memory hook.

The native x87 observer did not interpret missing Windows FIP as architectural
zero: a run losing FIP in a positive integer control was marked unqualified.
Ordinary Windows `CONTEXT.FltSave` and a live `FXSAVE64` with ES clear did not
reliably expose it. The first VEH's `FNSTENV` captured the low offset; a separate
controlled sticky-precision case captured the full pointer. The architectural
description is in [AMD64 APM Vol. 1, §6.2.5.1](https://docs.amd.com/api/khub/documents/sfvvekC9mDflu6vd3R0NXA/content#page=332).

## VEX.128 restart and exception snapshot boundaries

Seven additional VEX.L=0 forms were run on Ryzen/Win64 and Remu64 at
34e381d0: VPGATHERDQ, VPGATHERQD, VPGATHERQQ, VGATHERDPS, VGATHERDPD,
VGATHERQPS and VGATHERQPD. VPGATHERDD was already covered separately and
is not counted here. The 128 cases on each side include 64 read faults
and 64 sign-clear controls, across all active lane positions and both
aligned and crossing-page elements. Checks cover the first inaccessible
byte and faulting RIP, required completed and pending lanes, resumed and
masked results, and full destination and mask after success. The direct
client also checks that a guest fault did not retire the instruction and
that completing it charges exactly once.

This does not imply bit-identical fault snapshots. The observed Ryzen
Windows exception context left the physical high YMM mask nonzero in all
64 fault cases; Remu64 cleared it. For narrow QD/QPS, the unused XMM lanes
also differed before completion. These bits were recorded, not silently
matched or synthesized. Intel's operation descriptions clear the unused
mask before the loads; the prose on mixed data and index widths also
allows early zeroing of unused portions on exception. See the
[Intel SDM, VPGATHER and VGATHER operation descriptions](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=2597).
Keep the checked restart contract separate: this is not a portable exception snapshot guarantee,
nor a change to the emulator's vendor-independent policy.

## Native Win32 and Mode32

At a5203fde, a PE32 Windows test ran all eight AVX2 gather mnemonics at
both VEX lengths on the Ryzen test host. The independent direct Rust test
used an i686 Remu64 build in Mode32. There were 480 pairs across 16 forms:
160 VEX.128 and 320 VEX.256. Both covered every active lane at both an
aligned and a page-crossing address, plus sign-clear controls. All 240
active cases faulted at the expected byte and instruction address; all
240 controls completed without touching the inaccessible element.

The native exception record exposed both the lower XMM registers and the
high YMM halves in every fault case. The verifier checked the required
completed and pending lane state (552 low-half and 128 high-half
destination/mask pairs). The harness then changed the data underlying
completed lanes and resumed at the same IP without rewinding the vector
registers. All 480 final full YMM destinations and masks agreed, including
the sign-clear controls. Direct Remu64 also reported no retirement at
fault and exactly one after completion. The replay rejects six injected
errors and separately rejects classifying missing required upper state
as a full pass.

Only the tested VSIB and page geometries on this CPU are qualified. This
does not require equality of optional fault state, test every addressing
form or processor implementation, or replace a strict gate or a
performance comparison.

## Reproducible receipts

- [AVX2 gather: native and direct comparison](evidence/avx2-gather-fault-9f07dbf0.zip).
  Extract to a scratch directory; the script validates the two raw JSONL streams
  against the pinned case manifest, without requiring identical higher-lane
  ordering. The archive has the C/assembly sources, direct Rust client, run
  receipt and verifier. It is not a distributable library.
- [AVX2 gather extension: QQ, floating and straddling elements](evidence/avx2-gather-extended-82ae3afe.zip).
  Includes the native and Remu64 raw observations plus the verifier and
  exact five-form manifest (192 cases per side).
- [Additional VEX.128 native and direct matrix](evidence/avx2-gather-vex128-34e381d0.zip).
  SHA-256 85ae97e7b060a554c204f7c44e1e9d9c2ed208f41c29f0be680de0bffe9db398. Extract and run python -B verify.py
  to recheck the complete saved observations.
- [All 16 AVX2 gather forms: native PE32 and Remu64 Mode32](evidence/avx2-gather-win32-a5203fde.zip).
  SHA-256 09a907e911d97bf60a38685ce679734aeab3271191c2c76728f49058a4f26018. Extract and run `python -B verify.py`
  to check the pinned inputs, both raw streams, and verifier controls.
- [x87: native experiment](evidence/x87-fip-fault-9f07dbf0.zip). Includes the
  observer, independent checker, raw runs for each optimization, the
  observer-loss control, and the original run ledger. The permanent
  emulator regression is `cargo test -p remu64 --test x87_fault_fip_test`.
- `cargo test -p rdex --test function_outcome_test` tests the public contract
  as a direct Rust client, including strict handling of opt-in clean stops and
  the absence of a stale result after a stopped call.
