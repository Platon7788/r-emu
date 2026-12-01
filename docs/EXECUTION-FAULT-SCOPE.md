# Scoped execution and fault audit

The scope is the direct Remu64/rdex dependency, not a VectRE build, a
performance comparison, or a full release qualification.

| Area | Qualified scope | Do not infer |
|---|---|---|
| Win32 / Win64 call completion | Use the typed `FunctionExecutor` methods to distinguish reaching the return sentinel from a clean early stop. The shorter methods run the same path and refuse an incomplete call with `FunctionStoppedEarly`. A stopped call supplies an observed guest IP, not a return value. | The sentinel alone cannot identify the opcode that reached it. Registers and guest writes are diagnostic state, not a transaction that rolls back on stop. |
| AVX2 gather | Paired actual Win64 silicon and direct Remu64 `9f07dbf0`: 64 cases per side, for VEX.L=1 `VPGATHERDD`, `VPGATHERDQ` and `VPGATHERQD`. Active faults and nonzero masks with a clear sign bit were exercised at every live lane, twice. Each mandatory completed lane and the faulting lane were checked before resuming from the same RIP after data changes. Both complete physical YMM registers and terminal masks were checked. | Optional progress above the faulting lane need not match hardware order. This receipt does not cover `VPGATHERQQ`, floating gathers, protected individual elements straddling a page, or native Mode32 execution. |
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

## Reproducible receipts

- [AVX2 gather: native and direct comparison](evidence/avx2-gather-fault-9f07dbf0.zip).
  Extract to a scratch directory; the script validates the two raw JSONL streams
  against the pinned case manifest, without requiring identical higher-lane
  ordering. The archive has the C/assembly sources, direct Rust client, run
  receipt and verifier. It is not a distributable library.
- [x87: native experiment](evidence/x87-fip-fault-9f07dbf0.zip). Includes the
  observer, independent checker, raw runs for each optimization, the
  observer-loss control, and the original run ledger. The permanent
  emulator regression is `cargo test -p remu64 --test x87_fault_fip_test`.
- `cargo test -p rdex --test function_outcome_test` tests the public contract
  as a direct Rust client, including strict handling of opt-in clean stops and
  the absence of a stale result after a stopped call.
