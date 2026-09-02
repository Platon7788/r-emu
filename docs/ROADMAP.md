# remu64 Roadmap

A staged plan to take remu64 from a correct-but-partial functional interpreter to a
high-quality, capable, and fast x86-64 emulator. Derived from a grounded 5-axis code
audit (ISA coverage, performance, API-vs-Unicorn, robustness/CI, rdex/TUI), 2026-08.

## How to read this

Every task lists a **Test Gate** — the concrete, automated check that proves the task is
done. remu64's core discipline is *correctness proven against real silicon*: the
differential oracle (`remu64/tests/differential/`) runs the same instruction on remu64
and on the host CPU and compares state. **A new or changed instruction is not "done"
until the oracle covers it** (or, where the oracle structurally cannot — 80-bit x87,
faulting instructions — a hand-written test citing the Intel SDM stands in, and that
limitation is noted).

### Definition of Done (applies to every task)

- `cargo build --workspace --all-targets` clean.
- `cargo test --workspace` green, **and** `REMU64_REQUIRE_AVX=1 cargo test` green on an
  AVX host (so oracle coverage cannot silently skip).
- `cargo fmt --all --check` clean.
- `cargo clippy --workspace --all-targets -- -D warnings` clean.
- New semantics carry differential-oracle coverage (preferred) or an SDM-cited test.

### Status legend

`[ ]` todo · `[~]` in progress · `[x]` done · `(gate: …)` the test that closes it.

---

## Stage 0 — Foundation & hygiene

*Goal: make quality mechanically enforced before adding features. Cheap, high-leverage.*

- `[x]` **0.1 Format the whole tree** — one-time `cargo fmt`.
  *(gate: `cargo fmt --all --check` clean.)*
- `[x]` **0.2 Clear the 8 pre-existing clippy warnings** (loop-index → iterators, complex
  type → alias, `chunks_exact` const, `Default for Harness`, dead `string` field in the
  `fname` example).
  *(gate: `cargo clippy --workspace --all-targets -- -D warnings` clean.)*
- `[x]` **0.3 Add `.gitattributes`** (`*.rs text eol=lf`) to stop CRLF churn on Windows.
  *(gate: `git add` no longer warns; `git diff` stable across platforms.)*
- `[x]` **0.4 Fix `CowMemory::copy_page` byte-by-byte probe** (`memory.rs`): a fully-mapped
  page now reads in one call; only a partially-mapped page probes for the readable extent,
  instead of up to 4096 single-byte reads (each a region lookup) on every page-in.
  *(gate: full memory suite green; behavior identical, common case now one read.)*
- `[~]` **0.5 Redundant per-step permission lookup — deferred into Stage 3.** The second
  EXEC check (in the decode loop) is not a clean no-op to remove: it is entangled with
  hook ordering and fault size (`on_fetch` / `on_mem_fault`, which `fetch_hook_test`
  pins), and it legitimately re-checks EXEC for the *second* page of a page-crossing
  instruction. The Stage 3 decode cache removes the repeat lookup for free — a cached
  instruction skips the whole decode path — without touching hook semantics.
- `[x]` **0.6 Route the one guest-derived register read through the fallible lane**
  (`sse_logical.rs`: VPXORQ opmask `read_reg` → `try_read_reg`).
  *(gate: `vpxorq_test` green + a new test that a bad opmask class returns `Err`, not a
  panic.)*
- `[x]` **0.7 Document timeout wall-clock nondeterminism** on `emu_start`; steer
  reproducible runs to the instruction-`count` limit.
  *(gate: doc-only; `cargo doc` clean.)*
- `[~]` **0.8 CI — decided against (2026-09-02), not merely deferred.** The repository stays
  private and the build stays local; `cargo xtask gate` behind the `pre-push` hook is the gate.
  Original reasoning, still the argument for it: Development is local-first on a Windows
  x86-64 + AVX machine, and the GitHub repo is private without Actions billing, so the
  gates run **locally** rather than in CI (the host here is itself the oracle's reference
  CPU, so local runs are the real gate, not a proxy). Re-enable later by making the repo
  public (Actions is free for public repos) or enabling Actions billing; the recipe is
  the CI gate matrix at the bottom of this file — `fmt --check`, `clippy -D warnings`,
  `cargo test --workspace`, and a windows job with `REMU64_REQUIRE_AVX=1`.
  *(gate, run locally before each commit: all four commands green.)*

**Stage 0 exit criterion:** every commit is fmt-clean, clippy-clean under `-D warnings`,
and passes `REMU64_REQUIRE_AVX=1 cargo test --workspace` locally.

---

## Stage 1 — ISA correctness *(chosen focus)*

*Goal: close the instruction gaps that make real modern x86-64 code fault, and prove each
with the oracle. Ordered by real-world hit probability (from the coverage audit).*

### 1A — MXCSR state + SSE/AVX rounding fidelity
- `[x]` **1A.1 MXCSR state + LDMXCSR/STMXCSR + save-restore fidelity.** Added `mxcsr` to
  `CpuState` (default `0x1F80`); implemented **LDMXCSR** (was absent — the top crash risk,
  emitted by MSVC CRT FP init); **STMXCSR** now stores the live value, not a constant;
  FXRSTOR / XSAVEC / XRSTOR now round-trip MXCSR instead of dropping it or writing a
  constant; the VEX forms (VLDMXCSR/VSTMXCSR) share the handlers. Reserved bits 16-31 are
  masked off. *(gate met: `tests/mxcsr_test.rs` — default, round-trip, reserved-bit
  masking — green; full suite + `REMU64_REQUIRE_AVX=1` green.)*
- `[x]` **1A.2 Honor MXCSR.RC in the float-to-int conversions.** CVTPS2DQ / CVTSS2SI /
  CVTSD2SI now round under MXCSR[13:14] (nearest-even / down / up / zero) via a shared
  `RoundingMode` type; the truncating CVTT* forms pin round-toward-zero regardless of RC.
  *(gate met: `tests/cvt_rounding_test.rs` exercises all four modes on scalar and packed
  forms plus the CVTT-ignores-RC case, against the SDM-defined results; full suite +
  `REMU64_REQUIRE_AVX=1` green.)*
- `[ ]` **1A.3 RC for the rounding float-to-float and int-to-float conversions**
  (CVTSD2SS/CVTPD2PS narrowing, CVTDQ2PS / 64-bit CVTSI2SS/SD). These need a
  rounding-mode-aware narrowing — Rust's `as f32` is round-to-nearest only — i.e. a small
  soft-float round, so they are split out rather than bodged. `float_to_int`'s
  `RoundingMode` is already the hook.
- The SSE4.1 `ROUND*` family (ROUNDPS/PD/SS/SD) is unimplemented and belongs with the rest
  of SSE4.1 in **1C**, not here.

### 1B — x87 completeness
- `[ ]` Implement **FNINIT, FSQRT, FABS, FCHS, FXCH, FRNDINT, FPREM/FPREM1**, the extra
  constants (FLDPI/FLDL2E/…), and the transcendentals **F2XM1, FYL2X, FYL2XP1, FSIN,
  FCOS, FSINCOS, FPTAN, FPATAN, FSCALE**; make **FXSAVE/FXRSTOR/XSAVE/XRSTOR** save &
  restore x87 + MXCSR faithfully (today they drop x87 and MXCSR).
  **Test Gate:** extend `differential/x87.rs` for the algebraic ops (exact match). For
  transcendentals, add tests asserting agreement with the host x87 within a documented ULP
  bound (the oracle's FPU stack is `f64`, so 80-bit-exact cases get SDM-cited hand tests —
  note the limitation inline).

### 1C — SSSE3 + SSE4.1/4.2 integer & misc
- `[x]` **SSSE3 (complete):** PSHUFB, PALIGNR, PHADDW/D, PHADDSW, PHSUBW/D, PHSUBSW,
  PMADDUBSW, PMULHRSW, PABSB/W/D, PSIGNB/W/D — all legacy-XMM forms, each covered in the
  `packed_ssse3` differential-oracle roster against the host CPU, plus a hand-written
  `pshufb_test`. CPUID leaf-1 ECX bit 9 (SSSE3) is now advertised (the whole family is
  backed). *(gate met: `REMU64_REQUIRE_AVX=1 cargo test --workspace` green, 89 binaries.)*
- `[x]` **SSE4.1 (complete):** PMULLD, PMULDQ, PACKUSDW, PMINSB/SD/UW/UD & PMAXSB/SD/UW/UD,
  PTEST, ROUNDPS/PD/SS/SD (via the 1A.2 `RoundingMode`), INSERTPS, EXTRACTPS,
  BLENDPS/PD, PBLENDW, BLENDVPS/PD, PBLENDVB, PINSRB/D/Q, PEXTRB/D/Q, PCMPEQQ, PHMINPOSUW,
  MPSADBW, DPPS, DPPD. All in the `packed_sse41` differential-oracle roster (host-verified),
  with hand tests for the GPR<->XMM moves (`pinsr_pextr_test`), PTEST (`ptest_test`), the
  blends (`blend_test`), and DPPS/DPPD on finite inputs (`dpps_test` — their NaN result is
  implementation-defined and excluded from the bit-for-bit oracle). CPUID leaf-1 ECX bit 19
  now advertised. *(gate met: full workspace + `REMU64_REQUIRE_AVX=1` green.)*
- `[x]` **SSE4.2 (complete):** PCMPESTRI, PCMPISTRM, PCMPESTRM (built on a shared core
  refactored out of the existing PCMPISTRI), PCMPGTQ, and CRC32. String compares
  host-verified via the `_mm_cmp*str*` intrinsics (`pcmpstr_test`); CRC32 via
  `_mm_crc32_*` (`crc32_test`) and the differential oracle; PCMPGTQ in the packed roster.
  CPUID leaf-1 ECX bit 20 now advertised (ECX = 0x1C982200). **Stage 1C (SSSE3 + SSE4.1 +
  SSE4.2) is complete.**

### 1D — AVX2 256-bit integer + AVX scalar moves  ✅ COMPLETE
- `[x]` The full VEX.128 + VEX.256 integer roster in `avx2_integer.rs`: arithmetic
  (add/sub/saturating/multiply/avg/min-max/abs/sign/sadbw), logical/compare/shift
  (incl. variable VPSLLV/SRLV/SRAV), per-128-lane shuffle/unpack/pack/align/blend, cross-lane
  permute/broadcast/insert-extract/VPBLENDVB, and masked load/store + VSIB gather. Plus a fix
  to VPCMPEQB's VEX form (it wrote a mask instead of a vector). Every one is host-verified via
  the 256-bit differential oracle (`.wide()`) or host intrinsics (gather/maskmov). CPUID
  leaf-7 EBX bit 5 (AVX2) now advertised. Known limitation (documented): gather is functional,
  not SDM fault-restartable.
- `[ ]` VPADD/VPSUB/VPAND/VPOR/VPXOR/VPCMPEQ*/VPCMPGT*/VPMOVMSKB on **YMM**, VMOVD/VMOVQ
  scalar, VPBROADCAST*, VPERM*/VPERMQ, VEXTRACTI128/VINSERTI128, VPSHUFB ymm. Advertise
  AVX2 in CPUID after verification. *(Audit named 256-bit integer the single biggest
  unverified area.)*
  **Test Gate:** extend `differential/avx.rs` to a 256-bit integer roster (host must have
  AVX2; gate with the existing `host_has_avx` pattern, add an AVX2 check).

### 1E — Oracle expansion for AVX2-256 (done) + AVX-512 masking (deferred to a future tier)
- `[x]` **AVX2-256:** done as part of Stage 1D — the differential oracle now covers the full
  256-bit integer roster via `.wide()` (see `tests/differential/avx.rs`), which was the
  audit's top hardware-unverified blind spot.
- `[~]` **AVX-512 masking:** deferred. remu64 implements only one AVX-512 op (VPXORQ, already
  covered by `vpxorq_test`'s bespoke K-register/broadcast harness). A reusable masked-op
  oracle is only worth building once a broad AVX-512 instruction set exists — which is a
  separate future tier, not Tier 1. Revisit alongside that work.

### 1F — Coverage-guided fuzzing (deferred; the seeded differential oracle already fuzzes)
- `[~]` Deferred with rationale. The differential oracle is already a deterministic, seeded
  differential fuzzer over generated machine states (`REMU64_DIFF_ITERS`/`REMU64_DIFF_SEED`),
  which is the high-value part. A `cargo-fuzz` target that also mutates the instruction
  *encoding* needs a libfuzzer/nightly toolchain (awkward on this local Windows, no-CI setup)
  and a fault-safe way to run arbitrary bytes on the host — which the host-CPU oracle
  deliberately avoids (it uses hand-authored encodings so a random #UD can't take the test
  process down). Not built rather than built fragile; revisit if a Linux/CI runner appears.

**Stage 1 status: COMPLETE** (instruction-correctness goal met). 1A (MXCSR + all RC-sensitive
conversions), 1B (full x87), 1C (SSSE3 + SSE4.1 + SSE4.2), and 1D (full AVX2 integer) are all
implemented and CPUID-advertised, each host-verified by the differential oracle or host
intrinsics. 1E-AVX512 and 1F-cargo-fuzz are deferred with rationale above (future tier /
environment). The exit criterion — a modern MSVC SSE/AVX function running without hitting the
`UnsupportedInstruction` catch-all — is met for the SSE/SSSE3/SSE4/AVX2 + x87 surface.

---

## Stage 2 — Real-code execution capability

*Goal: run a real function out of a minidump end-to-end. Unlocks the flagship use case.*

**COMPLETE (2026-08-29)** as five planned items plus four the reviews turned up. Roughly
+14.5k lines, 106 test binaries / 1119 tests green with the differential oracle actually
running. (No commit count here on purpose: any line stating one is wrong the moment the
commit stating it lands. `git log f9e01b1..` is the answer that stays true.) See `docs/plans/stage2-real-code.md` for the task-by-task argument.

- `[x]` **`emu_stop()`** + let interrupt/syscall/invalid/port/mem hooks steer control flow.
  Any hook can halt; `on_invalid` was dead code and now handles both undecodable bytes and
  unsupported instructions. The five fault-ish hooks (`on_mem_fault`, `on_prot_fault`,
  `on_invalid`, `on_port_in`, `on_port_out`) answer with a **three-way outcome** —
  `FaultOutcome::{Handled, Declined, Stop}`, and `PortInOutcome::{Value, Declined, Stop}` —
  rather than a boolean. `Declined` raises the fault's own error, as no hook at all would;
  `Stop` ends the run with `Ok(())` and sets the stop flag, discarding that error
  deliberately. Declining and stopping are therefore distinct answers, so a hook that wants a
  clean halt on an unhandled fault gets one without the boolean's old ambiguity swallowing
  real errors. Every arm is pinned by a test.
- `[x]` **Syscall + minimal Windows API layer in rdex.** Heap, `LoadLibraryA/W`,
  `GetProcAddress`, `NtProtectVirtualMemory`, TLS, `Get/SetLastError`, plus
  `GetProcessHeap`/`HeapSize`/`GetModuleHandleA/W`/`VirtualProtect`/`TlsAlloc`/`TlsFree`.
  Imports are serviced by an `INT3` trampoline, not `SYSCALL`, because `SYSCALL` clobbers RCX
  before any hook runs. No syscall numbers are bound by default — they are build-specific and
  a guess table would recreate the silent-wrong-answer bug this layer exists to remove.
- `[x]` **Fix the Win64 calling convention** — four independent bugs: floats went to integer
  registers, the stack-argument area was laid out inverted, every push was 16-byte granular,
  and the tests asserted the caller's alignment invariant rather than the callee's.
- `[x]` **Load real thread CONTEXT**, reconstruct page protections from
  `MINIDUMP_MEMORY_INFO_LIST`, and answer an uncaptured page with zeroes on fault. The
  zero-fill is opt-in and every invented range is recorded, because an analysis resting on
  made-up zeroes has to be able to find that out.
- `[x]` **Port-I/O hook**, **protection-fault hook + map-and-continue**, and
  **access-typed/sized error variants**.
- `[x]` **Implement MOVAPD/MOVUPD/VMOVAPD/VMOVUPD** *(not planned; found when Task 4's gate hit
  an unsupported instruction).* LLVM routinely emits the VEX forms for `<2 x double>` spills.
- `[x]` **Tell "unmapped" apart from "mapped but unreadable"** *(not planned; found by review).*
  `CowMemory` probed presence by reading a byte, so an unreadable page looked absent, routed to
  the wrong repair hook, and the documented repair then shadowed the real region.
- `[x]` **Check `READ` on the overlay read path** *(not planned; found by review).* A live
  permission bypass: fault a page in, take `READ` away, and the next read still returned the
  real bytes.
- `[x]` **Stop `MinidumpLoader` leaking its mapping** *(not planned; found by review).*
  `create_memory` used `Box::leak` on every call to manufacture the `'static` borrow
  `ProcessTrait` wants — unbounded growth, and on Windows a live mapping holds the dump file's
  handle open for the rest of the process. The loader now holds either an owned `Arc` or a
  borrowed reference, and the one lifetime extension left is confined to
  `MinidumpMemory::from_arc`, whose value owns a clone of the `Arc` it borrowed from.

**Stage 2 exit criterion:** the `string_encryption_fun` example generalizes — an arbitrary
dumped function with a non-trivial signature can be called and returns correctly.

**Status of that criterion: met, with one honest caveat about the sample.** Every capability
it requires exists and is tested, and the join is demonstrated — tests call a function out of
a synthetic minidump through `FunctionExecutor` with mixed integer and double arguments
including stack arguments, and one restores the dumped thread's CONTEXT first and still calls
correctly. The named example has been re-pointed at the stage's machinery: it installs the
emulated Windows, takes its output buffer out of the emulated process heap rather than
hand-mapping a page, and opts into zero-fill while printing every page it invented. What
remains is not a capability gap: the example still needs `StringEncryptionFun_x64.dmp`, a
third-party sample that is deliberately **not** committed and cannot be synthesized (a
stand-in would not contain the routine it calls). Run without it, the example says so and
exits.

**Known `rdex` API gaps.** These are *capability* limitations of the calling machinery, not
holes in the Win64 ABI oracle's coverage — the oracle checks what `setup_fastcall` can express,
and these are things it cannot express at all, so no test can be added without an API change
first. The review ranked them as the likely next bugs.

- `[x]` **Hidden-pointer struct returns — closed in Stage 3A** (`ReturnKind`, and
  `execute_function_with_return`/`read_return_struct`). The description below is kept as the
  statement of what was wrong, because it is the clearest one written. Win64 returns anything wider than
  8 bytes (and anything not 1/2/4/8 bytes) through a caller-allocated buffer whose address is a
  *hidden first argument* in RCX, shifting every declared argument one position right and
  returning that same pointer in RAX. `setup_fastcall` receives a flat value list with no
  return-type information and has no concept of the hidden slot, so calling such a function
  today places every argument one register early and leaves the callee writing its result
  through whatever happened to be in RCX. For a crate whose worked example calls Unreal
  functions returning `FString`/`FVector`, this is not hypothetical.
- `[x]` **`f32` — closed in Stage 3A** (`ArgumentType::Float32`). Kept below for the same
  reason. `ArgumentType::Float(f64)` is the only float carrier, and a
  callee declaring `float` reads the *low 32 bits* of its XMM register. Passing
  `Float(x as f64)` therefore delivers the low half of a double's bit pattern — garbage, not
  `x`. There is no correct way to call a function taking a `float` today; it needs its own
  variant that converts and stores the single-precision encoding.

**Resolved since:** `apply_thread_context` still overwrites RSP with the dump thread's stack
pointer — that is the faithful thing to do — but a caller no longer has to save and restore it
by hand. `FunctionExecutor::reset_call_stack()` re-establishes the executor's own call-site
RSP, sharing its one definition with `setup_stack`, so "restore the dumped thread, then call a
function" is two public calls in that order.

---

## Stage 3 — Performance, and the debt Stage 2 named

*Goal: make the hot path fast without sacrificing the interpreter's clarity — but pay down the
things Stage 2 measured first, because Stage 3 rewrites the very code Stage 2 learned to check.*

### 3A — Carried over from Stage 2 — **COMPLETE**

Closed 2026-09-02: **111 test binaries, 1199 tests, 0 failures**, `cargo xtask gate` green
(up from 110 / 1180 at the start). Two `rdex` ABI bugs that made a whole class of dumped
function uncallable, one hot-path algorithm, one protection translation that made a dump region
unfetchable, one measured-and-kept duplicate check, and the last of the eleven ranked mutants —
which turned out to be a test that could not fail. Two items were closed by deciding, in
writing, rather than by implementing.

Next: **`docs/plans/dual-architecture.md`**, whose Stage 4 builds a hardware oracle for
`EngineMode::Mode32` before any 32-bit semantics are written.

Each of these was found by review, mutation testing or a property test during Stage 2, recorded
rather than rushed. They are small, and they are in the code the decode cache will disturb.

- `[x]` **No surviving mutants left on the Stage 2 surface** (was eleven). Mutation testing
  found 648 mutants, 136 survivors, 108 of them real coverage holes; 96 were killed in Stage 2.
  Since then `fastcall.rs`'s frame-size mutant fell to the struct-return work, and
  `CowMemory::write_code`'s multi-region walk — the largest group, a loop whose second iteration
  no test had ever taken — is covered by `remu64/tests/cow_write_code_test.rs`, with two further
  mutations shown **equivalent** and the proof written down rather than a fixture contorted
  until they die.
  The last two, in `rdex`'s `raw_context_arch_name`, turned out not to be a coverage gap at all
  but a **vacuous test**: it asserted `text.contains("x86")` on a message that ends "rdex
  emulates x86-64 only", so the substring was satisfied by the boilerplate whatever the function
  returned — emptying the `X86` arm to `""` left it green. It now asserts the whole message, for
  two architectures, and kills five hand-applied mutations including "replace the whole function
  with a constant". *(gate: `cargo test -p rdex --lib`, and the five mutations re-applied.)*
- `[x]` **`rdex` can return a struct by value.** Win64 returns an aggregate that is not
  exactly 1, 2, 4 or 8 bytes through a hidden pointer in RCX, which shifts every declared
  argument one position right; `setup_fastcall` had no such concept, so any dumped function
  returning an `FString`/`FVector`-shaped type was called with all its arguments in the wrong
  registers. A reviewer ranked this **the likely next bug**. `ReturnKind` is now an input to
  the call — `for_aggregate` classifies by size, and `ViaHiddenPointer` allocates the block,
  makes its address argument zero and lets the shift fall out of the slot list being one
  longer — with `FunctionExecutor::execute_function_with_return` and `read_return_struct` on
  top. `setup_fastcall`'s signature changed deliberately (as `FaultOutcome`'s did in Stage 2):
  a shim that guessed the return kind would reintroduce the bug silently. *(gate met: three
  new oracle cases — a 16-byte return shifting three arguments, a 24-byte return pushing the
  fifth onto the stack, and a 4-byte return that must shift nothing. Verified by reverting the
  shift: the two indirect cases fail and the in-register one does not.)*
- `[x]` **`rdex` can pass an `f32`.** `ArgumentType::Float(f64)` was the only float carrier,
  so a callee taking `float` — which reads the low 32 bits of the XMM register with `movss` —
  got the bottom of an `f64` mantissa. `ArgumentType::Float32(f32)` now carries its own
  4-byte pattern into the register and into the 8-byte stack slot (zero-extended, since the
  upper half is the caller's to define). *(gate met: three new cases in the Win64 differential
  oracle — four floats in registers, two more in stack slots, and `(float, double, float,
  double)` at adjacent positions. Verified by reverting the fix to the old widening: all three
  fail.)*
- `[x]` **`copy_page`'s fallback extent measurement walks regions, not bytes.** It was up to
  4096 `permissions()` calls, each a `BTreeMap` lookup, per partially-backed page — and
  partially-backed pages are the *normal* case at minidump region edges, so it sat on the hot
  path for the crate's main use. Presence is still decided by `is_mapped`, one probe per
  *region*: after a probe answers yes, `find_region` says how far that region runs and the
  next probe starts at its end. A base whose `find_region` declines to answer falls back to
  advancing one byte, so the answer is identical for every base — the skip is an optimisation
  over the probe, never a substitute for it. *(gate met:
  `a_cow_page_copy_walks_through_the_seam_between_two_adjacent_base_regions` — two adjacent
  readable regions inside one short page, which is the only shape where "how far the mapping
  runs" and "how far the first region runs" differ. Reading cannot detect a truncated copy (an
  uncovered address falls through to the base and reads correctly); a **write** can, because
  `find_region_mut` searches the overlay only. Verified by mutation: stopping the walk after
  one region fails it.)*
- `[x]` **`check_executable` runs twice per instruction — measured, and the call stays.** The
  guess in this entry was that the first call was "probably removable". It is not, and the
  measurement says something the guess did not anticipate: deleting it does **not** change how
  many faults an instruction offers. It changes the *description*. Without it the first thing to
  touch the page is the decoder's 16-byte lookahead read, so an unmapped fetch reports
  `size: 16` where it reported the one byte it wanted — three `mem_fault_test` cases fail on
  exactly that — and `on_fetch` starts firing for an address the engine has not yet agreed to
  execute. A `WRITE`-only page additionally goes from one protection fault to two, though an
  `EXEC`-without-`READ` page does not; both were measured, because "mapped without READ" covers
  both and they behave differently. *(gate met: `fetch_hook_test.rs` pins the offer counts for
  three shapes and, separately, the **ordering** — which is the load-bearing half, since the
  counts are identical either way and a count-only test cannot see the regression.)*
- `[x]` **`PAGE_EXECUTE` translates to `READ | EXEC`.** As `EXEC` alone it made such a dump
  region unfetchable — `check_executable` passes, because EXEC is exactly what it asks, then
  `fetch_with_hooks` needs READ and is denied, and `ExecutionHooks` implements no
  `on_prot_fault` so nothing in tree could repair it. x86-64 paging has no execute-only bit
  without EPT/MBEC, so such a page really is readable on the hardware the dump came from; the
  old translation described this emulator, not the process. *(gate met:
  `a_function_in_a_page_execute_region_runs` calls a function out of a synthetic dump's
  `PAGE_EXECUTE` region. Before the fix it failed with `Permission denied for 16-byte fetch at
  address: 0x10100` — the symptom was reproduced before the gate was written around it.)*
- `[~]` **`CowMemory` tombstones — decided against, not skipped.** A genuine unmap of a
  base-backed page is impossible, and Stage 2 made that case fail loudly and point at
  `reset_to_base()`. It stays that way. Nothing in the workspace calls `unmap` on a
  `CowMemory`, and no fault-routing path assumes it succeeds — the repair paths recommend
  `protect`. A tombstone is a *new state in the memory model*, and every fault-routing path the
  Stage 2 proptest covers would have to learn it: is a tombstoned page unmapped or denied, does
  it restate a fault at the access or at the page, does `protect` over it resurrect the base.
  That is a real feature's worth of consequence, added for no caller. **The trigger that would
  revive it:** a caller that genuinely needs a hole over the base — at which point it is
  designed with its fault semantics first, not bolted onto `unmap`.
- `[~]` **The exit-criterion example's dump — the honest refusal stands.**
  `string_encryption_fun` runs on the stage's own machinery but requires
  `StringEncryptionFun_x64.dmp`, a real sample from a public exercise that may not be vendored,
  and it says so rather than pretending. The *capability* is not what is missing: four tests now
  call a function out of a synthetic dump through `FunctionExecutor`, including one out of a
  `PAGE_EXECUTE` region. Synthesizing a dump that reproduced *that sample's* function would be a
  fixture wearing a sample's name — it would prove what the four tests already prove, while
  implying it had reproduced someone else's exercise. Anyone wanting a runnable fixture has the
  supported path: the minidump builder in `rdex/tests/minidump_context_test.rs`.

### 3C — The SSE/SSE2 holes, measured (2026-09-02) — **the production blocker**

**This is the most consequential thing found since Stage 2 closed, and it contradicts a claim
this file makes.** Stage 1 records SSE4.1 and SSE4.2 as *complete* and CPUID advertises SSE and
SSE2. A systematic probe — 86 instructions assembled, executed in the engine, and checked for
`UnsupportedInstruction` — found **69 of them missing**. Not inferred from a grep: each was run.

The pattern is that packed-**double** forms and a large slice of packed-single were never
written while their `ps` siblings were. `addps` and `xorps` dispatch; `addpd` and `xorpd` do
not. These are not exotic instructions. Any double-precision arithmetic uses
`ADDPD`/`MULPD`/`SUBPD`/`DIVPD`; every comparison of doubles uses `COMISD`/`UCOMISD`; every
clamp uses `MAXPD`/`MINSD`; `MOVMSKPS` appears in essentially every vectorised loop; and
`MOVHLPS`/`MOVLPS` are how compilers spill and reload halves of a vector. A dumped function
doing floating-point work hits one within a few hundred instructions — so this lands directly
on Stage 2's "can run real code" claim, and on the VM-handler workload in
`docs/plans/dual-architecture.md` Stage 7, where obfuscators hide behind SSE.

The CPUID honesty test does not catch this and says so in its own module doc: it asks whether a
family's *defining* members dispatch, not whether the family is closed. Both are needed.

Waves, each gated by the differential oracle — which is what makes "implemented" mean something
here — and each re-probed afterwards so the count is measured, not asserted:

- `[x]` **3C.1 arithmetic — done. 0 of 20 still missing** (re-probed by execution). `ADDPD`
  `SUBPD` `MULPD` `DIVPD` `SQRTPD` `SQRTSD` `SQRTPS` `SQRTSS` `MAXPD` `MINPD` `MAXSD` `MINSD`
  `MAXPS` `MINPS` `MAXSS` `MINSS` `RCPPS` `RCPSS` `RSQRTPS` `RSQRTSS`.
  MIN/MAX are `if src1 > src2 { src1 } else { src2 }` and nothing more: IEEE `>` is false on a
  NaN and false for `±0` in either order, so the SDM's "the second source operand is returned"
  falls out of writing the comparison instead of calling `f64::max`, which gets **both** wrong.
  The eight pre-existing `VMAXPS`/`VMINPD`-family sites were routed through the same helper —
  they were correct on NaN but leaned on `f64::max`'s explicitly non-deterministic choice
  between `+0.0` and `-0.0`.
  **The oracle found two real bugs**: `RCPPS` returned a mathematically correct subnormal where
  the hardware flushes a subnormal *result* to a signed zero; and `SQRTPD` under
  round-toward-`+∞` was one ulp low at iteration 3869, because the exactness probe's `fma`
  residual underflowed for a *normal* `2^-1020` input that the first guard, which tested the
  input for subnormality, did not catch.
  The four approximations are oracle cases under `Case::approximate`, which relaxes **only**
  XMM0, **only** for finite non-zero lanes, within the SDM's `1.5 * 2^-12`; NaN, infinity and
  zero results and a scalar form's untouched high lanes stay bit-exact. Calibrated from both
  sides: an error just outside the bound fails, one well inside does not, so it is a tolerance
  and not a rubber stamp — and the cases are not pinned to this CPU's lookup table.
  `Case::rounding(rc)` was added so the square roots are gated under all four MXCSR modes.
- `[x]` **3C.2 logic, compares, masks — done. 0 of 10 still missing**, and 0 of their
  memory-operand and r64 forms, which take a different path. `ANDPD` `ANDNPD` `ORPD` `XORPD`
  `ANDNPS` `CMPPD` `COMISD` `UCOMISD` `MOVMSKPS` `MOVMSKPD`.
  Mostly a deletion: `ANDPS`/`ORPS`/`XORPS` were three copies of the same twenty lines (four,
  counting one nested in a `match`) and now share one helper with their `pd` siblings, because
  the family has no lane, rounding or NaN rule to differ over. `CMPPD` reuses the existing
  generic predicate table rather than growing a second one, and `COMISD`/`UCOMISD` reuse
  `set_comparison_flags`, rewritten around `partial_cmp` — "unordered" is exactly `None`.
  `ANDNPD` is `~DEST & SRC`; the order was **confirmed against silicon by reversing it**, which
  diverges on the first draw, rather than by re-reading the SDM that produced it.
  **A coverage hole closed that was bigger than this wave:** a compare roster could run one
  predicate and nothing would notice, because no number of iterations reveals that seven cases
  were never assembled. `predicate_cases` now attaches the declaration, and `finish` fails any
  family that reached only part of the set — enforced across all eight compare families
  (`cmpps` `cmppd` `cmpss` `cmpsd` `vcmpps` `vcmppd` and both ymm forms).
- `[x]` **3C.3 moves and conversions — done. 0 of 45 probed forms still missing**, counting
  both directions of every `MOVH*`/`MOVL*`, both register mirrors, base-only and
  `base+index*scale+disp` addressing, both `MASKMOVDQU` address sizes, and a 32-bit-mode pass.
  `MOVHPS` `MOVLPS` `MOVHPD` `MOVLPD` `MOVHLPS` `MOVNTPS` `MOVNTPD` `MOVNTDQ` `MOVNTDQA`
  `MOVNTI` `MASKMOVDQU` `LDDQU` `CVTPD2DQ` `CVTTPD2DQ` `CVTDQ2PD`.
  Three of those were not on this list: **`MOVLHPS` existed while its mirror `MOVHLPS` did
  not**, and `MOVNTPD`/`MOVNTI` were missing too — found by probing rather than by reading the
  list, which is why the list is not the authority.
  Another wave that is mostly deletion: `MOVAPS`/`MOVUPS`/`MOVDQA`/`MOVDQU` were four
  byte-for-byte copies of one 3-arm match and now share a helper with the five `MOVNT`/`LDDQU`
  forms — nine mnemonics, one function. `LDDQU` is architecturally `MOVDQU` and a non-temporal
  store is an ordinary store; both are argued in the source instead of duplicated. All four
  half-moves are one call each to a shared `move_xmm_half(half)`, so which half moves is
  written once.
  Each half was **verified by reversing it**: `MOVHPS` as low fails at iteration 0 in both
  directions, `MOVHLPS` with its halves swapped fails at iteration 0. The untouched half is not
  zero by construction, so "left alone" is distinguishable from "overwritten with zero".
  `MASKMOVDQU`'s masked-off bytes are a positive assertion — the scratch page is refilled with
  noise each iteration, and cases pin both extremes with `pxor`/`pcmpeqb`-built masks. Ignoring
  the mask, never writing, testing the wrong bit and swapping the data and mask registers all
  fail at iteration 0. One limit is stated in the source rather than implied: an implementation
  that read-modify-wrote a masked-off byte back with its own value would be invisible to a
  memory comparison.
- `[x]` **3C.4 SSE3 — done. 0 of 26 probed forms missing**, and `CPUID.1:ECX.SSE3` is now set,
  in that order. `MOVDDUP` `MOVSHDUP` `MOVSLDUP` `HADDPD` `HADDPS` `HSUBPD` `HSUBPS`
  `ADDSUBPD` `ADDSUBPS`.
  **The oracle contradicted the SDM's own pseudocode, which is the finding of this wave.**
  `HADDPS`'s listed order is `DEST[31:0] := SRC1[63:32] + SRC1[31:0]` — odd lane first — and
  that ordering is observable when both lanes are NaNs, because the result takes the first
  operand's. Silicon returns the **even** lane's NaN, quieted, and does so whichever kind sits
  where, so it is positional rather than "SNaN wins". Implementing the pseudocode literally
  diverged at iteration 1; `HSUB` had already passed with even-first, so the family is now
  uniform and the reasoning on `map_horizontal` records it as measured.
  Pairing, direction and parity were each established by breaking them: the destination's pairs
  into the high half fails all eight cases (six at iteration 0), `HSUB` reversed fails at
  iterations 2 and 7, and `ADDSUB` with its parity inverted fails all four at iteration 0.
  **A coverage check the standing packed ones could not give.** `HADDPS` on `[a,a,a,a]` gives
  `[2a,2a,...]` whichever neighbour it paired — that varies and has unequal lanes, so both
  existing checks pass. Worse, `MOVSHDUP` and `MOVSLDUP` are *literally the same instruction*
  on a source whose lanes come in equal pairs. `Case::pairs_lanes()` now requires some draw to
  have had pairwise-distinct lanes in both operands, and it fires by name at
  `REMU64_DIFF_ITERS=1` on three seeds.
  The CPUID transition was made explicit rather than silent, as designed: setting the bit
  without a row in the honesty test fails with *"advertises bits with no row"* — verified by
  removing the row again afterwards.
- `[x]` **3C.5 + 3C.6 AVX scalar, lane ops and AVX2 — done. 0 of 74 probed forms missing.**
  The probe found far more than the list: **100 of 108 VEX encodings had no dispatch arm**,
  only eight did. 44 mnemonics now dispatch that did not, including eleven that were on no
  list — the remaining `VPMOVSX*`/`VPMOVZX*` widths, `VPHADDSW`, `VPHSUB*`, `VPMADDUBSW` —
  because they fall out of the same helper.
  **Two real bugs, one of them a shipped panic.** `MPSADBW` had its two `imm8` fields
  addressing the wrong operands, and the standing roster ran `imm8 = 0` and `imm8 = 5` —
  *precisely the two values on which the swap is invisible*, since 0 makes both offsets zero
  and 5 makes both four. Under the swap, `imm8` of 2, 3 or 6 indexes past the end of a
  sixteen-byte value: a `u128` shift of 176, which is a **debug-build panic that shipped**. The
  roster now runs those values. And `MOVSD xmm1, xmm2` *zeroed* the destination's high half
  where the register form must **merge** — only the load form zeroes; neither `MOVSS` nor
  `MOVSD` had an oracle case in any form, and adding one failed at iteration 0.
  Verified by injection: skipping the VEX upper-128 zeroing fails four test functions at
  iteration 0 **with a draw whose upper half is non-zero**, so the cases distinguish zeroing
  from leaving alone; taking a scalar's merged bits from the destination instead of source 1
  fails at iteration 0; flipping `VPMOVSXWD` to zero-extend fails at iteration 0 on a source
  whose word lane is `0x8001`; and `VPHADDW` pairing across the 256-bit lane boundary fails at
  iteration 0.
  **Net −645 lines while adding 44 instructions.** `avx_arithmetic.rs` went from 1420 lines of
  hand-unrolled per-half loops to 300 by routing through the existing VEX helpers and wave
  3C.1's `map_packed`/`map_lanes`, so the NaN, signed-zero and rounding rules now exist once.
  The twelve `PMOVSX*`/`PMOVZX*` handlers collapsed into one helper shared with their twelve
  VEX forms.
- `[ ]` **The 56 VEX gaps this wave measured and did not close**, now recorded in `avx.rs`'s
  own "not covered" section rather than in prose here: the whole VEX conversion family,
  `VMOVMSKPS`/`VMOVMSKPD`, `VCMPSS`/`VCMPSD`, `VMOVHLPS`/`VMOVLHPS` and the VEX half-moves,
  `VBLENDPS`/`VBLENDVPS`, `VROUNDPS`, `VPTEST`, `VDPPS`, `VLDDQU`, the `VMOVNT*` stores,
  `VEXTRACTPS`/`VINSERTPS`, `VBROADCASTF128`, `VZEROALL`, and the SSE3 float VEX forms.
- `[ ]` **3C.7 the stragglers:** the `FCMOVcc` family (promised by `CPUID.1:EDX.CMOV` with
  `FPU`, both set — the bit stays because `CMOVcc` works and is baseline, so this is recorded
  rather than hidden); `FXRSTOR64`, which shares nothing with `FXRSTOR`'s arm and is what
  64-bit code emits; and `PREFETCH`, whose correct emulation is a no-op — a *hint* that halts
  the run is worse than the CPUID ambiguity behind it (Intel reads the bit as `PREFETCHW`
  alone, AMD as both, and our vendor string is neither).
- `[ ]` **3C.8 max-leaf overclaim.** Leaf 0 reports a maximum standard leaf of `0x16` while
  leaves 3-6 and 8-0x16 answer zeros; `0x80000000` reports `0x80000008` while `0x80000005`-`8`
  do the same. Not feature bits, so outside the no-false-advertising rule as written, but the
  same species — and leaf `0x0D` becomes load-bearing the moment `XSAVE` is re-advertised.

### 3B — The performance work itself

- `[ ]` **Decode cache keyed by RIP** — cache the decoded `iced_x86::Instruction` (+ length,
  + pre-resolved local operands) so a hot loop pays iced decode once per address, not per
  iteration; invalidate on code writes / `reset_to_base`. Removes the per-step `vec![]`
  alloc and redundant lookups. *(gate: a criterion bench showing throughput up on a
  loop-heavy block; full suite still green incl. a self-modifying-code invalidation test.)*
- `[ ]` `convert_register` → lookup table indexed by `iced_reg as usize`. *(gate: bench +
  green suite.)*
- `[ ]` **(long-term)** basic-block translation / threaded code — removes per-instruction
  dispatch misprediction. Large refactor; revisit after the decode cache lands.

**Stage 3 exit criterion:** ≥2–3× interpreter throughput on a loop-heavy benchmark, no
correctness regression — measured with `cargo xtask gate` green and the mutation-survivor count
no higher than it starts.

**A standing rule Stage 2 earned:** the differential oracle covers instruction semantics and
the Win64 ABI oracle covers argument marshalling; everything else is hand-written tests, and
this repo has produced four vacuous assertions of one shape — a fixture constant equal to a
`Default`, so a fresh object satisfies the assertion whether or not the code under test does
anything. Any fixture value that could coincide with a default needs an `assert_ne!` against
that default, placed where every test using the fixture must go through it.

---

## Stage 4 — TUI as a real debugger

- `[ ]` Interactive **breakpoints** (address / conditional / data-watchpoints) wired into
  the hook path; finish the stubbed skip toggle. *(gate: TUI integration test / manual
  script hitting a breakpoint.)*
- `[ ]` **Editable state** (registers + memory patch), a **general hex/memory panel with
  search** (bytes/address/symbol, go-to-function, follow call targets), **XMM/YMM/FPU
  views**. *(gate: unit tests on the edit/search backends.)*
- `[ ]` Fix the `Duration::ZERO` busy-poll loop (spins the CPU); enable mouse events.
  *(gate: idle CPU near zero; manual check.)*

**Stage 4 exit criterion:** the TUI supports breakpoint-driven inspection and state
editing, not just linear trace scrubbing.

---

## Stage 5 — Polish

- `[ ]` Crate-level `//!` overviews on all four crates + `#![warn(missing_docs)]` on
  `remu64`. *(gate: `cargo doc` clean, no missing-docs warnings on the public API.)*
- `[ ]` `rustfmt.toml` / `clippy.toml` to lock style once CI enforces it.
- `[ ]` `criterion` benches under `remu64/benches/`; reconsider `[profile.release] debug`
  for the bench profile. *(gate: `cargo bench` runs.)*

---

## CI gate matrix (target end state)

| Check | Stage introduced | Command |
|-------|------------------|---------|
| Format | 0 | `cargo fmt --all --check` |
| Lint | 0 | `cargo clippy --workspace --all-targets -- -D warnings` |
| Unit/integration | 0 | `cargo test --workspace` |
| Hardware oracle | 0 | `REMU64_REQUIRE_AVX=1 cargo test -p remu64` (windows-x86_64 runner) |
| AVX-512 oracle | 1E | `REMU64_REQUIRE_AVX512F=1 …` (capable runner, optional) |
| Deep fuzz | 1F | nightly `REMU64_DIFF_ITERS=200000` + `cargo fuzz run` |
| Benchmarks | 3 | `cargo bench` (informational) |

---

*This roadmap is a living document — tick tasks as their Test Gate goes green, and let the
oracle, not intuition, decide when an instruction is correct.*
