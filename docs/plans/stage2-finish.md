# Stage 2 — finishing the leftovers

> **STATUS: COMPLETE — history, not backlog (banner added 2026-09-05).** Every task here landed
> in Stage 2; `docs/ROADMAP.md` § "Stage 2 — Real-code execution capability" is the record of
> what each one closed and how it was gated. This file has no checkboxes, so nothing in it is
> outstanding *by omission* — it is the argument for how the work was planned. **The live queue
> is `docs/plans/production.md`.** Task 11's three-way hook outcome (`FaultOutcome::{Handled,
> Declined, Stop}`) is in `remu64/src/hooks.rs` and Task 13's generalisation is recorded in the
> ROADMAP's Stage 2 exit-criterion note, including the caveat about the third-party dump.

Everything recorded as honestly-unclosed when Stage 2 merged (`d32fdb4`). The Global
Constraints from `docs/plans/stage2-real-code.md` apply unchanged to every task here:
edition 2024 / toolchain 1.98.0, no undeclared dependencies; `cargo fmt --all` and
`cargo clippy --workspace --all-targets -- -D warnings` clean plus the crate's tests; follow
the SDM with deliberate divergence stated in a `///` comment; the whole workspace must keep
compiling; no panicking accessor on a path taking a register or address from decoded/guest
input; implementers do not run git index or history commands; no subagents; no CPUID bit; and
backwards compatibility of defaults.

Baseline to hold: 106 test binaries, 1080 tests, 0 failures under
`REMU64_REQUIRE_AVX=1 cargo test --workspace`.

---

## Task 10 — the rdex affordances the join needs

**Files:** `rdex/src/executor.rs`, `rdex/src/process_trait.rs`, `rdex/src/minidump_loader.rs`,
`rdex/src/thread_context.rs`, `rdex/src/lib.rs`, and the rdex tests that exercise them.

Four gaps, all of the same shape: the API forces a caller to rediscover something the crate
already knows.

1. **`FunctionExecutor::reset_call_stack()`.** `apply_thread_context` overwrites RSP with the
   dumped thread's stack pointer, and `setup_stack` — which computes the call-site RSP as
   `(stack_base - 0x1000) & !0xf` — is private. So "restore the dumped thread, then call a
   function" currently requires saving and restoring RSP by hand, which is exactly what the
   join test in `rdex/tests/minidump_context_test.rs` does. Add the public method, make the
   private one delegate to it so the value is computed in one place, and rewrite the join test
   to use it.
2. **`ProcessTrait::captured_ranges(&self) -> Vec<(u64, u64)>`**, defaulting to `Vec::new()`,
   implemented for `MinidumpLoader` by forwarding `MinidumpMemory::memory_ranges()`. Today
   `FunctionExecutor::enable_zero_fill` takes the ranges as a required argument precisely
   because nothing could fetch them: `CowMemory<Rc<dyn MemoryTrait>>` has erased the concrete
   type. Keep the explicit-argument form working — a caller with a non-minidump backing needs
   it — and add a convenience that fetches from the process. The same erasure blocks
   `protections_are_synthetic()` and `guessed_protection_regions()` from any `ProcessTrait`
   caller; expose those the same way, or say in the report why not.
3. **`MinidumpLoader::load` leaks the whole mmap.** `Box::leak` at `minidump_loader.rs:17`, on
   every call, not only in tests. On Windows the live mapping is why the test fixture's
   `DumpFile::drop` silently fails to delete, so a full run orphans ~19 `.dmp` files in
   `%TEMP%`. Give `load` an owning return type. This is a public API change — do it properly
   rather than papering over the symptom in the test.
4. **`read_fxsave` is not a faithful decode** (`thread_context.rs`): it builds a 13-field
   `XMM_SAVE_AREA32` of which exactly two fields are ever read, and hardcodes `reserved4`.
   Return `([u128; 16], u32)` — shorter, and it stops claiming a fidelity it does not have.

**Gate.** Every existing rdex test stays green; the join test uses `reset_call_stack()`; a test
that `captured_ranges()` on a `MinidumpLoader` returns what `memory_ranges()` does and that the
trait default is empty; and a test that a dump's backing file can be deleted once the loader is
dropped — the leak fix's observable consequence.

---

## Task 11 — a declining hook that can halt cleanly

**Files:** `remu64/src/hooks.rs`, `remu64/src/engine.rs`,
`remu64/src/engine/instructions/control_flow.rs`, `remu64/tests/mem_fault_test.rs`,
`remu64/tests/hook_control_test.rs`, `remu64/tests/port_io_test.rs`, plus every implementor in
the workspace (`rdex/src/execution_controller.rs`, `rdex/src/zero_fill.rs`,
`remu64-tui/src/tracer.rs`).

**Problem.** Stage 2 documented, rather than fixed, that `emu_stop()` from a hook that
*declines* is silently overridden by the fault's own error. The five affected hooks are
`on_mem_fault`, `on_prot_fault`, `on_invalid`, `on_port_in` and `on_port_out`. The live case is
rdex's `ZeroPageFiller` refusing a page that overlaps a captured region: the honest outcome
there is "I cannot fix this — stop cleanly so the caller can read `declined_pages()`", and it
is unreachable. The reason it was not fixed then still stands: under the current signature,
making decline-plus-stop return `Ok(())` would swallow a real error silently.

**Requirements.**

1. Replace the boolean with a three-way outcome, so the hook states which it means:
   ```rust
   pub enum FaultOutcome { Handled, Declined, Stop }
   ```
   `Handled` retries once (today's `true`); `Declined` propagates the original error (today's
   `false`); `Stop` ends the run cleanly with `Ok(())`. `Stop` is the consumer explicitly
   choosing to lose the error, which is only honest because it had to say so. `on_port_in`
   returns a value alongside its outcome — pick a shape that keeps all three distinguishable
   and justify it.
2. **Global Constraint 10 is the hard part.** A `HookManager` implementor that overrides
   nothing must behave exactly as today. Consider whether a `From<bool>` impl or defaulted
   methods keep source compatibility for existing overriders; if a source break is
   unavoidable, say so plainly in the report rather than hiding it.
3. Update the trait docs written in Stage 2's final fix wave — they currently document the
   limitation you are removing. Leave no doc describing the old contract.
4. Rewrite `a_stop_from_a_declining_fault_hook_is_overridden_by_the_faults_own_error` to assert
   the new behaviour, and keep a test proving `Declined` still propagates the original error
   unchanged.
5. While you are in `port_io_test.rs`: the three DX-form tests set RDX to exactly `0x5658` with
   a zero upper 48 bits, so they would also pass against an implementation reading EDX or RDX
   in full. Poison the upper bits.

**Gate.** All three outcomes exercised for each of the five hooks that have them; a
`ZeroPageFiller` declining a captured page can end a run with `Ok(())` and a populated
`declined_pages()`; the existing suite stays green.

---

## Task 13 — make the example the criterion names actually generalize

**Files:** `rdex/examples/string_encryption_fun.rs`, `rdex/tests/win64_abi_test.rs`,
`rdex/tests/minidump_context_test.rs`. **Depends on Task 10.**

1. **The example.** It loads `StringEncryptionFun_x64.dmp`, which is not in the repository, and
   it predates the whole stage: it passes only `ArgumentType::Pointer` and hand-maps its output
   buffer with `engine.memory.map` instead of the emulated `HeapAlloc`. Re-point it at what
   Stage 2 built — `install_windows_environment()`, `HeapAlloc`, and `enable_zero_fill` where a
   triage dump would need it — and make a missing dump fail with a message naming the file and
   what it is for, not an anyhow chain. Do **not** invent or commit a dump; state in the report
   what a user has to supply.
2. **`FName` / `FString` through the new `setup_fastcall` have no test.**
   `rdex/src/main.rs:89,108` are the only real users. The existing collision test uses
   `push_bytes_to_stack` plus `ArgumentType::Pointer` as a proxy, which is a different code
   path from `setup_fastcall`'s own by-reference marshalling.
3. **A vacuous assertion.** In `minidump_context_test.rs`'s
   `the_dumps_thread_context_reaches_the_engine_the_call_then_runs_on`, the fixture's `MXCSR`
   constant is `0x1f80` — exactly `CpuState::default()`'s value — so the assertion passes
   whether or not `apply_thread_context` propagates MXCSR at all. Pick a non-default fixture
   value (set FTZ, or a non-default rounding mode) so the assertion is load-bearing.

**Gate.** The example compiles and, run without the dump, prints a message naming what is
missing; an `FName` and an `FString` round-trip through `setup_fastcall` and are read back
correctly; and the MXCSR assertion fails if `apply_thread_context` stops writing MXCSR — state
how you verified that.
