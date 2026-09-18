# Hardening wave 5 — the holes that are left after H8: exceptions reach the guest, the evidence reaches the rest of the engine, the numbers stop drifting

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close the three leakiest gaps the 2026-09-18 assessment named, in order of how much analysed code they stop: (1) **a fault the engine raises is delivered to the guest's own handlers** — vectored handlers, `__try/__except` scope tables through `UNWIND_INFO`, `RaiseException`, an unwinder (`RtlVirtualUnwind`) compared frame by frame with the host's — so anti-debug and obfuscated code that catches its own `#UD`/`#GP`/AV runs instead of stopping at an honest error; (2) **the mutation record covers the cheap half of the engine it does not cover today** — the eleven files priced under 5 h each, swept and their survivors argued, so "every survivor named" becomes true for 19 of 39 files rather than 8; (3) **the numbers in the READMEs are an authority file checked by a test**, not prose that ages, plus the two consolidations wave 4 left (`ProcessTrait` additive methods; the WOW64 oracle's private dump writer).

**Architecture:** Same discipline: host oracle first and red, rule 3 on every test, census/record moved in the same commit. The exception work is layered so each layer has its own oracle: the unwinder is compared with `RtlVirtualUnwind` on a **synthetic stack** the host and the emulator both read (deterministic for any function in any DLL); the dispatcher is compared with the host's **own** SEH machinery running the **same hand-assembled bytes** registered through `RtlAddFunctionTable` — the host does the real dispatch over our scope table, and the emulator has to reach the same handler with the same record. No C compiler is required. Mutation sweeps are a night job: `cargo-mutants` holds the build lock for hours, so they run when no wave is active, one file per commit.

**Tech Stack:** Rust 2024; `iced-x86` `code_asm` for hand-built fixtures; kernel32/ntdll FFI in `rdex/tests/**` only (`RtlVirtualUnwind`, `RtlAddFunctionTable`, `AddVectoredExceptionHandler`, `RaiseException`); `cargo-mutants` via `cargo xtask mutants`; `rdex/src` stays `#![deny(unsafe_code)]`.

**Spec:** `DOREALIZATSIYA.md` (contract, stop-list), `docs/VECTRE-HANDOFF.md` (what the consumer was told: "not there yet: an unwinder and a guest-visible dispatcher"), `remu64/tests/mutants.recorded` (the sweep's own rules and prices), the six rules in `docs/plans/production.md`.

## Global Constraints

- Toolchain `stable` (`rust-toolchain.toml`); MSRV `1.98`. Do not touch either.
- `cargo fmt --all` and `cargo clippy --workspace --all-targets -- -D warnings` clean before you report.
- **No `\` line continuation inside a user-visible string literal.**
- `unsafe` forbidden in `remu64`, `remu64-protocol`, `remu64-tui`; `rdex/src` has one allowed block; add none under `src/`. `tests/` may carry FFI.
- **VectRE-consumed API** (grep 2026-09-18): `PeImage::{load, load_at}`, `PeInspect`, `read_pe_imports`, `ImportName`, `MinidumpLoader::{load, get_architecture, list_modules, get_dump}`, `MinidumpMemory::new` + `.regions()`, `process_trait::*` (`VmMemory = Arc<dyn MemoryTrait + Send + Sync>`), `remu64::{Engine, Register, Permission, EngineMode, Flags}`, `remu64::memory::*`. Never rename/re-type; a removal of anything else carries "breaking: … VectRE does not use it (grep on <date>)".
- A change under `remu64/src` owes `perf.recorded` a digest — controller only.
- Every new oracle case moves a census floor/cap (or the mutation record) in the same commit with a dated paragraph; `is N, measured M` is slack. Every new `RDEX_REQUIRE_*` enters `ORACLE_STRICT_ENV`; the api-census pin moves with it.
- Rule 3 for every test: inject, quote red, restore, `git diff --stat` clean.
- One cargo at a time in your worktree; never pipe a long cargo run through `head`; per-task scratch subdirectory.
- Worktree first line: `git rev-parse HEAD` prints the BASE or a descendant, else `git merge --ff-only <BASE>`.
- **A guest handler runs under the same rules as guest code**: a filter or handler that faults is a nested exception the dispatcher reports loudly (with depth); it never silently swallows. A fault with no handler is the same `Err` it is today, now carrying the frames the unwinder walked.
- Report file: the dispatch's path (or the worktree copy if refused, said so), with files, commands + `test result:` lines, every rule-3 red, census/record lines, open questions.

---

### Task 1: `RtlVirtualUnwind` — the x64 unwinder, compared frame by frame with the host's on a synthetic stack

**Files:**
- Create: `rdex/src/unwind.rs`, `rdex/tests/unwind_test.rs`, `rdex/tests/virtual_unwind_host_oracle.rs`
- Modify: `rdex/src/lib.rs` (`pub mod unwind;` + re-exports), `rdex/src/pe_exception.rs` (a `read_unwind_info(memory, base, unwind_info_rva) -> Result<UnwindInfo>` beside the table reader — the same bounds discipline: every count read from guest memory is checked before it sizes anything), `xtask/src/main.rs` (`RDEX_REQUIRE_VIRTUAL_UNWIND_ORACLE`), `rdex/tests/api_census.rs`
- Read first: MS docs "x64 exception handling" (`UNWIND_INFO`: Version/Flags, SizeOfProlog, CountOfCodes, FrameRegister/FrameOffset, `UNWIND_CODE` ops `UWOP_PUSH_NONVOL`, `ALLOC_LARGE` (1 or 2 slots), `ALLOC_SMALL`, `SET_FPREG`, `SAVE_NONVOL`, `SAVE_NONVOL_FAR`, `EPILOG` (version 2), `SAVE_XMM128`, `SAVE_XMM128_FAR`, `PUSH_MACHFRAME`; `UNW_FLAG_CHAININFO` → a chained `RUNTIME_FUNCTION`; `UNW_FLAG_EHANDLER`/`UHANDLER` → handler RVA + language-specific data after the codes), `winnt.h` for the layouts, `rdex/src/pe_exception.rs` (wave 3/4 readers), `rdex/src/thread_context.rs` (the `ThreadContext` type — the unwinder takes and returns one)

**Interfaces:**
```rust
pub struct UnwindInfo { pub version: u8, pub flags: u8, pub size_of_prolog: u8, pub frame_register: Option<(u8 /*reg*/, u8 /*offset*16*/)>, pub codes: Vec<UnwindCode>, pub handler_rva: Option<u32>, pub chained: Option<PeRuntimeFunction>, pub language_data_rva: Option<u32> }
pub enum UnwindCode { PushNonvol { offset: u8, reg: u8 }, AllocLarge { offset: u8, size: u32 }, AllocSmall { offset: u8, size: u32 }, SetFpreg { offset: u8 }, SaveNonvol { offset: u8, reg: u8, disp: u32 }, SaveXmm128 { offset: u8, reg: u8, disp: u32 }, PushMachframe { offset: u8, error_code: bool }, Epilog { .. } }
pub struct Unwound { pub context: ThreadContext, pub establisher_frame: u64, pub handler: Option<u64> /*VA*/, pub language_data: Option<u64> /*VA*/ }
/// The x64 unwinder over a memory view: given a context whose RIP is `control_pc` inside `function`, return the caller's context. `handler_type` selects UNW_FLAG_EHANDLER / UHANDLER as RtlVirtualUnwind does. Reads through `memory` (the guest's), never the host's.
pub fn virtual_unwind(memory: &dyn MemoryTrait, image_base: u64, control_pc: u64, function: &PeRuntimeFunction, context: &ThreadContext, handler_type: HandlerType) -> Result<Unwound>;
```
A leaf function (no entry) is the caller's rule, not this function's: the dispatcher (Task 3) pops the return address itself.

**Why:** everything above it (scope tables, `RtlUnwindEx`, "who is my caller" tricks, VectRE's own call-stack view of a dump) needs a correct unwinder, and correctness here is only measurable against the host's — which is why the oracle is a synthetic stack the host's `RtlVirtualUnwind` and ours both read.

- [ ] **Step 1: The oracle, red first.** For each of the four System32 DLLs the PE oracles list, host-loaded: for every 32nd `RUNTIME_FUNCTION` (and every one whose `UNWIND_INFO` has flags or a chain — enumerate and count them; report the count per op kind so the coverage of the op table is measured, not assumed), build a `CONTEXT` on the host with `Rip = base + begin + SizeOfProlog` (the point where the prologue is complete — and also `begin + 1` for the "inside the prologue" path, which `RtlVirtualUnwind` handles by replaying only the codes with `offset <= (pc - begin)`), `Rsp` = a 64 KiB host buffer filled with a counting pattern (so every slot reads back as its own address), nonvolatile GPRs and XMM6–15 set to recognisable values; call the host's `RtlVirtualUnwind(UNW_FLAG_NHANDLER, base, Rip, entry, &ctx, &handler_data, &establisher, null)`; then load the same DLL as `PeProcess` (base may differ → work in RVAs), map the same pattern buffer at the same guest address, build the same `ThreadContext`, call `virtual_unwind`; compare `Rip`, `Rsp`, `Rbp`, `Rbx`, `Rsi`, `Rdi`, `R12–R15`, `Xmm6–15`, `establisher_frame`, and the handler presence/RVA. Red on the old tree: the function does not exist (quote the compile error).
- [ ] **Step 2: The reader + the unwinder.** `read_unwind_info` with bounds (version ∉ {1,2} → error; `CountOfCodes` bounds the slice; chained entries limited to a depth of 32 with an error naming the loop). `virtual_unwind`: replay in reverse order the codes whose `offset <= pc - begin`; `SET_FPREG` makes the frame register the stack base; `PUSH_MACHFRAME` pops the machine frame (5 or 6 slots); chained info continues into the parent's codes; the return address is popped last and becomes `Rip`. Rule 3 (each quoted red on the oracle): (a) `ALLOC_LARGE` two-slot size read from the wrong slot; (b) `SAVE_NONVOL` disp not scaled by 8; (c) chained info ignored; (d) prologue-partial replay ignored (all codes replayed at `begin + 1`).
- [ ] **Step 3: Fixture tests** (`unwind_test.rs`) with hand-built `UNWIND_INFO` blobs for each op kind incl. `PUSH_MACHFRAME` with and without error code and a version-2 `EPILOG`; each with a rule-3 red.
- [ ] **Step 4: Strict var, api census, commit.** `rdex: RtlVirtualUnwind — the x64 unwinder, compared frame by frame with the host's on a synthetic stack (N functions, M op kinds)`.

---

### Task 2: `RtlVirtualUnwind`, `RtlUnwindEx`, `RtlCaptureContext`, `RtlRestoreContext` for the guest — the unwinder as shims

**Files:**
- Modify: `rdex/src/winapi/unwind.rs` (wave 4's file gains the four shims), `rdex/src/winapi/mod.rs`, `rdex/tests/unwind_host_oracle.rs` (extend), `rdex/tests/api_census.rs`
- Read first: Task 1's `virtual_unwind`; `RtlUnwindEx(TargetFrame, TargetIp, ExceptionRecord, ReturnValue, ContextRecord, HistoryTable)` semantics (walk frames from the current one, calling each frame's handler with `EXCEPTION_UNWINDING` until `TargetFrame`, then restore `ContextRecord` with `Rip = TargetIp`, `Rax = ReturnValue`); `RtlCaptureContext` (write the CALLER's context — the shim's own return address and the caller's RSP after the call, not the shim's); `RtlRestoreContext(ctx, rec)` (load the context into the engine and continue there — the run does not return to the shim's caller)

**Interfaces:** the four shims, `ShimAbi::X64Only` like `RtlLookupFunctionEntry`. `RtlUnwindEx`'s handler calls go through the same guest-call machinery Task 3 builds — so **Task 2 implements `RtlUnwindEx` for the no-handler frames (walk + restore) and leaves handler invocation to Task 3**, documented and pinned (a frame with a handler makes `RtlUnwindEx` fail loudly until Task 3 merges: "frame at … has an unwind handler; not yet dispatched" — and Task 3's rule 3 is to remove that refusal's replacement).

- [ ] **Step 1** oracle: host `RtlVirtualUnwind` shim vs native on the synthetic stack (the shim reads the same guest memory Task 1's oracle mapped); `RtlCaptureContext` from a hand-built guest stub (`sub rsp,…; lea rcx,[ctx]; call RtlCaptureContext; …`) vs the host running the same stub natively — `Rip`/`Rsp` of the caller, nonvolatiles; `RtlRestoreContext` to a context with `Rip` at a known second stub → the run ends at the sentinel that stub reaches, on both.
- [ ] **Step 2** shims + rule 3 each (captured `Rsp` off by 8 → red; restore not loading `Rip` → red).
- [ ] **Step 3** commit: `rdex: RtlVirtualUnwind, RtlUnwindEx (no-handler frames), RtlCaptureContext and RtlRestoreContext for the guest, compared with the host's`.

---

### Task 3: The dispatcher — a fault the engine raises is delivered to the guest: vectored handlers, `__try/__except` scope tables, `RaiseException`, `SetUnhandledExceptionFilter`

**Files:**
- Create: `rdex/src/winapi/exceptions.rs` (dispatcher + VEH list + UEF), `rdex/tests/seh_host_oracle.rs`, `rdex/tests/seh_fixture/mod.rs` (hand-assembled functions with hand-built `RUNTIME_FUNCTION`/`UNWIND_INFO`/scope tables; a `__C_specific_handler`-compatible language handler implemented **in rdex** as a shim — the fixture's `UNWIND_INFO` names `__C_specific_handler` as its handler, exactly as MSVC output does)
- Modify: `rdex/src/executor.rs` + `execution_controller.rs` (the engine's `Err` at a guest RIP is offered to the dispatcher before it becomes the run's error: `FaultsInUserMode` → `STATUS_PRIVILEGED_INSTRUCTION`/`STATUS_ILLEGAL_INSTRUCTION` per mnemonic class, `UnmappedMemory`/`PermissionDenied` → `STATUS_ACCESS_VIOLATION` with `ExceptionInformation[0]` = read/write, `[1]` = address, `InvalidOpcode` → `STATUS_ILLEGAL_INSTRUCTION`, `DivisionByZero` → `STATUS_INTEGER_DIVIDE_BY_ZERO`, `INT3` → `STATUS_BREAKPOINT`, `INTO`/`UD2` per the SDM), `rdex/src/winapi/mod.rs` (register `AddVectoredExceptionHandler`, `RemoveVectoredExceptionHandler`, `RaiseException`, `SetUnhandledExceptionFilter`, `UnhandledExceptionFilter`, `__C_specific_handler`, `RtlUnwindEx` handler path from Task 2), `rdex/src/winapi/unwind.rs` (dynamic tables from wave-4 Task 7 consulted), `xtask` (`RDEX_REQUIRE_SEH_ORACLE`), `api_census.rs`, `docs/VECTRE-HANDOFF.md` §1.3/§4
- Read first: MS docs "x64 exception handling" §"Unwind procedure"/"Language-specific handler"/`SCOPE_TABLE_AMD64` (`Count`, then `{BeginAddress, EndAddress, HandlerAddress (filter), JumpTarget}`; `JumpTarget == 0` = `__finally`), `EXCEPTION_RECORD`/`EXCEPTION_POINTERS`/`DISPATCHER_CONTEXT` layouts, `EXCEPTION_EXECUTE_HANDLER`/`CONTINUE_SEARCH`/`CONTINUE_EXECUTION`, `EXCEPTION_NONCONTINUABLE`, VEH order (first-registered-first unless `First=1`), `rdex/tests/win64_abi_oracle.rs` (how a hand-built function is run natively AND under the emulator from the same bytes — the seam this oracle copies), `rdex/tests/minidump_exception_host_oracle.rs` (VEH FFI already written), `RtlAddFunctionTable` for the host side

**Interfaces:**
- `WindowsEnvironment::dispatch_exception(&mut self, engine, record: ExceptionRecord, context_at_fault) -> Result<Dispatch>` where `Dispatch::{Continued /*handler said continue, engine state restored*/, Unwound { target_rip, target_rsp } /*handler chosen, frames unwound, execution continues at the handler*/, Unhandled(ExceptionRecord, frames: Vec<Frame>) /*becomes the run's error, with the walk*/}`. Order: VEH list → frame walk (Task 1's unwinder; a frame's `UNW_FLAG_EHANDLER` handler is called with `(rec, frame, ctx, dispatcher_ctx)`; `__C_specific_handler` is rdex's own shim implementing the scope-table search: filters called as guest functions with `EXCEPTION_POINTERS`, `EXCEPTION_EXECUTE_HANDLER` → second pass (`EXCEPTION_UNWINDING`, `__finally` blocks run) then jump to `JumpTarget` with `Rsp = establisher_frame`) → UEF → unhandled.
- Guest-call machinery: a filter/handler is called through a **nested emulation** on the same engine (push a sentinel return address, `emu_start` to it, read `Rax`), depth-limited (16), with the nested run's own fault reported as a nested exception (`STATUS_NONCONTINUABLE_EXCEPTION`-style error naming both records), never swallowed.
- Shims: `AddVectoredExceptionHandler(First, Handler) -> HANDLE`, `RemoveVectoredExceptionHandler`, `RaiseException(code, flags, nargs, args)` (builds the record at the caller's RIP and dispatches; a continuable exception that a handler continues returns to the caller), `SetUnhandledExceptionFilter` (returns the previous), `UnhandledExceptionFilter` (calls the UEF if set), `__C_specific_handler` (exported by rdex's ntdll/vcruntime shim table under both names).

**Why:** this is the widest hole for RE: every anti-debug trick that provokes a fault and catches it (`int 3` under VEH, `cli` under `__try`, guarded-page reads, `RaiseException` with a private code) stops the emulator today at an honest error. After this task it runs as on Windows — and the oracle is Windows itself dispatching the same bytes.

- [ ] **Step 1: The fixture** — hand-assembled with `code_asm`: (a) `__try { *(volatile int*)0 = 1 } __except(filter) { return 7 }` — the filter records `GetExceptionCode()` and the fault address into a results buffer and returns `EXCEPTION_EXECUTE_HANDLER`; (b) the same with `EXCEPTION_CONTINUE_SEARCH` from an inner scope and `EXECUTE_HANDLER` from an outer one (two nested scopes → the scope-table search order); (c) a `__finally` that increments a counter, unwound through; (d) `RaiseException(0xE0DE0002, 0, 1, &arg)` caught by a VEH that fixes `Rax` and returns `EXCEPTION_CONTINUE_EXECUTION`; (e) `int 3` with a VEH that advances `Rip` by 1 and continues; (f) `ud2` with no handler → unhandled (the negative case: both sides report unhandled with `STATUS_ILLEGAL_INSTRUCTION`; on the host, install a VEH that records and *continues past* by setting Rip to a recovery stub — so the host process survives — and assert what it recorded); (g) `cli` under `__try` → `STATUS_PRIVILEGED_INSTRUCTION` caught. Each function has a hand-built `RUNTIME_FUNCTION` + `UNWIND_INFO` (with `UNW_FLAG_EHANDLER` → `__C_specific_handler`) + `SCOPE_TABLE`; on the host the table is registered with `RtlAddFunctionTable` on the JIT'd buffer and the handler RVA points at the host's real `__C_specific_handler` (resolved from `vcruntime140.dll`/`ntdll`— check which exports it on this host; ntdll exports it); under the emulator the same bytes are mapped and the handler resolves to rdex's shim.
- [ ] **Step 2: Oracle red first** — run each fixture natively (through a `extern "win64"` trampoline as the ABI oracle does) and under `FunctionExecutor` on a `PeProcess`-less bare process (or a `PeProcess` built from a synthetic PE that contains the bytes and the `.pdata` — pick the one the ABI oracle's seam already supports; say which); compare: return value, the results buffer (codes, addresses as RVAs, counters, the order of filter/handler invocations), and for (f) the unhandled record. Red on the old tree: every fixture stops at the engine's `Err` (quote one).
- [ ] **Step 3: The dispatcher + shims.** Rule 3 per fixture (scope search order reversed → (b) red; `__finally` not run on unwind → (c) red; VEH `First` order ignored → a fixture with two VEHs red; continue-execution not restoring the modified context → (d)/(e) red; the nested-fault depth limit removed → a filter that faults recurses → red by the limit test).
- [ ] **Step 4: 32-bit note.** Mode32 guests use the FS:[0] chain — out of this task; the dispatcher must **refuse by name** on a 32-bit engine ("SEH dispatch for a 32-bit guest is not implemented; the fault was …") rather than walk x64 tables; pinned by a test. Task 6 is the 32-bit path.
- [ ] **Step 5** strict var, api census, HANDOFF §1.3/§4 updated, commit: `rdex: a fault the engine raises reaches the guest — vectored handlers, __try/__except scope tables, RaiseException and the unhandled filter, compared with Windows dispatching the same bytes`.

---

### Task 4: The mutation record covers the cheap half of the engine (night job, one file per commit)

**Files:**
- Modify: `remu64/tests/mutants.recorded` (a measured block per file, every survivor with a `reason:`), tests wherever a survivor is a real gap (the reason names the test; write it in the same commit when it is under an hour; otherwise the reason names the file that should hold it)
- Read first: the record's header (rules, the `cargo xtask mutants <slug>` command, the `--recheck` mode), `xtask/src/main.rs` `mutants_args`, the `not-measured:` lines with their prices

**Order (by price, cheapest first; all under 5 h each, ~31 h total):** `system.rs` (marked NEXT), `decode_cache.rs` (0.7 h), `hooks.rs` (0.5 h), `insn_census.rs` (0.3 h), `error.rs` (0.2 h), `comparison.rs`, `conditional_mov.rs`, `conditional_set.rs` (~1 h each), `sse_shuffle.rs` (2.1 h), `avx_arithmetic.rs` (2.1 h), `legacy.rs` (2.6 h), `sha.rs` (2.6 h), `bit_manipulation.rs` (3.4 h), `sse_conversion.rs` (3.7 h), `sse_logical.rs` (4.2 h). `trace.rs` (5.2 h) if the night allows.

**Rules for the sweep:** one `cargo xtask mutants <slug>` at a time, nothing else building (the controller schedules it when no wave is active); after each file: survivors named with reasons — "real gap: the test that should exist is …" (and write it if < 1 h) or "unobservable because …" (with the argument); commit per file `remu64: mutation sweep of <file> — N mutants, M survivors, every one named`; `--recheck` before the commit to prove the record parses and matches; the record's `not-measured:` line for that file removed and the header's totals updated. Disk: `target/mutants/scratch` swept after every stopped run (memory lesson).

---

### Task 5: The README numbers are an authority file, and two consolidations

**Files:**
- Create: `remu64/tests/census.recorded` (written by the census under `REMU64_CENSUS_BLESS=1`: every number the READMEs quote — CODE64/CODE32 partitions, Mode32 tests/cases, hand-written, PE/stream classified/ignored, api-census gates, shim floor — one `key: value` per line, dated), `xtask` test `the_readme_numbers_are_the_recorded_ones` (parses both READMEs' census table cells and the badge line against the record; red on a stale number, red on a number in prose that is not in the record — the same lint idea as the strict-variable count)
- Modify: `remu64/tests/differential/census.rs` (writes/blesses the record; the record is a `.recorded` authority the gate's tree digest already covers), `rdex/tests/structure_census.rs` and `api_census.rs` (append their lines to the same record via a shared tiny writer in `xtask`? no — each writes its own section of the same file under its own BLESS variable; document), `README.md`/`README.ru.md` (the cells become `<!-- census:key -->value<!-- /census -->` markers so the test can find them without a regex that ages), `docs/CLAIMS.md` (row for the record)
- Modify (consolidations): `rdex/src/process_trait.rs` (the additive default methods wave 3–4 added — `handles()`, `captured_ranges()`, `protections_are_synthetic()`, … — reviewed as one surface: doc block per method saying which backing answers it and which returns the default; no signature changes), `rdex/tests/wow64_host_oracle.rs` (its private writer becomes `dump_fixture::write_dump_of(process: HANDLE, pid, path, dump_type)`; the one self-dump uses `write_dump`; the fixture doc's exception paragraph shrinks to the i686 child programs)

- [ ] **Step 1** the record + the bless path + the xtask test, rule 3: change one README cell → red naming the key and both values; a prose number not in the record → red.
- [ ] **Step 2** consolidations with green-before/green-after and the grep that `MiniDumpWriteDump` appears in `rdex/tests/*.rs` only inside `dump_fixture/` (the i686 sources under `win32_fixture/`, `wow64_probe/` excepted by path).
- [ ] **Step 3** commit: `docs+tests: the README numbers are census.recorded, checked by xtask; ProcessTrait's surface reviewed as one; the WOW64 oracle writes dumps through the fixture`.

---

### Task 6: 32-bit SEH — the FS:[0] chain for Mode32 guests

**Files:**
- Modify: `rdex/src/winapi/exceptions.rs` (the Mode32 path: walk `EXCEPTION_REGISTRATION_RECORD` from `FS:[0]` (the TEB the loader/`PeProcess` builds — `teb_layout()` knows the offset), call each handler `(rec, frame, ctx, dispatcher)` as a guest cdecl function, honour `ExceptionContinueExecution`/`ContinueSearch`, run the second pass with `EH_UNWINDING`; `_except_handler3/4` are the guest's own code from its CRT — not shimmed), `rdex/tests/seh32_host_oracle.rs` + the i686 child program under `rdex/tests/win32_fixture/` (extended: hand-registered FS:[0] handlers around an AV, an `int 3`, a `RaiseException`; the child runs them natively and writes the results; the test runs the same child's `.text` under the Mode32 emulator through `win32_abi_oracle.rs`'s seam and compares)
- Read first: `rdex/tests/win32_abi_oracle.rs` and `win32_join_oracle.rs` (how the i686 child is built and lifted), `SEH` on x86 (`EXCEPTION_REGISTRATION_RECORD { Next, Handler }`, `EXCEPTION_DISPOSITION`, `_EXCEPTION_RECORD`/`CONTEXT` x86 layouts), Task 3's dispatcher for the shared record-building

- [ ] **Step 1** oracle red first (the Task 3 refusal-by-name is what goes red — quote it), **Step 2** the chain walk with rule 3 (handler order reversed → red; `Next` not followed on `ContinueSearch` → red), **Step 3** commit: `rdex: the FS:[0] chain — 32-bit SEH for Mode32 guests, compared with the i686 child running the same handlers`.

---

### Task 7: VectRE's block A — the readers it still carries copies of, exposed from rdex (`../VectRE/docs/rdex-requests-2026-09-18.md` items 1, 2, 5, 6, 11)

**Files:**
- Create: `rdex/src/pe_debug.rs`, `rdex/tests/pe_debug_test.rs`, `docs/VECTRE-REQUESTS-STATUS.md`
- Modify: `rdex/src/pe_exports.rs` (`read_pe_exports_from_memory`), `rdex/src/pe_image.rs` (`mapped_headers`, `mapped_data_directory` — the shared helper wave 4 deferred; `pe_exception::mapped_exception_directory` and `winapi/resources.rs::MappedImage::at` become callers of it: one PE-header walk instead of three), `rdex/src/pe_symbolizer.rs` (its private RSDS reader moves to `pe_debug.rs` and it calls that), `rdex/src/pe_exception.rs` (`chain_parent`), `rdex/src/process_trait.rs` (`find_module_for_address` returns `ModuleHit`), `rdex/src/lib.rs`, `rdex/tests/pe_exports_test.rs` (extend), `rdex/tests/pe_symbolizer_host_oracle.rs` (extend: the debug directory against `ImageDirectoryEntryToDataEx(IMAGE_DIRECTORY_ENTRY_DEBUG)` entry for entry), `rdex/tests/pe_exception_host_oracle.rs` (extend: `chain_parent` on every chained entry), `rdex/tests/structure_census.rs` (row 6 `DEBUG`: read → **Compared**, `PE_CLASSIFIED_FLOOR` unchanged — the row was already classified; the note names the oracle), `docs/VECTRE-HANDOFF.md` (§1.1/§1.4 list the five with their consumers)
- Read first: `D:\GitHub\Rust_Projects\VectRE\docs\rdex-requests-2026-09-18.md` block A + items 6 and 11 (each new function's doc names its VectRE consumer); `D:\GitHub\Rust_Projects\VectRE\crates\vect-image\src\exports.rs` and `...\minidump.rs` (`mapped_headers`) — read-only, what they parse today is what the new readers must return; do NOT edit VectRE; `rdex/src/pe_symbolizer.rs:620-680` (the RSDS reader to lift); `rdex/src/pe_exception.rs` (`mapped_exception_directory`, the from-memory bounds discipline: `MAX_IMAGE_SIZE`, every count checked before it sizes anything)

**Interfaces:**
```rust
pub fn read_pe_exports_from_memory(memory: &dyn MemoryTrait, base: u64) -> Result<Vec<PeExport>>;   // same PeExport as read_pe_exports; ceilings named: NumberOfFunctions/NumberOfNames <= 1_000_000, a name <= 4096 bytes
pub struct MappedHeaders { pub is_64_bit: bool, pub entry_rva: u32, pub size_of_image: u32, pub number_of_directories: u32, pub optional_header_rva: u32, pub section_count: u16 }
pub fn mapped_headers(memory: &dyn MemoryTrait, base: u64) -> Result<MappedHeaders>;                 // refuses by name: no MZ, no PE, magic not 0x10b/0x20b, SizeOfImage > MAX_IMAGE_SIZE
pub fn mapped_data_directory(memory: &dyn MemoryTrait, base: u64, index: usize) -> Result<Option<(u32, u32)>>; // None when index >= NumberOfRvaAndSizes or the entry is (0, 0)
pub struct DebugEntry { pub kind: u32 /* IMAGE_DEBUG_TYPE_* */, pub rva: u32, pub file_offset: u32, pub size: u32, pub time_date_stamp: u32, pub payload: DebugPayload }
pub enum DebugPayload { CodeView(PdbInfo /* the existing type: guid, age, path */), Pogo(Vec<(u32, u32, String)>), Repro(Vec<u8>), VcFeature([u32; 5]), ExDllCharacteristics(u32), Other(Vec<u8>) /* payload capped at 65536 bytes, named */ }
pub fn read_pe_debug_directory(image: &PeImage) -> Result<Vec<DebugEntry>>;                          // entries capped at 64, named
pub fn read_pe_debug_directory_from_memory(memory: &dyn MemoryTrait, base: u64) -> Result<Vec<DebugEntry>>;
pub fn chain_parent(table: &[PeRuntimeFunction], memory: &dyn MemoryTrait, base: u64, index: usize) -> Result<Option<usize>>; // the index of the primary a UNW_FLAG_CHAININFO fragment belongs to (follows the chain to its end, depth 32 as read_unwind_info); None for a primary
pub struct ModuleHit { pub name: String, pub base: u64, pub offset: u64 }                            // find_module_for_address returns this; the (name, base, offset) tuple is gone
```
`find_module_for_address` is in VectRE's import list (`process_trait::*`); the re-type is what item 5 asks for by name, so the commit carries `breaking: find_module_for_address returns ModuleHit; VectRE asked for it (rdex-requests-2026-09-18 §A5)`.

**Why:** VectRE removed its own parsers for everything rdex exposes and is blocked on these five — block A of its list is "what it hit immediately". Items 6 and 11 ride along because they are the same shape: lift a private reader, expose a value the reader already computes.

- [ ] **Step 1: Oracles red first.** (a) `read_pe_exports_from_memory` on the four System32 DLLs mapped as `PeProcess` equals `read_pe_exports` on the file entry for entry, and `GetProcAddress` for every named export (the symbolizer oracle's discipline); (b) `mapped_headers`/`mapped_data_directory` equal the file-side `PeImage` accessors on the same DLLs and the host's `ImageNtHeader`/`ImageDirectoryEntryToDataEx` for every index 0..16; (c) the debug directory equals `ImageDirectoryEntryToDataEx(IMAGE_DIRECTORY_ENTRY_DEBUG)` entry for entry, and the CodeView payload equals what `PeSymbolizer::get_pdb_info` reports — one reader now, so they cannot differ; (d) `chain_parent` on every chained entry of the four DLLs: the parent is a primary (its own info is not chained) and the host's `RtlLookupFunctionEntry` on the fragment's `begin` answers the fragment, not the parent (the chain is data, not lookup). Red on the old tree: the functions do not exist (quote the compile error).
- [ ] **Step 2: The readers.** One PE-header walk (`mapped_headers`) that the three existing walkers call. Rule 3: (a) exports-from-memory reading `AddressOfNameOrdinals` as u32 → red; (b) `mapped_data_directory` ignoring `NumberOfRvaAndSizes` → red on a fixture declaring 8 directories; (c) RSDS `age` read from the wrong offset → red against the host; (d) `chain_parent` stopping one hop early on a two-deep chain fixture → red; (e) `ModuleHit.offset` returned as the size → red (the handoff's trap, now a field name and a test).
- [ ] **Step 3: Census, docs, commit.** `structure_census.rs` row 6 note names the oracle (dated); `docs/VECTRE-HANDOFF.md` §1.1/§1.4 list the five with their consumers; `docs/VECTRE-REQUESTS-STATUS.md` is a table `item → rdex function → commit → status` for all 29 items of the requests file (1, 2, 5, 6, 11 done here; the rest "wave 6" with the task number from `2026-09-18-vectre-requests-wave-6.md`). Commit: `rdex: exports, headers and data directories out of guest memory, the debug directory public, chain parents, and find_module_for_address returns a named struct — VectRE's block A (breaking: find_module_for_address returns ModuleHit; VectRE asked for it, rdex-requests-2026-09-18 §A5)`.

---

## Dispatch order

Wave A (parallel): Task 1 (unwinder), Task 5 (record + consolidations) — disjoint files. Wave B: Task 2 (shims over Task 1) and Task 3 (dispatcher; needs Task 1, extends Task 2's `RtlUnwindEx`) — Task 2 first, Task 3 right after (sequential, same files). Wave C (parallel): Task 6 (32-bit) and Task 7 (VectRE block A — added 2026-09-18 on the owner's instruction after `D:\GitHub\Rust_Projects\VectRE\docs\rdex-requests-2026-09-18.md` arrived; disjoint from Task 6: PE readers vs the 32-bit dispatcher; the rest of that file is `docs/superpowers/plans/2026-09-18-vectre-requests-wave-6.md`). **Task 4 runs at night**, whenever no wave is active, one file per invocation — it holds the build lock. Then: bench + digest if `remu64/src` moved (Task 4 may add tests only; the dispatcher lives in rdex), docs, final whole-branch review, one fix wave, push.

## Out of scope, and why

- C++ EH (`__CxxFrameHandler3/4`, `_CxxThrowException`) — the same dispatcher reaches the handler; interpreting the FuncInfo/try-block maps is its own wave.
- `RtlAddFunctionTable`/`RtlInstallFunctionTableCallback` **shims** for guests that register tables at run time — wave 4 Task 7 reads the dump's dynamic tables; a guest that adds one live is the next step after Task 3.
- The performance items (page-granular decode-cache invalidation, `find_region_mut` single lookup, block dispatch) — wave 6; nothing in this wave is on the measured path.
- TUI, JIT, other ISAs.
