# Stage 2 — Real-code execution capability (implementation plan)

> **STATUS: COMPLETE — history, not backlog (banner added 2026-09-05).** Stage 2 closed
> 2026-08-29; `docs/ROADMAP.md` § "Stage 2" carries the per-task record, the exit criterion and
> the one honest caveat about the third-party dump the example needs. This file is the
> implementation argument, kept because the reasoning is reusable. **The live queue is
> `docs/plans/production.md`.**

Argues from the spec in `docs/ROADMAP.md` § "Stage 2 — Real-code execution capability".
The ROADMAP section is the binding authority; this file is how we get there.

**Stage exit criterion (from the spec):** the `string_encryption_fun` example generalizes —
an arbitrary dumped function with a non-trivial signature can be called and returns correctly.

---

## Global Constraints

Every task is bound by all of these.

1. **Toolchain:** Rust edition 2024, pinned 1.98.0 (`rust-toolchain.toml`). Do not bump it,
   do not add dependencies without saying so in the report and justifying it.
2. **Gate, per task:** `cargo fmt --all`, then
   `cargo clippy --workspace --all-targets -- -D warnings` clean, then the crate's tests
   (`cargo test -p remu64` / `cargo test -p rdex`). Paste the real tail of each command's
   output into the report. A gate you did not run is a gate that failed.
3. **Follow the Intel SDM** for architectural behaviour (fault classes, RIP semantics,
   register clobbers). Where remu64 deliberately diverges, say so in a `///` comment with the
   reason — do not silently approximate.
4. **The whole workspace must keep compiling.** `remu64` is a library with two in-repo
   consumers (`rdex`, `remu64-tui`). If you change a public signature, update every call site
   in the workspace, including `examples/` and `tests/`.
5. **Never introduce a panicking accessor on a path that takes a register or address from
   decoded/guest input.** Use the `try_*` accessors there (`try_reg_read`, `try_xmm_read`, …).
6. **Do not run `git commit`, `git add`, `git checkout`, `git stash`, or any other
   history- or index-mutating git command.** Leave your work in the working tree; the
   controller reviews and commits it. `git diff` / `git status` for reading are fine.
7. **Do not dispatch subagents.** You are the implementer; review comes from the controller.
8. **Do not touch files outside your task's declared file list.** Another implementer may be
   working in the same tree on a disjoint file set. Build failures in files you do not own are
   not yours to fix — report them.
9. **Do not advertise a CPUID feature bit** for anything this stage adds.
10. **Backwards compatibility of defaults:** a `HookManager` implementor that overrides
    nothing must observe exactly today's engine behaviour after your change. New hook methods
    get default implementations preserving the status quo.

---

## Task 1 — `emu_stop()` and universal hook steering

**Files:** `remu64/src/engine.rs`, `remu64/src/hooks.rs`, `remu64/src/lib.rs` (re-exports if
needed), new `remu64/tests/hook_control_test.rs`.

**Problem.** Only `on_code` / `on_pre_code` can stop emulation (they return `HookAction`).
`on_mem_read`, `on_mem_write`, `on_mem_post_read`, `on_fetch`, `on_interrupt` return
`Result<()>` and have no way to halt a run except by returning an error, which is a lie — the
run did not fail. Separately, `on_invalid` **is never called by the engine at all** (grep:
the only reference is the `OrchestratingHooks` delegation at `engine.rs:368`), so an
`UnsupportedInstruction` / `InvalidOpcode` / `InvalidInstruction` is unconditionally fatal and
a consumer cannot emulate the instruction itself and continue.

**Requirements.**

1. Add a stop flag to `Engine` (private field, e.g. `stop_requested: bool`) with a public
   `pub fn emu_stop(&mut self)` that sets it, and `pub fn stop_requested(&self) -> bool`.
   - Cleared at the entry of `emu_start_with_hooks` **and** `emu_resume_with_hooks`, so a
     stop from a previous run never leaks into the next one. This mirrors Unicorn's
     `uc_emu_stop` semantics; document it on `emu_stop` with a `///` comment.
   - Checked at the **top of `ExecutionContext::step`**, before `on_pre_code`: if set,
     `step` returns `Ok(false)` and the run ends cleanly with `Ok(())`.
   - Consequence to document: a hook that calls `emu_stop()` from inside instruction
     execution (e.g. `on_mem_write`) lets the *current* instruction finish, then stops before
     the next one. Instructions are not torn in half.
2. Wire `on_invalid`. Change its signature to
   `fn on_invalid(&mut self, engine: &mut Engine<M, PS>, address: u64, size: usize) -> Result<bool>`
   with a default body returning `Ok(false)`, matching the existing `on_mem_fault` "did you
   handle it?" idiom already used in this codebase.
   - In `step`, when `execute_instruction` returns `EmulatorError::UnsupportedInstruction(_)`,
     `EmulatorError::InvalidInstruction(_)` or `EmulatorError::InvalidOpcode`, call
     `on_invalid(engine, rip, inst.len())`.
     - `Ok(true)` → the hook handled it. RIP was already advanced past the instruction before
       execution, so continue the run from wherever RIP now points (the hook may have
       redirected it). Return `Ok(true)` from `step`.
     - `Ok(false)` → propagate the original error unchanged (today's behaviour).
   - Do **not** route `FaultsInUserMode` through `on_invalid`: that variant means "the guest
     ran something that faults on real hardware", which is a different finding from "remu64
     cannot decode/execute this". Keep it fatal.
   - `OrchestratingHooks::on_invalid` must delegate to the user hook and return its `bool`.
3. Document, on the `HookManager` trait, the two steering mechanisms available from *every*
   hook (they all receive `&mut Engine`): `engine.emu_stop()` to halt, and
   `engine.reg_write(Register::RIP, target)` to redirect. Note that a redirect performed from
   a hook that runs *during* instruction execution (`on_mem_read`, `on_interrupt`, …) wins,
   because `step` advances RIP before executing and the instruction only overwrites RIP if it
   is itself a control transfer.

**Gate.** `remu64/tests/hook_control_test.rs` covering, each as its own `#[test]`:
- `emu_stop` from `on_mem_read` stops the run: `Ok(())`, RIP is at the instruction *after*
  the one that read, and the following instruction's side effect did not happen.
- `emu_stop` from `on_mem_write` — same shape.
- `emu_stop` from `on_interrupt` (drive it with `INT 0x80` and with `SYSCALL`).
- `emu_stop` from `on_fetch` (fires before any decode; assert the very first instruction did
  not execute).
- A stop flag set in one `emu_start` does not leak into the next `emu_start` on the same
  engine.
- `on_invalid` returning `true` lets the run continue past an undecodable byte sequence, and
  the hook can set RAX to fake the instruction's effect.
- `on_invalid` returning `false` still yields the original `UnsupportedInstruction` error.
- `on_interrupt` redirecting RIP: a `SYSCALL` whose hook writes RIP lands the run at the
  redirect target rather than at the instruction after `SYSCALL`.

---

## Task 2 — Access-typed, sized memory faults and a protection-fault hook

**Files:** `remu64/src/error.rs`, `remu64/src/memory.rs`, `remu64/src/engine.rs`,
`remu64/src/hooks.rs`, `remu64/src/lib.rs`, plus every in-workspace call site the signature
change touches (`rdex/src/execution_controller.rs`, `rdex/src/minidump_memory.rs`,
`remu64-tui/**`, `remu64/tests/**`, `remu64/examples/**` — grep, do not guess), and a new
`remu64/tests/mem_fault_test.rs`.

**Problem.** `EmulatorError::UnmappedMemory(u64)` and `EmulatorError::PermissionDenied(u64)`
carry only an address: a consumer cannot tell a failed *read* from a failed *write* from a
failed instruction *fetch*, nor how many bytes were wanted. And `on_mem_fault` fires only for
`UnmappedMemory`; a `PermissionDenied` is unconditionally fatal, so "the page is there but
read-only, let me fix the protection and continue" is impossible.

**Requirements.**

1. Add to `remu64/src/error.rs` (and re-export from `lib.rs`):
   ```rust
   #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
   pub enum AccessKind { Read, Write, Fetch }
   ```
   with a `Display` impl rendering `read` / `write` / `fetch`.
2. Convert the two variants to struct variants carrying the full picture:
   ```rust
   UnmappedMemory { address: u64, size: usize, kind: AccessKind },
   PermissionDenied { address: u64, size: usize, kind: AccessKind },
   ```
   Update every construction and every `match` in the workspace. `Display` becomes e.g.
   `Memory not mapped for 4-byte read at address: 0x1000`.
   - `memory.rs` raises these from `read`/`write`, which know the size but not the kind:
     `MemoryTrait::read` reports `AccessKind::Read`, `write` reports `AccessKind::Write`.
     The engine's fetch path (`fetch_with_hooks`, and the executability check at the top of
     `step`) is responsible for re-labelling to `AccessKind::Fetch`; do that by constructing
     the error in the fetch path rather than by mutating an error returned from `memory.rs`,
     except where the fetch path forwards a `memory.read` error — there, rewrite the `kind`
     field to `Fetch` and keep address and size.
3. `on_mem_fault` gains the kind:
   `fn on_mem_fault(&mut self, engine: &mut Engine<M, PS>, kind: AccessKind, address: u64, size: usize) -> Result<bool>`
   (default `Ok(false)`). Update the four call sites in `engine.rs` (`step`'s executability
   check → `Fetch`, `mem_read_with_hooks` → `Read`, `fetch_with_hooks` → `Fetch`,
   `mem_write_with_hooks` → `Write`) and the `OrchestratingHooks` delegation.
4. Add the protection-fault hook:
   `fn on_prot_fault(&mut self, engine: &mut Engine<M, PS>, kind: AccessKind, address: u64, size: usize) -> Result<bool>`
   (default `Ok(false)`). Call it wherever the engine currently turns a `PermissionDenied`
   into a fatal error — the executability check in `step` and the read/write/fetch paths in
   `mem_read_with_hooks` / `fetch_with_hooks` / `mem_write_with_hooks`. `Ok(true)` means the
   hook fixed the protection: retry the operation exactly once, and if it fails again return
   the error from the retry (no loop). `Ok(false)` propagates the original error.
   - `OrchestratingHooks` delegates it.
   - Add `HookType::ProtFault` to the `HookType` enum.
5. **Retry discipline:** every hook-assisted retry in the engine happens at most once, for
   both `on_mem_fault` and `on_prot_fault`. A hook that lies about having handled the fault
   must produce an error, never an infinite loop. State this in a `///` comment.

**Gate.** `remu64/tests/mem_fault_test.rs`, each as its own `#[test]`:
- An unmapped read, write, and fetch each reach `on_mem_fault` with the right `AccessKind`,
  address, and size.
- A `map`-and-return-`true` fault hook makes each of those three succeed on the retry.
- A write to a `READ`-only page reaches `on_prot_fault` with `AccessKind::Write`; a hook that
  calls `memory.protect(..)` and returns `true` makes the write succeed.
- Executing from a `READ|WRITE` (non-`EXEC`) page reaches `on_prot_fault` with
  `AccessKind::Fetch`.
- A fault hook returning `true` without fixing anything yields an error (and the test
  terminates — proving there is no retry loop).
- The default `NoHooks` behaviour is unchanged: unmapped and permission errors still
  propagate, now carrying kind and size.

---

## Task 3 — Port-I/O hooks

**Files:** `remu64/src/hooks.rs`, `remu64/src/engine.rs`,
`remu64/src/engine/instructions/control_flow.rs`, new `remu64/tests/port_io_test.rs`.

**Problem.** `execute_port_io` (`control_flow.rs:217`) unconditionally returns
`FaultsInUserMode` for `IN`/`OUT`/`INS*`/`OUTS*`. That is the correct *default* for user-mode
code, but it makes it impossible to model a device or a VM-detection port (e.g. the VMware
backdoor port `0x5658`), which real analysed code does probe.

**Requirements.**

1. Add to `HookManager`:
   ```rust
   fn on_port_in(&mut self, engine: &mut Engine<M, PS>, port: u16, size: usize) -> Result<Option<u64>>;
   fn on_port_out(&mut self, engine: &mut Engine<M, PS>, port: u16, size: usize, value: u64) -> Result<bool>;
   ```
   Defaults return `Ok(None)` / `Ok(false)` = "not handled", which must reproduce today's
   `FaultsInUserMode` error exactly. `size` is the operand size in bytes (1, 2 or 4).
2. Rewrite `execute_port_io` to:
   - Decode the port (immediate operand, or DX for the register forms) and the operand size.
   - `IN`: call `on_port_in`; `Some(v)` writes the value into AL/AX/EAX truncated to `size`
     (following the normal x86 partial-register rules already used elsewhere in this engine —
     a 4-byte write to EAX zero-extends to RAX); `None` → the existing `FaultsInUserMode`.
   - `OUT`: read the source from AL/AX/EAX, call `on_port_out`; `true` → continue, `false` →
     the existing `FaultsInUserMode`.
   - `INS*` / `OUTS*` (the string forms) stay `FaultsInUserMode` **for now** — they also move
     memory and adjust RDI/RSI/RCX, which is a separate piece of work. Say so in a `///`
     comment naming the omission; do not silently lump them in.
3. Add `HookType::Port` to the `HookType` enum.
4. `OrchestratingHooks` delegates both.

**Gate.** `remu64/tests/port_io_test.rs`:
- `in al, 0x60` / `in ax, dx` / `in eax, dx` with a hook returning a value: the right
  register gets the right truncated value and the 32-bit form zero-extends into RAX.
- `out 0x60, al` / `out dx, eax`: the hook observes the correct port, size, and value.
- With `NoHooks`, each of those still returns `FaultsInUserMode` (regression guard).
- A port hook that calls `engine.emu_stop()` halts the run (composes with Task 1).

---

## Task 4 — Win64 calling convention

**Files:** `rdex/src/fastcall.rs`, `rdex/src/vm_context.rs`, `rdex/src/executor.rs`,
`rdex/src/stack_manager.rs` (read it; change only if it is part of the layout bug).
**Do not touch `rdex/src/minidump_*.rs` or `rdex/src/process_trait.rs` — Task 5 owns those.**

**Problem.** `CallingConvention::setup_fastcall` gets the Microsoft x64 ABI wrong in four
separate ways, so any dumped function with a non-trivial signature is called with garbage:

- **Float arguments go to integer registers.** `ArgumentType::Float(val)` is turned into
  `val.to_bits()` and passed in RCX/RDX/R8/R9. Win64 passes floats and doubles in
  **XMM0–XMM3**, and — the part that is easy to miss — the register used is chosen by the
  argument's **positional index**, not by a separate float counter: a `(int, double, int,
  double)` signature uses RCX, XMM1, R8, XMM3.
- **Stack arguments are laid out upside down and in the wrong place.** The code reserves 32
  bytes of shadow space, pushes the return address, and *then* pushes the stack arguments —
  so at function entry the stack reads `[RSP]=arg5, [RSP+8]=arg6, …, retaddr above them`,
  which is exactly inverted. The ABI wants, at entry:
  `[RSP] = return address`, `[RSP+8 .. RSP+0x27] = 32-byte shadow space (home space for
  RCX/RDX/R8/R9)`, `[RSP+0x28] = arg5`, `[RSP+0x30] = arg6`, … each argument occupying
  exactly 8 bytes.
- **Every push is 16-byte granular.** `push_u64` subtracts 16 for an 8-byte value and
  `push_bytes_to_stack` rounds every blob up to 16, so an 8-byte stack argument slot is
  16 bytes wide. The stack-argument area must use an 8-byte stride.
- **Entry alignment is asserted backwards.** Win64 guarantees `RSP % 16 == 0` *before* the
  `call`, so on entry to the callee — with the return address pushed — `RSP % 16 == 8`. The
  tests in `vm_context.rs` assert `rsp % 16 == 0` after every push helper and are therefore
  encoding the wrong ABI. They must be rewritten to assert the correct invariants, not
  deleted to make the numbers agree.

**Requirements.**

1. Keep `push_bytes_to_stack` as the *data blob* helper (16-byte granular is fine and useful
   for structs; it is what `FName`/`FString` want), but give the argument-marshalling path an
   8-byte-stride mechanism. Do not build the stack-argument area with `push_u64`.
2. Rewrite `setup_fastcall` to lay the frame out in one shot, in this order:
   - Marshal every by-reference argument (`FName`, `FString`) into the stack data area first,
     via `push_bytes_to_stack`, collecting the pointers. This is the existing behaviour and
     stays.
   - Compute the frame: `frame = 8 (return address) + 32 (shadow) + 8 * max(0, argc - 4)`,
     rounded so that the **final RSP satisfies `RSP % 16 == 8`**.
   - Write the return address at `[RSP]`, leave the shadow space uninitialised-but-mapped,
     and write stack argument *i* (0-based, for i ≥ 4) at `[RSP + 0x28 + 8*(i-4)]`.
   - Place register arguments by positional index: index 0 → RCX or XMM0, 1 → RDX or XMM1,
     2 → R8 or XMM2, 3 → R9 or XMM3, choosing the integer or the SSE register by whether the
     argument is `ArgumentType::Float`.
   - `ArgumentType::Float(f64)` writes the f64 bit pattern into the low 64 bits of the XMM
     register (use `Engine::xmm_write`/`try_xmm_write`), zeroing the upper bits.
   - **Varargs note:** for a varargs callee the ABI also requires the float value to be
     duplicated into the corresponding integer register. We do not know the callee's
     signature, so we do not do that; state this limitation in a `///` comment on
     `setup_fastcall` rather than guessing.
3. Do **not** add an `ArgumentType::Float32(f32)` variant — out of scope. `Float(f64)` only.
4. Fix `FunctionExecutor::setup_stack` so the initial RSP is consistent with the new layout
   (it currently hardcodes `stack_base - 8`, which only accidentally relates to alignment).
   Whatever it sets, `setup_fastcall` must produce a correct entry frame from it.
5. Rewrite the five alignment tests in `vm_context.rs` to assert the *correct* ABI:
   the entry invariant is `RSP % 16 == 8` after `setup_fastcall`, and `push_bytes_to_stack`
   keeps the data area 16-byte aligned. Every rewritten test's name and message must say what
   the ABI requires, not what the old code happened to do.

**Gate.** A new `rdex/tests/win64_abi_test.rs` (integration test against a hand-assembled
function body executed on the engine — assemble the bytes with `iced_x86`'s encoder or write
the opcode bytes literally, whichever is clearer):
- A 6-integer-argument callee that returns `arg1+arg2+arg3+arg4+arg5+arg6` returns the right
  sum, proving RCX/RDX/R8/R9 + `[RSP+0x28]` + `[RSP+0x30]`.
- A `(double, double) -> double` callee (`addsd xmm0, xmm1; ret`) returns the right sum,
  proving XMM0/XMM1.
- A mixed `(int, double, int, double)` callee reads RCX, XMM1, R8, XMM3 — the positional
  rule, which a naive "separate float counter" implementation gets wrong.
- A callee that reads its own return address off `[RSP]` at entry gets the value
  `setup_fastcall` was given.
- A callee that asserts `RSP % 16 == 8` at entry (e.g. `mov rax, rsp; and rax, 15`) yields 8.
- The shadow space is writable: a callee that does `mov [rsp+8], rcx` does not fault.

---

## Task 5 — Minidump thread CONTEXT, real page protections, on-demand mapping

**Files:** `rdex/src/minidump_loader.rs`, `rdex/src/minidump_memory.rs`,
`rdex/src/process_trait.rs`, `rdex/src/lib.rs`, new `rdex/src/thread_context.rs`.
**Do not touch `rdex/src/fastcall.rs`, `rdex/src/vm_context.rs`, `rdex/src/executor.rs` or
`rdex/src/stack_manager.rs` — Task 4 owns those.** If you need something from them, state the
required interface in your report and work around it; the controller will reconcile.

**Problem.** Three things are thrown away when a dump is loaded:
- **The thread's registers.** `MinidumpLoader` reads only `threads[0].raw.teb`. The
  `MINIDUMP_CONTEXT_AMD64` in `threads[i].context` — RIP, RSP, RFLAGS, the GPRs, and the XMM
  registers — is never read, so a dumped thread cannot be resumed from where it actually was.
- **Page protections.** `MinidumpMemory::new` stamps every region `READ|WRITE|EXEC` with the
  comment "Minidump doesn't preserve original permissions". That is not true in general: a
  dump written with `MiniDumpWithFullMemoryInfo` carries a `MINIDUMP_MEMORY_INFO_LIST`
  (`MinidumpMemoryInfoList`) whose entries hold the real Win32 `protection` value per range.
- **Missing pages are fatal.** A read of an address the dump did not capture is an
  `UnmappedMemory` error with no way to say "give me zeroes and keep going", which is the
  common case for pages that were never dirtied.

**Requirements.**

1. **CONTEXT.** Add to `MinidumpLoader`:
   ```rust
   pub struct ThreadContext { /* rip, rsp, rflags, the 16 GPRs, xmm0..15, mxcsr, teb, thread_id */ }
   pub fn thread_ids(&self) -> Vec<u32>;
   pub fn get_thread_context(&self, thread_id: u32) -> Result<ThreadContext>;
   pub fn main_thread_context(&self) -> Result<ThreadContext>;
   ```
   Read them from `MinidumpThreadList` via the `minidump` crate's context accessor; handle the
   x86-64 context flavour and return a clear `anyhow` error for any other architecture rather
   than silently producing zeroes.
   Add `ProcessTrait::get_thread_context(&self) -> Result<Option<ThreadContext>>` with a
   default `Ok(None)` so the mock process in the existing tests keeps compiling, and implement
   it for `MinidumpLoader`.
   Add a function that applies a `ThreadContext` to an `Engine<M, PS>` — registers, RFLAGS,
   XMM, MXCSR, GS base from the TEB. Put it in the new `rdex/src/thread_context.rs` (Task 4
   owns `vm_context.rs`), re-exported from `lib.rs`.
2. **Protections.** In `MinidumpMemory::new`, if the dump has a `MinidumpMemoryInfoList`,
   translate each region's Win32 protection into `Permission`:
   `PAGE_NOACCESS` → empty; `PAGE_READONLY` → `READ`;
   `PAGE_READWRITE` / `PAGE_WRITECOPY` → `READ|WRITE`;
   `PAGE_EXECUTE` → `EXEC`; `PAGE_EXECUTE_READ` → `READ|EXEC`;
   `PAGE_EXECUTE_READWRITE` / `PAGE_EXECUTE_WRITECOPY` → `READ|WRITE|EXEC`;
   `PAGE_NOCACHE` / `PAGE_WRITECOMBINE` are modifiers masked off before the match;
   `PAGE_GUARD` additionally clears all access — treat it as no access.
   If the dump has **no** memory-info stream, keep today's `READ|WRITE|EXEC` for every region
   and record that fact in a public accessor
   (`pub fn protections_are_synthetic(&self) -> bool`) so a caller can tell "the dump said
   RWX" from "we had to guess". Say this in a `///` comment — silently guessing is the bug
   we are fixing.
3. **On-demand zero pages.** Add an opt-in policy rather than changing the default:
   default off. This is a *documented lie about the process image*, so it must be opt-in and
   visible: when enabled, record every synthesized range in a
   `pub fn synthesized_pages(&self) -> Vec<(u64, usize)>` so an analysis can report which of
   its results rest on invented zeroes. Implementing the fill as a `HookManager::on_mem_fault`
   responder in rdex (which maps a zero page into the CoW overlay and returns `true`) is
   acceptable and probably cleaner than doing it inside `MinidumpMemory` — decide, and
   justify the choice in your report.

**Gate.** New `rdex/tests/minidump_context_test.rs` plus unit tests in the touched modules.
There is no minidump fixture in the repo, so:
- Build the fixture in the test: construct a minimal in-memory minidump byte buffer (a header,
  a `MemoryListStream`, a `ThreadListStream` with one thread carrying an AMD64 CONTEXT, and a
  `MemoryInfoListStream` with a couple of differently-protected ranges) and load it with the
  `minidump` crate. Put the builder in the test file, not in `src/`.
- Assert: the CONTEXT round-trips into a `ThreadContext` and applying it to an `Engine` sets
  RIP/RSP/RFLAGS/GPRs/XMM.
- Assert: a `PAGE_READONLY` range comes back `READ` and a `PAGE_EXECUTE_READ` range comes back
  `READ|EXEC`; a dump with no memory-info stream comes back RWX with
  `protections_are_synthetic() == true`.
- Assert: with the fill policy off, a read of an uncaptured address errors; with it on, the
  read returns zeroes and the range shows up in `synthesized_pages()`.

If constructing a synthetic dump proves impossible against the `minidump` crate's API in
under ~150 lines, say so in the report with the specific blocker and fall back to unit-testing
the pure functions (protection translation, CONTEXT → `ThreadContext` → `Engine`) directly.
Do not skip the protection-translation test — that one is pure and always testable.

---

## Task 6 — Syscall dispatch and a minimal Windows API layer

**Files:** new `rdex/src/syscall.rs` and `rdex/src/winapi/` (module per concern),
`rdex/src/lib.rs`, `rdex/src/execution_controller.rs`, `rdex/src/executor.rs`,
new `rdex/tests/winapi_test.rs`. Depends on Tasks 1–5 being merged.

**Problem.** `SYSCALL` sets RCX/R11 and calls `on_interrupt(0x80)`; with rdex's hooks — which
implement only `on_code` — that is a silent no-op, and the guest continues into the
instruction after `SYSCALL` with a garbage RAX. Any dumped function that allocates, resolves
an import, or touches TLS therefore produces a wrong answer *without failing*, which is worse
than crashing.

**Requirements.**

1. A `SyscallDispatcher` trait in rdex plus a `WindowsEnvironment` implementing it, wired into
   rdex's hook manager through `on_interrupt` (Task 1 gives it the ability to stop/redirect).
   The dispatcher receives the syscall number (RAX) and the Win64 syscall argument registers
   (R10, RDX, R8, R9, then stack) and returns an `NTSTATUS`-shaped result placed in RAX.
2. An **emulated-import mechanism** for user-mode API calls, which is what actually matters
   for dumped code: reserve a synthetic "API trampoline" page range; when execution reaches an
   address in it, a hook services the call according to the Win64 ABI (arguments per Task 4's
   rules), writes RAX, and returns to `[RSP]` as a `ret` would. Register handlers by name.
3. Implement, at minimum, the set the spec names: a heap (`RtlAllocateHeap` /
   `RtlFreeHeap` / `HeapAlloc` / `HeapFree` over a bump-or-freelist allocator in a mapped
   region), `LoadLibraryA/W` + `GetProcAddress` (resolving against the dump's module list and
   handing back trampoline addresses for anything registered), `NtProtectVirtualMemory`
   (delegating to `MemoryTrait::protect`), TLS (`TlsGetValue`/`TlsSetValue` over a per-thread
   slot array reachable from the TEB), and `GetLastError`/`SetLastError` backed by the TEB's
   `LastErrorValue` field at TEB+0x68.
4. Every unimplemented API must **fail loudly**: a call to an unregistered trampoline address
   returns a distinguishable error naming the API, and an unknown syscall number returns an
   error naming the number. Never return a plausible-looking zero — the whole point of the
   task is that silence is the current bug.
5. **Wire up Task 5's `ZeroPageFiller`** (`rdex/src/zero_fill.rs`). Task 5 built it but could
   not connect it, because `ExecutionController`/`ExecutionHooks` are in *this* task's file
   list and `HookManager` allows only one impl per type. `ExecutionHooks` must own a
   `ZeroPageFiller` and delegate to it from its own `on_mem_fault`, forwarding the `bool`.
   Until that happens the opt-in zero-fill only reaches callers who bypass `ExecutionController`
   and call `emu_start_with_hooks` directly. *(gate: an `rdex` test that runs a function
   touching an uncaptured page through `FunctionExecutor` — it faults with the filler off and
   succeeds with it on, and the range shows up in `synthesized_pages()`.)*

**Gate.** `rdex/tests/winapi_test.rs`:
- End-to-end: a hand-assembled function that calls `HeapAlloc`, writes a byte through the
  returned pointer, reads it back, calls `HeapFree`, and returns the byte — run through
  `FunctionExecutor` and assert the return value. This is the spec's "one kernel transition
  and returns the correct value" gate.
- `GetProcAddress` for a registered API returns a trampoline address; calling it dispatches.
- `LoadLibraryA` on a module that is present in the dump's module list returns that module's
  real base address; on a module that is absent it fails loudly rather than returning 0.
- A `TlsSetValue` / `TlsGetValue` round-trip through the TEB slot array returns the stored
  value, and a read of a never-written slot returns 0.
- An unregistered API produces the loud error, with the API name in the message.
- `NtProtectVirtualMemory` makes a read-only page writable and the guest's subsequent store
  succeeds (composes with Task 2's protection-fault path).
- `SetLastError` / `GetLastError` round-trip through TEB+0x68.

---

## Stage gate (controller runs this, not the implementers)

```
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
REMU64_REQUIRE_AVX=1 cargo test --workspace
```

All three clean, with the differential-oracle test binaries actually running (not skipped).

---

## Task 7 — The packed-double moves

*Discovered during Task 4, confirmed by its reviewer against the dispatch table.*

**Files:** `remu64/src/engine.rs`, new `remu64/tests/movapd_test.rs`, and the differential
oracle roster under `remu64/tests/differential/`.

**Problem.** `remu64` implements no `MOVAPD`, `MOVUPD`, `VMOVAPD` or `VMOVUPD` — grep returns
zero occurrences in `src/` in any casing. `MOVAPS`/`MOVUPS`/`MOVDQA`/`MOVDQU` and the VEX forms
of those are all present, so it is specifically the packed-*double* moves that are missing;
anything else falls to the catch-all and becomes `UnsupportedInstruction`. Task 4 hit this
writing a `(double, double)` test callee and had to work around it.

How much it matters: compilers prefer `movaps` even for `double` data (the `0x66` prefix costs
a byte and the semantics of a bit move are identical), so the SSE forms show up mainly via
`_mm_load_pd`/`_mm_store_pd` intrinsics and some MSVC vectorized loops. **The VEX forms are
the real gap** — LLVM routinely emits `vmovapd`/`vmovupd` for `<2 x double>` / `<4 x double>`
spills and reloads, so an AVX-vectorized floating-point routine in a dumped binary hits it.

**Requirements.**

1. Dispatch `Movapd` → `execute_movaps`, `Movupd` → `execute_movups`, `Vmovapd` →
   `execute_vmovaps`, `Vmovupd` → `execute_vmovups`. These are bit-for-bit the same operation:
   the only architectural difference is the SSE domain-crossing forwarding penalty, which this
   engine does not model. **Say that in a comment** at the dispatch site — a reader must not
   have to guess whether the aliasing is a shortcut or a fact.
2. Before writing any of it, verify the claim yourself: grep `src/` for each of the four
   mnemonics and confirm the four handlers being reused exist and are width-correct. If any
   part of the premise is wrong, report that instead of implementing around it.
3. Check whether the alignment-checking story differs. `MOVAPD` requires a 16-byte-aligned
   memory operand and `#GP`s otherwise on real hardware; find out what `execute_movaps` does
   about alignment today and match it rather than inventing a second policy. If it ignores
   alignment, say so in the comment and do the same — consistency beats a lone strict opcode.

**Gate.** `remu64/tests/movapd_test.rs` plus differential-oracle coverage:
- Register-to-register, load, and store forms of all four mnemonics move the right bits.
- `VMOVAPD`/`VMOVUPD` at VEX.128 zero the upper 128 bits of the destination YMM; at VEX.256
  they move all 256.
- Add the four mnemonics to the differential oracle roster so the host CPU validates them,
  per the project convention that an instruction is done when the oracle covers it.

---

## Task 8 — Tell "unmapped" apart from "mapped but unreadable"

*Surfaced by Task 2's re-review. Pre-existing, but Task 2 shipped hook-driven repair as its
headline feature, which turns this from a latent wart into a documented way to corrupt memory.*

**Files:** `remu64/src/memory.rs`, `remu64/src/hooks.rs` (docs only, if needed),
`rdex/src/minidump_memory.rs` (trait impl), `remu64-tui` if it implements `MemoryTrait`,
new tests in `remu64/tests/mem_fault_test.rs`.

**Problem.** `CowMemory::copy_page` decides whether the base has a page by probing
`self.base.read(addr, &mut [0u8; 1]).is_ok()`, which cannot distinguish "no region here" from
"a region that is not readable". Two consequences chain into one bug:

1. A `CowMemory` write to a mapped-but-`READ`-less base page raises `UnmappedMemory`, so it
   routes to `on_mem_fault` instead of `on_prot_fault`.
2. `CowMemory::map`'s own base-overlap check uses the identical probe. So the consumer's
   natural repair — `engine.memory.map(faulting_page, PS, perms)` — **succeeds**, silently
   shadowing the real base region with a fresh zeroed overlay at different permissions.

That is data and permission corruption reached by following the documentation.

**Requirements.**

1. Add a `MemoryTrait` method that answers "is this address mapped?" independently of whether
   it is readable — with a default implementation in terms of `permissions()` so existing
   implementors outside this workspace keep compiling (Global Constraint 10).
2. Use it in `copy_page` and in `CowMemory::map`'s overlap check, so a mapped-but-unreadable
   base page is recognised as present: `copy_page` raises `PermissionDenied` (routing to
   `on_prot_fault`, the hook that can actually repair it) and `map` refuses to shadow it.
3. Re-check every other `read(..).is_ok()`-as-a-mapping-test in `memory.rs` — grep for the
   pattern; if the probe loop in `copy_page` has siblings, they have the same bug.

**Gate.** In `remu64/tests/mem_fault_test.rs`:
- A `CowMemory` whose base holds a mapped, non-`READ` page: a guest write to it reaches
  `on_prot_fault` (not `on_mem_fault`) with `AccessKind::Write`.
- `map()` over that page is refused rather than silently shadowing it.
- The existing behaviour for a genuinely unmapped page is unchanged — still `on_mem_fault`,
  still repairable by mapping.

---

## Task 9 — The overlay read path ignores permissions

*Found by Task 8, confirmed by its reviewer as a live permission bypass. Pre-existing, but
Task 8's "refuse a partially-unreadable page wholesale" decision is only load-bearing because
of it, so the two belong together.*

**Files:** `remu64/src/memory.rs`, `remu64/src/hooks.rs` (docs), `remu64/tests/mem_fault_test.rs`.

**Problem 1 — the bypass.** `CowMemory::read`'s overlay branch (`memory.rs:848-856`) copies
straight out of `overlay_region.data` with no `READ` check, unlike the default
`MemoryTrait::read` (`memory.rs:371-376`) and unlike `CowMemory::write`'s own `WRITE` check
(`memory.rs:918-922`).

Failure scenario, confirmed by code trace: `base.map(A, PS, READ|WRITE)`; `cow.write(A, data)`
faults `A` into the overlay at `READ|WRITE`; `cow.protect(A, PS, Permission::WRITE)` takes
`READ` away; `cow.read(A, &mut buf)` **succeeds and returns the real bytes**. Silent — not
even a loud failure. It needs a deliberate protect-after-fault sequence rather than being hit
on the ordinary repair path, which is why it is Important rather than Critical, but for an
emulator that now advertises honest protection semantics it is data disclosure across a
boundary the caller explicitly set.

**Problem 2 — a limitation documented where nobody will read it.** Task 8 correctly declined
to invent a permission-bypass accessor and documented instead that `CowMemory::protect` /
`unmap` cannot repair an unreadable *base* page. But it wrote that on
`ensure_overlay_covers_base` (`memory.rs:742-756`), which is **private** and never appears in
`cargo doc`. The public surfaces that matter — `HookManager::on_prot_fault`'s doc
(`hooks.rs:204-220`, which tells a hook author to call `engine.memory.protect(..)`) and
`CowMemory`'s `protect`/`unmap` (`memory.rs:1026-1037`, which carry no doc at all) — say
nothing. A hook author following the documented pattern gets `Err(PermissionDenied)` back from
the repair; propagated with `?` that aborts the whole run rather than going through the
documented one-retry flow. It fails truthfully, but unwarned.

**Problem 3 — a test gap Task 8 left.** Nothing pins the scenario that made Task 8's
requirement-3 fix necessary: a *single page* holding a readable prefix and a mapped-but-
unreadable tail. `RaggedBase` only exercises readable-then-genuinely-absent at a region
boundary, where the old readable-extent probe and the new mapped-extent probe agree — so that
test would pass even without the fix. The mixed-permission case needs a custom multi-region
`MemoryTrait` base, since neither `OwnedMemory` nor `RaggedBase` can produce two
differently-permissioned regions inside one page.

**Requirements.**

1. Make `CowMemory::read`'s overlay branch check `READ` and raise
   `PermissionDenied { address, size, kind: AccessKind::Read }` with the same
   first-faulting-byte / bytes-still-wanted convention the rest of `memory.rs` uses.
   Check the base branch of the same function for the mirror problem while you are there.
2. Move the `protect`/`unmap` limitation onto surfaces a consumer actually reads: a `///` note
   on `CowMemory`'s `protect` and `unmap`, and a sentence in `HookManager::on_prot_fault`'s doc
   saying which backings can and cannot complete the repair it recommends.
3. Add the missing test from Problem 3 — a base with two differently-permissioned regions
   inside one page — and confirm it fails against Task 8's pre-fix probe (state how you
   checked).

**Gate.** In `remu64/tests/mem_fault_test.rs`:
- The bypass scenario above now returns `PermissionDenied` with `AccessKind::Read`, and the
  same read succeeds again once `READ` is restored.
- A read of an overlay region that never lost `READ` is unaffected — no regression in the 33
  tests already there.
- The mixed-permission single page from Problem 3.
