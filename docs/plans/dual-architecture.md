# Both architectures, both input formats

> **For agentic workers:** REQUIRED SUB-SKILL: `superpowers:executing-plans` (inline) or
> `superpowers:subagent-driven-development`. Steps use `- [ ]` for tracking.

**Goal:** remu64/rdex runs x86-32 and x86-64 code, out of **minidumps and out of PE images**,
to the same standard of proof in every combination — which for this project means the host CPU
is the reference, not a second opinion.

**Architecture:** four stages in dependency order. Stage 3B finishes the x64 debt already in
flight. **Stage 4 builds the 32-bit hardware oracle first**, before any 32-bit semantics are
written, because this project's whole discipline is that an unproven instruction is not done —
and the audit found the engine's 32-bit path is currently checked only by tests its own author
wrote. Stage 5 adds PE loading on the proven x64 path. Stage 6 makes the process layer
architecture-aware and adds the 32-bit ABI.

**Tech Stack:** Rust 2024, toolchain 1.98.0; `iced-x86` (incl. `code_asm`, which accepts
bitness 16/32/64); `proptest`; `cargo-mutants`; proposed new dependency `object`.

**Spec:** this file. Grounded in four audits run 2026-09-02, every load-bearing claim of which
was re-verified independently before being written down here — see **Verified facts**.

---

## Verified facts

These were checked directly, not taken from a report. Each is the reason a task below exists.

**Audited 2026-09-05 against the tree at `d351b6b`.** Every fact below was re-run rather than
re-read; two of them are now false and are struck in place, and stale line references are
corrected. A "verified fact" that nobody re-verifies is a list, and rule 1 says a list is never
the authority.

1. **`EngineMode` is consulted in exactly three places** in all of `remu64/src`: `stack_width()`
   (~~`engine.rs:198-202`~~ → **`engine.rs:264`**), the decoder bitness
   (~~`engine.rs:586-590`~~ → **`engine.rs:691`**), and a `CodeSize::Unknown` fallback
   (~~`engine.rs:1921-1925`~~ → **`engine.rs:2566`**). Still exactly three, re-taken with
   `grep -rn "self\.mode\|engine\.mode" remu64/src/`. **Corrected 2026-09-05 (task 34): only two
   of the three are live.** iced stamps `code_size()` from the decoder's bitness, so
   `CodeSize::Unknown` never occurs on a decoded instruction and mutating that arm alone changes
   nothing observable; and `stack_width` masks the stack *pointer* rather than sizing the slot,
   which comes from iced's `stack_pointer_increment`. Everything else that differs in 32-bit mode
   differs because *iced-x86's decoder bitness* changed the `Code` variant. That design is why
   Mode32 works as well as it does, and it is also why everything mode-dependent that is **not**
   encoded in the opcode is missing.
2. **The address-size mask reads `inst.code_size()`**, which is the *decoder bitness* — iced's
   own docs call it "informational". It does not move with a `0x67` prefix. The doc comment
   directly above it claims it handles exactly that: "*32 bits in Mode32 by default, 16 bits
   under a 0x67 prefix*". **The comment is wrong about its own code.** There is no path on which
   a 16-bit mask is applied, and in Mode64 a `67`-prefixed 32-bit address is never wrapped.
   ~~**Still true, and now executed rather than argued (2026-09-05).** In `Mode64`,
   `mov rax, 0xFFFFFFF8` then `67 8B 40 10` returns
   `Err(UnmappedMemory { address: 4294967304, size: 4, kind: Read })` — i.e. it computed
   `0x1_0000_0008` instead of wrapping to `0x8`, exactly as this fact predicted.~~
   **Closed 2026-09-13 by 4B.2 (task 108).** The mask is now derived from the register class of
   the base and index, that sequence reads `[0x8]`, and it is a named case rather than a
   sentence — `remu64/tests/address_size_override_test.rs`. The same defect had a second copy in
   the VSIB gather path, which no reading of this fact would have found and which the fix's own
   search did.
3. ~~**`SYSENTER`/`SYSEXIT` have no dispatch arm** … Meanwhile CPUID leaf 1 returns EDX
   `0xBF6BFBFF`, whose **bit 11 (SEP) is set**.~~ **Half-falsified 2026-09-05 by 4B.1, which
   landed.** `SYSENTER`/`SYSEXIT` still have no dispatch arm — `grep -rn "Sysenter\|Sysexit"
   remu64/src/` returns nothing — but the CPUID half is fixed: leaf 1 EDX is now `0xBF6BF3DF`
   with **bit 11 (SEP) and bit 5 (MSR) cleared**, and `isa_surface.expected` records
   `FEATURE SEP unclaimed [CPUID.(00000001H):EDX bit 11 clear]`. The policy violation this fact
   existed to report is closed; implementing `SYSENTER` (4B.5) remains open, and restoring the
   bit is part of that item and not of this one. On 32-bit Windows `SYSENTER` **is** the
   system-call gateway (`ntdll!KiFastSystemCall`), which is why 4B.5 stays on the list.
4. **`ProcessTrait::get_architecture()` has zero callers** anywhere in the workspace. Every
   implementation returns `X64`, `ProcessArchitecture::X86` is dead, and `VMContext::new`
   hardcodes `EngineMode::Mode64` + `set_gs_base` without ever asking.
5. **`Engine::set_fs_base` has zero callers and zero tests** — the API the 32-bit TEB needs
   exists and has never been exercised.
6. **The compatibility-mode excursion works, and I ran it myself.** Selector `0x23` on this
   host: `present=true, access_rights=0x00cffb00 → S=1, code=1, DPL=3, L=0, D/B=1` — a real
   user-mode 32-bit code segment. A hand-encoded 64-bit → `jmp far 0x23:stub` → 32-bit stub →
   `push 0x33; push imm32; retf` → 64-bit round trip executed **`DAA` (opcode `0x27`, which
   cannot execute in 64-bit mode at all)** and produced the SDM's answer `0x10` from `AL=0x0A`.
   **200,000 round trips, 53 ns each, zero mismatches.** The stack pointer must be switched to
   a below-4-GiB stack across the excursion — entering compat mode truncates RSP to ESP, and
   omitting that is a crash, not a wrong answer.
7. **`pe_symbolizer` is PE32+ only and rejects PE32 loudly** (`pe_symbolizer.rs:238`, magic must
   be `0x20b` — re-checked 2026-09-05; **superseded 2026-09-22**: wave 6 task 11, `ec5f198`,
   removed the `"Not PE_64BIT"` refusal and reads the module through `PeImage` and the PDB-free
   `function_map`, so a PE32 module is symbolized too — with starts and no extents, because a
   PE32 has no `.pdata`), and reads the data directory at `opt_header + 0x70` — the
   PE32+ offset; PE32's is `+0x60`. **There is no PE *loader* anywhere in the workspace** —
   nothing maps sections, applies relocations or binds imports. `pe_symbolizer` reads symbols out
   of memory something else already mapped. **Amended 2026-09-05:** a PE *reader* has since
   appeared — `remu64-coverage/src/pe.rs`, which resolves sections, the image base and the data
   directories and **already handles both PE32 and PE32+** at their differing offsets, with a
   unit test for each. That does not make it a loader, and its own doc comment argues against
   reusing it, but it does change Stage 5.2's dependency question from two options to three; see
   `production.md`'s queue rows 6 and 7.
8. **Every `rdex` address-space constant is above 4 GiB** and unrepresentable in a 32-bit
   guest: `stack_base = 0x7fff_f000_0000` (`executor.rs:39`), `DEFAULT_HEAP_BASE =
   0x0000_7FFC_0000_0000` (`heap.rs:34`), `DEFAULT_TRAMPOLINE_BASE = 0x0000_7FFE_0000_0000`
   (`trampoline.rs:62`).
9. **The TEB offsets in `rdex` are the x64 layout**: `TEB_LAST_ERROR_OFFSET = 0x68`
   (`last_error.rs:16`; 32-bit is `0x34`) and `TEB_TLS_SLOTS_OFFSET = 0x1480` with an 8-byte
   stride (`tls.rs:20`, `:87`; 32-bit is `0xE10` with a 4-byte stride). Guest code reads these
   *through the segment register*, so a wrong offset is caught by no handler — it silently
   reads a different, live field of the TEB.
10. ~~**`i686-pc-windows-msvc` is available but not installed** — `rustup target list
    --installed` returns only `x86_64-pc-windows-msvc`. Adding it mutates the toolchain and is
    the one decision in this plan that is the user's, not mine.~~
    **Falsified 2026-09-05, measured.** Inside this repository — i.e. under the toolchain
    `rust-toolchain.toml` pins, `1.98.0-x86_64-pc-windows-msvc` — `rustup target list
    --installed` answers **both** `i686-pc-windows-msvc` and `x86_64-pc-windows-msvc`, and
    `rustc +1.98.0 --target i686-pc-windows-msvc` links an executable containing an
    `extern "stdcall"` callee whose PE machine field is `0x14c`; it runs and prints its answer.
    The x86 MSVC linker is present.
    **The caveat, because it is probably how the original reading arose:** the same build from a
    directory *outside* the repo uses the default toolchain, which does not have the target, and
    fails with "the `i686-pc-windows-msvc` target may not be installed". The correct statement is
    "installed for the pinned toolchain this repo uses", not "installed globally".
    **Consequence: Stage 6.7 is not blocked, and never was blocked on tooling.**
    ~~What stays true is the other half — until 6.7 is written the 32-bit ABI is hand-verified
    while the Win64 ABI is hardware-verified.~~ **Closed 2026-09-06.** 6.7 is written
    (`rdex/tests/win32_abi_oracle.rs`) and both halves of the 32-bit ABI now have a host
    reference: the *placement* against compiler-emitted 32-bit code run on this CPU through a
    compatibility-mode excursion, and the *argument counts* against the `_Name@N` decoration in
    the Windows SDK's x86 import libraries. The 32-bit ABI is hardware-verified.
11. **`object 0.40.0` costs exactly one crate.** Resolved and built against the pinned 1.98.0
    toolchain with `--no-default-features --features read_core,pe,std`; `cargo tree` shows
    `object → memchr 2.8.3` and nothing else, and `memchr 2.8.3` is **already in the
    workspace lock at that exact version**. Its `rust-version` is `1.85`, comfortably under
    the pin. So the dependency question for Stage 5 is settled by measurement: one crate, no
    new transitive graph, no MSRV pressure.
12. **`iced-x86`'s `code_asm` is already a `remu64` dev-dependency** (`remu64/Cargo.toml`),
    and its `CodeAssembler::new` accepts bitness 16/32/64 — so **Stage 4A needs no new
    dependency and no toolchain change at all**.

## Global Constraints

- One commit per task; every commit fmt-clean, `clippy --workspace --all-targets -D warnings`
  at zero, `REMU64_REQUIRE_AVX=1 cargo test --workspace` green; `cargo xtask gate` before push.
- `unsafe` stays denied in `src/`. `tests/` are exempt and that exemption is what makes the
  oracles possible — it is not a loophole to widen into `src/`.
- **A new host-capability oracle gets a strict-mode variable and an `xtask preflight` term**,
  in the shape `REMU64_REQUIRE_AVX` already has. A gate that goes green having skipped an
  oracle is the thing this project most needs not to believe.
- **Nothing is advertised through CPUID until it is implemented.**
- `docs/ROADMAP.md` is updated in the commit that closes an item, never in a trailing pass.

---

# Stage 3B — finish the x64 debt already in flight

Four tasks remain from `docs/plans/stage3a-debt.md`; they are unchanged and come first because
they are nearly done and they touch code the later stages rewrite.

- [x] **3B.1** `check_executable` runs twice per instruction — measure, then decide and
  document (Task 5 of the 3A plan).
- [x] **3B.2** `raw_context_arch_name`'s two ranked mutants — attempt, or record as accepted
  (Task 7). **Note:** Stage 6 makes a 32-bit `MinidumpRawContext` a real fixture rather than a
  contrivance, so this may be cheaper to close there. Decide when 3B.2 is reached.
- [x] **3B.3** The two decisions: `CowMemory` tombstones (do not implement) and the
  exit-criterion dump (keep the honest refusal) — Task 8.
- [x] **3B.4** Close the stage: prune the nine stale `worktree-agent-*` branches, run the full
  gate, update the ROADMAP, merge (Task 9).

---

# Stage 4 — a hardware oracle for 32-bit mode, and the semantics it then proves

**The ordering here is the plan's central decision, and it is deliberate.** The audit proposed
building the 32-bit oracle last. I am putting it first. The reason is this project's own
history: the ADC carry-out bug survived a fully green hand-written suite because the
implementer and the test author shared a misreading, and the differential oracle exists to
break exactly that. Writing eight 32-bit semantic fixes and *then* building the oracle would
manufacture eight more chances for the same failure. The oracle is also, as verified above,
cheap — 53 ns per excursion, no new dependency, no new toolchain, no second process.

## 4A — The Mode32 oracle

- [x] **4A.1 Move the oracle's code page into the low search.** `oracle.rs:186-196` allocates
  it at a NULL base; the compat-mode `retf` pops a 32-bit offset, so the 64-bit return
  trampoline must be addressable in 32 bits. Reuse the existing below-4-GiB walk that
  `oracle.rs:85-99` already applies to the data page.
  *(gate: the entire existing 64-bit differential suite stays byte-identically green — this
  step must change no comparison at all.)*

- [x] **4A.2 `host_supports_mode32()`, in the exact shape of `avx.rs:95-129`.** `LAR` on
  selector `0x23`, require present + `S=1` + code + `L=0` + `D/B=1`. Countable skip by default;
  `REMU64_REQUIRE_MODE32=1` turns the skip into a panic naming the test. Add the term to
  `xtask preflight` (`xtask/src/main.rs:141-175`) and the variable to the gate's test step
  (`:66-96`).
  *(gate: the unit tests feed the decision both answers, as `oracle_check` already does.)*

- [x] **4A.3 `Mode32Oracle` beside `NativeOracle`.** Mirrors `oracle.rs:216-386` with three
  differences: the instruction-bearing body is assembled with `CodeAssembler::new(32)`; only
  8 GPRs / 8 XMMs / EFLAGS / MXCSR are transferred; and it is wrapped in a fixed 64-bit
  prologue (save the full host context **to memory**, never to registers), the far jump, and a
  `retf` epilogue into a low 64-bit trampoline that restores RSP.
  *(An earlier draft of this line said the excursion "zeroes the upper halves of every GPR".
  That was over-broad and is corrected: a stub that writes **no** GPR returns them all with
  their full 64 bits intact — measured, `RAX` in as `0xAAAABBBBCCCCDDDD`, out unchanged. What
  destroys an upper half is the ordinary rule that a 32-bit write zero-extends, and the original
  measurement's stub did `mov ebx, imm32`, so it observed the write and not the switch. The
  save-to-memory discipline is required either way, because this oracle's body loads all eight
  GPRs — but the reason matters, and a wrong reason in a comment is a trap for whoever reads it
  next.)*
  *(gate met: three scaffolding self-tests. The "cannot pass by accident" property was checked
  rather than asserted — assembling the body at bitness 64 makes all three fail at assembly
  time, `iced` refusing with "The instruction can only be used in 16/32-bit mode".)*

- [x] **4A.4 The BCD roster — the first real cases.** AAA/AAS/DAA/DAS/AAM/AAD
  (`legacy.rs:70,91,109,140,166,181`). Chosen because they are exactly what `main.rs:93-99`
  names as unreachable, because a real bug lived there, because they are checked today only by
  a suite the implementer wrote, and because they are register-only — no memory operand, no
  stack, no address size. The thinnest possible stub, which is the right way to introduce
  delicate machinery.
  *(gate: each case carries a **decode-back assertion** at bitness 32 in the shape of
  `strings.rs:244-252` — assembling a Mode32 case with `CodeAssembler::new(64)` would make both
  engines agree while testing a different instruction than the case's name claims, and that is
  the one silent failure mode of this design. Plus coverage assertions in `finish`: every BCD
  case must be shown to have seen a low nibble ≤ 9 and > 9, AF clear and set, and for DAA/DAS
  an AL above and below `0x99`.)*

- [x] **4A.5 Two comparison rules this oracle needs and the 64-bit one does not.** R8-R15 and
  XMM8-15 do not exist in Mode32, so the compat stub cannot read them — the oracle transfers
  and compares 8 and 8, and *separately* asserts remu64 left the upper registers equal to
  their inputs. That second check has **no hardware counterpart** and the source must say so.
  Comparisons are masked to 32 bits via `gpr_mask_for` (`main.rs:496-507`), because nothing
  above bit 31 is architecturally defined in Mode32.

- [x] **4A.6 Extend the roster to the rest of the mode-dependent surface**, once 4A.4 has
  proven the machinery: PUSHA/POPA, the 4-byte stack width, `0x40-0x47` as INC/DEC rather than
  REX, `0xC4/0xC5` as LES/LDS rather than VEX, `0x63` as ARPL rather than MOVSXD, `mod=00
  rm=101` as absolute-disp32 rather than RIP-relative, and the address-size fallback that
  `strings.rs:578-587` records as out of reach.

**What 4A will not cover, recorded honestly:** `EngineMode::Mode16` — an exhaustive scan of all
512 RPL=3 GDT selectors found **zero** user-reachable 16-bit code segments, so this route cannot
reach it. Faulting instructions (same exclusion as today). Segment descriptors and limits —
Windows offers three user selectors, and remu64 deliberately records a CS selector without
loading a descriptor (`control_flow.rs:131-141`). The documented fallback if Microsoft ever
removes the `0x23` descriptor is WOW64 debug-context stepping, which uses only supported APIs
at ~2000× the cost.

## 4B — The semantics, each gated by 4A where 4A can reach it

- [x] **4B.1 CPUID honesty — do this first and alone.** Clear the SEP bit until 4B.5 lands.
  Advertising `SYSENTER` while it returns `UnsupportedInstruction` is the project's own
  recorded policy being broken, and detection-based 32-bit code dies on it.
- [x] **4B.2 An address-size attribute helper — done 2026-09-13 (task 108).**
  `engine::address_size_bits(inst, mode)` reads the register class of
  `memory_base()`/`memory_index()` — `RIP`/`EIP` named explicitly, then GPR64/GPR32/GPR16 — and
  falls back to `code_size()` only when the operand names neither, which is the
  displacement-only case iced has already applied the address size to. Wired into
  `Engine::effective_address` and into the VSIB path in `avx2_integer.rs`, which carried its own
  copy of the defect under a comment saying it "mirrors `effective_address`". The doc comment
  moved in the same commit and no longer describes behaviour the code does not have.
  **The gate case is `remu64/tests/address_size_override_test.rs`**, ten named cases including
  the one this row specified (`mov rax, 0xFFFFFFF8; 67 8B 40 10` reads `[0x8]`), the `LEA` half
  the fault-shaped symptom hides, the Mode32 wrap at 64 KiB and both guards against
  over-correcting. **Proved against silicon by `differential/encoding_fuzz.rs`**: the sixty-six
  refusals a default run produced for this class became sixty-six agreements with the processor,
  the entry was deleted from `KNOWN_FINDINGS`, and re-breaking the helper now reports sixty-six
  *unclassified* findings rather than an allowlisted class. The Mode32 half is **not** hardware-
  checked and says so where the cases are: a 16-bit effective address is below 64 KiB and Windows
  reserves that range, so 4A's excursion cannot point an access at it.
- [x] **4B.3 `XLAT` through `effective_address` — done 2026-09-13 (task 108), with 4B.2.**
  It needed no special case in the end: iced describes `Xlat_m8`'s implicit operand as memory
  with `base = (R|E)BX` **and `index = AL` at scale 1**, which is exactly the SDM's zero-extended
  byte, so the handler is now one `calculate_memory_address` call. That fixed three things the
  old `read_reg(RBX) + AL` could not express — the base register's width, the address-size wrap,
  and a segment prefix — and three named cases in
  `remu64/tests/address_size_override_test.rs` cover them.
- [x] **4B.4 EIP masking — done 2026-09-13 (task 113).** `Engine::ip_width()` sits beside
  `stack_width()` with the same three arms and no wildcard, and one private
  `ExecutionContext::next_ip(rip, len)` is now the only place in `engine.rs` that adds a length
  to an instruction pointer. **The row said three sites plus the RIP write; there were five.**
  The three sequential advances in `step_inner`, the running fetch address in
  `decode_instruction_with_page_boundaries` — and, one line below that fourth, a
  `page_end = page_start + PS` that is 2^64 on the last page of the address space and panics a
  debug build before the masked advance is ever reached. It is now written as
  `PS - (next_addr & (PS - 1))`, which cannot overflow. Checking for a fifth site was what the
  brief asked for and it was there, exactly as task 111's `memory.rs` one-turned-out-to-be-seven.
  **The gate case is `remu64/tests/ip_width_test.rs`**, five named cases, every one of them
  mapping a *decoy* page where the unfixed engine landed so the old behaviour is a wrong answer
  rather than an unmapped fault: the Mode32 wrap at 4 GiB, an instruction straddling it whose
  tail must be fetched from address zero, the Mode16 wrap at 64 KiB, and a Mode64 guard against
  over-correcting. The fifth reaches the overflow through a test-local `MemoryTrait` that reports
  the top page mapped — `OwnedMemory` cannot, because `region_end` refuses a region ending at
  2^64 — and it is the case that fails with `attempt to add with overflow` under two different
  injections. **Not hardware-checked and it cannot be:** the Mode32 excursion runs inside the
  test process, which has nothing at `0xFFFFFFFF` and could not survive executing at zero. SDM
  Vol. 1 §3.5 is the citation, and the file says so where the cases are.
- [ ] **4B.5 Reject `SYSCALL` in Mode32 — done 2026-09-13 (task 113). Implement
  `SYSENTER`/`SYSEXIT` — still open, and still a decision rather than an implementation.**

  **The first half landed.** `execute_syscall` now refuses outside `Mode64` with
  `EmulatorError::FaultsInUserMode("SYSCALL outside 64-bit mode (#UD): …")`, before it writes
  anything. The variant is the argued part: `UnsupportedInstruction` says *remu64 has not
  implemented this* and is one of the three `step` offers to `on_invalid`, so a consumer could
  "handle" it and carry on — which is the defect again, with a hook in it. `FaultsInUserMode`
  says *the guest would fault here*, is deliberately not offered to `on_invalid`, and is what
  `execute_iret` already answers its own `#GP` with. That choice is executed rather than
  asserted by `the_refusal_is_not_something_the_invalid_instruction_hook_can_swallow` in
  `remu64/tests/syscall_mode_test.rs`, which returns `Handled` from `on_invalid` and would go
  green on the wrong variant.

  **Which manual, given that this `CPUID` says `"RemuEmulator"`.** AMD permits `SYSCALL` in
  legacy protected mode under `EFER.SCE`; Intel does not, and SDM Vol. 2B raises `#UD` unless
  `IA32_EFER.LMA` and `CS.L` both say 64-bit mode. remu64's vendor is neither, so the project's
  own convention decides: follow the SDM.

  **`CPUID` moved with it, and this is the one bit in that whole function that reads the engine
  mode.** `CPUID.80000001H:EDX[11]` is now set only at `Mode64`, because the SDM's own footnote
  on that leaf says hardware does exactly this — SYSCALL/SYSRET are supported only in 64-bit
  mode and the flag is enumerated as 0 outside it. Leaving it set would have been 4B.1's SEP
  defect a second time. The rest of the word is a property of the processor and does not move.

  **The second half is read, agreed with, and deliberately not done.** The recommendation below
  — route `SYSENTER` to `on_interrupt` as `execute_int` does, document `IA32_SYSENTER_CS/ESP/EIP`
  as unmodelled, and restore the SEP bit only then — still looks right, and task 113 did not act
  on it because it is a design decision about whether this codebase acquires an MSR model at all,
  and that is not a decision an implementation wave should make in passing. Original text:
  *`SYSENTER` needs a decision the codebase has not made: it reads `IA32_SYSENTER_CS/ESP/EIP`
  and there is no MSR model. Recommendation: route it to `on_interrupt` as `execute_int` does,
  document that the MSRs are not modelled, and restore the CPUID bit only then.*
- [x] **4B.6 — done 2026-09-13 (task 113).** `LFS`, `LGS` and `LSS` dispatch, at all three
  destination widths, through one `execute_load_far_pointer(inst, segment)` in
  `data_transfer.rs`. The offset width comes from iced's own answer for the destination register
  rather than from a transcribed table over `Code`, so there is no wildcard arm to shadow the
  widest one — the idiom `f070a5a` removed from three other width helpers. Both memory reads
  happen before either write, because a half-applied `LSS` is the state the instruction exists to
  make impossible and there is nothing to roll back with.
  **`isa_surface.expected` moved by exactly 15 lines**: nine `CODE64` rows and six `CODE32` ones
  (there is no 64-bit destination at bitness 32), all `NoArm -> Executes`, `Executes` 4671 ->
  4686 and `NoArm` 1283 -> 1268. Nothing else in that file changed.
  **What a guest can observe was the decision**, and it is the one `MOV Sreg` and `POP Sreg`
  already made: remu64 has no descriptor table, so the selector is written and the cached base,
  limit and attributes are left alone. Three consequences are named in the handler's doc comment
  as deliberate non-behaviours rather than oversights — a null selector into `SS` is not `#GP`,
  `LSS` does not inhibit interrupts for the next instruction, and loading `GS` does not zero the
  GS base.
  **The oracle cannot compare any of it, and that is measured rather than argued.**
  `encoding_fuzz.rs`'s "writes a segment register" refusal exists *because* a sampled `LFS` was
  executed on the host and left the test process's own `FS` at `0x52` instead of `0x53`. So the
  nine rows joined `final_forms.rs`'s "segment-register loads" exemption — the exempt ceilings
  moved 126 -> 135 and 125 -> 131 with the count, the covered floors did not move, and the
  `CODE64` gap list is empty again. `remu64/tests/segment_load_test.rs` carries the five named
  cases, each with a decode-back assertion at the bitness it runs at.
  Original text:
- [ ] ~~**4B.6 `BOUND`, `LDS`, `LES`, `LFS`, `LGS`, `LSS`**~~ — all six decode cleanly at bitness
  32 and all six fall to the unsupported arm. `LSS` in particular is how any stack switch is
  written. ~~Depends on 4B.2.~~ **Unblocked 2026-09-13: 4B.2 landed.**
  **Re-scoped 2026-09-05 by production.md's X3: `BOUND`, `LDS` and `LES` are struck, and the
  breadth that put them here is measured noise.** Their 24,210 / 5,827 / 6,056 sites across 40-41
  of 43 `SysWOW64` binaries are a *linear* sweep reading switch jump tables inside `.text`: an
  absolute code address in an image based at `0x10000000` is stored as e.g. `46 79 62 10`, so a
  sweep landing on the `62` reads `bound edx, [eax]` and again four bytes later. Under a decode
  anchored on the export directory, 253 / 28 / 11 of those sites survive and every sampled survivor
  is itself inside a pointer table. `LSS`, `LFS` and `LGS` keep the item — `LSS` for the reason
  above — but note they are not evidenced by breadth either (`Lss_r32_m1632`: 8 sites in 8 files,
  **0** anchored); implement them because a stack switch needs them, not because the tail ranks
  them.
- [x] **4B.7 Mode16 stack SP preservation — done 2026-09-13 (task 113). The row's premise was
  right, and it was the least-verified of the four, so it was measured before anything was
  changed:** a `Mode16` engine with `RSP = 0xDEAD_BEEF_1234_1000` came out of one `push ax`
  with `RSP = 0x0FFE`. The SDM's `PUSH` pseudocode names `SP` at a 16-bit stack address size,
  not `ESP`, and a write to `SP` leaves the rest of the register alone.
  `write_frame_reg` was indeed the model and is now `write_stack_reg`, `pub(crate)`, and the
  engine's **single** writer of `(E/R)SP` and `(E/R)BP` at a chosen width. **Eleven sites wrote
  the stack pointer; ten were wrong** and `LEAVE`'s first half was the one that was right, which
  is what made the row writable at all. Two of the eleven, `PUSHF` and `POPF`, carried the
  *opposite* half of the same defect: they consulted `stack_width()` nowhere, so `SP` did not
  wrap at 16 bits either, and the upper half survived by accident rather than on purpose. Both
  are fixed. `Mode32` and `Mode64` are unaffected by construction — at width 4 the `ESP` arm
  zero-extends, which is what masking to four bytes and writing `RSP` already did — and a named
  case guards that. The cases are in `remu64/tests/mode16_semantics_test.rs`, including a table
  over all eleven instructions, which is the shape task 111's `memory.rs` fix recommends for a
  defect that had been copied.
  **No hardware measurement is possible and it is not for want of asking:** the stack address
  size comes from `SS.B` and there is no prefix for it, `0x23` is a `B = 1` descriptor, and 4A's
  exhaustive scan of all 512 RPL=3 selectors found no 16-bit segment. Read off the pseudocode,
  and the file says so.
- [x] **4B.8 — done (production.md P5.5/X5, 2026-09-05): documented, not built.**
  `EngineMode::Mode16` and each of its sibling variants now carry doc comments saying exactly what
  the mode does — a 2-byte stack slot with `SP` wrapping at 16 bits, 16-bit decoding, 16-bit address
  truncation, and nothing else, because those are the only places the whole engine reads
  `EngineMode` — and saying in as many words that `mov ax, 0x1234 / mov ds, ax` followed by `[bx]`
  resolves to `BX` where hardware gives `DS * 16 + BX`. `remu64/src/lib.rs` carries the same
  limitation under "What this emulator does not model", which is where a user of the crate meets it,
  and `README.md` points at both. **Corrected 2026-09-05 (task 34):** of the three reads only two
  are live — the `CodeSize::Unknown` fallback never fires, because iced stamps `code_size()` from
  the decoder's bitness — and `stack_width` masks the stack *pointer* rather than sizing the slot,
  which comes from iced's `stack_pointer_increment`. **And the whole of it is now executed** by
  `remu64/tests/mode16_semantics_test.rs`, which pins the wrong answer deliberately and says so;
  before it, all three behaviours could be changed at once with the workspace staying green.
  Current line references for the diagnosis quoted below: the segment-selector write is
  `cpu.rs:987-992` and the prefix check is `engine.rs:2576`.
  **The diagnosis below was already right and was re-verified rather than re-discovered** — it is
  the reason the decision could be taken in an hour. Original text:
- [ ] ~~**4B.8 Decide Mode16's status, in writing.**~~ Segment bases are never added except under
  an explicit prefix (`engine.rs:1931-1934`), and `mov ds, ax` sets a selector without a base
  (`cpu.rs:852-857`), so every real-mode address is off by `selector << 4`. Mode16 also has
  **zero tests anywhere** and, per 4A, no hardware oracle is reachable for it. Either commit to
  a segmentation model (3-5 days, and it is really "make Mode16 work"), or **document Mode16 as
  a flat-model-only mode on `EngineMode` and stop implying otherwise** (one hour).
  Recommendation: document. Nothing in the workspace uses Mode16, and a half-supported mode
  that looks supported is the failure this project keeps removing.

---

# Stage 5 — PE images, on the proven x64 path

Deliverable: `rdex` executes functions out of a **PE file** as well as out of a dump, x64
first, with a hardware oracle behind the loader. No 32-bit work is needed for any of it.

- [x] **5.1 Grow the trampoline region.** `TRAMPOLINE_REGION_SIZE / TRAMPOLINE_STRIDE` is
  **256 slots** today; a real EXE importing kernel32 + user32 + msvcrt exceeds that routinely.
  Make it a parameter defaulting to ~4096 slots. This gates everything after it.
  **Done, and the overrun was measured rather than asserted** (`cargo run --release -p
  remu64-coverage -- --imports`, 101 binaries): **62 of 101 exceed 256**, 28 exceed 512, 10
  exceed 1024, 2 exceed 2048 and **none exceeds 4096**. The median binary imports 331 distinct
  functions and the largest, `shell32.dll`, imports **2916** — 11.4x the old capacity. So 256
  was not a corner case, it was the common case, and 4096 covers the whole sample.
  `Trampolines::with_slots` / `WindowsEnvironment::with_trampoline_slots` are the parameter;
  the region rounds up to a whole page and `capacity()` reports the truth.
- [x] **5.2 PE parsing, section mapping, `characteristics_to_permission`.** Add `object`
  (`default-features = false, features = ["read_core", "pe", "std"]`) — verified to need no new
  transitive crates beyond `memchr`, which the lock already carries. `IMAGE_SCN_MEM_EXECUTE`
  without `MEM_READ` maps to **`READ | EXEC`**: it is the same trap `PAGE_EXECUTE` was, and the
  Windows loader itself maps such a section `PAGE_EXECUTE_READ`, so this is not a concession.
  `.bss` zero-fill where `VirtualSize > SizeOfRawData`.
  **Done as `rdex/src/pe_image.rs`.** The dependency question was re-taken with the third option
  on the table and `object` still won; the reason, and the fact that `remu64-coverage/src/pe.rs`
  stays where it is with the opposite contract, is written into that module's header rather than
  left in a report. Verified fact 11 was re-measured and holds exactly: `cargo tree` shows
  `object 0.40.0 -> memchr 2.8.3` and nothing else, and the lock already carried that memchr.
  `characteristics_to_permission` routes the three characteristic bits through the *Windows
  section-to-`PAGE_*` table* and then through `protection_to_permission`, so "PAGE_EXECUTE is
  readable on x86-64" is decided in exactly one place in the crate — the one already measured
  against the host.
- [x] **5.3 Base relocations.** Preferred base by default (an analyst's disassembler shows
  preferred-base addresses). `ABSOLUTE`/`HIGHLOW`/`DIR64`; **any other type is an error naming
  it**, never a skip — a skipped relocation is a wrong pointer that surfaces thousands of
  instructions later with nothing connecting the two.
  **Done, and the walk runs even when the delta is zero**, so an image carrying an unapplicable
  type is refused at its preferred base too rather than at whichever caller first moved it.
  Two checks stand behind it and neither needed 5.6: the same file loaded at two bases, with
  every *differing byte* required to lie inside a recorded relocation site and every site
  required to have moved by exactly the delta; and `rdex/tests/pe_image_host_oracle.rs`, which
  runs the same comparison over real system DLLs. **A finding from building that oracle:** the
  Windows loader rewrites `OptionalHeader.ImageBase` in the *mapped* header when it relocates an
  image, and `PeImage` now does the same — without it a relocated image's own header
  disagreed with where it was, which is what position-independent code reads to find itself.
- [x] **5.4 `PeProcess`, a second `ProcessTrait`.** Done in `ba2744b`. Owned `OwnedMemory` image with relocations
  applied *before* the memory is handed out — **not** in the CoW overlay, because
  `reset_for_reuse` resets the overlay to the base and would silently return an unrelocated
  image. Requires **no second `unsafe` block**: unlike the dump path, a PE image's bytes are
  ours to own. Synthetic TEB, recorded as synthetic. `captured_ranges` overridden, because the
  empty default means "nothing is protected" to the zero-filler.
- [x] **5.5 Import binding to the INT3 trampolines.** Done in `ba2744b`. `bind_pe_imports()` after
  `install_windows_environment` — the environment does not exist at load time, so this cannot
  happen in `PeProcess::open`. Every import gets a trampoline, including unimplemented ones
  (via `declare`), so the load succeeds and the failure happens at the **call site** naming the
  API. A null IAT slot would make the guest take an error path and produce a confidently wrong
  answer whose cause appears nowhere — the same argument `loader.rs:19-25` already makes.
- [x] **5.6 The PE-load oracle.** Done in `8fe78b0`. `LoadLibraryExW` the same fixture and compare the OS's mapped
  image against `PeProcess` — bytes, and page permissions via `VirtualQuery`. Windows-gated
  skip + `RDEX_REQUIRE_PE_ORACLE=1`.
  *(what it does **not** prove: it compares the loaded image, not the run. The IAT is the one
  region that must be excluded from the byte comparison — the OS bound it to real kernel32
  addresses, we bound it to trampolines — and it is the region most likely to be wrong, so
  import binding needs its own separate gate. And the oracle must assert the OS **accepted**
  the fixture; a `LoadLibraryExW` that fails and is treated as a skip proves nothing while
  looking green.)*

**Non-goals, stated plainly and up front:** no dependent DLLs are loaded; no CRT init, no
`DllMain`, no TLS callbacks run automatically (they are parsed and exposed, so a caller may run
one deliberately — `PeImage::tls_directory`, at the image's **own** width, since production item
X6; before X6 nothing parsed them at any width and this clause described a capability that did not
exist); no SEH/VEH dispatch or unwinding — but see the `FS:[0]` carve-out X8 landed,
below; no delay-load; no .NET/CLI images (a non-zero COM descriptor is refused naming it); and
this is not a sandbox.

**"No PEB" was a non-goal here and is no longer true.** Production item **X8** landed
`rdex/src/peb.rs`: a synthetic PEB behind the synthetic TEB, architecture-aware, with the eight
fields the 101-binary sample measured as reached (`remu64-coverage --peb`) modelled and a stated
reason for each, and **every other field refused by name** rather than answered with a zero. It
had to land here rather than in Stage 7 because without it the *same function* reached from a
dump and from a PE gave different answers, which is the disagreement the finish-line 2×2 exists
to prevent. `rdex/tests/peb_cross_format_oracle.rs` is that comparison.

The one exception-handling carve-out that came with it: a 32-bit `__try` **prologue** writes
`FS:[0]` and its epilogue restores it with no exception involved, so `NtTib.ExceptionList` holds
`0xFFFFFFFF` at 32 bits (and the zero Windows leaves at 64). That is ordinary entry and exit, not
dispatch, and dispatch remains a non-goal.

---

# Stage 6 — the 32-bit process layer

- [x] **6.1 Make architecture a fact the crate reads.** Done in `4b585d9`. `get_architecture()` becomes an honest
  read of the dump's system-info stream / the PE's optional-header magic × `FileHeader.Machine`
  (disagreement is an error, not a preference), and becomes the value everything branches on.
  Nothing else in this stage can be done first, because there is currently no correct answer to
  branch on.
- [x] **6.2 Architecture-aware `VMContext` + an `AddressSpaceLayout`.** Done in `4b585d9`. `Mode32` + `set_fs_base`
  for X86 — **the first caller and first test `set_fs_base` has ever had** — versus `Mode64` +
  `set_gs_base` for X64. Every address-space constant (stack, heap, trampoline) becomes part of
  a layout chosen by architecture; the 32-bit band sits below `SharedUserData` at `0x7FFE0000`
  and above a typical `0x00400000` image base.
- [x] **6.3 TEB layout by architecture.** Done. The offsets are a `TebLayout` chosen by
  `ProcessArchitecture` (`rdex/src/winapi/teb.rs`), reached from `AddressSpaceLayout::teb_fields`
  so the band and the shape come from one architecture, and the old `TEB_*_OFFSET` constants are
  gone. **The numbers were measured, not taken from this list:** `rdex/tests/wow64_host_oracle.rs`
  builds an `i686-pc-windows-msvc` probe, runs it, and has it search its own TEB for sentinels
  written through the real `SetLastError`/`TlsSetValue`. That confirmed `0x34`, `0xE10`, stride 4,
  and 64 inline slots — and sharpened this item's own claim: in a 32-bit process, immediately
  after a sentinel went through `SetLastError`, `TEB+0x68` reads back **zero**. A `GetLastError`
  at the x64 offset reports `ERROR_SUCCESS` after a failure. `TEB+0x1480` is `MEM_COMMIT` there
  too, so an 8-strided TLS read succeeds as well.
  *(What is **not** closed: the out-parameter widths of the handler set — `SYSTEM_INFO`,
  `MEMORY_BASIC_INFORMATION`, `CRITICAL_SECTION`, `GetModuleHandleExW`'s `HMODULE*`. None is
  reachable from a 32-bit guest until 6.6 gives the trampoline a 32-bit return address, and each
  is named in a doc comment or in `.superpowers/sdd/production/task-54-report.md`.
  `winapi/memory.rs`'s `PVOID*`/`PSIZE_T` **is** fixed, and is the one part of 6.3 that has no
  test, for the same reason.)*
- [x] **6.4 32-bit thread contexts** — done: 8 GPRs, 8 XMMs, the FXSAVE image from
  `CONTEXT.ExtendedRegisters` rather than `float_save`, and `ThreadContext::gprs`/`xmms` hand back
  only the registers the architecture has rather than eight invented zeroes. The
  `apply_thread_context` FS/GS branch landed in the same change, as 6.2 recorded at that line that
  it must. ~~Closes 3B.2's mutants as a side effect.~~ **False, checked:** 3B.2's mutants are in
  `remu64`'s own FXSAVE/XSAVE implementation, and nothing in this stage touches `remu64/src`;
  `rdex::thread_context::read_fxsave` shares no code with the engine.
- [x] **6.5 Outbound marshalling: `Abi::{Cdecl32, Stdcall32, Thiscall32, Fastcall32}`.** Done,
  in `rdex/src/win32_call.rs` — a sibling of `setup_fastcall`, whose body is unchanged except
  for one arm that **refuses** the two new `ReturnKind`s by name. `Win32Argument` is its own
  enum with a `TryFrom<ArgumentType>` that refuses `FName`/`FString` rather than converting
  them, and refuses a value too wide for a 4-byte slot rather than truncating it.
  `FunctionExecutor::execute_win32_function` enforces
  `esp_after == entry_esp + 4 + expected_callee_pop` on **every** 32-bit call, so the free
  independent check is not a test's option but the path's own gate.
  **One item on this list was wrong and the oracle found it:** the hidden return pointer does
  **not** sit in a different place in each convention. It is the first stack slot in all four —
  `rustc` and `cl.exe` 14.52 agree, both for `__fastcall` (declared arguments keep ECX/EDX and
  the callee's `ret 4` pops the pointer's slot alone) and for `__thiscall` (`this` keeps ECX).
  What differs between the four is only *who pops that slot*. See the block comment in
  `setup_win32_call`.
  **One of the four is implemented but unexecuted by any test:** `extern "thiscall"` is unstable
  on the pinned 1.98.0 toolchain, so no fixture can be emitted for `Abi::Thiscall32`. Its rules
  (`this` in ECX, hidden pointer in the first stack slot, callee pops the stack part) were
  measured by hand against `cl.exe` 14.52 and recorded in `win32_call.rs` — which is the same
  standing 6.3's out-parameter widths have, and it is **hand-verified, not hardware-verified**.
  Closing it needs either a stable `thiscall` or a `cl.exe`-built fixture, and until then the
  "the 32-bit ABI is hardware-verified" sentence carries this exception.
  ~~A
  sibling of `setup_fastcall`, not a generalization of it — the Win64 path is the only one with
  a hardware oracle behind it, and rewriting it to be "generic" for the sake of an unproven
  path puts proven code at risk. The details that are each a live bug otherwise: 4-byte slots
  and no shadow space; a **double is always on the stack** (there is no SSE argument register in
  32-bit MSVC); the register bank is a **cursor**, not an index, because ECX/EDX are consumed
  only by eligible arguments; `ReturnKind` gains `InRegisterPair` (EDX:EAX) and `OnFpuStack`
  (ST(0)), which Win64 must **reject** rather than silently mishandle; aggregates are passed
  **by value, copied inline**, so `FName`/`FString` are the wrong marshalling and must be
  refused rather than auto-converted; and the hidden return pointer sits in a different place
  in each of the four conventions.~~
  *(a free independent check: under a callee-pop convention the callee's own `ret imm16`
  encodes **its** view of the argument-area size. Assert `esp_after == entry_esp + 4 +
  expected_callee_pop` and a caller/callee disagreement is caught by the machine rather than by
  a hand-written expectation. Win64 cannot provide this.)*
- [x] **6.6 Inbound: the 32-bit trampoline.** Done. `service_trampoline` now takes all four of
  its 32-bit-dependent decisions from the guest's architecture — a **4-byte** return address, a
  4-byte move of ESP, `CallAbi::Stdcall32` (an empty register bank and 4-byte slots from
  `[ESP+4]`, not RCX/RDX/R8/R9), EAX rather than RAX for the result — **and it pops the
  callee's arguments**.
  The count is a **required parameter of `register`**, not a lookup with a default:
  `register(name, ShimAbi, handler)`, written beside the handler whose signature it came from.
  `ShimAbi::Stdcall { argc }` pops `4 * argc`; `ShimAbi::Cdecl` pops nothing and carries no
  count, because under `__cdecl` there is no count that can be wrong and an unchecked number
  beside checked ones is worse than none. All 126 registrations are checked against the host —
  see 6.7.
  *(gate: the ESP check, not the return value. `rdex/tests/win32_abi_test.rs` measures the drift
  **from inside the guest** — the body records ESP, calls the import, and reports the
  difference — for every arity the shim set contains, and a handler deliberately registered one
  argument short must leave the guest exactly four bytes down.)*
- [x] **6.7 The 32-bit ABI oracle.** Done, in `rdex/tests/win32_abi_oracle.rs`, and the design
  below is the one that was built — no child process, no IPC. Two halves, because the two
  claims have different kinds of answer:
  - **Placement**, against compiler-emitted 32-bit code: `rdex/tests/win32_fixture/callee32.rs`
    is cross-compiled by one `rustc` invocation (~0.6 s, no cargo, no dependency), mapped by
    `PeImage` — Stage 5's own loader — at one address in **both** worlds, and ten callees are
    run twice: under `remu64` in `Mode32` through the real `execute_win32_function` path, and on
    this CPU through a compatibility-mode excursion in which a compiler-emitted *driver* in the
    same image places the arguments. The nine cover four integers, an interleaved `double`, a
    `float`, the `__fastcall` cursor and its integer-only twin, an `__int64` return in EDX:EAX,
    a `double` return in ST(0), and a 16-byte aggregate return under two conventions. Each also
    compares `expected_callee_pop` against the immediate the **compiler** put on the callee's
    own `ret`.
    *(`PeProcess` is not used: it refuses a PE32 image on purpose until X6. What the plan asks
    for is the bytes, and `PeImage` gives them.)*
  - **The argument counts**, against Microsoft's own decoration: a 32-bit `__stdcall` symbol is
    `_Name@N` with `N` the argument area **in bytes**, and the Windows SDK's x86 import
    libraries carry what Microsoft compiled. The test asks a live `WindowsEnvironment` for
    `registered_abis()` — nothing is transcribed — and checks all of it: **92 `__stdcall`
    counts and 34 `__cdecl` classifications confirmed against 1,390 import libraries, 0
    unresolved.** Ratchets both ways: zero-cap on `__stdcall` names whose decoration could not
    be found, floors under both confirmed counts.
  `RDEX_REQUIRE_WIN32_ABI_ORACLE=1` turns each of its three possible skips into a failure
  naming which capability is missing, and `cargo xtask gate` sets it.
  ~~The Win64 oracle's method cannot transfer: a 64-bit test
  binary contains no 32-bit compiler-emitted code to lift, and `extern "stdcall"` on x86-64 is
  an alias for the C ABI. **The design proposed here is better than a child process and IPC:**
  cross-compile a small `i686-pc-windows-msvc` fixture crate once, then **lift its callee bytes
  out of that PE using Stage 5's own loader**, run them under remu64 in `Mode32`, and produce
  the native reference by running the same bytes through **Stage 4A's compatibility-mode
  excursion**. No child process, no IPC, no state-transfer protocol duplicated into a second
  binary — and it joins the two halves of this plan rather than adding a third mechanism.
  *(~~**This is the one step that needs the user's decision**: it requires
  `rustup target add i686-pc-windows-msvc`, which mutates the toolchain.~~ **Falsified
  2026-09-05 — see Verified fact 10.** The target is already installed for this repo's pinned
  toolchain and links and runs a 32-bit executable, so nothing blocks this step; it is simply
  unwritten, and should be scheduled like any other task. What stands unchanged: until it lands,
  the tree must state that the 32-bit ABI is hand-verified while the Win64 ABI is
  hardware-verified, and that these are not the same claim.)~~*
  **Landed 2026-09-06: the 32-bit ABI is hardware-verified, and the tree says so.**

---

---

# Stage 7 — the devirtualization workbench

**Why this is in the plan and not a side quest.** Devirtualizing a VM-obfuscated binary
(VMProtect and its relatives) is *the* use for which a correct emulator beats a fast one: you
run one VM handler with known inputs, take the state delta, and infer what that handler means.
If the delta is wrong in one flag, the lifted IR is wrong everywhere that handler appears. The
project already has the expensive half of this — semantics proven against silicon — and the
32-bit work in Stage 4 is directly on the critical path, because 32-bit VMP samples outnumber
64-bit ones. What is missing is the cheap half: the surfaces such a sample probes, and a record
of the delta a consumer can actually read.

Every claim below was checked against the code before it was written down.

## What already exists, and is better than expected

- **`Engine::context_save()` / `context_restore()`** (`engine.rs:172-176`) over a `Clone`
  `CpuState` — snapshot and rollback are already there. With `CowMemory::reset_to_base()` the
  "run this block a hundred times with different inputs" loop needs no new primitive.
- **The TSC is already deterministic and already anti-debug-aware.** `CpuState::tsc`
  (`cpu.rs:353`) advances a fixed `TSC_TICKS_PER_READ` per read and is settable directly; the
  doc comment records that it *used* to return the host clock and why that was wrong — a trace
  branching on the TSC took a different path run to run, and the deltas looked exactly like
  single-stepping. This is the design an anti-debug check should meet, not a gap.
- **A structured trace type exists** — `TraceEntry { address, size, cpu_state, was_skipped }`
  and `TraceResult` (`remu64-tui/src/tracer.rs:143-162`). Two problems: it lives in the **TUI
  crate**, so nothing else can use it, and it records **no memory accesses** — which for handler
  inference is half the delta.
- **A memory protocol server already runs.** `remu64-tui --tcp-port N` binds
  `127.0.0.1:N` and answers `ProtocolMessage::{ReadRequest, WriteRequest}` against emulated
  memory (`remu64-tui/src/protocol_server.rs:54-60`). The bridge is not missing; it points the
  other way.
- Twelve hook points including `on_mem_post_read` (`hooks.rs:306`), which hands back the value
  a read produced — exactly what a delta recorder needs.

## The actual gaps

- **`CPUID` is a fixed table with no override** (`system.rs:8`), and leaf 0 returns the vendor
  string **`"RemuEmulator"`** — an immediate anti-VM tell. There is no `on_cpuid` hook.
- **`RDTSC`/`RDTSCP` have no hook** either. The counter is settable, but the *increment* is a
  crate constant, so a consumer cannot model a particular timing profile or make one specific
  pair of reads show one specific delta.
- **`RDRAND`, `RDSEED`, `RDMSR`, `WRMSR`, `RDPMC` are unimplemented** — verified, no dispatch
  arm for any of them.
- ~~**There is no PEB.**~~ **Closed by production item X8** (`rdex/src/peb.rs`). A PE-loaded
  process now gets a synthetic PEB behind its synthetic TEB, placed by
  `AddressSpaceLayout::peb()` and read at the guest's own offset (`GS:[0x60]` / `FS:[0x30]`).
  `BeingDebugged` and `NtGlobalFlag` — the classic packer checks — are **modelled and both
  zero**, and the reason is in the code: nothing is debugging the guest, and the `0x70` heap
  flags a debugger's presence sets would be a claim about tail/free checking `winapi/heap.rs`
  does not do. `ImageBaseAddress`, `ProcessHeap`, `NumberOfProcessors`, `BitField`,
  `InheritedAddressSpace` and `ReadImageFileExecOptions` are modelled too; the field set was
  chosen by `remu64-coverage --peb` over the same 101-binary sample, not by transcribing a
  header. **Everything else — `Ldr`, `ProcessParameters`, the activation-context fields —
  fails the run naming the field** rather than reading a synthesized zero, which is the half of
  this gap that mattered most.
- **No `MemoryTrait` implementation speaks the protocol**, so the emulator cannot run *against*
  an external memory view; and the protocol has no way to ask for permissions or to distinguish
  unmapped from denied (`ProtocolMessage`'s error channel is a bare `String`).

## 7A — Make the anti-analysis surfaces answerable

- [x] **7A.1 `on_cpuid` and `on_rdtsc` hooks** — done 2026-09-07, `c9c7e43` (see `production.md` P4.3)., returning `Option<...>` where `None` means
  "use the built-in behaviour", so every existing `HookManager` keeps working unchanged.
  **The default stays honest.** `"RemuEmulator"` is not a bug to fix — the emulator *is* an
  emulator, and this project does not advertise what it has not implemented. Presenting
  `GenuineIntel` becomes the **consumer's explicit act**, through a hook, the same way
  `ZeroPageFiller` makes invented zeroes an opt-in that records what it invented. A default
  that lied would be this project's own rule broken for convenience.
  *(gate: a guest executing `CPUID` leaf 0 and `RDTSC` under a hook that answers gets the
  hook's answer; under no hook gets today's answer byte-for-byte — the existing `cpuid_test`
  must pass unchanged.)*
- [ ] **7A.2 `RDRAND`/`RDSEED`** through the same shape — a hook, defaulting to a deterministic
  sequence rather than host entropy, for the same reproducibility reason the TSC already
  documents. CF must be set on success as the SDM requires, and the CPUID bits stay *off* until
  this lands.
- [x] **7A.3 A synthetic PEB** with `BeingDebugged`, `NtGlobalFlag` and the heap flags,
  reachable from the TEB at the architecture's offset, values chosen by the consumer and
  recorded as synthetic. Depends on Stage 6.3, which makes the TEB layout architecture-aware.

  **Landed early, as production item X8** (`rdex/src/peb.rs`), because it turned out to be a
  Phase 2 dependency rather than a Stage 7 nicety: without it the *same function* reached from a
  dump and from a PE gave different answers. Two departures from the sketch above, both
  deliberate:

  - **The values are not "chosen by the consumer".** `BeingDebugged` and `NtGlobalFlag` are read
    by exactly the code this tool exists to analyse, so what they say is a decision about what
    remu64 pretends to be, not a knob. Both are **zero**, and the argument is in the module doc:
    nothing is debugging the guest, and the `0x70` heap flags a debugger's presence sets would be
    a claim about tail/free checking `winapi/heap.rs` does not do. If a consumer-settable variant
    is ever wanted, it should arrive with a reason for each value, not as a builder method.
  - **Which fields exist was measured, not listed.** `remu64-coverage --peb` ranks every PEB
    offset shipped code dereferences over the same 101-binary sample. Eight fields are modelled;
    everything else — including `Ldr` and `ProcessParameters`, which rank *high* — **fails the run
    naming the field** rather than reading an invented zero.

  Still open from 7A's own perspective: nothing here is settable, and 7A.1's `on_cpuid`/`on_rdtsc`
  hooks are unaffected.

## 7B — A state-delta record, in `remu64`, checked against the engine

- [x] **7B.1 Move the structured trace out of the TUI and give it memory accesses.** — done 2026-09-07, `fda7e23`: `remu64/src/trace.rs::DeltaRecorder` (see `production.md` P4.3). A recorder
  built on the existing hooks: `on_code` for the instruction, `on_mem_post_read` for reads with
  their values, `on_mem_write` for writes. Per instruction it records RIP, the encoded bytes,
  the **register and flag writes as a diff** against the previous state, and every memory access
  as `(address, size, value)`.
  **A diff, not a snapshot, and that is a decision:** a `CpuState` is ~700 bytes and a VMP
  handler trace is millions of instructions, so snapshots-per-instruction is the wrong shape for
  the one consumer this is for. `remu64-tui` keeps its snapshot machinery, which it needs for
  time-travel; this is a different artefact for a different job.
  *(gate, and it is oracle-shaped rather than hand-written: take `context_save()` before the
  run, replay the recorded deltas onto it, and require **bit-equality** with `context_save()`
  after. A recorder that drops a write, records the wrong width, or misses a flag fails. Run it
  over the differential oracle's own case roster so the inputs are the ones already known to
  separate right from wrong.)*
- [ ] **7B.2 A stable serialized form** for that record, so a Ghidra script or a lifter consumes
  it without linking Rust. Recommendation: newline-delimited JSON — greppable, streamable, and
  it costs no dependency in `remu64` if the serializer lives in the consumer crate.

## 7C — The handler experiment loop, as primitives and one example

- [ ] **7C.1** `context_save`/`restore` + `reset_to_base` + 7B already compose into "run
  `[start, end)` N times with varied inputs and collect the deltas". Ship **the primitives and
  one worked example**, not a devirtualization framework. Inferring a handler's semantics from
  its deltas is the consumer's problem and a research one; pretending otherwise would put a
  half-built lifter in a crate whose job is to be right about x86.

## 7D — The bridge that points the other way

- [x] **7D.1 `RemoteMemory`, a `MemoryTrait` over the protocol.** — done 2026-09-07, `d55254e` (`remu64-protocol/src/client.rs`). Then
  `CowMemory<RemoteMemory>` means *emulate against the analysis tool's own view of memory, and
  never write back to it* — reads go out over TCP, every write lands in the overlay. This reuses
  the entire existing stack and adds one adapter.
- [ ] **7D.2 The protocol needs two things first.** A permissions query, because
  `MemoryTrait::permissions` is required and `RemoteMemory` cannot answer it today; and an
  error channel that distinguishes **unmapped from denied**, because `ProtocolMessage`'s bare
  `String` collapses exactly the distinction Stage 2 spent a task separating (`CowMemory`
  conflating the two shadowed a live region). A remote memory that answers "denied" as
  "unmapped" would reintroduce that bug across a socket.

## 7E — Self-modifying code

- [x] **7E.1** — done with the decode cache (P4.1, 2026-09-11): the SMC invalidation gate is `remu64/tests/decode_cache_test.rs`. VMP rewrites its own bytecode, so when the Stage 3B decode cache lands its
  invalidation is not a nicety — it is what makes this workload correct at all. The cache's gate
  must include a **VMP-shaped** case: execute a block, rewrite it through `write_code`, execute
  it again, and require the new semantics. This is recorded here so the cache's author inherits
  the requirement rather than discovering it.

## What Stage 7 deliberately does not do

No SEH/VEH dispatch, no unwinding, no dependent DLLs, no CRT init — the Stage 5 non-goals apply
unchanged. No symbolic execution and no lifter. And no claim that a hostile program cannot tell
it is being emulated: the goal is a **right answer**, not an undetectable one. A sample that
checks something unmodelled will fail loudly and name it, which is the useful outcome.

---

## The claim this plan is allowed to make at each point

**Corrected 2026-09-05.** The 32-bit column used to say a bare "hardware" from Stage 4A onward.
That reads across from "an oracle case exists for this mode" to "this mode is proven", and the
census does not support it: 290 of 2,257 `CODE32` `Executes` rows are oracle-covered, against
2,271 of 2,402 at `CODE64`. `production.md`'s own claim table says "hardware where the modes
differ; dispatched-only elsewhere", and the two files disagreeing about the same claim is exactly
the defect this pass exists to remove — so this one now matches it. **Do not read a number out of
this table**; the census prints both, floored, on every run.

| after | 64-bit ISA | 32-bit ISA | Win64 ABI | Win32 ABI | dumps | PE |
| --- | --- | --- | --- | --- | --- | --- |
| before Stage 4 | hardware | author's own tests | hardware | — | yes | no |
| **now (Stage 4A complete)** | **hardware for 2271 of 2409 `CODE64` encodings** — 131 carry a written "no case can be written" argument, and the `CODE64` gap list, empty when this row was written, now holds P1.14's seven XSAVE-family rows | **hardware where the modes differ** — the BCD adjusts, INC/DEC-vs-REX, ARPL-vs-MOVSXD, absolute-disp32-vs-RIP-relative, SALC, the string address-size fallback, the 4-byte stack slot, PUSHA/POPA and the counter branches. **Dispatched-and-asserted elsewhere**, which is most of it | hardware | — | yes, x64 only | no |
| Stage 4 | hardware, complete | as above, plus 4B's semantics | hardware | — | yes, x64 only | no |
| X9 | hardware, complete | **hardware, or a checked twin-coverage classification that is counted separately and never called covered** | hardware | — | yes, x64 only | no |
| Stage 5 | hardware, complete | as X9 left it | hardware | — | yes, x64 only | **yes, x64, hardware-checked** |
| Stage 6.6 | hardware, complete | as X9 left it | hardware | **hand-written** | yes, both widths | x64 bytes **and page rights** hardware-checked; **x86 bytes and relocations hardware-checked, page rights not** — production item X6, and the two halves are not one claim |
| Stage 6.7 | hardware, complete | as X9 left it | hardware | **hardware** | yes, both widths | as above |
