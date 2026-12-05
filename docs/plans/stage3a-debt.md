# Stage 3A — the debt Stage 2 measured

> **For agentic workers:** REQUIRED SUB-SKILL: `superpowers:executing-plans` (inline) or
> `superpowers:subagent-driven-development`. Steps use `- [ ]` for tracking.

> **STATUS: COMPLETE and merged to `main` (2026-09-02).** Every task in this plan landed; see
> `docs/ROADMAP.md` section 3A for what each one closed and how it was gated. The per-*step*
> checkboxes below were never ticked because execution ticks tasks rather than steps - they are
> a record of how the work was planned, not a list of anything outstanding.
> **The live queue is `docs/plans/production.md`** (banner extended 2026-09-05); this file is
> history, not backlog, and its 42 unticked step boxes should not be read as open work.

**Goal:** pay down the eight items of measured debt Stage 2 recorded, before the Stage 3B
decode cache rewrites the very code Stage 2 learned to check.

**Architecture:** three of these are real ABI bugs in `rdex` (a call that is marshalled
wrongly is a wrong answer delivered confidently, which is the shape this project keeps
removing); two are honesty problems in `remu64`'s fetch path; one is a hot-path algorithm;
two are test-coverage holes that mutation testing found and named. Every ABI fix is gated by
the **Win64 differential oracle**, never by a hand-written expectation, because the oracle
compares against `rustc`'s own placement and cannot drift with the implementation.

**Tech Stack:** Rust 2024, toolchain 1.98.0; `iced-x86`; `proptest` (dev-dep, `remu64`);
`cargo-mutants` 27.1.0 (developer tool, not a dependency).

**Spec:** `docs/ROADMAP.md` section "Stage 3 — Performance, and the debt Stage 2 named",
subsection 3A. Measurements behind it:
`.superpowers/sdd/stage2-hardening/task-h3-report.md`.

## Global Constraints

- Branch: `feat/stage3a-debt`, off `main` at `f8b7956`. One commit per task.
- Every commit: `cargo fmt --all` clean, `cargo clippy --workspace --all-targets -- -D warnings`
  zero warnings, `REMU64_REQUIRE_AVX=1 cargo test --workspace` green. Before push:
  `cargo xtask gate` (~220 s).
- `unsafe` stays denied in `src/`. `remu64`/`remu64-protocol`/`remu64-tui` are
  `#![forbid(unsafe_code)]`; `rdex` is `#![deny]` with exactly one allowed block. `tests/`
  are exempt — the oracles JIT and call host code, which is the point of them.
- Follow the SDM / the Microsoft x64 ABI, not what the host happens to do.
- Documentation travels with the code: `docs/ROADMAP.md` is updated in the same commit that
  closes an item, never in a trailing docs pass.
- Baseline to beat, from `main` at `f8b7956`: **110 test binaries, 1180 tests, 0 failures**.

---

## Task 1 — `rdex` can pass an `f32`

**Why:** `ArgumentType::Float(f64)` is the only float carrier. A callee declared
`float f(float)` reads the low 32 bits of XMM0 with `movss`; handing it `Float(x as f64)`
puts an `f64` bit pattern there, whose low 32 bits are the bottom of a mantissa. There is no
correct way to call such a function today.

**Files:**
- Modify: `rdex/src/fastcall.rs` — `ArgumentType`, `ArgumentSlot`, `to_bits`, `setup_fastcall`.
- Test: `rdex/tests/win64_abi_oracle.rs` — new `flt32` arm in `both_ways!`, new callees.

**Interfaces:**
- Produces: `ArgumentType::Float32(f32)`.
- Consumes: nothing.

- [ ] **Step 1: extend the oracle's value-list macro and add the failing callees.**
  In the `both_ways!` macro add the two arms:

  ```rust
  (@native flt32 $value:expr) => { black_box($value) };
  (@guest  flt32 $value:expr) => { ArgumentType::Float32($value) };
  ```

  Add callees beside the existing `two_doubles` / `six_doubles`, each folding argument `i`
  through the position-specific mixer so a swap is visible:

  ```rust
  /// Four `float`s, one per SSE argument register, folded position-sensitively.
  extern "win64" fn four_floats(a: f32, b: f32, c: f32, d: f32) -> u64 {
      bits32(a).wrapping_mul(MIX_0)
          ^ bits32(b).wrapping_mul(MIX_1)
          ^ bits32(c).wrapping_mul(MIX_2)
          ^ bits32(d).wrapping_mul(MIX_3)
  }

  /// Six `float`s: the last two are stack arguments, spilled as 4 bytes in an
  /// 8-byte slot, which is the half of the rule registers cannot test.
  extern "win64" fn six_floats(a: f32, b: f32, c: f32, d: f32, e: f32, f: f32) -> u64 { ... }

  /// Mixed widths at adjacent positions: a `float` must not be widened and a
  /// `double` must not be narrowed just because they share the SSE bank.
  extern "win64" fn float_double_float_double(a: f32, x: f64, b: f32, y: f64) -> u64 { ... }
  ```

  `bits32` is an `#[inline(always)]` `transmute::<f32, u32> as u64`, written the way the
  file's existing `bits` helper is: `f32::to_bits` is `#[inline]`, not `#[inline(always)]`,
  and becomes an out-of-line call in the debug profile, which `callee_code` rejects.
  Add the tests that run each `both_ways!` and compare native against `guest_rax`.

- [ ] **Step 2: run them and watch them fail.**
  `cargo test -p rdex --test win64_abi_oracle`
  Expected: compile error, `ArgumentType::Float32` does not exist.

- [ ] **Step 3: add the variant and the slot.**

  ```rust
  pub enum ArgumentType {
      Integer(u64),
      Float(f64),
      /// A 32-bit `float`. Distinct from [`Float`](Self::Float) because Win64
      /// passes a `float` as its own 4-byte pattern in the low half of the SSE
      /// register: a callee reads it with `movss`, so an `f64` written there is
      /// read back as the bottom of a mantissa, not as the number.
      Float32(f32),
      Pointer(u64),
      FName(FName),
      FString(FString),
  }

  enum ArgumentSlot {
      Int(u64),
      Float(f64),
      Float32(f32),
  }
  ```

  `to_bits` gains `ArgumentSlot::Float32(v) => v.to_bits() as u64` — zero-extended, because
  the stack slot is 8 bytes wide and the upper 4 are the caller's to define.
  The register arm writes `xmm_write(SSE_REGISTERS[index], v.to_bits() as u128)`.
  Extend `setup_fastcall`'s doc comment to name the new variant.

- [ ] **Step 4: run the oracle.**
  `cargo test -p rdex --test win64_abi_oracle` → PASS.

- [ ] **Step 5: full gate + commit.**
  `cargo fmt --all && cargo clippy --workspace --all-targets -- -D warnings && REMU64_REQUIRE_AVX=1 cargo test --workspace`

  ```bash
  git add rdex/src/fastcall.rs rdex/tests/win64_abi_oracle.rs docs/ROADMAP.md
  git commit   # tick the 3A f32 box in docs/ROADMAP.md in this same commit
  ```

---

## Task 2 — `rdex` can return a struct by value

**Why:** Win64 returns any aggregate that is not exactly 1, 2, 4 or 8 bytes through a hidden
pointer the *caller* allocates and passes in RCX — which shifts every declared argument one
position right. `setup_fastcall` takes a value list with no return-type information and has
no such concept, so a dumped function returning an `FString`- or `FVector`-shaped type is
called with all its arguments in the wrong registers. A Stage 2 reviewer ranked this the
likely next bug; the crate's own worked example calls exactly such functions.

**Files:**
- Modify: `rdex/src/fastcall.rs` — new `ReturnKind`, new `MarshalledCall`, `setup_fastcall`.
- Modify: `rdex/src/executor.rs:218` — `execute_function`, plus the new return-slot API.
- Modify: `rdex/src/lib.rs` — re-exports.
- Test: `rdex/tests/win64_abi_oracle.rs`, `rdex/tests/win64_abi_test.rs`.

**Interfaces:**
- Consumes: `ArgumentType` (Task 1).
- Produces:

  ```rust
  pub enum ReturnKind { InRegister, ViaHiddenPointer { size: usize } }
  impl ReturnKind { pub fn for_aggregate(size: usize) -> Self; }

  pub struct MarshalledCall {
      pub struct_addresses: Vec<u64>,
      pub fstring_addresses: Vec<u64>,
      /// Address of the caller-allocated return slot, for
      /// `ReturnKind::ViaHiddenPointer` only.
      pub return_slot: Option<u64>,
  }

  CallingConvention::setup_fastcall(
      vm_context: &mut VMContext, args: Vec<ArgumentType>,
      return_address: u64, return_kind: ReturnKind,
  ) -> Result<MarshalledCall>

  FunctionExecutor::execute_function_with_return(
      &mut self, function_address: u64, args: Vec<ArgumentType>, return_kind: ReturnKind,
  ) -> Result<()>
  FunctionExecutor::read_return_struct(&mut self) -> Result<Vec<u8>>
  ```

  `setup_fastcall`'s signature and return type change deliberately, as `FaultOutcome` did in
  Stage 2 T11: a shim that guesses the return kind would reintroduce the bug silently.
  `execute_function` keeps its signature and forwards with `ReturnKind::InRegister`.

- [ ] **Step 1: write the failing oracle tests.**
  In `win64_abi_oracle.rs`, beside the existing repr structs:

  ```rust
  /// 16 bytes: too wide for RAX, so Win64 returns it through the hidden
  /// pointer and every declared argument shifts one register right.
  #[repr(C)]
  #[derive(Clone, Copy, PartialEq, Eq, Debug)]
  struct Wide16 { lo: u64, hi: u64 }

  /// 4 bytes: returned *in RAX*. The argument positions must NOT shift — the
  /// half of the rule a size-only test would get wrong in the safe direction.
  #[repr(C)]
  #[derive(Clone, Copy, PartialEq, Eq, Debug)]
  struct Narrow4 { v: u32 }

  extern "win64" fn wide16_of_three(a: u64, b: u64, c: u64) -> Wide16 {
      Wide16 { lo: a.wrapping_mul(MIX_0) ^ b.wrapping_mul(MIX_1),
               hi: c.wrapping_mul(MIX_2) ^ a.wrapping_mul(MIX_3) }
  }

  /// 24 bytes and five arguments: the shift pushes the fifth declared argument
  /// off the registers and into the first stack slot, so this covers the
  /// interaction between the hidden pointer and the stack area.
  #[repr(C)]
  #[derive(Clone, Copy, PartialEq, Eq, Debug)]
  struct Wide24 { a: u64, b: u64, c: u64 }
  extern "win64" fn wide24_of_five(a: u64, b: u64, c: u64, d: u64, e: u64) -> Wide24 { ... }

  extern "win64" fn narrow4_of_two(a: u32, b: u32) -> Narrow4 { ... }
  ```

  Each test calls the callee natively, then under the emulator with
  `ReturnKind::for_aggregate(size_of::<T>())`, and asserts:
  1. the bytes in the return slot equal the native struct's bytes
     (`unsafe { slice::from_raw_parts(&native as *const _ as *const u8, size_of::<T>()) }`
     — the test crate is exempt from the unsafe ban), and
  2. `guest_rax(&executor) == return_slot`, because the callee must hand the pointer back.

  For `narrow4_of_two`, assert that `ReturnKind::for_aggregate(4)` is `InRegister` and that
  the two arguments land in RCX/RDX unshifted.

- [ ] **Step 2: run them and watch them fail.**
  `cargo test -p rdex --test win64_abi_oracle` → compile error, `ReturnKind` does not exist.

- [ ] **Step 3: implement.**
  In `fastcall.rs`:

  ```rust
  impl ReturnKind {
      /// Win64 classifies a plain aggregate by size alone: exactly 1, 2, 4 or 8
      /// bytes comes back in RAX, and every other size — 3, 5, 6, 7, and
      /// anything above 8 — through a hidden pointer. (A struct of a single
      /// float or `__m128` is returned in XMM0 instead; that is a type
      /// question, not a size one, and a caller with such a type says
      /// `InRegister` itself.)
      pub fn for_aggregate(size: usize) -> Self {
          match size {
              1 | 2 | 4 | 8 => Self::InRegister,
              other => Self::ViaHiddenPointer { size: other },
          }
      }
  }
  ```

  In `setup_fastcall`, *before* the argument loop and before the frame is carved (so the slot
  sits in the data area above the frame, where the marshalled `FName`/`FString` data already
  goes), allocate the slot with `vm_context.push_bytes_to_stack(&vec![0u8; size])` and push
  `ArgumentSlot::Int(slot_addr)` to the **front** of `slots`. Everything downstream —
  register-vs-stack choice, `stack_arg_count`, the offsets — then works unchanged, which is
  the point of doing it by prepending rather than by special-casing RCX.
  In `executor.rs`, store `return_slot: Option<u64>` and `return_slot_size: usize` on
  `FunctionExecutor`; `read_return_struct` reads those bytes out of guest memory and errors
  (`anyhow::bail!`) when the last call was `InRegister`.

- [ ] **Step 4: run the oracle and the hand-written suite.**
  `cargo test -p rdex --test win64_abi_oracle --test win64_abi_test` → PASS.
  The hand-written suite must still pass unchanged except where it calls `setup_fastcall`
  directly, which now needs the fourth argument.

- [ ] **Step 5: re-check the ranked `fastcall` mutant.**
  H3 left `fastcall.rs:164:59` (`*` → `+` in `FIRST_STACK_ARG_OFFSET + 8 * stack_arg_count`)
  as a survivor because it only diverges at eight-plus arguments with a by-reference argument
  directly above the frame. `wide24_of_five` plus a by-reference argument is close to that
  shape; add an eight-argument hidden-pointer case and re-run the single mutant:
  `cargo mutants --package rdex --file rdex/src/fastcall.rs --gitignore true --jobs 4 --timeout 120`
  Record in the commit message whether it is now caught. Do not claim it is killed without
  the run.

- [ ] **Step 6: full gate + commit** (as Task 1, ticking the ROADMAP box).

---

## Task 3 — `copy_page` stops measuring the base one byte at a time

**Why:** `remu64/src/memory.rs:732` measures how much of a page the base actually has with a
per-byte `is_mapped` loop — up to 4096 `BTreeMap` lookups per page. Partially-backed pages
are the *normal* case at minidump region edges, so this sits on the hot path of the crate's
main use.

**Files:**
- Modify: `remu64/src/memory.rs:726-743` (`CowMemory::copy_page`'s fallback arm).
- Test: `remu64/tests/memory_region_split_test.rs`.

**Interfaces:**
- Consumes: `MemoryTrait::find_region(&self, addr) -> Option<MemoryRegionRef<'_>>`
  (`memory.rs:327`).
- Produces: no API change.

- [ ] **Step 1: write the test that pins the extent, including the case a naive fix breaks.**
  Three cases, all through a `CowMemory` over an `OwnedMemory` base:
  1. base region ends mid-page → the overlay page is exactly that long;
  2. **two adjacent base regions inside one page** (e.g. `[page, page+0x400)` and
     `[page+0x400, page+0x800)`, different permissions) → the copy must still reach
     `page+0x800`, because the bytes are mapped even though one `find_region` call stops at
     `0x400`. This is the case a single-`find_region` fix silently truncates;
  3. a hole inside the page (mapped `[page, page+0x400)`, nothing at `page+0x400`) → the
     copy stops at the hole, exactly as the per-byte loop did.

- [ ] **Step 2: run and confirm all three pass against the current loop** — they pin existing
  behaviour, including case 2, which the byte loop walks across.
  Run: `cargo test -p remu64 --test memory_region_split_test`.

- [ ] **Step 3: replace the loop with a region walk.**

  ```rust
  // How much of this page the base has, measured by walking its regions
  // rather than its bytes. Adjacent regions are common (a minidump splits
  // at protection changes, not at holes), so the walk continues while the
  // next region starts exactly where the last one ended; it stops at the
  // first gap, which is what the byte-at-a-time loop found the slow way.
  let mut size = 0usize;
  while (size as u64) < PS {
      let Some(region) = self.base.find_region(page_addr + size as u64) else {
          break;
      };
      let region_end = region.start + region.size() as u64;
      let reach = (region_end - (page_addr + size as u64)) as usize;
      size = (size + reach).min(PS as usize);
  }
  ```

  (adjust field/accessor names to `MemoryRegionRef`'s actual API; `size` starts at 0 and the
  first iteration is guaranteed to find a region, because presence at `page_addr` was checked
  above.) Each iteration advances by at least one region, so the walk is O(regions in page),
  which is 1 in the common case and small in every other.

- [ ] **Step 4: run the new test, the model proptest and the minidump suite.**
  `cargo test -p remu64 --test memory_region_split_test --test memory_model_test && cargo test -p rdex`

- [ ] **Step 5: full gate + commit** (ticking the ROADMAP box).

---

## Task 4 — `PAGE_EXECUTE` becomes `READ | EXEC`

**Why:** `rdex/src/minidump_memory.rs:84` maps `PAGE_EXECUTE` to `EXEC` alone, which makes
such a dump region unfetchable: `check_executable` passes, then `fetch_with_hooks` needs READ
and faults, and `ExecutionHooks` implements no `on_prot_fault`, so there is no repair path in
tree. On x86-64 without execute-only support a Windows `PAGE_EXECUTE` page *is* readable, so
`READ | EXEC` is the faithful translation, not a convenience.

**Files:**
- Modify: `rdex/src/minidump_memory.rs:25` (the doc table), `:84-85` (the arm), `:527` (the
  exhaustive `assert_perm` table).
- Test: a new end-to-end test in `rdex/tests/minidump_context_test.rs`.

- [ ] **Step 1: write the end-to-end failing test.** Using the existing synthetic-minidump
  builder in `minidump_context_test.rs`, build a dump with one `PAGE_EXECUTE` region holding
  a two-instruction function (`mov eax, imm32; ret`), call it through `FunctionExecutor`, and
  assert it returns the immediate. Expected today: a `PermissionDenied` fetch fault.

- [ ] **Step 2: run it.** `cargo test -p rdex --test minidump_context_test` → FAIL with the
  fault. Record the exact error text in the commit message — this is the observable
  consequence, verified before the gate is written around it.

- [ ] **Step 3: change the arm and the table.**

  ```rust
  } else if access == MemoryProtection::PAGE_EXECUTE.bits() {
      // x86-64 has no execute-only paging without EPT/MBEC, so a Windows
      // PAGE_EXECUTE page is readable in practice. Translating it to EXEC
      // alone makes the region unfetchable here -- check_executable passes
      // and then the fetch itself is denied -- which describes this
      // emulator's limitation, not the dumped process's memory.
      Some(Permission::READ | Permission::EXEC)
  ```

  Update the doc table row and the `assert_perm(PAGE_EXECUTE, ...)` line.

- [ ] **Step 4: run both.** `cargo test -p rdex` → PASS.
- [ ] **Step 5: full gate + commit** (ticking the ROADMAP box).

---

## Task 5 — `check_executable` runs twice per instruction

**Why:** `engine.rs:583` (from `step`) and `engine.rs:1031` (from the decode loop) both call
it, so a hook that *counts* faults sees up to three offers for one instruction. Stage 0 item
0.5 deferred the removal here because it is entangled with hook ordering and fault size, and
the second call legitimately re-checks EXEC for the continuation page of a page-crossing
instruction. **The outcome of this task is decided by measurement, not chosen in advance.**

**Files:**
- Test: `remu64/tests/fetch_hook_test.rs` (new counting test).
- Modify, only if step 3 shows it is safe: `remu64/src/engine.rs:583`.
- Modify either way: the doc comment on `check_executable` (`engine.rs:920`) and
  `docs/ROADMAP.md` (including the Stage 0 item 0.5 note).

- [ ] **Step 1: write the counting test that pins today's behaviour.** A `HookManager` that
  counts `on_mem_fault`/`on_prot_fault` calls with `AccessKind::Fetch`, over three shapes:
  a single non-EXEC page; a page-crossing instruction with both pages non-EXEC; a hook that
  repairs on the first offer. Assert the counts the current code produces and say in a doc
  comment that these numbers are the *current* contract, not a desired one.

- [ ] **Step 2: run it green** against unmodified code:
  `cargo test -p remu64 --test fetch_hook_test`.

- [ ] **Step 3: delete the `step`-level call and run the whole `remu64` suite.**
  `cargo test -p remu64` — read `fetch_hook_test`, `mem_fault_test`, `hook_control_test`
  failures as evidence about ordering: the first call is what makes a non-EXEC page fault
  with `kind: Fetch` *before* any byte is read, and removing it moves the first fault to
  `fetch_with_hooks`, which needs READ.

- [ ] **Step 4: decide from what step 3 showed, and write the decision down.**
  - If the suite is green and the counting test's numbers drop: keep the deletion, update the
    counting test to the new numbers, and note in `check_executable`'s doc comment that the
    decode loop is now the only caller.
  - If it is not: restore the call and document the doubling on `check_executable` — how many
    offers a single instruction can produce, and why (page-crossing continuation pages).
    Update ROADMAP item 3A to say it was measured and kept, with the reason.

  Either way the counting test stays as the regression pin.

- [ ] **Step 5: full gate + commit.**

---

## Task 6 — kill the eight `CowMemory::write_code` mutants

**Why:** H3's highest-value survivor group. `write_code` is the permission-bypassing writer
that seeds guest memory, and **its second loop iteration is never taken by any test**: every
existing call writes inside one region. Eight real survivors live in that walk —
`memory.rs:994:31` (`access_end`), `997:42/44/49` (the page-boundary mask),
`1015/1020/1021:*` (the `region_offset` / `available` arithmetic) and `1027:26` (the
`offset += to_copy` advance).

**Files:**
- Test: `remu64/tests/memory_region_split_test.rs` (or a new
  `remu64/tests/cow_write_code_test.rs` if the fixture is bulky enough to earn its own file).

- [ ] **Step 1: write the fixture and the tests.** A `CowMemory` whose *overlay* regions end
  mid-write, so the walk is forced to take a second and third iteration:
  1. a write spanning two adjacent overlay regions with different permissions — the bytes
     must land in both, in order, and `write_code` must ignore the missing WRITE bit (that is
     what distinguishes it from `write`);
  2. a write starting mid-region and crossing a page boundary into a base-backed page not yet
     in the overlay, which forces the `copy_page` call inside the loop on a later iteration;
  3. a write that runs off the end of the mapped area — the `UnmappedMemory` error must name
     the **remaining** size (`data.len() - offset`), not the whole write, which is what the
     `994:31` and `1015`/`1020` mutants change;
  4. a write whose first byte is not page-aligned, pinning the `997` mask arithmetic.

  Assert the full byte image after each write, not just the first region.

- [ ] **Step 2: run.** `cargo test -p remu64 --test memory_region_split_test` → these must
  pass against unmodified source. They are coverage, not a bug fix; if one fails, a real bug
  has been found and it is reported and fixed here with its own note.

- [ ] **Step 3: prove the mutants die.** With `TMP=TEMP=TMPDIR=<mutants-scratch-dir>` (the H3 report
  section 1.3 notes `%TEMP%` is on a small volume and that `cargo-mutants` does not honour
  `.gitignore` when copying the tree):

  ```bash
  cargo mutants --package remu64 --file remu64/src/memory.rs \
    --gitignore true --jobs 6 --timeout 120 --output "<mutants-scratch-dir>/out-3a" \
    -C --test -C memory_region_split_test -C --test -C memory_model_test \
    -C --test -C mem_fault_test -C --test -C memory_adapters_test
  ```

  Expected: the eight `write_code` mutants listed above move from `missed` to `caught`.
  Paste the counts into the commit message. Run this in the background — it took ~50 min for
  the full file in H3.

- [ ] **Step 4: full gate + commit** (ticking the ROADMAP box with the new survivor count).

---

## Task 7 — `raw_context_arch_name`: the last two ranked mutants

**Why:** two survivors in the architecture name inside an error message. H3 ranked it lowest
risk on the whole list and did not attempt it because the fixture cost more than the finding
was worth. It is attempted here only because it is the last thing between 3A and a clean
survivor list; **if the fixture turns out to need more than a hand-built
`MinidumpRawContext`, stop and record it as permanently accepted** rather than growing a test
fixture to chase a string.

**Files:**
- Test: `rdex/tests/minidump_context_test.rs`.

- [ ] **Step 1: locate the function and its two mutants** in the H3 report's group L listing,
  and read the current call site to see which error message carries the name.
- [ ] **Step 2: build a non-AMD64 `MinidumpRawContext`** (ARM64 or x86) with the existing
  builder and assert the error message names that architecture.
- [ ] **Step 3: re-run the two mutants** with the scoped `cargo mutants` command from Task 6,
  `--file` pointing at the file that defines `raw_context_arch_name`.
- [ ] **Step 4: if the fixture is not reachable in a few small steps, revert the attempt and
  write the acceptance into `docs/ROADMAP.md`** — named, with the reason, the way Stage 1
  recorded its deferrals. An honest accepted survivor beats a fixture built to flatter a
  metric.
- [ ] **Step 5: full gate + commit.**

---

## Task 8 — the two items that are decisions, not code

These are on the 3A list but the right output for each is a recorded decision, and doing them
as code would be YAGNI.

- [ ] **`CowMemory` tombstones — do not implement.** Stage 2 made a genuine unmap of a
  base-backed page fail loudly and point at `reset_to_base()`. Nothing in the workspace calls
  `unmap` on a `CowMemory`, and no fault-routing path assumes it succeeds. A tombstone is a
  new state in the memory model with consequences for every fault-routing path the Stage 2
  proptest covers, and it would be added for no caller. Record in `docs/ROADMAP.md`: deferred
  by design, with the trigger that would revive it (a caller that needs a real hole over the
  base), and move the item out of 3A.

- [ ] **The exit-criterion example's dump — keep the honest refusal.** `string_encryption_fun`
  needs `StringEncryptionFun_x64.dmp`, a real sample from a public exercise that may not be
  vendored. The capability is already demonstrated by three tests that call a function out of
  a synthetic dump through `FunctionExecutor`, and Task 4 adds a fourth. Synthesizing a dump
  that reproduces *that* sample's function would be a fixture pretending to be a sample.
  Record the decision and the alternative (`rdex/tests/minidump_context_test.rs`'s builder is
  the supported path for anyone who wants a runnable fixture), and close the item.

- [ ] **Commit the ROADMAP changes** with a message that says these were decided, not skipped.

---

## Task 9 — close the stage

- [ ] **Step 1: prune the nine stale `worktree-agent-*` branches** left by the Stage 2 waves
  (`git worktree list` shows only `main`, so the worktrees are already gone). Verify each is
  merged or dead first with `git log --oneline main..<branch>`, then `git branch -D`.
- [ ] **Step 2: run the full gate from clean.** `cargo xtask gate` — record the binary/test
  counts against the 110/1180 baseline.
- [ ] **Step 3: update `docs/ROADMAP.md`** — 3A closed, each item ticked or recorded as
  accepted, and 3B (the decode cache) named as what comes next.
- [ ] **Step 4: merge to `main`** and push. Update the memory file
  `remu64-improvement-roadmap.md` with the stage's outcome and the final survivor count.
