# Hardening wave 3 — the wave-2 deferred queue, as tasks

> **STATUS: COMPLETE, 2026-09-18.** All seven tasks merged to `main` (Task 7, the Rc→Arc addendum, as `080a8d2`) through a fresh implementer, a task review, a fix round where the review asked for one, a scoped re-review, and a controller probe at a site the implementer had not injected. Rulings that changed the text: **Task 1** gained a fourth census partition (privileged refusals, floored, solo-only) because `Cli`/`Sti` are outside the surface by its own rule 3 and tripped the `stray` assertion; **Task 5/6** — an auxiliary stream never refuses a dump the core streams load (the first draft refused at load; two tolerance tests pin the opposite); **Task 6** also had to extend `api_census`'s gate detector, which had gone blind to the `const` + fixture shape every new oracle uses (it pinned 9 on a tree with 10 gates after Task 3, 11 after Task 5). Outcome: CLI/STI fault like silicon; 8 legacy count rows compared from memory; PE ignored 5 → 4 (`.pdata` read and compared with the host unwinder, 15,543 entries); minidump ignored 8 → 6 (thread names, unloaded modules) and the exception stream read (a crash dump loads as a crash).

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close every item wave 2 (`2026-09-17-hardening-wave-2.md`) deferred with a named owner, including, by the owner's decision on 2026-09-18, `Rc→Arc` for `VmMemory` (Task 7, addendum): one engine bug the twin rule cannot see (CLI/STI at CPL 3), the eight legacy SSE count rows that have no hardware memory-count row, the test-hygiene minors, the dead `rdex::syscall::float_argument`, the structure-census minors, and the first three H8 closures (PE `EXCEPTION`, minidump `ThreadNames` + `UnloadedModuleList`, minidump `ExceptionStream`) — each with a host oracle, and each lowering the census cap it answers.

**Architecture:** Every task is measured before it is written (rule 4: a test that cannot fail is not a test), pins itself with a rule-3 injection quoted in the report, and moves the floor or cap that counts it in the same commit. rdex gains one new PE reader (`pe_exception.rs`, mirror of `pe_exports.rs`) and three new `MinidumpLoader` accessors; both are compared against the Windows loader / `MiniDumpWriteDump` on this host. The dump-writing FFI that `minidump_host_oracle.rs` and `structure_census.rs` each carry a copy of becomes one shared test module first, so the three new oracles have one place to write a dump from.

**Tech Stack:** Rust 2024, `iced-x86` (`code_asm` for oracle blobs), `object` 0.40 (PE), `minidump` 0.27, `dbghelp`/`ntdll` via the tests' own FFI (tests are `unsafe`-exempt; `rdex/src` is not).

**Spec:** `DOREALIZATSIYA.md` (operational entry; the VectRE compatibility contract and stop-list bind every task), `docs/plans/hardening.md` §H7/§H8 (what "closing" a row means), the six rules in `docs/plans/production.md` ("The method that has found every real bug…"; the differential oracle is the definition of "done").

## Global Constraints

- Toolchain `stable` pinned by `rust-toolchain.toml`; MSRV `rust-version = "1.98"`. Do not touch either.
- `cargo fmt --all` and `cargo clippy --workspace --all-targets -- -D warnings` must be clean before you report. Run `cargo clippy -p <crate> --all-targets -- -D warnings` for the crates you touched; the controller runs the workspace.
- **No `\` line continuation inside a user-visible string literal** (xtask test `no_string_literal_carries_indentation_baked_into_the_middle_of_it` refuses it). One long line is fine.
- `unsafe` is forbidden in `remu64`, `remu64-protocol`, `remu64-tui`; `rdex/src` has exactly one allowed block. Add none under `src/`. `tests/` directories are separate crates and may carry FFI.
- **Public API of `remu64` / `rdex` is consumed by VectRE** (`D:\GitHub\Rust_Projects\VectRE`, path-deps). VectRE uses (grep on 2026-09-18): `rdex::pe_image::PeImage::load`, `rdex::PeInspect`, `rdex::pe_imports::{ImportName, read_pe_imports}`, `rdex::minidump_loader::MinidumpLoader` (`get_architecture`, `list_modules`, `get_dump`), `rdex::minidump_memory::MinidumpMemory::new` + `.regions()`, `rdex::process_trait::{ProcessArchitecture, ProcessTrait}`, `remu64::{Engine, Register, Permission}`, `remu64::memory::*`. Do not rename or change the signature of any of those. Removing something *not* in that list is allowed only where a task says so, and the commit message must say "breaking: … VectRE does not use it (grep on 2026-09-18)".
- A change under `remu64/src` owes `perf.recorded` an `engine-digest:` update — **the controller does that**, not you. Do not edit `remu64/benches/perf.recorded`.
- Every new oracle case must be reachable under the strict variables and must move a census floor (`remu64/tests/differential/census.rs` for remu64; `rdex/tests/structure_census.rs` floors/caps for rdex) in the same change, with the argument beside the number in the file's house style. A floor that sits below its measurement is slack; the census prints `is N, measured M` when that happens — set it to M. Every new `RDEX_REQUIRE_*` / `REMU64_REQUIRE_*` variable must be added to `ORACLE_STRICT_ENV` in `xtask/src/main.rs` (its test derives the list from the sources and goes red otherwise).
- Rule 3: a green test is not evidence. For every test you add, inject the defect it claims to catch, watch it go red, restore, and **quote both runs in your report**. Never leave an injection in the tree: after every probe, `git diff --stat` must show only your intended changes.
- Do not run two `cargo` invocations concurrently in your worktree. Never pipe a long cargo run through `head`/`grep -m` (SIGPIPE kills it mid-restore); redirect to a file, test `$?`, then read the file.
- Worktree first line: `git rev-parse HEAD` must print the base commit the dispatch names or a descendant; if it prints something older, run `git merge --ff-only <base>` first and say so in the report.
- Bugs of flags / instructions / CPUID belong to `remu64` only; PE / IAT / TEB / dump / ABI bugs belong to `rdex` only. TUI is out of scope. No JIT, no other ISA, no VectRE edits, no force-push.
- Report file: the path the dispatch names, containing: files touched, the exact commands run with their final `test result:` lines, every rule-3 injection with the red output, open questions. Untracked new files must be listed.

---

### Task 1: CLI and STI raise #GP at CPL 3 — the last privileged pair with a pretending handler

**Files:**
- Modify: `remu64/src/engine/instructions/misc.rs:666-678` (`execute_cli`, `execute_sti`)
- Modify: `remu64/tests/x86_legacy_opcodes_test.rs:291-330` (the three CLI/STI tests — invert, do not delete)
- Modify: `remu64/tests/differential/faults.rs` (two CODE64 `.faulting()` cases), `remu64/tests/differential/mode32_blind.rs` (two Mode32 `.faulting()` cases + one header sentence), `remu64/tests/differential/census.rs` (whatever floors move: `MODE32_CASE_FLOOR`, `HAND_WRITTEN_ROW_FLOOR`, …)
- Read first: `remu64/src/engine/instructions/control_flow.rs:209-260` (`execute_port_io` — the house pattern for an IOPL-gated fault, `EmulatorError::FaultsInUserMode`), `remu64/src/engine/instructions/data_transfer.rs:1285-1310` (POPF's CPL-3 model, wave 2), `remu64/tests/differential/mode32_residue.rs:91-125` (the `.faulting()` shape at Mode32), `remu64/src/error.rs:110-145` (what `FaultsInUserMode` means and why `on_invalid` does not route it)

**Interfaces:**
- Consumes: `EmulatorError::FaultsInUserMode(String)`, `Case::new(..).faulting()`, `Case::mode32(..).faulting()`, `subject32`.
- Produces: `execute_cli`/`execute_sti` return `Err(FaultsInUserMode("Cli (#GP: I/O privilege level)"))` / `"Sti (#GP: …)"` — same text shape as `INS`/`OUTS` in `execute_port_io`, so a caller that already matches on that text sees one family.

**Why:** `isa_surface.rs` rule 3 excludes `is_privileged()` codes from the claimed set because they are illegal at CPL 3 — and `encoding_fuzz.rs` refuses them for the host because "all of them raise #GP from user mode". Every privileged instruction falls through to `UnsupportedInstruction` except two: `execute_cli` and `execute_sti` flip `IF` as if the guest were ring 0. The engine models CPL 3 everywhere else (`IN`/`OUT` fault, `POPF` keeps `IF`/`IOPL` since wave 2), so a guest that runs `cli` sees a contradiction: `POPF` refuses to change `IF`, `CLI` changes it. On silicon, and in any analysed program's own expectation, `cli` at CPL 3 is `STATUS_PRIVILEGED_INSTRUCTION` — anti-debug tricks depend on that exception being delivered.

- [ ] **Step 1: Measure first — the oracle rows, red on the old engine**

In `faults.rs`, next to the other `FaultsInUserMode` rows (find `IRET`'s), add:

```rust
// CLI/STI are IOPL-gated: at CPL 3 with IOPL 0 — every user-mode process —
// both raise #GP(0). The host's fault net catches STATUS_PRIVILEGED_INSTRUCTION;
// remu64 has to refuse too, and before this row it flipped IF instead.
Case::new("cli at CPL 3", asm(|a| a.cli())).faulting(),
Case::new("sti at CPL 3", asm(|a| a.sti())).faulting(),
```

In `mode32_blind.rs`, the same pair at bitness 32 (`0xFA`, `0xFB` are the same bytes in every mode; verify with `subject32`), each `Case::mode32(..).faulting()`.

Run: `REMU64_REQUIRE_MODE32=1 cargo test -p remu64 --test differential -- faults mode32_blind > t1-before.txt 2>&1; echo $?`
Expected: red — `finish()` reports the CLI/STI cases as "declared faulting but did not fault" on remu64 (the host faulted). Quote it.

- [ ] **Step 2: Make the engine follow the SDM**

```rust
/// CLI / STI: IOPL-gated, and this engine runs at CPL 3 with IOPL 0 —
/// see `execute_port_io` and `execute_popfq` for the same model. On silicon
/// both raise #GP(0) from user mode; a guest whose `cli` succeeded would
/// then read back an `IF` no `POPF` at this privilege can change, which is
/// a machine that exists nowhere.
pub(crate) fn execute_cli(&mut self, inst: &Instruction) -> Result<()> {
    Err(EmulatorError::FaultsInUserMode(format!(
        "{:?} (#GP: I/O privilege level)",
        inst.mnemonic()
    )))
}
```

and the same for `execute_sti`. Both are one arm; if it reads cleaner as one `execute_iopl_gated_flag` called from both dispatch arms, do that and keep both dispatch lines in `engine.rs` pointing at it.

- [ ] **Step 3: Invert the hand-written tests, do not delete them**

`x86_legacy_opcodes_test.rs:291-330` has three tests asserting `cli`/`sti` move `IF`. Invert each: the run stops with `Err(EmulatorError::FaultsInUserMode(what))` where `what` starts with `"Cli"` / `"Sti"`, and `IF` is **unchanged** afterwards (`Flags::IF` set from `CpuState::default` — `cpu.rs:931`). Keep the `stc ; cli ; sti` one as "the fault lands before `cli`, so `CF` is set and `IF` still set". Rename each test to what it now pins.

- [ ] **Step 4: Green, floors, rule 3**

Run: `REMU64_REQUIRE_MODE32=1 cargo test -p remu64 > t1-after.txt 2>&1; echo $?` (the **whole** crate — `machine_identity_hook_test` went red on a merged tree in wave 2 because only the task's tests were run).
Then the census under **every** strict variable: `REMU64_REQUIRE_MODE32=1 REMU64_REQUIRE_AVX=1 REMU64_REQUIRE_AVX2=1 REMU64_REQUIRE_HANDWRITTEN_CENSUS=1 cargo test -p remu64 --test differential census -- --nocapture > t1-census.txt 2>&1` (add every other `REMU64_REQUIRE_*` in `ORACLE_STRICT_ENV`), and move every floor it names as `is N, measured M` to M with a house-style paragraph.
Rule 3: restore the old `rflags.remove(Flags::IF)` body in `execute_cli` only → the `cli` rows red on both bitnesses and the inverted hand-written test red; quote all three; restore.
Also run `cargo test -p remu64-coverage` (its `classify` counts `FaultsInUserMode` as `Executes`, so nothing should move — say so).

- [ ] **Step 5: Commit**

`remu64: CLI and STI raise #GP at CPL 3 — the engine ran at ring 3 everywhere except in these two handlers`

---

### Task 2: The eight legacy SSE count rows, and the wave-2 test-hygiene minors

**Files:**
- Create: `remu64/tests/differential/legacy_shift_count.rs`
- Modify: `remu64/tests/differential/main.rs` (`mod legacy_shift_count;` in the alphabetical list), `remu64/tests/differential/census.rs` (floors the census names), `remu64/tests/differential/vex_shift_count.rs` (the roster-count test whose name still says "sixteen"), `remu64/tests/vzero_mode32_scope_test.rs` (Mode16 arm), `remu64/tests/differential/x87_mode32.rs:135` + `mode32_residue.rs:70` + `mode32_blind.rs:123` (`subject32` deduplication)
- Read first: `remu64/tests/differential/vex_shift_count.rs` (whole header — the distribution argument and the `zeroing` shape are the design; copy it, do not re-derive it), `remu64/src/engine/instructions/packed_misc.rs:890-912` (`packed_shift_count` — the reader under test), `remu64/tests/differential/packed.rs:520-580` (the existing register-count rows), `remu64/tests/shape_equivalence.rs` (`scalar_count_width` already names the eight legacy codes)

**Interfaces:**
- Consumes: `Case::packed(name, lanes, blob).zeroing(COUNT + 1, 15).wide()` exactly as `vex_shift_count.rs` builds its rows; `crate::mode32_residue::subject32` (to be moved).
- Produces: `crate::mode32::subject32` (or wherever the three modules can all reach it — one definition, `pub(crate)`), eight new hardware rows.

**Why:** Wave 2's task 5 measured that `.from_memory()` cannot see a count read from the wrong half of an `m128` and wrote sixteen VEX rows in a shape that can. The eight legacy `P{SLL,SRL,SRA}{W,D,Q} xmm, xmm/m128` rows go through a different reader (`packed_shift_count`, `OpKind::Memory` arm) and have no hardware row at all with the count in memory — `packed.rs` reads the count from `XMM1`. Same defect class, different code, no instrument.

- [ ] **Step 1: The eight rows in the shape that can fail**

```rust
//! **The memory shape of the legacy SSE scalar-count shifts** — the eight
//! `P{SLL,SRL,SRA}{W,D,Q} xmm, xmm/m128` rows with the count in memory, against
//! hardware. Sister of `vex_shift_count.rs`, which carries the argument for the
//! shape; this file carries only what differs: the reader is
//! `packed_misc.rs::packed_shift_count`, one function for all eight, so one
//! wrong-half read there is eight red rows here and none in the VEX file.
```

Rows: `psllw xmm0, [rsp+COUNT]` … `psrad …` (no `psraq` — it is AVX-512 only), each `Case::packed(name, lanes, blob).zeroing(COUNT + 1, 15)` with the same `COUNT` slot convention the VEX file uses. Verify each row with `subject` against the expected `Code` (`Psllw_xmm_xmmm128` etc.).

- [ ] **Step 2: Rule 3 before the floor**

Inject in `packed_shift_count`'s `OpKind::Memory` arm: `Ok((self.read_memory_128(addr)? >> 64) as u64)`. Run `cargo test -p remu64 --test differential legacy_shift_count > t2-red.txt 2>&1` — all eight rows must be red (if any stays green, the row's count distribution is wrong; fix the row, not the floor). Restore; quote. Then the census under all strict variables, move the floors it names.

- [ ] **Step 3: The minors**

1. `vex_shift_count.rs`: the roster-count test's name says "sixteen" and its body compares against the engine's call-site count (wave 2 fix); rename it to what it pins.
2. `vzero_mode32_scope_test.rs`: add the `EngineMode::Mode16` arm — same assertion as Mode32 (SDM: YMM8–15 untouched outside 64-bit mode). Rule 3: make `vzero_register_count` return 16 for Mode16 → red.
3. `subject32` is defined twice (`mode32_residue.rs:70` `pub(crate)`, `x87_mode32.rs:135` private) and imported by `mode32_blind.rs`. One definition, in `mode32.rs` next to `host_supports_mode32` (or wherever the three can reach it without a circular `use`); the other two become `use crate::mode32::subject32;`. No behaviour change — `git diff` of the function body must be a pure move.

- [ ] **Step 4: Green, commit**

`REMU64_REQUIRE_MODE32=1 REMU64_REQUIRE_AVX=1 REMU64_REQUIRE_AVX2=1 cargo test -p remu64 > t2.txt 2>&1; echo $?` then the census under all strict variables.
Commit: `remu64: the eight legacy SSE shift-count rows are compared with the count in memory, and the wave-2 test minors`

---

### Task 3: rdex hygiene — the dead `syscall::float_argument`, one dump-writing fixture, and the structure-census minors

**Files:**
- Modify: `rdex/src/syscall.rs:171` (remove `float_argument`)
- Create: `rdex/tests/dump_fixture/mod.rs` (the shared `write_dump` / `system_export` / `MiniDumpWriteDumpFn` FFI, moved out of `minidump_host_oracle.rs:380-600,846-890`)
- Modify: `rdex/tests/minidump_host_oracle.rs`, `rdex/tests/structure_census.rs` (both use the fixture; the census's own copy goes)
- Modify: `rdex/tests/structure_census.rs` — the five review minors: (a) `the_pe_sample_is_the_union_of_the_oracles_own_lists` checks subset only — make it check equality in both directions; (b) rows 5 (`BASERELOC`) and 9 (`TLS`) omit a reader each — find them (`grep -n "IMAGE_DIRECTORY_ENTRY_BASERELOC\|IMAGE_DIRECTORY_ENTRY_TLS\|data_directory(5\|data_directory(9" rdex/src`) and add them; (c) the `fn new(` needle for `minidump_memory.rs::new` matches any `new` — make the needle `impl`-qualified or name a function only that file has; (d) rows 8/10/11/20 say "never written by dbghelp" — that is a claim about a writer, not about the format: a `UserStreamParam` can carry any stream type, `CommentStreamA/W` included. Check each against the `minidumpapiset.h` comments and reword to what is true (e.g. "not written by `MiniDumpWriteDump` without a user stream; not read"); (e) the FFI duplication is (this task's) fixture.

**Interfaces:**
- Produces: `dump_fixture::write_dump(path: &Path, dump_type: u32, ranges: Vec<(u64, u32)>)`, `dump_fixture::write_dump_with_exception(path, dump_type, exception: *mut MINIDUMP_EXCEPTION_INFORMATION)` (a thin variant tasks 5/6 will call — same body, the pointer passed through; `write_dump` calls it with null), `dump_fixture::system_export(dll: &str, name: &CStr) -> *const c_void`, `dump_fixture::MiniDumpFlags` constants (`MINIDUMP_NORMAL`, `WITH_FULL_MEMORY_INFO`, `WITH_UNLOADED_MODULES = 0x20`, `WITH_HANDLE_DATA = 0x4`, `WITH_THREAD_INFO = 0x1000`, …), `dump_fixture::skip_unless_windows_x64() -> bool` mirroring the oracle's own skip/strict logic under `RDEX_REQUIRE_MINIDUMP_ORACLE` (name whatever the existing oracle already uses — grep `RDEX_REQUIRE_` in that file and reuse it).

- [ ] **Step 1: `float_argument`**

`grep -rn float_argument` across the workspace and VectRE finds only the definition. Remove it. Commit message line: `breaking: rdex::syscall::float_argument removed — VectRE does not use it (grep on 2026-09-18)`. If `integer_argument` shares a helper only `float_argument` needed, remove that too.

- [ ] **Step 2: The fixture**

Move, do not rewrite: the FFI declarations, `write_dump`, `system_export` and the memory callback go to `rdex/tests/dump_fixture/mod.rs` verbatim, with `pub` where the two callers need it and `#[allow(dead_code)]` on nothing — if something is unused after the move, it was dead before. Both `minidump_host_oracle.rs` and `structure_census.rs` do `mod dump_fixture;` and call it. Rule 3 for a pure move: `cargo test -p rdex --test minidump_host_oracle --test structure_census` green before and after, plus `RDEX_REQUIRE_STRUCTURE_CENSUS=1` — quote the three `test result:` lines. Also run under the strict variable the minidump oracle already has.

- [ ] **Step 3: The census minors (a)–(d)**

Each with its own rule 3: (a) add a made-up module to the sample list → red; (b) delete the added reader's row entry → `every_name_the_tables_rely_on_exists` red; (c) rename the needle's target function in a scratch copy → red (or show the old needle matched a *different* `fn new(` in that file — quote the grep); (d) wording only, no test.

- [ ] **Step 4: Commit**

`rdex: syscall::float_argument is gone, the dump-writing FFI is one test fixture, and four structure-census rows say what is true`

---

### Task 4: PE `EXCEPTION` directory — `read_pe_exception_directory`, against `RtlLookupFunctionEntry`

**Files:**
- Create: `rdex/src/pe_exception.rs`, `rdex/tests/pe_exception_test.rs`, `rdex/tests/pe_exception_host_oracle.rs`
- Modify: `rdex/src/lib.rs` (`pub mod pe_exception;`), `rdex/tests/pe_fixture/mod.rs` (`build_exception_blob`, `Fixture::exception_directory`), `rdex/tests/structure_census.rs` (row 3 → `Compared`, `PE_CLASSIFIED_FLOOR` 7→8, `PE_IGNORED_CAP` 5→4), `xtask/src/main.rs` `ORACLE_STRICT_ENV` (`RDEX_REQUIRE_PE_EXCEPTION_ORACLE`)
- Read first: `rdex/src/pe_exports.rs` (the reader shape to mirror: directory bounds checks, error text, empty directory → empty `Vec`), `rdex/tests/pe_exports_test.rs` + `rdex/tests/pe_fixture/mod.rs` (`build_export_blob` — copy the blob-builder shape), `rdex/tests/pe_process_host_oracle.rs` (how an oracle loads a system DLL through both the host and `PeImage` and what its strict/skip logic looks like)

**Interfaces:**
- Produces:
  ```rust
  /// One `RUNTIME_FUNCTION` of the x64 `.pdata` table: RVAs, as the file stores them.
  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub struct PeRuntimeFunction { pub begin: u32, pub end: u32, pub unwind_info: u32 }
  /// The `IMAGE_DIRECTORY_ENTRY_EXCEPTION` table of a PE32+ image, in file order.
  /// A PE32 image has no such table (x86 unwinds through the stack, not `.pdata`):
  /// `Ok(Vec::new())`, as for an absent directory. A present directory whose size
  /// is not a multiple of 12, or that runs past the image, is an error.
  pub fn read_pe_exception_directory(image: &PeImage) -> anyhow::Result<Vec<PeRuntimeFunction>>;
  /// The entry whose `[begin, end)` contains `rva`, by binary search — the table is
  /// sorted by `begin` on every linker's output; if it is not, `None`, never a wrong entry
  /// (check sortedness once in `read_…` and refuse an unsorted table with an error).
  pub fn lookup_runtime_function(table: &[PeRuntimeFunction], rva: u32) -> Option<&PeRuntimeFunction>;
  ```

**Why:** row 3 is the highest-value `ignored` PE directory for an emulator that runs functions out of real modules: a guest that unwinds (`__C_specific_handler`, `RtlLookupFunctionEntry`, `RtlVirtualUnwind`) needs the table, and today nothing in rdex can even say whether an address is inside a function. This task gives rdex the reader and the lookup and proves both against the host's own unwinder; wiring a `RtlLookupFunctionEntry` shim on top of it is a later task with its own oracle.

- [ ] **Step 1: The reader, fixture-tested**

Fixture: `build_exception_blob(entries: &[(u32, u32, u32)]) -> Vec<u8>` (12 bytes each, LE) and `Fixture::exception_directory(rva, blob)`. Tests: (1) three entries read back in order; (2) a PE32 fixture with a directory set returns empty and does not error; (3) size `% 12 != 0` → error naming the size; (4) `lookup_runtime_function` finds the middle entry, `None` between entries, `None` past the last; (5) an unsorted table is refused. Rule 3 each: e.g. flip `<` to `<=` in the end check → test 4's "None at `end`" red.

- [ ] **Step 2: The host oracle**

`pe_exception_host_oracle.rs`: for each of the modules the other PE oracles already use (take the list `structure_census.rs::PE_SAMPLE` names, or the same three system DLLs `pe_process_host_oracle.rs` loads), load the on-disk file through `PeImage::load` and the same module through the host (`GetModuleHandleW` / `LoadLibraryExW` with `LOAD_LIBRARY_AS_IMAGE_RESOURCE` is **not** enough — the host's `RtlLookupFunctionEntry` needs a really mapped module, so `LoadLibraryW`). Then:
1. `RtlLookupFunctionTable(base, &mut out_base, &mut count)` (ntdll; if this host does not export it, fall back to `RtlLookupFunctionEntry` on every entry's `begin` and say so) returns the host's pointer to the same table; compare **count** and **every entry** byte-for-byte with `read_pe_exception_directory` — that is the reader's oracle.
2. For every 64th entry's `begin`, `begin + 1`, `end - 1`: `RtlLookupFunctionEntry(base + rva, &mut image_base, null)` must return an entry equal to `lookup_runtime_function(&table, rva)`, and for `end` (when the next entry does not start there) both must say none — that is the lookup's oracle.
Skip on non-Windows / non-x64 with the census's strict/skip shape; strict variable `RDEX_REQUIRE_PE_EXCEPTION_ORACLE=1` → add to `ORACLE_STRICT_ENV` and run `cargo test -p xtask`.
Rule 3: in `lookup_runtime_function`, return the entry whose `begin <= rva` without checking `end` → the "none at `end`" comparison red against the host; quote.

- [ ] **Step 3: The census row**

Row 3 becomes `Compared` with `readers: [reader("src/pe_exception.rs", "read_pe_exception_directory")]`, `compared_by: [oracle("tests/pe_exception_host_oracle.rs", "<the test fn>")]`, note: what is still not consumed (no shim yet). `PE_CLASSIFIED_FLOOR` 7→8 and `PE_IGNORED_CAP` 5→4, each with its dated paragraph updated in the house style. `RDEX_REQUIRE_STRUCTURE_CENSUS=1 cargo test -p rdex --test structure_census -- --nocapture` must print the new numbers; quote the `ignored, present in at least one sample — THE FINDING: 4` line.

- [ ] **Step 4: Commit**

`rdex: the PE exception directory is read and compared with the host's own unwinder — PE ignored 5 → 4`

---

### Task 5: Minidump `ThreadNamesStream` and `UnloadedModuleListStream` — read, compared with the process that wrote them

**Files:**
- Modify: `rdex/src/minidump_loader.rs` (two accessors), `rdex/tests/structure_census.rs` (rows 14 and 24 → `Compared`; `STREAM_CLASSIFIED_FLOOR` 7→9, `STREAM_IGNORED_CAP` 8→6), `xtask/src/main.rs` `ORACLE_STRICT_ENV` (`RDEX_REQUIRE_MINIDUMP_STREAMS_ORACLE`)
- Create: `rdex/tests/minidump_streams_host_oracle.rs` (uses `dump_fixture` from task 3)
- Read first: `rdex/src/minidump_loader.rs:495-600` (`list_modules`, `find_module_for_address`, `get_dump` — the accessor shape), the `minidump` 0.27 crate's `MinidumpThreadNames` and `MinidumpUnloadedModuleList` (`~/.cargo/registry/src/*/minidump-0.27*/src/minidump.rs`; `dump.get_stream::<MinidumpThreadNames>()`, `.get_name(tid) -> Option<Cow<str>>`; `MinidumpUnloadedModuleList::iter()` → `MinidumpUnloadedModule { raw.base_of_image, raw.size_of_image, name }`), `rdex/tests/minidump_host_oracle.rs` (how the fixture dump is written and how the test picks a thread of its own)

**Interfaces:**
- Produces:
  ```rust
  impl MinidumpLoader<'_> {
      /// Thread descriptions (`SetThreadDescription`) the writer captured, by thread id;
      /// empty when the stream is absent. The stream is present in every dump a modern
      /// dbghelp writes, and empty when no thread has a description.
      pub fn thread_names(&self) -> Vec<(u32, String)>;
      /// Modules the process had unloaded before the dump, as `(name, base, size)` in
      /// stream order — the `MiniDumpWithUnloadedModules` stream; empty when absent.
      pub fn unloaded_modules(&self) -> Vec<(String, u64, u64)>;
  }
  ```
  and `find_module_for_address` **unchanged** (an unloaded module is not a module; a later task may add `find_unloaded_module_for_address` when something needs it).

**Why:** both streams are in an analyst's dump (24 in every modern dump, 14 with the flag every "full" dump sets) and both are answers rdex currently makes up: a trace names threads by id, and an address in a module the process had already unloaded resolves to nothing. Each is a stream the writer computes from the same process this test can control — a thread it named, a DLL it loaded and freed — which is the oracle.

- [ ] **Step 1: The oracle first (red on the old loader — the accessors do not exist, so red at compile time is the measurement; then write them)**

In `minidump_streams_host_oracle.rs`: (1) `SetThreadDescription(GetCurrentThread(), L"rdex-oracle-thread")` (kernel32, via `system_export`; skip + strict-panic if the export is missing — pre-1607 hosts); (2) `LoadLibraryW(L"winhttp.dll")` — a DLL this process does not otherwise hold — record its base from the returned `HMODULE`, then `FreeLibrary`; (3) `write_dump(path, MINIDUMP_NORMAL | WITH_UNLOADED_MODULES | WITH_THREAD_INFO, ranges)`; (4) load with `MinidumpLoader::load`, assert `thread_names()` contains `(GetCurrentThreadId(), "rdex-oracle-thread")` and `unloaded_modules()` contains an entry whose name ends in `winhttp.dll` (case-insensitive) with `base` == the recorded `HMODULE` and `size` == the mapped image's `SizeOfImage` (read through `PeImage::load(System32\winhttp.dll)`).
Rule 3: return the wrong tid (`tid ^ 1`) from `thread_names` → red; drop the `FreeLibrary` → the unloaded entry vanishes and the test is red *for the right reason* (quote it — that is the test proving it looks at the unloaded list, not the loaded one).

- [ ] **Step 2: Census rows, strict variable, xtask**

Rows 14 and 24 → `Compared` naming the accessor and the oracle test; caps/floors moved with dated paragraphs; `RDEX_REQUIRE_MINIDUMP_STREAMS_ORACLE` in `ORACLE_STRICT_ENV`; `cargo test -p xtask`; `RDEX_REQUIRE_STRUCTURE_CENSUS=1 RDEX_REQUIRE_MINIDUMP_STREAMS_ORACLE=1 cargo test -p rdex > t5.txt 2>&1`.

- [ ] **Step 3: Commit**

`rdex: thread names and unloaded modules are read from the dump and compared with the process that wrote it — stream ignored 8 → 6`

---

### Task 6: Minidump `ExceptionStream` — a crash dump loads as a crash

**Files:**
- Modify: `rdex/src/minidump_loader.rs` (`exception()` accessor + `ExceptionRecord` type), `rdex/tests/structure_census.rs` (row 6 → `Compared`; `STREAM_CLASSIFIED_FLOOR` +1; the `STREAM_IGNORED_CAP` paragraph's "no fixture here is a crash dump" sentence updated — the cap itself does not move, row 6 was never present in a fixture), `xtask/src/main.rs` (`RDEX_REQUIRE_MINIDUMP_EXCEPTION_ORACLE`)
- Create: `rdex/tests/minidump_exception_host_oracle.rs` (uses `dump_fixture::write_dump_with_exception`)
- Read first: `minidump` 0.27's `MinidumpException` (`raw: MINIDUMP_EXCEPTION_STREAM { thread_id, exception_record: MINIDUMP_EXCEPTION { exception_code, exception_flags, exception_address, number_parameters, exception_information[15] }, thread_context }`, `.context(&system_info, &misc_info)`), `rdex/src/thread_context.rs` (what a `ThreadContext` carries, so the faulting thread's context comes back through the same type `get_thread_context` returns)

**Interfaces:**
- Produces:
  ```rust
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct ExceptionRecord {
      pub thread_id: u32,
      pub code: u32,
      pub flags: u32,
      pub address: u64,
      pub parameters: Vec<u64>,   // `exception_information[..number_parameters]`
  }
  impl MinidumpLoader<'_> {
      /// The exception the dump was written for, when it was (`MiniDumpWriteDump` with an
      /// `ExceptionParam`); `None` for a dump of a running process. The faulting thread's
      /// context is `get_thread_context(record.thread_id)` — the stream carries its own
      /// copy, and this returns it in preference to the thread list's when both exist.
      pub fn exception(&self) -> Option<ExceptionRecord>;
  }
  ```
  `get_thread_context(tid)` gains: if `exception()` names `tid`, the context comes from the exception stream (that is the state *at the fault*; the thread-list copy for the same thread is the state inside `MiniDumpWriteDump`'s own frames, which is not what an analyst means by "the crashing thread").

**Why:** a crash dump is what an analyst has; rdex reads it as if nothing crashed — the faulting thread's context in the thread list is the state inside the dump writer's own call, not at the fault. The stream that carries the real one is not read.

- [ ] **Step 1: The oracle**

`minidump_exception_host_oracle.rs`: install a vectored exception handler (`AddVectoredExceptionHandler(1, handler)`, kernel32); the handler, for `ExceptionCode == 0xE0DE_0001` only, fills `MINIDUMP_EXCEPTION_INFORMATION { ThreadId: GetCurrentThreadId(), ExceptionPointers: <the pointers it was handed>, ClientPointers: 1 }`, calls `write_dump_with_exception(path, MINIDUMP_NORMAL, ranges, &mut info)`, and returns `EXCEPTION_CONTINUE_EXECUTION` (`-1`). The test raises it with `RaiseException(0xE0DE_0001, 0 /* continuable */, 2, [0x1111, 0x2222])`, removes the handler, loads the dump and asserts: `exception().thread_id == GetCurrentThreadId()`, `code == 0xE0DE_0001`, `parameters == [0x1111, 0x2222]`, `address` is inside `kernelbase.dll`/`kernel32.dll` (where `RaiseException` lives — compare with `find_module_for_address`), and `get_thread_context(tid)` returns the **exception-stream** context: its `rip` equals `exception().address` (the RaiseException site), which the thread-list copy's does not (it is inside `MiniDumpWriteDump`). Skip/strict shape as the other oracles; strict variable in `ORACLE_STRICT_ENV`.
Rule 3: (1) `exception()` reads `thread_context` from the thread list instead → the `rip == address` assertion red; (2) drop the `number_parameters` bound → parameters has 15 entries, red.
Static-state warning for the agent: the handler runs on the raising thread, so a `static` `Mutex<Option<PathBuf>>`/`AtomicBool` for "dump written" is enough; keep the FFI in `dump_fixture` and the handler in the test file.

- [ ] **Step 2: Census row 6, floors, whole-crate run**

Row 6 → `Compared` (reader `minidump_loader.rs::exception`, oracle the test above); `STREAM_CLASSIFIED_FLOOR` +1 with the paragraph; the `STREAM_IGNORED_CAP` paragraph's row-6 sentence rewritten (the cap stays 6 after task 5 — say why: row 6 is read now, and it was never present in a fixture, so it never counted). `RDEX_REQUIRE_STRUCTURE_CENSUS=1 RDEX_REQUIRE_MINIDUMP_EXCEPTION_ORACLE=1 cargo test -p rdex > t6.txt 2>&1`.

- [ ] **Step 3: Commit**

`rdex: a crash dump loads as a crash — the exception stream is read, and the faulting thread's context is the one at the fault`

---

## Dispatch order

Wave A (parallel, three worktrees, base = the commit after wave 2's fix wave): Task 1, Task 2, Task 3. Tasks 1 and 2 both move `census.rs` floors — the controller re-measures on the merged tree. Wave B (after Task 3 merges; parallel): Task 4, Task 5 (Task 5 needs `dump_fixture`; Task 4 does not, but shares `structure_census.rs` and `ORACLE_STRICT_ENV` with it — the controller merges the constants). Wave C: Task 6 (needs `write_dump_with_exception` from Task 3 and the row-6 sentence from Task 5). Then: `cargo xtask bench` + `engine-digest:` (Task 1 touched `remu64/src`), docs, final whole-branch review, one fix wave, push.

## Out of scope, and why

- `Rc→Arc` for `process_trait::VmMemory` — a re-type of a trait VectRE imports; the owner decides.
- An `RtlLookupFunctionEntry` / `RtlVirtualUnwind` shim over Task 4's reader — its own oracle, next wave.
- `HandleDataStream` (12), `TokenStream` (19), `SystemMemoryInfo` (21), `ProcessVmCounters` (22), `ThreadInfoList` (17), `FunctionTable` (13): still `ignored` after this wave, cap 6, each with its note; the next wave picks by what a guest asks for.
- PE `RESOURCE` (2), `SECURITY` (4), `LOAD_CONFIG` (10), `IAT` (12): cap 4 after Task 4.

---

## Addendum — Task 7, decided by the owner on 2026-09-18: `VmMemory` is `Arc`

### Task 7: `process_trait::VmMemory` becomes `Arc<dyn MemoryTrait + Send + Sync>`, and the engine over a process memory is `Send`

**Files:**
- Modify: `rdex/src/process_trait.rs:17-20,47,72` (the alias and its docs), `remu64/src/memory.rs:1656-1760` (the two `Rc` impls of `MemoryTrait` become `Arc` impls), `rdex/src/minidump_memory.rs:136,243,411-432,501-508` (`last_region: RefCell<..>` → a `Sync` hint), every `std::rc::Rc` / `Rc::new` that builds a `VmMemory`: `rdex/src/{execution_controller,minidump_loader,pe_process,vm_context,win32_call}.rs`, `rdex/src/winapi/{clock,heap,teb,virtual_memory}.rs`, `rdex/examples/handler_trace/handler_loop.rs`, and the rdex tests that spell it (`grep -rn "std::rc::Rc\|Rc::new\|Rc<" rdex remu64-tui` — the TUI's `Rc<RefCell<usize>>` in `remu64-tui/src/tracer.rs` is a test-hook counter, not a memory; leave it).
- Create: `rdex/tests/vm_memory_send_test.rs` (compile-time pins)
- Modify: `DOREALIZATSIYA.md` (VectRE compatibility contract: `VmMemory` line), `docs/plans/hardening.md` (H9 or a new H10 line)

**Interfaces:**
- Produces: `pub type VmMemory = Arc<dyn MemoryTrait + Send + Sync + 'static>;` and `impl<M: MemoryTrait<PS> + ?Sized, const PS: u64> MemoryTrait<PS> for Arc<M>` (one generic impl covers both `Arc<Concrete>` and `Arc<dyn MemoryTrait + Send + Sync>` if written with `?Sized`; if the two-impl shape the `Rc` code has is needed for coherence, keep two). `find_region_mut`/`write`/`map`/… on a shared `Arc` keep the existing rule: panic with the existing message when `Arc::strong_count > 1` (the `Rc` impls do the same; `CowMemory` never calls the backing's mutators).
- `MinidumpMemory<'_>: Send + Sync`, pinned by a `const` assertion beside the type; `Engine<CowMemory<VmMemory>>: Send`, pinned by `fn assert_send<T: Send>()` in the new test (and `Sync` too if it holds — say which).

**Why (the owner's decision):** VectRE's core is salsa — every input and result must be `Send + Sync` — and `vect-mcp` is on tokio. Today `vect-image` copies every captured range of a dump into its own `Vec<u8>` because an `Rc<dyn MemoryTrait>` cannot cross into the database; with `Arc` the dump's memory, and an `Engine` over it, can be shared between queries and run off the UI thread without a copy. VectRE imports `ProcessTrait` but calls no `create_memory` (grep 2026-09-18), so the re-type compiles for it unchanged.

- [ ] **Step 1: The pins, red first**

`rdex/tests/vm_memory_send_test.rs`:
```rust
//! `VmMemory` is `Arc<dyn MemoryTrait + Send + Sync>` so an engine over a process
//! memory can live in a salsa input or run on a worker thread. These are
//! compile-time pins: the test binary does not build if a backing stops being
//! `Send + Sync` or the engine stops being `Send`.
use rdex::process_trait::VmMemory;
use remu64::memory::CowMemory;
use remu64::Engine;

fn assert_send<T: Send>() {}
fn assert_sync<T: Sync>() {}

#[test]
fn a_vm_memory_and_an_engine_over_it_cross_threads() {
    assert_send::<VmMemory>();
    assert_sync::<VmMemory>();
    assert_send::<Engine<CowMemory<VmMemory>>>();
    // And the runtime version of the same claim, so the pin is not only a type.
    let backing: VmMemory = std::sync::Arc::new(remu64::memory::OwnedMemory::new());
    let engine = Engine::<CowMemory<VmMemory>>::new_memory(remu64::EngineMode::Mode64, CowMemory::new(backing));
    std::thread::spawn(move || drop(engine)).join().unwrap();
}
```
(Adjust the constructor to whatever `Engine` exposes — `new_memory` exists in `engine.rs`; read it.) Run: `cargo test -p rdex --test vm_memory_send_test` — **red at compile time** on the old alias (`Rc` is not `Send`). Quote the error.

- [ ] **Step 2: `MinidumpMemory`'s hint becomes `Sync`**

`last_region: RefCell<Option<MemoryRegionRef<'a>>>` is `!Sync`. Replace it with the one-slot key hint `remu64/src/memory.rs` shipped in wave 2 (read `OwnedMemory::last_hit` and its doc: an `AtomicU64` holding the region's start address, re-fetched live from the `BTreeMap` and `contains`-checked; no invalidation, because keys are live and regions never overlap). Move the doc that explains the memo (`minidump_memory.rs:501-508`) to the new field. Rule 3: drop the `contains` recheck → the existing `memory_model`-style test for `MinidumpMemory` (find it: `grep -n "last_region\|hint" rdex/tests/*.rs`) must go red; if none exists, add one in the style of `remu64/tests/memory_model_test.rs::a_stale_region_hint_never_answers_wrong` over a two-region dump fixture (the `minidump_host_oracle` fixture or a hand-built `MinidumpMemory` — check how `minidump_context_test.rs` builds one) and quote it red.

- [ ] **Step 3: The alias, the impls, the callers**

`process_trait.rs`: the alias + docs ("`Arc` so a process memory can cross threads and live in a salsa input; cloning is a refcount bump, once per process, never on the access path"). `memory.rs`: the `Rc` impls become `Arc` impls (the `Rc` ones are used only by rdex's alias — `grep -rn "Rc<" remu64/src remu64/tests` — say what you found; if anything else uses them, keep both and say so). Then every `Rc::new(...)` that builds a `VmMemory` → `Arc::new(...)`, `std::rc::Rc` → `std::sync::Arc`. `cargo build --workspace --all-targets` must be clean; `remu64-tui` compiles unchanged.

- [ ] **Step 4: Green, the whole workspace, rule 3 on the pin, docs**

`cargo test -p rdex --test vm_memory_send_test` green. Rule 3 for the pin: temporarily add a `std::cell::Cell<u8>` field to `MinidumpMemory` → the test binary fails to build (`Cell<u8>` is not `Sync`); quote; restore. Then the whole `cargo test --workspace` under every strict variable (the controller's `strict_env.sh` exports the list; build every test binary first). `perf.recorded`: `memory.rs` changed (the `Rc`→`Arc` impls) — that is under `remu64/src`, so the digest test goes red by design; the **controller** re-digests/benches; do not edit the record. Docs: DOREALIZATSIYA.md's VectRE contract line for `VmMemory`; `docs/plans/hardening.md` one line under H9 ("`VmMemory` is `Arc`, engine over a process memory is `Send` — owner's decision 2026-09-18").

- [ ] **Step 5: Commit**

Title: `rdex: VmMemory is Arc — an engine over a process memory is Send, and MinidumpMemory's region hint is the atomic one-slot key`. Body must contain the line: `breaking: process_trait::VmMemory is Arc<dyn MemoryTrait + Send + Sync> (was Rc) and remu64's Rc impls of MemoryTrait are Arc impls — VectRE imports ProcessTrait but does not call create_memory, and uses no Rc-backed memory (grep on 2026-09-18)`.
