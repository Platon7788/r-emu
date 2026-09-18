# Hardening wave 4 — the H8 remainder to zero, the unwind entry, and the wave-3 leftovers

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Drive both `ignored` caps of `rdex/tests/structure_census.rs` to **zero** — every PE directory a real DLL carries and every minidump stream a real dump carries is read, compared against this host, or refused by name — give the guest an `RtlLookupFunctionEntry` it can call over the `.pdata` reader from wave 3, and close the small remu64/rdex items wave 3 left (PUSHFD/PUSHFQ store RF/VM as found; the last hand-rolled dump-writing copy; the api-census const-scan spelling).

**Architecture:** Same discipline as waves 2–3: every reader gets a host oracle in the shape of the existing ones (`pe_*_host_oracle.rs`, `minidump_*_host_oracle.rs`, `winapi_host_oracle.rs`), every task moves the census constant it answers in the same commit with a dated paragraph, every test is shown red under the defect it claims to catch, and every new `RDEX_REQUIRE_*` enters `ORACLE_STRICT_ENV`. Shims follow `rdex/src/winapi/loader.rs`'s shape (`pub fn name(call: &mut ApiCall<'_>) -> Result<u64>` registered in `winapi/mod.rs` with a `ShimAbi`); a shim that cannot answer honestly fails loudly, never with a silent zero.

**Tech Stack:** Rust 2024, `object` 0.40 (PE), `minidump` 0.27, host FFI in `rdex/tests/**` only (`dump_fixture`, `system_export`, per-test `extern "system"` blocks); `rdex/src` stays `#![deny(unsafe_code)]` with its one allowed block.

**Spec:** `DOREALIZATSIYA.md` (contract with VectRE, stop-list), `docs/plans/hardening.md` §H8 (what "closing a row" means), `docs/VECTRE-HANDOFF.md` §4 (what VectRE was told is coming), the six rules in `docs/plans/production.md` ("The method that has found every real bug…").

## Global Constraints

- Toolchain `stable` pinned by `rust-toolchain.toml`; MSRV `rust-version = "1.98"`. Do not touch either.
- `cargo fmt --all` and `cargo clippy --workspace --all-targets -- -D warnings` clean before you report.
- **No `\` line continuation inside a user-visible string literal.** One long line is fine.
- `unsafe` is forbidden in `remu64`, `remu64-protocol`, `remu64-tui`; `rdex/src` has exactly one allowed block. Add none under `src/`. `tests/` directories may carry FFI.
- **Public API consumed by VectRE** (grep 2026-09-18): `rdex::pe_image::PeImage::{load, load_at}`, `rdex::PeInspect`, `rdex::pe_imports::{ImportName, read_pe_imports}`, `rdex::minidump_loader::MinidumpLoader::{load, get_architecture, list_modules, get_dump}`, `rdex::minidump_memory::MinidumpMemory::new` + `.regions()`, `rdex::process_trait::*` (`VmMemory` is `Arc<dyn MemoryTrait + Send + Sync>` since `080a8d2`), `remu64::{Engine, Register, Permission, EngineMode, Flags}`, `remu64::memory::*`. Do not rename or re-type any of those. A removal of anything else needs the commit line "breaking: … VectRE does not use it (grep on 2026-09-18)".
- A change under `remu64/src` owes `perf.recorded` a digest — **the controller does that**; never edit `remu64/benches/perf.recorded`.
- Every new oracle case moves a census floor/cap in the same change with a dated paragraph in the file's house style; `is N, measured M` in the printout is slack — set it to M. Every new `RDEX_REQUIRE_*` goes into `ORACLE_STRICT_ENV` in `xtask/src/main.rs` and `cargo test -p xtask` must pass; `rdex/tests/api_census.rs` pins the number of distinct gate variables — measure and move it.
- Rule 3: inject the defect each new test claims to catch, quote the red run, restore; `git diff --stat` after every probe shows only your intended changes.
- One cargo invocation at a time in your worktree; never pipe a long cargo run through `head`/`grep -m`; redirect to a file, test `$?`, then read.
- Worktree first line: `git rev-parse HEAD` must print the BASE the dispatch names or a descendant; otherwise `git merge --ff-only <BASE>` and say so.
- Bugs of flags / instructions / CPUID → `remu64` only; PE / IAT / TEB / dump / ABI / shims → `rdex` only. TUI out of scope. No JIT, no other ISA, no VectRE edits, no force-push.
- **An auxiliary stream never refuses a dump the core streams load** (ruling, wave 3): a new accessor returns empty/`None` for absent *or unreadable*; only `from_handle`'s core checks refuse.
- Report file: the path the dispatch names, containing files touched (untracked listed), the exact commands with their final `test result:` lines, every rule-3 injection with its red output, the census lines you acted on, open questions.

---

### Task 1: PUSHFD/PUSHFQ store the image the SDM describes, and two wave-3 wording leftovers

**Files:**
- Modify: `remu64/src/engine/instructions/data_transfer.rs:1201-1260` (`execute_pushfq`), `remu64/tests/popf_rf_clear_test.rs` (extend, or a sibling `pushf_image_test.rs`), `remu64/tests/differential/veh.rs:160` (the exception-code name table: `0xC0000096` → `STATUS_PRIVILEGED_INSTRUCTION`), `remu64/tests/differential/census.rs:2265` area (`privileged_in_sequence` message states only "after the faulting byte" — it must cover a privileged code anywhere in a multi-instruction blob)
- Read first: SDM Vol. 2B `PUSHF/PUSHFD/PUSHFQ` Operation ("… the values of RF and VM are cleared in the image stored on the stack" for the 32- and 64-bit forms; the 16-bit form stores the low word as is), `popf_rf_clear_test.rs` (the hand-written shape and why the oracle cannot see RF: nothing in the engine sets it), wave 3's fix-wave note in `data_transfer.rs` beside `execute_popfq`

**Interfaces:** none new. `execute_pushfq` for `Code::Pushfd`/`Pushfq` masks `RF | VM` out of the stored image; `Pushfw` is unchanged.

**Why:** wave 2's fix wave found it and left it: the engine pushes RF/VM as found; silicon clears both in the stored image. Nothing sets them today, so it is unobservable through the oracle — which is exactly why it needs a hand-written pin before someone adds a setter.

- [ ] **Step 1: The pin, red first.** In the hand-written file: set `Flags::RF | Flags::VM` in `cpu.rflags` by hand, run `pushfq` and `pushfd` (Mode64 and Mode32 engines respectively), read the stored image back — bits 16 and 17 must be clear; `pushfw` stores the low word untouched. Red on the old code (quote: `left: 0x30xxx`). Rule 3 after the fix: re-inject "store as found" for `Pushfd` only → the Mode32 assertion red, the Mode64 one green — quote both lines.
- [ ] **Step 2: The engine.** Mask in `execute_pushfq` with a doc sentence citing the SDM line and pointing at the pin; keep the width dispatch as is.
- [ ] **Step 3: `veh.rs` name table** — add `0xC0000096 => "STATUS_PRIVILEGED_INSTRUCTION"` (and any other code the wave-3 rows now produce that prints "unnamed" — grep the test output for `unnamed`). Rule 3: none needed (a name table); say so.
- [ ] **Step 4: `privileged_in_sequence` wording** in `census.rs` — the message must say "a privileged encoding inside a multi-instruction blob is never a whole-blob comparison, wherever it sits"; keep the assertion.
- [ ] **Step 5: Green + commit.** Whole `cargo test -p remu64` under every strict variable (build all binaries first); coverage crate unchanged (say so). Commit: `remu64: PUSHFD/PUSHFQ clear RF and VM in the stored image as the SDM says, STATUS_PRIVILEGED_INSTRUCTION has a name, and the privileged-in-sequence message says where`.

---

### Task 2: rdex hygiene — the last dump-writing copy joins the fixture, the api-census const scan accepts every spelling, and three wave-3 minors

**Files:**
- Modify: `rdex/tests/peb_cross_format_oracle.rs:446-562` (its own `MiniDumpWriteDumpFn`/`write_dump`/`dump_directory` → `dump_fixture`), `rdex/tests/dump_fixture/mod.rs` (doc: "one copy" becomes true; if the peb oracle needs a null-callback variant, add `write_dump_without_callback` beside `write_dump` rather than a flag), `xtask/src/main.rs:117-122` (the `RDEX_REQUIRE_MINIDUMP_ORACLE` paragraph says "it gates two files" — recount), `rdex/tests/api_census.rs` (`strict_names_read`: `pub const NAME: &str = "RDEX_REQUIRE_…"` and `static NAME: &str = …` count like `const`; unit test for each spelling), `rdex/tests/minidump_exception_host_oracle.rs` (`AtomicU32Pair` → `AtomicU64`; the `OnceLock` re-entry noise on an already-red fixture — make the second failure name the first), `rdex/tests/structure_census.rs` (the forward half of `the_pe_sample_is_the_union_of_the_oracles_own_lists` still scans whole oracle files — use `list_constant` both ways; `pe_symbolizer_host_oracle.rs:1110` is the live instance that would otherwise leak)
- Read first: `dump_fixture/mod.rs` docs; `api_census.rs:941-990` (`strict_names_read` and its tests); review notes in `docs/superpowers/plans/2026-09-18-hardening-wave-3.md`'s banner

**Interfaces:** `dump_fixture::write_dump_without_callback(path, dump_type)` if needed (say whether it was).

- [ ] **Step 1** peb oracle on the fixture: green before/after (quote both), its strict variable routed through `skip_unless_windows_x64(var)`; `grep -rn "MiniDumpWriteDump" rdex/tests` must list only `dump_fixture/mod.rs` afterwards — quote the grep.
- [ ] **Step 2** api-census spellings with a rule-3 each (a `pub const` gate in a scratch file counted; without the change, not).
- [ ] **Step 3** the three minors, each with the red that shows the fix is live (for the union scan: a `"foo.dll"` in a helper of `pe_symbolizer_host_oracle.rs` must not count).
- [ ] **Step 4** `cargo test -p rdex` under all strict variables; xtask; commit: `rdex: the last dump-writing copy is in the fixture, the api census counts every gate spelling, and three wave-3 minors`.

---

### Task 3: `RtlLookupFunctionEntry` for the guest — the `.pdata` reader becomes something dumped code can call

**Files:**
- Create: `rdex/src/winapi/unwind.rs`, `rdex/tests/unwind_host_oracle.rs`
- Modify: `rdex/src/winapi/mod.rs` (register `RtlLookupFunctionEntry` with `ShimAbi::win64(3)` or the existing 64-bit convention — read how `GetProcAddress` is registered for the 64-bit table), `rdex/src/pe_exception.rs` (a `read_pe_exception_directory_from_memory` sibling that reads the directory out of guest memory given a module base — the headers are mapped; mirror how `pe_symbolizer.rs::parse_import_table` reads headers from memory), `rdex/tests/structure_census.rs` (PE row 3's note: "no shim" → the shim), `xtask/src/main.rs` (`RDEX_REQUIRE_UNWIND_ORACLE`), `rdex/tests/api_census.rs` (count)
- Read first: `rdex/src/winapi/loader.rs` (shim shape, `main_module`, `resolve_reporting_absence`), `rdex/tests/winapi_host_oracle.rs` (how a shim is compared with the genuine function on this host), `rdex/src/pe_exception.rs`

**Interfaces:**
- `PRUNTIME_FUNCTION RtlLookupFunctionEntry(DWORD64 ControlPc, PDWORD64 ImageBase, PUNWIND_HISTORY_TABLE HistoryTable)` — returns the **guest address** of the matching `RUNTIME_FUNCTION` inside the module's mapped `.pdata` (not a copy), writes `*ImageBase`, ignores `HistoryTable`; returns 0 with `*ImageBase` untouched when `ControlPc` is in no module or no entry contains it (that is what Windows does for leaf functions — say so in the doc). 32-bit guests: the export exists on WOW64's ntdll but x86 has no `.pdata`; the shim returns 0 there, documented.
- `pe_exception::read_pe_exception_directory_from_memory(memory: &dyn MemoryTrait, base: u64) -> Result<Vec<PeRuntimeFunction>>` plus a cache keyed by base in `WinEnvState` so a hot loop does not re-read the table (say where the cache lives and that it is invalidated by nothing — modules do not move in a dump).

**Why:** `__C_specific_handler`, `RtlUnwindEx`-based SEH prologues and every "get my caller" trick call it; VectRE's handoff §4 names it as the next capability; wave 3 built the reader and the host oracle it needs.

- [ ] **Step 1: Oracle first, red.** `unwind_host_oracle.rs`: load `System32\winhttp.dll` (in the PE oracles' list) both on the host (`LoadLibraryW`) and as `PeProcess::open`; for every 64th `.pdata` entry's `begin`, `begin+1`, `end-1` and for one address in a gap: call the host's `RtlLookupFunctionEntry` natively and the shim under the emulator through `FunctionExecutor::execute_win32_function` on the shim's trampoline address (or through a tiny guest stub that calls the import — read how `winapi_host_oracle.rs` invokes a shim); compare: null-ness, and when non-null the `RUNTIME_FUNCTION` bytes at the returned guest address vs the host's, and `*ImageBase` == module base. Red on the old tree: the API is unregistered → the run fails naming `RtlLookupFunctionEntry` (quote).
- [ ] **Step 2: The shim** as in Interfaces, with the from-memory reader and the cache. Rule 3: return `begin`-inclusive/`end`-inclusive → the `end-1`/gap probes red; drop `*ImageBase` write → red; quote.
- [ ] **Step 3: Census + strict var + api census.** Row 3 note updated (shim named); `RDEX_REQUIRE_UNWIND_ORACLE` in `ORACLE_STRICT_ENV`; api-census count moved. Commit: `rdex: RtlLookupFunctionEntry for the guest, over the .pdata reader, compared entry by entry with the host's own`.

---

### Task 4: PE `IAT` (12) and `SECURITY` (4) — a cross-check the import reader owed, and the certificate table read against imagehlp

**Files:**
- Modify: `rdex/src/pe_imports.rs` (when the `IAT` directory is present and non-empty, every thunk slot the walk writes must lie inside it — otherwise an error naming the slot and the directory; absent directory: no check, documented — some linkers omit it), `rdex/tests/pe_imports_test.rs` (fixture with an IAT directory: in-range green, one slot outside → error), `rdex/tests/structure_census.rs` (row 12 → `Compared` by the existing `pe_process_host_oracle.rs::the_import_slots_we_read_agree_with_the_linkers_own_iat_directory`, reader `read_pe_imports`; row 4 → `Compared`; `PE_IGNORED_CAP` 4 → 2; `PE_CLASSIFIED_FLOOR` 8 → 10)
- Create: `rdex/src/pe_certificates.rs`, `rdex/tests/pe_certificates_test.rs`, `rdex/tests/pe_certificates_host_oracle.rs`
- Modify: `rdex/src/lib.rs` (module + re-exports), `xtask/src/main.rs` (`RDEX_REQUIRE_PE_CERTIFICATES_ORACLE`), `rdex/tests/api_census.rs`, `rdex/tests/pe_fixture/mod.rs` (`Fixture::certificate_table(blob)` — appended to the FILE, not mapped; the builder must write the directory entry as a file offset)
- Read first: `pe_exports.rs` (reader shape), `pe_image.rs:765-790` (`data_directory` — note the SECURITY entry is a file offset; `PeImage::load(file)` keeps `image()` mapped, so the reader takes the **file bytes**), `winnt.h` `WIN_CERTIFICATE { dwLength: u32, wRevision: u16, wCertificateType: u16, bCertificate[] }`, entries 8-byte aligned

**Interfaces:**
- `pub struct PeCertificate { pub offset: u64, pub length: u32, pub revision: u16, pub kind: u16 }` and `pub fn read_pe_certificates(file: &[u8]) -> Result<Vec<PeCertificate>>` — empty for no directory; an error for a directory past EOF, an entry whose `dwLength < 8`, or an entry that runs past the directory. The certificate bytes are NOT interpreted (no Authenticode verification — say so; VectRE only needs "signed, by how many certificates, of which kind").
- The IAT check lives inside `read_pe_imports` and is on by default (a PE whose import thunks lie outside its declared IAT is corrupt).

- [ ] **Step 1 IAT**: fixture red-first (slot outside the directory accepted on the old reader), then the check, then green; the host oracle already compares the walk against the linker's IAT directory — cite it in the row.
- [ ] **Step 2 SECURITY**: fixture tests (two certificates, padding, `dwLength` too small, past EOF), each red under one injection; the host oracle: for each of the four `System32` DLLs plus `esent.dll` (unsigned — the 8/9 case in the census), `ImageEnumerateCertificates` + `ImageGetCertificateHeader` (imagehlp.dll) on the file handle vs `read_pe_certificates(file)`: count, and per entry `dwLength`/`wRevision`/`wCertificateType`. Rule 3: 8-byte alignment dropped → the second certificate's header wrong → red (find a file with two entries; if none in the sample, the fixture with two is the pin and say so).
- [ ] **Step 3** census rows, cap 4 → 2, floor 8 → 10, strict var, api census, xtask. Commit: `rdex: import thunks are checked against the IAT directory, and the certificate table is read and compared with imagehlp — PE ignored 4 → 2`.

---

### Task 5: PE `LOAD_CONFIG` (10) — read, and the security cookie initialised the way ntdll does it

**Files:**
- Create: `rdex/src/pe_load_config.rs`, `rdex/tests/pe_load_config_test.rs`
- Modify: `rdex/src/pe_process.rs` (after mapping: if the image has a `SecurityCookie` VA and the value there equals the compiler default — `0x2B99_2DDF_A232` for PE32+, `0xBB40_E64E` for PE32 — write a non-default cookie the way `LdrpInitSecurityCookie` does; deterministic here: `default ^ (base >> 12) | 1`, documented as "not random, so a run is reproducible; distinct from the default, which is what the check needs"), `rdex/tests/pe_process_host_oracle.rs` (the existing `every_mapped_byte_matches_the_windows_loader` already **excludes** the cookie because the host randomises it — add the positive assertion beside it: host cookie ≠ default, rdex cookie ≠ default, both at the VA the directory names), `rdex/tests/structure_census.rs` (row 10 → `Compared`; cap 2 → 1; floor 10 → 11), `rdex/src/lib.rs`, `rdex/tests/pe_fixture/mod.rs` (`Fixture::load_config(blob)` with `Size`, `SecurityCookie`, `GuardFlags`, `GuardCFFunctionTable/Count`, `SEHandlerTable/Count` at their PE32/PE32+ offsets)
- Read first: `IMAGE_LOAD_CONFIG_DIRECTORY32/64` layouts in `winnt.h` (the `Size` field governs how much of the struct exists — a 0x40-byte directory from an old linker has no Guard fields), `pe_process_host_oracle.rs` (where the cookie is excluded and why)

**Interfaces:**
- `pub struct PeLoadConfig { pub size: u32, pub security_cookie_va: Option<u64>, pub se_handler_table: Option<(u64, u64)>, pub guard_cf_check_function_pointer_va: Option<u64>, pub guard_cf_function_table: Option<(u64, u64)>, pub guard_flags: Option<u32> }` and `pub fn read_pe_load_config(image: &PeImage) -> Result<Option<PeLoadConfig>>` — `None` for no directory; fields `None` when `Size` stops before them; an error for a `Size` larger than the directory or past the image. Guard CF is **read, not enforced** — say so.
- `PeProcess::security_cookie() -> Option<(u64, u64)>` (VA, value written) so a caller can see what was done.

- [ ] **Step 1** fixture tests: PE32 and PE32+ layouts, short `Size` → `None` fields, bad `Size` → error; each red under one injection (e.g. the PE32 cookie offset off by 4).
- [ ] **Step 2** the cookie in `PeProcess`, and the oracle assertions; rule 3: skip the write → rdex cookie == default → red.
- [ ] **Step 3** census, strict-var reuse (`RDEX_REQUIRE_PE_PROCESS_ORACLE` already gates the host oracle file — no new variable; say so), api census unchanged. Commit: `rdex: the load-config directory is read, and a mapped image gets its security cookie as ntdll would — PE ignored 2 → 1`.

---

### Task 6: PE `RESOURCE` (2) — the resource tree read, and `FindResource`/`LoadResource`/`SizeofResource`/`LockResource` for the guest, compared with the host's own

**Files:**
- Create: `rdex/src/pe_resources.rs`, `rdex/src/winapi/resources.rs`, `rdex/tests/pe_resources_test.rs`, `rdex/tests/pe_resources_host_oracle.rs`
- Modify: `rdex/src/winapi/mod.rs` (register `FindResourceA/W`, `FindResourceExA/W`, `LoadResource`, `SizeofResource`, `LockResource`, `FreeResource`), `rdex/src/lib.rs`, `rdex/tests/structure_census.rs` (row 2 → `Compared`; **`PE_IGNORED_CAP` 1 → 0**; floor 11 → 12), `xtask/src/main.rs` (`RDEX_REQUIRE_PE_RESOURCES_ORACLE`), `rdex/tests/api_census.rs`, `rdex/tests/pe_fixture/mod.rs` (`Fixture::resources(blob)` — a three-level tree builder: type → name → language → `IMAGE_RESOURCE_DATA_ENTRY`)
- Read first: `IMAGE_RESOURCE_DIRECTORY` / `_ENTRY` / `_DATA_ENTRY` / `_DIR_STRING_U` in `winnt.h` (high bit of `Name` = string name at that offset; high bit of `OffsetToData` = subdirectory); `loader.rs` shim shape; `winapi_host_oracle.rs` for calling the genuine function and the shim on the same input

**Interfaces:**
- `pub enum ResourceId { Id(u16), Name(String) }`, `pub struct PeResource { pub kind: ResourceId, pub name: ResourceId, pub language: u16, pub data_rva: u32, pub size: u32, pub code_page: u32 }`, `pub fn read_pe_resources(image: &PeImage) -> Result<Vec<PeResource>>` (flat list, depth-first, the directory's own order; empty for none; error for a loop or an entry past the directory — a resource directory can point at itself in a malformed file, so keep a visited set).
- `pub fn find_resource(resources: &[PeResource], kind: &ResourceId, name: &ResourceId, language: Option<u16>) -> Option<&PeResource>` with Windows' language fallback order (exact → neutral (0) → first).
- Shims: `FindResourceW(hModule, lpName, lpType)` returns a guest `HRSRC` = the **guest address of the `IMAGE_RESOURCE_DATA_ENTRY`** (that is what Windows returns — the oracle checks it); `LoadResource` returns `HGLOBAL` = base + `data_rva`; `LockResource(h)` returns `h`; `SizeofResource` the entry's size; `FreeResource` returns 0. `MAKEINTRESOURCE` values (high word zero) are ids; otherwise a wide/ANSI string name.

- [ ] **Step 1** fixture tests (ids, a string name, two languages, a self-loop refused), each red under one injection.
- [ ] **Step 2** the host oracle: for the four `System32` DLLs, host `FindResourceW(h, MAKEINTRESOURCE(1), RT_VERSION)` → `SizeofResource` → `LockResource` bytes; the reader's `find_resource` on the same file must give the same size and the same bytes at `data_rva`; the shims under the emulator on the DLL loaded as `PeProcess` must return an `HRSRC` whose guest bytes are that `IMAGE_RESOURCE_DATA_ENTRY`, and `SizeofResource`/`LockResource` the same size/bytes. Also one `RT_STRING` block and one `RT_MANIFEST` where present (count and report which DLL had which). Rule 3: language fallback wrong → red on a DLL with a non-neutral language; entry-address off by 16 → `HRSRC` bytes red.
- [ ] **Step 3** census (row 2, **cap 0**), strict var, api census, xtask. Commit: `rdex: the resource tree is read and FindResource/LoadResource/SizeofResource/LockResource answer from it, compared with the host's — PE ignored 1 → 0`.

---

### Task 7: minidump streams 13, 17, 21, 22 — dynamic function tables, thread info, system memory info, process VM counters

**Files:**
- Modify: `rdex/src/minidump_loader.rs` (four accessors), `rdex/tests/minidump_streams_host_oracle.rs` (extend — same fixture flow, one dump written with `MiniDumpWithThreadInfo`), `rdex/tests/structure_census.rs` (rows 13/17/21/22 → `Compared`; `STREAM_IGNORED_CAP` 6 → 2; `STREAM_CLASSIFIED_FLOOR` 10 → 14), `rdex/src/winapi/unwind.rs` (the shim from Task 3 consults `dynamic_function_tables()` for a `ControlPc` in no module — documented; if Task 3 has not merged when you start, write the accessor and leave the consumer sentence for the merge)
- Read first: `minidump` 0.27's `MinidumpThreadInfoList`, `MinidumpSystemMemoryInfoStream`? (check which of streams 13/21/22 the crate parses — for the ones it does not, read the raw stream bytes through `get_raw_stream(kind)` and parse the fixed layout from `minidumpapiset.h`: `MINIDUMP_FUNCTION_TABLE_STREAM`/`_DESCRIPTOR`, `MINIDUMP_SYSTEM_MEMORY_INFO_1`, `MINIDUMP_PROCESS_VM_COUNTERS_2`), the wave-3 accessors' style

**Interfaces:**
- `dynamic_function_tables() -> Vec<DynamicFunctionTable { min_address: u64, max_address: u64, base_address: u64, entries: Vec<PeRuntimeFunction> }>`
- `thread_info() -> Vec<ThreadInfo { thread_id: u32, start_address: u64, affinity: u64, create_time: u64, exit_time: u64, kernel_time: u64, user_time: u64, dump_flags: u32 }>`
- `system_memory_info() -> Option<SystemMemoryInfo { … the fields of MINIDUMP_SYSTEM_MEMORY_INFO_1's BasicInfo/PerformanceInfo you can compare … }>`
- `process_vm_counters() -> Option<ProcessVmCounters { page_fault_count, peak_working_set_size, working_set_size, … }>`
- All: empty/`None` for absent or unreadable.

- [ ] **Step 1** oracle: before the dump, `RtlAddFunctionTable` a one-entry table at a known address (this process, x64), read this thread's start address (`NtQueryInformationThread(ThreadQuerySetWin32StartAddress)`), times (`GetThreadTimes`), `GlobalMemoryStatusEx`, `GetProcessMemoryInfo`; after loading the dump: the dynamic table entry is listed with its address range; this thread's `start_address` equals the host's; times are ≤ the host's read-after (monotone); `total_physical` equals; `working_set_size` within the two host reads. Rule 3 per accessor (wrong tid / off-by-one field offset / dropped table).
- [ ] **Step 2** census rows, cap 6 → 2, floor 10 → 14. Commit: `rdex: dynamic function tables, thread info, system memory info and process VM counters are read from the dump and compared with the process that wrote it — stream ignored 6 → 2`.

---

### Task 8: minidump streams 12 (`HandleData`) and 19 (`Token`) — the guest's real handles seed the object table, and the token is read

**Files:**
- Modify: `rdex/src/minidump_loader.rs` (`handles() -> Vec<HandleEntry { handle: u64, type_name: String, object_name: String, attributes: u32, granted_access: u32 }>`, `token() -> Option<TokenInfo { user_sid: String, … }>`), `rdex/src/winapi/object.rs` + `mod.rs` (`WindowsEnvironment::seed_handles_from(&[HandleEntry])`: for each entry whose type is one the object table models — Event, Mutant, Semaphore, Section? — reserve the guest's handle value so `CloseHandle`/`WaitForSingleObject` on a HANDLE the dump's memory holds resolves to an object of that kind and name instead of "unknown handle"; other types are recorded as `ObjectKind::Foreign(type_name)` so the failure names the type), `rdex/src/executor.rs` (`install_windows_environment` seeds from the process when it is a `MinidumpLoader` — through a `ProcessTrait` default method `handles()` returning empty, overridden by the loader), `rdex/tests/minidump_streams_host_oracle.rs` (extend: a named event and a named mutex created before the dump with `MiniDumpWithHandleData`; the token via `GetTokenInformation(TokenUser)`), `rdex/tests/structure_census.rs` (rows 12/19 → `Compared`; **`STREAM_IGNORED_CAP` 2 → 0**; floor 14 → 16), `rdex/tests/winapi_test.rs` or a new `handle_seed_test.rs` (a seeded Event handle answers `WaitForSingleObject`/`SetEvent`/`CloseHandle` like one the guest created)
- Read first: `minidump` 0.27 `MinidumpHandleDataStream` / `MinidumpHandleDescriptor` (type/object names are RVAs to `MINIDUMP_STRING`), `MinidumpToken`? (raw: `MINIDUMP_TOKEN_INFO_LIST` / `_HEADER` with the token data blob — `TOKEN_USER` etc. are `GetTokenInformation` layouts), `object.rs` (`ObjectKind`, `create_event`, `open_named`, `status`)

**Interfaces:** as above; `ProcessTrait::handles(&self) -> Vec<HandleEntry>` default empty (additive; VectRE implements no `ProcessTrait`).

- [ ] **Step 1** oracle: the event and mutex created on this thread appear in `handles()` with `type_name` "Event"/"Mutant" and their names; the token's user SID string equals `ConvertSidToStringSidW` of `GetTokenInformation(TokenUser)`. Rule 3: name RVA read as ANSI → red; SID sub-authority count off by one → red.
- [ ] **Step 2** the seed: after `install_windows_environment`, `WaitForSingleObject(handle_from_dump, 0)` on the seeded Event returns `WAIT_TIMEOUT`/`WAIT_OBJECT_0` per its state, and on an unseeded value the existing "unknown handle" failure; rule 3: seed skipped → the first red.
- [ ] **Step 3** census (cap **0**, floor 16); no new strict variable (the streams oracle's gate covers it); api census unchanged. Commit: `rdex: the dump's handle table seeds the object table and the token is read — stream ignored 2 → 0`.

---

## Dispatch order

Wave A (parallel, base = `dbeba49` or later): Task 1 (remu64), Task 2 (rdex tests), Task 3 (rdex shim). Wave B (after A merges; parallel): Task 4, Task 5, Task 6 — all edit `structure_census.rs`'s PE rows/constants and `ORACLE_STRICT_ENV`; the controller merges the constants by re-measuring. Wave C: Task 7, Task 8 (both extend `minidump_streams_host_oracle.rs` — Task 8 waits for Task 7's merge). Then: bench + digest (Task 1 touched `remu64/src`), docs (H8 closed: both caps 0), final whole-branch review, one fix wave, push.

## Out of scope, and why

- `RtlVirtualUnwind` / a real unwinder over `UNWIND_INFO` — its own wave; Task 3 gives the guest the lookup, which is what SEH prologues and `RtlLookupFunctionEntry`-based tricks call first.
- Authenticode verification — Task 4 reads the certificate table's headers; verifying signatures is a cryptography dependency this project does not want.
- Guard CF enforcement — Task 5 reads the tables; enforcing indirect-call targets is a policy decision for the guest environment, not a reader.
- The TUI, other ISAs, JIT.
