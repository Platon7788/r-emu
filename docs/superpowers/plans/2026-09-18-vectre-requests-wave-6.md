# Wave 6 — VectRE's requests: what the consumer hit, in the consumer's order

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Answer `D:\GitHub\Rust_Projects\VectRE\docs\rdex-requests-2026-09-18.md` — the consumer's list of what it needs from rdex next, written after it replaced its own parsers with rdex's — in the priority the consumer gave (§E): first the readers that let it delete code and the load path that stops it patching headers, then the seeds and boundaries that grow its function count, then the dump features, then the quality contracts that keep every reader from the traps it already fell into. Block A (items 1, 2, 5, 6, 11) is wave 5 Task 7; this plan is items 3, 4, 7–10, 12–29. `docs/VECTRE-REQUESTS-STATUS.md` (created by wave 5 Task 7) is the ledger the consumer reads: every task here updates its rows in the same commit.

**Architecture:** Same discipline as waves 2–5 — host oracle first and red, rule 3 on every test, census or record moved in the same commit, the host wins over the brief when measured. Two new shapes this wave introduces and every later task uses: (1) a **typed refusal model** (`rdex::diagnostics::{Refusal, Severity}` and per-reader error enums with `Display`) that replaces `anyhow` strings on the public reader surface without breaking the `anyhow::Result` callers (each enum implements `std::error::Error`, and the reader's `Result<T, E>` converts into `anyhow` at the boundary VectRE does not use); (2) a **never-panic property harness** (`rdex/tests/never_panics.rs`, `proptest` mutations of headers and directories, one entry per public reader) that is the second half of the ceilings rule. The seed/boundary readers (CFG tables, TLS callbacks, EH handler data, RTTI, pointer tables) are pure readers over `PeImage`/guest memory with host oracles where the host has an answer (`RtlLookupFunctionEntry` for chains, `__C_specific_handler`'s own scope table shape from wave 5's fixtures, `dbghelp`'s `SymFromAddr` for RTTI names when a PDB is present, `LdrpHandleTlsData`'s effect for TLS callbacks on a really loaded module).

**Tech Stack:** Rust 2024; `proptest` (already a dev-dep of remu64; add to rdex dev-deps); kernel32/ntdll/dbghelp/imagehlp FFI in `rdex/tests/**` only; `rdex/src` stays `#![deny(unsafe_code)]` with its one block.

**Spec:** `D:\GitHub\Rust_Projects\VectRE\docs\rdex-requests-2026-09-18.md` (the consumer's numbered list — the numbers below are its numbers); `docs/VECTRE-HANDOFF.md` (what the consumer was told and must stay true); `DOREALIZATSIYA.md` (contract, stop-list); the six rules in `docs/plans/production.md`.

## Global Constraints

- Toolchain `stable`; MSRV `1.98`. Do not touch either.
- `cargo fmt --all` and `cargo clippy --workspace --all-targets -- -D warnings` clean before you report.
- **No `\` line continuation inside a user-visible string literal.**
- `unsafe` forbidden in `remu64`, `remu64-protocol`, `remu64-tui`; `rdex/src` has one allowed block; add none under `src/`. `tests/` may carry FFI with SAFETY comments.
- **VectRE-consumed API** (grep 2026-09-18, plus what wave 5 Task 7 re-typed): `PeImage::{load, load_at}`, `PeInspect`, `read_pe_exports[_from_memory]`, `read_pe_imports`, `ImportName`, `read_pe_exception_directory[_from_memory]`, `read_unwind_info`, `virtual_unwind`, `read_pe_load_config`, `TlsDirectory`, `read_pe_resources`, `read_pe_certificates`, `MinidumpLoader::{load, get_architecture, list_modules, get_dump}` and every accessor `docs/VECTRE-HANDOFF.md` §1.1 lists, `MinidumpMemory::new` + `.regions()`, `process_trait::*` (`ModuleHit`), `PeSymbolizer`, `remu64::{Engine, Register, Permission, EngineMode, Flags}`, `remu64::memory::*`. Never rename/re-type; a removal of anything else carries "breaking: … VectRE does not use it (grep on <date>)". **Adding an error type to a reader's `Result` is a re-type**: keep the existing `anyhow::Result` signature and add the typed variant beside it (`read_pe_exports` stays; `read_pe_exports_typed` / `PeImage::load_typed` return the enum), or make the enum convert into `anyhow::Error` so the existing signature's callers see no change — Task 1 decides once and every later task follows.
- A change under `remu64/src` owes `perf.recorded` a digest — controller only. Nothing in this wave should touch `remu64/src`.
- **Ceilings on everything declared** (item 25): a number read from a file or guest memory is never an allocation size — each reader names its cap (`MAX_*` constants beside `MAX_EXCEPTION_DIRECTORY_SIZE`) and refuses by name above it. **Checked arithmetic on every address** (item 26): `checked_*`, `get`, never a bare `+` on a value from the image. **Full result or named refusal** (item 24): no reader returns a prefix of what it declared.
- Every new oracle case moves a census floor/cap or the record in the same commit with a dated paragraph; every new `RDEX_REQUIRE_*` enters `ORACLE_STRICT_ENV` and the api-census pin moves; `[api-census]`/`[structure-census]` sections of `remu64/tests/census.recorded` re-blessed when their numbers move; README marker cells follow (the xtask test is the arbiter).
- Rule 3 for every test: inject, quote red, restore, `git diff --stat` clean.
- One cargo at a time in your worktree; never pipe a long cargo run through `head`; per-task scratch subdirectory.
- Worktree first line: `git rev-parse HEAD` prints the BASE or a descendant, else `git merge --ff-only <BASE>`.
- Do NOT edit anything under `D:\GitHub\Rust_Projects\VectRE` — read it to learn what the consumer parses today; the consumer's agent adopts rdex's readers on its side.
- Report file: the dispatch's path (or the worktree copy if refused, said so), with files, commands + `test result:` lines, every rule-3 red, census/record lines, the `VECTRE-REQUESTS-STATUS.md` rows you moved, open questions.

---

### Task 1: Typed refusals and lenient loading — items 4, 3, 28 (and the shape every later task uses)

**Files:**
- Create: `rdex/src/diagnostics.rs` (`Refusal`, `Severity`, `Diagnostics`), `rdex/tests/pe_load_lenient_test.rs`
- Modify: `rdex/src/pe_image.rs` (`PeLoadError` enum, `LoadOptions`, `PeImage::load_with(file, LoadOptions) -> Result<(PeImage, Diagnostics), PeLoadError>`; `load`/`load_at` keep their signatures and become `load_with(Strict)` + `anyhow` conversion), `rdex/src/pe_exports.rs` (`PeExportsError { NotSorted, NotWholeEntries, TooSmall, CountAboveCeiling { declared, cap }, … }`), `rdex/src/pe_exception.rs` (`PeExceptionError` — the same three names the requests file quotes), `rdex/src/lib.rs`, `rdex/tests/pe_image_test.rs` (extend), `rdex/tests/pe_image_host_oracle.rs` (extend: a lenient load of `jscript9.dll`-class images equals the strict load where the strict load succeeds), `docs/VECTRE-REQUESTS-STATUS.md`
- Read first: the requests file items 3, 4, 28 and the two consumer sites named there (`vect-image/src/relocs.rs` — the header surgery this task retires; `Image::diagnostics()`), `pe_image.rs` (`load_typed`, `check_not_managed`, the relocation walker and the directory bounds — where the refusals are raised today), `pe_exception.rs` (`MAX_EXCEPTION_DIRECTORY_SIZE` — the ceiling pattern)

**Interfaces:**
```rust
pub enum Severity { Refused, Degraded, Note }
pub struct Refusal { pub severity: Severity, pub subject: String /* "relocations", "directory 12 (IAT)", "section .vmp0" */, pub message: String }
pub struct Diagnostics { pub entries: Vec<Refusal> }   // impl Display: one line per entry, severity first
pub enum PeLoadError { NotPe { reason: String }, ManagedImage { metadata_rva: u32 }, MalformedRelocations { block_index: u32, reason: String }, DirectoryPastImage { index: usize, rva: u32, size: u32, size_of_image: u32 }, SectionPastImage { name: String, rva: u32, size: u32, size_of_image: u32 }, SectionsOverlap { first: String, second: String }, ImageTooLarge { size_of_image: u64, cap: u64 }, Other(String) }  // impl Display + std::error::Error; From<PeLoadError> for anyhow::Error
pub struct LoadOptions { pub relocate: bool /* false = map at the preferred base, ignore the relocation directory entirely */, pub directories: DirectoryPolicy }
pub enum DirectoryPolicy { Strict /* any directory past the image refuses the load */, Lenient /* the directory is dropped, a Refusal::Degraded names it, PeImage::data_directory answers None for it */ }
impl PeImage { pub fn load_with(file: &[u8], options: LoadOptions) -> Result<(PeImage, Diagnostics), PeLoadError>; pub fn load_lenient(file: &[u8]) -> Result<(PeImage, Diagnostics), PeLoadError> /* relocate: false, Lenient */; pub fn diagnostics(&self) -> &Diagnostics; }
pub enum PeExportsError { NotSorted { first_unsorted: usize }, NotWholeEntries { declared: u32, bytes: u32 }, TooSmall { size: u32, minimum: u32 }, CountAboveCeiling { declared: u32, cap: u32 }, NameTooLong { ordinal: u32, cap: usize }, OutsideImage { rva: u32, size_of_image: u32 } }
pub enum PeExceptionError { NotSorted { first_unsorted: usize }, NotWholeEntries { declared: u32, entry_size: u32 }, TooSmall { size: u32, minimum: u32 }, AboveCeiling { size: u32, cap: u32 }, OutsideImage { rva: u32, size_of_image: u32 } }
```
Rulings to carry: a malformed relocation chain under `relocate: false` is a `Refusal::Note` (nothing needed it), under `relocate: true` still a `PeLoadError::MalformedRelocations`; a `.NET` image is refused by name under both policies (item 8 gives it a reader, not a load); `Lenient` never silently truncates a directory that is *partly* inside the image — it is dropped whole and named (item 24).

- [ ] **Step 1: Red first.** `pe_load_lenient_test.rs` on fixtures: (a) a relocation directory pointing past the image, loaded at the preferred base with `load_lenient` → `Ok` with one `Degraded` entry naming "relocations" and `relocations()` empty; the same file under `load` → `Err(PeLoadError::MalformedRelocations { .. })` whose `Display` contains the old substring `base relocation table is malformed` (VectRE matches on it today — keep it until the consumer moves); (b) an IAT directory past `SizeOfImage` → `load` refuses `DirectoryPastImage { index: 12, .. }`, `load_lenient` loads with `data_directory(12) == None` and a `Degraded` entry; (c) a section past the image → refused under both (a section is not a directory). Host oracle: every System32 sample loads identically under `load` and `load_lenient` (same bytes, empty diagnostics). Rule 3: lenient policy dropping a directory without a diagnostics entry → red; `MalformedRelocations` losing the substring → red.
- [ ] **Step 2: The enums on exports and exception readers**, `read_pe_exports_typed`/`read_pe_exception_directory_typed` (or the conversion route — decide and write the decision into `diagnostics.rs`'s module doc; every later task follows it). Rule 3: `NotSorted` reported with the wrong index → red.
- [ ] **Step 3: Status rows, HANDOFF §1.4 (`load_lenient`, `diagnostics()`), commit:** `rdex: typed refusals and lenient loading — PeLoadError, LoadOptions, Diagnostics; the exports and exception readers name their refusals (VectRE items 3, 4, 28)`.

---

### Task 2: Seeds and boundaries — items 9, 10a, 11's consumer (entry points, TLS callbacks, CFG tables, scope tables as function seeds)

**Files:**
- Create: `rdex/src/pe_seeds.rs`, `rdex/tests/pe_seeds_test.rs`, `rdex/tests/pe_seeds_host_oracle.rs`
- Modify: `rdex/src/pe_load_config.rs` (`guard_cf_function_table()` reads the whole table: `GuardCFFunctionTable`/`Count` with the per-entry stride from `GuardFlags` bits 28..31 (`IMAGE_GUARD_CF_FUNCTION_TABLE_SIZE_MASK` — the extra bytes per entry) — ceiling 1,000,000 entries; `guard_eh_continuation_table()` likewise; `se_handler_table()` for PE32), `rdex/src/pe_image.rs` (`tls_callbacks() -> Result<Vec<u64>>` reads the callbacks array to its NULL terminator, ceiling 4096, through `TlsDirectory.callbacks_address` at the image's width), `rdex/src/pe_exception.rs` (`scope_table_of(memory, base, info) -> Result<Option<ScopeTable>>` when the handler is `__C_specific_handler` — the `SCOPE_TABLE_AMD64` reader wave 5 Task 3 wrote inside `winapi/exceptions.rs` moves here and the shim calls it), `rdex/src/lib.rs`, `rdex/tests/structure_census.rs` (TLS row 9: read → **Compared** — the callback array against the host's really-loaded module), `xtask/src/main.rs` (`RDEX_REQUIRE_PE_SEEDS_ORACLE`), `rdex/tests/api_census.rs` (gate pin +1), `docs/VECTRE-REQUESTS-STATUS.md`
- Read first: requests item 9 (the `vectre.exe` measurement: 616 of 14,700 functions reachable only through pointer tables), 10a, and `vect-analysis/src/discovery.rs` (read-only: what a seed is to the consumer); `pe_load_config.rs` (the CFG fields it already reads), `winnt.h` `IMAGE_GUARD_CF_*` flags, `pe_image.rs::tls_directory`, `winapi/exceptions.rs` (the scope-table reader to lift)

**Interfaces:**
```rust
pub enum EntryKind { EntryPoint, TlsCallback, GuardCfFunction { flags: u8 /* the per-entry extra byte(s) */ }, GuardEhContinuation, SeHandler /* PE32 */, Export { ordinal: u32 }, DllMain /* == EntryPoint for a DLL, named separately so the consumer can label it */ }
pub struct Seed { pub va: u64, pub kind: EntryKind }
pub fn entry_points(image: &PeImage) -> Result<Vec<Seed>>;   // deduplicated by (va, kind); sorted by va; every table's ceiling named
pub struct ScopeTable { pub entries: Vec<ScopeEntry> }   pub struct ScopeEntry { pub begin: u32, pub end: u32, pub filter: u32 /* 0 = __finally */, pub jump_target: u32 /* 0 = __finally */ }
pub fn scope_table_of(memory: &dyn MemoryTrait, base: u64, info: &UnwindInfo, handler_names: &dyn Fn(u64) -> Option<String>) -> Result<Option<ScopeTable>>;  // Some only when the handler resolves to __C_specific_handler (by import/export name — the resolver is the caller's, VectRE has one, rdex's environment has one)
pub fn handler_data_seeds(table: &ScopeTable, base: u64) -> Vec<Seed>;   // filter and jump-target VAs as seeds, EntryKind::ScopeFilter / ScopeHandler (add the two variants)
```

- [ ] **Step 1: Oracle red first.** On the four System32 DLLs really loaded by the host: (a) TLS callbacks — the array rdex reads equals the array at `IMAGE_TLS_DIRECTORY.AddressOfCallBacks` in the *loaded* module (the loader relocated it; compare through the relocation delta) and the count matches what walking the loaded array to NULL gives; (b) the CFG function table — every entry's RVA is inside a code section and, where the host exposes `LdrControlFlowGuardEnforced`/the module's `GuardCFCheckFunctionPointer` target, that target is in the table; count against the header's `GuardCFFunctionCount`, stride against `GuardFlags`; (c) the scope table of every `__C_specific_handler`-handled function in the sample equals the one wave 5's shim reads (one reader now) and, for the fixture module of `seh_host_oracle.rs`, equals the table the host dispatched over; (d) `entry_points` on `vectre.exe`-class binaries is not available here — use the four DLLs and assert the seed count per kind against a dated floor. Red on the old tree: functions absent.
- [ ] **Step 2: Readers with ceilings**; rule 3 per kind: CFG stride ignored → red on a table with `GuardFlags` extra byte; TLS array read past its NULL → red; scope entry `jump_target == 0` classified as a handler → red; `entry_points` returning a seed for a `GuardCFFunctionTable` entry outside every section → red.
- [ ] **Step 3: Census row 9 TLS → Compared, strict var, status rows, HANDOFF, commit:** `rdex: function seeds — entry points, TLS callbacks, Guard CF and EH-continuation tables, __C_specific_handler scope tables as data — each compared with the host's loaded module (VectRE items 9, 10a)`.

---

### Task 3: C++ EH handler data — item 10b (`__CxxFrameHandler3/4` FuncInfo, v4 compressed)

**Files:**
- Create: `rdex/src/pe_cxx_eh.rs`, `rdex/tests/pe_cxx_eh_test.rs`, `rdex/tests/pe_cxx_eh_host_oracle.rs`
- Modify: `rdex/src/pe_seeds.rs` (`handler_data_seeds` gains catch funclets and unwind funclets), `rdex/src/lib.rs`, `xtask/src/main.rs` (`RDEX_REQUIRE_CXX_EH_ORACLE`), `rdex/tests/api_census.rs`, `docs/VECTRE-REQUESTS-STATUS.md`
- Read first: item 10b; the MSVC EH layouts — `FuncInfo` (magic `0x19930520..22`, `maxState`, `pUnwindMap`, `nTryBlocks`, `pTryBlockMap`, `nIPMapEntries`, `pIPtoStateMap`, `pESTypeList`, `EHFlags`), `UnwindMapEntry { toState, action }`, `TryBlockMapEntry { tryLow, tryHigh, catchHigh, nCatches, pHandlerArray }`, `HandlerType { adjectives, pType, dispCatchObj, addressOfHandler }`, `IpToStateMapEntry { Ip, State }`; the v4 (`__CxxFrameHandler4`) compressed format: header byte flags, `readInt`/`readUnsigned` varint encoding, `UWMap`/`TryBlockMap`/`IP2StateMap` with `contIp` and separated funclets — the reference is `vcruntime`'s `ehdata4_export.h`/`ehdata4_forward.h` (public in the MSVC CRT sources shipped with VS) — quote the layouts into the module doc, do not infer; `rdex/src/unwind.rs` (`handler_rva`/`language_data_rva`)

**Interfaces:**
```rust
pub enum CxxFuncInfo { V3(FuncInfo3), V4(FuncInfo4) }
pub struct FuncInfo3 { pub magic: u32, pub max_state: u32, pub unwind_map: Vec<(i32 /*to_state*/, u32 /*action rva, 0 = none*/)>, pub try_blocks: Vec<TryBlock>, pub ip_to_state: Vec<(u32 /*ip rva*/, i32 /*state*/)>, pub flags: u32 }
pub struct TryBlock { pub try_low: i32, pub try_high: i32, pub catch_high: i32, pub handlers: Vec<CatchHandler> }
pub struct CatchHandler { pub adjectives: u32, pub type_descriptor_rva: u32 /* 0 = catch(...) */, pub catch_object_disp: i32, pub handler_rva: u32 /* the funclet */ }
pub struct FuncInfo4 { /* the same fields, decoded from the compressed form; plus */ pub separated_funclets: Vec<(u32 /*funclet rva*/, u32 /*its FuncInfo rva*/)> }
pub fn read_cxx_func_info(memory: &dyn MemoryTrait, base: u64, language_data_rva: u32, handler_kind: CxxHandlerKind /* Frame3 | Frame4, from the handler's resolved name */) -> Result<CxxFuncInfo>;  // ceilings: states/try-blocks/handlers/ip-entries <= 65536 each, named
```

- [ ] **Step 1: Oracle red first.** The host oracle is `vcruntime140.dll` and `msvcp140.dll`/`ucrtbase.dll`-class System32 images (both handler versions appear: `__CxxFrameHandler4` in VS 2019+ images, `3` in older) really loaded: for every function whose handler resolves to one of the two, decode the FuncInfo and assert (a) every `handler_rva` and `action` RVA is inside a code section and inside *some* `RUNTIME_FUNCTION` (funclets have their own entries — the same table wave 3 reads), (b) every `type_descriptor_rva` points at a `TypeDescriptor` whose name starts with `.?A` (the MSVC mangling), (c) `ip_to_state` is sorted by ip and every ip is inside the function or its funclets, (d) the state count matches `max_state`. Dated floors on functions decoded per version. There is no `Rtl*` API that decodes FuncInfo; the invariants above are the host's data agreeing with itself, which is the strongest oracle available — say so in the file's header. Red on the old tree: function absent.
- [ ] **Step 2: Readers**; rule 3: v4 varint sign handling wrong → red on a negative `to_state`; `catch_high` read as `try_high` → red; a v3 `magic` outside `0x19930520..=0x19930522` accepted → red.
- [ ] **Step 3: Seeds** (catch funclets, unwind actions, separated funclets as `EntryKind::CxxFunclet`), strict var, status row, HANDOFF, commit: `rdex: MSVC C++ EH handler data — FuncInfo v3 and the v4 compressed form decoded, funclets become seeds, invariants held against the loaded CRT images (VectRE item 10b)`.

---

### Task 4: Provenance and identity — items 7, 8, 17 (Rich header, CLR header, overlay + checksum)

**Files:**
- Create: `rdex/src/pe_rich.rs`, `rdex/src/pe_clr.rs`, `rdex/tests/pe_provenance_test.rs`, `rdex/tests/pe_provenance_host_oracle.rs`
- Modify: `rdex/src/pe_image.rs` (`overlay(file) -> Option<(u64 /*offset*/, u64 /*len*/)>` as a free function over the file bytes; `checksum(file) -> u32` computing the PE checksum the way `CheckSumMappedFile` does and `checksum_matches(file) -> Option<bool>` (`None` when the header's `CheckSum` is 0); `check_not_managed` stays for `load`, `PeInspect` gains `clr_header()`), `rdex/src/pe_inspect.rs`, `rdex/src/lib.rs`, `rdex/tests/structure_census.rs` (row 14 `COM_DESCRIPTOR`: refused → **Compared** for the reader while `load` still refuses — the row's note says both), `xtask/src/main.rs` (`RDEX_REQUIRE_PE_PROVENANCE_ORACLE`), `rdex/tests/api_census.rs`, `docs/VECTRE-REQUESTS-STATUS.md`
- Read first: items 7, 8, 17; the Rich header layout (`DanS` marker XOR'd with the key, `Rich` marker followed by the key, entries `(tool_id << 16 | build, count)`, the checksum over the DOS header with `e_lfanew` zeroed plus the entries); `IMAGE_COR20_HEADER` (`cb`, `MajorRuntimeVersion`, `MetaData` rva/size, `Flags` — `COMIMAGE_FLAGS_ILONLY` 0x1, `32BITREQUIRED` 0x2, `NATIVE_ENTRYPOINT` 0x10), `imagehlp!CheckSumMappedFile`

**Interfaces:**
```rust
pub struct RichHeader { pub entries: Vec<RichEntry>, pub xor_key: u32, pub checksum_ok: bool, pub offset: u64 }   pub struct RichEntry { pub tool_id: u16, pub build: u16, pub count: u32 }
pub fn read_rich_header(file: &[u8]) -> Option<RichHeader>;   // None when no `Rich` marker between the DOS header and e_lfanew; a marker with a checksum that does not verify is Some with checksum_ok: false (a forged/erased Rich is the finding, not a refusal)
pub struct ClrHeader { pub cb: u32, pub runtime_version: (u16, u16), pub metadata: (u32, u32), pub flags: u32, pub entry_point_token_or_rva: u32 }
impl ClrHeader { pub fn is_il_only(&self) -> bool; pub fn has_native_entry_point(&self) -> bool }
pub fn read_clr_header(file: &[u8]) -> Result<Option<ClrHeader>>;   // from the file, not a PeImage — load refuses managed images (unchanged); PeInspect::clr_header() calls it
pub fn overlay(file: &[u8]) -> Result<Option<(u64, u64)>>;   // bytes after the last section's raw end; the certificate table is inside the overlay by construction — say so
pub fn checksum(file: &[u8]) -> u32;  pub fn checksum_matches(file: &[u8]) -> Option<bool>;
```

- [ ] **Step 1: Oracle red first.** Host: `checksum` equals `imagehlp!CheckSumMappedFile`'s `CheckSum` on every System32 sample and on a fixture; `read_clr_header` on a managed image from the host (`C:\Windows\Microsoft.NET\Framework64\v4.0.30319\mscorlib.dll`-class, or `System.Private.CoreLib.dll` under `dotnet`'s shared folder if present — skip by name if neither exists, gated) equals `ImageDirectoryEntryToDataEx(IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR)`'s bytes; the Rich header on the samples: entries count and key against a hand-rolled independent decoder *in the test* (there is no host API — the second statement of the layout is the oracle, as `pe_load_config_test` does), `checksum_ok` true on every Microsoft-signed sample; `overlay` on a fixture with 100 appended bytes → `Some((raw_end, 100))`, on the signed samples the overlay contains the certificate table exactly. Red on the old tree: functions absent.
- [ ] **Step 2: Readers**; rule 3: Rich checksum computed without the DOS-header term → red on every sample; CLR `Flags` read at the `MetaData` offset → red; `overlay` measured from the last section's *virtual* end → red on the fixture; `checksum` skipping the `CheckSum` field itself → red against `CheckSumMappedFile`.
- [ ] **Step 3: Census row 14, `PeInspect::anomalies()` hook for "Rich erased" and "CLR present" (Task 5 fills the rest), strict var, status rows, HANDOFF, commit:** `rdex: provenance and identity — the Rich header, the CLR header, the overlay and the PE checksum, compared with imagehlp and with a second statement of each layout (VectRE items 7, 8, 17)`.

---

### Task 5: Anomalies, strings and resources — items 18, 16

**Files:**
- Create: `rdex/src/pe_anomalies.rs`, `rdex/tests/pe_anomalies_test.rs`
- Modify: `rdex/src/pe_inspect.rs` (`anomalies() -> Vec<Anomaly>`), `rdex/src/pe_resources.rs` (`string_table(resources, image) -> Result<Vec<(u16 /*id*/, String)>>` decoding `RT_STRING` blocks (16 length-prefixed UTF-16 strings per block, id = (block-1)*16 + index); `resource_entries_of_kind(resources, kind) -> Vec<&PeResource>` for `RT_RCDATA`/`RT_BITMAP`; `embedded_images(image) -> Vec<(u64 /*rva*/, u64 /*len*/, EmbeddedKind)>` scanning resource data for `MZ`+`PE\0\0` at `e_lfanew`, `PK\x03\x04`, `7z\xBC\xAF\x27\x1C`, `Rar!\x1A\x07` — each with its ceiling), `rdex/tests/pe_resources_host_oracle.rs` (extend: `RT_STRING` against `LoadStringW` on the loaded module for every id the table has — the MUI redirect rule from wave 4 stands: counted, named skips), `rdex/src/lib.rs`, `docs/VECTRE-REQUESTS-STATUS.md`
- Read first: item 18's list (each becomes one `Anomaly` variant with the numbers that triggered it), item 16, `pe_inspect.rs` (what `PeInspect` already computes — entropy is new: Shannon over a section's raw bytes, `f64`, threshold 7.2 as the requests file says, both the value and the threshold in the variant), `pe_resources.rs` (the tree walker; `RT_STRING` = type 6)

**Interfaces:**
```rust
pub enum Anomaly { VirtualMuchLargerThanRaw { section: String, virtual_size: u32, raw_size: u32, ratio: f64 }, WritableAndExecutable { section: String }, PackerSectionName { section: String, family: &'static str }, HighEntropy { section: String, entropy: f64, threshold: f64 }, EntryPointOutsideCode { entry_rva: u32, section: Option<String> }, EntryPointZero, SectionsOverlap { first: String, second: String }, HeadersTooSmallForSectionTable { size_of_headers: u32, needed: u32 }, RichHeaderErasedOrForged, ManagedImage { il_only: bool }, ImportsDestroyed { iat_slots: u32, descriptors: u32 } /* Task 7 fills the numbers */ }
impl PeInspect { pub fn anomalies(&self) -> Vec<Anomaly>; }   // deterministic order: by section then by variant
pub const PACKER_SECTION_NAMES: &[(&str /*prefix*/, &str /*family*/)] = &[(".vmp", "VMProtect"), (".themida", "Themida"), (".aaz", "Themida/WinLicense"), ("UPX", "UPX"), (".petite", "Petite"), (".enigma", "Enigma"), (".MPRESS", "MPRESS")];
```

- [ ] **Step 1: Red first** on fixtures for every variant (a fixture per anomaly, built with `pe_fixture`; the entropy fixture is a section of `/dev/urandom`-class bytes from a seeded PRNG so the value is reproducible) and a negative: every System32 sample reports **no** anomaly except what the dated printout says it does (a floor on "clean" samples). Rule 3 per variant (threshold off by one; W+X detected on W only; overlap detected only for adjacent sections; …), reds quoted.
- [ ] **Step 2: Strings and resources**; host oracle for `RT_STRING` via `LoadStringW` on the loaded module (every id in the table; MUI-served blocks counted and named); embedded-image detection on a fixture that carries a PE inside `RT_RCDATA`. Rule 3: string id computed as `block*16 + index` (off by one block) → red against `LoadStringW`.
- [ ] **Step 3: Status rows, HANDOFF, commit:** `rdex: PeInspect::anomalies, RT_STRING tables against LoadStringW, resource enumeration and embedded-image detection (VectRE items 18, 16)`.

---

### Task 6: RTTI and pointer tables — items 12, 13

**Files:**
- Create: `rdex/src/pe_rtti.rs`, `rdex/src/pointer_tables.rs`, `rdex/tests/pe_rtti_test.rs`, `rdex/tests/pe_rtti_host_oracle.rs`, `rdex/tests/pointer_tables_test.rs`
- Modify: `rdex/src/lib.rs`, `xtask/src/main.rs` (`RDEX_REQUIRE_PE_RTTI_ORACLE`), `rdex/tests/api_census.rs`, `docs/VECTRE-REQUESTS-STATUS.md`
- Read first: items 12, 13 and `vect-analysis/src/discovery.rs::pointer_table` (read-only — the shape the consumer's walker breaks on); MSVC RTTI on x64: `RTTICompleteObjectLocator { signature 1, offset, cdOffset, pTypeDescriptor (rva), pClassDescriptor (rva), pSelf (rva) }` sits one pointer before a vtable; `TypeDescriptor { pVFTable, spare, name[] }` with the name `.?AV…@@`; `RTTIClassHierarchyDescriptor { signature, attributes, numBaseClasses, pBaseClassArray }`; `RTTIBaseClassDescriptor { pTypeDescriptor, numContainedBases, where { mdisp, pdisp, vdisp }, attributes, pClassDescriptor }`; the Rust vtable shape `[drop_in_place, size, align, methods…]` (size/align are not pointers — that is exactly where the consumer's walker stops)

**Interfaces:**
```rust
pub struct VTable { pub va: u64, pub class_name: String /* demangled minimally: `.?AVFoo@@` → `Foo`; the raw name kept */, pub raw_name: String, pub bases: Vec<BaseClass>, pub method_slots: Vec<u64> /* until the first non-code pointer or the next COL, ceiling 4096 */ }
pub struct BaseClass { pub name: String, pub depth: u32, pub mdisp: i32, pub pdisp: i32, pub vdisp: i32 }
pub fn read_rtti(image: &PeImage) -> Result<Vec<VTable>>;   // scans data sections for COL candidates whose pSelf points back at themselves (the self-consistency check IDA uses) and whose TypeDescriptor name starts with `.?A`; ceiling 100,000 vtables
pub enum TableShape { RustVTable { size: u64, align: u64, methods: u32 }, MsvcVTable { class_name: String }, FnSlice, Unknown }
pub struct PtrTable { pub va: u64, pub slots: Vec<u64>, pub shape: TableShape }
pub fn pointer_tables(memory: &dyn MemoryTrait, section_va: u64, section_len: u64, is_code: &dyn Fn(u64) -> bool, rtti: &[VTable]) -> Result<Vec<PtrTable>>;  // a run of >= 2 pointer-sized slots each answering is_code, allowing the Rust `size, align` pair after a first code slot when align is a power of two <= 4096 and size < 1 GiB; ceilings named
```

- [ ] **Step 1: Oracle red first.** RTTI: on `msvcp140.dll`/`combase.dll`-class System32 images, every vtable rdex finds has a COL whose `pSelf` equals its own RVA (self-check), and where `dbghelp` can load the module's PDB from the symbol store already on this host (the symbolizer oracle's feature-gated path), the class name rdex demangles equals the `??_7Foo@@6B@` symbol `SymFromAddr` reports at the vtable VA (feature-gated, named skip otherwise); a floor on vtables found per module. Pointer tables: on the same images, every MSVC vtable `read_rtti` found is also reported by `pointer_tables` with `TableShape::MsvcVTable` and the same slot count; a Rust vtable fixture (hand-laid `[drop, 0x20, 0x8, m1, m2]`) is reported as `RustVTable { size: 0x20, align: 8, methods: 2 }`. Red on the old tree: functions absent.
- [ ] **Step 2: Readers**; rule 3: COL self-check skipped → the scan reports garbage on a fixture with a fake COL (red on the fixture's expected count); base-class depth off by one on a two-level hierarchy fixture → red; Rust `align` accepted when not a power of two → red.
- [ ] **Step 3: Strict var, status rows, HANDOFF (item 13's question — "if this is not rdex, say so" — answered: it is, with the shapes above), commit:** `rdex: MSVC RTTI vtables with class names and hierarchies, and pointer tables with their shape (Rust vtable, MSVC vtable, fn slice), against the host's own RTTI self-consistency and PDB names (VectRE items 12, 13)`.

---

### Task 7: Imports out of a dump and forwarders to the end — items 14, 15, 22

**Files:**
- Create: `rdex/src/pe_imports_rebuild.rs`, `rdex/src/apiset.rs`, `rdex/tests/imports_rebuild_test.rs`, `rdex/tests/apiset_host_oracle.rs`
- Modify: `rdex/src/pe_imports.rs` (`iat_range(image) -> Option<(u32, u32)>` — the IAT directory wave 4 reads, exposed), `rdex/src/pe_exports.rs` (`resolve_forwarder(target: &PeExportTarget, modules: &dyn Fn(&str) -> Option<Vec<PeExport>>, apiset: Option<&ApiSetMap>) -> Result<Option<(String /*module*/, String /*name*/)>>` following forwarders to a non-forwarder, depth 16), `rdex/src/peb.rs` (read the guest's `ApiSetMap` pointer from the PEB: offset 0x68 on x64 / 0x38 on x86), `rdex/src/minidump_memory.rs` (item 22: assert in a test that `Memory64List` regions are served as mmap slices, not copies — `regions()` on a full dump and a `ptr`-identity check; if they are copied today, make them slices), `rdex/src/lib.rs`, `xtask/src/main.rs` (`RDEX_REQUIRE_APISET_ORACLE`), `rdex/tests/api_census.rs`, `docs/VECTRE-REQUESTS-STATUS.md`
- Read first: items 14, 15, 22; the API-set schema v6 layout (`API_SET_NAMESPACE { Version 6, Size, Flags, Count, EntryOffset, HashOffset, HashFactor }`, `API_SET_NAMESPACE_ENTRY { Flags, NameOffset, NameLength, HashedLength, ValueOffset, ValueCount }`, `API_SET_VALUE_ENTRY { Flags, NameOffset, NameLength, ValueOffset, ValueLength }`), which `apisetschema.dll`'s `.apiset` section carries on disk and the PEB's `ApiSetMap` points at in a process; `pe_exports.rs` (`PeExportTarget::Forward`), `pe_imports.rs` (the IAT check)

**Interfaces:**
```rust
pub struct ApiSetMap { pub version: u32, pub entries: Vec<ApiSetEntry> }   pub struct ApiSetEntry { pub name: String /* "api-ms-win-core-heap-l1-1-0" */, pub values: Vec<(String /*importer or empty*/, String /*host dll*/)> }
impl ApiSetMap { pub fn from_memory(memory: &dyn MemoryTrait, map_va: u64) -> Result<ApiSetMap>; pub fn from_schema_file(file: &[u8]) -> Result<ApiSetMap>; pub fn resolve(&self, contract: &str, importer: Option<&str>) -> Option<&str>; }  // ceilings: entries <= 65536, values <= 64
pub fn rebuild_imports_from_memory(memory: &dyn MemoryTrait, base: u64, iat: (u32, u32), modules: &[ModuleInfo], exports_of: &dyn Fn(u64 /*module base*/) -> Option<Vec<PeExport>>) -> Result<Vec<PeImport>>;  // every IAT slot whose value lands in a module's export (by address; forwarders followed) becomes a PeImport { module, name | ordinal, iat_rva }; slots that resolve nowhere are reported in a Vec<u32> of unresolved RVAs beside the result (a second return value), never dropped silently
```

- [ ] **Step 1: Oracle red first.** API set: `ApiSetMap::from_memory` on this process's own PEB (`NtCurrentTeb()->ProcessEnvironmentBlock->ApiSetMap`) equals `from_schema_file` on `C:\Windows\System32\apisetschema.dll` entry for entry, and for twenty contracts (`api-ms-win-core-heap-l1-1-0` → `kernelbase.dll`, …) `resolve` equals what `LoadLibraryW(contract)` + `GetModuleFileNameW` gives; forwarders: `kernel32!HeapAlloc` resolves to `ntdll!RtlAllocateHeap` and `GetProcAddress(kernel32, "HeapAlloc") == GetProcAddress(ntdll, "RtlAllocateHeap")` on this host. Rebuild: a `PeProcess` of a System32 DLL whose import descriptors are zeroed *in the mapped copy* (the fixture destroys them) rebuilds the same `PeImport` list `read_pe_imports` gave before destruction, entry for entry, through the loaded modules' exports. Red on the old tree: functions absent.
- [ ] **Step 2: Readers**; rule 3: hash-based lookup with the wrong `HashFactor` → red on resolve; forwarder depth counted from 0 → a 16-deep fixture chain red; a rebuilt slot matched by name instead of address → red on a fixture with two exports at the same address.
- [ ] **Step 3: Item 22 test (mmap slices), strict var, status rows, HANDOFF, commit:** `rdex: API-set resolution from the PEB and the schema file, forwarders followed to the end, imports rebuilt from a dump's IAT through the loaded modules' exports (VectRE items 14, 15, 22)`.

---

### Task 8: Dumps — items 19, 20, 21, 23 (module images from disk, hidden modules, call stacks, comment/misc streams)

**Files:**
- Create: `rdex/src/call_stack.rs`, `rdex/tests/call_stack_host_oracle.rs`, `rdex/tests/hidden_modules_test.rs`
- Modify: `rdex/src/minidump_loader.rs` (`module_image_from_disk(&self, module: &ModuleInfo) -> Result<Option<PeImage>>` — the recorded path, then `%_NT_SYMBOL_PATH%`/a caller-provided symbol store by RSDS GUID/age; mapped with `load_at(module.base)`, `source: ImageSource::Disk` carried on the `PeImage`; `hidden_modules(&self) -> Result<Vec<HiddenModule>>`; `comments(&self) -> (Option<String>, Option<String>)` for streams 10/11; `misc_info(&self) -> Option<MiscInfo { pid, create_time, user_time, kernel_time, … }>` for stream 15), `rdex/src/peb.rs` (walk `PEB.Ldr.InLoadOrderModuleList` from guest memory, ceiling 4096 entries, cycle-safe), `rdex/src/pe_image.rs` (`ImageSource { File, Dump, Disk }` on `PeImage`), `rdex/src/lib.rs`, `rdex/tests/structure_census.rs` (rows 10, 11 `CommentStream{A,W}`: ignored → **read** — present in no fixture, so the cap does not move; row 15 `MiscInfo`: read → **Compared** against `GetProcessTimes`/`GetCurrentProcessId`), `rdex/tests/minidump_streams_host_oracle.rs` (extend), `xtask/src/main.rs` (`RDEX_REQUIRE_CALL_STACK_ORACLE`), `rdex/tests/api_census.rs`, `docs/VECTRE-REQUESTS-STATUS.md`
- Read first: items 19–21, 23; `unwind.rs` (`virtual_unwind`), `winapi/unwind.rs` (the frame walk `RtlUnwindEx` does — the same loop, read-only, becomes `call_stack`), `minidump_loader.rs` (`exception()`, `get_thread_context`, `MiniDumpNormal`'s module pages absence — item 19's premise: measure it on the census fixtures first), `peb.rs`

**Interfaces:**
```rust
pub struct Frame { pub rip: u64, pub rsp: u64, pub module: Option<ModuleHit>, pub function: Option<(u64 /*begin va*/, u64 /*end va*/)>, pub how: FrameKind /* Unwound | LeafReturn | ScannedReturnAddress (only when the walk was asked to scan; never by default) */ }
pub fn call_stack(memory: &dyn MemoryTrait, modules: &dyn ProcessTrait, context: &ThreadContext, tables: &dyn Fn(u64 /*module base*/) -> Option<Vec<PeRuntimeFunction>>, dynamic: &[DynamicFunctionTable], max_frames: usize) -> Result<Vec<Frame>>;  // stops at the first frame virtual_unwind cannot unwind, naming why in the last Frame's `how`; never scans by default
impl MinidumpLoader { pub fn call_stack_of(&self, thread_id: u32, max_frames: usize) -> Result<Vec<Frame>>; pub fn crash_call_stack(&self, max_frames: usize) -> Result<Option<Vec<Frame>>>; }
pub struct HiddenModule { pub base: u64, pub size: u64, pub evidence: HiddenEvidence /* InLdrNotInList { name } | InListNotInLdr { name } | PeHeaderInRegionNotInList { section_count } */ }
pub struct MiscInfo { pub process_id: Option<u32>, pub create_time: Option<u32>, pub user_time: Option<u32>, pub kernel_time: Option<u32>, pub processor_max_mhz: Option<u32>, pub protected_process: Option<bool> /* MiscInfo3+ */ }
```

- [ ] **Step 1: Oracle red first.** Call stack: this test process registers nothing new — it writes a dump of itself from inside a three-deep call chain of hand-assembled functions with `RUNTIME_FUNCTION`s registered via `RtlAddFunctionTable` (wave 5's fixture module), and the frames `call_stack_of(this thread)` yields equal the frames the host's `RtlCaptureStackBackTrace`/`StackWalk64` yield for the same thread at the same point (captured before the dump into the results buffer): `rip`s equal for every frame down to the test's own Rust frames (which the walk continues into, since the process's own `.pdata` is in the dump's module pages — assert at least the three fixture frames plus the trampoline). Hidden modules: a dump of this process written after `VirtualAlloc`+copying a DLL's image bytes into the allocation (manual-map shape, no `LoadLibrary`) reports that region as `PeHeaderInRegionNotInList`; and after the wave-3 `LoadLibraryW`+`FreeLibrary` trick nothing is reported hidden (the unloaded list is not "hidden"). Disk images: on the `MiniDumpNormal` census fixture, `module_image_from_disk` on `ntdll.dll` gives a `PeImage` whose `.pdata` equals `read_pe_exception_directory_from_memory` on a full-memory dump of the same process (the premise of item 19 measured: assert the normal dump has no module pages first). Misc info: `process_id` equals `GetCurrentProcessId`, times bracketed by two `GetProcessTimes` reads. Red on the old tree: functions absent.
- [ ] **Step 2: Readers**; rule 3: `call_stack` continuing past a frame `virtual_unwind` refused (scanning without being asked) → red; hidden-module scan matching `MZ` without `PE\0\0` at `e_lfanew` → red on a fixture region holding a stray `MZ`; `module_image_from_disk` mapping at the preferred base instead of the module's → red on a relocated module; `MiscInfo` flags bit for `process_id` ignored → red on a fixture with the bit clear.
- [ ] **Step 3: Census rows 10/11/15, strict var, status rows, HANDOFF, commit:** `rdex: call stacks from a dump against the host's own walk, hidden modules by three kinds of evidence, module images from disk for header-less dumps, comment and misc-info streams (VectRE items 19, 20, 21, 23)`.

---

### Task 9: The quality contracts — items 24, 25, 26, 27, 29 (ceilings audit, never-panic proptest, host oracles for every directory, lazy loading)

**Files:**
- Create: `rdex/tests/never_panics.rs` (proptest, one entry per public reader: `PeImage::load[_lenient]`, every `read_pe_*`, `read_unwind_info`, `virtual_unwind`, every `Minidump*` parser on a mutated stream, `ApiSetMap::from_*`, `read_rtti`, `pointer_tables`, `call_stack`), `rdex/tests/ceilings_census.rs` (a census: every `pub fn` under `rdex/src/pe_*.rs`, `minidump_streams.rs`, `unwind.rs`, `apiset.rs` names a `MAX_*` ceiling it enforces, found by a source scan the way `api_census.rs` finds gates; floor = the count on the day; a new reader without a ceiling is the red)
- Modify: `rdex/src/pe_image.rs` (item 29: `PeImage::load_with` gains `LoadOptions::materialize: Materialize { All, OnDemand }` — `OnDemand` keeps the file bytes and maps a section into `image()` on first `bytes_at`/`map_into` touch; sections with `SizeOfRawData == 0` never allocate; `image()` on an `OnDemand` image materialises everything once and says so in its doc; a `MAX_IMAGE_SIZE` cap of 1 GiB names the number), `rdex/tests/pe_imports_host_oracle.rs` (new — item 27: imports against `LoadLibraryExW(DONT_RESOLVE_DLL_REFERENCES)` + `GetProcAddress` for every named import of the four DLLs), `rdex/tests/pe_load_config_host_oracle.rs` (new — the loaded module's load config against `RtlQueryImageFileKeyOption`-independent evidence: the `SecurityCookie` slot's value in the loaded image ≠ the placeholder, `GuardCFCheckFunctionPointer`'s target is `ntdll!LdrpValidateUserCallTarget`-class), `rdex/tests/pe_debug_test.rs` → `pe_debug_host_oracle.rs` (item 27: against `ImageDirectoryEntryToData(IMAGE_DIRECTORY_ENTRY_DEBUG)` — wave 5 Task 7 already compares it; move the file name so the census's `*_host_oracle.rs` convention holds), `rdex/tests/structure_census.rs` (rows 1 `IMPORT`, 10 `LOAD_CONFIG`: read/compared-by-process-oracle → **Compared** by their own oracles; `PE_ORACLES` +2), `xtask/src/main.rs` (`RDEX_REQUIRE_PE_IMPORTS_ORACLE`, `RDEX_REQUIRE_PE_LOAD_CONFIG_ORACLE`), `rdex/tests/api_census.rs`, `rdex/Cargo.toml` (`proptest` dev-dep), `docs/VECTRE-REQUESTS-STATUS.md`, `docs/VECTRE-HANDOFF.md` §5 (the rule "host oracle on every directory" now holds for every row — say which oracle holds which)
- Read first: items 24–27, 29; `vect-image/tests/never_panics.rs` (read-only — the consumer's harness this one supersedes; same mutation strategies: byte flips, truncation, count fields set to `u32::MAX`, RVAs pointed at `SizeOfImage - 1`), `remu64/tests/memory_model_test.rs` (the proptest style this workspace uses), `api_census.rs` (the source-scan style for the ceilings census)

- [ ] **Step 1: The never-panic harness, red first**: run it on the tree before any fix and record every panic it finds as a fixture in the reader's own test file with the fix (each is a defect this wave's readers or an older one carried); the harness then stays green; 2,000 cases per reader per run under `PROPTEST_CASES` (default 256; the gate runs the default). Rule 3: remove one `checked_add` in any reader → the harness finds the overflow panic within the default cases (quote it) — if it does not, the mutation strategy is too weak: add the strategy that finds it before continuing.
- [ ] **Step 2: The ceilings census** with its floor; rule 3: add a `pub fn` reader without a `MAX_*` → red naming the function.
- [ ] **Step 3: The two new host oracles** (imports, load config) and the debug oracle rename; census rows and `PE_ORACLES`; rule 3: an import compared by name only (not address) → red on a forwarder.
- [ ] **Step 4: Lazy loading**; oracle: `load_with(OnDemand)` on every System32 sample yields byte-identical `image()` to `load`; a 300 MiB fixture (`SizeOfImage` 300 MiB, one 4 KiB section) loads under `OnDemand` without allocating more than the file plus 64 KiB (measured through a counting allocator in the test) and refuses above `MAX_IMAGE_SIZE` by name. Rule 3: `OnDemand` materialising a `SizeOfRawData == 0` section → red on the allocation counter.
- [ ] **Step 5: Status rows, HANDOFF §5, DOREALIZATSIYA journal, commit:** `rdex: the quality contracts — never-panic proptest on every public reader, a ceilings census, host oracles for imports and load config, on-demand section mapping for large images (VectRE items 24–27, 29)`.

---

## Dispatch order

Task 1 first, alone (every later task uses its refusal shape). Then wave A (parallel, disjoint files): Task 2 (seeds), Task 4 (provenance), Task 5 (anomalies/strings). Wave B (parallel): Task 3 (C++ EH — needs Task 2's `handler_data_seeds`), Task 6 (RTTI/pointer tables), Task 7 (imports/apiset). Wave C: Task 8 (dumps — needs Task 7's apiset for forwarders in `call_stack` module names). Task 9 last, alone: it audits everything the wave added. Then: docs (`VECTRE-REQUESTS-STATUS.md` complete, HANDOFF, DOREALIZATSIYA journal entry, README rows via the record), final whole-branch review, one fix wave, push. No `remu64/src` change is expected; if one happens, bench + digest.

## Out of scope, and why

- Editing VectRE — the consumer's agent adopts each reader on its side; `VECTRE-REQUESTS-STATUS.md` is the handshake.
- Demangling beyond the `.?AV…@@` → class-name strip (item 12): full MSVC demangling is a crate-sized job; the raw name is always returned beside the stripped one.
- Symbol-store downloads (item 19's "symbol store"): only a local store path is searched; nothing is fetched.
- Executing TLS callbacks or CFG checks — readers only; the environment's dispatcher (wave 5) is where execution lives.
- TUI, JIT, other ISAs.
