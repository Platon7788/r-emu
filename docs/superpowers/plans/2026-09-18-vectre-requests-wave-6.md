# Wave 6 — VectRE's requests: what the consumer hit, in the consumer's order

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Answer `D:\GitHub\Rust_Projects\VectRE\docs\rdex-requests-2026-09-18.md` — the consumer's list of what it needs from rdex next, written after it replaced its own parsers with rdex's — in the priority the consumer gave (§E): first the readers that let it delete code and the load path that stops it patching headers, then the seeds and boundaries that grow its function count, then the dump features, then the quality contracts that keep every reader from the traps it already fell into. Block A (items 1, 2, 5, 6, 11) is wave 5 Task 7; this plan is items 3, 4, 7–10, 12–29. `docs/VECTRE-REQUESTS-STATUS.md` (created by wave 5 Task 7) is the ledger the consumer reads: every task here updates its rows in the same commit.

**Architecture:** Same discipline as waves 2–5 — host oracle first and red, rule 3 on every test, census or record moved in the same commit, the host wins over the brief when measured. Two new shapes this wave introduces and every later task uses: (1) a **typed refusal model** (`rdex::diagnostics::{Refusal, Severity}` and per-reader error enums with `Display`) that replaces `anyhow` strings on the public reader surface without breaking the `anyhow::Result` callers (each enum implements `std::error::Error`, and the reader's `Result<T, E>` converts into `anyhow` at the boundary VectRE does not use); (2) a **never-panic property harness** (`rdex/tests/never_panics.rs`, `proptest` mutations of headers and directories, one entry per public reader) that is the second half of the ceilings rule. The seed/boundary readers (CFG tables, TLS callbacks, EH handler data, RTTI, pointer tables) are pure readers over `PeImage`/guest memory with host oracles where the host has an answer (`RtlLookupFunctionEntry` for chains, `__C_specific_handler`'s own scope table shape from wave 5's fixtures, `dbghelp`'s `SymFromAddr` for RTTI names when a PDB is present, `LdrpHandleTlsData`'s effect for TLS callbacks on a really loaded module).

**Tech Stack:** Rust 2024; `rustc-demangle`, `cpp_demangle`, `msvc-demangler` (the canonical demanglers — see Audit D1), `memchr` (SIMD scans), `md-5`/`sha1`/`sha2` (identity hashes), `rayon` behind the `parallel` feature, `serde` behind the `serde` feature; dev: `proptest`, `criterion`, `cc` (compiler discovery for the C/C++ fixtures the host's `cl.exe` 14.52 and clang 22 build at test time — Audit D2), `cargo-semver-checks` in the gate, `cargo-fuzz` as a night job; kernel32/ntdll/dbghelp/imagehlp/wintrust FFI in `rdex/tests/**` only; `rdex/src` stays `#![deny(unsafe_code)]` with its one block. Every crate at its latest stable on crates.io the day it is added (the owner's dependency rule).

**Spec:** `D:\GitHub\Rust_Projects\VectRE\docs\rdex-requests-2026-09-18.md` (the consumer's numbered list — the numbers below are its numbers); `docs/VECTRE-HANDOFF.md` (what the consumer was told and must stay true); `DOREALIZATSIYA.md` (contract, stop-list); the six rules in `docs/plans/production.md`.

## Global Constraints

- Toolchain `stable`; MSRV `1.98`. Do not touch either.
- `cargo fmt --all` and `cargo clippy --workspace --all-targets -- -D warnings` clean before you report.
- **No `\` line continuation inside a user-visible string literal.**
- `unsafe` forbidden in `remu64`, `remu64-protocol`, `remu64-tui`; `rdex/src` has one allowed block; add none under `src/`. `tests/` may carry FFI with SAFETY comments.
- **VectRE-consumed API** (grep 2026-09-18, plus what wave 5 Task 7 re-typed): `PeImage::{load, load_at}`, `PeInspect`, `read_pe_exports[_from_memory]`, `read_pe_imports`, `ImportName`, `read_pe_exception_directory[_from_memory]`, `read_unwind_info`, `virtual_unwind`, `read_pe_load_config`, `TlsDirectory`, `read_pe_resources`, `read_pe_certificates`, `MinidumpLoader::{load, get_architecture, list_modules, get_dump}` and every accessor `docs/VECTRE-HANDOFF.md` §1.1 lists, `MinidumpMemory::new` + `.regions()`, `process_trait::*` (`ModuleHit`), `PeSymbolizer`, `remu64::{Engine, Register, Permission, EngineMode, Flags}`, `remu64::memory::*`. **Superseded 2026-09-21 by the owner: a break is allowed when the correct design needs it** — correctness, quality and stability come first and the consumer adapts. A break is never silent and never cosmetic: it moves `rdex/semver-baseline.rev`, carries a `breaking:` line with the quality reason, and adds an old → new row to `docs/VECTRE-HANDOFF.md`; a worse shape kept only to stay additive is a review finding. (Before that date: never rename/re-type; a removal of anything else carried "breaking: … VectRE does not use it (grep on <date>)".) **Adding an error type to a reader's `Result` is a re-type**: keep the existing `anyhow::Result` signature and add the typed variant beside it (`read_pe_exports` stays; `read_pe_exports_typed` / `PeImage::load_typed` return the enum), or make the enum convert into `anyhow::Error` so the existing signature's callers see no change — Task 1 decides once and every later task follows.
- A change under `remu64/src` owes `perf.recorded` a digest — controller only. Nothing in this wave should touch `remu64/src`.
- **Ceilings on everything declared** (item 25): a number read from a file or guest memory is never an allocation size — each reader names its cap (`MAX_*` constants beside `MAX_EXCEPTION_DIRECTORY_SIZE`) and refuses by name above it. **Checked arithmetic on every address** (item 26): `checked_*`, `get`, never a bare `+` on a value from the image. **Full result or named refusal** (item 24): no reader returns a prefix of what it declared.
- Every new oracle case moves a census floor/cap or the record in the same commit with a dated paragraph; every new `RDEX_REQUIRE_*` enters `ORACLE_STRICT_ENV` and the api-census pin moves; `[api-census]`/`[structure-census]` sections of `remu64/tests/census.recorded` re-blessed when their numbers move; README marker cells follow (the xtask test is the arbiter).
- Rule 3 for every test: inject, quote red, restore, `git diff --stat` clean.
- One cargo at a time in your worktree; never pipe a long cargo run through `head`; per-task scratch subdirectory.
- Worktree first line: `git rev-parse HEAD` prints the BASE or a descendant, else `git merge --ff-only <BASE>`.
- Do NOT edit anything under `D:\GitHub\Rust_Projects\VectRE` — read it to learn what the consumer parses today; the consumer's agent adopts rdex's readers on its side.
- Report file: the dispatch's path (or the worktree copy if refused, said so), with files, commands + `test result:` lines, every rule-3 red, census/record lines, the `VECTRE-REQUESTS-STATUS.md` rows you moved, open questions.

---

## Audit 2026-09-18 — quality, modernity and performance: the decisions this plan now carries

The owner asked for the plan to be combed "to the world's canons or better", libraries included. Twelve decisions came out; each names what it replaces in the tasks below, and Task 0 lands the shared ones before wave A.

- **D1 — Demanglers are the canonical crates, our contribution is the oracle.** Writing three demanglers by hand (the first draft of Task 6) is the wrong place to spend correctness: `rustc-demangle` *is* rustc's demangler; `cpp_demangle` (Mozilla) is tested against libiberty's full suite; `msvc-demangler` is what `symbolic` uses in production. rdex depends on all three (latest stable as of 2026-09 per the owner's dependency rule; `cargo deny` licences: MIT/Apache-2.0), wraps them behind `rdex::demangle::{msvc, itanium, rust, any}` with one `DemangleError`, and **holds them to the host**: every MSVC name in the sample through `UnDecorateSymbolName`, every Rust name in this test binary through dbghelp's own Rust-v0 support, every Itanium name from the compiled fixture (D3) through `__cxa_demangle` — no, there is none on a stock Windows: through the *source* of the fixture (the class names are known because we wrote them). A crate/host disagreement is a finding filed in `VECTRE-REQUESTS-STATUS.md` with the name and, where rdex must answer correctly today, a post-fix in the wrapper pinned by that name. Task 6 rewritten accordingly.
- **D2 — Ground truth by construction: C++ fixtures compiled at test time by the host's own compilers.** This host has MSVC 14.52 (`cl.exe` x64 and x86, VS 18) and clang 22 with lld. So instead of inferring MSVC RTTI, C++ EH FuncInfo, `__GSHandlerCheck*` data, switch jump tables and scope tables from shipped DLLs alone, `rdex/tests/cxx_fixture/` carries **checked-in C/C++ sources** with a designed hierarchy (single, multiple, virtual, diamond, templates, nested namespaces, a constructor-displacement case, a class with two vtables for one base, `catch(...)` and typed catches, `__try/__except/__finally` with `/GS`, a `switch` of each jump-table shape, COM-style interfaces with IIDs), compiled **at test time** by `cl.exe` (found through `cc::windows_registry::find_tool` — `cc` as a dev-dependency; `/Zi /EHsc /GS /guard:cf /Od` and again `/O2`, x64 and x86) into DLLs with PDBs, and by `clang++ --target=x86_64-w64-windows-gnu -nostdlib -shared -fuse-ld=lld` with the three `__cxxabiv1` typeinfo vtables **defined as dummies in the fixture source** so the DLL links without a MinGW sysroot and still carries real Itanium RTTI laid out by a real compiler. Every reader in Tasks 2, 3, 6, 6b then has an oracle that knows the answer *because we wrote the source*, plus the PDB's names through dbghelp — and the shipped-DLL invariants stay as the second leg. A host without the compilers skips those cases **by name**, gated (`RDEX_REQUIRE_CXX_FIXTURES`), so the gate on this host never runs without them. The compile is cached per source hash under `target/`.
- **D3 — The canonical decompilers are the acceptance oracle for names.** IDA/Ghidra are not on this host (checked); Ghidra is free and headless-scriptable — Task 6b's "consumer's eye" step installs it into `target/` if `RDEX_GHIDRA=<path>` is unset and the network is allowed, else it is a named skip: `analyzeHeadless` on `combase.dll` exports vtable/class names to a text file that the review seat diffs against `TypeInfo`. The diff table is evidence, not a gate.
- **D4 — Performance is measured, not assumed, and the shape is parallel where the data is.** rdex gains `rdex/benches/readers.rs` (criterion, already a workspace dep) with dated absolutes in `rdex/benches/readers.recorded` — `load` vs `load_lenient(OnDemand)` on a 300 MiB fixture, `recover_types(combase.dll)`, `pointer_tables(combase .rdata)`, `rebuild_imports`, `call_stack` over 64 frames, `never_panics` throughput — not gated (the perf rule is remu64's; rdex's numbers are for the reader), but **a 2× regression against the record on the same host is a review finding**. Scanners that walk sections are written over `&[u8]` with `memchr::memmem` for pattern scans (`MZ`/`PE\0\0`, GUIDs, `.?AV`) — SIMD, already in the lock through `object` — and an `is_code(va)` answered by a **page bitmap** (`SizeOfImage / 4096` bits built once per image) before any `.pdata` binary search, so a pointer-table sweep is one bit test per slot. `rayon` enters as an **optional feature `parallel`** (default on) for per-section and per-module fan-out in `recover_types`, `pointer_tables`, `hidden_modules` and `never_panics` — `VmMemory`/`MinidumpMemory` are `Send + Sync` since wave 3 exactly for this — with every result sorted by VA after the join so output is deterministic with or without the feature (pinned by a test that runs both).
- **D5 — Lazy loading is `CowMemory` over an mmap, not a new mechanism.** Task 9's on-demand mapping reuses what rdex already has: `PeImage::load_with(OnDemand)` maps the file with `memmap2`, exposes sections as slices of the map, and keeps relocation/cookie writes in a copy-on-write overlay — the same shape as `CowMemory` over a dump. `image()` on such an image materialises once and documents the cost; `bytes_at(rva, len)` never does.
- **D6 — Public API hygiene as modern Rust demands.** Every public enum this wave adds is `#[non_exhaustive]` (`PeLoadError`, `Anomaly`, `TableShape`, `EntryKind`, `DebugPayload`, `HiddenEvidence`, …) so a variant added later is not a breaking change for VectRE; every public struct with more than three fields gets a builder or `Default` where construction is meaningful; `Diagnostics` entries carry a **stable code** (`PE0001`-style, a registry in `diagnostics.rs`, one line each, never renumbered) so the consumer can filter and document them like lint codes; an optional `serde` feature derives `Serialize`/`Deserialize` on `TypeInfo`, `Diagnostics`, `Anomaly`, `PtrTable`, `Frame`, `HiddenModule` so VectRE can cache results; `Display` on every diagnostic and error is the sentence a person reads. **`cargo semver-checks`** enters the gate as a step (`[6/6] api`) that fails on a breaking change to `rdex`'s or `remu64`'s public API against the last pushed `main` — installed by `cargo xtask preflight` if missing; skipped by name (not silently) when it cannot be installed — because the VectRE contract is now checked by a tool, not by grep.
- **D7 — A ceilings registry, not scattered constants.** `rdex::limits` holds every `MAX_*` with a one-line reason and the reader that enforces it; Task 9's ceilings census reads the registry and refuses a reader that names none. The existing `MAX_EXCEPTION_DIRECTORY_SIZE`/`MAX_IMAGE_SIZE` move there (re-exported from their old paths — VectRE imports none).
- **D8 — Handler kinds are a table, and `__GSHandlerCheck*` is on it.** MSVC x64 emits `__GSHandlerCheck`, `__GSHandlerCheck_SEH`, `__GSHandlerCheck_EH`, `__GSHandlerCheck_EH4` far more often than a bare `__C_specific_handler`; their handler data is the GS cookie offset (and flags) *followed by* the scope table or FuncInfo. Task 2's `scope_table_of` and Task 3's `read_cxx_func_info` resolve the handler through one `HandlerKind` table (`CSpecific`, `GsCheck`, `GsCheckSeh`, `GsCheckEh3`, `GsCheckEh4`, `CxxFrame3`, `CxxFrame4`, `Unknown(name)`) and skip the GS prefix accordingly — measured on the D2 fixture built with `/GS`, where every variant appears.
- **D9 — Modern MSVC control-flow metadata is read, not just CFG.** Task 2 adds XFG hashes (the 8 bytes before an XFG-tagged function; `EntryKind::GuardCfFunction { xfg_hash: Option<u64> }`), `GuardAddressTakenIatEntryTable`, `GuardLongJumpTargetTable`, and Task 4 reads the **Dynamic Value Relocation Table** (retpoline / import-optimisation relocs in the load config, present in every Win10+ system DLL) at least to name it in diagnostics and to exclude its targets from "unknown pointer" findings; `PeInspect::security_features()` prints the mitigation summary a modern checker prints (ASLR, high-entropy VA, DEP, CFG, XFG, CET/EHCONT, SafeSEH on x86, /GS cookie present, RFG, DVRT, Authenticode present) from the header bits and the debug directory's `EX_DLLCHARACTERISTICS`, second-stated in the test.
- **D10 — Identity hashes, with the signature as the oracle.** Task 4 adds `imphash` (the VirusTotal normalisation: lowercase `dll.func`, ordinals as `ord123`, MD5) and `authentihash` (SHA-256/SHA-1 of the image minus `CheckSum`, the certificate directory entry and the certificate table — the Authenticode digest) via the RustCrypto `md-5`/`sha1`/`sha2` crates; the oracle for `authentihash` is the host itself: `CryptQueryObject` + `CryptMsgGetParam(CMSG_CONTENT_PARAM)` on a signed System32 DLL yields the `SpcIndirectDataContent` whose digest **must equal ours**, and `WinVerifyTrust` says the signature is valid — a real relation, not a second statement. `rich_hash` (MD5 of the cleartext Rich block, the `pehash`/`richprint` convention) beside it.
- **D11 — Imports rebuilt like Scylla, all the way.** Task 7 also searches for the IAT when the directory is gone (`find_iat_candidates`: runs of pointers into loaded modules' exports, in any section), reconstructs delay-load and API-set-forwarded entries, and emits a **rebuilt import directory as bytes** (`ImportDirectoryBuilder`) so a consumer can write a repaired PE — the thing a dump-to-PE tool needs and the requests file's "as Scylla" means.
- **D12 — Never-panic is fuzzed, not only property-tested, and the corpus is kept.** Task 9's proptest harness runs in the gate; a `rdex/fuzz` crate with `cargo-fuzz` (libFuzzer, nightly — outside the gate, a night job like mutants, documented in `DOREALIZATSIYA.md`) targets every public reader with the same entry list, and every minimised crash either harness finds is committed under `rdex/tests/corpus/<reader>/` and replayed by a plain test forever. The gate's `never_panics` seeds proptest from that corpus.

---

### Task 0: Foundations for the wave — dependencies, the limits registry, API hygiene, the C++ fixture builder, benches

**Files:**
- Create: `rdex/src/limits.rs`, `rdex/src/demangle/mod.rs` (wrappers over the three crates + `DemangleError`, no scanners yet), `rdex/tests/cxx_fixture/mod.rs` (compiler discovery through `cc::windows_registry::find_tool` for `x86_64-pc-windows-msvc` and `i686-pc-windows-msvc`, clang discovery via `PATH`/`LLVM_PATH`; `build(source: &str, Target) -> Result<Built { dll: PathBuf, pdb: Option<PathBuf> }, Skip { reason }>` cached under `target/cxx_fixture/<sha256 of source + flags>/`; the strict gate `RDEX_REQUIRE_CXX_FIXTURES`), `rdex/tests/cxx_fixture/hierarchy.cpp`, `rdex/tests/cxx_fixture/seh.c`, `rdex/tests/cxx_fixture/switches.c`, `rdex/tests/cxx_fixture/itanium_rtti.cpp` (with the dummy `__cxxabiv1` vtables), `rdex/tests/cxx_fixture_test.rs` (the builder builds and the DLLs load as `PeImage` — nothing else yet), `rdex/benches/readers.rs`, `rdex/benches/readers.recorded`, `rdex/tests/demangle_host_oracle.rs`
- Modify: `rdex/Cargo.toml` (deps: `rustc-demangle`, `cpp_demangle`, `msvc-demangler`, `memchr`, `md-5`, `sha1`, `sha2`, `rayon` behind `parallel` (default), `serde` behind `serde`; dev-deps: `cc`, `proptest`, `criterion`; every version the latest stable on crates.io as of the day — check, do not guess), `Cargo.lock`, `xtask/src/main.rs` (`ORACLE_STRICT_ENV` += `RDEX_REQUIRE_CXX_FIXTURES`; the `api` gate step with `cargo semver-checks` — installed by preflight, skipped by name when it cannot be; the step's own test injects a breaking change into a scratch copy and sees red), `rdex/src/pe_exception.rs`/`pe_image.rs` (`MAX_*` → `limits`, re-exported), `rdex/tests/api_census.rs` (gate pin), `.githooks/pre-push` (unchanged — the gate runs it), `CLAUDE.md` (gitignored; the controller writes the `limits`/`cxx_fixture`/`semver-checks` lines), `DOREALIZATSIYA.md` (the night-job list gains `cargo fuzz`)
- Read first: D1, D2, D4, D6, D7, D10 above; `rdex/Cargo.toml` (the `pdb` optional pattern for features); `xtask/src/main.rs` (`Step`, `preflight`, how a step names itself in the pass line); the `cc` crate's `windows_registry` docs; the three demangler crates' READMEs and their known gaps (each has an issue tracker — the oracle will find some; file them in the status doc)

- [ ] **Step 1: Dependencies and the API step.** Add the crates; `cargo deny check licenses advisories` clean; `cargo semver-checks` as gate step 6 with its injection test. Rule 3: remove `#[non_exhaustive]` from an enum in a scratch copy → the step reds naming the enum.
- [ ] **Step 2: `limits.rs`** with every existing `MAX_*` moved and a doc line each; a test that every `pub const MAX_` under `rdex/src` lives there.
- [ ] **Step 3: The C++ fixture builder**, red first: `cxx_fixture_test.rs` builds the four sources for x64 (and `hierarchy.cpp`/`seh.c` for x86) and loads each DLL with `PeImage::load` and its PDB with the symbolizer; `RDEX_REQUIRE_CXX_FIXTURES=1` on a host without `cl.exe` reds by name. Rule 3: cache key without the flags → an `/O2` rebuild reuses the `/Od` DLL → red on a test that asks for both and compares their `.text` sizes.
- [ ] **Step 4: The demangle oracle, red first** (D1): every `.?AV`/`.?AU`/`.?AW4` name in the sample DLLs plus `hierarchy.cpp`'s classes through `msvc-demangler` vs `UnDecorateSymbolName`; every Rust symbol in this test binary's PDB through `rustc-demangle` vs dbghelp `SYMOPT_UNDNAME`; every `_ZTS` in `itanium_rtti.dll` through `cpp_demangle` vs the source's class list. Floors on names compared; disagreements listed by name in `VECTRE-REQUESTS-STATUS.md` (a demangler bug is a finding, not a red — the test tolerates a *named* allowlist and refuses an unnamed disagreement).
- [ ] **Step 5: Benches** with the dated record; `serde` feature compiles (`cargo check -p rdex --features serde`) and `--no-default-features` compiles (no rayon) — both in the gate's `clippy-no-pdb`-style step. Commit: `rdex: wave-6 foundations — canonical demanglers held to UnDecorateSymbolName and dbghelp, C/C++ fixtures compiled by the host's cl.exe and clang at test time, a limits registry, semver-checks in the gate, parallel and serde features, reader benches`.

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

**Audit amendments (D6, D7):** every enum here is `#[non_exhaustive]`; `Refusal` carries `code: &'static str` from the registry in `diagnostics.rs` (`PE0001 relocations-malformed`, `PE0002 directory-past-image`, … — one line per code, never renumbered) and `Display` prints `PE0002: directory 12 (IAT) at 0x…+0x… lies past SizeOfImage 0x…`; `LoadOptions` gains `truncated_file: Refuse | MapWhatIsThere` (a file shorter than a section's raw range is a `Degraded` entry naming the section and the missing byte count — named, so item 24 holds) and `dynamic_relocs: Note` (the load config's Dynamic Value Relocation Table is detected and named, D9). `MAX_IMAGE_SIZE` comes from `limits`.

**Carried from the wave-5 final review (2026-09-18):**
- **L7 — `ExceptionState`'s bookkeeping fields are `pub` on a type reachable from the crate root** (`rdex/src/winapi/exceptions.rs`: `landing`, `depth`, `last_unhandled`, `int3_is_no_op`, through `WinEnvState::exceptions`). The intended doors are `take_unhandled_exception()` and `keep_int3_as_no_op()`; a consumer writing `depth` or `landing` breaks the sentinel discipline every refusal in the file assumes. `winapi_test.rs` plants a `Landing` through the field (two tests, the stale-landing and the depth-above guards), so it cannot simply go private: the shape is `pub(crate)` with an accessor, or a `#[doc(hidden)]` test door — decide here, with the typed-refusal API, so the consumer-visible surface is set once.
- **Parked: the synthetic TEB's `StackBase`/`StackLimit` are zero under `PeProcess`** (T6 review). It is `PeProcess`'s TEB, not the dispatcher's — the `FS:[0]` chain bounds already take the stack band, and a guest reading `fs:[4]`/`fs:[8]` reads zeros today exactly as before wave 5. The owner is the task that builds a fuller synthetic TEB; Task 8's call stacks (item 21) will want the same fields, so this row is the place to say which task fills them and to pin the values against the host's own TEB in the child probe.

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

**Audit amendments (D2, D8, D9):** the oracle's first leg is `hierarchy.cpp`/`seh.c` compiled by the host's `cl.exe` with `/guard:cf /GS /guard:xfg` where the compiler accepts it — every table's contents are known from the source (which functions are address-taken, which have `__try`), and the PDB names them; the shipped DLLs are the second leg. `HandlerKind` (D8) is defined here and `scope_table_of` skips the `__GSHandlerCheck_SEH` GS prefix (`{ cookie_offset: u32, cookie_flags }`, 8 bytes on x64) before the scope table — pinned on the `/GS` fixture where both shapes appear. `EntryKind::GuardCfFunction { xfg_hash: Option<u64> }` reads the XFG hash 8 bytes before the function when the CFG entry's flag byte says so; `GuardAddressTakenIatEntryTable` and `GuardLongJumpTargetTable` are seeds of their own kinds. `is_code` for seed validation goes through the page bitmap (D4).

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

**Audit amendments (D2, D8):** the oracle's first leg is `hierarchy.cpp` compiled with `/EHsc` by `cl.exe` 14.52 (emits `__CxxFrameHandler4`) and, with `/d2FH4-` where the compiler still honours it, `__CxxFrameHandler3` — try-block counts, catch types and funclet addresses are known from the source and the PDB (`?catch$0@?0??f@@YAXXZ@4HA`-style names); the shipped CRT images are the second leg. `__GSHandlerCheck_EH`/`_EH4` (D8) carry the GS prefix before the FuncInfo pointer — read through `HandlerKind`. Ceilings from `limits`.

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

**Audit amendments (D9, D10):** add `PeInspect::security_features() -> SecurityFeatures { aslr, high_entropy_va, dep, cfg, xfg, cet_compat, eh_continuation, safe_seh (x86), gs_cookie, rfg, dvrt, authenticode_present, force_integrity, app_container }` from the header bits, the load config and the debug directory's `EX_DLLCHARACTERISTICS` (second-stated in the test; compared with `dumpbin`-free evidence: the D2 fixtures built with and without each flag), and the Dynamic Value Relocation Table reader (`dvrt() -> Vec<DvrtEntry { kind: ImportControlTransfer | IndirControlTransfer | SwitchTableBranch | …, page_rva, entries }>`). Add `imphash(image) -> [u8; 16]`, `rich_hash(file) -> Option<[u8; 16]>`, `authentihash(file, Sha256 | Sha1) -> Vec<u8>` with the host relation as the oracle: `CryptQueryObject`+`CryptMsgGetParam` extract the signed digest from every signed System32 sample and it must equal ours, and `WinVerifyTrust` must return 0 for the file — the strongest possible check that the hash excludes exactly what Authenticode excludes. `imphash` pinned against a table of values published for known samples (the VirusTotal convention on `kernel32.dll`-class images is stable across tools; state the source). Enums `#[non_exhaustive]`.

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

**Audit amendments (D4, D6):** `Anomaly` is `#[non_exhaustive]` and carries `code` like a diagnostic; the entropy scan and the embedded-image scan use `memchr::memmem` over section slices and run per section under `parallel`; `anomalies()` for a `SizeOfImage` of 300 MiB completes within the bench's recorded budget. `embedded_images` recognises nested archives and PEs by header bytes only — no decompression (out of scope, named).

---

### Task 6: Type recovery I — RTTI and class hierarchies for the three ABIs a Windows binary can carry (item 12, done to the standard of a modern decompiler)

The consumer asked for "names of vtables/classes in the listing and decompiler, like modern IDA/Ghidra". That is not one reader over one layout: a Windows binary carries **MSVC** RTTI (x86 with absolute pointers, x64 with RVAs), **Itanium** RTTI when it was built with MinGW/clang-gnu (`libstdc++`/`libc++` layouts), and **Rust** trait-object vtables (no RTTI, but a fixed shape and, with symbols, mangled names in v0 or legacy form). A modern tool recovers all three, reconstructs the class *hierarchy* (multiple and virtual inheritance, the per-base vtable a complete object carries, virtual-base offsets), demangles the names properly (templates, namespaces, back-references — not a prefix strip), and names every RTTI object the way the linker's symbols would (`??_7Foo@@6B@`, `??_R0`, `??_R1`, `??_R2`, `??_R3`, `??_R4`; `_ZTV`, `_ZTI`, `_ZTS`). Every one of those is a data structure with an invariant the host can be asked about, which is what makes it rdex's job and not a heuristic pass.

**Files:**
- Create: `rdex/src/rtti/mod.rs` (the `TypeRecovery` entry: `recover_types(image) -> Result<TypeInfo>` running every ABI's scanner and merging into one `ClassHierarchy`), `rdex/src/rtti/msvc.rs`, `rdex/src/rtti/itanium.rs`, `rdex/src/rtti/rust.rs` (the vtable *shape* only here — its symbols come from `PeSymbolizer` when a PDB is present; Rust v0/legacy demangling in `demangle/rust.rs`), `rdex/src/demangle/mod.rs`, `rdex/src/demangle/msvc.rs` (a scoped MSVC demangler: **type names** — `.?AV`/`.?AU`/`.?AW4`/`.?AT`, namespaces, nested classes, templates `?$` with type/integral/pointer/reference arguments, back-references `0`–`9`, the basic-type codes, `__ptr64`, calling-convention codes in function-type arguments; plus the RTTI/vftable symbol shapes `??_7`/`??_R0`–`??_R4` so recovered objects can be *named* exactly as `SymFromAddr` would name them), `rdex/src/demangle/itanium.rs` (the Itanium grammar for `_ZTS`/`_ZTI`/`_ZTV` names: nested names, templates, substitutions `S_`/`S0_`…, builtin types, `St`/`Sa`/`Ss` abbreviations, const/pointer/reference qualifiers; function symbols beyond what a typeinfo name needs are out of scope and refused by name), `rdex/src/demangle/rust.rs` (v0 `_R…` and legacy `_ZN…E` with the `$LT$`/`$u20$` escapes and the trailing hash; `rustc-demangle` is the reference implementation — do not add it as a dependency, implement the subset for `drop_in_place`/trait-method paths and pin against a table of names taken from this test binary's own PDB), `rdex/tests/rtti_msvc_test.rs`, `rdex/tests/rtti_itanium_test.rs`, `rdex/tests/rtti_host_oracle.rs`, `rdex/tests/demangle_test.rs`, `rdex/tests/demangle_host_oracle.rs`, `rdex/tests/rtti_fixture/mod.rs` (hand-laid RTTI blobs for both ABIs and both bitnesses, built from `winnt`-independent constants stated in the test)
- Modify: `rdex/src/lib.rs`, `rdex/src/pe_symbolizer.rs` (`ResolvedSymbol` gains `demangled: Option<String>` through `demangle::any`), `xtask/src/main.rs` (`RDEX_REQUIRE_RTTI_ORACLE`, `RDEX_REQUIRE_DEMANGLE_ORACLE`), `rdex/tests/api_census.rs` (gate pin +2), `docs/VECTRE-REQUESTS-STATUS.md`, `docs/VECTRE-HANDOFF.md` (§1.4 "Type recovery")
- Read first: item 12 and `vect-analysis` (read-only) for how the consumer will attach names to vtables; the MSVC x64 RTTI layouts — `RTTICompleteObjectLocator { signature: 1 on x64 / 0 on x86, offset, cdOffset, pTypeDescriptor, pClassDescriptor, pSelf (x64 only) }` (on x86 the three pointers are absolute and there is no `pSelf`: the self-check becomes "the TypeDescriptor's `pVFTable` is `type_info`'s vftable, shared by every descriptor in the image"), `TypeDescriptor { pVFTable, spare, name[] }`, `RTTIClassHierarchyDescriptor { signature 0, attributes (1 = multiple inheritance, 2 = virtual inheritance, 4 = ambiguous), numBaseClasses, pBaseClassArray }`, `RTTIBaseClassDescriptor { pTypeDescriptor, numContainedBases, where: PMD { mdisp, pdisp, vdisp }, attributes, pClassDescriptor }` — the base-class array is a *pre-order walk* of the hierarchy where `numContainedBases` gives each subtree's size (that is how the tree is rebuilt), and `pdisp != -1` means the base is virtual and its offset is read through the vbtable at `pdisp` + `vdisp`; the Itanium layouts — a vtable is preceded by `offset_to_top` and a `typeinfo*` (`_ZTV` symbol points at the address point; the two words before it are the header), `__class_type_info { vptr, __type_name }`, `__si_class_type_info { …, __base_type }`, `__vmi_class_type_info { …, __flags (non_diamond_repeat 1, diamond 2), __base_count, __base_info[] { __base_type, __offset_flags (offset << 8 | virtual 1 | public 2) } }`, and the three `__cxxabiv1` vtable symbols the typeinfo `vptr`s point at (`_ZTVN10__cxxabiv117__class_type_infoE` etc. — in a MinGW image they are imports from `libstdc++-6.dll` or statically linked; either way the typeinfo kind is decided by *which* of the three vtables the `vptr` names, never by guessing from field counts); the Rust vtable shape `[drop_in_place, size, align, methods…]` (`size`/`align` are `usize`, `align` a power of two — the shape rule) and the `dyn Trait` fat pointer `(data, vtable)`.

**Interfaces:**
```rust
pub enum Abi { Msvc, Itanium, Rust }
pub struct TypeInfo { pub classes: Vec<Class>, pub vtables: Vec<VTable>, pub hierarchy: ClassHierarchy, pub abi_seen: Vec<Abi>, pub diagnostics: Diagnostics /* Task 1's type: what was skipped and why, never silent */ }
pub struct ClassId(pub u32);
pub struct Class { pub id: ClassId, pub abi: Abi, pub name: String /* demangled: `std::basic_string<char, std::char_traits<char>, std::allocator<char>>` */, pub raw_name: String /* `.?AV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@` or `_ZTSSs` */, pub type_descriptor_va: u64, pub bases: Vec<BaseRef>, pub is_virtual_inheritance: bool, pub is_multiple_inheritance: bool, pub vtables: Vec<usize /* index into TypeInfo::vtables */> }
pub struct BaseRef { pub base: ClassId, pub offset: BaseOffset, pub is_virtual: bool, pub is_public: Option<bool> /* Itanium carries it; MSVC does not — None */, pub depth: u32 }
pub enum BaseOffset { Fixed(i64) /* mdisp / Itanium offset */, ThroughVbtable { vbtable_offset_in_object: i32 /* pdisp */, index_in_vbtable: i32 /* vdisp */ } }
pub struct VTable { pub va: u64 /* the address point: first method slot */, pub abi: Abi, pub class: Option<ClassId> /* None for a Rust vtable without symbols */, pub subobject_offset: i64 /* COL.offset / Itanium -offset_to_top: which base subobject this vtable serves */, pub constructor_displacement: Option<i32> /* COL.cdOffset when non-zero */, pub slots: Vec<u64> /* method addresses until the shape ends — see Task 6b for the rule */, pub symbol: String /* `??_7Foo@@6BBase@@` / `_ZTV3Foo` / the PDB name for Rust — the name a linker would give this object */, pub rust: Option<RustVTable> }
pub struct RustVTable { pub drop_in_place: u64, pub size: u64, pub align: u64, pub trait_path: Option<String> /* `<Foo as core::fmt::Debug>` from the PDB, demangled */ }
pub struct ClassHierarchy { /* an adjacency over ClassId: */ pub fn bases_of(&self, id: ClassId) -> &[BaseRef]; pub fn derived_of(&self, id: ClassId) -> &[ClassId]; pub fn roots(&self) -> Vec<ClassId>; pub fn path_to(&self, from: ClassId, to: ClassId) -> Option<Vec<BaseRef>>; pub fn is_diamond(&self, id: ClassId) -> bool }
pub fn recover_types(image: &PeImage, symbols: Option<&PeSymbolizer>) -> Result<TypeInfo>;      // every ABI's scanner; ceilings: classes <= 200_000, vtables <= 500_000, bases per class <= 1024, name length <= 4096 — each named
pub fn recover_types_from_memory(memory: &dyn MemoryTrait, base: u64, symbols: Option<&PeSymbolizer>) -> Result<TypeInfo>;   // a dump's module
pub mod demangle { pub fn msvc_type_name(raw: &str) -> Result<String, DemangleError>; pub fn msvc_symbol(raw: &str) -> Result<String, DemangleError> /* the ??_7/??_R* shapes and plain type-descriptor names; anything else → DemangleError::Unsupported { at } */; pub fn itanium(raw: &str) -> Result<String, DemangleError>; pub fn rust(raw: &str) -> Result<String, DemangleError>; pub fn any(raw: &str) -> Option<String>; pub enum DemangleError { NotMangled, Unsupported { at: usize, what: &'static str }, Malformed { at: usize, expected: &'static str }, TooLong { len: usize, cap: usize } } }
```
Naming rule: every `VTable::symbol` and every RTTI object rdex finds is named exactly as `dbghelp` names it from a PDB — that is the oracle for MSVC, and it is why the demangler is scoped to those symbol shapes rather than to all of MSVC mangling.

**Why:** a decompiler's class names come from these structures and nowhere else; a listing that says `off_1400A3F20` where IDA says `??_7CFoo@@6B@` and Ghidra says `vtable for CFoo` is the gap the consumer named. Doing MSVC alone leaves every MinGW/clang-gnu binary and every Rust binary at `off_…`, which is half of what a Rust decompiler will be pointed at.

- [ ] **Step 1: The demangler, oracle red first.** `demangle_host_oracle.rs`: for every `TypeDescriptor` name in the four System32 DLLs plus `msvcp140.dll`, `combase.dll`, `d3d11.dll` (rich template/namespace names — add them to the sample with the `REFERENCE_MODULES` mirror rule of the structure census), the host's `UnDecorateSymbolName` on `??_R0` + name + `@8` (the type-descriptor symbol shape) with `UNDNAME_NO_ARGUMENTS | UNDNAME_NO_MS_KEYWORDS` must equal rdex's `msvc_symbol` of the same, and `msvc_type_name` must equal the host's output with the `` `RTTI Type Descriptor' `` suffix stripped; a dated floor on names compared (thousands) and on distinct grammar features reached (templates, back-refs, nested, enum, union, integral template args, pointer args — counted by the demangler's own reach tally, the census idea). Itanium and Rust have no host undecorator on a stock Windows: pin against tables in `demangle_test.rs` — for Rust, the table is generated from *this test binary's own PDB* through `PeSymbolizer` (every `drop_in_place`/`core::ptr` symbol the PDB lists, demangled by rdex, must equal the PDB's own undecorated name from `SymFromAddr` with `SYMOPT_UNDNAME` — dbghelp demangles Rust v0 since 10.0.22000); for Itanium, the table is the standard examples from the ABI document plus every `_ZTS` name in a MinGW image when one is present on the host (`x86_64-pc-windows-gnu` `libstdc++-6.dll` under the rustup toolchains dir, or `C:\msys64\ucrt64\bin` — named skip otherwise). Red on the old tree: absent.
- [ ] **Step 2: MSVC RTTI, both bitnesses**, oracle red first: on the sample DLLs really loaded, every COL rdex finds satisfies `pSelf == its own RVA` (x64) or `TypeDescriptor.pVFTable == the image's type_info vftable` (x86, on the SysWOW64 twins through the wow64 view as wave 4 does); every `pTypeDescriptor` name demangles; the hierarchy rebuilt from each BCA (pre-order with `numContainedBases`) is a tree whose root is the class itself; for every class with a PDB reachable through the symbolizer's feature-gated path, `VTable::symbol` equals `SymFromAddr` at the address point (skip named when no PDB); `subobject_offset` equals `COL.offset` and, for a class with N bases in its `where` list at distinct `mdisp`s, N distinct vtables with those offsets exist in the image; `is_diamond` true for any class whose BCA repeats a base with `pdisp != -1`. Floors per module on classes, vtables, MI classes, VI classes. Rule 3: BCA walked as a flat list instead of pre-order → red on a two-level fixture; `pdisp` sign not honoured (virtual base with `pdisp == -1` treated as through-vbtable) → red; x86 scanner applied to an x64 image → red on the self-check count; `cdOffset` dropped → red on a fixture with a constructor displacement.
- [ ] **Step 3: Itanium RTTI**: scanner over data sections for `typeinfo` objects whose `vptr` names one of the three `__cxxabiv1` vtables (resolved by import name or by the statically linked symbol shape), then vtables by `typeinfo*` back-references (the word before the address point), `offset_to_top` → `subobject_offset`; `__vmi_class_type_info` base flags → `is_public`/`is_virtual`/offset. Oracle: a MinGW image on the host when present (floors; named skip otherwise) and hand-laid fixtures for si/vmi/diamond in both bitnesses stated from the ABI document. Rule 3: `__offset_flags` shift by 7 instead of 8 → red; a `vptr` matched by field count instead of by the abi vtable it names → red on a fixture with a decoy.
- [ ] **Step 4: Rust vtables with names**: the shape scanner lives in Task 6b (`pointer_tables`); here the *naming*: with a PDB (this test binary's own, always available under `cargo test`), every Rust vtable's `drop_in_place` slot symbol demangles to `core::ptr::drop_in_place::<T>` and the vtable's own symbol (`impl$<T, Trait>::vtable$` in MSVC-style PDBs, or `<T as Trait>::{vtable}` in v0) yields `RustVTable::trait_path`. Oracle: the test constructs `&dyn Trait` values for three of its own types, reads the fat pointer's vtable address, and `recover_types(current_exe)` must list a `VTable` at that address with `size`/`align` equal to `size_of::<T>()`/`align_of::<T>()` and `drop_in_place` equal to the address `<*const T>::drop_in_place` resolves to through the PDB — the process's own memory is the reference. Rule 3: `align` slot read as `size` → red.
- [ ] **Step 5: `ClassHierarchy` API, symbolizer integration, strict vars, census pins, status row, HANDOFF, commit:** `rdex: type recovery I — MSVC (x86/x64), Itanium and Rust RTTI/vtables with demangled names and a class hierarchy, the MSVC demangler held to UnDecorateSymbolName on thousands of shipped names, Rust vtables held to the test process's own fat pointers (VectRE item 12)`.

**Audit amendments (D1, D2, D3, D4, D6):** the demanglers are the crates wrapped in Task 0 — this task writes no demangler; its `demangle_host_oracle` floor rises with the fixture names. The oracle's first leg is `hierarchy.cpp` compiled by `cl.exe` x64 **and** x86 (real MSVC RTTI on both bitnesses, every hierarchy shape by construction, names from the PDB) and `itanium_rtti.cpp` compiled by clang for the gnu target (real Itanium RTTI: `__si`, `__vmi` with diamond and virtual bases, the `__cxxabiv1` vtables defined as dummies so the DLL links without a sysroot); the shipped System32 DLLs and a MinGW DLL if present are the second leg. The scanner reads sections through `memchr` and the page bitmap and fans out per section under `parallel`, sorting by VA after the join (pinned both ways). `TypeInfo`, `Class`, `VTable` derive `serde` under the feature; `Abi`, `BaseOffset` are `#[non_exhaustive]`. The design critique (review protocol, seat 1) receives the compiled fixtures' PDB listings as part of its input so "what IDA prints" has a ground truth beside it.

---

### Task 6b: Type recovery II — pointer tables, jump tables and COM shapes (item 13)

**Files:**
- Create: `rdex/src/pointer_tables.rs`, `rdex/tests/pointer_tables_test.rs`, `rdex/tests/pointer_tables_host_oracle.rs`, `rdex/tests/jump_table_fixture/mod.rs` (hand-assembled `switch` bodies with `code_asm`: the MSVC x64 `lea rax,[rip+table]; mov ecx,[rax+rcx*4]; add rcx,rax; jmp rcx` RVA-table shape, the absolute-address shape, the x86 `jmp [table+ecx*4]` shape, a byte-indexed two-level table (`movzx` index table + jump table) — each registered with a `RUNTIME_FUNCTION` so the "all targets inside one function" invariant is checkable)
- Modify: `rdex/src/rtti/mod.rs` (`recover_types` calls `pointer_tables` for the Rust shape and attaches `VTable::slots` for every ABI by the slot rule below), `rdex/src/lib.rs`, `xtask/src/main.rs` (`RDEX_REQUIRE_POINTER_TABLES_ORACLE`), `rdex/tests/api_census.rs`, `docs/VECTRE-REQUESTS-STATUS.md`, `docs/VECTRE-HANDOFF.md`
- Read first: item 13 and `vect-analysis/src/discovery.rs::pointer_table` (read-only — the consumer's walker stops at Rust's `size`/`align`; that is the bug this task's shape rule fixes on rdex's side); the COM vtable shape (`IUnknown` first: `QueryInterface`, `AddRef`, `Release`; a `GUID` for the interface usually within the same object's data — `IID_*` 16-byte constants in `.rdata`; the well-known IIDs `IUnknown 00000000-0000-0000-C000-000000000046`, `IClassFactory 00000001-…`, `IDispatch 00020400-…`, `IStream`, `IMalloc`, `IPersist*` — a small table in the source, each with its method names in slot order so a recognised COM vtable can name its slots); MSVC switch-table codegen for x64 (RVA tables relative to the image base, the `add` with the base register) and x86 (absolute tables); the `.pdata` reader (a jump table's targets all lie inside one `RUNTIME_FUNCTION`'s range — the invariant that separates a jump table from a vtable)

**Interfaces:**
```rust
pub enum TableShape { MsvcVTable { class: ClassId }, ItaniumVTable { class: ClassId }, RustVTable { size: u64, align: u64, methods: u32 }, ComVTable { iid: Option<[u8; 16]>, interface: Option<&'static str> /* from the known-IID table */, slot_names: Vec<&'static str> }, JumpTable { kind: JumpTableKind, function: (u64, u64) /* the RUNTIME_FUNCTION range every target lies in */, targets: Vec<u64> }, FnSlice { len: usize }, Unknown { code_slots: u32, data_slots: u32 } }
pub enum JumpTableKind { RvaFromImageBase /* x64 MSVC: u32 RVAs */, Absolute32 /* x86: absolute u32 */, Absolute64, ByteIndexed { index_table_va: u64, index_len: u32 } }
pub struct PtrTable { pub va: u64, pub slots: Vec<u64> /* absolute VAs after decoding the kind */, pub shape: TableShape, pub ended_by: TableEnd /* NextTable | NonPointer { at, value } | SectionEnd | Ceiling — never silent */ }
pub fn pointer_tables(image: &PeImage, types: Option<&TypeInfo>, functions: &[PeRuntimeFunction]) -> Result<Vec<PtrTable>>;   // over every data section; ceilings: tables <= 1_000_000, slots per table <= 65_536 — named
pub fn pointer_tables_from_memory(memory: &dyn MemoryTrait, base: u64, types: Option<&TypeInfo>, functions: &[PeRuntimeFunction]) -> Result<Vec<PtrTable>>;
pub fn jump_tables_in(image: &PeImage, function: &PeRuntimeFunction) -> Result<Vec<PtrTable>>;   // the tables whose every target lies in `function` — what a decompiler asks per function
```
The slot rule (one place, documented, pinned): a table is a maximal run of pointer-sized slots each of which is a code address (inside a code section and, on x64, inside some `RUNTIME_FUNCTION`), **except** that a run may begin with a Rust header — `[code, size, align]` with `align` a power of two ≤ 4096 and `size` < 1 GiB — after which the code rule resumes; a run ends at the first slot that is neither (`ended_by` says which and what the value was), at a slot that is itself the start of another recognised table (a COL precedes an MSVC vtable; `offset_to_top`/`typeinfo` precede an Itanium one), or at the section end.

- [ ] **Step 1: Oracle red first.** (a) Rust: this test binary — every `&dyn Trait` vtable the test reads from its own fat pointers is a `PtrTable` with `RustVTable { size, align, methods }` equal to `size_of`/`align_of`/the trait's method count, and its method slots equal the addresses `<T as Trait>::method` has in the running process (take them through function pointers cast to `usize`) — the process's own memory is the reference, no PDB needed; (b) MSVC/Itanium: every vtable Task 6 found is reported with the same address point and the shape naming its class, and its slot count equals what the next COL/typeinfo header or a non-code slot dictates — cross-checked against the host's `SymFromAddr` where a PDB exists (the slot after the last method is not `??_7…` of the same class); (c) COM: `combase.dll`'s `IUnknown`-first vtables are recognised with their IIDs where the IID sits within 64 bytes of a pointer to the vtable (measure the distance distribution on the sample and pin the rule that came out — do not assume 64); (d) jump tables: on the four DLLs, every table `pointer_tables` classifies as `JumpTable` has all targets inside one `RUNTIME_FUNCTION` (invariant) and a floor on tables found per kind; the hand-assembled fixtures are run under the emulator for every index and the target reached equals the table's decoded entry — the engine is the oracle for "this table means these targets"; (e) `FnSlice`: a Rust `&[fn()]` in this test binary (a static array of three function pointers) is reported with `len: 3` and its slots equal the functions' addresses. Red on the old tree: absent.
- [ ] **Step 2: The scanner**; rule 3: Rust header accepted with `align` 3 → red; a jump table classified with one target outside the function → red on a fixture with a decoy entry; the run not ended at the next COL → the MSVC slot count red against `SymFromAddr`; COM detection on `QueryInterface`-shaped slot counts alone (no IID) reporting `interface: Some` → red.
- [ ] **Step 3: Strict var, census pin, status row (item 13's "if this is not rdex, say so" answered: it is, here), HANDOFF, commit:** `rdex: type recovery II — pointer tables with their shape (Rust vtable, MSVC/Itanium vtable, COM interface with IID, switch jump tables, fn slices), held to the test process's own fat pointers, to .pdata's function ranges and to the engine executing the fixtures' switches (VectRE item 13)`.

**Audit amendments (D2, D3, D4, D6):** `switches.c` compiled by `cl.exe` at `/Od` and `/O2`, x64 and x86, produces every jump-table shape by construction (and `/O2` produces the byte-indexed two-level table for sparse cases) — the engine executes each `switch` for every index and the reached target must equal the decoded entry; the hand-assembled fixtures stay for the shapes a compiler will not emit on request. COM interfaces come from `hierarchy.cpp`'s `IUnknown`-style classes with `DEFINE_GUID`-laid IIDs, so the IID-distance rule is measured on a fixture where the answer is known, then held on `combase.dll`. The Ghidra headless export (D3) is the listing diffed in the consumer's-eye seat. Scanning is page-bitmap + `memchr`, per section under `parallel`, sorted after the join. `TableShape`, `JumpTableKind`, `TableEnd` are `#[non_exhaustive]`; `PtrTable` derives `serde` under the feature.

---

### Review protocol for Tasks 6 and 6b (they are the wave's judgment-heavy tasks; the ordinary loop is not enough)

Every task in this repo already runs implementer → task review (spec + quality) → fix rounds → scoped re-review → controller probe at a site nobody visited → whole-suite under every strict variable. Tasks 6/6b add three more seats, because the failure mode here is not a wrong offset (the oracles catch those) but a wrong *model* — a hierarchy rebuilt plausibly but not the way the ABI defines it, a demangler that is right on the shipped sample and wrong on the next binary, a jump-table rule that is a heuristic wearing an invariant's clothes:

1. **Design critique before code.** A fresh reviewer on the most capable model reads this task text and the ABI documents *only* (no rdex code) and answers in writing: which structure or case the interface cannot represent (e.g. a class with two vtables for the same base under virtual inheritance; an Itanium vtable with a `vcall` offset region; a Rust vtable of a trait with supertraits, whose method slots include the supertrait's; a jump table indexed by a signed value; a COM object whose IID lives in another section), and what IDA/Ghidra print for it. The implementer's first commit answers every line of that critique (representable, refused by name, or out of scope with the reason), and the critique file lives in the plan workspace beside the report.
2. **Blind fixtures.** A second agent, given only the ABI documents and the interface — never the reader's source — writes `rtti_fixture/mod.rs` and `jump_table_fixture/mod.rs` (the hand-laid blobs and the assembled switches) *before* the implementer starts on the scanners. The implementer must pass them without editing them; a fixture the implementer believes wrong is argued in the report and adjudicated by the controller against the ABI text, never edited to pass. This is the tautology killer the wave-4 and wave-5 reviewers kept asking for, made structural.
3. **Adversarial review with its own injections.** The task reviewer is told to spend its budget on injections the implementer did not list — at least five, each named with the ABI clause it violates — and on *one binary the implementer did not use* (a MinGW DLL or a `dotnet`-shipped native image on the host, a third System32 sample from outside `PE_SAMPLE`; skipped by name if the host has none), running the recovered types through the same invariants. A reviewer that finds nothing new writes down what it tried.
4. **The consumer's eye.** Before the final whole-branch review, one seat reads the recovered `TypeInfo` of `combase.dll` and `msvcp140.dll` *as a listing*: class names, base chains, vtable symbols, slot counts, jump tables per function — and compares them line by line with what IDA Free / Ghidra print for the same DLL on this host (both are on the host or skipped by name; the comparison is a written table in the workspace, not a test — it is the acceptance evidence the owner reads). Disagreements are either rdex defects (fix round) or documented differences with the reason (e.g. Ghidra's vtable slot count includes the RTTI pointer).

The controller's probe after merge is chosen from the design critique's list, not from the implementer's.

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

**Audit amendments (D11, D4):** add `find_iat_candidates(memory, base, modules, exports_of) -> Vec<(u64 /*va*/, u32 /*slots*/)>` for images whose IAT directory is gone too (runs of >= 4 pointer-sized slots resolving into loaded modules' exports, any section, `memchr`-accelerated over the pointer values' module-base bytes), delay-load descriptor reconstruction, and `ImportDirectoryBuilder::from(&[PeImport]) -> Vec<u8>` (an `IMAGE_IMPORT_DESCRIPTOR` array + name tables + thunks laid out for a caller to append as a new section — pinned by loading the rebuilt bytes back through `read_pe_imports` and by `LoadLibraryExW` on a fixture DLL whose directory was replaced with the rebuilt one). `rebuild_imports_from_memory` fans out per module under `parallel`.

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

**Audit amendments (D4, D6):** `hidden_modules` gains a fourth evidence, `ImageRegionNotInList { region, section_count }` from `MemoryInfoList` regions of type `MEM_IMAGE` that no listed module covers, and cross-checks the three PEB lists against each other (`InLoadOrder` / `InMemoryOrder` / `InInitializationOrder`: an entry unlinked from one list but not the others is `UnlinkedFromLdrList { which }`) — the manual-map and unlink shapes anti-dump code uses; the `MZ` sweep is `memchr::memmem` over captured regions under `parallel`. `call_stack` keeps its `.pdata` cache in an `Arc<UnwindTables>` the caller may share across threads (`Send + Sync`), and `thread_stacks_all(max_frames) -> Vec<(u32, Vec<Frame>)>` runs threads in parallel. `crash_summary() -> Option<CrashSummary { record, thread_id, frames, faulting_module, faulting_function }>` is the one call the consumer's "where it crashed" UI makes. `Frame`, `HiddenModule`, `CrashSummary` derive `serde` under the feature; `FrameKind`, `HiddenEvidence` are `#[non_exhaustive]`.

---

### Task 9: The quality contracts — items 24, 25, 26, 27, 29 (ceilings audit, never-panic proptest, host oracles for every directory, lazy loading)

**Files:**
- Create: `rdex/tests/never_panics.rs` (proptest, one entry per public reader: `PeImage::load[_lenient]`, every `read_pe_*`, `read_unwind_info`, `virtual_unwind`, every `Minidump*` parser on a mutated stream, `ApiSetMap::from_*`, `read_rtti`, `pointer_tables`, `call_stack`), `rdex/tests/ceilings_census.rs` (a census: every `pub fn` under `rdex/src/pe_*.rs`, `minidump_streams.rs`, `unwind.rs`, `apiset.rs` names a `MAX_*` ceiling it enforces, found by a source scan the way `api_census.rs` finds gates; floor = the count on the day; a new reader without a ceiling is the red)
- Modify: `rdex/src/pe_image.rs` (item 29: `PeImage::load_with` gains `LoadOptions::materialize: Materialize { All, OnDemand }` — `OnDemand` keeps the file bytes and maps a section into `image()` on first `bytes_at`/`map_into` touch; sections with `SizeOfRawData == 0` never allocate; `image()` on an `OnDemand` image materialises everything once and says so in its doc; a `MAX_IMAGE_SIZE` cap of 1 GiB names the number), `rdex/tests/pe_imports_host_oracle.rs` (new — item 27: imports against `LoadLibraryExW(DONT_RESOLVE_DLL_REFERENCES)` + `GetProcAddress` for every named import of the four DLLs), `rdex/tests/pe_load_config_host_oracle.rs` (new — the loaded module's load config against `RtlQueryImageFileKeyOption`-independent evidence: the `SecurityCookie` slot's value in the loaded image ≠ the placeholder, `GuardCFCheckFunctionPointer`'s target is `ntdll!LdrpValidateUserCallTarget`-class), `rdex/tests/pe_debug_test.rs` → `pe_debug_host_oracle.rs` (item 27: against `ImageDirectoryEntryToData(IMAGE_DIRECTORY_ENTRY_DEBUG)` — wave 5 Task 7 already compares it; move the file name so the census's `*_host_oracle.rs` convention holds), `rdex/tests/structure_census.rs` (rows 1 `IMPORT`, 10 `LOAD_CONFIG`: read/compared-by-process-oracle → **Compared** by their own oracles; `PE_ORACLES` +2), `xtask/src/main.rs` (`RDEX_REQUIRE_PE_IMPORTS_ORACLE`, `RDEX_REQUIRE_PE_LOAD_CONFIG_ORACLE`), `rdex/tests/api_census.rs`, `rdex/Cargo.toml` (`proptest` dev-dep), `docs/VECTRE-REQUESTS-STATUS.md`, `docs/VECTRE-HANDOFF.md` §5 (the rule "host oracle on every directory" now holds for every row — say which oracle holds which)
- Read first: items 24–27, 29; `vect-image/tests/never_panics.rs` (read-only — the consumer's harness this one supersedes; same mutation strategies: byte flips, truncation, count fields set to `u32::MAX`, RVAs pointed at `SizeOfImage - 1`), `remu64/tests/memory_model_test.rs` (the proptest style this workspace uses), `api_census.rs` (the source-scan style for the ceilings census)

- [ ] **Step 0: The ratchet contract — a floor may not be loosened on a number nobody measured.**

  The occasion is wave 6 task 6's `MSVC_DESCRIPTOR_FLOOR`, lowered 1,000 -> 300
  with the reason "a host without MFC loses 1,796 of them and still clears 300".
  The re-review removed the two MFC rows and ran the leg: the no-MFC population is
  **1,198**, not 369 — the 1,796 double-counted the two widths before the population
  dedupes them. The floor never needed lowering, and lowering it dropped the
  ratchet's grip by 700 names on the host that runs the gate. A defect in a reader
  is caught by a test; a loosened ratchet is caught by nothing, because the ratchet
  *is* the thing that catches. That is why this step comes before the others.

  This is the same problem `cargo semver-checks` already solved for the API surface,
  so it gets the same machinery rather than a new one:

  - Create `rdex/tests/ratchets.rs`. It scans the test sources for every ratchet
    constant — a `const` whose name ends `_FLOOR`, `_CAP`, `_CEILING`, or that a
    `#[ratchet]`-style doc line names — and requires each to carry, in the doc
    comment directly above it, a line of the exact shape
    `measured: <number> on <YYYY-MM-DD> by <command>`. The command must be one a
    reader can run. No annotation, or an annotation whose number is on the wrong
    side of the constant (a floor above its measurement, a cap below it), is red
    and names the constant.
  - Create `rdex/ratchets.rev`, holding a commit hash, exactly as
    `rdex/semver-baseline.rev` does. A gate step (`ratchets`, step 7) reads every
    ratchet constant at that revision and at `HEAD` and compares: **any constant
    that moved in the loosening direction** — a floor down, a cap up — is red
    unless the commit that moved it carries a `loosened:` line naming the constant,
    the old and new values, and the command whose output justifies it, AND
    `rdex/ratchets.rev` moved in the same commit. Tightening (a floor up, a cap
    down) needs nothing: that is the ratchet working.
  - The `loosened:` line's command is not decoration: Step 0's own test re-runs it
    when `RDEX_REQUIRE_RATCHETS=1` is set (the gate sets it) and requires the
    printed number to agree with the line. A justification that no longer holds
    goes red at the next gate rather than at the next review.

  Rule 3 (all three must be quoted red before this step is done): lower any floor
  by one without a `loosened:` line -> the `ratchets` step names it; write a
  `loosened:` line whose number disagrees with its command's output -> the
  re-run test names both numbers; delete a `measured:` annotation -> the scan
  names the constant. Then, as the step's real work, **audit every ratchet
  constant already in the tree**: each gets its `measured:` line with the command
  that produced it, and any constant whose annotation cannot be produced is
  reported in the task's report as a number with no measurement behind it — the
  honest outcome for those is to re-measure or to say in the doc that it is a
  bound rather than a measurement (wave 6 task 6's `MAX_HIERARCHY_PATHS` and
  `MAX_DEMANGLED_LEN` are two known instances).

- [ ] **Step 1: The never-panic harness, red first**: run it on the tree before any fix and record every panic it finds as a fixture in the reader's own test file with the fix (each is a defect this wave's readers or an older one carried); the harness then stays green; 2,000 cases per reader per run under `PROPTEST_CASES` (default 256; the gate runs the default). Rule 3: remove one `checked_add` in any reader → the harness finds the overflow panic within the default cases (quote it) — if it does not, the mutation strategy is too weak: add the strategy that finds it before continuing.
- [ ] **Step 2: The ceilings census** with its floor; rule 3: add a `pub fn` reader without a `MAX_*` → red naming the function.
- [ ] **Step 3: The two new host oracles** (imports, load config) and the debug oracle rename; census rows and `PE_ORACLES`; rule 3: an import compared by name only (not address) → red on a forwarder.
- [ ] **Step 4: Lazy loading**; oracle: `load_with(OnDemand)` on every System32 sample yields byte-identical `image()` to `load`; a 300 MiB fixture (`SizeOfImage` 300 MiB, one 4 KiB section) loads under `OnDemand` without allocating more than the file plus 64 KiB (measured through a counting allocator in the test) and refuses above `MAX_IMAGE_SIZE` by name. Rule 3: `OnDemand` materialising a `SizeOfRawData == 0` section → red on the allocation counter.
- [ ] **Step 6: The gate's pass line says `all 7 steps`** (the `ratchets` step of Step 0); `xtask`'s own test that derives the step count from the runner moves with it, and every document that quotes the step count is re-read rather than remembered.
- [ ] **Step 4b: The entry point is a point symbol the crate knows and does not publish.**

  Owner's question, 2026-09-21, and the measurement that answered it: the entry
  point is **not** an export — `AddressOfEntryPoint` is an optional-header field
  and the export directory is a separate structure, so `GetProcAddress` cannot
  reach it unless the image exports it separately (the belief that it is one
  comes from IDA, whose Exports window lists it first as `start` /
  `DllEntryPoint`; `dumpbin /exports` does not). rdex already accounts for the
  value in five places — `PeImage::entry_point`, `PeProcess::entry_point`,
  `pe_seeds::EntryKind::{EntryPoint, DllEntryPoint}`, `PE0024`/`PE0025`, and
  task 10's driver — but `PeSymbolizer` seeds its point symbols from the export
  and import tables only, so for an image with no exports and no PDB
  (`clmods.dll` in `RDEX_PE_CORPUS` is exactly that) the entry point resolves
  to `name: None` with a module and an offset from the base. That is honest —
  point symbols do not claim addresses they do not own — but it is a name the
  crate holds and withholds.

  Seed it: `PeSymbolizer` adds one synthetic point symbol at
  `AddressOfEntryPoint`, named `DllEntryPoint` when the image is a DLL and
  `start` otherwise (IDA's spellings, so a consumer comparing listings sees the
  same word), with a `SymbolSource` that says it came from the header rather
  than from a table — a consumer must be able to tell a header-derived name
  from an exported one. An image that *also* exports that RVA keeps the export's
  name: a real name outranks a synthetic one, and the test pins both orders.

  Oracle, not assertion: on the four `PE_SAMPLE` DLLs and on `clmods.dll`, the
  address `PeImage::entry_point` returns resolves to the new symbol at offset 0;
  where a PDB is available the PDB's own name for that address is fetched and
  the two are compared — if the PDB disagrees, the PDB wins and the disagreement
  is recorded by name, as the demangle oracle records its own. Rule 3: seed the
  symbol at `ImageBase` instead of at the entry RVA -> red at the offset; let
  the synthetic name outrank a real export -> red on the DLL that exports its
  own entry.

- [ ] **Step 5: Status rows, HANDOFF §5, DOREALIZATSIYA journal, commit:** `rdex: the quality contracts — never-panic proptest on every public reader, a ceilings census, host oracles for imports and load config, on-demand section mapping for large images (VectRE items 24–27, 29)`.

**Audit amendments (D5, D7, D12, D6):** lazy loading is `PeImage` over a `memmap2` map with a copy-on-write overlay for relocations and the cookie — `CowMemory`'s shape, reused, not a second scheme; the 300 MiB fixture allocation test measures the overlay, not the map. The ceilings census reads `limits.rs` (D7). `never_panics` is seeded from `rdex/tests/corpus/<reader>/*.bin` (every minimised crash ever found, replayed by a plain test) and its strategies include the structured mutations the consumer's harness had (byte flips, truncation, counts to `u32::MAX`, RVAs at `SizeOfImage - 1`, section table overlaps) plus corpus crossover; `rdex/fuzz/` is a `cargo-fuzz` crate with one target per public reader sharing the entry list through a `#[path]`-included `readers.rs` — a night job on a nightly toolchain, never in the gate, documented in `DOREALIZATSIYA.md` beside `cargo xtask mutants`; the first fuzz session's finds are this task's Step 1. The api step (`cargo semver-checks`, Task 0) is what closes item 26's "in rdex, not only at the consumer" for the API surface itself.

**Carried from the wave-5 final review (2026-09-18):**
- **L2 — an indirect entry inside a chain, measured.** `pe_exception::chain_parent` resolves a chained parent that carries `RUNTIME_FUNCTION_INDIRECT` the way a lookup would; `unwind::virtual_unwind` refuses the same shape unmeasured (ntdll's chain walk reads the chained copy's `UnwindData` as-is). One fixture registered with `RtlAddFunctionTable` — a fragment whose chained `RUNTIME_FUNCTION` copy names an indirect entry — asks the host's `RtlVirtualUnwind` which of the two it does; the loser changes to match and the winner's oracle case pins it. Until then the crate answers the same data shape two ways, stated in both docs.
- **L8 — an `into` row in the seh32 child.** `record_for_fault`'s `#OF` (`into`, 32-bit only → `STATUS_INTEGER_OVERFLOW`) and the `#UD` of `syscall` outside 64-bit mode (→ `STATUS_ILLEGAL_INSTRUCTION`) are the SDM's, not measured; neither `seh_host_oracle` nor `seh32_host_oracle` has such a row. `into` is a one-instruction case in the existing seh32 fixture shape (set `OF`, `into`, compare the record's code, flags and address with the i686 child); the compat-mode `syscall` needs the same child and is the second row.

---

### Task 10: Unpack by emulation — two protected game DLLs under two different protectors run their own unpackers under remu64 until the original entry point, and the host's initialised process is the oracle for every byte of each

**Files:**
- Create: `rdex/src/unpack.rs` (the driver: `run_to_oep`, `Unpacked`, `UnpackStop`), `rdex/src/winapi/antidebug.rs` (the anti-debug surface as *named* answers: `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess(ProcessDebugPort | ProcessDebugFlags | ProcessDebugObjectHandle)`, `NtSetInformationThread(ThreadHideFromDebugger)`, `OutputDebugStringA/W`, `GetThreadContext` for `Dr0..7`, `NtQuerySystemInformation(SystemKernelDebuggerInformation)`, `CloseHandle` of an invalid handle — each answering what a **clean, undebugged** process sees, measured on the host), `rdex/tests/unpack_host_oracle.rs`, `rdex/tests/win32_fixture/initialised32.rs` (i686 child: `LoadLibraryW` the DLL *for real* — full initialisation — then `MiniDumpWriteDump` of itself with `MiniDumpWithFullMemory`, and prints the module base, the OEP it observed through a `DllMain`-hook-free method: the `PEB.Ldr` entry's `EntryPoint`, the thread's TLS index, and `GetProcAddress` for every ordinal *after* initialisation), `rdex/tests/unpack_fixture/` (a UPX-packed and a self-made LZ-packed copy of an existing fixture DLL, built at test time so the pipeline has a packer with a **known** algorithm before the unknown one)
- Modify: `rdex/src/executor.rs` (`execute_tls_callbacks(reason)` and `execute_entry_point(reason)` for a `PeProcess` at Mode32 and Mode64 — `DLL_PROCESS_ATTACH` with `hinstDLL = base`, `lpReserved = 0` for dynamic loads), `rdex/src/winapi/mod.rs` (registry: the anti-debug shims; `VirtualProtect`/`VirtualAlloc`/`VirtualFree`/`VirtualQuery` audited against the protector's use — page granularity, `PAGE_EXECUTE_READWRITE` transitions on the image's own pages, `MEM_COMMIT|MEM_RESERVE` in one call), `rdex/src/winapi/clock.rs` (a `TscPolicy` a caller can set: the protector's `rdtsc` pair must see a plausible delta — measure what the host's first `rdtsc`-pair delta across `LoadLibrary` is, and answer inside that band), `remu64` (nothing expected; any instruction the stub uses that the engine refuses is a **separate** engine commit with a differential case, bench + digest, per the wave rule), `rdex/tests/structure_census.rs` (a `[unpack]` section: stages reached), `rdex/tests/api_census.rs` (gate pin), `xtask/src/main.rs` (`RDEX_REQUIRE_UNPACK_ORACLE`), `docs/VECTRE-HANDOFF.md` §1.3 (`run_to_oep`), `docs/VECTRE-REQUESTS-STATUS.md`, `DOREALIZATSIYA.md`.
- Read first: `rdex/tests/loader_parity_oracle.rs` (wave 5 Task 8 — the corpus var `RDEX_PE_CORPUS`, the i686 child pattern, Engine.dll's numbers), `rdex/src/winapi/exceptions.rs` (a protector's SEH/VEH use is the dispatcher's first real load), `rdex/src/winapi/clock.rs` (the clock policy and why `QueryPerformanceCounter` is the TSC), `remu64/src/hooks.rs` (`on_cpuid`, `on_rdtsc`, `on_invalid`), wave 6 Task 7 (`rebuild_imports_from_memory`, `find_iat_candidates`, `ImportDirectoryBuilder`) and Task 8 (`module_image_from_disk`, `hidden_modules`).

**The specimen** (measured 2026-09-18/19 by the controller; see wave 5 Task 8 for the loader numbers): `F:\Games\AdenLand\system-aden.land\Engine.dll` — Unreal Engine 2 (`UCanvas`, `APawn`, `FPlayerSceneNode`; PDB `D:\Work\JP_D10_260527_Patch\Client\Engine\Lib\Engine.pdb`, linker 14.0, 2026-07-24) under a protector whose section prefix is `.ncg` (not identified by name — the two `nProtect` string hits are the substring of `?IsInProtectiveShellState@APawn@@…`). `.ncg0` RX: raw 8.6 MB → virtual 48 MB, entropy 7.97 (compressed and/or encrypted, expanded in place); `.ncg1` vsize 0x1000 raw 0 (the unpacker's scratch); `.ncg2..6` plain (exports, TLS, debug, `.reloc`). One import: `USER32.DLL!MessageBoxW` (the stub's; the real IAT is built at run time). TLS callback `0x1003647e` runs before the entry point `0xb2183`; both are junk-jump stubs (`eb 03 …  e8 7f 00 00 00  eb 02 …`); every one of the 13 780 exports points at such a stub. POGO debug entry keeps the original `.text`/`.text$mn`/`.text$x` layout. Authenticode overlay 0x3d20. Nothing here says which LZ or cipher — that is what the emulation answers.

**The second specimen** (same directory, measured 2026-09-19; the owner asked for two so the pipeline is held to two shapes, not one): `clmods.dll` — x86, linker 14.29, built 2026-08-02, base `0x10000000`, `SizeOfImage 0x1f83000`, host loads it at `0x6ca30000`. A **different protector** (section prefix `.aaz`, not identified by name either) with a different layout: the original sections `.text` (vsize `0x10090e`), `.rdata`, `.data` (`0xb79bd0`), `.fptable`, `.aaz0` (RX, `0x70911a`) are all **raw size 0** — virtual-only, to be filled by the unpacker; `.aaz1` (RW, `0x36c`) holds the stub's IAT and import descriptors at `0x13c4000`; `.aaz2` (RX, raw **12 MB**, entropy 7.91, EP `0x1d6dec2` inside — the stub starts with `e8 fe 3a 85 ff` straight into the packed body, no junk-jumps); `.reloc` ordinary (144 aligned blocks); `.rsrc`; LOAD_CONFIG present. **No exports.** A **real** import table with nine modules — KERNEL32 (`K32EnumProcessModules`, `DeviceIoControl`, `CreateFileA`, heap, events), USER32 (clipboard, cursor, `SetWindowTextW`), ADVAPI32 (registry), SHELL32 (`ShellExecuteW`), WS2_32 (sockets by ordinal, `WSASocketW`), IPHLPAPI (`GetAdaptersInfo`), SHLWAPI, IMM32, VERSION — so the stub's own imports are snapped by the loader and the emulator's shim registry meets them **before** the OEP (each missing shim is a finding with its name). TLS directory present but **no callbacks** (`AddressOfCallBacks` 0) — the run starts at the entry point. Together the two specimens differ in: TLS callback yes/no; junk-jump stub vs direct; one stub import vs nine modules; exports 13 780 vs none; virtual-only original sections vs in-place expansion; unaligned vs ordinary relocation blocks. Acceptance (a)–(c) below hold for **both**; (c) for clmods.dll is the IAT leg only (no exports), plus a fourth check specific to it: after the OEP, `.text`/`.rdata`/`.data` (raw size 0 in the file) equal the host dump's pages — the whole original image was produced by the unpacker, so this is the strongest byte-for-byte statement the task can make.

**Interfaces:**
```rust
pub struct UnpackOptions { pub max_instructions: u64 /* default 2_000_000_000 */, pub tsc: TscPolicy, pub stop_at: StopAt /* Oep | FirstIatWrite | Instructions(u64) */, pub trace: Option<TraceSink> /* wave-6 D12: machine-readable state deltas per N instructions */ }
#[non_exhaustive] pub enum UnpackStop { Oep { rva: u32, instructions: u64 }, EngineRefused { rva: u32, instruction: String, instructions: u64 }, Shim { name: String, why: String }, Budget { instructions: u64 }, Exception { code: u32, rva: u32, unhandled: bool } }
pub struct Unpacked { pub stop: UnpackStop, pub image: Vec<u8> /* the process's view of the module after the run */, pub iat: Vec<IatSlot> /* find_iat_candidates over the run's image, Task 7 */, pub notes: Vec<LoadNote> /* + a new UnpackNote family: PE2001 tls-callback-ran, PE2002 self-modifying-page, PE2003 anti-debug-probe { api }, PE2004 rdtsc-pair { delta }, PE2005 exception-as-control-flow { code } */ }
pub fn run_to_oep(process: &mut PeProcess, options: &UnpackOptions) -> Result<Unpacked>;   // TLS callbacks (DLL_PROCESS_ATTACH) then the entry point (DLL_PROCESS_ATTACH); OEP = the first instruction fetched from a page that was written during the run AND lies in the original .text range the POGO/section table names, or the first `jmp`/`ret` into such a page — the rule is measured against the host's OEP (Step 1) and named, never "looks like code"
pub fn compare_with_host_dump(unpacked: &Unpacked, dump: &MinidumpLoader, module: &str) -> UnpackDiff { pub pages_equal: u32, pub pages_differ: Vec<(u32 /*rva*/, u32 /*first differing byte*/)>, pub iat_equal: u32, pub iat_differ: Vec<(u32, u64, u64)> }
```

**Why:** this is the first job the whole stack was built for — loader (wave 5 T8), Mode32 executor, shims, clock, exception dispatch (wave 5 T3/T6), import recovery (wave 6 T7), dumps (wave 6 T8) — on a file the consumer actually needs, with a ground truth no synthetic fixture has: the host runs the same unpacker for real, and its initialised process is the answer, byte for byte.

- [ ] **Step 1: The host's answer, first.** `initialised32.rs`: `LoadLibraryW(Engine.dll)` in the 32-bit child (full initialisation — the protector runs), then a full-memory `MiniDumpWriteDump` of the child, then prints: module base, the `LDR_DATA_TABLE_ENTRY.EntryPoint`, `.ncg0`'s first 64 bytes after initialisation, the IAT candidates (`find_iat_candidates` on the dump, Task 7), and `GetProcAddress` for every ordinal (do the thunks now point into unpacked code? record the first 16 bytes at each). The dump is the oracle for Steps 2–4 and is kept per run in the target dir (never committed: 60 MB). Run the same on the two **known** packers (UPX with `--ultra-brute` off, and the self-made LZ4 stub the fixture builder emits) over an existing fixture DLL — known OEP, known algorithm, so the pipeline is proven on a packer whose answer is derivable before it meets the one whose answer is not. Strict var makes a skip loud; a host without `Engine.dll` (`RDEX_PE_CORPUS` unset) runs the two known packers only and says so.
- [ ] **Step 2: TLS callback and entry point under emulation (both specimens; clmods.dll has no TLS callback, so its run starts at the entry point — the test asserts that the TLS stage is *skipped by measurement*, `AddressOfCallBacks == 0`, not by assumption).** `execute_tls_callbacks` / `execute_entry_point` on a `PeProcess` (Mode32); the anti-debug surface answers what a clean process sees (each measured in the child: `IsDebuggerPresent` 0, `ProcessDebugPort` 0, `ProcessDebugFlags` 1, `ThreadHideFromDebugger` STATUS_SUCCESS, …), `TscPolicy` in the host's band, `on_cpuid` answering the host's own leaves (already the default). Acceptance (a): `run_to_oep` stops with `Oep { rva }` **equal to the host's** `EntryPoint`-derived OEP for the two known packers **and** for Engine.dll; the instruction count and the shim call log are printed. Every `EngineRefused` on the way is a finding: the instruction goes to remu64 with a differential case (wave rule), the shim gap to rdex — each its own commit, each named in the report with the RVA it stopped at.
- [ ] **Step 3: The unpacked image against the host's.** Acceptance (b): `compare_with_host_dump` — every page of `.ncg0` (and every page the run wrote) equal to the host dump's page at the same RVA, **except** pages the loader or the protector legitimately personalises (the IAT itself, a cookie, a per-process key — each differing page is *named* with its first differing byte, the test's allow-list is explicit and dated, and the count of allowed pages is a ceiling). Floor: `pages_equal` ≥ the measured number minus the allow-list.
- [ ] **Step 4: Imports.** Acceptance (c): `find_iat_candidates` + `rebuild_imports_from_memory` (Task 7) over the emulated image give the same `(slot, module, name|ordinal)` set as over the host dump, and `ImportDirectoryBuilder` produces a directory that `read_pe_imports` reads back; for Engine.dll's 13 780 exports, `GetProcAddress` in the child after initialisation == the RVA our unpacked export thunk resolves to (follow the junk-jump stub through the emulator for a sample of 256 exports, seed-chosen; floor named).
- [ ] **Step 5: Nets.** Rule 3 on the OEP rule (skip the "page was written" half → stops at the stub's first jump → red against the host), on the anti-debug answers (answer `IsDebuggerPresent` 1 → Engine.dll's run diverges — record *where*, that is the protector's tell, and pin it as PE2003), on the TSC band (answer 0 delta → red if the protector checks; say if it does not). `[unpack]` census: stages reached per specimen (`loaded / tls / entry / oep / image-equal / iat-equal`), a floor per known packer at `iat-equal`, and for Engine.dll and clmods.dll the floor is **whatever this task reaches on each**, written with the date and the stop reason (two rows, two reasons — one specimen's stop must never hide the other's progress) — an honest partial is a measurement, a silent one is not. `cargo mutants` on `unpack.rs` with the wave's floor.
- [ ] **Step 6: Docs, commit.** HANDOFF §1.3 `run_to_oep` with the three acceptances and the specimen's numbers; STATUS row; DOREALIZATSIYA journal; README strict var via the record. If Engine.dll does not reach `oep`, the report names the instruction/shim/exception it stopped at, the host's state at the same instruction count (the child can be single-stepped to the same count with `Wow64GetThreadContext` over a hardware breakpoint — a separate measurement, not this task's deliverable), and the next task is written from that.

**Out of scope (named):** running `DLL_PROCESS_ATTACH` of the *game's* own code past the OEP (UE2 `DllMain` touches the CRT and D3D — refused by name at the OEP); defeating a VM-based protector's virtualised handlers (if the stub turns out to be a VM, the OEP rule still holds — the VM's dispatcher is code the engine runs — but per-handler semantics are not lifted); anything that writes into `D:\GitHub\Rust_Projects\VectRE`.

---

### Task 11: The symbol map without a PDB — function extents and names assembled from the image itself, with the PDB as the *measure* rather than the source

**Why this task exists.** The owner's workload, stated 2026-09-21: *"PDB is
plainly absent in 90% of cases — I will be analysing samples, or release
builds, or dumps."* Everything this wave built is evidence about functions that
needs no PDB, and nothing assembles it. `PeSymbolizer` seeds point symbols from
the export and import tables and takes function *extents* only from a PDB
(`symbolizer.rs`'s own doc says so), so on the files the owner actually opens it
answers `name: None` with a module and an offset for nearly every address. The
crate holds the answer and does not publish it — the same shape as Task 9's
Step 4b, one order of magnitude larger.

**What the image already tells us, with no PDB** (all of it read by this wave or
the last):

| evidence | what it gives | reader |
|---|---|---|
| `.pdata` / exception directory | **extents** — `Begin`..`End` per function, and chained fragments joined to their primary | `pe_exception::read_pe_exception_directory`, `chain_parent` (wave 5 task 7) |
| Guard CF function table | a **start** per indirect-call target — the compiler's own list of address-taken functions | `pe_seeds` (task 2) |
| SafeSEH table | starts, and the only such list on **x86**, where there is no `.pdata` | `pe_seeds::EntryKind::SeHandler` |
| scope tables, `FuncInfo` funclets | starts for filters, `__finally`, `catch` | tasks 2 and 3 |
| TLS callbacks, entry point | starts, named | task 2, task 9 step 4b |
| exports | starts **with names** | `pe_exports` |
| import thunks | one-instruction stubs named by the import they jump to | task 7 |
| RTTI vtable slots | starts, and a *class* for each: `Class::vftable[n]` is a name a reader can act on | task 6 |
| jump tables | starts of the blocks a switch reaches, inside a known function | task 6b |

**Files:**
- Create: `rdex/src/function_map.rs` — `FunctionMap::of(&PeImage, &RecoveredTypes, &Diagnostics) -> FunctionMap`, holding `Function { start: u32, extent: Option<Range<u32>>, name: Name, source: NameSource, evidence: Vec<Evidence> }`; `Name` is `Exported(String) | HeaderDerived(&'static str) | VtableSlot { class: String, slot: u16 } | ImportThunk(ImportName) | Synthetic` (the last rendering as `sub_<rva>` — IDA's spelling, so a consumer comparing listings sees the same word); `NameSource` says which table the name came from, never blank. `lookup(rva) -> Option<&Function>` answers for any address **inside** an extent, which is what a PDB-less symbolizer could not do before.
- Create: `rdex/tests/function_map_test.rs` (fixtures), `rdex/tests/function_map_host_oracle.rs` (**the measure**, below).
- Modify: `rdex/src/pe_symbolizer.rs` (the map becomes a symbol source *under* the PDB: a PDB name always wins, a map name fills the silence, and `SymbolInfo` says which — a consumer must never mistake an assembled name for a recorded one), `rdex/src/symbolizer.rs` (`SymbolInfo` gains the source; its doc's "function extents come only from a PDB" sentence is now false and is rewritten), `rdex/tests/structure_census.rs`, `rdex/tests/api_census.rs`, `xtask/src/main.rs` (`RDEX_REQUIRE_FUNCTION_MAP_ORACLE`), both VECTRE docs.

**The oracle, and it is the point of the task.** On every sample DLL for which
this host *does* have a PDB, build the map **with the PDB withheld**, then load
the PDB and compare, printing and ratcheting:
- **coverage**: what fraction of the PDB's functions the map found at all, and what fraction it found at the right start;
- **extents**: of the functions both know, how many agree on `Begin` and `End` exactly, and the histogram of disagreements (a chained fragment counted as its own function is the expected class);
- **names**: how many the map names non-synthetically, and every disagreement with the PDB's name by name;
- **false starts**: addresses the map calls a function and the PDB does not — each one classified (a jump-table block, a funclet, an alignment pad) or reported as unexplained, with a **cap of zero unexplained**.
The PDB is the reference exactly the way the host loader is the reference
elsewhere: it is not shipped with the answer, it measures the answer. Floors on
coverage and on exact-extent agreement are the ratchets, each with its
`measured:` line per Task 9's ratchet contract.

- [ ] **Step 1: `FunctionMap` from `.pdata` + seeds alone** (no RTTI, no jump tables): starts, extents, chained fragments joined. Rule 3: join a fragment to the wrong primary → red on the extent histogram.
- [ ] **Step 2: names** — exports, entry point, import thunks, RTTI vtable slots; `sub_<rva>` for the rest; the source recorded on every one. Rule 3: let a synthetic name outrank an exported one → red.
- [ ] **Step 3: the x86 path** — no `.pdata`, so starts come from SafeSEH, the Guard tables, exports and RTTI, and extents are *absent* rather than guessed. An extent this crate did not measure is `None`, never an estimate: say so in the doc and pin it with a test on a 32-bit sample.
- [ ] **Step 4: the host oracle** above, with its four floors and its zero cap on unexplained starts.
- [ ] **Step 5: the symbolizer seam** — PDB wins, map fills, source always said; `clmods.dll` (no exports, no PDB) resolves its entry point and every `.pdata` function to a named-or-synthetic answer with an extent, which is the owner's case in one line of evidence.
- [ ] **Step 5b: what `.pdata` does not have, said rather than guessed.** A leaf
  function — no prologue, no stack frame, no exception handling — may legitimately
  carry **no** `.pdata` entry on x64; hand-written assembly routinely carries none.
  So the coverage floor is a floor on *what the tables know*, not a defect when it
  is below 100 %, and the oracle must separate the two: a PDB function the map
  missed **because no table names it** is counted apart from one it missed through
  a reader bug, and only the second class has a cap of zero. Measure the split on
  the sample DLLs and record both numbers with their `measured:` lines.
- [ ] **Step 5c: data symbols, not only functions.** An analyst reading a listing
  wants the vtable and the type descriptor named where they sit, not just the
  functions. Task 6 already computes `??_7Class@@6B@`-shaped names for every
  vtable it recovers and holds them to `UnDecorateSymbolName`; publish them as
  **data** symbols at their addresses — vtables, RTTI type descriptors, the Guard
  tables, the IAT, the TLS directory and callback array, the export directory —
  each with the same `NameSource` discipline as a function. `lookup` answers for
  data as well as code, and says which it is. Rule 3: name a vtable at the COL's
  address instead of the first slot's → red against the RTTI test's own numbers.

- [ ] **Step 6: census rows, docs, commit** `rdex: the symbol map without a PDB — function extents from .pdata and starts from the image's own tables, measured against the PDBs it does not need`.

**Deliberately not in this task**: disassembly-driven function discovery (a
recursive-descent sweep from the known starts). It would raise coverage on
x86 where `.pdata` does not exist, it needs the decoder the engine already has,
and it is a task of its own with its own oracle — named here so the next wave
does not rediscover the idea, and so this task's coverage floor is read as
"from tables alone", not as a ceiling on what is possible.

---

### Task 12: Managed images — the .NET metadata tables read, so a sample that is IL is not a blank page

**Why.** `pe_clr` (task 4) reads the CLR header and stops at the metadata root:
a managed image answers "this is .NET, IL-only, runtime 2.5, metadata at this
RVA" and nothing more. For the owner's workload — samples above all — a large
share of what arrives is managed, and for those the native machinery of tasks 3,
6, 6b and 11 has nothing to work on: there are no native functions, no `.pdata`,
no vtables, one native stub at the entry point. The names are all in the
metadata, and they are *complete* names — better than anything a native
heuristic recovers, because the compiler wrote them down.

**Files:**
- Create: `rdex/src/clr_metadata.rs` — the `BSJB` root, its streams (`#~`/`#-`, `#Strings`, `#US`, `#GUID`, `#Blob`), the table row-count vector and the row readers this task needs: `Module`, `TypeRef`, `TypeDef`, `Field`, `MethodDef` (name, RVA, flags, signature blob), `Param`, `MemberRef`, `CustomAttribute`, `Assembly`, `AssemblyRef`, `NestedClass`; coded-index decoding by the tag widths the row counts imply (the part that is easy to get subtly wrong, and the part the fixture pins). `ManagedImage { types: Vec<ManagedType { namespace, name, methods: Vec<ManagedMethod { name, rva, flags }> }>, assembly_refs, entry_point: Token }`, every refusal a named `ClrMetadataError` variant, every count under a `MAX_CLR_*` ceiling in the registry.
- Create: `rdex/tests/clr_fixture/mod.rs` — builds a C# assembly **at test time** the way `cxx_fixture` builds C++ (`dotnet` and `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe` are both on this host, verified 2026-09-21; each is a named skip when absent, loud under the strict variable): a source with known namespaces, nested types, generics, an explicit interface implementation, a `static void Main`, and a `[DllImport]` P/Invoke, so the fixture's own source is the first reference.
- Create: `rdex/tests/clr_metadata_test.rs`, `rdex/tests/clr_metadata_host_oracle.rs`.
- Modify: `rdex/src/pe_clr.rs` (`ClrHeader::metadata` gains the reader that follows it), `rdex/src/function_map.rs` (task 11: a managed image's "functions" are its `MethodDef` rows — RVA where the row has one, name always; the map says the image is managed instead of pretending it found native code), `rdex/tests/structure_census.rs` (row 14 `COM_DESCRIPTOR` gains its second reader), `api_census.rs`, `xtask/src/main.rs` (`RDEX_REQUIRE_CLR_ORACLE`), both VECTRE docs.

**The oracle — two independent references, as everywhere else here.**
1. **The source we wrote**: every namespace, type and method name in the fixture's `.cs` appears in rdex's `ManagedImage`, with nesting and arity, and nothing else does.
2. **The host's own reader**: a tiny helper run through `dotnet` reflects the same assembly with `System.Reflection.Metadata` and prints its type and method list; rdex's list must equal it, token for token. On the shipped managed images this host has (`mscorlib.dll` and the `Microsoft.NET` framework assemblies), the same comparison runs at scale — thousands of rows — and any disagreement is named.
Rule 3: decode a coded index at the wrong tag width (the classic: 2-byte vs 4-byte heap offsets chosen by the `HeapSizes` bits) → red on the first fixture that crosses the 64 K string-heap boundary, which the fixture deliberately does by generating filler types.

- [ ] **Step 1: the root and the streams**, with refusals; fixture only.
- [ ] **Step 2: the table vector and coded indexes**, both heap-size shapes pinned by a fixture that crosses the boundary.
- [ ] **Step 3: the rows this task names**, held to the fixture's own source.
- [ ] **Step 4: the host reader comparison**, fixture then shipped assemblies, with its floors.
- [ ] **Step 5: the function map's managed branch** and the census rows.
- [ ] **Step 6: docs and commit** `rdex: managed images — the .NET metadata tables read, held to the source they were compiled from and to the host's own reflection`.

**Deliberately not here**: IL decoding, generic instantiation, `#US` string
recovery beyond what a method name needs, and anything that would make this a
decompiler. The task's claim is names and shapes, not semantics.

---

## Dispatch order

Task 0 first, alone (dependencies, the limits registry, the fixture builder, the api gate step — everything else builds on it). Task 1 next, alone (the refusal shape). Then wave A (parallel, disjoint files): Task 2 (seeds), Task 4 (provenance), Task 5 (anomalies/strings) — and, at the same time, Task 6's design critique and blind fixtures (review protocol seats 1–2) so they are ready when Task 6 starts. Wave B (parallel): Task 3 (C++ EH — needs Task 2's `HandlerKind`), Task 6 (type recovery I), Task 7 (imports/apiset). Wave C: Task 6b (type recovery II — consumes `TypeInfo`), Task 8 (dumps — needs Task 7's apiset for module names in `call_stack`). Then Task 11 (the symbol map without a PDB) with Task 12 (managed images) beside it — Task 11 consumes tasks 2, 3, 6, 6b and 7, and it is the task that makes the wave's readers usable on the files the owner actually opens (samples, release builds, dumps, where there is no PDB); added 2026-09-21 on the owner's statement of that workload. Task 12 runs beside it because the files are disjoint and a managed image is the case Task 11 cannot answer. Then Task 10 (unpack by emulation), alone — it consumes Task 7's import recovery and Task 8's dumps and is the wave's acceptance test of the whole stack on the consumer's real file; added 2026-09-19 with the owner's backing after wave 5 Task 8 measured Engine.dll on the host. **Reordered 2026-09-21** (Task 11 was after Task 10): neither task consumes the other — Task 11 reads the image's tables and executes nothing, Task 10's inputs are Tasks 7 and 8 — so the only reason for the old order was sequence, and it put the owner's 90% workload behind the wave's riskiest task (foreign protectors, a possible VM stub), where a stall in Task 10 would have held Tasks 11 and 12 for nothing. Task 9 last, alone: it audits everything the wave added (Tasks 10 and 11 included), and its first fuzz night runs while Task 10 is being reviewed. Then: docs (`VECTRE-REQUESTS-STATUS.md` complete, HANDOFF, DOREALIZATSIYA journal entry, README rows via the record, the Ghidra listing diff as the acceptance evidence), final whole-branch review on the most capable model, one fix wave, push. No `remu64/src` change is expected; if one happens, bench + digest.

## Out of scope, and why

- Editing VectRE — the consumer's agent adopts each reader on its side; `VECTRE-REQUESTS-STATUS.md` is the handshake.
- Full MSVC/Itanium *function-symbol* demangling: Task 6's demanglers cover type names and the RTTI/vftable symbol shapes (what type recovery names), held to `UnDecorateSymbolName`; arbitrary function symbols are refused by name and the raw name is always returned beside the demangled one. Delphi VMTs, Go itabs and Objective-C class lists are recognised by nobody here yet — a later wave, if the consumer meets such a binary.
- Symbol-store downloads (item 19's "symbol store"): only a local store path is searched; nothing is fetched.
- **Library-signature matching (FLIRT-shaped) — named, not done, and the largest
  remaining PDB-free gap.** A release build linked `/MT` carries thousands of CRT,
  STL and MFC functions that are known code with no name in the image; Task 11
  will give each of them an extent and call it `sub_<rva>`. IDA answers this with
  a signature database, and task 3 already proved the technique in miniature on
  this codebase by identifying `__C_specific_handler` and `__GSHandlerCheck*` **by
  the measured shape of their code** when nothing names them. Doing it properly
  needs a signature corpus built from the host's own import libraries
  (`libcmt.lib`, `libcpmt.lib`, `nafxcw.lib` — all present beside `cl.exe`), a
  matcher that is robust to relocations and to inlining, and its own oracle: build
  a `/MT` fixture, withhold its PDB, match, and let the PDB score it. That is a
  task of its own and it is wave 7's first candidate; naming it here keeps Task
  11's *named*-function floor from being read as the best this crate can do.
- Executing TLS callbacks or CFG checks — readers only; the environment's dispatcher (wave 5) is where execution lives.
- TUI, JIT, other ISAs.

## Addendum 2026-09-22 — what the wave added after this plan was written

The working ledger is `.superpowers/sdd/2026-09-18-vectre-requests-wave-6/progress.md`, which is **gitignored**: it holds every measurement, ruling and brief, but it is not history. This section is the part that must survive in the repository.

### Tasks added after the original dispatch order

- **Task H1 (merged `365fc1f`)** — the host process does not die on hostile input. It vendored `msvc-demangler` 0.11.0 as `vendor/msvc-demangler` (package `rdex-msvc-demangler`, the workspace's 7th member) with a recursion-depth counter.
- **Task H1b / H1c (branch `w6h1b`, ready to merge)** — the vendored demangler's *work* is bounded, not merely its depth:
  - the serializer stops at the output cap inside the crate (`demangle_with_output_limit`, `Error::is_output_exceeded`), so no rendering past the cap is ever allocated;
  - every back-reference replay is constant work. The parse used to be quadratic: a class scope replayed k times cost n×k nodes (measured: 4,006,005 nodes for a 4,013-byte name). `NameSequence` and `Params` are now shared, and a `nodes <= 20 x input length` bound is pinned per replay kind (measured after: 6,005 nodes for the same name).
  - **Nobody else proves linear work here** — LLVM, binutils and the other demanglers cap depth and output instead. Sentry vendored the same crate and added a depth counter on 2026-07-01, independently of us.
- **Task FAR (merged `5b26101`)** — a far transfer that would change the code width is refused by name instead of running on in the old mode; the RPL follows the SDM; rdex's 32-bit guest starts on the WOW64 selector `0x23`. Step 2 (executing the width switch, with a host oracle) is queued with H2.
- **Task T11b (branch `w6t11b`, in its first fix round)** — function discovery II: direct calls inside `.pdata` extents, delay-load stubs found from their code, relocated pointers, an x86 candidate tier, `EntryKind::ExceptionHandler` and `SehTargets::scopes()`.
- **Task T12 fix rounds (branch `w6t12`, in re-review)** — a coded index above 24 bits is refused rather than masked; one unreadable IL body no longer costs the image every name; three behaviours aligned with System.Reflection.Metadata **by measuring it**, after a first round had mis-read its source.
- **Task H2 (design in the ledger, `task-h2-design.md`)** — the guest cannot exhaust the host: a shared execution budget with a typed stop reason, bounded guest-controlled resources, and the REP work below. Subtasks H2-0, H2-R, H2-A, H2-C, H2-D, H2-B, H2-E, H2-F. **H2-R** (running) makes `MOVS`/`STOS`/`LODS` keep architectural per-iteration state, which a fault mid-`REP` needs and which only Bochs and QEMU get right.

### Adopted 2026-09-22 from a state-of-the-art search (owner approved)

The search is written up in the ledger as `state-of-the-art.md` (links, years, claimed vs. evaluated numbers). Three items enter this wave's queue:

1. **Task T11c — measure function discovery on FuncPEval** (CODASPY 2025: Chromium x86+x64 and Conti, 1,092,820 function starts, ground truth from PDB via the DIA API). It starts **after T11b's fix round merges**, because the rules are being rewritten now. It is an off-line measurement like `cargo xtask coverage`, recorded with its date, **not** a gate step. Precision and recall are reported separately, per evidence kind, with coverage kept distinct from precision, plus the paper's padding-randomisation negative control. The yardstick is public: `.pdata` alone covers 86.6% of that corpus's Chromium x64 functions, so recall says exactly what the other evidence kinds are worth. The corpus's malware half is parsed, never executed.
2. **Task T9-M — mutation-test the oracles themselves** and publish injected-bug recall per oracle: the function-map oracle first (its "0 false starts" was fitted), then CLR, demangle and unwind. It joins Task 9 and runs beside Task 10.
3. **H2-E requirements** — the instruction counter lives inside instruction semantics rather than in a hook, so "exactly N" is reachable (Unicorn's `count` has carried an off-by-one for eight years because its API shipped with it); a **distinct typed stop reason per limit**; and determinism pinned as a property (same program, same fuel, same stop location). For any fast-pathed REP, Bochs's three rules apply — clamp to the page boundary, bail to the slow path on any translation failure, leave the last iteration to the ordinary path — **without** Bochs's tradeoff of silencing instrumentation: memory hooks keep firing.

### Method rules this wave established (they outlive it)

- **A "0 false positives" claim is a hypothesis until it runs on images the rule was not fitted to.** T11b reported 0 false starts on the eight DLLs it was built against; held-out Microsoft images gave 3,300. The field has the same disease, quantified: Nucleus §6 re-measures ByteWeight's shipped model at F 0.65 against a published 0.97.
- **A reference implementation is measured by running it, not by reading its source.** A T12 round got SRM's fat-header rule backwards from its code; running SRM and the .NET runtime reversed the answer.
- **One recipe is not a class.** A demangler fix proved on one back-reference shape left a second shape quadratic.
- **Floors and ceilings come from the merged gate's printout, never by addition.** `HAND_WRITTEN_ROW_FLOOR` sat at 1,132 against 1,140 measured until the FAR merge printed it.
- **Commit first, then gate**, so the gate judges the tree that will be merged.
- **Nothing is accepted on an implementer's word:** the controller re-runs the gate on the merged tree and lands its own injection before any merge.

### Instrument defects found, queued for Task 9

- `tree_digest` (`xtask/src/main.rs:2659`, roots at `DIGESTED_ROOTS`, `:2481`) does not walk `vendor/`, so the vendored crate can change mid-run and the digest still says "unchanged".
- `minidump_host_oracle` deadlocked once inside the gate: `LoadLibraryExW` waiting in `LdrpDrainWorkQueue` while `MiniDumpWriteDump` held the same process's threads suspended. A gate that can hang is an instrument defect.
- `remu64::EmulatorError` is not `#[non_exhaustive]`, so every new variant is a declared break. Decide it once, before H2 adds budget variants.

### Queue as of 2026-09-22

merge H1 → merge T12 (after re-review) → merge T11b (after its fix round and re-review) → **T11c (FuncPEval)** beside H2-0 → H2-A/C/D (+ the always-full bloom filter after H2-A) → H2-B/E → H2-F → Task 10 beside Task 9 (including **T9-M**) → the idle-host `cargo xtask bench` re-take that FAR, T6b and H2 all owe, with the new `mem_cow`, `mode_switch` and REP workloads.

## Stop point 2026-09-23 — where the wave stands, and what resumes first

`main` is at **`4b5dbe8`**. The wave-6 chain, in the order it landed: T8, T6b,
H1 (+H1b, H1c), T11, FAR, T12, T11b, HYG, H2-R, ERRSIZE, CRT, T11c, H2R2,
T11d, H2-0 — **fifteen tasks**, each with a green `cargo xtask gate` on the
merged tree and a controller injection before the fast-forward. The last gate
read `all 6 steps passed in 1809.8s`, 225 binaries, 3,814 tests.

### What the wave can now say, and what it cannot

- **Function starts without a PDB, measured on somebody else's corpus.** On
  FuncPEval (CODASPY 2025) the x64 map is **precision 0.97024 / recall
  0.99348** under the corpus's own definition of a function, and **0.99749**
  under a definition that also counts an address the image's own tables make
  the first byte of a separately entered code unit. Both are published, each
  with its definition, because the ground truth is not a partition of the
  code: 16,105 of the 16,546 disputed addresses lie in the ~6.9 MB it claims
  nothing for. On the malware half: precision 1.00000, zero false starts.
  The padding-randomisation control moves nothing.
- **A claim only counts on images the rule was not fitted to.** T11b's rules
  were re-measured on ten held-out Microsoft binaries, including a Rust/LLVM
  kernel driver, and stay at zero false starts per source.
- **Hostile input cannot exhaust the host process**, and the demangler's work
  is now *linear* in the input rather than merely capped — which nobody else
  in the field proves.
- **The .NET metadata reader agrees with Microsoft's own reference** on 481
  shipped assemblies and 641,947 method bodies, and every place it used to be
  stricter was measured against that reference and aligned.
- **The engine tells the truth about a fault inside a REP**: the count, the
  pointers, RIP and the flags are what the silicon leaves, and a store that
  straddles the fault boundary commits neither half.
- **What it cannot say yet:** nothing enforces a budget (H2-0 added only the
  vocabulary, and a test proves nothing constructs the refusal), the
  absolute performance numbers are owed an idle-host re-take, and unpacking
  by emulation is not started.

### What resumes first

1. **Task PAD**, committed at `9b69eb1` on branch `wpad` — D1 (a `.pdata`
   begin inside `int3` filler) is done and argued, D2 (the SEH oracle's
   fitted `/GS` assumption and its cap of 33) is not started. The report's
   "State at the stop" section names the next three steps.
2. Then H2-A / H2-C / H2-D, H2-B / H2-E, H2-F; T10 beside T9; and the
   idle-host bench that five merged tasks now owe.

### Two instrument defects to fix before trusting the numbers they touch

- **A leg's inputs must not live in a task's scratch.** T11b's held-out
  symbol store sat in `D:\w6t11btmp\sym` and was deleted with that task's
  temp; the held-out x86 class now measures zero because there is nothing to
  measure, not because the code improved. Move the store somewhere stable,
  record the path in the test, and make the leg say "skipped for want of
  symbols" loudly rather than passing at zero.
- **The gate can still hang.** `api_census` re-runs the dump oracles as
  separate processes and nothing serialises them against other lanes; it cost
  one merge gate an hour. Serialise every minidump writer with a machine-wide
  named mutex that fails by name on timeout, and give the re-run a per-child
  timeout.

## Addendum 2026-09-28 — the queue after task FUZZ (owner-approved 2026-09-27/28)

The SDD ledger holds every ruling; this is the order it resolved to, so that `origin` carries it too.

1. **XTASK-SPLIT** — `xtask/src/main.rs` (13,097 lines after task FUZZ) split into modules with no behaviour change: the same `cargo test -p xtask -- --list`, the same gate output, every guard re-anchored to `xtask/src/` and shown red once. Runs in parallel with 2.
2. **FUZZ-F1** — the three buffers still sized by `SizeOfImage` rather than by bytes present (`PeImage::load`, `from_pages`, the RTTI scan's module view). Commit charge and working set are measured first; the preferred design is sparse image storage (the section bytes present, zeros elsewhere), which is also the foundation of R3.
3. **FUZZ-F2** — each public `JumpSite` carries its function's whole range list (S×R ranges per function, no cap): shared ranges (a declared change) or an image-wide cap with a named diagnostic.
4. **DEMANGLE-UNDNAME** — rdex's MSVC demangler becomes `rdex-undname`, a hard fork of `undname` 2.1.2 (LLVM's `MicrosoftDemangle` ported to Rust). The measurement behind it: over 1,221,711 names against dbghelp, `undname` agrees in meaning on 99.92% (750 wrong, 180 refused) and `msvc-demangler` on 79.96% (121,382 wrong, 122,364 refused). Upstream is dormant, so the fork is rdex's: every dependency at its latest stable release, bounded depth, output, arena and work, the evaluation's two correctness fixes, LLVM's changes since the port's base commit, `unsafe` replaced or argued. `vendor/msvc-demangler` is then removed, and the rendering change (about 70% of names change spelling) is declared to VectRE. Runs in parallel with R9-T3a (disjoint files).
5. **UPSTREAM** — the `cpp_demangle` step and visit budget offered upstream as an opt-in `ParseOptions` limit (a pull request from the owner's account); no `msvc-demangler` request, since that crate leaves rdex in 4.
6. **R9 T3a → T3c → T4 → T5a/T5b**, pushed as one group (VectRE's stage CS consumes these first).
7. **FACADE4** — R19′ (`frame_facts`, chains folded), R20, R24, and the R8-repeat cancellable doors (rows 54, 55, 59 and 60 of `docs/VECTRE-REQUESTS-STATUS.md`).
8. **R22** (CRT helpers by code shape), then **R21** (`probe_function` behind `oracle`), then **R9 T6–T8**, then **R23**; then the queue as the stop point above left it (R6/T9, R10's remainder, PDB2, H2-A/B/E/F, R3, T9-M ∥ T10, sigdb, symbols ∥ .NET, R16, TUI).

Method changes adopted with this queue: `main` is pushed after each closed batch with a green gate (owner, 2026-09-27); tasks with disjoint files run in parallel worktrees, and a batch of them gets one merge gate; a measurement-only task runs outside the workspace so it can start at once.
