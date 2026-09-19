# VectRE's requests — status ledger

The 29 items of `D:\GitHub\Rust_Projects\VectRE\docs\rdex-requests-2026-09-18.md`
(VectRE's list of what it needs from rdex, written after it replaced its own
parsers with rdex's), each with the rdex function that answers it, the commit
that landed it, and where it stands. **This file is what the consumer's agent
reads**; every task that closes an item updates its row in the same commit.
Block A (items 1, 2, 5, 6, 11) is hardening wave 5 task 7; the rest is
`docs/superpowers/plans/2026-09-18-vectre-requests-wave-6.md`, and the task
numbers below are that plan's.

Status vocabulary: `done (<wave> task <n>)` — landed, with a host oracle behind
it, the commit named; `planned: wave 6 task N` — in the plan, not in the tree.
Nothing here is a claim about a number; the census printouts are
(`RDEX_REQUIRE_STRUCTURE_CENSUS=1 cargo test -p rdex --test structure_census -- --nocapture`).

| item | what | rdex function(s) | commit | status |
|---|---|---|---|---|
| 1 | exports of a module mapped in guest memory | `pe_exports::read_pe_exports_from_memory(&dyn MemoryTrait, base) -> Result<Vec<PeExport>>` (`MAX_EXPORT_ENTRIES`, `MAX_EXPORT_NAME_LENGTH`) | wave 5 task 7 (c33e234) | done (wave 5 task 7) |
| 2 | mapped headers and data-directory slots | `pe_image::mapped_headers(memory, base) -> Result<MappedHeaders>`, `pe_image::mapped_data_directory(memory, base, index) -> Result<Option<(u32, u32)>>` | wave 5 task 7 (c33e234) | done (wave 5 task 7) |
| 3 | lenient loading for analysis (`load_lenient` / `LoadOptions`) | `PeImage::load_lenient(file) -> Result<(PeImage, Diagnostics), PeLoadError>`, `PeImage::load_with(file, LoadOptions)`, `LoadOptions::{strict, lenient}` + builders `.base(u64)`, `.relocate(bool)`, `.directories(DirectoryPolicy)`, `.truncated_file(TruncatedFilePolicy)`, `.dynamic_relocs(DynamicRelocsPolicy)` (`#[non_exhaustive]`, `Default == strict()`); `PeImage::diagnostics()`. At the preferred base the relocation table is not read (`PE1003`) so a dump-saved-as-PE with a broken chain loads under `load` and `load_lenient` alike — retire `vect-image/src/relocs.rs`; a directory past `SizeOfImage` is dropped whole (`PE0002`, `Degraded`, `data_directory(i) == None`), except the import / delay-import slots, which Windows walks by RVA alone — kept, the size a `Note` (`PE0017`); **measured at both widths**: the memory manager maps such a file (`pe_image_host_oracle.rs`) and `ntdll` loads it with `DONT_RESOLVE_DLL_REFERENCES` (`loader_parity_oracle.rs` leg 4) — the loader maps it, strict `load` is stricter by choice, and Task 9 owns the per-directory flip; a file that ends inside a section's raw range is mapped as far as it goes (`PE0008`, `Degraded`, `truncated_ranges()`) — **not** the loader's rule: three cuts (mid-sector, sector boundary, last sector) are refused as an image by the memory manager and with `ERROR_BAD_EXE_FORMAT` by `ntdll`. Never lenient: a section past the image, overlapping sections, .NET, `SizeOfImage` above the cap, `SectionAlignment` below a page (`PE0015`, a limitation, not corruption). 799 corpus files load identically under both (bytes and diagnostics). | wave 6 task 1 (+ fix round 1) | done (wave 6 task 1) |
| 4 | typed refusals (`PeLoadError`, reader error enums) | `pe_image::PeLoadError` (14 variants — `HeaderGeometry { reason }` for the header-corruption class, `SectionAlignmentBelowPage { alignment }` for the one loader limitation; `code()`, `subject()`), `pe_exports::PeExportsError` (16 variants — one per refusal `walk_exports` makes), `pe_exception::PeExceptionError` (8 variants, the two `.pdata` table readers; `read_unwind_info` / `chain_parent` stay `anyhow`); all `#[non_exhaustive]`, `std::error::Error`, `Display` = the old sentence substring for substring. Typed doors: `read_pe_exports_typed`, `read_pe_exports_with_notes_typed`, `read_pe_exports_from_memory_typed`, `read_pe_exports_from_memory_with_notes_typed`, `read_pe_exception_directory_typed`, `read_pe_exception_directory_from_memory_typed`, `mapped_exception_directory_typed`. The `anyhow` doors you call today are unchanged and are `typed(..).map_err(anyhow::Error::from)`: `error.downcast_ref::<PeExportsError>()` recovers the type, and `base relocation table is malformed` (which `vect-image/src/pe.rs` matches) is kept. The route every later reader follows is written in `rdex/src/diagnostics.rs`. | wave 6 task 1 (+ fix round 1) | done (wave 6 task 1) |
| 5 | `find_module_for_address`'s third element named | `process_trait::ModuleHit { name, base, offset }`; `ProcessTrait::find_module_for_address -> Option<ModuleHit>` (breaking: the `(name, base, offset)` tuple is gone) | wave 5 task 7 (c33e234) | done (wave 5 task 7) |
| 6 | debug directory public (RSDS, POGO, REPRO, VC_FEATURE, EX_DLLCHARACTERISTICS) | `pe_debug::read_pe_debug_directory(&PeImage)`, `pe_debug::read_pe_debug_directory_from_memory(memory, base) -> Result<Vec<DebugEntry>>`, `DebugPayload`, `PdbInfo` (`MAX_DEBUG_ENTRIES`, `MAX_DEBUG_PAYLOAD_SIZE`) | wave 5 task 7 (c33e234) | done (wave 5 task 7) |
| 7 | Rich header | — | — | planned: wave 6 task 4 |
| 8 | CLR header / `is_dotnet()` | — | — | planned: wave 6 task 4 |
| 9 | entry points as a seed list (entry, TLS callbacks, CFG tables, SEH table, exports) | — | — | planned: wave 6 task 2 |
| 10 | exception-handler data: (a) `__C_specific_handler` scope tables, (b) `__CxxFrameHandler3/4` FuncInfo | — | — | planned: wave 6 task 2 (10a, scope tables) and task 3 (10b, C++ EH) |
| 11 | `.pdata` chains: the primary a fragment belongs to | `pe_exception::chain_parent(&table, memory, base, index) -> Result<Option<usize>>` | wave 5 task 7 (c33e234) | done (wave 5 task 7) |
| 12 | MSVC RTTI (`read_rtti`, vtables with class names) | — | — | planned: wave 6 task 6 |
| 13 | pointer tables as an object (Rust/MSVC vtables, `&[fn]` slices) | — | — | planned: wave 6 task 6b |
| 14 | `IMAGE_DIRECTORY_ENTRY_IAT` bounds and import reconstruction from a dump | — | — | planned: wave 6 task 7 |
| 15 | forwarders resolved to the end through the API-set schema | — | — | planned: wave 6 task 7 |
| 16 | resources: `RT_STRING`, `RT_RCDATA`/`RT_BITMAP` enumeration, nested PE detection | — | — | planned: wave 6 task 5 |
| 17 | overlay and `checksum_ok()` | — | — | planned: wave 6 task 4 |
| 18 | section anomalies in one call (`PeInspect::anomalies()`) | — | — | planned: wave 6 task 5 |
| 19 | modules without header pages: `module_image_from_disk` | — | — | planned: wave 6 task 8 |
| 20 | hidden modules (ModuleList vs PEB `Ldr` vs `MZ` scan) | — | — | planned: wave 6 task 8 |
| 21 | thread call stacks (`call_stack(thread)`) | — | — | planned: wave 6 task 8 |
| 22 | API-set from a dump; `Memory64List` without a copy | — | — | planned: wave 6 task 7 |
| 23 | comment streams and `MiscInfo` in the header | — | — | planned: wave 6 task 8 |
| 24 | no "read what is there": full result or a named refusal, every reader | — | — | planned: wave 6 task 9 |
| 25 | ceilings on every declared count | — | — | planned: wave 6 task 9 (the block-A readers name theirs already: `MAX_EXPORT_ENTRIES`, `MAX_EXPORT_NAME_LENGTH`, `MAX_DEBUG_ENTRIES`, `MAX_DEBUG_PAYLOAD_SIZE`, `MAX_IMAGE_SIZE` through `mapped_headers`) |
| 26 | checked address arithmetic everywhere; never-panic proptest on every public entry | — | — | planned: wave 6 task 9 |
| 27 | a host oracle on every directory (imports, load config, resources, TLS, debug) | debug: `tests/pe_symbolizer_host_oracle.rs::the_debug_directory_equals_the_hosts_entry_for_entry_and_its_codeview_is_the_symbolizers` (`ImageDirectoryEntryToDataEx`, `SymGetModuleInfoW64`) — wave 5 task 7 | wave 5 task 7 (c33e234), rest wave 6 | planned: wave 6 task 9 (debug directory done, wave 5 task 7) |
| 28 | one refusal model (`Diagnostics` / `Refusal` with levels) | `rdex::diagnostics::{Diagnostics, Refusal, Severity}` (re-exported at the root): `Severity::{Refused, Degraded, Note}`, `Refusal { code: &'static str, severity, subject, message }` with `Display` `PE0002: …`, `Diagnostics { entries }` with `refused()`, `degraded()`, `notes()`, `by_code(code)`, `worst()`, `Display` one line per entry severity first. `Refusal` is `#[non_exhaustive]` — build it with `Refusal::new(severity, subject, message, code)`. Readers grow the same shape: `read_pe_exports_with_diagnostics(&image) -> (Vec<PeExport>, Diagnostics)` folds the reader's notes and, over a `MapWhatIsThere` image, a `Degraded` `PE0016` per table or string read from a zeroed tail. **Three code ranges, never renumbered**: `PE0001`..`PE0017` (this task's refusals/degradations/notes, `diagnostics::REGISTRY`), `PE1001`..`PE1013` (wave 5's `LoadNote` leniencies, folded as `Note`s with their codes unchanged; `LoadNote` and `PeImage::load_notes()` stay), `PE2xxx` reserved for task 10. `serde` feature derives on all three. | wave 6 task 1 (+ fix round 1) | done (wave 6 task 1) |
| 29 | large images loaded lazily | — | — | planned: wave 6 task 9 |
| 30 | exports outside the directory / unaligned relocation blocks — `Engine.dll` (found 2026-09-18: `LoadLibraryExW` loads it, `GetProcAddress` answers 13,780/13,780, rdex refused it twice) | `PeImage::load` / `load_at` by the loader's relocation rule (`pe_relocations.rs`), `read_pe_exports` / `read_pe_exports_from_memory` by the loader's export rule, `PeImage::load_notes()`, `read_pe_exports_with_notes`, `read_pe_exports_from_memory_with_notes`, `LoadNote` (`PE1001`..`PE1013`), `RDEX_PE_CORPUS` for the oracle | wave 5 task 8 | done (wave 5 task 8) |

## Foundations (wave 6 task 0, 2026-09-19)

Not items on the list; what every later item builds on, and what the consumer
can already use:

- `rdex::demangle::{msvc, itanium, rust, any}` and `DemangleError` — the three
  canonical crates (`msvc-demangler` 0.11.0, `cpp_demangle` 0.5.1,
  `rustc-demangle` 0.1.28) behind one door, held to the host by
  `rdex/tests/demangle_host_oracle.rs` (`RDEX_REQUIRE_DEMANGLE_ORACLE`).
- `rdex::limits` — every `MAX_*` ceiling in one registry with its reason and
  the reader that enforces it (19 constants; the old paths still resolve).
- `rdex/tests/cxx_fixture/` — C/C++ sources compiled at test time by this
  host's `cl.exe` and clang (`RDEX_REQUIRE_CXX_FIXTURES`): the ground truth
  for items 10, 12, 13 by construction.
- Features: `parallel` (default on, `rayon`) and `serde` (off); the gate builds
  both shapes.
- `cargo semver-checks` as gate step 6 (`docs/VECTRE-HANDOFF.md` §5).

### Demangler gaps

What the oracle found when it held the crates to `UnDecorateSymbolName`
(dbghelp 10.0.28000.2526, the Windows SDK Debuggers' copy; the inbox
10.0.26100.5074 behaves the same on every row) over 1,198 MSVC type descriptors
from ten System32 DLLs and the compiled fixture, 195 Rust v0 symbols from a
fixture object, 129 `_Z` exports of a clang-built DLL. A row here is a named
entry in the oracle's `KNOWN_DISAGREEMENTS` or a post-fix in
`rdex/src/demangle/mod.rs` pinned by the input that showed it.

| crate | input that showed it | what the crate says | what the reference says | rdex's answer |
|---|---|---|---|---|
| `msvc-demangler` 0.11.0 | `.?AV?$_Binder@U_Unforced@std@@P8AppBar@DirectUI@@EAAJPEAUIInspectable@@0@ZPEAV34@AEBU?$_Ph@$00@2@AEBU?$_Ph@$01@2@@std@@` (and 7 more `_Binder` descriptors in `Windows.UI.Xaml.dll`, one per control) | `…(struct IInspectable *,struct std::_Unforced)…` — the `0` back-reference inside the member-function-pointer template argument resolved against the template's type table | `…(struct IInspectable *,struct IInspectable *)…` — undname resolves it against the function type's own parameters; the source shape (`std::bind` of a XAML handler `HRESULT(IInspectable*, IInspectable*)`) says the host is right | crate defect, filed as 8 named disagreements; not post-fixed (a general fix is the crate's parser, not a string rewrite) |
| `msvc-demangler` 0.11.0 | every 64-bit pointer or reference in a type (`PEAU…`, `AEBU…`) | no ` __ptr64` (LLVM's style; `WITH_PTR64` reaches only member-function `this` qualifiers — measured) | ` __ptr64` after each | rendering, not demangling: the wrapper stays in the crate's style, the oracle strips ` __ptr64` from the host before comparing |
| `msvc-demangler` 0.11.0 | `.?AU?$default_delete@$$BY0A@G@std@@`, `.?AV?$_Binder@U_Unforced@std@@P8VisualStateGroupCollectionCustomRuntimeData@@EBA_NPEBGPEAI@Z…`, `.?AV?$function@$$A6AJVVisualStateToken@@0_N@Z@std@@` | `unsigned short[0]`, `) const`, `__cdecl (` | `unsigned short [0]`, `)const`, `__cdecl(` | whitespace only: the oracle compares names and types with blanks removed and prints these three as "agree modulo whitespace" |
| `msvc-demangler` 0.11.0 | `.?AVFoo@ns@@` (any type-descriptor string) | rejected: `does not start with b'?'` | `??_R0?AVFoo@ns@@@8` → ``class ns::Foo `RTTI Type Descriptor'`` | post-fix in `demangle::msvc`: a `.?A…` string is demangled as its `??_R0…@8` descriptor symbol and the suffix dropped — `class ns::Foo` |
| `cpp_demangle` 0.5.1 | `_ZTVN12rdex_fixture4BaseE`, and `_ZTT…` | `{vtable(rdex_fixture::Base)}`, `{vtt(…)}` | `vtable for rdex_fixture::Base`, `VTT for …` (libiberty; the crate renders `typeinfo for` / `typeinfo name for` in libiberty's words already) | post-fix in `demangle::itanium`, pinned by that name |
| `cpp_demangle` 0.5.1 | `_ZTv0_n24_N12rdex_fixture4LeftD1Ev`, `_ZThn16_N12rdex_fixture5MultiD1Ev` and the fixture's 15 other thunks | `{virtual override thunk({virtual offset(0, -24)}, rdex_fixture::Left::~Left())}`, `{virtual override thunk({offset(-16)}, rdex_fixture::Multi::~Multi())}` | `virtual thunk to rdex_fixture::Left::~Left()`, `non-virtual thunk to rdex_fixture::Multi::~Multi()` — **`llvm-cxxfilt` 22.1.8**, the host reference the oracle gained in fix round 1, disagreed with the crate on all 17 and on nothing else | post-fix in `demangle::itanium` (`non-virtual thunk to`, `virtual thunk to`, `covariant return thunk to`), pinned by those names |
| `cpp_demangle` 0.5.1 | `_ZTCN12rdex_fixture7DiamondE0_NS_4LeftE`, `_ZTCN12rdex_fixture7DiamondE8_NS_5RightE` (the diamond's two construction vtables) | `construction vtable for rdex_fixture::Diamond-in-rdex_fixture::Left` | `construction vtable for rdex_fixture::Left-in-rdex_fixture::Diamond` (`llvm-cxxfilt`; the ABI's `_ZTC <type> <offset> _ <base>` is the vtable used while constructing the `Left` subobject of a `Diamond`) | crate defect: operands swapped; 2 named disagreements, not post-fixed (nothing names construction vtables yet, and a rewrite around `-in-` would be a guess) |
| `rustc-demangle` 0.1.28 vs `llvm-cxxfilt` 22.1.8 | 195 v0 names of the fixture object, 48 of this test binary's PDB | — | — | **0 disagreements**: LLVM's own Rust demangler prints every name as `rustc-demangle` does |
| dbghelp (both copies on this host) | every `_R…` v0 name (`_RNvCs1njKG4L9aB3_7___rustc12___rust_alloc`, 48 in this test binary's publics) | — | `SYMOPT_UNDNAME` returns the name minus its leading `_` (the C `__cdecl` rule); `UnDecorateSymbolName` returns the input unchanged | **the host has no Rust demangler**, contrary to the plan's assumption; the Rust leg's reference is the fixture's source (10 named items, all found) and the oracle records the host's non-answer per name so a dbghelp that starts answering is compared, not assumed |
| `rustc-demangle` 0.1.28 | 195 v0 symbols, 48 more from this binary | — | source | no disagreement found; rustc 1.98 emits v0 by default (0 legacy names in either binary), so the legacy path is covered by the wrapper's unit test only |

## Carried decisions (wave 6 task 1, 2026-09-19)

| row | decision |
|---|---|
| L7 — `ExceptionState`'s bookkeeping fields (`landing`, `depth`, `last_unhandled`, `int3_is_no_op`) are `pub` | They stay `pub`, each with a **do not write this** doc warning and a read accessor (`has_pending_landing()`, `depth()`, `int3_is_no_op()`, `last_unhandled()`); the intended doors are `WindowsEnvironment::take_unhandled_exception()` and `keep_int3_as_no_op()`, and the two `winapi_test.rs` planting tests go through `#[doc(hidden)] ExceptionState::__plant_landing_for_tests(..)`. Making them `pub(crate)` was tried and `cargo semver-checks` reported it as major (`struct_pub_field_missing`, measured 2026-09-19); the baseline was not moved for it. The next declared baseline move makes them `pub(crate)` — the tests are already off the fields. |
| Parked — the synthetic TEB's `StackBase`/`StackLimit` are zero under `PeProcess` | Filled by wave-6 Task 8 (call stacks, item 21) with the host's TEB values pinned in the child probe: `NtCurrentTeb()->NtTib.StackBase/StackLimit` read in the probe and compared with what `PeProcess`'s TEB says at `fs:[4]`/`fs:[8]` (`gs:[8]`/`gs:[10]`). Until then a guest reading them reads zeros, exactly as before wave 5; the `FS:[0]` chain bounds already take the stack band from `PeProcess` and do not depend on the fields. |

## Notes for the consumer

- The five block-A functions are re-exported from the crate root
  (`rdex::{read_pe_exports_from_memory, mapped_headers, mapped_data_directory,
  MappedHeaders, read_pe_debug_directory, read_pe_debug_directory_from_memory,
  DebugEntry, DebugPayload, PdbInfo, chain_parent, ModuleHit}`); the module
  paths (`rdex::pe_exports::…`, `rdex::pe_image::…`, `rdex::pe_debug::…`,
  `rdex::pe_exception::…`, `rdex::process_trait::ModuleHit`) work too.
  `rdex::pe_symbolizer::PdbInfo` still resolves (a re-export of the moved type).
- What `docs/VECTRE-HANDOFF.md` §1.1 and §1.4 say about each is the contract;
  what the oracles measured is in the commit message.
