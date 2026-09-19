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
| 3 | lenient loading for analysis (`load_lenient` / `LoadOptions`) | — | — | planned: wave 6 task 1 |
| 4 | typed refusals (`PeLoadError`, reader error enums) | — | — | planned: wave 6 task 1 |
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
| 28 | one refusal model (`Diagnostics` / `Refusal` with levels) | — | — | planned: wave 6 task 1 |
| 29 | large images loaded lazily | — | — | planned: wave 6 task 9 |
| 30 | exports outside the directory / unaligned relocation blocks — `Engine.dll` (found 2026-09-18: `LoadLibraryExW` loads it, `GetProcAddress` answers 13,780/13,780, rdex refused it twice) | `PeImage::load` / `load_at` by the loader's relocation rule (`pe_relocations.rs`), `read_pe_exports` / `read_pe_exports_from_memory` by the loader's export rule, `PeImage::load_notes()`, `read_pe_exports_with_notes`, `read_pe_exports_from_memory_with_notes`, `LoadNote` (`PE1001`..`PE1013`), `RDEX_PE_CORPUS` for the oracle | wave 5 task 8 | done (wave 5 task 8) |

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
